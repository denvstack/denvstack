// Package wsrelay is the client half of the DenvStack WireGuard-over-HTTPS
// relay: it opens one WebSocket (RFC 6455) over TLS to a wstunnel 11.1.0
// server and carries UDP datagrams in it, one datagram per binary frame.
//
// Only the subset of WebSocket the relay uses is implemented, with the
// standard library alone: the HTTP/1.1 upgrade, client frames with the mask
// bit and a zero key (see writeFrame for why), unmasked server frames with
// 7-, 16- and 64-bit lengths, ping/pong and close. See docs/VPN_OVER_HTTPS.md for the protocol pin.
//
// The relay needs no credential. The "authorization.bearer" value in the
// upgrade is a wstunnel tunnel descriptor (where to forward), signed with a
// throw-away key the server does not check; it is not an access token.
package wsrelay

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxPayload is the largest frame payload accepted from the relay. A UDP
// datagram cannot be larger than 65535 bytes.
const MaxPayload = 65535

// WebSocket opcodes (RFC 6455 section 5.2).
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// CloseNormal is the close code sent when the client stops.
const CloseNormal = 1000

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Config says where the relay is and where it must forward to.
type Config struct {
	Host       string         // relay DNS name, for example connect.example.com
	Port       int            // relay TLS port, usually 443
	PathPrefix string         // wstunnel --http-upgrade-path-prefix (one path segment)
	Target     netip.AddrPort // where the relay forwards the datagrams

	// Proxy returns the HTTP proxy for the relay, or nil for a direct
	// connection. Nil means http.ProxyFromEnvironment.
	Proxy func(*http.Request) (*url.URL, error)
	// TLSConfig is cloned and completed (ServerName, ALPN). Certificate
	// verification cannot be switched off through it: InsecureSkipVerify is
	// always cleared. Tests use it to trust a test authority.
	TLSConfig *tls.Config
	// DialContext opens TCP connections; nil uses a net.Dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	UserAgent   string
	// HandshakeTimeout bounds proxy CONNECT, TLS and the upgrade together;
	// zero means 20 seconds.
	HandshakeTimeout time.Duration
}

// UpgradeError is an HTTP answer other than 101 to the upgrade request.
type UpgradeError struct {
	Status int
}

func (e *UpgradeError) Error() string {
	switch e.Status {
	case http.StatusBadRequest:
		return "the relay refused the connection (HTTP 400): the relay settings (path prefix or target) do not match the relay"
	case http.StatusTooManyRequests:
		return "the relay is limiting connections from this address (HTTP 429)"
	case http.StatusNotFound:
		return "the relay address answered HTTP 404: the host or path prefix is wrong"
	}
	if e.Status >= 300 && e.Status < 400 {
		return fmt.Sprintf("the relay answered with a redirect (HTTP %d), which is refused", e.Status)
	}
	return fmt.Sprintf("the relay did not accept the connection (HTTP %d)", e.Status)
}

// CloseError is a close frame received from the relay.
type CloseError struct {
	Code int
}

func (e *CloseError) Error() string {
	return fmt.Sprintf("the relay closed the connection (code %d)", e.Code)
}

// ErrProtocol is a frame the relay must never send.
var ErrProtocol = errors.New("the relay sent a malformed WebSocket frame")

// Conn is one open tunnel. ReadDatagram must be called from one goroutine;
// WriteDatagram and Close may be called from others.
type Conn struct {
	c  net.Conn
	br *bufio.Reader

	wmu    sync.Mutex
	closed bool
	wbuf   []byte

	frag []byte // payload of a fragmented message being assembled
	inFr bool
}

// Dial opens the tunnel: TCP (through an HTTP proxy when one is configured),
// TLS with certificate verification, then the WebSocket upgrade.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	raw, err := dialTCP(ctx, cfg, addr)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	// Abort the handshake when ctx is cancelled before its deadline.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.SetDeadline(time.Unix(1, 0))
		case <-done:
		}
	}()

	tc := &tls.Config{}
	if cfg.TLSConfig != nil {
		tc = cfg.TLSConfig.Clone()
	}
	tc.InsecureSkipVerify = false
	tc.ServerName = cfg.Host
	tc.NextProtos = []string{"http/1.1"} // the upgrade is HTTP/1.1 only
	if tc.MinVersion < tls.VersionTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
	tconn := tls.Client(raw, tc)
	if err := tconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("TLS to %s failed: %w", addr, ctxErr(ctx, err))
	}
	conn, err := upgrade(tconn, cfg)
	if err != nil {
		tconn.Close()
		return nil, ctxErr(ctx, err)
	}
	if ctx.Err() != nil {
		tconn.Close()
		return nil, ctx.Err()
	}
	_ = tconn.SetDeadline(time.Time{})
	return conn, nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	return err
}

func (cfg *Config) validate() error {
	if cfg.Host == "" || strings.ContainsAny(cfg.Host, "/@?# \r\n") {
		return errors.New("the relay host is missing or malformed")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return errors.New("the relay port is out of range")
	}
	if !ValidPathPrefix(cfg.PathPrefix) {
		return errors.New("the relay path prefix must be one plain path segment")
	}
	if !cfg.Target.IsValid() || cfg.Target.Port() == 0 {
		return errors.New("the relay target must be an IP address and a port")
	}
	return nil
}

// ValidPathPrefix reports whether s is one plain URL path segment.
func ValidPathPrefix(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return s != "." && s != ".."
}

// bufConn is a net.Conn whose first reads come from a buffer (bytes a proxy
// sent together with its CONNECT answer).
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// dialTCP connects to addr, through an HTTP CONNECT proxy when one applies.
func dialTCP(ctx context.Context, cfg Config, addr string) (net.Conn, error) {
	dial := cfg.DialContext
	if dial == nil {
		d := &net.Dialer{KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	proxyFn := cfg.Proxy
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	pu, err := proxyFn(&http.Request{URL: &url.URL{Scheme: "https", Host: addr}})
	if err != nil {
		return nil, errors.New("the proxy setting in the environment is not a valid address")
	}
	if pu == nil {
		c, err := dial(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("cannot reach %s: %w", addr, ctxErr(ctx, err))
		}
		return c, nil
	}
	if pu.Scheme != "http" && pu.Scheme != "https" {
		return nil, fmt.Errorf("a %s proxy is not supported; only HTTP proxies (CONNECT) are", pu.Scheme)
	}
	paddr := pu.Host
	if pu.Port() == "" {
		port := "80"
		if pu.Scheme == "https" {
			port = "443"
		}
		paddr = net.JoinHostPort(pu.Hostname(), port)
	}
	// Errors name the proxy host only: the proxy address may carry a password.
	c, err := dial(ctx, "tcp", paddr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the proxy %s: %w", paddr, ctxErr(ctx, err))
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if pu.Scheme == "https" {
		tc := tls.Client(c, &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, fmt.Errorf("TLS to the proxy %s failed: %w", paddr, ctxErr(ctx, err))
		}
		c = tc
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if cfg.UserAgent != "" {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", cfg.UserAgent)
	}
	if pu.User != nil {
		pw, _ := pu.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(pu.User.Username() + ":" + pw))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		c.Close()
		return nil, fmt.Errorf("the proxy %s closed the connection: %w", paddr, ctxErr(ctx, err))
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the proxy %s did not answer CONNECT: %w", paddr, ctxErr(ctx, err))
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		if resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, fmt.Errorf("the proxy %s asks for a user name and password (HTTP 407)", paddr)
		}
		return nil, fmt.Errorf("the proxy %s refused to connect to %s (HTTP %d)", paddr, addr, resp.StatusCode)
	}
	return &bufConn{Conn: c, r: br}, nil
}

func upgrade(c net.Conn, cfg Config) (*Conn, error) {
	keyRaw := make([]byte, 16)
	if _, err := rand.Read(keyRaw); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyRaw)
	desc, err := tunnelDescriptor(cfg.Target)
	if err != nil {
		return nil, err
	}
	host := cfg.Host
	if cfg.Port != 443 {
		host = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GET /%s/events HTTP/1.1\r\n", cfg.PathPrefix)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	b.WriteString("Upgrade: websocket\r\nConnection: upgrade\r\n")
	fmt.Fprintf(&b, "Sec-WebSocket-Key: %s\r\n", key)
	b.WriteString("Sec-WebSocket-Version: 13\r\n")
	// The descriptor comes last, as wstunnel's own client sends it.
	fmt.Fprintf(&b, "Sec-WebSocket-Protocol: v1, authorization.bearer.%s\r\n", desc)
	if cfg.UserAgent != "" {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", cfg.UserAgent)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		return nil, fmt.Errorf("the relay closed the connection during the upgrade: %w", err)
	}
	br := bufio.NewReaderSize(c, 32*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("the relay did not answer the upgrade: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body.Close()
		return nil, &UpgradeError{Status: resp.StatusCode}
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return nil, errors.New("the relay's answer is not a valid WebSocket upgrade")
	}
	if p := resp.Header.Get("Sec-WebSocket-Protocol"); p != "" && p != "v1" {
		return nil, errors.New("the relay speaks a tunnel protocol this client does not know")
	}
	return &Conn{c: c, br: br}, nil
}

func uuid4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// tunnelDescriptor builds the value wstunnel 11.1.0 expects after
// "authorization.bearer.": a JWT (HS256) whose claims name a UDP tunnel with
// no idle timeout to target. The server decodes it without checking the
// signature, so the key is random and thrown away; the descriptor is not a
// credential.
func tunnelDescriptor(target netip.AddrPort) (string, error) {
	id, err := uuid4()
	if err != nil {
		return "", err
	}
	type udp struct {
		Timeout *int `json:"timeout"`
	}
	claims := struct {
		ID string `json:"id"`
		P  struct {
			UDP udp `json:"Udp"`
		} `json:"p"`
		R  string `json:"r"`
		RP uint16 `json:"rp"`
	}{ID: id, R: target.Addr().String(), RP: target.Port()}
	cj, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	msg := enc.EncodeToString([]byte(`{"typ":"JWT","alg":"HS256"}`)) + "." + enc.EncodeToString(cj)
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return msg + "." + enc.EncodeToString(m.Sum(nil)), nil
}

// writeFrame sends one frame with a single Write, so a frame is never
// interleaved with another and reaches TLS as one record where it fits.
//
// Masking. RFC 6455 makes a client set the mask bit and XOR the payload with
// a 4-byte key. wstunnel 11.1.0 does not follow it: its server, unless
// started with --websocket-mask-frame, forwards the payload bytes exactly as
// they arrive, WITHOUT removing the mask (its own client sends unmasked
// frames). A random key would therefore corrupt every datagram. This client
// sets the mask bit, as the RFC requires of a client, with the key
// 00 00 00 00: the payload is identical whether or not the server unmasks
// it, so both server modes work. The key's purpose (keeping a browser page
// from choosing the bytes a plain-HTTP intermediary sees) does not apply to
// a non-browser client inside TLS. The interop test pins this behaviour.
func (c *Conn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	_ = c.c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return c.writeFrameLocked(opcode, payload)
}

func (c *Conn) writeFrameLocked(opcode byte, payload []byte) error {
	n := len(payload)
	buf := c.wbuf[:0]
	buf = append(buf, 0x80|opcode)
	switch {
	case n <= 125:
		buf = append(buf, 0x80|byte(n))
	case n <= 0xffff:
		buf = append(buf, 0x80|126, byte(n>>8), byte(n))
	default:
		buf = append(buf, 0x80|127)
		buf = binary.BigEndian.AppendUint64(buf, uint64(n))
	}
	buf = append(buf, 0, 0, 0, 0) // the zero masking key (see writeFrame)
	buf = append(buf, payload...)
	c.wbuf = buf
	_, err := c.c.Write(buf)
	return err
}

// WriteDatagram sends one UDP datagram as one binary frame.
func (c *Conn) WriteDatagram(p []byte) error {
	return c.writeFrame(opBinary, p)
}

// ReadDatagram returns the next datagram from the relay. It answers pings
// itself. idle bounds the silence tolerated before the connection is treated
// as dead (the relay pings every 30 seconds); zero means no bound. The
// returned slice is valid until the next call.
func (c *Conn) ReadDatagram(idle time.Duration) ([]byte, error) {
	for {
		if idle > 0 {
			_ = c.c.SetReadDeadline(time.Now().Add(idle))
		}
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case opPing:
			if err := c.writeFrame(opPong, payload); err != nil {
				return nil, err
			}
		case opPong:
		case opClose:
			code := 1005
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload))
			}
			return nil, &CloseError{Code: code}
		case opBinary, opText:
			if c.inFr {
				return nil, ErrProtocol
			}
			if fin {
				return payload, nil
			}
			c.inFr = true
			c.frag = append(c.frag[:0], payload...)
		case opContinuation:
			if !c.inFr || len(c.frag)+len(payload) > MaxPayload {
				return nil, ErrProtocol
			}
			c.frag = append(c.frag, payload...)
			if fin {
				c.inFr = false
				return c.frag, nil
			}
		default:
			return nil, ErrProtocol
		}
	}
}

func (c *Conn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return
	}
	if h[0]&0x70 != 0 { // no extension was negotiated
		return false, 0, nil, ErrProtocol
	}
	fin = h[0]&0x80 != 0
	opcode = h[0] & 0x0f
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var e [2]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err = io.ReadFull(c.br, e[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(e[:])
	}
	if n > MaxPayload || (opcode >= 0x8 && (n > 125 || !fin)) {
		return false, 0, nil, ErrProtocol
	}
	var mask [4]byte
	masked := h[1]&0x80 != 0 // a server must not mask, but unmask if it does
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return
}

// Close sends a close frame with code (when the connection still works) and
// closes the connection. It is safe to call more than once.
func (c *Conn) Close(code int) error {
	c.wmu.Lock()
	if c.closed {
		c.wmu.Unlock()
		return nil
	}
	c.closed = true
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(code))
	_ = c.c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = c.writeFrameLocked(opClose, p[:])
	c.wmu.Unlock()
	return c.c.Close()
}

// Abort closes the connection without a close frame.
func (c *Conn) Abort() {
	c.wmu.Lock()
	c.closed = true
	c.wmu.Unlock()
	_ = c.c.Close()
}
