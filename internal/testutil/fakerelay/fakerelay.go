// Package fakerelay is an in-process fake of the WireGuard-over-HTTPS relay
// (a wstunnel 11.1.0 server behind a TLS-terminating ingress), for client
// tests. It checks what the real server checks in the upgrade, echoes every
// datagram back, and can ping, close, drop connections and refuse upgrades.
// Like the real server it does not remove the WebSocket mask from what the
// client sends.
// The real server is exercised by the interop test (internal/vpnhttps).
package fakerelay

import (
	"bufio"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Server is the fake relay.
type Server struct {
	ts *httptest.Server

	// PathPrefix and Target are what the "relay" accepts; anything else is
	// answered with a bare 400, as wstunnel does.
	PathPrefix string
	Target     netip.AddrPort

	// RejectStatus, when not zero, is answered to every upgrade instead.
	RejectStatus atomic.Int64
	// BadAccept makes the 101 answer carry a wrong Sec-WebSocket-Accept.
	BadAccept atomic.Bool
	// Location is sent with a 3xx RejectStatus.
	Location string

	Upgrades atomic.Int64 // upgrade requests seen (accepted or not)
	Accepted atomic.Int64

	mu       sync.Mutex
	conns    map[*Session]bool
	sessions []*Session
	problems []string
}

// Session is one accepted WebSocket.
type Session struct {
	srv  *Server
	conn net.Conn
	wmu  sync.Mutex

	mu        sync.Mutex
	Datagrams [][]byte // binary payloads received
	LenForms  []int    // 7, 16 or 64: how each binary frame's length was encoded
	Pongs     [][]byte
	CloseCode int // 0 until a close frame arrives
	UserAgent string
	ALPN      string
	done      chan struct{}
}

// New starts a fake relay with a TLS certificate for 127.0.0.1 and
// example.com (httptest's), accepting prefix and target.
func New(prefix string, target netip.AddrPort) *Server {
	s := &Server{PathPrefix: prefix, Target: target, conns: map[*Session]bool{}}
	s.ts = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	return s
}

// Close stops the server and every connection.
func (s *Server) Close() {
	s.Kick()
	s.ts.Close()
}

// Addr is the listening address (127.0.0.1:port).
func (s *Server) Addr() string { return s.ts.Listener.Addr().String() }

// Port is the listening port.
func (s *Server) Port() int {
	_, p, _ := net.SplitHostPort(s.Addr())
	n, _ := strconv.Atoi(p)
	return n
}

// Roots trusts the server's certificate.
func (s *Server) Roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(s.ts.Certificate())
	return pool
}

// Problems lists protocol violations by the client.
func (s *Server) Problems() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.problems...)
}

func (s *Server) problem(format string, args ...any) {
	s.mu.Lock()
	s.problems = append(s.problems, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

// Sessions returns every accepted session, oldest first.
func (s *Server) Sessions() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Session(nil), s.sessions...)
}

// Last returns the newest session, or nil.
func (s *Server) Last() *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) == 0 {
		return nil
	}
	return s.sessions[len(s.sessions)-1]
}

// Kick drops every open connection without a close frame.
func (s *Server) Kick() {
	s.mu.Lock()
	for c := range s.conns {
		c.conn.Close()
	}
	s.mu.Unlock()
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.Upgrades.Add(1)
	if st := int(s.RejectStatus.Load()); st != 0 {
		if s.Location != "" {
			w.Header().Set("Location", s.Location)
		}
		w.WriteHeader(st)
		return
	}
	bad := func(why string) {
		s.problem("upgrade refused: %s", why)
		w.WriteHeader(http.StatusBadRequest)
	}
	if r.Method != http.MethodGet || r.URL.Path != "/"+s.PathPrefix+"/events" {
		bad("path " + r.URL.Path)
		return
	}
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
		bad("not HTTP/1.1")
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(r.Header.Get("Connection"), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		bad("upgrade headers")
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 16 {
		bad("Sec-WebSocket-Key")
		return
	}
	protos := strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",")
	if len(protos) != 2 || strings.TrimSpace(protos[0]) != "v1" {
		bad("Sec-WebSocket-Protocol")
		return
	}
	jwt, ok := strings.CutPrefix(strings.TrimSpace(protos[1]), "authorization.bearer.")
	parts := strings.Split(jwt, ".")
	if !ok || len(parts) != 3 {
		bad("tunnel descriptor")
		return
	}
	cj, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		ID string                     `json:"id"`
		P  map[string]json.RawMessage `json:"p"`
		R  string                     `json:"r"`
		RP int                        `json:"rp"`
	}
	if err != nil || json.Unmarshal(cj, &claims) != nil {
		bad("tunnel descriptor claims")
		return
	}
	udp, isUDP := claims.P["Udp"]
	if len(claims.ID) != 36 || !isUDP || string(udp) != `{"timeout":null}` {
		bad("tunnel descriptor protocol " + string(cj))
		return
	}
	if claims.R != s.Target.Addr().String() || claims.RP != int(s.Target.Port()) {
		bad("target not allowed (restrict-to)")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		bad("no hijack")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if s.BadAccept.Load() {
		accept = base64.StdEncoding.EncodeToString(sum[1:])
	}
	// The session is registered before the 101 goes out, so that Last() names
	// this connection as soon as the client's dial has returned.
	sess := &Session{srv: s, conn: conn, UserAgent: r.UserAgent(), done: make(chan struct{})}
	if r.TLS != nil {
		sess.ALPN = r.TLS.NegotiatedProtocol
	}
	s.Accepted.Add(1)
	s.mu.Lock()
	s.conns[sess] = true
	s.sessions = append(s.sessions, sess)
	s.mu.Unlock()
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: v1\r\n\r\n", accept)
	sess.serve(brw.Reader)
	s.mu.Lock()
	delete(s.conns, sess)
	s.mu.Unlock()
	conn.Close()
	close(sess.done)
}

func (c *Session) serve(br *bufio.Reader) {
	for {
		var h [2]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return
		}
		op := h[0] & 0x0f
		if h[0]&0x80 == 0 {
			c.srv.problem("client frame without FIN")
		}
		if h[1]&0x80 == 0 {
			c.srv.problem("client frame not masked (opcode %d)", op)
			return
		}
		n := uint64(h[1] & 0x7f)
		form := 7
		switch n {
		case 126:
			var e [2]byte
			if _, err := io.ReadFull(br, e[:]); err != nil {
				return
			}
			n, form = uint64(binary.BigEndian.Uint16(e[:])), 16
		case 127:
			var e [8]byte
			if _, err := io.ReadFull(br, e[:]); err != nil {
				return
			}
			n, form = binary.BigEndian.Uint64(e[:]), 64
		}
		var mask [4]byte
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		// Like wstunnel 11.1.0 without --websocket-mask-frame, the payload is
		// used as it arrived: the mask is NOT removed. A client that masks
		// with a key other than zero gets corrupted datagrams back.
		if mask != [4]byte{} {
			c.srv.problem("client frame masked with a non-zero key (opcode %d): wstunnel would forward it corrupted", op)
		}
		switch op {
		case 0x2:
			c.mu.Lock()
			c.Datagrams = append(c.Datagrams, p)
			c.LenForms = append(c.LenForms, form)
			c.mu.Unlock()
			if len(p) <= 65535 {
				_ = c.Send(0x2, p) // the "target" echoes
			}
		case 0x8:
			code := 1005
			if len(p) >= 2 {
				code = int(binary.BigEndian.Uint16(p))
			}
			c.mu.Lock()
			c.CloseCode = code
			c.mu.Unlock()
			_ = c.Send(0x8, p)
			return
		case 0x9:
			_ = c.Send(0xA, p)
		case 0xA:
			c.mu.Lock()
			c.Pongs = append(c.Pongs, p)
			c.mu.Unlock()
		default:
			c.srv.problem("unexpected opcode %d from the client", op)
		}
	}
}

// Frame encodes one unmasked server frame with the shortest length form.
func Frame(fin bool, opcode byte, payload []byte) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	n := len(payload)
	switch {
	case n <= 125:
		out = append(out, byte(n))
	case n <= 0xffff:
		out = append(out, 126, byte(n>>8), byte(n))
	default:
		out = append(out, 127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	return append(out, payload...)
}

// Send writes one unmasked frame to the client.
func (c *Session) Send(opcode byte, payload []byte) error {
	return c.SendRaw(Frame(true, opcode, payload))
}

// SendRaw writes raw bytes (hand-made frames) to the client.
func (c *Session) SendRaw(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.conn.Write(b)
	return err
}

// Ping sends a ping.
func (c *Session) Ping(payload []byte) error { return c.Send(0x9, payload) }

// Snapshot returns copies of what the session has received.
func (c *Session) Snapshot() (datagrams [][]byte, forms []int, pongs [][]byte, closeCode int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.Datagrams...), append([]int(nil), c.LenForms...),
		append([][]byte(nil), c.Pongs...), c.CloseCode
}

// Done is closed when the session's connection has ended.
func (c *Session) Done() <-chan struct{} { return c.done }
