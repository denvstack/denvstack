package wsrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/testutil/fakerelay"
)

var testTarget = netip.MustParseAddrPort("192.0.2.20:51821")

func newRelay(t *testing.T) (*fakerelay.Server, Config) {
	t.Helper()
	srv := fakerelay.New("p4f", testTarget)
	t.Cleanup(srv.Close)
	cfg := Config{
		Host: "example.com", Port: srv.Port(), PathPrefix: "p4f", Target: testTarget,
		TLSConfig: &tls.Config{RootCAs: srv.Roots()},
		Proxy:     func(*http.Request) (*url.URL, error) { return nil, nil },
		// example.com is in httptest's certificate; send it to the fake.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Addr())
		},
		UserAgent: "denvstack-cli/test",
	}
	return srv, cfg
}

func mustDial(t *testing.T, cfg Config) *Conn {
	t.Helper()
	c, err := Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(c.Abort)
	return c
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func noProblems(t *testing.T, srv *fakerelay.Server) {
	t.Helper()
	if p := srv.Problems(); len(p) > 0 {
		t.Fatalf("the client broke the protocol: %v", p)
	}
}

// TestUpgradeAndEcho covers the upgrade (path, headers, descriptor, ALPN)
// and one datagram per binary frame for every length form a datagram can use.
func TestUpgradeAndEcho(t *testing.T) {
	srv, cfg := newRelay(t)
	c := mustDial(t, cfg)
	sizes := []int{0, 1, 125, 126, 148, 1280, 1420, 65535}
	for _, n := range sizes {
		p := make([]byte, n)
		rand.Read(p)
		if err := c.WriteDatagram(p); err != nil {
			t.Fatalf("write %d: %v", n, err)
		}
		got, err := c.ReadDatagram(5 * time.Second)
		if err != nil {
			t.Fatalf("read %d: %v", n, err)
		}
		if !bytes.Equal(got, p) {
			t.Fatalf("size %d: echo differs", n)
		}
	}
	s := srv.Last()
	dg, forms, _, _ := s.Snapshot()
	if len(dg) != len(sizes) {
		t.Fatalf("server saw %d datagrams", len(dg))
	}
	want := []int{7, 7, 7, 16, 16, 16, 16, 16}
	for i := range want {
		if forms[i] != want[i] {
			t.Fatalf("size %d sent with a %d-bit length, want %d", sizes[i], forms[i], want[i])
		}
	}
	if s.ALPN != "http/1.1" {
		t.Fatalf("ALPN %q", s.ALPN)
	}
	if s.UserAgent != "denvstack-cli/test" {
		t.Fatalf("user agent %q", s.UserAgent)
	}
	noProblems(t, srv)
}

// Test64BitLength: the client encodes a payload over 65535 bytes with the
// 64-bit form, reads a 64-bit length, and refuses an oversized frame.
func Test64BitLength(t *testing.T) {
	srv, cfg := newRelay(t)
	c := mustDial(t, cfg)
	big := make([]byte, 70000)
	rand.Read(big)
	if err := c.WriteDatagram(big); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the big frame", func() bool { d, _, _, _ := srv.Last().Snapshot(); return len(d) == 1 })
	dg, forms, _, _ := srv.Last().Snapshot()
	if forms[0] != 64 || !bytes.Equal(dg[0], big) {
		t.Fatalf("form %d, equal %v", forms[0], bytes.Equal(dg[0], big))
	}
	// A 64-bit length carrying an acceptable size.
	p := bytes.Repeat([]byte{7}, 300)
	raw := append([]byte{0x82, 127}, binary.BigEndian.AppendUint64(nil, 300)...)
	if err := srv.Last().SendRaw(append(raw, p...)); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadDatagram(5 * time.Second)
	if err != nil || !bytes.Equal(got, p) {
		t.Fatalf("64-bit read: %v", err)
	}
	// Larger than any datagram: refused before the payload is read.
	raw = append([]byte{0x82, 127}, binary.BigEndian.AppendUint64(nil, 1<<20)...)
	_ = srv.Last().SendRaw(raw)
	if _, err := c.ReadDatagram(5 * time.Second); !errors.Is(err, ErrProtocol) {
		t.Fatalf("oversized frame: %v", err)
	}
	noProblems(t, srv)
}

func TestPingPong(t *testing.T) {
	srv, cfg := newRelay(t)
	c := mustDial(t, cfg)
	go func() { // the reader answers pings
		for {
			if _, err := c.ReadDatagram(0); err != nil {
				return
			}
		}
	}()
	s := srv.Last()
	for _, p := range [][]byte{{}, []byte("abc"), {}} { // wstunnel pings with an empty payload
		if err := s.Ping(p); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "three pongs", func() bool { _, _, pongs, _ := s.Snapshot(); return len(pongs) == 3 })
	_, _, pongs, _ := s.Snapshot()
	if len(pongs[0]) != 0 || string(pongs[1]) != "abc" {
		t.Fatalf("pong payloads %q", pongs)
	}
	noProblems(t, srv)
}

func TestClose(t *testing.T) {
	srv, cfg := newRelay(t)
	c := mustDial(t, cfg)
	s := srv.Last()
	if err := c.Close(CloseNormal); err != nil {
		t.Fatal(err)
	}
	<-s.Done()
	if _, _, _, code := s.Snapshot(); code != 1000 {
		t.Fatalf("close code %d", code)
	}
	if err := c.WriteDatagram([]byte("x")); err == nil {
		t.Fatal("write after close succeeded")
	}
	// A close from the relay.
	c2 := mustDial(t, cfg)
	_ = srv.Last().Send(0x8, []byte{0x03, 0xe9})
	_, err := c2.ReadDatagram(5 * time.Second)
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != 1001 {
		t.Fatalf("got %v", err)
	}
	noProblems(t, srv)
}

func TestFragmentedMessage(t *testing.T) {
	srv, cfg := newRelay(t)
	c := mustDial(t, cfg)
	s := srv.Last()
	_ = s.SendRaw(fakerelay.Frame(false, 0x2, []byte("hel")))
	_ = s.Ping([]byte("mid")) // a control frame may sit between fragments
	_ = s.SendRaw(fakerelay.Frame(true, 0x0, []byte("lo")))
	got, err := c.ReadDatagram(5 * time.Second)
	if err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	// A continuation with nothing to continue is a protocol error.
	_ = s.SendRaw(fakerelay.Frame(true, 0x0, []byte("x")))
	if _, err := c.ReadDatagram(5 * time.Second); !errors.Is(err, ErrProtocol) {
		t.Fatalf("got %v", err)
	}
}

func TestUpgradeRefused(t *testing.T) {
	srv, cfg := newRelay(t)
	// A wrong prefix or target is a bare 400, as from wstunnel.
	for name, mod := range map[string]func(*Config){
		"prefix": func(c *Config) { c.PathPrefix = "other" },
		"target": func(c *Config) { c.Target = netip.MustParseAddrPort("192.0.2.99:51821") },
	} {
		bad := cfg
		mod(&bad)
		_, err := Dial(context.Background(), bad)
		var ue *UpgradeError
		if !errors.As(err, &ue) || ue.Status != 400 {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	for _, st := range []int{429, 404, 503} {
		srv.RejectStatus.Store(int64(st))
		_, err := Dial(context.Background(), cfg)
		var ue *UpgradeError
		if !errors.As(err, &ue) || ue.Status != st {
			t.Fatalf("%d: got %v", st, err)
		}
	}
	// A redirect is refused, never followed.
	srv.Location = "https://elsewhere.example/p4f/events"
	srv.RejectStatus.Store(302)
	before := srv.Upgrades.Load()
	_, err := Dial(context.Background(), cfg)
	var ue *UpgradeError
	if !errors.As(err, &ue) || ue.Status != 302 || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect: got %v", err)
	}
	if srv.Upgrades.Load() != before+1 {
		t.Fatal("the redirect was followed")
	}
	srv.RejectStatus.Store(0)
	srv.BadAccept.Store(true)
	if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "not a valid WebSocket upgrade") {
		t.Fatalf("bad accept: got %v", err)
	}
}

// TestTLSVerificationAlwaysOn: an untrusted certificate fails even when the
// caller's TLS configuration asks to skip verification, and so does a name
// the certificate does not cover.
func TestTLSVerificationAlwaysOn(t *testing.T) {
	srv, cfg := newRelay(t)
	untrusted := cfg
	untrusted.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	if _, err := Dial(context.Background(), untrusted); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("untrusted certificate accepted: %v", err)
	}
	wrongName := cfg
	wrongName.Host = "other.example.net"
	if _, err := Dial(context.Background(), wrongName); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("wrong name accepted: %v", err)
	}
	if srv.Upgrades.Load() != 0 {
		t.Fatal("an upgrade was sent over an unverified connection")
	}
}

func TestValidate(t *testing.T) {
	_, cfg := newRelay(t)
	for name, mod := range map[string]func(*Config){
		"host":   func(c *Config) { c.Host = "a/b" },
		"port":   func(c *Config) { c.Port = 0 },
		"prefix": func(c *Config) { c.PathPrefix = "a/b" },
		"dots":   func(c *Config) { c.PathPrefix = ".." },
		"target": func(c *Config) { c.Target = netip.AddrPort{} },
	} {
		bad := cfg
		mod(&bad)
		if _, err := Dial(context.Background(), bad); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// fakeProxy is an HTTP proxy that understands CONNECT only.
type fakeProxy struct {
	ln      net.Listener
	mu      sync.Mutex
	targets []string
	auth    []string
	status  int // answered instead of 200 when not zero
	extra   string
}

func newProxy(t *testing.T) *fakeProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProxy{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		fmt.Fprint(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, req.Host)
	p.auth = append(p.auth, req.Header.Get("Proxy-Authorization"))
	status, real := p.status, p.extra
	p.mu.Unlock()
	if status != 0 {
		fmt.Fprintf(c, "HTTP/1.1 %d Refused\r\nContent-Length: 0\r\n\r\n", status)
		return
	}
	up, err := net.Dial("tcp", real)
	if err != nil {
		fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	fmt.Fprint(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	go io.Copy(up, br)
	io.Copy(c, up)
}

func TestProxyConnect(t *testing.T) {
	srv, cfg := newRelay(t)
	px := newProxy(t)
	px.extra = srv.Addr()
	cfg.DialContext = nil // the client must reach the relay through the proxy only
	pu, _ := url.Parse("http://alice:s3cr3t-proxy-pw@" + px.ln.Addr().String())
	cfg.Proxy = func(r *http.Request) (*url.URL, error) {
		if r.URL.Scheme != "https" {
			t.Errorf("proxy asked for scheme %q", r.URL.Scheme)
		}
		return pu, nil
	}
	c := mustDial(t, cfg)
	if err := c.WriteDatagram([]byte("through the proxy")); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadDatagram(5 * time.Second)
	if err != nil || string(got) != "through the proxy" {
		t.Fatalf("%q %v", got, err)
	}
	px.mu.Lock()
	target, auth := px.targets[0], px.auth[0]
	px.mu.Unlock()
	if target != fmt.Sprintf("example.com:%d", srv.Port()) {
		t.Fatalf("CONNECT to %q", target)
	}
	if auth != "Basic YWxpY2U6czNjcjN0LXByb3h5LXB3" {
		t.Fatalf("proxy authorisation %q", auth)
	}
	noProblems(t, srv)

	// A refusal names the proxy host, never its password.
	for _, st := range []int{407, 403} {
		px.mu.Lock()
		px.status = st
		px.mu.Unlock()
		_, err := Dial(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(st)) {
			t.Fatalf("%d: got %v", st, err)
		}
		if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("the error shows the proxy credentials: %v", err)
		}
	}
	// Other proxy kinds are refused with a sentence.
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return url.Parse("socks5://127.0.0.1:1080") }
	if _, err := Dial(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("socks: got %v", err)
	}
}

// countConn counts Write calls.
type countConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *countConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}
func (c *countConn) SetWriteDeadline(time.Time) error { return nil }
func (c *countConn) Close() error                     { return nil }

// TestOneWritePerFrame: every frame is handed to the connection whole, with
// the mask bit set and the zero key, so the payload is on the wire unchanged
// (what a wstunnel server, which does not unmask, needs).
func TestOneWritePerFrame(t *testing.T) {
	cc := &countConn{}
	c := &Conn{c: cc, br: bufio.NewReader(strings.NewReader(""))}
	payloads := [][]byte{[]byte("hello"), bytes.Repeat([]byte{0xAA}, 1280), {}}
	for _, p := range payloads {
		if err := c.WriteDatagram(p); err != nil {
			t.Fatal(err)
		}
	}
	_ = c.Close(CloseNormal)
	if len(cc.writes) != len(payloads)+1 {
		t.Fatalf("%d writes for %d frames", len(cc.writes), len(payloads)+1)
	}
	for i, p := range payloads {
		w := cc.writes[i]
		if w[0] != 0x82 || w[1]&0x80 == 0 {
			t.Fatalf("frame %d: header %x %x", i, w[0], w[1])
		}
		hdr := 2
		if w[1]&0x7f == 126 {
			hdr = 4
		}
		if !bytes.Equal(w[hdr:hdr+4], []byte{0, 0, 0, 0}) {
			t.Fatalf("frame %d: masking key %x, want zero", i, w[hdr:hdr+4])
		}
		if !bytes.Equal(w[hdr+4:], p) {
			t.Fatalf("frame %d: the payload is not on the wire unchanged", i)
		}
	}
	last := cc.writes[len(cc.writes)-1]
	if !bytes.Equal(last, []byte{0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8}) {
		t.Fatalf("close frame %x", last)
	}
}

func TestDescriptor(t *testing.T) {
	a, err := tunnelDescriptor(testTarget)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tunnelDescriptor(testTarget)
	if a == b {
		t.Fatal("two descriptors are equal: the id or the key is not random")
	}
	if strings.Count(a, ".") != 2 {
		t.Fatalf("not three parts: %d dots", strings.Count(a, "."))
	}
}

func TestDialCancel(t *testing.T) {
	_, cfg := newRelay(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers
	defer ln.Close()
	cfg.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := Dial(ctx, cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("cancel did not interrupt the handshake")
	}
}
