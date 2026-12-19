package vpnhttps

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/testutil/fakerelay"
	"github.com/denvstack/denvstack/internal/wsrelay"
)

var testTarget = netip.MustParseAddrPort("192.0.2.20:51821")

type rig struct {
	t      *testing.T
	srv    *fakerelay.Server
	w      *Worker
	dir    string
	local  netip.AddrPort
	cancel context.CancelFunc
	done   chan error
}

// startWorker runs a worker against a fake relay. mod may change the worker
// before it starts.
func startWorker(t *testing.T, mod func(*Worker)) *rig {
	t.Helper()
	srv := fakerelay.New("p4f", testTarget)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ready := make(chan netip.AddrPort, 1)
	w := &Worker{
		Params:    Params{Host: "example.com", Port: srv.Port(), PathPrefix: "p4f", Target: testTarget.String(), LocalPort: 51820, MTU: 1280},
		Listen:    netip.MustParseAddrPort("127.0.0.1:0"),
		Version:   "test",
		StatePath: filepath.Join(dir, FileState),
		StopPath:  filepath.Join(dir, FileStop),
		Ready:     ready,
		Logf:      t.Logf,
		Relay: wsrelay.Config{
			TLSConfig: &tls.Config{RootCAs: srv.Roots()},
			Proxy:     func(*http.Request) (*url.URL, error) { return nil, nil },
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, srv.Addr())
			},
		},
		BackoffMin: 40 * time.Millisecond, BackoffMax: 160 * time.Millisecond,
		StableAfter: time.Hour, StateEvery: 20 * time.Millisecond,
	}
	if mod != nil {
		mod(w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &rig{t: t, srv: srv, w: w, dir: dir, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- w.Run(ctx) }()
	select {
	case r.local = <-ready:
	case err := <-r.done:
		t.Fatalf("worker did not start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("worker did not stop")
		}
	})
	return r
}

func (r *rig) app() *net.UDPConn {
	r.t.Helper()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(r.local))
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	return c
}

// echo sends p and waits for it to come back, re-sending like WireGuard does.
func echo(t *testing.T, c *net.UDPConn, p []byte) {
	t.Helper()
	buf := make([]byte, 65535)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if bytes.Equal(buf[:n], p) {
				return
			}
		}
	}
	t.Fatalf("no echo of %q", p)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestWorkerLazyDialEchoAndState: nothing is dialled before the first
// datagram; datagrams go out and come back; replies go to the last source
// seen; the state file has the counters and no surprise.
func TestWorkerLazyDialEchoAndState(t *testing.T) {
	r := startWorker(t, nil)
	time.Sleep(80 * time.Millisecond)
	if n := r.srv.Upgrades.Load(); n != 0 {
		t.Fatalf("%d upgrades before any datagram", n)
	}
	st, err := ReadState(r.w.StatePath)
	if err != nil || st.Connected || st.PID != os.Getpid() || !st.Running(time.Now()) {
		t.Fatalf("initial state %+v, %v", st, err)
	}
	a := r.app()
	echo(t, a, []byte("first"))
	echo(t, a, bytes.Repeat([]byte("x"), 1312))
	if n := r.srv.Accepted.Load(); n != 1 {
		t.Fatalf("%d connections for one flow", n)
	}
	// A second local socket (WireGuard restarted on another port) takes over
	// the replies; the tunnel is not re-opened.
	b := r.app()
	echo(t, b, []byte("second source"))
	_ = a.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := a.Read(make([]byte, 100)); err == nil {
		t.Fatalf("the first source still got %d bytes", n)
	}
	if n := r.srv.Accepted.Load(); n != 1 {
		t.Fatalf("%d connections after the source changed", n)
	}
	eventually(t, "the state file", func() bool {
		st, err := ReadState(r.w.StatePath)
		return err == nil && st.Connected && st.SentDatagrams >= 3 && st.ReceivedDatagrams >= 3
	})
	st, _ = ReadState(r.w.StatePath)
	if st.Connects != 1 || st.Reconnects != 0 || st.ConnectedSince == "" || st.LastSentAt == "" ||
		st.LastReceivedAt == "" || st.SentBytes < 5+1312+13 || st.Relay != r.w.Params.RelayURL() || st.MTU != 1280 {
		t.Fatalf("state %+v", st)
	}
	raw, _ := os.ReadFile(r.w.StatePath)
	if bytes.Contains(raw, []byte("authorization")) || bytes.Contains(raw, []byte("eyJ")) {
		t.Fatalf("the state file holds a tunnel descriptor:\n%s", raw)
	}
	if p := r.srv.Problems(); len(p) > 0 {
		t.Fatalf("protocol problems: %v", p)
	}
	if ua := r.srv.Last().UserAgent; ua != "denvstack-cli/test" {
		t.Fatalf("user agent %q", ua)
	}
}

// TestWorkerReconnect: a dropped connection is re-opened on the next
// datagram, after the back-off, and counted.
func TestWorkerReconnect(t *testing.T) {
	r := startWorker(t, nil)
	a := r.app()
	echo(t, a, []byte("one"))
	r.srv.Kick()
	eventually(t, "the drop to be noticed", func() bool { return !r.w.Snapshot().Connected })
	if e := r.w.Snapshot().LastError; !strings.Contains(e, "lost") {
		t.Fatalf("last error %q", e)
	}
	if n := r.srv.Upgrades.Load(); n != 1 {
		t.Fatalf("reconnected without a datagram to carry (%d upgrades)", n)
	}
	echo(t, a, []byte("two"))
	st := r.w.Snapshot()
	if st.Connects != 2 || st.Reconnects != 1 || !st.Connected {
		t.Fatalf("state %+v", st)
	}
	// A close frame from the relay is handled the same way.
	_ = r.srv.Last().Send(0x8, []byte{0x03, 0xe9})
	eventually(t, "the close to be noticed", func() bool { return !r.w.Snapshot().Connected })
	if e := r.w.Snapshot().LastError; !strings.Contains(e, "1001") {
		t.Fatalf("last error %q", e)
	}
	echo(t, a, []byte("three"))
	if st := r.w.Snapshot(); st.Reconnects != 2 {
		t.Fatalf("reconnects %d", st.Reconnects)
	}
}

// TestWorkerBackoff: while the relay refuses, a steady stream of datagrams
// causes only a few upgrade attempts, spaced by the back-off.
func TestWorkerBackoff(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int64
		max    int64 // most attempts tolerated in the window
	}{
		// 503 doubles from 40 ms to the 160 ms cap: about 40+80+160+160… in 900 ms.
		{"unavailable", 503, 9},
		// 400 and 429 jump straight to the cap (160 ms, jitter 0.75–1.25).
		{"bad settings", 400, 8},
		{"rate limited", 429, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := startWorker(t, nil)
			r.srv.RejectStatus.Store(tc.status)
			a := r.app()
			end := time.Now().Add(900 * time.Millisecond)
			for time.Now().Before(end) {
				_, _ = a.Write([]byte("knock"))
				time.Sleep(3 * time.Millisecond)
			}
			n := r.srv.Upgrades.Load()
			if n < 2 || n > tc.max {
				t.Fatalf("%d upgrade attempts in 900 ms (want 2..%d)", n, tc.max)
			}
			// The relay counts an attempt before the worker has recorded its
			// failure, and the worker keeps trying while a datagram waits, so
			// the state is awaited against the relay's current count.
			eventually(t, "the refusals in the state", func() bool {
				st := r.w.Snapshot()
				return !st.Connected && st.DialFailures == r.srv.Upgrades.Load() && st.LastError != "" && st.NextAttemptAt != ""
			})
			// It heals by itself once the relay accepts again.
			r.srv.RejectStatus.Store(0)
			echo(t, a, []byte("healed"))
		})
	}
}

// TestBackoffDefaultsRespectRateLimit: with the production timing the worst
// case (every attempt refused at once) stays far below 30 attempts a minute.
func TestBackoffDefaultsRespectRateLimit(t *testing.T) {
	var wait, attempts time.Duration
	b := time.Duration(0)
	for wait < time.Minute {
		if b == 0 {
			b = backoffMin
		} else {
			b = min(b*2, backoffMax)
		}
		wait += time.Duration(float64(b) * 0.75) // the shortest jitter
		attempts++
	}
	if attempts > 8 {
		t.Fatalf("%d attempts in the first minute", attempts)
	}
	if backoffMin < 2*time.Second || backoffMax != 60*time.Second {
		t.Fatalf("back-off %s..%s", backoffMin, backoffMax)
	}
}

// TestWorkerStop: the stop file and a cancelled context both end the worker
// with a close frame (code 1000) and a final state.
func TestWorkerStop(t *testing.T) {
	for _, how := range []string{"stop file", "signal"} {
		t.Run(how, func(t *testing.T) {
			r := startWorker(t, nil)
			echo(t, r.app(), []byte("up"))
			s := r.srv.Last()
			if how == "stop file" {
				if err := os.WriteFile(r.w.StopPath, []byte("stop\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				r.cancel()
			}
			select {
			case err := <-r.done:
				if err != nil {
					t.Fatalf("run: %v", err)
				}
				r.done <- nil // for the cleanup
			case <-time.After(5 * time.Second):
				t.Fatal("the worker did not stop")
			}
			<-s.Done()
			if _, _, _, code := s.Snapshot(); code != 1000 {
				t.Fatalf("close code %d", code)
			}
			st, err := ReadState(r.w.StatePath)
			if err != nil || st.StoppedAt == "" || st.Connected || st.Running(time.Now()) {
				t.Fatalf("final state %+v, %v", st, err)
			}
			if _, err := os.Stat(r.w.StopPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("the stop file was left behind")
			}
		})
	}
}

// TestWorkerIdleClose: with nothing to carry the worker closes the relay
// connection itself (the relay never reaps idle tunnels) and reconnects at
// once on the next datagram.
func TestWorkerIdleClose(t *testing.T) {
	r := startWorker(t, func(w *Worker) { w.IdleClose = 120 * time.Millisecond })
	a := r.app()
	echo(t, a, []byte("busy"))
	s := r.srv.Last()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the idle connection was not closed")
	}
	if _, _, _, code := s.Snapshot(); code != 1000 {
		t.Fatalf("close code %d", code)
	}
	// The relay sees the close before the worker has recorded it.
	eventually(t, "the idle close in the state", func() bool { return !r.w.Snapshot().Connected })
	if st := r.w.Snapshot(); st.LastError != "" {
		t.Fatalf("state after idle close %+v", st)
	}
	start := time.Now()
	echo(t, a, []byte("again"))
	if time.Since(start) > time.Second {
		t.Fatal("the reconnect after an idle close waited for a back-off")
	}
	if st := r.w.Snapshot(); st.Reconnects != 1 {
		t.Fatalf("reconnects %d", st.Reconnects)
	}
}

// TestWorkerSilentRelay: a relay that stops pinging is treated as dead.
func TestWorkerSilentRelay(t *testing.T) {
	r := startWorker(t, func(w *Worker) { w.ReadIdle = 150 * time.Millisecond })
	echo(t, r.app(), []byte("hello"))
	eventually(t, "the silence to be noticed", func() bool { return !r.w.Snapshot().Connected })
	if e := r.w.Snapshot().LastError; !strings.Contains(e, "silent") {
		t.Fatalf("last error %q", e)
	}
}

// TestWorkerPingKeepsAlive: pings from the relay are answered and count as
// life, so a quiet but pinged connection stays up.
func TestWorkerPingKeepsAlive(t *testing.T) {
	r := startWorker(t, func(w *Worker) { w.ReadIdle = 200 * time.Millisecond })
	echo(t, r.app(), []byte("hello"))
	s := r.srv.Last()
	for i := 0; i < 8; i++ {
		time.Sleep(60 * time.Millisecond)
		if err := s.Ping(nil); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "eight pongs", func() bool { _, _, p, _ := s.Snapshot(); return len(p) == 8 })
	if st := r.w.Snapshot(); !st.Connected || st.Connects != 1 {
		t.Fatalf("state %+v", st)
	}
}

func TestSlept(t *testing.T) {
	now := time.Now()
	if slept(now, now.Add(2*time.Second), 2*time.Second) || slept(now, now.Add(25*time.Second), 2*time.Second) {
		t.Fatal("an ordinary tick counts as a suspend")
	}
	if !slept(now, now.Add(31*time.Second), 2*time.Second) || !slept(now, now.Add(8*time.Hour), 2*time.Second) {
		t.Fatal("a suspend was not noticed")
	}
	if readIdle <= 30*time.Second {
		t.Fatal("the silence limit must be longer than the relay's 30 s ping interval")
	}
}

func TestWorkerPortBusyAndLoopbackOnly(t *testing.T) {
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	w := &Worker{Params: Params{Host: "example.com", Port: 443, PathPrefix: "p4f", Target: testTarget.String()},
		Listen: busy.LocalAddr().(*net.UDPAddr).AddrPort()}
	if err := w.Run(context.Background()); !errors.Is(err, ErrAddrInUse) {
		t.Fatalf("busy port: %v", err)
	}
	for _, addr := range []string{"0.0.0.0:51820", "192.0.2.1:51820", "[::]:51820"} {
		w.Listen = netip.MustParseAddrPort(addr)
		if err := w.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatalf("%s: %v", addr, err)
		}
		if CheckListen(w.Listen) == nil {
			t.Fatalf("%s passes CheckListen", addr)
		}
	}
	if CheckListen(netip.MustParseAddrPort("127.0.0.1:51820")) != nil || CheckListen(netip.MustParseAddrPort("[::1]:51820")) != nil {
		t.Fatal("loopback refused")
	}
}

func TestParams(t *testing.T) {
	// The object as the face documents it, inside a /vpn/me answer.
	doc := `{"success":true,"data":{"devices":[],"tcp_fallback":{
	  "kind":"tcp_wss","protocol":"tcp","transport":"wss","host":"connect.example.com","port":443,
	  "url":"wss://connect.example.com:443","path_prefix":"p4f","target":"192.0.2.20:51821",
	  "local_address":"127.0.0.1","local_port":51820,"endpoint":"127.0.0.1:51820","mtu":1280,
	  "wstunnel":{"version":"11.1.0","downloads":[]}}}}`
	p, err := ParseFallback([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := Params{Host: "connect.example.com", Port: 443, PathPrefix: "p4f", Target: "192.0.2.20:51821", LocalPort: 51820, MTU: 1280}
	if *p != want {
		t.Fatalf("%+v", p)
	}
	if p.RelayURL() != "wss://connect.example.com:443/p4f" {
		t.Fatal(p.RelayURL())
	}
	// The bare object, with defaults for what is left out.
	p, err = ParseFallback([]byte(`{"host":"connect.example.com","path_prefix":"p4f","target":"192.0.2.20:51821"}`))
	if err != nil || p.Port != 443 || p.LocalPort != 51820 || p.MTU != 1280 {
		t.Fatalf("%+v %v", p, err)
	}
	for name, bad := range map[string]string{
		"not json":      `nope`,
		"no fallback":   `{"data":{"devices":[]}}`,
		"transport":     `{"host":"c.example.com","path_prefix":"p","target":"192.0.2.2:1","transport":"quic"}`,
		"host scheme":   `{"host":"https://c.example.com","path_prefix":"p","target":"192.0.2.2:1"}`,
		"host ip-ish":   `{"host":"c.example.com:443","path_prefix":"p","target":"192.0.2.2:1"}`,
		"prefix":        `{"host":"c.example.com","path_prefix":"a/b","target":"192.0.2.2:1"}`,
		"target":        `{"host":"c.example.com","path_prefix":"p","target":"wg.example.com:51821"}`,
		"mtu":           `{"host":"c.example.com","path_prefix":"p","target":"192.0.2.2:1","mtu":9000}`,
		"local port":    `{"host":"c.example.com","path_prefix":"p","target":"192.0.2.2:1","local_port":53}`,
		"local address": `{"host":"c.example.com","path_prefix":"p","target":"192.0.2.2:1","local_address":"0.0.0.0"}`,
	} {
		if _, err := ParseFallback([]byte(bad)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Round trip through the file, mode 0600, and the proxy rule.
	dir := t.TempDir()
	if _, err := LoadParams(dir); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("empty dir: %v", err)
	}
	want.Proxy = "http://proxy.example.com:3128"
	if err := SaveParams(dir, &want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadParams(dir)
	if err != nil || *got != want {
		t.Fatalf("%+v %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, FileParams)); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", fi.Mode())
	}
	want.Proxy = "http://user:pw@proxy.example.com:3128"
	if err := want.Normalise(); err == nil || !strings.Contains(err.Error(), "not stored") {
		t.Fatalf("a proxy with credentials was accepted: %v", err)
	}
	var js map[string]any
	raw, _ := os.ReadFile(filepath.Join(dir, FileParams))
	if json.Unmarshal(raw, &js) != nil || js["host"] != "connect.example.com" {
		t.Fatalf("file: %s", raw)
	}
}
