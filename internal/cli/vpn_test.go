package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/testutil/fakerelay"
	"github.com/denvstack/denvstack/internal/vpnhttps"
)

var vpnTarget = netip.MustParseAddrPort("192.0.2.20:51821")

// vpnHarness runs `denvstack vpn https …` against a fake relay, with the
// service manager and the detached worker replaced by in-process fakes.
type vpnHarness struct {
	t   *testing.T
	dir string
	srv *fakerelay.Server
	svc *fakeService
	// proxy, when set, is what the worker is told the environment's proxy is.
	proxy *url.URL
	// tweak, when set, adjusts the environment of every run (for example to
	// add a signed-in device: the HTTP client and the passphrase).
	tweak func(*Env)

	mu      sync.Mutex
	all     bytes.Buffer // every byte any command printed
	stdout  string
	stderr  string
	workers map[int]context.CancelFunc
	spawned []vpnhttps.Spec
	wg      sync.WaitGroup
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
	all *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	w.all.Write(p)
	return len(p), nil
}

type fakeService struct {
	h                  *vpnHarness
	installed, foreign bool
	calls              []string
	spec               vpnhttps.Spec
}

func (s *fakeService) Describe() string { return "test service" }
func (s *fakeService) Status(context.Context) (bool, bool, error) {
	return s.installed, s.foreign, nil
}
func (s *fakeService) Install(_ context.Context, spec vpnhttps.Spec) error {
	if s.foreign {
		return vpnhttps.ErrForeignService
	}
	s.calls = append(s.calls, "install")
	s.installed, s.spec = true, spec
	_, err := s.h.spawn(spec)
	return err
}
func (s *fakeService) Start(context.Context) error {
	s.calls = append(s.calls, "start")
	_, err := s.h.spawn(s.spec)
	return err
}
func (s *fakeService) Stop(context.Context) (bool, error) {
	s.calls = append(s.calls, "stop")
	return false, nil // like Windows: the caller stops the worker
}
func (s *fakeService) Uninstall(context.Context) error {
	if s.foreign {
		return vpnhttps.ErrForeignService
	}
	s.calls = append(s.calls, "uninstall")
	s.installed = false
	return nil
}

func newVPNHarness(t *testing.T) *vpnHarness {
	t.Helper()
	srv := fakerelay.New("p4f", vpnTarget)
	h := &vpnHarness{t: t, dir: t.TempDir(), srv: srv, workers: map[int]context.CancelFunc{}}
	h.svc = &fakeService{h: h}
	t.Cleanup(func() {
		h.mu.Lock()
		for _, c := range h.workers {
			c()
		}
		h.mu.Unlock()
		h.wg.Wait()
		srv.Close()
	})
	return h
}

func (h *vpnHarness) env(out, errb *bytes.Buffer) *Env {
	e := h.baseEnv(out, errb)
	if h.tweak != nil {
		h.tweak(e)
	}
	return e
}

func (h *vpnHarness) baseEnv(out, errb *bytes.Buffer) *Env {
	return &Env{
		Stdin:  strings.NewReader(""),
		Stdout: &lockedWriter{&h.mu, out, &h.all},
		Stderr: &lockedWriter{&h.mu, errb, &h.all},
		Getenv: func(k string) string {
			if k == config.EnvConfigDir {
				return h.dir
			}
			return ""
		},
		VPNService:   func() (vpnhttps.Service, error) { return h.svc, nil },
		VPNSpawn:     h.spawn,
		VPNTerminate: func(int) error { return nil }, // the stop file does it
		Executable:   func() (string, error) { return "/opt/denvstack/bin/denvstack", nil },
		VPNWorker: func(w *vpnhttps.Worker) {
			w.Relay.TLSConfig = &tls.Config{RootCAs: h.srv.Roots()}
			w.Relay.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				if strings.HasPrefix(addr, "connect.example.com:") {
					addr = h.srv.Addr()
				}
				return d.DialContext(ctx, network, addr)
			}
			w.Relay.Proxy = func(*http.Request) (*url.URL, error) { return h.proxy, nil }
			w.StateEvery = 20 * time.Millisecond
			w.BackoffMin, w.BackoffMax = 30*time.Millisecond, 60*time.Millisecond
		},
	}
}

func (h *vpnHarness) run(args ...string) int {
	h.t.Helper()
	var out, errb bytes.Buffer
	code := Run(context.Background(), args, h.env(&out, &errb))
	h.mu.Lock()
	h.stdout, h.stderr = out.String(), errb.String()
	h.mu.Unlock()
	return code
}

// spawn stands in for the detached process: the worker runs in this process.
func (h *vpnHarness) spawn(spec vpnhttps.Spec) (int, error) {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	h.spawned = append(h.spawned, spec)
	h.workers[len(h.spawned)] = cancel
	h.mu.Unlock()
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		var out, errb bytes.Buffer
		Run(ctx, spec.Args, h.env(&out, &errb))
	}()
	return os.Getpid(), nil
}

func (h *vpnHarness) configure(extra ...string) {
	h.t.Helper()
	args := append([]string{"vpn", "https", "configure", "--host", "connect.example.com",
		"--port", fmt.Sprint(h.srv.Port()), "--path-prefix", "p4f", "--target", vpnTarget.String()}, extra...)
	if code := h.run(args...); code != 0 {
		h.t.Fatalf("configure: exit %d: %s", code, h.stderr)
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func udpEcho(t *testing.T, port int, p []byte) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 2048)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, _ = c.Write(p)
		_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		if n, err := c.Read(buf); err == nil && bytes.Equal(buf[:n], p) {
			return
		}
	}
	t.Fatalf("no echo through the worker on port %d", port)
}

// waitState waits until the worker's state file satisfies ok (the worker
// writes it on a timer, a moment after the event).
func waitState(t *testing.T, h *vpnHarness, ok func(*vpnhttps.State) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s, _ := vpnhttps.ReadState(filepath.Join(h.dir, vpnhttps.FileState)); s != nil && ok(s) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker's state file never showed the expected state")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestVPNConfigureAndStatus(t *testing.T) {
	h := newVPNHarness(t)
	for _, args := range [][]string{{"vpn", "https", "run"}, {"vpn", "https", "start"}, {"vpn", "https", "configure", "--show"}} {
		if code := h.run(args...); code != ExitUsage || !strings.Contains(h.stderr, "not configured") {
			t.Fatalf("%v before configure: exit %d: %s", args, code, h.stderr)
		}
	}
	if code := h.run("vpn", "https", "status"); code != 0 || !strings.Contains(h.stdout, "not configured") ||
		!strings.Contains(h.stdout, "Worker:            not running") {
		t.Fatalf("status before configure: %d\n%s", code, h.stdout)
	}
	// No arguments means "read them from the face": with no face set, that is a usage error.
	if code := h.run("vpn", "https", "configure"); code != ExitUsage || !strings.Contains(h.stderr, "denvstack login --face") {
		t.Fatalf("empty configure: exit %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "https", "configure", "--host", "connect.example.com"); code != ExitUsage || !strings.Contains(h.stderr, "path prefix") {
		t.Fatalf("incomplete configure: exit %d: %s", code, h.stderr)
	}

	// From the face's own JSON, then one value changed by flag.
	file := filepath.Join(t.TempDir(), "me.json")
	doc := `{"data":{"tcp_fallback":{"transport":"wss","host":"connect.example.com","port":443,"path_prefix":"p4f",
	  "target":"192.0.2.20:51821","local_address":"127.0.0.1","local_port":51820,"mtu":1280}}}`
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("vpn", "https", "configure", "--from-file", file); code != 0 {
		t.Fatalf("from-file: %d: %s", code, h.stderr)
	}
	for _, want := range []string{"wss://connect.example.com:443/p4f", "192.0.2.20:51821", "`Endpoint = 127.0.0.1:51820`", "`MTU = 1280`"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("configure output lacks %q:\n%s", want, h.stdout)
		}
	}
	if code := h.run("vpn", "https", "configure", "--proxy", "http://proxy.example.com:3128", "--local-port", "51830"); code != 0 {
		t.Fatalf("flag edit: %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "https", "configure", "--proxy", "http://bob:hunter2@proxy.example.com:3128"); code != ExitUsage || strings.Contains(h.stderr, "hunter2") {
		t.Fatalf("proxy with a password: exit %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "https", "status", "--json"); code != 0 {
		t.Fatalf("status --json: %d", code)
	}
	var st vpnStatusJSON
	if err := json.Unmarshal([]byte(h.stdout), &st); err != nil {
		t.Fatalf("%v\n%s", err, h.stdout)
	}
	if !st.Configured || st.Running || st.Installed || st.Endpoint != "127.0.0.1:51830" || st.MTU != 1280 ||
		st.Relay != "wss://connect.example.com:443/p4f" || st.Params.Proxy != "http://proxy.example.com:3128" {
		t.Fatalf("%+v", st)
	}
	for _, args := range [][]string{
		{"vpn"}, {"vpn", "https"}, {"vpn", "https", "--help"}, {"vpn", "https", "status", "--help"},
	} {
		if code := h.run(args...); code != 0 || !strings.Contains(h.stdout, "vpn https") {
			t.Fatalf("%v: exit %d\n%s", args, code, h.stdout)
		}
	}
	if code := h.run("vpn", "https", "frobnicate"); code != ExitUsage {
		t.Fatalf("unknown subcommand: %d", code)
	}
	if code := h.run("vpn", "tcp"); code != ExitUsage {
		t.Fatalf("unknown vpn command: %d", code)
	}
}

// TestVPNRunAndNoSecret runs the foreground worker end to end, then checks
// that nothing it or `status` printed, logged or stored contains the tunnel
// descriptor or a proxy password.
func TestVPNRunAndNoSecret(t *testing.T) {
	h := newVPNHarness(t)
	h.configure()
	port := freeUDPPort(t)
	listen := fmt.Sprintf("127.0.0.1:%d", port)
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{"--debug", "vpn", "https", "run", "--listen", listen}, h.env(&out, &errb))
	}()
	udpEcho(t, port, []byte("through the cli"))
	waitState(t, h, func(s *vpnhttps.State) bool { return s.Connected && s.ReceivedDatagrams > 0 })

	if code := h.run("vpn", "https", "status"); code != 0 {
		t.Fatalf("status: %d", code)
	}
	for _, want := range []string{"Worker:            running (process", "Listening on:      " + listen, "Connection:        connected since",
		"Last error:        none", "Connections:       1 made, 0 of them reconnects", "datagrams,", "`Endpoint = " + listen + "`", "`MTU = 1280`"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("status lacks %q:\n%s", want, h.stdout)
		}
	}
	if code := h.run("vpn", "https", "status", "--json"); code != 0 {
		t.Fatal(code)
	}
	var st vpnStatusJSON
	if err := json.Unmarshal([]byte(h.stdout), &st); err != nil || !st.Running || !st.State.Connected ||
		st.State.SentDatagrams < 1 || st.State.ReceivedDatagrams < 1 || st.State.SentBytes < 15 || st.State.LastSentAt == "" {
		t.Fatalf("%v %+v", err, st.State)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("run ended with %d: %s", code, errb.String())
	}
	if code := h.run("vpn", "https", "status"); code != 0 || !strings.Contains(h.stdout, "not running (stopped") {
		t.Fatalf("status after stop:\n%s", h.stdout)
	}

	// Second worker: a proxy with a password that refuses. The password must
	// not reach the messages, the state or the status.
	px, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	go func() {
		for {
			c, err := px.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				fmt.Fprint(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
				c.Close()
			}()
		}
	}()
	h.proxy, _ = url.Parse("http://bob:hunter2-proxy-pw@" + px.Addr().String())
	ctx2, cancel2 := context.WithCancel(context.Background())
	var out2, errb2 bytes.Buffer
	go func() {
		done <- Run(ctx2, []string{"--debug", "vpn", "https", "run", "--listen", listen}, h.env(&out2, &errb2))
	}()
	statePath := filepath.Join(h.dir, vpnhttps.FileState)
	c, _ := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, _ = c.Write([]byte("knock"))
		if s, _ := vpnhttps.ReadState(statePath); s != nil && s.DialFailures > 0 && s.StoppedAt == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the proxy refusal never reached the state")
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.run("vpn", "https", "status")
	if !strings.Contains(h.stdout, "HTTP 407") {
		t.Fatalf("status does not show the proxy refusal:\n%s", h.stdout)
	}
	h.run("vpn", "https", "status", "--json")
	cancel2()
	<-done

	h.mu.Lock()
	printed := h.all.String()
	h.mu.Unlock()
	stateRaw, _ := os.ReadFile(statePath)
	paramsRaw, _ := os.ReadFile(filepath.Join(h.dir, vpnhttps.FileParams))
	for name, text := range map[string]string{"output": printed, "state file": string(stateRaw), "settings file": string(paramsRaw)} {
		for _, secret := range []string{"hunter2", "bob:", "authorization.bearer", "eyJ", "Proxy-Authorization", "Basic "} {
			if strings.Contains(text, secret) {
				t.Fatalf("the %s contains %q:\n%s", name, secret, text)
			}
		}
	}
	if !strings.Contains(printed, "connected to the relay") || !strings.Contains(printed, "HTTP 407") {
		t.Fatalf("worker messages missing:\n%s", printed)
	}
	if p := h.srv.Problems(); len(p) > 0 {
		t.Fatalf("protocol problems: %v", p)
	}
}

// TestVPNPortBusy: a taken port (for example the wstunnel started by the
// website's helper) gives one clear sentence, from run and from start.
func TestVPNPortBusy(t *testing.T) {
	h := newVPNHarness(t)
	h.configure()
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	listen := busy.LocalAddr().String()
	for _, sub := range []string{"run", "start"} {
		code := h.run("vpn", "https", sub, "--listen", listen)
		if code != ExitError || !strings.Contains(h.stderr, "UDP "+listen+" is already in use") || !strings.Contains(h.stderr, "wstunnel") {
			t.Fatalf("%s: exit %d: %s", sub, code, h.stderr)
		}
		if strings.Count(strings.TrimSpace(h.stderr), "\n") > 1 {
			t.Fatalf("%s: more than the reminder and one sentence:\n%s", sub, h.stderr)
		}
	}
	if len(h.spawned) != 0 {
		t.Fatal("a worker was started on a busy port")
	}
	for _, bad := range []string{"0.0.0.0:51820", "192.0.2.7:51820", "51820", "localhost:51820"} {
		if code := h.run("vpn", "https", "run", "--listen", bad); code != ExitUsage || !strings.Contains(h.stderr, "loopback") {
			t.Fatalf("--listen %s: exit %d: %s", bad, code, h.stderr)
		}
	}
}

func TestVPNStartStopService(t *testing.T) {
	h := newVPNHarness(t)
	port := freeUDPPort(t)
	h.configure("--local-port", fmt.Sprint(port))

	// Without a service: a detached worker for this session.
	if code := h.run("vpn", "https", "start"); code != 0 {
		t.Fatalf("start: %d: %s", code, h.stderr)
	}
	for _, want := range []string{"Started the worker (process", "for this session", fmt.Sprintf("`Endpoint = 127.0.0.1:%d`", port), "`MTU = 1280`"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("start output lacks %q:\n%s", want, h.stdout)
		}
	}
	spec := h.spawned[0]
	if spec.Exe != "/opt/denvstack/bin/denvstack" || strings.Join(spec.Args, " ") != "vpn https run --config-dir "+h.dir ||
		spec.LogPath != filepath.Join(h.dir, vpnhttps.FileLog) {
		t.Fatalf("spec %+v", spec)
	}
	udpEcho(t, port, []byte("detached"))
	if code := h.run("vpn", "https", "start"); code != 0 || !strings.Contains(h.stdout, "already running") || len(h.spawned) != 1 {
		t.Fatalf("second start: %d\n%s", code, h.stdout)
	}
	if code := h.run("vpn", "https", "stop"); code != 0 || !strings.Contains(h.stdout, "Stopped the worker.") {
		t.Fatalf("stop: %d\n%s%s", code, h.stdout, h.stderr)
	}
	if code := h.run("vpn", "https", "stop"); code != 0 || !strings.Contains(h.stdout, "was not running") {
		t.Fatalf("second stop: %d\n%s", code, h.stdout)
	}
	if _, err := os.Stat(filepath.Join(h.dir, vpnhttps.FileStop)); err == nil {
		t.Fatal("the stop file was left behind")
	}

	// With --install: the service is installed and runs the worker.
	if code := h.run("vpn", "https", "start", "--install"); code != 0 || !strings.Contains(h.stdout, "as test service; it starts at every logon") {
		t.Fatalf("start --install: %d\n%s%s", code, h.stdout, h.stderr)
	}
	if strings.Join(h.svc.calls, ",") != "install" {
		t.Fatalf("service calls %v", h.svc.calls)
	}
	udpEcho(t, port, []byte("installed"))
	if code := h.run("vpn", "https", "status"); code != 0 || !strings.Contains(h.stdout, "Service:           installed (test service)") {
		t.Fatalf("status:\n%s", h.stdout)
	}
	if code := h.run("vpn", "https", "start", "--listen", "127.0.0.1:51999"); code != ExitUsage {
		t.Fatalf("--listen against an installed service: %d", code)
	}
	if code := h.run("vpn", "https", "stop"); code != 0 || !strings.Contains(h.stdout, "stays installed") {
		t.Fatalf("stop: %d\n%s", code, h.stdout)
	}
	if code := h.run("vpn", "https", "start"); code != 0 || !strings.Contains(h.stdout, "as test service") {
		t.Fatalf("start of the installed service: %d\n%s%s", code, h.stdout, h.stderr)
	}
	if code := h.run("vpn", "https", "stop", "--uninstall"); code != 0 || !strings.Contains(h.stdout, "Removed the test service.") {
		t.Fatalf("stop --uninstall: %d\n%s%s", code, h.stdout, h.stderr)
	}
	if got := strings.Join(h.svc.calls, ","); got != "install,stop,start,stop,uninstall" {
		t.Fatalf("service calls %s", got)
	}
	if code := h.run("vpn", "https", "stop", "--uninstall"); code != 0 || !strings.Contains(h.stdout, "No background service was installed.") {
		t.Fatalf("second uninstall: %d\n%s", code, h.stdout)
	}

	// The website's wstunnel helper holds the name: never replaced or removed.
	h.svc.foreign = true
	n := len(h.spawned)
	if code := h.run("vpn", "https", "start", "--install"); code != ExitError || !strings.Contains(h.stderr, "wstunnel") || len(h.spawned) != n {
		t.Fatalf("install over the website helper: %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "https", "stop", "--uninstall"); code != ExitError || !strings.Contains(h.stderr, "wstunnel") {
		t.Fatalf("uninstall of the website helper: %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "https", "status"); code != 0 || !strings.Contains(h.stdout, "website start helper") {
		t.Fatalf("status:\n%s", h.stdout)
	}
}
