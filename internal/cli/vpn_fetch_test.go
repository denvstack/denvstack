package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/vpnhttps"
)

// faceFallback is what a face answers on GET /api/cluster/vpn/device/fallback.
func faceFallback() map[string]any {
	return map[string]any{
		"kind": "tcp_wss", "protocol": "tcp", "transport": "wss",
		"host": "connect.example.com", "port": 443, "path_prefix": "p4f",
		"target": "192.0.2.20:51821", "local_address": "127.0.0.1", "local_port": 51820, "mtu": 1280,
	}
}

func loadVPN(t *testing.T, dir string) *vpnhttps.Params {
	t.Helper()
	p, err := vpnhttps.LoadParams(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func count(paths []string, want string) int {
	n := 0
	for _, p := range paths {
		if p == want {
			n++
		}
	}
	return n
}

const fallbackPath = "GET /api/cluster/vpn/device/fallback"

// TestVPNConfigureFromFace: with no arguments `configure` reads the settings
// from the signed-in face with the device access token and caches them.
func TestVPNConfigureFromFace(t *testing.T) {
	h := newHarness(t)
	h.srv.Fallback = faceFallback()
	h.mustLogin()
	if code := h.run("vpn", "https", "configure"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	p := loadVPN(t, h.dir)
	if p.Host != "connect.example.com" || p.Port != 443 || p.PathPrefix != "p4f" ||
		p.Target != "192.0.2.20:51821" || p.LocalPort != 51820 || p.MTU != 1280 {
		t.Fatalf("stored %+v", p)
	}
	if p.Source != h.srv.URL || p.SavedAt == "" {
		t.Fatalf("source %q saved_at %q", p.Source, p.SavedAt)
	}
	for _, want := range []string{"Read the VPN-over-HTTPS settings from " + h.srv.URL,
		"wss://connect.example.com:443/p4f", "Read from:         " + h.srv.URL, "Endpoint = 127.0.0.1:51820"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, h.stdout)
		}
	}
	// One refresh (the access token is never stored), then the read.
	if n := count(h.srv.Paths, fallbackPath); n != 1 {
		t.Fatalf("%d reads, want 1: %v", n, h.srv.Paths)
	}
	// The stored file holds settings only: no token, no key.
	raw, _ := os.ReadFile(filepath.Join(h.dir, vpnhttps.FileParams))
	for _, secret := range h.srv.Secrets() {
		if strings.Contains(string(raw), secret) || strings.Contains(h.all.String(), secret) {
			t.Fatal("a secret reached the settings file or the output")
		}
	}
	// --show reads the file, not the face.
	if code := h.run("vpn", "https", "configure", "--show"); code != 0 || count(h.srv.Paths, fallbackPath) != 1 {
		t.Fatalf("--show: exit %d, paths %v", code, h.srv.Paths)
	}
}

// TestVPNConfigureFromFaceWithOverrides: --from-face plus flags, and the proxy
// stored earlier is kept.
func TestVPNConfigureFromFaceWithOverrides(t *testing.T) {
	h := newHarness(t)
	h.srv.Fallback = faceFallback()
	h.mustLogin()
	if code := h.run("vpn", "https", "configure", "--host", "old.example.com", "--path-prefix", "x",
		"--target", "192.0.2.1:1", "--proxy", "http://proxy.example.com:3128"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if p := loadVPN(t, h.dir); p.Source != "" {
		t.Fatalf("typed settings carry a source: %q", p.Source)
	}
	if code := h.run("vpn", "https", "configure", "--from-face", "--local-port", "51900"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	p := loadVPN(t, h.dir)
	if p.Host != "connect.example.com" || p.LocalPort != 51900 || p.Proxy != "http://proxy.example.com:3128" || p.Source != h.srv.URL {
		t.Fatalf("stored %+v", p)
	}
	// Typing over a fetched value drops the source.
	if code := h.run("vpn", "https", "configure", "--mtu", "1300"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if p := loadVPN(t, h.dir); p.Source != "" || p.MTU != 1300 || p.Host != "connect.example.com" {
		t.Fatalf("stored %+v", p)
	}
	if code := h.run("vpn", "https", "configure", "--from-face", "--from-file", "-"); code != ExitUsage {
		t.Fatalf("both sources: exit %d", code)
	}
}

// TestVPNConfigureFromFaceRefusals: every way the read can fail is one
// sentence, the right exit code, and nothing stored.
func TestVPNConfigureFromFaceRefusals(t *testing.T) {
	t.Run("not signed in", func(t *testing.T) {
		h := newHarness(t)
		if code := h.run("vpn", "https", "configure"); code != ExitUsage || !strings.Contains(h.stderr, "denvstack login --face") {
			t.Fatalf("no face: exit %d: %s", code, h.stderr)
		}
		if code := h.run("--face", h.srv.URL, "vpn", "https", "configure"); code != ExitSignIn || !strings.Contains(h.stderr, "denvstack login") {
			t.Fatalf("no session: exit %d: %s", code, h.stderr)
		}
		if count(h.srv.Paths, fallbackPath) != 0 {
			t.Fatal("the face was asked without a session")
		}
	})
	t.Run("not offered", func(t *testing.T) {
		h := newHarness(t)
		h.mustLogin()
		if code := h.run("vpn", "https", "configure"); code != ExitUnavailable || !strings.Contains(h.stderr, "does not offer VPN over HTTPS") {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if exists(filepath.Join(h.dir, vpnhttps.FileParams)) {
			t.Fatal("settings stored")
		}
	})
	t.Run("older face", func(t *testing.T) {
		h := newHarness(t)
		h.srv.NoFallbackRoute = true
		h.mustLogin()
		if code := h.run("vpn", "https", "configure"); code != ExitUnavailable || !strings.Contains(h.stderr, "--from-file") {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		// The session survives: the route is missing, the device is fine.
		if !exists(filepath.Join(h.dir, config.FileSession)) {
			t.Fatal("session wiped by a 404")
		}
	})
	for code, want := range map[string]struct {
		status, exit int
		text         string
	}{
		"vpn_disabled":         {503, ExitUnavailable, "not switched on"},
		"device_read_disabled": {503, ExitUnavailable, "--from-file"},
		"auth_unavailable":     {503, ExitUnavailable, "try again"},
		"device_auth_disabled": {503, ExitUnavailable, "not switched on"},
		"rate_limited":         {429, ExitRateLimited, "wait a minute"},
		"invalid_token":        {401, ExitSignIn, "denvstack login"},
	} {
		t.Run(code, func(t *testing.T) {
			h := newHarness(t)
			h.srv.Fallback = faceFallback()
			h.mustLogin()
			h.srv.FallbackError, h.srv.FallbackStatus = code, want.status
			if got := h.run("vpn", "https", "configure"); got != want.exit || !strings.Contains(h.stderr, want.text) {
				t.Fatalf("exit %d, want %d: %s", got, want.exit, h.stderr)
			}
			if strings.Count(strings.TrimSpace(h.stderr), "\n") != 0 {
				t.Fatalf("want one sentence, got %q", h.stderr)
			}
			if exists(filepath.Join(h.dir, vpnhttps.FileParams)) {
				t.Fatal("settings stored after a refusal")
			}
			if !exists(filepath.Join(h.dir, config.FileSession)) {
				t.Fatal("session wiped by a refusal that does not end it")
			}
		})
	}
	t.Run("unusable settings", func(t *testing.T) {
		h := newHarness(t)
		fb := faceFallback()
		fb["local_address"] = "0.0.0.0"
		h.srv.Fallback = fb
		h.mustLogin()
		if code := h.run("vpn", "https", "configure"); code != ExitError || !strings.Contains(h.stderr, "127.0.0.1") {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
	})
}

// TestVPNConfigureFromFaceDeviceState: the face answers the device's state
// as the sign-in service does, and the local wipe rules apply.
func TestVPNConfigureFromFaceDeviceState(t *testing.T) {
	t.Run("revoked wipes the key", func(t *testing.T) {
		h := newHarness(t)
		h.srv.Fallback = faceFallback()
		h.mustLogin()
		h.srv.FallbackError, h.srv.FallbackStatus = "device_revoked", 401
		if code := h.run("vpn", "https", "configure"); code != ExitDevice {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if exists(filepath.Join(h.dir, config.FileSession)) || h.cfg().HasDevice() {
			t.Fatal("a revoked device kept its session or key")
		}
	})
	t.Run("suspended keeps the key", func(t *testing.T) {
		h := newHarness(t)
		h.srv.Fallback = faceFallback()
		h.mustLogin()
		h.srv.FallbackError, h.srv.FallbackStatus = "device_suspended", 401
		if code := h.run("vpn", "https", "configure"); code != ExitDevice {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if exists(filepath.Join(h.dir, config.FileSession)) || !h.cfg().HasDevice() {
			t.Fatal("suspended: the session must go and the key stay")
		}
	})
}

// TestVPNFetchSendsTheAccessToken: the read carries the device access token
// the refresh just returned, as a bearer, and nothing else.
func TestVPNFetchSendsTheAccessToken(t *testing.T) {
	h := newHarness(t)
	h.srv.Fallback = faceFallback()
	h.mustLogin()
	if code := h.run("vpn", "https", "configure", "--from-face"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	// The fake accepted the bearer, so it was an access token it issued.
	if n := count(h.srv.Paths, "POST /api/auth/device/token"); n < 2 {
		t.Fatalf("no refresh before the read: %v", h.srv.Paths)
	}
}

// TestVPNStartFetchesWhenSignedIn: `start` on a computer with a session and no
// stored settings reads them from the face first; the logon task (`spawn`)
// and `run` never ask the face.
func TestVPNStartFetchesWhenSignedIn(t *testing.T) {
	ah := newHarness(t)
	vh := newVPNHarness(t)
	vh.dir = ah.dir
	port := freeUDPPort(t)
	ah.srv.Fallback = map[string]any{"transport": "wss", "host": "connect.example.com", "port": vh.srv.Port(),
		"path_prefix": "p4f", "target": vpnTarget.String(), "local_address": "127.0.0.1", "local_port": port, "mtu": 1280}
	ah.mustLogin()
	vh.tweak = func(e *Env) {
		e.HTTPClient = ah.srv.Client()
		e.Passphrase = func(string, bool) (string, error) { return ah.pass, nil }
		e.ScryptWorkFactor = 10
		e.KeychainAvailable = func() bool { return false }
	}
	for _, sub := range []string{"spawn", "run"} {
		if code := vh.run("vpn", "https", sub); code != ExitUsage || !strings.Contains(vh.stderr, "not configured") {
			t.Fatalf("%s without settings: exit %d: %s", sub, code, vh.stderr)
		}
	}
	if n := count(ah.srv.Paths, fallbackPath); n != 0 {
		t.Fatalf("spawn or run asked the face (%d reads)", n)
	}
	if code := vh.run("vpn", "https", "start"); code != 0 {
		t.Fatalf("start: exit %d: %s", code, vh.stderr)
	}
	for _, want := range []string{"Read the VPN-over-HTTPS settings from " + ah.srv.URL, "Saved them in",
		"Started the worker", fmt.Sprintf("127.0.0.1:%d", port)} {
		if !strings.Contains(vh.stdout, want) {
			t.Fatalf("start output lacks %q:\n%s", want, vh.stdout)
		}
	}
	if p := loadVPN(t, vh.dir); p.Source != ah.srv.URL || p.LocalPort != port {
		t.Fatalf("stored %+v", p)
	}
	udpEcho(t, port, []byte("through the relay"))
	// Configured now: a second start reads the file, not the face.
	if code := vh.run("vpn", "https", "start"); code != 0 || count(ah.srv.Paths, fallbackPath) != 1 {
		t.Fatalf("second start: exit %d, reads %d", code, count(ah.srv.Paths, fallbackPath))
	}
	if code := vh.run("vpn", "https", "stop"); code != 0 {
		t.Fatalf("stop: exit %d: %s", code, vh.stderr)
	}
}

// TestVPNStartRefusedFetchStartsNothing: a signed-in device whose face refuses
// the read gets that refusal, not a half-started worker.
func TestVPNStartRefusedFetchStartsNothing(t *testing.T) {
	ah := newHarness(t)
	vh := newVPNHarness(t)
	vh.dir = ah.dir
	ah.mustLogin()
	vh.tweak = func(e *Env) {
		e.HTTPClient = ah.srv.Client()
		e.Passphrase = func(string, bool) (string, error) { return ah.pass, nil }
		e.ScryptWorkFactor = 10
		e.KeychainAvailable = func() bool { return false }
	}
	if code := vh.run("vpn", "https", "start"); code != ExitUnavailable || !strings.Contains(vh.stderr, "does not offer VPN over HTTPS") {
		t.Fatalf("exit %d: %s", code, vh.stderr)
	}
	if len(vh.spawned) != 0 {
		t.Fatal("a worker was started")
	}
}
