package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/protector"
	"github.com/denvstack/denvstack/internal/testutil/fakeauth"
)

const testPass = "a test passphrase only"

type harness struct {
	t      *testing.T
	srv    *fakeauth.Server
	dir    string
	pass   string
	sleeps []time.Duration
	opened []string
	all    bytes.Buffer // every byte written to stdout and stderr, all runs
	stdout string
	stderr string

	// The unified device: a throw-away home directory (for ~/.ssh), the
	// operating system the per-system steps are chosen for, and doubles for
	// every external program, the interface list and the reachability probe.
	home     string
	goos     string
	env      map[string]string
	cmds     []Command
	missing  map[string]bool                 // programs LookPath does not find
	execHook func(c Command) ([]byte, error) // nil: every program succeeds
	ifaces   []IfaceAddr
	probeErr error
	probed   []string

	// Local secrets: the clock (nil: the real one), the environment the
	// command of `secrets run` starts from, and its standard input.
	now     func() time.Time
	environ []string
	stdin   string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	srv := fakeauth.New()
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, dir: t.TempDir(), pass: testPass, home: t.TempDir(),
		env: map[string]string{"SSH_AUTH_SOCK": "/nonexistent/agent.sock"}, missing: map[string]bool{}}
}

func (h *harness) run(args ...string) int {
	h.t.Helper()
	var out, errb bytes.Buffer
	env := &Env{
		Stdin:   strings.NewReader(h.stdin),
		Now:     h.now,
		Environ: func() []string { return h.environ },
		Stdout:  &out,
		Stderr:  &errb,
		Getenv: func(k string) string {
			if k == config.EnvConfigDir {
				return h.dir
			}
			return h.env[k]
		},
		HomeDir: func() (string, error) { return h.home, nil },
		GOOS:    h.goos,
		Exec: func(_ context.Context, c Command) ([]byte, error) {
			h.cmds = append(h.cmds, c)
			if h.execHook != nil {
				return h.execHook(c)
			}
			return nil, nil
		},
		LookPath: func(name string) (string, error) {
			if h.missing[name] {
				return "", os.ErrNotExist
			}
			return "/usr/bin/" + name, nil
		},
		InterfaceAddrs: func() ([]IfaceAddr, error) { return h.ifaces, nil },
		Probe: func(_ context.Context, addr string) error {
			h.probed = append(h.probed, addr)
			return h.probeErr
		},
		Executable:        func() (string, error) { return "/opt/denvstack/denvstack", nil },
		HTTPClient:        h.srv.Client(),
		OpenBrowser:       func(u string) error { h.opened = append(h.opened, u); return nil },
		Sleep:             func(_ context.Context, d time.Duration) error { h.sleeps = append(h.sleeps, d); return nil },
		Passphrase:        func(string, bool) (string, error) { return h.pass, nil },
		ScryptWorkFactor:  10,
		KeychainAvailable: func() bool { return false },
		Hostname:          func() (string, error) { return "test-laptop.local", nil },
	}
	code := Run(context.Background(), args, env)
	h.stdout, h.stderr = out.String(), errb.String()
	h.all.Write(out.Bytes())
	h.all.Write(errb.Bytes())
	return code
}

func (h *harness) login(extra ...string) int {
	return h.run(append([]string{"--face", h.srv.URL, "login"}, extra...)...)
}

func (h *harness) cfg() *config.Config {
	c, err := config.Load(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func (h *harness) mustLogin() {
	h.t.Helper()
	if code := h.login(); code != 0 {
		h.t.Fatalf("login exit %d: %s", code, h.stderr)
	}
}

func TestLoginPendingSlowDownApproved(t *testing.T) {
	h := newHarness(t)
	h.srv.PollScript = []string{fakeauth.Pending, fakeauth.SlowDown, fakeauth.Pending, fakeauth.Approve}
	if code := h.login(); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}
	if len(h.sleeps) != len(want) {
		t.Fatalf("sleeps %v, want %v", h.sleeps, want)
	}
	for i := range want {
		if h.sleeps[i] != want[i] {
			t.Fatalf("sleeps %v, want %v (slow_down must raise the interval)", h.sleeps, want)
		}
	}
	c := h.cfg()
	if c.Face != h.srv.URL || c.DeviceID != 7 || c.OrganizationID != 100 || c.SessionExpiresAt == "" {
		t.Fatalf("config not updated: %+v", c)
	}
	if c.KeyProtector != protector.DeclaredPassphraseFile || c.Protector != protector.KindFile {
		t.Fatalf("protector %q/%q", c.Protector, c.KeyProtector)
	}
	if c.DeviceName != "test-laptop" {
		t.Fatalf("device name %q", c.DeviceName)
	}
	body := h.srv.LastCode
	if body["client_id"] != "denvstack-cli" || body["device_recipient"] != c.Recipient ||
		body["key_protector"] != "passphrase_file" || body["client_version"] != Version || body["os"] == "" {
		t.Fatalf("code request body %v", body)
	}
	if len(h.opened) != 1 || !strings.HasSuffix(h.opened[0], "?user_code=WDJB-MJHT") {
		t.Fatalf("browser opened %v", h.opened)
	}
	if !strings.Contains(h.stdout, "WDJB-MJHT") || !strings.Contains(h.stdout, c.RecipientFingerprint) {
		t.Fatalf("user code or fingerprint not shown:\n%s", h.stdout)
	}
	sp := filepath.Join(h.dir, config.FileSession)
	raw, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal("no session file")
	}
	for _, s := range h.srv.Secrets() {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("session file holds a token in plain text")
		}
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{config.FileSession, config.FileDeviceKey, config.FileConfig} {
			st, _ := os.Stat(filepath.Join(h.dir, f))
			if st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", f, st.Mode().Perm())
			}
		}
	}
}

func TestLoginDenied(t *testing.T) {
	h := newHarness(t)
	h.srv.PollScript = []string{fakeauth.Pending, fakeauth.Deny}
	if code := h.login(); code != ExitDenied {
		t.Fatalf("exit %d, want %d", code, ExitDenied)
	}
	if !strings.Contains(h.stderr, "denied") || strings.Count(strings.TrimSpace(h.stderr), "\n") != 0 {
		t.Fatalf("want one sentence, got %q", h.stderr)
	}
	if exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("session stored after denial")
	}
}

func TestLoginExpired(t *testing.T) {
	h := newHarness(t)
	h.srv.PollScript = []string{fakeauth.Pending, fakeauth.Expire}
	if code := h.login(); code != ExitSignIn {
		t.Fatalf("exit %d, want %d", code, ExitSignIn)
	}
	if !strings.Contains(h.stderr, "expired") {
		t.Fatalf("stderr %q", h.stderr)
	}
}

func TestLoginFaceRefusals(t *testing.T) {
	cases := map[string]int{
		"device_auth_disabled":       ExitUnavailable,
		"mfa_not_enabled_on_face":    ExitUnavailable,
		"device_auth_not_configured": ExitUnavailable,
		"rate_limited":               ExitRateLimited,
	}
	for code, want := range cases {
		h := newHarness(t)
		h.srv.CodeError = code
		if got := h.login(); got != want {
			t.Errorf("%s: exit %d, want %d (%s)", code, got, want, h.stderr)
		}
	}
}

func TestLoginRefusesPlainHTTP(t *testing.T) {
	h := newHarness(t)
	if code := h.run("login", "--face", "http://dev.denvstack.example"); code != ExitUsage {
		t.Fatalf("exit %d", code)
	}
	if code := h.run("login"); code != ExitUsage {
		t.Fatalf("login without face: exit %d", code)
	}
	if len(h.srv.Paths) != 0 {
		t.Fatal("a request was sent")
	}
}

func TestWhoamiRotatesRefresh(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	for i := 0; i < 3; i++ {
		if code := h.run("whoami"); code != 0 {
			t.Fatalf("whoami %d exit %d: %s", i, code, h.stderr)
		}
	}
	if !strings.Contains(h.stdout, "User id:         42") || !strings.Contains(h.stdout, h.cfg().RecipientFingerprint) {
		t.Fatalf("whoami output:\n%s", h.stdout)
	}
	if st := h.srv.Device(7).State; st != "active" {
		t.Fatalf("device state %s after rotation (a replay suspends it)", st)
	}
	n := 0
	for _, p := range h.srv.Paths {
		if p == "POST /api/auth/device/token" {
			n++
		}
	}
	if n != 4 { // 1 poll + 3 refreshes
		t.Fatalf("%d token calls", n)
	}
}

func TestReplayedRefreshIsRefused(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	sp := filepath.Join(h.dir, config.FileSession)
	old, _ := os.ReadFile(sp)
	for i := 0; i < 2; i++ { // two rotations: the old credential is outside the grace rule
		if code := h.run("whoami"); code != 0 {
			t.Fatal(h.stderr)
		}
	}
	_ = os.WriteFile(sp, old, 0o600) // an attacker or a backup restores a spent credential
	if code := h.run("whoami"); code != ExitDevice {
		t.Fatalf("exit %d, want %d: %s", code, ExitDevice, h.stderr)
	}
	if want := refusals["refresh_replayed"].msg; strings.TrimSpace(h.stderr) != "denvstack: "+want {
		t.Fatalf("stderr %q", h.stderr)
	}
	if h.srv.Device(7).State != "suspended" {
		t.Fatal("fake did not suspend on replay")
	}
	if exists(sp) {
		t.Fatal("spent session not wiped")
	}
	if !exists(filepath.Join(h.dir, config.FileDeviceKey)) {
		t.Fatal("a replay must not delete the key (the device is suspended, not revoked)")
	}
	n := len(refreshTokens(h))
	if code := h.run("whoami"); code != ExitSignIn || !strings.Contains(h.stderr, "not signed in") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(refreshTokens(h)) != n {
		t.Fatal("refresh_replayed was retried")
	}
}

// A credential restored straight after one rotation is the server's one grace
// re-use (docs/PROTOCOL.md, "Refresh grace"): accepted, and the device stays active.
func TestRestoredCredentialInsideGraceIsAccepted(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	sp := filepath.Join(h.dir, config.FileSession)
	old, _ := os.ReadFile(sp)
	if code := h.run("whoami"); code != 0 {
		t.Fatal(h.stderr)
	}
	_ = os.WriteFile(sp, old, 0o600)
	if code := h.run("whoami"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if h.srv.Device(7).State != "active" {
		t.Fatal("grace re-use suspended the device")
	}
}

func TestRevokedDeviceWipesKey(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	first := h.cfg().Recipient
	h.srv.SetState(7, "revoked")
	if code := h.run("whoami"); code != ExitDevice {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stderr, "revoked") {
		t.Fatalf("stderr %q", h.stderr)
	}
	if exists(filepath.Join(h.dir, config.FileDeviceKey)) || exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("revoked key or session kept")
	}
	if h.cfg().HasDevice() {
		t.Fatal("config still names the revoked key")
	}
	h.mustLogin()
	if h.cfg().Recipient == first {
		t.Fatal("a revoked key was reused")
	}
}

func TestSuspendedKeepsKey(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.SetState(7, "suspended")
	if code := h.run("whoami"); code != ExitDevice {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !exists(filepath.Join(h.dir, config.FileDeviceKey)) {
		t.Fatal("suspended device lost its key")
	}
	if exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("session kept")
	}
}

func TestRefreshRefusalCodes(t *testing.T) {
	cases := map[string]struct {
		exit    int
		keyKept bool
	}{
		"device_expired":                {ExitDevice, false},
		"device_not_found":              {ExitDevice, true},
		"account_inactive":              {ExitDevice, true},
		"developer_profile_mfa_missing": {ExitDenied, true},
		"developer_profile_role":        {ExitDenied, true},
		"mfa_not_enabled_on_face":       {ExitUnavailable, true},
		"device_auth_disabled":          {ExitUnavailable, true},
	}
	for code, want := range cases {
		h := newHarness(t)
		h.mustLogin()
		h.srv.RefreshError = code
		if got := h.run("whoami"); got != want.exit {
			t.Errorf("%s: exit %d, want %d", code, got, want.exit)
		}
		if exists(filepath.Join(h.dir, config.FileDeviceKey)) != want.keyKept {
			t.Errorf("%s: key kept = %v, want %v", code, !want.keyKept, want.keyKept)
		}
		if lines := strings.Count(strings.TrimSpace(h.stderr), "\n"); lines != 0 {
			t.Errorf("%s: more than one line: %q", code, h.stderr)
		}
	}
}

func TestSessionExpired(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.Now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	if code := h.run("whoami"); code != ExitSignIn || !strings.Contains(h.stderr, "12-hour") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestWrongPassphrase(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.pass = "not the passphrase"
	if code := h.run("whoami"); code != ExitKey {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("a wrong passphrase must not wipe the session")
	}
}

func TestLogout(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	if code := h.run("logout"); code != 0 {
		t.Fatal(h.stderr)
	}
	if h.srv.Device(7).State != "signed_out" {
		t.Fatal("face not told")
	}
	if exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("session kept")
	}
	if !exists(filepath.Join(h.dir, config.FileDeviceKey)) || !h.cfg().HasDevice() {
		t.Fatal("logout without --forget-device removed the key")
	}
	key := h.cfg().Recipient
	h.mustLogin()
	if h.cfg().Recipient != key {
		t.Fatal("key not reused after logout")
	}
	if code := h.run("logout", "--forget-device"); code != 0 {
		t.Fatal(h.stderr)
	}
	if exists(filepath.Join(h.dir, config.FileDeviceKey)) || h.cfg().HasDevice() {
		t.Fatal("--forget-device kept the key")
	}
	if h.cfg().Face != h.srv.URL {
		t.Fatal("face forgotten")
	}
}

func TestDeviceAndVersion(t *testing.T) {
	h := newHarness(t)
	if code := h.run("device"); code != 0 || !strings.Contains(h.stdout, "no device key") {
		t.Fatalf("exit %d: %s", code, h.stdout)
	}
	h.mustLogin()
	if code := h.run("device"); code != 0 {
		t.Fatal(h.stderr)
	}
	for _, want := range []string{"test-laptop", h.cfg().RecipientFingerprint, "passphrase_file", "Session ends:"} {
		if !strings.Contains(h.stdout, want) {
			t.Errorf("device output lacks %q:\n%s", want, h.stdout)
		}
	}
	if code := h.run("version"); code != 0 || !strings.HasPrefix(h.stdout, "denvstack "+Version) {
		t.Fatalf("version: %q", h.stdout)
	}
	if code := h.run("bogus"); code != ExitUsage {
		t.Fatal("unknown command accepted")
	}
}

// TestNoSecretInOutput runs the whole P1 flow with --debug and checks that no
// device code, access token, refresh credential, key or passphrase is ever
// printed, and that the config file holds none either.
func TestNoSecretInOutput(t *testing.T) {
	h := newHarness(t)
	h.srv.PollScript = []string{fakeauth.Pending, fakeauth.SlowDown, fakeauth.Approve}
	steps := [][]string{
		{"--debug", "--face", h.srv.URL, "login"},
		{"whoami", "--debug"},
		{"--debug", "device"},
		{"--debug", "whoami"},
		{"--debug", "logout"},
	}
	for _, s := range steps {
		if code := h.run(s...); code != 0 {
			t.Fatalf("%v exit %d: %s", s, code, h.stderr)
		}
	}
	// One more round that ends in a refusal, also with --debug.
	h.mustLogin()
	h.srv.SetState(7, "revoked")
	h.run("--debug", "whoami")

	out := h.all.String()
	if !strings.Contains(out, "debug: POST /api/auth/device/token -> 400") ||
		!strings.Contains(out, "debug: GET /api/auth/device/session -> 200") {
		t.Fatalf("debug lines missing:\n%s", out)
	}
	secrets := h.srv.Secrets()
	if len(secrets) < 8 {
		t.Fatalf("only %d secrets issued", len(secrets))
	}
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Fatalf("output contains an issued secret (prefix %.4s)", s)
		}
	}
	for _, s := range []string{"AGE-SECRET-KEY", testPass, "acc_", "dsr_", "Bearer"} {
		if strings.Contains(out, s) {
			t.Fatalf("output contains %q", s)
		}
	}
	// Only the user code may appear, as designed.
	if !strings.Contains(out, "WDJB-MJHT") {
		t.Fatal("user code not shown")
	}
	cfgRaw, _ := os.ReadFile(filepath.Join(h.dir, config.FileConfig))
	for _, s := range secrets {
		if strings.Contains(string(cfgRaw), s) {
			t.Fatal("config file contains a secret")
		}
	}
	if strings.Contains(string(cfgRaw), "AGE-SECRET-KEY") {
		t.Fatal("config file contains the key")
	}
}

func TestCleanDeviceName(t *testing.T) {
	if got := cleanDeviceName("  my\tlaptop\n\x01 x "); got != "my laptop x" {
		t.Fatalf("%q", got)
	}
	if got := cleanDeviceName(strings.Repeat("é", 150)); len([]rune(got)) != 100 {
		t.Fatalf("len %d", len([]rune(got)))
	}
}
