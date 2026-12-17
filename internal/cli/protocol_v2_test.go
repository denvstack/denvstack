package cli

// Tests for the protocol additions followed since client 0.2.0: proof of
// possession, refresh grace, device-state error codes, session types and the
// client policy. All against the httptest fake; no real network.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/devicekey"
	"github.com/denvstack/denvstack/internal/testutil/fakeauth"
)

// refreshTokens and events read the fake under its lock: after a dropped
// answer there is no other ordering between the handler and the test.
func refreshTokens(h *harness) (out []string) {
	h.srv.Set(func(s *fakeauth.Server) { out = append(out, s.RefreshTokens...) })
	return out
}

func events(h *harness) (out string) {
	h.srv.Set(func(s *fakeauth.Server) { out = strings.Join(s.Events, ",") })
	return out
}

func countPath(h *harness, p string) int {
	n := 0
	for _, q := range h.srv.Paths {
		if q == p {
			n++
		}
	}
	return n
}

func oneLine(t *testing.T, s string) {
	t.Helper()
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "\n") || strings.ContainsAny(s, "{}") {
		t.Fatalf("want one plain sentence, got %q", s)
	}
}

// --- 1. proof of possession ---

func TestLoginSendsProofOnEveryPoll(t *testing.T) {
	h := newHarness(t)
	h.srv.PollScript = []string{fakeauth.Pending, fakeauth.SlowDown, fakeauth.Pending, fakeauth.Approve}
	h.mustLogin()
	if len(h.srv.PollProofs) != 4 {
		t.Fatalf("%d polls", len(h.srv.PollProofs))
	}
	for i, p := range h.srv.PollProofs {
		if !devicekey.ValidProof(p) || p != h.srv.PollProofs[0] {
			t.Fatalf("poll %d sent no or a different proof", i)
		}
	}
	issued := false
	for _, s := range h.srv.Secrets() {
		if s == h.srv.PollProofs[0] {
			issued = true
		}
	}
	if !issued {
		t.Fatal("the proof sent is not the one the fake sealed")
	}
	if strings.Contains(h.all.String(), devicekey.ProofPrefix) {
		t.Fatal("the proof was printed")
	}
	for _, f := range []string{config.FileConfig, config.FileSession} {
		raw, _ := os.ReadFile(filepath.Join(h.dir, f))
		if bytes.Contains(raw, []byte(h.srv.PollProofs[0])) || bytes.Contains(raw, []byte(devicekey.ProofPrefix)) {
			t.Fatalf("the proof was stored in %s", f)
		}
	}
}

func TestLoginExistingKeyOpensChallenge(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	if code := h.run("logout"); code != 0 {
		t.Fatal(h.stderr)
	}
	h.mustLogin() // key loaded from the passphrase file, not freshly generated
	if p := h.srv.PollProofs[len(h.srv.PollProofs)-1]; !devicekey.ValidProof(p) {
		t.Fatal("no proof with an existing key")
	}
}

func TestLoginChallengeForAnotherKey(t *testing.T) {
	h := newHarness(t)
	h.srv.TamperChallenge = true
	if code := h.login(); code != ExitKey {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	oneLine(t, h.stderr)
	if !strings.Contains(h.stderr, "could not be decrypted") {
		t.Fatalf("stderr %q", h.stderr)
	}
	if n := countPath(h, "POST /api/auth/device/token"); n != 0 {
		t.Fatalf("polled %d times after a decrypt failure", n)
	}
	if strings.Contains(h.stdout, "WDJB-MJHT") {
		t.Fatal("the code was shown although the device cannot prove possession")
	}
}

func TestLoginChallengeWithWrongPlaintext(t *testing.T) {
	for _, pt := range []string{
		"hello",
		devicekey.ProofPrefix + strings.Repeat("A", 42),
		devicekey.ProofPrefix + strings.Repeat("A", 42) + "=",
		"denvstack-device-proof-v2:" + strings.Repeat("A", 43),
	} {
		h := newHarness(t)
		h.srv.ChallengePlaintext = pt
		if code := h.login(); code != ExitKey {
			t.Fatalf("%q: exit %d: %s", pt, code, h.stderr)
		}
		if countPath(h, "POST /api/auth/device/token") != 0 {
			t.Fatalf("%q: a malformed proof was sent", pt)
		}
		if strings.Contains(h.all.String(), pt) {
			t.Fatalf("%q: the plaintext was printed", pt)
		}
	}
}

func TestLoginPossessionFailed(t *testing.T) {
	h := newHarness(t)
	// Well formed, but not what the fake expects: the face answers
	// possession_failed and ends the code.
	h.srv.ChallengePlaintext = devicekey.ProofPrefix + strings.Repeat("A", 43)
	if code := h.login(); code != ExitKey {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if want := "denvstack: " + refusals["possession_failed"].msg; strings.TrimSpace(h.stderr) != want {
		t.Fatalf("stderr %q", h.stderr)
	}
	if n := countPath(h, "POST /api/auth/device/token"); n != 1 {
		t.Fatalf("%d polls; possession_failed must not be retried", n)
	}
	if exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("session stored")
	}
}

func TestLoginProofRequired(t *testing.T) {
	h := newHarness(t)
	h.srv.StripProof = true
	if code := h.login(); code != ExitError {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if want := "denvstack: " + refusals["device_proof_required"].msg; strings.TrimSpace(h.stderr) != want {
		t.Fatalf("stderr %q", h.stderr)
	}
	if n := countPath(h, "POST /api/auth/device/token"); n != 1 {
		t.Fatalf("%d polls; device_proof_required must not loop", n)
	}
}

// --- 2. refresh grace ---

func TestRefreshLostAnswerRetriedOnce(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) { s.DropRefreshAnswers = 1 })
	if code := h.run("whoami"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	rt := refreshTokens(h)
	if len(rt) != 2 || rt[0] != rt[1] {
		t.Fatalf("want one retry with the same credential, got %d requests", len(rt))
	}
	if ev := events(h); ev != "refreshed,grace_used" {
		t.Fatalf("events %s", ev)
	}
	if h.srv.Device(7).State != "active" {
		t.Fatal("device not active after a grace retry")
	}
	if code := h.run("whoami"); code != 0 { // the stored credential is the live one
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if h.srv.Device(7).State != "active" || strings.Contains(events(h), "replayed") {
		t.Fatal("the credential stored after the grace retry was a replay")
	}
}

func TestRefreshLostTwiceRemovesSession(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) { s.DropRefreshAnswers = 2 })
	if code := h.run("whoami"); code != ExitSignIn {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	oneLine(t, h.stderr)
	if n := len(refreshTokens(h)); n != 2 {
		t.Fatalf("%d refresh requests; want exactly one retry", n)
	}
	if exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("a possibly spent credential was kept")
	}
	if !exists(filepath.Join(h.dir, config.FileDeviceKey)) {
		t.Fatal("key deleted")
	}
	if h.srv.Device(7).State != "active" {
		t.Fatal("device suspended")
	}
	h.mustLogin() // a fresh approval works; nothing was replayed
}

func TestRefreshUnreachableKeepsSession(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.Close() // connection refused: the request never left this computer
	if code := h.run("whoami"); code != ExitError {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stderr, "could not reach") {
		t.Fatalf("stderr %q", h.stderr)
	}
	if !exists(filepath.Join(h.dir, config.FileSession)) {
		t.Fatal("an unsent refresh removed the session")
	}
}

func TestRefreshRefusalNotRetried(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) { s.RefreshError = "device_suspended" })
	h.run("whoami")
	if n := len(refreshTokens(h)); n != 1 {
		t.Fatalf("%d refresh requests after a refusal", n)
	}
}

// Concurrent commands on one device never present one credential twice: the
// session lock serialises them, so no replay and no grace use is recorded.
func TestConcurrentCommandsDoNotReplay(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var out, errb bytes.Buffer
			codes[i] = Run(context.Background(), []string{"whoami"}, &Env{
				Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
				Getenv: func(k string) string {
					if k == config.EnvConfigDir {
						return h.dir
					}
					return ""
				},
				HTTPClient:        h.srv.Client(),
				Passphrase:        func(string, bool) (string, error) { return testPass, nil },
				ScryptWorkFactor:  10,
				KeychainAvailable: func() bool { return false },
			})
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 0 {
			t.Fatalf("run %d exit %d", i, c)
		}
	}
	if ev := events(h); strings.Contains(ev, "replayed") || strings.Contains(ev, "grace") {
		t.Fatalf("events %s", ev)
	}
	if h.srv.Device(7).State != "active" {
		t.Fatal("device suspended")
	}
}

// --- 3. error codes ---

func TestEveryDeviceStateCodeHasASentence(t *testing.T) {
	for code := range authapi.DeviceStateCodes {
		r, ok := refusals[code]
		if !ok {
			t.Errorf("%s: no sentence", code)
			continue
		}
		exit, msg := describeRefusal(&authapi.Error{Status: 400, Code: code})
		if exit != r.code || exit == ExitOK || msg == "" || strings.Contains(msg, "HTTP") {
			t.Errorf("%s: %d %q", code, exit, msg)
		}
		oneLine(t, msg)
	}
}

// Every device-state code that the refresh grant can answer, end to end
// through the fake (top-level "error" = the code, "oauth_error" = the RFC
// class), prints exactly its one sentence.
func TestRefreshDeviceStateCodesEndToEnd(t *testing.T) {
	keyKept := map[string]bool{"device_revoked": false, "device_expired": false}
	for code := range authapi.DeviceStateCodes {
		h := newHarness(t)
		h.mustLogin()
		h.srv.Set(func(s *fakeauth.Server) { s.RefreshError = code })
		got := h.run("whoami")
		exit, msg := describeRefusal(&authapi.Error{Code: code})
		if got != exit {
			t.Errorf("%s: exit %d, want %d", code, got, exit)
		}
		if strings.TrimSpace(h.stderr) != "denvstack: "+msg {
			t.Errorf("%s: stderr %q", code, h.stderr)
		}
		want, listed := keyKept[code]
		if !listed {
			want = true
		}
		if exists(filepath.Join(h.dir, config.FileDeviceKey)) != want {
			t.Errorf("%s: key kept = %v", code, !want)
		}
	}
}

func TestSessionRouteDeviceStateCodes(t *testing.T) {
	for _, code := range []string{"device_revoked", "device_suspended", "developer_profile_role", "invalid_token"} {
		h := newHarness(t)
		h.mustLogin()
		h.srv.Set(func(s *fakeauth.Server) { s.SessionError = code })
		h.run("whoami")
		_, msg := describeRefusal(&authapi.Error{Code: code})
		if strings.TrimSpace(h.stderr) != "denvstack: "+msg {
			t.Errorf("%s: stderr %q", code, h.stderr)
		}
	}
}

func TestReplayedMessageSaysSuspendedAndAdmin(t *testing.T) {
	_, msg := describeRefusal(&authapi.Error{Code: "refresh_replayed"})
	for _, w := range []string{"suspended", "organisation admin", "denvstack login"} {
		if !strings.Contains(msg, w) {
			t.Errorf("refresh_replayed sentence lacks %q: %s", w, msg)
		}
	}
}

// --- 4. session types ---

func TestWhoamiSessionTypes(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	if code := h.run("whoami"); code != 0 {
		t.Fatal(h.stderr)
	}
	for _, want := range []string{
		"Approved:        " + formatEpoch(1765350060),
		"Approved with:   pwd, otp",
		"Second factor:   " + formatEpoch(1765350000),
		"Access token:    expires " + time.Unix(1765350600, 0).Local().Format("2006-01-02 15:04 MST"),
		"Session ends:",
	} {
		if !strings.Contains(h.stdout, want) {
			t.Errorf("whoami lacks %q:\n%s", want, h.stdout)
		}
	}
	h.srv.Set(func(s *fakeauth.Server) { s.SessionMFATimeNull = true })
	if code := h.run("whoami"); code != 0 {
		t.Fatal(h.stderr)
	}
	if !strings.Contains(h.stdout, "Second factor:   not recorded") {
		t.Errorf("mfa_time null:\n%s", h.stdout)
	}
}

// --- 5. client policy ---

func TestLoginRefusedByClientPolicy(t *testing.T) {
	h := newHarness(t)
	h.srv.MinVersion = "9.1.0"
	if code := h.login(); code != ExitUnavailable {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	want := "denvstack: This denvstack (" + Version + ") is too old; version 9.1.0 or later is needed."
	if strings.TrimSpace(h.stderr) != want {
		t.Fatalf("stderr %q", h.stderr)
	}
	if countPath(h, "POST /api/auth/device/code") != 0 {
		t.Fatal("asked for a code although the policy refuses this version")
	}
	if h.cfg().HasDevice() {
		t.Fatal("created a key although the policy refuses this version")
	}
}

func TestLoginRefusedAtCodeWithoutPolicyRoute(t *testing.T) {
	h := newHarness(t)
	h.srv.NoPolicyRoute = true
	h.srv.MinVersion = "9.1.0"
	if code := h.login(); code != ExitUnavailable {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stderr, "version 9.1.0 or later is needed") {
		t.Fatalf("stderr %q", h.stderr)
	}
	if h.srv.LastCode["client_version"] != Version {
		t.Fatal("client_version not sent")
	}
}

func TestLoginWithoutPolicyRouteStillWorks(t *testing.T) {
	h := newHarness(t)
	h.srv.NoPolicyRoute = true
	h.mustLogin()
}

func TestLoginPolicyDisabled(t *testing.T) {
	h := newHarness(t)
	h.srv.PolicyDisabled = true
	if code := h.login(); code != ExitUnavailable {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if strings.TrimSpace(h.stderr) != "denvstack: Device sign-in is not switched on for this platform yet." {
		t.Fatalf("stderr %q", h.stderr)
	}
	if len(h.srv.Paths) != 1 || h.srv.Paths[0] != "GET /api/auth/device/client-policy" {
		t.Fatalf("paths %v", h.srv.Paths)
	}
}

func TestLoginPolicyAndCodeChecked(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	if countPath(h, "GET /api/auth/device/client-policy") != 1 {
		t.Fatal("client policy not asked before login")
	}
	if h.srv.Paths[0] != "GET /api/auth/device/client-policy" {
		t.Fatalf("first request %s", h.srv.Paths[0])
	}
}

func TestVersionBelow(t *testing.T) {
	cases := []struct {
		have, want string
		below      bool
	}{
		{"0.2.0", "0.1.0", false},
		{"0.2.0", "0.2.0", false},
		{"0.2.0", "0.2.1", true},
		{"0.2.0", "1", true},
		{"1.0.0-rc.1", "1.0.0", false}, // pre-release ignored, as auth-api does
		{"1.2", "1.2.0", false},
		{"0.10.0", "0.9.9", false},
		{"dev", "9.0.0", false}, // unparsable: leave it to the face
		{"0.2.0", "junk", false},
	}
	for _, c := range cases {
		if got := versionBelow(c.have, c.want); got != c.below {
			t.Errorf("versionBelow(%q, %q) = %v", c.have, c.want, got)
		}
	}
}
