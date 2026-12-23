package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/testutil/fakeauth"
)

// --- the command `secrets run` starts in tests: this test binary ---

// testChildEnv selects what the test binary does when it is started as the
// command of `secrets run` (TestMain):
//
//	hash:A,B   print "NAME <sha256 of the value>" per name ("NAME -" when it
//	           is not set): the value itself never reaches any output
//	exit:N     exit with code N
//	cat        copy standard input to standard output
//	term:FILE  create FILE, then exit 42 when SIGTERM arrives
//	kill       end itself with SIGKILL
const testChildEnv = "DENVSTACK_TEST_CHILD"

func testChild(mode string) int {
	kind, arg, _ := strings.Cut(mode, ":")
	switch kind {
	case "hash":
		for _, name := range strings.Split(arg, ",") {
			v, ok := os.LookupEnv(name)
			if !ok {
				fmt.Printf("%s -\n", name)
				continue
			}
			fmt.Printf("%s %s\n", name, hashOf(v))
		}
		fmt.Fprintln(os.Stderr, "child: done")
		return 0
	case "exit":
		n, _ := strconv.Atoi(arg)
		return n
	case "cat":
		_, _ = io.Copy(os.Stdout, os.Stdin)
		return 0
	}
	return testChildSignal(kind, arg)
}

func hashOf(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// --- the harness ---

// Sentinel values: none of them may ever appear in an output or a file.
// They cover what the bundle's JSON can carry: quotes, a backslash, a line
// break, a control character, non-ASCII text and a character outside the
// basic plane.
var sentinels = map[string]string{
	"API_KEY":      "s3ntinel-API-7f3a9c-ALPHA",
	"DB_PASSWORD":  "s3ntinel \"quoted\" \\ back/slash é ü 😀 OMEGA",
	"MULTI_LINE":   "s3ntinel-line-one\ns3ntinel-line-two\tTAB\x01",
	"JSON_NUMBER":  "8080",
	"feature.flag": "s3ntinel-dotted-name-KAPPA",
	"EMPTY":        "",
}

// sentinelParts are the pieces looked for.
func sentinelParts() []string {
	return []string{"s3ntinel", "7f3a9c", "ALPHA", "OMEGA", "KAPPA", "back/slash", "line-one", "line-two"}
}

const stagingID = "customer:15:staging"

func defaultEnvs() []*fakeauth.SecretEnv {
	vals := map[string]string{}
	for k, v := range sentinels {
		vals[k] = v
	}
	return []*fakeauth.SecretEnv{
		{ID: stagingID, Slug: "staging", Display: "Staging", Services: []*fakeauth.SecretService{
			{Name: "shop-api", Values: vals},
			{Name: "web/ui", Values: map[string]string{"TOKEN": "s3ntinel-web-ALPHA"}},
			{Name: "worker", Refusal: "service_has_no_secrets"},
			{Name: "main-app", Refusal: "production_branch"},
		}},
		{ID: "customer:15:production", Slug: "production", Display: "Production", Refusal: "production_environment", Message: "Production secrets are never delivered."},
		{ID: "customer:15:release", Slug: "release", Display: "Release", Refusal: "protected_environment"},
		{ID: "customer:15:legacy", Slug: "legacy", Display: "Legacy", Refusal: "environment_not_encrypted"},
		{ID: "customer:15:other-team", Slug: "other-team", Display: "Other team", Refusal: "no_environment_grant"},
		{ID: "customer:15:odd", Slug: "odd", Display: "Odd", Refusal: "some_future_code", Message: "A new\x1b[31m rule\napplies here."},
	}
}

// secretsHarness is a signed-in computer with its VPN set up and switched
// on, against a face that has local secrets switched on (as no face has).
func secretsHarness(t *testing.T) *harness {
	t.Helper()
	h := unifiedHarness(t)
	h.srv.LocalSecrets = true
	h.srv.Envs = defaultEnvs()
	h.mustLogin()
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatalf("vpn setup: %s", h.stderr)
	}
	h.ifaces = []IfaceAddr{{Interface: "utun7", Addr: mustAddr("100.72.0.10")}}
	h.environ = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + h.home, "KEEP_ME=from-this-computer"}
	return h
}

// child returns the arguments that run this test binary in the given mode.
func (h *harness) child(mode string) []string {
	h.t.Helper()
	exe, err := os.Executable()
	if err != nil {
		h.t.Fatal(err)
	}
	for i, kv := range h.environ {
		if strings.HasPrefix(kv, testChildEnv+"=") {
			h.environ = append(h.environ[:i], h.environ[i+1:]...)
			break
		}
	}
	h.environ = append(h.environ, testChildEnv+"="+mode)
	return []string{"--", exe, "-test.run=^$"}
}

func (h *harness) runSecrets(mode string, flags ...string) int {
	h.t.Helper()
	args := append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, flags...)
	return h.run(append(args, h.child(mode)...)...)
}

func (h *harness) bundleDir() string {
	return filepath.Join(h.dir, "cache", config.DirSecretsCache, faceSlug(h.srv.URL))
}

func (h *harness) bundleFiles() []string { return bundleFiles(h.bundleDir()) }

func (h *harness) secretsPaths() []string {
	var out []string
	h.srv.Set(func(s *fakeauth.Server) {
		for _, p := range s.Paths {
			if strings.Contains(p, "local-secrets") || strings.Contains(p, "local-bundle") {
				out = append(out, p)
			}
		}
	})
	return out
}

// hashes parses the "NAME hash" lines the child printed.
func hashes(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			m[f[0]] = f[1]
		}
	}
	return m
}

// noSentinel fails when a sentinel piece is in any output of any run so far
// or in any file under the configuration, cache and home directories.
func (h *harness) noSentinel() {
	h.t.Helper()
	check := func(what, text string) {
		for _, p := range sentinelParts() {
			if strings.Contains(text, p) {
				h.t.Fatalf("%s holds a secret value (found %q)", what, p)
			}
		}
	}
	check("the output", h.all.String())
	files := 0
	for _, root := range []string{h.dir, h.home} {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				h.t.Fatal(rerr)
			}
			files++
			check(path, string(data))
			return nil
		})
	}
	if files == 0 {
		h.t.Fatal("no file was looked at")
	}
}

// --- list and keys ---

func TestSecretsList(t *testing.T) {
	h := secretsHarness(t)
	if code := h.run("secrets", "list"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, want := range []string{
		"Staging (customer:15:staging)",
		"shop-api                 available",
		"worker                   not delivered: This app has no secrets in this environment.",
		"main-app                 not delivered: This app runs from a production branch; its secrets are never delivered to a computer.",
		"Production (customer:15:production)\n  not delivered: This is a production environment; its secrets are never delivered to a computer.",
		"Release (customer:15:release)\n  not delivered: This environment is protected; its secrets are never delivered to a computer.",
		"not delivered: Secret encryption is off for this environment; an Owner or Admin must turn it on before its secrets can be delivered.",
		"not delivered: You have no grant on this environment; ask an Owner or Admin of your organisation to give you access to it.",
		// An unknown code: the face's sentence, on one line, without control characters.
		"Odd (customer:15:odd)\n  not delivered: A new[31m rule applies here.",
		"for up to 8 hours",
	} {
		if !strings.Contains(h.stdout, want) {
			t.Errorf("missing %q in:\n%s", want, h.stdout)
		}
	}
	if strings.Contains(h.stdout, "\x1b") {
		t.Error("a control character from the face reached the terminal")
	}
	// --json: the same, with one sentence in `reason`.
	if code := h.run("secrets", "list", "--json"); code != 0 {
		t.Fatal(h.stderr)
	}
	var j secretsListJSON
	if err := json.Unmarshal([]byte(h.stdout), &j); err != nil || len(j.Environments) != 6 || j.DeviceID != 7 || j.BundleTTLSeconds != 28800 {
		t.Fatalf("json %v %+v", err, j)
	}
	if e := j.Environments[0]; !e.Allowed || len(e.Services) != 4 || !e.Services[0].Available || e.Services[2].Available ||
		e.Services[2].Refusal != "service_has_no_secrets" || e.Services[2].Reason == "" {
		t.Fatalf("staging %+v", e)
	}
	if e := j.Environments[1]; e.Allowed || e.Refusal != "production_environment" || !strings.Contains(e.Reason, "never delivered to a computer") || len(e.Services) != 0 {
		t.Fatalf("production %+v", e)
	}
	// `list` always asks the face, and stores nothing.
	if h.srv.SecretsListCalls != 2 || len(h.bundleFiles()) != 0 {
		t.Fatalf("calls %d, files %v", h.srv.SecretsListCalls, h.bundleFiles())
	}
}

func TestSecretsKeys(t *testing.T) {
	h := secretsHarness(t)
	// By name: one list call resolves it, then the names. Names only.
	if code := h.run("secrets", "keys", "--env", "staging", "--service", "shop-api"); code != 0 {
		t.Fatal(h.stderr)
	}
	var want []string
	for k := range sentinels {
		want = append(want, k)
	}
	sort.Strings(want)
	if h.stdout != strings.Join(want, "\n")+"\n" {
		t.Fatalf("names:\n%s", h.stdout)
	}
	// By id: no list call. An app name with a slash is one escaped segment.
	calls := h.srv.SecretsListCalls
	if code := h.run("secrets", "keys", "--env", stagingID, "--service", "web/ui", "--json"); code != 0 {
		t.Fatal(h.stderr)
	}
	var j struct {
		Keys  []string `json:"keys"`
		Count int      `json:"count"`
	}
	if err := json.Unmarshal([]byte(h.stdout), &j); err != nil || j.Count != 1 || j.Keys[0] != "TOKEN" || h.srv.SecretsListCalls != calls {
		t.Fatalf("json %v %+v", err, j)
	}
	// Refusals are worded from the list when the name was resolved there.
	for env, want := range map[string]string{
		"production": "This is a production environment; its secrets are never delivered to a computer.",
		"release":    "This environment is protected; its secrets are never delivered to a computer.",
		"nowhere":    "The face has no such environment for your organisation; `denvstack secrets list` shows the names.",
	} {
		if code := h.run("secrets", "keys", "--env", env, "--service", "shop-api"); code == 0 || strings.TrimSpace(h.stderr) != "denvstack: "+want {
			t.Errorf("%s: exit %d %q", env, code, h.stderr)
		}
	}
	if code := h.run("secrets", "keys", "--env", "staging", "--service", "worker"); code != ExitUsage || !strings.Contains(h.stderr, "has no secrets in this environment") {
		t.Errorf("worker: %d %q", code, h.stderr)
	}
	if code := h.run("secrets", "keys", "--env", stagingID, "--service", "nope"); code != ExitUsage || !strings.Contains(h.stderr, "no such app") {
		t.Errorf("unknown app: %d %q", code, h.stderr)
	}
	if code := h.run("secrets", "keys", "--env", "staging"); code != ExitUsage {
		t.Errorf("missing --service: %d", code)
	}
	h.noSentinel()
}

// --- run ---

func TestSecretsRunGivesTheValuesToTheCommand(t *testing.T) {
	h := secretsHarness(t)
	names := "API_KEY,DB_PASSWORD,MULTI_LINE,JSON_NUMBER,feature.flag,EMPTY,KEEP_ME,NOT_THERE"
	if code := h.runSecrets("hash:"+names, "--debug"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	got := hashes(h.stdout)
	for k, v := range sentinels {
		if got[k] != hashOf(v) {
			t.Errorf("%s: the command did not get the delivered value", k)
		}
	}
	if got["KEEP_ME"] != hashOf("from-this-computer") || got["NOT_THERE"] != "-" {
		t.Errorf("the rest of the environment: %v", got)
	}
	// The command's own standard error passes through.
	if !strings.Contains(h.stderr, "child: done") {
		t.Errorf("stderr: %q", h.stderr)
	}
	// The request: the app and the keys, nothing else, and no recipient.
	if len(h.srv.BundleBodies) != 1 || h.srv.BundleBodies[0] != `{"service":"shop-api","keys":["*"]}` {
		t.Fatalf("bodies %q", h.srv.BundleBodies)
	}
	if p := h.secretsPaths(); len(p) != 2 || p[1] != "POST /api/cluster/environments/customer:15:staging/secrets/local-bundle" {
		t.Fatalf("paths %v", p)
	}
	// The cache: one sealed file, owner only.
	files := h.bundleFiles()
	if len(files) != 1 {
		t.Fatalf("cache files %v", files)
	}
	if runtime.GOOS != "windows" {
		if mode(t, files[0]) != 0o600 || mode(t, h.bundleDir()) != 0o700 || mode(t, filepath.Dir(h.bundleDir())) != 0o700 {
			t.Fatalf("modes %v %v", mode(t, files[0]), mode(t, h.bundleDir()))
		}
	}
	data, _ := os.ReadFile(files[0])
	var e cacheEntry
	if err := json.Unmarshal(data, &e); err != nil || !strings.Contains(string(e.Answer), "BEGIN AGE ENCRYPTED FILE") ||
		e.AskedEnvironment != "staging" || strings.Join(e.AskedKeys, ",") != "*" || e.Face != h.srv.URL {
		t.Fatalf("cache entry %v %s", err, data)
	}
	// --debug named keys and counts only.
	if !strings.Contains(h.stderr, "debug: starting the command with 6 secret variables") {
		t.Errorf("debug: %q", h.stderr)
	}
	h.noSentinel()
}

func TestSecretsRunReusesTheSealedBundleUntilItExpires(t *testing.T) {
	h := secretsHarness(t)
	t0 := time.Now()
	clock := t0
	h.now = func() time.Time { return clock }
	h.srv.Set(func(s *fakeauth.Server) { s.Now = func() time.Time { return clock } })
	if code := h.runSecrets("hash:API_KEY"); code != 0 {
		t.Fatal(h.stderr)
	}
	// Later, with the VPN off: no call at all, the same values.
	clock = t0.Add(7*time.Hour + 59*time.Minute)
	h.ifaces = nil
	var paths int
	h.srv.Set(func(s *fakeauth.Server) { paths = len(s.Paths) })
	if code := h.runSecrets("hash:API_KEY", "--debug"); code != 0 || hashes(h.stdout)["API_KEY"] != hashOf(sentinels["API_KEY"]) {
		t.Fatalf("cached run: exit %d: %s", code, h.stderr)
	}
	h.srv.Set(func(s *fakeauth.Server) {
		if len(s.Paths) != paths || s.BundleCalls != 1 {
			t.Fatalf("the face was asked: %v", s.Paths[paths:])
		}
	})
	if !strings.Contains(h.stderr, "debug: using the stored bundle lsb_1") {
		t.Errorf("debug: %q", h.stderr)
	}
	// By id as well as by the name that was typed.
	if code := h.run(append([]string{"secrets", "run", "--env", stagingID, "--service", "shop-api"}, h.child("hash:API_KEY")...)...); code != 0 {
		t.Fatalf("by id: %s", h.stderr)
	}
	// After not_after: the file is deleted at the start of the run, and a
	// call is needed, which needs the VPN.
	clock = t0.Add(8*time.Hour + time.Second)
	if code := h.runSecrets("hash:API_KEY"); code != ExitVPN || len(h.bundleFiles()) != 0 || h.stdout != "" ||
		!strings.Contains(h.stderr, "Connect the DenvStack VPN on this computer and try again") {
		t.Fatalf("expired: exit %d: %s (files %v)", code, h.stderr, h.bundleFiles())
	}
	h.ifaces = []IfaceAddr{{Interface: "utun7", Addr: mustAddr("100.72.0.10")}}
	if code := h.runSecrets("hash:API_KEY"); code != 0 || h.srv.BundleCalls != 2 || len(h.bundleFiles()) != 1 {
		t.Fatalf("new bundle: exit %d, calls %d: %s", code, h.srv.BundleCalls, h.stderr)
	}
	// --fresh always asks.
	if code := h.runSecrets("hash:API_KEY", "--fresh"); code != 0 || h.srv.BundleCalls != 3 {
		t.Fatalf("--fresh: exit %d, calls %d", code, h.srv.BundleCalls)
	}
	// --fresh while the face cannot check something: the valid stored bundle is used, and said.
	h.srv.Set(func(s *fakeauth.Server) {
		s.SecretsError, s.SecretsStatus, s.SecretsRetryAfter = "auth_unavailable", 503, 30
	})
	if code := h.runSecrets("hash:API_KEY", "--fresh"); code != 0 || hashes(h.stdout)["API_KEY"] != hashOf(sentinels["API_KEY"]) ||
		!strings.Contains(h.stderr, "A stored bundle that is still valid is used instead.") {
		t.Fatalf("--fresh fallback: exit %d: %s", code, h.stderr)
	}
	// A stored bundle of another device session is not used (and nothing is delivered).
	h.srv.Set(func(s *fakeauth.Server) { s.SecretsError = "" })
	c := h.cfg()
	c.DeviceID = 99
	if err := config.Save(h.dir, c); err != nil {
		t.Fatal(err)
	}
	a := &app{env: &Env{Getenv: func(k string) string {
		if k == config.EnvConfigDir {
			return h.dir
		}
		return ""
	}, Now: h.now}, dir: h.dir}
	if a.cachedBundle(h.dir, c, "staging", "shop-api", []string{"*"}) != nil {
		t.Fatal("a bundle issued to another device id was offered")
	}
	h.noSentinel()
}

func TestSecretsRunOnly(t *testing.T) {
	h := secretsHarness(t)
	if code := h.runSecrets("hash:API_KEY,DB_PASSWORD,MULTI_LINE", "--only", "DB_PASSWORD, API_KEY,API_KEY"); code != 0 {
		t.Fatal(h.stderr)
	}
	got := hashes(h.stdout)
	if got["API_KEY"] != hashOf(sentinels["API_KEY"]) || got["DB_PASSWORD"] != hashOf(sentinels["DB_PASSWORD"]) || got["MULTI_LINE"] != "-" {
		t.Fatalf("only: %v", got)
	}
	if h.srv.BundleBodies[0] != `{"service":"shop-api","keys":["API_KEY","DB_PASSWORD"]}` {
		t.Fatalf("body %q", h.srv.BundleBodies[0])
	}
	// The same key set again: from the cache. Another set: a new bundle.
	if code := h.runSecrets("hash:API_KEY", "--only", "API_KEY,DB_PASSWORD"); code != 0 || h.srv.BundleCalls != 1 {
		t.Fatalf("same set: %d calls", h.srv.BundleCalls)
	}
	if code := h.runSecrets("hash:API_KEY", "--only", "API_KEY"); code != 0 || h.srv.BundleCalls != 2 || len(h.bundleFiles()) != 2 {
		t.Fatalf("other set: %d calls", h.srv.BundleCalls)
	}
	// A stored bundle of all keys serves single keys without a call, and
	// gives the command only what was asked.
	if code := h.runSecrets("hash:API_KEY"); code != 0 || h.srv.BundleCalls != 3 {
		t.Fatal(h.stderr)
	}
	if code := h.runSecrets("hash:API_KEY,MULTI_LINE,JSON_NUMBER", "--only", "MULTI_LINE"); code != 0 || h.srv.BundleCalls != 3 {
		t.Fatalf("subset of the stored bundle: exit %d, %d calls", code, h.srv.BundleCalls)
	}
	if got := hashes(h.stdout); got["MULTI_LINE"] != hashOf(sentinels["MULTI_LINE"]) || got["API_KEY"] != "-" || got["JSON_NUMBER"] != "-" {
		t.Fatalf("subset: %v", got)
	}
	// A key the app does not have: named.
	if code := h.runSecrets("hash:API_KEY", "--only", "API_KEY,NOPE,ALSO_NOT"); code != ExitUsage ||
		strings.TrimSpace(h.stderr) != "denvstack: The app has no secret named ALSO_NOT, NOPE; `denvstack secrets keys` shows the names." {
		t.Fatalf("key_missing: %d %q", code, h.stderr)
	}
	if code := h.runSecrets("hash:API_KEY", "--only", "BAD NAME"); code != ExitUsage || h.srv.BundleCalls != 4 {
		t.Fatalf("bad --only: %d %q", code, h.stderr)
	}
	h.noSentinel()
}

func TestSecretsRunExitCodeInputAndUsage(t *testing.T) {
	h := secretsHarness(t)
	// The command's exit code is the client's.
	for _, n := range []int{0, 1, 7, 42} {
		if code := h.runSecrets("exit:" + strconv.Itoa(n)); code != n || h.stderr != "" {
			t.Fatalf("exit %d gave %d (%q)", n, code, h.stderr)
		}
	}
	// Standard input reaches the command; its output is the client's.
	h.stdin = "typed by the person\n"
	if code := h.runSecrets("cat"); code != 0 || h.stdout != "typed by the person\n" {
		t.Fatalf("stdin: %d %q", code, h.stdout)
	}
	h.stdin = ""
	// A command that does not exist: 127, before the face is asked.
	calls := len(h.secretsPaths())
	if code := h.run("secrets", "run", "--env", "staging", "--service", "shop-api", "--fresh", "--", "denvstack-no-such-command-xyz"); code != ExitNotFound ||
		len(h.secretsPaths()) != calls || !strings.Contains(h.stderr, "was not found") {
		t.Fatalf("not found: %d %q", code, h.stderr)
	}
	// A file that cannot be executed: 126.
	if runtime.GOOS != "windows" {
		script := filepath.Join(t.TempDir(), "not-a-program")
		if err := os.WriteFile(script, []byte("\x00\x01 not a program"), 0o700); err != nil {
			t.Fatal(err)
		}
		if code := h.run("secrets", "run", "--env", "staging", "--service", "shop-api", "--", script); code != ExitNotExecutable ||
			!strings.Contains(h.stderr, "could not be started") {
			t.Fatalf("not executable: %d %q", code, h.stderr)
		}
	}
	for _, args := range [][]string{
		{"secrets", "run", "--env", "staging", "--service", "shop-api"},                 // no command
		{"secrets", "run", "--env", "staging", "--service", "shop-api", "--"},           // empty command
		{"secrets", "run", "--env", "staging", "--service", "shop-api", "env"},          // no "--"
		{"secrets", "run", "--env", "staging", "--", "env"},                             // no --service
		{"secrets", "run", "--service", "shop-api", "--", "env"},                        // no --env
		{"secrets", "run", "--env", "a", "--service", "b", "--clash", "x", "--", "env"}, // bad --clash
		{"secrets", "nonsense"},
	} {
		if code := h.run(args...); code != ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	// Flags after "--" belong to the command.
	if code := h.run(append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, append(h.child("exit:3"), "--env", "x", "--only", "y")...)...); code != 3 {
		t.Fatalf("flags after --: %d %q", code, h.stderr)
	}
	// There is no export command, and the client says so.
	if code := h.run("secrets", "export", "--env", "staging"); code != ExitUsage || !strings.Contains(h.stderr, "no command that writes secret values to a file") {
		t.Fatalf("export: %d %q", code, h.stderr)
	}
	if code := h.run("secrets", "--help"); code != 0 || !strings.Contains(h.stdout, "There is no command that writes values to a file.") {
		t.Fatalf("help: %d", code)
	}
	h.noSentinel()
}

func TestSecretsRunNameClashes(t *testing.T) {
	h := secretsHarness(t)
	h.environ = append(h.environ, "API_KEY=this-computers-own", "JSON_NUMBER=1")
	// Default: the delivered value is used, and the names are said.
	if code := h.runSecrets("hash:API_KEY,JSON_NUMBER,DB_PASSWORD"); code != 0 {
		t.Fatal(h.stderr)
	}
	if got := hashes(h.stdout); got["API_KEY"] != hashOf(sentinels["API_KEY"]) || got["JSON_NUMBER"] != hashOf("8080") {
		t.Fatalf("secret wins: %v", got)
	}
	if !strings.Contains(h.stderr, "already set on this computer; the command gets the delivered value (`--clash keep` keeps this computer's): API_KEY, JSON_NUMBER") {
		t.Fatalf("note: %q", h.stderr)
	}
	// keep: this computer's value stays; the other keys are still given.
	if code := h.runSecrets("hash:API_KEY,JSON_NUMBER,DB_PASSWORD", "--clash", "keep"); code != 0 {
		t.Fatal(h.stderr)
	}
	if got := hashes(h.stdout); got["API_KEY"] != hashOf("this-computers-own") || got["JSON_NUMBER"] != hashOf("1") ||
		got["DB_PASSWORD"] != hashOf(sentinels["DB_PASSWORD"]) {
		t.Fatalf("keep: %v", got)
	}
	if !strings.Contains(h.stderr, "the command keeps this computer's value (--clash keep): API_KEY, JSON_NUMBER") {
		t.Fatalf("keep note: %q", h.stderr)
	}
	// fail: the command is not started.
	if code := h.runSecrets("hash:API_KEY", "--clash", "fail"); code != ExitUsage || h.stdout != "" ||
		!strings.Contains(h.stderr, "These names are already set in this environment: API_KEY, JSON_NUMBER. The command was not started") {
		t.Fatalf("fail: %d %q %q", code, h.stdout, h.stderr)
	}
	// Windows names are case-insensitive: api_key is API_KEY there.
	h.goos = "windows"
	h.environ = append(h.environ[:len(h.environ)-3], "api_key=lower", testChildEnv+"=x")
	if code := h.runSecrets("exit:0", "--clash", "fail"); code != ExitUsage || !strings.Contains(h.stderr, "already set in this environment: API_KEY.") {
		t.Fatalf("windows fold: %d %q", code, h.stderr)
	}
	h.goos = "darwin"
	h.noSentinel()
}

func TestSecretsRunSkipsNamesThatCannotBeVariables(t *testing.T) {
	h := secretsHarness(t)
	h.srv.Set(func(s *fakeauth.Server) {
		v := s.Envs[0].Services[0].Values
		v["BAD NAME"] = "s3ntinel-bad-name-ALPHA"
		v["A=B"] = "s3ntinel-equals-ALPHA"
		v["WITH_NUL"] = "s3ntinel\x00after"
		v["LD_PRELOAD"] = "/tmp/s3ntinel.so"
		v["DYLD_INSERT_LIBRARIES"] = "/tmp/s3ntinel.dylib"
	})
	if code := h.runSecrets("hash:API_KEY,LD_PRELOAD,DYLD_INSERT_LIBRARIES,WITH_NUL"); code != 0 {
		t.Fatal(h.stderr)
	}
	if got := hashes(h.stdout); got["API_KEY"] != hashOf(sentinels["API_KEY"]) || got["LD_PRELOAD"] != "-" ||
		got["DYLD_INSERT_LIBRARIES"] != "-" || got["WITH_NUL"] != "-" {
		t.Fatalf("got %v", got)
	}
	for _, want := range []string{
		`not given to the command, because the name or the value cannot be an environment variable: "A=B", "BAD NAME", "WITH_NUL"`,
		"not given to the command, because these names change which code a program loads: DYLD_INSERT_LIBRARIES, LD_PRELOAD",
	} {
		if !strings.Contains(h.stderr, want) {
			t.Errorf("missing %q in %q", want, h.stderr)
		}
	}
	h.noSentinel()
}

// --- the checks on the bundle ---

func TestSecretsBundleChecks(t *testing.T) {
	other, _ := age.GenerateX25519Identity()
	past := time.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05Z")
	cases := []struct {
		name   string
		set    func(s *fakeauth.Server)
		reason string
	}{
		{"wrong format", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, _ map[string]any) { o["format"] = "age-armor/v2+json" }
		}, "unknown format"},
		{"no format", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, _ map[string]any) { delete(o, "format") }
		}, "unknown format"},
		{"another key's fingerprint", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, _ map[string]any) {
				o["recipient_fingerprint"] = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
			}
		}, "sealed to another key than this device's"},
		{"no fingerprint", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, _ map[string]any) { delete(o, "recipient_fingerprint") }
		}, "sealed to another key than this device's"},
		{"a second recipient", func(s *fakeauth.Server) { s.BundleExtraRecipient = true }, "exactly one X25519 recipient"},
		{"sealed to another key", func(s *fakeauth.Server) { s.BundleSealTo = other.Recipient().String() }, "this device's key does not open it"},
		{"not an age file", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, _ map[string]any) { o["bundle"] = "{\"values\":{}}" }
		}, "not an armoured age file"},
		{"content is not the document", func(s *fakeauth.Server) { s.BundlePlaintext = "API_KEY=plain" }, "not a bundle document"},
		{"content version", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["v"] = 2 }
		}, "not a bundle document"},
		{"content type", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["type"] = "something-else" }
		}, "not a bundle document"},
		{"a value that is not a string", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["values"] = map[string]any{"API_KEY": 5} }
		}, "not a bundle document"},
		{"inner bundle id", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["bundle_id"] = "lsb_other" }
		}, "mismatch: bundle_id"},
		{"inner environment", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["environment"] = "customer:15:production" }
		}, "mismatch: environment"},
		{"inner service", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["service"] = "worker" }
		}, "mismatch: service"},
		{"inner device", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["device_id"] = 8 }
		}, "mismatch: device_id"},
		{"inner expiry", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["not_after"] = "2099-01-01T00:00:00Z" }
		}, "mismatch: not_after"},
		{"another environment than asked", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, in map[string]any) {
				o["environment"], in["environment"] = "customer:15:production", "customer:15:production"
			}
		}, "mismatch: environment"},
		{"another app than asked", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, in map[string]any) { o["service"], in["service"] = "worker", "worker" }
		}, "mismatch: service"},
		{"another device than this one", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, in map[string]any) { o["device_id"], in["device_id"] = 8, 8 }
		}, "mismatch: device_id"},
		{"already expired", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, in map[string]any) { o["not_after"], in["not_after"] = past, past }
		}, "it has expired"},
		{"no expiry", func(s *fakeauth.Server) {
			s.BundleMutate = func(o, in map[string]any) { o["not_after"], in["not_after"] = "tomorrow", "tomorrow" }
		}, "no usable expiry time"},
		{"an asked key is missing", func(s *fakeauth.Server) {
			s.BundleMutate = func(_, in map[string]any) { in["values"] = map[string]any{"OTHER": "s3ntinel-x"} }
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := secretsHarness(t)
			h.srv.Set(tc.set)
			flags := []string{}
			if tc.reason == "" {
				flags, tc.reason = []string{"--only", "API_KEY"}, "an asked key is not in it"
			}
			code := h.runSecrets("hash:API_KEY", flags...)
			got := strings.TrimSpace(h.stderr)
			if code != ExitError || !strings.HasPrefix(got, "denvstack: The bundle the face sent failed this client's checks (") ||
				!strings.Contains(got, tc.reason+"), so it was not opened and not kept; try again, and report it if it goes on.") ||
				strings.Contains(got, "\n") {
				t.Fatalf("exit %d: %q\nwant the reason %q", code, h.stderr, tc.reason)
			}
			if h.stdout != "" {
				t.Fatal("the command was started")
			}
			if len(h.bundleFiles()) != 0 {
				t.Fatal("a refused bundle was stored")
			}
			h.noSentinel()
		})
	}
}

// A stored bundle that no longer passes the checks is deleted and a new one
// is asked for; a stored file that was tampered with is never opened.
func TestSecretsStoredBundleIsCheckedAgain(t *testing.T) {
	h := secretsHarness(t)
	if code := h.runSecrets("hash:API_KEY"); code != 0 {
		t.Fatal(h.stderr)
	}
	f := h.bundleFiles()[0]
	data, _ := os.ReadFile(f)
	// The outer fields are changed to another app: the content inside no longer agrees.
	changed := strings.Replace(string(data), `\"service\":\"shop-api\"`, `\"service\":\"web/ui\"`, 1)
	changed = strings.Replace(changed, `"service":"shop-api"`, `"service":"web/ui"`, 1)
	if changed == string(data) {
		t.Fatalf("the stored answer was not changed: %s", data)
	}
	if err := os.WriteFile(f, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run(append([]string{"secrets", "run", "--env", "staging", "--service", "web/ui"}, h.child("hash:API_KEY,TOKEN")...)...); code != 0 {
		t.Fatal(h.stderr)
	}
	if got := hashes(h.stdout); got["API_KEY"] != "-" || got["TOKEN"] != hashOf("s3ntinel-web-ALPHA") || h.srv.BundleCalls != 2 {
		t.Fatalf("a tampered stored bundle was used: %v (%d calls)", got, h.srv.BundleCalls)
	}
	// An unreadable file in the cache is deleted at the start of a run.
	junk := filepath.Join(h.bundleDir(), "junk.json")
	_ = os.WriteFile(junk, []byte("not json"), 0o600)
	h.run("secrets", "list")
	if exists(junk) {
		t.Fatal("an unreadable cache file was kept")
	}
}

// --- the VPN ---

func TestSecretsNeedTheVPN(t *testing.T) {
	// No VPN key at all (a secrets-only sign-in).
	h := unifiedHarness(t)
	h.srv.LocalSecrets, h.srv.Envs = true, defaultEnvs()
	if code := h.login("--secrets-only"); code != 0 {
		t.Fatal(h.stderr)
	}
	for _, args := range [][]string{{"secrets", "list"}, {"secrets", "keys", "--env", "staging", "--service", "shop-api"},
		append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, h.child("exit:0")...)} {
		if code := h.run(args...); code != ExitVPN || !strings.Contains(h.stderr, "this computer has no VPN key registered") ||
			!strings.Contains(h.stderr, "`denvstack vpn setup`") {
			t.Fatalf("%v: %d %q", args[:2], code, h.stderr)
		}
	}
	// A VPN key, but `vpn setup` was not run.
	h = unifiedHarness(t)
	h.srv.LocalSecrets, h.srv.Envs = true, defaultEnvs()
	h.mustLogin()
	if code := h.run("secrets", "list"); code != ExitVPN || !strings.Contains(h.stderr, "it is not set up on this computer; run `denvstack vpn setup`") {
		t.Fatalf("not set up: %d %q", code, h.stderr)
	}
	// Set up, tunnel off: the sentence names the tunnel and the command to check it.
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatal(h.stderr)
	}
	h.ifaces = []IfaceAddr{{Interface: "en0", Addr: mustAddr("192.0.2.9")}}
	want := "denvstack: Connect the DenvStack VPN on this computer and try again: switch on " + h.cfg().VPNTunnel +
		" in your WireGuard client (`denvstack vpn status` shows whether it is on)."
	for _, args := range [][]string{{"secrets", "list"}, {"secrets", "keys", "--env", "staging", "--service", "shop-api"},
		append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, h.child("exit:0")...)} {
		if code := h.run(args...); code != ExitVPN || strings.TrimSpace(h.stderr) != want {
			t.Fatalf("%v: %d %q", args[:2], code, h.stderr)
		}
	}
	if p := h.secretsPaths(); len(p) != 0 {
		t.Fatalf("the face was asked without the tunnel: %v", p)
	}
	// The tunnel is on here, but the face saw the call come from outside it.
	h.ifaces = append(h.ifaces, IfaceAddr{Interface: "utun7", Addr: mustAddr("100.72.0.10")})
	h.srv.Set(func(s *fakeauth.Server) { s.SecretsNoTunnel = true })
	if code := h.run("secrets", "list"); code != ExitVPN || !strings.HasPrefix(h.stderr, "denvstack: Connect the DenvStack VPN on this computer and try again") {
		t.Fatalf("vpn_required: %d %q", code, h.stderr)
	}
	// Not signed in.
	h.run("logout")
	if code := h.run("secrets", "list"); code != ExitSignIn {
		t.Fatalf("signed out: %d %q", code, h.stderr)
	}
	if code := h.run(append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, h.child("exit:0")...)...); code != ExitSignIn {
		t.Fatalf("signed out run: %d %q", code, h.stderr)
	}
}

// --- every refusal ---

// contractCodes reads the codes of the "Refusals" table of "Local secrets"
// from docs/PROTOCOL.md, with the HTTP status of their row.
func contractCodes(t *testing.T) map[string]int {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "PROTOCOL.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(doc), "\n## Local secrets\n")
	if !ok {
		t.Fatal("docs/PROTOCOL.md has no \"Local secrets\" section")
	}
	_, rest, ok = strings.Cut(rest, "\n### Refusals\n")
	if !ok {
		t.Fatal("no \"Refusals\" table")
	}
	rest, _, _ = strings.Cut(rest, "\n### ")
	codes := map[string]int{}
	tick := regexp.MustCompile("`([a-z0-9_]+)`")
	for _, line := range strings.Split(rest, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 5 {
			continue
		}
		status, err := strconv.Atoi(strings.TrimSpace(cells[1]))
		if err != nil {
			continue
		}
		// A parenthesis that names a header or a `data` field names no code:
		// "(`Retry-After`, `data.scope` `address` or `device`)".
		cell := regexp.MustCompile(`\([^)]*(data\.|Retry-After)[^)]*\)`).ReplaceAllString(cells[2], "")
		for _, m := range tick.FindAllStringSubmatch(cell, -1) {
			codes[m[1]] = status
		}
	}
	if len(codes) < 50 {
		t.Fatalf("only %d codes were read from the table", len(codes))
	}
	return codes
}

func TestEverySecretsCodeHasASentence(t *testing.T) {
	codes := contractCodes(t)
	seen := map[string]string{}
	for code, status := range codes {
		_, own := secretRefusals[code]
		_, shared := refusals[code]
		if !own && !shared {
			t.Errorf("%s: no sentence", code)
			continue
		}
		exit, msg := describeSecretsRefusal(&authapi.Error{Status: status, Code: code})
		if exit == ExitOK || msg == "" || strings.Contains(msg, "HTTP") || strings.Contains(msg, code) {
			t.Errorf("%s: %d %q", code, exit, msg)
		}
		oneLine(t, msg)
		seen[code] = msg
	}
	// The next step is in the sentence.
	for code, part := range map[string]string{
		"vpn_required":              "Connect the DenvStack VPN on this computer and try again",
		"vpn_device_unknown":        "`denvstack vpn setup`",
		"vpn_identity_mismatch":     "connect your own DenvStack VPN",
		"vpn_device_mismatch":       "set up on this computer",
		"device_not_enrolled":       "`denvstack vpn setup`",
		"passkey_approval_required": "approve with a passkey",
		"production_environment":    "never delivered to a computer",
		"protected_environment":     "never delivered to a computer",
		"production_branch":         "never delivered to a computer",
		"environment_not_encrypted": "an Owner or Admin must turn it on",
		"no_environment_grant":      "ask an Owner or Admin",
		"environment_not_found":     "`denvstack secrets list`",
		"device_recipient_refused":  "`denvstack logout --forget-device`, then `denvstack login`",
		"bundle_in_progress":        "wait a few seconds",
		"bundle_timeout":            "try once more",
		"invalid_token":             "`denvstack login`",
		"local_secrets_disabled":    "not switched on for this face",
	} {
		if !strings.Contains(seen[code], part) {
			t.Errorf("%s: %q does not name the next step %q", code, seen[code], part)
		}
	}
	// Every code of the client's table is in the contract (no stale entry).
	for code := range secretRefusals {
		if _, ok := codes[code]; !ok {
			t.Errorf("%s is worded by the client but is not in the contract's table", code)
		}
	}
	for code := range wipeBundles {
		if _, ok := codes[code]; !ok && code != "refresh_replayed" && code != "device_not_found" {
			t.Errorf("wipe code %s is not in the contract's table", code)
		}
	}
}

// Every code of the contract, answered by the fake face with the status of
// its row: the client prints exactly its one sentence, and the stored
// bundles are deleted exactly when the wipe rules say so.
func TestSecretsRefusalsEndToEnd(t *testing.T) {
	wipes := map[string]bool{
		"device_revoked": true, "device_expired": true, "developer_profile_role": true,
		"developer_profile_mfa_missing": true, "device_suspended": true, "account_inactive": true,
		"device_session_expired": true, "invalid_token": true, "passkey_approval_required": true,
		"device_recipient_refused": true,
	}
	for code, status := range contractCodes(t) {
		t.Run(code, func(t *testing.T) {
			h := secretsHarness(t)
			if c := h.runSecrets("exit:0"); c != 0 || len(h.bundleFiles()) != 1 {
				t.Fatalf("no stored bundle to start with: %s", h.stderr)
			}
			h.srv.Set(func(s *fakeauth.Server) { s.SecretsError, s.SecretsStatus = code, status })
			got := h.run("secrets", "list")
			exit, msg := describeSecretsRefusal(&authapi.Error{Status: status, Code: code})
			// The last line is the sentence (a deleted VPN key is announced before it).
			lines := strings.Split(strings.TrimSpace(h.stderr), "\n")
			if got != exit || lines[len(lines)-1] != "denvstack: "+msg {
				t.Fatalf("exit %d (want %d): %q\nwant %q", got, exit, h.stderr, msg)
			}
			if wiped := len(h.bundleFiles()) == 0; wiped != wipes[code] {
				t.Fatalf("stored bundles deleted: %v, the wipe rules say %v", wiped, wipes[code])
			}
			// The existing rules still apply after the wipe.
			c := h.cfg()
			if (code == "device_revoked" || code == "device_expired") != !c.HasDevice() {
				t.Fatalf("device key kept: %v", c.HasDevice())
			}
			if wipeSession[code] && hasSession(h.dir) {
				t.Fatal("the session was kept")
			}
			// The same refusal on the bundle call starts no command.
			if c.HasDevice() && hasSession(h.dir) {
				if h.runSecrets("hash:API_KEY", "--fresh"); h.stdout != "" && !retryLater[code] {
					t.Fatal("the command was started after a refusal")
				}
			}
			h.noSentinel()
		})
	}
}

func TestSecretsRefusalDetails(t *testing.T) {
	h := secretsHarness(t)
	set := func(code string, status, retry int, data map[string]any, msg string) {
		h.srv.Set(func(s *fakeauth.Server) {
			s.SecretsError, s.SecretsStatus, s.SecretsRetryAfter, s.SecretsData, s.SecretsMessage = code, status, retry, data, msg
		})
	}
	expect := func(what string, wantExit int, want string) {
		t.Helper()
		if code := h.run("secrets", "list"); code != wantExit || strings.TrimSpace(h.stderr) != "denvstack: "+want {
			t.Errorf("%s: exit %d %q\nwant %d %q", what, code, h.stderr, wantExit, want)
		}
	}
	set("rate_limited", 429, 17, map[string]any{"scope": "device"}, "")
	expect("rate limit, device", ExitRateLimited, "The face is limiting how many bundles this device may ask for; wait 17 seconds and try again.")
	set("rate_limited", 429, 0, map[string]any{"scope": "address"}, "")
	expect("rate limit, address", ExitRateLimited, "The face is limiting requests from this address; wait a minute and try again.")
	set("device_recipient_refused", 409, 0, map[string]any{"reason": "equals_environment_recipient"}, "")
	expect("recipient refused", ExitKey, "The face will not seal secrets to this device's key (reason: equals environment recipient), so the stored bundles were deleted; run `denvstack logout --forget-device`, then `denvstack login`, to register a new key.")
	// An unknown 409: the face's sentence, cleaned; no wipe.
	set("editor_job_quota", 409, 0, nil, "The namespace has\nno room for the job.\x07")
	expect("unknown 409", ExitUnavailable, "The face is not set up to deliver secrets for this environment (editor_job_quota): The namespace has no room for the job; contact support.")
	set("brand_new_code", 418, 0, nil, "")
	expect("unknown code", ExitError, "The face refused the request (HTTP 418, brand_new_code): refused.")
	// A face older than the routes, and a face with the feature off (every face today).
	h.srv.Set(func(s *fakeauth.Server) { s.SecretsError, s.NoLocalSecretsRoutes = "", true })
	expect("older face", ExitUnavailable, msgNoLocalSecrets)
	h.srv.Set(func(s *fakeauth.Server) { s.NoLocalSecretsRoutes, s.LocalSecrets = false, false })
	expect("switched off", ExitUnavailable, "Local secrets are not switched on for this face; nothing was delivered.")
	if code := h.runSecrets("hash:API_KEY"); code != ExitUnavailable || h.stdout != "" {
		t.Fatalf("run against a face with the feature off: %d %q", code, h.stdout)
	}
	// A 401 for the token is answered by one more refresh and one more try.
	h.srv.Set(func(s *fakeauth.Server) {
		s.LocalSecrets, s.SecretsError, s.SecretsStatus, s.SecretsErrorTimes = true, "invalid_token", 401, 1
	})
	refreshes := len(h.srv.RefreshTokens)
	if code := h.run("secrets", "list"); code != 0 || len(h.srv.RefreshTokens) != refreshes+2 {
		t.Fatalf("one retry after invalid_token: exit %d, %d refreshes: %s", code, len(h.srv.RefreshTokens)-refreshes, h.stderr)
	}
	// No answer at all: the VPN is named.
	h.srv.CloseClientConnections()
	h.srv.Close()
	if code := h.run("secrets", "list"); code != ExitError || !strings.Contains(h.stderr, "`denvstack vpn status` checks whether data passes through the tunnel") {
		t.Fatalf("no answer: %d %q", code, h.stderr)
	}
}

// --- the wipe rules ---

func TestSecretsWipeRules(t *testing.T) {
	filled := func(t *testing.T) *harness {
		h := secretsHarness(t)
		if code := h.runSecrets("exit:0"); code != 0 || len(h.bundleFiles()) != 1 {
			t.Fatalf("no stored bundle: %s", h.stderr)
		}
		return h
	}
	t.Run("secrets wipe deletes every face's bundles", func(t *testing.T) {
		h := filled(t)
		otherFace := filepath.Join(filepath.Dir(h.bundleDir()), "another-face-example")
		if err := os.MkdirAll(otherFace, 0o700); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(h.bundleFiles()[0])
		_ = os.WriteFile(filepath.Join(otherFace, "x.json"), data, 0o600)
		var paths int
		h.srv.Set(func(s *fakeauth.Server) { paths = len(s.Paths) })
		if code := h.run("secrets", "wipe"); code != 0 || !strings.Contains(h.stdout, "Deleted 2 stored bundles.") {
			t.Fatalf("wipe: %d %q", code, h.stdout)
		}
		if exists(filepath.Dir(h.bundleDir())) {
			t.Fatal("the cache is still there")
		}
		h.srv.Set(func(s *fakeauth.Server) {
			if len(s.Paths) != paths {
				t.Fatal("wipe asked the face")
			}
		})
		// It works signed out and with nothing to delete.
		h.run("logout")
		if code := h.run("secrets", "wipe"); code != 0 || !strings.Contains(h.stdout, "There was no stored bundle to delete.") {
			t.Fatalf("second wipe: %d %q", code, h.stdout)
		}
	})
	t.Run("logout", func(t *testing.T) {
		h := filled(t)
		if code := h.run("logout"); code != 0 || len(h.bundleFiles()) != 0 || !strings.Contains(h.stdout, "Deleted the stored secrets bundles of") {
			t.Fatalf("logout: %d %q", code, h.stdout)
		}
	})
	// From any route: here the refresh that `whoami` makes.
	for code, wiped := range map[string]bool{
		"device_revoked": true, "device_expired": true, "developer_profile_role": true,
		"developer_profile_mfa_missing": true, "device_suspended": true, "device_not_found": true,
		"account_inactive": true, "device_session_expired": true, "refresh_replayed": true,
		"rate_limited": false, "device_auth_disabled": false,
	} {
		t.Run("any route "+code, func(t *testing.T) {
			h := filled(t)
			h.srv.Set(func(s *fakeauth.Server) { s.RefreshError = code })
			if h.run("whoami") == 0 {
				t.Fatal("whoami succeeded")
			}
			if got := len(h.bundleFiles()) == 0; got != wiped {
				t.Fatalf("stored bundles deleted: %v, want %v", got, wiped)
			}
		})
	}
	// The developer-device routes too.
	t.Run("passkey_approval_required from vpn status", func(t *testing.T) {
		h := filled(t)
		h.srv.Set(func(s *fakeauth.Server) { s.EnrolError, s.EnrolStatus = "passkey_approval_required", 403 })
		h.run("vpn", "status")
		if len(h.bundleFiles()) != 0 {
			t.Fatal("the stored bundles were kept")
		}
	})
	// A stored bundle is not proof of access: after a revoke, a run that has
	// a valid stored bundle and makes no call still works (the contract's
	// honest limit), but the first call wipes it.
	t.Run("revoked device", func(t *testing.T) {
		h := filled(t)
		h.srv.SetState(7, "revoked")
		if code := h.run("secrets", "list"); code != ExitDevice || len(h.bundleFiles()) != 0 || h.cfg().HasDevice() {
			t.Fatalf("revoked: %d %q", code, h.stderr)
		}
		if code := h.runSecrets("hash:API_KEY"); code != ExitSignIn || h.stdout != "" {
			t.Fatalf("after the wipe: %d %q", code, h.stdout)
		}
	})
}

func TestForwardToChild(t *testing.T) {
	for _, tc := range []struct {
		goos                 string
		keyboard, foreground bool
		want                 bool
	}{
		{"linux", false, false, true},  // kill -TERM <denvstack>: passed on
		{"linux", false, true, true},   //
		{"darwin", true, false, true},  // kill -INT from another program: passed on
		{"darwin", true, true, false},  // Ctrl-C at the terminal: the command got it already
		{"linux", true, true, false},   //
		{"windows", true, true, false}, // the console delivers Ctrl-C to the command itself
		{"windows", true, false, false},
		{"windows", false, false, false},
	} {
		if got := forwardToChild(tc.goos, tc.keyboard, tc.foreground); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// With the device key in a passphrase file, the passphrase is never read
// from standard input: that belongs to the command.
func TestSecretsRunDoesNotReadThePassphraseFromStandardInput(t *testing.T) {
	h := secretsHarness(t)
	stdin := strings.NewReader("a line meant for the command\n")
	var out, errb strings.Builder
	env := &Env{
		Stdin: stdin, Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string {
			if k == config.EnvConfigDir {
				return h.dir
			}
			return ""
		},
		HomeDir:           func() (string, error) { return h.home, nil },
		HTTPClient:        h.srv.Client(),
		InterfaceAddrs:    func() ([]IfaceAddr, error) { return h.ifaces, nil },
		KeychainAvailable: func() bool { return false },
		ScryptWorkFactor:  10,
		Environ:           func() []string { return h.environ },
		TTY:               func() (*os.File, error) { return nil, os.ErrNotExist },
	}
	args := append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, h.child("cat")...)
	code := Run(t.Context(), args, env)
	if code != ExitKey || !strings.Contains(errb.String(), "there is no terminal to ask for the passphrase on") || out.Len() != 0 {
		t.Fatalf("exit %d: %q %q", code, errb.String(), out.String())
	}
	if stdin.Len() != len("a line meant for the command\n") {
		t.Fatal("standard input was read by the client")
	}
}

// A sign-in to another face deletes the bundles kept for the former one.
func TestLoginToAnotherFaceDeletesTheBundles(t *testing.T) {
	h := secretsHarness(t)
	if code := h.run(append([]string{"secrets", "run", "--env", "staging", "--service", "shop-api"}, h.child("exit:0")...)...); code != 0 {
		t.Fatal(h.stderr)
	}
	dir := h.bundleDir()
	if len(bundleFiles(dir)) != 1 {
		t.Fatalf("stored: %v", bundleFiles(dir))
	}
	other := fakeauth.New()
	t.Cleanup(other.Close)
	h.run("--face", other.URL, "login", "--no-browser")
	if len(bundleFiles(dir)) != 0 || !strings.Contains(h.stderr, "stored secrets bundles of "+h.srv.URL+" were deleted (1)") {
		t.Fatalf("bundles kept after a sign-in elsewhere: %v\n%s", bundleFiles(dir), h.stderr)
	}
}
