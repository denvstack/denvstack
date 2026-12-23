package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/devicekey"
	"github.com/denvstack/denvstack/internal/protector"
	"github.com/denvstack/denvstack/internal/sshkey"
	"github.com/denvstack/denvstack/internal/testutil/fakeauth"
	"github.com/denvstack/denvstack/internal/wgkey"
)

// unifiedHarness is a face with the unified device switched on in both
// services, as no face is today.
func unifiedHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.srv.Unified, h.srv.DeveloperDevices = true, true
	h.goos = "darwin"
	return h
}

// openSealed opens a file sealed to the device recipient, as the client does.
func (h *harness) openSealed(name string) string {
	h.t.Helper()
	p := &protector.FileProtector{Path: filepath.Join(h.dir, config.FileDeviceKey),
		Passphrase: func(string, bool) (string, error) { return h.pass, nil }}
	idStr, err := p.Load()
	if err != nil {
		h.t.Fatal(err)
	}
	id, err := devicekey.Parse(idStr)
	if err != nil {
		h.t.Fatal(err)
	}
	sealed, err := os.ReadFile(filepath.Join(h.dir, name))
	if err != nil {
		h.t.Fatal(err)
	}
	out, err := devicekey.Open(id, sealed)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(out)
}

func (h *harness) sshDir() string { return filepath.Join(h.home, ".ssh") }

// privateMaterial returns every private value the unified device holds on
// this computer: the WireGuard private key, the SSH passphrase and the body
// lines of the SSH private key file.
func (h *harness) privateMaterial() []string {
	h.t.Helper()
	var out []string
	if exists(filepath.Join(h.dir, config.FileWGKey)) {
		out = append(out, h.openSealed(config.FileWGKey))
	}
	if exists(filepath.Join(h.dir, config.FileSSHPassphrase)) {
		out = append(out, h.openSealed(config.FileSSHPassphrase))
	}
	if c := h.cfg(); c.SSHKeyFile != "" {
		if pemBytes, err := os.ReadFile(c.SSHKeyFile); err == nil {
			for _, l := range strings.Split(string(pemBytes), "\n") {
				if len(l) > 40 && !strings.HasPrefix(l, "-----") {
					out = append(out, l)
				}
			}
		}
	}
	return out
}

// noPrivateIn fails when text holds any private value.
func (h *harness) noPrivateIn(what, text string, private []string) {
	h.t.Helper()
	if len(private) == 0 {
		h.t.Fatal("no private material to look for")
	}
	for _, p := range private {
		if p != "" && strings.Contains(text, p) {
			h.t.Fatalf("%s holds private key material", what)
		}
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// --- login ---

// A face that does not answer `unified_device` (every face today): the
// sign-in works as in 0.3.2, nothing of the extra keys is kept, and the
// client says so plainly.
func TestLoginOlderFaceKeepsNothing(t *testing.T) {
	h := newHarness(t)
	h.mustLogin()
	if got := listDir(t, h.dir); strings.Join(got, ",") != "config.toml,device-key.age,session.age,session.lock" &&
		strings.Join(got, ",") != "config.toml,device-key.age,session.age" {
		t.Fatalf("configuration directory holds %v", got)
	}
	if exists(h.sshDir()) {
		t.Fatal("~/.ssh was created for a face that registered no key")
	}
	c := h.cfg()
	if c.WGPublicKey != "" || c.SSHPublicKey != "" || c.Registers != "" || c.SSHKeyFile != "" {
		t.Fatalf("configuration records keys that were not registered: %+v", c)
	}
	for _, want := range []string{"Signed in: device 7", "No VPN key and no Git SSH key were registered", "Only the secrets sign-in is set up"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, h.stdout)
		}
	}
	for _, not := range []string{"VPN key registered", "Git SSH key registered", "passkey", "denvstack vpn setup"} {
		if strings.Contains(h.stdout, not) {
			t.Fatalf("output claims %q on a face that registered nothing:\n%s", not, h.stdout)
		}
	}
	// The setup commands say what to do instead of calling the face.
	if code := h.run("vpn", "setup"); code != ExitUsage || !strings.Contains(h.stderr, "no VPN key") {
		t.Fatalf("vpn setup: exit %d: %s", code, h.stderr)
	}
	if code := h.run("ssh", "setup"); code != ExitUsage || !strings.Contains(h.stderr, "no Git SSH key") {
		t.Fatalf("ssh setup: exit %d: %s", code, h.stderr)
	}
	if code := h.run("vpn", "status"); code != 0 || !strings.Contains(h.stdout, "VPN key:         none") {
		t.Fatalf("vpn status: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	if code := h.run("ssh", "status"); code != 0 || !strings.Contains(h.stdout, "Key:             none") {
		t.Fatalf("ssh status: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	if n := count(h.srv.Paths, "POST /api/cluster/developer-devices/enrol") + count(h.srv.Paths, "GET /api/cluster/developer-devices/config"); n != 0 {
		t.Fatalf("the face was asked %d times with no key registered", n)
	}
}

// --secrets-only: the age key only. Nothing is made and nothing is sent,
// even on a face that would register the keys.
func TestLoginSecretsOnly(t *testing.T) {
	h := unifiedHarness(t)
	if code := h.login("--secrets-only"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if _, ok := h.srv.LastCode["wg_public_key"]; ok {
		t.Fatal("a VPN key was sent")
	}
	if _, ok := h.srv.LastCode["ssh_public_key"]; ok {
		t.Fatal("an SSH key was sent")
	}
	if exists(h.sshDir()) || exists(filepath.Join(h.dir, config.FileWGKey)) {
		t.Fatal("a key was made")
	}
	if strings.Contains(h.stdout, "VPN") || strings.Contains(h.stdout, "Git") {
		t.Fatalf("output speaks of keys that were not offered:\n%s", h.stdout)
	}
	if c := h.cfg(); c.Registers != "secrets" || c.WGPublicKey != "" {
		t.Fatalf("config %+v", c)
	}
	if code := h.run("vpn", "setup"); code != ExitUsage {
		t.Fatalf("vpn setup exit %d", code)
	}
}

func TestLoginRegistersBothKeys(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	c := h.cfg()
	body := h.srv.LastCode
	if !wgkey.Valid(body["wg_public_key"]) || body["wg_public_key"] != c.WGPublicKey {
		t.Fatalf("wg_public_key sent %q, stored %q", body["wg_public_key"], c.WGPublicKey)
	}
	if body["ssh_public_key"] != c.SSHPublicKey || len(strings.Fields(body["ssh_public_key"])) != 2 ||
		!strings.HasPrefix(body["ssh_public_key"], "ssh-ed25519 ") {
		t.Fatalf("ssh_public_key sent %q", body["ssh_public_key"])
	}
	if c.Registers != "secrets,vpn,git_ssh" || c.KeysApprovedAt == "" || c.SSHKeyType != sshkey.TypeEd25519 {
		t.Fatalf("config %+v", c)
	}
	key := filepath.Join(h.sshDir(), "denvstack_"+faceSlug(h.srv.URL)+"_ed25519")
	if c.SSHKeyFile != key {
		t.Fatalf("key file %q, want %q", c.SSHKeyFile, key)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{
			key: 0o600, key + ".pub": 0o644, h.sshDir(): 0o700,
			filepath.Join(h.dir, config.FileWGKey):         0o600,
			filepath.Join(h.dir, config.FileSSHPassphrase): 0o600,
			filepath.Join(h.dir, config.FileConfig):        0o600,
		} {
			if got := mode(t, path); got != want {
				t.Errorf("%s mode %v, want %v", path, got, want)
			}
		}
	}
	// The stored private halves are the registered keys.
	priv := h.openSealed(config.FileWGKey)
	if pub, err := wgkey.Public(priv); err != nil || pub != c.WGPublicKey {
		t.Fatal("the sealed VPN key is not the registered one")
	}
	pemBytes, _ := os.ReadFile(key)
	if err := sshkey.CheckPrivate(pemBytes, h.openSealed(config.FileSSHPassphrase), c.SSHPublicKey); err != nil {
		t.Fatal(err)
	}
	if sshkey.CheckPrivate(pemBytes, "", c.SSHPublicKey) == nil {
		t.Fatal("the SSH key file is not encrypted")
	}
	wgFP, _ := wgkey.Fingerprint(c.WGPublicKey)
	for _, want := range []string{"VPN key:         " + wgFP, "Git SSH key:     " + c.SSHFingerprint + " (ssh-ed25519)",
		"will ask for a passkey", "VPN key registered. Next: `denvstack vpn setup`.", "Git SSH key registered. Next: `denvstack ssh setup`."} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, h.stdout)
		}
	}
	// No private value in any output or in a file that is not its own.
	private := h.privateMaterial()
	h.noPrivateIn("the output", h.all.String(), private)
	raw, _ := os.ReadFile(filepath.Join(h.dir, config.FileConfig))
	h.noPrivateIn("config.toml", string(raw), private)
	pub, _ := os.ReadFile(key + ".pub")
	h.noPrivateIn("the .pub file", string(pub), private)
	for _, s := range h.srv.LastCode {
		h.noPrivateIn("the request", s, private)
	}
	// A second sign-in offers the same keys and writes nothing new.
	before, _ := os.ReadFile(key)
	h.mustLogin()
	after, _ := os.ReadFile(key)
	if h.srv.LastCode["wg_public_key"] != c.WGPublicKey || h.srv.LastCode["ssh_public_key"] != c.SSHPublicKey || !bytes.Equal(before, after) {
		t.Fatal("the second sign-in did not offer the same keys")
	}
	if code := h.run("device"); code != 0 || !strings.Contains(h.stdout, "VPN key:         "+wgFP+", registered") ||
		!strings.Contains(h.stdout, "Git SSH key:     "+c.SSHFingerprint) {
		t.Fatalf("device:\n%s", h.stdout)
	}
	if code := h.run("whoami"); code != 0 || !strings.Contains(h.stdout, "Registers:       secrets, vpn, git_ssh (approved with a passkey)") {
		t.Fatalf("whoami:\n%s%s", h.stdout, h.stderr)
	}
}

func TestLoginKeyRefusals(t *testing.T) {
	for code, want := range map[string]string{
		"invalid_wg_public_key":    "refused this computer's VPN key",
		"invalid_ssh_public_key":   "refused this computer's Git SSH key",
		"unsupported_ssh_key_type": "accepts only ed25519 SSH keys",
	} {
		h := unifiedHarness(t)
		h.srv.CodeError = code
		if exit := h.login(); exit != ExitError || !strings.Contains(h.stderr, want) {
			t.Fatalf("%s: exit %d: %s", code, exit, h.stderr)
		}
		if strings.Count(strings.TrimSpace(h.stderr), "\n") != 0 {
			t.Fatalf("%s: more than one line:\n%s", code, h.stderr)
		}
		if exists(h.sshDir()) || exists(filepath.Join(h.dir, config.FileWGKey)) {
			t.Fatalf("%s: a key was kept after the refusal", code)
		}
	}
}

func TestLoginApprovedWithoutPasskey(t *testing.T) {
	h := unifiedHarness(t)
	h.srv.ApproveWithoutPasskey = true
	h.mustLogin()
	if !strings.Contains(h.stdout, "The approval was not made with a passkey") || strings.Contains(h.stdout, "Next: `denvstack vpn setup`") {
		t.Fatalf("output:\n%s", h.stdout)
	}
	if code := h.run("vpn", "setup"); code != ExitDenied || !strings.Contains(h.stderr, "approve with a passkey") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

// A key file at the SSH key's path that this client did not write is never
// overwritten; the sign-in goes on without a Git key.
func TestLoginDoesNotOverwriteAnExistingKeyFile(t *testing.T) {
	h := unifiedHarness(t)
	theirs := filepath.Join(h.sshDir(), "denvstack_"+faceSlug(h.srv.URL)+"_ed25519")
	_ = os.MkdirAll(h.sshDir(), 0o700)
	if err := os.WriteFile(theirs, []byte("someone else's file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.mustLogin()
	if _, sent := h.srv.LastCode["ssh_public_key"]; sent {
		t.Fatal("an SSH key was offered although its file could not be written")
	}
	if data, _ := os.ReadFile(theirs); string(data) != "someone else's file\n" {
		t.Fatal("the existing file was changed")
	}
	if !strings.Contains(h.stderr, "was left alone") || !strings.Contains(h.stdout, "No Git SSH key was registered") ||
		!strings.Contains(h.stdout, "VPN key registered") {
		t.Fatalf("output:\n%s\n%s", h.stdout, h.stderr)
	}
}

// --- vpn setup ---

func (h *harness) confPath() string {
	return filepath.Join(h.dir, config.DirVPN, "denvstack-"+faceSlug(h.srv.URL)+".conf")
}

func TestVPNSetupWritesTheConfiguration(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(h.srv.EnrolBodies) != 1 || h.srv.EnrolBodies[0] != "" {
		t.Fatalf("enrol must have no body: %q", h.srv.EnrolBodies)
	}
	path := h.confPath()
	priv := h.openSealed(config.FileWGKey)
	want := "[Interface]\nPrivateKey = " + priv + "\nAddress = 100.72.0.10/32\nMTU = 1380\n\n[Peer]\nPublicKey = " +
		h.srv.ServerWGKey + "\nEndpoint = vpn.example.com:51821\nAllowedIPs = 198.51.100.0/24\nPersistentKeepalive = 25\n"
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("configuration (%v):\n%s", err, bytes.ReplaceAll(got, []byte(priv), []byte("[key]")))
	}
	if runtime.GOOS != "windows" {
		if mode(t, path) != 0o600 || mode(t, filepath.Dir(path)) != 0o700 {
			t.Fatalf("modes %v %v", mode(t, path), mode(t, filepath.Dir(path)))
		}
	}
	for _, s := range []string{"Address:         100.72.0.10", "Endpoint:        vpn.example.com:51821 (standard)",
		"Import tunnel(s) from file", "Mac App Store", path, "denvstack vpn status"} {
		if !strings.Contains(h.stdout, s) {
			t.Fatalf("output lacks %q:\n%s", s, h.stdout)
		}
	}
	h.noPrivateIn("the output", h.all.String(), h.privateMaterial())
	if len(h.cmds) != 0 {
		t.Fatalf("a program was run on macOS: %+v", h.cmds)
	}
	c := h.cfg()
	if c.VPNTunnel == "" || c.VPNConfigFile != path || c.VPNAddress != "100.72.0.10" || c.VPNVariant != "standard" {
		t.Fatalf("config %+v", c)
	}
	// `clean` deletes the file and nothing else.
	if code := h.run("vpn", "clean"); code != 0 || exists(path) || !exists(filepath.Join(h.dir, config.FileWGKey)) {
		t.Fatalf("clean: exit %d", code)
	}
	if h.cfg().VPNConfigFile != "" {
		t.Fatal("clean kept the file name")
	}
}

func TestVPNSetupPerSystem(t *testing.T) {
	// Windows: the same file, the Windows steps, nothing run.
	h := unifiedHarness(t)
	h.goos = "windows"
	h.mustLogin()
	if code := h.run("vpn", "setup"); code != 0 || !strings.Contains(h.stdout, "press Activate") || len(h.cmds) != 0 || !exists(h.confPath()) {
		t.Fatalf("windows: exit %d cmds %v:\n%s%s", code, h.cmds, h.stdout, h.stderr)
	}

	// Linux with NetworkManager: imported, and the file is deleted after it.
	h = unifiedHarness(t)
	h.goos = "linux"
	h.mustLogin()
	linuxConf := filepath.Join(h.dir, config.DirVPN, "denvstack.conf")
	var sawFile bool
	h.execHook = func(c Command) ([]byte, error) {
		sawFile = exists(linuxConf)
		return nil, nil
	}
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatalf("linux: exit %d: %s", code, h.stderr)
	}
	if len(h.cmds) != 1 || h.cmds[0].Name != "/usr/bin/nmcli" ||
		strings.Join(h.cmds[0].Args, " ") != "connection import type wireguard file "+linuxConf {
		t.Fatalf("linux: ran %+v", h.cmds)
	}
	if !sawFile || exists(linuxConf) || exists(filepath.Dir(linuxConf)) || h.cfg().VPNConfigFile != "" {
		t.Fatal("linux: the file must exist for the import and be deleted after it")
	}
	if !strings.Contains(h.stdout, "Imported the tunnel into NetworkManager") || !strings.Contains(h.stdout, "deleted after the import") {
		t.Fatalf("linux:\n%s", h.stdout)
	}

	// NetworkManager refuses: the file stays and the exact commands are given.
	h.cmds = nil
	h.execHook = func(Command) ([]byte, error) { return []byte("not authorized"), os.ErrPermission }
	if code := h.run("vpn", "setup"); code != 0 || !exists(linuxConf) ||
		!strings.Contains(h.stdout, "sudo install -m 600 "+linuxConf+" /etc/wireguard/denvstack.conf") ||
		!strings.Contains(h.stdout, "sudo wg-quick up denvstack") {
		t.Fatalf("linux refused: exit %d:\n%s", code, h.stdout)
	}

	// No NetworkManager, and --no-import: nothing is run.
	h.cmds, h.execHook = nil, nil
	h.missing["nmcli"] = true
	if code := h.run("vpn", "setup"); code != 0 || len(h.cmds) != 0 || !exists(linuxConf) {
		t.Fatalf("linux without nmcli: exit %d cmds %v", code, h.cmds)
	}
	h.missing["nmcli"] = false
	if code := h.run("vpn", "setup", "--no-import"); code != 0 || len(h.cmds) != 0 || !exists(linuxConf) {
		t.Fatalf("linux --no-import: exit %d cmds %v", code, h.cmds)
	}
	if code := h.run("vpn", "setup", "--name", "this-name-is-too-long"); code != ExitUsage {
		t.Fatalf("a 21-character interface name was accepted on Linux (exit %d)", code)
	}
}

func TestVPNSetupVariants(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	if code := h.run("vpn", "setup", "--variant", "restricted"); code != 0 {
		t.Fatalf("restricted: exit %d: %s", code, h.stderr)
	}
	conf, _ := os.ReadFile(h.confPath())
	if !strings.Contains(string(conf), "Endpoint = vpn.example.com:443\n") {
		t.Fatal("restricted: endpoint not the restricted one")
	}
	// https without the relay in the answer.
	if code := h.run("vpn", "setup", "--variant", "https"); code != ExitUnavailable || !strings.Contains(h.stderr, "does not offer VPN over HTTPS") {
		t.Fatalf("https not offered: exit %d: %s", code, h.stderr)
	}
	// https: the existing `vpn https` settings file is written from the
	// answer, and the profile points at the local helper with its MTU.
	h.srv.Set(func(s *fakeauth.Server) { s.Fallback = faceFallback() })
	if code := h.run("vpn", "setup", "--variant", "https"); code != 0 {
		t.Fatalf("https: exit %d: %s", code, h.stderr)
	}
	conf, _ = os.ReadFile(h.confPath())
	if !strings.Contains(string(conf), "Endpoint = 127.0.0.1:51820\n") || !strings.Contains(string(conf), "MTU = 1280\n") {
		t.Fatal("https: endpoint or MTU not the helper's")
	}
	p := loadVPN(t, h.dir)
	if p.Host != "connect.example.com" || p.Target != "192.0.2.20:51821" || p.Source != h.srv.URL {
		t.Fatalf("https: stored %+v", p)
	}
	if !strings.Contains(h.stdout, "denvstack vpn https start --install") {
		t.Fatalf("https:\n%s", h.stdout)
	}
	// The standard variant mentions the relay when the face offers it.
	if code := h.run("vpn", "setup"); code != 0 || !strings.Contains(h.stdout, "--variant https") {
		t.Fatalf("standard with relay:\n%s", h.stdout)
	}
	if code := h.run("vpn", "setup", "--variant", "tcp"); code != ExitUsage {
		t.Fatalf("unknown variant exit %d", code)
	}
}

// Nothing from the face may add a line to the configuration.
func TestVPNSetupRefusesUnsafeValues(t *testing.T) {
	for key, val := range map[string]any{
		"endpoint":          "vpn.example.com:51821\nPostUp = touch /tmp/x",
		"address":           "100.72.0.10\nPostUp = x",
		"allowed_ips":       []string{"198.51.100.0/24\nPostUp = x"},
		"server_public_key": "not a key",
		"dns":               []string{"resolver.example.com"},
	} {
		h := unifiedHarness(t)
		h.mustLogin()
		h.srv.Set(func(s *fakeauth.Server) { s.VPNOverride = map[string]any{key: val} })
		if code := h.run("vpn", "setup"); code != ExitError || !strings.Contains(h.stderr, "cannot be used") {
			t.Fatalf("%s: exit %d: %s", key, code, h.stderr)
		}
		if exists(filepath.Join(h.dir, config.DirVPN)) {
			t.Fatalf("%s: a configuration was written", key)
		}
		if strings.Contains(h.stderr, "PostUp = ") && strings.Contains(h.stderr, "\nPostUp") {
			t.Fatalf("%s: the refusal repeats the injected line break", key)
		}
	}
}

// vpnPartCases is every `vpn.state` and refusal of docs/PROTOCOL.md.
var vpnPartCases = []struct {
	state, err string
	exit       int
	want       string
	keyDeleted bool
}{
	{"not_enabled", "", ExitUnavailable, "has no customer VPN", false},
	{"refused", "vpn_device_limit", ExitDenied, "maximum number of VPN devices", false},
	{"refused", "vpn_suspended", ExitDenied, "VPN access is suspended", false},
	{"refused", "rate_limited", ExitRateLimited, "try `denvstack vpn setup` again later", false},
	{"refused", "wg_key_in_use", ExitDenied, "already on another VPN device", true},
	{"refused", "wg_key_retired", ExitSignIn, "can never be used again", true},
	{"refused", "invalid_wg_public_key", ExitError, "as malformed", true},
	{"refused", "something_new", ExitDenied, "refused a VPN peer", false},
	{"brand_new_state", "", ExitError, "install a newer denvstack", false},
}

func TestVPNSetupEveryState(t *testing.T) {
	for _, tc := range vpnPartCases {
		h := unifiedHarness(t)
		h.mustLogin()
		private := h.privateMaterial()
		h.srv.Set(func(s *fakeauth.Server) { s.VPNState, s.VPNError = tc.state, tc.err })
		code := h.run("vpn", "setup")
		if code != tc.exit || !strings.Contains(h.stderr, tc.want) {
			t.Errorf("%s %s: exit %d (want %d): %s", tc.state, tc.err, code, tc.exit, h.stderr)
		}
		if strings.Count(strings.TrimSpace(h.stderr), "\n") != 0 {
			t.Errorf("%s %s: not one sentence:\n%s", tc.state, tc.err, h.stderr)
		}
		if got := !exists(filepath.Join(h.dir, config.FileWGKey)); got != tc.keyDeleted {
			t.Errorf("%s %s: VPN key deleted = %v, want %v", tc.state, tc.err, got, tc.keyDeleted)
		}
		if tc.keyDeleted && h.cfg().WGPublicKey != "" {
			t.Errorf("%s %s: the configuration still names the dead key", tc.state, tc.err)
		}
		if exists(filepath.Join(h.dir, config.DirVPN)) {
			t.Errorf("%s %s: a configuration was written", tc.state, tc.err)
		}
		// The Git key is a separate part and is untouched.
		if !exists(h.cfg().SSHKeyFile) {
			t.Errorf("%s %s: the SSH key was deleted", tc.state, tc.err)
		}
		h.noPrivateIn("the output", h.all.String(), private)
		// `status` reads the same state without changing the face.
		if tc.state == "refused" || tc.state == "not_enabled" {
			h2 := unifiedHarness(t)
			h2.mustLogin()
			if c := h2.run("vpn", "setup"); c != 0 {
				t.Fatal(h2.stderr)
			}
			h2.srv.Set(func(s *fakeauth.Server) { s.VPNState, s.VPNError = tc.state, tc.err })
			if c := h2.run("vpn", "status"); c != tc.exit || !strings.Contains(h2.stderr, tc.want) ||
				!strings.Contains(h2.stdout, strings.TrimSpace("Face:            "+tc.state+" "+tc.err)) {
				t.Errorf("status %s %s: exit %d: %s\n%s", tc.state, tc.err, c, h2.stderr, h2.stdout)
			}
		}
	}
}

func TestVPNSetupAfterRetiredKeyMakesANewOne(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	old := h.cfg().WGPublicKey
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatal(h.stderr)
	}
	h.srv.Set(func(s *fakeauth.Server) { s.RetiredWG[old] = true })
	if code := h.run("vpn", "setup"); code != ExitSignIn || !strings.Contains(h.stderr, "denvstack login") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if exists(filepath.Join(h.dir, config.FileWGKey)) || exists(filepath.Join(h.dir, config.DirVPN)) {
		t.Fatal("the retired key or its configuration was kept")
	}
	if !strings.Contains(h.stderr, "delete it there") {
		t.Fatalf("the person is not told about the imported tunnel:\n%s", h.stderr)
	}
	h.mustLogin()
	if now := h.cfg().WGPublicKey; now == "" || now == old || h.srv.LastCode["wg_public_key"] != now {
		t.Fatal("the next sign-in did not make a new VPN key")
	}
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatalf("setup with the new key: exit %d: %s", code, h.stderr)
	}
}

func TestVPNTestStageNote(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	off := false
	h.srv.Set(func(s *fakeauth.Server) { s.VPNTest = &off })
	if code := h.run("vpn", "setup"); code != 0 || !strings.Contains(h.stdout, "may not connect until the platform enables it") {
		t.Fatalf("setup:\n%s%s", h.stdout, h.stderr)
	}
	if code := h.run("vpn", "status"); code != 0 || !strings.Contains(h.stdout, "has not switched this computer on yet") {
		t.Fatalf("status:\n%s%s", h.stdout, h.stderr)
	}
}

// wholeCallCases is every refusal of the whole enrol/config call.
var wholeCallCases = []struct {
	code   string
	status int
	exit   int
	want   string
}{
	{"developer_devices_disabled", 503, ExitUnavailable, "the feature is switched off"},
	{"unified_device_not_enabled", 409, ExitUnavailable, "does not register VPN or Git keys"},
	{"no_device_keys", 409, ExitUsage, "neither a VPN key nor a Git SSH key"},
	{"passkey_approval_required", 403, ExitDenied, "approve with a passkey"},
	{"approval_required", 409, ExitSignIn, "must be approved again"},
	{"rate_limited", 429, ExitRateLimited, "wait a minute"},
	{"auth_unavailable", 503, ExitUnavailable, "try again in a minute"},
	{"device_auth_disabled", 503, ExitUnavailable, "not switched on"},
	{"device_session_required", 401, ExitSignIn, "run `denvstack login`"},
	{"invalid_token", 401, ExitSignIn, "run `denvstack login`"},
	{"unexpected_body", 400, ExitError, "fault in this client"},
	{"device_revoked", 401, ExitDevice, "has been revoked"},
	{"device_expired", 401, ExitDevice, "90 days without use"},
	{"device_suspended", 401, ExitDevice, "is suspended"},
	{"device_session_expired", 401, ExitSignIn, "12-hour device session has ended"},
	{"developer_profile_role", 401, ExitDenied, "no longer Developer"},
	{"developer_profile_mfa_missing", 401, ExitDenied, "no longer has a second factor"},
	{"account_inactive", 401, ExitDevice, "not active"},
}

func TestWholeCallRefusalsAndWipeRules(t *testing.T) {
	for _, tc := range wholeCallCases {
		for _, cmd := range [][]string{{"vpn", "setup"}, {"ssh", "setup", "--no-agent"}, {"vpn", "status"}, {"ssh", "status"}} {
			name := tc.code + " on " + strings.Join(cmd, " ")
			h := unifiedHarness(t)
			h.mustLogin()
			c := h.cfg()
			keyFile := c.SSHKeyFile
			private := h.privateMaterial()
			// The person's own SSH configuration, which must survive.
			own := "Host mine\n  User me\n"
			if err := os.WriteFile(filepath.Join(h.sshDir(), "config"), []byte(own), 0o600); err != nil {
				t.Fatal(err)
			}
			if code := h.run("vpn", "setup"); code != 0 {
				t.Fatal(h.stderr)
			}
			if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
				t.Fatal(h.stderr)
			}
			h.srv.Set(func(s *fakeauth.Server) { s.EnrolError, s.EnrolStatus, s.RemovedReason = tc.code, tc.status, "" })
			code := h.run(cmd...)
			if code != tc.exit || !strings.Contains(h.stderr, tc.want) {
				t.Errorf("%s: exit %d (want %d): %s", name, code, tc.exit, h.stderr)
				continue
			}
			last := strings.TrimSpace(h.stderr)
			if i := strings.LastIndex(last, "\ndenvstack: "); i >= 0 {
				last = last[i+1:]
			}
			if strings.Contains(last, "\n") || strings.Contains(h.stderr, "{") {
				t.Errorf("%s: not one sentence, or raw JSON:\n%s", name, h.stderr)
			}
			h.noPrivateIn("the output", h.all.String(), private)

			after := h.cfg()
			sshCfg, _ := os.ReadFile(filepath.Join(h.sshDir(), "config"))
			hasWG := exists(filepath.Join(h.dir, config.FileWGKey))
			hasSSH := exists(keyFile) && exists(filepath.Join(h.dir, config.FileSSHPassphrase))
			hasConf := exists(filepath.Join(h.dir, config.DirVPN))
			hasBlock := strings.Contains(string(sshCfg), "# BEGIN denvstack")
			if !strings.HasPrefix(string(sshCfg), own) {
				t.Errorf("%s: the person's own SSH configuration was changed:\n%s", name, sshCfg)
			}
			switch {
			case wipeDevice[tc.code]:
				// Everything goes with the device key.
				if hasWG || hasSSH || hasConf || hasBlock || exists(keyFile+".pub") || hasSession(h.dir) ||
					exists(filepath.Join(h.dir, config.FileDeviceKey)) || after.HasDevice() || after.WGPublicKey != "" || after.SSHPublicKey != "" {
					t.Errorf("%s: wipe incomplete: wg=%v ssh=%v conf=%v block=%v cfg=%+v", name, hasWG, hasSSH, hasConf, hasBlock, after)
				}
				if string(sshCfg) != own {
					t.Errorf("%s: the SSH configuration is not back to the person's own:\n%q", name, sshCfg)
				}
			case retireWG[tc.code]:
				// The peer is gone for good: the VPN key and its file go,
				// the SSH key and the device key stay.
				if hasWG || hasConf || !hasSSH || !hasBlock || !after.HasDevice() || after.WGPublicKey != "" {
					t.Errorf("%s: wg=%v conf=%v ssh=%v block=%v", name, hasWG, hasConf, hasSSH, hasBlock)
				}
				if tc.code != "approval_required" && hasSession(h.dir) {
					t.Errorf("%s: the session was kept", name)
				}
			default:
				if !hasWG || !hasSSH || !hasConf || !hasBlock || !after.HasDevice() {
					t.Errorf("%s: something was deleted: wg=%v ssh=%v conf=%v block=%v", name, hasWG, hasSSH, hasConf, hasBlock)
				}
				if wipeSession[tc.code] == hasSession(h.dir) {
					t.Errorf("%s: session kept = %v", name, hasSession(h.dir))
				}
			}
		}
	}
}

func TestApprovalRequiredNamesTheReason(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) {
		s.EnrolError, s.EnrolStatus, s.RemovedReason = "approval_required", 409, "two_factor_reset"
	})
	if code := h.run("vpn", "setup"); code != ExitSignIn || !strings.Contains(h.stderr, "(reason: two factor reset)") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	// Server text that is not a plain code is never shown.
	h = unifiedHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) {
		s.EnrolError, s.EnrolStatus, s.RemovedReason = "approval_required", 409, "<b>see http://evil.example</b>"
	})
	if code := h.run("ssh", "setup"); code != ExitSignIn || strings.Contains(h.stderr, "evil") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

// A face older than the routes answers 404 with no body: nothing changes.
func TestOlderFaceWithoutTheRoutes(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	h.srv.Set(func(s *fakeauth.Server) { s.NoDeveloperDeviceRoutes = true })
	for _, cmd := range [][]string{{"vpn", "setup"}, {"ssh", "setup"}, {"vpn", "status"}, {"ssh", "status"}} {
		if code := h.run(cmd...); code != ExitUnavailable || !strings.Contains(h.stderr, "older than the feature") {
			t.Fatalf("%v: exit %d: %s", cmd, code, h.stderr)
		}
	}
	if !hasSession(h.dir) || !exists(filepath.Join(h.dir, config.FileWGKey)) || !exists(h.cfg().SSHKeyFile) {
		t.Fatal("something was deleted")
	}
}

func TestLogoutForgetDeviceWipesEverything(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	own := "Host mine\n  User me\n"
	_ = os.WriteFile(filepath.Join(h.sshDir(), "config"), []byte(own), 0o600)
	key := h.cfg().SSHKeyFile
	// A file of the person's own in ~/.ssh is never touched.
	mine := filepath.Join(h.sshDir(), "id_ed25519")
	_ = os.WriteFile(mine, []byte("mine\n"), 0o600)
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatal(h.stderr)
	}
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	h.cmds = nil
	if code := h.run("logout", "--forget-device"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if got := listDir(t, h.dir); strings.Join(got, ",") != "config.toml" && strings.Join(got, ",") != "config.toml,session.lock" {
		t.Fatalf("configuration directory still holds %v", got)
	}
	if got := listDir(t, h.sshDir()); strings.Join(got, ",") != "config,id_ed25519" {
		t.Fatalf("~/.ssh holds %v", got)
	}
	if data, _ := os.ReadFile(filepath.Join(h.sshDir(), "config")); string(data) != own {
		t.Fatalf("SSH configuration:\n%q", data)
	}
	if !strings.Contains(h.stdout, "Deleted this computer's VPN key, its Git SSH key and the SSH host entry") ||
		!strings.Contains(h.stderr, "delete it there") {
		t.Fatalf("output:\n%s%s", h.stdout, h.stderr)
	}
	// The key is taken out of the agent too (by its public file, before it is deleted).
	if len(h.cmds) != 1 || h.cmds[0].Name != "/usr/bin/ssh-add" || strings.Join(h.cmds[0].Args, " ") != "-d "+key+".pub" {
		t.Fatalf("ran %+v", h.cmds)
	}
	c := h.cfg()
	if c.WGPublicKey != "" || c.SSHPublicKey != "" || c.VPNTunnel != "" || c.SSHConfigWritten != "" || c.HasDevice() {
		t.Fatalf("config %+v", c)
	}
}

func TestSwitchingFaceDeletesTheOtherFacesKeys(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	oldKey, oldWG := h.cfg().SSHKeyFile, h.cfg().WGPublicKey
	other := fakeauth.New()
	t.Cleanup(other.Close)
	other.Unified, other.DeveloperDevices = true, true
	h.srv = other
	h.mustLogin()
	c := h.cfg()
	if exists(oldKey) || c.SSHKeyFile == oldKey || c.WGPublicKey == oldWG || c.WGPublicKey == "" || !exists(c.SSHKeyFile) {
		t.Fatalf("keys not replaced for the new face: %+v", c)
	}
	if !strings.Contains(h.stderr, "are deleted") {
		t.Fatalf("no warning:\n%s", h.stderr)
	}
}

// --- ssh ---

func TestSSHSetupWritesTheManagedBlock(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	cfgPath := filepath.Join(h.sshDir(), "config")
	own := "# mine\nHost *\n  ServerAliveInterval 30\n"
	if err := os.WriteFile(cfgPath, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("ssh", "setup"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	face := faceHost(h.srv.URL)
	block := "# BEGIN denvstack " + face + " (managed by denvstack; do not edit)\n" +
		"Host git.example.com\n  HostName git.example.com\n  Port 2222\n  User git\n" +
		"  IdentityFile ~/.ssh/denvstack_" + faceSlug(h.srv.URL) + "_ed25519\n" +
		"  IdentitiesOnly yes\n  IgnoreUnknown UseKeychain\n  UseKeychain yes\n  AddKeysToAgent yes\n" +
		"# END denvstack " + face + "\n"
	got, _ := os.ReadFile(cfgPath)
	if string(got) != own+"\n"+block {
		t.Fatalf("SSH configuration:\n%s", got)
	}
	// macOS: ssh-add with the keychain option, the passphrase only through the helper.
	if len(h.cmds) != 1 || h.cmds[0].Name != "/usr/bin/ssh-add" ||
		strings.Join(h.cmds[0].Args, " ") != "--apple-use-keychain "+h.cfg().SSHKeyFile {
		t.Fatalf("ran %+v", h.cmds)
	}
	env := strings.Join(h.cmds[0].Env, "\n")
	for _, want := range []string{"SSH_ASKPASS=/opt/denvstack/denvstack", "SSH_ASKPASS_REQUIRE=force", askpassAddrEnv + "=127.0.0.1:", askpassNonceEnv + "="} {
		if !strings.Contains(env, want) {
			t.Fatalf("ssh-add environment lacks %q", want)
		}
	}
	private := h.privateMaterial()
	h.noPrivateIn("the ssh-add command", env+strings.Join(h.cmds[0].Args, " "), private)
	h.noPrivateIn("the output", h.all.String(), private)
	h.noPrivateIn("the SSH configuration", string(got), private)
	for _, want := range []string{"on your Git account until ", "written to " + cfgPath + " for git.example.com (port 2222, user git)",
		"login keychain", "only through the DenvStack VPN", "ssh -T git@git.example.com"} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, h.stdout)
		}
	}
	// A second run changes nothing; a changed answer replaces the block in place.
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 || !strings.Contains(h.stdout, "already in") {
		t.Fatalf("second run:\n%s%s", h.stdout, h.stderr)
	}
	again, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(again, got) {
		t.Fatal("the second run changed the file")
	}
	_ = os.WriteFile(cfgPath, append(again, []byte("\nHost after\n  User z\n")...), 0o600)
	h.srv.Set(func(s *fakeauth.Server) { s.GitOverride = map[string]any{"port": 2022} })
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	final, _ := os.ReadFile(cfgPath)
	if string(final) != own+"\n"+strings.Replace(block, "Port 2222", "Port 2022", 1)+"\nHost after\n  User z\n" {
		t.Fatalf("replace in place:\n%s", final)
	}
	if runtime.GOOS != "windows" && mode(t, cfgPath) != 0o600 {
		t.Fatalf("mode %v", mode(t, cfgPath))
	}
}

func TestSSHSetupRefusesUnsafeValues(t *testing.T) {
	for key, val := range map[string]any{
		"host": "git.example.com\n  ProxyCommand sh -c 'x'",
		"user": "git\nProxyCommand x",
		"port": 0,
	} {
		h := unifiedHarness(t)
		h.mustLogin()
		h.srv.Set(func(s *fakeauth.Server) { s.GitOverride = map[string]any{key: val} })
		if code := h.run("ssh", "setup", "--no-agent"); code != ExitError {
			t.Fatalf("%s: exit %d: %s", key, code, h.stderr)
		}
		if exists(filepath.Join(h.sshDir(), "config")) {
			t.Fatalf("%s: the SSH configuration was written", key)
		}
	}
}

func TestSSHAgentPerSystem(t *testing.T) {
	// Linux without an agent: the key is not loaded and the person is told what to do.
	h := unifiedHarness(t)
	h.goos = "linux"
	h.env["SSH_AUTH_SOCK"] = ""
	h.mustLogin()
	if code := h.run("ssh", "setup"); code != 0 || len(h.cmds) != 0 ||
		!strings.Contains(h.stdout, "not loaded: no SSH agent is running") || !strings.Contains(h.stdout, "denvstack ssh add") {
		t.Fatalf("linux without agent: exit %d cmds %v:\n%s", code, h.cmds, h.stdout)
	}
	// Linux with an agent: plain ssh-add.
	h.env["SSH_AUTH_SOCK"] = "/nonexistent/agent.sock"
	if code := h.run("ssh", "add"); code != 0 || len(h.cmds) != 1 || strings.Join(h.cmds[0].Args, " ") != h.cfg().SSHKeyFile {
		t.Fatalf("linux add: exit %d cmds %+v: %s", code, h.cmds, h.stderr)
	}
	// Windows: ssh-add fails (agent service stopped): the exact fix is named,
	// and the passphrase is not in the message even if ssh-add echoed it.
	h = unifiedHarness(t)
	h.goos = "windows"
	h.env["SSH_AUTH_SOCK"] = ""
	h.mustLogin()
	pass := h.openSealed(config.FileSSHPassphrase)
	h.execHook = func(Command) ([]byte, error) {
		return []byte("Error connecting to agent: " + pass + "\nmore"), os.ErrNotExist
	}
	if code := h.run("ssh", "setup"); code != 0 || !strings.Contains(h.stdout, "Start-Service ssh-agent") ||
		!strings.Contains(h.stdout, "Error connecting to agent: [hidden]") {
		t.Fatalf("windows: exit %d:\n%s", code, h.stdout)
	}
	h.noPrivateIn("the output", h.all.String(), h.privateMaterial())
	if code := h.run("ssh", "add"); code != ExitError || !strings.Contains(h.stderr, "Start-Service ssh-agent") {
		t.Fatalf("windows add: exit %d: %s", code, h.stderr)
	}
	// No OpenSSH at all.
	h.missing["ssh-add"] = true
	if code := h.run("ssh", "setup"); code != 0 || !strings.Contains(h.stdout, "`ssh-add` was not found") {
		t.Fatalf("no ssh-add:\n%s", h.stdout)
	}
}

// gitPartCases is every `git_ssh.state` of docs/PROTOCOL.md.
var gitPartCases = []struct {
	state, err string
	exit       int
	want       string
	keyDeleted bool
}{
	{"not_configured", "", ExitUnavailable, "has no Git service for device keys", false},
	{"no_gitlab_account", "", ExitDenied, "no Git account on this face yet", false},
	{"expired", "approval_expired", ExitSignIn, "older than the Git key's lifetime", false},
	{"refused", "ssh_key_in_use_elsewhere", ExitDenied, "Another Git account already holds this SSH key", true},
	{"refused", "something_new", ExitDenied, "refused this computer's SSH key", false},
	{"unavailable", "", ExitUnavailable, "did not answer", false},
	{"brand_new_state", "", ExitError, "install a newer denvstack", false},
}

func TestSSHSetupAndStatusEveryState(t *testing.T) {
	for _, tc := range gitPartCases {
		h := unifiedHarness(t)
		h.mustLogin()
		key := h.cfg().SSHKeyFile
		private := h.privateMaterial()
		h.srv.Set(func(s *fakeauth.Server) { s.GitState, s.GitError = tc.state, tc.err })
		// status first (it must not delete anything except by the wipe rules)
		if code := h.run("ssh", "status"); code != ExitUsage || !strings.Contains(h.stderr, "no VPN peer and no Git key on the face yet") {
			t.Errorf("%s: status before enrol: exit %d: %s", tc.state, code, h.stderr)
		}
		code := h.run("ssh", "setup", "--no-agent")
		if code != tc.exit || !strings.Contains(h.stderr, tc.want) {
			t.Errorf("%s %s: exit %d (want %d): %s", tc.state, tc.err, code, tc.exit, h.stderr)
		}
		if strings.Count(strings.TrimSpace(h.stderr), "\n") != 0 {
			t.Errorf("%s: not one sentence:\n%s", tc.state, h.stderr)
		}
		if exists(filepath.Join(h.sshDir(), "config")) {
			t.Errorf("%s: a host entry was written", tc.state)
		}
		if got := !exists(key); got != tc.keyDeleted {
			t.Errorf("%s %s: key deleted = %v, want %v", tc.state, tc.err, got, tc.keyDeleted)
		}
		// The VPN is a separate part and is untouched.
		if !exists(filepath.Join(h.dir, config.FileWGKey)) {
			t.Errorf("%s: the VPN key was deleted", tc.state)
		}
		h.noPrivateIn("the output", h.all.String(), private)
		if tc.keyDeleted {
			continue
		}
		if code := h.run("ssh", "status"); code != tc.exit || !strings.Contains(h.stderr, tc.want) ||
			!strings.Contains(h.stdout, strings.TrimSpace("Git service:     "+tc.state+" "+tc.err)) {
			t.Errorf("%s: status: exit %d: %s\n%s", tc.state, code, h.stderr, h.stdout)
		}
		h.run("ssh", "status", "--json")
		var j sshStatusJSON
		if err := json.Unmarshal([]byte(h.stdout), &j); err != nil || j.State != tc.state || j.StateError != tc.err ||
			!strings.Contains(j.Explanation, tc.want) || h.stderr != "" {
			t.Errorf("%s: status --json: %v %+v stderr %q", tc.state, err, j, h.stderr)
		}
	}
}

func TestSSHStatus(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	c := h.cfg()
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	enrols := h.srv.EnrolCalls
	if code := h.run("ssh", "status"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, want := range []string{"Key:             ssh-ed25519, " + c.SSHKeyFile, "Fingerprint:     " + c.SSHFingerprint,
		"Registered:      yes, approved ", "Host entry:      git.example.com port 2222 user git", "Git service:     active until "} {
		if !strings.Contains(h.stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, h.stdout)
		}
	}
	if h.srv.EnrolCalls != enrols || h.srv.ConfigCalls == 0 {
		t.Fatal("status must read, not enrol")
	}
	if code := h.run("ssh", "status", "--json"); code != 0 {
		t.Fatal(h.stderr)
	}
	var j sshStatusJSON
	if err := json.Unmarshal([]byte(h.stdout), &j); err != nil || !j.KeyPresent || !j.Registered || !j.HostEntry ||
		j.State != "active" || j.Port != 2222 || j.Fingerprint != c.SSHFingerprint || j.ExpiresAt == "" {
		t.Fatalf("json %v %+v", err, j)
	}
	h.noPrivateIn("the output", h.all.String(), h.privateMaterial())
	// Signed out: the local facts, and the face is not asked.
	if code := h.run("logout"); code != 0 {
		t.Fatal(h.stderr)
	}
	calls := h.srv.ConfigCalls
	if code := h.run("ssh", "status"); code != ExitSignIn || h.srv.ConfigCalls != calls ||
		!strings.Contains(h.stdout, "Registered:      not in a current session") || !strings.Contains(h.stdout, "Git service:     not known") {
		t.Fatalf("signed out: exit %d:\n%s%s", code, h.stdout, h.stderr)
	}
}

// skLine returns a well-formed sk-ssh-ed25519@openssh.com public key line.
func skLine(t *testing.T) string {
	t.Helper()
	blob := ssh.Marshal(struct {
		Type string
		Key  []byte
		App  string
	}{sshkey.TypeEd25519SK, bytes.Repeat([]byte{7}, 32), "ssh:"})
	return sshkey.TypeEd25519SK + " " + base64.StdEncoding.EncodeToString(blob) + " denvstack test"
}

// A security-key SSH key is made only on explicit choice, by the system's
// ssh-keygen, and needs a new sign-in to be registered.
func TestSSHSecurityKey(t *testing.T) {
	h := unifiedHarness(t)
	h.mustLogin()
	if h.cfg().SSHKeyType != sshkey.TypeEd25519 {
		t.Fatal("the default key must be a plain ed25519 key")
	}
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	old := h.cfg().SSHKeyFile
	line := skLine(t)
	h.cmds = nil
	h.execHook = func(c Command) ([]byte, error) {
		if c.Name != "/usr/bin/ssh-keygen" {
			return nil, nil
		}
		path := c.Args[len(c.Args)-1]
		_ = os.WriteFile(path, []byte("key handle, useless without the security key\n"), 0o600)
		return nil, os.WriteFile(path+".pub", []byte(line+"\n"), 0o644)
	}
	if code := h.run("ssh", "setup", "--security-key"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	var keygen *Command
	for i := range h.cmds {
		if h.cmds[i].Name == "/usr/bin/ssh-keygen" {
			keygen = &h.cmds[i]
		}
	}
	skPath := filepath.Join(h.sshDir(), "denvstack_"+faceSlug(h.srv.URL)+"_ed25519_sk")
	if keygen == nil || !keygen.Interactive || !strings.Contains(strings.Join(keygen.Args, " "), "-t ed25519-sk") || keygen.Args[len(keygen.Args)-1] != skPath {
		t.Fatalf("ssh-keygen call %+v", h.cmds)
	}
	c := h.cfg()
	if c.SSHKeyType != sshkey.TypeEd25519SK || c.SSHKeyFile != skPath || c.HasRegistered("git_ssh") || !c.HasRegistered("vpn") {
		t.Fatalf("config %+v", c)
	}
	if exists(old) || exists(filepath.Join(h.dir, config.FileSSHPassphrase)) {
		t.Fatal("the software key or its passphrase was kept")
	}
	if data, _ := os.ReadFile(filepath.Join(h.sshDir(), "config")); strings.Contains(string(data), "BEGIN denvstack") {
		t.Fatal("the host entry of the old key was kept")
	}
	if !strings.Contains(h.stdout, "It is not registered yet: run `denvstack login`") {
		t.Fatalf("output:\n%s", h.stdout)
	}
	if code := h.run("ssh", "setup"); code != ExitSignIn || !strings.Contains(h.stderr, "not registered") {
		t.Fatalf("setup before the new sign-in: exit %d: %s", code, h.stderr)
	}
	// The next sign-in registers it; setup then needs no agent.
	h.mustLogin()
	if got := h.srv.LastCode["ssh_public_key"]; got != strings.Join(strings.Fields(line)[:2], " ") {
		t.Fatalf("sent %q", got)
	}
	if !strings.Contains(h.stdout, "(sk-ssh-ed25519@openssh.com)") {
		t.Fatalf("login output:\n%s", h.stdout)
	}
	h.cmds, h.execHook = nil, nil
	if code := h.run("ssh", "setup"); code != 0 || len(h.cmds) != 0 || !strings.Contains(h.stdout, "asked for a touch") {
		t.Fatalf("setup: exit %d cmds %v:\n%s%s", code, h.cmds, h.stdout, h.stderr)
	}
	data, _ := os.ReadFile(filepath.Join(h.sshDir(), "config"))
	if !strings.Contains(string(data), "  IdentityFile ~/.ssh/denvstack_"+faceSlug(h.srv.URL)+"_ed25519_sk\n") {
		t.Fatalf("host entry:\n%s", data)
	}
	// ssh-keygen fails (no security key plugged in): nothing changes.
	h2 := unifiedHarness(t)
	h2.mustLogin()
	h2.execHook = func(Command) ([]byte, error) { return nil, os.ErrNotExist }
	if code := h2.run("ssh", "setup", "--security-key"); code != ExitError || h2.cfg().SSHKeyType != sshkey.TypeEd25519 || !exists(h2.cfg().SSHKeyFile) {
		t.Fatalf("failed ssh-keygen: exit %d: %s", code, h2.stderr)
	}
}

// --- vpn status ---

func TestVPNStatusChecksTheTunnel(t *testing.T) {
	h := unifiedHarness(t)
	h.srv.VPNDNS = []string{"198.51.100.53"}
	h.mustLogin()
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatal(h.stderr)
	}
	conf := h.confPath()
	// Not connected: the file stays.
	if code := h.run("vpn", "status"); code != 0 || !exists(conf) ||
		!strings.Contains(h.stdout, "Connection:      not connected: no network interface holds 100.72.0.10") ||
		!strings.Contains(h.stdout, "Face:            active") || len(h.probed) != 0 {
		t.Fatalf("not connected: exit %d:\n%s%s", code, h.stdout, h.stderr)
	}
	// Another address on an interface is not the tunnel.
	h.ifaces = []IfaceAddr{{Interface: "en0", Addr: mustAddr("192.0.2.9")}}
	if h.run("vpn", "status"); !strings.Contains(h.stdout, "not connected") {
		t.Fatalf("other address:\n%s", h.stdout)
	}
	// Connected and the tunnel-only address answers: the written file is deleted (D26).
	h.ifaces = append(h.ifaces, IfaceAddr{Interface: "utun7", Addr: mustAddr("100.72.0.10")})
	if code := h.run("vpn", "status"); code != 0 || exists(conf) || exists(filepath.Dir(conf)) ||
		!strings.Contains(h.stdout, "connected: utun7 holds 100.72.0.10 and 198.51.100.53:53 inside the VPN answers") ||
		!strings.Contains(h.stdout, "the written configuration file was deleted") {
		t.Fatalf("connected: exit %d:\n%s%s", code, h.stdout, h.stderr)
	}
	if len(h.probed) != 1 || h.probed[0] != "198.51.100.53:53" || h.cfg().VPNConfigFile != "" {
		t.Fatalf("probed %v", h.probed)
	}
	// Interface up but no data: the handshake-without-data case is explained.
	h.probeErr = os.ErrDeadlineExceeded
	if code := h.run("vpn", "status", "--json"); code != 0 {
		t.Fatal(h.stderr)
	}
	var j vpnDeviceStatusJSON
	if err := json.Unmarshal([]byte(h.stdout), &j); err != nil || !j.Connected || j.Reachable == nil || *j.Reachable ||
		j.Interface != "utun7" || j.State != "active" || !strings.Contains(j.Explanation, "--variant https") {
		t.Fatalf("json %v %+v", err, j)
	}
	h.noPrivateIn("the output", h.all.String(), h.privateMaterial())
	// A face that names no tunnel-only address: said, not guessed.
	h.srv.Set(func(s *fakeauth.Server) { s.VPNDNS = nil })
	h2 := unifiedHarness(t)
	h2.mustLogin()
	h2.run("vpn", "setup")
	h2.ifaces = []IfaceAddr{{Interface: "wg0", Addr: mustAddr("100.72.0.10")}}
	if code := h2.run("vpn", "status"); code != 0 || !strings.Contains(h2.stdout, "whether data passes was not checked") || len(h2.probed) != 0 {
		t.Fatalf("no probe address:\n%s", h2.stdout)
	}
	// Signed out: the local check still runs, the face is not asked.
	if code := h2.run("logout"); code != 0 {
		t.Fatal(h2.stderr)
	}
	calls := h2.srv.ConfigCalls
	if code := h2.run("vpn", "status"); code != ExitSignIn || h2.srv.ConfigCalls != calls || !strings.Contains(h2.stdout, "the tunnel is on (wg0 holds 100.72.0.10)") {
		t.Fatalf("signed out: exit %d:\n%s%s", code, h2.stdout, h2.stderr)
	}
}

// Every state and refusal the contract names has its own sentence.
func TestEveryStateHasASentence(t *testing.T) {
	for _, s := range []string{"active", "not_requested", "not_enabled", "not_enrolled", "refused:vpn_device_limit",
		"refused:vpn_suspended", "refused:rate_limited", "refused:wg_key_in_use", "refused:wg_key_retired", "refused:invalid_wg_public_key"} {
		if r, ok := vpnStates[s]; !ok || r.msg == "" || strings.Contains(r.msg, "\n") {
			t.Errorf("vpn state %s has no sentence", s)
		}
	}
	for _, s := range []string{"active", "not_requested", "not_configured", "no_gitlab_account", "expired",
		"refused:ssh_key_in_use_elsewhere", "unavailable"} {
		if r, ok := gitStates[s]; !ok || r.msg == "" || strings.Contains(r.msg, "\n") {
			t.Errorf("git state %s has no sentence", s)
		}
	}
	for _, c := range []string{"invalid_wg_public_key", "invalid_ssh_public_key", "unsupported_ssh_key_type", "unexpected_body",
		"passkey_approval_required", "approval_required", "no_device_keys", "unified_device_not_enabled", "not_enrolled",
		"developer_devices_disabled", "device_session_required", "auth_unavailable", "device_auth_disabled", "rate_limited"} {
		if r, ok := refusals[c]; !ok || r.msg == "" || strings.Contains(r.msg, "\n") {
			t.Errorf("refusal %s has no sentence", c)
		}
	}
}

// The askpass helper gives the passphrase only for the one-time code.
func TestAskpassNeedsTheCode(t *testing.T) {
	addr, nonce, stop, err := serveAskpass("the-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	ask := func(n string) (int, string) {
		var out bytes.Buffer
		env := &Env{Stdout: &out, Getenv: func(k string) string {
			return map[string]string{askpassAddrEnv: addr, askpassNonceEnv: n}[k]
		}}
		return askpassMain(env), out.String()
	}
	if code, out := ask("wrong"); code == 0 || out != "" {
		t.Fatalf("a wrong code got %q", out)
	}
	if code, out := ask(nonce); code != 0 || out != "the-passphrase\n" {
		t.Fatalf("exit %d out %q", code, out)
	}
	// Once only: a second question (ssh-add after a wrong passphrase) gets nothing.
	if code, out := ask(nonce); code == 0 || out != "" {
		t.Fatalf("the passphrase was given twice: %q", out)
	}
}

// TestSSHAgentAddWithRealOpenSSH runs the real ssh-add against a private,
// throw-away ssh-agent: the key the client made is loaded with the passphrase
// from the sealed store, through the askpass helper, with no terminal. The
// login keychain is not used. Skipped where OpenSSH is not installed.
func TestSSHAgentAddWithRealOpenSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a Unix ssh-agent")
	}
	agent, err1 := exec.LookPath("ssh-agent")
	sshAdd, err2 := exec.LookPath("ssh-add")
	if err1 != nil || err2 != nil {
		t.Skip("OpenSSH is not installed")
	}
	h := unifiedHarness(t)
	h.mustLogin()
	sockDir, err := os.MkdirTemp("/tmp", "dvs-agent-")
	if err != nil {
		t.Skip("no /tmp")
	}
	defer os.RemoveAll(sockDir)
	sock := filepath.Join(sockDir, "a.sock")
	cmd := exec.Command(agent, "-D", "-a", sock)
	if err := cmd.Start(); err != nil {
		t.Skip("ssh-agent did not start")
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	for i := 0; i < 50 && !exists(sock); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !exists(sock) {
		t.Skip("ssh-agent did not create its socket")
	}
	t.Setenv("SSH_AUTH_SOCK", sock)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	a := &app{dir: h.dir, env: &Env{Stdout: &out, Stderr: &errb, Getenv: os.Getenv, Now: time.Now,
		Passphrase:       func(string, bool) (string, error) { return h.pass, nil },
		ScryptWorkFactor: 10,
		Executable:       func() (string, error) { return exe, nil },
		HomeDir:          func() (string, error) { return h.home, nil },
	}}
	cfg := h.cfg()
	if err := a.sshAgentAdd(context.Background(), cfg, false); err != nil {
		t.Fatalf("ssh-add did not take the key: %v", err)
	}
	listed, err := exec.Command(sshAdd, "-l").CombinedOutput()
	if err != nil || !strings.Contains(string(listed), cfg.SSHFingerprint) {
		t.Fatalf("the agent does not hold the key: %v", err)
	}
	pass := h.openSealed(config.FileSSHPassphrase)
	if strings.Contains(out.String()+errb.String(), pass) {
		t.Fatal("the passphrase was printed")
	}
	// Removing the device takes the key out of the agent again.
	fp := cfg.SSHFingerprint
	a.dropSSHKey(context.Background(), cfg)
	listed, _ = exec.Command(sshAdd, "-l").CombinedOutput()
	if fp == "" || strings.Contains(string(listed), fp) {
		t.Fatal("the key is still in the agent after the wipe")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
