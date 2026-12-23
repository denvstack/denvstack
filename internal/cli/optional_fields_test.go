package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/denvstack/denvstack/internal/testutil/fakeauth"
)

// The two optional fields of the enrolment answer (docs/PROTOCOL.md,
// "Unified device"): `vpn.probe` and `git_ssh.host_keys`. A face that sends
// neither gets the behaviour of client 0.4.0, which the older tests of
// unified_test.go still check unchanged.

func hostKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestVPNProbeField(t *testing.T) {
	h := unifiedHarness(t)
	h.srv.VPNDNS = []string{"198.51.100.53"}
	h.srv.VPNProbe = map[string]any{"host": "198.51.100.7", "port": 8443, "protocol": "tcp"}
	h.mustLogin()
	if code := h.run("vpn", "setup"); code != 0 {
		t.Fatal(h.stderr)
	}
	// The probe is preferred to the resolver.
	if got := h.cfg().VPNProbe; got != "198.51.100.7:8443" {
		t.Fatalf("probe %q", got)
	}
	h.ifaces = []IfaceAddr{{Interface: "utun7", Addr: mustAddr("100.72.0.10")}}
	if code := h.run("vpn", "status"); code != 0 || len(h.probed) != 1 || h.probed[0] != "198.51.100.7:8443" ||
		!strings.Contains(h.stdout, "connected: utun7 holds 100.72.0.10 and 198.51.100.7:8443 inside the VPN answers") {
		t.Fatalf("data passes: %d\n%s%s", code, h.stdout, h.stderr)
	}
	// The tunnel is up and no data passes: the next two things to try, in order.
	h.probeErr = os.ErrDeadlineExceeded
	if code := h.run("vpn", "status"); code != 0 ||
		!strings.Contains(h.stdout, "the tunnel is on (utun7 holds 100.72.0.10) but no data passes: 198.51.100.7:8443 inside the VPN does not answer.") ||
		!strings.Contains(h.stdout, "try `denvstack vpn setup --variant restricted`, and if that does not help, `denvstack vpn setup --variant https`") {
		t.Fatalf("no data:\n%s", h.stdout)
	}
	var j vpnDeviceStatusJSON
	if h.run("vpn", "status", "--json"); json.Unmarshal([]byte(h.stdout), &j) != nil || !j.Connected || j.Reachable == nil || *j.Reachable || j.Probe != "198.51.100.7:8443" {
		t.Fatalf("json %+v", j)
	}
	// Already on the restricted endpoint: only the HTTPS route is left.
	if code := h.run("vpn", "setup", "--variant", "restricted"); code != 0 {
		t.Fatal(h.stderr)
	}
	if h.run("vpn", "status"); !strings.Contains(h.stdout, "drop the data; try `denvstack vpn setup --variant https`") ||
		strings.Contains(h.stdout, "--variant restricted`, and") {
		t.Fatalf("restricted:\n%s", h.stdout)
	}
	// Only the contract's shape is used: an IPv4 address inside allowed_ips
	// (198.51.100.0/24 here), a port, "tcp". Anything else is ignored and
	// the resolver is used as in 0.4.0; the command still works.
	for _, tc := range []struct {
		probe map[string]any
		want  string
	}{
		{map[string]any{"host": "198.51.100.200", "port": 65535, "protocol": "tcp"}, "198.51.100.200:65535"},
		{map[string]any{"host": "203.0.113.9", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},            // outside the tunnel's ranges
		{map[string]any{"host": "192.0.2.1", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},              //
		{map[string]any{"host": "2001:db8::1", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},            // not IPv4
		{map[string]any{"host": "probe.internal.example", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"}, // a name
		{map[string]any{"host": "198.51.100.7", "port": 443}, "198.51.100.53:53"},                              // no protocol
		{map[string]any{"host": "198.51.100.7", "port": 53, "protocol": "udp"}, "198.51.100.53:53"},
		{map[string]any{"host": "198.51.100.7", "port": 0, "protocol": "tcp"}, "198.51.100.53:53"},
		{map[string]any{"host": "198.51.100.7", "port": 70000, "protocol": "tcp"}, "198.51.100.53:53"},
		{map[string]any{"host": "198.51.100.7\nProxyCommand x", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},
		{map[string]any{"host": "", "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},
		{map[string]any{"host": "198.51.100.7", "port": "443", "protocol": "tcp"}, "198.51.100.53:53"}, // a port of the wrong type
		{map[string]any{"host": 5, "port": 443, "protocol": "tcp"}, "198.51.100.53:53"},
		{nil, "198.51.100.53:53"},
	} {
		h.srv.Set(func(s *fakeauth.Server) { s.VPNProbe = tc.probe })
		if code := h.run("vpn", "setup"); code != 0 {
			t.Fatalf("%v: %s", tc.probe, h.stderr)
		}
		if got := h.cfg().VPNProbe; got != tc.want {
			t.Errorf("%v: probe %q, want %q", tc.probe, got, tc.want)
		}
	}
	h.noPrivateIn("the output", h.all.String(), h.privateMaterial())
}

func TestGitHostKeysArePinned(t *testing.T) {
	h := unifiedHarness(t)
	k1, k2 := hostKeyLine(t), hostKeyLine(t)
	h.srv.GitHostKeys = []string{k1, k2, k1}
	h.mustLogin()
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	slug := faceSlug(h.srv.URL)
	khPath := filepath.Join(h.sshDir(), "denvstack_"+slug+"_known_hosts")
	got, err := os.ReadFile(khPath)
	// A repeated key is written once; the port is in the host pattern.
	if err != nil || string(got) != "[git.example.com]:2222 "+k1+"\n[git.example.com]:2222 "+k2+"\n" {
		t.Fatalf("known hosts %v:\n%s", err, got)
	}
	if runtime.GOOS != "windows" && mode(t, khPath) != 0o600 {
		t.Fatalf("mode %v", mode(t, khPath))
	}
	face := faceHost(h.srv.URL)
	block := "# BEGIN denvstack " + face + " (managed by denvstack; do not edit)\n" +
		"Host git.example.com\n  HostName git.example.com\n  Port 2222\n  User git\n" +
		"  IdentityFile ~/.ssh/denvstack_" + slug + "_ed25519\n  IdentitiesOnly yes\n" +
		"  UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2 ~/.ssh/denvstack_" + slug + "_known_hosts\n" +
		"  StrictHostKeyChecking yes\n" +
		"  IgnoreUnknown UseKeychain\n  UseKeychain yes\n  AddKeysToAgent yes\n" +
		"# END denvstack " + face + "\n"
	cfgPath := filepath.Join(h.sshDir(), "config")
	if conf, _ := os.ReadFile(cfgPath); string(conf) != block {
		t.Fatalf("SSH configuration:\n%s", conf)
	}
	if !strings.Contains(h.stdout, "Host keys:       2 pinned in "+khPath) {
		t.Fatalf("output:\n%s", h.stdout)
	}
	// The person's own known_hosts is never written.
	if exists(filepath.Join(h.sshDir(), "known_hosts")) {
		t.Fatal("~/.ssh/known_hosts was created")
	}
	var j sshStatusJSON
	if h.run("ssh", "status", "--json"); json.Unmarshal([]byte(h.stdout), &j) != nil || !j.HostKeysPinned || !j.HostEntry {
		t.Fatalf("status %+v", j)
	}
	if h.run("ssh", "status"); !strings.Contains(h.stdout, "Host keys:       pinned (from the face)") {
		t.Fatalf("status:\n%s", h.stdout)
	}
	// The face stops naming host keys: the block and the file are as in 0.4.0.
	h.srv.Set(func(s *fakeauth.Server) { s.GitHostKeys = nil })
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 || exists(khPath) {
		t.Fatalf("no host keys any more: %d, file kept: %v", code, exists(khPath))
	}
	if conf, _ := os.ReadFile(cfgPath); strings.Contains(string(conf), "KnownHosts") || strings.Contains(string(conf), "StrictHostKeyChecking") {
		t.Fatalf("SSH configuration:\n%s", conf)
	}
	if h.run("ssh", "status"); !strings.Contains(h.stdout, "Host keys:       not pinned") {
		t.Fatalf("status:\n%s", h.stdout)
	}
	// Pinned again, then the wipe rules: the file goes with the block.
	h.srv.Set(func(s *fakeauth.Server) { s.GitHostKeys = []string{k2} })
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 || !exists(khPath) {
		t.Fatal(h.stderr)
	}
	if code := h.run("logout", "--forget-device"); code != 0 || exists(khPath) || exists(cfgPath) && fileHas(cfgPath, "denvstack") {
		t.Fatalf("logout --forget-device left the pinned keys: %v", listDir(t, h.sshDir()))
	}
}

func fileHas(path, s string) bool {
	data, _ := os.ReadFile(path)
	return strings.Contains(string(data), s)
}

func TestGitHostKeysRevokedDeviceRemovesThem(t *testing.T) {
	h := unifiedHarness(t)
	h.srv.GitHostKeys = []string{hostKeyLine(t)}
	h.mustLogin()
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	khPath := filepath.Join(h.sshDir(), "denvstack_"+faceSlug(h.srv.URL)+"_known_hosts")
	if !exists(khPath) {
		t.Fatal("not pinned")
	}
	h.srv.SetState(7, "revoked")
	if code := h.run("whoami"); code != ExitDevice || exists(khPath) {
		t.Fatalf("revoked: %d, pinned keys kept: %v", code, exists(khPath))
	}
}

// A host key line of another shape stops the command: nothing is pinned and
// the host entry is not written.
func TestGitHostKeysRefusesOtherShapes(t *testing.T) {
	good := hostKeyLine(t)
	many := make([]string, 9)
	for i := range many {
		many[i] = good
	}
	for name, keys := range map[string][]string{
		"an option before the key":  {`command="/bin/sh" ` + good},
		"a marker":                  {"@cert-authority " + good},
		"a comment":                 {good + " git.example.com"},
		"a host pattern in front":   {"* " + good},
		"two lines in one":          {good + "\n* " + good},
		"not base64":                {"ssh-ed25519 not-a-key"},
		"type differs from the key": {"ssh-rsa " + strings.Fields(good)[1]},
		"a security-key type":       {"sk-ssh-ed25519@openssh.com " + strings.Fields(good)[1]},
		"empty line":                {""},
		"one bad among good":        {good, "ssh-ed25519"},
		"too many":                  many,
	} {
		h := unifiedHarness(t)
		h.srv.GitHostKeys = keys
		h.mustLogin()
		code := h.run("ssh", "setup", "--no-agent")
		if code != ExitError || !strings.Contains(h.stderr, "The Git host keys") || !strings.Contains(h.stderr, "nothing was written") {
			t.Errorf("%s: exit %d %q", name, code, h.stderr)
		}
		for _, f := range listDir(t, h.sshDir()) {
			if f == "config" || strings.HasSuffix(f, "known_hosts") {
				t.Errorf("%s: %s was written", name, f)
			}
		}
	}
	// An unsafe host with host keys: refused before the key file is written.
	h := unifiedHarness(t)
	h.srv.GitHostKeys = []string{good}
	h.srv.GitOverride = map[string]any{"host": "git.example.com\n  ProxyCommand touch /tmp/x"}
	h.mustLogin()
	if code := h.run("ssh", "setup", "--no-agent"); code != ExitError {
		t.Fatalf("unsafe host: %d %q", code, h.stderr)
	}
	for _, f := range listDir(t, h.sshDir()) {
		if f == "config" || strings.HasSuffix(f, "known_hosts") {
			t.Errorf("unsafe host: %s was written", f)
		}
	}
}

// OpenSSH itself reads the block and finds the pinned key.
func TestOpenSSHReadsThePinnedHostKeys(t *testing.T) {
	sshBin, err1 := exec.LookPath("ssh")
	keygen, err2 := exec.LookPath("ssh-keygen")
	if err1 != nil || err2 != nil || runtime.GOOS == "windows" {
		t.Skip("OpenSSH is not installed")
	}
	h := unifiedHarness(t)
	key := hostKeyLine(t)
	h.srv.GitHostKeys = []string{key}
	h.mustLogin()
	if code := h.run("ssh", "setup", "--no-agent"); code != 0 {
		t.Fatal(h.stderr)
	}
	cmd := exec.Command(sshBin, "-F", filepath.Join(h.sshDir(), "config"), "-G", "git.example.com")
	cmd.Env = []string{"HOME=" + h.home, "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v\n%s", err, out)
	}
	conf := strings.ToLower(string(out))
	slug := faceSlug(h.srv.URL)
	for _, want := range []string{"stricthostkeychecking true", "denvstack_" + slug + "_known_hosts", "/.ssh/known_hosts ", "port 2222"} {
		if !strings.Contains(conf, want) {
			t.Errorf("ssh -G lacks %q", want)
		}
	}
	out, err = exec.Command(keygen, "-F", "[git.example.com]:2222", "-f", filepath.Join(h.sshDir(), "denvstack_"+slug+"_known_hosts")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), strings.Fields(key)[1]) {
		t.Fatalf("ssh-keygen -F did not find the pinned key: %v\n%s", err, out)
	}
}
