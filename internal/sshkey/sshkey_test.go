package sshkey

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The first line of an OpenSSH private key file, written in two parts so that
// secret scanners do not take this test for a key.
const pemHeader = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"

func TestGenerate(t *testing.T) {
	g, err := Generate("denvstack test")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(g.PrivatePEM, []byte(pemHeader)) {
		t.Fatal("not an OpenSSH private key file")
	}
	if len(g.Passphrase) != 43 || strings.ContainsAny(g.Passphrase, "+/= ") {
		t.Fatalf("passphrase shape")
	}
	p, err := ParsePublic(g.PublicLine)
	if err != nil || p.Type != TypeEd25519 || p.Line != g.PublicLine || !strings.HasPrefix(p.Fingerprint, "SHA256:") {
		t.Fatalf("public %+v %v", p, err)
	}
	if err := CheckPrivate(g.PrivatePEM, g.Passphrase, g.PublicLine); err != nil {
		t.Fatal(err)
	}
	if CheckPrivate(g.PrivatePEM, "wrong", g.PublicLine) == nil {
		t.Fatal("a wrong passphrase opened the key")
	}
	other, _ := Generate("x")
	if CheckPrivate(g.PrivatePEM, g.Passphrase, other.PublicLine) == nil {
		t.Fatal("another public key was accepted")
	}
	// The private key is encrypted: its public half is in the file (OpenSSH
	// format), the passphrase is not.
	if bytes.Contains(g.PrivatePEM, []byte(g.Passphrase)) {
		t.Fatal("passphrase in the key file")
	}
}

func TestParsePublicRefuses(t *testing.T) {
	g, _ := Generate("c")
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := ssh.NewPublicKey(&rk.PublicKey)
	rsaLine := string(ssh.MarshalAuthorizedKey(rp))
	cases := map[string]string{
		"empty":        "",
		"two lines":    g.PublicLine + "\n" + g.PublicLine,
		"options":      `command="x" ` + g.PublicLine,
		"type differs": "sk-ssh-ed25519@openssh.com " + strings.Fields(g.PublicLine)[1],
		"garbage":      "ssh-ed25519 not-base64",
		"private":      pemHeader,
	}
	for name, line := range cases {
		if _, err := ParsePublic(line); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParsePublic(rsaLine); err != ErrUnsupportedType {
		t.Errorf("rsa: %v", err)
	}
	// A comment is dropped.
	p, err := ParsePublic(g.PublicLine + " someone@example.com")
	if err != nil || p.Line != g.PublicLine {
		t.Fatalf("comment not dropped: %v", err)
	}
}

// TestOpenSSHReadsTheKey: the real ssh-keygen opens the generated file with
// the passphrase and prints the same fingerprint. Skipped where OpenSSH is
// not installed.
func TestOpenSSHReadsTheKey(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("no ssh-keygen")
	}
	g, _ := Generate("denvstack test")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if err := os.WriteFile(key, g.PrivatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key+".pub", []byte(g.PublicLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(keygen, "-y", "-P", g.Passphrase, "-f", key).Output()
	if err != nil {
		t.Fatalf("ssh-keygen could not open the key: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(out)), g.PublicLine) {
		t.Fatal("ssh-keygen derived another public key")
	}
	out, err = exec.Command(keygen, "-lf", key+".pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ParsePublic(g.PublicLine)
	if !strings.Contains(string(out), p.Fingerprint) {
		t.Fatalf("fingerprint differs from ssh-keygen -lf")
	}
	if exec.Command(keygen, "-y", "-P", "", "-f", key).Run() == nil {
		t.Fatal("the key opened without a passphrase")
	}
}

func TestKnownHosts(t *testing.T) {
	g1, _ := Generate("a")
	g2, _ := Generate("b")
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rpub, _ := ssh.NewPublicKey(&rk.PublicKey)
	rsaLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rpub)))
	out, err := KnownHosts("git.example.com", 2222, []string{g1.PublicLine, "  " + g2.PublicLine + "  ", g1.PublicLine, rsaLine})
	want := "[git.example.com]:2222 " + g1.PublicLine + "\n[git.example.com]:2222 " + g2.PublicLine + "\n[git.example.com]:2222 " + rsaLine + "\n"
	if err != nil || string(out) != want {
		t.Fatalf("%v\n%s", err, out)
	}
	// Port 22 is written without the bracket form, as OpenSSH does.
	if out, err = KnownHosts("git.example.com", 22, []string{g1.PublicLine}); err != nil || string(out) != "git.example.com "+g1.PublicLine+"\n" {
		t.Fatalf("%v\n%s", err, out)
	}
	b64 := strings.Fields(g1.PublicLine)[1]
	for name, lines := range map[string][]string{
		"none":             nil,
		"empty":            {""},
		"too many":         strings.Split(strings.Repeat(g1.PublicLine+"|", MaxHostKeys+1), "|")[:MaxHostKeys+1],
		"an option":        {`no-pty ` + g1.PublicLine},
		"a comment":        {g1.PublicLine + " git host key"},
		"a marker":         {"@revoked " + g1.PublicLine},
		"a host in front":  {"evil.example.com " + g1.PublicLine},
		"a second line":    {g1.PublicLine + "\n" + g2.PublicLine},
		"a carriage":       {g1.PublicLine + "\rHost x"},
		"only a type":      {"ssh-ed25519"},
		"wrong outer type": {"ecdsa-sha2-nistp256 " + b64},
		"a certificate":    {"ssh-ed25519-cert-v01@openssh.com " + b64},
		"a security key":   {TypeEd25519SK + " " + b64},
		"private material": {pemHeader},
		"bad base64":       {"ssh-ed25519 AAAA!!!!"},
	} {
		if out, err := KnownHosts("git.example.com", 2222, lines); err == nil {
			t.Errorf("%s was accepted:\n%s", name, out)
		}
	}
}
