package protector

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/denvstack/denvstack/internal/devicekey"
)

func fixedPass(p string) PassphraseFunc {
	return func(string, bool) (string, error) { return p, nil }
}

func TestFileProtectorRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "device-key.age")
	id, _ := devicekey.Generate()
	p := &FileProtector{Path: path, Passphrase: fixedPass("correct horse battery"), WorkFactor: 10}

	if ok, _ := p.Exists(); ok {
		t.Fatal("exists before store")
	}
	if _, err := p.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load before store: %v", err)
	}
	if err := p.Store(id.String()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.Exists(); !ok {
		t.Fatal("not stored")
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), id.String()) || strings.Contains(string(raw), "AGE-SECRET-KEY") {
		t.Fatal("identity stored in plain text")
	}
	if !strings.HasPrefix(string(raw), "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatal("not an armoured age file")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", st.Mode().Perm())
		}
	}
	got, err := p.Load()
	if err != nil || got != id.String() {
		t.Fatalf("load: %v", err)
	}

	wrong := &FileProtector{Path: path, Passphrase: fixedPass("wrong passphrase!"), WorkFactor: 10}
	if _, err := wrong.Load(); !errors.Is(err, ErrUnlock) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := p.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(); err != nil {
		t.Fatal("second delete:", err)
	}
	if p.Declared() != DeclaredPassphraseFile || p.Kind() != KindFile {
		t.Fatal("wrong declared protector")
	}
}

func TestFileProtectorRefusesShortPassphrase(t *testing.T) {
	p := &FileProtector{Path: filepath.Join(t.TempDir(), "k"), Passphrase: fixedPass("short"), WorkFactor: 10}
	if err := p.Store("AGE-SECRET-KEY-1X"); err == nil {
		t.Fatal("short passphrase accepted")
	}
}

func TestSafeSecret(t *testing.T) {
	id, _ := devicekey.Generate()
	if !safeSecret(id.String()) {
		t.Fatal("identity refused")
	}
	for _, s := range []string{"", `a"b`, "a b", "a\nb", "a;b"} {
		if safeSecret(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

// TestKeychainProtectorDarwin uses a throw-away keychain file, never the
// login keychain. Opt in with DENVSTACK_TEST_KEYCHAIN=1.
func TestKeychainProtectorDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("DENVSTACK_TEST_KEYCHAIN") != "1" {
		t.Skip("set DENVSTACK_TEST_KEYCHAIN=1 on macOS to run")
	}
	kc := filepath.Join(t.TempDir(), "denvstack-test.keychain-db")
	run := func(args ...string) {
		t.Helper()
		if out, err := execCommand("/usr/bin/security", args...); err != nil {
			t.Fatalf("security %v: %v %s", args, err, out)
		}
	}
	run("create-keychain", "-p", "throwaway-test", kc)
	t.Cleanup(func() { _, _ = execCommand("/usr/bin/security", "delete-keychain", kc) })
	run("unlock-keychain", "-p", "throwaway-test", kc)

	k := &KeychainProtector{Service: "denvstack-test", Account: "device-identity", Keychain: kc}
	id, _ := devicekey.Generate()
	if ok, _ := k.Exists(); ok {
		t.Fatal("exists before store")
	}
	if err := k.Store(id.String()); err != nil {
		t.Fatal(err)
	}
	if err := k.Store(id.String()); err != nil {
		t.Fatal("update:", err)
	}
	got, err := k.Load()
	if err != nil || got != id.String() {
		t.Fatalf("load: %v", err)
	}
	if err := k.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
