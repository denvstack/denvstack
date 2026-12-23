package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "denvstack")
	c := &Config{Face: "https://dev.denvstack.com", DeviceName: `Mate's "laptop"`, Protector: "file",
		KeyProtector: "passphrase_file", Recipient: "age1x", RecipientFingerprint: "SHA256:abc",
		DeviceID: 7, OrganizationID: 100, SessionExpiresAt: "2026-12-11T09:00:00Z"}
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *c {
		t.Fatalf("got %+v", got)
	}
	empty, err := Load(t.TempDir())
	if err != nil || empty.Face != "" {
		t.Fatal("missing file should give an empty config")
	}
}

func TestParseRejectsJunk(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, FileConfig), []byte("face = [1,2]\n"), 0o600)
	if _, err := Load(dir); err == nil {
		t.Fatal("accepted an array")
	}
}

func TestDirOverride(t *testing.T) {
	d, _ := Dir(func(k string) string {
		if k == EnvConfigDir {
			return "/x"
		}
		return ""
	})
	if d != "/x" {
		t.Fatal(d)
	}
}

func TestCacheDir(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	// The system's place by default.
	d, err := CacheDir(get)
	if err != nil || filepath.Base(d) != "denvstack" {
		t.Fatalf("%q %v", d, err)
	}
	// A configuration directory given by hand keeps the cache inside it.
	env[EnvConfigDir] = filepath.Join("x", "conf")
	if d, _ = CacheDir(get); d != filepath.Join("x", "conf", "cache") {
		t.Fatalf("%q", d)
	}
	env[EnvCacheDir] = filepath.Join("y", "cache")
	if d, _ = CacheDir(get); d != filepath.Join("y", "cache") {
		t.Fatalf("%q", d)
	}
}
