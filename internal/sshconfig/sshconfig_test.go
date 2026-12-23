package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var entry = Entry{Face: "dev.example.com", Host: "git.example.com", Port: 2222, User: "git",
	IdentityFile: "~/.ssh/denvstack_dev-example-com_ed25519"}

// The block is exactly the one the design shows (§19.7).
const wantBlock = `# BEGIN denvstack dev.example.com (managed by denvstack; do not edit)
Host git.example.com
  HostName git.example.com
  Port 2222
  User git
  IdentityFile ~/.ssh/denvstack_dev-example-com_ed25519
  IdentitiesOnly yes
  IgnoreUnknown UseKeychain
  UseKeychain yes
  AddKeysToAgent yes
# END denvstack dev.example.com
`

const theirs = "# my own settings\nHost *\n  ServerAliveInterval 60\n\nHost work\n  HostName work.example.org\n  User me\n"

func TestUpsertNewAndIdempotent(t *testing.T) {
	out, changed, err := Upsert(nil, entry)
	if err != nil || !changed || string(out) != wantBlock {
		t.Fatalf("empty file: %v %v\n%s", changed, err, out)
	}
	out, changed, err = Upsert([]byte(theirs), entry)
	if err != nil || !changed || string(out) != theirs+"\n"+wantBlock {
		t.Fatalf("append:\n%s", out)
	}
	again, changed, err := Upsert(out, entry)
	if err != nil || changed || !bytes.Equal(again, out) {
		t.Fatal("a second run changed the file")
	}
	// No final newline in their file: one is added, nothing else.
	out, _, _ = Upsert([]byte(strings.TrimSuffix(theirs, "\n")), entry)
	if string(out) != theirs+"\n"+wantBlock {
		t.Fatalf("no final newline:\n%q", out)
	}
}

func TestUpsertReplacesInPlaceAndKeepsTheRest(t *testing.T) {
	before := "Host first\n  User a\n\n"
	after := "\nHost last\n  User z\n"
	old := strings.Replace(wantBlock, "Port 2222", "Port 22", 1)
	old = strings.Replace(old, "  UseKeychain yes\n", "  UseKeychain yes\n  # a line someone added inside\n", 1)
	out, changed, err := Upsert([]byte(before+old+after), entry)
	if err != nil || !changed || string(out) != before+wantBlock+after {
		t.Fatalf("replace:\n%s", out)
	}
	// Another face's block is not touched.
	other := entry
	other.Face, other.Host = "dev.example.com.test", "git.example.net"
	both, _, err := Upsert(out, other)
	if err != nil || !strings.HasPrefix(string(both), before+wantBlock+after) || strings.Count(string(both), "# BEGIN denvstack") != 2 {
		t.Fatalf("second face:\n%s", both)
	}
	one, removed, err := Remove(both, "dev.example.com")
	if err != nil || !removed || strings.Contains(string(one), "git.example.com") || !strings.Contains(string(one), "git.example.net") {
		t.Fatalf("remove one face:\n%s", one)
	}
}

func TestRemoveRestoresTheFile(t *testing.T) {
	for _, orig := range []string{theirs, "", strings.ReplaceAll(theirs, "\n", "\r\n")} {
		with, _, err := Upsert([]byte(orig), entry)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(orig, "\r\n") && strings.Contains(strings.ReplaceAll(string(with), "\r\n", ""), "\n") {
			t.Fatal("mixed line endings written into a CRLF file")
		}
		back, removed, err := Remove(with, entry.Face)
		if err != nil || !removed || string(back) != orig {
			t.Fatalf("not restored:\n%q\nwant\n%q", back, orig)
		}
		if _, removed, _ := Remove(back, entry.Face); removed {
			t.Fatal("removed twice")
		}
	}
}

func TestDamagedBlockIsLeftAlone(t *testing.T) {
	noEnd := theirs + "# BEGIN denvstack dev.example.com (managed by denvstack; do not edit)\nHost x\n"
	if _, _, err := Upsert([]byte(noEnd), entry); err != ErrDamaged {
		t.Fatalf("no END: %v", err)
	}
	if _, _, err := Remove([]byte(noEnd), entry.Face); err != ErrDamaged {
		t.Fatalf("no END (remove): %v", err)
	}
	noBegin := theirs + "# END denvstack dev.example.com\n"
	if _, _, err := Upsert([]byte(noBegin), entry); err != ErrDamaged {
		t.Fatalf("no BEGIN: %v", err)
	}
}

func TestEntryRefusesUnsafeValues(t *testing.T) {
	for name, change := range map[string]func(*Entry){
		"host newline": func(e *Entry) { e.Host = "git.example.com\n  ProxyCommand sh -c x" },
		"host space":   func(e *Entry) { e.Host = "git.example.com *" },
		"host option":  func(e *Entry) { e.Host = "-oProxyCommand=x" },
		"user":         func(e *Entry) { e.User = "git\nProxyCommand x" },
		"port":         func(e *Entry) { e.Port = 0 },
		"identity":     func(e *Entry) { e.IdentityFile = "~/.ssh/key\nProxyCommand x" },
		"face":         func(e *Entry) { e.Face = "dev.example.com\n" },
	} {
		e := entry
		change(&e)
		if _, _, err := Upsert(nil, e); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".ssh")
	path := filepath.Join(dir, "config")
	changed, err := WriteFile(path, entry)
	if err != nil || !changed {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		dst, _ := os.Stat(dir)
		if st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
			t.Fatalf("modes %v %v", st.Mode().Perm(), dst.Mode().Perm())
		}
	}
	if changed, _ := WriteFile(path, entry); changed {
		t.Fatal("second write changed the file")
	}
	got, err := ReadFile(path, entry.Face)
	if err != nil || got == nil || *got != entry {
		t.Fatalf("read back %+v %v", got, err)
	}
	// An existing file keeps its mode and its content.
	if err := os.WriteFile(path, []byte(theirs), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(path, entry); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
			t.Fatalf("mode changed to %v", st.Mode().Perm())
		}
	}
	removed, err := RemoveFile(path, entry.Face)
	data, _ := os.ReadFile(path)
	if err != nil || !removed || string(data) != theirs {
		t.Fatalf("remove: %v\n%s", err, data)
	}
	if removed, err := RemoveFile(filepath.Join(dir, "missing"), entry.Face); removed || err != nil {
		t.Fatal("missing file")
	}
	// A linked configuration file is written in place; the link stays.
	if runtime.GOOS != "windows" {
		real := filepath.Join(t.TempDir(), "real-config")
		if err := os.WriteFile(real, []byte(theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "linked")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := WriteFile(link, entry); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
			t.Fatal("the link was replaced by a file")
		}
		if data, _ := os.ReadFile(real); !strings.Contains(string(data), "# BEGIN denvstack") {
			t.Fatal("the linked file was not written")
		}
	}
}
