package vpnhttps

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

var testSpec = Spec{
	Exe:     "/home/ada lovelace/bin/denvstack",
	Args:    []string{"vpn", "https", "run", "--listen", "127.0.0.1:51830", "--config-dir", "/tmp/a & b"},
	LogPath: "/home/ada lovelace/Library/Application Support/denvstack/vpn-https.log",
}

// fakeRunner records commands; fail maps a command prefix to an error.
type fakeRunner struct {
	calls []string
	fail  map[string]bool
	out   map[string]string
}

func (f *fakeRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	for prefix, out := range f.out {
		if strings.HasPrefix(line, prefix) {
			return []byte(out), nil
		}
	}
	for prefix := range f.fail {
		if strings.HasPrefix(line, prefix) {
			return []byte("failed: " + prefix), errors.New("exit status 1")
		}
	}
	return nil, nil
}

func wellFormed(t *testing.T, doc string) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(strings.Replace(doc, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				return
			}
			t.Fatalf("not well-formed XML: %v\n%s", err, doc)
		}
	}
}

func TestLaunchdPlist(t *testing.T) {
	p := LaunchdPlist(testSpec)
	wellFormed(t, p)
	for _, want := range []string{
		"<key>Label</key><string>com.denvstack.vpn-https</string>",
		"<string>/home/ada lovelace/bin/denvstack</string>",
		"<string>vpn</string>\n    <string>https</string>\n    <string>run</string>",
		"<string>/tmp/a &amp; b</string>",
		"<key>RunAtLoad</key><true/>",
		"<key>SuccessfulExit</key><false/>",
		"vpn-https.log</string>",
		marker,
	} {
		if !strings.Contains(p, want) {
			t.Fatalf("plist lacks %q:\n%s", want, p)
		}
	}
}

func TestLaunchdService(t *testing.T) {
	home := t.TempDir()
	fr := &fakeRunner{fail: map[string]bool{"launchctl print": true}} // not loaded
	svc, err := NewService("darwin", home, os.Getenv, fr.run)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	path := filepath.Join(home, "Library", "LaunchAgents", "com.denvstack.vpn-https.plist")
	if in, foreign, _ := svc.Status(ctx); in || foreign {
		t.Fatal("installed before install")
	}
	if err := svc.Install(ctx, testSpec); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != LaunchdPlist(testSpec) {
		t.Fatal("plist not written")
	}
	if last := fr.calls[len(fr.calls)-1]; !strings.HasPrefix(last, "launchctl bootstrap gui/") || !strings.HasSuffix(last, path) {
		t.Fatalf("last call %q", last)
	}
	if in, foreign, _ := svc.Status(ctx); !in || foreign {
		t.Fatal("not installed after install")
	}
	// Loaded from now on.
	fr.fail = nil
	fr.calls = nil
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if managed, err := svc.Stop(ctx); err != nil || !managed {
		t.Fatal(managed, err)
	}
	if err := svc.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fr.calls, "\n")
	for _, want := range []string{"launchctl kickstart gui/", "launchctl kill SIGTERM gui/", "launchctl bootout gui/"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plist left behind")
	}

	// The website's start helper (wstunnel) uses the same label: it is
	// reported as foreign and never replaced or removed.
	foreign := "<plist><dict><key>Label</key><string>com.denvstack.vpn-https</string><string>exec wstunnel client</string></dict></plist>"
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	if in, f, _ := svc.Status(ctx); in || !f {
		t.Fatalf("foreign helper: installed %v foreign %v", in, f)
	}
	if err := svc.Install(ctx, testSpec); !errors.Is(err, ErrForeignService) {
		t.Fatalf("install over a foreign helper: %v", err)
	}
	if err := svc.Uninstall(ctx); !errors.Is(err, ErrForeignService) {
		t.Fatalf("uninstall of a foreign helper: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != foreign {
		t.Fatal("the foreign helper was changed")
	}
}

func TestSystemdService(t *testing.T) {
	unit := SystemdUnitFile(testSpec)
	for _, want := range []string{
		`ExecStart="/home/ada lovelace/bin/denvstack" vpn https run --listen 127.0.0.1:51830 --config-dir "/tmp/a & b"`,
		"Restart=on-failure", "WantedBy=default.target", marker,
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit lacks %q:\n%s", want, unit)
		}
	}
	if got := systemdQuote(`a "b" $c 100%`); got != `"a \"b\" $$c 100%%"` {
		t.Fatal(got)
	}
	home := t.TempDir()
	env := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return filepath.Join(home, "xdg")
		}
		return ""
	}
	fr := &fakeRunner{}
	svc, _ := NewService("linux", home, env, fr.run)
	ctx := context.Background()
	if err := svc.Install(ctx, testSpec); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "xdg", "systemd", "user", "denvstack-vpn-https.service")
	if got, _ := os.ReadFile(path); string(got) != unit {
		t.Fatal("unit not written")
	}
	want := []string{
		"systemctl --user show-environment",
		"systemctl --user daemon-reload",
		"systemctl --user enable denvstack-vpn-https.service",
		"systemctl --user restart denvstack-vpn-https.service",
	}
	if strings.Join(fr.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %q", fr.calls)
	}
	if managed, err := svc.Stop(ctx); !managed || err != nil {
		t.Fatal(managed, err)
	}
	if err := svc.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unit left behind")
	}
	// No per-user systemd: Install says so and writes nothing.
	fr2 := &fakeRunner{fail: map[string]bool{"systemctl --user show-environment": true}}
	svc2, _ := NewService("linux", home, env, fr2.run)
	if err := svc2.Install(ctx, testSpec); !errors.Is(err, ErrNoServiceManager) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unit written without systemd")
	}
}

func TestWindowsTask(t *testing.T) {
	spec := Spec{Exe: `C:\Users\Ada Lovelace\bin\denvstack.exe`,
		Args: []string{"vpn", "https", "spawn", "--config-dir", `C:\Users\Ada Lovelace\cfg dir\`}}
	doc := TaskXML(spec, `CORP\ada & co`)
	wellFormed(t, doc)
	for _, want := range []string{
		`<UserId>CORP\ada &amp; co</UserId>`,
		"<LogonTrigger>", "<LogonType>InteractiveToken</LogonType>", "<RunLevel>LeastPrivilege</RunLevel>",
		`<Command>C:\Users\Ada Lovelace\bin\denvstack.exe</Command>`,
		`<Arguments>vpn https spawn --config-dir &#34;C:\Users\Ada Lovelace\cfg dir\\&#34;</Arguments>`,
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", marker,
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("task lacks %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, "HighestAvailable") || strings.Contains(doc, "<Password") {
		t.Fatal("the task asks for more than the user's own rights")
	}
	for in, want := range map[string]string{
		`plain`: `plain`, `two words`: `"two words"`, `q"uote`: `"q\"uote"`, `dir\`: `dir\`, `a dir\`: `"a dir\\"`, ``: `""`,
	} {
		if got := windowsQuote(in); got != want {
			t.Fatalf("windowsQuote(%q) = %q, want %q", in, got, want)
		}
	}
	b := utf16LE("<a>é</a>")
	if b[0] != 0xff || b[1] != 0xfe || len(b) != 2+2*8 {
		t.Fatalf("utf16: % x", b)
	}

	// Install: query (absent), create from a UTF-16 file, run.
	fr := &fakeRunner{fail: map[string]bool{"schtasks.exe /Query": true}}
	var written []byte
	svc := &schtasks{user: `CORP\ada`, tmpDir: t.TempDir(), run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "/Create" {
			written, _ = os.ReadFile(args[4])
		}
		return fr.run(ctx, name, args...)
	}}
	ctx := context.Background()
	// Install is given the worker's own arguments; the task runs `spawn`.
	runSpec := Spec{Exe: spec.Exe, Args: append([]string{"vpn", "https", "run"}, spec.Args[3:]...)}
	if err := svc.Install(ctx, runSpec); err != nil {
		t.Fatal(err)
	}
	if len(fr.calls) != 3 || !strings.HasPrefix(fr.calls[1], "schtasks.exe /Create /TN DenvStack VPN over HTTPS /XML ") ||
		!strings.HasSuffix(fr.calls[1], " /F") || fr.calls[2] != "schtasks.exe /Run /TN DenvStack VPN over HTTPS" {
		t.Fatalf("calls %q", fr.calls)
	}
	u := make([]uint16, 0, len(written)/2)
	for i := 2; i+1 < len(written); i += 2 {
		u = append(u, uint16(written[i])|uint16(written[i+1])<<8)
	}
	if string(utf16.Decode(u)) != TaskXML(spec, `CORP\ada`) {
		t.Fatal("the task file is not the UTF-16 form of the definition")
	}
	if entries, _ := os.ReadDir(svc.tmpDir); len(entries) != 0 {
		t.Fatal("the temporary task file was left behind")
	}
	if managed, _ := svc.Stop(ctx); managed {
		t.Fatal("the Windows worker is stopped through the stop file, not the task")
	}
	// Ours (answered as UTF-16, as schtasks may) versus the website's.
	ours := &fakeRunner{out: map[string]string{"schtasks.exe /Query": string(bytes.Join(bytes.Split([]byte("x "+marker+" y"), nil), []byte{0}))}}
	svc.run = ours.run
	if in, foreign, _ := svc.Status(ctx); !in || foreign {
		t.Fatalf("ours: %v %v", in, foreign)
	}
	if err := svc.Uninstall(ctx); err != nil || ours.calls[len(ours.calls)-1] != "schtasks.exe /Delete /TN DenvStack VPN over HTTPS /F" {
		t.Fatalf("%v %q", err, ours.calls)
	}
	theirs := &fakeRunner{out: map[string]string{"schtasks.exe /Query": "<Task><Exec><Command>powershell.exe</Command><Arguments>wstunnel.exe client</Arguments></Exec></Task>"}}
	svc.run = theirs.run
	if in, foreign, _ := svc.Status(ctx); in || !foreign {
		t.Fatalf("theirs: %v %v", in, foreign)
	}
	if err := svc.Install(ctx, spec); !errors.Is(err, ErrForeignService) {
		t.Fatalf("got %v", err)
	}
	if err := svc.Uninstall(ctx); !errors.Is(err, ErrForeignService) {
		t.Fatalf("got %v", err)
	}
	if _, err := NewService("plan9", "", os.Getenv, fr.run); !errors.Is(err, ErrNoServiceManager) {
		t.Fatalf("got %v", err)
	}
}
