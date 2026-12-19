package vpnhttps

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/denvstack/denvstack/internal/fsutil"
)

// Names of the per-user background service. They are the names the DenvStack
// website's start helper (which runs wstunnel) uses too, so the two never
// run side by side unnoticed: Install refuses to replace a foreign one.
const (
	LaunchdLabel = "com.denvstack.vpn-https"
	SystemdUnit  = "denvstack-vpn-https.service"
	TaskName     = "DenvStack VPN over HTTPS"
	// marker is written into every service definition this client creates.
	marker = "denvstack-cli vpn https"
)

// ErrForeignService means a service with our name exists but was not made by
// this client (for example the website's wstunnel start helper).
var ErrForeignService = errors.New("a background service with the same name was installed by something else")

// ErrNoServiceManager means this system has no per-user service manager the
// client can use.
var ErrNoServiceManager = errors.New("no per-user service manager is available")

// Spec is what the background service runs.
type Spec struct {
	Exe     string   // absolute path of denvstack
	Args    []string // arguments of the worker (`vpn https run …`)
	LogPath string   // where the worker's messages go
}

// Runner runs a helper program and returns its combined output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs the program for real.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// Service is a per-user background service that needs no administrator.
type Service interface {
	// Describe names the service for the person.
	Describe() string
	// Status says whether our service is installed, or a foreign one holds
	// the name.
	Status(ctx context.Context) (installed, foreign bool, err error)
	// Install writes the definition, enables it at logon and starts it.
	Install(ctx context.Context, spec Spec) error
	// Start starts an installed service now.
	Start(ctx context.Context) error
	// Stop stops it now where the manager can do so cleanly; managed is
	// false when the caller must stop the worker itself (stop file).
	Stop(ctx context.Context) (managed bool, err error)
	// Uninstall removes it; the worker must be stopped first where Stop
	// reports managed == false.
	Uninstall(ctx context.Context) error
}

// NewService returns the service manager for goos ("darwin", "linux",
// "windows"). home is the user's home directory; getenv reads the environment.
func NewService(goos, home string, getenv func(string) string, run Runner) (Service, error) {
	switch goos {
	case "darwin":
		return &launchd{run: run, path: filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel+".plist"),
			domain: "gui/" + strconv.Itoa(os.Getuid())}, nil
	case "linux":
		base := getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
		}
		return &systemd{run: run, path: filepath.Join(base, "systemd", "user", SystemdUnit)}, nil
	case "windows":
		name := ""
		if u, err := user.Current(); err == nil {
			name = u.Username
		}
		return &schtasks{run: run, user: name, tmpDir: os.TempDir()}, nil
	}
	return nil, ErrNoServiceManager
}

func fileHasMarker(path string) (exists, ours bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, bytes.Contains(data, []byte(marker)), nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func cmdErr(what string, out []byte, err error) error {
	msg := strings.TrimSpace(string(out))
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if msg == "" {
		return fmt.Errorf("%s failed: %w", what, err)
	}
	return fmt.Errorf("%s failed: %s", what, msg)
}

// ---------------------------------------------------------------- macOS

type launchd struct {
	run    Runner
	path   string
	domain string // gui/<uid>
}

func (l *launchd) Describe() string { return "LaunchAgent " + LaunchdLabel }

// LaunchdPlist renders the launch agent. The worker starts at login and is
// restarted only after a failure: a requested stop (exit 0) stays stopped.
func LaunchdPlist(spec Spec) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- DenvStack VPN over HTTPS (` + marker + `). No password and no key in this file. -->
<plist version="1.0">
<dict>
  <key>Label</key><string>` + LaunchdLabel + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, a := range append([]string{spec.Exe}, spec.Args...) {
		b.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
  </dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardErrorPath</key><string>` + xmlEscape(spec.LogPath) + `</string>
</dict>
</plist>
`)
	return b.String()
}

func (l *launchd) Status(context.Context) (bool, bool, error) {
	exists, ours, err := fileHasMarker(l.path)
	return exists && ours, exists && !ours, err
}

func (l *launchd) loaded(ctx context.Context) bool {
	_, err := l.run(ctx, "launchctl", "print", l.domain+"/"+LaunchdLabel)
	return err == nil
}

func (l *launchd) Install(ctx context.Context, spec Spec) error {
	if _, foreign, err := l.Status(ctx); err != nil {
		return err
	} else if foreign {
		return ErrForeignService
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return err
	}
	if l.loaded(ctx) {
		_, _ = l.run(ctx, "launchctl", "bootout", l.domain+"/"+LaunchdLabel)
	}
	if err := fsutil.WriteFileAtomic(l.path, []byte(LaunchdPlist(spec)), 0o644); err != nil {
		return err
	}
	if out, err := l.run(ctx, "launchctl", "bootstrap", l.domain, l.path); err != nil {
		return cmdErr("launchctl bootstrap", out, err)
	}
	return nil
}

func (l *launchd) Start(ctx context.Context) error {
	if !l.loaded(ctx) {
		if out, err := l.run(ctx, "launchctl", "bootstrap", l.domain, l.path); err != nil {
			return cmdErr("launchctl bootstrap", out, err)
		}
		return nil // RunAtLoad starts it
	}
	if out, err := l.run(ctx, "launchctl", "kickstart", l.domain+"/"+LaunchdLabel); err != nil {
		return cmdErr("launchctl kickstart", out, err)
	}
	return nil
}

func (l *launchd) Stop(ctx context.Context) (bool, error) {
	if !l.loaded(ctx) {
		return true, nil
	}
	// SIGTERM: the worker closes the relay connection and exits 0, which
	// KeepAlive (SuccessfulExit false) does not restart.
	_, _ = l.run(ctx, "launchctl", "kill", "SIGTERM", l.domain+"/"+LaunchdLabel)
	return true, nil
}

func (l *launchd) Uninstall(ctx context.Context) error {
	if _, foreign, err := l.Status(ctx); err != nil {
		return err
	} else if foreign {
		return ErrForeignService
	}
	if l.loaded(ctx) {
		if out, err := l.run(ctx, "launchctl", "bootout", l.domain+"/"+LaunchdLabel); err != nil && l.loaded(ctx) {
			return cmdErr("launchctl bootout", out, err)
		}
	}
	if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ---------------------------------------------------------------- Linux

type systemd struct {
	run  Runner
	path string
}

func (s *systemd) Describe() string { return "systemd user unit " + SystemdUnit }

func systemdQuote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"'\\$%;") {
		return a
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `$$`, `%`, `%%`)
	return `"` + r.Replace(a) + `"`
}

// SystemdUnitFile renders the user unit.
func SystemdUnitFile(spec Spec) string {
	parts := make([]string, 0, len(spec.Args)+1)
	for _, a := range append([]string{spec.Exe}, spec.Args...) {
		parts = append(parts, systemdQuote(a))
	}
	return `# DenvStack VPN over HTTPS (` + marker + `). No password and no key in this file.
[Unit]
Description=DenvStack VPN over HTTPS
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + strings.Join(parts, " ") + `
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
`
}

func (s *systemd) available(ctx context.Context) bool {
	_, err := s.run(ctx, "systemctl", "--user", "show-environment")
	return err == nil
}

func (s *systemd) Status(context.Context) (bool, bool, error) {
	exists, ours, err := fileHasMarker(s.path)
	return exists && ours, exists && !ours, err
}

func (s *systemd) Install(ctx context.Context, spec Spec) error {
	if _, foreign, err := s.Status(ctx); err != nil {
		return err
	} else if foreign {
		return ErrForeignService
	}
	if !s.available(ctx) {
		return ErrNoServiceManager
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(s.path, []byte(SystemdUnitFile(spec)), 0o644); err != nil {
		return err
	}
	if out, err := s.run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return cmdErr("systemctl --user daemon-reload", out, err)
	}
	if out, err := s.run(ctx, "systemctl", "--user", "enable", SystemdUnit); err != nil {
		return cmdErr("systemctl --user enable", out, err)
	}
	if out, err := s.run(ctx, "systemctl", "--user", "restart", SystemdUnit); err != nil {
		return cmdErr("systemctl --user restart", out, err)
	}
	return nil
}

func (s *systemd) Start(ctx context.Context) error {
	if out, err := s.run(ctx, "systemctl", "--user", "start", SystemdUnit); err != nil {
		return cmdErr("systemctl --user start", out, err)
	}
	return nil
}

func (s *systemd) Stop(ctx context.Context) (bool, error) {
	if out, err := s.run(ctx, "systemctl", "--user", "stop", SystemdUnit); err != nil {
		return true, cmdErr("systemctl --user stop", out, err)
	}
	return true, nil
}

func (s *systemd) Uninstall(ctx context.Context) error {
	if _, foreign, err := s.Status(ctx); err != nil {
		return err
	} else if foreign {
		return ErrForeignService
	}
	_, _ = s.run(ctx, "systemctl", "--user", "disable", "--now", SystemdUnit)
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, _ = s.run(ctx, "systemctl", "--user", "daemon-reload")
	return nil
}

// ---------------------------------------------------------------- Windows

type schtasks struct {
	run    Runner
	user   string // DOMAIN\name
	tmpDir string
}

func (s *schtasks) Describe() string { return "scheduled task \"" + TaskName + "\"" }

// windowsQuote quotes one argument for a Windows command line.
func windowsQuote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"") {
		return a
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range a {
		switch r {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			slashes = 0
			b.WriteRune(r)
			continue
		default:
			b.WriteString(strings.Repeat(`\`, slashes))
			slashes = 0
			b.WriteRune(r)
			continue
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}

// TaskXML renders the Task Scheduler definition: at this user's logon, with
// the user's own (limited) rights, run the action once. The action starts
// the worker detached and without a window, then ends.
func TaskXML(spec Spec, userID string) string {
	args := make([]string, 0, len(spec.Args))
	for _, a := range spec.Args {
		args = append(args, windowsQuote(a))
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>DenvStack VPN over HTTPS (` + marker + `). No password and no key in this task.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + xmlEscape(userID) + `</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + xmlEscape(userID) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + xmlEscape(spec.Exe) + `</Command>
      <Arguments>` + xmlEscape(strings.Join(args, " ")) + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}

// spawnArgs turns the worker's arguments (`vpn https run …`) into the task's
// action (`vpn https spawn …`): the action starts the worker detached and
// without a window, and ends, instead of holding a console open.
func spawnArgs(args []string) []string {
	out := append([]string(nil), args...)
	if len(out) >= 3 && out[0] == "vpn" && out[1] == "https" && out[2] == "run" {
		out[2] = "spawn"
	}
	return out
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2, 2+len(u)*2)
	out[0], out[1] = 0xff, 0xfe // byte-order mark
	for _, c := range u {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

func (s *schtasks) Status(ctx context.Context) (bool, bool, error) {
	out, err := s.run(ctx, "schtasks.exe", "/Query", "/TN", TaskName, "/XML")
	if err != nil {
		return false, false, nil // no such task
	}
	// The answer may be UTF-16; compare without the zero bytes.
	ours := bytes.Contains(bytes.ReplaceAll(out, []byte{0}, nil), []byte(marker))
	return ours, !ours, nil
}

func (s *schtasks) Install(ctx context.Context, spec Spec) error {
	if _, foreign, err := s.Status(ctx); err != nil {
		return err
	} else if foreign {
		return ErrForeignService
	}
	if s.user == "" {
		return errors.New("cannot find the current Windows user name")
	}
	f, err := os.CreateTemp(s.tmpDir, "denvstack-vpn-https-*.xml")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, werr := f.Write(utf16LE(TaskXML(Spec{Exe: spec.Exe, Args: spawnArgs(spec.Args)}, s.user)))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	if out, err := s.run(ctx, "schtasks.exe", "/Create", "/TN", TaskName, "/XML", tmp, "/F"); err != nil {
		return cmdErr("schtasks /Create", out, err)
	}
	return s.Start(ctx)
}

func (s *schtasks) Start(ctx context.Context) error {
	if out, err := s.run(ctx, "schtasks.exe", "/Run", "/TN", TaskName); err != nil {
		return cmdErr("schtasks /Run", out, err)
	}
	return nil
}

// Stop: the task's action has already ended (it only starts the detached
// worker), so the worker is stopped by the caller through the stop file.
func (s *schtasks) Stop(context.Context) (bool, error) { return false, nil }

func (s *schtasks) Uninstall(ctx context.Context) error {
	installed, foreign, err := s.Status(ctx)
	if err != nil {
		return err
	}
	if foreign {
		return ErrForeignService
	}
	if !installed {
		return nil
	}
	if out, err := s.run(ctx, "schtasks.exe", "/Delete", "/TN", TaskName, "/F"); err != nil {
		return cmdErr("schtasks /Delete", out, err)
	}
	return nil
}

// ---------------------------------------------------------------- detached

// Spawn starts the worker detached from this process and its terminal (and,
// on Windows, without a window), with its messages appended to spec.LogPath.
// It returns the worker's process id.
func Spawn(spec Spec) (int, error) {
	logf, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer logf.Close()
	cmd := exec.Command(spec.Exe, spec.Args...)
	cmd.Stdin = nil
	cmd.Stdout = logf
	cmd.Stderr = logf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}
