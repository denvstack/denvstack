// Package cli implements the denvstack commands: phase P1 ("identity":
// login, logout, whoami, device, version), `vpn https`, the client of the
// WireGuard-over-HTTPS relay, the unified device (`vpn`, `ssh`) and local
// secrets (`secrets`).
package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/browser"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/protector"
	"github.com/denvstack/denvstack/internal/vpnhttps"
)

// Build information, set with -ldflags "-X …/internal/cli.Version=…".
var (
	Version = "0.5.0"
	Commit  = ""
)

// Exit codes. Documented in README.md.
const (
	ExitOK          = 0
	ExitError       = 1 // unexpected error, network failure, malformed answer
	ExitUsage       = 2 // bad command line
	ExitSignIn      = 3 // not signed in, session or code expired: run `denvstack login`
	ExitDevice      = 4 // device revoked, suspended, expired or unknown; account inactive
	ExitDenied      = 5 // approval denied, role or second factor no longer sufficient
	ExitUnavailable = 6 // device sign-in disabled or not configured on the face
	ExitRateLimited = 7 // the face is rate-limiting this client
	ExitKey         = 8 // the device key is missing or could not be unlocked
	ExitVPN         = 9 // the DenvStack VPN is not set up or not connected on this computer
	// `secrets run` returns the command's own exit code once it has started
	// it; these two follow the shells' convention for a command that could
	// not be started.
	ExitNotExecutable = 126
	ExitNotFound      = 127
	ExitInterrupted   = 130
)

// Env holds everything the commands touch outside the process, so tests can
// replace it.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	HTTPClient     *http.Client
	// OpenBrowser opens a URL; nil uses the platform opener.
	OpenBrowser func(url string) error
	// Sleep waits d or until ctx ends; nil uses a timer.
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time
	// Passphrase asks for a passphrase; nil reads from the terminal.
	Passphrase protector.PassphraseFunc
	// ScryptWorkFactor overrides age's scrypt work factor (tests only).
	ScryptWorkFactor int
	// Keychain builds the OS key-store protector; nil uses the default.
	Keychain func() protector.Protector
	// KeychainAvailable reports whether the OS key store can be used; nil
	// asks the protector package.
	KeychainAvailable func() bool
	Hostname          func() (string, error)
	// VPNService returns the per-user service manager of `vpn https`; nil
	// uses the platform's (launchd, systemd --user, Task Scheduler).
	VPNService func() (vpnhttps.Service, error)
	// VPNSpawn starts the detached worker; nil starts this program again.
	VPNSpawn func(vpnhttps.Spec) (int, error)
	// VPNTerminate signals the worker process to stop; nil sends SIGTERM
	// where the system has it.
	VPNTerminate func(pid int) error
	// VPNWorker may adjust the worker before it runs (tests only).
	VPNWorker func(*vpnhttps.Worker)
	// Executable returns the path of this program; nil asks the OS.
	Executable func() (string, error)
	// HomeDir returns the person's home directory (for ~/.ssh); nil asks the
	// OS. Tests give a temporary directory.
	HomeDir func() (string, error)
	// GOOS overrides the operating system the per-system steps are chosen
	// for (tests only); empty means this build's.
	GOOS string
	// Exec runs an external program (ssh-add, ssh-keygen, nmcli); nil runs it.
	Exec func(ctx context.Context, c Command) ([]byte, error)
	// LookPath finds an external program; nil uses the PATH.
	LookPath func(name string) (string, error)
	// InterfaceAddrs lists this computer's interface addresses; nil asks the OS.
	InterfaceAddrs func() ([]IfaceAddr, error)
	// Probe reports whether a TCP connection to addr can be made (`vpn
	// status`); nil dials with a three-second limit.
	Probe func(ctx context.Context, addr string) error
	// Environ returns this process's environment, the base of what `secrets
	// run` gives the command; nil uses os.Environ.
	Environ func() []string
	// TTY opens the controlling terminal, to ask for a passphrase when
	// standard input belongs to the command of `secrets run`; nil opens
	// /dev/tty (CONIN$ on Windows).
	TTY func() (*os.File, error)
}

// DefaultEnv is the real environment.
func DefaultEnv() *Env {
	return &Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv}
}

type app struct {
	env   *Env
	face  string
	debug bool
	dir   string
	in    *bufio.Reader
	// identity is the unlocked device key, kept for the life of this one
	// command so that a passphrase is asked once.
	identity *age.X25519Identity
	// stdinIsTheCommands: standard input must not be read by this program
	// (`secrets run` hands it to the command untouched).
	stdinIsTheCommands bool
}

// exitError carries an exit code and one plain sentence.
type exitError struct {
	code int
	msg  string
	// silent: the sentence was already given (in a --json document), or the
	// code is the exit code of the command `secrets run` started.
	silent bool
	// server is the face's refusal code, when the error words one.
	server string
}

func (e *exitError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &exitError{code: code, msg: fmt.Sprintf(format, args...)}
}

const usage = `denvstack: DenvStack developer client

Usage:
  denvstack [--face URL] [--debug] <command> [flags]

Commands:
  login     sign this device in through the browser (device authorisation);
            also registers a VPN key and a Git SSH key where the face offers it
  logout    end the device session (--forget-device also deletes the device key
            and everything made with it)
  whoami    show who this device is signed in as (asks the face)
  device    show this device: name, key fingerprints, protector, session end
  vpn       set up and check the DenvStack VPN for this computer (setup, status, clean)
  vpn https carry WireGuard inside HTTPS for networks that block it
            (configure, run, start, stop, status; see "denvstack vpn https --help")
  ssh       set up and check git over SSH for this computer (setup, status, add)
  secrets   run a command with an app's secrets in its environment, through the
            DenvStack VPN (list, keys, run, wipe; see "denvstack secrets --help")
  version   print the client version

Global flags:
  --face URL   the DenvStack face, for example https://dev.denvstack.com
               (remembered after the first login)
  --debug      print request paths and HTTP status codes (never a token or key)
`

// Run runs one command line and returns the exit code.
func Run(ctx context.Context, args []string, env *Env) int {
	a := &app{env: env}
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Getenv(askpassAddrEnv) != "" {
		// Started by ssh-add as its passphrase helper (unified.go).
		return askpassMain(env)
	}
	gfs := flag.NewFlagSet("denvstack", flag.ContinueOnError)
	gfs.SetOutput(io.Discard)
	a.addGlobal(gfs)
	if err := gfs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(env.Stdout, usage)
			return ExitOK
		}
		fmt.Fprintf(env.Stderr, "denvstack: %v\n\n%s", err, usage)
		return ExitUsage
	}
	rest := gfs.Args()
	if len(rest) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitUsage
	}
	cmd, cargs := rest[0], rest[1:]
	var err error
	switch cmd {
	case "login":
		err = a.login(ctx, cargs)
	case "logout":
		err = a.logout(ctx, cargs)
	case "whoami":
		err = a.whoami(ctx, cargs)
	case "device":
		err = a.device(ctx, cargs)
	case "vpn":
		err = a.vpn(ctx, cargs)
	case "ssh":
		err = a.ssh(ctx, cargs)
	case "secrets":
		err = a.secrets(ctx, cargs)
	case "version":
		err = a.version(cargs)
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(env.Stderr, "denvstack: unknown command %q\n\n%s", cmd, usage)
		return ExitUsage
	}
	if err == nil {
		return ExitOK
	}
	code, msg := a.explain(ctx, err)
	if code == ExitOK {
		return ExitOK
	}
	var ee *exitError
	if errors.As(err, &ee) && ee.silent {
		return code
	}
	fmt.Fprintf(env.Stderr, "denvstack: %s\n", msg)
	return code
}

func (a *app) addGlobal(fs *flag.FlagSet) {
	fs.StringVar(&a.face, "face", a.face, "DenvStack face URL")
	fs.BoolVar(&a.debug, "debug", a.debug, "print request paths and status codes")
}

// parseCmd parses a command's flags; global flags are accepted after the
// command too.
func (a *app) parseCmd(name string, fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	a.addGlobal(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(a.env.Stdout, "Usage of denvstack %s:\n", name)
			fs.SetOutput(a.env.Stdout)
			fs.PrintDefaults()
			return &exitError{code: ExitOK}
		}
		return fail(ExitUsage, "%v", err)
	}
	if fs.NArg() > 0 {
		return fail(ExitUsage, "unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func (a *app) configDir() (string, error) {
	if a.dir != "" {
		return a.dir, nil
	}
	d, err := config.Dir(a.env.Getenv)
	if err != nil {
		return "", err
	}
	a.dir = d
	return d, nil
}

func (a *app) loadConfig() (string, *config.Config, error) {
	dir, err := a.configDir()
	if err != nil {
		return "", nil, err
	}
	cfg, err := config.Load(dir)
	if err != nil {
		return "", nil, err
	}
	return dir, cfg, nil
}

// resolveFace returns the --face value if given, else the configured face.
func (a *app) resolveFace(cfg *config.Config) (string, error) {
	f := a.face
	if f == "" {
		f = cfg.Face
	}
	if f == "" {
		return "", fail(ExitUsage, "no face is set; run `denvstack login --face https://<face>` (for example https://dev.denvstack.com)")
	}
	n, err := authapi.NormaliseFace(f)
	if err != nil {
		return "", fail(ExitUsage, "%v", err)
	}
	return n, nil
}

func (a *app) client(face string) (*authapi.Client, error) {
	c, err := authapi.New(face, a.env.HTTPClient)
	if err != nil {
		return nil, fail(ExitUsage, "%v", err)
	}
	c.UserAgent = "denvstack-cli/" + Version + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
	if a.debug {
		c.Debug = func(format string, args ...any) {
			fmt.Fprintf(a.env.Stderr, "debug: "+format+"\n", args...)
		}
	}
	return c, nil
}

// protectorFor returns the protector of the given kind.
func (a *app) protectorFor(kind string) (protector.Protector, error) {
	switch kind {
	case protector.KindFile:
		return &protector.FileProtector{
			Path:       filepath.Join(a.dir, config.FileDeviceKey),
			Passphrase: a.passphrase,
			WorkFactor: a.env.ScryptWorkFactor,
		}, nil
	case protector.KindKeychain:
		if a.env.Keychain != nil {
			return a.env.Keychain(), nil
		}
		return protector.NewKeychain(), nil
	default:
		return nil, fail(ExitKey, "the configuration names an unknown key protector %q", kind)
	}
}

func (a *app) keychainAvailable() bool {
	if a.env.KeychainAvailable != nil {
		return a.env.KeychainAvailable()
	}
	return protector.KeychainAvailable()
}

func (a *app) sleep(ctx context.Context, d time.Duration) error {
	if a.env.Sleep != nil {
		return a.env.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (a *app) openBrowser(u string, allowHTTP bool) error {
	if a.env.OpenBrowser != nil {
		return a.env.OpenBrowser(u)
	}
	return browser.Open(u, allowHTTP)
}

func (a *app) printf(format string, args ...any) {
	fmt.Fprintf(a.env.Stdout, format, args...)
}

func (a *app) warnf(format string, args ...any) {
	fmt.Fprintf(a.env.Stderr, "denvstack: "+format+"\n", args...)
}

// osName is the "os" field sent to auth-api: letters, digits, spaces and
// parentheses only.
func osName() string {
	n := map[string]string{"darwin": "macOS", "windows": "Windows", "linux": "Linux"}[runtime.GOOS]
	if n == "" {
		n = runtime.GOOS
	}
	return n + " (" + runtime.GOARCH + ")"
}

// cleanDeviceName collapses whitespace, drops non-printable characters and
// limits the name to 100 characters (auth-api's rule).
func cleanDeviceName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if r := []rune(out); len(r) > 100 {
		out = string(r[:100])
	}
	return out
}

func (a *app) defaultDeviceName() string {
	h := a.env.Hostname
	if h == nil {
		h = os.Hostname
	}
	name, err := h()
	if err == nil {
		name = cleanDeviceName(strings.TrimSuffix(name, ".local"))
	}
	if err != nil || name == "" {
		return "denvstack device"
	}
	return name
}

func formatTime(s string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	local := t.Local().Format("2006-01-02 15:04 MST")
	d := t.Sub(now).Round(time.Minute)
	if d > 0 {
		return fmt.Sprintf("%s (in %s)", local, strings.TrimSuffix(d.String(), "0s"))
	}
	return local + " (ended)"
}

func formatAbs(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.Local().Format("2006-01-02 15:04 MST")
}
