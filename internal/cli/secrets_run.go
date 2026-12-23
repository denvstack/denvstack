package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"unsafe"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/secretbundle"
)

// `denvstack secrets run`: one app's secrets as the environment of exactly
// one command (docs/LOCAL_SECRETS.md).
//
// What this file guarantees: no value is written to a file, printed, logged
// or put in an error; the opened values live in byte buffers that are
// overwritten as soon as the command has been started. What it cannot
// guarantee is stated in the documentation: the command itself has the
// values (that is the purpose), and the copies the Go runtime and the
// operating system make while starting it are out of this program's reach.

const (
	clashSecret = "secret"
	clashKeep   = "keep"
	clashFail   = "fail"
)

// debugf prints one --debug line: names, ids and counts, never a value.
func (a *app) debugf(format string, args ...any) {
	if a.debug {
		fmt.Fprintf(a.env.Stderr, "debug: "+format+"\n", args...)
	}
}

func (a *app) environ() []string {
	if a.env.Environ != nil {
		return a.env.Environ()
	}
	return os.Environ()
}

// parseOnly reads --only: a comma-separated list of key names, or all keys.
func parseOnly(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return []string{"*"}, nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !keyName(k) {
			return nil, fail(ExitUsage, "--only takes key names separated by commas (letters, digits, _ . -); %q is not one", k)
		}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return []string{"*"}, nil
	}
	if len(keys) > 500 {
		return nil, fail(ExitUsage, "--only takes at most 500 key names")
	}
	sort.Strings(keys)
	return keys, nil
}

func (a *app) secretsRun(ctx context.Context, args []string) error {
	// Everything after the first "--" is the command, untouched.
	var command []string
	split := false
	for i, arg := range args {
		if arg == "--" {
			args, command, split = args[:i], args[i+1:], true
			break
		}
	}
	a.stdinIsTheCommands = true
	fs := flag.NewFlagSet("secrets run", flag.ContinueOnError)
	envFlag := fs.String("env", "", "the environment: its id, or its name as `denvstack secrets list` shows it")
	svcFlag := fs.String("service", "", "the app whose secrets the command gets")
	onlyFlag := fs.String("only", "", "give the command only these keys (comma-separated names); default: all")
	clashFlag := fs.String("clash", clashSecret, "when a key has the name of a variable that is already set: secret (the delivered value is used for the command), keep (this computer's value stays) or fail (stop before the command starts)")
	fresh := fs.Bool("fresh", false, "ask the face for a new bundle even when a stored one is still valid")
	if err := a.parseCmd("secrets run", fs, args); err != nil {
		return err
	}
	switch *clashFlag {
	case clashSecret, clashKeep, clashFail:
	default:
		return fail(ExitUsage, "--clash must be secret, keep or fail")
	}
	if !split || len(command) == 0 {
		return fail(ExitUsage, "give the command after `--`, for example: denvstack secrets run --env staging --service shop-api -- npm run dev")
	}
	if *envFlag == "" || *svcFlag == "" {
		return fail(ExitUsage, "give --env and --service; `denvstack secrets list` shows the names")
	}
	keys, err := parseOnly(*onlyFlag)
	if err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	a.sweepBundles()
	if !cfg.HasDevice() || !hasSession(dir) {
		return fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	// The command is found with this computer's own PATH, before anything
	// is fetched or opened: a delivered value cannot choose the program.
	program, err := exec.LookPath(command[0])
	if err != nil {
		return fail(ExitNotFound, "the command %q was not found", command[0])
	}

	vals, err := a.bundleValues(ctx, dir, cfg, *envFlag, *svcFlag, keys, *fresh)
	if err != nil {
		return err
	}
	defer vals.Wipe()

	child, err := a.buildChildEnv(vals, keys, *clashFlag)
	if err != nil {
		return err
	}
	defer child.wipe()
	a.debugf("starting the command with %d secret variables (names: %s)", len(child.set), strings.Join(child.set, ", "))
	return a.runChild(program, command, child)
}

// bundleValues returns the opened values for what is asked: from a valid
// cached bundle when there is one, else from a new bundle, which is cached
// (sealed) after every check has passed.
func (a *app) bundleValues(ctx context.Context, dir string, cfg *config.Config, environment, service string, keys []string, fresh bool) (*secretbundle.Values, error) {
	open := func(o *secretbundle.Outer, envID string) (*secretbundle.Values, error) {
		id, err := a.loadIdentity(cfg)
		if err != nil {
			return nil, err
		}
		return o.Open(id, secretbundle.Want{Environment: envID, Service: service, DeviceID: cfg.DeviceID,
			Fingerprint: cfg.RecipientFingerprint, Now: a.env.Now()})
	}
	fromCache := func() (*secretbundle.Values, error) {
		e := a.cachedBundle(dir, cfg, environment, service, keys)
		if e == nil {
			return nil, nil
		}
		vals, err := open(e.outer, "")
		if err != nil {
			var be *secretbundle.Error
			if errors.As(err, &be) {
				_ = os.Remove(e.path)
				return nil, nil // a new bundle is asked for instead
			}
			return nil, err
		}
		a.debugf("using the stored bundle %s (valid until %s); the face was not asked", plainText(e.outer.BundleID, 80), plainText(e.outer.NotAfter, 40))
		return vals, nil
	}
	if !fresh {
		if vals, err := fromCache(); vals != nil || err != nil {
			return vals, err
		}
	}

	if err := a.secretsReady(dir, cfg); err != nil {
		return nil, err
	}
	envID, err := a.resolveEnvironment(ctx, cfg, environment, service)
	var raw json.RawMessage
	if err == nil {
		err = a.secretsCall(ctx, cfg, func(c *authapi.Client, token string) error {
			var cerr error
			raw, cerr = c.LocalSecretsBundle(ctx, token, envID, service, keys)
			return cerr
		})
	}
	if err != nil {
		// The face could not check something just now: a stored bundle that
		// is still valid may be used (only --fresh gets here with one).
		var ee *exitError
		if fresh && errors.As(err, &ee) && retryLater[ee.server] {
			if vals, cerr := fromCache(); vals != nil && cerr == nil {
				a.warnf("%s A stored bundle that is still valid is used instead.", ee.msg)
				return vals, nil
			}
		}
		return nil, err
	}
	o, err := secretbundle.ParseOuter(raw)
	if err != nil {
		return nil, bundleSentence(err)
	}
	vals, err := open(o, envID)
	if err != nil {
		var be *secretbundle.Error
		if errors.As(err, &be) {
			return nil, bundleSentence(err)
		}
		return nil, err
	}
	if !isAllKeys(keys) {
		for _, k := range keys {
			if _, ok := vals.Get(k); !ok {
				vals.Wipe()
				return nil, bundleSentence(&secretbundle.Error{Reason: "an asked key is not in it"})
			}
		}
	}
	if err := a.storeBundle(cfg, environment, keys, o, raw); err != nil {
		a.warnf("the sealed bundle could not be stored (%v); the face will be asked again next time", err)
	}
	return vals, nil
}

// childEnv is the environment of the command. The entries that hold a
// delivered value are strings over buffers this program owns, so that wipe
// can overwrite them once the command has been started.
type childEnv struct {
	env  []string
	bufs [][]byte
	set  []string // names of the delivered variables, for --debug
}

func (c *childEnv) wipe() {
	for _, b := range c.bufs {
		for i := range b {
			b[i] = 0
		}
	}
	c.bufs, c.env = nil, nil
}

// loaderVariable reports whether a variable changes which code a program
// loads. Such a name is never taken from a bundle.
func loaderVariable(name string) bool {
	u := strings.ToUpper(name)
	return strings.HasPrefix(u, "LD_") || strings.HasPrefix(u, "DYLD_")
}

// buildChildEnv merges the values into this process's environment. keys is
// what was asked (a stored bundle of all keys may hold more). Names only
// are ever reported.
func (a *app) buildChildEnv(vals *secretbundle.Values, keys []string, clash string) (*childEnv, error) {
	fold := func(s string) string { return s }
	if a.goos() == "windows" {
		fold = strings.ToUpper // variable names are case-insensitive there
	}
	wanted := map[string]bool{}
	for _, k := range keys {
		wanted[k] = true
	}
	base := a.environ()
	have := map[string]bool{}
	for _, kv := range base {
		if i := strings.IndexByte(kv, '='); i > 0 {
			have[fold(kv[:i])] = true
		}
	}
	var invalid, loader, replaced, kept []string
	replace := map[string]bool{}
	out := &childEnv{}
	for _, name := range vals.Names {
		if !isAllKeys(keys) && !wanted[name] {
			continue
		}
		val, _ := vals.Get(name)
		switch {
		case !keyName(name) || hasNUL(val):
			invalid = append(invalid, fmt.Sprintf("%q", plainText(name, 80)))
			continue
		case loaderVariable(name):
			loader = append(loader, name)
			continue
		}
		if have[fold(name)] {
			if clash == clashKeep {
				kept = append(kept, name)
				continue
			}
			replaced = append(replaced, name)
			replace[fold(name)] = true
		}
		buf := make([]byte, 0, len(name)+1+len(val))
		buf = append(append(append(buf, name...), '='), val...)
		out.bufs = append(out.bufs, buf)
		out.set = append(out.set, name)
	}
	if len(invalid) > 0 {
		a.warnf("not given to the command, because the name or the value cannot be an environment variable: %s", strings.Join(invalid, ", "))
	}
	if len(loader) > 0 {
		a.warnf("not given to the command, because these names change which code a program loads: %s", strings.Join(loader, ", "))
	}
	if len(replaced) > 0 && clash == clashFail {
		out.wipe()
		return nil, fail(ExitUsage, "These names are already set in this environment: %s. The command was not started; choose `--clash secret` (the delivered value is used) or `--clash keep` (this computer's value stays).", strings.Join(replaced, ", "))
	}
	if len(replaced) > 0 {
		a.warnf("already set on this computer; the command gets the delivered value (`--clash keep` keeps this computer's): %s", strings.Join(replaced, ", "))
	}
	if len(kept) > 0 {
		a.warnf("already set on this computer; the command keeps this computer's value (--clash keep): %s", strings.Join(kept, ", "))
	}
	for _, kv := range base {
		if i := strings.IndexByte(kv, '='); i > 0 && replace[fold(kv[:i])] {
			continue
		}
		out.env = append(out.env, kv)
	}
	for _, b := range out.bufs {
		// A string over the buffer, not a copy: wipe() overwrites it. It is
		// read only by the start of the command, before the wipe.
		out.env = append(out.env, unsafe.String(unsafe.SliceData(b), len(b)))
	}
	return out, nil
}

func hasNUL(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

// runChild starts the command, overwrites the values, waits, and returns
// the command's exit code as its own. Standard input, output and error are
// the command's directly.
func (a *app) runChild(program string, command []string, env *childEnv) error {
	cmd := exec.Command(program, command[1:]...)
	cmd.Args[0] = command[0]
	cmd.Env = env.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.env.Stdin, a.env.Stdout, a.env.Stderr
	relay := newSignalRelay()
	defer relay.stop()
	err := cmd.Start()
	// Started or not, this program no longer needs the values.
	cmd.Env = nil
	env.wipe()
	if err != nil {
		code := ExitNotExecutable
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			code = ExitNotFound
		}
		return fail(code, "the command %q could not be started: %v", command[0], startError(err))
	}
	relay.attach(cmd.Process)
	werr := cmd.Wait()
	if cmd.ProcessState == nil {
		return fail(ExitError, "waiting for the command failed: %v", werr)
	}
	if code := childExitCode(cmd.ProcessState); code != 0 {
		return &exitError{code: code, silent: true}
	}
	return nil
}

// startError keeps the system's reason and drops the path and arguments.
func startError(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var ee *exec.Error
	if errors.As(err, &ee) {
		return ee.Err
	}
	return err
}

// forwardToChild is the rule for a signal that reaches this program while
// the command runs. On Windows there is nothing to forward: the console
// delivers Ctrl-C and Ctrl-Break to every process attached to it, the
// command included, and this program only has to outlive them. Elsewhere a
// signal is passed on, except a keyboard signal (Ctrl-C, Ctrl-\) when this
// program is in the terminal's foreground group: the terminal has then sent
// it to the command already, and a second copy would be wrong.
func forwardToChild(goos string, keyboardSignal, foreground bool) bool {
	if goos == "windows" {
		return false
	}
	return !(keyboardSignal && foreground)
}
