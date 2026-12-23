package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/sshconfig"
	"github.com/denvstack/denvstack/internal/sshkey"
)

const sshUsage = `denvstack ssh: git over SSH with this computer's own key

Usage:
  denvstack ssh setup  [--security-key] [--no-agent]
  denvstack ssh status [--json]
  denvstack ssh add

` + "`denvstack login`" + ` makes an ed25519 key for the face's Git service and registers its public half
when you approve this computer with a passkey. ` + "`setup`" + ` asks the face to put the key on your Git
account, writes the host entry in ~/.ssh/config (between two marker lines; nothing else in the
file is touched) and loads the key into your SSH agent. ` + "`add`" + ` loads it again, for example after a
restart on Linux. ` + "`setup --security-key`" + ` makes the key on a FIDO2 security key instead (a touch per
git operation). See docs/DEVELOPER_DEVICE.md.
`

func (a *app) ssh(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.env.Stdout, sshUsage)
		return nil
	}
	switch args[0] {
	case "setup":
		return a.sshSetup(ctx, args[1:])
	case "status":
		return a.sshStatus(ctx, args[1:])
	case "add":
		return a.sshAdd(ctx, args[1:])
	}
	return fail(ExitUsage, "unknown command %q; see `denvstack ssh --help`", "ssh "+args[0])
}

// gitState is the sentence and exit code of one `git_ssh.state`
// (docs/PROTOCOL.md, "Enrolment"). Every state of the contract is here
// (TestEveryGitStateHasASentence).
func gitState(p *authapi.GitSSHPart) (int, string) {
	if p == nil {
		return ExitUsage, gitStates["not_requested"].msg
	}
	key := p.State
	if p.State == "refused" && p.Error != "" {
		key = "refused:" + p.Error
	}
	if r, ok := gitStates[key]; ok {
		return r.code, r.msg
	}
	if r, ok := gitStates[p.State]; ok {
		return r.code, r.msg
	}
	return ExitError, "The face answered a Git key state this client does not know; install a newer denvstack."
}

var gitStates = map[string]refusal{
	"active":                           {ExitOK, "The key is on your Git account."},
	"not_requested":                    {ExitUsage, "This device registered no Git SSH key; run `denvstack login` without --secrets-only."},
	"not_configured":                   {ExitUnavailable, "This face has no Git service for device keys, so no Git key was added."},
	"no_gitlab_account":                {ExitDenied, "You have no Git account on this face yet; sign in to the face's Git service once in the browser (or ask your organisation admin), then run `denvstack ssh setup` again."},
	"expired":                          {ExitSignIn, "The approval of this computer is older than the Git key's lifetime, so the key lapsed; run `denvstack login` and approve again."},
	"refused":                          {ExitDenied, "The face's Git service refused this computer's SSH key."},
	"refused:ssh_key_in_use_elsewhere": {ExitDenied, "Another Git account already holds this SSH key, so it was not added; the key was deleted from this computer and `denvstack login` makes a new one."},
	"unavailable":                      {ExitUnavailable, "The face's Git service did not answer; run `denvstack ssh setup` again in a few minutes."},
}

func tildePath(name string) string { return "~/.ssh/" + name }

// knownHostsName is the managed known-hosts file of a face, in ~/.ssh.
func knownHostsName(face string) string { return "denvstack_" + faceSlug(face) + "_known_hosts" }

func (a *app) sshSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ssh setup", flag.ContinueOnError)
	securityKey := fs.Bool("security-key", false, "make the key on a FIDO2 security key (sk-ssh-ed25519@openssh.com): a touch per git operation; needs `denvstack login` afterwards")
	noAgent := fs.Bool("no-agent", false, "do not load the key into the SSH agent (and, on macOS, do not store its passphrase in the login keychain)")
	if err := a.parseCmd("ssh setup", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if !cfg.HasDevice() {
		return fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	if *securityKey {
		return a.sshMakeSecurityKey(ctx, dir, cfg)
	}
	if cfg.SSHPublicKey == "" {
		return fail(ExitUsage, "This computer has no Git SSH key for %s; run `denvstack login` (without --secrets-only) to make and register one.", orDash(cfg.Face))
	}
	if hasSession(dir) && !cfg.HasRegistered("git_ssh") {
		return fail(ExitSignIn, "The Git SSH key on this computer is not registered with %s; run `denvstack login` and approve with a passkey.", cfg.Face)
	}
	dd, err := a.developerDevice(ctx, cfg, true)
	if err != nil {
		return err
	}
	part := dd.GitSSH
	code, msg := gitState(part)
	if code != ExitOK {
		if part != nil && part.State == "refused" && part.Error == "ssh_key_in_use_elsewhere" {
			a.dropSSHKey(ctx, cfg)
			_ = config.Save(dir, cfg)
		}
		return fail(code, "%s", msg)
	}
	if part.Fingerprint != "" && part.Fingerprint != cfg.SSHFingerprint {
		return fail(ExitError, "The face holds another SSH key (%s) for this device than this computer's (%s); run `denvstack login` to register this one.", part.Fingerprint, cfg.SSHFingerprint)
	}
	sshDir, err := a.sshDir()
	if err != nil {
		return err
	}
	entry := sshconfig.Entry{Face: faceHost(cfg.Face), Host: part.Host, Port: part.Port, User: part.User,
		IdentityFile: tildePath(filepath.Base(cfg.SSHKeyFile))}
	// The Git service's host keys, when the face names them (optional): they
	// are pinned in a file of this client's own, beside the person's.
	khPath := filepath.Join(sshDir, knownHostsName(cfg.Face))
	var known []byte
	if len(part.HostKeys) > 0 {
		if _, lerr := entry.Lines(); lerr != nil {
			return fail(ExitError, "could not write the host entry: %v", lerr)
		}
		known, err = sshkey.KnownHosts(part.Host, part.Port, part.HostKeys)
		if err != nil {
			return fail(ExitError, "The Git host keys %s gave cannot be used: %v; nothing was written.", cfg.Face, err)
		}
		entry.KnownHostsFile = tildePath(filepath.Base(khPath))
	}
	cfgPath := filepath.Join(sshDir, "config")
	if known != nil {
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			return err
		}
		if err := fsutil.WriteFileAtomic(khPath, known, 0o600); err != nil {
			return fail(ExitError, "could not write the Git host keys to %s: %v", khPath, err)
		}
	}
	changed, err := sshconfig.WriteFile(cfgPath, entry)
	if err != nil {
		return fail(ExitError, "could not write the host entry to %s: %v", cfgPath, err)
	}
	if known == nil {
		_ = os.Remove(khPath) // the face names none (any more): as before 0.5.0
	}
	cfg.SSHHost, cfg.SSHConfigWritten = part.Host, entry.Face
	if err := config.Save(dir, cfg); err != nil {
		return err
	}
	a.printf("Git SSH key:     %s (%s), on your Git account", cfg.SSHFingerprint, cfg.SSHKeyType)
	if part.ExpiresAt != "" {
		a.printf(" until %s", formatAbs(part.ExpiresAt))
	}
	a.printf("\n")
	if changed {
		a.printf("Host entry:      written to %s for %s (port %d, user %s)\n", cfgPath, part.Host, part.Port, part.User)
	} else {
		a.printf("Host entry:      already in %s for %s (port %d, user %s)\n", cfgPath, part.Host, part.Port, part.User)
	}
	if known != nil {
		a.printf("Host keys:       %d pinned in %s (from the face); ssh refuses another key for %s\n", bytes.Count(known, []byte("\n")), khPath, part.Host)
	} else {
		a.printf("Host keys:       not named by this face; ssh asks you to confirm the key at the first connection\n")
	}
	switch {
	case cfg.SSHKeyType == sshkey.TypeEd25519SK:
		a.printf("SSH agent:       not needed; your security key is asked for a touch at each git operation\n")
	case *noAgent:
		a.printf("SSH agent:       not loaded (--no-agent); `denvstack ssh add` loads the key\n")
	default:
		if err := a.sshAgentAdd(ctx, cfg, true); err != nil {
			a.printf("SSH agent:       not loaded: %v\n", err)
			a.printf("%s\n", a.agentHelp())
		} else if a.goos() == "darwin" {
			a.printf("SSH agent:       loaded; the key's passphrase is in your login keychain, so ssh finds it after a restart\n")
		} else {
			a.printf("SSH agent:       loaded; after a restart run `denvstack ssh add`\n")
		}
	}
	a.printf("Git over SSH works only through the DenvStack VPN (`denvstack vpn status`). Try it: ssh -T %s@%s\n", part.User, part.Host)
	return nil
}

// agentHelp says exactly what the person must do when the key could not be
// loaded into an SSH agent, per operating system.
func (a *app) agentHelp() string {
	switch a.goos() {
	case "windows":
		return "Start the OpenSSH agent once, in a PowerShell opened as administrator: `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`. Then run `denvstack ssh add`."
	case "darwin":
		return "Run `denvstack ssh add` in a normal Terminal window (macOS starts the SSH agent itself)."
	}
	return "Start an SSH agent in this session (`eval \"$(ssh-agent -s)\"`, or use your desktop's), then run `denvstack ssh add`."
}

func (a *app) sshAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ssh add", flag.ContinueOnError)
	if err := a.parseCmd("ssh add", fs, args); err != nil {
		return err
	}
	_, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if cfg.SSHPublicKey == "" || !exists(cfg.SSHKeyFile) {
		return fail(ExitUsage, "This computer has no Git SSH key; run `denvstack login`, then `denvstack ssh setup`.")
	}
	if cfg.SSHKeyType == sshkey.TypeEd25519SK {
		a.printf("A security-key SSH key is not loaded into an agent; your security key is asked at each git operation.\n")
		return nil
	}
	if err := a.sshAgentAdd(ctx, cfg, true); err != nil {
		return fail(ExitError, "The key was not loaded into the SSH agent: %v. %s", err, a.agentHelp())
	}
	a.printf("Loaded %s into the SSH agent.\n", cfg.SSHKeyFile)
	return nil
}

// sshMakeSecurityKey makes an sk-ssh-ed25519@openssh.com key with the
// system's ssh-keygen (it talks to the FIDO2 key and asks for a touch) and
// puts it in the place of the software key. Only on explicit choice.
func (a *app) sshMakeSecurityKey(ctx context.Context, dir string, cfg *config.Config) error {
	if cfg.Face == "" {
		return fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	if cfg.SSHKeyType == sshkey.TypeEd25519SK && exists(cfg.SSHKeyFile) {
		a.printf("This computer already has a security-key SSH key (%s); run `denvstack ssh setup` to use it.\n", cfg.SSHFingerprint)
		return nil
	}
	keygen, err := a.lookPath("ssh-keygen")
	if err != nil {
		return fail(ExitError, "`ssh-keygen` was not found; a security-key SSH key needs OpenSSH 8.2 or later.")
	}
	sshDir, err := a.sshDir()
	if err != nil {
		return err
	}
	path := filepath.Join(sshDir, sshKeyName(cfg.Face, true))
	if exists(path) || exists(path+".pub") {
		return fail(ExitError, "A key file is already at %s; it was left alone. Move it away and run this again.", path)
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	a.printf("Making an SSH key on your security key; touch it when it blinks (it may ask for its PIN first).\n")
	_, err = a.exec(ctx, Command{Name: keygen, Interactive: true,
		Args: []string{"-q", "-t", "ed25519-sk", "-N", "", "-C", "denvstack " + faceHost(cfg.Face), "-f", path}})
	if err != nil {
		_ = os.Remove(path)
		_ = os.Remove(path + ".pub")
		return fail(ExitError, "ssh-keygen could not make a key on a security key (is one plugged in, and is OpenSSH 8.2 or later?).")
	}
	line, err := os.ReadFile(path + ".pub")
	var pub *sshkey.Public
	if err == nil {
		pub, err = sshkey.ParsePublic(string(line))
	}
	if err != nil || pub.Type != sshkey.TypeEd25519SK {
		_ = os.Remove(path)
		_ = os.Remove(path + ".pub")
		return fail(ExitError, "ssh-keygen did not write a security-key SSH key; nothing was changed.")
	}
	_ = os.Chmod(path, 0o600)
	a.dropSSHKey(ctx, cfg) // the software key, its passphrase and the host entry
	cfg.SSHPublicKey, cfg.SSHFingerprint, cfg.SSHKeyType, cfg.SSHKeyFile = pub.Line, pub.Fingerprint, pub.Type, path
	// The registered key is no longer this computer's key.
	var regs []string
	for _, r := range strings.Split(cfg.Registers, ",") {
		if r != "" && r != "git_ssh" {
			regs = append(regs, r)
		}
	}
	cfg.Registers = strings.Join(regs, ",")
	if err := config.Save(dir, cfg); err != nil {
		return err
	}
	a.printf("Made the key %s (%s).\n", pub.Fingerprint, pub.Type)
	a.printf("It is not registered yet: run `denvstack login` and approve with your passkey, then `denvstack ssh setup`.\n")
	return nil
}

// sshStatusJSON is the --json answer of `ssh status`.
type sshStatusJSON struct {
	Face           string `json:"face,omitempty"`
	KeyType        string `json:"key_type,omitempty"`
	KeyFile        string `json:"key_file,omitempty"`
	KeyPresent     bool   `json:"key_present"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	Registered     bool   `json:"registered"`
	KeysApprovedAt string `json:"keys_approved_at,omitempty"`
	HostEntry      bool   `json:"host_entry"`
	// HostKeysPinned: the host entry names the managed known-hosts file and
	// the file is there.
	HostKeysPinned bool   `json:"host_keys_pinned"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	User           string `json:"user,omitempty"`
	// State is the face's `git_ssh.state`; empty when the face was not asked
	// or refused the whole call (then ServerError has the code).
	State       string `json:"state,omitempty"`
	StateError  string `json:"state_error,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	ServerError string `json:"server_error,omitempty"`
	Explanation string `json:"explanation,omitempty"`
}

func (a *app) sshStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ssh status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if err := a.parseCmd("ssh status", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	out := sshStatusJSON{Face: cfg.Face, KeyType: cfg.SSHKeyType, KeyFile: cfg.SSHKeyFile,
		KeyPresent: cfg.SSHKeyFile != "" && exists(cfg.SSHKeyFile), Fingerprint: cfg.SSHFingerprint,
		Registered: cfg.HasRegistered("git_ssh"), KeysApprovedAt: cfg.KeysApprovedAt}
	if sshDir, derr := a.sshDir(); derr == nil && cfg.Face != "" {
		if e, rerr := sshconfig.ReadFile(filepath.Join(sshDir, "config"), faceHost(cfg.Face)); rerr == nil && e != nil {
			out.HostEntry, out.Host, out.Port, out.User = true, e.Host, e.Port, e.User
			out.HostKeysPinned = e.KnownHostsFile != "" && exists(filepath.Join(sshDir, knownHostsName(cfg.Face)))
		}
	}
	var result error
	switch {
	case cfg.SSHPublicKey == "":
		out.Explanation = "This computer has no Git SSH key; `denvstack login` (without --secrets-only) makes and registers one where the face offers it."
	case !cfg.HasDevice() || !hasSession(dir):
		out.Explanation = "This device is not signed in, so the face was not asked; run `denvstack login`."
		result = fail(ExitSignIn, "%s", out.Explanation)
	default:
		dd, derr := a.developerDevice(ctx, cfg, false)
		if derr != nil {
			code, msg := a.explain(ctx, derr)
			if e, ok := authapi.AsError(derr); ok {
				out.ServerError = e.Code
			}
			out.Explanation = msg
			result = fail(code, "%s", msg)
			// A refusal may have deleted the key (the wipe rules): show what is left.
			out.KeyPresent = cfg.SSHKeyFile != "" && exists(cfg.SSHKeyFile)
			out.Registered = cfg.HasRegistered("git_ssh")
		} else {
			code, msg := gitState(dd.GitSSH)
			if p := dd.GitSSH; p != nil {
				out.State, out.StateError, out.ExpiresAt = p.State, p.Error, p.ExpiresAt
				if p.State == "active" && p.Fingerprint != "" && p.Fingerprint != cfg.SSHFingerprint {
					code, msg = ExitError, "The face holds another SSH key for this device than this computer's; run `denvstack login` to register this one."
				}
			} else {
				out.State = "not_requested"
			}
			out.Explanation = msg
			if code != ExitOK {
				result = fail(code, "%s", msg)
			} else if !out.HostEntry {
				out.Explanation = msg + " The host entry is not in ~/.ssh/config; run `denvstack ssh setup`."
			}
		}
	}
	if *asJSON {
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(&out); err != nil {
			return err
		}
		return quiet(result)
	}
	if out.Fingerprint != "" {
		present := ""
		if !out.KeyPresent {
			present = " (KEY FILE MISSING)"
		}
		a.printf("Key:             %s, %s%s\n", out.KeyType, out.KeyFile, present)
		a.printf("Fingerprint:     %s\n", out.Fingerprint)
		if out.Registered {
			when := ""
			if out.KeysApprovedAt != "" {
				when = ", approved " + formatAbs(out.KeysApprovedAt)
			}
			a.printf("Registered:      yes%s\n", when)
		} else {
			a.printf("Registered:      not in a current session\n")
		}
	} else {
		a.printf("Key:             none\n")
	}
	if out.HostEntry {
		a.printf("Host entry:      %s port %d user %s (in ~/.ssh/config)\n", out.Host, out.Port, out.User)
		if out.HostKeysPinned {
			a.printf("Host keys:       pinned (from the face)\n")
		} else {
			a.printf("Host keys:       not pinned\n")
		}
	} else {
		a.printf("Host entry:      not written\n")
	}
	switch {
	case out.State == "active" && result == nil:
		until := ""
		if out.ExpiresAt != "" {
			until = " until " + formatTime(out.ExpiresAt, a.env.Now())
		}
		a.printf("Git service:     active%s\n", until)
	case out.State != "":
		a.printf("Git service:     %s\n", strings.TrimSpace(out.State+" "+out.StateError))
	default:
		a.printf("Git service:     not known\n")
	}
	if result == nil && out.Explanation != "" {
		a.printf("%s\n", out.Explanation)
	}
	return result
}

// quiet keeps an error's exit code but not its sentence: with --json the
// sentence is already in the document.
func quiet(err error) error {
	if err == nil {
		return nil
	}
	if ee, ok := err.(*exitError); ok {
		return &exitError{code: ee.code, msg: ee.msg, silent: true}
	}
	return err
}
