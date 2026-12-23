package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/devicekey"
	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/sshconfig"
	"github.com/denvstack/denvstack/internal/sshkey"
	"github.com/denvstack/denvstack/internal/wgkey"
)

// The unified device (docs/PROTOCOL.md "Unified device",
// docs/DEVELOPER_DEVICE.md): one sign-in registers the secrets key, a VPN
// key and a Git SSH key. This file holds what `login`, `vpn setup`,
// `vpn status`, `ssh setup` and `ssh status` share: where the two extra
// private keys live, when they are deleted, and the two enrolment routes.
//
// Where the private halves are kept:
//
//   - WireGuard: sealed (age) to the device recipient in wg-key.age, exactly
//     as the session is. Reading it needs the unlocked device key, so it is
//     protected by the same protector (OS key store or passphrase file).
//   - SSH: an OpenSSH private key file under ~/.ssh, mode 0600, encrypted
//     with a random passphrase that is sealed the same way in
//     ssh-passphrase.age. A security-key SSH key has no secret on disk.
//
// Neither private key, nor the passphrase, is ever printed or logged.

// Command is one external program run (ssh-add, ssh-keygen, nmcli).
type Command struct {
	Name string
	Args []string
	// Env is added to this process's environment.
	Env []string
	// Interactive attaches the terminal (ssh-keygen asks for a touch).
	Interactive bool
}

// IfaceAddr is one address of a local network interface.
type IfaceAddr struct {
	Interface string
	Addr      netip.Addr
}

func (a *app) goos() string {
	if a.env.GOOS != "" {
		return a.env.GOOS
	}
	return runtime.GOOS
}

func (a *app) home() (string, error) {
	if a.env.HomeDir != nil {
		return a.env.HomeDir()
	}
	return os.UserHomeDir()
}

func (a *app) lookPath(name string) (string, error) {
	if a.env.LookPath != nil {
		return a.env.LookPath(name)
	}
	return exec.LookPath(name)
}

func (a *app) exec(ctx context.Context, c Command) ([]byte, error) {
	if a.env.Exec != nil {
		return a.env.Exec(ctx, c)
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Env = append(os.Environ(), c.Env...)
	if c.Interactive {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = a.env.Stdin, a.env.Stderr, a.env.Stderr
		return nil, cmd.Run()
	}
	return cmd.CombinedOutput()
}

func (a *app) executable() (string, error) {
	if a.env.Executable != nil {
		return a.env.Executable()
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return exe, nil
}

// faceHost is the face's host (with a port when it has one): the name in the
// SSH block markers.
func faceHost(face string) string {
	u, err := url.Parse(face)
	if err != nil || u.Host == "" {
		return face
	}
	return strings.ToLower(u.Host)
}

// faceSlug turns the face's host into a file-name part:
// dev.example.com -> dev-example-com.
func faceSlug(face string) string {
	var b strings.Builder
	for _, c := range faceHost(face) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func (a *app) sshDir() (string, error) {
	h, err := a.home()
	if err != nil {
		return "", fail(ExitError, "cannot find your home directory: %v", err)
	}
	return filepath.Join(h, ".ssh"), nil
}

// sshKeyName is the key file's name: denvstack_<face>_ed25519, with _sk for
// a security key. Never the person's default key.
func sshKeyName(face string, securityKey bool) string {
	n := "denvstack_" + faceSlug(face) + "_ed25519"
	if securityKey {
		n += "_sk"
	}
	return n
}

// ownSSHKey reports whether path is a key file this client wrote: directly
// inside ~/.ssh and named denvstack_*. Nothing else is ever deleted.
func (a *app) ownSSHKey(path string) bool {
	dir, err := a.sshDir()
	if err != nil || path == "" {
		return false
	}
	return filepath.Dir(path) == dir && strings.HasPrefix(filepath.Base(path), "denvstack_")
}

func (a *app) sealedPath(name string) string { return filepath.Join(a.dir, name) }

func (a *app) storeSealed(cfg *config.Config, name, secret string) error {
	sealed, err := devicekey.Seal(cfg.Recipient, []byte(secret))
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(a.sealedPath(name), sealed, 0o600)
}

func (a *app) loadSealed(cfg *config.Config, name, what string) (string, error) {
	sealed, err := os.ReadFile(a.sealedPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", fail(ExitKey, "%s is missing from this computer; run `denvstack login` to make a new one.", what)
	}
	if err != nil {
		return "", err
	}
	id, err := a.loadIdentity(cfg)
	if err != nil {
		return "", err
	}
	out, err := devicekey.Open(id, sealed)
	if err != nil {
		return "", fail(ExitKey, "%s could not be opened with this device's key; run `denvstack login` to make a new one.", what)
	}
	return string(out), nil
}

// loadWGKey returns this computer's WireGuard private key. It is used only
// to write the WireGuard configuration file.
func (a *app) loadWGKey(cfg *config.Config) (string, error) {
	priv, err := a.loadSealed(cfg, config.FileWGKey, "This computer's VPN key")
	if err != nil {
		return "", err
	}
	if pub, perr := wgkey.Public(priv); perr != nil || pub != cfg.WGPublicKey {
		return "", fail(ExitKey, "The stored VPN key is not the one registered for this computer; run `denvstack login` to make a new one.")
	}
	return priv, nil
}

// pendingKeys are the extra keys offered to the face in one sign-in. A new
// key exists only in memory until the face says it registered it.
type pendingKeys struct {
	wgPriv, wgPub, wgFP string
	wgNew               bool

	ssh     *sshkey.Generated // nil when an existing key is offered
	sshPub  *sshkey.Public    // nil when no SSH key is offered
	sshPath string
	sshNew  bool
}

// prepareUnifiedKeys picks the keys to offer: the ones this computer already
// has for the face, else new ones. Nothing is written here.
func (a *app) prepareUnifiedKeys(cfg *config.Config, face string) (*pendingKeys, error) {
	pk := &pendingKeys{}
	if cfg.WGPublicKey != "" && wgkey.Valid(cfg.WGPublicKey) && exists(a.sealedPath(config.FileWGKey)) {
		pk.wgPub = cfg.WGPublicKey
	} else {
		priv, pub, err := wgkey.Generate()
		if err != nil {
			return nil, err
		}
		pk.wgPriv, pk.wgPub, pk.wgNew = priv, pub, true
	}
	pk.wgFP, _ = wgkey.Fingerprint(pk.wgPub)

	if cfg.SSHPublicKey != "" && cfg.SSHKeyFile != "" && exists(cfg.SSHKeyFile) &&
		(cfg.SSHKeyType == sshkey.TypeEd25519SK || exists(a.sealedPath(config.FileSSHPassphrase))) {
		if p, err := sshkey.ParsePublic(cfg.SSHPublicKey); err == nil {
			pk.sshPub, pk.sshPath = p, cfg.SSHKeyFile
			return pk, nil
		}
	}
	dir, err := a.sshDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, sshKeyName(face, false))
	if exists(path) || exists(path+".pub") {
		a.warnf("an SSH key file this client does not know is already at %s; it was left alone and no Git key is offered. Move it away and run `denvstack login` again to register a Git key", path)
		return pk, nil
	}
	g, err := sshkey.Generate("denvstack " + faceHost(face))
	if err != nil {
		return nil, err
	}
	p, err := sshkey.ParsePublic(g.PublicLine)
	if err != nil {
		return nil, err
	}
	pk.ssh, pk.sshPub, pk.sshPath, pk.sshNew = g, p, path, true
	return pk, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// persistUnifiedKeys writes the new keys the face registered, and only
// those. With no `unified_device` in the answer (an older face, or the
// feature switched off) nothing is written at all: the computer is left as
// client 0.3.2 would leave it.
func (a *app) persistUnifiedKeys(cfg *config.Config, pk *pendingKeys, ud *authapi.UnifiedDevice, face string) error {
	if pk == nil || ud == nil {
		return nil
	}
	if ud.Has("vpn") {
		if ud.WGFingerprint != "" && ud.WGFingerprint != pk.wgFP {
			return fail(ExitError, "the face recorded another VPN key fingerprint (%s) than this computer's (%s); nothing was stored", ud.WGFingerprint, pk.wgFP)
		}
		if pk.wgNew {
			a.retireWGKey(cfg, false)
			cfg.WGPublicKey, cfg.WGFingerprint = pk.wgPub, pk.wgFP
			if err := a.storeSealed(cfg, config.FileWGKey, pk.wgPriv); err != nil {
				return err
			}
		}
	}
	if ud.Has("git_ssh") && pk.sshPub != nil {
		if ud.SSHFingerprint != "" && ud.SSHFingerprint != pk.sshPub.Fingerprint {
			return fail(ExitError, "the face recorded another SSH key fingerprint (%s) than this computer's (%s); nothing was stored", ud.SSHFingerprint, pk.sshPub.Fingerprint)
		}
		if pk.sshNew {
			if err := a.writeSSHKey(cfg, pk, face); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeSSHKey writes the new private key (never over an existing file), its
// public half, and the sealed passphrase.
func (a *app) writeSSHKey(cfg *config.Config, pk *pendingKeys, face string) error {
	if err := os.MkdirAll(filepath.Dir(pk.sshPath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(pk.sshPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(ExitKey, "could not create the SSH key file %s: %v", pk.sshPath, err)
	}
	_, werr := f.Write(pk.ssh.PrivatePEM)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.WriteFile(pk.sshPath+".pub", []byte(pk.sshPub.Line+" denvstack "+faceHost(face)+"\n"), 0o644)
	}
	if werr == nil {
		werr = a.storeSealed(cfg, config.FileSSHPassphrase, pk.ssh.Passphrase)
	}
	if werr != nil {
		_ = os.Remove(pk.sshPath)
		_ = os.Remove(pk.sshPath + ".pub")
		return fail(ExitKey, "could not store the SSH key: %v", werr)
	}
	cfg.SSHPublicKey, cfg.SSHFingerprint, cfg.SSHKeyType = pk.sshPub.Line, pk.sshPub.Fingerprint, pk.sshPub.Type
	cfg.SSHKeyFile = pk.sshPath
	return nil
}

// retireWGKey deletes this computer's WireGuard key and the configuration
// written with it. The face never accepts a removed VPN key again, so the
// next `login` makes a new one (docs/PROTOCOL.md, "Removal").
func (a *app) retireWGKey(cfg *config.Config, tell bool) {
	_ = os.Remove(a.sealedPath(config.FileWGKey))
	_ = os.RemoveAll(filepath.Join(a.dir, config.DirVPN))
	tunnel := cfg.VPNTunnel
	had := cfg.WGPublicKey != ""
	cfg.ClearWG()
	if tunnel != "" {
		a.warnf("if you imported the tunnel %q into your WireGuard client, delete it there: it holds the removed key and will not connect again", tunnel)
	} else if tell && had {
		a.warnf("this computer's VPN key was deleted; `denvstack login` makes a new one")
	}
}

// dropSSHKey deletes the Git SSH key files this client wrote, the sealed
// passphrase and the managed host entry.
func (a *app) dropSSHKey(ctx context.Context, cfg *config.Config) {
	if a.ownSSHKey(cfg.SSHKeyFile) {
		if cfg.SSHKeyType != sshkey.TypeEd25519SK && exists(cfg.SSHKeyFile+".pub") {
			if sshAdd, err := a.lookPath("ssh-add"); err == nil && (a.goos() == "windows" || a.env.Getenv("SSH_AUTH_SOCK") != "") {
				// Out of the running agent too; a failure only means it was not loaded.
				_, _ = a.exec(ctx, Command{Name: sshAdd, Args: []string{"-d", cfg.SSHKeyFile + ".pub"}})
			}
		}
		_ = os.Remove(cfg.SSHKeyFile)
		_ = os.Remove(cfg.SSHKeyFile + ".pub")
	}
	_ = os.Remove(a.sealedPath(config.FileSSHPassphrase))
	a.removeSSHBlock(cfg)
	cfg.ClearSSH()
}

func (a *app) removeSSHBlock(cfg *config.Config) {
	dir, err := a.sshDir()
	if err != nil {
		return
	}
	// The managed known-hosts file goes with the block that names it.
	for _, face := range []string{cfg.SSHConfigWritten, cfg.Face} {
		if face != "" {
			_ = os.Remove(filepath.Join(dir, knownHostsName(face)))
		}
	}
	for _, face := range []string{cfg.SSHConfigWritten, faceHost(cfg.Face)} {
		if face == "" {
			continue
		}
		if _, err := sshconfig.RemoveFile(filepath.Join(dir, "config"), face); err != nil {
			a.warnf("could not remove the denvstack block from %s: %v", filepath.Join(dir, "config"), err)
			return
		}
	}
	cfg.SSHHost, cfg.SSHConfigWritten = "", ""
}

// wipeUnified deletes everything of the unified device from this computer:
// the WireGuard and SSH private keys, the written VPN configuration and the
// SSH host entry. It runs whenever the device key itself is deleted
// (docs/PROTOCOL.md, "Local wipe rules" and "Removal").
func (a *app) wipeUnified(ctx context.Context, cfg *config.Config) {
	a.retireWGKey(cfg, false)
	a.dropSSHKey(ctx, cfg)
	cfg.ClearUnified()
}

// Codes after which the face has removed the VPN peer, so this computer's
// WireGuard key can never be used again and is deleted with the session.
var retireWG = map[string]bool{
	"device_suspended":              true,
	"refresh_replayed":              true,
	"device_not_found":              true,
	"account_inactive":              true,
	"developer_profile_mfa_missing": true,
	"approval_required":             true,
}

const msgNoDeveloperDevices = "This face does not set up a VPN or a Git key for a device sign-in (it is older than the feature); nothing was changed and the secrets sign-in is unaffected."

// developerDevice signs the request with a fresh access token and calls
// `enrol` (write) or `config` (read only). Refusals follow the same local
// wipe rules as the sign-in routes.
func (a *app) developerDevice(ctx context.Context, cfg *config.Config, write bool) (*authapi.DeveloperDevice, error) {
	face, err := a.resolveFace(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Face != "" && face != cfg.Face {
		return nil, fail(ExitSignIn, "This device is signed in to %s, not %s; run `denvstack login --face %s`.", cfg.Face, face, face)
	}
	c, err := a.client(face)
	if err != nil {
		return nil, err
	}
	tr, err := a.refresh(ctx, c, cfg)
	if err != nil {
		return nil, err
	}
	var dd *authapi.DeveloperDevice
	if write {
		dd, err = c.EnrolDeveloperDevice(ctx, tr.AccessToken)
	} else {
		dd, err = c.DeveloperDeviceConfig(ctx, tr.AccessToken)
	}
	if err != nil {
		if e, ok := authapi.AsError(err); ok {
			if (e.Status == http.StatusNotFound && e.Code != "not_enrolled") || e.Status == http.StatusMethodNotAllowed {
				return nil, fail(ExitUnavailable, "%s", msgNoDeveloperDevices)
			}
		}
		a.applyRefusal(cfg, err)
		return nil, err
	}
	return dd, nil
}

// --- the SSH agent ---

// Variables of the askpass helper: ssh-add starts this program again to ask
// for the key's passphrase, and the helper fetches it from the parent over
// a loopback connection that needs a one-time code. The passphrase goes
// from the parent's memory to ssh-add's pipe and nowhere else.
const (
	askpassAddrEnv  = "DENVSTACK_ASKPASS_ADDR"
	askpassNonceEnv = "DENVSTACK_ASKPASS_NONCE"
)

// askpassMain is the helper: it prints the passphrase on standard output,
// which is ssh-add's pipe, never a terminal the person sees.
func askpassMain(env *Env) int {
	conn, err := net.DialTimeout("tcp", env.Getenv(askpassAddrEnv), 5*time.Second)
	if err != nil {
		return ExitError
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, env.Getenv(askpassNonceEnv)+"\n"); err != nil {
		return ExitError
	}
	secret, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil || len(secret) == 0 {
		return ExitError
	}
	_, _ = env.Stdout.Write(secret)
	return ExitOK
}

// serveAskpass answers the helper. It returns the environment for ssh-add
// and a function that stops it.
func serveAskpass(secret string) (addr, nonce string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		ln.Close()
		return "", "", nil, err
	}
	nonce = base64.RawURLEncoding.EncodeToString(raw)
	go func() {
		served := false
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			line, _ := bufio.NewReader(io.LimitReader(conn, 256)).ReadString('\n')
			// Answered once: ssh-add asks again after a wrong passphrase, and
			// the same answer would only make it ask for ever.
			if !served && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(line)), []byte(nonce)) == 1 {
				served = true
				_, _ = io.WriteString(conn, secret+"\n")
			}
			conn.Close()
		}
	}()
	return ln.Addr().String(), nonce, func() { ln.Close() }, nil
}

// sshAgentAdd loads the Git SSH key into the SSH agent with `ssh-add`. On
// macOS it also stores the passphrase in the login keychain
// (`--apple-use-keychain`), so that ssh finds it after a restart
// (`UseKeychain yes` in the host entry).
func (a *app) sshAgentAdd(ctx context.Context, cfg *config.Config, appleKeychain bool) error {
	if cfg.SSHKeyType == sshkey.TypeEd25519SK {
		return nil // nothing to unlock: the security key itself is asked each time
	}
	sshAdd, err := a.lookPath("ssh-add")
	if err != nil {
		return errors.New("`ssh-add` was not found (OpenSSH is not installed)")
	}
	if a.goos() != "windows" && a.env.Getenv("SSH_AUTH_SOCK") == "" {
		return errors.New("no SSH agent is running in this session")
	}
	pass, err := a.loadSealed(cfg, config.FileSSHPassphrase, "The passphrase of the Git SSH key")
	if err != nil {
		return err
	}
	if pemBytes, rerr := os.ReadFile(cfg.SSHKeyFile); rerr != nil {
		return errors.New("the SSH key file is missing")
	} else if cerr := sshkey.CheckPrivate(pemBytes, pass, cfg.SSHPublicKey); cerr != nil {
		return cerr
	}
	exe, err := a.executable()
	if err != nil {
		return err
	}
	addr, nonce, stop, err := serveAskpass(pass)
	if err != nil {
		return err
	}
	defer stop()
	args := []string{cfg.SSHKeyFile}
	if appleKeychain && a.goos() == "darwin" {
		args = append([]string{"--apple-use-keychain"}, args...)
	}
	env := []string{"SSH_ASKPASS=" + exe, "SSH_ASKPASS_REQUIRE=force",
		askpassAddrEnv + "=" + addr, askpassNonceEnv + "=" + nonce}
	if a.goos() != "windows" && a.env.Getenv("DISPLAY") == "" {
		env = append(env, "DISPLAY=:0") // OpenSSH before 8.4 uses the helper only with DISPLAY set
	}
	out, err := a.exec(ctx, Command{Name: sshAdd, Args: args, Env: env})
	if err != nil {
		msg := strings.TrimSpace(string(bytes.ReplaceAll(out, []byte(pass), []byte("[hidden]"))))
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("ssh-add did not take the key (%s)", msg)
	}
	return nil
}

// interfaceAddrs lists the addresses of this computer's network interfaces.
func (a *app) interfaceAddrs() ([]IfaceAddr, error) {
	if a.env.InterfaceAddrs != nil {
		return a.env.InterfaceAddrs()
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []IfaceAddr
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					out = append(out, IfaceAddr{Interface: i.Name, Addr: ip.Unmap()})
				}
			}
		}
	}
	return out, nil
}
