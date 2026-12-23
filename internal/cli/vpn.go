package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/vpnhttps"
)

const vpnDeviceUsage = `denvstack vpn: the DenvStack VPN for this computer

Usage:
  denvstack vpn setup  [--variant standard|restricted|https] [--no-import] [--name NAME]
  denvstack vpn status [--json]
  denvstack vpn clean
  denvstack vpn https ...        (see "denvstack vpn https --help")

` + "`denvstack login`" + ` makes a WireGuard key on this computer and registers its public half when
you approve the computer with a passkey. ` + "`setup`" + ` asks the face for the VPN settings and writes
a configuration for the official WireGuard client (the private key never leaves this computer);
it imports it where that needs no administrator and otherwise says what to do. ` + "`status`" + ` checks
the tunnel. ` + "`clean`" + ` deletes the written configuration file. See docs/DEVELOPER_DEVICE.md.
`

const vpnUsage = `denvstack vpn https: carry WireGuard inside HTTPS (TCP 443) for networks that block it

Usage:
  denvstack vpn https configure                                 (signed in: read the settings from your face)
  denvstack vpn https configure [--from-face | --from-file FILE] [--host NAME] [--port N]
                                [--path-prefix P] [--target IP:PORT] [--local-port N] [--mtu N]
                                [--proxy URL] [--show]
  denvstack vpn https run       [--listen 127.0.0.1:51820]      (foreground worker)
  denvstack vpn https start     [--install] [--listen ADDR]     (background; --install: at every logon)
  denvstack vpn https stop      [--uninstall]
  denvstack vpn https status    [--json]

The worker listens on a loopback UDP port and carries each WireGuard packet to the DenvStack
relay over one TLS connection. It needs no password and no key; WireGuard itself still
encrypts and authenticates everything. See docs/VPN_OVER_HTTPS.md.
`

func (a *app) vpn(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.env.Stdout, vpnDeviceUsage)
		return nil
	}
	switch args[0] {
	case "setup":
		return a.vpnSetup(ctx, args[1:])
	case "status":
		return a.vpnDeviceStatus(ctx, args[1:])
	case "clean":
		return a.vpnClean(ctx, args[1:])
	}
	if args[0] != "https" {
		return fail(ExitUsage, "unknown vpn command %q; see `denvstack vpn --help`", args[0])
	}
	args = args[1:]
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(a.env.Stdout, vpnUsage)
		return nil
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "configure":
		return a.vpnConfigure(ctx, rest)
	case "run":
		return a.vpnRun(ctx, rest)
	case "start":
		return a.vpnStart(ctx, rest, false)
	case "spawn": // what the Windows logon task runs: start detached, never through the service manager
		return a.vpnStart(ctx, rest, true)
	case "stop":
		return a.vpnStop(ctx, rest)
	case "status":
		return a.vpnStatus(ctx, rest)
	}
	return fail(ExitUsage, "unknown command %q; see `denvstack vpn https --help`", "vpn https "+sub)
}

func (a *app) vpnParams() (string, *vpnhttps.Params, error) {
	dir, err := a.configDir()
	if err != nil {
		return "", nil, err
	}
	p, err := vpnhttps.LoadParams(dir)
	if errors.Is(err, vpnhttps.ErrNotConfigured) {
		return dir, nil, fail(ExitUsage, "%s", msgVPNNotConfigured)
	}
	if err != nil {
		return dir, nil, fail(ExitError, "%v", err)
	}
	return dir, p, nil
}

// vpnListen resolves the listen address: --listen, else 127.0.0.1 and the
// configured local port. Loopback only.
func vpnListen(flagValue string, p *vpnhttps.Params) (netip.AddrPort, error) {
	if flagValue == "" {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(p.LocalPort)), nil
	}
	ap, err := netip.ParseAddrPort(flagValue)
	if err == nil {
		err = vpnhttps.CheckListen(ap)
	}
	if err != nil {
		return netip.AddrPort{}, fail(ExitUsage, "--listen must be a loopback address with a port, for example 127.0.0.1:51820")
	}
	return ap, nil
}

// vpnFetchParams reads the relay settings from the face this device is signed
// in to (GET /api/cluster/vpn/device/fallback with the device access token).
// It is the only part of `vpn https` that needs a session.
func (a *app) vpnFetchParams(ctx context.Context) (*vpnhttps.Params, error) {
	_, cfg, err := a.loadConfig()
	if err != nil {
		return nil, err
	}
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
	fb, err := c.VPNFallback(ctx, tr.AccessToken)
	if err != nil {
		if e, ok := authapi.AsError(err); ok && (e.Status == http.StatusNotFound || e.Status == http.StatusMethodNotAllowed) {
			return nil, fail(ExitUnavailable, "%s", msgVPNNoRoute)
		}
		a.applyRefusal(cfg, err)
		return nil, err
	}
	if !fb.Offered || len(fb.TCPFallback) == 0 || string(fb.TCPFallback) == "null" {
		return nil, fail(ExitUnavailable, "%s", msgVPNNotOffered)
	}
	p, err := vpnhttps.ParseFallback(fb.TCPFallback)
	if err != nil {
		return nil, fail(ExitError, "the settings %s gave cannot be used: %v", face, err)
	}
	p.Source = face
	a.printf("Read the VPN-over-HTTPS settings from %s.\n", face)
	return p, nil
}

func (a *app) vpnConfigure(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn https configure", flag.ContinueOnError)
	fromFace := fs.Bool("from-face", false, "read the settings from the face this device is signed in to (the default when nothing else is given)")
	fromFile := fs.String("from-file", "", "read the settings from a JSON file holding the face's `tcp_fallback` object (\"-\" reads standard input)")
	host := fs.String("host", "", "relay host name, for example connect.example.com")
	port := fs.Int("port", 0, "relay TLS port (default 443)")
	prefix := fs.String("path-prefix", "", "relay path prefix (one path segment)")
	target := fs.String("target", "", "where the relay forwards to, as <IP>:<port>")
	localPort := fs.Int("local-port", 0, "local UDP port the worker listens on (default 51820)")
	mtu := fs.Int("mtu", 0, "MTU the WireGuard profile must use (default 1280)")
	proxy := fs.String("proxy", "", "HTTP proxy for the relay connection, for example http://proxy.example.com:3128 (no credentials; empty clears it)")
	show := fs.Bool("show", false, "only show the stored settings")
	if err := a.parseCmd("vpn https configure", fs, args); err != nil {
		return err
	}
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *show {
		p, err := vpnhttps.LoadParams(dir)
		if errors.Is(err, vpnhttps.ErrNotConfigured) {
			return fail(ExitUsage, "%s", msgVPNNotConfigured)
		}
		if err != nil {
			return fail(ExitError, "%v", err)
		}
		a.printVPNParams(p)
		return nil
	}
	p, err := vpnhttps.LoadParams(dir)
	if err != nil {
		p = &vpnhttps.Params{} // nothing stored yet, or unreadable: start again
	}
	if *fromFile != "" && *fromFace {
		return fail(ExitUsage, "give --from-face or --from-file, not both")
	}
	if *fromFile != "" {
		var data []byte
		if *fromFile == "-" {
			data, err = io.ReadAll(io.LimitReader(a.env.Stdin, 1<<20))
		} else {
			data, err = os.ReadFile(*fromFile)
		}
		if err != nil {
			return fail(ExitUsage, "cannot read %s: %v", *fromFile, err)
		}
		fp, err := vpnhttps.ParseFallback(data)
		if err != nil {
			return fail(ExitUsage, "%s: %v", *fromFile, err)
		}
		fp.Proxy = p.Proxy
		p = fp
	} else if *fromFace || len(set) == 0 {
		fp, err := a.vpnFetchParams(ctx)
		if err != nil {
			return err
		}
		fp.Proxy = p.Proxy
		p = fp
	} else {
		p.Source = "" // typed over: no longer what a face gave
	}
	if set["host"] {
		p.Host = *host
	}
	if set["port"] {
		p.Port = *port
	}
	if set["path-prefix"] {
		p.PathPrefix = *prefix
	}
	if set["target"] {
		p.Target = *target
	}
	if set["local-port"] {
		p.LocalPort = *localPort
	}
	if set["mtu"] {
		p.MTU = *mtu
	}
	if set["proxy"] {
		p.Proxy = *proxy
	}
	if err := p.Normalise(); err != nil {
		return fail(ExitUsage, "%v", err)
	}
	p.SavedAt = a.env.Now().UTC().Format(time.RFC3339)
	if err := vpnhttps.SaveParams(dir, p); err != nil {
		return err
	}
	a.printf("Saved the VPN-over-HTTPS settings in %s.\n", filepath.Join(dir, vpnhttps.FileParams))
	a.printVPNParams(p)
	if st, _ := vpnhttps.ReadState(filepath.Join(dir, vpnhttps.FileState)); st.Running(time.Now()) {
		a.printf("A worker is running with the earlier settings; run `denvstack vpn https stop` and `start` to use the new ones.\n")
	}
	return nil
}

func (a *app) printVPNParams(p *vpnhttps.Params) {
	a.printf("Relay:             %s\n", p.RelayURL())
	a.printf("Forwards to:       %s\n", p.Target)
	if p.Source != "" {
		a.printf("Read from:         %s\n", p.Source)
	}
	a.printf("Local port:        127.0.0.1:%d (UDP)\n", p.LocalPort)
	if p.Proxy != "" {
		a.printf("Proxy:             %s\n", p.Proxy)
	} else {
		a.printf("Proxy:             from the environment (HTTPS_PROXY), if set\n")
	}
	a.printf("%s\n", msgVPNReminder("127.0.0.1:"+strconv.Itoa(p.LocalPort), p.MTU))
}

func (a *app) vpnRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn https run", flag.ContinueOnError)
	listen := fs.String("listen", "", "loopback UDP address to listen on (default 127.0.0.1 and the configured local port)")
	cfgDir := fs.String("config-dir", "", "configuration directory (set by the background service when it is not the default)")
	if err := a.parseCmd("vpn https run", fs, args); err != nil {
		return err
	}
	if *cfgDir != "" {
		a.dir = *cfgDir
	}
	dir, p, err := a.vpnParams()
	if err != nil {
		return err
	}
	addr, err := vpnListen(*listen, p)
	if err != nil {
		return err
	}
	w := &vpnhttps.Worker{
		Params:    *p,
		Listen:    addr,
		Version:   Version + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")",
		StatePath: filepath.Join(dir, vpnhttps.FileState),
		StopPath:  filepath.Join(dir, vpnhttps.FileStop),
		Logf: func(format string, args ...any) {
			fmt.Fprintf(a.env.Stderr, "%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
		},
	}
	if a.env.VPNWorker != nil {
		a.env.VPNWorker(w)
	}
	a.warnf("%s", msgVPNReminder(addr.String(), p.MTU))
	err = w.Run(ctx)
	if errors.Is(err, vpnhttps.ErrAddrInUse) {
		return fail(ExitError, "%s", msgVPNPortBusy(addr.String()))
	}
	if err != nil {
		return fail(ExitError, "%v", err)
	}
	return &exitError{code: ExitOK}
}

func (a *app) vpnService() (vpnhttps.Service, error) {
	if a.env.VPNService != nil {
		return a.env.VPNService()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return vpnhttps.NewService(runtime.GOOS, home, a.env.Getenv, vpnhttps.ExecRunner)
}

func (a *app) vpnSpec(dir, listenFlag string) (vpnhttps.Spec, error) {
	exeFn := a.env.Executable
	if exeFn == nil {
		exeFn = func() (string, error) {
			exe, err := os.Executable()
			if err != nil {
				return "", err
			}
			if r, err := filepath.EvalSymlinks(exe); err == nil {
				exe = r
			}
			return exe, nil
		}
	}
	exe, err := exeFn()
	if err != nil {
		return vpnhttps.Spec{}, fail(ExitError, "cannot find the path of this program: %v", err)
	}
	args := []string{"vpn", "https", "run"}
	if listenFlag != "" {
		args = append(args, "--listen", listenFlag)
	}
	if a.env.Getenv(configDirEnv) != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return vpnhttps.Spec{}, err
		}
		args = append(args, "--config-dir", abs)
	}
	return vpnhttps.Spec{Exe: exe, Args: args, LogPath: filepath.Join(dir, vpnhttps.FileLog)}, nil
}

// portFree reports whether the UDP address can be bound right now.
func portFree(addr netip.AddrPort) error {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	return c.Close()
}

func (a *app) vpnStart(ctx context.Context, args []string, spawnOnly bool) error {
	name := "vpn https start"
	if spawnOnly {
		name = "vpn https spawn"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	install := new(bool)
	if !spawnOnly {
		install = fs.Bool("install", false, "also install the per-user background service, so the worker starts at every logon (no administrator needed)")
	}
	listen := fs.String("listen", "", "loopback UDP address to listen on (default 127.0.0.1 and the configured local port)")
	cfgDir := fs.String("config-dir", "", "configuration directory (set by the background service when it is not the default)")
	if err := a.parseCmd(name, fs, args); err != nil {
		return err
	}
	if *cfgDir != "" {
		a.dir = *cfgDir
	}
	if !spawnOnly {
		// Not configured yet, but signed in: read the settings from the face
		// first. The logon task (`spawn`) and `run` never do this: they must
		// work without a session.
		if err := a.vpnConfigureIfSignedIn(ctx); err != nil {
			return err
		}
	}
	dir, p, err := a.vpnParams()
	if err != nil {
		return err
	}
	addr, err := vpnListen(*listen, p)
	if err != nil {
		return err
	}
	statePath := filepath.Join(dir, vpnhttps.FileState)
	var svc vpnhttps.Service
	installed := false
	if !spawnOnly {
		if svc, err = a.vpnService(); err != nil && !errors.Is(err, vpnhttps.ErrNoServiceManager) {
			return err
		}
		if svc != nil {
			var foreign bool
			if installed, foreign, err = svc.Status(ctx); err != nil {
				return err
			}
			if foreign && *install {
				return fail(ExitError, "%s", msgVPNForeign)
			}
		}
		if installed && !*install && *listen != "" {
			return fail(ExitUsage, "the background service is installed with its own listen address; use `start --install --listen %s` to change it", *listen)
		}
	}
	if st, _ := vpnhttps.ReadState(statePath); st.Running(time.Now()) {
		if !*install || spawnOnly {
			a.printf("The worker is already running (process %d), listening on %s.\n", st.PID, st.Listen)
			return nil
		}
		if err := a.vpnStopWorker(ctx, dir, svc, installed); err != nil {
			return err
		}
	}
	if err := portFree(addr); err != nil {
		if vpnhttps.IsAddrInUse(err) {
			return fail(ExitError, "%s", msgVPNPortBusy(addr.String()))
		}
		return fail(ExitError, "cannot listen on UDP %s: %v", addr, err)
	}
	spec, err := a.vpnSpec(dir, *listen)
	if err != nil {
		return err
	}
	trimLog(spec.LogPath)
	_ = os.Remove(filepath.Join(dir, vpnhttps.FileStop))
	began := time.Now()
	how := "for this session (it does not start again at logon; `start --install` does that)"
	switch {
	case *install && svc != nil:
		err = svc.Install(ctx, spec)
		switch {
		case errors.Is(err, vpnhttps.ErrForeignService):
			return fail(ExitError, "%s", msgVPNForeign)
		case errors.Is(err, vpnhttps.ErrNoServiceManager):
			a.warnf("%s", msgVPNNoManager)
			_, err = a.vpnSpawn(spec)
		case err == nil:
			how = "as " + svc.Describe() + "; it starts at every logon"
		}
	case *install:
		a.warnf("%s", msgVPNNoManager)
		_, err = a.vpnSpawn(spec)
	case installed:
		err = svc.Start(ctx)
		how = "as " + svc.Describe()
	default:
		_, err = a.vpnSpawn(spec)
	}
	if err != nil {
		return fail(ExitError, "could not start the worker: %v", err)
	}
	// The worker writes its state as soon as the socket is bound.
	deadline := time.Now().Add(8 * time.Second)
	for {
		st, _ := vpnhttps.ReadState(statePath)
		if st != nil && st.Running(time.Now()) {
			if t, perr := time.Parse(time.RFC3339, st.StartedAt); perr == nil && !t.Before(began.Add(-2*time.Second)) {
				a.printf("Started the worker (process %d) %s.\n", st.PID, how)
				a.printf("Listening on:      %s (UDP)\n", st.Listen)
				a.printf("Relay:             %s (connects on the first packet)\n", st.Relay)
				a.printf("%s\n", msgVPNReminder(st.Listen, p.MTU))
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fail(ExitError, "the worker did not start; its messages are in %s", spec.LogPath)
		}
		if err := a.sleep(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
}

// vpnConfigureIfSignedIn stores the face's settings when none are stored and
// this device has a session. With no session it does nothing, so the caller
// answers "not configured" as before.
func (a *app) vpnConfigureIfSignedIn(ctx context.Context) error {
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	if _, err := vpnhttps.LoadParams(dir); !errors.Is(err, vpnhttps.ErrNotConfigured) {
		return nil // configured, or damaged: vpnParams says which
	}
	cfg, err := config.Load(dir)
	if err != nil || !cfg.HasDevice() || !hasSession(dir) {
		return nil
	}
	p, err := a.vpnFetchParams(ctx)
	if err != nil {
		return err
	}
	p.SavedAt = a.env.Now().UTC().Format(time.RFC3339)
	if err := vpnhttps.SaveParams(dir, p); err != nil {
		return err
	}
	a.printf("Saved them in %s.\n", filepath.Join(dir, vpnhttps.FileParams))
	return nil
}

func (a *app) vpnSpawn(spec vpnhttps.Spec) (int, error) {
	if a.env.VPNSpawn != nil {
		return a.env.VPNSpawn(spec)
	}
	return vpnhttps.Spawn(spec)
}

// trimLog empties a log that has grown past 1 MiB; the worker writes only
// when its connection changes, so this is rare.
func trimLog(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > 1<<20 {
		_ = os.Truncate(path, 0)
	}
}

// vpnStopWorker stops a running worker and waits until it is gone.
func (a *app) vpnStopWorker(ctx context.Context, dir string, svc vpnhttps.Service, installed bool) error {
	statePath := filepath.Join(dir, vpnhttps.FileState)
	if installed && svc != nil {
		if _, err := svc.Stop(ctx); err != nil {
			a.warnf("%v", err)
		}
	}
	st, _ := vpnhttps.ReadState(statePath)
	if !st.Running(time.Now()) {
		return nil
	}
	// The stop file works on every system and lets the worker close the
	// relay connection; a signal makes it immediate where there is one.
	stopPath := filepath.Join(dir, vpnhttps.FileStop)
	if err := os.WriteFile(stopPath, []byte("stop\n"), 0o600); err != nil {
		return err
	}
	if a.env.VPNTerminate != nil {
		_ = a.env.VPNTerminate(st.PID)
	} else {
		_ = vpnhttps.Terminate(st.PID)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, _ = vpnhttps.ReadState(statePath)
		if !st.Running(time.Now()) {
			_ = os.Remove(stopPath)
			return nil
		}
		if time.Now().After(deadline) {
			_ = os.Remove(stopPath)
			return fail(ExitError, "the worker (process %d) did not stop", st.PID)
		}
		if err := a.sleep(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
}

func (a *app) vpnStop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn https stop", flag.ContinueOnError)
	uninstall := fs.Bool("uninstall", false, "also remove the per-user background service")
	if err := a.parseCmd("vpn https stop", fs, args); err != nil {
		return err
	}
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	svc, err := a.vpnService()
	if err != nil && !errors.Is(err, vpnhttps.ErrNoServiceManager) {
		return err
	}
	installed, foreign := false, false
	if svc != nil {
		if installed, foreign, err = svc.Status(ctx); err != nil {
			return err
		}
	}
	st, _ := vpnhttps.ReadState(filepath.Join(dir, vpnhttps.FileState))
	wasRunning := st.Running(time.Now())
	if err := a.vpnStopWorker(ctx, dir, svc, installed); err != nil {
		return err
	}
	if wasRunning {
		a.printf("Stopped the worker.\n")
	} else {
		a.printf("The worker was not running.\n")
	}
	switch {
	case *uninstall && foreign:
		return fail(ExitError, "%s", msgVPNForeign)
	case *uninstall && installed:
		if err := svc.Uninstall(ctx); err != nil {
			return fail(ExitError, "could not remove the background service: %v", err)
		}
		a.printf("Removed the %s.\n", svc.Describe())
	case *uninstall:
		a.printf("No background service was installed.\n")
	case installed:
		a.printf("The %s stays installed and starts the worker at the next logon; `stop --uninstall` removes it.\n", svc.Describe())
	}
	return nil
}

// vpnStatusJSON is the --json answer of `vpn https status`.
type vpnStatusJSON struct {
	Configured bool             `json:"configured"`
	Running    bool             `json:"running"`
	Installed  bool             `json:"installed"`
	Service    string           `json:"service,omitempty"`
	Foreign    bool             `json:"foreign_service,omitempty"`
	Relay      string           `json:"relay,omitempty"`
	Target     string           `json:"target,omitempty"`
	Endpoint   string           `json:"wireguard_endpoint,omitempty"`
	MTU        int              `json:"wireguard_mtu,omitempty"`
	State      *vpnhttps.State  `json:"state,omitempty"`
	Params     *vpnhttps.Params `json:"settings,omitempty"`
}

func (a *app) vpnStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn https status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if err := a.parseCmd("vpn https status", fs, args); err != nil {
		return err
	}
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	out := vpnStatusJSON{}
	p, perr := vpnhttps.LoadParams(dir)
	if perr != nil && !errors.Is(perr, vpnhttps.ErrNotConfigured) {
		return fail(ExitError, "%v", perr)
	}
	if p != nil {
		out.Configured, out.Params = true, p
		out.Relay, out.Target, out.MTU = p.RelayURL(), p.Target, p.MTU
		out.Endpoint = "127.0.0.1:" + strconv.Itoa(p.LocalPort)
	}
	if svc, serr := a.vpnService(); serr == nil {
		out.Installed, out.Foreign, _ = svc.Status(ctx)
		out.Service = svc.Describe()
	}
	now := time.Now()
	st, _ := vpnhttps.ReadState(filepath.Join(dir, vpnhttps.FileState))
	if st != nil {
		out.State = st
		out.Running = st.Running(now)
		if out.Running {
			out.Endpoint, out.MTU, out.Relay, out.Target = st.Listen, st.MTU, st.Relay, st.Target
		} else {
			st.Connected, st.ConnectedSince, st.NextAttemptAt = false, "", ""
		}
	}
	if *asJSON {
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(&out)
	}
	if !out.Configured {
		a.printf("Settings:          not configured; run `denvstack vpn https configure`\n")
	}
	switch {
	case out.Running:
		a.printf("Worker:            running (process %d, since %s)\n", st.PID, formatAbs(st.StartedAt))
	case st != nil && st.StoppedAt != "":
		a.printf("Worker:            not running (stopped %s)\n", formatAbs(st.StoppedAt))
	default:
		a.printf("Worker:            not running\n")
	}
	switch {
	case out.Foreign:
		a.printf("Service:           not installed by this client; a website start helper (wstunnel) holds the name\n")
	case out.Installed:
		a.printf("Service:           installed (%s), starts at every logon\n", out.Service)
	default:
		a.printf("Service:           not installed (`denvstack vpn https start --install` installs it)\n")
	}
	if out.Relay != "" {
		a.printf("Relay:             %s\n", out.Relay)
		a.printf("Forwards to:       %s\n", out.Target)
	}
	if out.Running {
		a.printf("Listening on:      %s (UDP)\n", st.Listen)
		switch {
		case st.Connected:
			a.printf("Connection:        connected since %s\n", formatAbs(st.ConnectedSince))
		case st.NextAttemptAt != "":
			a.printf("Connection:        not connected; next attempt %s, when WireGuard sends a packet\n", formatAbs(st.NextAttemptAt))
		default:
			a.printf("Connection:        idle (connects when WireGuard sends the first packet)\n")
		}
	}
	if st != nil {
		if st.LastError != "" {
			a.printf("Last error:        %s (%s)\n", st.LastError, formatAbs(st.LastErrorAt))
		} else {
			a.printf("Last error:        none\n")
		}
		a.printf("Connections:       %d made, %d of them reconnects, %d failed attempts\n", st.Connects, st.Reconnects, st.DialFailures)
		a.printf("Sent:              %d datagrams, %d bytes%s\n", st.SentDatagrams, st.SentBytes, lastAt(st.LastSentAt))
		a.printf("Received:          %d datagrams, %d bytes%s\n", st.ReceivedDatagrams, st.ReceivedBytes, lastAt(st.LastReceivedAt))
	}
	if out.Endpoint != "" {
		a.printf("%s\n", msgVPNReminder(out.Endpoint, out.MTU))
	}
	return nil
}

func lastAt(s string) string {
	if s == "" {
		return ""
	}
	return " (last " + formatAbs(s) + ")"
}

// configDirEnv is the variable that overrides the configuration directory.
const configDirEnv = config.EnvConfigDir
