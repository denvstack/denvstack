package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/vpnhttps"
	"github.com/denvstack/denvstack/internal/wgconf"
)

// `denvstack vpn setup`, `status` and `clean`: the VPN of the unified device
// (docs/PROTOCOL.md "Unified device", docs/DEVELOPER_DEVICE.md). The client
// writes a configuration for the official WireGuard client; it does not run
// a tunnel itself and never asks for administrator rights.

// vpnState is the sentence and exit code of one `vpn.state`. Every state
// and refusal of the contract is here (TestEveryVPNStateHasASentence).
func vpnState(p *authapi.VPNPart) (int, string) {
	if p == nil {
		return ExitUsage, vpnStates["not_requested"].msg
	}
	key := p.State
	if p.State == "refused" && p.Error != "" {
		key = "refused:" + p.Error
	}
	if r, ok := vpnStates[key]; ok {
		return r.code, r.msg
	}
	if r, ok := vpnStates[p.State]; ok {
		return r.code, r.msg
	}
	return ExitError, "The face answered a VPN state this client does not know; install a newer denvstack."
}

var vpnStates = map[string]refusal{
	"active":                        {ExitOK, "The face has a VPN peer for this computer."},
	"not_requested":                 {ExitUsage, "This device registered no VPN key; run `denvstack login` without --secrets-only."},
	"not_enabled":                   {ExitUnavailable, "This face has no customer VPN."},
	"not_enrolled":                  {ExitUsage, "The face no longer has a VPN peer for this device; run `denvstack vpn setup`."},
	"refused":                       {ExitDenied, "The face refused a VPN peer for this computer."},
	"refused:vpn_device_limit":      {ExitDenied, "You already have the maximum number of VPN devices; remove one on the face's website (Profile, VPN), then run `denvstack vpn setup` again."},
	"refused:vpn_suspended":         {ExitDenied, "Your VPN access is suspended on this face; ask your organisation admin."},
	"refused:rate_limited":          {ExitRateLimited, "The face is limiting how many VPN devices can be added just now; try `denvstack vpn setup` again later."},
	"refused:wg_key_in_use":         {ExitDenied, "This computer's VPN key is already on another VPN device, so it was deleted here; run `denvstack login` to make a new one, then `denvstack vpn setup`."},
	"refused:wg_key_retired":        {ExitSignIn, "This computer's VPN key was removed by the face before and can never be used again, so it was deleted here; run `denvstack login` to make a new one, then `denvstack vpn setup`."},
	"refused:invalid_wg_public_key": {ExitError, "The face refused this computer's VPN key as malformed, so it was deleted here; run `denvstack login` to make a new one."},
}

// Refusals of the VPN part after which the local key is useless.
var vpnKeyDead = map[string]bool{"wg_key_in_use": true, "wg_key_retired": true, "invalid_wg_public_key": true}

const (
	variantStandard   = "standard"
	variantRestricted = "restricted"
	variantHTTPS      = "https"
)

// tunnelName is the default name of the WireGuard tunnel. Linux limits an
// interface name to 15 characters, so it is short there.
func (a *app) tunnelName(face string) string {
	if a.goos() == "linux" {
		return "denvstack"
	}
	n := "denvstack-" + faceSlug(face)
	if len(n) > 32 {
		n = strings.TrimRight(n[:32], "-")
	}
	return n
}

func (a *app) checkTunnelName(n string) error {
	limit := 32
	if a.goos() == "linux" {
		limit = 15
	}
	ok := n != "" && len(n) <= limit
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_=+.-", c)) {
			ok = false
		}
	}
	if !ok || strings.HasPrefix(n, "-") || strings.HasPrefix(n, ".") {
		return fail(ExitUsage, "--name must be 1 to %d letters, digits or _ = + . - characters", limit)
	}
	return nil
}

func (a *app) vpnSetup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn setup", flag.ContinueOnError)
	variant := fs.String("variant", variantStandard, "which route the tunnel takes: standard, restricted (the face's second UDP port, for networks that allow only a few) or https (through `denvstack vpn https`, for networks that block WireGuard)")
	noImport := fs.Bool("no-import", false, "only write the configuration file; do not try to import it")
	nameFlag := fs.String("name", "", "tunnel name (default: denvstack-<face>, or denvstack on Linux)")
	if err := a.parseCmd("vpn setup", fs, args); err != nil {
		return err
	}
	switch *variant {
	case variantStandard, variantRestricted, variantHTTPS:
	default:
		return fail(ExitUsage, "--variant must be standard, restricted or https")
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if !cfg.HasDevice() || !hasSession(dir) {
		return fail(ExitSignIn, "This device is not signed in; run `denvstack login`.")
	}
	if cfg.WGPublicKey == "" {
		return fail(ExitUsage, "This computer has no VPN key for %s; run `denvstack login` (without --secrets-only) to make and register one.", orDash(cfg.Face))
	}
	if !cfg.HasRegistered("vpn") {
		return fail(ExitSignIn, "The VPN key on this computer is not registered with %s; run `denvstack login` and approve with a passkey.", cfg.Face)
	}
	name := *nameFlag
	if name == "" {
		name = a.tunnelName(cfg.Face)
	}
	if err := a.checkTunnelName(name); err != nil {
		return err
	}
	dd, err := a.developerDevice(ctx, cfg, true)
	if err != nil {
		return err
	}
	part := dd.VPN
	if code, msg := vpnState(part); code != ExitOK {
		if part != nil && part.State == "refused" && vpnKeyDead[part.Error] {
			a.retireWGKey(cfg, false)
			_ = config.Save(dir, cfg)
		}
		return fail(code, "%s", msg)
	}
	if part.Fingerprint != "" && part.Fingerprint != cfg.WGFingerprint {
		return fail(ExitError, "The face holds another VPN key (%s) for this device than this computer's (%s); run `denvstack login` to register this one.", part.Fingerprint, cfg.WGFingerprint)
	}

	endpoint, mtu := part.Endpoint, part.MTU
	switch *variant {
	case variantRestricted:
		endpoint = ""
		for _, e := range part.Endpoints {
			if e.Kind == "restricted_udp" {
				endpoint = e.Endpoint
				if endpoint == "" && e.Host != "" && e.Port > 0 {
					endpoint = net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
				}
			}
		}
		if endpoint == "" {
			return fail(ExitUnavailable, "This face does not offer the restricted-network endpoint; use `denvstack vpn setup` (standard) or `--variant https`.")
		}
	case variantHTTPS:
		if len(part.TCPFallback) == 0 || string(part.TCPFallback) == "null" {
			return fail(ExitUnavailable, "%s", msgVPNNotOffered)
		}
		p, err := a.saveVPNHTTPS(dir, cfg.Face, part.TCPFallback)
		if err != nil {
			return err
		}
		endpoint, mtu = "127.0.0.1:"+strconv.Itoa(p.LocalPort), p.MTU
	}

	priv, err := a.loadWGKey(cfg)
	if err != nil {
		return err
	}
	conf, err := wgconf.Build(wgconf.Params{PrivateKey: priv, Address: part.Address, MTU: mtu, DNS: part.DNS,
		ServerPublicKey: part.ServerPublicKey, Endpoint: endpoint, AllowedIPs: part.AllowedIPs})
	if err != nil {
		return fail(ExitError, "The VPN settings %s gave cannot be used: %v.", cfg.Face, err)
	}
	vpnDir := filepath.Join(dir, config.DirVPN)
	_ = os.RemoveAll(vpnDir) // one configuration at a time; an earlier one holds the same key
	if err := os.MkdirAll(vpnDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(vpnDir, name+".conf")
	if err := fsutil.WriteFileAtomic(path, []byte(conf), 0o600); err != nil {
		return err
	}
	addr, _ := wgconf.HostAddress(part.Address)
	cfg.VPNTunnel, cfg.VPNConfigFile, cfg.VPNVariant = name, path, *variant
	cfg.VPNAddress = strings.SplitN(addr, "/", 2)[0]
	cfg.VPNProbe = vpnProbeAddr(part)
	if err := config.Save(dir, cfg); err != nil {
		return err
	}

	a.printf("VPN key:         %s, registered as a VPN device of your account\n", cfg.WGFingerprint)
	a.printf("Address:         %s\n", cfg.VPNAddress)
	a.printf("Endpoint:        %s (%s)\n", endpoint, *variant)
	a.printf("Reaches:         %s\n", strings.Join(part.AllowedIPs, ", "))
	imported := false
	if !*noImport {
		imported = a.vpnImport(ctx, name, path)
	}
	if imported {
		_ = os.RemoveAll(vpnDir)
		cfg.VPNConfigFile = ""
		if err := config.Save(dir, cfg); err != nil {
			return err
		}
		a.printf("The configuration file was deleted after the import; the key now lives in NetworkManager's store.\n")
	} else {
		a.printf("Configuration:   %s (it holds this computer's VPN key; only you can read it)\n", path)
		for _, line := range a.vpnImportSteps(name, path) {
			a.printf("%s\n", line)
		}
		a.printf("When the tunnel is on, run `denvstack vpn status`: it checks the tunnel and deletes that file (`denvstack vpn clean` deletes it at once).\n")
	}
	if *variant == variantHTTPS {
		a.printf("This tunnel goes through the local helper: run `denvstack vpn https start --install` before you turn it on.\n")
	} else if len(part.TCPFallback) > 0 && string(part.TCPFallback) != "null" {
		a.printf("If this network blocks WireGuard, run `denvstack vpn setup --variant https` instead.\n")
	}
	if part.Test != nil && !*part.Test {
		a.printf("Note: this face is still testing its customer VPN and has recorded this computer without switching it on; the tunnel may not connect until the platform enables it.\n")
	}
	return nil
}

// saveVPNHTTPS stores the relay settings of the answer's `tcp_fallback` for
// `denvstack vpn https` (the same file `vpn https configure` writes), keeping
// a stored proxy.
func (a *app) saveVPNHTTPS(dir, face string, raw json.RawMessage) (*vpnhttps.Params, error) {
	p, err := vpnhttps.ParseFallback(raw)
	if err != nil {
		return nil, fail(ExitError, "the VPN-over-HTTPS settings %s gave cannot be used: %v", face, err)
	}
	if old, lerr := vpnhttps.LoadParams(dir); lerr == nil {
		p.Proxy = old.Proxy
	}
	if err := p.Normalise(); err != nil {
		return nil, fail(ExitError, "the VPN-over-HTTPS settings %s gave cannot be used: %v", face, err)
	}
	p.Source = face
	p.SavedAt = a.env.Now().UTC().Format(time.RFC3339)
	if err := vpnhttps.SaveParams(dir, p); err != nil {
		return nil, err
	}
	a.printf("Saved the VPN-over-HTTPS settings in %s.\n", filepath.Join(dir, vpnhttps.FileParams))
	return p, nil
}

// vpnImport imports the configuration into the system's WireGuard client
// where that needs no administrator: on Linux, through NetworkManager. It
// reports whether the import succeeded.
func (a *app) vpnImport(ctx context.Context, name, path string) bool {
	if a.goos() != "linux" {
		return false
	}
	nmcli, err := a.lookPath("nmcli")
	if err != nil {
		return false
	}
	if _, err := a.exec(ctx, Command{Name: nmcli, Args: []string{"connection", "import", "type", "wireguard", "file", path}}); err != nil {
		a.printf("NetworkManager did not import the tunnel (it may need an administrator on this system).\n")
		return false
	}
	a.printf("Imported the tunnel into NetworkManager as %q; it connects now and at every login (`nmcli connection down %s` turns it off, `nmcli connection up %s` on).\n", name, name, name)
	return true
}

// vpnImportSteps says exactly what the person must do to import the written
// file, per operating system.
func (a *app) vpnImportSteps(name, path string) []string {
	switch a.goos() {
	case "darwin":
		return []string{
			"To use it: open the WireGuard app (from the Mac App Store), choose \"Import tunnel(s) from file…\",",
			"pick that file, allow the VPN configuration when macOS asks, and switch the tunnel \"" + name + "\" on.",
		}
	case "windows":
		return []string{
			"To use it: open WireGuard (wireguard.com/install; installing it needs an administrator once),",
			"choose \"Import tunnel(s) from file\", pick that file, and press Activate on \"" + name + "\".",
		}
	}
	return []string{
		"To use it, as an administrator: sudo install -m 600 " + path + " /etc/wireguard/" + name + ".conf",
		"and then: sudo wg-quick up " + name + "   (needs the wireguard-tools package)",
	}
}

func (a *app) vpnClean(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn clean", flag.ContinueOnError)
	if err := a.parseCmd("vpn clean", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	vpnDir := filepath.Join(dir, config.DirVPN)
	had := exists(vpnDir)
	if err := os.RemoveAll(vpnDir); err != nil {
		return fail(ExitError, "could not delete %s: %v", vpnDir, err)
	}
	cfg.VPNConfigFile = ""
	if err := config.Save(dir, cfg); err != nil {
		return err
	}
	if had {
		a.printf("Deleted the written WireGuard configuration. The tunnel you imported is not affected; `denvstack vpn setup` writes the file again.\n")
	} else {
		a.printf("There was no written WireGuard configuration to delete.\n")
	}
	return nil
}

// vpnDeviceStatusJSON is the --json answer of `vpn status`.
type vpnDeviceStatusJSON struct {
	Face        string `json:"face,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Registered  bool   `json:"registered"`
	Tunnel      string `json:"tunnel,omitempty"`
	Variant     string `json:"variant,omitempty"`
	Address     string `json:"address,omitempty"`
	ConfigFile  string `json:"config_file,omitempty"`
	// Connected: a local network interface holds this device's VPN address.
	Connected bool   `json:"connected"`
	Interface string `json:"interface,omitempty"`
	// Reachable is set only when the face named a tunnel-only address and
	// the tunnel interface is up.
	Reachable *bool  `json:"reachable,omitempty"`
	Probe     string `json:"probe,omitempty"`
	// State is the face's `vpn.state`; empty when the face was not asked or
	// refused the whole call (then ServerError has the code).
	State       string `json:"state,omitempty"`
	StateError  string `json:"state_error,omitempty"`
	Applied     *bool  `json:"applied_by_face,omitempty"`
	ServerError string `json:"server_error,omitempty"`
	Explanation string `json:"explanation,omitempty"`
}

func (a *app) probe(ctx context.Context, addr string) error {
	if a.env.Probe != nil {
		return a.env.Probe(ctx, addr)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (a *app) vpnDeviceStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("vpn status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the status as JSON")
	if err := a.parseCmd("vpn status", fs, args); err != nil {
		return err
	}
	dir, cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	out := vpnDeviceStatusJSON{Face: cfg.Face, Fingerprint: cfg.WGFingerprint}
	var result error
	var notes []string
	switch {
	case cfg.WGPublicKey == "":
		out.Explanation = "This computer has no VPN key; `denvstack login` (without --secrets-only) makes and registers one where the face offers it."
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
		} else {
			code, msg := vpnState(dd.VPN)
			if p := dd.VPN; p != nil {
				out.State, out.StateError, out.Applied = p.State, p.Error, p.Test
				if p.State == "active" {
					if p.Fingerprint != "" && p.Fingerprint != cfg.WGFingerprint {
						code, msg = ExitError, "The face holds another VPN key for this device than this computer's; run `denvstack login` to register this one."
					}
					if addr, aerr := wgconf.HostAddress(p.Address); aerr == nil {
						cfg.VPNAddress = strings.SplitN(addr, "/", 2)[0]
					}
					if addr := vpnProbeAddr(p); addr != "" {
						cfg.VPNProbe = addr
					}
					if p.Test != nil && !*p.Test {
						notes = append(notes, "This face is still testing its customer VPN and has not switched this computer on yet, so the tunnel may not connect.")
					}
				} else if p.State == "refused" && vpnKeyDead[p.Error] {
					a.retireWGKey(cfg, false)
				}
			} else {
				out.State = "not_requested"
			}
			out.Explanation = msg
			if code != ExitOK {
				result = fail(code, "%s", msg)
			}
		}
	}
	// What a refusal left (the wipe rules may have deleted the key).
	out.Fingerprint, out.Registered = cfg.WGFingerprint, cfg.HasRegistered("vpn")
	out.Tunnel, out.Variant, out.Address = cfg.VPNTunnel, cfg.VPNVariant, cfg.VPNAddress

	// The tunnel itself: is this device's VPN address on a local interface?
	if want, perr := netip.ParseAddr(cfg.VPNAddress); perr == nil {
		if addrs, ierr := a.interfaceAddrs(); ierr == nil {
			for _, ia := range addrs {
				if ia.Addr == want {
					out.Connected, out.Interface = true, ia.Interface
				}
			}
		}
	}
	if out.Connected && cfg.VPNProbe != "" {
		out.Probe = cfg.VPNProbe
		ok := a.probe(ctx, cfg.VPNProbe) == nil
		out.Reachable = &ok
	}
	// The written file holds the private key: once the tunnel is seen up it
	// has been imported, so it is deleted (design decision D26).
	if out.Connected && cfg.VPNConfigFile != "" {
		_ = os.RemoveAll(filepath.Join(dir, config.DirVPN))
		cfg.VPNConfigFile = ""
		notes = append(notes, "The tunnel is imported and on, so the written configuration file was deleted.")
	}
	if cfg.VPNConfigFile != "" && exists(cfg.VPNConfigFile) {
		out.ConfigFile = cfg.VPNConfigFile
	}
	if cfg.HasDevice() || cfg.Face != "" {
		if err := config.Save(dir, cfg); err != nil {
			return err
		}
	}
	tunnel := a.tunnelSentence(&out)
	if *asJSON {
		if out.Explanation == "" || result == nil {
			out.Explanation = strings.TrimSpace(strings.Join(append([]string{tunnel}, notes...), " "))
		}
		enc := json.NewEncoder(a.env.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(&out); err != nil {
			return err
		}
		return quiet(result)
	}
	if out.Fingerprint != "" {
		reg := "not registered in a current session"
		if out.Registered {
			reg = "registered"
		}
		a.printf("VPN key:         %s (%s)\n", out.Fingerprint, reg)
	} else {
		a.printf("VPN key:         none\n")
	}
	switch {
	case out.State != "":
		a.printf("Face:            %s\n", strings.TrimSpace(out.State+" "+out.StateError))
	default:
		a.printf("Face:            not known\n")
	}
	if out.Tunnel != "" {
		a.printf("Tunnel:          %s (%s), address %s\n", out.Tunnel, orDash(out.Variant), orDash(out.Address))
	} else {
		a.printf("Tunnel:          not set up on this computer (`denvstack vpn setup`)\n")
	}
	if out.ConfigFile != "" {
		a.printf("Configuration:   %s (not imported yet, or not switched on)\n", out.ConfigFile)
	}
	a.printf("Connection:      %s\n", tunnel)
	for _, n := range notes {
		a.printf("%s\n", n)
	}
	if out.Variant == variantHTTPS && !out.Connected {
		a.printf("This tunnel needs the local helper: `denvstack vpn https status` shows whether it runs.\n")
	}
	if result == nil && out.Explanation != "" && out.State != "active" {
		a.printf("%s\n", out.Explanation)
	}
	return result
}

// tunnelSentence explains the local check in one sentence.
func (a *app) tunnelSentence(out *vpnDeviceStatusJSON) string {
	switch {
	case out.Address == "":
		return "not known: this computer has no VPN address yet (`denvstack vpn setup`)"
	case !out.Connected:
		name := out.Tunnel
		if name == "" {
			name = "the DenvStack tunnel"
		}
		return fmt.Sprintf("not connected: no network interface holds %s; switch on %s in your WireGuard client", out.Address, name)
	case out.Reachable == nil:
		return fmt.Sprintf("the tunnel is on (%s holds %s); this face names no address inside the VPN to test, so whether data passes was not checked", out.Interface, out.Address)
	case *out.Reachable:
		return fmt.Sprintf("connected: %s holds %s and %s inside the VPN answers", out.Interface, out.Address, out.Probe)
	}
	try := "try `denvstack vpn setup --variant restricted`, and if that does not help, `denvstack vpn setup --variant https`"
	switch out.Variant {
	case variantRestricted:
		try = "try `denvstack vpn setup --variant https`"
	case variantHTTPS:
		try = "check that the local helper runs (`denvstack vpn https status`)"
	}
	return fmt.Sprintf("the tunnel is on (%s holds %s) but no data passes: %s inside the VPN does not answer. This network may let the WireGuard handshake through and drop the data; %s", out.Interface, out.Address, out.Probe, try)
}

// vpnProbeAddr picks the address `vpn status` connects to, to tell "data
// passes" from "the tunnel is up and nothing passes": the face's optional
// `vpn.probe`, else the first resolver of `vpn.dns` on port 53 (as client
// 0.4.0 did), else none. The probe is used only in the shape the contract
// gives it (docs/PROTOCOL.md, "Enrolment"): an IPv4 address inside
// `allowed_ips`, a port from 1 to 65535 and the protocol "tcp". Anything
// else is ignored, as if the face had sent none: an answer cannot make this
// computer connect to an address outside the tunnel.
func vpnProbeAddr(p *authapi.VPNPart) string {
	if pr := p.ProbeTarget(); pr != nil && pr.Protocol == "tcp" && pr.Port >= 1 && pr.Port <= 65535 {
		if ip, err := netip.ParseAddr(pr.Host); err == nil && ip.Is4() {
			for _, r := range p.AllowedIPs {
				if pfx, perr := netip.ParsePrefix(r); perr == nil && pfx.Contains(ip) {
					return net.JoinHostPort(ip.String(), strconv.Itoa(pr.Port))
				}
			}
		}
	}
	if len(p.DNS) > 0 {
		if ip, err := netip.ParseAddr(p.DNS[0]); err == nil {
			return net.JoinHostPort(ip.String(), "53")
		}
	}
	return ""
}
