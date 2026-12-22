// Package vpnhttps runs the local half of DenvStack's WireGuard-over-HTTPS
// fallback: a loopback UDP listener whose datagrams travel in one WebSocket
// to the relay (internal/wsrelay), and the per-user background service that
// keeps it running. See docs/VPN_OVER_HTTPS.md.
package vpnhttps

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/wsrelay"
)

// Files in the configuration directory. None holds a secret.
const (
	FileParams = "vpn-https.json"       // the relay settings (cached from `configure`)
	FileState  = "vpn-https.state.json" // the running worker's state, for `status`
	FileStop   = "vpn-https.stop"       // created by `stop`; the worker exits when it sees it
	FileLog    = "vpn-https.log"        // the background worker's messages
)

// Defaults for the settings a face may leave out.
const (
	DefaultPort      = 443
	DefaultLocalPort = 51820
	DefaultMTU       = 1280
)

// Params are the relay settings. They come from the face's `tcp_fallback`
// object (GET /api/cluster/vpn/device/fallback with the device sign-in, or
// GET /api/cluster/vpn/me in the browser) and are cached in FileParams so
// the worker can start at logon without a session. None of them is a secret.
type Params struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	PathPrefix string `json:"path_prefix"`
	Target     string `json:"target"` // "<IP>:<port>" the relay forwards to
	LocalPort  int    `json:"local_port"`
	MTU        int    `json:"mtu"`
	// Proxy is an optional HTTP proxy address without credentials. Empty
	// means the proxy variables of the environment.
	Proxy string `json:"proxy,omitempty"`
	// Source is the face the settings were read from, when `configure`
	// fetched them; empty when they were typed or came from a file.
	Source  string `json:"source,omitempty"`
	SavedAt string `json:"saved_at,omitempty"`
}

// ErrNotConfigured means FileParams does not exist yet.
var ErrNotConfigured = errors.New("VPN over HTTPS is not configured")

// Normalise fills defaults and checks every field.
func (p *Params) Normalise() error {
	p.Host = strings.TrimSpace(p.Host)
	p.PathPrefix = strings.Trim(strings.TrimSpace(p.PathPrefix), "/")
	p.Target = strings.TrimSpace(p.Target)
	p.Proxy = strings.TrimSpace(p.Proxy)
	if p.Port == 0 {
		p.Port = DefaultPort
	}
	if p.LocalPort == 0 {
		p.LocalPort = DefaultLocalPort
	}
	if p.MTU == 0 {
		p.MTU = DefaultMTU
	}
	if !validHost(p.Host) {
		return errors.New("the relay host must be a DNS name, for example connect.example.com (no scheme, port or path)")
	}
	if p.Port < 1 || p.Port > 65535 {
		return errors.New("the relay port must be between 1 and 65535")
	}
	if !wsrelay.ValidPathPrefix(p.PathPrefix) {
		return errors.New("the path prefix must be one plain path segment (letters, digits, '-', '_', '.')")
	}
	if _, err := p.TargetAddr(); err != nil {
		return err
	}
	if p.LocalPort < 1024 || p.LocalPort > 65535 {
		return errors.New("the local port must be between 1024 and 65535")
	}
	if p.MTU < 1200 || p.MTU > 1420 {
		return errors.New("the MTU must be between 1200 and 1420")
	}
	if p.Proxy != "" {
		if _, err := p.ProxyURL(); err != nil {
			return err
		}
	}
	return nil
}

// TargetAddr parses Target.
func (p *Params) TargetAddr() (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(p.Target)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("the target must be <IP address>:<port>, as the face gives it")
	}
	return ap, nil
}

// ProxyURL parses Proxy. A proxy address with a user name or password is
// refused: this file must not hold a credential.
func (p *Params) ProxyURL() (*url.URL, error) {
	u, err := url.Parse(p.Proxy)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the proxy must look like http://proxy.example.com:3128")
	}
	if u.User != nil {
		return nil, errors.New("a proxy address with a user name or password is not stored; put it in the HTTPS_PROXY environment variable and use `denvstack vpn https run`")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the proxy must look like http://proxy.example.com:3128")
	}
	return u, nil
}

// RelayURL is the relay address as shown to the person.
func (p *Params) RelayURL() string {
	return fmt.Sprintf("wss://%s:%d/%s", p.Host, p.Port, p.PathPrefix)
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// ParseFallback reads the face's `tcp_fallback` object. data may be that
// object itself or any JSON document that contains it (for example a saved
// answer of GET /api/cluster/vpn/me).
func ParseFallback(data []byte) (*Params, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("the file is not JSON")
	}
	obj := findFallback(doc, 0)
	if obj == nil {
		return nil, errors.New("the file holds no `tcp_fallback` object: the face does not offer VPN over HTTPS, or this is not an answer of /api/cluster/vpn/me")
	}
	if t, _ := obj["transport"].(string); t != "" && t != "wss" {
		return nil, fmt.Errorf("the face offers transport %q, which this client does not know", t)
	}
	p := &Params{}
	p.Host, _ = obj["host"].(string)
	p.PathPrefix, _ = obj["path_prefix"].(string)
	p.Target, _ = obj["target"].(string)
	p.Port = jsonInt(obj["port"])
	p.LocalPort = jsonInt(obj["local_port"])
	p.MTU = jsonInt(obj["mtu"])
	if la, _ := obj["local_address"].(string); la != "" && la != "127.0.0.1" {
		return nil, errors.New("the face names a local address other than 127.0.0.1, which is refused")
	}
	if err := p.Normalise(); err != nil {
		return nil, err
	}
	return p, nil
}

func jsonInt(v any) int {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0
	}
	return int(f)
}

func findFallback(v any, depth int) map[string]any {
	if depth > 6 {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["path_prefix"]; ok {
			if _, ok := t["host"]; ok {
				return t
			}
		}
		if fb, ok := t["tcp_fallback"].(map[string]any); ok {
			return fb
		}
		for _, c := range t {
			if r := findFallback(c, depth+1); r != nil {
				return r
			}
		}
	case []any:
		for _, c := range t {
			if r := findFallback(c, depth+1); r != nil {
				return r
			}
		}
	}
	return nil
}

// LoadParams reads the cached settings.
func LoadParams(dir string) (*Params, error) {
	data, err := os.ReadFile(filepath.Join(dir, FileParams))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotConfigured
	}
	if err != nil {
		return nil, err
	}
	p := &Params{}
	if err := json.Unmarshal(data, p); err != nil {
		return nil, fmt.Errorf("%s is damaged; run `denvstack vpn https configure` again", filepath.Join(dir, FileParams))
	}
	if err := p.Normalise(); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, FileParams), err)
	}
	return p, nil
}

// SaveParams writes the settings atomically with mode 0600.
func SaveParams(dir string, p *Params) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, FileParams), append(data, '\n'), 0o600)
}
