// Package wgconf writes a WireGuard configuration file for the official
// WireGuard clients from the face's enrolment answer (docs/PROTOCOL.md,
// "Unified device") and this computer's own private key.
//
// Every value is checked before it is written: the file is read by programs
// that run with administrator rights (wg-quick runs PostUp lines as root),
// so nothing from the network may add a line or a key the client did not
// intend.
package wgconf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/denvstack/denvstack/internal/wgkey"
)

// PersistentKeepalive is the interval the platform's own configurations use.
const PersistentKeepalive = 25

// Params are the values of one configuration.
type Params struct {
	PrivateKey      string
	Address         string // "100.72.0.10" or with a prefix length
	MTU             int    // 0 leaves the line out
	DNS             []string
	ServerPublicKey string
	Endpoint        string // "host:port"
	AllowedIPs      []string
}

// CheckEndpoint returns the endpoint unchanged when it is "<host>:<port>"
// with a plain host name or an IP address.
func CheckEndpoint(ep string) (string, error) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("the VPN endpoint %q is not host:port", clip(ep))
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", fmt.Errorf("the VPN endpoint has a bad port")
	}
	if _, err := netip.ParseAddr(host); err != nil && !ValidHost(host) {
		return "", fmt.Errorf("the VPN endpoint has a bad host name")
	}
	return ep, nil
}

// ValidHost reports whether h is a plain DNS host name (letters, digits,
// hyphens and dots; no underscore, no trailing dot).
func ValidHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > 60 {
		s = s[:60] + "…"
	}
	return s
}

// HostAddress gives an interface address its prefix length: a bare address
// becomes /32 (or /128).
func HostAddress(addr string) (string, error) {
	if p, err := netip.ParsePrefix(addr); err == nil {
		return p.String(), nil
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" {
		return "", errors.New("the VPN address in the answer is not an IP address")
	}
	return netip.PrefixFrom(a, a.BitLen()).String(), nil
}

// Build returns the configuration text. It never returns the private key in
// an error.
func Build(p Params) (string, error) {
	if !wgkey.Valid(p.PrivateKey) {
		return "", errors.New("this computer's VPN key is missing or damaged")
	}
	if !wgkey.Valid(p.ServerPublicKey) {
		return "", errors.New("the VPN server key in the answer is not a WireGuard key")
	}
	addr, err := HostAddress(p.Address)
	if err != nil {
		return "", err
	}
	ep, err := CheckEndpoint(p.Endpoint)
	if err != nil {
		return "", err
	}
	if len(p.AllowedIPs) == 0 {
		return "", errors.New("the answer names no network to reach through the VPN")
	}
	allowed := make([]string, 0, len(p.AllowedIPs))
	for _, s := range p.AllowedIPs {
		pre, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil || a.Zone() != "" {
				return "", fmt.Errorf("the answer names a network that is not an IP range (%q)", clip(s))
			}
			pre = netip.PrefixFrom(a, a.BitLen())
		}
		allowed = append(allowed, pre.Masked().String())
	}
	dns := make([]string, 0, len(p.DNS))
	for _, s := range p.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("the answer names a DNS server that is not an IP address (%q)", clip(s))
		}
		dns = append(dns, a.String())
	}
	if p.MTU != 0 && (p.MTU < 576 || p.MTU > 1500) {
		return "", fmt.Errorf("the answer gives an MTU out of range (%d)", p.MTU)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + p.PrivateKey + "\n")
	b.WriteString("Address = " + addr + "\n")
	if p.MTU != 0 {
		b.WriteString("MTU = " + strconv.Itoa(p.MTU) + "\n")
	}
	if len(dns) > 0 {
		b.WriteString("DNS = " + strings.Join(dns, ", ") + "\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + p.ServerPublicKey + "\n")
	b.WriteString("Endpoint = " + ep + "\n")
	b.WriteString("AllowedIPs = " + strings.Join(allowed, ", ") + "\n")
	b.WriteString("PersistentKeepalive = " + strconv.Itoa(PersistentKeepalive) + "\n")
	return b.String(), nil
}
