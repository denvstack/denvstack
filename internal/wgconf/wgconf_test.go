package wgconf

import (
	"strings"
	"testing"

	"github.com/denvstack/denvstack/internal/wgkey"
)

func good(t *testing.T) Params {
	t.Helper()
	priv, _, _ := wgkey.Generate()
	_, server, _ := wgkey.Generate()
	return Params{PrivateKey: priv, Address: "100.72.0.10", MTU: 1380, ServerPublicKey: server,
		Endpoint: "vpn.example.com:51821", AllowedIPs: []string{"198.51.100.0/24", "192.0.2.7"}}
}

func TestBuild(t *testing.T) {
	p := good(t)
	p.DNS = []string{"198.51.100.53"}
	got, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	want := "[Interface]\nPrivateKey = " + p.PrivateKey + "\nAddress = 100.72.0.10/32\nMTU = 1380\nDNS = 198.51.100.53\n\n" +
		"[Peer]\nPublicKey = " + p.ServerPublicKey + "\nEndpoint = vpn.example.com:51821\n" +
		"AllowedIPs = 198.51.100.0/24, 192.0.2.7/32\nPersistentKeepalive = 25\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	p.MTU, p.DNS, p.Endpoint = 0, nil, "127.0.0.1:51820"
	got, _ = Build(p)
	if strings.Contains(got, "MTU") || strings.Contains(got, "DNS") || !strings.Contains(got, "Endpoint = 127.0.0.1:51820\n") {
		t.Fatalf("optional lines:\n%s", got)
	}
}

// Nothing from the face may add a line: wg-quick would run a PostUp line as root.
func TestBuildRefusesInjection(t *testing.T) {
	inj := "\nPostUp = touch /tmp/x"
	cases := map[string]func(*Params){
		"address":       func(p *Params) { p.Address = "100.72.0.10" + inj },
		"endpoint":      func(p *Params) { p.Endpoint = "vpn.example.com:51821" + inj },
		"endpoint host": func(p *Params) { p.Endpoint = "vpn.exa mple.com:51821" },
		"endpoint port": func(p *Params) { p.Endpoint = "vpn.example.com:0" },
		"no port":       func(p *Params) { p.Endpoint = "vpn.example.com" },
		"allowed":       func(p *Params) { p.AllowedIPs = []string{"198.51.100.0/24" + inj} },
		"no allowed":    func(p *Params) { p.AllowedIPs = nil },
		"dns":           func(p *Params) { p.DNS = []string{"resolver.example.com"} },
		"dns inject":    func(p *Params) { p.DNS = []string{"198.51.100.53" + inj} },
		"server key":    func(p *Params) { p.ServerPublicKey += inj },
		"private key":   func(p *Params) { p.PrivateKey = "" },
		"mtu":           func(p *Params) { p.MTU = 70000 },
	}
	for name, change := range cases {
		p := good(t)
		priv := p.PrivateKey
		change(&p)
		out, err := Build(p)
		if err == nil || out != "" {
			t.Errorf("%s accepted", name)
			continue
		}
		if strings.Contains(err.Error(), priv) || strings.Contains(err.Error(), "\n") {
			t.Errorf("%s: the error shows a key or a line break: %q", name, err)
		}
	}
}
