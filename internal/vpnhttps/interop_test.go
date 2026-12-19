package vpnhttps

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/denvstack/denvstack/internal/wsrelay"
)

// TestInteropWstunnel runs the client against the REAL relay program: the
// wstunnel 11.1.0 server binary named by DENVSTACK_INTEROP_WSTUNNEL, started
// the way the DenvStack relay starts it (--restrict-to, --restrict-http-
// upgrade-path-prefix), with a local UDP echo as the target. Skipped when the
// variable is not set. This is the test that must pass before the relay is
// moved to another wstunnel version (docs/VPN_OVER_HTTPS.md).
//
// DENVSTACK_INTEROP_HOLD (a duration, default 35s) is how long the tunnel is
// held open and idle before the final echo: the server pings every 30 s and
// drops a client that does not answer, so a hold of 160s proves the pongs.
func TestInteropWstunnel(t *testing.T) {
	bin := os.Getenv("DENVSTACK_INTEROP_WSTUNNEL")
	if bin == "" {
		t.Skip("DENVSTACK_INTEROP_WSTUNNEL is not set")
	}
	hold := 35 * time.Second
	if v := os.Getenv("DENVSTACK_INTEROP_HOLD"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatal(err)
		}
		hold = d
	}
	dir := t.TempDir()
	const host = "relay.interop.test"
	roots, certPath, keyPath := testCert(t, dir, host)

	// The "WireGuard endpoint": a UDP echo.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], src)
		}
	}()
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayAddr := ln.Addr().String()
	ln.Close()
	var logs bytes.Buffer
	srv := exec.Command(bin, "server", "wss://"+relayAddr,
		"--restrict-to", target.String(),
		"--restrict-http-upgrade-path-prefix", "p4f",
		"--tls-certificate", certPath, "--tls-private-key", keyPath)
	srv.Stdout, srv.Stderr = &logs, &logs
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = srv.Process.Kill()
		_ = srv.Wait()
		if t.Failed() {
			t.Logf("wstunnel server output:\n%s", logs.String())
		}
	}()
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", relayAddr, time.Second)
		if err == nil {
			c.Close()
			break
		}
		if i > 50 {
			t.Fatalf("the wstunnel server did not start: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, portStr, _ := net.SplitHostPort(relayAddr)
	var port int
	fmt.Sscan(portStr, &port)
	relay := wsrelay.Config{
		TLSConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, relayAddr)
		},
	}

	// What the relay must refuse: another prefix, another target.
	for name, mod := range map[string]func(*wsrelay.Config){
		"wrong prefix": func(c *wsrelay.Config) { c.PathPrefix = "other" },
		"wrong target": func(c *wsrelay.Config) { c.Target = netip.MustParseAddrPort("127.0.0.1:9") },
	} {
		cfg := relay
		cfg.Host, cfg.Port, cfg.PathPrefix, cfg.Target = host, port, "p4f", target
		mod(&cfg)
		_, err := wsrelay.Dial(context.Background(), cfg)
		var ue *wsrelay.UpgradeError
		if !errors.As(err, &ue) || ue.Status != 400 {
			t.Fatalf("%s: want a bare 400, got %v", name, err)
		}
	}

	ready := make(chan netip.AddrPort, 1)
	statePath := filepath.Join(dir, FileState)
	w := &Worker{
		Params:    Params{Host: host, Port: port, PathPrefix: "p4f", Target: target.String(), LocalPort: 51820, MTU: 1280},
		Listen:    netip.MustParseAddrPort("127.0.0.1:0"),
		Version:   "interop",
		StatePath: statePath,
		Relay:     relay,
		Ready:     ready,
		Logf:      t.Logf,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	var local netip.AddrPort
	select {
	case local = <-ready:
	case err := <-done:
		t.Fatalf("the worker did not start: %v", err)
	}

	app, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(local))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	roundTrip := func(n int) {
		t.Helper()
		p := make([]byte, n)
		rand.Read(p)
		buf := make([]byte, 65535)
		for attempt := 0; attempt < 3; attempt++ { // UDP: the very first datagram waits for the dial
			if _, err := app.Write(p); err != nil {
				t.Fatal(err)
			}
			_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
			m, err := app.Read(buf)
			if err == nil {
				if !bytes.Equal(buf[:m], p) {
					t.Fatalf("size %d: the echo differs (%d bytes back)", n, m)
				}
				return
			}
		}
		t.Fatalf("size %d: no echo through the real relay", n)
	}
	// WireGuard's sizes (initiation 148, response 92, keepalive 32), a full
	// packet at MTU 1280 and 1420, and both sides of the 125/126 boundary.
	for _, n := range []int{148, 92, 32, 1, 125, 126, 1280 + 32, 1420 + 32, 9000} {
		roundTrip(n)
	}
	t.Logf("first echoes passed; holding the tunnel idle for %s", hold)
	time.Sleep(hold)
	roundTrip(148)
	st := w.Snapshot()
	if st.Connects != 1 || st.Reconnects != 0 || !st.Connected {
		t.Fatalf("after the hold: connects %d, reconnects %d, connected %v, last error %q",
			st.Connects, st.Reconnects, st.Connected, st.LastError)
	}
	if st.SentDatagrams < 10 || st.ReceivedDatagrams < 10 {
		t.Fatalf("counters: sent %d, received %d", st.SentDatagrams, st.ReceivedDatagrams)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("worker: %v", err)
	}
	t.Logf("PASS against %s: %d datagrams out, %d back, one connection held %s", bin, st.SentDatagrams, st.ReceivedDatagrams, hold)
}

// testCert makes a throw-away authority and a server certificate for host.
func testCert(t *testing.T, dir, host string) (*x509.CertPool, string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "denvstack interop test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath, keyPath := filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, certPath, keyPath
}
