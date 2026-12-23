package wgkey

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateAndFingerprint(t *testing.T) {
	priv, pub, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !Valid(priv) || !Valid(pub) || priv == pub {
		t.Fatalf("keys not valid")
	}
	again, err := Public(priv)
	if err != nil || again != pub {
		t.Fatalf("Public does not give the same key: %v", err)
	}
	fp, err := Fingerprint(pub)
	if err != nil || !strings.HasPrefix(fp, "SHA256:") || strings.Contains(fp, "=") || len(fp) != 7+43 {
		t.Fatalf("fingerprint %q %v", fp, err)
	}
}

// RFC 7748 §6.1: Alice's private and public key.
func TestPublicKnownAnswer(t *testing.T) {
	priv := hexB64(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	want := hexB64(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, err := Public(priv)
	if err != nil || got != want {
		t.Fatalf("got %q want %q (%v)", got, want, err)
	}
}

func hexB64(t *testing.T, h string) string {
	t.Helper()
	raw := make([]byte, len(h)/2)
	for i := range raw {
		var b byte
		for _, c := range h[2*i : 2*i+2] {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= byte(c - '0')
			default:
				b |= byte(c-'a') + 10
			}
		}
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestValidRefuses(t *testing.T) {
	_, pub, _ := Generate()
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for name, s := range map[string]string{
		"empty": "", "short": pub[:43], "long": pub + "A", "no padding": pub[:43] + "A",
		"zero": zero, "url alphabet": strings.Repeat("-", 43) + "=", "newline": pub[:42] + "\n=",
		"31 bytes": base64.StdEncoding.EncodeToString(make([]byte, 31)),
	} {
		if Valid(s) {
			t.Errorf("%s accepted", name)
		}
	}
	// A non-canonical encoding (spare bits set in the last character) is refused.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := []byte(pub)
	b[42] = alphabet[strings.IndexByte(alphabet, b[42])|1]
	if Valid(string(b)) {
		t.Error("non-canonical key accepted")
	}
}
