package devicekey

import (
	"bytes"
	"strings"
	"testing"
)

// Vector produced by the server's own recipient encoder and fingerprint
// function for the key bytes 0x01..0x20, so client and server agree.
const (
	vecRecipient   = "age1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqmwn7f2"
	vecFingerprint = "SHA256:riFsLvUkejeCwTXvonmj5M3GEJQnD10r5YxiBLemEsk"
)

func TestFingerprintMatchesAuthAPI(t *testing.T) {
	fp, err := Fingerprint(vecRecipient)
	if err != nil {
		t.Fatal(err)
	}
	if fp != vecFingerprint {
		t.Fatalf("fingerprint %s, want %s", fp, vecFingerprint)
	}
	key, _ := DecodeRecipient(vecRecipient)
	for i, b := range key {
		if int(b) != i+1 {
			t.Fatalf("byte %d = %d", i, b)
		}
	}
}

func TestDecodeRecipientRefusals(t *testing.T) {
	bad := []string{
		"",
		strings.ToUpper(vecRecipient),
		vecRecipient[:61] + "q", // checksum
		"age1yubikey1qwerty",
		"ssh-ed25519 AAAA",
		"age1" + strings.Repeat("q", 58), // all-zero key, checksum wrong anyway
	}
	for _, r := range bad {
		if _, err := DecodeRecipient(r); err == nil {
			t.Errorf("accepted %q", r)
		}
	}
}

func TestGeneratedRecipientDecodes(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	r := id.Recipient().String()
	if _, err := Fingerprint(r); err != nil {
		t.Fatalf("generated recipient %s does not decode: %v", r, err)
	}
	back, err := Parse(id.String())
	if err != nil || back.Recipient().String() != r {
		t.Fatal("identity round trip failed")
	}
}

func TestSealOpen(t *testing.T) {
	id, _ := Generate()
	other, _ := Generate()
	secret := []byte("dsr_example-refresh-credential")
	sealed, err := Seal(id.Recipient().String(), secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secret) {
		t.Fatal("sealed output contains the plaintext")
	}
	got, err := Open(id, sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
	if _, err := Open(other, sealed); err == nil {
		t.Fatal("another identity opened the sealed credential")
	}
}

func TestParseErrorDoesNotEchoInput(t *testing.T) {
	_, err := Parse("AGE-SECRET-KEY-1NOTREALLYAKEY")
	if err == nil || strings.Contains(err.Error(), "NOTREALLY") {
		t.Fatalf("error echoes input: %v", err)
	}
}

// sealTo seals plaintext to the recipient with filippo.io/age, armoured, as
// the server does when it issues a device_challenge.
func sealTo(t *testing.T, recipient, plaintext string) string {
	t.Helper()
	b, err := Seal(recipient, []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOpenChallenge(t *testing.T) {
	id, _ := Generate()
	proof := ProofPrefix + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE"
	if len(proof) != len(ProofPrefix)+43 {
		t.Fatalf("test proof length %d", len(proof))
	}
	got, err := OpenChallenge(id, sealTo(t, id.Recipient().String(), proof))
	if err != nil || got != proof {
		t.Fatalf("got %q, %v", got, err)
	}

	other, _ := Generate()
	if _, err := OpenChallenge(other, sealTo(t, id.Recipient().String(), proof)); err == nil {
		t.Fatal("decrypted with the wrong identity")
	}
	bad := []string{
		"hello",
		ProofPrefix,
		ProofPrefix + strings.Repeat("A", 42),
		ProofPrefix + strings.Repeat("A", 44),
		ProofPrefix + strings.Repeat("A", 42) + "=",
		ProofPrefix + strings.Repeat("A", 42) + "+",
		ProofPrefix + strings.Repeat("A", 42) + "\n",
		"denvstack-device-proof-v2:" + strings.Repeat("A", 43),
		" " + ProofPrefix + strings.Repeat("A", 42),
	}
	for _, pt := range bad {
		_, err := OpenChallenge(id, sealTo(t, id.Recipient().String(), pt))
		if err == nil {
			t.Errorf("accepted plaintext %q", pt)
		} else if strings.Contains(err.Error(), pt) {
			t.Errorf("error echoes the plaintext")
		}
	}
	for _, ch := range []string{"", "not armour", strings.Repeat("x", 5000)} {
		if _, err := OpenChallenge(id, ch); err == nil {
			t.Errorf("accepted challenge %.10q", ch)
		}
	}
}

func TestValidProof(t *testing.T) {
	if !ValidProof(ProofPrefix + strings.Repeat("z", 43)) {
		t.Fatal("valid proof refused")
	}
	if ValidProof(ProofPrefix + strings.Repeat("z", 43) + "z") {
		t.Fatal("long proof accepted")
	}
}
