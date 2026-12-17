// Package devicekey holds the device's native age X25519 identity: generating
// it, deriving the public recipient and its fingerprint, and sealing small
// credentials (the device refresh credential) to the recipient.
//
// The private half (the identity, "AGE-SECRET-KEY-1…") never leaves this
// process except into a protector (package protector). Only the recipient
// ("age1…") and its fingerprint are ever sent to the platform.
package devicekey

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Generate creates a new native X25519 identity.
func Generate() (*age.X25519Identity, error) {
	return age.GenerateX25519Identity()
}

// Parse parses an identity string ("AGE-SECRET-KEY-1…").
func Parse(s string) (*age.X25519Identity, error) {
	id, err := age.ParseX25519Identity(strings.TrimSpace(s))
	if err != nil {
		// Never echo the input: it is key material.
		return nil, errors.New("stored device key is not a valid age X25519 identity")
	}
	return id, nil
}

// Fingerprint returns "SHA256:<base64 without padding>" of the 32 key bytes of
// a native age recipient, the same computation the server does
// (docs/PROTOCOL.md, "Device key and fingerprint").
func Fingerprint(recipient string) (string, error) {
	key, err := DecodeRecipient(recipient)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

// Seal encrypts plaintext to the recipient, ASCII-armoured. Sealing needs only
// the public recipient, so a rotated refresh credential can be stored without
// unlocking the device key.
func Seal(recipient string, plaintext []byte) ([]byte, error) {
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, fmt.Errorf("invalid device recipient: %w", err)
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Open decrypts a Seal output with the identity.
func Open(id age.Identity, sealed []byte) ([]byte, error) {
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(sealed)), id)
	if err != nil {
		return nil, errors.New("could not decrypt the stored session with this device key")
	}
	return io.ReadAll(io.LimitReader(r, 1<<20))
}

// ProofPrefix starts the plaintext of the server's device_challenge
// (docs/PROTOCOL.md, "Proof of possession").
const ProofPrefix = "denvstack-device-proof-v1:"

// proofRandLen is the number of base64url characters after the prefix (32
// random bytes, unpadded).
const proofRandLen = 43

// maxChallenge bounds the armoured challenge read from the network.
const maxChallenge = 4096

// OpenChallenge decrypts the armoured device_challenge with the identity and
// returns the device_proof: the whole plaintext, unchanged. The plaintext is
// checked to be "denvstack-device-proof-v1:" followed by exactly 43 base64url
// characters. Errors never contain the plaintext or the challenge.
func OpenChallenge(id age.Identity, challenge string) (string, error) {
	if len(challenge) == 0 || len(challenge) > maxChallenge {
		return "", errors.New("the sign-in challenge from the face is missing or too large")
	}
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(challenge)), id)
	if err != nil {
		return "", errors.New("the sign-in challenge from the face could not be decrypted with this device's key")
	}
	pt, err := io.ReadAll(io.LimitReader(r, 256))
	if err != nil {
		return "", errors.New("the sign-in challenge from the face could not be decrypted with this device's key")
	}
	proof := string(pt)
	if !ValidProof(proof) {
		return "", errors.New("the sign-in challenge from the face decrypted to something that is not a denvstack device proof")
	}
	return proof, nil
}

// ValidProof reports whether s has the device_proof shape.
func ValidProof(s string) bool {
	if !strings.HasPrefix(s, ProofPrefix) || len(s) != len(ProofPrefix)+proofRandLen {
		return false
	}
	for _, c := range s[len(ProofPrefix):] {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// --- Bech32 (BIP 173, not Bech32m) decoding of native age recipients ---

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// DecodeRecipient returns the 32 key bytes of a native age X25519 recipient.
func DecodeRecipient(recipient string) ([]byte, error) {
	bad := errors.New("not a native age X25519 recipient")
	if len(recipient) != 62 || !strings.HasPrefix(recipient, "age1") || strings.ToLower(recipient) != recipient {
		return nil, bad
	}
	hrp, dataPart := "age", recipient[4:]
	data := make([]byte, 0, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		idx := strings.IndexByte(charset, dataPart[i])
		if idx < 0 {
			return nil, bad
		}
		data = append(data, byte(idx))
	}
	if polymod(append(hrpExpand(hrp), data...)) != 1 {
		return nil, bad
	}
	data = data[:len(data)-6]
	// Convert 5-bit groups to 8-bit bytes.
	var acc, bits uint32
	out := make([]byte, 0, 32)
	for _, v := range data {
		acc = acc<<5 | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	if bits >= 5 || acc&((1<<bits)-1) != 0 {
		return nil, bad
	}
	if len(out) != 32 {
		return nil, bad
	}
	allZero := true
	for _, b := range out {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, bad
	}
	return out, nil
}
