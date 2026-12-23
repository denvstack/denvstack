// Package wgkey makes and checks WireGuard keys (Curve25519, RFC 7748) for
// the unified device (docs/PROTOCOL.md, "Unified device").
//
// A key is 32 bytes in standard base64: 44 characters ending in one "=".
// The private half never leaves this computer; only the public half and its
// fingerprint are sent or shown.
package wgkey

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// Generate returns a new private key and its public key, both in WireGuard's
// base64 form.
func Generate() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Public returns the public key of a private key.
func Public(private string) (string, error) {
	raw, err := decode(private)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("not a WireGuard key")
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// Valid reports whether s is a WireGuard key by the face's rule: exactly 44
// characters of standard base64 ending in one "=", decoding to 32 bytes,
// canonical, not all zero.
func Valid(s string) bool {
	_, err := decode(s)
	return err == nil
}

func decode(s string) ([]byte, error) {
	bad := errors.New("not a WireGuard key")
	if len(s) != 44 || s[43] != '=' || s[42] == '=' {
		return nil, bad
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, bad
	}
	zero := true
	for _, b := range raw {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return nil, bad
	}
	return raw, nil
}

// Fingerprint returns "SHA256:" and the unpadded standard base64 of the
// SHA-256 of the 32 key bytes, the same computation the face does.
func Fingerprint(public string) (string, error) {
	raw, err := decode(public)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}
