package protector

import (
	"errors"
	"strings"
)

// KeychainProtector keeps the identity in the operating-system key store,
// one item named by Service and Account.
type KeychainProtector struct {
	Service string
	Account string
	// Keychain is an optional macOS keychain file (tests use a throw-away
	// keychain); empty means the default (login) keychain. Ignored elsewhere.
	Keychain string
}

// NewKeychain returns the default keychain protector for the device key.
func NewKeychain() *KeychainProtector {
	return &KeychainProtector{Service: "denvstack", Account: "device-identity"}
}

func (k *KeychainProtector) Kind() string     { return KindKeychain }
func (k *KeychainProtector) Declared() string { return DeclaredOSKeystore }
func (k *KeychainProtector) Describe() string { return keystoreName }

func (k *KeychainProtector) Store(identity string) error {
	if !safeSecret(identity) {
		return errors.New("refusing to store an unexpected value in the key store")
	}
	return keychainSet(k, identity)
}

func (k *KeychainProtector) Load() (string, error) {
	s, err := keychainGet(k)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func (k *KeychainProtector) Exists() (bool, error) {
	return keychainExists(k)
}

func (k *KeychainProtector) Delete() error {
	return keychainDelete(k)
}

// KeychainAvailable reports whether an OS key store backend can be used here.
func KeychainAvailable() bool { return keychainAvailable() }

// safeSecret limits what is passed to key-store helpers to the characters of
// an age identity, so no quoting problem can arise.
func safeSecret(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
