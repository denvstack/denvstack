// Package protector stores the device's age identity at rest.
//
// A Protector holds exactly one secret: the device identity string
// ("AGE-SECRET-KEY-1…"). Two protectors exist in P1:
//
//   - FileProtector: a passphrase-protected age (scrypt) file, mode 0600, in
//     the denvstack configuration directory. Works everywhere; the floor of
//     protectors. Declared to the platform as "passphrase_file".
//   - KeychainProtector: the operating-system key store (macOS Keychain via
//     the `security` tool, Windows Credential Manager, Linux Secret Service via
//     `secret-tool`). Declared as "os_keystore".
//
// YubiKey, TPM and Secure Enclave protectors (a later phase) fit the
// same interface: they would age-encrypt the identity to a plugin recipient.
package protector

import (
	"errors"
)

// Declared key_protector values (docs/PROTOCOL.md, "Routes").
const (
	DeclaredPassphraseFile = "passphrase_file"
	DeclaredOSKeystore     = "os_keystore"
)

// Stored protector kinds (config file "protector" field).
const (
	KindFile     = "file"
	KindKeychain = "keychain"
)

// ErrNotFound means no identity is stored.
var ErrNotFound = errors.New("no device key is stored")

// ErrUnlock means the identity exists but could not be unlocked (for example
// a wrong passphrase).
var ErrUnlock = errors.New("the device key could not be unlocked")

// Protector stores one device identity.
type Protector interface {
	// Kind is KindFile or KindKeychain (stored in the config file).
	Kind() string
	// Declared is the key_protector value sent to auth-api. Declared, not
	// attested.
	Declared() string
	// Describe is a short human description, e.g. "macOS Keychain".
	Describe() string
	// Store saves the identity, replacing any previous one.
	Store(identity string) error
	// Load returns the identity, unlocking it if needed.
	Load() (string, error)
	// Exists reports whether an identity is stored, without unlocking it.
	Exists() (bool, error)
	// Delete removes the identity. Deleting a missing identity is not an error.
	Delete() error
}

// PassphraseFunc asks the person for a passphrase. confirm is true when a new
// passphrase is being set (the implementation should ask twice).
type PassphraseFunc func(prompt string, confirm bool) (string, error)
