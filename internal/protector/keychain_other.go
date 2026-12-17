//go:build !darwin && !linux && !windows

package protector

import "errors"

const keystoreName = "no operating-system key store"

var errNoKeystore = errors.New("no operating-system key store is supported on this platform")

func keychainAvailable() bool                               { return false }
func keychainSet(k *KeychainProtector, secret string) error { return errNoKeystore }
func keychainGet(k *KeychainProtector) (string, error)      { return "", errNoKeystore }
func keychainExists(k *KeychainProtector) (bool, error)     { return false, errNoKeystore }
func keychainDelete(k *KeychainProtector) error             { return nil }
