//go:build linux

package protector

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
)

const keystoreName = "Secret Service (secret-tool)"

func keychainAvailable() bool {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return false
	}
	_, err := exec.LookPath("secret-tool")
	return err == nil
}

// keychainSet stores the secret through `secret-tool store`, which reads it
// from standard input (never the command line).
func keychainSet(k *KeychainProtector, secret string) error {
	cmd := exec.Command("secret-tool", "store", "--label=denvstack device key",
		"service", k.Service, "account", k.Account)
	cmd.Stdin = strings.NewReader(secret)
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = &bytes.Buffer{}
	if err := cmd.Run(); err != nil {
		return errors.New("could not save the device key in the Secret Service")
	}
	return nil
}

func keychainGet(k *KeychainProtector) (string, error) {
	cmd := exec.Command("secret-tool", "lookup", "service", k.Service, "account", k.Account)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &bytes.Buffer{}
	if err := cmd.Run(); err != nil {
		// secret-tool exits 1 both for "not found" and for a locked or
		// missing keyring; an empty answer is treated as not found.
		if out.Len() == 0 {
			return "", ErrNotFound
		}
		return "", ErrUnlock
	}
	if out.Len() == 0 {
		return "", ErrNotFound
	}
	return out.String(), nil
}

func keychainExists(k *KeychainProtector) (bool, error) {
	_, err := keychainGet(k)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func keychainDelete(k *KeychainProtector) error {
	cmd := exec.Command("secret-tool", "clear", "service", k.Service, "account", k.Account)
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = &bytes.Buffer{}
	_ = cmd.Run() // clearing a missing item is not an error
	return nil
}
