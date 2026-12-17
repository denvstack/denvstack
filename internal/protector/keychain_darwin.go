//go:build darwin

package protector

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const keystoreName = "macOS Keychain"

const securityTool = "/usr/bin/security"

func keychainAvailable() bool {
	_, err := exec.LookPath(securityTool)
	return err == nil
}

func kcArgs(k *KeychainProtector, args ...string) []string {
	if k.Keychain != "" {
		args = append(args, k.Keychain)
	}
	return args
}

// keychainSet adds or updates the item. The secret is passed on standard
// input to `security -i`, never on the command line (where `ps` could see it).
func keychainSet(k *KeychainProtector, secret string) error {
	line := fmt.Sprintf("add-generic-password -U -a %q -s %q -l %q -w %q",
		k.Account, k.Service, "denvstack device key", secret)
	if k.Keychain != "" {
		line += fmt.Sprintf(" %q", k.Keychain)
	}
	cmd := exec.Command(securityTool, "-i")
	cmd.Stdin = strings.NewReader(line + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = &bytes.Buffer{}
	if err := cmd.Run(); err != nil {
		return errors.New("could not save the device key in the macOS Keychain")
	}
	return nil
}

func keychainGet(k *KeychainProtector) (string, error) {
	cmd := exec.Command(securityTool, kcArgs(k, "find-generic-password", "-a", k.Account, "-s", k.Service, "-w")...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &bytes.Buffer{}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 {
		return "", ErrNotFound
	}
	if err != nil {
		return "", ErrUnlock
	}
	return out.String(), nil
}

func keychainExists(k *KeychainProtector) (bool, error) {
	// Without -w the secret is not read.
	cmd := exec.Command(securityTool, kcArgs(k, "find-generic-password", "-a", k.Account, "-s", k.Service)...)
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = &bytes.Buffer{}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 {
		return false, nil
	}
	return err == nil, err
}

func keychainDelete(k *KeychainProtector) error {
	cmd := exec.Command(securityTool, kcArgs(k, "delete-generic-password", "-a", k.Account, "-s", k.Service)...)
	cmd.Stdout = &bytes.Buffer{}
	cmd.Stderr = &bytes.Buffer{}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 {
		return nil
	}
	return err
}
