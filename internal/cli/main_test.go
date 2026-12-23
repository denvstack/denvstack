package cli

import (
	"context"
	"os"
	"testing"
)

// TestMain keeps every test away from the real home directory (~/.ssh), and
// lets the test binary act as ssh-add's passphrase helper in
// TestSSHAgentAddWithRealOpenSSH and as the command of `secrets run`
// (secrets_test.go).
func TestMain(m *testing.M) {
	if os.Getenv(askpassAddrEnv) != "" {
		os.Exit(Run(context.Background(), os.Args[1:], DefaultEnv()))
	}
	if mode := os.Getenv(testChildEnv); mode != "" {
		os.Exit(testChild(mode)) // the command `secrets run` starts in tests
	}
	home, err := os.MkdirTemp("", "denvstack-test-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("USERPROFILE", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
