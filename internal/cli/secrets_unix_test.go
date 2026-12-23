//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func testChildSignal(kind, arg string) int {
	switch kind {
	case "term":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1)
		if err := os.WriteFile(arg, []byte("ready"), 0o600); err != nil {
			return 1
		}
		select {
		case s := <-ch:
			switch s {
			case syscall.SIGTERM:
				return 42
			case syscall.SIGHUP:
				return 43
			}
			return 44
		case <-time.After(20 * time.Second):
			return 1
		}
	case "kill":
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(10 * time.Second)
	}
	return 1
}

// A signal sent to the client while the command runs reaches the command,
// and the command's answer to it is the client's exit code.
func TestSecretsRunPassesSignalsOn(t *testing.T) {
	for sig, want := range map[syscall.Signal]int{syscall.SIGTERM: 42, syscall.SIGHUP: 43, syscall.SIGUSR1: 44} {
		h := secretsHarness(t)
		ready := filepath.Join(t.TempDir(), "ready")
		done := make(chan int, 1)
		go func() { done <- h.runSecrets("term:" + ready) }()
		deadline := time.Now().Add(15 * time.Second)
		for !exists(ready) {
			if time.Now().After(deadline) {
				t.Fatal("the command did not start")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-done:
			if code != want {
				t.Fatalf("%v: exit %d, want %d (%s)", sig, code, want, h.stderr)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("%v did not reach the command", sig)
		}
	}
}

// A command ended by a signal: 128 plus the signal number, as a shell says.
func TestSecretsRunCommandKilledBySignal(t *testing.T) {
	h := secretsHarness(t)
	if code := h.runSecrets("kill"); code != 128+int(syscall.SIGKILL) || h.stderr != "" {
		t.Fatalf("exit %d (%q)", code, h.stderr)
	}
}
