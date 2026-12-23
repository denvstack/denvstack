//go:build windows

package cli

import (
	"os"
	"os/signal"
)

// signalRelay on Windows only keeps this program alive while the command
// runs: the console delivers Ctrl-C and Ctrl-Break to the command itself
// (forwardToChild has the rule), and the command's exit code is then
// returned as usual.
type signalRelay struct {
	ch   chan os.Signal
	done chan struct{}
}

func newSignalRelay() *signalRelay {
	r := &signalRelay{ch: make(chan os.Signal, 8), done: make(chan struct{})}
	signal.Notify(r.ch, os.Interrupt)
	go func() {
		for {
			select {
			case <-r.ch: // not forwarded: see forwardToChild
			case <-r.done:
				return
			}
		}
	}()
	return r
}

func (r *signalRelay) attach(*os.Process) {}

func (r *signalRelay) stop() {
	signal.Stop(r.ch)
	close(r.done)
}

func childExitCode(ps *os.ProcessState) int { return ps.ExitCode() }
