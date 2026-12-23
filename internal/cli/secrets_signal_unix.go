//go:build !windows

package cli

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// signalRelay passes the signals this program receives on to the command
// `secrets run` started (forwardToChild has the rule).
type signalRelay struct {
	ch   chan os.Signal
	proc chan *os.Process
	done chan struct{}
}

func newSignalRelay() *signalRelay {
	r := &signalRelay{ch: make(chan os.Signal, 8), proc: make(chan *os.Process, 1), done: make(chan struct{})}
	signal.Notify(r.ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		var p *os.Process
		select {
		case p = <-r.proc:
		case <-r.done:
			return
		}
		for {
			select {
			case s := <-r.ch:
				keyboard := s == syscall.SIGINT || s == syscall.SIGQUIT
				if forwardToChild(runtime.GOOS, keyboard, keyboard && inForeground()) {
					_ = p.Signal(s)
				}
			case <-r.done:
				return
			}
		}
	}()
	return r
}

func (r *signalRelay) attach(p *os.Process) { r.proc <- p }

func (r *signalRelay) stop() {
	signal.Stop(r.ch)
	close(r.done)
}

// inForeground reports whether this program's process group is the
// foreground group of its controlling terminal.
func inForeground() bool {
	fd, err := unix.Open("/dev/tty", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false // no controlling terminal
	}
	defer unix.Close(fd)
	pgrp, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	return err == nil && pgrp == unix.Getpgrp()
}

// childExitCode is the command's exit code; a command ended by a signal
// gives 128 plus the signal number, as a shell reports it.
func childExitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
