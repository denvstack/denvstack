package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"golang.org/x/term"
)

// passphrase asks for a passphrase on the terminal without echo (or reads a
// line from standard input when it is not a terminal). With confirm it asks
// twice. The passphrase is never printed.
func (a *app) passphrase(prompt string, confirm bool) (string, error) {
	if a.env.Passphrase != nil {
		return a.env.Passphrase(prompt, confirm)
	}
	p, err := a.readSecret(prompt + ": ")
	if err != nil {
		return "", err
	}
	if confirm {
		p2, err := a.readSecret("Repeat the passphrase: ")
		if err != nil {
			return "", err
		}
		if p != p2 {
			return "", fail(ExitUsage, "the two passphrases differ")
		}
	}
	return p, nil
}

// openTTY opens the terminal this program was started from, whatever its
// standard input is.
func (a *app) openTTY() (*os.File, error) {
	if a.env.TTY != nil {
		return a.env.TTY()
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	return os.OpenFile(name, os.O_RDWR, 0)
}

func (a *app) readSecret(prompt string) (string, error) {
	if a.stdinIsTheCommands {
		// `secrets run`: standard input belongs to the command, so the
		// passphrase is asked on the terminal itself, or not at all.
		if f, ok := a.env.Stdin.(*os.File); !ok || !term.IsTerminal(int(f.Fd())) {
			tty, err := a.openTTY()
			if err != nil {
				return "", fail(ExitKey, "The device key is kept in a passphrase file and there is no terminal to ask for the passphrase on (standard input belongs to the command); run this from a terminal.")
			}
			defer tty.Close()
			fmt.Fprint(a.env.Stderr, prompt)
			b, err := term.ReadPassword(int(tty.Fd()))
			fmt.Fprintln(a.env.Stderr)
			if err != nil {
				return "", errors.New("could not read the passphrase")
			}
			return string(b), nil
		}
	}
	if f, ok := a.env.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(a.env.Stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.env.Stderr)
		if err != nil {
			return "", errors.New("could not read the passphrase")
		}
		return string(b), nil
	}
	if a.env.Stdin == nil {
		return "", errors.New("no terminal to ask for the passphrase")
	}
	if a.in == nil {
		a.in = bufio.NewReader(a.env.Stdin)
	}
	fmt.Fprint(a.env.Stderr, prompt)
	line, err := a.in.ReadString('\n')
	fmt.Fprintln(a.env.Stderr)
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", errors.New("could not read the passphrase from standard input")
	}
	return strings.TrimRight(line, "\r\n"), nil
}
