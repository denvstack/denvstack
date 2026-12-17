package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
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

func (a *app) readSecret(prompt string) (string, error) {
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
