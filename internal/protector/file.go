package protector

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/denvstack/denvstack/internal/fsutil"
)

// MinPassphraseLen is the shortest passphrase FileProtector accepts.
const MinPassphraseLen = 10

// FileProtector keeps the identity in an age scrypt (passphrase) encrypted,
// ASCII-armoured file with mode 0600.
type FileProtector struct {
	Path       string
	Passphrase PassphraseFunc
	// WorkFactor is the scrypt log2(N); 0 means age's default (18). Tests
	// lower it.
	WorkFactor int
}

func (p *FileProtector) Kind() string     { return KindFile }
func (p *FileProtector) Declared() string { return DeclaredPassphraseFile }
func (p *FileProtector) Describe() string {
	return "passphrase-protected file " + p.Path
}

func (p *FileProtector) Store(identity string) error {
	if p.Passphrase == nil {
		return errors.New("no way to ask for a passphrase")
	}
	pass, err := p.Passphrase("Choose a passphrase for this device's key", true)
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(pass) < MinPassphraseLen {
		return fmt.Errorf("the passphrase must have at least %d characters", MinPassphraseLen)
	}
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return err
	}
	if p.WorkFactor > 0 {
		r.SetWorkFactor(p.WorkFactor)
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, identity+"\n"); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := aw.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.Path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p.Path, buf.Bytes(), 0o600)
}

func (p *FileProtector) Load() (string, error) {
	data, err := os.ReadFile(p.Path)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if p.Passphrase == nil {
		return "", errors.New("no way to ask for a passphrase")
	}
	pass, err := p.Passphrase("Passphrase for this device's key", false)
	if err != nil {
		return "", err
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return "", err
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), id)
	if err != nil {
		return "", ErrUnlock
	}
	out, err := io.ReadAll(io.LimitReader(r, 4096))
	if err != nil {
		return "", ErrUnlock
	}
	return string(bytes.TrimSpace(out)), nil
}

func (p *FileProtector) Exists() (bool, error) {
	_, err := os.Stat(p.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (p *FileProtector) Delete() error {
	err := os.Remove(p.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
