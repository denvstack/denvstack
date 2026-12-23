// Package sshkey makes the device's Git SSH key (docs/PROTOCOL.md, "Unified
// device"; ed25519) and reads OpenSSH public key lines.
//
// The private key is written in OpenSSH's own format, encrypted with a
// passphrase the client makes up. Nothing here prints or logs key material.
package sshkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key types the face accepts.
const (
	TypeEd25519   = "ssh-ed25519"
	TypeEd25519SK = "sk-ssh-ed25519@openssh.com"
)

// Generated is a new key pair. PrivatePEM is the passphrase-encrypted
// OpenSSH private key file; PublicLine is "ssh-ed25519 <base64>".
type Generated struct {
	PrivatePEM []byte
	PublicLine string
	Passphrase string
}

// Generate makes an ed25519 key pair and a random passphrase, and returns the
// private key encrypted with it. The passphrase is 32 random bytes in
// base64url: letters, digits, "-" and "_" only.
func Generate(comment string) (*Generated, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pass, err := RandomPassphrase()
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(pass))
	if err != nil {
		return nil, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Generated{
		PrivatePEM: pem.EncodeToMemory(block),
		PublicLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))),
		Passphrase: pass,
	}, nil
}

// RandomPassphrase returns 32 random bytes in unpadded base64url.
func RandomPassphrase() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Public is one parsed public key line.
type Public struct {
	Type        string // TypeEd25519 or TypeEd25519SK
	Line        string // "<type> <base64>", without a comment
	Fingerprint string // what `ssh-keygen -lf` prints: "SHA256:<unpadded base64>"
}

// ErrUnsupportedType means a well-formed key of a type the face refuses.
var ErrUnsupportedType = errors.New("only ssh-ed25519 and sk-ssh-ed25519@openssh.com keys can be registered")

// ParsePublic reads one OpenSSH public key line ("<type> <base64> [comment]")
// and refuses options, several lines, private key material and other types.
func ParsePublic(line string) (*Public, error) {
	line = strings.TrimSpace(line)
	bad := errors.New("not one OpenSSH public key line")
	if line == "" || strings.ContainsAny(line, "\r\n") || strings.Contains(line, "PRIVATE KEY") {
		return nil, bad
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, bad
	}
	key, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(opts) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, bad
	}
	if key.Type() != fields[0] {
		return nil, bad
	}
	if key.Type() != TypeEd25519 && key.Type() != TypeEd25519SK {
		return nil, ErrUnsupportedType
	}
	return &Public{
		Type:        key.Type(),
		Line:        key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal()),
		Fingerprint: ssh.FingerprintSHA256(key),
	}, nil
}

// CheckPrivate reports whether pemBytes is an OpenSSH private key that the
// passphrase opens and whose public half is the given line. It is used to
// check a stored key before it is offered to the face again.
func CheckPrivate(pemBytes []byte, passphrase, publicLine string) error {
	k, err := ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	if err != nil {
		return errors.New("the stored SSH key could not be opened")
	}
	signer, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return errors.New("the stored SSH key could not be opened")
	}
	want, err := ParsePublic(publicLine)
	if err != nil {
		return err
	}
	if ssh.FingerprintSHA256(signer.PublicKey()) != want.Fingerprint {
		return errors.New("the stored SSH key is not the registered one")
	}
	return nil
}

// hostKeyTypes are the host key types that may be pinned: plain public
// keys only (no certificate authority line, no security-key type).
var hostKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ssh-rsa": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
}

// MaxHostKeys bounds how many host keys one Git service may name.
const MaxHostKeys = 8

// KnownHosts turns the host keys a face names for its Git service into the
// content of an OpenSSH known-hosts file for that host and port. Every line
// must be exactly "<type> <base64>", one public key of a plain host key
// type, as the contract gives it (docs/PROTOCOL.md, "Enrolment"); anything
// else (a comment, options, a marker such as @cert-authority, a host name
// in front, a second line, another type) is an error, so an answer cannot
// add a line of its own choosing. The key is written again from its parsed
// form.
func KnownHosts(host string, port int, lines []string) ([]byte, error) {
	bad := errors.New("the answer holds a host key that is not one OpenSSH public key line")
	if len(lines) == 0 || len(lines) > MaxHostKeys {
		return nil, errors.New("the answer holds no host key, or too many")
	}
	name := host
	if port != 22 {
		name = "[" + host + "]:" + strconv.Itoa(port)
	}
	var out bytes.Buffer
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || len(line) > 8192 || strings.ContainsAny(line, "\r\n") || strings.Contains(line, "PRIVATE KEY") {
			return nil, bad
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || !hostKeyTypes[fields[0]] {
			return nil, bad
		}
		key, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || comment != "" || len(opts) > 0 || len(bytes.TrimSpace(rest)) > 0 || key.Type() != fields[0] {
			return nil, bad
		}
		entry := name + " " + key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
		if !seen[entry] {
			seen[entry] = true
			out.WriteString(entry + "\n")
		}
	}
	return out.Bytes(), nil
}
