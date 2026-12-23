// Package sshconfig keeps one managed block in the person's OpenSSH client
// configuration (~/.ssh/config): the host entry of the face's Git service
// (docs/DEVELOPER_DEVICE.md).
//
// The block sits between two marker lines that name the face. Only those
// lines are ever written, replaced or removed; every other byte of the file
// is kept as it is.
package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/denvstack/denvstack/internal/fsutil"
)

// Entry is the content of the managed block.
type Entry struct {
	Face         string // the face's host name, for the markers: dev.example.com
	Host         string // the Git service's host name
	Port         int
	User         string
	IdentityFile string // as written: ~/.ssh/denvstack_<face>_ed25519
	// KnownHostsFile is the managed known-hosts file with the Git service's
	// pinned host keys, as written (~/.ssh/denvstack_<face>_known_hosts);
	// empty when the face named no host key.
	KnownHostsFile string
}

// ErrDamaged means a BEGIN marker has no END marker (or the reverse); the
// file is left alone.
var ErrDamaged = errors.New("the denvstack block in the SSH configuration has a BEGIN line without its END line (or the reverse); repair or delete those lines by hand and run this again")

func beginPrefix(face string) string { return "# BEGIN denvstack " + face + " (" }
func beginLine(face string) string {
	return "# BEGIN denvstack " + face + " (managed by denvstack; do not edit)"
}
func endLine(face string) string { return "# END denvstack " + face }

func safe(s, extra string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(extra, c)) {
			return false
		}
	}
	return true
}

func (e Entry) check() error {
	switch {
	case !safe(e.Face, ".-:[]"):
		return errors.New("the face name cannot be written to the SSH configuration")
	case !safe(e.Host, ".-") || strings.HasPrefix(e.Host, "-") || strings.HasPrefix(e.Host, "."):
		return errors.New("the Git host name in the answer is not a host name")
	case e.Port < 1 || e.Port > 65535:
		return errors.New("the Git port in the answer is out of range")
	case !safe(e.User, "._-") || strings.HasPrefix(e.User, "-"):
		return errors.New("the Git user name in the answer is not a user name")
	case !safe(e.IdentityFile, "._-/~") || strings.HasPrefix(e.IdentityFile, "-"):
		return errors.New("the SSH key path cannot be written to the SSH configuration")
	case e.KnownHostsFile != "" && (!safe(e.KnownHostsFile, "._-/~") || strings.HasPrefix(e.KnownHostsFile, "-")):
		return errors.New("the known-hosts path cannot be written to the SSH configuration")
	}
	return nil
}

// Lines returns the block, one element per line, exactly as
// docs/DEVELOPER_DEVICE.md shows it.
func (e Entry) Lines() ([]string, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	lines := []string{
		beginLine(e.Face),
		"Host " + e.Host,
		"  HostName " + e.Host,
		"  Port " + strconv.Itoa(e.Port),
		"  User " + e.User,
		"  IdentityFile " + e.IdentityFile,
		"  IdentitiesOnly yes",
	}
	if e.KnownHostsFile != "" {
		// The person's own files stay first (OpenSSH's defaults), the
		// managed file with the pinned keys is read as well; with the keys
		// pinned, an unknown host key is refused and never asked about.
		lines = append(lines,
			"  UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2 "+e.KnownHostsFile,
			"  StrictHostKeyChecking yes")
	}
	return append(lines,
		"  IgnoreUnknown UseKeychain",
		"  UseKeychain yes",
		"  AddKeysToAgent yes",
		endLine(e.Face)), nil
}

// split cuts content into lines, each keeping its own line ending.
func split(content []byte) [][]byte {
	var out [][]byte
	for len(content) > 0 {
		i := bytes.IndexByte(content, '\n')
		if i < 0 {
			out = append(out, content)
			break
		}
		out = append(out, content[:i+1])
		content = content[i+1:]
	}
	return out
}

func bare(line []byte) string { return strings.TrimRight(string(line), "\r\n") }

// find returns the first and last line index of the face's block, or -1, -1.
func find(lines [][]byte, face string) (int, int, error) {
	begin, end := -1, -1
	for i, l := range lines {
		s := bare(l)
		switch {
		case strings.HasPrefix(s, beginPrefix(face)):
			if begin >= 0 && end < 0 {
				return 0, 0, ErrDamaged
			}
			if begin < 0 {
				begin = i
			}
		case s == endLine(face):
			if begin < 0 {
				return 0, 0, ErrDamaged
			}
			if end < 0 {
				end = i
			}
		}
	}
	if begin >= 0 && end < 0 {
		return 0, 0, ErrDamaged
	}
	return begin, end, nil
}

func eol(content []byte) string {
	if bytes.Contains(content, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

// Upsert returns content with the face's block written: replaced where it
// stands, or added at the end (after one empty line) when the file has none.
// The second result is false when nothing had to change.
func Upsert(content []byte, e Entry) ([]byte, bool, error) {
	want, err := e.Lines()
	if err != nil {
		return nil, false, err
	}
	nl := eol(content)
	var block []byte
	for _, l := range want {
		block = append(block, l+nl...)
	}
	lines := split(content)
	begin, end, err := find(lines, e.Face)
	if err != nil {
		return nil, false, err
	}
	var out []byte
	if begin < 0 {
		out = append(out, content...)
		if len(out) > 0 && !bytes.HasSuffix(out, []byte("\n")) {
			out = append(out, nl...)
		}
		if len(out) > 0 {
			out = append(out, nl...)
		}
		out = append(out, block...)
		return out, true, nil
	}
	for _, l := range lines[:begin] {
		out = append(out, l...)
	}
	out = append(out, block...)
	for _, l := range lines[end+1:] {
		out = append(out, l...)
	}
	return out, !bytes.Equal(out, content), nil
}

// Remove returns content without the face's block (every copy of it), and
// whether anything was removed. The empty line Upsert put before a block at
// the end of the file goes with it.
func Remove(content []byte, face string) ([]byte, bool, error) {
	removed := false
	for {
		lines := split(content)
		begin, end, err := find(lines, face)
		if err != nil {
			return nil, false, err
		}
		if begin < 0 {
			return content, removed, nil
		}
		if end == len(lines)-1 && begin > 0 && bare(lines[begin-1]) == "" {
			begin--
		}
		var out []byte
		for _, l := range lines[:begin] {
			out = append(out, l...)
		}
		for _, l := range lines[end+1:] {
			out = append(out, l...)
		}
		content, removed = out, true
	}
}

// Read returns what the face's block in content says, or nil when there is
// no block.
func Read(content []byte, face string) (*Entry, error) {
	lines := split(content)
	begin, end, err := find(lines, face)
	if err != nil || begin < 0 {
		return nil, err
	}
	e := &Entry{Face: face}
	for _, l := range lines[begin+1 : end] {
		f := strings.Fields(bare(l))
		if len(f) > 2 && f[0] == "UserKnownHostsFile" {
			e.KnownHostsFile = f[len(f)-1]
		}
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "Host":
			e.Host = f[1]
		case "Port":
			e.Port, _ = strconv.Atoi(f[1])
		case "User":
			e.User = f[1]
		case "IdentityFile":
			e.IdentityFile = f[1]
		}
	}
	return e, nil
}

// target resolves a symbolic link, so that a linked configuration file is
// written in place and the link is kept.
func target(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	return path
}

func load(path string) ([]byte, os.FileMode, error) {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0o600, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	return data, st.Mode().Perm(), err
}

// WriteFile writes the face's block into the configuration file at path,
// creating the file (mode 0600) and its directory (0700) when missing. It
// reports whether the file changed.
func WriteFile(path string, e Entry) (bool, error) {
	path = target(path)
	content, mode, err := load(path)
	if err != nil {
		return false, err
	}
	out, changed, err := Upsert(content, e)
	if err != nil || !changed {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	return true, fsutil.WriteFileAtomic(path, out, mode)
}

// RemoveFile takes the face's block out of the file at path. A missing file
// or a file without the block is not an error.
func RemoveFile(path, face string) (bool, error) {
	path = target(path)
	content, mode, err := load(path)
	if err != nil || content == nil {
		return false, err
	}
	out, changed, err := Remove(content, face)
	if err != nil || !changed {
		return false, err
	}
	return true, fsutil.WriteFileAtomic(path, out, mode)
}

// ReadFile returns the face's block in the file at path, or nil.
func ReadFile(path, face string) (*Entry, error) {
	content, _, err := load(target(path))
	if err != nil || content == nil {
		return nil, err
	}
	return Read(content, face)
}
