// Package fsutil has small file helpers: atomic writes with fixed
// permissions, and a cross-process lock file.
package fsutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// WriteFileAtomic writes data to path through a temporary file in the same
// directory and a rename, with the given permissions. On Windows the mode
// bits are advisory; the file lives in the user's profile directory.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(perm); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// Lock is a held lock file.
type Lock struct{ path string }

// staleAfter is how old a lock file may be before it is treated as left over
// by a crashed process.
const staleAfter = 2 * time.Minute

// AcquireLock creates path exclusively, retrying until ctx ends. It
// serialises refresh-credential rotation between concurrent denvstack runs:
// presenting the same single-use refresh credential twice suspends the device.
func AcquireLock(ctx context.Context, path string) (*Lock, error) {
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return &Lock{path: path}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if st, serr := os.Stat(path); serr == nil && time.Since(st.ModTime()) > staleAfter {
			_ = os.Remove(path)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("another denvstack command is using the session; try again")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Release removes the lock file.
func (l *Lock) Release() {
	if l != nil {
		_ = os.Remove(l.path)
	}
}
