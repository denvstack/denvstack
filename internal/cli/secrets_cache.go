package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/denvstack/denvstack/internal/config"
	"github.com/denvstack/denvstack/internal/fsutil"
	"github.com/denvstack/denvstack/internal/secretbundle"
)

// The local cache of sealed bundles (docs/PROTOCOL.md, "Local secrets",
// "Cache rules" and "Wipe rules").
//
// One file per face + environment + app + key set, under
// <cache dir>/secrets/<face>/, directory mode 0700, file mode 0600. A file
// holds the bundle answer exactly as the face sent it (the sealed age file
// and the fields around it) and what was asked. It never holds a value, the
// opened document or the device key: opening it needs the device key from
// the key store.

// cacheEntry is one cached bundle answer.
type cacheEntry struct {
	V    int    `json:"v"`
	Face string `json:"face"`
	// AskedEnvironment is what the person typed for --env when it was a name
	// and not the id, so that the same command finds the bundle again
	// without a call.
	AskedEnvironment string `json:"asked_environment,omitempty"`
	// AskedKeys is ["*"] or the sorted key names that were asked for.
	AskedKeys []string `json:"asked_keys"`
	// Answer is the `data` object of the bundle answer, byte for byte.
	Answer json.RawMessage `json:"answer"`

	path  string
	outer *secretbundle.Outer
}

func (a *app) bundleRoot() (string, error) {
	d, err := config.CacheDir(a.env.Getenv)
	if err != nil {
		return "", err
	}
	return filepath.Join(d, config.DirSecretsCache), nil
}

func (a *app) bundleDir(face string) (string, error) {
	root, err := a.bundleRoot()
	if err != nil {
		return "", err
	}
	slug := faceSlug(face)
	if slug == "" {
		slug = "face"
	}
	return filepath.Join(root, slug), nil
}

func bundleFileName(environment, service string, keys []string) string {
	sum := sha256.Sum256([]byte(environment + "\x00" + service + "\x00" + strings.Join(keys, ",")))
	return hex.EncodeToString(sum[:16]) + ".json"
}

func readEntry(path string) *cacheEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var e cacheEntry
	if json.Unmarshal(data, &e) != nil || e.V != 1 {
		return nil
	}
	o, err := secretbundle.ParseOuter(e.Answer)
	if err != nil {
		return nil
	}
	e.path, e.outer = path, o
	return &e
}

func bundleFiles(dir string) []string {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

func faceDirs(root string) []string {
	es, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		if e.IsDir() {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out
}

// sweepBundles deletes every expired or unreadable cached bundle, of every
// face. It runs at the start of every `secrets` command.
func (a *app) sweepBundles() {
	root, err := a.bundleRoot()
	if err != nil {
		return
	}
	now := a.env.Now()
	for _, dir := range faceDirs(root) {
		for _, f := range bundleFiles(dir) {
			e := readEntry(f)
			var exp time.Time
			if e != nil {
				exp, err = e.outer.Expiry()
			}
			if e == nil || err != nil || !now.Before(exp) {
				_ = os.Remove(f)
			}
		}
		_ = os.Remove(dir) // only when it is empty
	}
}

// cachedBundle returns a cached bundle that may be used for what is asked:
// the same face, environment (by id or by the name typed before), app and
// key set (or a cached bundle of all keys when single keys are asked), not
// expired, and issued to the device session this computer still has.
func (a *app) cachedBundle(dir string, cfg *config.Config, environment, service string, keys []string) *cacheEntry {
	if !hasSession(dir) || cfg.DeviceID == 0 {
		return nil
	}
	bdir, err := a.bundleDir(cfg.Face)
	if err != nil {
		return nil
	}
	now := a.env.Now()
	if end, err := time.Parse(time.RFC3339, cfg.SessionExpiresAt); err == nil && !now.Before(end) {
		return nil // never later than the end of the device session
	}
	var all *cacheEntry
	for _, f := range bundleFiles(bdir) {
		e := readEntry(f)
		if e == nil || e.Face != cfg.Face || e.outer.Service != service ||
			(e.outer.Environment != environment && e.AskedEnvironment != environment) {
			continue
		}
		if e.outer.Check(secretbundle.Want{Service: service, DeviceID: cfg.DeviceID,
			Fingerprint: cfg.RecipientFingerprint, Now: now}) != nil {
			continue
		}
		switch {
		case strings.Join(e.AskedKeys, ",") == strings.Join(keys, ","):
			return e
		case len(e.AskedKeys) == 1 && e.AskedKeys[0] == "*":
			all = e
		}
	}
	if all != nil && !isAllKeys(keys) {
		for _, k := range keys {
			found := false
			for _, n := range all.outer.Names {
				found = found || n == k
			}
			if !found {
				return nil
			}
		}
		return all
	}
	return nil
}

func isAllKeys(keys []string) bool { return len(keys) == 1 && keys[0] == "*" }

// storeBundle writes the bundle answer, exactly as received, to the cache.
func (a *app) storeBundle(cfg *config.Config, asked string, keys []string, o *secretbundle.Outer, raw json.RawMessage) error {
	bdir, err := a.bundleDir(cfg.Face)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return err
	}
	// The directories may exist with wider modes from another program.
	_ = os.Chmod(filepath.Dir(bdir), 0o700)
	_ = os.Chmod(bdir, 0o700)
	e := cacheEntry{V: 1, Face: cfg.Face, AskedKeys: keys, Answer: raw}
	if asked != o.Environment {
		e.AskedEnvironment = asked
	}
	data, err := json.Marshal(&e)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(bdir, bundleFileName(o.Environment, o.Service, keys)), data, 0o600)
}

// wipeFaceBundles deletes every cached bundle of one face.
func (a *app) wipeFaceBundles(face string) int {
	if face == "" {
		return 0
	}
	bdir, err := a.bundleDir(face)
	if err != nil {
		return 0
	}
	n := len(bundleFiles(bdir))
	_ = os.RemoveAll(bdir)
	return n
}

// wipeAllBundles deletes every cached bundle of every face and returns how
// many there were.
func (a *app) wipeAllBundles() (int, error) {
	root, err := a.bundleRoot()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, dir := range faceDirs(root) {
		n += len(bundleFiles(dir))
	}
	return n, os.RemoveAll(root)
}
