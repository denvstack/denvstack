// Package config reads and writes the per-user denvstack configuration file
// (config.toml) and names the other files in the configuration directory.
//
// The configuration file holds no secret: the face URL, the device's public
// recipient and fingerprint, ids and the session end time. It is written with
// mode 0600 anyway.
//
// Only a flat subset of TOML is read and written (key = "string" or
// key = integer, # comments), so no TOML library is needed.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/denvstack/denvstack/internal/fsutil"
)

// EnvConfigDir overrides the configuration directory (tests, portable use).
const EnvConfigDir = "DENVSTACK_CONFIG_DIR"

// File names inside the configuration directory.
const (
	FileConfig    = "config.toml"
	FileDeviceKey = "device-key.age" // FileProtector: scrypt-protected identity
	FileSession   = "session.age"    // refresh credential sealed to the device recipient
	FileLock      = "session.lock"
)

// Config is the content of config.toml.
type Config struct {
	Face                 string // https://dev.denvstack.com
	DeviceName           string
	Protector            string // "file" | "keychain"
	KeyProtector         string // declared to auth-api: passphrase_file | os_keystore
	Recipient            string // age1… (public)
	RecipientFingerprint string // SHA256:…
	KeyCreatedAt         string
	DeviceID             int64
	OrganizationID       int64
	SessionExpiresAt     string // RFC 3339, from the token response
}

// Dir returns the configuration directory: $DENVSTACK_CONFIG_DIR, else
// os.UserConfigDir()/denvstack.
func Dir(getenv func(string) string) (string, error) {
	if d := getenv(EnvConfigDir); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot find the user configuration directory: %w", err)
	}
	return filepath.Join(base, "denvstack"), nil
}

// HasDevice reports whether a device key has been created.
func (c *Config) HasDevice() bool { return c.Recipient != "" }

// ClearSession forgets the server-side session details (not the key).
func (c *Config) ClearSession() {
	c.DeviceID = 0
	c.OrganizationID = 0
	c.SessionExpiresAt = ""
}

// ClearDevice forgets the device key details and the session.
func (c *Config) ClearDevice() {
	c.ClearSession()
	c.Protector = ""
	c.KeyProtector = ""
	c.Recipient = ""
	c.RecipientFingerprint = ""
	c.KeyCreatedAt = ""
}

// Load reads dir/config.toml; a missing file gives an empty Config.
func Load(dir string) (*Config, error) {
	data, err := os.ReadFile(filepath.Join(dir, FileConfig))
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	kv, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, FileConfig), err)
	}
	c := &Config{
		Face:                 kv["face"],
		DeviceName:           kv["device_name"],
		Protector:            kv["protector"],
		KeyProtector:         kv["key_protector"],
		Recipient:            kv["recipient"],
		RecipientFingerprint: kv["recipient_fingerprint"],
		KeyCreatedAt:         kv["key_created_at"],
		SessionExpiresAt:     kv["session_expires_at"],
	}
	if v := kv["device_id"]; v != "" {
		c.DeviceID, _ = strconv.ParseInt(v, 10, 64)
	}
	if v := kv["organization_id"]; v != "" {
		c.OrganizationID, _ = strconv.ParseInt(v, 10, 64)
	}
	return c, nil
}

// Save writes dir/config.toml atomically with mode 0600.
func Save(dir string, c *Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	strs := map[string]string{
		"face":                  c.Face,
		"device_name":           c.DeviceName,
		"protector":             c.Protector,
		"key_protector":         c.KeyProtector,
		"recipient":             c.Recipient,
		"recipient_fingerprint": c.RecipientFingerprint,
		"key_created_at":        c.KeyCreatedAt,
		"session_expires_at":    c.SessionExpiresAt,
	}
	keys := make([]string, 0, len(strs))
	for k := range strs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteString("# denvstack configuration. No secret is kept in this file.\n")
	for _, k := range keys {
		if strs[k] != "" {
			fmt.Fprintf(&b, "%s = %s\n", k, strconv.Quote(strs[k]))
		}
	}
	if c.DeviceID != 0 {
		fmt.Fprintf(&b, "device_id = %d\n", c.DeviceID)
	}
	if c.OrganizationID != 0 {
		fmt.Fprintf(&b, "organization_id = %d\n", c.OrganizationID)
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, FileConfig), b.Bytes(), 0o600)
}

func parse(data []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.HasPrefix(v, `"`) {
			s, err := strconv.Unquote(v)
			if err != nil {
				return nil, fmt.Errorf("line %d: bad string", n)
			}
			v = s
		} else if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return nil, fmt.Errorf("line %d: only strings and integers are supported", n)
		}
		out[k] = v
	}
	return out, sc.Err()
}
