// Package secretbundle checks and opens a local secrets bundle
// (docs/PROTOCOL.md, "Local secrets", "The bundle answer"): an ASCII-armoured
// age file sealed to this device's key and to nothing else, whose plaintext
// is a small JSON document that must agree with the answer around it.
//
// Nothing here prints, logs or formats a value. Values are held as byte
// slices so that Wipe can overwrite them; an error names a field or a reason
// and never content.
package secretbundle

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Format is the only bundle format this client opens.
const Format = "age-armor/v1+json"

// innerType is the `type` of the plaintext document.
const innerType = "denvstack-local-secrets-bundle"

// maxBundle bounds the armoured bundle (the whole answer is limited to
// 1 MiB by the HTTP client).
const maxBundle = 1 << 20

// Outer is the bundle answer: the sealed bundle and the fields around it.
type Outer struct {
	BundleID             string   `json:"bundle_id"`
	Format               string   `json:"format"`
	Bundle               string   `json:"bundle"`
	Environment          string   `json:"environment"`
	Service              string   `json:"service"`
	Names                []string `json:"names"`
	Count                int      `json:"count"`
	IssuedAt             string   `json:"issued_at"`
	NotAfter             string   `json:"not_after"`
	DeviceID             int64    `json:"device_id"`
	RecipientFingerprint string   `json:"recipient_fingerprint"`
	OneUse               bool     `json:"one_use"`
}

// Want is what the bundle must match: what was asked, and who asks.
type Want struct {
	// Environment may be empty when the id is not known before the call
	// (the caller then compares it itself).
	Environment string
	Service     string
	DeviceID    int64
	// Fingerprint of this device's own key (SHA256:…).
	Fingerprint string
	Now         time.Time
}

// Error is a failed check. Reason is a short fixed code; it never holds
// content of the bundle.
type Error struct{ Reason string }

func (e *Error) Error() string { return "the bundle failed a check: " + e.Reason }

func bad(reason string) error { return &Error{Reason: reason} }

// Reasons.
const (
	ReasonAnswer      = "the answer is not a bundle answer"
	ReasonFormat      = "unknown format"
	ReasonFingerprint = "it is sealed to another key than this device's"
	ReasonNotArmoured = "the bundle is not an armoured age file"
	ReasonRecipients  = "the bundle does not have exactly one X25519 recipient"
	ReasonDecrypt     = "this device's key does not open it"
	ReasonInner       = "its content is not a bundle document"
	ReasonExpired     = "it has expired"
	ReasonNotAfter    = "it has no usable expiry time"
	// A field of the answer or of the content differs from what was asked
	// or from the other; the field name follows.
	ReasonMismatch = "mismatch: "
)

// ParseOuter reads the `data` object of the bundle answer.
func ParseOuter(raw []byte) (*Outer, error) {
	var o Outer
	if err := json.Unmarshal(raw, &o); err != nil || o.Bundle == "" || o.BundleID == "" {
		return nil, bad(ReasonAnswer)
	}
	return &o, nil
}

// Expiry returns not_after.
func (o *Outer) Expiry() (time.Time, error) {
	t, err := time.Parse(time.RFC3339, o.NotAfter)
	if err != nil {
		return time.Time{}, bad(ReasonNotAfter)
	}
	return t, nil
}

// Check runs every check that needs no key: the format, the fingerprint,
// what was asked, the expiry, and that the age file has exactly one
// recipient stanza, of type X25519.
func (o *Outer) Check(w Want) error {
	if o.Format != Format {
		return bad(ReasonFormat)
	}
	if w.Fingerprint == "" || o.RecipientFingerprint != w.Fingerprint {
		return bad(ReasonFingerprint)
	}
	if w.Environment != "" && o.Environment != w.Environment {
		return bad(ReasonMismatch + "environment")
	}
	if o.Service != w.Service {
		return bad(ReasonMismatch + "service")
	}
	if o.DeviceID == 0 || o.DeviceID != w.DeviceID {
		return bad(ReasonMismatch + "device_id")
	}
	exp, err := o.Expiry()
	if err != nil {
		return err
	}
	if !w.Now.Before(exp) {
		return bad(ReasonExpired)
	}
	return o.checkRecipients()
}

// checkRecipients reads the age header: "age-encryption.org/v1", then one
// "-> type args" line per recipient stanza (each followed by its body
// lines), then the "---" line of the header MAC.
func (o *Outer) checkRecipients() error {
	if len(o.Bundle) > maxBundle || !strings.HasPrefix(strings.TrimSpace(o.Bundle), armor.Header) {
		return bad(ReasonNotArmoured)
	}
	br := bufio.NewReaderSize(armor.NewReader(strings.NewReader(o.Bundle)), 4096)
	line, err := br.ReadString('\n')
	if err != nil || line != "age-encryption.org/v1\n" {
		return bad(ReasonNotArmoured)
	}
	stanzas, x25519 := 0, 0
	for i := 0; i < 4096; i++ {
		line, err = br.ReadString('\n')
		if err != nil {
			return bad(ReasonNotArmoured)
		}
		switch {
		case strings.HasPrefix(line, "---"):
			if stanzas != 1 || x25519 != 1 {
				return bad(ReasonRecipients)
			}
			return nil
		case strings.HasPrefix(line, "-> "):
			stanzas++
			if strings.HasPrefix(line, "-> X25519 ") {
				x25519++
			}
		}
	}
	return bad(ReasonNotArmoured)
}

// Values are the opened values of one bundle, in memory only.
type Values struct {
	// Names are the key names, in the order of the document's `names` when
	// it lists them, else sorted by the caller.
	Names []string
	vals  map[string][]byte
}

// Get returns the value bytes of a key. The slice is overwritten by Wipe.
func (v *Values) Get(name string) ([]byte, bool) {
	b, ok := v.vals[name]
	return b, ok
}

// Wipe overwrites every value.
func (v *Values) Wipe() {
	if v == nil {
		return
	}
	for k, b := range v.vals {
		wipe(b)
		delete(v.vals, k)
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// inner is the plaintext document. Values are kept as raw JSON so that no
// Go string of a value is ever made by the decoder.
type inner struct {
	V           int                        `json:"v"`
	Type        string                     `json:"type"`
	BundleID    string                     `json:"bundle_id"`
	Environment string                     `json:"environment"`
	Service     string                     `json:"service"`
	NotAfter    string                     `json:"not_after"`
	DeviceID    int64                      `json:"device_id"`
	Names       []string                   `json:"names"`
	Values      map[string]json.RawMessage `json:"values"`
}

// Open checks the bundle (Check), decrypts it in memory with the device
// identity, and checks that the document inside agrees with the answer
// around it. The caller must Wipe the result.
func (o *Outer) Open(id age.Identity, w Want) (*Values, error) {
	if err := o.Check(w); err != nil {
		return nil, err
	}
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(o.Bundle)), id)
	if err != nil {
		return nil, bad(ReasonDecrypt)
	}
	// One buffer, never grown: the plaintext is shorter than the armoured
	// file, so no partial copy is left behind by a reallocation.
	plain := make([]byte, 0, len(o.Bundle)+1)
	defer func() { wipe(plain[:cap(plain)]) }()
	for {
		if len(plain) == cap(plain) {
			return nil, bad(ReasonDecrypt)
		}
		n, rerr := r.Read(plain[len(plain):cap(plain)])
		plain = plain[:len(plain)+n]
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, bad(ReasonDecrypt)
		}
	}
	var in inner
	wipeRaw := func() {
		for _, raw := range in.Values {
			wipe(raw)
		}
	}
	defer wipeRaw()
	if err := json.Unmarshal(plain, &in); err != nil {
		return nil, bad(ReasonInner)
	}
	switch {
	case in.V != 1 || in.Type != innerType || in.Values == nil:
		return nil, bad(ReasonInner)
	case in.BundleID != o.BundleID:
		return nil, bad(ReasonMismatch + "bundle_id")
	case in.Environment != o.Environment:
		return nil, bad(ReasonMismatch + "environment")
	case in.Service != o.Service:
		return nil, bad(ReasonMismatch + "service")
	case in.DeviceID != o.DeviceID:
		return nil, bad(ReasonMismatch + "device_id")
	case in.NotAfter != o.NotAfter:
		return nil, bad(ReasonMismatch + "not_after")
	}
	out := &Values{vals: make(map[string][]byte, len(in.Values))}
	for name, raw := range in.Values {
		val, ok := unquote(raw)
		if !ok {
			out.Wipe()
			return nil, bad(ReasonInner) // every value is a string
		}
		out.vals[name] = val
	}
	seen := map[string]bool{}
	for _, n := range in.Names {
		if _, ok := out.vals[n]; ok && !seen[n] {
			seen[n] = true
			out.Names = append(out.Names, n)
		}
	}
	var rest []string
	for n := range out.vals {
		if !seen[n] {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	out.Names = append(out.Names, rest...)
	return out, nil
}

// unquote decodes one JSON string into a new byte slice, without making a
// Go string of it.
func unquote(raw []byte) ([]byte, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, false
	}
	s := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(s))
	fail := func() ([]byte, bool) { wipe(out[:cap(out)]); return nil, false }
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(s) {
			return fail()
		}
		switch s[i] {
		case '"', '\\', '/':
			out = append(out, s[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(s, i+1)
			if !ok {
				return fail()
			}
			i += 4
			if utf16.IsSurrogate(r) {
				if i+6 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
					if r2, ok := hex4(s, i+3); ok {
						if dec := utf16.DecodeRune(r, r2); dec != utf8.RuneError {
							r = dec
							i += 6
						}
					}
				}
				if utf16.IsSurrogate(r) {
					r = utf8.RuneError
				}
			}
			// The escape is at least six bytes and the rune at most four,
			// so this never grows the slice.
			out = utf8.AppendRune(out, r)
		default:
			return fail()
		}
	}
	return out, true
}

func hex4(s []byte, at int) (rune, bool) {
	if at+4 > len(s) {
		return 0, false
	}
	var r rune
	for _, c := range s[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}
