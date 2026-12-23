package secretbundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func seal(t *testing.T, plain []byte, to ...age.Recipient) string {
	t.Helper()
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, to...)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(plain)
	_ = w.Close()
	_ = aw.Close()
	return buf.String()
}

const fp = "SHA256:this-devices-fingerprint"

func fixture(t *testing.T, values map[string]any) (*Outer, *age.X25519Identity, Want) {
	t.Helper()
	id, _ := age.GenerateX25519Identity()
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	inner := map[string]any{"v": 1, "type": innerType, "bundle_id": "lsb_1", "environment": "customer:15:staging",
		"service": "shop-api", "issued_at": "2026-12-22T10:00:00Z", "not_after": "2026-12-22T18:00:00Z",
		"device_id": 7, "names": []string{"B", "A"}, "values": values}
	plain, _ := json.Marshal(inner)
	o := &Outer{BundleID: "lsb_1", Format: Format, Bundle: seal(t, plain, id.Recipient()),
		Environment: "customer:15:staging", Service: "shop-api", NotAfter: "2026-12-22T18:00:00Z",
		DeviceID: 7, RecipientFingerprint: fp}
	return o, id, Want{Environment: "customer:15:staging", Service: "shop-api", DeviceID: 7, Fingerprint: fp, Now: now}
}

func reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func TestOpen(t *testing.T) {
	o, id, w := fixture(t, map[string]any{"A": "alpha", "B": "line\nbreak \"q\" \\ é 😀", "C": ""})
	v, err := o.Open(id, w)
	if err != nil {
		t.Fatal(err)
	}
	// The document's order first, then the rest sorted.
	if strings.Join(v.Names, ",") != "B,A,C" {
		t.Fatalf("names %v", v.Names)
	}
	for name, want := range map[string]string{"A": "alpha", "B": "line\nbreak \"q\" \\ é 😀", "C": ""} {
		if got, ok := v.Get(name); !ok || string(got) != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	// Wipe overwrites the bytes a caller still holds.
	held, _ := v.Get("A")
	v.Wipe()
	if !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the value was not overwritten")
	}
	if _, ok := v.Get("A"); ok {
		t.Fatal("the value is still there")
	}
}

func TestCheckRefuses(t *testing.T) {
	other, _ := age.GenerateX25519Identity()
	for name, tc := range map[string]struct {
		change func(o *Outer, w *Want)
		want   string
	}{
		"format":             {func(o *Outer, _ *Want) { o.Format = "age-armor/v1" }, ReasonFormat},
		"fingerprint":        {func(o *Outer, _ *Want) { o.RecipientFingerprint = "SHA256:other" }, ReasonFingerprint},
		"own key unknown":    {func(_ *Outer, w *Want) { w.Fingerprint = "" }, ReasonFingerprint},
		"environment":        {func(_ *Outer, w *Want) { w.Environment = "customer:15:other" }, ReasonMismatch + "environment"},
		"service":            {func(_ *Outer, w *Want) { w.Service = "worker" }, ReasonMismatch + "service"},
		"device":             {func(_ *Outer, w *Want) { w.DeviceID = 8 }, ReasonMismatch + "device_id"},
		"no device":          {func(o *Outer, w *Want) { o.DeviceID, w.DeviceID = 0, 0 }, ReasonMismatch + "device_id"},
		"expired":            {func(_ *Outer, w *Want) { w.Now = w.Now.Add(8 * time.Hour) }, ReasonExpired},
		"expiry unreadable":  {func(o *Outer, _ *Want) { o.NotAfter = "" }, ReasonNotAfter},
		"not armoured":       {func(o *Outer, _ *Want) { o.Bundle = "age-encryption.org/v1\n-> X25519 abc\n" }, ReasonNotArmoured},
		"armour of nothing":  {func(o *Outer, _ *Want) { o.Bundle = armor.Header + "\n" + armor.Footer + "\n" }, ReasonNotArmoured},
		"two recipients":     {func(o *Outer, _ *Want) { o.Bundle = sealTo(other.Recipient(), other.Recipient()) }, ReasonRecipients},
		"a passphrase file":  {func(o *Outer, _ *Want) { o.Bundle = sealScrypt() }, ReasonRecipients},
		"too large a bundle": {func(o *Outer, _ *Want) { o.Bundle += strings.Repeat("A", maxBundle) }, ReasonNotArmoured},
	} {
		o, id, w := fixture(t, map[string]any{"A": "alpha"})
		tc.change(o, &w)
		if err := o.Check(w); reason(err) != tc.want {
			t.Errorf("%s: Check: %v", name, err)
		}
		if _, err := o.Open(id, w); reason(err) != tc.want {
			t.Errorf("%s: Open: %v", name, err)
		}
	}
	// The right shape, another key: only decryption can tell.
	o, _, w := fixture(t, map[string]any{"A": "alpha"})
	if _, err := o.Open(other, w); reason(err) != ReasonDecrypt {
		t.Errorf("another identity: %v", err)
	}
	// An environment that is not known before the call is not compared.
	w.Environment = ""
	if err := o.Check(w); err != nil {
		t.Errorf("no environment asked: %v", err)
	}
}

func sealTo(to ...age.Recipient) string {
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, _ := age.Encrypt(aw, to...)
	_, _ = w.Write([]byte("{}"))
	_ = w.Close()
	_ = aw.Close()
	return buf.String()
}

func sealScrypt() string {
	r, _ := age.NewScryptRecipient("a test passphrase only")
	r.SetWorkFactor(10)
	return sealTo(r)
}

func TestOpenRefusesADocumentThatDisagrees(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	base := func() map[string]any {
		return map[string]any{"v": 1, "type": innerType, "bundle_id": "lsb_1", "environment": "e", "service": "s",
			"not_after": "2026-12-22T18:00:00Z", "device_id": 7, "values": map[string]any{"A": "alpha"}}
	}
	w := Want{Environment: "e", Service: "s", DeviceID: 7, Fingerprint: fp, Now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct {
		change func(m map[string]any)
		want   string
	}{
		"v":                {func(m map[string]any) { m["v"] = 2 }, ReasonInner},
		"type":             {func(m map[string]any) { m["type"] = "x" }, ReasonInner},
		"no values":        {func(m map[string]any) { delete(m, "values") }, ReasonInner},
		"a number value":   {func(m map[string]any) { m["values"] = map[string]any{"A": 1} }, ReasonInner},
		"a null value":     {func(m map[string]any) { m["values"] = map[string]any{"A": nil} }, ReasonInner},
		"an object value":  {func(m map[string]any) { m["values"] = map[string]any{"A": map[string]any{}} }, ReasonInner},
		"bundle_id":        {func(m map[string]any) { m["bundle_id"] = "lsb_2" }, ReasonMismatch + "bundle_id"},
		"environment":      {func(m map[string]any) { m["environment"] = "f" }, ReasonMismatch + "environment"},
		"service":          {func(m map[string]any) { m["service"] = "t" }, ReasonMismatch + "service"},
		"device_id":        {func(m map[string]any) { m["device_id"] = 8 }, ReasonMismatch + "device_id"},
		"not_after":        {func(m map[string]any) { m["not_after"] = "2026-12-23T18:00:00Z" }, ReasonMismatch + "not_after"},
		"not_after absent": {func(m map[string]any) { delete(m, "not_after") }, ReasonMismatch + "not_after"},
	} {
		m := base()
		tc.change(m)
		plain, _ := json.Marshal(m)
		o := &Outer{BundleID: "lsb_1", Format: Format, Bundle: seal(t, plain, id.Recipient()), Environment: "e",
			Service: "s", NotAfter: "2026-12-22T18:00:00Z", DeviceID: 7, RecipientFingerprint: fp}
		if _, err := o.Open(id, w); reason(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, plain := range []string{"", "not json", "[]", `{"v":1`} {
		o := &Outer{BundleID: "lsb_1", Format: Format, Bundle: seal(t, []byte(plain), id.Recipient()), Environment: "e",
			Service: "s", NotAfter: "2026-12-22T18:00:00Z", DeviceID: 7, RecipientFingerprint: fp}
		if _, err := o.Open(id, w); reason(err) != ReasonInner {
			t.Errorf("%q: %v", plain, err)
		}
	}
}

// An error never carries content of the bundle.
func TestErrorsHoldNoContent(t *testing.T) {
	o, id, w := fixture(t, map[string]any{"A": "s3ntinel-value", "B": 5})
	_, err := o.Open(id, w)
	if err == nil || strings.Contains(err.Error(), "s3ntinel") {
		t.Fatalf("error %v", err)
	}
}

// unquote agrees with encoding/json on every string it can produce.
func TestUnquoteAgreesWithEncodingJSON(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []rune("ab\"\\/\b\f\n\r\t\x00\x01\x1f é ü  😀𝄞<>& �")
	for i := 0; i < 5000; i++ {
		var b strings.Builder
		for n := rng.Intn(12); n > 0; n-- {
			b.WriteRune(alphabet[rng.Intn(len(alphabet))])
		}
		want := b.String()
		for _, escape := range []bool{true, false} {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(escape)
			_ = enc.Encode(want)
			got, ok := unquote(bytes.TrimSpace(buf.Bytes()))
			if !ok || string(got) != want {
				t.Fatalf("%q: got %q %v", want, got, ok)
			}
		}
	}
	for raw, want := range map[string]string{
		`"é"`:       "é",
		`"😀"`:       "😀",
		`"😀x"`:      "😀x",
		`"\ud83d"`:  string(utf8.RuneError),
		`"\ud83dx"`: string(utf8.RuneError) + "x",
		`"\ude00"`:  string(utf8.RuneError),
		`"\ud83dA"`: string(utf8.RuneError) + "A",
		`"a\/b"`:    "a/b",
		`""`:        "",
		`"\u0000"`:  "\x00",
		`"\ud83d😀"`: string(utf8.RuneError) + "😀",
	} {
		got, ok := unquote([]byte(raw))
		var std string
		if err := json.Unmarshal([]byte(raw), &std); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if !ok || string(got) != want || std != want {
			t.Errorf("%s: got %q %v, encoding/json %q, want %q", raw, got, ok, std, want)
		}
	}
	for _, raw := range []string{``, `"`, `abc`, `5`, `null`, `"\x"`, `"\u12"`, `"\u12g4"`, `"a\"`, `{"a":1}`} {
		if got, ok := unquote([]byte(raw)); ok {
			t.Errorf("%s was accepted as %q", raw, got)
		}
	}
}

func TestParseOuter(t *testing.T) {
	if _, err := ParseOuter([]byte(`{"bundle_id":"lsb_1","bundle":"x","an_unknown_field":1}`)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{``, `null`, `{}`, `{"bundle":"x"}`, `{"bundle_id":"x"}`, `[]`} {
		if _, err := ParseOuter([]byte(raw)); reason(err) != ReasonAnswer {
			t.Errorf("%q: %v", raw, err)
		}
	}
}
