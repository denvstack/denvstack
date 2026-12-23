package fakeauth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/denvstack/denvstack/internal/devicekey"
)

// SecretEnv is one environment of the fake's local secrets list.
type SecretEnv struct {
	ID, Slug, Display string
	// Refusal, when set, makes the environment `allowed: false` with that
	// code; Message is the face's sentence.
	Refusal, Message string
	Services         []*SecretService
}

// SecretService is one app of an environment.
type SecretService struct {
	Name string
	// Refusal, when set, makes the app `available: false`.
	Refusal string
	Values  map[string]string
}

// localSecrets are the knobs of the three local secrets routes
// (docs/PROTOCOL.md, "Local secrets").
type localSecrets struct {
	// LocalSecrets is cluster-api's LOCAL_SECRETS_ENABLED; off (the default,
	// as on every face) the routes answer 503 local_secrets_disabled.
	LocalSecrets bool
	// NoLocalSecretsRoutes makes them answer 404 with no body, like a face
	// older than the routes.
	NoLocalSecretsRoutes bool
	// SecretsError, if set, is the refusal of every local secrets call, with
	// SecretsStatus, SecretsMessage, SecretsData (`data`) and
	// SecretsRetryAfter (the Retry-After header, seconds). SecretsErrorTimes,
	// when above zero, ends the refusal after that many answers.
	SecretsError      string
	SecretsStatus     int
	SecretsMessage    string
	SecretsData       map[string]any
	SecretsRetryAfter int
	SecretsErrorTimes int
	// SecretsNoTunnel answers 403 vpn_required, as for a call that did not
	// come through the VPN.
	SecretsNoTunnel bool
	// Envs is what the list holds.
	Envs []*SecretEnv
	// BundleTTL is the bundle lifetime (default 8 hours).
	BundleTTL time.Duration
	// BundleMutate may change the answer and the document inside before the
	// document is sealed (a face that does not keep the contract).
	BundleMutate func(outer, inner map[string]any)
	// BundleExtraRecipient seals the bundle to a second key as well.
	BundleExtraRecipient bool
	// BundleSealTo seals it to this recipient in place of the device's.
	BundleSealTo string
	// BundlePlaintext is sealed in place of the JSON document.
	BundlePlaintext string

	SecretsListCalls int
	SecretsKeysCalls int
	BundleCalls      int
	BundleBodies     []string
	bundleSeq        int
}

func (s *Server) secretsRefuse(w http.ResponseWriter, status int, code, message string, data any) {
	if message == "" {
		message = "refused"
	}
	writeJSON(w, status, map[string]any{"success": false, "error": code,
		"errors": []map[string]string{{"error_code": code}}, "message": message, "data": data})
}

// secretsStatus is the HTTP status the contract gives a refusal code.
func secretsStatus(code string) int {
	switch code {
	case "no_environment_grant", "passkey_approval_required", "vpn_required", "vpn_device_unknown",
		"vpn_identity_mismatch", "vpn_device_mismatch":
		return 403
	case "environment_not_found", "service_unknown", "service_has_no_secrets", "key_missing":
		return 404
	case "invalid_request", "device_mismatch":
		return 400
	}
	return 409
}

// secretsGate runs the checks every local secrets route makes first and
// returns the calling device, or nil after it has answered.
func (s *Server) secretsGate(w http.ResponseWriter, r *http.Request) *Device {
	if s.NoLocalSecretsRoutes {
		w.WriteHeader(404)
		return nil
	}
	if !s.LocalSecrets {
		s.secretsRefuse(w, 503, "local_secrets_disabled", "", nil)
		return nil
	}
	if s.SecretsError != "" {
		code, status := s.SecretsError, s.SecretsStatus
		if status == 0 {
			status = secretsStatus(code)
		}
		if s.SecretsRetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(s.SecretsRetryAfter))
		}
		var data any
		if s.SecretsData != nil {
			data = s.SecretsData
		}
		if s.SecretsErrorTimes > 0 {
			if s.SecretsErrorTimes--; s.SecretsErrorTimes == 0 {
				s.SecretsError = ""
			}
		}
		s.secretsRefuse(w, status, code, s.SecretsMessage, data)
		return nil
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	id, ok := s.access[tok]
	switch {
	case tok == "":
		s.secretsRefuse(w, 401, "device_session_required", "", nil)
		return nil
	case !ok:
		s.secretsRefuse(w, 401, "invalid_token", "", nil)
		return nil
	}
	dev := s.Devices[id]
	if code := stateCode(dev); code != "" {
		s.secretsRefuse(w, 401, code, "", nil)
		return nil
	}
	switch {
	case !dev.PasskeyApproved:
		s.secretsRefuse(w, 403, "passkey_approval_required", "", nil)
	case s.SecretsNoTunnel:
		s.secretsRefuse(w, 403, "vpn_required", "", nil)
	case dev.WG == "" || !s.enrolled[dev.ID]:
		s.secretsRefuse(w, 409, "device_not_enrolled", "", nil)
	default:
		return dev
	}
	return nil
}

func (s *Server) ttl() time.Duration {
	if s.BundleTTL > 0 {
		return s.BundleTTL
	}
	return 8 * time.Hour
}

func (s *Server) secretsList(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev := s.secretsGate(w, r)
	if dev == nil {
		return
	}
	s.SecretsListCalls++
	envs := []map[string]any{}
	for _, e := range s.Envs {
		m := map[string]any{"id": e.ID, "slug": e.Slug, "display": e.Display, "allowed": e.Refusal == "",
			"refusal": nil, "message": nil, "services": []any{}, "an_unknown_field": true}
		if e.Refusal != "" {
			m["refusal"], m["message"] = e.Refusal, e.Message
		} else {
			svcs := []map[string]any{}
			for _, sv := range e.Services {
				sm := map[string]any{"service": sv.Name, "available": sv.Refusal == "", "branch": "develop"}
				if sv.Refusal != "" {
					sm["refusal"] = sv.Refusal
				}
				svcs = append(svcs, sm)
			}
			m["services"] = svcs
		}
		envs = append(envs, m)
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "Local secrets environments", "data": map[string]any{
		"organization_id": 100, "device_id": dev.ID, "bundle_ttl_seconds": int(s.ttl().Seconds()), "environments": envs}})
}

// secretsFind returns the environment, or answers the refusal.
func (s *Server) secretsFind(w http.ResponseWriter, r *http.Request) *SecretEnv {
	var env *SecretEnv
	for _, e := range s.Envs {
		if e.ID == r.PathValue("env") {
			env = e
		}
	}
	if env == nil {
		s.secretsRefuse(w, 404, "environment_not_found", "", nil)
		return nil
	}
	if env.Refusal != "" {
		s.secretsRefuse(w, secretsStatus(env.Refusal), env.Refusal, env.Message, nil)
		return nil
	}
	return env
}

func (s *Server) secretsService(w http.ResponseWriter, env *SecretEnv, name string) *SecretService {
	for _, sv := range env.Services {
		if sv.Name == name {
			switch {
			case sv.Refusal != "":
				s.secretsRefuse(w, secretsStatus(sv.Refusal), sv.Refusal, "", nil)
				return nil
			case len(sv.Values) == 0:
				s.secretsRefuse(w, 404, "service_has_no_secrets", "", nil)
				return nil
			}
			return sv
		}
	}
	s.secretsRefuse(w, 404, "service_unknown", "", nil)
	return nil
}

func sortedNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) secretsKeys(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secretsGate(w, r) == nil {
		return
	}
	s.SecretsKeysCalls++
	env := s.secretsFind(w, r)
	if env == nil {
		return
	}
	sv := s.secretsService(w, env, r.PathValue("service"))
	if sv == nil {
		return
	}
	names := sortedNames(sv.Values)
	writeJSON(w, 200, map[string]any{"success": true, "message": "Key names", "data": map[string]any{
		"environment": env.ID, "service": sv.Name, "keys": names, "count": len(names)}})
}

func (s *Server) secretsBundle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	dev := s.secretsGate(w, r)
	if dev == nil {
		return
	}
	s.BundleCalls++
	s.BundleBodies = append(s.BundleBodies, string(raw))
	var body struct {
		Service  string   `json:"service"`
		Keys     []string `json:"keys"`
		DeviceID *int64   `json:"device_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a recipient in particular is refused
	if err := dec.Decode(&body); err != nil || body.Service == "" || len(body.Keys) > 500 {
		s.secretsRefuse(w, 400, "invalid_request", "", nil)
		return
	}
	if body.DeviceID != nil && *body.DeviceID != dev.ID {
		s.secretsRefuse(w, 400, "device_mismatch", "", nil)
		return
	}
	env := s.secretsFind(w, r)
	if env == nil {
		return
	}
	sv := s.secretsService(w, env, body.Service)
	if sv == nil {
		return
	}
	names := sortedNames(sv.Values)
	if len(body.Keys) > 0 && !(len(body.Keys) == 1 && body.Keys[0] == "*") {
		var missing []string
		for _, k := range body.Keys {
			if _, ok := sv.Values[k]; !ok {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			s.secretsRefuse(w, 404, "key_missing", "", map[string]any{"keys": missing})
			return
		}
		names = append([]string(nil), body.Keys...)
		sort.Strings(names)
	}
	values := map[string]string{}
	for _, n := range names {
		values[n] = sv.Values[n]
	}
	now := s.Now().UTC()
	notAfter := now.Add(s.ttl())
	if notAfter.After(dev.SessionEnd) {
		notAfter = dev.SessionEnd.UTC()
	}
	s.bundleSeq++
	id := "lsb_" + strconv.Itoa(s.bundleSeq)
	stamp := func(t time.Time) string { return t.Format("2006-01-02T15:04:05Z") }
	fp, _ := devicekey.Fingerprint(dev.Recipient)
	inner := map[string]any{"v": 1, "type": "denvstack-local-secrets-bundle", "bundle_id": id,
		"environment": env.ID, "service": sv.Name, "issued_at": stamp(now), "not_after": stamp(notAfter),
		"device_id": dev.ID, "names": names, "values": values}
	outer := map[string]any{"bundle_id": id, "format": "age-armor/v1+json", "environment": env.ID,
		"service": sv.Name, "names": names, "count": len(names), "issued_at": stamp(now),
		"not_after": stamp(notAfter), "device_id": dev.ID, "recipient_fingerprint": fp, "one_use": true}
	if s.BundleMutate != nil {
		s.BundleMutate(outer, inner)
	}
	plain, _ := json.Marshal(inner)
	if s.BundlePlaintext != "" {
		plain = []byte(s.BundlePlaintext)
	}
	sealTo := dev.Recipient
	if s.BundleSealTo != "" {
		sealTo = s.BundleSealTo
	}
	rcpt, err := age.ParseX25519Recipient(sealTo)
	if err != nil {
		panic(err)
	}
	recipients := []age.Recipient{rcpt}
	if s.BundleExtraRecipient {
		other, _ := age.GenerateX25519Identity()
		recipients = append(recipients, other.Recipient())
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, recipients...)
	if err != nil {
		panic(err)
	}
	_, _ = ew.Write(plain)
	_ = ew.Close()
	_ = aw.Close()
	if _, set := outer["bundle"]; !set {
		outer["bundle"] = buf.String()
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "Local secrets bundle", "data": outer})
}
