// Package fakeauth is an in-memory httptest fake of auth-api's developer
// device authorisation routes (docs/PROTOCOL.md), for client tests. It is not a security
// reference: it implements only what the client depends on, including the
// proof of possession (a real age challenge sealed to the device recipient),
// the refresh grace rule and the error shape.
package fakeauth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/denvstack/denvstack/internal/devicekey"
)

// Poll outcomes for the device-code grant script.
const (
	Pending  = "pending"
	SlowDown = "slow_down"
	Approve  = "approve"
	Deny     = "deny"
	Expire   = "expire"
)

// deviceStateCodes mirrors the server's list of device-state codes.
var deviceStateCodes = map[string]bool{
	"device_not_found": true, "device_revoked": true, "device_suspended": true,
	"device_expired": true, "device_session_expired": true, "account_inactive": true,
	"developer_profile_mfa_missing": true, "developer_profile_role": true,
	"refresh_replayed": true, "possession_failed": true, "device_proof_required": true,
	"client_version_unsupported": true,
}

// statusFor is the HTTP status auth-api answers a code with (docs/PROTOCOL.md).
func statusFor(code string) int {
	switch code {
	case "device_revoked", "device_suspended", "device_expired", "device_not_found",
		"account_inactive", "invalid_client", "invalid_token":
		return 401
	case "developer_profile_mfa_missing", "developer_profile_role":
		return 403
	case "rate_limited":
		return 429
	case "device_auth_disabled", "mfa_not_enabled_on_face", "device_auth_not_configured",
		"device_proof_unavailable":
		return 503
	}
	return 400
}

// oauthClassFor is the RFC class auth-api gives a code.
func oauthClassFor(code string) string {
	switch code {
	case "device_revoked", "device_suspended", "device_expired", "device_not_found",
		"account_inactive", "device_session_expired", "refresh_replayed", "possession_failed",
		"invalid_grant":
		return "invalid_grant"
	case "developer_profile_mfa_missing", "developer_profile_role", "access_denied":
		return "access_denied"
	case "rate_limited", "slow_down":
		return "slow_down"
	case "device_auth_disabled", "mfa_not_enabled_on_face", "device_auth_not_configured",
		"device_proof_unavailable":
		return "temporarily_unavailable"
	case "invalid_client", "authorization_pending", "expired_token", "unsupported_grant_type":
		return code
	}
	return "invalid_request"
}

// Device is a registered device.
type Device struct {
	ID         int64
	Recipient  string
	Protector  string
	Name       string
	State      string // active, signed_out, suspended, revoked, expired
	SessionEnd time.Time
}

// Server is the fake.
type Server struct {
	*httptest.Server

	mu sync.Mutex
	// PollScript is consumed one entry per device-code poll that carries the
	// right proof; when empty, Approve is assumed.
	PollScript []string
	// CodeError, if set, is the error_code /device/code answers with.
	CodeError string
	// RefreshError, if set, is returned by the refresh grant (with the
	// contract's status and shape) instead of the normal behaviour.
	RefreshError string
	// SessionError, if set, is returned by GET /device/session.
	SessionError string
	Interval     int
	// MinVersion is the published minimum client version (default "0.1.0").
	MinVersion string
	// PolicyDisabled makes every route answer 503 device_auth_disabled
	// (device sign-in switched off).
	PolicyDisabled bool
	// NoPolicyRoute makes GET /device/client-policy answer 404, like an
	// auth-api older than the client-policy route.
	NoPolicyRoute bool
	// TamperChallenge seals the challenge to a different key.
	TamperChallenge bool
	// ChallengePlaintext, if set, is sealed instead of a proper proof.
	ChallengePlaintext string
	// GraceWindow is the refresh grace window (default 60 s; 0 = off).
	GraceWindow time.Duration
	// DropRefreshAnswers: the next N refresh requests are processed in full
	// and then the connection is closed without an answer.
	DropRefreshAnswers int
	// SessionMFATimeNull answers mfa_time: null on /device/session.
	SessionMFATimeNull bool
	// StripProof drops device_proof from polls, as a proxy that alters
	// requests would.
	StripProof bool

	// Fallback is the `tcp_fallback` object GET /api/cluster/vpn/device/fallback
	// answers (nil: the face does not offer VPN over HTTPS).
	Fallback map[string]any
	// FallbackError, if set, is the refusal of that route, with FallbackStatus.
	FallbackError  string
	FallbackStatus int
	// NoFallbackRoute makes it answer 404, like a face older than the route.
	NoFallbackRoute bool

	LastCode      map[string]string // last /device/code body
	Paths         []string          // "METHOD /path" of every request
	Issued        []string          // every secret issued: device codes, proofs, access and refresh tokens
	PollIntervals []int             // the interval in force at each poll (seconds)
	PollProofs    []string          // device_proof of every device-code poll ("" when absent)
	RefreshTokens []string          // refresh_token of every refresh request, in order
	Events        []string          // "refreshed", "grace_used", "replayed", "possession_failed"
	Devices       map[int64]*Device

	codes    map[string]*code
	refresh  map[string]*rt
	access   map[string]int64
	nextID   int64
	interval int
	Now      func() time.Time
}

type code struct {
	recipient, protector, name string
	proof                      string
}

type rt struct {
	device    int64
	used      bool
	usedAt    time.Time
	ended     bool
	graceUsed bool
	successor string
}

// New starts the fake on 127.0.0.1 (plain HTTP; the client allows loopback).
func New() *Server {
	s := &Server{
		Devices:     map[int64]*Device{},
		codes:       map[string]*code{},
		refresh:     map[string]*rt{},
		access:      map[string]int64{},
		nextID:      7,
		Interval:    5,
		MinVersion:  "0.1.0",
		GraceWindow: 60 * time.Second,
		Now:         time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/device/code", s.code)
	mux.HandleFunc("POST /api/auth/device/token", s.token)
	mux.HandleFunc("POST /api/auth/device/logout", s.logout)
	mux.HandleFunc("GET /api/auth/device/session", s.session)
	mux.HandleFunc("GET /api/auth/device/client-policy", s.policy)
	mux.HandleFunc("GET /api/cluster/vpn/device/fallback", s.fallback)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.Paths = append(s.Paths, r.Method+" "+r.URL.Path)
		disabled := s.PolicyDisabled
		s.mu.Unlock()
		if disabled {
			s.writeErr(w, "device_auth_disabled", "Device sign-in is not available.", nil)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	return s
}

func (s *Server) secret(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	v := prefix + base64.RawURLEncoding.EncodeToString(b)
	s.Issued = append(s.Issued, v)
	return v
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr writes an OAuth-route refusal in the shape of auth-api
// (docs/PROTOCOL.md, "Error shape"): a device-state code is the top-level "error" and its RFC
// class is "oauth_error"; otherwise both are the RFC class.
func (s *Server) writeErr(w http.ResponseWriter, code, message string, details map[string]any) {
	class := oauthClassFor(code)
	top := class
	if deviceStateCodes[code] {
		top = code
	}
	body := map[string]any{
		"success": false, "message": message, "data": nil,
		"errors": []map[string]string{{"error_code": code}},
		"error":  top, "oauth_error": class, "error_description": message,
	}
	if len(details) > 0 {
		body["details"] = details
		if iv, ok := details["interval"]; ok {
			body["interval"] = iv
		}
	}
	writeJSON(w, statusFor(code), body)
}

func (s *Server) seal(recipient, plaintext string) string {
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		panic(err)
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, r)
	if err != nil {
		panic(err)
	}
	_, _ = ew.Write([]byte(plaintext))
	_ = ew.Close()
	_ = aw.Close()
	return buf.String()
}

func (s *Server) policy(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.NoPolicyRoute {
		writeJSON(w, 404, map[string]any{"success": false, "message": "Not found", "data": nil,
			"errors": []map[string]string{{"error_code": "not_found"}}})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "Device client policy",
		"data": map[string]any{"minimum_client_version": s.MinVersion, "client_ids": []string{"denvstack-cli"}}})
}

// below compares MAJOR.MINOR.PATCH like auth-api (pre-release and build ignored).
func below(have, want string) bool {
	parse := func(v string) []int {
		if i := strings.IndexAny(v, "-+"); i >= 0 {
			v = v[:i]
		}
		out := []int{0, 0, 0}
		for i, p := range strings.SplitN(v, ".", 3) {
			n, _ := strconv.Atoi(p)
			out[i] = n
		}
		return out
	}
	h, m := parse(have), parse(want)
	for i := range h {
		if h[i] != m[i] {
			return h[i] < m[i]
		}
	}
	return false
}

func (s *Server) code(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeErr(w, "invalid_request", "invalid", nil)
		return
	}
	s.LastCode = body
	if s.CodeError != "" {
		var details map[string]any
		if s.CodeError == "client_version_unsupported" {
			details = map[string]any{"minimum_client_version": s.MinVersion}
		}
		s.writeErr(w, s.CodeError, s.CodeError, details)
		return
	}
	if body["client_id"] != "denvstack-cli" {
		s.writeErr(w, "invalid_client", "Unknown client.", nil)
		return
	}
	if v := body["client_version"]; v != "" && below(v, s.MinVersion) {
		s.writeErr(w, "client_version_unsupported", "This client is too old.",
			map[string]any{"minimum_client_version": s.MinVersion})
		return
	}
	if _, err := devicekey.DecodeRecipient(body["device_recipient"]); err != nil {
		s.writeErr(w, "invalid_device_recipient", "invalid", nil)
		return
	}
	if body["device_name"] == "" || body["os"] == "" {
		s.writeErr(w, "invalid_request", "invalid", nil)
		return
	}
	dc := s.secret("")
	proof := s.secret(devicekey.ProofPrefix)
	sealTo, plaintext := body["device_recipient"], proof
	if s.TamperChallenge {
		other, _ := age.GenerateX25519Identity()
		sealTo = other.Recipient().String()
	}
	if s.ChallengePlaintext != "" {
		plaintext = s.ChallengePlaintext
	}
	s.codes[dc] = &code{recipient: body["device_recipient"], protector: body["key_protector"],
		name: body["device_name"], proof: proof}
	s.interval = s.Interval
	uri := "https://dev.denvstack.example/device"
	writeJSON(w, 200, map[string]any{
		"success": true, "message": "ok",
		"device_code": dc, "user_code": "WDJB-MJHT",
		"verification_uri":          uri,
		"verification_uri_complete": uri + "?user_code=WDJB-MJHT",
		"expires_in":                600, "interval": s.Interval,
		"device_challenge": s.seal(sealTo, plaintext),
	})
}

func (s *Server) issue(w http.ResponseWriter, dev *Device) string {
	access := s.secret("acc_")
	refresh := s.secret("dsr_")
	s.access[access] = dev.ID
	s.refresh[refresh] = &rt{device: dev.ID}
	fp, _ := devicekey.Fingerprint(dev.Recipient)
	writeJSON(w, 200, map[string]any{
		"success": true, "message": "Device signed in",
		"access_token": access, "token_type": "Bearer", "expires_in": 600,
		"refresh_token": refresh, "refresh_token_expires_in": 43190,
		"device_id": dev.ID, "organization_id": 100,
		"recipient_fingerprint": fp,
		"session_expires_at":    dev.SessionEnd.UTC().Format("2006-01-02T15:04:05Z"),
	})
	return refresh
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		s.writeErr(w, "invalid_request", "invalid", nil)
		return
	}
	_ = r.ParseForm()
	if r.PostForm.Get("client_id") != "denvstack-cli" {
		s.writeErr(w, "invalid_client", "Unknown client.", nil)
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "urn:ietf:params:oauth:grant-type:device_code":
		s.deviceCodeGrant(w, r)
	case "refresh_token":
		s.RefreshTokens = append(s.RefreshTokens, r.PostForm.Get("refresh_token"))
		if s.DropRefreshAnswers > 0 {
			s.DropRefreshAnswers--
			s.refreshGrant(httptest.NewRecorder(), r) // processed in full, answer lost
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			panic(http.ErrAbortHandler)
		}
		s.refreshGrant(w, r)
	default:
		s.writeErr(w, "unsupported_grant_type", "Unsupported grant_type.", nil)
	}
}

func (s *Server) deviceCodeGrant(w http.ResponseWriter, r *http.Request) {
	dc := r.PostForm.Get("device_code")
	c, ok := s.codes[dc]
	if !ok {
		s.writeErr(w, "invalid_grant", "Unknown device code.", nil)
		return
	}
	proof := r.PostForm.Get("device_proof")
	if s.StripProof {
		proof = ""
	}
	s.PollProofs = append(s.PollProofs, proof)
	if proof == "" {
		s.writeErr(w, "device_proof_required", "device_proof is required.", nil)
		return
	}
	if proof != c.proof {
		delete(s.codes, dc)
		s.Events = append(s.Events, "possession_failed")
		s.writeErr(w, "possession_failed", "The device proof did not match.", nil)
		return
	}
	s.PollIntervals = append(s.PollIntervals, s.interval)
	step := Approve
	if len(s.PollScript) > 0 {
		step, s.PollScript = s.PollScript[0], s.PollScript[1:]
	}
	switch step {
	case Pending:
		s.writeErr(w, "authorization_pending", "Waiting.", map[string]any{"interval": s.interval})
	case SlowDown:
		s.interval += 5
		s.writeErr(w, "slow_down", "Polling too fast.", map[string]any{"interval": s.interval})
	case Deny:
		delete(s.codes, dc)
		s.writeErr(w, "access_denied", "Denied.", nil)
	case Expire:
		delete(s.codes, dc)
		s.writeErr(w, "expired_token", "Expired.", nil)
	default:
		delete(s.codes, dc)
		var dev *Device
		for _, d := range s.Devices {
			if d.Recipient == c.recipient {
				dev = d
			}
		}
		if dev == nil {
			dev = &Device{ID: s.nextID, Recipient: c.recipient}
			s.nextID++
			s.Devices[dev.ID] = dev
		}
		dev.Protector, dev.Name, dev.State = c.protector, c.name, "active"
		dev.SessionEnd = s.Now().Add(12 * time.Hour)
		for _, v := range s.refresh { // renewal ends old refresh credentials
			if v.device == dev.ID {
				v.ended = true
			}
		}
		s.issue(w, dev)
	}
}

// refreshGrant follows the server's refresh and grace rules (docs/PROTOCOL.md).
func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request) {
	if s.RefreshError != "" {
		s.writeErr(w, s.RefreshError, s.RefreshError, nil)
		return
	}
	tok := r.PostForm.Get("refresh_token")
	cred, ok := s.refresh[tok]
	if !ok {
		s.writeErr(w, "invalid_grant", "Unknown refresh token.", nil)
		return
	}
	dev := s.Devices[cred.device]
	now := s.Now()
	if cred.ended {
		if code := stateCode(dev); code != "" {
			s.writeErr(w, code, code, nil)
			return
		}
		s.writeErr(w, "invalid_grant", "This refresh token has ended.", nil)
		return
	}
	if cred.used {
		succ := s.refresh[cred.successor]
		if s.GraceWindow > 0 && !cred.graceUsed && succ != nil && !succ.used && !succ.ended &&
			now.Sub(cred.usedAt) <= s.GraceWindow {
			cred.graceUsed = true
			succ.used, succ.usedAt = true, now // spent, no successor: a later use is a replay
			if code := stateCode(dev); code != "" {
				s.writeErr(w, code, code, nil)
				return
			}
			s.Events = append(s.Events, "grace_used")
			cred.successor = s.issue(w, dev)
			return
		}
		s.Events = append(s.Events, "replayed")
		if dev.State == "active" || dev.State == "signed_out" {
			dev.State = "suspended"
		}
		s.writeErr(w, "refresh_replayed", "This refresh token was already used, so the device was suspended.", nil)
		return
	}
	cred.used, cred.usedAt = true, now
	if code := stateCode(dev); code != "" {
		s.writeErr(w, code, code, nil)
		return
	}
	if !now.Before(dev.SessionEnd) {
		s.writeErr(w, "device_session_expired", "The device session has ended.", nil)
		return
	}
	s.Events = append(s.Events, "refreshed")
	cred.successor = s.issue(w, dev)
}

func stateCode(dev *Device) string {
	switch dev.State {
	case "revoked":
		return "device_revoked"
	case "suspended":
		return "device_suspended"
	case "expired":
		return "device_expired"
	}
	return ""
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	if cred, ok := s.refresh[body["refresh_token"]]; ok && !cred.used && !cred.ended {
		if dev := s.Devices[cred.device]; dev != nil && dev.State == "active" {
			dev.State = "signed_out"
		}
		for _, v := range s.refresh {
			if v.device == cred.device {
				v.ended = true
			}
		}
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "ok", "data": map[string]any{"signed_out": true}})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	id, ok := s.access[tok]
	refuse := func(code string) {
		// the session route answers 401, oauth_error invalid_token.
		top := "invalid_token"
		if deviceStateCodes[code] {
			top = code
		}
		writeJSON(w, 401, map[string]any{"success": false, "message": "This device session is not valid. Sign in again.",
			"data": nil, "errors": []map[string]string{{"error_code": code}},
			"error": top, "oauth_error": "invalid_token", "error_description": "This device session is not valid. Sign in again."})
	}
	if s.SessionError != "" {
		refuse(s.SessionError)
		return
	}
	if !ok {
		refuse("invalid_token")
		return
	}
	dev := s.Devices[id]
	if code := stateCode(dev); code != "" {
		refuse(code)
		return
	}
	fp, _ := devicekey.Fingerprint(dev.Recipient)
	var mfa any = 1765350000
	if s.SessionMFATimeNull {
		mfa = nil
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "ok", "data": map[string]any{
		"active": true, "token_type": "device_session", "user_id": 42, "device_id": dev.ID,
		"organization_id": 100, "recipient": dev.Recipient, "recipient_fingerprint": fp,
		"key_protector": dev.Protector, "key_protector_attested": false,
		"amr": []string{"pwd", "otp"}, "mfa_time": mfa, "auth_time": 1765350060,
		"exp": 1765350600, "session_expires_at": dev.SessionEnd.UTC().Format("2006-01-02T15:04:05Z"),
	}})
}

// fallback is cluster-api's GET /api/cluster/vpn/device/fallback: the relay
// settings for a device access token, refused in cluster-api's envelope (the
// code is the top-level "error"; there is no errors[] and no oauth_error).
func (s *Server) fallback(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	refuse := func(status int, code string) {
		writeJSON(w, status, map[string]any{"success": false, "error": code,
			"message": "refused", "data": nil})
	}
	if s.NoFallbackRoute {
		writeJSON(w, 404, map[string]any{"error": "Not Found"})
		return
	}
	if s.FallbackError != "" {
		refuse(s.FallbackStatus, s.FallbackError)
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	id, ok := s.access[tok]
	if tok == "" {
		refuse(401, "device_session_required")
		return
	}
	if !ok {
		refuse(401, "invalid_token")
		return
	}
	if code := stateCode(s.Devices[id]); code != "" {
		refuse(401, code)
		return
	}
	var fb any
	if s.Fallback != nil {
		fb = s.Fallback
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "VPN over HTTPS settings",
		"data": map[string]any{"offered": s.Fallback != nil, "tcp_fallback": fb}})
}

// SetState changes a device's state (revoke, suspend…).
func (s *Server) SetState(id int64, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Devices[id].State = state
}

// Device returns a copy of a device.
func (s *Server) Device(id int64) Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.Devices[id]
}

// Secrets returns every secret the fake has issued so far (device codes,
// device proofs, access tokens, refresh credentials).
func (s *Server) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Issued...)
}

// Set runs f with the fake's lock held, to change its knobs between runs.
func (s *Server) Set(f func(s *Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}
