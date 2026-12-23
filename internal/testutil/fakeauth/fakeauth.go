// Package fakeauth is an in-memory httptest fake of auth-api's developer
// device authorisation routes and of the cluster service's device routes
// (docs/PROTOCOL.md, including "Unified device" and "Local secrets"), for
// client tests. It is not a security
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
	"github.com/denvstack/denvstack/internal/sshkey"
	"github.com/denvstack/denvstack/internal/wgkey"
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
	// Unified device: the public keys the approval registered.
	WG, SSH, SSHType string
	PasskeyApproved  bool
	KeysApprovedAt   time.Time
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

	// Unified is auth-api's DEVICE_UNIFIED_ENABLED: read wg_public_key and
	// ssh_public_key on /device/code and answer `unified_device`. Off (the
	// default) the two fields are not read at all, as on every face today.
	Unified bool
	// ApproveWithoutPasskey records the approval as made without a passkey.
	ApproveWithoutPasskey bool
	// DeveloperDevices is the cluster service's DEVELOPER_DEVICES_ENABLED;
	// off, both device routes answer 503 developer_devices_disabled.
	DeveloperDevices bool
	// NoDeveloperDeviceRoutes makes them answer 404 with no body, like a
	// face older than the routes.
	NoDeveloperDeviceRoutes bool
	// EnrolError, if set, is the refusal of the whole call (both routes),
	// with EnrolStatus; RemovedReason goes into data.removed_reason.
	EnrolError    string
	EnrolStatus   int
	RemovedReason string
	// VPNState / GitState override the state of a part ("" = active when
	// the device registered that key); VPNError / GitError are its `error`.
	VPNState, VPNError string
	GitState, GitError string
	// VPNTest is `vpn.test` (nil leaves the key out).
	VPNTest *bool
	// VPNDNS is `vpn.dns`.
	VPNDNS []string
	// VPNOverride replaces single keys of the active `vpn` object.
	VPNOverride map[string]any
	// GitOverride replaces single keys of the active `git_ssh` object.
	GitOverride map[string]any
	// RetiredWG holds WireGuard public keys the VPN never accepts again.
	RetiredWG map[string]bool
	// ServerWGKey is the VPN server's public key in the answers.
	ServerWGKey string
	EnrolCalls  int
	ConfigCalls int
	EnrolBodies []string // the body of every enrol request ("" when none)

	// VPNProbe is the optional `vpn.probe` object (nil leaves the key out).
	VPNProbe map[string]any
	// GitHostKeys is the optional `git_ssh.host_keys` (nil leaves it out).
	GitHostKeys []string

	// Local secrets (docs/PROTOCOL.md, "Local secrets"): the fields are in
	// localsecrets.go.
	localSecrets

	LastCode      map[string]string // last /device/code body
	Paths         []string          // "METHOD /path" of every request
	Issued        []string          // every secret issued: device codes, proofs, access and refresh tokens
	PollIntervals []int             // the interval in force at each poll (seconds)
	PollProofs    []string          // device_proof of every device-code poll ("" when absent)
	RefreshTokens []string          // refresh_token of every refresh request, in order
	Events        []string          // "refreshed", "grace_used", "replayed", "possession_failed"
	Devices       map[int64]*Device

	enrolled map[int64]bool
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
	wg, ssh, sshType           string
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
		RetiredWG:   map[string]bool{},
		enrolled:    map[int64]bool{},
	}
	_, s.ServerWGKey, _ = wgkey.Generate()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/device/code", s.code)
	mux.HandleFunc("POST /api/auth/device/token", s.token)
	mux.HandleFunc("POST /api/auth/device/logout", s.logout)
	mux.HandleFunc("GET /api/auth/device/session", s.session)
	mux.HandleFunc("GET /api/auth/device/client-policy", s.policy)
	mux.HandleFunc("GET /api/cluster/vpn/device/fallback", s.fallback)
	mux.HandleFunc("POST /api/cluster/developer-devices/enrol", s.developerDevice(true))
	mux.HandleFunc("GET /api/cluster/developer-devices/config", s.developerDevice(false))
	mux.HandleFunc("GET /api/cluster/local-secrets/environments", s.secretsList)
	mux.HandleFunc("GET /api/cluster/local-secrets/environments/{env}/services/{service}/keys", s.secretsKeys)
	mux.HandleFunc("POST /api/cluster/environments/{env}/secrets/local-bundle", s.secretsBundle)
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
	// The two extra keys are read only while the unified device is on.
	var wg, ssh, sshType string
	if s.Unified {
		if v := body["wg_public_key"]; v != "" {
			if !wgkey.Valid(v) {
				s.writeErr(w, "invalid_wg_public_key", "invalid", nil)
				return
			}
			wg = v
		}
		if v := body["ssh_public_key"]; v != "" {
			p, err := sshkey.ParsePublic(v)
			if err == sshkey.ErrUnsupportedType {
				s.writeErr(w, "unsupported_ssh_key_type", "invalid", nil)
				return
			}
			if err != nil {
				s.writeErr(w, "invalid_ssh_public_key", "invalid", nil)
				return
			}
			ssh, sshType = p.Line, p.Type
		}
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
		name: body["device_name"], proof: proof, wg: wg, ssh: ssh, sshType: sshType}
	s.interval = s.Interval
	uri := "https://dev.denvstack.example/device"
	answer := map[string]any{
		"success": true, "message": "ok",
		"device_code": dc, "user_code": "WDJB-MJHT",
		"verification_uri":          uri,
		"verification_uri_complete": uri + "?user_code=WDJB-MJHT",
		"expires_in":                600, "interval": s.Interval,
		"device_challenge": s.seal(sealTo, plaintext),
	}
	if s.Unified {
		ud := unifiedView(wg, ssh, sshType)
		ud["passkey_required"] = wg != "" || ssh != ""
		answer["unified_device"] = ud
	}
	writeJSON(w, 200, answer)
}

// unifiedView is the `unified_device` block for a pair of public keys.
func unifiedView(wg, ssh, sshType string) map[string]any {
	regs := []string{"secrets"}
	out := map[string]any{"wg_fingerprint": nil, "ssh_fingerprint": nil, "ssh_key_type": nil}
	if wg != "" {
		regs = append(regs, "vpn")
		fp, _ := wgkey.Fingerprint(wg)
		out["wg_fingerprint"] = fp
	}
	if ssh != "" {
		regs = append(regs, "git_ssh")
		if p, err := sshkey.ParsePublic(ssh); err == nil {
			out["ssh_fingerprint"] = p.Fingerprint
		}
		out["ssh_key_type"] = sshType
	}
	out["registers"] = regs
	return out
}

func (s *Server) deviceUnified(dev *Device) map[string]any {
	ud := unifiedView(dev.WG, dev.SSH, dev.SSHType)
	ud["passkey_approved"] = dev.PasskeyApproved
	ud["keys_approved_at"] = nil
	if !dev.KeysApprovedAt.IsZero() {
		ud["keys_approved_at"] = dev.KeysApprovedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	return ud
}

func (s *Server) issue(w http.ResponseWriter, dev *Device) string {
	access := s.secret("acc_")
	refresh := s.secret("dsr_")
	s.access[access] = dev.ID
	s.refresh[refresh] = &rt{device: dev.ID}
	fp, _ := devicekey.Fingerprint(dev.Recipient)
	answer := map[string]any{
		"success": true, "message": "Device signed in",
		"access_token": access, "token_type": "Bearer", "expires_in": 600,
		"refresh_token": refresh, "refresh_token_expires_in": 43190,
		"device_id": dev.ID, "organization_id": 100,
		"recipient_fingerprint": fp,
		"session_expires_at":    dev.SessionEnd.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if s.Unified {
		answer["unified_device"] = s.deviceUnified(dev)
	}
	writeJSON(w, 200, answer)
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
		if s.Unified {
			if dev.WG != c.wg || dev.SSH != c.ssh {
				delete(s.enrolled, dev.ID) // other keys: the old peer and key are removed
			}
			dev.WG, dev.SSH, dev.SSHType = c.wg, c.ssh, c.sshType
			dev.PasskeyApproved = (c.wg != "" || c.ssh != "") && !s.ApproveWithoutPasskey
			dev.KeysApprovedAt = time.Time{}
			if dev.PasskeyApproved {
				dev.KeysApprovedAt = s.Now()
			}
		}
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
	data := map[string]any{
		"active": true, "token_type": "device_session", "user_id": 42, "device_id": dev.ID,
		"organization_id": 100, "recipient": dev.Recipient, "recipient_fingerprint": fp,
		"key_protector": dev.Protector, "key_protector_attested": false,
		"amr": []string{"pwd", "otp"}, "mfa_time": mfa, "auth_time": 1765350060,
		"exp": 1765350600, "session_expires_at": dev.SessionEnd.UTC().Format("2006-01-02T15:04:05Z"),
	}
	if s.Unified {
		data["unified_device"] = s.deviceUnified(dev)
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "ok", "data": data})
}

// developerDevice is the cluster service's POST …/developer-devices/enrol
// (write) and GET …/config: the VPN peer and the Git key of the device that
// holds the access token (docs/PROTOCOL.md, "Enrolment"). Refusals use the
// cluster service's envelope.
func (s *Server) developerDevice(write bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		refuse := func(status int, code string, data any) {
			writeJSON(w, status, map[string]any{"success": false, "error": code,
				"errors": []map[string]string{{"error_code": code}}, "message": "refused", "data": data})
		}
		if s.NoDeveloperDeviceRoutes {
			w.WriteHeader(404)
			return
		}
		if !s.DeveloperDevices {
			refuse(503, "developer_devices_disabled", nil)
			return
		}
		if s.EnrolError != "" {
			var data any
			if s.RemovedReason != "" {
				data = map[string]any{"removed_reason": s.RemovedReason}
			}
			refuse(s.EnrolStatus, s.EnrolError, data)
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		id, ok := s.access[tok]
		if tok == "" {
			refuse(401, "device_session_required", nil)
			return
		}
		if !ok {
			refuse(401, "invalid_token", nil)
			return
		}
		dev := s.Devices[id]
		if code := stateCode(dev); code != "" {
			refuse(401, code, nil)
			return
		}
		if write {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			s.EnrolBodies = append(s.EnrolBodies, buf.String())
			if buf.Len() > 0 {
				refuse(400, "unexpected_body", nil)
				return
			}
		}
		switch {
		case !s.Unified:
			refuse(409, "unified_device_not_enabled", nil)
			return
		case dev.WG == "" && dev.SSH == "":
			refuse(409, "no_device_keys", nil)
			return
		case !dev.PasskeyApproved:
			refuse(403, "passkey_approval_required", nil)
			return
		case !write && !s.enrolled[dev.ID]:
			refuse(404, "not_enrolled", nil)
			return
		}
		if write {
			s.EnrolCalls++
			s.enrolled[dev.ID] = true
		} else {
			s.ConfigCalls++
		}
		vpn, git := s.vpnPart(dev), s.gitPart(dev)
		done := func(p map[string]any) bool { return p["state"] == "active" || p["state"] == "not_requested" }
		regs := []string{"secrets"}
		if dev.WG != "" {
			regs = append(regs, "vpn")
		}
		if dev.SSH != "" {
			regs = append(regs, "git_ssh")
		}
		writeJSON(w, 200, map[string]any{"success": true, "message": "Developer device", "data": map[string]any{
			"developer_device_id": dev.ID, "registers": regs, "complete": done(vpn) && done(git),
			"vpn": vpn, "git_ssh": git}})
	}
}

func (s *Server) vpnPart(dev *Device) map[string]any {
	switch {
	case dev.WG == "":
		return map[string]any{"state": "not_requested"}
	case s.RetiredWG[dev.WG]:
		return map[string]any{"state": "refused", "error": "wg_key_retired"}
	case s.VPNState != "" && s.VPNState != "active":
		p := map[string]any{"state": s.VPNState}
		if s.VPNError != "" {
			p["error"] = s.VPNError
		}
		return p
	}
	fp, _ := wgkey.Fingerprint(dev.WG)
	dns := s.VPNDNS
	if dns == nil {
		dns = []string{}
	}
	p := map[string]any{
		"state": "active", "device_id": "dev_01JTESTDEVICE", "address": "100.72.0.10",
		"server_public_key": s.ServerWGKey, "endpoint": "vpn.example.com:51821",
		"endpoints": []map[string]any{
			{"kind": "standard", "protocol": "udp", "host": "vpn.example.com", "port": 51821, "endpoint": "vpn.example.com:51821"},
			{"kind": "restricted_udp", "protocol": "udp", "host": "vpn.example.com", "port": 443, "endpoint": "vpn.example.com:443"},
		},
		"endpoint_public_address": nil, "allowed_ips": []string{"198.51.100.0/24"}, "dns": dns,
		"mtu": 1380, "fingerprint": fp,
	}
	if s.VPNTest != nil {
		p["test"] = *s.VPNTest
	}
	if s.VPNProbe != nil {
		p["probe"] = s.VPNProbe
	}
	if s.Fallback != nil {
		p["tcp_fallback"] = s.Fallback
	}
	for k, v := range s.VPNOverride {
		p[k] = v
	}
	return p
}

func (s *Server) gitPart(dev *Device) map[string]any {
	switch {
	case dev.SSH == "":
		return map[string]any{"state": "not_requested"}
	case s.GitState != "" && s.GitState != "active":
		p := map[string]any{"state": s.GitState}
		if s.GitError != "" {
			p["error"] = s.GitError
		}
		return p
	}
	sp, _ := sshkey.ParsePublic(dev.SSH)
	p := map[string]any{"state": "active", "host": "git.example.com", "port": 2222, "user": "git",
		"expires_at":  dev.KeysApprovedAt.Add(90 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z"),
		"fingerprint": sp.Fingerprint, "key_type": dev.SSHType}
	if s.GitHostKeys != nil {
		p["host_keys"] = s.GitHostKeys
	}
	for k, v := range s.GitOverride {
		p[k] = v
	}
	return p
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
