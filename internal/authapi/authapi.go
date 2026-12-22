// Package authapi is the client half of auth-api's developer device
// authorisation protocol (docs/PROTOCOL.md; auth-api 1.25.0 or later,
// RFC 8628).
//
// Nothing here logs or formats a token, a device code or key material. The
// optional debug logger receives the method, the request path and the HTTP
// status only.
package authapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ClientID is the OAuth client id auth-api allows by default.
const ClientID = "denvstack-cli"

// DeviceCodeGrant is the RFC 8628 grant type.
const DeviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code"

const maxBody = 1 << 20

// DeviceStateCodes are the codes auth-api puts in the top-level "error" of an
// OAuth-route refusal in place of the RFC class (docs/PROTOCOL.md, "Error shape"); the RFC class
// is then in "oauth_error".
var DeviceStateCodes = map[string]bool{
	"device_not_found": true, "device_revoked": true, "device_suspended": true,
	"device_expired": true, "device_session_expired": true, "account_inactive": true,
	"developer_profile_mfa_missing": true, "developer_profile_role": true,
	"refresh_replayed": true, "possession_failed": true, "device_proof_required": true,
	"client_version_unsupported": true,
}

// Client talks to one face's auth-api.
type Client struct {
	base      *url.URL
	http      *http.Client
	UserAgent string
	// Debug, if set, receives "METHOD /path -> status" lines.
	Debug func(format string, args ...any)

	// refreshMu keeps refresh calls from one client strictly one at a time
	// (the protocol requires refresh calls from one device to be serialised).
	// Between processes the CLI's session lock file does the same.
	refreshMu sync.Mutex
}

// NormaliseFace validates a face URL and returns its origin
// ("https://host[:port]"). HTTPS is required, except for localhost,
// 127.0.0.1 and ::1 (tests and local fakes).
func NormaliseFace(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("no face is set; pass --face https://<face> (for example https://dev.denvstack.com)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL like https://dev.denvstack.com", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("the face must be a bare origin such as https://dev.denvstack.com (no path, query or credentials)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return "", errors.New("the face must use https (http is allowed only for localhost)")
		}
	default:
		return "", errors.New("the face must use https")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// IsLoopbackHost reports whether host is localhost or a loopback literal.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// New returns a client for the face (already normalised). httpClient may be
// nil; redirects are always refused, so no credential is re-sent elsewhere.
func New(face string, httpClient *http.Client) (*Client, error) {
	n, err := NormaliseFace(face)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(n)
	hc := &http.Client{Timeout: 30 * time.Second}
	if httpClient != nil {
		c := *httpClient
		hc = &c
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirect refused")
	}
	return &Client{
		base:      u,
		http:      hc,
		UserAgent: "denvstack-cli (" + runtime.GOOS + "/" + runtime.GOARCH + ")",
	}, nil
}

// Error is a refusal from auth-api.
type Error struct {
	Status int
	// Code is the code the client branches on. On the OAuth routes it is the
	// top-level "error" when that is a device-state code (DeviceStateCodes);
	// otherwise errors[0].error_code when present (it is the more specific of
	// the two for, say, rate_limited or device_auth_disabled), else "error".
	Code string
	// OAuthError is the RFC 6749 class: "oauth_error" when present, else the
	// top-level "error" (OAuth routes only).
	OAuthError string
	// Interval is set on slow_down / authorization_pending.
	Interval int
	// MinimumClientVersion is details.minimum_client_version, sent with
	// client_version_unsupported.
	MinimumClientVersion string
	// Message is the server's message (never a token).
	Message string
}

// TransportError means no answer from auth-api arrived: the connection could
// not be made, broke, timed out, the body could not be read, or a gateway
// answered for it (502/504 without an auth-api body).
type TransportError struct {
	Host string
	Err  error
	// MaybeSent is false only when the request certainly never left this
	// computer (the connection or name lookup failed). When it is true the
	// face may have acted on the request.
	MaybeSent bool
}

func (e *TransportError) Error() string {
	return fmt.Sprintf("could not reach %s: %v", e.Host, e.Err)
}

func (e *TransportError) Unwrap() error { return e.Err }

// RefreshLostError means a refresh got no answer twice: the first attempt
// and its one retry (docs/PROTOCOL.md, "Refresh grace"). When MaybeSpent is true
// the stored credential may already have been rotated and used for its grace
// re-use; presenting it again could be a replay that suspends the device.
type RefreshLostError struct {
	MaybeSpent bool
	Err        error
}

func (e *RefreshLostError) Error() string {
	return "the face did not answer the session refresh, twice: " + e.Err.Error()
}

func (e *RefreshLostError) Unwrap() error { return e.Err }

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("auth-api refused the request (%d %s)", e.Status, e.Code)
	}
	return fmt.Sprintf("auth-api answered HTTP %d", e.Status)
}

// AsError returns the *Error inside err, if any.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// envelope is the union of the platform envelope and the OAuth top-level
// fields; unknown fields are ignored.
type envelope struct {
	Success *bool           `json:"success"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
	Errors  []struct {
		ErrorCode string `json:"error_code"`
	} `json:"errors"`
	Error            string `json:"error"`
	OAuthError       string `json:"oauth_error"`
	ErrorDescription string `json:"error_description"`
	Interval         int    `json:"interval"`
	Details          struct {
		MinimumClientVersion string `json:"minimum_client_version"`
	} `json:"details"`
}

// refusal builds the *Error of a non-2xx answer (docs/PROTOCOL.md, "Error shape").
func refusal(status int, env *envelope) *Error {
	e := &Error{Status: status, OAuthError: env.OAuthError, Interval: env.Interval,
		Message: env.Message, MinimumClientVersion: env.Details.MinimumClientVersion}
	if e.OAuthError == "" {
		e.OAuthError = env.Error
	}
	switch {
	case env.Error != "" && DeviceStateCodes[env.Error]:
		e.Code = env.Error
	case len(env.Errors) > 0 && env.Errors[0].ErrorCode != "":
		e.Code = env.Errors[0].ErrorCode
	default:
		e.Code = env.Error
	}
	return e
}

// notSent reports whether err certainly happened before the request was
// written: a failed name lookup or a refused connection.
func notSent(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func (c *Client) do(ctx context.Context, method, path string, body io.Reader, contentType, bearer string, out any) error {
	u := *c.base
	u.Path = path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if c.Debug != nil {
			c.Debug("%s %s -> no response", method, path)
		}
		// The URL error carries only the face URL and path: no secret.
		inner := unwrapURLError(err)
		return &TransportError{Host: c.base.Host, Err: inner, MaybeSent: !notSent(inner)}
	}
	defer resp.Body.Close()
	if c.Debug != nil {
		c.Debug("%s %s -> %d", method, path, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return &TransportError{Host: c.base.Host, Err: fmt.Errorf("reading the answer: %w", err), MaybeSent: true}
	}
	var env envelope
	_ = json.Unmarshal(raw, &env)
	if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout) && env.Success == nil {
		// A gateway answered because auth-api did not: the request may have
		// been processed and its answer lost.
		return &TransportError{Host: c.base.Host, Err: fmt.Errorf("the gateway answered HTTP %d", resp.StatusCode), MaybeSent: true}
	}
	if resp.StatusCode >= 300 {
		return refusal(resp.StatusCode, &env)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("unexpected answer from %s (HTTP %d)", c.base.Host, resp.StatusCode)
		}
	}
	return nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// --- POST /api/auth/device/code ---

// CodeRequest is the body of POST /api/auth/device/code.
type CodeRequest struct {
	ClientID        string `json:"client_id"`
	DeviceName      string `json:"device_name"`
	OS              string `json:"os"`
	DeviceRecipient string `json:"device_recipient"`
	ClientVersion   string `json:"client_version,omitempty"`
	KeyProtector    string `json:"key_protector,omitempty"`
}

// CodeResponse is the RFC 8628 device authorisation response.
type CodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	// DeviceChallenge is an armoured age file sealed to the device_recipient
	// sent; its plaintext is the device_proof (docs/PROTOCOL.md).
	DeviceChallenge string `json:"device_challenge"`
}

// StartDeviceCode starts a device authorisation.
func (c *Client) StartDeviceCode(ctx context.Context, r CodeRequest) (*CodeResponse, error) {
	if r.ClientID == "" {
		r.ClientID = ClientID
	}
	b, _ := json.Marshal(r)
	var out CodeResponse
	if err := c.do(ctx, http.MethodPost, "/api/auth/device/code", bytes.NewReader(b), "application/json", "", &out); err != nil {
		return nil, err
	}
	if out.DeviceCode == "" || out.UserCode == "" || out.VerificationURI == "" {
		return nil, errors.New("the face answered without a device code")
	}
	if out.DeviceChallenge == "" {
		return nil, errors.New("the face answered without a device challenge, so this device cannot prove it holds its key; the face may run an auth-api older than 1.25.0")
	}
	return &out, nil
}

// --- POST /api/auth/device/token ---

// TokenResponse is the answer of both grants.
type TokenResponse struct {
	AccessToken           string `json:"access_token"`
	TokenType             string `json:"token_type"`
	ExpiresIn             int    `json:"expires_in"`
	RefreshToken          string `json:"refresh_token"`
	RefreshTokenExpiresIn int    `json:"refresh_token_expires_in"`
	DeviceID              int64  `json:"device_id"`
	OrganizationID        int64  `json:"organization_id"`
	RecipientFingerprint  string `json:"recipient_fingerprint"`
	SessionExpiresAt      string `json:"session_expires_at"`
}

func (c *Client) token(ctx context.Context, form url.Values) (*TokenResponse, error) {
	var out TokenResponse
	if err := c.do(ctx, http.MethodPost, "/api/auth/device/token", strings.NewReader(form.Encode()),
		"application/x-www-form-urlencoded", "", &out); err != nil {
		return nil, err
	}
	if out.AccessToken == "" || out.RefreshToken == "" {
		return nil, errors.New("the face answered without tokens")
	}
	return &out, nil
}

// PollToken makes one device-code grant request. deviceProof is the
// decrypted device_challenge; auth-api requires it on every poll.
func (c *Client) PollToken(ctx context.Context, deviceCode, deviceProof string) (*TokenResponse, error) {
	return c.token(ctx, url.Values{
		"grant_type":   {DeviceCodeGrant},
		"device_code":  {deviceCode},
		"client_id":    {ClientID},
		"device_proof": {deviceProof},
	})
}

// Refresh exchanges a single-use refresh credential for new tokens.
//
// Calls are serialised. If the first attempt gets no answer at all
// (*TransportError), it is retried exactly once with the same credential:
// either the face never rotated it (a normal refresh) or it did and the
// answer was lost (the protocol's one grace re-use within 60 seconds;
// docs/PROTOCOL.md, "Refresh grace"). A second lost answer returns *RefreshLostError and
// is never retried again. A refusal (*Error) is never retried.
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {ClientID},
	}
	tr, err := c.token(ctx, form)
	var first *TransportError
	if err == nil || !errors.As(err, &first) || ctx.Err() != nil {
		return tr, err
	}
	if c.Debug != nil {
		c.Debug("POST /api/auth/device/token -> no answer; retrying once with the same credential")
	}
	tr, err = c.token(ctx, form)
	var second *TransportError
	if err != nil && errors.As(err, &second) {
		return nil, &RefreshLostError{MaybeSpent: first.MaybeSent || second.MaybeSent, Err: err}
	}
	return tr, err
}

// --- POST /api/auth/device/logout ---

// Logout ends the device session on the server.
func (c *Client) Logout(ctx context.Context, refreshToken string) error {
	b, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	return c.do(ctx, http.MethodPost, "/api/auth/device/logout", bytes.NewReader(b), "application/json", "", nil)
}

// --- GET /api/auth/device/session ---

// Session is the data of GET /api/auth/device/session (docs/PROTOCOL.md,
// "Session types"): auth_time and exp are Unix epoch seconds (UTC), mfa_time is
// epoch seconds or null, session_expires_at is ISO-8601 UTC ending in Z.
type Session struct {
	Active               bool     `json:"active"`
	TokenType            string   `json:"token_type"`
	UserID               int64    `json:"user_id"`
	DeviceID             int64    `json:"device_id"`
	OrganizationID       int64    `json:"organization_id"`
	Recipient            string   `json:"recipient"`
	RecipientFingerprint string   `json:"recipient_fingerprint"`
	KeyProtector         string   `json:"key_protector"`
	KeyProtectorAttested bool     `json:"key_protector_attested"`
	AMR                  []string `json:"amr"`
	MFATime              *int64   `json:"mfa_time"`
	AuthTime             int64    `json:"auth_time"`
	Exp                  int64    `json:"exp"`
	SessionExpiresAt     string   `json:"session_expires_at"`
}

// Session returns the device session for the access token.
func (c *Client) Session(ctx context.Context, accessToken string) (*Session, error) {
	var env struct {
		Data Session `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/auth/device/session", nil, "", accessToken, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- GET /api/auth/device/client-policy ---

// ClientPolicy is the data of GET /api/auth/device/client-policy.
type ClientPolicy struct {
	MinimumClientVersion string   `json:"minimum_client_version"`
	ClientIDs            []string `json:"client_ids"`
}

// ClientPolicy returns the face's published client policy (public route).
func (c *Client) ClientPolicy(ctx context.Context) (*ClientPolicy, error) {
	var env struct {
		Data ClientPolicy `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/auth/device/client-policy", nil, "", "", &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

// --- GET /api/cluster/vpn/device/fallback ---

// VPNFallback is the data of GET /api/cluster/vpn/device/fallback: the
// face's VPN-over-HTTPS relay settings (docs/PROTOCOL.md, "VPN-over-HTTPS
// settings"). TCPFallback is the face's `tcp_fallback` object, or null when
// the face does not offer the route.
type VPNFallback struct {
	Offered     bool            `json:"offered"`
	TCPFallback json.RawMessage `json:"tcp_fallback"`
}

// VPNFallback reads the relay settings with the device access token. It is
// the one route outside /api/auth/device/ that accepts that token; the face
// checks it with the sign-in service on every call.
func (c *Client) VPNFallback(ctx context.Context, accessToken string) (*VPNFallback, error) {
	var env struct {
		Data VPNFallback `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/cluster/vpn/device/fallback", nil, "", accessToken, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}
