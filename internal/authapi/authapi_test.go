package authapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormaliseFace(t *testing.T) {
	ok := map[string]string{
		"https://dev.denvstack.com":      "https://dev.denvstack.com",
		"https://Dev.DenvStack.com/":     "https://dev.denvstack.com",
		"https://dev.denvstack.com:8443": "https://dev.denvstack.com:8443",
		"http://localhost:8080":          "http://localhost:8080",
		"http://127.0.0.1:5003":          "http://127.0.0.1:5003",
		"http://[::1]:5003":              "http://[::1]:5003",
	}
	for in, want := range ok {
		got, err := NormaliseFace(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "dev.denvstack.com", "http://dev.denvstack.com", "ftp://x",
		"https://dev.denvstack.com/api", "https://u:p@dev.denvstack.com",
		"https://dev.denvstack.com?x=1", "http://localhost.evil.example",
	}
	for _, in := range bad {
		if _, err := NormaliseFace(in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

func TestErrorParsingPrefersErrorCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"success":false,"error":"invalid_grant","errors":[{"error_code":"device_revoked"}]}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Refresh(context.Background(), "dsr_x")
	e, ok := AsError(err)
	if !ok || e.Code != "device_revoked" || e.OAuthError != "invalid_grant" || e.Status != 401 {
		t.Fatalf("got %+v", e)
	}
}

func TestRedirectRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	if _, err := c.Refresh(context.Background(), "dsr_x"); err == nil {
		t.Fatal("redirect followed")
	}
}

func errServer(t *testing.T, status int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Error shape (docs/PROTOCOL.md): a device-state code is the top-level "error" and the
// RFC class moves to "oauth_error"; other refusals keep the RFC value in both
// and the specific code in errors[0].error_code.
func TestErrorParsingContractShape(t *testing.T) {
	cases := []struct {
		status         int
		body           string
		code, oauth    string
		minimumVersion string
	}{
		{401, `{"success":false,"errors":[{"error_code":"device_revoked"}],"error":"device_revoked","oauth_error":"invalid_grant"}`, "device_revoked", "invalid_grant", ""},
		{400, `{"success":false,"errors":[{"error_code":"refresh_replayed"}],"error":"refresh_replayed","oauth_error":"invalid_grant"}`, "refresh_replayed", "invalid_grant", ""},
		{400, `{"success":false,"errors":[{"error_code":"possession_failed"}],"error":"possession_failed","oauth_error":"invalid_grant"}`, "possession_failed", "invalid_grant", ""},
		{400, `{"success":false,"errors":[{"error_code":"device_proof_required"}],"error":"device_proof_required","oauth_error":"invalid_request"}`, "device_proof_required", "invalid_request", ""},
		{400, `{"success":false,"errors":[{"error_code":"client_version_unsupported"}],"error":"client_version_unsupported","oauth_error":"invalid_request","details":{"minimum_client_version":"0.3.0"}}`, "client_version_unsupported", "invalid_request", "0.3.0"},
		{429, `{"success":false,"errors":[{"error_code":"rate_limited"}],"error":"slow_down","oauth_error":"slow_down"}`, "rate_limited", "slow_down", ""},
		{503, `{"success":false,"errors":[{"error_code":"device_auth_disabled"}],"error":"temporarily_unavailable","oauth_error":"temporarily_unavailable"}`, "device_auth_disabled", "temporarily_unavailable", ""},
		{401, `{"success":false,"errors":[{"error_code":"invalid_token"}],"error":"invalid_token","oauth_error":"invalid_token"}`, "invalid_token", "invalid_token", ""},
		{400, `{"error":"authorization_pending","interval":5}`, "authorization_pending", "authorization_pending", ""},
		// the older shape (device code only in errors[0]) still reads correctly
		{401, `{"success":false,"error":"invalid_grant","errors":[{"error_code":"device_revoked"}]}`, "device_revoked", "invalid_grant", ""},
	}
	for _, tc := range cases {
		c := errServer(t, tc.status, tc.body)
		_, err := c.Refresh(context.Background(), "dsr_x")
		e, ok := AsError(err)
		if !ok || e.Code != tc.code || e.OAuthError != tc.oauth || e.Status != tc.status || e.MinimumClientVersion != tc.minimumVersion {
			t.Errorf("%s: got %+v", tc.body, e)
		}
	}
}

func TestSessionTypes(t *testing.T) {
	body := `{"success":true,"data":{"active":true,"token_type":"device_session","user_id":42,"device_id":7,
	"organization_id":100,"amr":["pwd","otp"],"mfa_time":1765350000,"auth_time":1765350060,"exp":1765350600,
	"session_expires_at":"2026-12-11T09:00:00Z"}}`
	c := errServer(t, 200, body)
	s, err := c.Session(context.Background(), "acc_x")
	if err != nil {
		t.Fatal(err)
	}
	if s.AuthTime != 1765350060 || s.Exp != 1765350600 || s.MFATime == nil || *s.MFATime != 1765350000 ||
		s.SessionExpiresAt != "2026-12-11T09:00:00Z" || len(s.AMR) != 2 {
		t.Fatalf("%+v", s)
	}
	c = errServer(t, 200, strings.Replace(body, `"mfa_time":1765350000`, `"mfa_time":null`, 1))
	if s, err = c.Session(context.Background(), "acc_x"); err != nil || s.MFATime != nil {
		t.Fatalf("mfa_time null: %+v %v", s, err)
	}
	// A string where the contract says integer is a malformed answer, not a zero.
	c = errServer(t, 200, strings.Replace(body, `"auth_time":1765350060`, `"auth_time":"2026-12-10T08:00:00Z"`, 1))
	if _, err = c.Session(context.Background(), "acc_x"); err == nil {
		t.Fatal("string auth_time accepted")
	}
}

func TestClientPolicy(t *testing.T) {
	c := errServer(t, 200, `{"success":true,"data":{"minimum_client_version":"0.1.0","client_ids":["denvstack-cli"]}}`)
	p, err := c.ClientPolicy(context.Background())
	if err != nil || p.MinimumClientVersion != "0.1.0" || len(p.ClientIDs) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	c = errServer(t, 503, `{"success":false,"errors":[{"error_code":"device_auth_disabled"}],"error":"temporarily_unavailable","oauth_error":"temporarily_unavailable"}`)
	_, err = c.ClientPolicy(context.Background())
	if e, ok := AsError(err); !ok || e.Code != "device_auth_disabled" || e.Status != 503 {
		t.Fatalf("%v", err)
	}
}

func TestStartDeviceCodeRequiresChallenge(t *testing.T) {
	c := errServer(t, 200, `{"success":true,"device_code":"x","user_code":"WDJB-MJHT","verification_uri":"https://f/device","expires_in":600,"interval":5}`)
	if _, err := c.StartDeviceCode(context.Background(), CodeRequest{}); err == nil || !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("answer without device_challenge accepted: %v", err)
	}
}

func TestPollTokenSendsProof(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"authorization_pending","oauth_error":"authorization_pending","errors":[{"error_code":"authorization_pending"}],"interval":5}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	_, _ = c.PollToken(context.Background(), "dc", "denvstack-device-proof-v1:abc")
	if got.Get("device_proof") != "denvstack-device-proof-v1:abc" || got.Get("device_code") != "dc" ||
		got.Get("grant_type") != DeviceCodeGrant || got.Get("client_id") != ClientID {
		t.Fatalf("form %v", got)
	}
}

// refreshServer counts refresh requests and drops the first `drop` answers
// (closes the connection after reading the request).
func refreshServer(t *testing.T, drop int, status int, body string) (*Client, *int32) {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := atomic.AddInt32(&n, 1)
		if int(i) <= drop {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, _ := New(srv.URL, srv.Client())
	return c, &n
}

const okTokens = `{"success":true,"access_token":"a","refresh_token":"dsr_b","token_type":"Bearer","expires_in":600,"device_id":7,"organization_id":100,"session_expires_at":"2026-12-11T09:00:00Z"}`

func TestRefreshRetriesOnceOnLostAnswer(t *testing.T) {
	c, n := refreshServer(t, 1, 200, okTokens)
	tr, err := c.Refresh(context.Background(), "dsr_a")
	if err != nil || tr.RefreshToken != "dsr_b" || atomic.LoadInt32(n) != 2 {
		t.Fatalf("%v, %d requests", err, atomic.LoadInt32(n))
	}
	c, n = refreshServer(t, 2, 200, okTokens)
	_, err = c.Refresh(context.Background(), "dsr_a")
	var lost *RefreshLostError
	if !errors.As(err, &lost) || !lost.MaybeSpent || atomic.LoadInt32(n) != 2 {
		t.Fatalf("%v, %d requests", err, atomic.LoadInt32(n))
	}
	c, n = refreshServer(t, 1, 400, `{"error":"refresh_replayed","oauth_error":"invalid_grant","errors":[{"error_code":"refresh_replayed"}]}`)
	_, err = c.Refresh(context.Background(), "dsr_a")
	if e, ok := AsError(err); !ok || e.Code != "refresh_replayed" || atomic.LoadInt32(n) != 2 {
		t.Fatalf("%v, %d requests", err, atomic.LoadInt32(n))
	}
	c, n = refreshServer(t, 0, 400, `{"error":"refresh_replayed","oauth_error":"invalid_grant","errors":[{"error_code":"refresh_replayed"}]}`)
	if _, err = c.Refresh(context.Background(), "dsr_a"); atomic.LoadInt32(n) != 1 {
		t.Fatalf("a refusal was retried: %d requests", atomic.LoadInt32(n))
	}
}

func TestRefreshGatewayTimeoutIsLostAnswer(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.WriteHeader(504)
			_, _ = w.Write([]byte("<html>504 Gateway Time-out</html>"))
			return
		}
		_, _ = w.Write([]byte(okTokens))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	if _, err := c.Refresh(context.Background(), "dsr_a"); err != nil || atomic.LoadInt32(&n) != 2 {
		t.Fatalf("%v, %d requests", err, n)
	}
}

func TestRefreshUnreachableIsNotSpent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	u := srv.URL
	srv.Close()
	c, _ := New(u, nil)
	_, err := c.Refresh(context.Background(), "dsr_a")
	var lost *RefreshLostError
	if !errors.As(err, &lost) || lost.MaybeSpent {
		t.Fatalf("%v", err)
	}
}

func TestRefreshSerialised(t *testing.T) {
	var inFlight, peak int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if cur <= p || atomic.CompareAndSwapInt32(&peak, p, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		_, _ = w.Write([]byte(okTokens))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = c.Refresh(context.Background(), "dsr_a") }()
	}
	wg.Wait()
	if atomic.LoadInt32(&peak) != 1 {
		t.Fatalf("%d refreshes in flight at once", peak)
	}
}

func TestVPNFallback(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.Method+" "+r.URL.Path
		switch gotAuth {
		case "Bearer good":
			_, _ = w.Write([]byte(`{"success":true,"data":{"offered":true,"tcp_fallback":{"host":"connect.example.com","path_prefix":"p4f"}}}`))
		case "Bearer off":
			_, _ = w.Write([]byte(`{"success":true,"data":{"offered":false,"tcp_fallback":null}}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"success":false,"error":"device_revoked","message":"x","data":null}`))
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	fb, err := c.VPNFallback(context.Background(), "good")
	if err != nil || !fb.Offered || !strings.Contains(string(fb.TCPFallback), "connect.example.com") {
		t.Fatalf("%+v %v", fb, err)
	}
	if gotPath != "GET /api/cluster/vpn/device/fallback" {
		t.Fatalf("path %q", gotPath)
	}
	if fb, err = c.VPNFallback(context.Background(), "off"); err != nil || fb.Offered || string(fb.TCPFallback) != "null" {
		t.Fatalf("%+v %v", fb, err)
	}
	// cluster-api's envelope: the device-state code is the top-level "error".
	_, err = c.VPNFallback(context.Background(), "revoked")
	if e, ok := AsError(err); !ok || e.Code != "device_revoked" || e.Status != 401 {
		t.Fatalf("error %v", err)
	}
}
