package authapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalSecretsRoutes(t *testing.T) {
	var got []string
	var body, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.EscapedPath())
		b, _ := io.ReadAll(r.Body)
		body, auth = string(b), r.Header.Get("Authorization")
		switch {
		case strings.HasSuffix(r.URL.Path, "/local-secrets/environments"):
			_, _ = w.Write([]byte(`{"success":true,"data":{"organization_id":100,"device_id":7,"bundle_ttl_seconds":28800,"new_field":1,
				"environments":[{"id":"customer:15:staging","slug":"staging","display":"Staging","allowed":true,"refusal":null,"message":null,
				"services":[{"service":"shop-api","available":true,"extra":{}},{"service":"worker","available":false,"refusal":"service_has_no_secrets"}]},
				{"id":"customer:15:production","allowed":false,"refusal":"production_environment","message":"No."}]}}`))
		case strings.HasSuffix(r.URL.Path, "/keys"):
			_, _ = w.Write([]byte(`{"success":true,"data":{"environment":"e","service":"s","keys":["A","B"],"count":2}}`))
		default:
			_, _ = w.Write([]byte(`{"success":true,"data": {"bundle_id":"lsb_1",  "bundle":"x"}}`))
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	ctx := context.Background()

	list, err := c.LocalSecretsEnvironments(ctx, "tok")
	if err != nil || list.DeviceID != 7 || list.BundleTTLSeconds != 28800 || len(list.Environments) != 2 ||
		!list.Environments[0].Allowed || list.Environments[0].Services[1].Refusal != "service_has_no_secrets" ||
		list.Environments[1].Allowed || list.Environments[1].Refusal != "production_environment" || list.Environments[1].Message != "No." {
		t.Fatalf("%+v %v", list, err)
	}
	// Path segments are escaped: a slash or a space in a name stays one segment.
	keys, err := c.LocalSecretsKeys(ctx, "tok", "customer:15:my env", "web/ui")
	if err != nil || keys.Count != 2 || keys.Keys[1] != "B" {
		t.Fatalf("%+v %v", keys, err)
	}
	if got[1] != "GET /api/cluster/local-secrets/environments/customer:15:my%20env/services/web%2Fui/keys" {
		t.Fatalf("path %q", got[1])
	}
	// The bundle answer is returned byte for byte; the body names the app and the keys only.
	raw, err := c.LocalSecretsBundle(ctx, "tok", "customer:15:staging", "shop-api", []string{"A", "B"})
	if err != nil || string(raw) != `{"bundle_id":"lsb_1",  "bundle":"x"}` {
		t.Fatalf("%q %v", raw, err)
	}
	if got[2] != "POST /api/cluster/environments/customer:15:staging/secrets/local-bundle" ||
		body != `{"service":"shop-api","keys":["A","B"]}` || auth != "Bearer tok" {
		t.Fatalf("path %q body %q", got[2], body)
	}
}

func TestLocalSecretsRefusalDetails(t *testing.T) {
	var answer func(w http.ResponseWriter)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { answer(w) }))
	defer srv.Close()
	c, _ := New(srv.URL, srv.Client())
	call := func() *Error {
		_, err := c.LocalSecretsEnvironments(context.Background(), "tok")
		e, ok := AsError(err)
		if !ok {
			t.Fatalf("not a refusal: %v", err)
		}
		return e
	}
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "17")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"success":false,"error":"rate_limited","errors":[{"error_code":"rate_limited"}],"message":"Slow down.","data":{"scope":"device"}}`))
	}
	if e := call(); e.Code != "rate_limited" || e.RetryAfter != 17 || e.Scope != "device" || e.NoEnvelope || e.Message != "Slow down." {
		t.Fatalf("%+v", e)
	}
	answer = func(w http.ResponseWriter) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"success":false,"error":"key_missing","message":"x","data":{"keys":["A","B"]}}`))
	}
	if e := call(); e.Code != "key_missing" || strings.Join(e.Keys, ",") != "A,B" || e.NoEnvelope {
		t.Fatalf("%+v", e)
	}
	answer = func(w http.ResponseWriter) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"success":false,"error":"device_recipient_refused","data":{"reason":"equals_platform_recipient"}}`))
	}
	if e := call(); e.Reason != "equals_platform_recipient" {
		t.Fatalf("%+v", e)
	}
	// A face older than the routes: a 404 that is not the services' envelope.
	for _, body := range []string{"", "<html>Not Found</html>", `{"detail":"Not Found"}`} {
		answer = func(w http.ResponseWriter) { w.WriteHeader(404); _, _ = w.Write([]byte(body)) }
		if e := call(); !e.NoEnvelope || e.Status != 404 || e.Code != "" {
			t.Fatalf("%q: %+v", body, e)
		}
	}
	// A Retry-After that is not a small number of seconds is ignored.
	answer = func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT")
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"success":false,"error":"auth_unavailable"}`))
	}
	if e := call(); e.RetryAfter != 0 || e.Code != "auth_unavailable" {
		t.Fatalf("%+v", e)
	}
}
