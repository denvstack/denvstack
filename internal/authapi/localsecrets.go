package authapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// The local secrets routes of the face's cluster service (docs/PROTOCOL.md,
// "Local secrets"; cluster-api 2.486.0 or later). All three take the device
// access token and are answered only to a call that came through this
// computer's DenvStack VPN. No answer holds a plaintext value: the bundle is
// an age file sealed to this device's key.

// LocalSecretsList is the data of GET /api/cluster/local-secrets/environments.
type LocalSecretsList struct {
	OrganizationID   int64                     `json:"organization_id"`
	DeviceID         int64                     `json:"device_id"`
	BundleTTLSeconds int                       `json:"bundle_ttl_seconds"`
	Environments     []LocalSecretsEnvironment `json:"environments"`
}

// LocalSecretsEnvironment is one environment of the list. When Allowed is
// false, Refusal is the code and Message the face's sentence.
type LocalSecretsEnvironment struct {
	ID       string                `json:"id"`
	Slug     string                `json:"slug"`
	Display  string                `json:"display"`
	Allowed  bool                  `json:"allowed"`
	Refusal  string                `json:"refusal"`
	Message  string                `json:"message"`
	Services []LocalSecretsService `json:"services"`
}

// LocalSecretsService is one app of an environment.
type LocalSecretsService struct {
	Service   string `json:"service"`
	Available bool   `json:"available"`
	Refusal   string `json:"refusal"`
	Message   string `json:"message"`
}

// LocalSecretsKeys is the data of GET …/environments/{env}/services/{service}/keys:
// key names only.
type LocalSecretsKeys struct {
	Environment string   `json:"environment"`
	Service     string   `json:"service"`
	Keys        []string `json:"keys"`
	Count       int      `json:"count"`
}

// BundleTimeout is how long the client waits for the bundle call: the face
// runs a short job and answers when it is done (the contract says to allow
// 150 seconds).
const BundleTimeout = 160 * time.Second

// LocalSecretsEnvironments lists the environments and apps this device may
// read, and why not for the others.
func (c *Client) LocalSecretsEnvironments(ctx context.Context, accessToken string) (*LocalSecretsList, error) {
	var env struct {
		Data *LocalSecretsList `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/cluster/local-secrets/environments", nil, "", accessToken, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return nil, fmt.Errorf("unexpected answer from %s", c.base.Host)
	}
	return env.Data, nil
}

// LocalSecretsKeys reads the key names of one app of one environment.
func (c *Client) LocalSecretsKeys(ctx context.Context, accessToken, environment, service string) (*LocalSecretsKeys, error) {
	var env struct {
		Data *LocalSecretsKeys `json:"data"`
	}
	path := "/api/cluster/local-secrets/environments/" + url.PathEscape(environment) +
		"/services/" + url.PathEscape(service) + "/keys"
	if err := c.do(ctx, http.MethodGet, path, nil, "", accessToken, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return nil, fmt.Errorf("unexpected answer from %s", c.base.Host)
	}
	return env.Data, nil
}

// LocalSecretsBundle asks for one bundle and returns the `data` object
// exactly as received (the client caches it byte for byte). keys is ["*"]
// or a list of key names. The body never names a recipient: the face seals
// to the key it holds for this device.
//
// The call is not repeated here: each one is audited and counted by the face.
func (c *Client) LocalSecretsBundle(ctx context.Context, accessToken, environment, service string, keys []string) (json.RawMessage, error) {
	body, _ := json.Marshal(struct {
		Service string   `json:"service"`
		Keys    []string `json:"keys"`
	}{service, keys})
	hc := *c.http
	hc.Timeout = BundleTimeout
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	path := "/api/cluster/environments/" + url.PathEscape(environment) + "/secrets/local-bundle"
	if err := c.doWith(&hc, ctx, http.MethodPost, path, bytes.NewReader(body), "application/json", accessToken, &env); err != nil {
		return nil, err
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil, fmt.Errorf("unexpected answer from %s", c.base.Host)
	}
	return env.Data, nil
}
