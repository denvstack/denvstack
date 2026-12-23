package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/denvstack/denvstack/internal/authapi"
	"github.com/denvstack/denvstack/internal/protector"
)

// refusal is one sentence and an exit code for an auth-api error code.
type refusal struct {
	code int
	msg  string
}

// refusals maps auth-api error codes (docs/PROTOCOL.md, "Error shape" and
// "Device-state codes") to one plain sentence each. It is the only place a
// refusal is worded; describeRefusal is the only reader. Every device-state
// code is here (TestEveryDeviceStateCodeHasASentence).
var refusals = map[string]refusal{
	"refresh_replayed":              {ExitDevice, "This device was suspended because its session credential was used twice; ask an organisation admin to check the device, then run `denvstack login` to approve it again."},
	"possession_failed":             {ExitKey, "The face did not accept this device's proof that it holds its key, so the sign-in code was ended; run `denvstack login` again."},
	"device_proof_required":         {ExitError, "The face did not receive this device's proof that it holds its key; run `denvstack login` again, and if it happens again, check for a proxy that alters requests."},
	"client_version_unsupported":    {ExitUnavailable, "This denvstack is too old for this face; install a newer version."},
	"device_proof_unavailable":      {ExitUnavailable, "The face cannot check device keys at the moment, so device sign-in is unavailable; try again later."},
	"expired_token":                 {ExitSignIn, "The sign-in code expired before it was approved; run `denvstack login` again."},
	"access_denied":                 {ExitDenied, "The sign-in request was denied in the browser."},
	"device_revoked":                {ExitDevice, "This device has been revoked, so its key was deleted; `denvstack login` will create a new key."},
	"device_expired":                {ExitDevice, "This device was revoked after 90 days without use, so its key was deleted; `denvstack login` will create a new key."},
	"device_suspended":              {ExitDevice, "This device is suspended (for example after a session credential was used twice); ask an organisation admin if you did not expect this, then run `denvstack login` to approve it again."},
	"device_not_found":              {ExitDevice, "The face no longer knows this device; run `denvstack login`."},
	"account_inactive":              {ExitDevice, "Your account is not active on this face."},
	"device_session_expired":        {ExitSignIn, "The 12-hour device session has ended; run `denvstack login` to approve this device again."},
	"invalid_grant":                 {ExitSignIn, "The stored session is no longer valid; run `denvstack login`."},
	"invalid_token":                 {ExitSignIn, "The face refused the device access token; run `denvstack login`."},
	"developer_profile_mfa_missing": {ExitDenied, "Your account no longer has a second factor, so this device was suspended; enrol two-factor sign-in and run `denvstack login`."},
	"developer_profile_role":        {ExitDenied, "Your role in this device's organisation is no longer Developer, Admin or Owner."},
	"mfa_not_enabled_on_face":       {ExitUnavailable, "Two-factor sign-in is not enabled on this face, so device sign-in is unavailable."},
	"device_auth_disabled":          {ExitUnavailable, "Device sign-in is not switched on for this platform yet."},
	"device_auth_not_configured":    {ExitUnavailable, "Device sign-in is not configured on this face (it has no verification page)."},
	"temporarily_unavailable":       {ExitUnavailable, "Device sign-in is temporarily unavailable on this face."},
	"invalid_client":                {ExitError, "The face does not accept this client (denvstack-cli)."},
	"rate_limited":                  {ExitRateLimited, "The face is limiting requests from this address; wait a minute and try again."},
	"slow_down":                     {ExitRateLimited, "The face is limiting requests from this address; wait a minute and try again."},
	"invalid_device_name":           {ExitUsage, "The face refused the device name; choose another with --device-name."},
	"invalid_device_recipient":      {ExitError, "The face refused this device's public key."},
	"invalid_os":                    {ExitError, "The face refused the operating-system name this client sent."},
	"invalid_client_version":        {ExitError, "The face refused this client's version string."},
	"invalid_key_protector":         {ExitError, "The face refused the declared key protector."},
	"invalid_request":               {ExitError, "The face refused the request as malformed."},
	"unsupported_grant_type":        {ExitError, "The face does not support this grant type."},
	// GET /api/cluster/vpn/device/fallback (docs/PROTOCOL.md, "VPN-over-HTTPS settings").
	"device_session_required": {ExitSignIn, "The face did not receive this device's session; run `denvstack login`."},
	"vpn_disabled":            {ExitUnavailable, "The VPN is not switched on for this face."},
	"device_read_disabled":    {ExitUnavailable, "This face does not give the VPN-over-HTTPS settings to a device sign-in; give them with `denvstack vpn https configure --from-file` or the flags."},
	"auth_unavailable":        {ExitUnavailable, "The face could not check this device's session just now; try again in a minute."},
	// The unified device (docs/PROTOCOL.md, "Unified device"): POST /device/code.
	"invalid_wg_public_key":    {ExitError, "The face refused this computer's VPN key as malformed; run `denvstack logout --forget-device`, then `denvstack login`."},
	"invalid_ssh_public_key":   {ExitError, "The face refused this computer's Git SSH key as malformed; run `denvstack logout --forget-device`, then `denvstack login`."},
	"unsupported_ssh_key_type": {ExitError, "The face accepts only ed25519 SSH keys (plain or on a security key)."},
	// POST /api/cluster/developer-devices/enrol and GET …/config.
	"unexpected_body":            {ExitError, "The face refused the request because it carried a body; this is a fault in this client, please report it."},
	"passkey_approval_required":  {ExitDenied, "This computer was not approved with a passkey, which the VPN key and the Git key need; run `denvstack login` and approve with a passkey."},
	"approval_required":          {ExitSignIn, "The face removed this computer's VPN peer and Git key, so it must be approved again; run `denvstack login` (it makes a new VPN key) and approve with a passkey."},
	"no_device_keys":             {ExitUsage, "This device registered neither a VPN key nor a Git SSH key; run `denvstack login` without --secrets-only."},
	"unified_device_not_enabled": {ExitUnavailable, "This face's sign-in service does not register VPN or Git keys (the feature is switched off); the secrets sign-in is unaffected."},
	"developer_devices_disabled": {ExitUnavailable, "This face does not set up a VPN or a Git key for a device sign-in (the feature is switched off); nothing was changed and the secrets sign-in is unaffected."},
	"not_enrolled":               {ExitUsage, "This device has no VPN peer and no Git key on the face yet; run `denvstack vpn setup` or `denvstack ssh setup`."},
}

// explain turns an error into an exit code and one sentence.
func (a *app) explain(ctx context.Context, err error) (int, string) {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code, ee.msg
	}
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return ExitInterrupted, "Cancelled."
	}
	if errors.Is(err, protector.ErrUnlock) {
		return ExitKey, "The device key could not be unlocked (wrong passphrase, or the key store refused)."
	}
	if errors.Is(err, protector.ErrNotFound) {
		return ExitKey, "The device key is missing; run `denvstack logout --forget-device`, then `denvstack login`."
	}
	if e, ok := authapi.AsError(err); ok {
		return describeRefusal(e)
	}
	return ExitError, err.Error()
}

// describeRefusal is the one function that turns an auth-api refusal into an
// exit code and a sentence. It never shows the raw answer.
func describeRefusal(e *authapi.Error) (int, string) {
	if e.Code == "client_version_unsupported" && e.MinimumClientVersion != "" {
		return ExitUnavailable, fmt.Sprintf("This denvstack (%s) is too old; version %s or later is needed.", Version, e.MinimumClientVersion)
	}
	if e.Code == "approval_required" && plainWord(e.RemovedReason) {
		r := refusals[e.Code]
		return r.code, strings.Replace(r.msg, "so it must", "(reason: "+strings.ReplaceAll(e.RemovedReason, "_", " ")+"), so it must", 1)
	}
	if r, ok := refusals[e.Code]; ok {
		return r.code, r.msg
	}
	if r, ok := refusals[e.OAuthError]; ok && e.Code == "" {
		return r.code, r.msg
	}
	if e.Code != "" {
		return ExitError, fmt.Sprintf("The face refused the request (HTTP %d, %s).", e.Status, e.Code)
	}
	return ExitError, fmt.Sprintf("The face answered HTTP %d.", e.Status)
}

// Codes after which the local session (refresh credential) is wiped.
var wipeSession = map[string]bool{
	"device_suspended":              true,
	"refresh_replayed":              true,
	"device_not_found":              true,
	"account_inactive":              true,
	"device_session_expired":        true,
	"invalid_grant":                 true,
	"developer_profile_mfa_missing": true,
}

// Codes after which the device key itself is useless (a revoked key cannot be
// approved again) and is deleted.
var wipeDevice = map[string]bool{
	"device_revoked": true,
	"device_expired": true,
}

// Sentences of `denvstack vpn https` (docs/VPN_OVER_HTTPS.md).
const (
	msgVPNNotConfigured = "VPN over HTTPS is not configured on this computer; run `denvstack login` and then `denvstack vpn https configure` to read the settings from your face, or give `configure` the values your DenvStack VPN page shows (see `denvstack vpn https configure --help`)."
	msgVPNNotOffered    = "This face does not offer VPN over HTTPS."
	msgVPNNoRoute       = "This face does not give the VPN-over-HTTPS settings to a device sign-in yet; give them with `denvstack vpn https configure --from-file` or the flags (your DenvStack VPN page shows the values)."
	msgVPNForeign       = "A start helper from the DenvStack website (it runs wstunnel) is already installed under the same name; remove it first (the website's VPN page says how), then run this again."
	msgVPNNoManager     = "this system has no per-user service manager (systemd --user), so the worker was started for this session only and will not start at logon"
)

func msgVPNPortBusy(listen string) string {
	return fmt.Sprintf("UDP %s is already in use, most likely by another VPN-over-HTTPS helper (for example the wstunnel started by the website's start helper) or by a second `denvstack vpn https`; stop that one first, or choose another port with --listen and set the same Endpoint in the WireGuard profile.", listen)
}

func msgVPNReminder(listen string, mtu int) string {
	return fmt.Sprintf("The WireGuard profile for this route needs `Endpoint = %s` and `MTU = %d`.", listen, mtu)
}

// plainWord reports whether s is a short code of lower-case letters, digits
// and underscores: the only shape of server text that is shown as it came.
func plainWord(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
