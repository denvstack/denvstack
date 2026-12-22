# The device sign-in protocol

_Author: Matew Makhatadze._ · client 0.3.2

What the `denvstack` client expects from a DenvStack face. The server half is the face's
authentication service (auth-api 1.25.0 or later), which answers under `/api/auth/device/`. One
further route, on the face's cluster service, gives the VPN-over-HTTPS settings to a signed-in
device ("VPN-over-HTTPS settings"). This
page describes only what the client depends on; it is written from the client's side and is the
reference the code comments point to.

The flow is OAuth 2.0 device authorisation ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628))
with three additions: the device has its own key pair, it proves it holds that key before the
person approves, and refresh credentials are single use with a narrow grace rule.

## Device key and fingerprint

- The device key is a native [age](https://age-encryption.org) X25519 identity, created on the
  device. Only the public recipient (`age1…`, Bech32) is ever sent.
- The fingerprint is `SHA256:` followed by the unpadded standard base64 of the SHA-256 of the 32
  key bytes inside the recipient. Client and server compute it the same way; the person compares
  the two in the browser and the terminal.

## Routes

| Route | Body | Answer |
|---|---|---|
| `GET /device/client-policy` | none (public) | `data.minimum_client_version`, `data.client_ids` |
| `POST /device/code` | JSON: `client_id` (`denvstack-cli`), `device_name` (up to 100 characters), `os`, `device_recipient`, `client_version`, `key_protector` (`os_keystore` or `passphrase_file`) | RFC 8628 fields plus `device_challenge` |
| `POST /device/token` | form: device-code grant (`grant_type`, `device_code`, `client_id`, `device_proof`) or refresh grant (`grant_type=refresh_token`, `refresh_token`, `client_id`) | `access_token` (10 minutes), `refresh_token`, `device_id`, `organization_id`, `recipient_fingerprint`, `session_expires_at` |
| `GET /device/session` | `Authorization: Bearer <access token>` | `data`: who the device is signed in as (see "Session types") |
| `POST /device/logout` | JSON: `refresh_token` | ends the device session |

The key protector is **declared**: the face records it but cannot verify it
(`key_protector_attested: false`).

The organisation is chosen by the person in the browser at approval; the client does not name
one. Only an Owner, Admin or Developer of that organisation can approve, with a fresh second
factor.

## Proof of possession

`POST /device/code` returns `device_challenge`: an ASCII-armoured age file sealed to the
`device_recipient` the client just sent. Its plaintext is `denvstack-device-proof-v1:` followed by
43 base64url characters (32 random bytes). The client decrypts it with the device key, checks that
shape, and sends the plaintext unchanged as `device_proof` on **every** device-code poll. The
proof is held in memory only; it is never printed, logged or stored.

An answer without `device_challenge` is refused: it comes from a server too old to check
possession. A challenge that does not decrypt or has the wrong shape stops `login` before the
code is shown.

## Error shape

Refusals are JSON. The client reads the code it branches on in this order:

1. the top-level `error`, when it is one of the device-state codes below (the RFC 6749 class is
   then in `oauth_error`);
2. otherwise `errors[0].error_code`, when present (for these refusals `error` is only the RFC
   class: `slow_down` for `rate_limited`, `temporarily_unavailable` for `device_auth_disabled`,
   `invalid_request` for validation codes);
3. otherwise `error`.

An older shape, with the device-state code only in `errors[0].error_code`, reads the same. Raw
JSON is never shown to the person; every code becomes one sentence (`internal/cli/errors.go`).

## Device-state codes

`device_not_found`, `device_revoked`, `device_suspended`, `device_expired`,
`device_session_expired`, `account_inactive`, `developer_profile_mfa_missing`,
`developer_profile_role`, `refresh_replayed`, `possession_failed`, `device_proof_required`,
`client_version_unsupported`.

`client_version_unsupported` carries `details.minimum_client_version`, which the client names.

## Local wipe rules

| Codes | Client action |
|---|---|
| `device_revoked`, `device_expired` | delete the session **and** the device key: a revoked key can never be approved again |
| `device_suspended`, `refresh_replayed`, `device_not_found`, `account_inactive`, `device_session_expired`, `invalid_grant`, `developer_profile_mfa_missing` | delete the session, keep the key: a new browser approval renews the device and clears a suspension |
| `possession_failed`, `device_proof_required`, `client_version_unsupported` | nothing stored yet; stop |
| `developer_profile_role`, `mfa_not_enabled_on_face`, `device_auth_disabled`, `rate_limited` | nothing: the state may come back |

## Refresh grace

Refresh credentials are single use and rotate on every refresh. Presenting a spent credential is
treated as a replay and suspends the device, with one exception: the face accepts exactly one
re-use of the immediately previous credential within 60 seconds and issues a fresh pair. This
covers an answer lost in transit.

The client therefore:

- serialises refreshes (a lock file between processes, a mutex inside one);
- stores the rotated credential before it uses the new access token;
- retries **once**, with the same credential, when a refresh gets no answer (the connection
  broke or timed out, the body was unreadable, or a gateway answered 502/504 without an auth-api
  body);
- never retries a refusal;
- deletes the local session (keeping the key) when the retry is lost too and either attempt may
  have reached the face; keeps it when the request certainly never left the computer (name lookup
  failed, connection refused).

## Session types

`GET /device/session` answers `auth_time` and `exp` as Unix epoch seconds, `mfa_time` as epoch
seconds or `null`, `session_expires_at` as an ISO-8601 UTC string ending in `Z`, and `amr` as a
list of strings. A device session lasts 12 hours from approval; after that `login` again.

## Client policy

Before `login` the client calls `GET /device/client-policy`. It stops when the face answers
`device_auth_disabled` or publishes a `minimum_client_version` above the client's own version
(pre-release and build suffixes are ignored when comparing). Any other answer, such as a 404 from
a server without the route, is not fatal: `client_version` is always sent on `/device/code`, which
enforces the minimum too. `whoami` and `logout` do not ask, so an old client can still sign a
device out.

## VPN-over-HTTPS settings

Since client 0.3.1. The one route outside `/api/auth/device/` that takes the device access token.
It is answered by the face's cluster service (cluster-api 2.477.0 or later), which does not verify
the token itself: it asks the sign-in service on every read, so a revoked or suspended device is
refused at once.

| Route | Request | Answer |
|---|---|---|
| `GET /api/cluster/vpn/device/fallback` | `Authorization: Bearer <access token>` | `data.offered` (boolean) and `data.tcp_fallback`: `transport` (`wss`), `host`, `port`, `path_prefix`, `target` (`<IP>:<port>`), `local_address` (`127.0.0.1`), `local_port`, `mtu`; `null` when the face does not offer the relay |

- It is on the public side of the face: the client needs it before its tunnel exists. The answer
  holds the relay's address only. No device list, no WireGuard endpoint, no key.
- The client refuses a `transport` it does not know and a `local_address` other than `127.0.0.1`,
  and checks every value as it does for values typed by hand.
- Refusals use the cluster service's envelope: the code is the top-level `error`.

| Status | `error` | Client |
|---|---|---|
| 401 | a device-state code (`device_revoked`, `device_suspended`, `device_session_expired`, …) or `invalid_token` | the same sentence and the same local wipe rule as on the sign-in routes |
| 401 | `device_session_required` | no token was sent or it was not a token: sign in |
| 429 | `rate_limited` | wait a minute (30 reads a minute from one address) |
| 503 | `auth_unavailable` | the face could not ask its sign-in service; nothing is stored, try again |
| 503 | `device_auth_disabled`, `vpn_disabled`, `device_read_disabled` | not available on this face; give the values by hand |
| 404 | none | a face older than the route; give the values by hand. The session is kept |

The access token is used for this one request and is never stored; the settings file holds the
values and the face's address, nothing else.

## Transport rules

- HTTPS only; plain `http` is accepted for `localhost`, `127.0.0.1` and `::1` (test fakes).
- The face is a bare origin (no path, query or credentials).
- Every redirect is refused, so a credential is never re-sent to another address.
- The approval address is opened only if it is `https`.
