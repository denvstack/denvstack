# The device sign-in protocol

_Author: Matew Makhatadze._ · client 0.5.0

What the `denvstack` client expects from a DenvStack face. The server half is the face's
authentication service (auth-api 1.25.0 or later), which answers under `/api/auth/device/`. One
further route, on the face's cluster service, gives the VPN-over-HTTPS settings to a signed-in
device ("VPN-over-HTTPS settings"). "Unified device" describes what auth-api 1.52.0 and
cluster-api 2.484.0 add for a device that also registers a VPN key and a Git SSH key; the client
implements it from 0.4.0. This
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
| `device_revoked`, `device_expired` | delete the session **and** the device key: a revoked key can never be approved again. From 0.4.0 the WireGuard and SSH private keys, the written VPN configuration and the SSH host entry are deleted with it ("Unified device") |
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

## Unified device

Implemented by the client from 0.4.0 (`denvstack login`, `vpn setup`, `vpn status`, `ssh setup`,
`ssh status`; user guide: [DEVELOPER_DEVICE.md](DEVELOPER_DEVICE.md)). Servers: auth-api 1.52.0
(`DEVICE_UNIFIED_ENABLED`) and cluster-api 2.484.0 (`DEVELOPER_DEVICES_ENABLED`). Both settings
are **on for one face (`https://dev.denvstack.com`) since 2026-12-22** and off on every
other face, so a client must still work against a face that ignores all of this. Client 0.5.0
(built from source before the release) ran this contract against that face on 2026-12-23:
sign-in with the three keys, `enrol`, `config`, the revoke and the `wg_key_retired` refusal
(user guide, "What has been tested"). Before that it had been tested against a fake face only.
Client 0.3.2 sends none of these fields and calls none of these routes.

One `denvstack login` may register three things: the secrets key (the age recipient, as today),
a **VPN key** (WireGuard) and a **Git SSH key**. The client makes all three key pairs on the
device and sends public keys only. A private key never leaves the device, and no route accepts or
returns one.

### Registration: two optional fields on `POST /device/code`

| Field | Rule (the face refuses anything else) |
|---|---|
| `wg_public_key` | a WireGuard public key: exactly 44 characters of standard base64 ending in one `=`, decoding to 32 bytes, canonical (it re-encodes to the same text), not all zero |
| `ssh_public_key` | one OpenSSH public key line, `ssh-ed25519 <base64> [comment]` or `sk-ssh-ed25519@openssh.com <base64> [comment]`. No other key type, no certificate, no options before the type. The face drops the comment |

Either, both or neither may be sent. Refusals are 400 with `error` = `invalid_request` and the
code in `errors[0].error_code`:

| Code | Meaning |
|---|---|
| `invalid_wg_public_key` | not a WireGuard public key by the rule above |
| `invalid_ssh_public_key` | not one well-formed key line (wrong length, inner type differs from the outer, trailing bytes, private key material) |
| `unsupported_ssh_key_type` | a well-formed key of another type (RSA, ECDSA, DSA, a certificate) |

The 200 answer gains, **only when the face accepted the keys**:

```json
"unified_device": {"registers": ["secrets", "vpn", "git_ssh"],
                   "wg_fingerprint": "SHA256:…", "ssh_fingerprint": "SHA256:…",
                   "ssh_key_type": "ssh-ed25519", "passkey_required": true}
```

- `registers` always starts with `secrets`; `vpn` is there when the WireGuard key was accepted,
  `git_ssh` when the SSH key was.
- **A client that sent a key and finds no `unified_device` in the answer must treat the key as
  not registered** (the setting is off, or the face is older) and must not tell the person that
  the VPN or Git was set up. The sign-in itself continues as before.
- Fingerprints, which the client prints so the person can compare them with the browser:
  WireGuard is `SHA256:` + the unpadded standard base64 of the SHA-256 of the 32 key bytes; SSH is
  exactly what `ssh-keygen -lf` prints (`SHA256:` + the unpadded base64 of the SHA-256 of the key
  blob).
- `passkey_required: true` means the browser approval will ask for a passkey. The client should
  say so before the person opens the page.

### Approval

Nothing changes for the client's polling. In the browser, a request that carries a VPN key or an
SSH key is approved only with a **passkey** used just now; an authenticator code is not enough.
A person with no passkey cannot approve it (the browser says so and the request stays pending
until it expires or is denied). The same key on another account's live device is refused in the
browser (`device_key_in_use`). The client sees these only as `authorization_pending`, then
`expired_token` or `access_denied`.

The token answer and `GET /device/session` gain, when the device carries extra keys:

```json
"unified_device": {"registers": ["secrets", "vpn", "git_ssh"],
                   "wg_fingerprint": "SHA256:…", "ssh_fingerprint": "SHA256:…",
                   "ssh_key_type": "ssh-ed25519", "passkey_approved": true,
                   "keys_approved_at": "2026-12-22T09:00:00Z"}
```

`passkey_approved` must be true before the next step can succeed.

### Enrolment: the VPN peer and the Git key

After a successful sign-in whose answer has `unified_device`, the client calls the face's cluster
service. Both routes take `Authorization: Bearer <access token>` (the device access token, as on
"VPN-over-HTTPS settings"), are on the public side of the face and answer `Cache-Control:
no-store`. The cluster service asks the sign-in service on every call.

| Route | Request | Answer |
|---|---|---|
| `POST /api/cluster/developer-devices/enrol` | **no body** (any body is refused: the keys are the ones approved in the browser, never ones sent here) | 200, `data` below. Creates or confirms the VPN peer and the Git key; safe to repeat |
| `GET /api/cluster/developer-devices/config` | none | 200, the same `data`, read only; 404 `not_enrolled` before the first `enrol` |

```json
{"developer_device_id": 7, "registers": ["secrets", "vpn", "git_ssh"], "complete": true,
 "vpn": {"state": "active", "device_id": "dev_…", "address": "100.72.0.10",
         "server_public_key": "…=", "endpoint": "vpn.example.com:51821",
         "endpoints": [{"kind": "standard", "protocol": "udp", "host": "vpn.example.com",
                        "port": 51821, "endpoint": "vpn.example.com:51821"}],
         "endpoint_public_address": null, "allowed_ips": ["198.51.100.0/24"], "dns": [],
         "mtu": 1380, "test": false, "fingerprint": "SHA256:…"},
 "git_ssh": {"state": "active", "host": "git.example.com", "port": 2222, "user": "git",
             "expires_at": "2027-03-22T09:00:00Z", "fingerprint": "SHA256:…",
             "key_type": "ssh-ed25519"}}
```

- `vpn` holds every WireGuard parameter except the private key, which the client adds from its
  own store: `[Interface] Address = address`, `MTU = mtu`, `DNS = dns` when not empty;
  `[Peer] PublicKey = server_public_key`, `Endpoint = endpoint`, `AllowedIPs = allowed_ips`.
  `endpoints` may list further entries of kind `restricted_udp` (same host and keys, another
  port). `tcp_fallback`, when present, has the shape of "VPN-over-HTTPS settings".
- `vpn.test: false` on a face that is still testing its customer VPN means the peer is recorded
  but not applied yet; the client should say that the connection may not come up until the
  platform enables it.
- `git_ssh`: the key is on the person's Git account until `expires_at`. The client writes an SSH
  host entry for `host`, `port`, `user`. **The SSH listener on that port is not in service on any
  face on 2026-12-23**, so a connection attempt fails until it is; the registration is still
  correct.
- The two parts succeed or fail separately. `complete` is true when each of the two parts is
  `active` or `not_requested`.

**Two optional fields** (cluster service 2.487.0). Each is present only when the face's operator
has configured it; no face has on 2026-12-23, and an older face never sends either. A client must
work without both.

```json
{"vpn":     {"state": "active", "probe": {"host": "198.51.100.20", "port": 443, "protocol": "tcp"}},
 "git_ssh": {"state": "active", "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI…"]}}
```

- `vpn.probe`, only beside `vpn.state: active`: `host` is an IPv4 address inside `allowed_ips`
  that answers on TCP `port` **only through the tunnel**; `protocol` is always `"tcp"`. A TCP
  connection to it that succeeds while the tunnel is up shows that data flows, which a completed
  handshake alone does not. The face refuses to send a public address, a name, an address outside
  the ranges this device routes, or another device's address; the client checks the same before
  it connects (an IPv4 address inside `allowed_ips`, a port from 1 to 65535, `protocol` equal to
  `tcp`) and ignores the field otherwise. The client opens and closes the connection and sends
  nothing.
- `git_ssh.host_keys`, wherever `git_ssh.host` is present: the SSH **public host keys** of
  `host`:`port`, each a string `"<type> <base64>"` in OpenSSH form with no host name and no
  comment; `<type>` is `ssh-ed25519`, `ssh-rsa` or `ecdsa-sha2-nistp256` / `384` / `521`; at most
  eight. They are what the face's operator recorded, not something the face read from the Git
  host at the time of the call. The client may write them to `known_hosts` for `[host]:port` and
  refuse any other key. When the list is absent the first connection asks the person to confirm
  the key, as before.

| `vpn.state` | Client |
|---|---|
| `active` | write the configuration |
| `not_requested` | this device registered no VPN key |
| `not_enabled` | the face has no customer VPN |
| `refused` | `vpn.error` says why: `vpn_device_limit` (the person already has the maximum number of VPN devices), `vpn_suspended`, `rate_limited` (try later), `wg_key_in_use` (the key is on another VPN device), `wg_key_retired` (this key was removed before: make a new key pair and sign in again), `invalid_wg_public_key` |
| `not_enrolled` | (`config` only) the peer is gone; call `enrol` |

| `git_ssh.state` | Client |
|---|---|
| `active` | write the host entry |
| `not_requested` | this device registered no SSH key |
| `not_configured` | the face has no Git service for this |
| `no_gitlab_account` | the person has no Git account on the face yet |
| `expired` | (`error: approval_expired`) the approval is older than the key lifetime: sign in again |
| `refused` | `error: ssh_key_in_use_elsewhere`: another Git account holds this key; make a new one |
| `unavailable` | the Git service did not answer; call `enrol` again later |

Refusals of the whole call use the cluster service's envelope (the code is the top-level `error`,
also `errors[0].error_code`):

| Status | `error` | Client |
|---|---|---|
| 401 | a device-state code or `invalid_token` | the same sentence and the same local wipe rule as on the sign-in routes |
| 401 | `device_session_required` | no token was sent: sign in |
| 400 | `unexpected_body` | a client fault: `enrol` takes no body |
| 403 | `passkey_approval_required` | the device was not approved with a passkey: sign in again and approve with a passkey |
| 409 | `approval_required` (`data.removed_reason`) | the peer and the key were removed (revoked, lapsed, role changed, two-factor reset): sign in again. If the VPN part then answers `wg_key_retired`, make a new WireGuard key first |
| 409 | `no_device_keys` | this device registered neither key |
| 409 | `unified_device_not_enabled` | the face's sign-in service has the feature off |
| 404 | `not_enrolled` | (`config`) call `enrol` |
| 429 | `rate_limited` (`Retry-After`) | wait (20 calls a minute from one address) |
| 503 | `auth_unavailable`, `device_auth_disabled` (`Retry-After: 30`) | the face could not ask its sign-in service; nothing was created, try again |
| 503 | `developer_devices_disabled` | not available on this face; nothing is set up, the secrets sign-in is unaffected |
| 404 | none | a face older than the route; the same |

### Removal

One revoke removes everything: the device, its VPN peer and its Git key. The same happens when
the device is unused for 90 days, the person leaves the organisation or drops below Developer, or
their two-factor sign-in is reset. The face does this on its own; there is no client call. The
client learns it from the device-state codes it already handles, and from `approval_required` or
a `not_enrolled` part on its next read.

Rules the client must keep:

- After a removal a **new WireGuard key pair** is needed: the face never accepts a removed VPN
  key again (`wg_key_retired`). The SSH key and the age key follow the existing rule (a revoked
  device key is deleted, "Local wipe rules").
- When the local wipe rules delete the device key, delete the WireGuard and SSH private keys and
  the written VPN configuration and SSH host entry with it.
- The same computer signed in for two organisations sends the **same** WireGuard and SSH public
  keys both times: the face keeps one peer and one Git key for both, and removes them only when
  the last of the two devices ends.

### What the client does (0.4.0)

- **Keys reach the disk only when the face registered them.** `login` makes a new WireGuard key
  pair and a new SSH key pair in memory, sends the public halves, and stores a private half only
  when the answer of `/device/code` lists its part in `unified_device.registers`. With no
  `unified_device` in the answer nothing is stored, `~/.ssh` is not touched, and the sign-in ends
  with a sentence saying that no VPN key and no Git key were registered. `login --secrets-only`
  sends neither field.
- **A fingerprint in an answer must be this computer's.** `wg_fingerprint` and `ssh_fingerprint`
  in the code answer, the token answer and the enrolment answer are compared with the local
  keys; on a difference nothing is stored or written and the client says so.
- **When the WireGuard key is replaced.** The contract says a removed VPN key is never accepted
  again but does not list which answers mean "removed". The client deletes its WireGuard key (and
  the written configuration), so that the next `login` makes a new one, on: every code of the
  first row of "Local wipe rules"; `device_suspended`, `refresh_replayed`, `device_not_found`,
  `account_inactive` and `developer_profile_mfa_missing` (the face removes the peer of a device
  that is not usable); `approval_required`; the VPN part's `wg_key_retired`, `wg_key_in_use` and
  `invalid_wg_public_key`; and a new approval that carried no VPN key on a face that answers
  `unified_device`. It keeps the key on `device_session_expired` and `invalid_grant` (the
  ordinary end of a session) and on `developer_profile_role`.
- **When the SSH key is replaced.** With the device key (first row of "Local wipe rules"), and
  on the Git part's `ssh_key_in_use_elsewhere`.
- **`enrol` and `config`.** `vpn setup` and `ssh setup` call `enrol` (no body); `vpn status` and
  `ssh status` call `config` and never `enrol`. A 404 without the code `not_enrolled` is a face
  older than the routes.
- **Every value is checked before it is written.** The WireGuard parameters must be a key, IP
  addresses, IP ranges, a `host:port` and an MTU between 576 and 1500; the Git `host`, `port` and
  `user` must be a host name, a port and a plain user name. Anything else stops the command, so
  an answer cannot add a line to the WireGuard configuration or to `~/.ssh/config`.
- `removed_reason` is shown only when it is a short code of lower-case letters, digits and
  underscores; no other server text is shown.

- **The two optional fields (client 0.5.0).** `vpn.probe`: `vpn status` connects to it instead
  of the resolver when it has the shape above, and ignores it otherwise; when the tunnel is on
  and the probe does not answer it suggests `--variant restricted`, then `--variant https`.
  `git_ssh.host_keys`: `ssh setup` writes them to `~/.ssh/denvstack_<face>_known_hosts` (mode
  0600) as `[host]:port <type> <base64>` and adds to the managed block
  `UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2 <that file>` and
  `StrictHostKeyChecking yes`; the person's own `known_hosts` is never written. A line of
  another shape (a comment, an option, a marker, a host name, another key type, more than
  eight) stops `ssh setup` with nothing written. The file is deleted whenever the block is.

### Gaps in the contract (found while building the client)

- **No handshake fact.** Whether the face has seen a handshake from this device is not in the
  answer. (The address to test the tunnel with and the SSH host keys, both listed here before,
  are in the contract since cluster service 2.487.0: `vpn.probe` and `git_ssh.host_keys` above.)
- **`vpn.endpoints` kinds.** Only `standard` and `restricted_udp` are named; the client uses the
  entry of kind `restricted_udp` for `--variant restricted` and ignores other kinds.

## Local secrets

_Author: Matew Makhatadze._ Server half: the face's cluster service, cluster-api **2.486.0** or
later, off by default on every face (`LOCAL_SECRETS_ENABLED`). This is the contract for
`denvstack secrets list / keys / run / wipe`, which the client implements from 0.5.0
("What the client does (0.5.0)" below; user guide [LOCAL_SECRETS.md](LOCAL_SECRETS.md)). Server
doc: cluster-api `docs/LOCAL_SECRETS_DELIVERY.md`.

A signed-in device asks for the secrets of **one app** of **one environment**. The face answers
with a **bundle**: an age file sealed to this device's key and to nothing else. The face never
sends a plaintext value and keeps no copy of a bundle.

### Requirements on the device

- A device session (`Authorization: Bearer <access token>`, the token of "Routes"). No cookie.
- The device was approved **with a passkey** and has its VPN set up ("Unified device":
  `denvstack vpn`, a `vpn` part in state `active`).
- **Every call goes through the DenvStack VPN of this computer.** A call from outside the tunnel,
  through another person's tunnel or through the tunnel of another of the person's computers is
  refused. The client sends no header for this; the face sees where the call came from.

### Routes

All on the face origin, JSON, standard envelope (`success`, `message`, `data`), `Cache-Control:
no-store`. Path segments are URL-escaped (an environment id contains `:`).

| Method + path | Body | `data` |
|---|---|---|
| `GET /api/cluster/local-secrets/environments` | none | `{organization_id, device_id, bundle_ttl_seconds, environments: [{id, slug, display, allowed, refusal, message, services: [{service, available, refusal, ...}]}]}` |
| `GET /api/cluster/local-secrets/environments/{env_id}/services/{service}/keys` | none | `{environment, service, keys: [names], count}` |
| `POST /api/cluster/environments/{env_id}/secrets/local-bundle` | `{"service": "<app>", "keys": ["*"]}` | the bundle answer below |

- The list holds the environments of the device's organisation that the person may see. An
  environment with `allowed: false` carries the `refusal` code and a sentence and no services; a
  service with `available: false` carries its own `refusal`. Read unknown fields leniently.
- Body of the bundle call: `service` (required), `keys` (optional; `["*"]` = all, the default, or
  a list of key names, at most 500), `device_id` (optional; if sent it must be this session's
  device). **Any other field is refused** (`invalid_request`), a recipient in particular: the
  face seals to the key it holds for the device and takes none from the client.
- The bundle call runs a short job on the face and answers when it is done: allow **150 s** for
  the response. It is not idempotent in effect (each call is audited and counted), so do not
  retry it automatically except after `Retry-After`.

### The bundle answer

```json
{
  "bundle_id": "lsb_…",
  "format": "age-armor/v1+json",
  "bundle": "-----BEGIN AGE ENCRYPTED FILE-----\n…\n-----END AGE ENCRYPTED FILE-----\n",
  "environment": "customer:15:staging",
  "service": "shop-api",
  "names": ["API_KEY", "DB_PASSWORD"],
  "count": 2,
  "issued_at": "2026-12-22T10:00:00Z",
  "not_after": "2026-12-22T18:00:00Z",
  "device_id": 7,
  "recipient_fingerprint": "SHA256:…",
  "one_use": true
}
```

`bundle` is an ASCII-armoured age v1 file with **exactly one** recipient stanza, of type
`X25519`: this device's key ("Device key and fingerprint"). The client:

1. refuses any `format` other than `age-armor/v1+json`;
2. checks `recipient_fingerprint` equals the fingerprint of its own device key, and refuses the
   bundle otherwise;
3. decrypts with the device's age identity (the key in the system keyring), in memory;
4. parses the plaintext as JSON:

   ```json
   {"v": 1, "type": "denvstack-local-secrets-bundle", "bundle_id": "lsb_…",
    "environment": "customer:15:staging", "service": "shop-api",
    "issued_at": "…", "not_after": "…", "device_id": 7,
    "names": ["API_KEY", "DB_PASSWORD"],
    "values": {"API_KEY": "…", "DB_PASSWORD": "…"}}
   ```

5. refuses it unless `v` is `1`, `type` is that string, and `bundle_id`, `environment`,
   `service`, `device_id` and `not_after` equal the outer answer's (and what was asked);
6. uses `values` as the environment of the child process (`secrets run`).

Every value is a string. A value that is not a string in the app's file arrives as its compact
JSON text (`8080`, `true`, `{"a":1}`); a null as the empty string. Key names match
`[A-Za-z_][A-Za-z0-9_.-]*`; a name that is not a valid environment variable name on the platform
is skipped with a warning that names the key, never its value.

`one_use` means the face answers a bundle once and keeps nothing: there is no route to fetch
`bundle_id` again. A new call makes a new bundle.

### Lifetimes

| Thing | Lifetime |
|---|---|
| Bundle (`not_after`) | 8 hours from issue (`bundle_ttl_seconds`), and never later than the end of the device session |
| Access token | as in "Routes" (minutes); the face checks the device with the sign-in service on **every** call, so a revoke takes effect on the next call |

`not_after` is kept by the honest client only: after it the client must not open the bundle.

### Cache rules

- Cache **only the sealed `bundle`** and the outer answer's fields, exactly as received. Never a
  plaintext value, never the decrypted JSON, not in a file, a log, `--debug` output or a crash
  report.
- Where: the user's cache directory (`~/.cache/denvstack`, `%LOCALAPPDATA%\denvstack`; the
  platform's equivalent elsewhere), directory mode 700, files mode 600, one file per
  face + environment + service + key set.
- Use a cached bundle only while now < `not_after` and the device session is still the one it was
  issued for (`device_id`, face). Delete expired bundles at the start of every run.
- `secrets run` may use a valid cached bundle without a call. `secrets list` always calls.
- A cached bundle is not proof of access: when a call is made and refused with a wipe code below,
  the cache goes even if a bundle in it has not expired.

### Wipe rules

"Wipe" = delete every cached bundle of that face (and, when the client keeps a list of files it
exported, those files).

| Trigger | Action |
|---|---|
| `denvstack secrets wipe` | wipe every face |
| `denvstack logout` | wipe that face, then the existing sign-out |
| `device_revoked`, `device_expired` from **any** route | wipe, then the existing rule (session and device key deleted) |
| `developer_profile_role`, `developer_profile_mfa_missing` from any route | wipe (this is in addition to "Local wipe rules", where `developer_profile_role` deletes nothing else) |
| `device_suspended`, `device_not_found`, `account_inactive`, `device_session_expired`, `refresh_replayed`, `invalid_token` on a local-secrets route | wipe, then the existing rule |
| `passkey_approval_required`, `device_recipient_refused` | wipe: this device may not hold bundles |
| any other code below | no wipe |

### Refusals

Same error shape as the rest of this page ("Error shape"); the code is in `error` and in
`errors[0].error_code`, with one sentence in `message`. The client shows its own sentence per
code and never raw JSON.

| HTTP | Code | Meaning | Client |
|---|---|---|---|
| 503 | `local_secrets_disabled`, `origin_stamp_unconfirmed`, `developer_devices_disabled` | not available on this face | say so; stop |
| 404 | none (no JSON envelope) | a face older than the routes | the same |
| 503 | `auth_unavailable`, `device_auth_disabled`, `vpn_origin_unavailable`, `device_recipient_unverifiable`, `local_secrets_unavailable` (`Retry-After: 30`) | the face could not check something; nothing was delivered | try again later; a valid cached bundle may still be used |
| 401 | `device_session_required`, `invalid_token` | no or unusable device token | refresh once, else `denvstack login` |
| 401 | the device-state codes (`device_revoked`, `device_suspended`, `device_expired`, `device_session_expired`, `account_inactive`, `developer_profile_role`, `developer_profile_mfa_missing`, `mfa_not_enabled_on_face`) | the sign-in service's word on the device | "Wipe rules", then "Local wipe rules" |
| 403 | `passkey_approval_required` | the device was approved without a passkey | `denvstack login`, approve with a passkey |
| 403 | `vpn_required` | the call did not come through the DenvStack VPN | **"Connect the DenvStack VPN on this computer and try again."** |
| 403 | `vpn_device_unknown` | the tunnel address is not an active VPN device | `denvstack vpn`, then connect |
| 403 | `vpn_identity_mismatch` | the tunnel belongs to another person | connect your own VPN |
| 403 | `vpn_device_mismatch` | the tunnel belongs to another of your computers | connect the VPN on this computer |
| 409 | `device_not_enrolled` | no VPN registered for this device | `denvstack vpn` |
| 404 | `environment_not_found` | no such environment for this organisation | check the name (`secrets list`) |
| 403 | `no_environment_grant` | no grant on the environment (an Owner or Admin needs none on a face with sign-in service 1.53.0 and cluster service 2.487.0 or later; on an older face they need one too) | ask an Owner or Admin |
| 409 | `production_environment`, `protected_environment`, `production_branch` | never delivered to a computer | say so; do not offer a retry |
| 409 | `self_managed_not_supported`, `customer_datacentre_not_supported`, `datacentre_unverifiable` | the environment is not on the platform's own hosting | say so |
| 409 | `environment_not_encrypted` | secret encryption is off for the environment | an Owner or Admin turns it on |
| 409 | `environment_retired`, `namespace_not_ready`, `app_branch_unknown` | the environment or app is not in a state to deliver | say so |
| 404 | `service_unknown`, `service_has_no_secrets` | no such app, or it has no secrets | check the name |
| 404 | `key_missing` (`data.keys`) | an asked key is not there | name the keys |
| 400 | `invalid_request`, `device_mismatch` | malformed call | a client bug: report it |
| 409 | `device_recipient_refused` (`data.reason`) | this device's key cannot receive secrets | `denvstack login` registers a new key |
| 409 | `recipient_mismatch`, `editor_key_absent`, `editor_image_unset`, `editor_image_outdated`, `config_repo_not_provisioned` and other 409 codes | the face is not set up to deliver for this environment | show `message`; contact support |
| 409 | `bundle_in_progress` | a bundle for this app is being made for this device | wait a few seconds |
| 429 | `rate_limited` (`Retry-After`, `data.scope` `address` or `device`) | 30 calls a minute per address; 6 bundles a minute and 60 an hour per device | wait `Retry-After` |
| 504 | `bundle_timeout` | the job did not finish in time | try once more |
| 502 | `export_failed`, `bundle_check_failed`, `config_repo_unreachable` | the face could not make a bundle it trusts; nothing was delivered | try later; report if it persists |

An unknown code is shown with the face's `message` and causes no wipe.

### What the client does (0.5.0)

Where the contract leaves a choice, client 0.5.0 makes these. None changes a rule above.

- **The cache comes first.** `secrets run` uses a stored bundle that is still valid without any
  call, so it works without the VPN until `not_after`. `--fresh` asks for a new bundle; if the
  face then answers one of the "try again" 503 codes (`auth_unavailable`, `device_auth_disabled`,
  `vpn_origin_unavailable`, `device_recipient_unverifiable`, `local_secrets_unavailable`), the
  stored bundle is used and a line says so. A stored bundle for all keys also serves `--only`.
  Every check of "The bundle answer" runs again each time a stored bundle is used.
- **The VPN is checked locally first.** Before a call the client requires that a network
  interface holds the address of `vpn.address` and otherwise stops with exit code 9, without
  calling. This is a convenience; the face's own check is the rule.
- **`--env` takes a name or an id.** A value containing `:` is sent as the environment id as it
  is; any other value is looked up in the list (`id`, `slug`, `display`), which costs one call.
- **`invalid_token` is retried once** with a newly refreshed access token; a second one deletes
  the face's stored bundles and tells the person to run `denvstack login`. The stored session is
  not deleted (the existing rules delete nothing on `invalid_token`).
- **Wipe codes wipe from any route.** The codes that the wipe table limits to "a local-secrets
  route" delete the face's bundles whichever route answered them. A sign-in to another face
  deletes the former face's bundles too.
- **`device_recipient_refused`.** `denvstack login` keeps an existing device key, so the client
  tells the person to run `denvstack logout --forget-device` and then `denvstack login`.
- **Names and values.** A key is set as a variable when its name is letters, digits, `_`, `.`
  or `-` and does not start with a digit, and its value holds no NUL byte; others are skipped
  with a line naming them. Names starting with `LD_` or `DYLD_` are never set. A name that is
  already set on the computer: the delivered value wins by default (`--clash secret|keep|fail`).
- **The command.** Looked up with the computer's own `PATH` before anything is fetched; one
  process, no shell; its exit code is returned (128 + n for signal n on Unix; 127 not found, 126
  not startable). `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2` are passed on,
  except keyboard signals while the client is in the terminal's foreground group (the terminal
  already delivers those to the command).
- **A message of the list is shown as text only.** For a refusal code the client does not know,
  the face's `message` is shown with control characters removed and cut to a line.
- **No export list.** The client exports no file, so the "exported files" clause of the wipe
  rules has nothing to act on.

### Not in this contract

Writing values to a plaintext file (`.env` export) is an open decision on the platform side. The
face has no export permission and no route to report an export; a client must not ship an export
command on the strength of this page.

## Transport rules

- HTTPS only; plain `http` is accepted for `localhost`, `127.0.0.1` and `::1` (test fakes).
- The face is a bare origin (no path, query or credentials).
- Every redirect is refused, so a credential is never re-sent to another address.
- The approval address is opened only if it is `https`.
