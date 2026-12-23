# denvstack P1: design to code

_Author: Matew Makhatadze._ · client 0.5.0

How phase P1 ("identity") of the DenvStack developer client maps onto this code, and where the
client makes a choice the protocol leaves open. The protocol itself (routes, error shape, proof of
possession, refresh grace, client policy) is described in [PROTOCOL.md](PROTOCOL.md); this page
does not repeat it.

## Phases

| Phase | Scope | State |
|---|---|---|
| P1 "identity" | sign a device in through the browser, show who it is, sign out | this code |
| P2 | `secrets list\|keys\|run\|wipe`: fetch secrets sealed to the device key, cache them sealed, inject them into a process | built in 0.5.0 (`internal/cli/secrets*.go`, `internal/secretbundle`); off on every face. See [LOCAL_SECRETS.md](LOCAL_SECRETS.md) |
| P3 | hardware key protectors (YubiKey, TPM, Secure Enclave), `secrets export` with guards, `hooks install` | not built; `secrets export` waits for an owner decision |

## Packages

| Package | Responsibility | Protocol section |
|---|---|---|
| `cmd/denvstack` | `main`: Ctrl-C handling, exit code | — |
| `internal/cli` | commands, flags, exit codes, one-sentence refusals, local wipe rules | Error shape, Local wipe rules |
| `internal/authapi` | HTTP client for `/device/client-policy`, `/device/code`, `/device/token` (both grants; refresh serialised and retried once on a lost answer), `/device/logout`, `/device/session`; error parsing; transport errors that say whether the request may have been sent; face URL rules; redirect refusal; debug hook (method, path, status) | Routes, Error shape, Refresh grace, Transport rules |
| `internal/devicekey` | age X25519 identity, Bech32 recipient decoding, `SHA256:` fingerprint, sealing the refresh credential to the recipient, opening and checking the `device_challenge` | Device key and fingerprint, Proof of possession |
| `internal/protector` | `Protector` interface; passphrase file (age scrypt); OS key store (macOS `security`, Windows Credential Manager, Linux `secret-tool`) | Routes (`key_protector`) |
| `internal/config` | `config.toml` (no secret), file names | — |
| `internal/fsutil` | atomic 0600 writes, lock file around refresh rotation | Refresh grace |
| `internal/browser` | open the verification address without a shell | Transport rules |
| `internal/wgkey`, `internal/wgconf` | (0.4.0) WireGuard key pairs and fingerprints; the WireGuard configuration file, with every value checked | Unified device |
| `internal/sshkey`, `internal/sshconfig` | (0.4.0) the ed25519 SSH key in OpenSSH's encrypted format; the managed block in `~/.ssh/config` | Unified device; [DEVELOPER_DEVICE.md](DEVELOPER_DEVICE.md) |
| `internal/secretbundle` | (0.5.0) the checks on a local-secrets bundle and opening it in memory; values as byte slices that are overwritten | Local secrets, "The bundle answer" |
| `internal/wsrelay` | (0.3.0, not part of P1) the WebSocket client of the WireGuard-over-HTTPS relay: TLS, HTTP proxy CONNECT, the wstunnel 11.1.0 upgrade and framing | [VPN_OVER_HTTPS.md](VPN_OVER_HTTPS.md), "Protocol pin" |
| `internal/vpnhttps` | (0.3.0, not part of P1) the loopback UDP worker, its settings and state files, and the per-user background service (launchd, systemd, Task Scheduler) | [VPN_OVER_HTTPS.md](VPN_OVER_HTTPS.md) |
| `internal/testutil/fakerelay` | fake of the relay for tests (the real server is covered by `TestInteropWstunnel`) | [VPN_OVER_HTTPS.md](VPN_OVER_HTTPS.md), "The interop rule" |
| `internal/testutil/fakeauth` | `httptest` fake of the protocol for tests: seals a real age challenge, checks the proof on every poll, implements the grace rule, can drop answers after processing | all |

## Flow to code

| Step | Code |
|---|---|
| before login: client policy; stop on `device_auth_disabled` or when `minimum_client_version` is above `cli.Version`; any other answer is not fatal | `cli.checkClientPolicy` → `authapi.ClientPolicy`, `cli.versionBelow` |
| 1. generate the age identity locally | `cli.ensureDeviceKey` → `devicekey.Generate`, `Protector.Store` (returns the new identity so login does not unlock it twice) |
| 2. `POST /device/code` with `client_id`, `device_name`, `os`, `device_recipient`, `client_version` (always), `key_protector` | `authapi.StartDeviceCode` (an answer without `device_challenge` is refused) |
| 2a. decrypt `device_challenge`; check the proof shape; keep the proof in memory | `cli.loadIdentity`, `devicekey.OpenChallenge`, `devicekey.ValidProof`; done before the code is printed |
| 3. print the code, open `verification_uri_complete` | `cli.login` (only https, or http on loopback for tests) |
| 4. poll `/device/token` at `interval` with `device_proof` on every poll; `slow_down` raises it (server value, else +5 s); network errors back off exponentially to 60 s; any other refusal (including `device_proof_required`, `possession_failed`) ends the loop | `cli.poll`, `authapi.PollToken` |
| approval: verify `recipient_fingerprint` equals the local one, seal `refresh_token` to the recipient | `cli.login`, `cli.storeRefresh` |
| 5. refresh grant, store the rotated credential before use; one at a time; one retry on a lost answer | `cli.refresh` (under `session.lock`), `authapi.Client.Refresh` (mutex, retry) |
| `whoami` | `cli.whoami` → `authapi.Session` (`int64`, `*int64`, `string`, `[]string`); prints approval, second factor (or "not recorded"), access-token expiry, session end |
| `logout` | `cli.logout` → `authapi.Logout`, local wipe; `--forget-device` deletes the key |

## Refusal handling

`authapi.Error.Code` is what the client branches on, read as described in PROTOCOL.md "Error
shape"; `authapi.DeviceStateCodes` lists the twelve device-state codes. `authapi.Error.OAuthError`
is `oauth_error`, falling back to `error`.

Every sentence lives in one map, `cli.refusals`, read only by `cli.describeRefusal`; the only
formatted one is `client_version_unsupported`, which names `details.minimum_client_version`
("This denvstack (0.3.0) is too old; version X or later is needed."). Raw JSON is never shown.
A test checks that every device-state code has a sentence and prints exactly it end to end. The
local action for each code is `cli.applyRefusal`, following PROTOCOL.md "Local wipe rules".

## Refresh grace in code

| Situation | Client |
|---|---|
| Refresh answered (200 or a refusal) | as usual; a refusal is never retried |
| No answer (`authapi.TransportError`) | retry **once** with the same credential, inside the same lock |
| Retry also unanswered, and either attempt may have reached the face (`RefreshLostError.MaybeSpent`) | delete the local session (key kept), exit 3 |
| Both attempts certainly never left the computer | keep the session; report that the face could not be reached |
| Ctrl-C during a refresh | no retry, session kept (choice 6 below) |

Concurrency: `session.lock` (exclusive create, between processes) and `authapi.Client.refreshMu`
(inside one process). Tests run four `whoami` at once and check the fake records neither a replay
nor a grace use.

Exit codes are listed in the README.

## Client choices

| # | Topic | Client does | Why |
|---|---|---|---|
| 1 | Organisation | no `--org` flag | The organisation is chosen at approval in the browser. |
| 2 | Configuration path | `os.UserConfigDir()/denvstack` | The platform's usual place: `~/.config` on Linux, `%AppData%` on Windows, `~/Library/Application Support` on macOS. |
| 3 | `device list` / `device revoke` | `device` shows local state only | Listing and revoking devices needs a browser session; a device-session token is refused by design. Use the website's Profile > Security page. |
| 4 | Minimum version | checked at `login` only | `whoami` and `logout` must keep working so an old client can sign a device out. `/device/code` enforces the minimum too. |
| 5 | The user code in output | printed | The person must type it. Device code, device proof, tokens and key are never printed (tests `TestNoSecretInOutput`, `TestLoginSendsProofOnEveryPoll`). |
| 6 | Ctrl-C during a refresh | no retry; session kept | If the face rotated before the interruption, the next command within 60 s uses the grace re-use; after that it is a replay and the device is suspended. Accepted for P1 rather than wiping the session on every interruption. |
| 7 | `error` for refusals other than device-state codes | falls back to `errors[0].error_code` | `error` alone cannot tell `rate_limited` (429) from polling `slow_down`, nor `device_auth_disabled` from `mfa_not_enabled_on_face` or `device_proof_unavailable` (all `temporarily_unavailable`). |
| 8 | 502/504 as a lost answer | a gateway 502/504 without an auth-api body counts as no answer | Behind a reverse proxy a gateway timeout is the usual shape of a lost answer; retrying with the same credential is safe either way (a normal refresh or the grace re-use). |

## Stubbed for later phases

- **P2:** built in 0.5.0; see [LOCAL_SECRETS.md](LOCAL_SECRETS.md) and [PROTOCOL.md](PROTOCOL.md),
  "Local secrets", "What the client does (0.5.0)".
- **P3:** YubiKey (`age-plugin-yubikey`), TPM and Secure Enclave protectors behind the
  `protector.Protector` interface (they age-encrypt the identity to a plugin recipient and report
  `yubikey`, `tpm` or `secure_enclave`); `secrets export` with guards; `hooks install`.
- **Release:** signed checksums, SBOM and archives through GoReleaser (0.2.1); Homebrew tap and
  winget once those repositories exist; notarised macOS packages, apt and rpm later.

## Tests

`go test ./...` runs unit tests against an `httptest` fake of the protocol
(`internal/testutil/fakeauth`): pending, slow_down (interval raised), denied, expired, approved,
refresh rotation, refresh replay (fake suspends), revoked (key wiped, new key on next login),
suspended, session expiry, every refusal code of the refresh grant, face refusals on `/device/code`,
logout with and without `--forget-device`, wrong passphrase, http refusal, and a full `--debug`
run that scans all output and the config file for every issued token, device proof, the key and
the passphrase.

`internal/cli/protocol_v2_test.go`, `internal/authapi/authapi_test.go` and
`internal/devicekey/devicekey_test.go` cover the protocol additions: the fake seals a real
challenge to the test identity with `filippo.io/age`; the same proof on every poll, never printed
or stored; a challenge sealed to another key, malformed plaintexts, `possession_failed` and
`device_proof_required` (each stops after one poll, or none); a lost refresh answer retried once
(fake records `refreshed`, `grace_used`, device active, next refresh clean); two lost answers
(session removed, no third try, device not suspended); an unreachable face (session kept);
refusals never retried; concurrent commands (no replay); 502/504 as a lost answer; refreshes
serialised in one process; a credential two rotations back (`refresh_replayed`, suspended, key
kept) and one rotation back inside the window (accepted); every device-state code mapped to its
sentence end to end and on `/device/session`; both error shapes; session types including
`mfa_time: null` and a string where an integer is due; client policy (version refused before any
code or key, refused at `/device/code` when the route is absent, `device_auth_disabled`, absent
route tolerated); `versionBelow`.

The Bech32 decoder and fingerprint are checked against a vector produced by the server's own
encoder, so client and server agree.
