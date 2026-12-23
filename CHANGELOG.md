# Changelog

_Author: Matew Makhatadze._

## 0.5.0 (2026-12-23)

The first public release after 0.3.2; it also carries everything listed under 0.4.0, which was
not published on its own. Built on 2026-12-22, published on 2026-12-23.

**What works today, and where.**

- `login` with a VPN key and a Git SSH key, `vpn setup`, `vpn status`, `vpn clean`, `ssh setup`,
  `ssh status` and `ssh add` work only on a face that has the developer device switched on.
  Today that is one face, `https://dev.denvstack.com` (on since 2026-12-22; run there with this
  client on 2026-12-23). Every other face answers as before: `login` registers the secrets key
  only and says so.
- **Git over SSH is not open yet.** `ssh setup` registers the key on your Git account and writes
  the host entry, but the SSH endpoint of the Git service is not available on any face, so a
  connection fails until it is.
- **`denvstack secrets` is refused everywhere for now.** The server side (cluster-api 2.486.0 for
  local secrets, 2.487.0 for the two optional fields) is switched off or not configured on every
  face, so `denvstack secrets` answers "Local secrets are not switched on for this face". It has
  not been run against a live face.

Also in this release:

- **README:** the checksum line of the install steps matched the archive's `.sbom.json` entry as
  well and printed a false `FAILED` for it; it now matches the archive only.

- **`denvstack secrets list [--json]`.** The environments and apps of the organisation that this
  computer may read, and one sentence of reason for each it may not
  (`GET /api/cluster/local-secrets/environments`).
- **`denvstack secrets keys --env ENV --service APP [--json]`.** The names of an app's secrets,
  never a value.
- **`denvstack secrets run --env ENV --service APP [--only KEY,KEY] [--clash secret|keep|fail]
  [--fresh] -- COMMAND [ARGS...]`.** Fetches the app's bundle
  (`POST /api/cluster/environments/{id}/secrets/local-bundle`), or reuses the stored one until
  its `not_after`; checks it as the contract says (format, key fingerprint, device, environment,
  app, expiry, exactly one X25519 recipient; then the document inside against the labels
  outside); opens it in memory with the device key; starts exactly one command with the values
  as environment variables. Standard input, output and error, the exit code and signals pass
  through. No value is written to disk or printed; the client overwrites its copies once the
  command has started. With a valid stored bundle it makes no call and needs no VPN.
- **Name clashes.** When a secret has the name of a variable already set on the computer, the
  delivered value is used and a line names the keys; `--clash keep` keeps the computer's value,
  `--clash fail` stops before the command starts. Names that cannot be variables, values with a
  NUL byte and names starting with `LD_` or `DYLD_` are not given to the command, with a line
  saying so.
- **`denvstack secrets wipe`**, and the automatic deletions of the contract: `logout`, a sign-in
  to another face, and the device-state, role, second-factor, passkey and device-key refusals
  delete the face's stored bundles, whichever command received them.
- **The VPN comes first.** Before any local-secrets call the client checks that a network
  interface holds this computer's VPN address and otherwise says "Connect the DenvStack VPN on
  this computer and try again", with what to switch on (exit code 9, new). Every refusal code of
  the contract has one sentence with the next step; a test reads the codes from
  `docs/PROTOCOL.md` and fails when one has none.
- **Sealed cache.** `os.UserCacheDir()/denvstack/secrets/<face>/`, directory 0700, files 0600,
  one file per face, environment, app and key set; `DENVSTACK_CACHE_DIR` overrides it.
  `denvstack device` shows the place and the number of bundles.
- **No export command and no git hook.** Nothing writes secrets to a `.env` file; `secrets
  export` answers that it does not exist. The commit guard of the design is not built.
- **`vpn.probe` (optional field).** When the face names an address that answers only through the
  tunnel, `vpn status` connects to it to tell "data passes" from "the tunnel is on and no data
  passes", and then suggests `denvstack vpn setup --variant restricted`, and if that does not
  help, `--variant https`. The field is used only as an IPv4 address inside the tunnel's ranges
  with a TCP port; anything else is ignored. Absent: as 0.4.0 (the resolver, or no test).
- **`git_ssh.host_keys` (optional field).** When the face names the Git server's host keys,
  `ssh setup` writes them to `~/.ssh/denvstack_<face>_known_hosts` and adds
  `UserKnownHostsFile` (your own files first, then this one) and `StrictHostKeyChecking yes` to
  the managed block, so ssh no longer asks about the host key and refuses another one. Every
  line must be exactly `<type> <base64>` of a plain host key type; anything else stops the
  command with nothing written. The file goes when the block goes. Absent: the block of 0.4.0.
- New exit codes: 9 (VPN), 126 and 127 (`secrets run`: the command could not be started, was not
  found). `golang.org/x/sys` is now a direct dependency (no new module).
- Guide: [docs/LOCAL_SECRETS.md](docs/LOCAL_SECRETS.md).

## 0.4.0 (2026-12-22)

**Not published on its own; public as part of 0.5.0.** When 0.4.0 was built, the server side
(auth-api 1.52.0, cluster-api 2.484.0) was switched off on every face; see 0.5.0 for where it is
on now.

- **One sign-in, three keys.** `denvstack login` makes a WireGuard key pair and an ed25519 SSH
  key pair on the computer, beside the secrets key, and sends only the public halves
  (`wg_public_key`, `ssh_public_key` on `POST /api/auth/device/code`). The private halves are
  stored only when the face answers that it registered them; the terminal then shows all three
  fingerprints and says that the approval needs a passkey. `--secrets-only` offers neither key.
- **`denvstack vpn setup`, `vpn status`, `vpn clean`.** `setup` calls
  `POST /api/cluster/developer-devices/enrol` and writes a configuration for the official
  WireGuard client (mode 0600) from the answer and the local private key. On Linux with
  NetworkManager it imports the tunnel and deletes the file; on macOS, Windows and other Linux
  systems it prints the exact steps. `--variant restricted` uses the face's second UDP port;
  `--variant https` stores the relay settings for `denvstack vpn https` from the same answer and
  sets `Endpoint = 127.0.0.1:<port>` and the relay's MTU. `status` checks whether a local
  interface holds the device's VPN address and, when the face names a resolver inside the VPN,
  whether data passes; it deletes the written file once the tunnel is on. `--json` on `status`.
- **`denvstack ssh setup`, `ssh status`, `ssh add`.** The SSH key is
  `~/.ssh/denvstack_<face>_ed25519`, in OpenSSH's encrypted format with a random passphrase that
  is sealed to the device key and never shown. `setup` asks the face to put the key on the
  person's Git account and writes one managed block in `~/.ssh/config` (host, port and user from
  the answer), never touching a line outside its markers, then loads the key with `ssh-add`
  (`--apple-use-keychain` on macOS). `setup --security-key` makes an
  `sk-ssh-ed25519@openssh.com` key with the system's `ssh-keygen` instead, only on that explicit
  choice. `status` shows state, fingerprint and expiry. `--json` on `status`.
- **One sentence per state and refusal**, with the same local wipe rules as the sign-in routes.
  When the device key is deleted (`device_revoked`, `device_expired`, `logout --forget-device`),
  the WireGuard and SSH private keys, the written VPN configuration and the SSH host entry are
  deleted with it. A WireGuard key the face will not accept again is deleted so that the next
  `login` makes a new one ([docs/PROTOCOL.md](docs/PROTOCOL.md), "What the client does").
- **Values from the face are checked before they are written.** A WireGuard parameter or a Git
  host, port or user of the wrong shape stops the command; the face cannot add a line to the
  WireGuard configuration or to `~/.ssh/config`.
- **Dependencies:** none added. `golang.org/x/crypto` (already required through age) is now used
  directly for the OpenSSH key format.
- **CI:** on GitHub the macOS test job is now separate and non-blocking
  (`test (macOS, non-blocking)`), because it never started on v0.2.1 and v0.3.2 and turned the
  run red. Linux and Windows tests and the six cross-builds still decide the run.
- **Documentation:** [docs/DEVELOPER_DEVICE.md](docs/DEVELOPER_DEVICE.md) (per system: macOS,
  Linux, Windows); [docs/PROTOCOL.md](docs/PROTOCOL.md) "Unified device" gains "What the client
  does" and "Gaps in the contract", and its example now uses a documentation address range.
- **What has and has not been tested.** Nothing was run against a live face. Tested against a
  fake face in unit tests: every state and refusal, the wipe rules, the SSH configuration block,
  file modes, `--secrets-only`, the older-face path, and that no private key reaches any output.
  Run with real programs on macOS only, in a throw-away home directory: the built binary against
  the fake face, OpenSSH reading the host entry and the generated key, `wg pubkey` on the written
  key, and `ssh-add` into a private agent through the passphrase helper. **Not run:** an import
  into the WireGuard app on macOS or Windows, a tunnel that connects, the NetworkManager import,
  `ssh-add --apple-use-keychain` with the login keychain, anything on a real Windows machine, a
  FIDO2 security key, and git over SSH (the face's SSH listener on port 2222 is not in service).
- **Documentation only: the local secrets contract.** [docs/PROTOCOL.md](docs/PROTOCOL.md) gains
  "Local secrets": the three routes by which a signed-in device lists environments and apps,
  reads key names and receives one app's secrets as a bundle sealed to its own key; the bundle
  format and how it is opened; lifetimes; the cache and wipe rules; every refusal with what the
  client does (cluster-api 2.486.0, off on every face). The client does not call any of it yet (0.4.0 included).

## 0.3.2 (2026-12-22)

Published on GitHub as v0.3.2 (2026-12-22). Same as 0.3.1 plus a test fixture change; 0.3.1 was
tagged on GitLab only and never published, so this is the first public release with
`denvstack vpn https configure` reading the settings from the face.

- A test fixture address in `internal/cli/vpn_fetch_test.go` now uses the documentation range
  (`192.0.2.20`), as the other tests do. No change to the client's behaviour.
- What has and has not been tested: reading the settings from the face was tested against a fake
  face in unit tests, and on a live face only its refusals were checked (no token, a fake token,
  a platform token, the rate limit). **It has not been run with a real device session on a live
  face.** The Windows background task has still not been run on a real Windows machine.
- Needs a face with cluster-api 2.477.0 or later.

## 0.3.1 (2026-12-19)

Tagged on GitLab only; never published on GitHub. The first public release with these changes
is 0.3.2.

- **`denvstack vpn https configure` reads the settings from your face.** With no arguments, or
  with the new `--from-face`, a signed-in device (`denvstack login`) asks its face for the
  relay settings: `GET /api/cluster/vpn/device/fallback` with the device access token
  ([docs/PROTOCOL.md](docs/PROTOCOL.md), "VPN-over-HTTPS settings"). The face answers the relay
  host, port, path prefix, target, local port and MTU and nothing else, and checks the device
  with its sign-in service on every read, so a revoked or suspended device is refused at once.
  `--from-face` combines with the flags that change single values, and a stored proxy is kept.
- **`denvstack vpn https start` does the same when nothing is stored yet** and this device is
  signed in. `run` and the background service (`spawn`) never ask the face: they use the stored
  file and need no session.
- The flags and `--from-file` are unchanged and still need no sign-in. `configure` with no
  arguments used to be a usage error ("nothing to configure"); it now reads from the face, and
  says to sign in when there is no session.
- `vpn-https.json` records the face the settings were read from (`source`; shown by
  `configure --show`). It still holds no token and no key. Typing a value over a fetched one
  drops the source.
- One sentence for each new refusal: the face does not offer VPN over HTTPS, the face is older
  than the route (HTTP 404; the session is kept), the route is switched off, the VPN is off, the
  face could not check the session. Device-state refusals (revoked, suspended, session ended)
  apply the same local wipe rules as on the sign-in routes.
- Needs a face with cluster-api 2.477.0 or later.
- Tests: a fake face route in `internal/testutil/fakeauth`; `internal/cli/vpn_fetch_test.go`
  (the answer, overrides, every refusal, the wipe rules, `start`, `spawn` and `run` without a
  read, no secret in the file or the output). **Not run against a real face with a real device
  session**: a device approval needs a person's browser and passkey.

## 0.3.0 (2026-12-19)

Published on GitHub as v0.3.0. `denvstack vpn https` is new in this release; its Windows
background task has not yet been run on a real Windows machine, and its settings come from
`configure` for now.

- **New: `denvstack vpn https`**, a native client for DenvStack's WireGuard-over-HTTPS relay, so
  a network that blocks WireGuard needs no separate `wstunnel` program. Commands: `configure`,
  `run` (foreground worker), `start [--install] [--listen]`, `stop [--uninstall]`,
  `status [--json]`. See [docs/VPN_OVER_HTTPS.md](docs/VPN_OVER_HTTPS.md).
  - The worker binds UDP on loopback only (default `127.0.0.1:51820`), dials the relay on the
    first datagram, sends one datagram per WebSocket binary frame, answers the relay's pings,
    replies to the last source seen, reconnects with a jittered back-off (2 s to 60 s; HTTP 400,
    404 and 429 go straight to the longest wait), closes an idle connection after 5 minutes and
    sends close code 1000 on stop.
  - HTTP proxy `CONNECT` from the environment or from `configure --proxy`; TLS verification
    always on; HTTPS and HTTP/1.1 only; redirects refused.
  - Per-user background service without administrator rights: macOS LaunchAgent
    `com.denvstack.vpn-https`, Linux systemd user unit `denvstack-vpn-https.service` (detached
    process where there is no `systemd --user`), Windows logon Scheduled Task "DenvStack VPN
    over HTTPS" with a detached windowless worker and a stop file. A start helper from the
    website under the same name is never replaced or removed.
  - Settings (relay host, port, path prefix, target, local port, MTU) are the face's
    `tcp_fallback` object. The client cannot fetch it yet (a device session is accepted only by
    the sign-in service), so `configure` takes flags or `--from-file` and caches them in
    `vpn-https.json`; the worker starts at logon without a session. No credential exists for the
    relay; nothing secret is printed or stored (`TestVPNRunAndNoSecret`).
  - A clear sentence when the local port is taken, for example by the `wstunnel` of the
    website's helper.
  - The WebSocket subset (upgrade, frames with 7-, 16- and 64-bit lengths, ping/pong, close) is
    written on the standard library. **No new dependency**; `NOTICE` and `THIRD_PARTY_NOTICES`
    are unchanged.
  - **Protocol pin: wstunnel 11.1.0.** Client frames carry the mask bit with a zero key, because
    that server does not remove the mask from what it forwards (a random key would corrupt every
    datagram). `TestInteropWstunnel` runs the client against the real server program; CI runs it
    against the upstream 11.1.0 build pinned by SHA-256, with a 160-second idle hold. It must
    pass against a new wstunnel version before the relay is upgraded.
  - Tested for real: the relay on the development face (handshake and pings through the client),
    the macOS LaunchAgent, the Linux systemd user unit (in a container). **The Windows task was
    not run on Windows.**
- `denvstack` now also stops cleanly on SIGTERM (what launchd and systemd send).
- **Tests.** Three timing races in the `vpn https` tests are fixed (the fake relay now registers
  a session before it answers the upgrade; two worker tests await the state instead of reading
  it at once). They failed on a busy CI runner. No change to the client.

- **Publishing.** The publication scan in `scripts/publish-github.sh` no longer stops on false
  positives. The age-key pattern now matches only a real-shaped identity (the prefix followed by
  58 upper-case bech32 characters), not the bare prefix in comments and test fixtures; one
  client-name pattern now needs a leading word boundary, so the word "suspension" in
  `docs/PROTOCOL.md` no longer matches. No other pattern changed; the script stays
  export-ignored. No change to the client.
- **README.** The DenvStack logo now heads the README, light and dark aware (a `<picture>` that
  switches to `docs/assets/denvstack-logo-dark.svg` when the reader prefers a dark scheme).
- **Internal: GitLab pipeline.** A `.gitlab-ci.yml` runs gofmt, `go vet`, `go test` and a
  six-target cross-build (darwin, linux, windows on amd64 and arm64) on the internal GitLab, so
  merge requests can pass. It is export-ignored; the public repository uses `.github/workflows`.

## 0.2.1 (2026-12-11)

Prepared for publication as open source at github.com/denvstack/denvstack. No change to the
protocol or to behaviour; the version sent as `client_version` is now 0.2.1.

- **Licence.** Apache License 2.0 (`LICENSE`, copyright 2026 DenvStack), `NOTICE`, and
  `THIRD_PARTY_NOTICES` with the BSD 3-Clause texts of the five Go modules compiled in.
- **Module path** is now `github.com/denvstack/denvstack` (was a private placeholder), in
  `go.mod`, every import and the `-ldflags -X` paths. `go install
  github.com/denvstack/denvstack/cmd/denvstack@latest` works once the repository is public.
- **Release tooling.** `.goreleaser.yaml`: six targets (darwin, linux, windows on amd64 and
  arm64), `-trimpath`, reproducible timestamps, tar.gz (zip on Windows), `checksums.txt`, an SPDX
  SBOM per archive, cosign keyless signing of the checksums (`checksums.txt.sigstore.json`) via
  GitHub OIDC, draft GitHub release. Homebrew tap and winget stanzas are present but commented out
  until those repositories exist. `.github/workflows/release.yml` (tag `v*`) and
  `.github/workflows/ci.yml` (build, vet, test on Linux, macOS, Windows; gofmt; six-target cross
  build); both are inert on GitLab.
- **Docs.** README rewritten for a public reader: what the client is, how it keeps secrets safe,
  supported systems, installing from GitHub Releases or `go install`, verifying a download with
  cosign, planned Homebrew/winget; the private package-registry links are gone. New
  `docs/PROTOCOL.md` describes the device sign-in protocol self-contained; `docs/DESIGN_TO_CODE.md`
  now refers only to it, with no references to private design documents. Code comments point to
  `docs/PROTOCOL.md` instead of private documents. `SECURITY.md` (report to
  info@denvstack.com) and `CONTRIBUTING.md` (issues welcome; the code is mirrored from the
  internal repository).
- **Publishing.** The public repository is prepared from `git archive` of the internal one, as
  one fresh commit by "DenvStack <info@denvstack.com>" and then one squashed commit per release
  tag. The publishing script stays internal (`export-ignore`).
- The protocol test file is now `internal/cli/protocol_v2_test.go`.

## 0.2.0 (2026-12-10)

Follows the protocol additions of auth-api 1.25.0 (see `docs/PROTOCOL.md`). Released 2026-12-11
as unsigned binaries for six targets (tag `v0.2.0`), distributed privately.

- **Proof of possession.** `login` decrypts the `device_challenge` of `POST /device/code` (armoured
  age, `filippo.io/age/armor`) with the device identity, checks the plaintext is
  `denvstack-device-proof-v1:` plus 43 base64url characters, and sends it unchanged as
  `device_proof` on every `POST /device/token` poll. It is held in memory only: never printed,
  logged or stored. A challenge that does not decrypt or has the wrong shape stops `login` before
  the code is shown (exit 8); `possession_failed` (exit 8) and `device_proof_required` (exit 1)
  end the login with one sentence and are not retried. An answer without `device_challenge` is
  refused (the face runs an older auth-api).
- **Refresh grace.** A refresh that gets no answer (transport failure, unreadable body, or a
  502/504 gateway answer without an auth-api body) is retried once with the same credential. A
  second lost answer removes the local session when the face may have acted on either attempt
  (exit 3); it is kept when the request certainly never left (lookup failure, refused
  connection). Refusals are never retried. `authapi.Client` serialises refreshes with a mutex; the
  session lock file still serialises processes.
- **Errors.** `authapi.Error.Code` is the top-level `error` for a device-state code, else
  `errors[0].error_code`, else `error`; `OAuthError` is `oauth_error` (falling back to `error`).
  New sentences, all in the one `refusals` map read only by `describeRefusal`:
  `refresh_replayed` (device suspended; ask an organisation admin, then `login`; session wiped,
  key kept; exit 4), `possession_failed`, `device_proof_required`, `client_version_unsupported`
  (names `details.minimum_client_version`), `device_proof_unavailable`. `device_auth_disabled` now
  reads "Device sign-in is not switched on for this platform yet."
- **Session types.** `auth_time` and `exp` are `int64` epoch seconds, `mfa_time` is `*int64`
  (null allowed), `session_expires_at` a string, `amr` `[]string`. `whoami` prints the approval
  time, the second-factor time (or "not recorded"), the access-token expiry and the session end.
- **Client policy.** `login` calls `GET /device/client-policy` first and stops when the face
  answers `device_auth_disabled` or publishes a `minimum_client_version` above this client
  (exit 6, no key created, no code requested). Any other answer (an auth-api without the route) is
  not fatal; `client_version` is always sent on `/device/code`, which enforces the minimum too.
- Tests: the fake auth-api seals a real age challenge to the device recipient, checks the proof on
  every poll, implements the grace rule and can drop answers after processing them.

## 0.1.0 (2026-12-10)

Phase P1, "identity". First version; not released or distributed.

- `denvstack login`: device authorisation (RFC 8628) against auth-api 1.25.0
  `/api/auth/device/code` and `/api/auth/device/token`; prints the user code and key fingerprint,
  opens the approval page, honours `interval` and `slow_down`, stops on denial or expiry.
- Device key: native age X25519 identity created on first login (`filippo.io/age` v1.4.0); only
  the `age1…` recipient is sent. Protectors: OS key store (macOS Keychain, Windows Credential
  Manager, Linux Secret Service) or a passphrase-protected age scrypt file (0600); declared as
  `os_keystore` / `passphrase_file`.
- Refresh credential stored sealed to the device's own key; rotated on every use under a lock
  file; access token kept in memory only.
- `denvstack whoami` (`/api/auth/device/session`), `denvstack logout [--forget-device]`,
  `denvstack device` (local state), `denvstack version`.
- One-sentence refusals and exit codes for every contract error; local wipe on revoked, expired,
  suspended and ended sessions.
- HTTPS only (http for loopback test fakes); redirects refused; `--debug` prints method, path and
  status only.
- The module path was a placeholder until the repository's home was decided (settled in
  0.2.1).
