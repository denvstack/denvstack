# Changelog

_Author: Matew Makhatadze._

## Unreleased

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
