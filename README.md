<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/denvstack-logo-dark.svg">
    <img src="docs/assets/denvstack-logo.svg" alt="DenvStack" width="360">
  </picture>
</p>

# denvstack

_Author: Matew Makhatadze._

`denvstack` is the command-line client for [DenvStack](https://denvstack.com) developer
environments. It signs your computer in to a DenvStack face (the address of your platform, for
example `https://dev.denvstack.com`) through the browser, with a key that never leaves the
computer, so that later versions can hand that computer the secrets a project needs without
anyone pasting them into `.env` files.

**Status: phase P1, "identity", plus VPN over HTTPS (0.3.0), the developer device (0.4.0) and
local secrets (0.5.0).** The client can sign a device in, show who it is signed in as, and sign
out. The server side is DenvStack's authentication service (auth-api 1.25.0 or later), which
must have device sign-in switched on. The protocol is described in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

**What works today (0.5.0, 2026-12-23).** Each part needs the site (the face) to have it
switched on:

| Part | Commands | Where it works today |
|---|---|---|
| Sign-in with a VPN key and a Git SSH key | `login`, `vpn setup`, `vpn status`, `vpn clean`, `ssh setup`, `ssh status`, `ssh add` | only on a face that has the developer device switched on; today that is `https://dev.denvstack.com` |
| Git over SSH | `git clone git@…` with the key from `ssh setup` | **not open yet.** `ssh setup` registers the key on your Git account and writes the host entry, but the SSH endpoint of the Git service is not available yet, so a connection fails. Use Git over HTTPS meanwhile |
| Local secrets | `secrets list`, `keys`, `run`, `wipe` | **nowhere yet.** The commands exist; every face refuses them ("Local secrets are not switched on for this face") until the service is switched on |
| VPN over HTTPS | `vpn https …` | on a face that offers the relay |

Since 0.3.0 it also carries a WireGuard tunnel inside HTTPS, for networks that block WireGuard
(`denvstack vpn https`, [below](#vpn-over-https)). That part needs no sign-in and no secret.

Since 0.4.0 one sign-in can also register a **VPN key** and a **Git SSH key** for the computer
(`denvstack vpn setup`, `denvstack ssh setup`, [below](#vpn-and-git-over-ssh)). 0.4.0 was not
published on its own; it is public as part of 0.5.0. The server side of this is switched on for
one face, `https://dev.denvstack.com`, since 2026-12-22 and was run there with the real client
on 2026-12-23. On every other face it is off, so there `login` registers the secrets key only,
and says so.

Since 0.5.0 `denvstack secrets list`, `keys`, `run` and `wipe` give one command the secrets of
one app, sealed to this computer's key and never written in the clear
([below](#local-secrets)). The commands are in the client, but local secrets are switched off on
every face on 2026-12-23, so every face refuses them for now.

## How it keeps your secrets safe

- **A key per computer, created on the computer.** On first `login` the client creates an
  [age](https://age-encryption.org) X25519 key pair. Only the public half is ever sent. The
  private half is locked in the operating system's key store (macOS Keychain, Windows Credential
  Manager, Linux Secret Service) or, where none is usable, in a passphrase-protected file.
- **You approve each computer in the browser,** with your usual sign-in and a fresh second
  factor, after comparing the key fingerprint shown in the browser with the one in the terminal.
  Before you are asked, the face makes the computer prove it holds the key.
- **Nothing reusable is stored in the clear.** The access token lives only in memory for ten
  minutes. The refresh credential is stored encrypted to the computer's own key and is single
  use: a copied credential gets the device suspended rather than silently reused. A device session
  ends after 12 hours.
- **Revocation reaches the computer.** A device revoked on the website loses its session at its
  next refresh, and the client deletes its key.
- **Nothing secret is printed.** No token, device code, key or passphrase appears in the output,
  even with `--debug`; a test checks this.
- **HTTPS only, no redirects,** so a credential is never sent to another address.

The details, including what this does not protect against, are under "Threat notes" below.

## Supported systems

| System | Architectures | Key store used by `--protector auto` |
|---|---|---|
| macOS 12 or later | Apple silicon (arm64), Intel (amd64) | Keychain |
| Linux | amd64, arm64 | Secret Service via `secret-tool` (libsecret), else passphrase file |
| Windows 10 or later | amd64, arm64 | Credential Manager |

Binaries are static (no cgo). Other systems Go supports may build but are not tested.

`denvstack vpn https` runs on the same systems; its background service is a LaunchAgent on
macOS, a systemd user unit on Linux and a Scheduled Task on Windows, none of which needs
administrator rights. The macOS and Linux services have been run for real; **the Windows task
has not been run on a Windows computer yet** (see
[docs/VPN_OVER_HTTPS.md](docs/VPN_OVER_HTTPS.md#what-has-been-tested)).

## Install

### From GitHub Releases

Download the archive for your system from
[github.com/denvstack/denvstack/releases](https://github.com/denvstack/denvstack/releases):
`denvstack_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows). Each release also has
`checksums.txt`, a cosign signature bundle for it (`checksums.txt.sigstore.json`) and an SPDX
SBOM per archive.

```bash
V=0.5.0; OS=darwin; ARCH=arm64      # or linux / windows, amd64 / arm64
B=https://github.com/denvstack/denvstack/releases/download/v$V
curl -fLO $B/denvstack_${V}_${OS}_${ARCH}.tar.gz -fLO $B/checksums.txt
grep "  denvstack_${V}_${OS}_${ARCH}.tar.gz\$" checksums.txt | shasum -a 256 -c -
tar -xzf denvstack_${V}_${OS}_${ARCH}.tar.gz denvstack
sudo mv denvstack /usr/local/bin/
denvstack --face https://dev.denvstack.com login
```

On macOS the binary is not yet notarised: a file downloaded with a browser is quarantined by
Gatekeeper (`xattr -d com.apple.quarantine denvstack` clears it); `curl` downloads are not.

#### Verify a download

`checksums.txt` is signed keylessly with [cosign](https://docs.sigstore.dev) by the release
workflow of this repository, so a valid signature proves the checksums were produced by that
workflow for a version tag:

```bash
curl -fLO $B/checksums.txt.sigstore.json
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/denvstack/denvstack/\.github/workflows/release\.yml@refs/tags/v'
```

Then check the archive against `checksums.txt` as above.

### With Go

```bash
go install github.com/denvstack/denvstack/cmd/denvstack@latest
```

Needs Go 1.26 or later. A binary built this way reports the version in the source but no commit.

### Homebrew and winget (planned)

A Homebrew tap (`brew install denvstack/tap/denvstack`) and a winget package
(`winget install DenvStack.denvstack`) are planned; they are not available yet. The release
configuration already contains both, switched off until the repositories exist.

### Earlier versions

0.2.0 and earlier were distributed privately and are not on GitHub Releases; 0.2.1 is the first
public release. 0.3.1 and 0.4.0 were never published on their own: their changes are in 0.3.2
and 0.5.0. If the releases page does not list 0.5.0 yet, it has not been published; use the
newest version listed there.

## Build

Go 1.26 or later.

```bash
go build -o denvstack ./cmd/denvstack
go test ./...
go vet ./...

# Cross-compile (all six must succeed)
for os in linux windows darwin; do for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -o /dev/null ./... || echo "FAIL $os/$arch"
done; done

# Version and commit stamped at build time
go build -trimpath -ldflags "-s -w \
  -X github.com/denvstack/denvstack/internal/cli.Version=0.5.0 \
  -X github.com/denvstack/denvstack/internal/cli.Commit=$(git rev-parse --short HEAD)" \
  -o denvstack ./cmd/denvstack
```

Releases are built by [GoReleaser](https://goreleaser.com) from `.goreleaser.yaml` when a `v*`
tag is pushed to GitHub (`.github/workflows/release.yml`); `.github/workflows/ci.yml` runs build,
vet and tests on Linux, macOS and Windows. A local dry run:
`goreleaser release --snapshot --clean --skip=sign,publish`.

The optional macOS Keychain test uses a throw-away keychain file, never your login keychain:
`DENVSTACK_TEST_KEYCHAIN=1 go test ./internal/protector/`.

## Usage

```
denvstack [--face URL] [--debug] <command> [flags]

  login     [--device-name NAME] [--protector auto|keychain|file] [--no-browser] [--secrets-only]
  logout    [--forget-device]
  whoami
  device
  vpn setup  [--variant standard|restricted|https] [--no-import] [--name NAME]
  vpn status [--json]
  vpn clean
  vpn https configure|run|start|stop|status      (see "VPN over HTTPS")
  ssh setup  [--security-key] [--no-agent]
  ssh status [--json]
  ssh add
  secrets list [--json]
  secrets keys --env ENV --service APP [--json]
  secrets run  --env ENV --service APP [--only KEY,KEY] [--clash secret|keep|fail] [--fresh] -- COMMAND [ARGS...]
  secrets wipe
  version
```

- `--face` names the DenvStack face, for example `https://dev.denvstack.com`. There is no
  default: give it once with `login`, after which it is remembered. HTTPS only; plain `http` is
  accepted for `localhost`, `127.0.0.1` and `::1` only (local test fakes).
- `--debug` prints `METHOD /path -> status` for each request, on standard error. Nothing else:
  no body, header, token, code or key. For `secrets run` it adds the names of the variables it
  sets, never a value.

| Command | What it does | Network |
|---|---|---|
| `login` | Checks the face's client policy, creates the device key on first use, offers a VPN key and a Git SSH key (unless `--secrets-only`), starts device authorisation, proves it holds the key (decrypts the face's challenge), prints the code, opens the browser, waits for approval, stores the session. | `GET /api/auth/device/client-policy`, `POST /api/auth/device/code`, `POST /api/auth/device/token` |
| `whoami` | Refreshes the session and asks the face who this device is: user, organisation, device, key, when it was approved and with which second factor, when the access token and the session end. | `POST /api/auth/device/token` (refresh), `GET /api/auth/device/session` |
| `logout` | Tells the face to end the device session and deletes the local session. The device key is kept unless `--forget-device`. | `POST /api/auth/device/logout` |
| `device` | Shows this device from local state only: name, face, device id, recipient, key fingerprint, protector, session end. | none |
| `vpn setup`, `vpn status`, `vpn clean` | Sets up and checks the DenvStack VPN for this computer; see [VPN and git over SSH](#vpn-and-git-over-ssh). | `POST /api/cluster/developer-devices/enrol` (`setup`), `GET /api/cluster/developer-devices/config` (`status`), each after a refresh |
| `ssh setup`, `ssh status`, `ssh add` | Sets up and checks git over SSH with this computer's own key; same section. | the same two routes (`add`: none) |
| `vpn https …` | Carries WireGuard inside HTTPS; see [VPN over HTTPS](#vpn-over-https). | the relay, and only while WireGuard sends; the face once, when `configure` (no arguments) or a first `start` reads the settings |
| `secrets list`, `secrets keys`, `secrets run`, `secrets wipe` | Shows what this computer may read, and runs one command with an app's secrets; see [Local secrets](#local-secrets). | `GET /api/cluster/local-secrets/environments`, `GET …/environments/{id}/services/{app}/keys`, `POST /api/cluster/environments/{id}/secrets/local-bundle`, each after a refresh (`run` with a valid stored bundle, and `wipe`: none) |
| `version` | Prints the client version. | none |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Unexpected error, network failure or malformed answer; for `vpn https`: the local port is in use, the worker did not start or stop, or a website start helper holds the service name |
| 2 | Bad command line (including a missing or non-https face); for `vpn https`: not configured yet; for `vpn setup` and `ssh setup`: this computer has no such key, or the sign-in registered none |
| 3 | Not signed in, or the code or the 12-hour session expired, or a refresh answer was lost twice: run `denvstack login` |
| 4 | The device is revoked, suspended (including after a replayed refresh credential), expired or unknown, or the account is inactive |
| 5 | Denied: the person denied the request, or the role or second factor no longer qualifies, or the approval was not made with a passkey, or the face refused the VPN device or the Git key |
| 6 | Device sign-in is off, not configured, or two-factor sign-in is off on this face, or this client is older than the face's minimum version, or the face does not offer the VPN, the Git key or the route asked for |
| 7 | The face is rate-limiting this address |
| 8 | The device key is missing or could not be unlocked (for example a wrong passphrase), or it could not prove possession (the challenge did not decrypt, or the face refused the proof), or the face will not seal secrets to it |
| 9 | (0.5.0) `secrets`: the DenvStack VPN is not connected on this computer, or the call did not come through this computer's own VPN |
| 126, 127 | (0.5.0) `secrets run`: the command could not be started; the command was not found |
| 130 | Interrupted (Ctrl-C) |

Every refusal is printed as one plain sentence on standard error. `secrets run` returns the exit
code of the command it started (128 plus the signal number when a signal ended it), so any code
can appear there.

## The device flow, in plain words

1. **First time only:** `denvstack login` creates a key pair for this computer (an age X25519
   identity). The private half stays on this computer, locked by a protector (below). Only the
   public half (`age1…`) and its fingerprint are ever sent.
2. The client asks the face for a sign-in code. With the code the face sends a short challenge
   sealed to this computer's public key; the client unlocks the key and opens it, which proves the
   key is really here. It keeps the answer in memory only and sends it with every question in
   step 4. If the challenge does not open, it stops before showing any code. It then prints the code (for example `WDJB-MJHT`) with the
   approval address and this key's fingerprint, and opens the address in your browser.
3. In the browser you sign in as usual, **type or confirm the code**, check that the device name
   and key fingerprint match what the terminal shows, and approve with a fresh second factor.
   Only an Owner, Admin or Developer of the organisation can approve.
4. Meanwhile the client asks the face every few seconds whether the code was approved. When the
   face says "slow down", it waits longer. If you deny the request, or ten minutes pass, it stops
   with one sentence.
5. On approval the face returns a 10-minute access token and a single-use refresh credential.
   The client keeps the access token in memory only and stores the refresh credential sealed
   to this computer's key.
6. Each later command (`whoami` for now) unlocks the key, swaps the refresh credential for a new
   pair, stores the new one and uses the access token once. After 12 hours the session ends and
   you run `denvstack login` again, with a fresh second factor in the browser.

**Never approve a code you did not start yourself.** A code that arrives in a message or a link
is a phishing attempt.

## VPN over HTTPS

For networks that block WireGuard (UDP dropped, or the handshake let through and the traffic
filtered), `denvstack vpn https` carries the WireGuard tunnel inside one HTTPS connection (TLS on
TCP 443) to DenvStack's relay. It replaces the separate `wstunnel` program of the website's
start helper. WireGuard itself is unchanged: same key, same address, still end-to-end encrypted.
The relay needs **no password, token or key**, and the tunnel itself needs no sign-in.

```bash
# once. Signed in (denvstack login), from 0.3.1: read the settings from your face
denvstack vpn https configure
# or without a sign-in: the values your DenvStack VPN page shows (or --from-file with the face's JSON)
denvstack vpn https configure --host <relay host> --path-prefix <prefix> --target <IP:port>

denvstack vpn https start --install    # now, and at every logon; no administrator needed
denvstack vpn https status             # running? connected since? bytes each way, last error
denvstack vpn https stop --uninstall   # stop and remove the background service
denvstack vpn https run                # or: in the foreground, until Ctrl-C
```

Then use a WireGuard profile for the same device with these two lines changed:
`Endpoint = 127.0.0.1:51820` and `MTU = 1280`.

- The worker listens on loopback only, connects when WireGuard sends its first packet, answers
  the relay's pings, reconnects with a back-off (2 seconds up to 60) and closes the connection
  cleanly on stop.
- It uses the HTTP proxy named in the environment (`HTTPS_PROXY`), or one stored with
  `configure --proxy`. TLS verification is always on; HTTPS only; redirects are refused.
- The settings come from the face. From 0.3.1 a signed-in device reads them itself
  (`configure` with no arguments, or `start` when nothing is stored): one request with the device
  sign-in, answered with the relay's address and nothing else. Without a sign-in, `configure`
  takes the values by hand. Either way they are stored once, so the worker starts at logon
  without a session.
- If UDP port 51820 is taken (for example by the `wstunnel` from the website's helper), the
  client says so in one sentence; it never replaces a helper it did not install.
- The relay speaks the protocol of wstunnel 11.1.0; the client implements that subset of
  WebSocket with the Go standard library, with no new dependency.

Commands, proxies, files, troubleshooting, the protocol and what has been tested on each system
are in [docs/VPN_OVER_HTTPS.md](docs/VPN_OVER_HTTPS.md).

## VPN and git over SSH

From 0.4.0 (first published with 0.5.0). **Today only `https://dev.denvstack.com` offers this,
and Git over SSH is not open yet** (the key is registered; the SSH endpoint of the Git service is
not available). On a face that offers it, one `denvstack login` registers three keys for this computer, all made on the computer: the secrets
key, a WireGuard key and an ed25519 SSH key. Only public halves are sent, and the browser
approval then needs a **passkey**.

```bash
denvstack login --face https://dev.denvstack.com   # shows three fingerprints; approve with a passkey
denvstack vpn setup      # writes the WireGuard configuration; imports it, or says how
denvstack vpn status     # is the tunnel on, and does data pass?
denvstack ssh setup      # puts the key on your Git account, writes the ~/.ssh/config entry
denvstack ssh status     # key, fingerprint, expiry, what the face says
```

- **A face that does not offer this** (every face but `https://dev.denvstack.com` on
  2026-12-23) is handled as before: `login` registers the secrets key, keeps no new key and changes nothing under `~/.ssh`, and says that
  no VPN key and no Git key were registered. `login --secrets-only` never offers the two keys.
- **VPN.** `vpn setup` writes a configuration for the official WireGuard client with this
  computer's private key and the face's settings. The client runs no tunnel itself and never asks
  for administrator rights: on Linux with NetworkManager it imports the tunnel, elsewhere it
  prints the exact steps. `--variant https` routes the tunnel through
  [`denvstack vpn https`](#vpn-over-https) and sets `Endpoint` and `MTU` for you.
- **Git.** `ssh setup` writes one block in `~/.ssh/config`, between two marker lines, and never
  touches another line. The key file is `~/.ssh/denvstack_<face>_ed25519`, encrypted with a
  random passphrase that only the client knows. `--security-key` makes the key on a FIDO2
  security key instead (a touch per git operation; only when you ask for it). Git over SSH will
  work only through the VPN; **it is not open yet**: the SSH endpoint the host entry names does
  not accept connections on any face on 2026-12-23, so `git` over SSH fails until it does.
- **One revoke removes everything.** When the face revokes the device, the client deletes the
  secrets key, the VPN key, the written VPN configuration, the SSH key and the host entry.

Per-system steps (macOS, Linux, Windows), every state and refusal, when keys are deleted and
what has been tested are in [docs/DEVELOPER_DEVICE.md](docs/DEVELOPER_DEVICE.md).

## Local secrets

From 0.5.0. **Switched off on every face on 2026-12-23:** the commands below exist, and every
face answers "Local secrets are not switched on for this face" until the service is switched on.
Nothing in this section has been run against a live face.

```bash
denvstack secrets list                                           # what this computer may read, and why not
denvstack secrets keys --env staging --service shop-api          # the names, never a value
denvstack secrets run  --env staging --service shop-api -- npm run dev
denvstack secrets wipe                                           # delete the stored bundles
```

- **Sealed to this computer.** The face answers with a bundle that only this computer's device
  key opens. The client checks it (format, key fingerprint, device, environment, app, expiry,
  exactly one recipient, and that the document inside says the same), opens it in memory and
  starts the command with the values as environment variables.
- **Never in the clear on disk, never on the screen.** The bundle is kept sealed until it
  expires, so `secrets run` works again without asking the face. There is **no command that
  writes a `.env` file** or prints a value, and no git hook.
- **Only through the VPN, only after a passkey approval, only non-production.** Without the
  tunnel the client says "Connect the DenvStack VPN on this computer" and stops (exit 9).
  Production and protected environments are never delivered to a computer.
- **The command is yours.** Its input, output, exit code and signals pass through. When a secret
  has the name of a variable that is already set, the delivered value wins unless you say
  `--clash keep` or `--clash fail`.

Per-system examples, every refusal, what is stored and when it is deleted are in
[docs/LOCAL_SECRETS.md](docs/LOCAL_SECRETS.md).

## Where things are stored

All in the per-user configuration directory, `os.UserConfigDir()/denvstack`:

| Platform | Directory |
|---|---|
| macOS | `~/Library/Application Support/denvstack` |
| Linux | `$XDG_CONFIG_HOME/denvstack`, else `~/.config/denvstack` |
| Windows | `%AppData%\denvstack` |

`DENVSTACK_CONFIG_DIR` overrides it.

| File / item | Holds | Protection |
|---|---|---|
| `config.toml` | face, device name, public recipient, fingerprint, declared protector, device and organisation ids, session end | No secret. Mode 0600. |
| OS key store item `denvstack` / `device-identity` | the device's private key (protector `keychain`) | macOS Keychain, Windows Credential Manager, or Linux Secret Service (`secret-tool`) |
| `device-key.age` | the device's private key (protector `file`) | age scrypt (passphrase) encryption, ASCII-armoured, mode 0600 |
| `session.age` | the current refresh credential | sealed (age X25519) to this device's own key: reading it needs the unlocked key. Mode 0600. |
| `session.lock` | present only while a command rotates the refresh credential | prevents two commands presenting the same single-use credential (which would suspend the device) |
| `vpn-https.json`, `vpn-https.state.json`, `vpn-https.log` | the VPN-over-HTTPS settings, the running worker's state and its messages | No secret. Mode 0600. |
| `wg-key.age` (0.4.0) | this computer's WireGuard private key | sealed to this device's own key, as `session.age` is. Mode 0600. |
| `ssh-passphrase.age` (0.4.0) | the passphrase of the Git SSH key file | sealed the same way. Mode 0600. |
| `vpn/<tunnel>.conf` (0.4.0) | the WireGuard configuration `vpn setup` wrote, **with the private key**, until it is imported | Mode 0600 in a 0700 directory; deleted after the import, by `vpn status` once the tunnel is on, or by `vpn clean` |

Outside that directory, from 0.4.0:

| File | Holds | Protection |
|---|---|---|
| `~/.ssh/denvstack_<face>_ed25519` and `.pub` | the Git SSH key | OpenSSH's encrypted private key format, mode 0600; the public half 0644 |
| `~/.ssh/config` | one block between `# BEGIN denvstack <face>` and `# END denvstack <face>` | no secret; the rest of the file is never changed |
| `~/.ssh/denvstack_<face>_known_hosts` (0.5.0) | the Git server's host keys, when the face names them | no secret; mode 0600; your own `known_hosts` is never written |
| `os.UserCacheDir()/denvstack/secrets/<face>/` (0.5.0) | the sealed bundles of `secrets run`, with their labels (ids, key names, expiry) | each sealed (age X25519) to this device's key; directory 0700, files 0600; `DENVSTACK_CACHE_DIR` overrides the place |

`--protector auto` (the default) uses the OS key store when one is usable and otherwise a
passphrase-protected file. With the file protector, `whoami` and `logout` ask for the passphrase
(at least 10 characters) each time. The protector is **declared** to the face as `os_keystore` or
`passphrase_file`; the face records it but cannot verify it (`key_protector_attested: false`).

## Threat notes

- **The private key never leaves the computer.** It is never sent, printed, logged or placed on
  the command line of a helper: the macOS `security` tool and `secret-tool` receive it on
  standard input; Windows gets it through `CredWriteW`.
- **At rest, not in use.** The key is protected at rest. While a command runs, the unlocked key
  is in the client's memory; malware running as you at that moment can take it.
  Go cannot reliably wipe strings from memory.
- **The OS key store protects against other users and offline disk theft, not against programs
  running as you.** On macOS the item's access list trusts the `security` tool, so any program
  you run can ask it for the key without a prompt. The passphrase file asks every time but is
  only as strong as the passphrase. Hardware protectors (YubiKey, TPM, Secure Enclave) are planned for phase P3.
- **Single-use refresh credentials.** Presenting one twice suspends the device on the face (replay
  detection), except for one grace re-use (below). A copied or restored `session.age` therefore
  gets the device suspended rather than silently reused; the client then says the device was
  suspended and that you should ask an organisation admin and run `login` again.
- **Lost refresh answers.** If a refresh gets no answer (the connection broke, timed out, or a
  gateway answered 502/504 instead of auth-api), the client retries **once** with the same
  credential: the face allows exactly one such re-use of the immediately previous credential
  within 60 seconds and issues a fresh pair. If the retry is lost too, the client deletes the local
  session rather than risk presenting a spent credential later (which would suspend the device),
  and you run `login`. A refresh that certainly never left the computer (name lookup failed,
  connection refused) keeps the session. Refreshes are one at a time: a lock file between
  commands and a mutex inside one.
- **Proof of possession.** The face approves a key only after the device has decrypted a challenge
  sealed to it, so the fingerprint you confirm in the browser is a key the device holds. The
  decrypted proof is never printed, logged or written to disk.
- **Revocation.** On `device_revoked` or `device_expired` the client deletes the key and the
  session, because a revoked key can never be approved again; the next `login` creates a new key.
  On `device_suspended`, `device_session_expired` and similar it deletes only the session.
  Revocation reaches a running client at its next refresh (at most 10 minutes).
- **No redirects.** The HTTP client refuses every redirect, so a credential is never re-sent to
  another address. The approval address is opened only if it is https.
- **The VPN key and the SSH key (0.4.0).** Both are made on the computer and only their public
  halves are sent. The WireGuard private key is sealed to the device key; it is written in the
  clear only into the WireGuard configuration file (mode 0600), which the official clients need,
  and that file is deleted after the import. The SSH private key file is encrypted; its passphrase
  reaches `ssh-add` through a helper process and a loopback connection that needs a one-time
  code, never through a command line or the environment. An SSH key is a credential that the Git
  service's two-factor sign-in does not cover: whoever copies the key file **and** its passphrase
  can use it until it expires or the device is revoked, but only through this computer's VPN.
- **What the face sends is checked before it is written.** Every value that goes into the
  WireGuard configuration or the SSH host entry must have the exact shape of a key, an address,
  a host name or a port; anything else stops the command. The face cannot add a line to either.
- **Local secrets (0.5.0).** A value is never written to disk and never printed. It is in the
  client's memory from the moment the bundle is opened until the command has started; the client
  then overwrites its copies, as far as Go allows (the runtime may have copied memory). The
  command holds the values for as long as it runs, and programs running as you can read a
  process's environment: `secrets run` protects the values at rest and on the way, not from the
  program you give them to. Names starting with `LD_` or `DYLD_` are never taken from a bundle.
- **Logging.** Nothing the client prints contains a device code, an access token, a refresh
  credential, the key or the passphrase; the only code shown is the user code, which you need to
  type. A test runs the whole flow with `--debug` and checks this.
- **Phishing.** The approval page makes you type or confirm the code; compare the fingerprint
  shown in the browser with the one in the terminal.

## Not built

`secrets export` (no command writes secrets to a file; the platform's owner has not decided on
one), `hooks install` (no git commit guard), `doctor`, `device list` and `device revoke`
(use the website's Profile > Security page), hardware protectors and notarised macOS packages. See
[docs/DESIGN_TO_CODE.md](docs/DESIGN_TO_CODE.md).

## Dependencies

| Module | Version | Licence | Why |
|---|---|---|---|
| `filippo.io/age` | v1.4.0 | BSD-3-Clause | X25519 identity, scrypt file, sealing |
| `golang.org/x/term` | v0.45.0 | BSD-3-Clause | passphrase prompt without echo (already required by age) |
| `filippo.io/hpke` | v0.4.0 | BSD-3-Clause | indirect, through age |
| `golang.org/x/crypto` | v0.55.0 | BSD-3-Clause | through age; from 0.4.0 also used directly: the OpenSSH private key format, key fingerprints |
| `golang.org/x/sys` | v0.47.0 | BSD-3-Clause | through age and x/term; from 0.5.0 also used directly (which process group holds the terminal, for `secrets run`) |

Command-line parsing uses the standard library `flag` package; the configuration file uses a
small flat TOML subset written by hand. No keychain library is used. The WebSocket client of
`vpn https` is the small subset the relay needs, written on the standard library; 0.3.0 adds no
dependency. 0.4.0 adds none either: WireGuard keys come from the standard library
(`crypto/ecdh`), and `golang.org/x/crypto/ssh` was already required through age. 0.5.0 adds no
module; `golang.org/x/sys` moves from indirect to direct.

## Security

Report a vulnerability privately to **info@denvstack.com** (subject "denvstack security"), not
in a public issue. See [SECURITY.md](SECURITY.md).

## Contributing

Issues are welcome. The code is mirrored from DenvStack's internal repository, one squashed
commit per release; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 DenvStack.
Third-party licences for the modules compiled into the binaries are in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
