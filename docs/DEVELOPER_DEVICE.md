# Your computer as a DenvStack developer device: VPN and git over SSH

_Author: Matew Makhatadze._ · client 0.5.0

One `denvstack login` can register three keys for this computer: the **secrets key** (as before),
a **VPN key** (WireGuard) and a **Git SSH key**. All three are made on the computer. Only the
public halves are sent; no private key and no passphrase ever leaves the computer, and none is
printed.

> **Status (2026-12-23).** Published with client 0.5.0. The server side (sign-in service 1.52.0,
> cluster service 2.484.0) is **switched on for one face, `https://dev.denvstack.com`, since
> 2026-12-22**, and the journey on this page was run there with the real client on 2026-12-23.
> It is **switched off on every other face**: those answer as an older face does, so `login`
> registers the secrets key only and says so. **Git over SSH is not open yet:** `ssh setup`
> registers the key and writes the host entry, but the Git service's SSH endpoint (port 2222) is
> not available on any face, so `git` over SSH fails until it is. What was and was not tested is
> at the [end](#what-has-been-tested).

## In short

```bash
denvstack login --face https://dev.denvstack.com   # approve in the browser with a passkey
denvstack vpn setup                                 # writes the WireGuard configuration
#   ... import it into WireGuard and switch the tunnel on (per system, below)
denvstack vpn status                                # is the tunnel on? does data pass?
denvstack ssh setup                                 # Git key on your account + ~/.ssh/config entry
git clone git@git.example.com:group/project.git     # through the VPN; not open yet (see Status)
```

`denvstack login --secrets-only` registers the secrets key only: no VPN key and no SSH key is
made or sent.

## What `login` does now

1. As before: it makes the device key on first use and proves to the face that it holds it.
2. New: it also makes a WireGuard key pair and an ed25519 SSH key pair **in memory** and sends
   their public halves with the sign-in request.
3. If the face answers that it registered them, the private halves are stored (below) and the
   terminal shows all three fingerprints, to compare with the browser. The approval page then asks
   for a **passkey**; an authenticator code is not enough for a VPN key or a Git key.
4. If the face does not register them (it is older than the feature or has it switched off),
   **nothing is stored**: no key file, no `~/.ssh` change. The sign-in continues exactly as in
   0.3.2 and ends with: "No VPN key and no Git SSH key were registered: this face does not offer
   that yet…".

A later `login` offers the same keys again. A key is replaced only when it can no longer be used
(see [When keys are deleted](#when-keys-are-deleted)).

## Where the keys are

| Key | Private half | Protection |
|---|---|---|
| Secrets key (age) | OS key store, or `device-key.age` | unchanged, see the README |
| VPN key (WireGuard) | `wg-key.age` in the configuration directory | sealed to the secrets key: reading it needs the unlocked device key, so it has the same protector (OS key store or passphrase). Mode 0600 |
| Git SSH key (ed25519) | `~/.ssh/denvstack_<face>_ed25519` (for example `denvstack_dev-denvstack-com_ed25519`), public half beside it as `.pub` | OpenSSH's own encrypted format, mode 0600. Its passphrase is random, made by the client, never shown, and kept in `ssh-passphrase.age`, sealed like the VPN key |

The client never uses or overwrites your own SSH keys. If a file already exists at the key's
path and the client did not write it, it is left alone and no Git key is offered.

The WireGuard private key is also written into the **WireGuard configuration file** by
`vpn setup`, because the official WireGuard clients need it there. That file is mode 0600, is
deleted after a successful import (Linux) or when `vpn status` first sees the tunnel on, and
`denvstack vpn clean` deletes it at any time. After the import, the WireGuard client keeps its
own copy of the key in its own store.

## The VPN

### `denvstack vpn setup [--variant standard|restricted|https] [--no-import] [--name NAME]`

Asks the face to create (or confirm) this computer's VPN device and writes a WireGuard
configuration from the answer and the local private key. It is safe to repeat. The client does
not run a tunnel itself and never asks for administrator rights.

| Variant | Route | When |
|---|---|---|
| `standard` (default) | the face's WireGuard endpoint (UDP) | normally |
| `restricted` | the face's second UDP port, when the face offers one | networks that allow only a few UDP ports |
| `https` | through the local helper of [VPN over HTTPS](VPN_OVER_HTTPS.md): `Endpoint = 127.0.0.1:<port>` and the helper's MTU | networks that block WireGuard or drop its data. `setup` stores the relay settings for `denvstack vpn https` itself; then run `denvstack vpn https start --install` |

#### macOS

`setup` writes `~/Library/Application Support/denvstack/vpn/denvstack-<face>.conf` and prints
the steps. macOS does not let a program add a VPN tunnel without your consent, so the import is
yours to do:

1. Install **WireGuard** from the Mac App Store, and open it.
2. Choose "Import tunnel(s) from file…" and pick the file `setup` named. (In the file dialog,
   press Cmd-Shift-G and paste the path: the Library folder is hidden.)
3. Allow the VPN configuration when macOS asks, then switch the tunnel on.
4. Run `denvstack vpn status`. When it sees the tunnel on, it deletes the written file.

#### Windows

`setup` writes `%AppData%\denvstack\vpn\denvstack-<face>.conf` and prints the steps. (On
Windows the file is protected by your profile folder's permissions, not by a file mode.)

1. Install **WireGuard** from wireguard.com/install (installing needs an administrator once).
2. Open WireGuard, choose "Import tunnel(s) from file" and pick the file `setup` named.
3. Press Activate.
4. Run `denvstack vpn status`. When it sees the tunnel on, it deletes the written file.

The WireGuard app on Windows normally needs an administrator account to import a tunnel; that
is a rule of the app, not of this client.

#### Linux

The tunnel is called `denvstack` (an interface name is limited to 15 characters).

- **With NetworkManager** (`nmcli` present), `setup` imports the tunnel itself:
  `nmcli connection import type wireguard file …`. On many desktops a logged-in desktop user may
  do that without an administrator; where not, NetworkManager refuses and `setup` falls back to
  the commands below. After an import the tunnel connects at once and at every login, and the
  written file is deleted.
  `nmcli connection down denvstack` turns it off, `nmcli connection up denvstack` on.
- **Otherwise**, or when NetworkManager refuses, `setup` prints the two commands for an
  administrator (they need the `wireguard-tools` package):

  ```bash
  sudo install -m 600 ~/.config/denvstack/vpn/denvstack.conf /etc/wireguard/denvstack.conf
  sudo wg-quick up denvstack
  ```

  Then run `denvstack vpn status` (it deletes the written file when the tunnel is on) or
  `denvstack vpn clean`.

`--no-import` only writes the file.

### `denvstack vpn status [--json]`

| Line | Meaning |
|---|---|
| `Face:` | what the face says about this computer's VPN device (table below) |
| `Tunnel:` | the tunnel `setup` wrote, its variant and this computer's address inside the VPN |
| `Connection: not connected…` | no network interface holds that address: the tunnel is off |
| `Connection: connected: … answers` | the tunnel is on and an address inside the VPN answered |
| `Connection: the tunnel is on … but no data passes` | the tunnel is on but the address inside the VPN does not answer. Some networks let the WireGuard handshake through and drop the data: try `denvstack vpn setup --variant restricted`, and if that does not help, `denvstack vpn setup --variant https` |
| `Connection: the tunnel is on … was not checked` | the tunnel is on, and the face named no address inside the VPN to test |

The address tested is the one the face names for this purpose (`vpn.probe`, from 0.5.0, when the
face's operator has set one: it answers only through the tunnel), else the face's resolver inside
the VPN, else nothing is tested.

The local check works without a sign-in; the `Face:` line needs one. The client cannot read
WireGuard's own handshake time, because that needs administrator rights.

| The face says | What it means and what to do |
|---|---|
| `active` | the VPN device exists |
| `not_requested` | this sign-in registered no VPN key: `denvstack login` without `--secrets-only` |
| `not_enabled` | this face has no customer VPN |
| `not_enrolled` | the face no longer has the VPN device: `denvstack vpn setup` |
| `refused vpn_device_limit` | you already have the maximum number of VPN devices: remove one on the website (Profile, VPN) |
| `refused vpn_suspended` | your VPN access is suspended: ask your organisation admin |
| `refused rate_limited` | too many devices were added in a short time: try later |
| `refused wg_key_in_use` | the key is on another VPN device; the client deletes it; `denvstack login` makes a new one |
| `refused wg_key_retired` | the face removed this key before and never accepts it again; the client deletes it; `denvstack login` makes a new one |
| `refused invalid_wg_public_key` | the face found the key malformed; the client deletes it; `denvstack login` makes a new one |

If the face is still testing its customer VPN, it records the computer without switching it on;
`setup` and `status` say that the tunnel may not connect until the platform enables it.

### `denvstack vpn clean`

Deletes the written configuration file. The imported tunnel is not affected.

## Git over SSH

### `denvstack ssh setup [--security-key] [--no-agent]`

Asks the face to put this computer's SSH key on your Git account, writes the host entry and
loads the key into your SSH agent. Safe to repeat.

The host entry is written to `~/.ssh/config` between two marker lines. Only those lines are ever
written, replaced or removed; everything else in the file stays byte for byte. A new entry goes
at the end of the file; an existing one is replaced where it stands.

```
# BEGIN denvstack dev.denvstack.com (managed by denvstack; do not edit)
Host git.denvstack.com
  HostName git.denvstack.com
  Port 2222
  User git
  IdentityFile ~/.ssh/denvstack_dev-denvstack-com_ed25519
  IdentitiesOnly yes
  IgnoreUnknown UseKeychain
  UseKeychain yes
  AddKeysToAgent yes
# END denvstack dev.denvstack.com
```

Host, port and user come from the face. `UseKeychain` is a macOS option; `IgnoreUnknown` makes
other systems skip it.

Git over SSH works **only through the DenvStack VPN**, and the key is on your Git account for a
limited time (`ssh status` shows until when); a new `denvstack login` renews it.

**The Git server's host key (0.5.0).** When the face names its Git server's host keys, `ssh
setup` writes them to `~/.ssh/denvstack_<face>_known_hosts` and adds two lines to the managed
block: `UserKnownHostsFile` (your own `~/.ssh/known_hosts` and `known_hosts2` first, then that
file) and `StrictHostKeyChecking yes`. ssh then does not ask about the host key, and refuses a
server that shows another one. Your own `known_hosts` is never written. `ssh status` says
whether the keys are pinned. When the face names none (every face on 2026-12-23), the first
connection asks you to confirm the host key, as SSH always does for a new host.

#### The SSH agent, per system

| System | What `setup` does | After a restart |
|---|---|---|
| macOS | `ssh-add --apple-use-keychain`: loads the key and stores its passphrase in your login keychain | nothing: ssh reads the passphrase from the keychain (`UseKeychain yes`) |
| Linux | `ssh-add`, when an agent is running in the session (`SSH_AUTH_SOCK`) | `denvstack ssh add` |
| Windows | `ssh-add`, when the "OpenSSH Authentication Agent" service runs. To start it once, in a PowerShell opened as administrator: `Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent` | nothing: the Windows agent keeps its keys |

`ssh-add` asks for the key's passphrase through a helper: it starts `denvstack` again, which
fetches the passphrase from the running `denvstack ssh setup` over a loopback connection that
needs a one-time code, and hands it to `ssh-add`. The passphrase is never on a command line, in
the environment or on the screen.

`--no-agent` skips all of this. `denvstack ssh add` loads the key at any time.

#### A key on a security key: `--security-key`

`denvstack ssh setup --security-key` makes an `sk-ssh-ed25519@openssh.com` key on a FIDO2
security key instead, with the system's `ssh-keygen` (OpenSSH 8.2 or later). It is never chosen
automatically: every git operation then needs a touch, which breaks unattended git. The software
key is deleted, and because a key reaches the face only with a sign-in, the new key is registered
by the next `denvstack login`. Then run `denvstack ssh setup` again.

### `denvstack ssh status [--json]`

Shows the key (type, file, fingerprint), whether the last approval registered it, the host entry
and what the face says:

| The face says | What it means and what to do |
|---|---|
| `active` | the key is on your Git account until the date shown |
| `not_requested` | this sign-in registered no SSH key: `denvstack login` without `--secrets-only` |
| `not_configured` | this face has no Git service for device keys |
| `no_gitlab_account` | you have no Git account on this face yet: sign in to the face's Git service once in the browser, or ask your organisation admin, then `denvstack ssh setup` |
| `expired` | the approval is older than the key's lifetime: `denvstack login` |
| `refused ssh_key_in_use_elsewhere` | another Git account holds this key; the client deletes it; `denvstack login` makes a new one |
| `unavailable` | the Git service did not answer: `denvstack ssh setup` again later |

## Refusals of the whole request

| The face answers | The client says, in one sentence |
|---|---|
| `passkey_approval_required` | this computer was not approved with a passkey: `denvstack login`, approve with a passkey |
| `approval_required` | the face removed this computer's VPN device and Git key (it names the reason): `denvstack login`. The VPN key is deleted, a new one is made |
| `no_device_keys` | this device registered neither key: `denvstack login` without `--secrets-only` |
| `unified_device_not_enabled`, `developer_devices_disabled`, or no such route | the face does not offer this; nothing was changed and the secrets sign-in is unaffected |
| a device-state code (`device_revoked`, `device_suspended`, …) | the same sentence and the same local wipe as on sign-in (below) |
| `rate_limited`, `auth_unavailable` | wait a minute and try again |

## When keys are deleted

| Event | Session | Secrets key | VPN key and written configuration | SSH key, passphrase, host entry |
|---|---|---|---|---|
| `device_revoked`, `device_expired`, `logout --forget-device` | deleted | deleted | deleted | deleted |
| `device_suspended`, `refresh_replayed`, `device_not_found`, `account_inactive`, `developer_profile_mfa_missing` | deleted | kept | deleted: the face removed the VPN device and never accepts that key again | kept |
| `approval_required` | kept | kept | deleted | kept |
| `device_session_expired`, `invalid_grant` (the normal end of the 12-hour session) | deleted | kept | kept | kept |
| VPN refusals `wg_key_retired`, `wg_key_in_use`, `invalid_wg_public_key` | kept | kept | deleted | kept |
| Git refusal `ssh_key_in_use_elsewhere` | kept | kept | kept | deleted |
| `login` to another face | deleted | kept | deleted | deleted |
| a `login` whose approval carries no VPN key (`--secrets-only`) on a face that registers keys | new | kept | deleted | kept |

The client can delete only what it wrote. **A tunnel you imported into the WireGuard client
stays there**; when its key is deleted the client says so, and you delete the tunnel in the
WireGuard client. On macOS the SSH key's passphrase stays in the login keychain after the key is
deleted; it opens nothing.

Only key files named `denvstack_*` directly inside `~/.ssh` are ever deleted. The pinned host
keys file (`denvstack_<face>_known_hosts`) is deleted whenever the host entry is. From 0.5.0 the
stored secrets bundles have their own rules: [LOCAL_SECRETS.md](LOCAL_SECRETS.md).

## What has been tested

- **Against a live face (2026-12-23, `https://dev.denvstack.com`, client 0.5.0 built from
  source before the release).** With one disposable account, a throw-away home directory, the file protector
  and no SSH agent: `login` approved in the browser with a passkey, the page showing the same
  three fingerprints as the client; an approval without a passkey used just then was refused;
  `vpn setup --no-import` registered a VPN device marked as managed by the client, and a
  WireGuard handshake made with the device's key from user space was reported by the face as
  connected; `vpn status`; `ssh setup --no-agent` put the key on the Git account with an expiry
  90 days after the approval and wrote the host entry (port 2222, user `git`); `ssh status`; a
  revoke in Profile › Security removed the VPN device and the Git key within 5 seconds, and the
  client deleted its keys at its next call. A second registration carrying the removed VPN key
  was refused (`wg_key_retired`). Not part of it: a tunnel raised by the WireGuard app (the
  client's own Connection line read "not connected"), the SSH agent, git over SSH (no listener).

On 2026-12-22, for 0.4.0:

- **Against a live face: nothing on that day.** The live run above came a day later.
- **Unit tests against a fake face** (`internal/testutil/fakeauth`): every state and refusal in
  the tables above, the deletion rules, the SSH configuration block (new, replace in place,
  remove, line endings, a linked file), file modes, `--secrets-only`, the older-face path, and
  that no private key or passphrase is in any output or in any file but its own.
- **With real programs on macOS (Apple silicon), in a throw-away home directory:** the built
  binary against the fake face: `login`, `vpn setup`, `vpn status`, `vpn clean`, `ssh setup
  --no-agent`, `ssh status`, `logout --forget-device`, and the older-face `login`. OpenSSH read
  the written host entry (`ssh -G`), `ssh-keygen` opened the generated key with the stored
  passphrase and printed the same fingerprint, `wg pubkey` derived the registered public key from
  the written private key, and the real `ssh-add` loaded the key into a private `ssh-agent`
  through the passphrase helper, and removed it again.
- **0.5.0, the two optional fields:** unit tests against the fake face for both (used, ignored
  when of another shape, absent). With the built binary on macOS against the fake face: `vpn
  status` with a probe that answers and one that does not; `ssh setup` with one host key, after
  which OpenSSH (`ssh -G`) reported `stricthostkeychecking true` and the three known-hosts files,
  and `ssh-keygen -F` found the pinned key. No face sends either field (2026-12-23).
- **Not run:** importing the configuration into the WireGuard app on macOS or Windows; a tunnel
  that connects; the NetworkManager import on Linux (unit-tested with a stand-in for `nmcli`);
  `ssh-add --apple-use-keychain` with the login keychain; anything on a real Windows machine,
  including the Windows OpenSSH agent and its passphrase helper; a FIDO2 security key
  (`--security-key` is unit-tested with a stand-in for `ssh-keygen`); git over SSH to a face.
