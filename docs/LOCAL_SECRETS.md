# Local secrets: run a command with an app's secrets

_Author: Matew Makhatadze._ · client 0.5.0

`denvstack secrets` gives one command on your computer the secrets of one app of one environment,
as environment variables, without the values ever being written to a file or shown on the screen.

> **Status (2026-12-23).** The commands are in the published client 0.5.0. The server side
> (cluster service 2.486.0) is **switched off on every face**, so today every face refuses them
> with "Local secrets are not switched on for this face", until the service is switched on.
> Nothing on this page has been run against a live face. What was and was not tested is at the
> [end](#what-has-been-tested).

## In short

```bash
denvstack secrets list                                              # what this computer may read
denvstack secrets keys --env staging --service shop-api             # the names, never a value
denvstack secrets run  --env staging --service shop-api -- npm run dev
denvstack secrets wipe                                              # delete what is stored
```

What you need first, once per computer:

1. `denvstack login`, approved in the browser **with a passkey**.
2. `denvstack vpn setup`, and the DenvStack VPN switched on. Secrets are delivered only through
   the VPN of the same computer that asks.

## What it is

- The face seals the app's secrets into a **bundle**: one encrypted file that only this
  computer's device key can open. The face never sends a value in the clear.
- `secrets run` opens the bundle **in memory**, starts your command with the values as
  environment variables, and gets out of the way: the command has your terminal, its exit code
  is the exit code of `denvstack`, and Ctrl-C reaches it.
- The bundle is kept on the computer **still sealed** until it expires (the face decides how
  long; `secrets list` shows it, 8 hours unless the face says otherwise). Until then
  `secrets run` works without asking the face again, also without the VPN. Opening it always
  needs the device key (the system key store, or your passphrase).
- **Only non-production environments.** Production and protected environments, apps that run
  from a production branch, and environments outside the platform's own hosting are never
  delivered to a computer. The face decides; the client only reports its answer.

## The commands

### `denvstack secrets list [--json]`

Shows every environment of your organisation and its apps. For each one this computer may not
read, one sentence says why:

```
Staging (customer:15:staging)
  shop-api                 available
  worker                   not delivered: This app has no secrets in this environment.

Production (customer:15:production)
  not delivered: This is a production environment; its secrets are never delivered to a computer.
```

`--json` prints the same with the face's refusal codes (`refusal`) beside the sentences
(`reason`). The list needs the VPN.

### `denvstack secrets keys --env ENV --service APP [--json]`

Prints the names of the app's secrets, one per line. Never a value. Needs the VPN.

### `denvstack secrets run --env ENV --service APP [flags] -- COMMAND [ARGS…]`

| Flag | Meaning |
|---|---|
| `--env` | the environment: its name as `secrets list` shows it, or its id (the form with colons) |
| `--service` | the app |
| `--only KEY,KEY` | give the command only these keys; default: all of the app's |
| `--clash secret\|keep\|fail` | what to do when a key has the name of a variable that is already set on this computer (below); default `secret` |
| `--fresh` | ask the face for a new bundle even when a stored one is still valid |

Everything after `--` is the command and its arguments, exactly as you would type them. The
command is looked up with **your** `PATH`, before anything is fetched; a `PATH` among the secrets
changes what the command sees, not which program is started. No shell is involved unless you
start one.

Per system:

```bash
# macOS and Linux
denvstack secrets run --env staging --service shop-api -- npm run dev
denvstack secrets run --env staging --service shop-api -- python manage.py runserver
denvstack secrets run --env staging --service shop-api --only DATABASE_URL -- psql
denvstack secrets run --env staging --service shop-api -- sh -c 'exec ./server --port "$PORT"'
```

```powershell
# Windows (PowerShell or cmd)
denvstack secrets run --env staging --service shop-api -- npm.cmd run dev
denvstack secrets run --env staging --service shop-api -- python manage.py runserver
denvstack secrets run --env staging --service shop-api -- powershell -Command "dotnet run"
```

**When a name is already set on this computer** (say the app has `PORT` and your shell has
`PORT` too), `--clash` decides, and a line on standard error names the keys concerned (names
only):

| `--clash` | The command gets |
|---|---|
| `secret` (default) | the delivered value: the command sees what the app sees in the environment |
| `keep` | this computer's value; the delivered one is dropped |
| `fail` | nothing: the command is not started, and the names are listed |

Three kinds of key are **never** given to the command, each with a line saying so: a name that
cannot be a variable name (anything but letters, digits, `_`, `.` and `-`, or starting with a
digit), a value that holds a NUL byte, and any name beginning with `LD_` or `DYLD_` (those tell
the system which libraries to load into the command, so they are not taken from a delivered
bundle).

**Exit code.** The command's own. If the command was ended by a signal on macOS or Linux, 128
plus the signal number, as a shell reports it. 127 when the command was not found, 126 when it
could not be started. Any other code is `denvstack`'s own (table below) and means the command
was not started.

**Signals.** On macOS and Linux, `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGUSR1` and
`SIGUSR2` sent to `denvstack` are passed on to the command. Ctrl-C and Ctrl-\ in a terminal
already reach the command directly, so they are not sent a second time. (For the same reason a
`kill -INT` aimed at `denvstack` alone, while it runs in the foreground of a terminal, is not
passed on; send `SIGTERM`.) On Windows, Ctrl-C and
Ctrl-Break reach the command from the console; `denvstack` waits for it.

**The passphrase.** If the device key is kept in a passphrase file, `secrets run` asks for the
passphrase on the terminal itself and never reads the command's standard input, so
`… | denvstack secrets run … -- cmd` works. Without a terminal (a scheduled job, a pipeline) it
stops and says so; use the system key store there.

### `denvstack secrets wipe`

Deletes every stored bundle, of every face. It needs no sign-in, no VPN and no key. A command
that is still running keeps the values it was started with.

### There is no export command

`denvstack` has **no command that writes secrets to a `.env` file** or prints them, and none is
planned until the platform's owner decides on it. If a tool can only read a file, start it
through `secrets run` and let it read the environment instead.

There is also **no git commit guard** in this version (a hook that stops a commit containing a
delivered value). It would have to keep a list of exported files, which do not exist, and to
install a hook in your repositories; neither is done. `denvstack` never changes a repository.

## What is refused, and why

Each refusal is one sentence on standard error and an exit code. Nothing is delivered in any of
these cases.

| When | What you read | Exit |
|---|---|---|
| The VPN is off on this computer (checked before any call) | "Connect the DenvStack VPN on this computer and try again: switch on `<tunnel>` in your WireGuard client (`denvstack vpn status` shows whether it is on)." | 9 |
| No VPN was ever set up here | run `denvstack vpn setup` (or `denvstack login` first, when the sign-in registered no VPN key) | 9 |
| The face saw the call arrive from outside the VPN, from an unknown VPN address, from another person's VPN or from another of your computers | connect the VPN that was set up on **this** computer | 9 |
| The computer was not approved with a passkey | `denvstack login`, approve with a passkey; stored bundles are deleted | 5 |
| Production or protected environment, production branch | never delivered to a computer | 5 |
| Self-managed environment, or one in your organisation's own datacentre | cannot be delivered to a computer | 5 |
| No grant on the environment | ask an Owner or Admin | 5 |
| Secret encryption is off for the environment; the environment is retired | an Owner or Admin must turn encryption on; nothing is delivered from a retired environment | 5 |
| No such environment, app or key; the app has no secrets | `secrets list` and `secrets keys` show the names | 2 |
| Local secrets are off on the face, or the face is older than the feature | nothing was delivered | 6 |
| The face could not check something just now (its sign-in service, the VPN origin, its keys) | try again in a minute. If a stored bundle is still valid, `secrets run` uses it and says so | 6 |
| The face is not set up for this environment (a key or its secrets tool is missing or old) | contact support | 6 |
| The environment is still setting up, or the face does not know the app's branch | try again later; deploy the app once | 6 |
| A bundle for the same app is already being made; too many requests | wait and try again (the sentence says how long when the face does) | 7 |
| The face will not seal to this device's key | `denvstack logout --forget-device`, then `denvstack login`; stored bundles are deleted | 8 |
| The face could not make a bundle it trusts, or did not finish in time | try again later; report it if it goes on | 1 |
| The bundle failed **this client's** checks | it is not opened and not kept; the sentence names the check | 1 |
| The device is revoked, suspended, expired, or the session ended | the same sentence as for every other command; stored bundles are deleted | 3 or 4 |

The full list of the face's codes, each with its sentence, is in
[PROTOCOL.md](PROTOCOL.md), "Local secrets", and in `internal/cli/secrets.go`.

**The checks on a bundle.** Before a bundle is opened, and again each time a stored one is used:
it is in the one known format; it names this computer's key fingerprint, this device, and the
environment and app that were asked for; it has not expired; and it is sealed to **exactly one**
recipient. After it is opened with the device key, the document inside must repeat the same
bundle id, environment, app, device and expiry. A bundle that fails any check is deleted and
nothing is started.

## What is stored on the computer

| What | Where | Protection |
|---|---|---|
| Sealed bundles, one file per face, environment, app and set of keys | macOS `~/Library/Caches/denvstack/secrets/`, Linux `$XDG_CACHE_HOME/denvstack/secrets/` (else `~/.cache/…`), Windows `%LocalAppData%\denvstack\secrets\` | each file is the bundle as the face sealed it (age, to this computer's key) and the labels beside it: bundle id, environment, app, key **names**, expiry. Directory mode 0700, file mode 0600 |

`DENVSTACK_CACHE_DIR` moves it; when `DENVSTACK_CONFIG_DIR` is set and that is not, the cache is
`<that directory>/cache`. `denvstack device` shows the place and how many bundles are in it.

**Never stored:** a value, in any file, log or temporary file. `--debug` prints names, ids and
counts only. A test runs every command with marked values and searches every output and every
file the client wrote for them.

**In memory.** The values exist in `denvstack`'s memory from the moment the bundle is opened
until the command has been started; the client then overwrites its copies. Go gives no
guarantee that no other copy existed for a moment (the runtime may have moved or copied memory),
so treat this as best effort. The **command** holds the values for as long as it runs, as do the
processes it starts: on the same computer, programs running as you can read a process's
environment. `secrets run` protects the values at rest and in transit, not from the program you
hand them to.

## When stored bundles are deleted

| Event | Bundles |
|---|---|
| `denvstack secrets wipe` | every face's |
| `denvstack logout` (with or without `--forget-device`) | that face's |
| The face says the device is revoked or expired, suspended or unknown, the account inactive, the session ended or its credential replayed, or that the role or the second factor no longer qualifies | that face's, together with what those answers already delete |
| The face says the computer was not approved with a passkey, or refuses the device key | that face's |
| A bundle expires, or fails a check | that bundle (expired ones are removed whenever a `secrets` command runs) |
| `login` to another face | the former face's |

These answers delete the bundles whichever command received them (`whoami`, `vpn status`, …),
not only a `secrets` command.

## Exit codes of `denvstack secrets`

| Code | Meaning |
|---|---|
| the command's | `secrets run` started the command; this is its exit code (128 + signal when a signal ended it) |
| 1 | the face could not make a bundle, or the bundle failed a check, or a network failure |
| 2 | bad command line; no such environment, app or key |
| 3, 4 | not signed in; the device is revoked, suspended, expired or unknown |
| 5 | refused: not approved with a passkey, no grant, or an environment that is never delivered |
| 6 | local secrets are off or not ready on the face |
| 7 | the face is limiting requests |
| 8 | the device key is missing, locked, or refused by the face |
| 9 | the DenvStack VPN is not connected, or not the one of this computer |
| 126, 127 | the command could not be started; the command was not found |

## What has been tested

On 2026-12-22, for 0.5.0:

- **Against a live face: nothing.** Local secrets are switched off on every face.
- **Unit tests against a fake face** (`internal/testutil/fakeauth`, which seals real age bundles):
  the list and its reasons; the key names; values reaching the command unchanged (compared by
  hash, including quotes, backslashes, non-ASCII text and line breaks); reuse of a stored bundle
  and its expiry; `--only`, `--clash`, `--fresh`; every check on a bundle, on arrival and on
  reuse; every code of the contract's refusal table (the test reads the table from
  [PROTOCOL.md](PROTOCOL.md)); the deletion rules; the VPN-off path; exit codes and standard
  input; signal pass-through on macOS and Linux with a real child process; that no value is in
  any output or file. The Windows signal rule is covered as a unit test of the rule only.
- **With the built binary on macOS (Apple silicon), in a throw-away home directory, against the
  fake face:** `login`, `vpn setup`, `secrets list`, `secrets keys`, `secrets run` (first call,
  then from the stored bundle with the face not asked), exit code 7 passed through, `SIGTERM`
  and `SIGHUP` passed on to a shell that traps them, `--clash keep`, `--only`, a bundle with a
  second recipient refused, a production environment refused, the VPN-off sentence, a face with
  the feature off, `secrets wipe`, and a revoked device deleting bundles and keys. A search of
  every file in that home directory and of every captured output found none of the values.
- **Not run:** anything on a real Windows or Linux machine (both are cross-built and vetted;
  the Linux and Windows test binaries were not executed here); a real tunnel, so the face-side
  VPN check; the system key store with `secrets run` (the run above used the passphrase file).
