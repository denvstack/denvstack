# VPN over HTTPS

_Author: Matew Makhatadze._ · client 0.4.0

`denvstack vpn https` carries a WireGuard tunnel inside an ordinary HTTPS connection (TLS on TCP
port 443), for networks that block WireGuard: offices and hotels that drop UDP, or that let the
WireGuard handshake start and then filter the traffic. It replaces the separate `wstunnel`
program that the DenvStack website's start helper installs; nothing else changes. WireGuard
still runs on your computer with the same key, the same address and the same allowed
addresses, and still encrypts and authenticates everything end to end. The HTTPS connection is
only the road.

It is slower than plain WireGuard (a TCP connection inside a TCP connection) and is meant for
when UDP does not work. On a phone, use mobile data instead.

**Status (0.3.0).** Built and proven against DenvStack's relay on the development face. Run for
real on macOS (foreground, background and LaunchAgent) and on Linux (foreground, background and
systemd user unit, in a Debian container). **The Windows scheduled task has not been run on a
Windows computer yet**; its definition is covered by tests only. See "What has been tested".

## How it works

```
WireGuard app ──UDP──▶ 127.0.0.1:51820   denvstack vpn https (this client)
denvstack     ──TLS 1.2+, one WebSocket──▶ relay host, TCP 443
relay         ──UDP──▶ the platform's WireGuard endpoint
```

- The worker listens on a **loopback** UDP port (default `127.0.0.1:51820`). It refuses any
  other address, so the tunnel entrance is never offered to the network.
- It connects to the relay **only when WireGuard sends a packet**, and sends each UDP datagram
  as one WebSocket binary frame. Answers go back to the UDP port the last packet came from.
- When the connection breaks it reconnects on the next packet, waiting 2 seconds at first and
  doubling up to 60 seconds, with jitter. A refusal that will not heal by itself (HTTP 400, 404
  or 429) goes straight to the longest wait. The relay allows 30 connection attempts a minute
  from one address; the client makes at most a handful.
- The relay pings every 30 seconds; the client answers. 50 seconds of silence counts as a dead
  connection, and so does waking from sleep: the next packet opens a new one.
- After 5 minutes without a packet in either direction the client closes the connection itself
  (the relay never closes an idle one) and opens a new one when WireGuard next sends. Set
  `PersistentKeepalive = 25` in the WireGuard profile if you need the tunnel held open.
- On stop it sends a WebSocket close (code 1000).

The WireGuard profile for this route differs from the normal one in two lines:

```
[Interface]
MTU = 1280

[Peer]
Endpoint = 127.0.0.1:51820
```

`AllowedIPs` must stay a split tunnel (as DenvStack issues it), so that the connection to the
relay itself never enters the tunnel.

## Settings

The worker needs six values: the relay host, port and path prefix, the address the relay
forwards to (the target), the local port and the MTU. They come from your DenvStack face
(present only where the platform offers this route). **None of them is a secret, and the relay
needs no password, token or key.** They are cached in the configuration directory
(`vpn-https.json`), so the worker starts at logon without a session and without the network.

### From the face, with the device sign-in (0.3.1)

```
denvstack login --face https://<face>     # once; approve the device in the browser
denvstack vpn https configure             # reads the settings from that face and stores them
```

With no arguments (or with `--from-face`) `configure` reads the settings from the face this
device is signed in to: `GET /api/cluster/vpn/device/fallback` with the device access token
([PROTOCOL.md](PROTOCOL.md), "VPN-over-HTTPS settings"). The face answers the six values and
nothing else: no device list, no WireGuard endpoint, no key. The read is on the public side of
the face, because the tunnel cannot exist before it.

`denvstack vpn https start` does the same by itself when nothing is stored yet and this device
is signed in. `run` and the background service never ask the face: they use the stored file, so
they work without a session.

`--from-face` can be combined with flags that change single values
(`denvstack vpn https configure --from-face --local-port 51900`), and a proxy stored earlier is
kept. `configure --show` names the face the settings were read from.

| What you see | What it means |
|---|---|
| "This device is not signed in; run `denvstack login`." | No session on this computer. Sign in, or give the values by hand (below). |
| "This face does not offer VPN over HTTPS." | The platform has not switched the relay on for this face. |
| "This face does not give the VPN-over-HTTPS settings to a device sign-in yet…" | The face is older than this route (cluster-api before 2.477.0) or has it switched off. Give the values by hand. |
| "The face could not check this device's session just now…" | The face's sign-in service did not answer. Try again in a minute. |
| A device refusal (revoked, suspended, session ended) | The same sentences and the same local clean-up as `whoami` (PROTOCOL.md, "Local wipe rules"). |

Requires a face with cluster-api 2.477.0 or later and device sign-in switched on. Each read
spends one session refresh, as `whoami` does.

### With the developer device (0.4.0)

`denvstack vpn setup --variant https` does both halves at once on a face that offers the
developer device: it stores the relay settings from the enrolment answer's `tcp_fallback` in the
same settings file, and writes a WireGuard configuration with `Endpoint = 127.0.0.1:<local port>`
and the relay's MTU. Then `denvstack vpn https start --install`. See
[DEVELOPER_DEVICE.md](DEVELOPER_DEVICE.md). Not run against a live face.

### By hand

From the values the website shows (Profile › VPN › "Can't connect?" › "Connect over HTTPS"). The
`wstunnel` command there has this shape, and maps onto the flags like this:

```
wstunnel client -L 'udp://127.0.0.1:<local port>:<target>?timeout_sec=0' wss://<host>:<port> --http-upgrade-path-prefix <prefix>

denvstack vpn https configure --host <host> --port <port> --path-prefix <prefix> --target <target>
```

Or from the face's own answer: while signed in to the website, save
`https://<face>/api/cluster/vpn/me` from the browser, then

```
denvstack vpn https configure --from-file me.json      # "-" reads standard input
```

`--from-file` accepts the `tcp_fallback` object or any JSON document that contains it. Flags
given with it, or later on their own, change single values: `--local-port`, `--mtu`, `--proxy`.
`configure --show` prints what is stored.

Rules the client enforces: the host is a DNS name; the path prefix is one path segment; the
target is `<IP>:<port>`; the local port is 1024 or above; the MTU is 1200 to 1420; a local
address other than `127.0.0.1` is refused.

## Commands

```
denvstack vpn https configure                                  (signed in: read them from the face)
denvstack vpn https configure [--from-face | --from-file FILE] [--host NAME] [--port N]
                              [--path-prefix P] [--target IP:PORT] [--local-port N] [--mtu N]
                              [--proxy URL] [--show]
denvstack vpn https run       [--listen 127.0.0.1:51820]
denvstack vpn https start     [--install] [--listen ADDR]
denvstack vpn https stop      [--uninstall]
denvstack vpn https status    [--json]
```

| Command | What it does |
|---|---|
| `configure` | Stores the settings. With no arguments or `--from-face` it reads them from the signed-in face (one request, with the device sign-in); with flags or `--from-file`, no network. |
| `run` | The worker in the foreground, until Ctrl-C. Messages on standard error. |
| `start` | Starts the worker in the background for this session; when nothing is stored and this device is signed in, it reads the settings from the face first. With `--install` it also installs the per-user background service, so the worker starts at every logon. No administrator rights are needed. |
| `stop` | Stops the worker (it closes the relay connection first). With `--uninstall` it also removes the background service. |
| `status` | Whether the worker runs and the service is installed, the relay, since when it is connected, the last error, connections and reconnects, datagrams and bytes each way, the time of the last datagram, and the two lines the WireGuard profile needs. `--json` prints the same as JSON. |

`--listen` changes the local address (loopback only), for example when port 51820 is taken;
put the same address in the profile's `Endpoint`.

### The background service

| System | Service | Start, stop, restart |
|---|---|---|
| macOS | LaunchAgent `com.denvstack.vpn-https` in `~/Library/LaunchAgents` | starts at login; restarted after a crash; a requested stop stays stopped until `start` or the next login |
| Linux | systemd user unit `denvstack-vpn-https.service` in `~/.config/systemd/user` | starts with your user session; `Restart=on-failure`. Without `systemd --user` the worker is started for the session only and the client says so |
| Windows | Scheduled Task "DenvStack VPN over HTTPS", at your logon, with your own (limited) rights, registered with `schtasks.exe` | the task starts a detached worker without a window and ends; the worker is stopped through a stop file |

The service runs the `denvstack` program from the path it had at `start --install`; run
`start --install` again after moving or replacing the program. The service definition holds no
secret.

**These are the names the website's start helper (which runs `wstunnel`) uses too.** The client
never replaces or removes a helper it did not install: `start --install` stops with one sentence
and you remove the website's helper first, as the VPN page describes. The two also cannot run
side by side, because both listen on UDP 51820: the second one to start says that the port is
in use.

## Proxies

- The connection goes through an HTTP proxy (`CONNECT`) when the environment names one
  (`HTTPS_PROXY`, `NO_PROXY`), as other command-line tools do. A proxy user name and password in
  `HTTPS_PROXY` are used (Basic) and never printed or stored.
- A background service does not see your shell's environment, and on Windows the system proxy
  settings are not read. For those cases store the proxy address:
  `denvstack vpn https configure --proxy http://proxy.example.com:3128`. An address with a
  user name or password is refused there, because the settings file must not hold a credential.
- SOCKS proxies are not supported.
- **TLS verification is always on** and cannot be switched off. Behind a proxy that inspects
  TLS, the connection works only if the proxy's authority is in the system's trust store (as it
  is on managed computers); otherwise it fails with a certificate error rather than connecting
  to something that is not the relay. WireGuard would still protect the traffic, but a wrong
  name must fail loudly.
- HTTPS only, HTTP/1.1 only, and a redirect from the relay is refused.

## Where things are stored

In the configuration directory (see the README; `DENVSTACK_CONFIG_DIR` overrides it):

| File | Holds |
|---|---|
| `vpn-https.json` | the settings from `configure`, and the face they were read from (`source`) when it fetched them. No secret, no token. |
| `vpn-https.state.json` | the running worker's state for `status`: process id, times, counters, last error. No secret. |
| `vpn-https.log` | the background worker's messages (connection changes only; emptied when it passes 1 MiB). Under systemd they go to the journal: `journalctl --user -u denvstack-vpn-https`. |
| `vpn-https.stop` | exists for a moment while `stop` asks the worker to end |

## Troubleshooting

| What you see | What it means |
|---|---|
| "UDP 127.0.0.1:51820 is already in use" | Another helper holds the port: the website's `wstunnel` helper, a second `denvstack vpn https`, or a WireGuard interface listening there. Stop it, or use `--listen 127.0.0.1:51830` and the same `Endpoint`. |
| "VPN over HTTPS is not configured" | Run `denvstack login` and `configure`, or give `configure` the values (see "Settings"). |
| `status` shows "idle" and zero datagrams | WireGuard is not sending to the local port: activate the tunnel, and check `Endpoint = 127.0.0.1:51820` in the profile you activated. |
| Last error "the relay refused the connection (HTTP 400)" | The path prefix or the target does not match the relay. Take the values from the VPN page again. |
| Last error "HTTP 429" | Too many connection attempts from your address (shared office address, or another helper retrying). The client waits and tries again by itself. |
| Last error "HTTP 404" | The host or the path prefix is wrong. |
| Last error mentions TLS or a certificate | A proxy is inspecting TLS and its authority is not trusted by this computer, or the host name is wrong. |
| Last error "the proxy … asks for a user name and password (HTTP 407)" | Put the credentials in `HTTPS_PROXY` and use `run`, or ask for the relay host to be allowed without authentication. |
| Connected, datagrams go out, none come back | The relay reached nothing: the device was revoked or is not in the platform's VPN yet (a new device takes up to a minute to arrive). Check the device on the VPN page. |
| Connected, datagrams both ways, but WireGuard shows no handshake | The profile's key does not match the device, or the profile points at another endpoint. |
| The tunnel works and then stalls on large transfers | The MTU line is missing: set `MTU = 1280`. |

`denvstack vpn https status` is the first thing to read; `--debug` adds nothing for this
command, the worker's messages are in the log.

## Security notes

- **No credential.** The relay accepts anyone and forwards only to the platform's WireGuard
  endpoint; WireGuard's own keys decide who gets in. The upgrade request carries a wstunnel
  tunnel descriptor (where to forward) in the shape of a signed token, with a random throw-away
  key the server does not check. It is not an access token; the client still never prints,
  logs or stores it.
- **Loopback only.** Any program on your computer can send a datagram to the local port. It
  reaches only the WireGuard endpoint, which drops what is not from a known key.
- **What the network sees.** A TLS connection to the relay host on port 443, with its name in
  the clear (SNI), and the volume and timing of the traffic. Not the WireGuard packets.
- **What the relay sees.** WireGuard ciphertext and your address. It cannot read or alter the
  tunnel.
- **Nothing secret is printed or stored**: `TestVPNRunAndNoSecret` runs the worker and `status`
  and checks the output, the state file and the settings file for the descriptor and for a proxy
  password.

## Protocol pin: wstunnel 11.1.0

The relay is a [wstunnel](https://github.com/erebe/wstunnel) **11.1.0** server behind a
TLS-terminating ingress, started with `--restrict-to <target>` and
`--restrict-http-upgrade-path-prefix <prefix>`. This client implements exactly what that version
expects, with the Go standard library only:

| Step | What the client sends or expects |
|---|---|
| TLS | verification on, server name = relay host, ALPN `http/1.1` only (the upgrade is HTTP/1.1), TLS 1.2 or later |
| Upgrade | `GET /<prefix>/events HTTP/1.1`, `Upgrade: websocket`, `Connection: upgrade`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version: 13`, `Sec-WebSocket-Protocol: v1, authorization.bearer.<descriptor>` (descriptor last) |
| Descriptor | a JWT, HS256 with a random key, claims `{"id": "<uuid>", "p": {"Udp": {"timeout": null}}, "r": "<target IP>", "rp": <target port>}` |
| Answer | `101` with a valid `Sec-WebSocket-Accept` and subprotocol `v1`. Anything else is a refusal; a wrong prefix or a target outside `--restrict-to` is a bare `400`. Redirects are refused. |
| Data, client to relay | one UDP datagram = one binary frame, FIN set, **mask bit set with the key `00 00 00 00`**, written with a single write |
| Data, relay to client | one unmasked binary frame per datagram; 7-, 16- and 64-bit lengths are read, a frame over 65 535 bytes is refused; fragmented messages are reassembled |
| Keepalive | the relay pings every 30 s with an empty payload and drops a client after more than 3 unanswered pings; the client answers every ping with a pong carrying the same payload |
| Close | close frame, code 1000 |

**Why the masking key is zero.** RFC 6455 makes a client mask its frames with a random 4-byte
key. wstunnel 11.1.0 does not follow that: unless the server is started with
`--websocket-mask-frame` it forwards the payload bytes exactly as they arrive, **without
removing the mask**, and its own client sends unmasked frames. A random key therefore reaches
the WireGuard endpoint as noise. With the mask bit set and a zero key the payload is the same
whether or not the server removes the mask, so both server modes work, and the frame still has
the form the RFC requires of a client. The key exists to stop a browser page from choosing the
bytes that a plain-HTTP intermediary sees; that does not apply to a non-browser client inside
TLS.

### The interop rule

`internal/testutil/fakerelay` imitates the relay for the unit tests, including the fact that it
does not remove the mask. The fake is not the authority: **`TestInteropWstunnel`
(`internal/vpnhttps`) runs the client against the real wstunnel server program**, started the
way the relay starts it, with a local UDP echo as the target. It checks a refused prefix and a
refused target, datagrams of WireGuard's sizes and across the frame-length boundaries, and a
tunnel held idle for 160 seconds (five pings) that must still carry a datagram afterwards
without a reconnect.

```bash
DENVSTACK_INTEROP_WSTUNNEL=/path/to/wstunnel DENVSTACK_INTEROP_HOLD=160s \
  go test ./internal/vpnhttps/ -run TestInteropWstunnel -v
```

CI runs it against the upstream 11.1.0 Linux build, pinned by SHA-256. **Before the relay is
moved to another wstunnel version, this test must pass against that version's server** (change
the version and checksum in the CI job, run it, and only then upgrade the relay). A relay
upgrade that fails it would cut off every installed client.

## What has been tested

| Path | How |
|---|---|
| Upgrade, framing, ping/pong, close, reconnect and back-off, idle close, proxy CONNECT, refusals | unit tests with the fake relay, on every push |
| The real wstunnel 11.1.0 server | interop test, in CI (Linux) and by hand on macOS |
| DenvStack's relay, end to end | a disposable device, a real WireGuard handshake and ten pings through the client on the development face, then the device revoked (2026-12-19) |
| macOS LaunchAgent | installed, used for a real handshake, stopped, started, crash-restarted and removed on macOS (arm64) |
| Linux systemd user unit, and the fallback without systemd | installed, stopped, started, crash-restarted and removed in a Debian 13 container (arm64) |
| `configure` and `start` reading the settings from the face (0.3.1) | unit tests with a fake face (the answer, every refusal, the local wipe rules, no secret in the file or the output); on a live face only the refusals were checked (no token, a fake token, a platform token, the rate limit). **Not run with a real device session on a live face**: a device approval needs a person's browser and passkey |
| Windows Scheduled Task, detached worker, stop file | **not run on Windows**: the task definition, the command lines and the stop file are covered by unit tests; the six targets cross-compile |
