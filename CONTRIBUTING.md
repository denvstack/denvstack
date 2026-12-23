# Contributing

Thank you for your interest in `denvstack`.

## Issues are welcome

Bug reports, questions and feature requests are welcome as GitHub issues. For a security problem,
follow [SECURITY.md](SECURITY.md) instead of opening an issue.

A useful bug report has the output of `denvstack version`, your operating system, the command
you ran with `--debug` (it prints only method, path and status; never a token or key), and what
you expected.

## How the code flows

This repository is a **mirror**. Development happens in DenvStack's internal repository, and each
release is published here as one squashed commit per release tag. Because of that:

- pull requests cannot be merged directly; a maintainer may re-apply a small, well-scoped change
  internally and credit you in the changelog;
- please open an issue before starting anything larger than a small fix, so we can agree on the
  approach first;
- by submitting a change you agree that it is licensed under the Apache License 2.0 (see
  [LICENSE](LICENSE)).

## Working on the code

Go 1.26 or later.

```bash
go build ./...
go vet ./...
go test ./...
test -z "$(gofmt -l .)"
```

Tests run against an in-process fake of the server (`internal/testutil/fakeauth`); they need no
network and no account. The protocol the client follows is described in
[docs/PROTOCOL.md](docs/PROTOCOL.md) and its mapping to the code in
[docs/DESIGN_TO_CODE.md](docs/DESIGN_TO_CODE.md).

`denvstack vpn https` is tested against an in-process fake of the relay
(`internal/testutil/fakerelay`) and, when `DENVSTACK_INTEROP_WSTUNNEL` names a wstunnel 11.1.0
binary, against the real server (`TestInteropWstunnel`). A change to `internal/wsrelay` must
pass the interop test; see "The interop rule" in
[docs/VPN_OVER_HTTPS.md](docs/VPN_OVER_HTTPS.md).

The unified device (`login`, `vpn setup`, `ssh setup`) is tested against the same fake face,
with a throw-away home directory and stand-ins for every external program (`ssh-add`,
`ssh-keygen`, `nmcli`); no test may read or write the real `~/.ssh`, a real key store or a real
tunnel. Two tests use the real OpenSSH where it is installed: `TestOpenSSHReadsTheKey` and
`TestSSHAgentAddWithRealOpenSSH` (a private `ssh-agent`, never the login keychain).

On GitHub the macOS test job is **non-blocking** (`test (macOS, non-blocking)`): it runs when a
macOS runner is available and never decides the result of the run. Run `go test ./...` on a Mac
before a release.

Rules the code keeps, and that a change must keep:

- nothing printed or logged contains a token, a device code, the device proof, the key or the
  passphrase (`TestNoSecretInOutput` checks this), nor the WireGuard private key, the SSH private
  key or its passphrase (`noPrivateIn` in `internal/cli/unified_test.go`), nor a proxy password or the relay's tunnel
  descriptor (`TestVPNRunAndNoSecret`);
- every refusal is one plain sentence, worded only in `internal/cli/errors.go` (the states of the
  VPN and Git parts: `vpnStates` in `vpn_device.go`, `gitStates` in `ssh.go`);
- a value from the face is written to a WireGuard configuration or to `~/.ssh/config` only after
  its shape is checked (`internal/wgconf`, `internal/sshconfig`);
- no new dependency without a good reason; when `go.mod` changes, update the dependency table in
  the README, `NOTICE` and `THIRD_PARTY_NOTICES`.

Spelling in documentation and messages is British English.
