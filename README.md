<p align="center">
  <img src="docs/assets/ezopek-mark.svg" alt="" width="120">
</p>

# proton-pass-mcp

An [MCP](https://modelcontextprotocol.io) server that lets an assistant search a Proton Pass vault and use its secrets in programs and in the
browser, without showing them to the model unless you allow it.

[![tests](https://github.com/Ezopek/proton-pass-mcp/actions/workflows/gate.yml/badge.svg)](https://github.com/Ezopek/proton-pass-mcp/actions/workflows/gate.yml)
[![latest release](https://img.shields.io/github/v/release/Ezopek/proton-pass-mcp)](https://github.com/Ezopek/proton-pass-mcp/releases/latest)
[![licence](https://img.shields.io/github/license/Ezopek/proton-pass-mcp)](LICENSE)

This is a community project. It is not affiliated with or endorsed by Proton AG. It is a thin layer over
[`proton-cli`](https://github.com/roman-16/proton-cli), a separate community command line by roman-16 under the MIT licence, which does the
talking to Proton. The server runs one pinned fork release of it (`v5.6.0-ezop.1`); see [docs/COMMUNITY-BACKEND.md](docs/COMMUNITY-BACKEND.md)
and [docs/backend.md](docs/backend.md).

## Security properties

- **Secrets do not reach the model through `login` or `run_with_secret`.** `login` fills and submits a sign-in page in a tab of your own
  browser, including the current one-time code ([docs/browser.md](docs/browser.md), which records a check with a tab a browser agent drives).
  `run_with_secret` hands a secret to a program on its standard input or in one environment variable and masks its exact occurrences in the
  output (see "What it deliberately does not do" for the limits).
- **Everything is off until a per-vault configuration turns it on,** and the file is read again on every call
  ([docs/configuration.md](docs/configuration.md)).
- **No tool deletes anything for good;** the trash is recoverable ([docs/tools.md](docs/tools.md)).
- **The backend is pinned and bundled.** Its hash is checked at every start ([docs/backend.md](docs/backend.md)), and it takes secret values
  on standard input, not on its command line ([docs/COMMUNITY-BACKEND.md](docs/COMMUNITY-BACKEND.md)).
- **Releases carry `SHA256SUMS` and build provenance attestations** that you can check before installing ([docs/linux.md](docs/linux.md)).
  The archives are not code-signed.

## What it does

- Finds items by metadata (id, type and, where you allow it, title) without returning any value.
- Runs a command with one secret field of an item, on the command's standard input or in one environment variable; the value never reaches
  the model, and its exact occurrences are masked in the command's output (`run_with_secret`).
- Fills and submits a sign-in page of a browser tab you already have open, with the saved login, including the current one-time code
  (`login`).
- Reads a login field or a note body and returns it to the model (`read_login`, `read_note`), only for what you allow.
- Creates and updates logins and notes, moves items to the trash and back, and manages email aliases and their contacts.

The parameters of every tool are in [docs/tools.md](docs/tools.md).

## What it deliberately does not do

- **Secrets stay out of the model's sight.** Only `read_login` and `read_note` return a secret value, and only for fields a vault's `read` list
  names. The other tools return receipts and fixed result codes, plus the data their job needs: titles where `titles` is on, alias,
  mailbox and contact addresses (personal data, not secrets), and the output of a command run by `run_with_secret`, with the secret masked.
  The audit log holds no value and no title.
- **Everything is off until you turn it on.** Permissions are set per vault in a configuration file the server only reads, on every call:
  `search`, `titles`, `read`, `fill` and its refinements, and the write flags `create`, `update` and `trash`. A write is refused before the
  backend is started when its flag is off.
- **No tool deletes anything for good.** The trash is recoverable; there is no tool to empty it, delete an item or alias, or create a vault.
- **Values you give to a write are seen by the model.** They are tool arguments; to keep a value from the model, enter it in the Proton Pass
  app.
- **Masking hides only the exact value.** A command that prints a secret in another form, or stores it, defeats it; a command must never print,
  transform or store a secret, nor put it on its command line.
- **A command is not restricted.** `run_with_secret` takes any command (no shell, no allowlist); the permission prompt of your client is
  where you approve it.

The reasons and the details are in [docs/tools.md](docs/tools.md). Use a dedicated test account and test vaults when you try this out.

## Install

Download the archive for your platform from [Releases](https://github.com/Ezopek/proton-pass-mcp/releases): `linux/amd64` and `windows/amd64`
are supported, `darwin/arm64` and `darwin/amd64` (macOS) are experimental, with no live acceptance. Verify it
with its checksum and its build attestation, then follow [docs/linux.md](docs/linux.md), [docs/windows.md](docs/windows.md) or
[docs/macos.md](docs/macos.md); to build from source instead, see [docs/development.md](docs/development.md).

## Sign in

Recommended: sign the backend in to a separate Proton account that holds only the vaults you want the server to reach, for example by
sharing those vaults into it from your main account. Then the server, and with it a model-driven client, cannot reach your other vaults,
even through a bug in the server. Sharing a vault into a second account is one way to set this up; this project has not tested that
procedure end to end. It is a recommendation, not a requirement.

The backend keeps its saved sign-in in a directory of its own, the session directory, named by `session.directory` of the configuration
file. `login` reads that file (`session.directory` and `session.executable`; see "Connect a client" for the file), so create it first, with
the example's placeholder vault ids for now. Then sign in once, in a terminal:

```sh
proton-pass-mcp login
```

To use another file, add `--config FILE` (the default is `~/.config/proton-pass-mcp/config.json`); the same goes for `logout`. `login` creates a missing session directory as private, refuses one that is
too open and prints the command that repairs it, runs the pinned backend's `account login`, and then lists your vaults (vault and share ids)
so you can copy the real pair into the file. The backend asks for what the account needs: the password, the one-time code if two-factor
authentication is on, and a Pass extra password if the account has one. You type them yourself, in the terminal; they never pass through
the server. A first sign-in can stop at Proton's human verification, which only a person can complete. Use a dedicated test account, not
your everyday one.

To sign out, run `proton-pass-mcp logout`. If Proton cannot be reached, the backend keeps the session and the command
fails: retry later, or end the session in the Proton account settings and delete the session directory.

For macOS (experimental) see [docs/macos.md](docs/macos.md), for Windows see "Sign in" in
[docs/windows.md](docs/windows.md).

## Connect a client

Create `~/.config/proton-pass-mcp/config.json`, mode `0600`, from [`examples/config.example.json`](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) in the repository (the archive does not contain it): `session.directory` is the session directory,
`session.executable` the full path of `backend/proton`, and each vault lists its permissions. The example's `vault_id` and `share_id` are
placeholders: replace both with the real pair, which `proton-pass-mcp login` lists after it signs in. Every permission is off until the file
turns it on; all paths are absolute. The options and the file are in [docs/configuration.md](docs/configuration.md). Then add the server to your
client; for Claude Code:

```sh
claude mcp add --transport stdio --scope user proton-pass -- /path/to/proton-pass-mcp
```

Call the `status` tool to see the vaults and their permissions as the configuration sets them. For the `login` tool the server connects to
your browser's DevTools endpoint; see [docs/browser.md](docs/browser.md) first, because it gives local programs control of the browser.

## An example

Once the server is connected and a vault allows it, ask your assistant in plain words:

> Run `./deploy.sh` with the password of my "staging" login on its standard input, and tell me whether it worked.

The assistant calls `search` to find the item and `run_with_secret` to run the script. The password goes to the script and not to the
assistant; the client asks you to approve the call.

## Related projects

- [proton-mail-mcp](https://github.com/Ezopek/proton-mail-mcp): an MCP server for Proton Mail.
- [proton-calendar-mcp](https://github.com/Ezopek/proton-calendar-mcp): an MCP server for Proton Calendar.

## How this project is made

Most commits are written and reviewed by AI coding agents, under the maintainer's direction and review rules. The maintainer decides what is
built and publishes each release, and each minor release is tested by hand against test accounts.

## Contributing and development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change. How to build and test is in [docs/development.md](docs/development.md); the
layout is in [docs/layout.md](docs/layout.md); what CI checks is in [docs/ci.md](docs/ci.md); how a release is made is in
[docs/releasing.md](docs/releasing.md); the live acceptance procedure is [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md). Security reports go through the account's security policy, not a public issue.

## Licence

[MIT](LICENSE). The bundled backend keeps its own licence, listed in `THIRD_PARTY_NOTICES` in each release archive.

Proton is a trademark of Proton AG.
