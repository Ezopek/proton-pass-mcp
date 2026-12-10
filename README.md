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

Platforms: `linux/amd64` and `windows/amd64`, nothing else; the pinned backend is locked for these two only. Both are accepted against live
accounts. The easiest way to install is a release archive, which holds the server and the pinned backend: [docs/linux.md](docs/linux.md) and
[docs/windows.md](docs/windows.md) say how. The alternative is to build from source; you need Go (the version in `go.mod`).

```sh
git clone https://github.com/Ezopek/proton-pass-mcp.git && cd proton-pass-mcp
go build -o proton-pass-mcp ./cmd/proton-pass-mcp
go run ./tools/backendfetch --target .
```

The second command downloads the one `proton-cli` release this version is pinned to, checks it against the hashes in `backend.lock.json`
and installs it as `backend/proton` next to the server. The server refuses to start the backend if the file's SHA-256 is not the pinned one.
The release archives hold both files; [docs/linux.md](docs/linux.md) and [docs/windows.md](docs/windows.md) say how to install from one.

## Sign in

The backend keeps its saved sign-in in a directory of its own, the session directory; the server runs the backend with it. Make it private,
then sign in once, in a terminal (Linux; for Windows see step 6 of [docs/windows.md](docs/windows.md), which also works with a backend built from source):

```sh
export PPM_SESSION="$HOME/.local/share/proton-pass-mcp/session"
mkdir -p -m 700 "$PPM_SESSION"
HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" backend/proton account login
```

The backend asks for what the account needs: the password, and the one-time code if two-factor authentication is on. You type them
yourself; they never pass through the server. A first sign-in can stop at Proton's human verification, which only a person can complete.
Use a dedicated test account, not your everyday one.

## Connect a client

Create `~/.config/proton-pass-mcp/config.json`, mode `0600`, from [`examples/config.example.json`](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) in the repository (the archive does not contain it): `session.directory` is the directory above,
`session.executable` the full path of `backend/proton`, and each vault lists its permissions. The example's `vault_id` and `share_id` are
placeholders: replace both with the real pair, which the signed-in backend lists with
`HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" backend/proton pass vaults list --output=json` (on Windows see [docs/windows.md](docs/windows.md)). Every permission is off until the file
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
