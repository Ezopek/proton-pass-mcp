# Installing on Linux

The server is released as one archive per platform. The Linux archive, `proton-pass-mcp_<version>_linux_amd64.tar.gz`, holds one directory of
the same name with the server, the pinned backend (`proton-cli`, an upstream release, hash-pinned in the server), `LICENSE`, `README.md`,
`THIRD_PARTY_NOTICES` and `docs/`:

```text
proton-pass-mcp_<version>_linux_amd64/
  proton-pass-mcp
  backend/proton
  LICENSE  README.md  THIRD_PARTY_NOTICES
  docs/
```

To build from source instead, see [development.md](development.md).

## 1. Requirements

`linux/amd64` and the GitHub CLI (`gh`) if you want to check the attestation. Nothing else: no Go toolchain, and no download after the archive.

## 2. Download and verify

Download the archive and `SHA256SUMS` from the [release page](https://github.com/Ezopek/proton-pass-mcp/releases) into one directory, then check
both the checksum and the attestation:

```sh
sha256sum --ignore-missing -c SHA256SUMS
gh attestation verify proton-pass-mcp_<version>_linux_amd64.tar.gz -R Ezopek/proton-pass-mcp
```

The first command checks the archive you downloaded against its line in `SHA256SUMS`. The second checks that the archive was built by this
repository's release workflow.

## 3. Unpack

```sh
mkdir -p ~/.local/opt && tar -xzf proton-pass-mcp_<version>_linux_amd64.tar.gz -C ~/.local/opt
export PPM_DIR="$HOME/.local/opt/proton-pass-mcp_<version>_linux_amd64"
"$PPM_DIR/proton-pass-mcp" -help
```

## 4. Sign in

Recommended: sign in with a separate Proton account that holds only the vaults meant for the server (see "Sign in" in the [README](../README.md)).

The backend keeps its saved sign-in in a directory of its own, the session directory (`session.directory` of the configuration). The server
runs the backend with `HOME` and `XDG_CONFIG_HOME` set to that directory, so the session is separate from any `proton` sign-in you may
already have. `proton-pass-mcp login` reads `session.directory` and `session.executable` from the configuration file, so write the file of
step 5 first (the placeholder vault ids do for now), then sign in yourself, in a terminal. The backend asks for what it needs there; nothing
you type passes through the server.

```sh
"$PPM_DIR/proton-pass-mcp" login
```

To use another file, add `--config FILE` (the default is `~/.config/proton-pass-mcp/config.json`); the same goes for `logout`. `login` creates a missing session directory with mode `0700`, runs the same
pre-start checks as the server, runs the backend's `account login` with your terminal (the password, the one-time code if two-factor
authentication is on, and a Pass extra password if the account has one) and then lists your vaults, with the vault and share ids that step 5
needs.

The server refuses a session directory that is not owned by you with mode `0700`: `status` and every tool that needs the backend then answer
`unavailable` / `session_directory_refused` with the next action `fix_permissions` (not `upstream_unavailable`). `login` and `logout` refuse
it too and print the repair command for the directory that failed the check: `chmod 700 '<session directory>'` when the session directory itself
is too open, `chmod go-w '<parent directory>'` when a parent directory can be written by group or others (the message names that parent);
neither the commands nor the server change the mode of an existing directory. When a parent directory of the backend file is the problem,
`login` and `logout` name it the same way. A backend file that others can write gives `executable_refused`, a file that is not the pinned build `executable_hash_mismatch`.

A first sign-in of an account can stop at Proton's human verification (CAPTCHA), which only a person can complete: a verify link opens in the
browser, and you press Enter in the terminal once the page says verified. Use a dedicated test account for acceptance, never your personal one.

To end the session, run `"$PPM_DIR/proton-pass-mcp" logout`. When the session directory does not exist it says there is
nothing to sign out. If Proton cannot be reached, the backend keeps the session and the command fails: retry later, or end the session in the
Proton account settings and delete the session directory. After `logout` `status` is still `ok` (it does not look at the sign-in) and a tool
that needs the backend answers `session_unavailable`.

Fallback, only when you cannot run the subcommands (for example the configuration does not exist yet): run the backend by hand with
`HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" "$PPM_DIR/backend/proton" account login` (or `account logout`), where `PPM_SESSION` is a
directory you made with `mkdir -p -m 700`.

## 5. Configure

Create `~/.config/proton-pass-mcp/config.json`, mode `0600`. The
[example configuration](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) in the repository has every key (the
archive does not contain it). `session.executable` names the backend of the archive and `session.directory` the session directory of step 4:

```json
{
  "schema": "protonpass-tools.config/v1",
  "session": {
    "directory": "/home/you/.local/share/proton-pass-mcp/session",
    "type": "user",
    "executable": "/home/you/.local/opt/proton-pass-mcp_<version>_linux_amd64/backend/proton"
  },
  "vaults": {
    "main": { "vault_id": "...", "share_id": "...", "search": true, "titles": true, "read": [] }
  }
}
```

The `vault_id` and `share_id` are placeholders: `login` lists the real pair after it signs in. Every permission is off until the
file turns it on. Use absolute paths. The file is read again on every call. The options are in [configuration.md](configuration.md).

## 6. Connect a client

```sh
claude mcp add --transport stdio --scope user proton-pass -- "$PPM_DIR/proton-pass-mcp"
```

Call the `status` tool: it lists the vaults and their permissions as the configuration sets them. It also runs the server's pre-start checks of
the session directory and the backend file, including its pinned hash, without starting the backend, and says which one fails
(`session_directory_refused`, `executable_refused`, `executable_hash_mismatch`); `ok` does not show that the backend is signed in. To see the
hash yourself, compare `sha256sum "$PPM_DIR/backend/proton"` with
[`backend.lock.json`](https://github.com/Ezopek/proton-pass-mcp/blob/main/backend.lock.json). For the `login` tool see [browser.md](browser.md)
first.

## 7. Update

Read the release notes first. For a patch release the notes say "Replace the folder": unpack the new archive next to the old one, point
`session.executable` and the client command at it, and start the server again. The session directory and the configuration stay. The server and
the backend of one archive belong together: the server refuses a backend whose hash is not the one it pins. A minor release can have
steps of its own; the notes list them.
