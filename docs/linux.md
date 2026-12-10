# Installing on Linux

The server is released as one archive per platform. The Linux archive, `proton-pass-mcp_<version>_linux_amd64.tar.gz`, holds one directory of
the same name with the server, the pinned backend (`proton-cli`, a fork release, hash-pinned in the server), `LICENSE`, `README.md`,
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

The backend keeps its saved sign-in in a directory of its own, the session directory. The server runs the backend with `HOME` and
`XDG_CONFIG_HOME` set to that directory, so the session is separate from any `proton` sign-in you may already have. Create it private:

```sh
export PPM_SESSION="$HOME/.local/share/proton-pass-mcp/session"
mkdir -p -m 700 "$PPM_SESSION"
```

The server refuses a session directory that is not owned by you with mode `0700`: `status` and every tool that needs the backend then answer
`unavailable` / `session_directory_refused` with the next action `fix_permissions` (not `upstream_unavailable`). Fix it with `chmod 700 "$PPM_SESSION"`;
the server never changes the mode itself. A backend file that others can write gives `executable_refused`, a file that is not the pinned build
`executable_hash_mismatch`.

Sign in yourself, in a terminal. The backend asks for what it needs there; nothing you type passes through the server.

```sh
HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" "$PPM_DIR/backend/proton" account login
```

A first sign-in of an account can stop at Proton's human verification (CAPTCHA), which only a person can complete: a verify link opens in the
browser, and you press Enter in the terminal once the page says verified. Use a dedicated test account for acceptance, never your personal one.
To end the session, run the same command with `account logout`.

## 5. Configure

Create `~/.config/proton-pass-mcp/config.json`, mode `0600`. The
[example configuration](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) in the repository has every key (the
archive does not contain it). `session.executable` names the backend of the archive and `session.directory` the directory of step 4:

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

The `vault_id` and `share_id` are placeholders: the signed-in backend lists the real pair with
`HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" "$PPM_DIR/backend/proton" pass vaults list --output=json`. Every permission is off until the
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
