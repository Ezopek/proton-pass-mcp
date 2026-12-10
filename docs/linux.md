# Installing on Linux from the release archive

The Go server is released as one archive per platform. The Linux archive, `proton-pass-mcp_<version>_linux_amd64.tar.gz`, holds the server,
the pinned backend (`proton-cli`, a fork release, hash-pinned in the server), `LICENSE`, `README.md` and `THIRD_PARTY_NOTICES`:

```text
proton-pass-mcp_<version>_linux_amd64/
  proton-pass-mcp
  backend/proton
  LICENSE  README.md  THIRD_PARTY_NOTICES
```

Nothing else is needed: no Go toolchain and no download after the archive.

**1. Verify and unpack**

Download the archive and `SHA256SUMS` from the release page into one directory, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
mkdir -p ~/.local/opt && tar -xzf proton-pass-mcp_<version>_linux_amd64.tar.gz -C ~/.local/opt
export PPM_DIR="$HOME/.local/opt/proton-pass-mcp_<version>_linux_amd64"
"$PPM_DIR/proton-pass-mcp" -help
```

The archives carry a build provenance attestation; with the GitHub CLI, `gh attestation verify <archive> --repo Ezopek/proton-pass-mcp`
checks that the archive was built by this repository's release workflow.

**2. The session directory**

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

**3. Sign the backend in**

Run this yourself, in a terminal. The backend asks for what it needs there; nothing you type passes through the server.

```sh
HOME="$PPM_SESSION" XDG_CONFIG_HOME="$PPM_SESSION" "$PPM_DIR/backend/proton" account login
```

A first sign-in of an account can stop at Proton's human verification (CAPTCHA), which only a person can complete: a verify link opens in the browser, and you press Enter in the terminal once the page says verified. Use a dedicated test
account for acceptance, never your personal one. To end the session, run the same command with `account logout`.

**4. Configure**

Create `~/.config/proton-pass-mcp/config.json` (see `examples/config.example.json` in the repository for every key). `session.executable`
names the backend of the archive and `session.directory` the directory of step 2:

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

Every permission is off until the file turns it on. Use absolute paths. The file is read again on every call.

**5. Add the server to Claude Code**

```sh
claude mcp add --transport stdio --scope user proton-pass -- "$PPM_DIR/proton-pass-mcp"
```

Call the `status` tool: it lists the vaults and their permissions as the configuration sets them. It also runs the server's pre-start checks of the session directory and the backend file, including its pinned hash, without starting the backend, and says which one fails (`session_directory_refused`, `executable_refused`, `executable_hash_mismatch`); `ok` does not show that the backend is signed in. To see the hash yourself, compare it with `backend.lock.json` of the repository ([link](https://github.com/Ezopek/proton-pass-mcp/blob/main/backend.lock.json)) yourself (`sha256sum "$PPM_DIR/backend/proton"`).

**Updating**

Unpack the new archive next to the old one, point `session.executable` and the Claude Code command at it, and start the server again. The
server and the backend of one archive belong together: the server refuses a backend whose hash is not the one it pins.
