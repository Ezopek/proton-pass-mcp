# Installing on macOS (experimental)

macOS (`darwin/arm64` and `darwin/amd64`) is **experimental**. The release workflow builds the archives, and the gate builds and tests the Go
code on a macOS runner (arm64). There is no live acceptance run on macOS, and the binaries are unsigned. The server starts the backend with the same isolation
boundary as on Linux (see Limits for what differs). Bug reports are welcome.

To build from source instead, see [development.md](development.md).

## 1. Requirements

macOS on Apple silicon (`darwin_arm64`) or Intel (`darwin_amd64`), and the GitHub CLI (`gh`) if you want to check the attestation. Nothing
else: no Go toolchain, and no download after the archive.

## 2. Download and verify

Download the archive for your Mac and `SHA256SUMS` from the [release page](https://github.com/Ezopek/proton-pass-mcp/releases) into one
directory, then check both the checksum and the attestation:

```sh
shasum -a 256 proton-pass-mcp_<version>_darwin_arm64.tar.gz
gh attestation verify proton-pass-mcp_<version>_darwin_arm64.tar.gz -R Ezopek/proton-pass-mcp
```

The output of the first command must equal the line of that archive in `SHA256SUMS` (the file also lists the other archives, which you did
not download; ignore their lines). The second command checks that the archive was built by this repository's release workflow. Use
`darwin_amd64` instead of `darwin_arm64` on an Intel Mac.

## 3. Unpack

```sh
mkdir -p ~/.local/opt && tar -xzf proton-pass-mcp_<version>_darwin_arm64.tar.gz -C ~/.local/opt
export PPM_DIR="$HOME/.local/opt/proton-pass-mcp_<version>_darwin_arm64"
```

The folder holds `proton-pass-mcp`, `backend/proton` (the pinned backend, a fork of `proton-cli`), `LICENSE`, `README.md`,
`THIRD_PARTY_NOTICES` and `docs/`.

**Gatekeeper.** The server and the backend are not signed or notarized. A file that a browser downloaded carries the quarantine attribute,
and macOS may refuse to open what you unpack from it ("cannot be opened because the developer cannot be verified", or "is damaged"). After
you have verified the checksum and the attestation (step 2), clear the attribute from the whole folder, so that it covers the backend too:

```sh
xattr -dr com.apple.quarantine "$PPM_DIR"
"$PPM_DIR/proton-pass-mcp" -help
```

The caveat: this switches off Gatekeeper's check for those files, and nothing else checks them for you. Run it only on an archive you have
verified, never on a download you have not. An archive fetched with `curl` or `gh release download` is not quarantined, and needs no command.
You can instead allow each blocked file once in System Settings, Privacy & Security.

## 4. Sign in

Recommended: sign in with a separate Proton account that holds only the vaults meant for the server (see "Sign in" in the [README](../README.md)).

`proton-pass-mcp login` reads `session.directory` and `session.executable` from the configuration file, so write the file of step 5 first
(the placeholder vault ids do for now). Then sign in yourself, in a terminal; nothing you type passes through the server:

```sh
"$PPM_DIR/proton-pass-mcp" login
```

To use another file, add `--config FILE` (the default is `~/.config/proton-pass-mcp/config.json`); the same goes for `logout`. `login` creates a
missing session directory with mode `0700`, runs the same pre-start checks as the server, runs the backend's `account login` with your terminal
(the password, the one-time code if two-factor authentication is on, and a Pass extra password if the account has one) and then lists your
vaults, with the vault and share ids that step 5 needs. A first sign-in can stop at Proton's human verification, which only a person can
complete. Use a dedicated test account. Nobody has tried `login` on macOS with a real account yet.

To end the session, run `"$PPM_DIR/proton-pass-mcp" logout`. When the session directory does not exist it says there is nothing to sign out.
If Proton cannot be reached, the backend keeps the session and the command fails: retry later, or end the session in the Proton account
settings and delete the session directory.

Both commands refuse an existing session directory that is not owned by you with mode `0700`: they report `session_directory_refused` and print
the repair command for the directory that failed: `chmod 700 '<session directory>'`, or `chmod go-w '<parent directory>'` when a parent directory
can be written by group or others (the message names it). Neither the commands nor the server change the mode of an existing directory.

## 5. Configure

Create `~/.config/proton-pass-mcp/config.json`, mode `0600`, as in step 5 of [linux.md](linux.md): copy the
[example configuration](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) (the archive does not contain it),
set `session.directory` to the session directory and `session.executable` to the full path of `backend/proton` in the folder of step 3, and
give the vaults their permissions as in [configuration.md](configuration.md). Use absolute paths, without `~`.

## 6. Connect a client

```sh
claude mcp add --transport stdio --scope user proton-pass -- "$PPM_DIR/proton-pass-mcp"
```

Call the `status` tool. For the `login` tool see [browser.md](browser.md) first.

## 7. Update

Read the release notes first. For a patch release the notes say "Replace the folder": unpack the new archive next to the old one, point
`session.executable` and the client command at it, and start the server again. The session directory and the configuration stay. A minor
release can have steps of its own; the notes list them.

## 8. Limits

- **Same boundary as Linux, not tried with a real vault.** `internal/runner` and `internal/child` start the backend and the commands of
  `run_with_secret` as on Linux: a fixed, hash-pinned executable, a scrubbed environment, a process group of its own that is killed before the
  leader is reaped (the exit is awaited on a kqueue), and one deadline. There is no sandbox (no Seatbelt) and no code signing or entitlements.
  Nobody has signed in to a real Proton account through this port on macOS yet.
- **Permissions are plain modes.** The check of the session directory and of the backend file looks at owner and mode only (`0700` for the
  directory; not group- or other-writable for the backend). An access control list (ACL) that grants another user access is not seen.
- **The path must be the real path.** The session directory and `session.executable` are refused when a part of the path is a symbolic link.
  On macOS `/tmp`, `/var` and `/etc` are links (to `/private/...`), so put both below your home folder, as in the steps above, or use the
  `/private/...` form.
- **Privacy prompts (TCC).** macOS can ask whether the terminal or client may access Documents, Desktop, Downloads or removable volumes. Keep
  the folder of step 3 and the session directory outside those, as the examples do.
- **Browser attach.** For `login`, the default lookup reads `DevToolsActivePort` in
  `~/Library/Application Support/Google/Chrome`; this path is in the code and has not been checked on a Mac. `--cdp-endpoint` and
  `--browser-user-data-dir` work as in [browser.md](browser.md).
- **Tests.** The gate runs the tests of `internal/runner`, `internal/boundary`, `internal/core` and `internal/mcp` on macOS, except the
  ones that read `/proc` or depend on Linux behaviour. The gate runs on arm64 only: the Intel archive (`darwin_amd64`) is cross-built and has
  not been run on Intel hardware.
