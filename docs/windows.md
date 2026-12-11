# Installing on Windows

Native Windows (`windows/amd64`), with every tool of the server, `run_with_secret` included. macOS is experimental ([macos.md](macos.md)); Windows on `arm64` is not supported.

To build from source instead, see [development.md](development.md).

## 1. Requirements

`windows/amd64`, PowerShell and, for the attestation check, the GitHub CLI (`gh`). No Go toolchain is needed.

## 2. Download and verify

Download `proton-pass-mcp_<version>_windows_amd64.zip` and `SHA256SUMS` from the
[release page](https://github.com/Ezopek/proton-pass-mcp/releases) into one directory. Check the checksum: the output of

```powershell
Get-FileHash -Algorithm SHA256 .\proton-pass-mcp_<version>_windows_amd64.zip
```

must equal the line of that archive in `SHA256SUMS` (the file also lists the other archives, which you did not download; ignore their lines). Then
check the attestation, which shows that this repository's release workflow built the archive:

```powershell
gh attestation verify .\proton-pass-mcp_<version>_windows_amd64.zip -R Ezopek/proton-pass-mcp
```

## 3. Unpack

Unpack the archive into `%LOCALAPPDATA%\Programs`, so that you get `%LOCALAPPDATA%\Programs\proton-pass-mcp_<version>_windows_amd64`, **under
your user profile**:

```powershell
Expand-Archive .\proton-pass-mcp_<version>_windows_amd64.zip -DestinationPath "$env:LOCALAPPDATA\Programs"
```

The directory holds `proton-pass-mcp.exe`, `backend\proton.exe` (the pinned backend, a fork of `proton-cli`; the server runs it only when its
SHA-256 equals the pin in the program), `LICENSE`, `README.md`, `THIRD_PARTY_NOTICES` and `docs\`. Below, `<dir>` stands for it.

## 4. Sign in

Recommended: sign in with a separate Proton account that holds only the vaults meant for the server (see "Sign in" in the [README](../README.md)).

`<dir>\proton-pass-mcp.exe login` reads `session.directory` and `session.executable` from the configuration file, so write the file of step 5
first (the placeholder vault ids do for now). Then, in a terminal:

```powershell
& "<dir>\proton-pass-mcp.exe" login
```

To use another file, add `--config FILE` (the default is `~\.config\proton-pass-mcp\config.json`); the same goes for `logout`. `login` creates a missing session directory with a protected DACL (full access
for you, `SYSTEM` and `Administrators`, nothing inherited from the parent), runs the same pre-start checks as the server, runs the backend's
`account login` with your terminal (the password, the one-time code if two-factor authentication is on, and a Pass extra password if the
account has one) and then lists your vaults, with the vault and share ids that step 5 needs. The backend runs with the session directory as
its application-data directory, so the session file appears under `proton-cli\sessions\` in that directory and not in your real `%APPDATA%`.

The first sign-in may stop at a Proton CAPTCHA: a verify link opens in the browser, and you press Enter in the terminal once it says verified.

To end the session, run `& "<dir>\proton-pass-mcp.exe" logout`. When the session directory does not exist it says there is
nothing to sign out. If Proton cannot be reached, the backend keeps the session and the command fails: retry later, or end the session in the
Proton account settings and delete the session directory. After `logout` `status` is still `ok` and a tool that needs the backend answers
`session_unavailable`.

**Repairing a directory.** `login` and `logout` refuse an existing session directory (or backend folder) that another principal can reach,
and print the command that repairs it; they never change an existing directory. Do not rely on what a folder inherits: a grant that a
parent folder passes down (for example one a sandboxing tool adds to a folder of your profile such as `.local`) makes the server refuse
it. In PowerShell, with SIDs so that it works on any Windows language (`S-1-5-18` is `SYSTEM`, `S-1-5-32-544` is `Administrators`):

```powershell
$dir = "C:\Users\<you>\proton-pass-session"
icacls $dir /inheritance:r /grant:r "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

If `backend\proton.exe` lies in a folder that passes a grant down, do the same for the folder that holds it (step 3).

**Fallback.** Only when you cannot run the subcommands: make the session directory private as above (`New-Item -ItemType Directory`, then
`icacls`), then run the backend by hand with the session directory as its application-data directory:

```powershell
$env:APPDATA = "C:\Users\<you>\proton-pass-session"; $env:LOCALAPPDATA = $env:APPDATA
& "<dir>\backend\proton.exe" account login
```

## 5. Configure

Copy the [example configuration](https://github.com/Ezopek/proton-pass-mcp/blob/main/examples/config.example.json) from the repository (the
archive does not contain it), set `session.directory` to the session directory and `session.executable` to the full path of `<dir>\backend\proton.exe`,
and give the vaults their permissions as in [configuration.md](configuration.md). Its `vault_id` and `share_id` are placeholders: replace them
with the pair that `login` lists.

## 6. Connect a client

Register the server with your MCP client as the command `<dir>\proton-pass-mcp.exe` with the argument `--config` and the path of the
configuration file. Call the `status` tool to see the vaults and their permissions. For the `login` tool see [browser.md](browser.md) first.

## 7. Update

Read the release notes first. For a patch release the notes say "Replace the folder": unpack the new archive next to the old one, point the
client command and `session.executable` at it, and start the server again. The session directory and the configuration stay. A minor release can
have steps of its own; the notes list them.

## 8. Limits

### What the server checks, and what it refuses

The server refuses to start the backend, with a fixed code and no path, when any of these is false. `status` runs the same checks without
starting the backend and does not answer `ok` when one fails; a tool that needs the backend gets the same code, with the next action
`fix_permissions` (`reinstall_backend` for the pin), and the audit line holds that code. The session directory, its parent directories, the backend directory in it and
everything in them give `session_directory_refused`; the backend file and its parent directories give `executable_refused`;
a wrong SHA-256 gives `executable_hash_mismatch`.
When `login` or `logout` refuse because of a parent directory, they name that directory and print no command, because which grant to remove depends
on its DACL. The server never repairs a permission itself.

- All paths are absolute drive paths (`C:\...`), written in their normal form, without UNC (`\\host\share`), `\\?\`, `/`, `..`, streams
  (`:name`), junctions or symbolic links; the backend file ends in `.exe`.
- **Session directory:** its owner is you, `SYSTEM` or `Administrators`; it has a DACL; no principal other than you, `SYSTEM`,
  `Administrators` and `TrustedInstaller` is allowed to read or write its data, or to change its DACL or owner (inherited entries count, and so do entries that only children inherit).
  Fix a refusal with `icacls <dir> /inheritance:r /grant:r "<you>:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"`.
  That does not remove an explicit entry of another principal: remove it too, with `icacls <dir> /remove <principal>`, and look at the result
  with `icacls <dir>`.
- **Backend directory:** when `proton-cli\` exists in the session directory, the same rule holds for it and for everything in it
  (`sessions\`, `logs\` with `salt`, the update-check file); a link inside it is refused too.
- **Backend file:** no other principal may write it, delete it, or change its DACL or owner.
- **Every parent directory up to the drive root:** no other principal may delete a child, delete the directory, write or take over its DACL, or
  hold generic write; creating new entries is allowed (so `C:\` passes). A directory such as `C:\tools` made by an administrator typically
  gives `Authenticated Users` the right to modify what is inside it: it is refused, and the fix is a directory under your profile.
- The SHA-256 of the backend file equals the pin, at every start.

The backend runs with an environment built from scratch (`APPDATA` and `LOCALAPPDATA` are the session directory, plus `SystemRoot` and fixed
`PROTON_*` constants), without a window, inside a Job Object: when the call ends, the deadline passes or an output limit is crossed, the whole process
tree is killed.

A server started without `SystemRoot` in its environment passes these checks (`status` is `ok`) and gets `upstream_unavailable` from the backend: when you start it from a tool that builds
the environment itself, pass `SystemRoot` on.

### Other limits

- The audit log is a file in your profile; unlike on Linux its access is not checked (`--audit-log`: choose a path in your profile).
- An 8.3 short name in a path (`RUNNER~1`) is refused as not real: write the long name.
- `run_with_secret` starts the command suspended, puts it into a Job Object and only then lets it run, so nothing it starts can be outside
  the job. When the call ends or the deadline passes, the whole job is killed, a background process included.
  The command is searched on the `PATH` of the server (with the usual executable extensions), not through a shell, so a `.bat` or a
  shell built-in needs `cmd.exe` named in the command.
  A script needs a native interpreter (for example PowerShell, Python, or Git Bash by its full path). `bash` on `PATH` is often the WSL launcher
  (`C:\Windows\System32\bash.exe`), and a variable the server sets does not reach the WSL side.
