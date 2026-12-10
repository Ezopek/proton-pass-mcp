# Installing on Windows

Native Windows (`windows/amd64`), with every tool of the server, `run_with_secret` included. macOS and `arm64` are not supported.

Install from the release archive (steps below). As the alternative, build from source: run this in PowerShell in a clone of the repository (Go installed), then use the repository folder as the unpacked archive in the steps below:

```powershell
go build -o proton-pass-mcp.exe ./cmd/proton-pass-mcp
go run ./tools/backendfetch --target . --platform windows/amd64
```

## 1. Install

1. Download the `proton-pass-mcp_<version>_windows_amd64.zip` archive and `SHA256SUMS` from the release. Check the archive:
   `Get-FileHash -Algorithm SHA256 .\proton-pass-mcp_<version>_windows_amd64.zip` must equal its line in `SHA256SUMS`.
2. Unpack it **under your user profile**, for example `C:\Users\<you>\proton-pass-mcp`. The archive holds `proton-pass-mcp.exe`
   and `backend\proton.exe` (the pinned backend, a fork of `proton-cli`; the server runs it only when its SHA-256 equals the pin in the program).
3. Make a directory for the backend's saved session, also under your profile, for example `C:\Users\<you>\proton-pass-session`, and make it
   private from the start. Do not rely on what it inherits: a grant that a parent folder passes down (for example one a sandboxing tool adds to a
   folder of your profile such as `.local`) makes the server refuse it. In PowerShell, with SIDs so that it works on any Windows language
   (`S-1-5-18` is `SYSTEM`, `S-1-5-32-544` is `Administrators`):

   ```powershell
   $dir = "C:\Users\<you>\proton-pass-session"
   New-Item -ItemType Directory -Path $dir | Out-Null
   icacls $dir /inheritance:r /grant:r "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

   If `backend\proton.exe` lies in a folder that passes a grant down, do the same for the folder that holds it (step 2).
4. Copy [`examples/config.example.json`](../examples/config.example.json) from the repository (the archive does not contain it), set `session.directory` to the session directory and `session.executable` to the full path of
   `backend\proton.exe`, and give the vaults their permissions as in [configuration.md](configuration.md).
5. Register the server with your MCP client as the command `C:\Users\<you>\proton-pass-mcp\proton-pass-mcp.exe` with the argument `--config`
   and the path of the configuration file.
6. Sign the backend in once, with the session directory as its application-data directory (the server does it for the backend on every
   call; for the one-time sign-in use the same setting by hand):

   ```powershell
   $env:APPDATA = "C:\Users\<you>\proton-pass-session"; $env:LOCALAPPDATA = $env:APPDATA
   & "C:\Users\<you>\proton-pass-mcp\backend\proton.exe" account login
   ```

   The first sign-in may stop at a Proton CAPTCHA: a verify link opens in the browser, and you press Enter in the terminal once it says
   verified.

   The configuration's `vault_id` and `share_id` in the [example configuration](../examples/config.example.json) are placeholders. With the same two variables set,
   list the real pair and replace both in your copy:

   ```powershell
   & "C:\Users\<you>\proton-pass-mcp\backend\proton.exe" pass vaults list --output=json
   ```

   The session file appears under `proton-cli\sessions\` in that directory and not in your real `%APPDATA%`.

## 2. What the server checks, and what it refuses

The server refuses to start the backend, with a fixed code and no path, when any of these is false. `status` runs the same checks without
starting the backend and does not answer `ok` when one fails; a tool that needs the backend gets the same code, with the next action
`fix_permissions` (`reinstall_backend` for the pin), and the audit line holds that code. The session directory, its parent directories, the backend directory in it and
everything in them give `session_directory_refused`; the backend file and its parent directories give `executable_refused`;
a wrong SHA-256 gives `executable_hash_mismatch`. The server never repairs a permission itself.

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

## 3. Limits

- The audit log is a file in your profile; unlike on Linux its access is not checked (`--audit-log`: choose a path in your profile).
- An 8.3 short name in a path (`RUNNER~1`) is refused as not real: write the long name.
- `run_with_secret` starts the command suspended, puts it into a Job Object and only then lets it run, so nothing it starts can be outside
  the job. When the call ends or the deadline passes, the whole job is killed, a background process included.
  The command is searched on the `PATH` of the server (with the usual executable extensions), not through a shell, so a `.bat` or a
  shell built-in needs `cmd.exe` named in the command.
  A script needs a native interpreter (for example PowerShell, Python, or Git Bash by its full path). `bash` on `PATH` is often the WSL launcher
  (`C:\Windows\System32\bash.exe`), and a variable the server sets does not reach the WSL side.
