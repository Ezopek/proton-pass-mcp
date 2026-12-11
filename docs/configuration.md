# Configuration, options and audit log

Optional arguments of the server: `--config FILE`, `--audit-log FILE`, `--cdp-endpoint HOST:PORT`, `--browser-user-data-dir DIR` and `--min-otp-validity SECONDS` (see [browser.md](browser.md) and below).

<a id="minimum-totp-validity"></a>**Minimum TOTP validity.** `--min-otp-validity SECONDS` sets how much of its period a TOTP code must still have when `login` types it or when `login.totp` is read (`run_with_secret`, `read_login`).
Default `4`; a whole number from `4` to `20`. A code with less left is dropped; `login` then waits once for the next code and, if that one is
also too short, refuses with `otp_expiring`. A larger value gives the page more time to accept the code but makes the wait more likely. The
lower bound is the browser write budget (3 s) plus one second: the write must finish inside the validity that was checked, so a smaller
value could hand over a code that expires while it is being typed. The upper bound keeps the wait for the next code within one 30 s period.
A value outside the range, or one that is not a whole number, stops the server at start with an error message.

**Configuration.** One JSON file, by default `~/.config/proton-pass-mcp/config.json` (create it mode 0600 in a 0700 directory). It uses
the core's schema; see `examples/config.example.json`. It names the backend binary (`session.executable`, the pinned `proton-cli` fork
release), the backend session (`session.directory`) and, per vault, the permissions `search`, `titles`, `read`, `create`, `update`,
`trash`, `fill`, `fill_otp`, `fill_formless` and `fill_www`. Every permission is off unless the file turns it on; `fill_otp`, `fill_formless` and `fill_www` take effect only together with `fill`, and `status` reports each as an operation (`fill.otp`, `fill.formless`, `fill.www`) of the vault.
The alias tools use `create`, `update` and `titles`; there is no key of their own, and any other key still refuses the whole file.
Paths are absolute (no `~`). The file is read again on every call, so a change applies to the next call without a restart; the server
never writes it. A missing or invalid file fails closed: every call answers `unavailable` with the code `capability_disabled`.

**Sign-in commands.** `proton-pass-mcp login` and `proton-pass-mcp logout` take one option, `--config FILE` (default as above), and read `session.directory` and `session.executable` from that same file. `login` creates a missing session directory as private (mode `0700`; on Windows a protected DACL) and refuses an existing one that is too open, with the command that repairs it; `logout` never creates it. Both run the server's pre-start checks of the directory and the pinned backend first.

**Audit log.** Every `tools/call` appends one JSON line to `~/.local/state/proton-pass-mcp/audit.jsonl` (created 0600, its directory
0700): `tool`, `vault`, `item_id`, `outcome`, `code` and `time` (UTC), and for `run_with_secret` and `read_login` also `field` (the selector's name, `null` when it is none of the known ones; `run_with_secret` adds `argv0`). Values never appear; `vault` and `item_id` are `null` for
`status` and, for `login`, unless the call filled a form (then they name the login used). For `search` and the reads, `vault` is the vault key
(several keys, comma separated, for a search over several vaults) and `item_id` is the item asked for; text that does not look like a key or an id is logged as `null`. A call whose line cannot be written is answered `unavailable` with the code `audit_unavailable`.
