# proton-pass-mcp
Stdio MCP server for Proton Pass over proton-cli: search, use secrets in processes without exposing them, browser login fill

## Layout

- `protonpass_tools/` - the host-independent core: operations and policy (`core.py`), the capability contracts, the process adapters for the
  community `proton-cli` fork release and the official `pass-cli` (reference only), the process runner, and the browser login fill
  (`browser_fill.py`), which takes its CDP handle from the caller, and the CDP client behind it (`cdp.py`). It imports only the standard
  library and itself.
- `server.py` - the stdio MCP server over the core (see Server below); `examples/` - the example configuration.
- `tests/` and `process_tests/` - offline suites over fake CLIs and synthetic data. `docs/COMMUNITY-BACKEND.md` records the adopted backend.
- `acceptance/` - the synthetic login site on loopback, the synthetic fixtures (`acceptance/fixtures/`) and the scripted parts of the acceptance
  procedure in `docs/ACCEPTANCE.md` (stage 1: `login`; stage 2: `search`, `run_with_secret` and the reads), which is run by hand against a
  dedicated test account (`examples/config.acceptance.example.json` is its configuration). The offline suites test the tooling only.

## Server

`server.py` is the stdio MCP server (JSON-RPC 2.0, one message per line, standard library only: no SDK, nothing to install from a
network). It offers six tools. Only `read_login` and `read_note` return a secret value.

- `status`: which vaults it can use and which permissions are on for each, and whether the backend is ready, as the core reports it.
- `login(origin, item_id?, item_title?)`: fills and submits the login form of an already open browser tab with the saved credential. The model gets only
  a fixed result code (`ok`, `ambiguous`, `ambiguous_tab`, `browser_required`, `no_matching_login`, `no_fields`, `form_not_submittable`,
  `origin_changed`, `title_mismatch`, `title_not_unique`, `commit_unknown`, `cleanup_unverified`, `scope_denied`, ... as in `protonpass_tools/browser_fill.py` and the core).
  `origin` is exactly `scheme://host[:port]` (no path). The item is the only one in a vault with `fill` on whose URL has exactly that
  origin; several give `ambiguous` with their ids and a second call names one with `item_id` and `item_title` (the candidate's title, copied
  exactly; each is required with the other, else `invalid_request`), so the client's permission prompt shows the entry's name and not only
  its id. Titles are listed only for a vault with `titles` on; with it off the candidates are ids only and such an item cannot be chosen
  by id: `permission_denied`, so turn `titles` on for the vault used for logins if the model should choose. The title is compared exactly
  (no case folding, trimming or normalisation) before any secret is read: another title is `title_mismatch`, and a title that another
  candidate in a vault with `titles` on also has is `title_not_unique` (rename one entry). The title is not written to the audit log.
  The tab is the only open page whose main document has that origin; several give `ambiguous_tab` (close the extra tabs; the tool asks the
  model to close its own tab after the work), none gives `browser_required`. A form whose `action` has another origin than the page is
  refused as `origin_changed` and nothing is written. A page with a code field needs `fill_otp` as well as `fill`.
- `search(vaults, projection, limit, query?, mode?, type_filter?, states?)`: finds items by metadata only: id and type of each match, and the
  title only for a vault with `titles` on (a title projection or a title match on another vault is `scope_denied`). It needs `search` on every
  vault named. Without `query` it lists; with `query` it matches the words in the title (`mode` can also be `title_exact` or `item_id_exact`).
  The result carries `coverage`: when `coverage.complete` is `false` (outcome `incomplete`) the list may be missing items, so an empty
  `matches` is never a "no match". Only `not_found` with `coverage.complete: true` means the item is not there.
- `read_login(vault, item_id, item_title, field)` and `read_note(vault, item_id, item_title)`: return the secret value (`login.username`,
  `login.email`, `login.password` or the note body) **to the model**; use them only when the value itself is needed. The vault's `read` list
  must hold the field (`note.body` for a note), else `scope_denied` and the backend is not asked for anything. `item_title` is the entry's
  exact title, copied from a `search` result (projection `id_type_title`), so the client's permission prompt shows the entry's name and not only
  its id; a call without it, or with an empty or over-long one or one with control characters, is `invalid_request`. The vault needs `titles` on
  as well as the `read` selector (not `search`): with `titles` off every title is refused the same way, `permission_denied`, and nothing is
  compared. The title is compared exactly (no case folding, trimming or normalisation) with the item's real title before the value is read:
  another title is `title_mismatch`, and a title that another active item of the vault also has is `title_not_unique` (rename one entry). The
  check lists the vault's metadata once (no secret), so a backend whose listing cannot prove it is complete answers `coverage_unknown`. The
  title is not written to the audit log. To use a secret in a process without showing it to the model, use `run_with_secret`, which takes no
  title: no one approves it by entry name.
- `run_with_secret(vault, item_id, field, command, env?, cwd?, timeout_s?)`: runs `command` (an argv array, **no shell**, no allowlist) with one
  secret field (`login.username`, `login.email`, `login.password` or `note.body`, which the vault's `read` list must hold) without the value
  reaching the model. The value goes to the command's **stdin** by default: exactly the field's bytes, no newline added, then end of input (a
  program that wants a file can read `/dev/stdin`; there are no temporary files). With `env` (a name matching `[A-Z_][A-Z0-9_]*`) the value is
  in that one variable instead, the rest of the environment is inherited, and stdin is empty; a value with a NUL byte cannot be put in a
  variable (`invalid_request`). The command runs in a session and process group of its own, with a time limit (`timeout_s`, default 30 s, at
  most 300 s) and an output limit (64 KiB of each of stdout and stderr). When the command has exited, and when the time is up, the whole group
  is killed (a background process does not keep the value); a timeout is `outcome: unknown`, `code: timeout`, and the command is never run
  again. The result is `outcome`, `code`, `exit_code` (a negative number is a signal), `stdout`, `stderr`, `masked_count` and `truncated`: every
  exact occurrence of the value in stdout and stderr is replaced by `[masked]` **before** the output is cut to the limit, so a value that
  straddles the limit or two reads cannot get past the mask. **Masking hides only the exact value**: a command that prints it transformed
  (encoded, reversed, split) or stores it (a log, a file) defeats it, so a command must never print, transform or store a secret. A command
  that ran is `ok` whatever its exit code; one that could not be started is `failed` / `spawn_failed`. Refusals are the core's: `scope_denied`,
  `invalid_request` (the arguments are checked, and the empty argv and a bad variable name refused, before any secret is read) and
  `not_found` (the item does not resolve under that vault, or has no such field); any other failure of the read keeps the core's own outcome
  and code (for example `unavailable` / `upstream_unavailable`). The audit line holds the tool, vault, item id, `argv[0]`, outcome and code, never a value. The process boundary is
  `protonpass_tools/child.py`; the decision code (arguments, masking, result codes) is `protonpass_tools/secret_run.py`.

**Browser.** `login` talks to the browser's DevTools endpoint with its own standard-library client (`--cdp-endpoint HOST:PORT`, default
`127.0.0.1:9222`). The browser must be started with remote debugging on that address and have the page open; the endpoint gives full
control of the browser, so keep it on a loopback or otherwise private address. Approval of each `login` is the MCP client's permission
prompt on that tool, configured on the client side; the server has no approval code of its own.

**Install.** Copy `server.py` and the `protonpass_tools/` directory side by side into one directory, for example
`~/.local/share/proton-pass-mcp/`, and register this command with your MCP client (the system Python, isolated mode):

```sh
/usr/bin/python3 -B -I ~/.local/share/proton-pass-mcp/server.py
```

Optional arguments: `--config FILE`, `--audit-log FILE` and `--cdp-endpoint HOST:PORT` (the defaults below and above).

**Configuration.** One JSON file, by default `~/.config/proton-pass-mcp/config.json` (create it mode 0600 in a 0700 directory). It uses
the core's schema; see `examples/config.example.json`. It names the backend binary (`session.executable`, the pinned `proton-cli` fork
release), the backend session (`session.directory`) and, per vault, the permissions `search`, `titles`, `read`, `create`, `update`,
`trash`, `fill` and `fill_otp`. Every permission is off unless the file turns it on; `fill_otp` takes effect only together with `fill`.
Paths are absolute (no `~`). The file is read again on every call, so a change applies to the next call without a restart; the server
never writes it. A missing or invalid file fails closed: every call answers `unavailable` with the code `capability_disabled`.

**Audit log.** Every `tools/call` appends one JSON line to `~/.local/state/proton-pass-mcp/audit.jsonl` (created 0600, its directory
0700): `tool`, `vault`, `item_id`, `outcome`, `code` and `time` (UTC). Values never appear; `vault` and `item_id` are `null` for
`status` and, for `login`, unless the call filled a form (then they name the login used). For `search` and the reads, `vault` is the vault key
(several keys, comma separated, for a search over several vaults) and `item_id` is the item asked for; text that does not look like a key or an id is logged as `null`. A call whose line cannot be written is answered `unavailable` with the code `audit_unavailable`.

## Tests

```sh
/usr/bin/python3 -B -I -m unittest discover -s tests -t . -v      # unit suite, stdlib only
/usr/bin/python3 -B -I scripts/test_offline.py --quiet 30         # the same suite in a bwrap sandbox (CI)
/usr/bin/python3 -B -I scripts/test_runner.py --quiet 30          # the process suite in a bwrap sandbox (CI), incl. the CDP client on loopback
```
