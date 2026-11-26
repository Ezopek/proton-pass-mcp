# proton-pass-mcp
Stdio MCP server for Proton Pass over proton-cli: search, use secrets in processes without exposing them, browser login fill

## Layout

- `protonpass_tools/` - the host-independent core: operations and policy (`core.py`), the capability contracts, the process adapters for the
  community `proton-cli` fork release and the official `pass-cli` (reference only), the process runner, and the browser login fill
  (`browser_fill.py`), which takes its CDP handle and tab focus from the caller. It imports only the standard library and itself.
- `server.py` - the stdio MCP server over the core (see Server below); `examples/` - the example configuration.
- `tests/` and `process_tests/` - offline suites over fake CLIs and synthetic data. `docs/COMMUNITY-BACKEND.md` records the adopted backend.

## Server

`server.py` is the stdio MCP server (JSON-RPC 2.0, one message per line, standard library only: no SDK, nothing to install from a
network). It offers one tool for now, `status`: which vaults it can use and which permissions are on for each, and whether the
backend is ready, as the core reports it. It never returns a value.

**Install.** Copy `server.py` and the `protonpass_tools/` directory side by side into one directory, for example
`~/.local/share/proton-pass-mcp/`, and register this command with your MCP client (the system Python, isolated mode):

```sh
/usr/bin/python3 -B -I ~/.local/share/proton-pass-mcp/server.py
```

Optional arguments: `--config FILE` and `--audit-log FILE` (the defaults below).

**Configuration.** One JSON file, by default `~/.config/proton-pass-mcp/config.json` (create it mode 0600 in a 0700 directory). It uses
the core's schema; see `examples/config.example.json`. It names the backend binary (`session.executable`, the pinned `proton-cli` fork
release), the backend session (`session.directory`) and, per vault, the permissions `search`, `titles`, `read`, `create`, `update`,
`trash`, `fill` and `fill_otp`. Every permission is off unless the file turns it on; `fill_otp` takes effect only together with `fill`.
Paths are absolute (no `~`). The file is read again on every call, so a change applies to the next call without a restart; the server
never writes it. A missing or invalid file fails closed: every call answers `unavailable` with the code `capability_disabled`.

**Audit log.** Every `tools/call` appends one JSON line to `~/.local/state/proton-pass-mcp/audit.jsonl` (created 0600, its directory
0700): `tool`, `vault`, `item_id`, `outcome`, `code` and `time` (UTC). Values never appear; `vault` and `item_id` are `null` for
`status`. A call whose line cannot be written is answered `unavailable` with the code `audit_unavailable`.

## Tests

```sh
/usr/bin/python3 -B -I -m unittest discover -s tests -t . -v      # unit suite, stdlib only
/usr/bin/python3 -B -I scripts/test_offline.py --quiet 30         # the same suite in a bwrap sandbox (CI)
/usr/bin/python3 -B -I scripts/test_runner.py --quiet 30          # the process suite in a bwrap sandbox (CI)
```
