# proton-pass-mcp
Stdio MCP server for Proton Pass over proton-cli: search, use secrets in processes without exposing them, browser login fill

## Layout

- `protonpass_tools/` - the host-independent core: operations and policy (`core.py`), the capability contracts, the process adapters for the
  community `proton-cli` fork release and the official `pass-cli` (reference only), the process runner, and the browser login fill
  (`browser_fill.py`), which takes its CDP handle and tab focus from the caller. It imports only the standard library and itself.
- `tests/` and `process_tests/` - offline suites over fake CLIs and synthetic data. `docs/COMMUNITY-BACKEND.md` records the adopted backend.

## Tests

```sh
/usr/bin/python3 -B -I -m unittest discover -s tests -t . -v      # unit suite, stdlib only
/usr/bin/python3 -B -I scripts/test_offline.py --quiet 30         # the same suite in a bwrap sandbox (CI)
/usr/bin/python3 -B -I scripts/test_runner.py --quiet 30          # the process suite in a bwrap sandbox (CI)
```
