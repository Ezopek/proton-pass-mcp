# Layout

The server is a Go program, `cmd/proton-pass-mcp`. It runs the pinned backend (`proton-cli`, see [backend.md](backend.md)) as a separate process
and answers MCP over stdio.

- `cmd/proton-pass-mcp/` - the program: options, start-up, the backend check.
- `internal/mcp/` - the MCP layer: the strict stdio transport and the twenty-one tool definitions (`tools.json`).
- `internal/core/` - the one place that decides what a tool call may do: it reads the configuration on every call, applies one fixed
  check order and answers with a receipt that holds no value (except the one value a read returns).
- `internal/config/` - reads the configuration file ([configuration.md](configuration.md)); `internal/audit/` - the audit log.
- `internal/live/`, `internal/backend/community/`, `internal/runner/` - the backend: the capability contract of the pinned release, its
  adapter, and the process runner that starts exactly one hash-pinned executable with a scrubbed environment. `internal/backendlock/` holds
  the pin ([backend.md](backend.md)).
- `internal/fill/` and `internal/cdp/` - the browser login: the fill, and the DevTools client behind it ([browser.md](browser.md)).
- `internal/secretrun/` and `internal/child/` - `run_with_secret`: the decision code and the process boundary.
- `internal/contract/`, `internal/strictjson/`, `internal/qualification/` - shared vocabulary, strict JSON parsing and backend version facts.
- `internal/boundary/` - process tests that cross packages; it has no production code.
- `tools/` - `backendfetch` (installs the pinned backend), `backendwatch` (the weekly backend check), `notices` (the third-party notices)
  and `archivecheck` (checks a release archive).
- `scripts/` - `release.sh` ([releasing.md](releasing.md)) and the helpers of the CI jobs.
- `acceptance/` - the synthetic login site on loopback, the synthetic fixtures and the scripted parts of the procedure in
  [ACCEPTANCE.md](ACCEPTANCE.md). `examples/` holds the example configurations.
- `docs/` - this documentation. [port-parity.md](port-parity.md) records how the Go port was checked against the earlier Python server.

The earlier Python server (`server.py`, `protonpass_tools/`, `tests/`, `process_tests/`) is still in the repository and is being removed.
