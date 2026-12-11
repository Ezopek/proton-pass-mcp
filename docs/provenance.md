# Provenance of copied code

Code copied from the sibling Go servers (`Ezopek/proton-mail-mcp`, `Ezopek/proton-calendar-mcp`) is listed here with
its source, so that a fix made in one place can be carried to the others.

| What | Where here | Copied from | Changes |
|---|---|---|---|
| Security checks of the `gate` workflow: fetching `gosec` 2.30.0 and `gitleaks` 8.30.1 by SHA-256, running `gosec`, `gitleaks dir` and `govulncheck` v1.10.0 | `.github/workflows/gate.yml`, job `go` | `proton-mail-mcp`, `.github/workflows/gate.yml` (revision `7d07a76`) | the steps run in a matrix job on the Linux leg only; the repository's `.gitleaks.toml` allows the invented markers of the synthetic test fixtures |
| Wrapping the SDK's connection so that a protocol error is written by the server (pattern, not code) | `internal/mcp/transport.go` | idea of `proton-calendar-mcp`, `internal/mcp/transport.go` | written anew: it reads the lines itself, rejects what strict JSON refuses, and answers errors with fixed texts |
| The Backend lock: the pinned release `backend.lock.json` and its embedding package | `backend.lock.json`, `lockdata.go` | `proton-calendar-mcp`, `backend.lock.json`, `lockdata.go` (revision `4c7b4c5`) | module path; repository `Ezopek/proton-cli`, tag `v5.6.0-ezop.1`, version `5.6.0-ezop.1`, asset names and the four SHA-256 values of the fork release |
| Lock parser and validator, and the checksum and version gate | `internal/backendlock/` (`lock.go`, `gate.go`, `doc.go` and their tests) | `proton-calendar-mcp`, `internal/backendlock/` (revision `4c7b4c5`) | module path and environment variable prefix; the version rule accepts only `X.Y.Z-ezop.N` (N a positive number without a leading zero); tests rewritten for the fork version (the plain upstream version and other fork builds are now the rejected ones) and for the full pinned hashes |
| Installer of the pinned backend from its release | `tools/backendfetch/` | `proton-calendar-mcp`, `tools/backendfetch/` (revision `4c7b4c5`) | module path, user agent and environment variable prefix; fork version in the fixtures; one added test, `pinned_test.go`, that the embedded lock carries the full pinned hashes and that a fetch under it refuses data that does not match |
| Decision of the weekly backend check | `tools/backendwatch/` | `proton-calendar-mcp`, `tools/backendwatch/` (revision `4c7b4c5`) | module path; texts name the pinned repository instead of an upstream and point at `docs/COMMUNITY-BACKEND.md`; fork tags in the tests |
| Release script: Linux `tar.gz` and Windows `zip`, each with the server, the pinned backend and notices, and `SHA256SUMS` | `scripts/release.sh` | `proton-calendar-mcp`, `scripts/release.sh` (revision `4c7b4c5`) | names; the backend is `Ezopek/proton-cli`; `docs` is not packed; the module of the backend itself is the fork's pseudo-version, which the module proxy does not serve, so its licence is the file `tools/notices/backend-main/LICENSE` (the fork's `LICENSE` at the pinned tag); the script ends with `tools/archivecheck` |
| Draft-only release workflow with the build provenance attestation | `.github/workflows/release.yml` | `proton-calendar-mcp`, `.github/workflows/release.yml` (revision `4c7b4c5`) | names; the smoke test runs `-help` of the server (it has no `doctor` command) |
| The notices tool: modules of a binary, licence and notice files, the rendered `THIRD_PARTY_NOTICES` | `tools/notices/` | `proton-calendar-mcp`, `tools/notices/` (revision `4c7b4c5`) | the server's name in the section title |
| The backend's environment on Windows: `APPDATA` and `LOCALAPPDATA` set to the private session directory (pattern, not code) | `internal/backend/community/env_windows.go` | idea of `proton-calendar-mcp`, `internal/runner/env.go` | written anew for the community profile, with `SystemRoot` and the fixed `PROTON_*` constants |
| The `login` and `logout` subcommands that run the backend's sign-in with the caller's terminal (idea, not code) | `cmd/proton-pass-mcp/interactive.go`, `internal/interactive/` | idea of `proton-calendar-mcp`, `login.go` | written anew: the server's own pre-start checks and environment, a private session directory created at login, a vault list after the sign-in |

## The removed Python server

The repository held a Python server (`server.py`, `protonpass_tools/`, the Python tests and the Python-to-Go differential harness) until the Go server replaced it.
The last commit that still has all of it is `c33efe7f95356136925cf571c2028fc34b1e129f`. To bring it back, check that commit out or revert the commit that removed it.
Comments in the Go sources that name a Python file or test (for example "Translation of `tests/test_read.py`") name the file as it is at that commit.
