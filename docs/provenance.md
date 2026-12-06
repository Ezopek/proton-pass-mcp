# Provenance of copied code

Code copied from the sibling Go servers (`Ezopek/proton-mail-mcp`, `Ezopek/proton-calendar-mcp`) is listed here with
its source, so that a fix made in one place can be carried to the others.

| What | Where here | Copied from | Changes |
|---|---|---|---|
| Security checks of the `gate` workflow: fetching `gosec` 2.30.0 and `gitleaks` 8.30.1 by SHA-256, running `gosec`, `gitleaks dir` and `govulncheck` v1.10.0 | `.github/workflows/gate.yml`, job `go` | `proton-mail-mcp`, `.github/workflows/gate.yml` (revision `7d07a76`) | the steps run in a matrix job on the Linux leg only; the repository's `.gitleaks.toml` allows the invented markers of the synthetic test fixtures |
| Wrapping the SDK's connection so that a protocol error is written by the server (pattern, not code) | `internal/mcp/transport.go` | idea of `proton-calendar-mcp`, `internal/mcp/transport.go` | written anew: it reads the lines itself, rejects what strict JSON refuses, and answers errors with fixed texts |
