# What CI checks

The `gate` workflow (`.github/workflows/gate.yml`) runs on every pull request to `main`, on every push to it and once a week on `main` (Monday), so that a new advisory is noticed in a quiet repository. The required `gate` check
passes only when all of this passes:

- **On Linux (`ubuntu-24.04`) and on Windows (`windows-latest`):** `go build ./...`, `go vet ./...`, `gofmt -l .` (any listed file fails) and
  `go test ./...`.
- **On Linux only:** `gosec`, a `gitleaks` scan of
  the tree (`.gitleaks.toml` allows only the invented markers of the synthetic fixtures) and `govulncheck`, which scans the Go dependencies for known vulnerabilities and fails the gate on a finding. `gosec` and `gitleaks` are
  downloaded by version and checked against a SHA-256 before they run.
- If the gate fails on `main` (a push, the weekly run or a manual run), an issue is opened.

Other workflows: `release.yml` builds a draft release from a `vX.Y.Z` tag ([releasing.md](releasing.md)); `backend-watch.yml` runs weekly
and opens an issue when the pinned backend has a newer release or a known vulnerability, and comments on that issue when a later run finds a different latest release or vulnerability list ([backend.md](backend.md)); `mutation-go.yml` runs mutation tests on pull requests and on demand; it is advisory and separate from `gate` ([MUTATION-TESTING.md](MUTATION-TESTING.md)).

Besides `gate`, a pull request needs the review check before it can merge.
