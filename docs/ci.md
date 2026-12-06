# What CI checks

The `gate` workflow (`.github/workflows/gate.yml`) runs on every pull request to `main` and on every push to it. The required `gate` check
passes only when all of this passes:

- **On Linux (`ubuntu-24.04`) and on Windows (`windows-latest`):** `go build ./...`, `go vet ./...`, `gofmt -l .` (any listed file fails) and
  `go test ./...`.
- **On Linux only:** the differential harness (the Python server against the Go server on a shared corpus), `gosec`, a `gitleaks` scan of
  the tree (`.gitleaks.toml` allows only the invented markers of the synthetic fixtures) and `govulncheck`. `gosec` and `gitleaks` are
  downloaded by version and checked against a SHA-256 before they run.
- **The Python checks, until that server is removed:** every Python test is named in the port-parity map (`scripts/check_port_parity.py`),
  and the offline and process suites run in a `bwrap` sandbox.
- If the gate fails on `main`, an issue is opened.

Other workflows: `release.yml` builds a draft release from a `vX.Y.Z` tag ([releasing.md](releasing.md)); `backend-watch.yml` runs weekly
and opens an issue when the pinned backend has a newer release or a known vulnerability ([backend.md](backend.md)); `mutation-go.yml` and
`mutation.yml` run mutation tests on pull requests and on demand; they are advisory and not part of `gate` ([MUTATION-TESTING.md](MUTATION-TESTING.md)).

Besides `gate`, a pull request needs the review check before it can merge.
