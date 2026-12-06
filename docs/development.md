# Development

You need Go (the version in `go.mod`). Linux and Windows are the two supported systems.

```sh
go build ./...
go vet ./...
gofmt -l .
go test ./...
```

Build the server and install the pinned backend next to it:

```sh
go build -o proton-pass-mcp ./cmd/proton-pass-mcp
go run ./tools/backendfetch --target .
```

`go run ./tools/backendfetch` downloads the one backend release this version is pinned to, checks it against the hashes in
`backend.lock.json` and installs it as `backend/proton` (`backend/proton.exe` on Windows); see [backend.md](backend.md).

Tests use only synthetic data, or sanitised recordings from a dedicated test account. Process tests start fake command lines, never the real
backend. What the continuous checks run is in [ci.md](ci.md); how a release is made is in [releasing.md](releasing.md); the procedure that
runs the server against a live test account is [ACCEPTANCE.md](ACCEPTANCE.md); the layout is in [layout.md](layout.md).

Until the Python server is removed, its suites run in the same checks:

```sh
/usr/bin/python3 -B -I -m unittest discover -s tests -t . -v      # unit suite, stdlib only
/usr/bin/python3 -B -I scripts/test_offline.py --quiet 30         # the same suite in a bwrap sandbox (CI)
/usr/bin/python3 -B -I scripts/test_runner.py --quiet 30          # the process suite in a bwrap sandbox (CI), incl. the CDP client on loopback
```

Every change goes in through a pull request that passes the `gate` check and the review check (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
