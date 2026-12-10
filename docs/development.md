# Development

You need Go (the version in `go.mod`, the only place a Go version is set). Linux and Windows are the two supported systems.

```sh
go build ./...
go vet ./...
gofmt -l .
go test ./...
```

## Building from source

Install from a release archive if you can ([linux.md](linux.md), [windows.md](windows.md)). To build instead, clone the repository and build
the server, then install the pinned backend next to it:

```sh
git clone https://github.com/Ezopek/proton-pass-mcp.git && cd proton-pass-mcp
go build -o proton-pass-mcp ./cmd/proton-pass-mcp
go run ./tools/backendfetch --target .
```

On Windows (PowerShell, Go installed) build `proton-pass-mcp.exe` and fetch the Windows backend:

```powershell
go build -o proton-pass-mcp.exe ./cmd/proton-pass-mcp
go run ./tools/backendfetch --target . --platform windows/amd64
```

The folder you built in then stands for the unpacked archive in the install docs. A build made this way reports the version `0.0.0-dev`;
releases set it from the tag (see [releasing.md](releasing.md)).

`go run ./tools/backendfetch` downloads the one backend release this version is pinned to, checks it against the hashes in
`backend.lock.json` and installs it as `backend/proton` (`backend/proton.exe` on Windows); see [backend.md](backend.md).

Tests use only synthetic data, or sanitised recordings from a dedicated test account. Process tests start fake command lines, never the real
backend. What the continuous checks run is in [ci.md](ci.md); how a release is made is in [releasing.md](releasing.md); the procedure that
runs the server against a live test account is [ACCEPTANCE.md](ACCEPTANCE.md); the layout is in [layout.md](layout.md).

Every change goes in through a pull request that passes the `gate` check and the review check (see [CONTRIBUTING.md](../CONTRIBUTING.md)).
