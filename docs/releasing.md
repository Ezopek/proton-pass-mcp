# Releasing

Releases are published only as GitHub Releases; there is no changelog file. No release has been published yet.

1. Pushing a tag `vX.Y.Z` on a commit of `main` starts `.github/workflows/release.yml`. It refuses any other tag form and any commit that is
   not on `main`.
2. The workflow runs `scripts/release.sh X.Y.Z dist`, which builds, for `linux/amd64` (`tar.gz`) and `windows/amd64` (`zip`), the server, the
   locked backend installed next to it (`tools/backendfetch`), `LICENSE`, `README.md` and `THIRD_PARTY_NOTICES` (`tools/notices`), writes
   `SHA256SUMS` for both archives and ends with `tools/archivecheck` over the result.
3. It runs `-help` of the Linux server from the archive as a smoke test, attaches a build provenance attestation to both archives and creates
   a **draft** release with generated notes. The maintainer publishes it by hand.
4. Each minor release is first tested by hand against test accounts with the procedure in [ACCEPTANCE.md](ACCEPTANCE.md).

How to install from an archive: [linux.md](linux.md), [windows.md](windows.md). The pinned backend of an archive is described in
[backend.md](backend.md).
