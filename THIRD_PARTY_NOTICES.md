# Third-party notices

This repository is licensed under the MIT license ([LICENSE](LICENSE)). Nothing in it is copied from a third-party project: the test
fixtures model the JSON shapes that the CLIs print and are written for this repository with synthetic values.

The release archives bundle one third-party program, the backend `proton-cli` by roman-16
([roman-16/proton-cli](https://github.com/roman-16/proton-cli), MIT licence). Its licence text follows verbatim.

```text
MIT License

Copyright (c) 2026 Roman

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Release archives

The release archives (`tar.gz` for Linux, `zip` for Windows) do bundle the pinned backend: `proton-cli`
([roman-16/proton-cli](https://github.com/roman-16/proton-cli)) at the release named in `backend.lock.json`, installed as `backend/proton`
(`backend/proton.exe` on Windows) and started as a separate process. Its licence is the MIT text above. Each archive carries its own
`THIRD_PARTY_NOTICES`, written by `tools/notices` for that platform, with the licence and notice files of every Go module linked into the
server and into the backend, and the licence of the Go standard library. The Windows backend links modules that the Linux one does not, among
them `github.com/ProtonMail/winhello` (which the build uses in place of `github.com/go-ctap/winhello`) and `github.com/minio/selfupdate`
with its NOTICE file; `tools/archivecheck` fails a release whose Windows notices do not list both. The official Proton `pass-cli` (GPL-3.0)
is not used, bundled or redistributed, so its licence text is not reproduced here.
