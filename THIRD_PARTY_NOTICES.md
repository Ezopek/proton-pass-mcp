# Third-party notices

This repository is licensed under the MIT license ([LICENSE](LICENSE)). One file in it comes from another MIT-licensed project and
carries that project's notice:

- `tests/support/secret-frames-vectors.json` is a test-vector file (48 vectors for the `secret-frames/1` stdin format) copied from
  the `proton-cli` fork [Ezopek/proton-cli](https://github.com/Ezopek/proton-cli), where it is
  `internal/cli/kit/testdata/secret-frames-vectors.json` on branch `ezop`. The fork is a fork of
  [roman-16/proton-cli](https://github.com/roman-16/proton-cli) and keeps that project's licence file unchanged. The format and the
  vector file are additions of the fork (the upstream repository has no `secretframes.go`). Its licence text follows verbatim.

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

Nothing else in this repository is copied from a third-party project. The test fixtures model the JSON shapes that the CLIs print and
are written for this repository with synthetic values. The plugin starts `proton-cli` (MIT, see above) or the official Proton `pass-cli`
(GPL-3.0) as a separate process that the user installs; neither is bundled or redistributed here, so their licence texts are not
reproduced here.
