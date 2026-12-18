// Package community is the adapter for the community proton-cli backend (the pinned upstream release):
// the only argv shapes that may be run, the one-value-per-call writer of `--secret-file NAME=-`, the strict parsers of the CLI's
// JSON, the runner profile, and the Adapter that maps a port request onto those steps.
//
// It imports no process, network or environment package: the runner (the host boundary) asks the
// Profile which argv, stdin and environment are admissible. Stderr is never inspected beyond its
// length and never returned, except that the contract's one error class (the no-session answer: exit 2
// and exactly its two stderr lines) is recognised as a qualified session error; any other failed start
// of a write is an unproved write that the core reports as uncertain. Port of the Python server's community_cli.py.
package community
