// Package community is the adapter for the community proton-cli backend (the pinned fork release):
// the only argv shapes that may be run, the secret-frames writer, the strict parsers of the CLI's
// JSON, the runner profile, and the Adapter that maps a port request onto those steps.
//
// It imports no process, network or environment package: the runner (the host boundary) asks the
// Profile which argv, stdin and environment are admissible. Stderr is never inspected beyond its
// length and never returned; there are no error classes, so a failed start of a write is an unproved
// write that the core reports as uncertain. Port of the Python server's community_cli.py.
package community
