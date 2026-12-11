// Package runner is the host process boundary of the backend: it starts exactly one fixed,
// hash-pinned executable with an argv shape a Profile admits, a scrubbed environment, a closed stdin
// (except for the one shape that carries a template, written in bounded chunks and never shown in
// argv, a String or an error), separately capped output and one monotonic deadline, in an owned
// session and process group, and kills the whole group before it reaps the leader.
//
// It performs no login, never looks anything up on PATH, never logs, and never carries process
// output or paths in an error. Contained is always false: only the owned process group is killed, so
// a descendant that calls setsid escapes (a documented residual).
//
// Finite time bound. Run and ProbeVersion run the whole sequence (directory check, executable
// verification, spawn, supervision, kill, reap) in one goroutine per call, while the caller waits for
// at most timeout + CallerGrace for an outcome. The constructor and the public checks run in the
// caller's goroutine and have no total deadline. A caller that gives up receives Timeout, never
// SpawnFailed: a spawn may exist or may still happen; a late spawn is killed and reaped by the
// worker. Every call needs a slot of a process-wide pool (MaxActiveWorkers); when all are taken a
// call is refused as SpawnFailed. A leader that survives SIGKILL for longer than ReapBound keeps its
// slot until it is reaped.
//
// On Windows the process starts in a Job Object (kill on close, no breakaway) in place of a process
// group, and the access rule of the session directory, the backend file and their ancestors is a
// DACL check (dacl_rule.go) in place of the file mode. The job is assigned right after the start,
// so a descendant started before that escapes; the backend starts none. A command chosen by a
// model (run_with_secret) runs in the same kind of job (internal/child).
//
// On macOS the boundary is the Linux one (a process group, the file mode checks, the kill before the reap). The leader's exit is awaited on a
// kqueue instead of waitid, descriptors are listed through /dev/fd and file times come from the BSD stat fields.
package runner
