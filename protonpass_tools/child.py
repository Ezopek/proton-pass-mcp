"""The process boundary of ``run_with_secret``: starts the model's command and feeds its output to the masking sinks.

``run_child`` starts the argv without a shell, in a session of its own (so a process group of its own), with all three standard streams
piped or closed (the server's own stdin and stdout are the MCP transport and the child never sees them). The secret reaches it only on its
stdin (the exact bytes, written without blocking beside the reads, then end of input) or in the one environment variable the caller names;
the rest of the environment is inherited. The command is started at most once and never retried. It has no temporary file, no allowlist
and no shell.

The whole group is killed with SIGKILL, before the leader is reaped (so the group id cannot have been reused), on every way out: on timeout, and
also when the command has exited (a leftover background process would keep the value). Output is read to the end whatever the limits of the
sinks are (a child that is not drained would block and end as a false timeout); what is kept is the sinks' business. After the leader has
exited the pipes get ``DRAIN_GRACE_S`` more to reach end of file (a grandchild may hold them open). Nothing here carries output, the
argument vector or an exception text in an exception, a log or a return value.

It needs ``os.waitid`` (Linux).
"""

import os
import selectors
import signal
import subprocess
import time

DRAIN_GRACE_S = 1.0  # how long the pipes may stay open after the leader has exited
REAP_S = 5.0  # the final wait after SIGKILL
_TICK_S = 0.05
_CHUNK = 65536


def _exited(pid):
    """True once the leader has exited; it stays unreaped (WNOWAIT), so its group id is still ours."""
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def run_child(argv, *, stdin, env, cwd, timeout_s, sinks):
    """Run ``argv``; returns ``(termination, exit_code)``: ``("exited", code)`` (a negative code is a signal), ``("timeout", None)`` or
    ``("spawn_failed", None)`` (nothing started). ``stdin``: bytes to send, or None for no input; ``env``: None or a one-entry mapping added to
    the inherited environment; ``sinks``: objects with ``feed(bytes)`` for stdout and for stderr."""
    environment = None
    if env is not None:
        environment = dict(os.environ)
        environment.update(env)
    try:
        proc = subprocess.Popen(list(argv), shell=False, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=environment, cwd=cwd, close_fds=True,
                                start_new_session=True)
    except Exception:  # noqa: BLE001 - nothing was started; no exception text is carried
        return "spawn_failed", None
    deadline = time.monotonic() + timeout_s
    selector = selectors.DefaultSelector()
    termination = "exited"
    try:
        for pipe, sink in zip((proc.stdout, proc.stderr), sinks):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, sink)
        open_pipes = 2
        pending = memoryview(stdin) if stdin else None
        if proc.stdin is not None:
            if pending is None:
                proc.stdin.close()  # nothing to send: end of input at once
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE, None)
        exit_at = None
        while True:
            now = time.monotonic()
            if now >= deadline:
                termination = "timeout"
                break
            if exit_at is not None and (not open_pipes or now >= exit_at + DRAIN_GRACE_S):
                break
            for key, _mask in selector.select(min(_TICK_S, deadline - now)):
                if key.data is None:  # the child's stdin is writable
                    try:
                        pending = pending[os.write(key.fd, pending[:_CHUNK]):]
                    except BlockingIOError:
                        continue
                    except OSError:  # the child closed its end: it has all it will read
                        pending = pending[:0]
                    if not pending:
                        selector.unregister(key.fileobj)
                        proc.stdin.close()
                    continue
                try:
                    chunk = os.read(key.fd, _CHUNK)
                except BlockingIOError:
                    continue
                if chunk:
                    key.data.feed(chunk)
                else:
                    selector.unregister(key.fileobj)
                    open_pipes -= 1
            if exit_at is None and _exited(proc.pid):
                exit_at = time.monotonic()
    except Exception:  # noqa: BLE001 - the process exists: its outcome is unknown
        termination = "timeout"
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # before the reap: an unreaped leader still reserves the group id
        except OSError:
            pass
        try:
            proc.wait(timeout=REAP_S)
        except Exception:  # noqa: BLE001
            termination = "timeout"
        for close in (selector.close, proc.stdout.close, proc.stderr.close, proc.stdin.close if proc.stdin is not None else None):
            try:
                if close is not None:
                    close()
            except Exception:  # noqa: BLE001
                pass
    if termination == "exited" and proc.returncode is not None:
        return "exited", proc.returncode
    return "timeout", None
