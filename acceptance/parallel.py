"""A7: two parallel ``login`` calls from two sessions that share one backend session, then a sequential round.

Pure: the sessions and the page reset are injected (``process.py`` builds the real ones: one ``server.py`` process per session, which is what
two client sessions each have). A session is an object with ``initialize()``, ``call(tool, arguments) -> dict`` (the parsed receipt) and
``close()``. The two calls leave a barrier together, so they overlap in the backend. The sequential round afterwards shows the backend
session still works: it must read the credentials again and finish.
"""

import threading
import time

from .expect import EXPECT

BARRIER_TIMEOUT_S = 60
READY_TIMEOUT_S = 15


def _call(session, origin):
    """One ``login``; a session that fails (a dead process, a broken pipe) is a failed call, never an exception that hides the other's result."""
    try:
        return session.call("login", {"origin": origin})
    except Exception as error:  # noqa: BLE001
        return {"outcome": "harness_error", "code": type(error).__name__}


def _pair(result):
    return (result.get("outcome"), result.get("code")) if isinstance(result, dict) else None


def run(sessions, origins, reset_pages):
    """Round 1: every session calls ``login`` for its own origin, all at once. ``reset_pages()`` puts every tab back on its login form.
    Round 2: the same calls one after the other. Returns ``{"round1": [receipt...], "round2": [receipt...], "pass": bool}``."""
    for session in sessions:
        session.initialize()
    round1 = [None] * len(sessions)
    barrier = threading.Barrier(len(sessions), timeout=BARRIER_TIMEOUT_S)

    def call(index):
        try:
            barrier.wait()
        except threading.BrokenBarrierError:  # the other session never arrived: this one still makes its call
            pass
        round1[index] = _call(sessions[index], origins[index])

    threads = [threading.Thread(target=call, args=(i,)) for i in range(len(sessions))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    reset_pages()
    round2 = [_call(session, origins[i]) for i, session in enumerate(sessions)]
    good = EXPECT["A7"]
    passed = all(_pair(r) in good for r in round1 + round2)
    return {"round1": round1, "round2": round2, "pass": passed}


def judge_site(attempts, expected_logins):
    """The site's own record of the run: ``expected_logins`` authenticated logins and no failed one."""
    logins = [a for a in attempts if a.get("step") == "login"]
    return sum(1 for a in logins if a["authenticated"]) == expected_logins and all(a["authenticated"] for a in logins)


def summary(result):
    """Receipts reduced to the fields a report may hold: outcome, code and the item id."""
    return {name: [{k: r.get(k) for k in ("outcome", "code", "item_id")} if isinstance(r, dict) else None for r in result[name]]
            for name in ("round1", "round2")}


def back_to_forms(origins, open_page, sleep=time.sleep, clock=time.monotonic):
    """Put the tab of each origin back on its ``/plain`` form and wait for the document to be complete. ``open_page(origin)`` is the CDP
    client's handle factory (``call``, ``page_session_id``, ``close``). A page that is not complete in time is a harness error."""
    for each in origins:
        page = open_page(each)
        try:
            page.call("Page.navigate", {"url": each + "/plain"}, session_id=page.page_session_id)
            deadline = clock() + READY_TIMEOUT_S
            while True:
                state = page.call("Runtime.evaluate", {"expression": "document.readyState"}, session_id=page.page_session_id)
                if state.get("result", {}).get("result", {}).get("value") == "complete":
                    break
                if clock() >= deadline:
                    raise TimeoutError("the page did not finish loading")
                sleep(0.2)
        finally:
            page.close()
