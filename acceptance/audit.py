"""Read the server's audit log for a time range and say what it records, as lines and counts (A3, A4, A5, A6 and the read prompt).

The audit log holds no value by design (tool, vault key, item id, outcome, code, time and, for ``run_with_secret``, ``argv0``; for the login tools ``field`` and ``matched_origin``), so printing
its lines is safe. A line that is not valid JSON is counted as unreadable, never skipped silently.
"""

import calendar
import json
import time

FIELDS = ("time", "tool", "vault", "item_id", "outcome", "code", "argv0", "field", "matched_origin")


def _seconds(stamp):
    """The unix seconds of the log's ``YYYY-MM-DDTHH:MM:SSZ`` stamp, or None."""
    try:
        return calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def summarize(text, start, end):
    """``{"lines": [...], "counts": {"tool outcome code": n}, "unreadable": n}`` for the audit lines whose time lies in ``start``..``end``
    (unix seconds, both ends included; the log's stamps have whole seconds, so ``start`` is rounded down). A line without a readable time
    counts as unreadable."""
    start = int(start)
    lines, counts, unreadable = [], {}, 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            record = None
        when = _seconds(record.get("time")) if isinstance(record, dict) else None
        if when is None:
            unreadable += 1
        elif start <= when <= end:
            lines.append({key: record.get(key) for key in FIELDS if key in record})
            name = " ".join(str(record.get(key)) for key in ("tool", "outcome", "code"))
            counts[name] = counts.get(name, 0) + 1
    return {"lines": lines, "counts": dict(sorted(counts.items())), "unreadable": unreadable}
