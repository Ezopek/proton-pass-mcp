"""Search files for the synthetic markers (password, username, seed and the codes of a time range) and say where, never what.

Used for T3 (transcripts, server log), T9 (the browser's form history and password store) and T10 (the code never reaches a transcript).
An incomplete search is not a clean one: a path that is missing, unreadable, a link or too big is reported as not searched.
"""

import glob
import os
import re
import stat

from . import PASSWORD, SEED, USERNAME, totp

LIMIT = 50_000_000  # bytes: a larger file is not searched
PROFILE_FILES = ("Login Data", "Web Data")  # in the profile's ``Default`` directory; their journals and WAL files count too


def markers(start, end):
    """``kind -> values`` for the credentials and for the code of every 30 s step from ``start`` to ``end`` (unix seconds), one more at each end."""
    key = totp.key_of(SEED)
    first, last = max(0, int(start) // totp.STEP_S - 1), int(end) // totp.STEP_S + 1
    return {"password": [PASSWORD], "username": [USERNAME], "seed": [SEED],
            "code": sorted({totp.hotp(key, counter) for counter in range(first, last + 1)})}


def find(corpus, wanted):
    """``corpus``: source name -> text. Sorted ``(source, kind)`` for every marker found. A code is a whole run of digits."""
    found = set()
    for source, text in corpus.items():
        for kind, values in wanted.items():
            for value in values:
                pattern = r"(?<![0-9])%s(?![0-9])" % re.escape(value) if kind == "code" else re.escape(value)
                if re.search(pattern, text):
                    found.add((source, kind))
    return sorted(found)


def _is_content(path):
    """A regular file or a link (reported as not searched); a socket, pipe or device holds no content (and a pipe would block a read)."""
    mode = os.lstat(path).st_mode
    return stat.S_ISREG(mode) or stat.S_ISLNK(mode)


def _read(path, limit):
    try:
        if os.path.islink(path) or os.path.getsize(path) >= limit:
            return None
        with open(path, "rb") as handle:
            return handle.read().decode("latin-1")  # bytes, one character each: a database file is searched like text
    except OSError:
        return None


def collect(paths, limit=LIMIT):
    """``(files, not_searched, not_content)``: the text of every file under the given paths and what could not be searched."""
    files, skipped, ignored = {}, [], []
    for path in paths:
        path = os.path.abspath(path)
        if os.path.isdir(path) and not os.path.islink(path):
            for base, dirs, names in os.walk(path, onerror=lambda error: skipped.append(error.filename)):
                for name in dirs:  # a link to a directory is not followed: it is not searched
                    if os.path.islink(os.path.join(base, name)):
                        skipped.append(os.path.join(base, name))
                for name in names:
                    _add(os.path.join(base, name), files, skipped, ignored, limit)
        elif os.path.lexists(path):
            _add(path, files, skipped, ignored, limit)
        else:
            skipped.append(path)
    return files, skipped, ignored


def _add(path, files, skipped, ignored, limit):
    if not _is_content(path):
        ignored.append(path)
        return
    text = _read(path, limit)
    if text is None:
        skipped.append(path)
    else:
        files[path] = text


def run(paths, start, end, limit=LIMIT, out=print):
    """Print one line per hit (path and kind), per file not searched and a total. Exit status: 1 on a hit, 2 when nothing was found but a
    path was not searched, else 0."""
    files, skipped, ignored = collect(paths, limit)
    hits = find(files, markers(start, end))
    for path, kind in hits:
        out("HIT  %s  %s" % (path, kind))
    for path in skipped:
        out("NOT SEARCHED: %s" % path)
    for path in ignored:
        out("NOT CONTENT (socket, pipe or device): %s" % path)
    out("%d files scanned, %d hits, %d not searched, %d not content" % (len(files), len(hits), len(skipped), len(ignored)))
    return 1 if hits else (2 if skipped else 0)


def profile_paths(profile_dir):
    """The form-history and password-store files of a Chromium profile directory, with their journals; the plain names when absent, so the
    search reports them as not searched instead of passing."""
    found = []
    for name in PROFILE_FILES:
        base = os.path.join(profile_dir, "Default", name)
        found += sorted(glob.glob(glob.escape(base) + "*")) or [base]
    return found
