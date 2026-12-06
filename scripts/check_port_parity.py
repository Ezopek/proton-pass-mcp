"""Checks that docs/port-parity.md names every Python test method of ``tests/`` and ``process_tests/``.

A test is named when ``Class.method`` appears in the map (a row for one test), or ``Class.*`` appears (a row for a whole class), or a row whose
first cell names the test file has the class as a code token (``Class``), or when the file is the first cell of a row, followed by
``(all)``. A bare method name, or a class name that is not a code token of a row for its file, does not name a test. The stage index at the top of the map does not count. The check goes
with the Python server and is deleted with it. Usage: ``python3 -B -I scripts/check_port_parity.py`` from anywhere; exit 1 and the names of the
unmapped tests when there are any.
"""

import ast
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def table_rows(text):
    """The rows of the tables, minus the stage index (the table whose first cell is ``Stage``)."""
    rows, index = [], False
    for line in text.splitlines():
        if not line.startswith("|"):
            index = False
            continue
        if line.startswith("| Stage |"):
            index = True
        if not index:
            rows.append(line)
    return rows


def unmapped(root=ROOT):
    with open(os.path.join(root, "docs", "port-parity.md"), encoding="utf-8") as handle:
        rows = table_rows(handle.read())
    text = "\n".join(rows)
    missing = []
    for path in sorted(glob.glob(os.path.join(root, "tests", "test_*.py")) + glob.glob(os.path.join(root, "process_tests", "test_*.py"))):
        base = os.path.basename(path)
        whole = any(re.match(r"\| `(?:tests/|process_tests/)?%s` \(all\)" % re.escape(base), row) for row in rows)
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            for method in cls.body:
                if not (isinstance(method, ast.FunctionDef) and method.name.startswith("test")):
                    continue
                if whole or re.search(r"\b%s\.%s\b" % (re.escape(cls.name), re.escape(method.name)), text) or re.search(r"\b%s\.\*" % re.escape(cls.name), text) or any(
                    re.match(r"\|[^|]*%s" % re.escape(base), row) and re.search(r"`(?:[\w/]*\.py::)?%s`" % re.escape(cls.name), row)
                    for row in rows):
                    continue
                missing.append("%s::%s.%s" % (os.path.relpath(path, root), cls.name, method.name))
    return missing


if __name__ == "__main__":
    gaps = unmapped()
    print("\n".join(gaps) if gaps else "every test is named in docs/port-parity.md")
    sys.exit(1 if gaps else 0)
