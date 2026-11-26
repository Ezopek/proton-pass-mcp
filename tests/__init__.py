"""Offline test package. Importing it installs the guards before any test code runs, except for an operator-run live recipe."""

import os
import sys


def is_live_recipe(orig_argv):
    """True only for ``python3 -B -m tests.<package>`` where ``tests/<package>/__main__.py`` exists: such a recipe starts real
    processes, opens real sockets and needs the real HOME, so the offline guards (which deny all three) must not wrap it. A test module
    (``-m tests.test_x``) and ``unittest`` are never exempt; CI and the suite never run a recipe, and this tree ships none."""
    if "-m" not in orig_argv:
        return False
    target = orig_argv[orig_argv.index("-m") + 1:][:1]
    parts = target[0].split(".") if target else []
    return (len(parts) == 2 and parts[0] == "tests" and parts[1].isidentifier()
            and os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(__file__)), parts[1], "__main__.py")))


if not is_live_recipe(getattr(sys, "orig_argv", [])):
    from tests.support import guards

    guards.install()
