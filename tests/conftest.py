"""pytest only: the mutation run (docs/MUTATION-TESTING.md) is the one place pytest loads these tests; unittest and the gate never read this file.

Importing ``tests`` installs the offline audit hook (tests/__init__.py). Here every test first checks that this process has it, so a
process that runs test code without the hook fails every test instead of running them unguarded."""

from tests.support import guards


def pytest_runtest_setup(item):
    assert guards._state["installed"], "this process runs test code without the offline audit hook"
