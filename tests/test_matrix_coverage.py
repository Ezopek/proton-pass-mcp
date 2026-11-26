"""Self-check: every design section 13 row (A1-K1) and Story 2.1 row (N1-N9) has a covering test, and none is disabled."""

import ast
import os
import re
import unittest

from tests.support import guards

TESTS = os.path.join(guards.REPO_ROOT, "tests")
ROWS = ("A1", "A2", "A3", "A4", "B1", "B2", "B3", "B4", "C1", "C2", "C3", "C4", "C5", "D1", "D2", "D3",
        "E1", "E2", "E3", "F1", "G1", "G2", "H1", "H2", "I1", "I2", "I3", "J1", "K1",
        "N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9")  # N: the selected-item JSON note rows
ROW_PREFIX = re.compile(r"^test_([A-KN]\d)_")
DISABLERS = ("skip", "skipIf", "skipUnless", "expectedFailure", "skipTest")


def covering_tests():
    """Map matrix row ID -> sorted list of 'module.Class.method' names that carry that ID."""
    found = {}
    for name in sorted(os.listdir(TESTS)):
        if not (name.startswith("test_") and name.endswith(".py")):
            continue
        with open(os.path.join(TESTS, name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=name)
        for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
            for fn in (n for n in cls.body if isinstance(n, ast.FunctionDef)):
                match = ROW_PREFIX.match(fn.name)
                if match:
                    found.setdefault(match.group(1), []).append("%s.%s.%s" % (name[:-3], cls.name, fn.name))
    return {row: sorted(names) for row, names in found.items()}


def missing_rows(found):
    return [row for row in ROWS if not found.get(row)]


class MatrixCoverage(unittest.TestCase):
    def test_every_matrix_row_has_a_covering_test(self):
        found = covering_tests()
        self.assertEqual(missing_rows(found), [])
        self.assertEqual(sorted(set(found) - set(ROWS)), [], "test ID prefix outside the matrix")

    def test_the_coverage_check_itself_detects_a_gap(self):
        found = covering_tests()
        found.pop("D3")
        found["I2"] = []
        self.assertEqual(missing_rows(found), ["D3", "I2"])

    def test_no_test_is_skipped_or_expected_to_fail(self):
        for name in sorted(os.listdir(TESTS)):
            if not (name.startswith("test_") and name.endswith(".py")) or name == "test_matrix_coverage.py":
                continue
            with open(os.path.join(TESTS, name), encoding="utf-8") as handle:
                tree = ast.parse(handle.read(), filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr in DISABLERS:
                    self.fail("%s uses unittest.%s" % (name, node.attr))
                if isinstance(node, ast.Name) and node.id in DISABLERS:
                    self.fail("%s uses %s" % (name, node.id))

    def test_expected_harness_modules_exist(self):
        for name in ("__init__", "guards", "fake_pass_cli", "fake_contract", "tool_table", "synthetic_consumer", "note_fixtures"):
            self.assertTrue(os.path.isfile(os.path.join(TESTS, "support", name + ".py")), name)


if __name__ == "__main__":
    unittest.main()
