"""The shared vectors of ``fold_title``: the Go port (internal/core) reads the same file and must give the same answers."""

import json
import os
import unittest

from protonpass_tools.core import fold_title

VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "testdata", "fold_title_vectors.json")


class FoldTitleVectors(unittest.TestCase):
    def test_every_vector(self):
        with open(VECTORS, encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertGreater(len(document["vectors"]), 50)
        for vector in document["vectors"]:
            with self.subTest(input=vector["input"]):
                self.assertEqual(fold_title(vector["input"]), vector["folded"])


if __name__ == "__main__":
    unittest.main()
