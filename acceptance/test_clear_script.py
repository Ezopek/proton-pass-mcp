"""Offline test of the final-check page script (``internal/fill/js/clear.js``) against a fake single-page sign-in whose state is replaced
when the next step is shown (step 1: username and password; step 2: the code alone). The script must not hand the old form's data to the
page's app. Needs ``node``; skipped when it is not installed. Run: ``python3 -B -m unittest acceptance.test_clear_script``."""

import shutil
import subprocess
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name("clear_script_check.js")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class ClearScriptTest(unittest.TestCase):
    def test_detached_step_does_not_reach_the_app_state(self):
        run = subprocess.run([shutil.which("node"), str(CHECK)], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
