"""``python3 -B -I acceptance <command>`` (see cli.py and docs/ACCEPTANCE.md)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # isolated mode keeps the repository root off the path

from acceptance.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
