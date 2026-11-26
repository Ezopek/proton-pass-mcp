#!/usr/bin/python3 -I
"""Synthetic stand-in for the community `proton pass ...` CLI in the process tests. It is not that CLI and knows nothing of it.

Scripted by VERB from ``$XDG_CONFIG_HOME/state.json``: {"<verb>": {"stdout_b64": ..., "exit": 0, "ignore_stdin": false}} for the verbs
vaults, list, get, create, update, trash, trash-list and trash-restore. It appends one record per call to ``$XDG_CONFIG_HOME/record.jsonl`` (argv, the sorted names and
the HOME / XDG_CONFIG_HOME values of its environment, and the exact bytes it received on stdin as hex) and reads stdin only when the argv
names ``--secret-frames=-``, unless the scenario says ``ignore_stdin``. It never touches the network.
"""

import base64
import json
import os
import sys


def main():
    config = os.environ.get("XDG_CONFIG_HOME", "")
    argv = sys.argv[1:]
    if argv[1:3] == ["vaults", "list"]:
        verb = "vaults"
    elif argv[1:2] == ["items"] and len(argv) > 2:
        verb = argv[2]
    elif argv[1:2] == ["trash"] and len(argv) > 2:
        verb = "trash-" + argv[2]  # trash-list, trash-restore
    else:
        verb = "?"
    with open(os.path.join(config, "state.json"), "r", encoding="utf-8") as fh:
        state = json.load(fh)
    scenario = state.get(verb, {})
    data = b""
    if "--secret-frames=-" in argv and not scenario.get("ignore_stdin"):
        data = sys.stdin.buffer.read()
    record = {"argv": argv, "env_names": sorted(os.environ), "home": os.environ.get("HOME"), "xdg": config,
              "stdin_hex": data.hex(), "verb": verb}
    with open(os.path.join(config, "record.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    sys.stdout.buffer.write(base64.b64decode(scenario.get("stdout_b64", "")))
    sys.stdout.buffer.flush()
    return int(scenario.get("exit", 0))


if __name__ == "__main__":
    sys.exit(main())
