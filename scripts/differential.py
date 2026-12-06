"""Differential harness: the same MCP requests to the Python server and to the Go server, responses and audit lines compared.

Usage: /usr/bin/python3 -B -I scripts/differential.py --go-binary PATH [--corpus FILE]

The corpus (testdata/differential/corpus.json) is one JSON file of cases. A case is ``{"name", "input", "config"?, "known_difference"?}``:

* ``input`` is a list of messages. An object is sent as one JSON line; ``{"raw": "text"}`` is sent as that text plus a newline;
  ``{"raw_hex": "ff fe"}`` sends those bytes plus a newline; ``{"repeat": "x", "count": N}`` sends N copies of the character, no newline
  of its own plus the line end. Both servers get the same bytes, the same configuration and an audit log of their own.
* ``config`` (optional) is written as the configuration file; without it the file does not exist for either server.
* ``known_difference`` (optional, malformed input only) is ``{"reason", "python_sha256", "go_sha256"}``: why this case may differ, and the
  SHA-256 of each server's canonical observation (``--pins`` prints them). Only that exact difference is approved: any other answer, exit
  status or audit line fails the run. A case that differs and has no entry fails; a listed case that is identical also fails.

What is compared: every reply line, parsed (serverInfo.version of an initialize result dropped; the receipt inside a tool result is
parsed and its observed_at, and the started_at and ended_at of a search's coverage, dropped), in order; and the audit lines (their time dropped). Exit status 0 only when nothing unexpected differs.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TIMEOUT_S = 60


def encode_input(items):
    out = bytearray()
    for item in items:
        if isinstance(item, dict) and "raw" in item:
            out += item["raw"].encode("utf-8") + b"\n"
        elif isinstance(item, dict) and "raw_hex" in item:
            out += bytes.fromhex(item["raw_hex"]) + b"\n"
        elif isinstance(item, dict) and "repeat" in item:
            out += item["repeat"].encode("utf-8") * item["count"] + b"\n"
        else:
            out += json.dumps(item).encode("utf-8") + b"\n"
    return bytes(out)


def run_server(command, stdin, workdir):
    """-> (reply lines as text, audit lines as text, exit status)."""
    audit = os.path.join(workdir, "audit.jsonl")
    proc = subprocess.run(command + ["--config", os.path.join(workdir, "config.json"), "--audit-log", audit],
                          input=stdin, capture_output=True, timeout=TIMEOUT_S, check=False, cwd=workdir)
    replies = proc.stdout.decode("ascii").splitlines()  # a non-ASCII byte on stdout is itself a difference worth failing on
    audit_lines = []
    if os.path.exists(audit):
        with open(audit, encoding="utf-8") as handle:
            audit_lines = handle.read().splitlines()
    return replies, audit_lines, proc.returncode


def normalize_reply(line):
    reply = json.loads(line)
    result = reply.get("result")
    if isinstance(result, dict):
        info = result.get("serverInfo")
        if isinstance(info, dict):
            info.pop("version", None)
        for part in result.get("content", []):
            if part.get("type") == "text":
                try:
                    receipt = json.loads(part["text"])
                except ValueError:
                    continue
                if isinstance(receipt, dict):
                    receipt.pop("observed_at", None)
                    if isinstance(receipt.get("coverage"), dict):  # the clock times of a search
                        receipt["coverage"].pop("started_at", None)
                        receipt["coverage"].pop("ended_at", None)
                    part["text"] = receipt
    return reply


def normalize_audit(line):
    record = json.loads(line)
    record.pop("time", None)
    return record


def observe(command, case, base):
    with tempfile.TemporaryDirectory(dir=base) as workdir:
        if "config" in case:
            with open(os.path.join(workdir, "config.json"), "w", encoding="utf-8") as handle:
                json.dump(case["config"], handle)
        replies, audit, status = run_server(command, encode_input(case["input"]), workdir)
        return {"replies": [normalize_reply(r) for r in replies], "audit": [normalize_audit(a) for a in audit], "exit": status}


def pin(observation):
    return hashlib.sha256(json.dumps(observation, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--go-binary", required=True)
    parser.add_argument("--corpus", default=os.path.join(ROOT, "testdata", "differential", "corpus.json"))
    parser.add_argument("--pins", action="store_true", help="print the pins of every case that differs, for the corpus")
    parser.add_argument("--verbose", action="store_true", help="show the two observations of every difference")
    opts = parser.parse_args(argv)
    with open(opts.corpus, encoding="utf-8") as handle:
        cases = json.load(handle)
    names = [case["name"] for case in cases]
    if len(set(names)) != len(names):
        print("corpus: duplicate case names", file=sys.stderr)
        return 2
    python = [sys.executable, "-B", "-I", os.path.join(ROOT, "server.py")]
    golang = [os.path.abspath(opts.go_binary)]
    failures, known, identical = [], [], 0
    # the working directories live beside the run, not in the repository, and are removed after both servers have exited
    with tempfile.TemporaryDirectory() as base:
        for case in cases:
            py, go = observe(python, case, base), observe(golang, case, base)
            same = py == go
            approved = case.get("known_difference")
            if opts.pins and not same:
                print(json.dumps({"case": case["name"], "python_sha256": pin(py), "go_sha256": pin(go)}))
            if same and approved:
                failures.append((case["name"], "listed as a known difference but identical: remove the entry"))
            elif same:
                identical += 1
            elif approved and (pin(py), pin(go)) == (approved.get("python_sha256"), approved.get("go_sha256")):
                known.append((case["name"], approved["reason"]))
                if opts.verbose:
                    print("--- %s\n python: %s\n go:     %s" % (case["name"], json.dumps(py, sort_keys=True)[:2000],
                                                               json.dumps(go, sort_keys=True)[:2000]), file=sys.stderr)
            else:
                failures.append((case["name"], "differs beyond its approved known difference" if approved else "differs"))
                print("--- %s\n python: %s\n go:     %s" % (case["name"], json.dumps(py, sort_keys=True)[:2000],
                                                           json.dumps(go, sort_keys=True)[:2000]), file=sys.stderr)
    print("cases: %d identical, %d approved known differences, %d failures" % (identical, len(known), len(failures)))
    for name, reason in known:
        print("  known difference: %s: %s" % (name, reason))
    for name, why in failures:
        print("  FAIL: %s: %s" % (name, why))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
