"""Decision code of the weekly check of the pinned community backend (stdlib only; it starts no process and opens no connection).

The workflow (.github/workflows/backend-watch.yml) does the network and GitHub work; this file answers the questions it must not
get wrong. It reads what the code already records of the pin (``protonpass_tools.COMMUNITY_BACKEND_VALUE``, ``COMMUNITY_HOST``,
``live.COMMUNITY_PIN``), checks the downloaded binary against the pinned SHA-256, reads the JSON of ``govulncheck -mode=binary
-format json`` and turns the two results into one word for the one issue that reports them. It never changes a file of the
repository except the body file it is told to write.

  backend_watch.py pin                       print tag=, base=, sha256=, fork= and upstream= lines (for $GITHUB_OUTPUT)
  backend_watch.py verify FILE               exit 0 when FILE has the pinned SHA-256, exit 1 otherwise
  backend_watch.py decide --latest-tag TAG --latest-url URL --govulncheck FILE --issue-open BOOL --body-file FILE [--run-url URL]
                                             print create, update, close or none (the body of create and update goes to --body-file)

Exit codes: 0 done, 1 an input is unusable (nothing was decided), 2 a usage error.
"""

import argparse
import hashlib
import json
import os
import re
import sys

REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FORK = "Ezopek/proton-cli"
UPSTREAM = "roman-16/proton-cli"
BACKEND_PREFIX = "community-proton-cli-"
FORK_TAG = re.compile(r"^(v(\d+\.\d+\.\d+))-ezop\.\d+$")
UPSTREAM_TAG = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")

CREATE, UPDATE, CLOSE, NONE = "create", "update", "close", "none"


class Unusable(Exception):
    """An input of the check cannot be used; the run fails and the issue stays as it is."""


def pin_of(backend_value, host_version, sha256):
    """(fork tag, upstream base tag, SHA-256) from the three values the code records, checked against each other."""
    if not backend_value.startswith(BACKEND_PREFIX):
        raise Unusable("the backend value %r does not start with %r" % (backend_value, BACKEND_PREFIX))
    tag = backend_value[len(BACKEND_PREFIX):]
    match = FORK_TAG.match(tag)
    if match is None:
        raise Unusable("the backend value carries no fork tag of the form vX.Y.Z-ezop.N: %r" % tag)
    if host_version != tag[1:]:
        raise Unusable("the host identity version %r is not the tag %r of the backend value" % (host_version, tag))
    if SHA256.match(sha256) is None:
        raise Unusable("the pinned SHA-256 is not 64 lowercase hex digits")
    return tag, match.group(1), sha256


def recorded_pin():
    sys.path.insert(0, REPO)
    from protonpass_tools import COMMUNITY_BACKEND_VALUE, live
    return pin_of(COMMUNITY_BACKEND_VALUE, live.COMMUNITY_HOST.version, live.COMMUNITY_PIN)


def version_of(tag):
    match = UPSTREAM_TAG.match(tag)
    if match is None:
        raise Unusable("not a release version of the form vX.Y.Z: %r" % tag)
    return tuple(int(part) for part in match.groups())


def verify_file(path, sha256):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError as error:
        raise Unusable("cannot read %s: %s" % (path, error.strerror or error))
    if digest.hexdigest() != sha256:
        raise Unusable("%s has SHA-256 %s, the pin is %s; it is not scanned" % (path, digest.hexdigest(), sha256))


def parse_findings(text):
    """{osv id: sorted aliases} of the findings in ``govulncheck -format json`` output; refuses output of a scan that did not run."""
    decoder = json.JSONDecoder()
    aliases, found, config, position = {}, set(), False, 0
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position >= len(text):
            break
        try:
            message, position = decoder.raw_decode(text, position)
        except ValueError as error:
            raise Unusable("govulncheck output is not JSON: %s" % error)
        if not isinstance(message, dict):
            raise Unusable("govulncheck output holds a message that is not an object")
        if "config" in message:
            config = True
        osv = message.get("osv")
        if isinstance(osv, dict) and isinstance(osv.get("id"), str):
            aliases[osv["id"]] = sorted(a for a in osv.get("aliases") or [] if isinstance(a, str))
        finding = message.get("finding")
        if finding is not None:
            if not isinstance(finding, dict) or not isinstance(finding.get("osv"), str) or not finding["osv"]:
                raise Unusable("govulncheck output holds a finding without an osv id")
            found.add(finding["osv"])
    if not config:
        raise Unusable("govulncheck output has no config message: the scan did not run")
    return {osv: aliases.get(osv, []) for osv in sorted(found)}


def decide(base, latest_tag, findings, issue_open):
    newer = version_of(latest_tag) > version_of(base)
    needed = newer or bool(findings)
    if needed:
        return UPDATE if issue_open else CREATE
    return CLOSE if issue_open else NONE


def body(tag, base, latest_tag, latest_url, findings, run_url):
    newer = version_of(latest_tag) > version_of(base)
    lines = ["The weekly check of the pinned community backend found something to act on.", ""]
    lines.append("- **Pinned fork release:** `%s` of `%s`, whose upstream base is `%s` of `%s`" % (tag, FORK, base, UPSTREAM))
    lines.append("- **Latest upstream release:** `%s`, %s ([release notes](%s))" % (
        latest_tag, "newer than the base" if newer else "not newer than the base", latest_url))
    if findings:
        lines.append("- **Known vulnerabilities in the pinned binary** (`govulncheck -mode=binary`):")
        for osv, aliases in findings.items():
            lines.append("  - `%s`%s (https://pkg.go.dev/vuln/%s)" % (osv, " (%s)" % ", ".join(aliases) if aliases else "", osv))
    else:
        lines.append("- **Known vulnerabilities in the pinned binary** (`govulncheck -mode=binary`): none")
    lines += ["", "What to do (see `docs/COMMUNITY-BACKEND.md`, section \"The weekly check\"): this check never moves the pin.",
              "Read the release notes and the findings with the operator, then file the pin move as a separate request."]
    if run_url:
        lines += ["", "Checked by %s" % run_url]
    return "\n".join(lines) + "\n"


def run(argv, stdout, stderr, pin=None):
    parser = argparse.ArgumentParser(prog="backend_watch.py")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pin")
    commands.add_parser("verify").add_argument("file")
    decider = commands.add_parser("decide")
    decider.add_argument("--latest-tag", required=True)
    decider.add_argument("--latest-url", required=True)
    decider.add_argument("--govulncheck", required=True)
    decider.add_argument("--issue-open", required=True, choices=("true", "false"))
    decider.add_argument("--body-file", required=True)
    decider.add_argument("--run-url", default="")
    args = parser.parse_args(argv)  # a usage error exits with 2 by itself
    try:
        tag, base, sha256 = pin or recorded_pin()
        if args.command == "pin":
            stdout.write("tag=%s\nbase=%s\nsha256=%s\nfork=%s\nupstream=%s\n" % (tag, base, sha256, FORK, UPSTREAM))
        elif args.command == "verify":
            verify_file(args.file, sha256)
        else:
            try:
                with open(args.govulncheck, encoding="utf-8") as handle:
                    findings = parse_findings(handle.read())
            except (OSError, UnicodeDecodeError) as error:
                raise Unusable("cannot read %s: %s" % (args.govulncheck, getattr(error, "strerror", None) or error))
            action = decide(base, args.latest_tag, findings, args.issue_open == "true")
            if action in (CREATE, UPDATE):
                try:
                    with open(args.body_file, "w", encoding="utf-8") as handle:
                        handle.write(body(tag, base, args.latest_tag, args.latest_url, findings, args.run_url))
                except OSError as error:
                    raise Unusable("cannot write %s: %s" % (args.body_file, error.strerror or error))
            stdout.write(action + "\n")
    except Unusable as error:
        stderr.write("backend_watch: %s\n" % error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:], sys.stdout, sys.stderr))
