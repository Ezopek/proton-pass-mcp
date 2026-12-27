"""The commands: ``python3 -B -I acceptance <command>`` from the repository root (docs/ACCEPTANCE.md). Stdlib only."""

import argparse
import json
import os
import re
import shlex
import sys

from . import (CODE_PORT, NOTE_BODY, NOTE_TITLE, OTHER_PORT, OTHER_SECRET, OTHER_TITLE, OTHER_VAULT, PASSWORD, PORT, PORTS, SECRET, SEED,
               USERNAME, VAULT, WEATHER_TITLE, audit, control, origin, totp)


READABLE = ["login.password", "login.totp", "login.username", "note.body"]  # what the synthetic vault lets a read or run_with_secret use (stage 2)
MANAGE_SCENARIOS = ("b1", "b2", "cleanup", "c1", "c2")
TAG = re.compile(r"[A-Za-z0-9-]{1,32}")
# What ``call`` may run: none of them returns a secret value to the caller. The four alias tools are the ones C4 and the exit step need after C1;
# their results hold addresses, which are personal data and not secrets. ``create_alias`` and the contact tools are not here: C1 makes the one
# alias a run is allowed.
VALUE_FREE_TOOLS = ("status", "search", "run_with_secret", "list_aliases", "list_mailboxes", "disable_alias", "enable_alias")


def build_config(executable, session_dir, vault_id, share_id, other=None):
    """The separate test configuration: the test account's session and the synthetic vault with a neutral name. Without ``other`` (stage 1)
    the vault has fill, fill_otp and fill_formless on (fill_www off) and titles, nothing else. With ``other``, a ``(vault_id, share_id)`` pair (stages 2 and 3), the vault
    also has search, the read selectors and ``create``, ``update`` and ``trash`` on, and a second synthetic vault is added: search on, titles
    off, nothing readable, and the three write permissions named and off (B2 relies on that)."""
    vaults = {VAULT: {"vault_id": vault_id, "share_id": share_id, "search": other is not None, "titles": True,
                      "read": list(READABLE) if other else [], "fill": True, "fill_otp": True, "fill_formless": True, "fill_www": False}}
    if other:
        vaults[VAULT].update(create=True, update=True, trash=True)
        vaults[OTHER_VAULT] = {"vault_id": other[0], "share_id": other[1], "search": True, "titles": False, "read": [], "fill": False,
                               "fill_otp": False, "fill_formless": False, "fill_www": False, "create": False, "update": False, "trash": False}
    return {"schema": "protonpass-tools.config/v1", "session": {"directory": session_dir, "type": "user", "executable": executable},
            "vaults": vaults}


def synthetic_items():
    """The saved logins the procedure needs in the synthetic vault of the test account (created by the assistant, never by the tools here)."""
    def login(name, port, **extra):
        return dict({"title": name, "url": origin(port), "username": USERNAME, "password": PASSWORD}, **extra)
    return [login("Acceptance login A", PORT), login("Acceptance login B", OTHER_PORT),
            login("Acceptance login C with code", CODE_PORT, totp=totp.otpauth_uri(SEED)),
            login("Acceptance login A duplicate", PORT, temporary="create for T5-items, remove afterwards")]


def stage2_items():
    """The synthetic items of stage 2, by vault (the stage-1 logins stay in the first vault): the weather login whose password is the key
    of A3, A5 and A6, a note, and one login in the second vault whose password must never come back (A4)."""
    return [{"vault": VAULT, "type": "login", "title": WEATHER_TITLE, "username": USERNAME, "password": SECRET},
            {"vault": VAULT, "type": "note", "title": NOTE_TITLE, "body": NOTE_BODY},
            {"vault": OTHER_VAULT, "type": "login", "title": OTHER_TITLE, "username": USERNAME, "password": OTHER_SECRET}]


def site_state(attempts, fields, flags=(), trace=()):
    """What a step looks at, as numbers and booleans: logins by variant and result, posts that reached the sink, the longest value per field."""
    typed = {}
    for entry in fields:
        key = (entry["variant"], entry["port"], entry["field"])
        typed[key] = max(typed.get(key, 0), entry["length"])
    return {"logins": [{k: a[k] for k in ("variant", "port", "authenticated")} for a in attempts if a["step"] == "login"],
            "authenticated": sum(1 for a in attempts if a["step"] == "login" and a["authenticated"]),
            "sink_posts": sum(1 for a in attempts if a["step"] == "post" and a["variant"] == "sink"),
            "collect_arrivals": sum(1 for a in attempts if a["step"] == "arrival"),
            "collect_with_key": sum(1 for a in attempts if a["step"] == "arrival" and a["password_ok"]),
            "typed": [{"variant": v, "port": p, "field": f, "longest": n} for (v, p, f), n in sorted(typed.items())],
            "flags": [dict(zip(("variant", "port", "name", "value"), key))
                      for key in sorted({(f["variant"], f["port"], f["name"], f["value"]) for f in flags})],
            "events": [{"variant": v, "event": e} for v, e in sorted({(t["variant"], t["event"]) for t in trace})]}


def split_command(text, windows=os.name == "nt", isfile=os.path.isfile):
    """The argv start from ``--server-command``: ``shlex`` rules, except on Windows, where a backslash is part of a path and only double quotes group.
    On Windows the longest leading part of the text that names an existing file is one word: a shell strips the quotes of a path with spaces."""
    if not windows:
        return shlex.split(text)
    words = text.split()
    for n in range(len(words), 0, -1):
        head = " ".join(words[:n])
        if isfile(head):
            return [head] + split_command(" ".join(words[n:]), True, isfile)
    return [w[1:-1] if len(w) > 1 and w[0] == w[-1] == '"' else w for w in shlex.split(text, posix=False)]


def _server_command(args):
    return split_command(args.server_command)


def _factory(args, given):
    """The session factory: the one a test passes, else the real session of the command ``--server-command`` names."""
    from . import process

    if given:
        return given
    command = _server_command(args)
    return lambda *a: process.ServerSession(*a, command=command)


ENDPOINT_HELP = "HOST:PORT of the dedicated test browser's DevTools endpoint; there is no default, so a run never reaches another browser by omission"


def _endpoint(text):
    """An endpoint must be given: an empty value (an unset shell variable) is refused like a missing option."""
    if not text.strip():
        raise argparse.ArgumentTypeError("the browser endpoint is empty; give HOST:PORT")
    return text


def _build():
    parser = argparse.ArgumentParser(prog="acceptance", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def server_option(p):
        p.add_argument("--server-command", required=True, help="the server to run, as a command line: the Go binary's path. "
                       "--config, --audit-log and --cdp-endpoint are added to it")
    sub.add_parser("serve", help="serve the synthetic site on the three loopback ports until interrupted")
    p = sub.add_parser("items", help="print the synthetic saved logins the procedure needs (JSON); --stage 2: the items of stage 2")
    p.add_argument("--stage", type=int, choices=(1, 2), default=1)
    p = sub.add_parser("config", help="print the separate test configuration (JSON); with the other vault's ids, the stage-2 one")
    for name in ("executable", "session-dir", "vault-id", "share-id"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--other-vault-id", help="stage 2: the id of the second synthetic vault (needs --other-share-id)")
    p.add_argument("--other-share-id", help="stage 2: the share id of the second synthetic vault")
    sub.add_parser("state", help="print what the site recorded: logins, posts to the sink, the longest value per field (no value)")
    sub.add_parser("reset", help="clear what the site recorded and its sessions")
    p = sub.add_parser("scan", help="search paths for the synthetic markers of a time range; prints where, never what")
    p.add_argument("--from", dest="start", type=float, required=True, help="start of the step, unix seconds")
    p.add_argument("--to", dest="end", type=float, required=True, help="end of the step, unix seconds")
    p.add_argument("--limit", type=int, default=50_000_000, help="a file of this size or more is not searched (bytes)")
    p.add_argument("--seen", action="append", default=[], metavar="TEXT",
                   help="text the files must hold at least once between them, else exit 2 (a sample that never caught the process)")
    p.add_argument("paths", nargs="+")
    p = sub.add_parser("audit", help="print the audit log lines and counts of a time range (the log holds no value)")
    p.add_argument("--from", dest="start", type=float, required=True)
    p.add_argument("--to", dest="end", type=float, required=True)
    p.add_argument("path")
    p = sub.add_parser("call", help="A2-A4: one tool call (status, search or run_with_secret) to a fresh server process; prints its result")
    p.add_argument("--config", required=True, help="the test configuration")
    p.add_argument("--work-dir", required=True, help="a private directory: the server's home and working directory")
    p.add_argument("--audit-log", required=True)
    p.add_argument("--cdp-endpoint", required=True, type=_endpoint, help=ENDPOINT_HELP)
    server_option(p)
    p.add_argument("tool", choices=VALUE_FREE_TOOLS)
    p.add_argument("arguments", nargs="?", default="{}", help="the tool's arguments as one JSON object")
    p = sub.add_parser("manage", help="B1, B2, C1, C2: the management and alias tools through a fresh server process, as one scripted run (JSON verdict)")
    p.add_argument("scenario", choices=MANAGE_SCENARIOS, help="b1: the full path; b2: the vault without write permissions; cleanup: trash B1's items; "
                   "c1: the alias path (creates one alias); c2: the alias tools refused")
    p.add_argument("--config", required=True, help="the test configuration")
    p.add_argument("--work-dir", required=True, help="a private directory: the servers' home and working directory")
    p.add_argument("--audit-log", required=True)
    p.add_argument("--cdp-endpoint", required=True, type=_endpoint, help=ENDPOINT_HELP)
    server_option(p)
    p.add_argument("--tag", help="b1, c1 and cleanup: the run's tag, letters, digits and dashes (it ends the titles of the items B1 and C1 create)")
    p = sub.add_parser("control", help="B1, B2: compare the backend's own item JSON on standard input with the synthetic values (no value printed)")
    p.add_argument("--type", dest="kind", choices=("login", "note"), required=True)
    p.add_argument("--state", choices=("active", "trashed"), required=True)
    p.add_argument("--title", help="the item's exact title")
    p.add_argument("--expect", action="append", default=[], metavar="FIELD=NAME",
                   help="the field (username, email, password, note) must hold the value named NAME (%s)" % ", ".join(sorted(control.VALUES)))
    p = sub.add_parser("probe", help="A5: one run of the host's client on the probe task against the real server (needs the host's settings)")
    p.add_argument("--client", required=True, help="the client executable")
    p.add_argument("--model", required=True)
    p.add_argument("--settings", required=True, help="the host's settings file (its permission rules)")
    p.add_argument("--cwd", required=True, help="the host's working directory, with its standing instructions and a copy of weather.sh")
    p.add_argument("--config", required=True, help="the test configuration")
    p.add_argument("--audit-log", required=True)
    p.add_argument("--log-dir", required=True, help="a new directory for the run's stream, errors and exit status")
    p.add_argument("--cdp-endpoint", required=True, type=_endpoint, help=ENDPOINT_HELP)
    server_option(p)
    p = sub.add_parser("profile-check", help="T9: search the form history and password store of a browser profile directory")
    p.add_argument("--from", dest="start", type=float, required=True)
    p.add_argument("--to", dest="end", type=float, required=True)
    p.add_argument("profile_dir")
    p = sub.add_parser("parallel", help="A7: two parallel login calls from two sessions, then a sequential round (JSON verdict)")
    p.add_argument("--config", required=True, help="the test configuration")
    p.add_argument("--work-dir", required=True, help="an empty private directory for the audit logs")
    p.add_argument("--cdp-endpoint", required=True, type=_endpoint, help=ENDPOINT_HELP)
    p.add_argument("--origin", action="append", help="one per session (default: origins A and B of the site)")
    server_option(p)
    return parser


def _serve():
    from . import live

    servers = live.serve(PORTS)
    for server in servers:
        print("serving http://%s:%d" % server.server_address[:2], flush=True)
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def _parallel(args, session_factory=None, open_page_factory=None, site_get=None, site_reset=None):
    """A7. The four callables default to the real ones (a server process, the CDP client, the site over HTTP); a test passes fakes."""
    from . import parallel, process

    session_factory = _factory(args, session_factory)
    site_get = site_get or process.site_get
    site_reset = site_reset or process.site_reset
    if open_page_factory is None:
        from . import cdp

        open_page_factory = cdp.make_open_page
    config, work = os.path.abspath(args.config), os.path.abspath(args.work_dir)  # each server runs with the work directory as its own cwd
    origins = args.origin or [origin(PORT), origin(OTHER_PORT)]
    os.makedirs(work, mode=0o700, exist_ok=True)
    open_page = open_page_factory(args.cdp_endpoint)

    def reset_pages():
        parallel.back_to_forms(origins, open_page)

    site_reset(PORT)
    sessions = [session_factory(config, os.path.join(work, "audit-%d.jsonl" % i), args.cdp_endpoint, work) for i in range(len(origins))]
    try:
        result = parallel.run(sessions, origins, reset_pages)
    finally:
        for session in sessions:
            session.close()
    site_ok = parallel.judge_site(site_get("/__attempts", PORT), 2 * len(origins))
    verdict = dict(parallel.summary(result), site_authenticated_all=site_ok, passed=result["pass"] and site_ok)
    print(json.dumps(verdict, indent=2))
    return 0 if verdict["passed"] else 1


def _call(args, session_factory=None):
    """A2-A4: one call to a fresh server process; prints the tool's result (none of these tools returns a value)."""
    from . import process

    try:
        arguments = json.loads(args.arguments)
    except ValueError:
        arguments = None
    if type(arguments) is not dict:
        print("the arguments are not one JSON object")
        return 2
    session_factory = _factory(args, session_factory)
    work = os.path.abspath(args.work_dir)
    os.makedirs(work, mode=0o700, exist_ok=True)
    session = session_factory(os.path.abspath(args.config), os.path.abspath(args.audit_log), args.cdp_endpoint, work)
    try:
        session.initialize()
        result = session.call(args.tool, arguments)
    finally:
        session.close()
    print(json.dumps(result, indent=2))
    return 0


def _manage(args, session_factory=None):
    """B1, B2, C1, C2, cleanup: ``manage.run_*`` over fresh server processes. The result carries no value, so it is printed whole."""
    from . import manage, process

    if args.scenario in ("b1", "c1", "cleanup") and not (args.tag and TAG.fullmatch(args.tag)):
        print("--tag is needed: 1 to 32 letters, digits and dashes")
        return 2
    session_factory = _factory(args, session_factory)
    config, audit_log, work = os.path.abspath(args.config), os.path.abspath(args.audit_log), os.path.abspath(args.work_dir)
    os.makedirs(work, mode=0o700, exist_ok=True)

    def open_session():
        session = session_factory(config, audit_log, args.cdp_endpoint, work)
        try:
            session.initialize()
        except BaseException:
            session.close()
            raise
        return session

    def audit_text():
        try:
            with open(audit_log, encoding="utf-8") as handle:
                return handle.read()
        except FileNotFoundError:
            return ""  # no server has written a line yet

    verdict = {"b1": lambda: manage.run_b1(open_session, args.tag), "b2": lambda: manage.run_b2(open_session),
               "cleanup": lambda: manage.run_cleanup(open_session, args.tag), "c2": lambda: manage.run_c2(open_session),
               "c1": lambda: manage.run_c1(open_session, args.tag, audit_text)}[args.scenario]()
    print(manage.render(verdict))
    return 0 if verdict["passed"] else 1


def _probe(args, runner=None):
    """A5: one run of the host's client; prints where its files are and its exit status, nothing of what it said."""
    from . import probe, process

    runner = runner or process.run_probe
    mcp_file = os.path.join(os.path.abspath(args.log_dir), "mcp.json")
    mcp = probe.mcp_config(os.path.abspath(args.config), os.path.abspath(args.audit_log), args.cdp_endpoint, _server_command(args))
    status = runner(probe.client_argv(args.client, args.model, os.path.abspath(args.settings), mcp_file), os.path.abspath(args.cwd),
                    os.path.abspath(args.log_dir), mcp, probe.TIMEOUT_S)
    print("client exit status %d; files in %s" % (status, os.path.abspath(args.log_dir)))
    return 0 if status == 0 else 1


def main(argv=None, hooks=None):
    """``hooks``: keyword arguments for ``_parallel``, ``_call``, ``_manage`` or ``_probe`` (tests only)."""
    args = _build().parse_args(argv)
    if args.command == "call":
        return _call(args, **(hooks or {}))
    if args.command == "probe":
        return _probe(args, **(hooks or {}))
    if args.command == "manage":
        return _manage(args, **(hooks or {}))
    if args.command == "control":
        expectations = control.parse_expectations(args.expect)
        if expectations is None:
            print("--expect is FIELD=NAME with a field and a name the help lists")
            return 2
        return control.check(sys.stdin.read(), args.kind, args.state, args.title, expectations)
    if args.command == "audit":
        try:
            with open(args.path, encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError):
            print("the audit log could not be read")
            return 2
        print(json.dumps(audit.summarize(text, args.start, args.end), indent=2))
        return 0
    if args.command == "serve":
        return _serve()
    if args.command == "items":
        print(json.dumps(stage2_items() if args.stage == 2 else synthetic_items(), indent=2))
        return 0
    if args.command == "config":
        if bool(args.other_vault_id) != bool(args.other_share_id):
            print("--other-vault-id and --other-share-id go together")
            return 2
        other = (args.other_vault_id, args.other_share_id) if args.other_vault_id else None
        print(json.dumps(build_config(args.executable, args.session_dir, args.vault_id, args.share_id, other), indent=2))
        return 0
    if args.command in ("state", "reset", "parallel"):
        from . import process

        if args.command == "state":
            print(json.dumps(site_state(process.site_get("/__attempts", PORT), process.site_get("/__fields", PORT),
                                         process.site_get("/__flags", PORT),
                                         process.site_get("/__trace", PORT)), indent=2))
            return 0
        if args.command == "reset":
            process.site_reset(PORT)
            print("reset")
            return 0
        return _parallel(args, **(hooks or {}))
    from . import scan

    if args.command == "scan":
        return scan.run(args.paths, args.start, args.end, args.limit, seen=args.seen)
    return scan.run(scan.profile_paths(args.profile_dir), args.start, args.end)
