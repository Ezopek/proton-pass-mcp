"""The commands: ``python3 -B -I acceptance <command>`` from the repository root (docs/ACCEPTANCE.md). Stdlib only."""

import argparse
import json
import os

from . import CODE_PORT, OTHER_PORT, PASSWORD, PORT, PORTS, SEED, USERNAME, VAULT, origin, totp


def build_config(executable, session_dir, vault_id, share_id):
    """The separate test configuration: the test account's session, one synthetic vault with a neutral name, fill and fill_otp on."""
    return {"schema": "protonpass-tools.config/v1",
            "session": {"directory": session_dir, "type": "user", "executable": executable},
            "vaults": {VAULT: {"vault_id": vault_id, "share_id": share_id, "search": False, "titles": True, "read": [], "fill": True,
                               "fill_otp": True}}}


def synthetic_items():
    """The saved logins the procedure needs in the synthetic vault of the test account (created by the assistant, never by the tools here)."""
    def login(name, port, **extra):
        return dict({"title": name, "url": origin(port), "username": USERNAME, "password": PASSWORD}, **extra)
    return [login("Acceptance login A", PORT), login("Acceptance login B", OTHER_PORT),
            login("Acceptance login C with code", CODE_PORT, totp=totp.otpauth_uri(SEED)),
            login("Acceptance login A duplicate", PORT, temporary="create for T5-items, remove afterwards")]


def site_state(attempts, fields):
    """What a step looks at, as numbers and booleans: logins by variant and result, posts that reached the sink, the longest value per field."""
    typed = {}
    for entry in fields:
        key = (entry["variant"], entry["port"], entry["field"])
        typed[key] = max(typed.get(key, 0), entry["length"])
    return {"logins": [{k: a[k] for k in ("variant", "port", "authenticated")} for a in attempts if a["step"] == "login"],
            "authenticated": sum(1 for a in attempts if a["step"] == "login" and a["authenticated"]),
            "sink_posts": sum(1 for a in attempts if a["step"] == "post" and a["variant"] == "sink"),
            "typed": [{"variant": v, "port": p, "field": f, "longest": n} for (v, p, f), n in sorted(typed.items())]}


def _build():
    parser = argparse.ArgumentParser(prog="acceptance", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="serve the synthetic site on the three loopback ports until interrupted")
    sub.add_parser("items", help="print the synthetic saved logins the procedure needs (JSON)")
    p = sub.add_parser("config", help="print the separate test configuration (JSON)")
    for name in ("executable", "session-dir", "vault-id", "share-id"):
        p.add_argument("--" + name, required=True)
    sub.add_parser("state", help="print what the site recorded: logins, posts to the sink, the longest value per field (no value)")
    sub.add_parser("reset", help="clear what the site recorded and its sessions")
    p = sub.add_parser("scan", help="search paths for the synthetic markers of a time range; prints where, never what")
    p.add_argument("--from", dest="start", type=float, required=True, help="start of the step, unix seconds")
    p.add_argument("--to", dest="end", type=float, required=True, help="end of the step, unix seconds")
    p.add_argument("--limit", type=int, default=50_000_000, help="a file of this size or more is not searched (bytes)")
    p.add_argument("paths", nargs="+")
    p = sub.add_parser("profile-check", help="T9: search the form history and password store of a browser profile directory")
    p.add_argument("--from", dest="start", type=float, required=True)
    p.add_argument("--to", dest="end", type=float, required=True)
    p.add_argument("profile_dir")
    p = sub.add_parser("parallel", help="A7: two parallel login calls from two sessions, then a sequential round (JSON verdict)")
    p.add_argument("--config", required=True, help="the test configuration")
    p.add_argument("--work-dir", required=True, help="an empty private directory for the audit logs")
    p.add_argument("--cdp-endpoint", default="127.0.0.1:9222")
    p.add_argument("--origin", action="append", help="one per session (default: origins A and B of the site)")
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
    """A7. The four callables default to the real ones (a ``server.py`` process, the CDP client, the site over HTTP); a test passes fakes."""
    from . import parallel, process

    session_factory = session_factory or process.ServerSession
    site_get = site_get or process.site_get
    site_reset = site_reset or process.site_reset
    if open_page_factory is None:
        from protonpass_tools import cdp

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


def main(argv=None, hooks=None):
    """``hooks``: keyword arguments for ``_parallel`` (tests only)."""
    args = _build().parse_args(argv)
    if args.command == "serve":
        return _serve()
    if args.command == "items":
        print(json.dumps(synthetic_items(), indent=2))
        return 0
    if args.command == "config":
        print(json.dumps(build_config(args.executable, args.session_dir, args.vault_id, args.share_id), indent=2))
        return 0
    if args.command in ("state", "reset", "parallel"):
        from . import process

        if args.command == "state":
            print(json.dumps(site_state(process.site_get("/__attempts", PORT), process.site_get("/__fields", PORT)), indent=2))
            return 0
        if args.command == "reset":
            process.site_reset(PORT)
            print("reset")
            return 0
        return _parallel(args, **(hooks or {}))
    from . import scan

    if args.command == "scan":
        return scan.run(args.paths, args.start, args.end, args.limit)
    return scan.run(scan.profile_paths(args.profile_dir), args.start, args.end)
