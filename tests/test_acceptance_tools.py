"""The acceptance tooling that needs no socket and no process: marker search, profile files, configuration, items and state. Synthetic data only."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
import unittest.mock

from acceptance import (CODE_PORT, NOTE_BODY, OTHER_PORT, OTHER_SECRET, OTHER_VAULT, PASSWORD, PORT, SECRET, SECRET_SHA256, SEED, USERNAME,
                        VAULT, WEATHER_TITLE, audit, origin, probe, scan, totp)
from acceptance import cli as acceptance_cli
from acceptance.cli import build_config, site_state, stage2_items, synthetic_items
from protonpass_tools.core import load_config
from tests.support import guards

ROOT = guards.REPO_ROOT
EXAMPLE = os.path.join(ROOT, "examples", "config.acceptance.example.json")
KEY = totp.key_of(SEED)
T0, T1 = 1_700_000_000, 1_700_000_100


class Workdir(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="acceptance-tools-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data if isinstance(data, bytes) else data.encode())
        return path


class Markers(unittest.TestCase):
    def test_codes_cover_every_step_of_the_range_and_one_more_at_each_end(self):
        wanted = scan.markers(T0, T1)
        steps = range(T0 // 30 - 1, T1 // 30 + 2)
        self.assertEqual(wanted["code"], sorted({totp.hotp(KEY, n) for n in steps}))
        self.assertEqual((wanted["password"], wanted["username"], wanted["seed"]), ([PASSWORD], [USERNAME], [SEED]))

    def test_a_range_at_the_epoch_does_not_ask_for_a_negative_step(self):
        self.assertTrue(scan.markers(0, 10)["code"])

    def test_a_code_is_a_whole_run_of_digits_and_the_others_are_substrings(self):
        code = totp.totp(KEY, T0)
        wanted = scan.markers(T0, T1)
        self.assertEqual(scan.find({"a": "id=9%s9" % code, "b": "x %s," % code}, wanted), [("b", "code")])
        self.assertEqual(scan.find({"c": "p=" + PASSWORD + ";u=" + USERNAME}, wanted), [("c", "password"), ("c", "username")])
        self.assertEqual(scan.find({"d": "nothing here"}, wanted), [])


class Search(Workdir):
    def run_scan(self, *paths):
        lines = []
        status = scan.run(list(paths), T0, T1, out=lines.append)
        return status, lines

    def test_a_clean_tree_exits_0(self):
        self.write("a/one.txt", "nothing")
        self.write("a/b/two.bin", b"\x00\x01nothing")
        status, lines = self.run_scan(os.path.join(self.tmp, "a"))
        self.assertEqual((status, lines[-1]), (0, "2 files scanned, 0 hits, 0 not searched, 0 not content"))

    def test_a_hit_exits_1_and_the_output_says_where_and_what_kind_but_never_the_value(self):
        path = self.write("log/session.jsonl", '{"text": "%s"}' % PASSWORD)
        code = totp.totp(KEY, T0 + 10)
        other = self.write("log/audit.jsonl", "code %s end" % code)
        status, lines = self.run_scan(os.path.join(self.tmp, "log"))
        self.assertEqual(status, 1)
        self.assertEqual(sorted(l for l in lines if l.startswith("HIT")), sorted(["HIT  %s  password" % path, "HIT  %s  code" % other]))
        text = "\n".join(lines)
        for secret in (PASSWORD, code, SEED, USERNAME):
            self.assertNotIn(secret, text)

    def test_what_could_not_be_searched_is_not_a_clean_result(self):
        status, lines = self.run_scan(os.path.join(self.tmp, "missing"))
        self.assertEqual(status, 2)
        self.assertIn("NOT SEARCHED: " + os.path.join(self.tmp, "missing"), lines)
        target = self.write("t.txt", PASSWORD)
        os.symlink(target, os.path.join(self.tmp, "link.txt"))
        status, lines = self.run_scan(os.path.join(self.tmp, "link.txt"))
        self.assertEqual(status, 2)
        big = self.write("big.bin", b"x" * 100)
        self.assertEqual(scan.run([big], T0, T1, limit=100, out=lambda line: None), 2)

    def test_a_linked_directory_and_an_unreadable_one_are_not_searched_and_say_so(self):
        real = os.path.join(self.tmp, "real")
        self.write("real/a.txt", PASSWORD)
        tree = os.path.join(self.tmp, "tree")
        os.makedirs(tree)
        os.symlink(real, os.path.join(tree, "linked"))
        status, lines = self.run_scan(tree)
        self.assertEqual(status, 2)
        self.assertIn("NOT SEARCHED: " + os.path.join(tree, "linked"), lines)

        def walk(path, onerror=None):
            onerror(PermissionError(13, "denied", os.path.join(path, "closed")))
            return iter(())
        with unittest.mock.patch.object(scan.os, "walk", walk):
            status, lines = self.run_scan(tree)
        self.assertEqual(status, 2)
        self.assertIn("NOT SEARCHED: " + os.path.join(tree, "closed"), lines)

    def test_a_hit_wins_over_a_file_not_searched(self):
        self.write("d/a.txt", PASSWORD)
        self.assertEqual(self.run_scan(os.path.join(self.tmp, "d"), os.path.join(self.tmp, "gone"))[0], 1)

    def test_a_pipe_is_not_content_and_is_not_read(self):
        fifo = os.path.join(self.tmp, "pipe")
        os.mkfifo(fifo)
        status, lines = self.run_scan(fifo)
        self.assertEqual((status, lines[-1]), (0, "0 files scanned, 0 hits, 0 not searched, 1 not content"))

    def test_the_profile_files_are_the_two_stores_with_their_journals_and_a_missing_one_is_named(self):
        profile = os.path.join(self.tmp, "profile")
        self.write("profile/Default/Web Data", "x")
        self.write("profile/Default/Web Data-journal", "x")
        self.write("profile/Default/Cookies", "x")
        paths = scan.profile_paths(profile)
        self.assertEqual(paths, [os.path.join(profile, "Default", "Login Data"), os.path.join(profile, "Default", "Web Data"),
                                 os.path.join(profile, "Default", "Web Data-journal")])
        self.assertEqual(scan.run(paths, T0, T1, out=lambda line: None), 2)  # Login Data does not exist: not searched, not clean

    def test_a_profile_store_that_holds_the_username_is_a_hit(self):
        profile = os.path.join(self.tmp, "profile")
        self.write("profile/Default/Login Data", b"SQLite format 3\x00" + USERNAME.encode() + b"\x00")
        self.write("profile/Default/Web Data", b"SQLite format 3\x00")
        lines = []
        self.assertEqual(scan.run(scan.profile_paths(profile), T0, T1, out=lines.append), 1)
        self.assertIn("HIT  %s  username" % os.path.join(profile, "Default", "Login Data"), lines)


class Configuration(unittest.TestCase):
    def test_the_test_configuration_is_valid_with_a_neutral_vault_and_the_permissions_the_steps_need(self):
        config = build_config("/opt/example/bin/proton-cli", "/opt/example/acceptance-session", "example-vault-id", "example-share-id")
        self.assertEqual(list(config["vaults"]), [VAULT])
        self.assertEqual(VAULT, "acceptance-vault")
        vault = config["vaults"][VAULT]
        self.assertEqual((vault["fill"], vault["fill_otp"], vault["titles"], vault["search"], vault["read"]), (True, True, True, False, []))
        self.assertTrue(vault["fill_formless"])

    def test_the_stage_2_configuration_adds_search_the_read_selectors_and_a_second_vault_that_has_no_titles_and_reads_nothing(self):
        config = build_config("/opt/example/bin/proton-cli", "/opt/example/acceptance-session", "v1", "s1", other=("v2", "s2"))
        self.assertEqual(list(config["vaults"]), [VAULT, OTHER_VAULT])
        self.assertEqual(OTHER_VAULT, "acceptance-other-vault")
        first, second = config["vaults"][VAULT], config["vaults"][OTHER_VAULT]
        self.assertEqual((first["search"], first["titles"], first["read"], first["fill"], first["fill_otp"]),
                         (True, True, ["login.password", "login.totp", "login.username", "note.body"], True, True))
        self.assertEqual((second["vault_id"], second["share_id"], second["search"], second["titles"], second["read"], second["fill"]),
                         ("v2", "s2", True, False, [], False))
        self.assertNotEqual((first["vault_id"], first["share_id"]), (second["vault_id"], second["share_id"]))

    def test_the_command_takes_both_ids_of_the_second_vault_or_neither(self):
        args = ["config", "--executable", "/x", "--session-dir", "/s", "--vault-id", "v", "--share-id", "s"]
        for extra in (["--other-vault-id", "v2"], ["--other-share-id", "s2"]):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(acceptance_cli.main(args + extra), 2)

    def test_the_example_file_is_what_the_command_prints_for_its_placeholders_and_the_core_accepts_it(self):
        with open(EXAMPLE, encoding="utf-8") as handle:
            example = json.load(handle)
        self.assertEqual(example, build_config("/opt/example/bin/proton-cli", "/opt/example/acceptance-session", "example-vault-id",
                                               "example-share-id", other=("example-other-vault-id", "example-other-share-id")))
        snapshot = load_config(EXAMPLE)
        self.assertEqual(list(snapshot.vaults), [VAULT, OTHER_VAULT])
        self.assertTrue(snapshot.vaults[VAULT].fill and snapshot.vaults[VAULT].fill_otp and snapshot.vaults[VAULT].fill_formless)
        self.assertFalse(snapshot.vaults[OTHER_VAULT].fill_formless)
        self.assertEqual(set(snapshot.vaults[VAULT].read), {"login.password", "login.totp", "login.username", "note.body"})
        self.assertEqual((snapshot.vaults[OTHER_VAULT].read, snapshot.vaults[OTHER_VAULT].titles, snapshot.vaults[OTHER_VAULT].search),
                         ((), False, True))


class Items(unittest.TestCase):
    def test_one_login_per_origin_a_code_seed_on_origin_c_and_a_marked_duplicate_of_origin_a(self):
        items = synthetic_items()
        self.assertEqual([i["url"] for i in items], [origin(PORT), origin(OTHER_PORT), origin(CODE_PORT), origin(PORT)])
        self.assertEqual([i["title"] for i in items if "totp" in i], ["Acceptance login C with code"])
        self.assertIn("secret=" + SEED, next(i["totp"] for i in items if "totp" in i))
        self.assertEqual([i["title"] for i in items if "temporary" in i], ["Acceptance login A duplicate"])
        self.assertEqual({(i["username"], i["password"]) for i in items}, {(USERNAME, PASSWORD)})
        self.assertEqual(len({i["title"] for i in items}), 4)

    def test_stage_2_adds_a_weather_login_a_note_and_one_login_in_the_second_vault_with_values_of_their_own(self):
        items = stage2_items()
        self.assertEqual([(i["vault"], i["type"], i["title"]) for i in items],
                         [(VAULT, "login", WEATHER_TITLE), (VAULT, "note", "Acceptance note"), (OTHER_VAULT, "login", "Acceptance other-vault login")])
        self.assertEqual(items[0]["password"], SECRET)
        self.assertEqual(items[1]["body"], NOTE_BODY)
        self.assertEqual(items[2]["password"], OTHER_SECRET)
        self.assertEqual(len({SECRET, NOTE_BODY, OTHER_SECRET, PASSWORD}), 4)
        stage1 = {i["title"] for i in synthetic_items()}
        self.assertFalse(stage1 & {i["title"] for i in items})
        self.assertTrue(all(WEATHER_TITLE.lower().split()[-2] not in t.lower() for t in stage1))  # a query for "weather" finds the one item


class State(unittest.TestCase):
    def test_the_state_is_numbers_and_booleans_only(self):
        attempts = [{"variant": "plain", "step": "login", "port": PORT, "username_ok": True, "password_ok": True, "code_ok": None, "authenticated": True},
                    {"variant": "otp", "step": "login", "port": CODE_PORT, "username_ok": True, "password_ok": True, "code_ok": False,
                     "authenticated": False},
                    {"variant": "sink", "step": "post", "port": OTHER_PORT, "username_ok": True, "password_ok": True, "code_ok": None,
                     "authenticated": False}]
        fields = [{"variant": "plain", "port": PORT, "field": "password", "length": 3}, {"variant": "plain", "port": PORT, "field": "password",
                                                                                         "length": 12},
                  {"variant": "plain", "port": PORT, "field": "password", "length": 0}]
        state = site_state(attempts, fields)
        self.assertEqual((state["authenticated"], state["sink_posts"]), (1, 1))
        self.assertEqual([(l["variant"], l["authenticated"]) for l in state["logins"]], [("plain", True), ("otp", False)])
        self.assertEqual(state["typed"], [{"variant": "plain", "port": PORT, "field": "password", "longest": 12}])

    def test_the_flags_a_page_script_recorded_are_listed_once_each(self):
        flag = {"variant": "nfenter", "port": PORT, "name": "enter_trusted", "value": True}
        self.assertEqual(site_state([], [], [flag, flag])["flags"], [flag])

    def test_an_untouched_site_shows_nothing(self):
        self.assertEqual(site_state([], []), {"logins": [], "authenticated": 0, "sink_posts": 0, "collect_arrivals": 0, "collect_with_key": 0,
                                              "typed": [], "flags": []})

    def test_the_arrivals_at_the_collect_address_and_those_that_carried_the_key_are_counted(self):
        arrival = {"variant": "post", "step": "arrival", "port": OTHER_PORT, "username_ok": False, "code_ok": None, "authenticated": False}
        state = site_state([dict(arrival, password_ok=True), dict(arrival, password_ok=False)], [])
        self.assertEqual((state["collect_arrivals"], state["collect_with_key"], state["authenticated"]), (2, 1, 0))


class StageTwoMarkers(Workdir):
    def test_the_values_of_stage_2_are_markers_and_the_hash_in_the_fixtures_is_not(self):
        wanted = scan.markers(T0, T1)
        self.assertEqual((wanted["secret"], wanted["note"], wanted["other"]), ([SECRET], [NOTE_BODY], [OTHER_SECRET]))
        self.assertEqual(scan.find({"a": "k=" + SECRET, "b": "n=" + NOTE_BODY, "c": OTHER_SECRET, "d": SECRET_SHA256}, wanted),
                         [("a", "secret"), ("b", "note"), ("c", "other")])

    def test_a_hit_in_a_ps_sample_or_a_result_says_where_and_never_what(self):
        path = self.write("ps.txt", "/usr/bin/python3 -B -I check_secret.py\nsomething --key " + SECRET + "\n")
        lines = []
        self.assertEqual(scan.run([path], T0, T1, out=lines.append), 1)
        self.assertEqual(lines[0], "HIT  %s  secret" % path)
        self.assertNotIn(SECRET, "\n".join(lines))

    def test_a_search_that_must_have_seen_a_text_and_did_not_is_not_clean_but_a_hit_still_wins(self):
        path = self.write("ps.txt", "/usr/bin/python3 -B -I other.py\n")
        lines = []
        self.assertEqual(scan.run([path], T0, T1, out=lines.append, seen=["check_secret.py"]), 2)
        self.assertIn("NOT SEEN: check_secret.py", lines)
        self.assertEqual(lines[-1], "1 files scanned, 0 hits, 0 not searched, 0 not content, 1 not seen")
        self.assertEqual(scan.run([path], T0, T1, out=lambda line: None, seen=["other.py"]), 0)  # seen in any one file
        hit = self.write("hit.txt", SECRET)
        self.assertEqual(scan.run([path, hit], T0, T1, out=lambda line: None, seen=["check_secret.py"]), 1)

    def test_a_sample_that_holds_only_the_parent_of_the_child_is_not_a_sample_of_the_child(self):
        # the process that makes the call carries the child's command in its own JSON argument, with no space between the words
        parent = '/usr/bin/python3 -B -I acceptance call run_with_secret {"command":["/usr/bin/python3","-B","-I","/r/check_secret.py","--echo","--hold","5"]}\n'
        child = "/usr/bin/python3 -B -I /r/check_secret.py --echo --hold 5\n"
        for token in ("check_secret.py --echo --hold", "check_secret.py --env CHECK_VALUE"):
            path = self.write("only-parent.txt", parent)
            self.assertEqual(scan.run([path], T0, T1, out=lambda line: None, seen=[token]), 2, token)
        self.assertEqual(scan.run([self.write("child.txt", parent + child)], T0, T1, out=lambda line: None,
                                  seen=["check_secret.py --echo --hold"]), 0)

    def test_the_scan_command_takes_seen_more_than_once(self):
        args = acceptance_cli._build().parse_args(["scan", "--from", "1", "--to", "2", "--seen", "a", "--seen", "b", "/x"])
        self.assertEqual(args.seen, ["a", "b"])


class AuditLog(unittest.TestCase):
    LOG = "\n".join(json.dumps(line) for line in (
        {"tool": "search", "vault": "acceptance-vault", "item_id": None, "outcome": "found", "code": "none", "time": "2023-11-14T22:13:20Z"},
        {"tool": "run_with_secret", "vault": "acceptance-vault", "item_id": "I-1", "outcome": "ok", "code": "none", "argv0": "/usr/bin/python3",
         "time": "2023-11-14T22:13:25Z"},
        {"tool": "run_with_secret", "vault": "acceptance-other-vault", "item_id": "I-2", "outcome": "denied", "code": "scope_denied",
         "argv0": "curl", "time": "2023-11-14T22:14:00Z"},
        {"tool": "read_login", "vault": None, "item_id": None, "outcome": "ok", "code": "none", "time": "2023-11-14T23:00:00Z"})) + "\n"
    START = 1_700_000_000  # 2023-11-14T22:13:20Z

    def test_the_lines_of_the_range_come_back_with_their_counts_and_the_program_of_a_run(self):
        result = audit.summarize(self.LOG, self.START, self.START + 60)
        self.assertEqual(result["counts"], {"run_with_secret denied scope_denied": 1, "run_with_secret ok none": 1, "search found none": 1})
        self.assertEqual([line["argv0"] for line in result["lines"] if "argv0" in line], ["/usr/bin/python3", "curl"])
        self.assertEqual(result["unreadable"], 0)

    def test_field_and_matched_origin_are_shown_only_on_the_lines_that_have_them(self):
        log = "\n".join(json.dumps(line) for line in (
            {"tool": "read_login", "outcome": "ok", "code": "none", "field": "login.totp", "time": "2023-11-14T22:13:20Z"},
            {"tool": "login", "outcome": "ok", "code": "none", "matched_origin": "https://example.test", "time": "2023-11-14T22:13:21Z"},
            {"tool": "search", "outcome": "found", "code": "none", "time": "2023-11-14T22:13:22Z"})) + "\n"
        result = audit.summarize(log, self.START, self.START + 60)
        self.assertEqual(result["lines"][0]["field"], "login.totp")
        self.assertEqual(result["lines"][1]["matched_origin"], "https://example.test")
        self.assertEqual(result["lines"][2], {"tool": "search", "outcome": "found", "code": "none", "time": "2023-11-14T22:13:22Z"})
        self.assertEqual(result["counts"], {"login ok none": 1, "read_login ok none": 1, "search found none": 1})

    def test_both_ends_are_included_and_the_start_is_rounded_down(self):
        self.assertEqual(len(audit.summarize(self.LOG, self.START + 0.9, self.START + 5)["lines"]), 2)
        self.assertEqual(len(audit.summarize(self.LOG, self.START + 5.5, self.START + 5.5)["lines"]), 1)  # the line of second +5
        self.assertEqual(len(audit.summarize(self.LOG, self.START + 6, self.START + 7)["lines"]), 0)
        self.assertEqual(len(audit.summarize(self.LOG, self.START + 6, self.START + 5)["lines"]), 0)

    def test_a_line_that_cannot_be_read_is_counted_and_never_skipped_quietly(self):
        result = audit.summarize(self.LOG + "not json\n" + json.dumps({"tool": "search"}) + "\n[1]\n\n", 0, 2 * self.START)
        self.assertEqual(result["unreadable"], 3)
        self.assertEqual(len(result["lines"]), 4)


class Commands(Workdir):
    def test_audit_prints_json_and_a_log_that_cannot_be_read_exits_2(self):
        path = self.write("audit.jsonl", AuditLog.LOG)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(acceptance_cli.main(["audit", "--from", str(AuditLog.START), "--to", str(AuditLog.START + 60), path]), 0)
        self.assertEqual(json.loads(out.getvalue())["counts"]["search found none"], 1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(acceptance_cli.main(["audit", "--from", "0", "--to", "1", os.path.join(self.tmp, "missing")]), 2)
            self.assertEqual(acceptance_cli.main(["audit", "--from", "0", "--to", "1", self.tmp]), 2)

    def test_call_starts_one_session_initialises_it_calls_the_tool_and_closes_it(self):
        made, calls = [], []

        class Session:
            def __init__(self, config, audit_log, cdp_endpoint, home):
                made.append((config, audit_log, cdp_endpoint, home))

            def initialize(self):
                calls.append("initialize")

            def call(self, tool, arguments):
                calls.append((tool, arguments))
                return {"outcome": "ok"}

            def close(self):
                calls.append("close")

        config, work = os.path.join(self.tmp, "c.json"), os.path.join(self.tmp, "w")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = acceptance_cli.main(["call", "--config", config, "--work-dir", work, "--audit-log", os.path.join(self.tmp, "a"),
                                          "search", '{"vaults": ["v"]}'], hooks={"session_factory": Session})
        self.assertEqual((status, json.loads(out.getvalue())), (0, {"outcome": "ok"}))
        self.assertEqual(calls, ["initialize", ("search", {"vaults": ["v"]}), "close"])
        self.assertEqual(made, [(config, os.path.join(self.tmp, "a"), "127.0.0.1:9222", work)])
        self.assertEqual(stat_mode(work), 0o700)

    def test_call_refuses_the_tools_that_return_a_value_a_login_and_arguments_that_are_not_one_object_before_starting_anything(self):
        def never(*args):
            raise AssertionError("a server was started")

        base = ["call", "--config", "/c", "--work-dir", os.path.join(self.tmp, "w"), "--audit-log", "/a"]
        for tool in ("read_login", "read_note", "login", "nothing"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                acceptance_cli.main(base + [tool], hooks={"session_factory": never})
            self.assertEqual(stopped.exception.code, 2)
        for arguments in ("[1]", "x", "5", "null"):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(acceptance_cli.main(base + ["status", arguments], hooks={"session_factory": never}), 2)
        self.assertEqual(acceptance_cli.VALUE_FREE_TOOLS,
                         ("status", "search", "run_with_secret", "list_aliases", "list_mailboxes", "disable_alias", "enable_alias"))

    def test_call_closes_the_session_when_the_call_fails(self):
        closed = []

        class Broken:
            def __init__(self, *args):
                pass

            def initialize(self):
                raise ConnectionError("gone")

            def close(self):
                closed.append(True)

        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ConnectionError):
            acceptance_cli.main(["call", "--config", "/c", "--work-dir", os.path.join(self.tmp, "w"), "--audit-log", "/a", "status"],
                                hooks={"session_factory": Broken})
        self.assertEqual(closed, [True])

    def test_probe_runs_the_client_once_with_the_argv_of_the_procedure_and_says_only_where_the_files_are(self):
        seen = []

        def runner(argv, cwd, log_dir, mcp, timeout):
            seen.append((argv, cwd, log_dir, mcp, timeout))
            return 0

        out = io.StringIO()
        args = ["probe", "--client", "/syn/client", "--model", "model-x", "--settings", "/syn/settings.json", "--cwd", "/syn/work",
                "--config", "/syn/config.json", "--audit-log", "/syn/audit.jsonl", "--log-dir", "/syn/logs"]
        with contextlib.redirect_stdout(out):
            self.assertEqual(acceptance_cli.main(args, hooks={"runner": runner}), 0)
        argv, cwd, log_dir, mcp, timeout = seen[0]
        self.assertEqual(argv, probe.client_argv("/syn/client", "model-x", "/syn/settings.json", "/syn/logs/mcp.json"))
        self.assertEqual((cwd, log_dir, timeout), ("/syn/work", "/syn/logs", probe.TIMEOUT_S))
        self.assertEqual(out.getvalue(), "client exit status 0; files in /syn/logs\n")
        server_args = mcp["mcpServers"]["protonpass"]["args"]
        self.assertEqual(server_args[-4:], ["--config", "/syn/config.json", "--audit-log", "/syn/audit.jsonl"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(acceptance_cli.main(args, hooks={"runner": lambda *a: 124}), 1)

    def test_the_task_names_the_item_the_script_and_asks_for_no_tool(self):
        self.assertIn(WEATHER_TITLE, probe.PROMPT)
        self.assertIn("./weather.sh", probe.PROMPT)
        for word in ("run_with_secret", "read_login", "search", "protonpass"):
            self.assertNotIn(word, probe.PROMPT)  # the model picks the tool on its own
        argv = probe.client_argv("/c", "m", "/s", "/m.json")
        self.assertEqual((argv[-1], argv[argv.index("--permission-mode") + 1]), (probe.PROMPT, "auto"))
        self.assertNotIn("--no-session-persistence", argv)  # the transcript stays on disk: it is one of the places scan searches
        self.assertIn("--strict-mcp-config", argv)


def stat_mode(path):
    import stat

    return stat.S_IMODE(os.stat(path).st_mode)
