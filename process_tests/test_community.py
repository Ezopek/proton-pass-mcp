"""The community backend at process level: the real OfficialProcessRunner with the community profile, the real adapter and the real Core,
against a synthetic stand-in executable only (process_tests/fixtures/community_stub.py). The community CLI never runs, no account, no
network, no session. These are synthetic proofs of the process boundary of THIS adapter, not of the community CLI.

Nothing here imports ``tests.*`` (that package installs a process guard); JSON fixtures are built inline.
"""

import base64
import dataclasses
import json
import os
import platform
import shutil
import sys
import tempfile
import unittest

from process_tests.test_runner import private_dir
from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.core import Core
from protonpass_tools.pass_cli import ProcessSpec
from protonpass_tools.runner import OfficialProcessRunner, RunnerConfigError, sha256_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STUB = os.path.join(ROOT, "process_tests", "fixtures", "community_stub.py")
PASSWORD = "  pass\x00word\t\n"
NOTE = "\n  line one\r\nzażółć 日本語 \U0001F510\n\n"
UPSTREAM = ("unavailable", "upstream_unavailable")


def scripted(obj, exit_code=0, **extra):
    raw = b"" if obj is None else (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return dict({"stdout_b64": base64.b64encode(raw).decode("ascii"), "exit": exit_code}, **extra)


VAULTS = {"vaults": [{"share_id": "S-1", "vault_id": "V-1", "name": "Synthetic", "owner": True, "shared": False, "members": 1,
                      "hidden": False}], "count": 1}


def item(kind="login", item_id="L-1", **extra):
    doc = {"share_id": "S-1", "item_id": item_id, "revision": 1, "state": 1, "type": kind, "name": "Synthetic", "urls": None,
           "identity": None, "alias_mailboxes": None, "fields": None, "passkeys": None, "attachments": None}
    doc.update(extra)
    return doc


class CommunityProcessCase(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-community-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.session = private_dir(os.path.join(self.base, "session"))
        self.bin = private_dir(os.path.join(self.base, "bin"))
        self.exe = os.path.join(self.bin, "community-stub")
        shutil.copyfile(STUB, self.exe)
        os.chmod(self.exe, 0o700)
        self.sha = sha256_file(self.exe)
        self.config = os.path.join(self.base, "config.json")
        with open(self.config, "w", encoding="utf-8") as fh:
            json.dump({"schema": "protonpass-tools.config/v1",
                       "session": {"directory": self.session, "type": "user", "executable": self.exe},
                       "vaults": {"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                           "read": ["login.password", "note.body"], "create": True, "update": True,
                                           "trash": True}}}, fh)
        self.state({"vaults": scripted(VAULTS)})

    def state(self, doc):
        with open(os.path.join(self.session, "state.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def records(self):
        path = os.path.join(self.session, "record.jsonl")
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def runner(self, executable=None, session=None, pin=None, **kw):
        return OfficialProcessRunner(executable or self.exe, session or self.session, pin or self.sha, **kw)

    def core(self):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        port = live.make_community_port(lambda exe, session, pin: live.new_community_runner(exe, session, self.sha))
        return Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config, port=port, contracts=(contract,))


class CommunityThroughTheRealRunner(CommunityProcessCase):
    def test_a_binary_whose_digest_is_not_the_code_pin_is_never_run(self):
        # the default port carries live.COMMUNITY_PIN (the verified release); this stand-in is some other file, so nothing may start
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        core = Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config, port=live.make_community_port(), contracts=(contract,))
        self.assertNotEqual(self.sha, live.COMMUNITY_PIN)
        receipt = core.call("discover", {"vaults": ["work"], "mode": "enumerate", "projection": "id_type", "limit": 5})
        self.assertNotEqual(receipt["outcome"], "found")
        self.assertEqual(self.records(), [])

    def test_a_password_update_reaches_the_child_only_as_exact_frames_on_stdin_with_a_fixed_environment(self):
        self.state({"vaults": scripted(VAULTS), "get": scripted(item(password="old")),
                    "update": scripted({"action": "updated", "count": 1, "dry_run": False, "ids": ["S-1/L-1"], "kind": "item"})})
        receipt = self.core().call("update.login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("ok", "none", "made"))
        records = self.records()
        self.assertEqual([r["verb"] for r in records], ["vaults", "get", "update"])
        update = records[2]
        self.assertEqual(bytes.fromhex(update["stdin_hex"]), cc.encode_frames({"password": PASSWORD}))
        self.assertTrue(all(PASSWORD.strip() not in " ".join(r["argv"]) for r in records))
        self.assertEqual(update["argv"][-3:], ["--output=json", "--", "S-1/L-1"])
        for record in records:
            # (the interpreter of the stub adds LC_CTYPE to its own environment; the runner passes exactly the four names)
            self.assertEqual(set(record["env_names"]) - {"LC_CTYPE"}, {"HOME", "XDG_CONFIG_HOME", "PROTON_NO_INPUT", "PROTON_NO_LOG",
                                                                        "PROTON_NO_UPDATE_CHECK", "PROTON_LOG_LEVEL"})
            self.assertEqual((record["home"], record["xdg"]), (self.session, self.session))

    def test_a_note_create_and_the_reads_and_discovery_work_end_to_end_with_exact_text(self):
        self.state({"vaults": scripted(VAULTS),
                    "create": scripted({"action": "created", "count": 1, "dry_run": False, "ids": ["S-1/N-9"], "kind": "item", "type": "note"}),
                    "get": scripted(item("note", "N-9", note=NOTE)),
                    "list": scripted({"items": [{"share_id": "S-1", "item_id": "N-9", "revision": 1, "state": 1, "type": "note",
                                                 "name": "A title"}], "count": 1, "total": 1})})
        core = self.core()
        created = core.call("create.note", {"vault": "work", "title": "A title", "fields": {"note.body": NOTE}})
        self.assertEqual((created["change"], created["item_id"]), ("made", "N-9"))
        self.assertEqual(bytes.fromhex(self.records()[1]["stdin_hex"]), cc.encode_frames({"note": NOTE}))
        read = core.call("read.note", {"vault": "work", "item_id": "N-9"}, title_check=False)
        self.assertEqual((read["outcome"], read["value"]), ("ok", NOTE))
        titled = core.call("read.note", {"vault": "work", "item_id": "N-9", "item_title": "A title"})  # the model's call: one listing first
        self.assertEqual((titled["outcome"], titled["value"]), ("ok", NOTE))
        wrong = core.call("read.note", {"vault": "work", "item_id": "N-9", "item_title": "a title"})
        self.assertEqual((wrong["code"], "value" in wrong), ("title_mismatch", False))
        found = core.call("discover", {"mode": "item_id_exact", "vaults": ["work"], "projection": "id_type", "query": "N-9", "limit": 2})
        self.assertEqual((found["outcome"], found["matches"][0]["id"]), ("found", "N-9"))

    def test_a_title_search_and_one_trash_go_through_the_real_runner_with_exact_argv_and_no_stdin(self):
        rows = [{"share_id": "S-1", "item_id": "B-%d" % i, "revision": 1, "state": 1, "type": "login",
                 "name": ("3D Portal" if i == 0 else "Other %d" % i)} for i in range(5)]
        self.state({"vaults": scripted(VAULTS), "list": scripted({"items": rows, "count": 5, "total": 5}),
                    "get": scripted(item("login", "B-0", name="3D Portal")),
                    "trash": scripted({"action": "trashed", "count": 1, "dry_run": False, "ids": ["S-1/B-0"], "kind": "item"})})
        core = self.core()
        found = core.call("discover", {"mode": "title_contains", "vaults": ["work"], "projection": "id_type_title", "query": "PORTAL", "limit": 10})
        self.assertEqual((found["outcome"], found["coverage"]["complete"], [m["id"] for m in found["matches"]]), ("found", True, ["B-0"]))
        trashed = core.call("trash.item", {"vault": "work", "item_id": "B-0"})
        self.assertEqual((trashed["outcome"], trashed["code"], trashed["change"]), ("ok", "none", "made"))
        records = self.records()
        self.assertEqual([r["verb"] for r in records], ["vaults", "list", "vaults", "get", "trash"])
        self.assertEqual(records[1]["argv"][-3:], ["--vault=S-1", "--limit=0", "--output=json"])
        self.assertEqual(records[4]["argv"][-4:], ["trash", "--output=json", "--", "S-1/B-0"])
        self.assertEqual(records[4]["stdin_hex"], "")
        self.assertFalse([a for r in records for a in r["argv"] if a in ("delete", "--yes", "--all")])

    def test_one_trash_listing_and_one_restore_go_through_the_real_runner_with_exact_argv_and_no_stdin(self):
        trashed = [{"share_id": "S-1", "item_id": "T-%d" % i, "revision": 2, "state": 2, "type": "login", "name": "Gone %d" % i}
                   for i in range(2)]
        self.state({"vaults": scripted(VAULTS), "trash-list": scripted({"items": trashed, "count": 2, "total": 2}),
                    "get": scripted(item("login", "T-0", name="Gone 0", state=2)),
                    "trash-restore": scripted({"action": "restored", "count": 1, "dry_run": False, "ids": ["S-1/T-0"], "kind": "item"})})
        core = self.core()
        listed = core.call("trash.list", {"vault": "work"})
        self.assertEqual((listed["outcome"], listed["complete"], [i["id"] for i in listed["items"]]), ("ok", True, ["T-0", "T-1"]))
        restored = core.call("trash.restore", {"vault": "work", "item_id": "T-0"})
        self.assertEqual((restored["outcome"], restored["code"], restored["change"]), ("ok", "none", "made"))
        records = self.records()
        self.assertEqual([r["verb"] for r in records], ["vaults", "trash-list", "vaults", "get", "trash-restore"])
        self.assertEqual(records[1]["argv"][-5:], ["pass", "trash", "list", "--vault=S-1", "--output=json"])
        self.assertEqual(records[4]["argv"][-6:], ["pass", "trash", "restore", "--output=json", "--", "S-1/T-0"])
        self.assertEqual([records[1]["stdin_hex"], records[4]["stdin_hex"]], ["", ""])
        self.assertFalse([a for r in records for a in r["argv"] if a in ("delete", "empty", "--yes", "--all")])

    def test_a_restore_without_the_producers_result_object_is_uncertain_and_never_retried_through_the_real_runner(self):
        for name, scenario in {"exit 1": scripted(None, 1), "exit 0, no object": scripted(None, 0),
                               "another action": scripted({"action": "trashed", "count": 1, "dry_run": False, "ids": ["S-1/T-0"]})}.items():
            with self.subTest(name):
                self.state({"vaults": scripted(VAULTS), "get": scripted(item("login", "T-0", state=2)), "trash-restore": scenario})
                if self.records():
                    os.remove(os.path.join(self.session, "record.jsonl"))  # one record list per scenario
                receipt = self.core().call("trash.restore", {"vault": "work", "item_id": "T-0"})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.assertEqual([r["verb"] for r in self.records()], ["vaults", "get", "trash-restore"])

    def test_a_username_and_an_email_reach_the_child_only_as_frames_on_stdin_through_the_real_runner(self):
        user, mail = "API-TOKEN-AS-USERNAME-SENTINEL-77aa", "api-key-as-email-sentinel@example.invalid"
        self.state({"vaults": scripted(VAULTS),
                    "create": scripted({"action": "created", "count": 1, "dry_run": False, "ids": ["S-1/L-9"], "kind": "item", "type": "login"})})
        receipt = self.core().call("create.login", {"vault": "work", "title": "A title",
                                                     "fields": {"login.username": user, "login.email": mail, "login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["item_id"]), ("ok", "made", "L-9"))
        create = self.records()[1]
        self.assertEqual(create["argv"], ["pass", "items", "create", "--type=login", "--vault=S-1", "--name=A title", "--secret-frames=-",
                                          "--output=json"])  # (the stub records argv without the executable)
        self.assertEqual(bytes.fromhex(create["stdin_hex"]), cc.encode_frames({"username": user, "email": mail, "password": PASSWORD}))
        for record in self.records():
            blob = " ".join(record["argv"]) + " ".join(record["env_names"]) + str(record["home"])
            self.assertNotIn(user, blob)
            self.assertNotIn(mail, blob)
            self.assertNotIn(PASSWORD.strip(), blob)

    def test_an_empty_listing_is_complete_unless_the_producer_counts_a_skipped_vault_through_the_real_runner(self):
        query = {"mode": "title_contains", "vaults": ["work"], "projection": "id_type_title", "query": "bank", "limit": 10}
        self.state({"vaults": scripted(VAULTS), "list": scripted({"items": [], "count": 0, "total": 0})})
        receipt = self.core().call("discover", query)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["coverage"]["complete"]), ("not_found", "none", True))
        self.state({"vaults": scripted(VAULTS), "list": scripted({"items": [], "count": 0, "total": 0, "skipped": 1})})
        receipt = self.core().call("discover", query)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["coverage"]["complete"]), ("incomplete", "coverage_unknown", False))

    def test_a_wrong_type_update_target_is_refused_before_the_write_process_is_started(self):
        self.state({"vaults": scripted(VAULTS), "get": scripted(item("note", "N-1", note="x")), "update": scripted(None)})
        receipt = self.core().call("update.login", {"vault": "work", "item_id": "N-1", "fields": {"login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("unavailable", "none"))
        self.assertEqual([r["verb"] for r in self.records()], ["vaults", "get"])

    def test_a_child_that_never_reads_a_large_stdin_makes_an_exit_zero_update_uncertain(self):
        big = "n" * 65_536  # the Core's largest value: its frames exceed what the pipe holds, and the child exits without reading
        self.state({"vaults": scripted(VAULTS), "get": scripted(item("note", "N-1", note="x")),
                    "update": scripted({"action": "updated", "count": 1, "dry_run": False, "ids": ["S-1/N-1"]}, ignore_stdin=True)})
        receipt = self.core().call("update.note", {"vault": "work", "item_id": "N-1", "fields": {"note.body": big}})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
        self.assertEqual([r["verb"] for r in self.records()], ["vaults", "get", "update"])  # attempted once, never retried

    def test_a_failing_write_is_uncertain_and_reveals_nothing(self):
        self.state({"vaults": scripted(VAULTS), "create": dict(scripted(None, 1))})
        receipt = self.core().call("create.login", {"vault": "work", "title": "T", "fields": {"login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("uncertain_write", "unknown"))
        self.assertNotIn(PASSWORD.strip(), json.dumps(receipt))
        self.assertEqual([r["verb"] for r in self.records()], ["vaults", "create"])


class ProfileBoundary(CommunityProcessCase):
    def spec(self, argv, stdin=b""):
        return ProcessSpec(tuple(argv), self.session, 1 << 20, 1 << 16, 10.0, stdin=stdin)

    def test_the_community_profile_refuses_the_official_shapes_and_the_default_runner_refuses_the_community_ones(self):
        community = self.runner(profile=cc.PROFILE)
        official = self.runner()
        official_list = (self.exe, "item", "list", "--share-id=S-1", "--output=json")
        community_get = cc.build_get_argv(self.exe, "S-1", "L-1")
        self.assertEqual(community.run(self.spec(official_list)).termination, "spawn_failed")
        self.assertEqual(official.run(self.spec(community_get)).termination, "spawn_failed")
        self.assertEqual(self.records(), [])  # neither refusal started a process
        self.assertEqual(community.run(self.spec(cc.build_vaults_argv(self.exe))).termination, "exited")

    def test_the_community_profile_refuses_an_alias_shape_that_is_not_one_of_the_three_before_a_spawn(self):
        runner = self.runner(profile=cc.PROFILE)
        create = cc.build_alias_create_argv(self.exe, "S-1", "abc", "me@example.invalid", "T")
        for argv in (create + ("--suffix=.x@y",), create[:5] + ("--prefix=ABC",) + create[6:], create[:6] + ("--mailbox=-x",) + create[7:],
                     (self.exe, "pass", "aliases", "list", "--output=json"), (self.exe, "pass", "aliases", "contacts", "list", "--output=json"),
                     (self.exe, "pass", "aliases", "disable", "--output=json", "--", "S-1/A-1", "S-1/A-2"),
                     (self.exe, "pass", "settings", "mailboxes", "delete", "me@example.invalid"),
                     (self.exe, "pass", "settings", "mailboxes", "list", "--output=json")):
            self.assertEqual(runner.run(self.spec(argv)).termination, "spawn_failed", argv)
        self.assertEqual(self.records(), [])  # none of them started a process

    def test_stdin_rules_are_enforced_by_the_profile_before_a_spawn(self):
        runner = self.runner(profile=cc.PROFILE)
        update = cc.build_update_argv(self.exe, "S-1", "L-1")
        for argv, stdin in ((update, b""), (update, b"x" * (cc.MAX_FRAME_BYTES + 1)), (cc.build_get_argv(self.exe, "S-1", "L-1"), b"x")):
            self.assertEqual(runner.run(self.spec(argv, stdin)).termination, "spawn_failed")
        self.assertEqual(self.records(), [])

    def test_a_profile_must_answer_exactly_the_three_questions(self):
        for bad in (object(), cc, 5):
            with self.assertRaises(RunnerConfigError) as ctx:
                self.runner(profile=bad)
            self.assertEqual(ctx.exception.code, "profile_invalid")

    def test_the_maximum_frames_input_goes_through_whole(self):
        size = cc.MAX_FRAME_BYTES - len(cc.FRAME_HEADER) - len("note:") - 7 - 2
        data = cc.encode_frames({"note": "a" * size})
        self.assertEqual(len(data), cc.MAX_FRAME_BYTES)
        self.state({"vaults": scripted(VAULTS), "update": scripted(None)})
        out = self.runner(profile=cc.PROFILE, max_timeout_s=60.0).run(
            ProcessSpec(cc.build_update_argv(self.exe, "S-1", "N-1"), self.session, 1 << 20, 1 << 16, 30.0, stdin=data))
        self.assertEqual((out.termination, out.exit_code, out.stdin_written), ("exited", 0, True))
        self.assertEqual(bytes.fromhex(self.records()[0]["stdin_hex"]), data)


if __name__ == "__main__":
    unittest.main()
