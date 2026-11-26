"""The acceptance tooling that needs no socket and no process: marker search, profile files, configuration, items and state. Synthetic data only."""

import json
import os
import shutil
import tempfile
import unittest
import unittest.mock

from acceptance import CODE_PORT, OTHER_PORT, PASSWORD, PORT, SEED, USERNAME, VAULT, origin, scan, totp
from acceptance.cli import build_config, site_state, synthetic_items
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

    def test_the_example_file_is_what_the_command_prints_for_its_placeholders_and_the_core_accepts_it(self):
        with open(EXAMPLE, encoding="utf-8") as handle:
            example = json.load(handle)
        self.assertEqual(example, build_config("/opt/example/bin/proton-cli", "/opt/example/acceptance-session", "example-vault-id",
                                               "example-share-id"))
        snapshot = load_config(EXAMPLE)
        self.assertEqual(list(snapshot.vaults), [VAULT])
        self.assertTrue(snapshot.vaults[VAULT].fill and snapshot.vaults[VAULT].fill_otp)


class Items(unittest.TestCase):
    def test_one_login_per_origin_a_code_seed_on_origin_c_and_a_marked_duplicate_of_origin_a(self):
        items = synthetic_items()
        self.assertEqual([i["url"] for i in items], [origin(PORT), origin(OTHER_PORT), origin(CODE_PORT), origin(PORT)])
        self.assertEqual([i["title"] for i in items if "totp" in i], ["Acceptance login C with code"])
        self.assertIn("secret=" + SEED, next(i["totp"] for i in items if "totp" in i))
        self.assertEqual([i["title"] for i in items if "temporary" in i], ["Acceptance login A duplicate"])
        self.assertEqual({(i["username"], i["password"]) for i in items}, {(USERNAME, PASSWORD)})
        self.assertEqual(len({i["title"] for i in items}), 4)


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

    def test_an_untouched_site_shows_nothing(self):
        self.assertEqual(site_state([], []), {"logins": [], "authenticated": 0, "sink_posts": 0, "typed": []})
