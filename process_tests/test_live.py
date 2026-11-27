"""Story 3.2 at process level: the real OfficialProcessRunner through the live port, against the synthetic sentinel only.

The sentinel is a copy of process_tests/fixtures/sentinel.py in test-owned scratch (TMPDIR); the official CLI is never
executed. The code pin of the live module can never equal the sentinel's hash, so tests that need a running process inject
a factory that ignores the code pin and uses the sentinel's own hash (the pin constant itself is covered by the recording
factory in tests/test_live.py and by the refusal test below). Nothing here imports ``tests.*``. The live module is loaded
through ``load_live`` so a missing module is an explicit assertion failure, not an import error of this file.
"""

import dataclasses
import importlib
import json
import os
import platform
import stat
import sys
import unittest
from unittest import mock

from process_tests.test_runner import LISTING_ROW, SpawnSpy, Workspace, load_note_fixtures, note_item
from protonpass_tools import runner as runner_module
from protonpass_tools.core import Core
from protonpass_tools.runner import OfficialProcessRunner

UPSTREAM = ("unavailable", "upstream_unavailable")
COVERAGE = ("incomplete", "coverage_unknown")
RESOURCE = ("incomplete", "resource_limit")
HOST_PAIR = (sys.platform, platform.machine())


def parts(receipt):
    return (receipt["outcome"], receipt["code"])


class LiveProcessCase(unittest.TestCase):
    def load_live(self):
        try:
            return importlib.import_module("protonpass_tools.live")
        except ImportError:
            self.fail("protonpass_tools.live does not exist: the Story 3.2 host-boundary module is missing")

    def setUp(self):
        self.live = self.load_live()
        self.ws = Workspace(self)
        self.factory_args = []
        self.runners = []
        self.config = os.path.join(self.ws.base, "config.json")
        self.write_config()

    def write_config(self, vaults=None):
        vaults = vaults or {"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                     "read": ["login.password", "note.body"]}}
        doc = {"schema": "protonpass-tools.config/v1",
               "session": {"directory": self.ws.session, "type": "user", "executable": self.ws.exe}, "vaults": vaults}
        with open(self.config, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def factory(self, executable, session_directory, pin, key_provider):
        """Builds the REAL runner but pins the sentinel's own hash (the code pin cannot match a synthetic file)."""
        self.factory_args.append((pin, key_provider))
        built = OfficialProcessRunner(executable, session_directory, self.ws.sha, key_provider=key_provider)
        self.runners.append(built)
        return built

    def core(self, factory=None):
        contract = dataclasses.replace(self.live.CONTRACT, platform_pin=HOST_PAIR)
        return Core(host_identity=self.live.HOST, config_locator=self.config,
                    port=self.live.make_port(factory or self.factory), contracts=(contract,))

    @staticmethod
    def listing(trashed=1, active=100, unknown_state=None):
        rows = []
        for i in range(active):
            rows.append(dict(LISTING_ROW, id="I-%03d" % i, title="T-%03d" % i, item_type="login" if i == 0 else "note"))
        for j in range(trashed):
            rows.append(dict(LISTING_ROW, id="I-%03d" % (active + j), title="T-%03d" % (active + j), item_type="note",
                             state=unknown_state or "Trashed"))
        return json.dumps({"items": rows, "folders": []}).encode("utf-8")

    def discover(self, core, **overrides):
        args = {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 100}
        args.update(overrides)
        return core.call("discover", args)


class LiveThroughTheRealRunner(LiveProcessCase):
    def test_discovery_of_100_active_and_1_trashed_follows_the_matrix_through_a_real_process(self):
        core = self.core()
        self.ws.scenario(stdout=self.listing())
        default = self.discover(core)
        self.assertEqual((parts(default), len(default["matches"]), default["coverage"]["limit_reached"]), (COVERAGE, 100, False))
        both = self.discover(core, states=["active", "trashed"])
        self.assertEqual((parts(both), len(both["matches"]), both["coverage"]["limit_reached"]), (RESOURCE, 100, True))
        title = self.discover(core, mode="title_exact", projection="id_type_title", query="T-099")
        self.assertEqual((parts(title), [m["id"] for m in title["matches"]]), (COVERAGE, ["I-099"]))
        absent = self.discover(core, mode="title_exact", projection="id_type_title", query="T-ABSENT")
        self.assertEqual((parts(absent), absent["matches"]), (COVERAGE, []))
        for receipt in (default, both, title, absent):
            self.assertNotIn(receipt["outcome"], ("found", "not_found", "ambiguous"))
        self.assertEqual(self.factory_args, [(self.live.PIN, "fs")])  # one runner, built with the code pin and the fs provider
        self.assertTrue(self.runners[0]._fs_session)

    def test_login_password_and_note_reads_return_only_the_selected_value(self):
        core = self.core()
        fixtures = load_note_fixtures()
        self.ws.scenario(stdout=fixtures.render(fixtures.item_details(  # CHANGED: a login read is the selected item's JSON
            note_item(id="I-000", item_type="login", values={"password": "pa ss"}), "S-1", "V-1")))
        login = core.call("read.login", {"vault": "work", "item_id": "I-000", "field": "login.password"}, title_check=False)
        self.assertEqual((parts(login), login["value"]), (("ok", "none"), "pa ss"))
        self.ws.scenario(stdout=fixtures.render(fixtures.item_details(note_item(note="the note"), "S-1", "V-1")))
        note = core.call("read.note", {"vault": "work", "item_id": "I-1"}, title_check=False)
        self.assertEqual((parts(note), note["value"]), (("ok", "none"), "the note"))
        username = core.call("read.login", {"vault": "work", "item_id": "I-000", "field": "login.username"}, title_check=False)
        self.assertEqual(parts(username), ("denied", "scope_denied"))  # not listed in this vault's read list

    def test_unknown_state_failures_and_two_vaults_end_as_the_fixed_upstream_receipt(self):
        core = self.core()
        self.ws.scenario(stdout=self.listing(unknown_state="Archived"))
        self.assertEqual(parts(self.discover(core)), UPSTREAM)  # the whole batch is refused, no row is stripped
        self.ws.scenario(exit=1, stderr=b"UNKNOWN\n")
        failed = self.discover(core)
        self.assertEqual(parts(failed), UPSTREAM)
        self.assertNotIn("UNKNOWN", json.dumps(failed))
        self.ws.scenario(stdout=b"not json")
        self.assertEqual(parts(self.discover(core)), UPSTREAM)
        self.write_config({"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True, "read": []},
                           "home": {"vault_id": "V-2", "share_id": "S-2", "search": True, "titles": True, "read": []}})
        self.ws.scenario(stdout=self.listing(trashed=0, active=2))
        self.assertEqual(parts(self.discover(core, vaults=["work", "home"])), UPSTREAM)  # the real runner is never contained

    def test_a_runner_refusal_is_upstream_unavailable_starts_no_process_and_is_retried_on_the_next_call(self):
        core = self.core()
        self.ws.scenario(stdout=self.listing())
        os.chmod(self.ws.session, 0o755)  # the runner refuses a session directory that is not exactly 0700
        spy = SpawnSpy()
        with mock.patch.object(runner_module.subprocess, "Popen", spy):
            refused = self.discover(core)
        self.assertEqual((parts(refused), spy.calls), (UPSTREAM, 0))
        os.chmod(self.ws.session, 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.ws.session).st_mode), 0o700)
        with mock.patch.object(runner_module.subprocess, "Popen", spy):
            healed = self.discover(core)
        self.assertEqual((parts(healed), spy.calls), (COVERAGE, 1))

    def test_the_default_factory_pins_the_observed_digest_so_a_different_binary_starts_no_process(self):
        core = Core(host_identity=self.live.HOST, config_locator=self.config, port=self.live.make_port(),
                    contracts=(dataclasses.replace(self.live.CONTRACT, platform_pin=HOST_PAIR),))
        self.ws.scenario(stdout=self.listing())
        spy = SpawnSpy()
        with mock.patch.object(runner_module.subprocess, "Popen", spy):
            receipt = self.discover(core)
        self.assertEqual((parts(receipt), spy.calls), (UPSTREAM, 0))  # the sentinel's hash is not the pinned release digest


if __name__ == "__main__":
    unittest.main()
