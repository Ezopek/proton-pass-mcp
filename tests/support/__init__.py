"""Shared offline test harness. Importing this package installs the guards.

Product modules are imported lazily inside helpers so the guard tests can run
before (and independently of) the product code.
"""

import json
import logging
import os
import re
import shutil
import sys
import tempfile
import unittest

from tests import is_live_recipe
from tests.support import guards

if not is_live_recipe(getattr(sys, "orig_argv", [])):  # an operator-run recipe (python -m tests.<recipe>) needs real processes and sockets
    guards.install()

LOGGER_NAME = "protonpass_tools"
OBSERVED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# (outcome, code, next_action) triples used across modules
DISABLED = ("unavailable", "capability_disabled", "inspect_capability")
SCOPE_DENIED = ("denied", "scope_denied", "contact_operator")
INVALID = ("denied", "invalid_request", "correct_request")
INVALID_REASON = ("denied", "invalid_reason", "correct_request")
UNKNOWN_OP = ("denied", "unknown_operation", "correct_request")
SESSION = ("unavailable", "session_unavailable", "contact_operator")
UPSTREAM = ("unavailable", "upstream_unavailable", "contact_operator")
PERMISSION = ("denied", "permission_denied", "contact_operator")
SCHEMA = ("unavailable", "schema_mismatch", "inspect_capability")
SCOPE_FAIL = ("unavailable", "scope_denied", "inspect_capability")
RESOURCE_UNAVAILABLE = ("unavailable", "resource_limit", "narrow_scope")
RESOURCE_INCOMPLETE = ("incomplete", "resource_limit", "narrow_scope")
COVERAGE = ("incomplete", "coverage_unknown", "inspect_capability")
COVERAGE_ONE_TITLE = ("incomplete", "coverage_unknown", "none")  # exactly one observed title match: usable, uniqueness unknown
FIELD_MISSING = ("unavailable", "field_missing", "correct_request")
FAILED_REJECTED = ("failed", "upstream_rejected", "correct_request")
UNCERTAIN_WRITE = ("uncertain_write", "commit_unknown", "contact_operator")
OK = ("ok", "none", "none")
FOUND = ("found", "none", "none")
NOT_FOUND = ("not_found", "none", "none")
AMBIGUOUS = ("ambiguous", "none", "narrow_scope")


def triple(receipt):
    return (receipt["outcome"], receipt["code"], receipt["next_action"])


def default_vaults():
    return {
        "work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": False, "read": ["login.password"]},
    }


def make_config(vaults=None, session=None):
    return {
        "schema": "protonpass-tools.config/v1",
        "session": session or {"directory": "/syn/d1", "type": "user", "executable": "/syn/bin/pass-cli"},
        "vaults": default_vaults() if vaults is None else vaults,
    }


class RecordingPort:
    """A port that must never be used; records any attempt."""

    def __init__(self):
        self.calls = []

    def execute(self, request):
        self.calls.append(request)
        raise AssertionError("port must not be called")


class ScriptedPort:
    """A port that returns pre-built results (or objects) in order; records every request."""

    def __init__(self, *results):
        self.results = list(results)
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        return self.results.pop(0) if len(self.results) > 1 else self.results[0]


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class HarnessCase(unittest.TestCase):
    """Synthetic temp dir, config file helpers, log capture, guard-violation check."""

    def setUp(self):
        guards.drain_violations()
        self.tmp = tempfile.mkdtemp(prefix="pptools-case-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.config_path = os.path.join(self.tmp, "config.json")
        self._log_handler = _ListHandler()
        logger = logging.getLogger(LOGGER_NAME)
        self._old_state = (logger.level, logger.propagate)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(self._log_handler)
        self.addCleanup(self._restore_logger)
        self.port = RecordingPort()

    def _restore_logger(self):
        logger = logging.getLogger(LOGGER_NAME)
        logger.removeHandler(self._log_handler)
        logger.setLevel(self._old_state[0])
        logger.propagate = self._old_state[1]

    def tearDown(self):
        self.assertEqual(guards.drain_violations(), [], "guard violation during test")

    # -- configuration ---------------------------------------------------
    def write_config(self, config=None, raw=None):
        data = raw if raw is not None else json.dumps(make_config() if config is None else config)
        mode = "wb" if isinstance(data, bytes) else "w"
        kwargs = {} if mode == "wb" else {"encoding": "utf-8"}
        staging = self.config_path + ".staging"  # atomic replace: concurrent readers never see a torn file
        with open(staging, mode, **kwargs) as fh:
            fh.write(data)
        os.replace(staging, self.config_path)
        return self.config_path

    # -- core ------------------------------------------------------------
    def make_core(self, **overrides):
        from protonpass_tools.core import Core
        from tests.support import fake_contract

        kwargs = dict(
            host_identity=fake_contract.HOST,
            config_locator=self.config_path,
            port=self.port,
            contracts=(fake_contract.make_contract(),),
        )
        kwargs.update(overrides)
        return Core(**kwargs)

    # -- assertions --------------------------------------------------------
    def log_dicts(self):
        return [json.loads(r.getMessage()) for r in self._log_handler.records]

    def assertTriple(self, receipt, expected):
        self.assertEqual(triple(receipt), expected, receipt)

    def assertReceiptShape(self, receipt, operation):
        self.assertEqual(receipt["schema"], "v1")
        self.assertEqual(receipt["operation"], operation)
        self.assertRegex(receipt["observed_at"], OBSERVED_AT)


EXE = "/syn/bin/pass-cli"


def two_vault_config(directory="/syn/d1", work_titles=False, home_titles=True, work_read=("login.password",),
                     home_read=(), session_type="user", work_search=True, home_search=True, work_write=None, home_write=None):
    """``work_write`` / ``home_write``: None leaves the write flags out of the entry (the file written before writes existed);
    otherwise a dict such as {"create": True, "update": False}."""
    work = {"vault_id": "V-1", "share_id": "S-1", "search": work_search, "titles": work_titles, "read": list(work_read)}
    home = {"vault_id": "V-2", "share_id": "S-2", "search": home_search, "titles": home_titles, "read": list(home_read)}
    work.update(work_write or {})
    home.update(home_write or {})
    return make_config({"work": work, "home": home}, session={"directory": directory, "type": session_type, "executable": EXE})


class AdapterCase(HarnessCase):
    """Real core + real PassCliAdapter over the fake official CLI, with universal leak checks.

    Every receipt produced through ``self.call`` is swept in tearDown (F1) and every
    recorded argv is checked against the two permitted forms (E3).
    """

    CONTRACT_OVERRIDES = {}
    ALLOW_JSON_VIEW = False  # Story 2.1 note tests opt in to the --output=json view form

    def setUp(self):
        super().setUp()
        from protonpass_tools.pass_cli import PassCliAdapter
        from tests.support.fake_pass_cli import FakeItem, FakePassCli

        self.cli = FakePassCli(EXE)
        self.port = PassCliAdapter(self.cli)
        self.work = self.cli.add_share("S-1", "V-1", [
            FakeItem("I-1", title="Alpha"), FakeItem("I-2", item_type="note"),  # default title = the title sentinel
            FakeItem("I-3", title="Gone", state="Trashed")])
        self.home = self.cli.add_share("S-2", "V-2", [FakeItem("I-4", title="Alpha"), FakeItem("I-5")])
        self.write_config(two_vault_config())
        self.exchanges = []  # (args, receipt)
        self.selected_ok = False  # read tests set True: the one authorized disclosure
        self.core = self.make_core(contracts=(self.contract(),))

    def contract(self, **overrides):
        from tests.support.fake_contract import make_contract

        return make_contract(**dict(self.CONTRACT_OVERRIDES, **overrides))

    def call(self, operation, args, core=None, **kwargs):
        receipt = (core or self.core).call(operation, args, **kwargs)
        self.exchanges.append((operation, args, receipt))
        return receipt

    def discover(self, core=None, **overrides):
        args = {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 50}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not DEL}
        return self.call("discover", args, core)

    def read(self, core=None, **overrides):
        args = {"vault": "work", "item_id": "I-1", "field": "login.password"}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not DEL}
        return self.call("read.login", args, core, title_check=False)  # the value read run_with_secret uses; the titled read is in test_read_title

    def read_note(self, core=None, **overrides):
        args = {"vault": "work", "item_id": "I-2"}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not DEL}
        return self.call("read.note", args, core, title_check=False)

    def write(self, operation, core=None, **overrides):
        """A create/update call. Defaults target the work vault; callers pass the operation's own arguments."""
        args = {"vault": "work"}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not DEL}
        return self.call(operation, args, core)

    def tearDown(self):
        from tests.support.fake_pass_cli import ALL_SENTINELS, SENT, assert_safe_argv, sentinels_in

        try:
            assert_safe_argv(self, self.cli.specs, allow_json_view=self.ALLOW_JSON_VIEW)
            logs = " ".join(r.getMessage() for r in self._log_handler.records)
            argv = " ".join(" ".join(spec.argv) for spec in self.cli.specs)
            self.assertEqual(sentinels_in(logs), [], "sentinel in a log record")
            self.assertEqual(sentinels_in(argv), [], "sentinel in argv")
            for operation, args, receipt in self.exchanges:
                shown = json.loads(json.dumps(receipt))
                if operation in ("read.login", "read.note") and shown.get("outcome") == "ok":
                    self.assertTrue(self.selected_ok, "value delivered in a test that did not select one")
                    shown.pop("value")  # the one authorized disclosure channel
                for match in shown.get("matches", []):
                    if args.get("projection") == "id_type_title":
                        match.pop("title", None)
                    else:
                        self.assertNotIn("title", match, "title without id_type_title")
                self.assertEqual(sentinels_in(json.dumps(shown)), [], (operation, shown))
                if shown.get("outcome") != "ok":
                    self.assertNotIn("value", shown)
        finally:
            super().tearDown()


DEL = object()  # sentinel: remove this key from the request
