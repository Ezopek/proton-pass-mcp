"""Authorized create (login, note) and the update boundary, through the real core, adapter and fake official CLI.

Operator-adopted standing scope: create and update are independent per-vault settings, default off, no per-call approval. A create sends
its content (title and fields) to the CLI only on stdin as a template (`item create <login|note> --share-id=S --from-template=-`);
nothing but the kind, the share and fixed flags is ever in argv. There is NO update variant: the installed CLI documents only argument-based
`item update --field name=value`, which would put the new value in argv, so `update.login`/`update.note` are parsed, scope-checked and
reported as `capability_disabled`, and the adapter cannot build any update command.

HARNESS ONLY. The fake CLI follows the parent's reading of the PUBLIC TAG 2.6.0 source (f90e106; equivalence to the installed 8bcac4c is
unproved): LoginTemplate title/username/email/password/totp_uri/urls/extra_fields, NoteTemplate title/note/extra_fields, and a success that
prints the BARE created item id plus a newline (no JSON, no share, no vault). Nothing here shows what the installed binary accepts or prints:
the parent's unauthenticated `--get-template` run stopped at "authentication required", which is not a template result.

The receipt's `item_id` is the id the CLI printed, syntax-checked only. `vault` and `binding: "requested"` say which configured vault the
create was REQUESTED for; the CLI proved neither the share nor the vault, so the identity is bound by the request, not provider-proved.
"""

import json
import unittest

from protonpass_tools.contracts import ErrorClass, PortResult
from tests.support import (
    DEL, DISABLED, EXE, FAILED_REJECTED, INVALID, INVALID_REASON, OK, PERMISSION, SCOPE_DENIED, SESSION, UNCERTAIN_WRITE, UPSTREAM,
    AdapterCase, ScriptedPort, two_vault_config,
)
from tests.support import note_fixtures
from tests.support.fake_pass_cli import SENT, FakeItem, Fault

WRITE_OPS = frozenset({"discover", "read.login", "read.note", "create.login", "create.note"})
ALL_WRITE_OPS = WRITE_OPS | {"update.login", "update.note"}
CREATE = {"create": True}
WRITE_KEYS = {"schema", "operation", "outcome", "code", "next_action", "observed_at", "change"}
PW, NEW_TITLE, NEW_USER, NEW_BODY = "NEW-PASSWORD-SENTINEL-71c3", "NEW-TITLE-SENTINEL-1d9a", "new-user-sentinel-2b8e", "NEW-NOTE-SENTINEL-93f0"
CREATE_ARGV_LOGIN = (EXE, "item", "create", "login", "--share-id=S-1", "--from-template=-")
CREATE_ARGV_NOTE = (EXE, "item", "create", "note", "--share-id=S-1", "--from-template=-")
LOGIN_TEMPLATE_EMPTY = {"title": "", "username": "", "email": "", "password": "", "totp_uri": "", "urls": [], "extra_fields": []}


class WriteCase(AdapterCase):
    CONTRACT_OVERRIDES = {"operations": WRITE_OPS}
    ALLOW_JSON_VIEW = True

    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_read=("login.password", "note.body"), work_titles=True, work_write=CREATE))
        self.core = self.make_core(contracts=(self.contract(),))

    def create_login(self, **kw):
        kw.setdefault("title", NEW_TITLE)
        kw.setdefault("fields", {"login.username": NEW_USER, "login.password": PW})
        return self.write("create.login", **kw)

    def create_note(self, **kw):
        kw.setdefault("title", NEW_TITLE)
        kw.setdefault("fields", {"note.body": NEW_BODY})
        return self.write("create.note", **kw)

    def refused(self, receipt, expected):
        self.assertTriple(receipt, expected)
        self.assertEqual(receipt["change"], "none")
        self.assertNotIn("item_id", receipt)
        self.assertEqual(self.cli.specs, [])

    def stdin_json(self, index=0):
        return json.loads(self.cli.specs[index].stdin.decode("utf-8"))


class Create(WriteCase):
    def test_a_login_create_sends_the_content_on_stdin_only_and_identifies_the_new_item(self):
        receipt = self.create_login()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["change"], "made")
        self.assertEqual(set(receipt), WRITE_KEYS | {"item_id", "vault", "binding"})
        self.assertEqual(receipt["operation"], "create.login")
        self.assertEqual((receipt["vault"], receipt["binding"]), ("work", "requested"))  # bound by the request, not proved by the CLI
        self.assertEqual(self.cli.argvs, [CREATE_ARGV_LOGIN])
        self.assertEqual(self.stdin_json(), dict(LOGIN_TEMPLATE_EMPTY, title=NEW_TITLE, username=NEW_USER, password=PW))
        self.assertEqual(self.cli.created, [("S-1", receipt["item_id"], self.stdin_json())])
        shown = json.dumps(receipt)
        for secret in (PW, NEW_TITLE, NEW_USER):
            self.assertNotIn(secret, shown)
        spec = self.cli.specs[0]
        self.assertNotIn(PW, " ".join(spec.argv) + repr(spec))
        self.assertNotIn(NEW_TITLE, repr(spec))

    def test_a_note_create_sends_title_and_body_on_stdin_only(self):
        receipt = self.create_note()
        self.assertTriple(receipt, OK)
        self.assertEqual((receipt["change"], receipt["operation"]), ("made", "create.note"))
        self.assertEqual(self.cli.argvs, [CREATE_ARGV_NOTE])
        self.assertEqual(self.stdin_json(), {"title": NEW_TITLE, "note": NEW_BODY, "extra_fields": []})
        self.assertEqual((receipt["vault"], receipt["binding"], receipt["item_id"]), ("work", "requested", self.cli.created[0][1]))
        self.assertNotIn(NEW_BODY, json.dumps(receipt))

    def test_a_title_only_create_and_an_empty_value_are_allowed(self):
        self.assertTriple(self.create_login(fields={}), OK)
        self.assertEqual(self.stdin_json(), dict(LOGIN_TEMPLATE_EMPTY, title=NEW_TITLE))
        self.assertTriple(self.create_login(fields={"login.password": ""}), OK)
        self.assertTriple(self.create_note(fields={}), OK)
        self.assertEqual(self.stdin_json(2), {"title": NEW_TITLE, "note": "", "extra_fields": []})

    def test_awkward_values_reach_the_cli_exactly_and_never_the_argv(self):
        awkward = ["zażółć gęślą jaźń", "\U0001f511 key", "line1\nline2\r\n", '"quoted" \\back/slash', "{\"json\": [1]}", "nul\x00in", "  spaced  ",
                   "%s ${x} `t` $(x)", "x" * 60000, "tab\there"]
        for value in awkward:
            with self.subTest(value=repr(value)[:30]):
                self.cli.specs.clear()
                self.assertTriple(self.create_login(fields={"login.password": value}), OK)
                self.assertEqual(self.stdin_json()["password"], value)
                self.assertNotIn(value[:20], " ".join(self.cli.argvs[0]))

    def test_the_created_item_can_be_read_back_with_the_existing_read_tools(self):
        login = self.create_login()["item_id"]
        note = self.create_note()["item_id"]
        self.selected_ok = True
        self.assertEqual(self.read(item_id=login)["value"], PW)
        self.assertEqual(self.read_note(item_id=note)["value"], NEW_BODY)

    def test_create_needs_neither_search_nor_read_permission(self):
        self.write_config(two_vault_config(work_read=(), work_search=False, work_titles=False, work_write=CREATE))
        self.assertTriple(self.create_login(), OK)

    def test_a_create_lands_in_the_vault_named_by_its_key_only(self):
        self.write_config(two_vault_config(work_write=CREATE, home_write=CREATE))
        receipt = self.write("create.login", vault="home", title=NEW_TITLE, fields={"login.password": PW})
        self.assertTriple(receipt, OK)
        self.assertEqual(self.cli.argvs, [(EXE, "item", "create", "login", "--share-id=S-2", "--from-template=-")])
        self.assertEqual([c[0] for c in self.cli.created], ["S-2"])
        self.assertEqual((receipt["vault"], receipt["binding"]), ("home", "requested"))

    def test_the_log_record_carries_the_operation_and_outcome_but_no_content(self):
        self.create_login()
        records = self.log_dicts()
        self.assertEqual(len(records), 1)
        self.assertEqual(set(records[0]), {"operation", "vault_keys", "outcome", "code", "timestamp"})
        self.assertEqual((records[0]["operation"], records[0]["outcome"]), ("create.login", "ok"))
        text = " ".join(r.getMessage() for r in self._log_handler.records)
        for secret in (PW, NEW_TITLE, NEW_USER):
            self.assertNotIn(secret, text)

    def test_the_bare_id_the_cli_prints_becomes_the_item_id_bound_to_the_requested_vault_only(self):
        for printed in (b"N-1\n", b"abc_DEF-1.2~+/=:\n", b"-rf\n", b"x" * 512 + b"\n"):
            with self.subTest(printed=printed[:20]):
                self.cli.queue(Fault(stdout=printed))
                receipt = self.create_login()
                self.assertTriple(receipt, OK)
                self.assertEqual((receipt["change"], receipt["item_id"], receipt["vault"], receipt["binding"]),
                                 ("made", printed[:-1].decode("ascii"), "work", "requested"))

    def test_anything_but_one_bare_id_line_still_proves_the_create_by_the_exit_and_omits_the_id(self):
        # not one bare id plus exactly one LF: no id, no vault/binding claim, but the exit 0 still proves the create
        other_share = note_fixtures.render(note_fixtures.item_details(FakeItem("N-9", item_type="login"), "S-9", "V-9"))
        same_share = note_fixtures.render(note_fixtures.item_details(FakeItem("N-8", item_type="login"), "S-1", "V-1"))
        for printed in (b"N-1", b"N-1\r\n", b"N-1\n\n", b" N-1\n", b"N-1 \n", b"a\nb\n", b"", b"\n", b"created!\n", b"x" * 513 + b"\n",
                        b"\xff\n", b"{}\n", b'{"item": {"id": "N-9"}}\n', b"[1]\n", other_share, same_share, b"N 1\n", b"N\x001\n"):
            with self.subTest(printed=printed[:24]):
                self.cli.queue(Fault(stdout=printed))
                receipt = self.create_login()
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["change"], "made")
                self.assertEqual(set(receipt), WRITE_KEYS)  # no item_id, vault or binding without a validated bare id

    def test_a_json_document_that_names_another_share_is_never_trusted_and_changes_no_outcome(self):
        doc = note_fixtures.item_details(FakeItem("N-9", item_type="login"), "S-9", "V-1")
        self.cli.queue(Fault(stdout=note_fixtures.render(doc)))
        receipt = self.create_login()
        self.assertTriple(receipt, OK)  # the exit proved the create; the document is not parsed and its ids are not believed
        self.assertNotIn("item_id", receipt)
        self.assertNotIn("N-9", json.dumps(receipt))

    def test_the_binding_says_requested_and_a_readback_confirms_the_id_in_that_vault_only(self):
        receipt = self.create_login()
        self.selected_ok = True
        self.assertEqual(self.read(vault="work", item_id=receipt["item_id"])["value"], PW)  # the id exists in the requested share
        self.assertEqual(self.discover(vaults=["work"], mode="item_id_exact", query=receipt["item_id"], limit=1)["outcome"], "found")
        self.assertEqual(self.discover(vaults=["home"], mode="item_id_exact", query=receipt["item_id"], limit=1)["matches"], [])


class Scope(WriteCase):
    def test_create_is_off_unless_its_own_flag_is_true_and_update_never_enables_it(self):
        for write in (None, {}, {"create": False}, {"update": True}, {"create": False, "update": True}):
            with self.subTest(write=write):
                self.write_config(two_vault_config(work_write=write))
                self.refused(self.create_login(), SCOPE_DENIED)
                self.refused(self.create_note(), SCOPE_DENIED)

    def test_the_create_flag_is_per_vault(self):
        self.write_config(two_vault_config(work_write=CREATE, home_write={"create": False}))
        self.refused(self.write("create.login", vault="home", title="t", fields={}), SCOPE_DENIED)
        self.assertTriple(self.create_login(), OK)

    def test_unknown_vaults_and_other_vault_ids_are_refused_before_dispatch(self):
        for vault in ("ghost", "WORK", "V-1", "S-1", ""):
            with self.subTest(vault=vault):
                self.refused(self.write("create.login", vault=vault, title="t", fields={}), SCOPE_DENIED)

    def test_permissions_are_read_from_the_current_file_on_every_call(self):
        self.assertTriple(self.create_login(), OK)
        self.write_config(two_vault_config(work_write={"create": False}))
        self.cli.specs.clear()
        self.refused(self.create_login(), SCOPE_DENIED)
        self.write_config(two_vault_config(work_write=CREATE))
        self.assertTriple(self.create_login(), OK)

    def test_no_backend_or_unbound_operation_is_capability_disabled_and_starts_nothing(self):
        for core in (self.make_core(host_identity=None), self.make_core(port=None),
                     self.make_core(contracts=(self.contract(operations=WRITE_OPS - {"create.login"}),)),
                     self.make_core(contracts=(self.contract(), self.contract(contract_id="other-v0")))):
            self.refused(self.create_login(core=core), DISABLED)

    def test_write_flags_must_be_booleans_and_unknown_vault_keys_stay_invalid(self):
        for bad in ("true", 1, None, [True]):
            with self.subTest(create=bad):
                self.write_config(two_vault_config(work_write={"create": bad}))
                self.refused(self.create_login(), DISABLED)  # the whole file is invalid: fail closed
        self.write_config(two_vault_config(work_write={"delete": True}))
        self.refused(self.create_login(), DISABLED)

    def test_status_lists_each_write_operation_only_where_its_flag_is_on(self):
        scope = self.call("status", {})["scope"]
        self.assertEqual(scope["work"]["operations"]["create.login"], {"enabled": True, "reason_required": False})
        self.assertEqual(scope["work"]["operations"]["create.note"], {"enabled": True, "reason_required": False})
        self.assertNotIn("update.login", scope["work"]["operations"])
        self.assertFalse([k for k in scope["home"]["operations"] if k.startswith(("create", "update"))])
        self.write_config(two_vault_config(work_write={"create": True, "update": True}))
        scope = self.call("status", {})["scope"]["work"]["operations"]
        self.assertEqual(scope["update.login"], {"enabled": False, "reason_required": False})  # flag on, but no qualified variant
        self.assertEqual(scope["update.note"], {"enabled": False, "reason_required": False})


class Requests(WriteCase):
    def test_malformed_create_requests_are_refused_before_dispatch(self):
        good = {"title": "t", "fields": {"login.password": "p"}}
        cases = {
            "missing title": {"title": DEL}, "missing fields": {"fields": DEL}, "empty title": {"title": ""},
            "title not str": {"title": 5}, "title too long": {"title": "x" * (200 * 1024)}, "title control": {"title": "a\nb"},
            "title lone surrogate": {"title": "bad\ud800"}, "fields not dict": {"fields": [["login.password", "p"]]},
            "fields null": {"fields": None}, "value not str": {"fields": {"login.password": 5}},
            "value null": {"fields": {"login.password": None}}, "value lone surrogate": {"fields": {"login.password": "x\udc00"}},
            "note selector on a login": {"fields": {"note.body": "n"}}, "unknown selector": {"fields": {"login.totp": "1"}},
            "alias selector": {"fields": {"password": "p"}}, "case": {"fields": {"LOGIN.PASSWORD": "p"}},
            "unknown argument": {"share_id": "S-1"}, "type arg": {"type": "login"}, "item_id on create": {"item_id": "I-1"},
            "oversize": {"fields": {"login.password": "x" * (200 * 1024)}},
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                args = dict(good)
                args.update(change)
                self.refused(self.write("create.login", **args), INVALID)

    def test_a_note_create_accepts_only_the_note_selector_and_a_login_create_only_login_selectors(self):
        self.refused(self.create_note(fields={"login.password": "p"}), INVALID)
        self.refused(self.create_login(fields={"login.username": "u", "note.body": "n"}), INVALID)

    def test_non_dict_arguments_are_invalid(self):
        for args in (None, [], "x", 5):
            self.assertTriple(self.call("create.login", args), INVALID)
        self.assertEqual(self.cli.specs, [])

    def test_the_reason_is_validated_then_discarded(self):
        for reason in ("", "x" * 257, "line\nbreak", "nul\x00"):
            with self.subTest(reason=repr(reason)[:12]):
                self.refused(self.create_login(reason=reason), INVALID_REASON)
        self.assertTriple(self.create_login(reason="REASON-SENTINEL"), OK)
        self.assertNotIn("REASON-SENTINEL", json.dumps(self.stdin_json()) + " ".join(self.cli.argvs[0]))
        self.assertNotIn("REASON-SENTINEL", " ".join(r.getMessage() for r in self._log_handler.records))


class Outcomes(WriteCase):
    """The write outcome is decided by the one write spawn alone; no retry, no readback, no echo of content."""

    def contract_with(self, *classes, **kw):
        return self.make_core(contracts=(self.contract(error_classes=classes, **kw),))

    def test_a_timeout_after_the_create_was_committed_is_uncertain_and_never_retried(self):
        self.cli.queue(Fault(termination="timeout"))
        receipt = self.create_login()
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        self.assertEqual((receipt["change"], "item_id" in receipt), ("unknown", False))
        self.assertEqual(len(self.cli.specs), 1)  # one write spawn: no retry, no readback, no listing
        self.assertEqual(len(self.cli.created), 1)  # and the fake did commit: the plugin cannot know
        for secret in (PW, NEW_TITLE):
            self.assertNotIn(secret, json.dumps(receipt))

    def test_every_unproved_ending_is_uncertain_with_exactly_one_spawn(self):
        faults = {
            "unclassified failure": Fault(exit_code=1, stdout=b"", stderr=b"???"),
            "exit code 2": Fault(exit_code=2, stdout=b"", stderr=b"FAKE_USAGE\n"),
            "limit": Fault(termination="limit"), "oversize output": Fault(oversize=True),
            "oversize stderr": Fault(stderr=b"e" * (64 * 1024 + 1)),
            "unknown session text": Fault(exit_code=1, stdout=b"", stderr=("FAKE_UNKNOWN_FAILURE %s\n" % SENT.STDERR).encode()),
        }
        for name, fault in faults.items():
            with self.subTest(case=name):
                self.cli.specs.clear()
                self.cli.queue(fault)
                receipt = self.create_login()
                self.assertTriple(receipt, UNCERTAIN_WRITE)
                self.assertEqual(receipt["change"], "unknown")
                self.assertEqual(len(self.cli.specs), 1)
                self.assertNotIn(SENT.STDERR, json.dumps(receipt))

    def test_a_start_whose_input_was_not_fully_handed_to_the_child_is_uncertain_even_on_exit_zero(self):
        # review fix: exit 0 plus a bare id is NOT enough when the runner reports that the template did not all reach the pipe
        self.cli.queue(Fault(stdin_written=False))
        receipt = self.create_login()
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        self.assertEqual((receipt["change"], set(receipt)), ("unknown", WRITE_KEYS))  # no item_id, vault or binding
        self.assertEqual(len(self.cli.specs), 1)  # one spawn: no retry, no readback
        for secret in (PW, NEW_TITLE, NEW_USER):
            self.assertNotIn(secret, json.dumps(receipt) + " ".join(r.getMessage() for r in self._log_handler.records))
        # the normal consuming positive control, same call shape
        self.cli.specs.clear()
        control = self.create_login()
        self.assertTriple(control, OK)
        self.assertEqual(control["change"], "made")

    def test_short_input_never_turns_into_made_for_any_ending_or_kind(self):
        for kind, call in (("login", self.create_login), ("note", self.create_note)):
            for fault in (Fault(stdin_written=False), Fault(stdin_written=False, stdout=b"N-7\n"), Fault(stdin_written=False, contained=False)):
                with self.subTest(kind=kind):
                    self.cli.queue(fault)
                    receipt = call()
                    self.assertTriple(receipt, UNCERTAIN_WRITE)
                    self.assertNotEqual(receipt["change"], "made")

    def test_a_proving_error_class_still_wins_over_short_input(self):
        # the failure itself proved no change; whether the input was short does not turn it into a success or into uncertainty
        core = self.contract_with(ErrorClass("permission_denied", "permission", 1, b"FAKE_PERMISSION_DENIED\n", True))
        self.cli.queue(Fault(exit_code=1, stdout=b"", stderr=b"FAKE_PERMISSION_DENIED\n", stdin_written=False))
        receipt = self.create_login(core=core)
        self.assertTriple(receipt, PERMISSION)
        self.assertEqual(receipt["change"], "none")

    def test_a_qualified_class_that_does_not_prove_no_change_stays_uncertain(self):
        self.cli.session_state = "locked"  # the default fake classes carry proves_no_change False
        self.assertTriple(self.create_login(), UNCERTAIN_WRITE)

    def test_a_qualified_class_that_proves_no_change_maps_by_category(self):
        classes = (ErrorClass("session_locked", "session", 1, b"FAKE_SESSION_LOCKED\n", True),
                   ErrorClass("permission_denied", "permission", 1, b"FAKE_PERMISSION_DENIED\n", True),
                   ErrorClass("field_missing", "item_not_resolved", 1, b"FAKE_FIELD_MISSING\n", True),
                   ErrorClass("fake_other_failure", "other", 1, b"FAKE_OTHER_FAILURE\n", True))
        core = self.contract_with(*classes)
        for stderr, expected in ((b"FAKE_SESSION_LOCKED\n", SESSION), (b"FAKE_PERMISSION_DENIED\n", PERMISSION),
                                 (b"FAKE_FIELD_MISSING\n", FAILED_REJECTED), (b"FAKE_OTHER_FAILURE\n", FAILED_REJECTED)):
            with self.subTest(stderr=stderr):
                self.cli.specs.clear()
                self.cli.queue(Fault(exit_code=1, stdout=b"", stderr=stderr))
                receipt = self.create_login(core=core)
                self.assertTriple(receipt, expected)
                self.assertEqual(receipt["change"], "none")
                self.assertEqual(len(self.cli.specs), 1)

    def test_a_proving_class_with_a_non_exit_ending_is_still_uncertain(self):
        core = self.contract_with(ErrorClass("session_locked", "session", 1, b"FAKE_SESSION_LOCKED\n", True))
        self.cli.session_state = "locked"
        self.cli.queue(Fault(termination="timeout"))
        self.assertTriple(self.create_login(core=core), UNCERTAIN_WRITE)  # an outcome is proved only by an exit within limits

    def test_a_process_that_never_started_changes_nothing(self):
        for fault in (Fault(termination="spawn_failed"), Fault(raises=RuntimeError("EXC-SENTINEL " + PW))):
            with self.subTest(fault=fault.termination or "raises"):
                self.cli.queue(fault)
                receipt = self.create_login()
                self.assertTriple(receipt, UPSTREAM)
                self.assertEqual(receipt["change"], "none")
                self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))

    def test_lost_containment_does_not_downgrade_a_proved_success(self):
        self.cli.queue(Fault(contained=False))
        receipt = self.create_login()  # the real runner always reports contained=False
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["change"], "made")

    def test_scripted_port_results_follow_the_write_rules(self):
        def run(result):
            port = ScriptedPort(result)
            return self.create_login(core=self.make_core(port=port, contracts=(self.contract(),))), port

        ok = dict(completion="qualified_success", termination="exited", contained=True, consumed_stdout=10, consumed_stderr=0)
        receipt, port = run(PortResult(dispatch="started", item_id="N-1", **ok))
        self.assertTriple(receipt, OK)
        self.assertEqual((receipt["change"], receipt["item_id"]), ("made", "N-1"))
        request = port.requests[0]
        self.assertEqual((request.role, request.selector_id, request.vault_id), ("create", "create.login", "V-1"))
        self.assertEqual((request.title, request.fields), (NEW_TITLE, {"login.username": NEW_USER, "login.password": PW}))
        self.assertNotIn(PW, repr(request) + str(request))  # content never appears in a repr
        self.assertNotIn(NEW_TITLE, repr(request))
        # a valid result that says the write never started is the one port answer that proves no change
        receipt, _ = run(PortResult(dispatch="not_started", **ok))
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(receipt["change"], "none")
        # garbage is not a write result: a write may have started, so it is never reported as "nothing changed" (see UncertainPort)
        for name, bad in {"none": None, "string": PW,
                          "negative": PortResult(dispatch="started", **dict(ok, consumed_stdout=-1)),
                          "bool contained": PortResult(dispatch="started", **dict(ok, contained=1))}.items():
            with self.subTest(case=name):
                receipt, _ = run(bad)
                self.assertTriple(receipt, UNCERTAIN_WRITE)
                self.assertEqual(receipt["change"], "unknown")
        # over its own budget: an unproved ending
        receipt, _ = run(PortResult(dispatch="started", **dict(ok, consumed_stdout=10 ** 9)))
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        for hostile in ("a\nb", "x" * 600, 5, ["N-1"], ""):  # an item id that is not a plain opaque id is dropped, not echoed
            receipt, _ = run(PortResult(dispatch="started", item_id=hostile, **ok))
            self.assertTriple(receipt, OK)
            self.assertNotIn("item_id", receipt)


class RaisingPort:
    """A port that records the request and then fails: for a write it may have started the process before it raised."""

    def __init__(self, exc):
        self.exc = exc
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        raise self.exc


OK_RESULT = dict(completion="qualified_success", termination="exited", contained=True, consumed_stdout=10, consumed_stderr=0)


class UncertainPort(WriteCase):
    """A port that was called for a write can not prove that nothing changed unless it says so in a valid result.

    Before the port is called every refusal is provably "no change"; once it has been called, an exception, a non-result or a result
    with an unknown dispatch is an unproved write: uncertain_write / commit_unknown, change unknown, no retry, no echo."""

    def run_with(self, port, kind="login", **kw):
        core = self.make_core(port=port, contracts=(self.contract(),))
        return getattr(self, "create_" + kind)(core=core, **kw)

    def assertUncertain(self, receipt, port):
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        self.assertEqual(receipt["change"], "unknown")
        self.assertEqual(len(port.requests), 1)  # attempted once, never retried
        for forbidden in ("item_id", "vault", "binding"):
            self.assertNotIn(forbidden, receipt)
        self.assertEqual(set(receipt), WRITE_KEYS)

    def test_a_port_that_raises_after_it_was_called_is_an_unproved_write_for_both_kinds(self):
        text = "EXC-SENTINEL " + PW + " " + NEW_TITLE + " " + NEW_BODY
        for exc in (RuntimeError(text), OSError(text), ValueError(text), KeyError(text), Exception()):
            for kind in ("login", "note"):
                with self.subTest(exc=type(exc).__name__, kind=kind):
                    port = RaisingPort(exc)
                    receipt = self.run_with(port, kind)
                    self.assertUncertain(receipt, port)
                    for secret in ("EXC-SENTINEL", PW, NEW_TITLE, NEW_BODY, NEW_USER):
                        self.assertNotIn(secret, json.dumps(receipt))

    def test_the_log_of_a_raising_port_carries_neither_the_exception_nor_the_content(self):
        self.run_with(RaisingPort(RuntimeError("EXC-SENTINEL " + PW)))
        records = self.log_dicts()
        self.assertEqual(len(records), 1)
        self.assertEqual((records[0]["operation"], records[0]["outcome"], records[0]["code"]),
                         ("create.login", "uncertain_write", "commit_unknown"))
        text = " ".join(r.getMessage() for r in self._log_handler.records)
        for secret in ("EXC-SENTINEL", PW, NEW_TITLE, NEW_USER):
            self.assertNotIn(secret, text)

    def test_a_result_that_is_not_a_write_result_is_an_unproved_write(self):
        bad_results = {
            "none": None, "string": PW, "dict": {"dispatch": "started"}, "bytes": b"N-1", "object": object(),
            "negative stdout": PortResult(dispatch="started", **dict(OK_RESULT, consumed_stdout=-1)),
            "negative stderr": PortResult(dispatch="started", **dict(OK_RESULT, consumed_stderr=-1)),
            "float count": PortResult(dispatch="started", **dict(OK_RESULT, consumed_stdout=1.0)),
            "bool count": PortResult(dispatch="started", **dict(OK_RESULT, consumed_stdout=True)),
            "int contained": PortResult(dispatch="started", **dict(OK_RESULT, contained=1)),
        }
        for kind in ("login", "note"):
            for name, bad in bad_results.items():
                with self.subTest(case=name, kind=kind):
                    port = ScriptedPort(bad)
                    self.assertUncertain(self.run_with(port, kind), port)

    def test_a_result_with_an_unknown_dispatch_is_an_unproved_write(self):
        for dispatch in ("maybe", "", None, 5, ["not_started"], "STARTED", "Not_Started"):
            with self.subTest(dispatch=dispatch):
                port = ScriptedPort(PortResult(**dict(OK_RESULT, dispatch=dispatch)))
                self.assertUncertain(self.run_with(port), port)

    def test_a_valid_not_started_result_is_the_only_port_answer_that_proves_no_change(self):
        for kind in ("login", "note"):
            with self.subTest(kind=kind):
                port = ScriptedPort(PortResult(dispatch="not_started", completion="unclassified", termination="spawn_failed",
                                               contained=False, consumed_stdout=0, consumed_stderr=0))
                receipt = self.run_with(port, kind)
                self.assertTriple(receipt, UPSTREAM)
                self.assertEqual(receipt["change"], "none")
                self.assertNotIn("item_id", receipt)
                self.assertEqual(len(port.requests), 1)

    def test_positive_control_a_valid_started_success_is_still_made_with_the_id(self):
        for kind in ("login", "note"):
            with self.subTest(kind=kind):
                port = ScriptedPort(PortResult(dispatch="started", item_id="N-1", **OK_RESULT))
                receipt = self.run_with(port, kind)
                self.assertTriple(receipt, OK)
                self.assertEqual((receipt["change"], receipt["item_id"], receipt["binding"]), ("made", "N-1", "requested"))
                self.assertEqual(len(port.requests), 1)

    def test_a_started_write_with_an_unproved_ending_is_still_uncertain_through_the_scripted_port(self):
        for termination in ("timeout", "limit", "spawn_failed"):
            with self.subTest(termination=termination):
                port = ScriptedPort(PortResult(dispatch="started", **dict(OK_RESULT, termination=termination, completion="unclassified")))
                self.assertUncertain(self.run_with(port), port)

    def test_every_refusal_before_the_port_is_called_stays_no_change_and_never_calls_it(self):
        port = ScriptedPort(PortResult(dispatch="started", item_id="N-1", **OK_RESULT))
        core = self.make_core(port=port, contracts=(self.contract(),))
        invalid = self.create_login(core=core, title=DEL)  # request shape
        self.assertTriple(invalid, INVALID)
        self.assertEqual(invalid["change"], "none")
        self.write_config(two_vault_config(work_write=None))  # create flag off
        off = self.create_login(core=core)
        self.assertTriple(off, SCOPE_DENIED)
        self.assertEqual(off["change"], "none")
        self.assertEqual(port.requests, [])
        raising = RaisingPort(RuntimeError("unreached"))
        no_contract = self.make_core(port=raising, contracts=())
        self.write_config(two_vault_config(work_write=CREATE))
        unbound = self.create_login(core=no_contract)
        self.assertTriple(unbound, DISABLED)
        self.assertEqual(unbound["change"], "none")
        self.assertEqual(raising.requests, [])

    def test_a_raising_port_for_an_update_the_contract_claims_is_also_unproved(self):
        self.write_config(two_vault_config(work_write={"update": True}))
        port = RaisingPort(RuntimeError("EXC-SENTINEL"))
        core = self.make_core(port=port, contracts=(self.contract(operations=ALL_WRITE_OPS),))
        receipt = self.write("update.login", core=core, item_id="I-1", fields={"login.password": PW})
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        self.assertEqual(receipt["change"], "unknown")
        self.assertEqual(len(port.requests), 1)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))

    def test_the_short_input_fix_still_holds_through_the_real_adapter(self):
        self.cli.queue(Fault(stdin_written=False))
        receipt = self.create_login()
        self.assertTriple(receipt, UNCERTAIN_WRITE)
        self.assertEqual(receipt["change"], "unknown")


class UpdateBoundary(WriteCase):
    """There is no update variant: the CLI documents only `item update --field name=value`, which would put the new value in argv."""

    def update_login(self, **kw):
        kw.setdefault("item_id", "I-1")
        kw.setdefault("fields", {"login.password": PW})
        return self.write("update.login", **kw)

    def test_update_is_off_unless_its_own_flag_is_true(self):
        for write in (None, {"create": True}, {"update": False}):
            with self.subTest(write=write):
                self.write_config(two_vault_config(work_write=write))
                self.refused(self.update_login(), SCOPE_DENIED)

    def test_with_the_flag_on_update_is_capability_disabled_and_starts_nothing(self):
        self.write_config(two_vault_config(work_write={"update": True}))
        self.refused(self.update_login(), DISABLED)
        self.refused(self.write("update.note", item_id="I-2", fields={"note.body": NEW_BODY}), DISABLED)
        only_note = self.make_core(contracts=(self.contract(operations=ALL_WRITE_OPS - {"update.login"}),))
        self.refused(self.update_login(core=only_note), DISABLED)  # an operation is bound per operation, never by its sibling

    def test_even_a_contract_that_claimed_update_cannot_make_the_adapter_build_a_command(self):
        self.write_config(two_vault_config(work_write={"update": True}))
        core = self.make_core(contracts=(self.contract(operations=ALL_WRITE_OPS),))
        receipt = self.update_login(core=core)
        self.assertTriple(receipt, UPSTREAM)  # the adapter has no update argv: nothing was spawned
        self.assertEqual((receipt["change"], self.cli.specs), ("none", []))

    def test_update_requests_are_validated_before_anything_else(self):
        self.write_config(two_vault_config(work_write={"update": True}))
        for name, change in {"missing item": {"item_id": DEL}, "missing fields": {"fields": DEL}, "empty fields": {"fields": {}},
                             "wrong selector": {"fields": {"note.body": "n"}}, "value not str": {"fields": {"login.password": 3}},
                             "empty item id": {"item_id": ""}, "extra": {"title": "t"}}.items():
            with self.subTest(case=name):
                self.refused(self.update_login(**change), INVALID)

    def test_the_adapter_builds_no_update_command_under_any_role(self):
        from protonpass_tools import pass_cli

        self.assertFalse([n for n in dir(pass_cli) if "update" in n.lower()])


if __name__ == "__main__":
    unittest.main()
