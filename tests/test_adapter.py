"""PassCliAdapter: argv builders, strict parsers and the process-envelope mapping (design section 6)."""

import json
import unittest

from protonpass_tools.contracts import ErrorClass
from tests.support import HarnessCase
from tests.support.fake_contract import ERROR_LINES, make_contract
from tests.support.fake_pass_cli import SENT, record_dict

EXE = "/syn/bin/pass-cli"


def login_json(value, item_id="I-1"):
    """The official-shaped ItemDetails JSON of a login whose builtin password is ``value`` (harness fixture)."""
    from tests.support import note_fixtures
    from tests.support.fake_pass_cli import FakeItem

    return note_fixtures.render(note_fixtures.item_details(FakeItem(item_id, password=value), "S-1", "V-1"))


def listing(*records, **top):
    doc = {"items": list(records)}
    doc.update(top)
    return json.dumps(doc).encode("utf-8")


def rec(**over):
    record = record_dict("I-1", "S-1", "V-1")
    record.update(over)  # overrides may replace any key, including ids and a None title
    return record


class ArgvBuilders(unittest.TestCase):
    def test_discovery_argv_is_exactly_item_list_with_bound_share(self):
        from protonpass_tools.pass_cli import build_discovery_argv

        self.assertEqual(build_discovery_argv(EXE, "S-1"), (EXE, "item", "list", "--share-id=S-1", "--output=json"))

    def test_read_argv_is_exactly_item_view_with_selector_token(self):
        from protonpass_tools.pass_cli import build_read_argv

        self.assertEqual(build_read_argv(EXE, "S-1", "I-9", "password"),
                         (EXE, "item", "view", "--share-id=S-1", "--item-id=I-9", "--field=password"))

    def test_ids_starting_with_a_dash_stay_single_token_options(self):
        from protonpass_tools.pass_cli import build_discovery_argv, build_read_argv

        self.assertEqual(build_discovery_argv(EXE, "-S")[3], "--share-id=-S")
        argv = build_read_argv(EXE, "-S", "--item-id=x", "email")
        self.assertEqual(argv[3:], ("--share-id=-S", "--item-id=--item-id=x", "--field=email"))
        self.assertEqual(len(argv), 6)

    def test_read_builder_refuses_an_empty_or_missing_field_token(self):
        from protonpass_tools.pass_cli import build_read_argv

        for token in ("", None):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    build_read_argv(EXE, "S-1", "I-1", token)

    def test_no_builder_can_express_secrets_titles_filters_or_session_commands(self):
        import inspect

        from protonpass_tools import pass_cli

        source = inspect.getsource(pass_cli)
        # CHANGED (create): "login" is now also the item KIND of `item create login`, so the bare literal is no longer banned; what stays
        # banned is a session subcommand, which the next check pins on the argv the builders can actually produce
        # ("update" is no longer a banned literal either: the update ROLE is named so that its refusal is reported as not started; that
        # no update command can be built is pinned by argv below and by test_write.UpdateBoundary)
        for banned in ("--show-secrets", "--vault-name", "--item-title", '"logout"', '"unlock"',
                       '"renew"', '"info"', '"session"', '"agent"', "--type", "--state", "--filter"):
            self.assertNotIn(banned, source)
        argvs = [pass_cli.build_discovery_argv(EXE, "S"), pass_cli.build_read_argv(EXE, "S", "I", "f"), pass_cli.build_note_argv(EXE, "S", "I"),
                 pass_cli.build_create_argv(EXE, "login", "S"), pass_cli.build_create_argv(EXE, "note", "S")]
        for argv in argvs:
            self.assertEqual(argv[1], "item")
            self.assertIn(argv[2], ("list", "view", "create"))
            self.assertFalse([a for a in argv if a in ("logout", "unlock", "renew", "info", "session", "agent", "update")])


class ParseItemList(unittest.TestCase):
    def setUp(self):
        self.contract = make_contract()

    def parse(self, raw):
        from protonpass_tools.pass_cli import parse_item_list

        return parse_item_list(raw, self.contract)

    def assertMalformed(self, raw):
        from protonpass_tools.pass_cli import MalformedOutput

        with self.assertRaises(MalformedOutput):
            self.parse(raw)

    def test_valid_listing_maps_states_and_types(self):
        records = self.parse(listing(rec(title="t1"), rec(state="Trashed", title="t2", item_type="note")))
        self.assertEqual([(r.id, r.share_id, r.vault_id, r.state, r.item_type, r.title) for r in records],
                         [("I-1", "S-1", "V-1", "active", "login", "t1"), ("I-1", "S-1", "V-1", "trashed", "note", "t2")])
        self.assertIsInstance(records, tuple)

    def test_title_is_not_in_the_record_repr(self):
        record = self.parse(listing(rec(title=SENT.TITLE)))[0]
        self.assertNotIn(SENT.TITLE, repr(record))

    def test_optional_folder_id_and_empty_listing_and_trailing_whitespace(self):
        self.assertEqual(len(self.parse(listing(rec(folder_id="F-1")))), 1)
        self.assertEqual(self.parse(b'{"items": []}\n'), ())
        self.assertEqual(len(self.parse(b"  " + listing(rec()) + b"\r\n\n")), 1)

    def test_every_accepted_item_type_and_unicode_title(self):
        types = ("note", "login", "alias", "credit_card", "identity", "ssh_key", "wifi", "custom")
        records = self.parse(listing(*[rec(item_type=t, id="I-" + t) for t in types] + [rec(id="I-u", title="Zażółć 🔑")]))
        self.assertEqual([r.item_type for r in records[:8]], list(types))
        self.assertEqual(records[8].title, "Zażółć 🔑")

    def test_malformed_documents_are_rejected_as_a_whole(self):
        good = rec()
        top = lambda **kw: listing(good, **kw)  # noqa: E731
        cases = {
            "not json": b"not json",
            "empty": b"",
            "invalid utf-8": b'{"items": [], "x": "\xff"}',
            "bom": b"\xef\xbb\xbf" + listing(good),
            "two documents": listing(good) + b" " + listing(good),
            "top-level list": b"[]",
            "folders key nonempty": top(folders=[{"id": "F-1"}]),  # was folders=[]: now the observed envelope, see below
            "extra top key": top(extra=1),
            "missing items": b"{}",
            "items not list": b'{"items": {}}',
            "items null": b'{"items": null}',
            "record not object": b'{"items": [1]}',
            "duplicate top key": b'{"items": [], "items": []}',
            "duplicate record key": listing(good).replace(b'"id": "I-1"', b'"id": "I-1", "id": "I-2"'),
            "nan": listing(good).replace(b'"flags": []', b'"flags": NaN'),
            "extra record key": listing(rec(secret="x")),
            "extra record key username": listing(rec(username=SENT.USERNAME)),
            "id empty": listing(rec(id="")),
            "id not str": listing(rec(id=1)),
            "id too long": listing(rec(id="x" * 513)),
            "share_id empty": listing(rec(share_id="")),
            "vault_id too long": listing(rec(vault_id="y" * 513)),
            "title not str": listing(rec(title=None)),
            "create_time not str": listing(rec(create_time=1)),
            "modify_time not str": listing(rec(modify_time=None)),
            "folder_id not str": listing(rec(folder_id=7)),
            "flags not list": listing(rec(flags="x")),
            "state unknown": listing(rec(state="Archived")),
            "state not str": listing(rec(state=1)),
            "state mapped value used": listing(rec(state="active")),
            "item_type unknown": listing(rec(item_type="passkey")),
            "item_type camel": listing(rec(item_type="creditCard")),
            "item_type not str": listing(rec(item_type=None)),
            "deeply nested": b'{"items": ' + b"[" * 100000 + b"]" * 100000 + b"}",
        }
        for key in ("id", "share_id", "vault_id", "state", "flags", "create_time", "modify_time", "title", "item_type"):
            record = rec()
            del record[key]
            cases["missing " + key] = listing(record)
        for name, raw in cases.items():
            with self.subTest(case=name):
                self.assertMalformed(raw)

    def test_observed_official_envelope_with_empty_folders_is_accepted(self):
        # sanitized shape actually produced by the pinned official CLI for a scoped listing: items plus folders == []
        observed = (b'{\n  "items": [\n    {\n      "id": "synthetic-item-0",\n      "share_id": "synthetic-share",\n'
                    b'      "vault_id": "synthetic-vault",\n      "state": "Active",\n      "flags": [],\n'
                    b'      "create_time": "2026-11-04T16:05:02",\n      "modify_time": "2026-11-04T16:05:02",\n'
                    b'      "title": "SYNTHETIC fixture 0",\n      "item_type": "login"\n    },\n    {\n'
                    b'      "id": "synthetic-item-1",\n      "share_id": "synthetic-share",\n'
                    b'      "vault_id": "synthetic-vault",\n      "state": "Active",\n      "flags": [],\n'
                    b'      "create_time": "2026-11-04T16:05:04",\n      "modify_time": "2026-11-04T16:05:04",\n'
                    b'      "title": "SYNTHETIC fixture 1",\n      "item_type": "note"\n    }\n  ],\n  "folders": []\n}\n')
        records = self.parse(observed)
        self.assertEqual([(r.id, r.share_id, r.vault_id, r.state, r.item_type, r.title) for r in records],
                         [("synthetic-item-0", "synthetic-share", "synthetic-vault", "active", "login", "SYNTHETIC fixture 0"),
                          ("synthetic-item-1", "synthetic-share", "synthetic-vault", "active", "note", "SYNTHETIC fixture 1")])
        self.assertIsInstance(records, tuple)
        self.assertEqual(self.parse(b'{"folders": [], "items": []}'), ())  # key order is irrelevant
        self.assertEqual(len(self.parse(listing(rec(), folders=[]))), 1)
        self.assertEqual(len(self.parse(listing(rec()))), 1)  # the legacy items-only envelope stays accepted

    def test_folders_beyond_the_observed_empty_list_stay_unsupported(self):
        good = rec()
        cases = {
            "nonempty object row": listing(good, folders=[{"id": "F-1"}]),
            "nonempty empty-object row": listing(good, folders=[{}]),
            "nonempty scalar row": listing(good, folders=[1]),
            "nonempty nested empty list": listing(good, folders=[[]]),
            "folders null": listing(good, folders=None),
            "folders object": listing(good, folders={}),
            "folders string": listing(good, folders="[]"),
            "folders empty string": listing(good, folders=""),
            "folders zero": listing(good, folders=0),
            "folders false": listing(good, folders=False),
            "duplicate folders key": b'{"items": [], "folders": [], "folders": []}',
            "duplicate folders key mixed": b'{"items": [], "folders": [], "folders": [1]}',
            "unknown key beside empty folders": listing(good, folders=[], extra=1),
            "unknown key replaces folders": listing(good, folder=[]),
            "case variant of folders": listing(good, Folders=[]),
            "folders without items": b'{"folders": []}',
            "folders with null items": b'{"items": null, "folders": []}',
            "invalid row beside empty folders": listing(good, rec(state="Bogus"), folders=[]),
            "nan inside folders": b'{"items": [], "folders": [NaN]}',
            "deeply nested folders": b'{"items": [], "folders": ' + b"[" * 100000 + b"]" * 100000 + b"}",
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                self.assertMalformed(raw)

    def test_one_invalid_record_makes_the_whole_batch_malformed(self):
        self.assertMalformed(listing(rec(id="I-1"), rec(id="I-2", state="Bogus"), rec(id="I-3")))

    def test_parse_does_not_decide_scope_or_duplicates(self):
        # core owns foreign-share and duplicate decisions; the parser returns rows as given
        records = self.parse(listing(rec(), rec(), rec(share_id="S-other")))
        self.assertEqual(len(records), 3)


class ParseSelectedField(unittest.TestCase):
    def test_exactly_one_trailing_lf_is_removed_and_everything_else_is_preserved(self):
        from protonpass_tools.pass_cli import parse_selected_field

        cases = {
            b"abc\n": "abc",
            b"\n": "",
            b" lead and trail \n": " lead and trail ",
            b"a\r\n": "a\r",
            b"\r\n": "\r",
            b"in\nner\n": "in\nner",
            b"two\n\n": "two\n",
            b"\n\n\n": "\n\n",
            "zażółć 🔑\n".encode("utf-8"): "zażółć 🔑",
            b"tab\there\n": "tab\there",
            b"\x00nul\n": "\x00nul",
            b"  \n": "  ",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(parse_selected_field(raw), expected)

    def test_malformed_selected_output_is_rejected(self):
        from protonpass_tools.pass_cli import MalformedOutput, parse_selected_field

        for raw in (b"", b"abc", b"abc\r", b"\xff\n", b"ab\xc3\n", "abc\n", None, bytearray(b"abc\n")):
            with self.subTest(raw=raw):
                with self.assertRaises(MalformedOutput):
                    parse_selected_field(raw)


class ParseItemLogin(unittest.TestCase):
    """Login-collision fix: the builtin Login key of the one selected item's JSON, after schema, identity and type. Payload-free errors."""

    def request(self, selector="login.password", **over):
        from protonpass_tools.contracts import PortRequest

        fields = dict(contract=make_contract(), role="read", executable=EXE, session_directory="/syn/d1", share_id="S-1", item_id="I-1",
                      selector_id=selector, stdout_budget=1 << 20, stderr_budget=100, remaining_s=5.0, vault_id="V-1")
        fields.update(over)
        return PortRequest(**fields)

    def raw(self, mutate=None, item=None):
        from tests.support import note_fixtures
        from tests.support.fake_pass_cli import FakeItem

        doc = note_fixtures.item_details(item or FakeItem("I-1"), "S-1", "V-1")
        if mutate:
            mutate(doc)
        return note_fixtures.render(doc)

    def parse(self, raw, selector="login.password", **over):
        from protonpass_tools.pass_cli import parse_item_login

        request = self.request(selector, **over)
        return parse_item_login(raw, request, request.contract)

    def test_the_requested_builtin_key_is_returned_and_nothing_else(self):
        for selector, expected in (("login.password", SENT.PASSWORD), ("login.username", SENT.USERNAME), ("login.email", SENT.EMAIL)):
            self.assertEqual(self.parse(self.raw(), selector), expected)

    def test_a_custom_field_with_the_same_name_never_wins_and_an_empty_builtin_stays_empty(self):
        def collide(doc):
            doc["item"]["content"]["extra_fields"].insert(0, {"name": "password", "content": {"Text": "COLLIDE"}})
            doc["item"]["content"]["content"]["Login"]["password"] = ""
        self.assertEqual(self.parse(self.raw(collide)), "")

    def test_failures_are_typed_payload_free_and_context_free(self):
        from protonpass_tools.pass_cli import ForeignItem, MalformedOutput, WrongItemType

        def foreign(doc):
            doc["item"]["share_id"] = "S-9"

        def wifi(doc):
            doc["item"]["content"]["content"] = {"Wifi": {"password": "WIFI-SECRET"}}

        def no_key(doc):
            doc["item"]["content"]["content"]["Login"].pop("password")

        for name, raw, exc in (("foreign", self.raw(foreign), ForeignItem), ("wrong type", self.raw(wifi), WrongItemType),
                               ("absent key", self.raw(no_key), MalformedOutput), ("not json", b"nope\n", MalformedOutput)):
            with self.subTest(case=name):
                with self.assertRaises(exc) as ctx:
                    self.parse(raw)
                self.assertEqual(ctx.exception.__cause__, None)
                self.assertTrue(ctx.exception.__suppress_context__ or ctx.exception.__context__ is None)
                text = repr(ctx.exception) + str(ctx.exception)
                for secret in (SENT.PASSWORD, SENT.USERNAME, SENT.EMAIL, "WIFI-SECRET", SENT.CUSTOM, SENT.NOTE):
                    self.assertNotIn(secret, text)

    def test_an_unmapped_selector_or_a_missing_vault_id_is_refused(self):
        from protonpass_tools.pass_cli import MalformedOutput

        for selector in ("login.totp", "note.body", "password", None):
            with self.subTest(selector=selector):
                with self.assertRaises((MalformedOutput, ValueError, KeyError)):
                    self.parse(self.raw(), selector)
        with self.assertRaises(MalformedOutput):  # identity cannot be bound without the vault id, so nothing is returned
            self.parse(self.raw(), vault_id=None)


class CreateBuilders(unittest.TestCase):
    """The create command and its stdin template. The template keys follow the parent's reading of the public tag 2.6.0 source (login:
    title, username, email, password, totp_uri, urls, extra_fields; note: title, note, extra_fields); whether the installed binary's
    deserializer accepts these neutral values is not established. The argv holds only the kind, the share and the stdin flag; the source
    reading gives create no `--output` option, so none is sent (the command prints a bare id)."""

    def test_the_create_argv_is_exactly_the_kind_the_share_and_the_stdin_flag(self):
        from protonpass_tools.pass_cli import build_create_argv

        self.assertEqual(build_create_argv(EXE, "login", "S-1"), (EXE, "item", "create", "login", "--share-id=S-1", "--from-template=-"))
        self.assertEqual(build_create_argv(EXE, "note", "-S")[4], "--share-id=-S")  # a dash share stays a single-token option
        for kind, share in (("alias", "S-1"), ("", "S-1"), (None, "S-1"), ("login", ""), ("login", None), ("login", 5)):
            with self.subTest(kind=kind, share=share):
                with self.assertRaises(ValueError):
                    build_create_argv(EXE, kind, share)

    def test_the_template_holds_the_title_and_the_mapped_fields_and_empty_defaults(self):
        from protonpass_tools.pass_cli import build_create_template

        login = json.loads(build_create_template("login", "T", {"login.password": "p", "login.email": "e@x"}).decode("utf-8"))
        self.assertEqual(login, {"title": "T", "username": "", "email": "e@x", "password": "p", "totp_uri": "", "urls": [], "extra_fields": []})
        note = json.loads(build_create_template("note", "T", {"note.body": "b\nc"}).decode("utf-8"))
        self.assertEqual(note, {"title": "T", "note": "b\nc", "extra_fields": []})
        self.assertEqual(json.loads(build_create_template("note", "T", {}).decode("utf-8")), {"title": "T", "note": "", "extra_fields": []})
        # never any custom field and never a TOTP the model did not give: the plugin only fills the builtin fields it was asked to
        for kind in ("login", "note"):
            doc = json.loads(build_create_template(kind, "T", {}).decode("utf-8"))
            self.assertEqual(doc["extra_fields"], [])
            self.assertEqual(doc.get("totp_uri", ""), "")

    def test_the_template_refuses_foreign_selectors_and_non_text(self):
        from protonpass_tools.pass_cli import build_create_template

        for kind, title, fields in (("login", "T", {"note.body": "x"}), ("note", "T", {"login.password": "x"}),
                                    ("login", "T", {"password": "x"}), ("login", 5, {}), ("login", "T", {"login.password": 5}),
                                    ("login", "T", [("login.password", "x")]), ("alias", "T", {}), ("login", "bad\ud800", {})):
            with self.subTest(kind=kind, fields=repr(fields)[:30]):
                with self.assertRaises(ValueError):
                    build_create_template(kind, title, fields)

    def test_the_process_spec_never_shows_its_stdin(self):
        from protonpass_tools.pass_cli import ProcessSpec

        spec = ProcessSpec((EXE,), "/syn/d1", 10, 10, 1.0, stdin=b"SECRET-STDIN-SENTINEL")
        self.assertNotIn("SECRET-STDIN", repr(spec) + str(spec))
        self.assertEqual(ProcessSpec((EXE,), "/syn/d1", 10, 10, 1.0).stdin, b"")


class CreateThroughAdapter(HarnessCase):
    def request(self, kind="login", **over):
        from protonpass_tools.contracts import PortRequest

        fields = dict(contract=make_contract(operations=frozenset({"discover", "create.login", "create.note"})), role="create",
                      executable=EXE, session_directory="/syn/d1", share_id="S-1", item_id=None, selector_id="create." + kind,
                      stdout_budget=1 << 20, stderr_budget=100, remaining_s=7.5, vault_id="V-1", title="TITLE-SENT",
                      fields={"login.password": "PW-SENT"} if kind == "login" else {"note.body": "BODY-SENT"})
        fields.update(over)
        return PortRequest(**fields)

    def run_adapter(self, stdout=b"", exit_code=0, termination="exited", exc=None, **req):
        from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome

        runner = StubRunner(ProcessOutcome(termination, exit_code, stdout, b"", True), exc)
        return PassCliAdapter(runner).execute(self.request(**req)), runner

    def created(self, item_id="N-1"):
        return item_id.encode("utf-8") + b"\n"  # what the source says a successful create prints: the bare id and a newline

    def test_the_spec_carries_the_argv_and_the_template_on_stdin_only(self):
        result, runner = self.run_adapter(self.created())
        (spec,) = runner.specs
        self.assertEqual(spec.argv, (EXE, "item", "create", "login", "--share-id=S-1", "--from-template=-"))
        self.assertEqual(json.loads(spec.stdin.decode("utf-8")),
                         {"title": "TITLE-SENT", "username": "", "email": "", "password": "PW-SENT", "totp_uri": "", "urls": [],
                          "extra_fields": []})
        self.assertNotIn("PW-SENT", " ".join(spec.argv))
        self.assertEqual((spec.stdout_limit, spec.stderr_limit, spec.timeout_s), (1 << 20, 100, 7.5))
        self.assertEqual((result.completion, result.dispatch, result.item_id), ("qualified_success", "started", "N-1"))
        self.assertNotIn("PW-SENT", repr(result))

    def test_a_note_create_uses_the_note_kind(self):
        _, runner = self.run_adapter(self.created(), kind="note")
        self.assertEqual(runner.specs[0].argv[3], "note")
        self.assertEqual(json.loads(runner.specs[0].stdin.decode("utf-8")), {"title": "TITLE-SENT", "note": "BODY-SENT", "extra_fields": []})

    def test_one_bare_id_line_is_the_item_id_and_nothing_else_is(self):
        for printed in (b"N-1\n", b"a.b_C~d+e/f=g:h-i\n", b"x" * 512 + b"\n"):
            result, _ = self.run_adapter(printed)
            self.assertEqual((result.completion, result.item_id), ("qualified_success", printed[:-1].decode("ascii")))
        for printed in (b"", b"\n", b"N-1", b"N-1\r\n", b"N-1\n\n", b" N-1\n", b"a\nb\n", b"created!\n", b"x" * 513 + b"\n", b"\xff", b"\xff\n",
                        b"{}\n", b'{"item": {"id": "N-9", "share_id": "S-9"}}\n', b"[1]\n", b"N\x001\n"):
            with self.subTest(printed=printed[:20]):
                result, _ = self.run_adapter(printed)
                self.assertEqual((result.completion, result.dispatch, result.item_id), ("qualified_success", "started", None))

    def test_exit_zero_with_a_template_that_did_not_all_reach_the_pipe_is_not_a_proved_create(self):
        # review fix. `stdin_written` says the pipe ACCEPTED every byte; it never says the child consumed them, so True is necessary
        # for a success here, not a proof of consumption (the exit status stays the proof, as for every other create)
        from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome

        for written, expected in ((True, "qualified_success"), (False, "unclassified"), (None, "unclassified"), (1, "unclassified"),
                                  ("yes", "unclassified")):
            with self.subTest(stdin_written=written):
                runner = StubRunner(ProcessOutcome("exited", 0, b"N-1\n", b"", True, stdin_written=written))
                result = PassCliAdapter(runner).execute(self.request())
                self.assertEqual((result.completion, result.dispatch), (expected, "started"))
                self.assertEqual(result.item_id, "N-1" if expected == "qualified_success" else None)

    def test_a_declared_error_class_is_reported_whatever_stdin_written_says(self):
        from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome

        contract = make_contract(operations=frozenset({"create.login"}),
                                 error_classes=(ErrorClass("synthetic_rejected", "other", 1, b"SYN_REJECT\n", True),))
        runner = StubRunner(ProcessOutcome("exited", 1, b"", b"SYN_REJECT\n", True, stdin_written=False))
        result = PassCliAdapter(runner).execute(self.request(contract=contract))
        self.assertEqual((result.completion, result.error_class), ("qualified_error", "synthetic_rejected"))

    def test_the_default_for_every_other_outcome_is_that_nothing_was_left_unwritten(self):
        from protonpass_tools.pass_cli import ProcessOutcome

        self.assertIs(ProcessOutcome("exited", 0, b"", b"", True).stdin_written, True)  # reads and listings have no stdin
        self.assertNotIn("PW-SENT", repr(ProcessOutcome("exited", 0, b"", b"", True, stdin_written=False)))

    def test_a_json_document_is_never_parsed_for_an_identity(self):
        # the producer prints a bare id; a document naming another share or vault must not become an id, a verdict or a malformed result
        from tests.support import note_fixtures
        from tests.support.fake_pass_cli import FakeItem

        for share, vault in (("S-9", "V-1"), ("S-1", "V-9"), ("S-1", "V-1")):
            doc = note_fixtures.render(note_fixtures.item_details(FakeItem("N-9"), share, vault))
            result, _ = self.run_adapter(doc)
            self.assertEqual((result.completion, result.item_id), ("qualified_success", None))

    def test_dispatch_is_not_started_only_when_nothing_was_spawned(self):
        for kwargs in ({"termination": "spawn_failed", "exit_code": None}, {"exc": RuntimeError("EXC-SENTINEL")}):
            with self.subTest(kwargs=sorted(kwargs)):
                result, _ = self.run_adapter(**kwargs)
                self.assertEqual((result.completion, result.dispatch), ("unclassified", "not_started"))
                self.assertNotIn("EXC-SENTINEL", repr(result))
        for termination in ("timeout", "limit"):
            result, _ = self.run_adapter(termination=termination, exit_code=None)
            self.assertEqual((result.completion, result.dispatch), ("unclassified", "started"))
        result, _ = self.run_adapter(exit_code=1)
        self.assertEqual((result.completion, result.dispatch), ("unclassified", "started"))

    def test_a_declared_error_class_is_reported_with_its_class_id(self):
        contract = make_contract(operations=frozenset({"create.login"}),
                                 error_classes=(ErrorClass("synthetic_rejected", "other", 1, b"SYN_REJECT\n", True),))
        from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome

        runner = StubRunner(ProcessOutcome("exited", 1, b"", b"SYN_REJECT\n", True))
        result = PassCliAdapter(runner).execute(self.request(contract=contract))
        self.assertEqual((result.completion, result.error_class, result.dispatch), ("qualified_error", "synthetic_rejected", "started"))

    def test_the_adapter_builds_nothing_for_an_unbound_operation_or_an_unknown_kind(self):
        contract = make_contract(operations=frozenset({"discover", "create.note"}))
        for over in ({"contract": contract}, {"selector_id": "create.alias"}, {"selector_id": "update.login"}, {"selector_id": None},
                     {"title": None}, {"fields": None}, {"share_id": ""}):
            with self.subTest(over=sorted(over)):
                result, runner = self.run_adapter(**over)
                self.assertEqual((result.completion, result.dispatch), ("unclassified", "not_started"))
                self.assertEqual(runner.specs, [])

    def test_a_request_never_shows_its_content_in_its_repr(self):
        text = repr(self.request()) + str(self.request())
        for secret in ("TITLE-SENT", "PW-SENT"):
            self.assertNotIn(secret, text)


class StubRunner:
    def __init__(self, outcome=None, exc=None):
        self.outcome, self.exc, self.specs = outcome, exc, []

    def run(self, spec):
        self.specs.append(spec)
        if self.exc is not None:
            raise self.exc
        return self.outcome


class ObservedEnvelopeThroughAdapter(HarnessCase):
    # kept apart from AdapterEnvelope: these two tests were written while that class's ``run`` helper still shadowed
    # ``unittest.TestCase.run`` (now renamed ``run_adapter``; see DispatchGuard) and they build their request directly
    def execute(self, stdout):
        from protonpass_tools.contracts import PortRequest
        from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome

        request = PortRequest(contract=make_contract(), role="discovery", executable=EXE, session_directory="/syn/d1",
                              share_id="S-1", item_id=None, selector_id=None, stdout_budget=1000, stderr_budget=100,
                              remaining_s=7.5)
        return PassCliAdapter(StubRunner(ProcessOutcome("exited", 0, stdout, b"", True))).execute(request)

    def test_discovery_accepts_the_observed_empty_folders_envelope(self):
        result = self.execute(listing(rec(), folders=[]))
        self.assertEqual((result.completion, result.termination), ("qualified_success", "exited"))
        self.assertTrue(result.listing_complete)
        self.assertEqual(len(result.records), 1)

    def test_discovery_still_rejects_nonempty_folders_as_a_whole(self):
        result = self.execute(listing(rec(), folders=[{"id": "F-1"}]))
        self.assertEqual((result.completion, result.termination), ("malformed", "exited"))
        self.assertIsNone(result.records)
        self.assertFalse(result.listing_complete)


class AdapterEnvelope(HarnessCase):
    def request(self, role="discovery", **over):
        from protonpass_tools.contracts import PortRequest

        fields = dict(contract=make_contract(), role=role, executable=EXE, session_directory="/syn/d1", share_id="S-1",
                      item_id="I-1" if role == "read" else None, selector_id="login.password" if role == "read" else None,
                      stdout_budget=1000000 if role == "read" else 1000,  # a read is a JSON document (item budget)
                      stderr_budget=100, remaining_s=7.5, vault_id="V-1" if role == "read" else None)
        fields.update(over)
        return PortRequest(**fields)

    def outcome(self, termination="exited", exit_code=0, stdout=b"", stderr=b"", contained=True):
        from protonpass_tools.pass_cli import ProcessOutcome

        return ProcessOutcome(termination, exit_code, stdout, stderr, contained)

    def run_adapter(self, outcome=None, exc=None, **req):
        from protonpass_tools.pass_cli import PassCliAdapter

        runner = StubRunner(outcome, exc)
        result = PassCliAdapter(runner).execute(self.request(**req))
        return result, runner

    def test_spec_carries_request_budgets_directory_and_argv(self):
        result, runner = self.run_adapter(self.outcome(stdout=listing(rec())))
        (spec,) = runner.specs
        self.assertEqual(spec.argv, (EXE, "item", "list", "--share-id=S-1", "--output=json"))
        self.assertEqual((spec.session_directory, spec.stdout_limit, spec.stderr_limit, spec.timeout_s), ("/syn/d1", 1000, 100, 7.5))
        # CHANGED (login-collision fix): a login read is the selected item's JSON view, never a --field view
        _, runner = self.run_adapter(self.outcome(stdout=b"v\n"), role="read")
        self.assertEqual(runner.specs[0].argv, (EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--output=json"))

    def test_discovery_success(self):
        out = listing(rec())
        result, _ = self.run_adapter(self.outcome(stdout=out, stderr=b"warn"))
        self.assertEqual((result.completion, result.termination, result.contained), ("qualified_success", "exited", True))
        self.assertEqual((result.consumed_stdout, result.consumed_stderr), (len(out), 4))
        self.assertTrue(result.listing_complete)
        self.assertEqual(len(result.records), 1)
        self.assertIsNone(result.value)
        self.assertIsNone(result.error_class)

    def test_read_success_preserves_value(self):
        result, _ = self.run_adapter(self.outcome(stdout=login_json("  p\r\nw \n")), role="read")  # CHANGED: selected-item JSON
        self.assertEqual((result.completion, result.value), ("qualified_success", "  p\r\nw \n"))
        self.assertIsNone(result.records)

    def test_exit_zero_with_bad_output_is_malformed(self):
        for role, raw in (("discovery", b"nope"), ("read", b"no-newline")):
            with self.subTest(role=role):
                result, _ = self.run_adapter(self.outcome(stdout=raw), role=role)
                self.assertEqual((result.completion, result.termination), ("malformed", "exited"))
                self.assertIsNone(result.records)
                self.assertIsNone(result.value)
                self.assertFalse(result.listing_complete)

    def test_nonzero_exit_matches_only_exact_error_class(self):
        for class_id, (category, line) in ERROR_LINES.items():
            with self.subTest(class_id=class_id):
                result, _ = self.run_adapter(self.outcome(exit_code=1, stderr=line))
                self.assertEqual((result.completion, result.error_class), ("qualified_error", class_id))
        for name, outcome in {
            "different stderr": self.outcome(exit_code=1, stderr=b"FAKE_SESSION_LOCKED"),
            "stderr plus sentinel": self.outcome(exit_code=1, stderr=ERROR_LINES["session_locked"][1] + SENT.STDERR.encode()),
            "different exit code": self.outcome(exit_code=2, stderr=ERROR_LINES["session_locked"][1]),
            "empty stderr": self.outcome(exit_code=1, stderr=b""),
            "negative exit": self.outcome(exit_code=-9, stderr=ERROR_LINES["session_locked"][1]),
            "exit none": self.outcome(exit_code=None, stderr=ERROR_LINES["session_locked"][1]),
        }.items():
            with self.subTest(case=name):
                result, _ = self.run_adapter(outcome)
                self.assertEqual(result.completion, "unclassified")
                self.assertIsNone(result.error_class)

    def test_non_exited_termination_is_unclassified_and_nothing_is_parsed(self):
        valid = listing(rec())
        for termination in ("timeout", "limit", "spawn_failed"):
            for role, raw in (("discovery", valid), ("read", b"value\n")):
                with self.subTest(termination=termination, role=role):
                    result, _ = self.run_adapter(self.outcome(termination, None, raw), role=role)
                    self.assertEqual((result.completion, result.termination), ("unclassified", termination))
                    self.assertIsNone(result.records)
                    self.assertIsNone(result.value)
                    self.assertFalse(result.listing_complete)

    def test_output_beyond_budget_is_limit_not_success(self):
        result, _ = self.run_adapter(self.outcome(stdout=b"x" * 1001))
        self.assertEqual((result.completion, result.termination), ("unclassified", "limit"))
        self.assertIsNone(result.records)
        result, _ = self.run_adapter(self.outcome(stdout=listing(rec()), stderr=b"e" * 101))
        self.assertEqual((result.completion, result.termination), ("unclassified", "limit"))
        raw = login_json("ok")  # CHANGED: a login read is a JSON document, so the limit is the document's size
        result, _ = self.run_adapter(self.outcome(stdout=raw), role="read", stdout_budget=len(raw))
        self.assertEqual((result.completion, result.value), ("qualified_success", "ok"))  # exactly at the limit is within it
        result, _ = self.run_adapter(self.outcome(stdout=raw + b"!"), role="read", stdout_budget=len(raw))
        self.assertEqual(result.termination, "limit")

    def test_runner_exception_is_spawn_failed_without_exception_text(self):
        result, _ = self.run_adapter(exc=RuntimeError("EXC-SENTINEL " + SENT.STDERR))
        self.assertEqual((result.completion, result.termination, result.contained), ("unclassified", "spawn_failed", False))
        self.assertNotIn("EXC-SENTINEL", repr(result) + str(result))
        self.assertIsNone(result.error_class)

    def test_non_outcome_runner_result_is_spawn_failed(self):
        result, _ = self.run_adapter(outcome=("exited", 0, b"", b"", True))
        self.assertEqual((result.completion, result.termination, result.contained), ("unclassified", "spawn_failed", False))

    def test_contained_flag_is_passed_through(self):
        result, _ = self.run_adapter(self.outcome(stdout=listing(rec()), contained=False))
        self.assertEqual((result.completion, result.contained), ("qualified_success", False))

    def test_stderr_never_reaches_the_result(self):
        result, _ = self.run_adapter(self.outcome(exit_code=1, stderr=b"FAKE_UNKNOWN " + SENT.STDERR.encode()))
        self.assertNotIn(SENT.STDERR, repr(result))
        self.assertEqual(sorted(f for f in result.__dataclass_fields__),
                         sorted(["completion", "termination", "contained", "consumed_stdout", "consumed_stderr",
                                 "error_class", "records", "listing_complete", "value", "dispatch", "item_id"]))  # CHANGED (create)

    def test_value_is_not_in_the_result_repr(self):
        result, _ = self.run_adapter(self.outcome(stdout=login_json(SENT.PASSWORD)), role="read")
        self.assertEqual(result.value, SENT.PASSWORD)
        self.assertNotIn(SENT.PASSWORD, repr(result))

    def test_builder_failure_is_spawn_failed_and_runs_nothing(self):
        contract = make_contract(selector_map={"login.password": ""})
        result, runner = self.run_adapter(self.outcome(stdout=b"v\n"), role="read", contract=contract)
        self.assertEqual((result.completion, result.termination, result.contained), ("unclassified", "spawn_failed", False))
        self.assertEqual(runner.specs, [])
        result, runner = self.run_adapter(self.outcome(stdout=b"v\n"), role="read", selector_id="login.unmapped")
        self.assertEqual(result.termination, "spawn_failed")
        self.assertEqual(runner.specs, [])


def shadowed_unittest_names(cls):
    """Names a TestCase subclass defines itself that also exist on unittest.TestCase (setUp/tearDown hooks allowed)."""
    hooks = {"setUp", "tearDown", "setUpClass", "tearDownClass"}
    return sorted(name for name in vars(cls)
                  if hasattr(unittest.TestCase, name) and name not in hooks
                  and not (name.startswith("__") and name.endswith("__") and name != "__call__"))


class DispatchGuard(unittest.TestCase):
    def test_no_test_case_in_this_module_overrides_unittest_dispatch(self):
        # a helper named ``run`` once shadowed TestCase.run and silently stopped AdapterEnvelope's tests from executing
        import sys

        module = sys.modules[__name__]
        classes = [c for c in vars(module).values() if isinstance(c, type) and issubclass(c, unittest.TestCase)]
        self.assertIn(AdapterEnvelope, classes)
        for cls in classes:
            with self.subTest(case=cls.__name__):
                self.assertEqual(shadowed_unittest_names(cls), [])

    def test_the_guard_detects_a_shadowing_helper(self):
        class Shadowing(unittest.TestCase):
            def run(self, outcome=None):
                return outcome

            def subTest(self):  # noqa: N802 - deliberately shadowed name
                return None

            def test_x(self):
                pass

        self.assertEqual(shadowed_unittest_names(Shadowing), ["run", "subTest"])


if __name__ == "__main__":
    unittest.main()
