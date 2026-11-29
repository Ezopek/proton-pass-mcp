"""Story 2.1: offline selected-item JSON note read (rows N1-N9).

Real core + real PassCliAdapter over the fake official CLI, which answers ``item view ... --output=json`` with
an official-shaped ItemDetails fixture. Source inspection plus synthetic fixtures: nothing here exercises the
official binary, an account, a session or the host.
"""

import json
import time
import unittest

from tests.support import (
    DEL, DISABLED, EXE, FIELD_MISSING, INVALID, INVALID_REASON, OK, PERMISSION, RESOURCE_UNAVAILABLE, SCHEMA,
    SCOPE_DENIED, SCOPE_FAIL, SESSION, UPSTREAM, AdapterCase, two_vault_config,
)
from tests.support import note_fixtures
from tests.support.fake_pass_cli import SENT, FakeItem, Fault

READ_KEYS = {"schema", "operation", "outcome", "code", "next_action", "observed_at", "value"}
NOTE_OPERATIONS = frozenset({"discover", "read.login", "read.note"})
JSON_VIEW = (EXE, "item", "view", "--share-id=S-1", "--item-id=I-2", "--output=json")
AWKWARD_NOTES = [
    "plain", " leading", "trailing ", "  both  ", "has\rcr", "\r", "line1\nline2", "ends\n", "\n", "\n\n\n", "\nstarts",
    "crlf\r\nline two\r\n", "zażółć gęślą jaźń", "\U0001f511 key \U0001f600", "é (nfd)", "é (nfc)", "tab\there",
    "nul\x00inside", "quote\" back\\ slash/ ", " para sep", "\x7f del", "​zero‍width",
    "﻿bom inside", "", "   ", "x" * 1000, '{"note": "json-looking"}', "</script>\u0000\u001f", "%s %d {0} ${x}",
]


def note_config(**kw):
    kw.setdefault("work_read", ("note.body", "login.password"))
    kw.setdefault("home_read", ("note.body",))
    return two_vault_config(**kw)


class NoteCase(AdapterCase):
    CONTRACT_OVERRIDES = {"operations": NOTE_OPERATIONS}
    ALLOW_JSON_VIEW = True

    def setUp(self):
        super().setUp()
        self.write_config(note_config())
        self.core = self.make_core(contracts=(self.contract(),))
        self.item = self.work[1]  # I-2, a note item
        self.assertEqual(self.item.item_type, "note")

    def note_ok(self, **kw):
        """A read that must deliver its note (the one authorized disclosure)."""
        self.selected_ok = True
        return self.read_note(**kw)

    def assertDenied(self, receipt, expected):
        self.assertTriple(receipt, expected)
        self.assertNotIn("value", receipt)

    def refused(self, expected, **kw):
        receipt = self.read_note(**kw)
        self.assertDenied(receipt, expected)
        self.assertEqual(self.cli.specs, [], kw)
        return receipt

    # -- scripted official-shaped documents ----------------------------------
    def doc(self, item=None):
        return note_fixtures.item_details(item or self.item, "S-1", "V-1")

    def serve(self, mutate=None, raw=None, **fault):
        """Queue the next call to answer with the (mutated) official-shaped document, or with raw bytes."""
        if raw is None:
            doc = self.doc()
            if mutate is not None:
                mutate(doc)
            raw = note_fixtures.render(doc)
        self.cli.queue(Fault(stdout=raw, **fault))

    def served(self, expected, mutate=None, raw=None, **fault):
        self.serve(mutate, raw, **fault)
        before = len(self.cli.specs)
        receipt = self.read_note()
        self.assertEqual(len(self.cli.specs), before + 1, "exactly one dispatch")
        self.assertDenied(receipt, expected)
        return receipt


class SelectedNote(NoteCase):
    """N1: the value is exactly the builtin note of the one selected item."""

    def test_N1_value_is_byte_exact_for_awkward_notes(self):
        for value in AWKWARD_NOTES:
            with self.subTest(value=repr(value)[:40]):
                self.item.note = value
                receipt = self.note_ok()
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], value)
                self.assertEqual(set(receipt), READ_KEYS)
                self.assertReceiptShape(receipt, "read.note")

    def test_N1_exact_json_argv_and_spec_for_a_note_read(self):
        self.note_ok()
        self.assertEqual(self.cli.argvs, [JSON_VIEW])
        spec = self.cli.specs[0]
        self.assertEqual((spec.session_directory, spec.stdout_limit, spec.stderr_limit), ("/syn/d1", 1024 * 1024, 64 * 1024))
        self.assertGreater(spec.timeout_s, 0)
        self.assertLessEqual(spec.timeout_s, 60.0)
        self.assertNotIn("--field", " ".join(JSON_VIEW))

    def test_N1_item_id_starting_with_a_dash_is_a_single_token_option(self):
        for item_id in ("-rf", "--output=json", "--field=password"):
            with self.subTest(item_id=item_id):
                self.work.append(FakeItem(item_id, item_type="note"))
                self.work[-1].note = "dash-note"
                self.cli.specs.clear()
                receipt = self.note_ok(item_id=item_id)
                self.assertEqual(receipt["value"], "dash-note")
                self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=" + item_id, "--output=json")])

    def test_N1_the_second_vault_uses_its_own_bound_share(self):
        self.home.append(FakeItem("H-note", item_type="note"))
        self.home[-1].note = "home-note"
        receipt = self.note_ok(vault="home", item_id="H-note")
        self.assertEqual(receipt["value"], "home-note")
        self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-2", "--item-id=H-note", "--output=json")])

    def test_N1_log_record_is_the_standard_one_with_operation_read_note(self):
        self.note_ok()
        (record,) = self.log_dicts()
        self.assertEqual(set(record), {"operation", "vault_keys", "outcome", "code", "timestamp"})
        self.assertEqual((record["operation"], record["vault_keys"], record["outcome"], record["code"]),
                         ("read.note", ["work"], "ok", "none"))
        self.assertNotIn(SENT.NOTE, json.dumps(record))

    def test_N1_the_note_appears_only_in_the_value_field(self):
        receipt = self.note_ok()
        self.assertEqual(receipt["value"], SENT.NOTE)
        self.assertNotIn(SENT.NOTE, json.dumps({k: v for k, v in receipt.items() if k != "value"}))
        self.assertNotIn(SENT.NOTE, repr(self.cli.specs))


class ScopeAndConfig(NoteCase):
    """N2: standing per-vault permission, closed request shape, zero dispatch on refusal."""

    def test_N2_config_accepts_note_body_and_status_lists_read_note(self):
        self.write_config(note_config(work_read=("note.body",), home_read=("login.password",)))
        scope = self.core.call("status", {})["scope"]
        self.assertEqual(sorted(scope["work"]["operations"]), ["discover", "read.note"])
        self.assertEqual(scope["work"]["operations"]["read.note"], {"enabled": True, "reason_required": False})
        self.assertEqual(scope["work"]["read"], {"note.body": {"enabled": True}})
        self.assertEqual(sorted(scope["home"]["operations"]), ["alias.contact_list", "alias.list", "alias.mailboxes", "discover", "read.login"])  # home has titles
        self.write_config(note_config(work_read=("login.password", "note.body")))
        scope = self.core.call("status", {})["scope"]["work"]
        self.assertEqual(sorted(scope["operations"]), ["discover", "read.login", "read.note"])
        self.assertEqual(sorted(scope["read"]), ["login.password", "note.body"])

    def test_N2_a_note_is_readable_only_where_note_body_is_configured(self):
        self.write_config(note_config(work_read=("login.password", "login.username"), home_read=()))
        self.refused(SCOPE_DENIED)
        self.refused(SCOPE_DENIED, vault="home", item_id="I-5")
        self.refused(SCOPE_DENIED, vault="ghost-vault-sentinel")
        self.assertNotIn("ghost", json.dumps(self.read_note(vault="ghost-vault-sentinel")))

    def test_N2_search_permission_is_not_note_permission_and_vice_versa(self):
        self.write_config(note_config(work_read=(), work_search=True))
        self.refused(SCOPE_DENIED)
        self.write_config(note_config(work_read=("note.body",), work_search=False))
        self.assertTriple(self.note_ok(), OK)  # a note-only vault is readable without search

    def test_N2_login_permission_does_not_read_notes_and_note_permission_does_not_read_logins(self):
        self.write_config(note_config(work_read=("note.body",)))
        self.assertDenied(self.read(), SCOPE_DENIED)  # read.login password, not configured
        self.assertEqual(self.cli.specs, [])
        self.write_config(note_config(work_read=("login.password",)))
        self.refused(SCOPE_DENIED)

    def test_N2_read_login_still_refuses_the_note_selector(self):
        for field in ("note.body", "note.text", "note", "NOTE.BODY"):
            with self.subTest(field=field):
                self.assertDenied(self.read(field=field), INVALID)
        self.assertEqual(self.cli.specs, [])

    def test_N2_scope_is_read_from_the_current_file(self):
        self.assertTriple(self.note_ok(), OK)
        self.cli.specs.clear()
        self.write_config(note_config(work_read=("login.password",)))
        self.refused(SCOPE_DENIED)
        self.write_config(note_config())
        self.assertTriple(self.note_ok(), OK)


class RequestShape(NoteCase):
    """N2: the closed, bounded argument contract of the model-facing read.note; refusals dispatch nothing."""

    def test_N2_unknown_and_upstream_arguments_are_invalid(self):
        for extra in ({"field": "note.body"}, {"share_id": "S-1"}, {"vault_id": "V-1"}, {"title": "Alpha"},
                      {"uri": "https://x.invalid"}, {"show_secrets": True}, {"mode": "enumerate"}, {"name": "note"},
                      {"fields": ["note.body"]}, {"unknown": 1}):
            with self.subTest(extra=extra):
                self.refused(INVALID, **extra)

    def test_N2_wrong_json_types_and_null(self):
        for key in ("vault", "item_id"):
            for value in (1, 1.5, True, False, None, ["x"], {"a": 1}, b"x"):
                with self.subTest(key=key, value=repr(value)):
                    self.refused(INVALID, **{key: value})

    def test_N2_missing_required_keys(self):
        for key in ("vault", "item_id"):
            with self.subTest(missing=key):
                self.refused(INVALID, **{key: DEL})

    def test_N2_item_id_bounds_and_forbidden_characters(self):
        self.refused(INVALID, item_id="")
        self.refused(INVALID, item_id="x" * 513)
        self.refused(INVALID, item_id="é" * 257)
        self.refused(INVALID, item_id="bad\ud800")
        for ch in ("\x00", "\n", "\r", "\t", "\x7f", "\x85", chr(0x200B), chr(0x202E), chr(0xFEFF), chr(0x2028), chr(0x2029)):
            with self.subTest(char=hex(ord(ch))):
                self.refused(INVALID, item_id="I" + ch + "2")

    def test_N2_arguments_that_are_not_a_dict_and_oversize(self):
        for args in (None, [], "x", 5, ("a",)):
            with self.subTest(args=repr(args)):
                self.assertTriple(self.call("read.note", args), INVALID)
        self.assertTriple(self.call("read.note", {"vault": "x" * 20000, "item_id": "I-2"}), INVALID)
        self.assertEqual(self.cli.specs, [])

    def test_N2_reason_is_validated_then_discarded_and_confers_no_authority(self):
        for reason in ("", "x" * 257, "line\nbreak", "nul\x00", chr(0x200B), chr(0x2028), "c1\x85"):
            with self.subTest(reason=repr(reason)[:12]):
                self.refused(INVALID_REASON, reason=reason)
        self.refused(INVALID, reason=5)
        receipt = self.note_ok(reason="REASON-SENTINEL " + SENT.USERNAME)
        self.assertTriple(receipt, OK)
        self.assertEqual(len(self.cli.specs), 1)
        self.assertNotIn("REASON-SENTINEL", " ".join(" ".join(a) for a in self.cli.argvs))
        self.assertNotIn("REASON-SENTINEL", " ".join(r.getMessage() for r in self._log_handler.records))
        self.assertNotIn("REASON-SENTINEL", json.dumps({k: v for k, v in receipt.items() if k != "value"}))
        self.cli.specs.clear()
        self.write_config(note_config(work_read=("login.password",)))
        self.refused(SCOPE_DENIED, reason="operator approved note.body")


class Binding(NoteCase):
    """N3: the returned item must be the requested one, of the note type."""

    def test_N3_every_other_item_type_is_field_missing_and_never_leaks_its_content(self):
        for item_type in ("login", "alias", "credit_card", "identity", "ssh_key", "wifi", "custom"):
            with self.subTest(item_type=item_type):
                item = FakeItem("T-" + item_type, item_type=item_type)
                item.note = "NOT-THE-NOTE-" + item_type  # a builtin note exists on every type; only Note-type items are read
                self.work.append(item)
                self.cli.specs.clear()
                receipt = self.read_note(item_id=item.id)
                self.assertDenied(receipt, FIELD_MISSING)
                self.assertEqual(len(self.cli.specs), 1, "one dispatch, no retry, no other path")
                self.assertNotIn("NOT-THE-NOTE", json.dumps(receipt))

    def test_N3_a_returned_item_with_another_identity_is_a_scope_failure(self):
        for name, mutate in {
            "item id": lambda d: d["item"].__setitem__("id", "I-9"),
            "share id": lambda d: d["item"].__setitem__("share_id", "S-9"),
            "vault id": lambda d: d["item"].__setitem__("vault_id", "V-9"),
            "the other configured share": lambda d: d["item"].__setitem__("share_id", "S-2"),
            "the other configured vault": lambda d: d["item"].__setitem__("vault_id", "V-2"),
            "id case": lambda d: d["item"].__setitem__("id", "i-2"),
            "id padded": lambda d: d["item"].__setitem__("id", "I-2 "),
        }.items():
            with self.subTest(case=name):
                self.served(SCOPE_FAIL, mutate)

    def test_N3_schema_is_judged_before_identity_including_the_note_unit_payload(self):
        identities = {
            "item id": lambda d: d["item"].__setitem__("id", "I-9"),
            "share id": lambda d: d["item"].__setitem__("share_id", "S-9"),
            "vault id": lambda d: d["item"].__setitem__("vault_id", "V-9"),
        }
        for payload_name, payload in {"object": {}, "string": "x", "false": False, "list": [], "zero": 0}.items():
            def malformed(doc, payload=payload):
                doc["item"]["content"]["content"] = {"Note": payload}

            with self.subTest(case="malformed payload, matching identity", payload=payload_name):
                self.served(SCHEMA, malformed)
            for identity_name, mismatch in identities.items():
                def both(doc, mismatch=mismatch, malformed=malformed):
                    mismatch(doc)
                    malformed(doc)

                with self.subTest(case="malformed payload, mismatched " + identity_name, payload=payload_name):
                    self.served(SCHEMA, both)
        for identity_name, mismatch in identities.items():  # well-formed foreign items stay scope failures
            with self.subTest(case="well-formed foreign " + identity_name):
                self.served(SCOPE_FAIL, mismatch)
        self.selected_ok = True
        self.serve()
        self.assertEqual(self.read_note()["value"], SENT.NOTE)  # and the valid note is still delivered

    def test_N3_identity_is_judged_before_type(self):
        def other_item_of_another_type(doc):
            doc["item"]["id"] = "I-9"
            doc["item"]["content"]["content"] = {"Login": {"password": SENT.PASSWORD}}

        self.served(SCOPE_FAIL, other_item_of_another_type)

    def test_N3_an_item_id_of_another_share_is_a_qualified_item_not_resolved(self):
        self.assertDenied(self.read_note(item_id="I-4"), FIELD_MISSING)  # a home-share item through the work key
        self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=I-4", "--output=json")])

    def test_N3_unknown_or_ill_formed_content_variants_are_schema_failures(self):
        for name, content in {
            "unknown variant": {"Passkey": {}}, "two variants": {"Note": None, "Login": {}}, "no variant": {},
            "variant lower case": {"note": None}, "not an object": "Note", "list": [], "null": None,
            "note with a payload": {"Note": {}}, "note with a string": {"Note": "x"}, "note with false": {"Note": False},
        }.items():
            with self.subTest(case=name):
                self.served(SCHEMA, lambda d, c=content: d["item"]["content"].__setitem__("content", c))

    def test_N3_item_state_is_validated_not_filtered(self):
        self.served(SCHEMA, lambda d: d["item"].__setitem__("state", "Deleted"))
        self.served(SCHEMA, lambda d: d["item"].__setitem__("state", "active"))
        self.served(SCHEMA, lambda d: d["item"].__setitem__("state", 1))
        self.item.state = "Trashed"
        self.assertEqual(self.note_ok()["value"], SENT.NOTE)  # a trashed note passes, as a login read does


class BuiltinOnly(NoteCase):
    """N4: only ItemData.note is selected; custom fields never are, whatever they are named."""

    NAMES = ("note", "NoTe", "NOTE", "Section.note", "note.body", "Note ", " note", "notes")

    def test_N4_custom_fields_named_like_a_note_are_never_selected(self):
        for kind in ("Text", "Hidden", "Totp"):
            for name in self.NAMES:
                for builtin, custom in (("builtin-A", "builtin-A"), ("builtin-A", "custom-B"), ("", "custom-B")):
                    with self.subTest(kind=kind, name=name, builtin=builtin, custom=custom):
                        self.item.note = builtin
                        self.item.extra_fields = [{"name": name, "content": {kind: custom}},
                                                  {"name": "other", "content": {"Text": SENT.CUSTOM}}]
                        receipt = self.note_ok()
                        self.assertTriple(receipt, OK)
                        self.assertEqual(receipt["value"], builtin)

    def test_N4_a_timestamp_custom_field_and_many_custom_fields_do_not_matter(self):
        self.item.note = "the builtin"
        self.item.extra_fields = [{"name": "note", "content": {"Timestamp": 1700000000}}] + [
            {"name": "note", "content": {"Text": "dup-%d" % i}} for i in range(50)]
        self.assertEqual(self.note_ok()["value"], "the builtin")

    def test_N4_an_empty_builtin_note_is_a_successful_empty_string_never_a_fallback(self):
        self.item.note = ""
        self.item.extra_fields = [{"name": "note", "content": {"Text": "custom-must-not-win"}}]
        receipt = self.note_ok()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], "")
        self.assertEqual(len(self.cli.specs), 1, "no second call, no fallback")

    def test_N4_a_custom_item_section_field_named_note_does_not_turn_a_custom_item_into_a_note(self):
        item = FakeItem("C-1", item_type="custom")
        self.work.append(item)
        self.assertDenied(self.read_note(item_id="C-1"), FIELD_MISSING)

    def test_N4_absent_null_or_mistyped_builtin_note_is_a_schema_failure(self):
        for name, mutate in {
            "absent": lambda d: d["item"]["content"].pop("note"),
            "null": lambda d: d["item"]["content"].__setitem__("note", None),
            "int": lambda d: d["item"]["content"].__setitem__("note", 5),
            "bool": lambda d: d["item"]["content"].__setitem__("note", False),
            "list": lambda d: d["item"]["content"].__setitem__("note", ["x"]),
            "object": lambda d: d["item"]["content"].__setitem__("note", {"Text": "x"}),
            "custom note present but builtin absent": lambda d: (
                d["item"]["content"].pop("note"),
                d["item"]["content"]["extra_fields"].append({"name": "note", "content": {"Text": "custom-must-not-win"}})),
        }.items():
            with self.subTest(case=name):
                receipt = self.served(SCHEMA, mutate)
                self.assertNotIn("custom-must-not-win", json.dumps(receipt))


def drop(*path):
    def mutate(doc):
        node = doc
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]
    return mutate


def put(path, value):
    def mutate(doc):
        node = doc
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return mutate


ITEM, DATA = ("item",), ("item", "content")


class StrictSchema(NoteCase):
    """N5: exact UTF-8, one JSON document, exact schema paths; every failure is schema_mismatch."""

    def text(self):
        return note_fixtures.render(self.doc()).decode("utf-8")

    def raw_cases(self):
        good = self.text()
        data = good.encode("utf-8")
        assert good.endswith("}\n") and good.startswith("{")
        def dup(old, new):  # textual edit of the pretty document; the anchor must exist or the case would be vacuous
            assert old in good, old
            return good.replace(old, new, 1).encode("utf-8")

        return {
            "empty": b"", "only a newline": b"\n", "garbage": b"not json\n", "truncated": data[: len(data) // 2],
            "invalid utf-8 in a value": data.replace(b"SENT-TITLE", b"SENT-\xff-TITLE"),
            "invalid utf-8 lead byte": b"\xff" + data, "bom": b"\xef\xbb\xbf" + data,
            "latin-1 bytes": good.replace("SENT-TITLE", "SENT-TITLÉ").encode("latin-1"),
            "no trailing LF": data[:-1], "two trailing LFs": data + b"\n", "crlf ending": data[:-1] + b"\r\n",
            "trailing space before LF": data[:-1] + b" \n", "trailing data": data + b"{}\n", "trailing garbage": data[:-1] + b"x\n",
            "leading newline": b"\n" + data, "leading space": b" " + data, "two documents": data[:-1] + b"\n" + data,
            "top level array": b"[]\n", "top level string": b'"x"\n', "top level null": b"null\n", "top level number": b"5\n",
            "top level empty object": b"{}\n",
            "duplicate top key": good.rstrip("\n")[:-1].encode() + b', "attachments": []}\n',
            "duplicate item key": dup('"share_id": "S-1",', '"share_id": "S-1", "share_id": "S-1",'),
            "duplicate id with a different value": dup('"id": "I-2",', '"id": "I-9", "id": "I-2",'),
            "duplicate ItemData key": dup('"item_uuid"', '"title": "dup", "item_uuid"'),
            "duplicate builtin note key": dup('"note": "%s",' % SENT.NOTE, '"note": "%s", "note": "other",' % SENT.NOTE),
            "duplicate variant key": dup('"Note": null', '"Note": null, "Note": null'),
            "duplicate extra field key": dup('"name": "custom-field",', '"name": "custom-field", "name": "x",'),
            "duplicate attachment key": dup('"id": "ATT-1",', '"id": "ATT-1", "id": "ATT-2",'),
            "NaN in an unselected path": dup('"custom_icon": null', '"custom_icon": NaN'),
            "Infinity in an attachment": dup('"size": 12,', '"size": Infinity,'),
            "-Infinity in an attachment": dup('"size": 12,', '"size": -Infinity,'),
            "float in an attachment": dup('"size": 12,', '"size": 12.5,'),
            "integral float in an attachment": dup('"size": 12,', '"size": 12.0,'),
            "float overflowing to infinity": dup('"size": 12,', '"size": 1e999,'),
            "huge integer": dup('"size": 12,', '"size": 1' + "0" * 5000 + ","),
            "deep array in an unselected path": dup('"platform_specific": null', '"platform_specific": ' + "[" * 60000 + "]" * 60000),
            "deep object in an unselected path": dup('"custom_icon": null', '"custom_icon": ' + '{"a":' * 60000 + "1" + "}" * 60000),
            "deep top level": b"[" * 200000 + b"]" * 200000 + b"\n",
            "unterminated string": data[:-3] + b'"\n', "lone high surrogate escape in the note": dup('"note": "%s"' % SENT.NOTE, '"note": "a\\ud800b"'),
            "lone low surrogate escape in the note": dup('"note": "%s"' % SENT.NOTE, '"note": "a\\udc00b"'),
            "reversed surrogate pair escape in the note": dup('"note": "%s"' % SENT.NOTE, '"note": "\\ude00\\ud83d"'),
            "high surrogate then a letter": dup('"note": "%s"' % SENT.NOTE, '"note": "\\ud83dx"'),
        }

    def test_N5_raw_stdout_defects_are_schema_failures_with_no_value(self):
        for name, raw in self.raw_cases().items():
            with self.subTest(case=name):
                receipt = self.served(SCHEMA, raw=raw)
                self.assertNotIn(SENT.NOTE, json.dumps(receipt))

    def schema_cases(self):
        item_required = ("id", "share_id", "vault_id", "content", "state", "flags", "create_time", "modify_time")
        data_required = ("title", "note", "item_uuid", "content", "extra_fields", "platform_specific", "custom_icon")
        cases = {
            "missing item": drop("item"), "missing attachments": drop("attachments"),
            "unknown top key": put(("extra",), 1), "item not an object": put(("item",), []),
            "attachments dict": put(("attachments",), {}), "attachments null": put(("attachments",), None),
            "attachments string": put(("attachments",), "x"), "attachment not an object": put(("attachments",), [1]),
            "attachment null": put(("attachments",), [None]), "attachment list": put(("attachments",), [[]]),
            "unknown item key": put(ITEM + ("extra",), 1), "unknown ItemData key": put(DATA + ("extra",), 1),
            "folder_id not a string": put(ITEM + ("folder_id",), 5), "folder_id null": put(ITEM + ("folder_id",), None),
            "alias_email not a string": put(ITEM + ("alias_email",), []), "alias_email null": put(ITEM + ("alias_email",), None),
            "flags not a list": put(ITEM + ("flags",), "x"), "flags null": put(ITEM + ("flags",), None),
            "create_time not a string": put(ITEM + ("create_time",), 5), "modify_time null": put(ITEM + ("modify_time",), None),
            "id empty": put(ITEM + ("id",), ""), "share_id empty": put(ITEM + ("share_id",), ""),
            "vault_id empty": put(ITEM + ("vault_id",), ""), "id int": put(ITEM + ("id",), 2),
            "id oversize": put(ITEM + ("id",), "x" * 513), "share_id null": put(ITEM + ("share_id",), None),
            "state null": put(ITEM + ("state",), None), "content not an object": put(ITEM + ("content",), "x"),
            "title int": put(DATA + ("title",), 5), "title null": put(DATA + ("title",), None),
            "item_uuid int": put(DATA + ("item_uuid",), 5), "extra_fields dict": put(DATA + ("extra_fields",), {}),
            "extra_fields null": put(DATA + ("extra_fields",), None), "platform_specific string": put(DATA + ("platform_specific",), "x"),
            "platform_specific list": put(DATA + ("platform_specific",), []), "custom_icon string": put(DATA + ("custom_icon",), "x"),
            "custom_icon object": put(DATA + ("custom_icon",), {}),
            "extra field not an object": put(DATA + ("extra_fields",), ["x"]),
            "extra field missing name": put(DATA + ("extra_fields",), [{"content": {"Text": "x"}}]),
            "extra field missing content": put(DATA + ("extra_fields",), [{"name": "x"}]),
            "extra field unknown key": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Text": "x"}, "z": 1}]),
            "extra field name int": put(DATA + ("extra_fields",), [{"name": 1, "content": {"Text": "x"}}]),
            "extra field content string": put(DATA + ("extra_fields",), [{"name": "x", "content": "Text"}]),
            "extra field content empty": put(DATA + ("extra_fields",), [{"name": "x", "content": {}}]),
            "extra field content two variants": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Text": "a", "Hidden": "b"}}]),
            "extra field unknown variant": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Date": "a"}}]),
            "extra field lower case variant": put(DATA + ("extra_fields",), [{"name": "x", "content": {"text": "a"}}]),
            "extra field Text int": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Text": 1}}]),
            "extra field Hidden null": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Hidden": None}}]),
            "extra field Timestamp string": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Timestamp": "1"}}]),
            "extra field Timestamp bool": put(DATA + ("extra_fields",), [{"name": "x", "content": {"Timestamp": True}}]),
        }
        for key in item_required:
            cases["missing item." + key] = drop(*(ITEM + (key,)))
        for key in data_required:
            cases["missing ItemData." + key] = drop(*(DATA + (key,)))
        return cases

    def test_N5_missing_extra_and_mistyped_schema_paths_are_schema_failures(self):
        for name, mutate in self.schema_cases().items():
            with self.subTest(case=name):
                receipt = self.served(SCHEMA, mutate)
                self.assertNotIn(SENT.NOTE, json.dumps(receipt))

    def test_N5_valid_variations_are_accepted(self):
        def optional_keys(doc):
            doc["item"]["folder_id"] = "F-1"
            doc["item"]["alias_email"] = "alias@example.invalid"

        def every_extra_field_kind(doc):
            doc["item"]["content"]["extra_fields"] = [
                {"name": "a", "content": {"Text": ""}}, {"name": "b", "content": {"Totp": "otpauth://x"}},
                {"name": "c", "content": {"Hidden": "h"}}, {"name": "d", "content": {"Timestamp": -5}}]

        def richer_unselected_parts(doc):
            doc["item"]["flags"] = ["ItemHasFiles", 3]
            doc["item"]["content"]["platform_specific"] = {"android": None}
            doc["item"]["content"]["custom_icon"] = [1, 2, 255]
            doc["attachments"].append({"anything": ["goes", {"here": 1}]})

        for name, mutate in {"optional keys": optional_keys, "every extra field kind": every_extra_field_kind,
                             "richer unselected parts": richer_unselected_parts, "no attachments": put(("attachments",), [])}.items():
            with self.subTest(case=name):
                self.serve(mutate)
                self.selected_ok = True
                receipt = self.read_note()
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], SENT.NOTE)

    def test_N5_key_order_and_whitespace_do_not_matter(self):
        doc = self.doc()
        reordered = {"attachments": doc["attachments"], "item": dict(reversed(list(doc["item"].items())))}
        reordered["item"]["content"] = dict(reversed(list(reordered["item"]["content"].items())))
        for raw in (note_fixtures.render(reordered), json.dumps(doc, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"):
            self.serve(raw=raw)
            self.selected_ok = True
            self.assertEqual(self.read_note()["value"], SENT.NOTE)

    def test_N5_a_surrogate_pair_escape_is_one_character_and_escapes_are_decoded(self):
        good = self.text()
        for escaped, expected in (("\\ud83d\\ude00", "\U0001f600"), ("\\u00e9\\n\\t\\\"\\\\\\/", "é\n\t\"\\/"), ("\\u0000", "\x00")):
            with self.subTest(escaped=escaped):
                self.serve(raw=good.replace('"note": "%s"' % SENT.NOTE, '"note": "%s"' % escaped, 1).encode())
                self.selected_ok = True
                self.assertEqual(self.read_note()["value"], expected)

    def test_N5_parser_exceptions_carry_no_payload_and_no_chain(self):
        from protonpass_tools import pass_cli
        from protonpass_tools.contracts import PortRequest
        from tests.support.fake_contract import make_contract

        contract = make_contract(operations=NOTE_OPERATIONS)
        request = PortRequest(contract, "note", EXE, "/syn/d1", "S-1", "I-2", "note.body", 1 << 20, 1 << 16, 5.0, "V-1")
        payload = SENT.PASSWORD + SENT.NOTE + SENT.TITLE
        bad = {
            "not json": ("{ " + payload).encode(), "invalid utf-8": b"\xff" + payload.encode(), "deep": b"[" * 200000,
            "schema": json.dumps({"item": payload}).encode() + b"\n", "extra key": json.dumps({"item": {}, payload: 1}).encode(),
            "duplicate": ('{"item": 1, "item": "%s"}\n' % payload).encode(), "not bytes": payload,
        }
        foreign = self.doc()
        foreign["item"]["id"] = payload
        wrong_type = self.doc(FakeItem("I-2", item_type="login"))
        bad["foreign item"] = note_fixtures.render(foreign)
        bad["wrong type"] = note_fixtures.render(wrong_type)
        for name, stdout in bad.items():
            with self.subTest(case=name):
                with self.assertRaises(pass_cli.MalformedOutput) as caught:
                    pass_cli.parse_item_note(stdout, request, contract)
                exc = caught.exception
                shown = " ".join((str(exc), repr(exc), repr(exc.args), repr(exc.__dict__)))
                for secret in (SENT.PASSWORD, SENT.NOTE, SENT.TITLE, SENT.TOTP, "SENT-"):
                    self.assertNotIn(secret, shown)
                self.assertIsNone(exc.__cause__)
                self.assertIsNone(exc.__context__, "no chained parser exception may carry the document")


def note_result(value, consumed=None, **over):
    """A qualified note result; consumed defaults to the value's UTF-8 bytes plus a JSON envelope of 100 bytes."""
    from protonpass_tools.contracts import PortResult

    fields = dict(completion="qualified_success", termination="exited", contained=True,
                  consumed_stdout=len(value.encode("utf-8", "surrogatepass")) + 100 if consumed is None else consumed,
                  consumed_stderr=0, value=value)
    fields.update(over)
    return PortResult(**fields)


class Budgets(NoteCase):
    """N6: the item JSON draws from its own 1 MiB budget; the selected note is capped at 64 KiB of UTF-8."""

    ITEM_BUDGET = 1024 * 1024
    VALUE_CAP = 64 * 1024

    def pad_to(self, total):
        """Make the rendered item JSON exactly ``total`` bytes (ASCII padding in an unselected custom field)."""
        self.item.extra_fields = [{"name": "pad", "content": {"Text": ""}}]
        base = len(note_fixtures.render(self.doc()))
        self.item.extra_fields[0]["content"]["Text"] = "p" * (total - base)
        self.assertEqual(len(note_fixtures.render(self.doc())), total)

    def test_N6_item_json_larger_than_the_note_limit_but_within_its_own_budget_is_delivered(self):
        self.pad_to(200 * 1024)
        receipt = self.note_ok()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], SENT.NOTE)

    def test_N6_item_json_exactly_at_the_budget_is_delivered_one_byte_more_is_not(self):
        self.pad_to(self.ITEM_BUDGET)
        self.assertEqual(self.note_ok()["value"], SENT.NOTE)
        self.pad_to(self.ITEM_BUDGET + 1)
        self.assertDenied(self.read_note(), RESOURCE_UNAVAILABLE)

    def test_N6_note_exactly_at_the_value_limit_is_delivered_one_byte_more_is_not(self):
        for value, ok in (("n" * self.VALUE_CAP, True), ("n" * (self.VALUE_CAP + 1), False),
                          ("é" * (self.VALUE_CAP // 2), True), ("é" * (self.VALUE_CAP // 2) + "x", False),
                          ("\U0001f511" * (self.VALUE_CAP // 4), True), ("\U0001f511" * (self.VALUE_CAP // 4) + "x", False),
                          ("é" * (self.VALUE_CAP // 2 - 1) + "xx", True)):
            with self.subTest(chars=len(value), ok=ok):
                self.item.note = value
                if ok:
                    self.assertEqual(self.note_ok()["value"], value)
                else:
                    self.assertDenied(self.read_note(), RESOURCE_UNAVAILABLE)

    def test_N6_oversize_stdout_and_stderr_deliver_nothing(self):
        good = note_fixtures.render(self.doc())
        for name, fault in {
            "oversize stdout": Fault(oversize=True), "oversize stderr": Fault(stderr=b"e" * (64 * 1024 + 1), stdout=good),
            "limit termination": Fault(termination="limit", stdout=good), "timeout termination": Fault(termination="timeout", stdout=good),
        }.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                self.assertDenied(self.read_note(), RESOURCE_UNAVAILABLE)

    def test_N6_stderr_exactly_at_its_limit_is_within_budget(self):
        self.cli.queue(Fault(stderr=b"e" * (64 * 1024), stdout=note_fixtures.render(self.doc())))
        self.assertEqual(self.note_ok()["value"], SENT.NOTE)

    def test_N6_smaller_core_limits_apply_to_both_budgets(self):
        from protonpass_tools.contracts import Limits

        core = self.make_core(contracts=(self.contract(),), limits=Limits(item_stdout_bytes=4096, value_stdout_bytes=64))
        self.item.note = "a" * 64
        self.selected_ok = True
        self.assertEqual(self.read_note(core=core)["value"], "a" * 64)
        self.assertEqual(self.cli.specs[-1].stdout_limit, 4096)
        self.item.note = "a" * 65
        self.assertDenied(self.read_note(core=core), RESOURCE_UNAVAILABLE)
        self.item.note = "ok"
        self.pad_to(4097)
        self.assertDenied(self.read_note(core=core), RESOURCE_UNAVAILABLE)

    def scripted(self, result):
        from tests.support import ScriptedPort

        return self.read_note(core=self.make_core(port=ScriptedPort(result), contracts=(self.contract(),)))

    def test_N6_the_core_rechecks_the_value_size_and_accounting_against_its_own_budgets(self):
        self.selected_ok = True
        for name, result in {
            "value over the note limit with small consumption": note_result("n" * (self.VALUE_CAP + 1), consumed=self.VALUE_CAP + 1 + 100),
            "multibyte value over the note limit": note_result("é" * (self.VALUE_CAP // 2 + 1)),
            "stdout over the item budget": note_result("small", consumed=self.ITEM_BUDGET + 1),
            "stderr over budget": note_result("small", consumed_stderr=64 * 1024 + 1),
        }.items():
            with self.subTest(case=name):
                self.assertDenied(self.scripted(result), RESOURCE_UNAVAILABLE)
        exact = note_result("n" * self.VALUE_CAP, consumed=self.ITEM_BUDGET, consumed_stderr=64 * 1024)
        self.assertEqual(len(self.scripted(exact)["value"]), self.VALUE_CAP)  # exactly at every budget is within them

    def test_N6_consumption_cannot_be_smaller_than_the_value_it_claims_to_have_read(self):
        # a JSON document holding the value spells it as a string literal: at least its UTF-8 bytes plus two quotes
        for name, value, consumed in (("zero", "secret", 0), ("one short", "secret", 5), ("multibyte as chars", "ééé", 3),
                                      ("equal to the value", "secret", 6), ("value plus one", "secret", 7),
                                      ("empty value, no output", "", 0), ("empty value, one byte", "", 1)):
            with self.subTest(case=name):
                self.assertDenied(self.scripted(note_result(value, consumed=consumed)), SCHEMA)
                self.assertDenied(self.scripted(note_result(value, consumed=consumed, contained=False)), UPSTREAM)
        self.selected_ok = True
        for value, consumed in (("secret", 8), ("", 2), ("ééé", 8)):  # the smallest consumption that can hold the literal
            with self.subTest(value=value, consumed=consumed):
                self.assertEqual(self.scripted(note_result(value, consumed=consumed))["value"], value)

    def test_N6_unrepresentable_or_non_text_values_are_schema_failures(self):
        for value in ("\ud800", "ok\udc00", "x\ud83dy"):
            with self.subTest(value=repr(value)):
                self.assertDenied(self.scripted(note_result(value, consumed=100)), SCHEMA)
                self.assertDenied(self.scripted(note_result(value, consumed=100, contained=False)), UPSTREAM)
        for value in (None, 5, b"secret", ["x"]):
            result = note_result("x", consumed=100)
            object.__setattr__(result, "value", value)
            with self.subTest(value=repr(value)):
                self.assertDenied(self.scripted(result), SCHEMA)

    def test_N6_other_completions_never_expose_a_value(self):
        from protonpass_tools.contracts import PortResult

        for completion, termination in (("malformed", "exited"), ("unclassified", "exited"), ("unresolved", "exited"),
                                        ("scope_mismatch", "exited"), ("qualified_success", "limit"),
                                        ("qualified_success", "timeout"), ("qualified_success", "spawn_failed"),
                                        ("something-new", "exited")):
            with self.subTest(completion=completion, termination=termination):
                result = PortResult(completion, termination, True, 150, 0, value=SENT.PASSWORD)
                receipt = self.scripted(result)
                self.assertNotIn("value", receipt)
                self.assertNotEqual(receipt["outcome"], "ok")
                self.assertNotIn(SENT.PASSWORD, json.dumps(receipt))


class ProcessFailures(NoteCase):
    """N7: design section 8 rows for the note role; one dispatch per call, never a retry or another path."""

    def test_N7_spawn_failure_and_runner_exception_are_upstream_without_text(self):
        self.cli.queue(Fault(termination="spawn_failed"))
        self.assertDenied(self.read_note(), UPSTREAM)
        self.cli.queue(Fault(raises=RuntimeError("EXC-SENTINEL " + SENT.NOTE)))
        receipt = self.read_note()
        self.assertDenied(receipt, UPSTREAM)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))
        self.assertNotIn("RuntimeError", json.dumps(receipt))

    def test_N7_unclassified_and_classified_errors(self):
        for fault, expected in (
            (Fault(exit_code=7, stderr=b"???"), UPSTREAM),
            (Fault(exit_code=1, stderr=b"FAKE_SESSION_LOCKED"), UPSTREAM),  # not the exact line: unclassified
            (Fault(exit_code=1, stderr=b"FAKE_SESSION_LOCKED\n"), SESSION),
            (Fault(exit_code=1, stderr=b"FAKE_SESSION_EXPIRED\n"), SESSION),
            (Fault(exit_code=1, stderr=b"FAKE_PERMISSION_DENIED\n"), PERMISSION),
            (Fault(exit_code=1, stderr=b"FAKE_ITEM_NOT_IN_SHARE\n"), FIELD_MISSING),
            (Fault(exit_code=1, stderr=b"FAKE_FIELD_MISSING\n"), FIELD_MISSING),
            (Fault(exit_code=1, stderr=b"FAKE_OTHER_FAILURE\n"), UPSTREAM),
            (Fault(exit_code=2, stdout=note_fixtures.render(note_fixtures.item_details(FakeItem("I-2", item_type="note"), "S-1", "V-1"))), UPSTREAM),
        ):
            with self.subTest(exit_code=fault.exit_code, stderr=fault.stderr):
                self.cli.queue(fault)
                receipt = self.read_note()
                self.assertDenied(receipt, expected)
                self.assertNotIn(SENT.NOTE, json.dumps(receipt))

    def test_N7_sessions(self):
        for state, expected in (("locked", SESSION), ("expired", SESSION), ("unknown", UPSTREAM)):
            with self.subTest(state=state):
                self.cli.session_state = state
                receipt = self.read_note()
                self.assertDenied(receipt, expected)
                self.assertNotIn(SENT.STDERR, json.dumps(receipt))
        self.assertEqual(len(self.cli.specs), 3)  # no unlock, renew, login or retry between them

    def test_N7_containment_follows_the_validated_read_rule(self):
        self.cli.queue(Fault(contained=False))
        self.assertEqual(self.note_ok()["value"], SENT.NOTE)  # exited within limits and fully validated
        for fault in (Fault(contained=False, stdout=b"garbage\n"), Fault(contained=False, termination="timeout"),
                      Fault(contained=False, termination="limit", stdout=b"{}\n"), Fault(contained=False, oversize=True),
                      Fault(contained=False, exit_code=1, stderr=b"FAKE_SESSION_LOCKED\n"),
                      Fault(contained=False, termination="spawn_failed")):
            with self.subTest(fault=fault.termination or "exited"):
                self.cli.queue(fault)
                self.assertDenied(self.read_note(), UPSTREAM)

    def test_N7_a_lost_process_never_vouches_for_a_wrong_item(self):
        foreign = self.doc()
        foreign["item"]["id"] = "I-9"
        wrong_type = self.doc(FakeItem("I-2", item_type="login"))
        for name, doc in {"foreign": foreign, "wrong type": wrong_type}.items():
            with self.subTest(case=name):
                self.cli.queue(Fault(contained=False, stdout=note_fixtures.render(doc)))
                self.assertDenied(self.read_note(), UPSTREAM)

    def test_N7_nothing_is_retried_and_only_the_json_view_form_ever_runs(self):
        faults = (Fault(termination="timeout"), Fault(stdout=b"garbage"), Fault(termination="spawn_failed"),
                  Fault(exit_code=1, stderr=b"FAKE_FIELD_MISSING\n"), Fault(exit_code=1, stderr=b"FAKE_SESSION_LOCKED\n"))
        for fault in faults:
            self.cli.specs.clear()
            self.cli.queue(fault)
            self.read_note()
            self.assertEqual(len(self.cli.specs), 1)
        self.cli.specs.clear()
        self.selected_ok = True
        self.cli.session_state = "locked"
        self.read_note()
        self.cli.session_state = "ready"
        self.read_note()
        for argv in self.cli.argvs:
            self.assertEqual(argv, JSON_VIEW)
            self.assertNotIn("--field", " ".join(argv))


class Deadline(NoteCase):
    """The call deadline binds after the port returns (mocked monotonic clock, port-seam fault injection)."""

    def run_with(self, result, advance, step=0.0):
        from tests.test_discovery_faults import ClockedPort, FakeClock, clocked

        clock = FakeClock(step=step)
        port = ClockedPort(clock, [result], [advance])
        core = self.make_core(port=port, contracts=(self.contract(),))
        with clocked(clock):
            receipt = self.read_note(core=core)
        return receipt, port

    def test_N7_a_late_fully_qualified_note_delivers_nothing(self):
        receipt, port = self.run_with(note_result(SENT.NOTE), 61.0)
        self.assertDenied(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(len(port.requests), 1)

    def test_N7_the_deadline_is_exclusive_at_remaining_zero(self):
        self.selected_ok = True
        receipt, port = self.run_with(note_result(SENT.NOTE), 59.999)
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", SENT.NOTE))
        self.assertEqual(port.requests[0].role, "note")
        self.assertDenied(self.run_with(note_result(SENT.NOTE), 60.0)[0], RESOURCE_UNAVAILABLE)

    def test_N7_a_late_note_that_also_lost_containment_keeps_the_containment_precedence(self):
        self.assertDenied(self.run_with(note_result(SENT.NOTE, contained=False), 61.0)[0], UPSTREAM)

    def test_N7_the_port_request_carries_the_bound_ids_and_a_positive_allowance(self):
        self.selected_ok = True  # an on-time read legitimately delivers the note
        _, port = self.run_with(note_result(SENT.NOTE), 0.0)
        (request,) = port.requests
        self.assertEqual((request.role, request.share_id, request.vault_id, request.item_id, request.selector_id),
                         ("note", "S-1", "V-1", "I-2", "note.body"))
        self.assertEqual((request.stdout_budget, request.stderr_budget), (1024 * 1024, 64 * 1024))
        self.assertGreater(request.remaining_s, 0)
        self.assertLessEqual(request.remaining_s, 60.0)


class Eligibility(NoteCase):
    """N9: one eligible contract that lists read.note is required; nothing else enables a note read."""

    def test_N9_no_contract_listing_read_note_no_host_no_port_or_two_contracts_is_capability_disabled(self):
        no_note = frozenset({"discover", "read.login"})
        for name, core in {
            "no host identity": self.make_core(host_identity=None), "no port": self.make_core(port=None),
            "no contract": self.make_core(contracts=()),
            "contract without read.note": self.make_core(contracts=(self.contract(operations=no_note),)),
            "two eligible contracts": self.make_core(contracts=(self.contract(), self.contract(contract_id="other-v0"))),
            "platform mismatch": self.make_core(contracts=(self.contract(platform_pin=("other-os", "other-cpu")),)),
            "session type not covered": self.make_core(contracts=(self.contract(session_types=frozenset({"pat"})),)),
        }.items():
            with self.subTest(case=name):
                receipt = self.read_note(core=core)
                self.assertDenied(receipt, DISABLED)
                self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at"})
        self.assertEqual(self.cli.specs, [])

    def test_N9_a_note_read_needs_no_selector_token_and_a_login_selector_map_does_not_enable_it(self):
        core = self.make_core(contracts=(self.contract(selector_map={}),))
        self.selected_ok = True
        self.assertTriple(self.read_note(core=core), OK)  # the JSON path has no --field token
        self.assertDenied(self.read(core=core), DISABLED)  # while a login read still needs its token
        core = self.make_core(contracts=(self.contract(operations=frozenset({"discover", "read.login"})),))
        self.assertDenied(self.read_note(core=core), DISABLED)

    def test_N9_status_enabled_follows_the_contract_operations(self):
        scope = self.core.call("status", {})["scope"]["work"]
        self.assertTrue(scope["operations"]["read.note"]["enabled"])
        self.assertEqual(scope["read"]["note.body"], {"enabled": True})
        no_note = self.make_core(contracts=(self.contract(operations=frozenset({"discover", "read.login"})),))
        scope = no_note.call("status", {})["scope"]["work"]
        self.assertFalse(scope["operations"]["read.note"]["enabled"])
        self.assertEqual(scope["read"]["note.body"], {"enabled": False})
        self.assertTrue(scope["operations"]["read.login"]["enabled"])  # login enablement is independent
        self.assertEqual(scope["read"]["login.password"], {"enabled": True})
        only_note = self.make_core(contracts=(self.contract(operations=frozenset({"read.note"})),))
        scope = only_note.call("status", {})["scope"]["work"]
        self.assertEqual({k: v["enabled"] for k, v in scope["operations"].items()},
                         {"discover": False, "read.login": False, "read.note": True})

    def test_N9_status_for_a_note_only_vault_lists_no_login_operation(self):
        self.write_config(note_config(work_read=("note.body",), home_read=()))
        scope = self.core.call("status", {})["scope"]
        self.assertEqual(sorted(scope["work"]["operations"]), ["discover", "read.note"])
        self.assertEqual(sorted(scope["home"]["operations"]), ["alias.contact_list", "alias.list", "alias.mailboxes", "discover"])


class Journey(NoteCase):
    """N9: registered handler -> core -> adapter -> fake CLI -> receipt JSON -> synthetic consumer -> mock transport."""

    def handler(self, core=None):
        from tests.support.tool_table import RegisteredTools

        return RegisteredTools(core or self.core).tools["protonpass_read_note"]["handler"]

    def test_N9_a_correct_note_gets_200_a_wrong_one_401_and_a_refused_read_never_reaches_the_transport(self):
        from tests.support.synthetic_consumer import MockTransport, run_synthetic_note_call

        self.item.note = "NOTE-API-TOKEN-1\nsecond line"
        handler = self.handler()
        good = MockTransport("Bearer NOTE-API-TOKEN-1\nsecond line")
        result = run_synthetic_note_call(handler, "work", "I-2", good)
        self.assertEqual(result, {"api_status": 200, "read_outcome": "ok", "read_code": "none"})
        self.assertEqual([r.headers["Authorization"] for r in good.requests], ["Bearer NOTE-API-TOKEN-1\nsecond line"])
        self.assertNotIn("NOTE-API-TOKEN", json.dumps(result))
        self.assertNotIn("NOTE-API-TOKEN", repr(good.requests))  # the header is hidden from repr
        wrong = MockTransport("Bearer something else")
        self.assertEqual(run_synthetic_note_call(handler, "work", "I-2", wrong)["api_status"], 401)
        for vault, item_id in (("ghost", "I-2"), ("work", "I-1"), ("work", "nope"), ("home", "I-5")):
            with self.subTest(vault=vault, item_id=item_id):
                unused = MockTransport("x")
                refused = run_synthetic_note_call(handler, vault, item_id, unused)
                self.assertIsNone(refused["api_status"])
                self.assertNotEqual(refused["read_outcome"], "ok")
                self.assertEqual(unused.requests, [])
        # the only things that ran are the JSON views of the permitted calls; nothing selector-based or whole-item login
        self.assertTrue(all(argv[1:3] == ("item", "view") and argv[5:] == ("--output=json",) for argv in self.cli.argvs))

    def test_N9_login_and_discovery_journeys_are_unchanged_beside_the_note_tool(self):
        from tests.support.synthetic_consumer import MockTransport, run_synthetic_api_call

        from tests.support.tool_table import RegisteredTools

        ctx = RegisteredTools(self.core)
        self.selected_ok = True
        transport = MockTransport("Bearer " + SENT.PASSWORD)
        self.assertEqual(run_synthetic_api_call(ctx.tools["protonpass_read_login"]["handler"], "work", "I-1", transport)["api_status"], 200)
        found = json.loads(ctx.tools["protonpass_discover"]["handler"](
            {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 10}))
        self.assertEqual(found["code"], "none")
        self.assertEqual({m["id"] for m in found["matches"]}, {"I-1", "I-2"})
        self.assertEqual(self.cli.argvs[0][-1], "--output=json")  # CHANGED (login-collision fix): the login read is the selected item's JSON
        self.assertEqual(self.cli.argvs[0][2], "view")
        self.assertEqual(self.cli.argvs[1][-1], "--output=json")  # discovery's own `item list --output=json`
        self.assertEqual(self.cli.argvs[1][2], "list")


class Concurrency(NoteCase):
    """N9: pre-dispatch resnapshot and slots for the note role. Fake concurrency only."""

    def setUp(self):
        super().setUp()
        self.threads = []
        self.selected_ok = True

    def tearDown(self):
        for gate in list(self.cli._gates.values()):
            gate.release.set()
        for bg in self.threads:
            bg.thread.join(5)
        super().tearDown()

    def bg(self, fn):
        from tests.test_discovery_faults import Background

        bg = Background(fn)
        self.threads.append(bg)
        return bg

    def set_dir(self, directory, **kw):
        self.write_config(note_config(directory=directory, **kw))

    def test_N9_config_changes_while_waiting_for_the_slot_are_refused_before_the_port_call(self):
        def remap_share():
            cfg = note_config()
            cfg["vaults"]["work"]["share_id"] = "S-9"
            self.write_config(cfg)

        def remap_vault():
            cfg = note_config()
            cfg["vaults"]["work"]["vault_id"] = "V-9"
            self.write_config(cfg)

        def without_work():
            cfg = note_config()
            del cfg["vaults"]["work"]
            self.write_config(cfg)

        cases = {
            "share remapped": (remap_share, SCOPE_DENIED), "vault id remapped": (remap_vault, SCOPE_DENIED),
            "note permission removed": (lambda: self.write_config(note_config(work_read=("login.password",))), SCOPE_DENIED),
            "vault removed": (without_work, SCOPE_DENIED),
            "session directory changed": (lambda: self.set_dir("/syn/d9"), DISABLED),
            "session type changed": (lambda: self.set_dir("/syn/d1", session_type="pat"), DISABLED),
            "file invalid": (lambda: self.write_config(raw=b"{"), DISABLED),
        }
        for name, (change, expected) in cases.items():
            with self.subTest(case=name):
                self.cli.specs.clear()
                self.cli._gates.clear()
                self.set_dir("/syn/d1")
                gate = self.cli.gate_call(0)
                a = self.bg(lambda: self.read_note())
                self.assertTrue(gate.entered.wait(5))
                b = self.bg(lambda: self.read_note())  # waits for the /syn/d1 slot, bound to the old file
                time.sleep(0.2)
                change()
                gate.release.set()
                self.assertTriple(a.join(self), OK)
                refused = b.join(self)
                self.assertDenied(refused, expected)
                self.assertEqual(len(self.cli.specs), 1, "the waiting read must not reach the port")

    def test_N9_a_note_read_on_a_new_directory_completes_while_the_old_directory_read_is_blocked(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.read_note())
        self.assertTrue(gate.entered.wait(5))
        self.set_dir("/syn/d2")
        self.assertTriple(self.read_note(), OK)
        self.assertEqual(self.cli.specs[1].session_directory, "/syn/d2")
        self.assertTrue(a.thread.is_alive())
        self.set_dir("/syn/d1")
        c = self.bg(lambda: self.read_note())
        time.sleep(0.3)
        self.assertEqual(len(self.cli.specs), 2, "C waits behind A on the same declared directory")
        gate.release.set()
        self.assertTriple(a.join(self), OK)
        self.assertTriple(c.join(self), OK)

    def test_N9_fifth_concurrent_call_is_refused_and_slots_are_released_afterwards(self):
        gate = self.cli.gate_call(0)
        calls = [self.bg(lambda: self.read_note())]
        self.assertTrue(gate.entered.wait(5))
        calls += [self.bg(lambda: self.read_note()) for _ in range(3)]
        time.sleep(0.3)
        self.assertDenied(self.read_note(), RESOURCE_UNAVAILABLE)
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        for call in calls:
            self.assertTriple(call.join(self), OK)
        self.assertTriple(self.read_note(), OK)

    def test_N9_slot_wait_expiry_for_a_note_read(self):
        from protonpass_tools.contracts import Limits

        core = self.make_core(limits=Limits(wall_clock_s=0.4), contracts=(self.contract(),))
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.read_note(core=core))
        self.assertTrue(gate.entered.wait(5))
        started = time.monotonic()
        self.assertDenied(self.read_note(core=core), RESOURCE_UNAVAILABLE)
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        a.join(self)

    def test_N9_login_discovery_and_note_reads_share_the_same_directory_slot_and_cap(self):
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        b = self.bg(lambda: self.read_note())
        time.sleep(0.3)
        self.assertEqual(len(self.cli.specs), 1)  # the note read waits behind the discovery on /syn/d1
        gate.release.set()
        self.assertTriple(a.join(self), ("found", "none", "none"))
        self.assertTriple(b.join(self), OK)


class LeakSweep(NoteCase):
    """N8: the whole-item JSON never leaves the adapter; only the selected note reaches its own value field."""

    UNSELECTED = ("USERNAME", "EMAIL", "PASSWORD", "TOTP", "CUSTOM", "TITLE", "ATTACH", "STDERR")

    def drive(self):
        """One call per kind of outcome; every unselected sentinel is present in the fake's data."""
        self.selected_ok = True
        item = self.item
        item.extra_fields = [{"name": "note", "content": {"Text": SENT.CUSTOM}}, {"name": "otp", "content": {"Totp": SENT.TOTP}}]
        out = [self.read_note()]
        item.note = ""
        out.append(self.read_note())  # empty builtin, custom `note` field present
        item.note = SENT.NOTE
        login = FakeItem("L-1", item_type="login")
        self.work.append(login)
        out.append(self.read_note(item_id="L-1"))  # wrong type, carries login secrets
        foreign = self.doc()
        foreign["item"]["share_id"] = "S-9"
        for fault in (
            Fault(stdout=note_fixtures.render(foreign)),
            Fault(stdout=note_fixtures.render(self.doc()).replace(b'"Note": null', b'"Note": null, "Note": null')),
            Fault(stdout=note_fixtures.render(self.doc()) + b"trailing " + SENT.PASSWORD.encode()),
            Fault(exit_code=1, stderr=("FAKE_OTHER_FAILURE %s\n" % SENT.STDERR).encode(), stdout=note_fixtures.render(self.doc())),
            Fault(oversize=True), Fault(termination="timeout", stdout=note_fixtures.render(self.doc())),
            Fault(raises=RuntimeError(note_fixtures.render(self.doc()).decode())),
            Fault(contained=False, stdout=b"{" + SENT.TITLE.encode()),
        ):
            self.cli.queue(fault)
            out.append(self.read_note())
        self.cli.session_state = "unknown"
        out.append(self.read_note())
        self.cli.session_state = "ready"
        out.append(self.read_note(reason="REASON-SENTINEL " + SENT.TOTP))
        return out

    def test_N8_unselected_sentinels_are_absent_from_receipts_logs_argv_and_reprs(self):
        receipts = self.drive()
        ok = [r for r in receipts if r["outcome"] == "ok"]
        self.assertEqual([r["value"] for r in ok], [SENT.NOTE, "", SENT.NOTE])
        names = self.UNSELECTED
        everything = {
            "receipts": json.dumps([{k: v for k, v in r.items() if k != "value"} for r in receipts]),
            "log": " ".join(r.getMessage() for r in self._log_handler.records),
            "argv": repr(self.cli.argvs), "specs": repr(self.cli.specs),
            "value fields": json.dumps([r.get("value") for r in receipts]),
        }
        for where, text in everything.items():
            for name in names:
                self.assertNotIn(getattr(SENT, name), text, (where, name))
            self.assertNotIn("REASON-SENTINEL", text, where)
        self.assertNotIn(SENT.NOTE, everything["receipts"] + everything["log"] + everything["argv"])
        for receipt in receipts:
            keys = {"schema", "operation", "outcome", "code", "next_action", "observed_at"}
            self.assertEqual(set(receipt), keys | ({"value"} if receipt["outcome"] == "ok" else set()))

    def test_N8_adapter_results_and_process_outcomes_carry_and_show_only_the_note(self):
        import dataclasses

        from protonpass_tools.contracts import PortRequest

        request = PortRequest(self.contract(), "note", EXE, "/syn/d1", "S-1", "I-2", "note.body", 1 << 20, 1 << 16, 5.0, "V-1")
        result = self.port.execute(request)
        self.assertEqual((result.completion, result.value, result.records, result.error_class),
                         ("qualified_success", SENT.NOTE, None, None))
        outcome = self.cli.run(self.cli.specs[0])
        shown = repr(result) + repr(outcome) + repr(request) + repr(self.cli.specs)
        for name in self.UNSELECTED + ("NOTE",):
            self.assertNotIn(getattr(SENT, name), shown, name)  # value and stdout have repr=False
        carried = json.dumps({k: v for k, v in dataclasses.asdict(result).items() if k != "value"})
        for name in self.UNSELECTED + ("NOTE",):
            self.assertNotIn(getattr(SENT, name), carried, name)

    def test_N8_the_shared_argv_guard_accepts_the_json_view_and_the_field_view_only_where_a_test_allows_it(self):
        # CHANGED (login-collision fix): the JSON view is the default for every read; the CLI's field mode is refused unless a test opts in
        from protonpass_tools.pass_cli import ProcessSpec
        from tests.support.fake_pass_cli import assert_safe_argv

        json_spec = ProcessSpec(JSON_VIEW, "/syn/d1", 10, 10, 1.0)
        assert_safe_argv(self, [json_spec])
        assert_safe_argv(self, [json_spec], allow_json_view=True)
        selector_spec = ProcessSpec((EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--field=password"), "/syn/d1", 10, 10, 1.0)
        with self.assertRaises(AssertionError):  # no product read may use the field mode
            assert_safe_argv(self, [selector_spec])
        assert_safe_argv(self, [selector_spec], allow_field_view=True)
        with self.assertRaises(AssertionError):  # the allowances never cover a view with neither form
            assert_safe_argv(self, [ProcessSpec((EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--show-secrets"),
                                                 "/syn/d1", 10, 10, 1.0)], allow_json_view=True, allow_field_view=True)

    def test_N8_no_component_retains_the_document_or_the_note_after_a_call(self):
        before = (set(vars(self.core)), set(vars(self.port)))
        self.note_ok()
        self.read_note(item_id="I-1")  # a wrong-type item as well
        self.assertEqual((set(vars(self.core)), set(vars(self.port))), before)
        retained = repr(vars(self.core)) + repr(vars(self.port))
        for name in self.UNSELECTED + ("NOTE",):
            self.assertNotIn(getattr(SENT, name), retained, name)
        self.assertEqual(set(vars(self.port)), {"_runner"})

    def test_N8_every_failed_result_carries_no_value_and_no_text(self):
        import dataclasses

        from protonpass_tools.contracts import PortRequest

        faults = (Fault(stdout=b"garbage\n"), Fault(exit_code=1, stderr=("X %s\n" % SENT.STDERR).encode()),
                  Fault(termination="timeout"), Fault(oversize=True), Fault(raises=RuntimeError(SENT.NOTE)),
                  Fault(stdout=note_fixtures.render(self.doc(FakeItem("I-2", item_type="login")))))
        request = PortRequest(self.contract(), "note", EXE, "/syn/d1", "S-1", "I-2", "note.body", 1 << 20, 1 << 16, 5.0, "V-1")
        for fault in faults:
            self.cli.queue(fault)
            result = self.port.execute(request)
            self.assertIsNone(result.value)
            blob = json.dumps(dataclasses.asdict(result), default=repr)
            for name in self.UNSELECTED + ("NOTE",):
                self.assertNotIn(getattr(SENT, name), blob, name)
            for name in self.UNSELECTED + ("NOTE",):
                self.assertNotIn(getattr(SENT, name), repr(result))


class AdapterBoundary(NoteCase):
    """The adapter builds only the JSON view for the note role and binds the returned item to the request."""

    def request(self, **over):
        from protonpass_tools.contracts import PortRequest

        fields = dict(contract=self.contract(), role="note", executable=EXE, session_directory="/syn/d1", share_id="S-1",
                      item_id="I-2", selector_id="note.body", stdout_budget=1 << 20, stderr_budget=1 << 16,
                      remaining_s=5.0, vault_id="V-1")
        fields.update(over)
        return PortRequest(**fields)

    def test_N3_the_adapter_refuses_a_request_its_contract_or_selector_does_not_allow_without_running_anything(self):
        for name, over in {
            "contract without read.note": dict(contract=self.contract(operations=frozenset({"discover", "read.login"}))),
            "selector is a login selector": dict(selector_id="login.password"), "selector missing": dict(selector_id=None),
            "item id missing": dict(item_id=None), "item id empty": dict(item_id=""), "item id not a string": dict(item_id=5),
            "share id empty": dict(share_id=""), "executable empty": dict(executable=""),
        }.items():
            with self.subTest(case=name):
                result = self.port.execute(self.request(**over))
                self.assertEqual((result.completion, result.termination, result.value), ("unclassified", "spawn_failed", None))
        self.assertEqual(self.cli.specs, [], "nothing may be run for a request the adapter refuses")

    def test_N3_without_a_bound_vault_id_the_returned_item_cannot_be_bound_and_is_not_delivered(self):
        for vault_id in (None, "", "V-2"):
            with self.subTest(vault_id=vault_id):
                result = self.port.execute(self.request(vault_id=vault_id))
                self.assertEqual((result.completion, result.value), ("scope_mismatch", None))

    def test_N3_the_returned_item_is_bound_to_the_requests_ids_not_to_the_configuration(self):
        for over in (dict(item_id="I-1"), dict(share_id="S-2"), dict(item_id="I-2 ")):
            with self.subTest(over=over):
                self.cli.queue(Fault())  # a normal answer for the same item, judged against a different request
                result = self.port.execute(self.request(**over))
                self.assertIsNone(result.value)
                self.assertNotEqual(result.completion, "qualified_success")


if __name__ == "__main__":
    unittest.main()
