"""Story 1.3: selected login read through the real core, adapter and fake CLI (design section 8)."""

import json
import threading
import time
import unittest

from tests.support import (
    DEL, DISABLED, EXE, FIELD_MISSING, INVALID, INVALID_REASON, OK, PERMISSION, RESOURCE_UNAVAILABLE, SCHEMA,
    SCOPE_DENIED, SCOPE_FAIL, SESSION, UPSTREAM, AdapterCase, two_vault_config,
)
from tests.support import note_fixtures
from tests.support.fake_pass_cli import SENT, FakeItem, Fault
from tests.test_discovery_faults import Background, ClockedPort, FakeClock, clocked

READ_KEYS = {"schema", "operation", "outcome", "code", "next_action", "observed_at", "value"}
VIEW = (EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--output=json")  # CHANGED (login-collision fix): was --field=password


class ReadCase(AdapterCase):
    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_read=("login.password", "login.username"), home_read=("login.email",)))
        self.core = self.make_core(contracts=(self.contract(),))
        self.item = self.work[0]  # I-1, a login item

    def set_password(self, value):
        self.item.values["password"] = value

    def assertDenied(self, receipt, expected):
        self.assertTriple(receipt, expected)
        self.assertNotIn("value", receipt)


class SelectedValue(ReadCase):
    """A4: the value is exactly what the CLI printed minus the single println LF."""

    def setUp(self):
        super().setUp()
        self.selected_ok = True

    def test_A4_value_is_byte_exact_for_awkward_values(self):
        values = [
            "plain", " leading", "trailing ", "  both  ", "has\rcr", "\r", "trailing-cr\r", "line1\nline2", "ends\n", "\n", "\n\n\n",
            "mixed \r\n crlf \r\n", "zażółć gęślą jaźń", "\U0001f511 key", "é (nfd)", "é (nfc)", "tab\there", "nul\x00inside",
            "'quotes' \"double\" `tick` $dollar \\back", "", "   ", "x" * 1000,
        ]
        for value in values:
            with self.subTest(value=repr(value)[:40]):
                self.set_password(value)
                receipt = self.read()
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], value)
                self.assertEqual(set(receipt), READ_KEYS)
                self.assertReceiptShape(receipt, "read.login")

    def test_A4_exact_argv_and_spec_for_a_read(self):
        self.read()
        self.assertEqual(self.cli.argvs, [VIEW])
        spec = self.cli.specs[0]
        self.assertEqual((spec.session_directory, spec.stdout_limit, spec.stderr_limit), ("/syn/d1", 1024 * 1024, 64 * 1024))  # CHANGED: item budget
        self.assertGreater(spec.timeout_s, 0)
        self.assertLessEqual(spec.timeout_s, 60.0)

    def test_A4_each_selector_uses_only_its_own_token_and_never_falls_back(self):
        for vault, item, field, token, expected in (
            ("work", "I-1", "login.password", "password", SENT.PASSWORD),
            ("work", "I-1", "login.username", "username", SENT.USERNAME),
            ("home", "I-4", "login.email", "email", SENT.EMAIL),
        ):
            with self.subTest(field=field):
                self.cli.specs.clear()
                self.selected_ok = True
                receipt = self.read(vault=vault, item_id=item, field=field)
                self.assertEqual(receipt["value"], expected)
                self.assertEqual(len(self.cli.specs), 1)
                self.assertEqual(self.cli.argvs[0][-1], "--output=json")  # CHANGED: the selector picks a key of the JSON, not a CLI token
                self.assertFalse([a for a in self.cli.argvs[0] if a.startswith("--field")], token)

    def test_A4_item_id_starting_with_a_dash_is_a_single_token_option(self):
        self.work.append(FakeItem("-rf", password="dash-item-pw"))
        self.work.append(FakeItem("--field=email", password="inject-pw"))
        for item_id, value in (("-rf", "dash-item-pw"), ("--field=email", "inject-pw")):
            with self.subTest(item_id=item_id):
                self.cli.specs.clear()
                receipt = self.read(item_id=item_id)
                self.assertEqual(receipt["value"], value)
                self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=" + item_id, "--output=json")])

    def test_A4_unusual_but_legal_item_ids(self):
        for item_id in ("with space", "uniçode", "a" * 512, "=/+base64==", "../x", "$(x)"):
            with self.subTest(item_id=item_id[:20]):
                self.work.append(FakeItem(item_id, password="ok-" + str(len(item_id))))
                receipt = self.read(item_id=item_id)
                self.assertEqual(receipt["value"], "ok-" + str(len(item_id)))

    def test_A4_value_at_the_selected_value_limit_is_delivered_one_byte_more_is_not(self):
        self.set_password("p" * (64 * 1024 - 1))  # plus the LF: exactly 64 KiB
        self.assertEqual(len(self.read()["value"]), 64 * 1024 - 1)
        self.set_password("p" * (64 * 1024))
        receipt = self.read()
        self.assertDenied(receipt, RESOURCE_UNAVAILABLE)

    def test_A4_value_appears_only_in_the_value_field(self):
        receipt = self.read()
        text = json.dumps({k: v for k, v in receipt.items() if k != "value"})
        self.assertNotIn(SENT.PASSWORD, text)
        self.assertNotIn(SENT.PASSWORD, repr(self.cli.specs))
        self.assertNotIn(SENT.PASSWORD, " ".join(r.getMessage() for r in self._log_handler.records))

    def test_A4_multibyte_value_limit_is_in_bytes(self):
        self.set_password("é" * (32 * 1024))  # 64 KiB of UTF-8 plus LF: one byte too many
        self.assertDenied(self.read(), RESOURCE_UNAVAILABLE)
        self.set_password("é" * (32 * 1024 - 1) + "x")  # exactly 64 KiB with the LF
        self.assertEqual(self.read()["value"][-1], "x")


class ScopeAndShape(ReadCase):
    """B1 and B2 for reads: refusals dispatch nothing."""

    def refused(self, expected, **kw):
        receipt = self.read(**kw)
        self.assertDenied(receipt, expected)
        self.assertEqual(self.cli.specs, [], kw)
        return receipt

    def test_B1_unconfigured_vault_and_field_not_in_read(self):
        receipt = self.refused(SCOPE_DENIED, vault="ghost-vault-sentinel")
        self.assertNotIn("ghost", json.dumps(receipt))
        self.refused(SCOPE_DENIED, vault="WORK")
        self.refused(SCOPE_DENIED, vault="V-1")
        self.refused(SCOPE_DENIED, vault="")
        self.refused(SCOPE_DENIED, vault="home", field="login.password")  # configured field of another vault
        self.refused(SCOPE_DENIED, vault="work", field="login.email")  # known selector, not enabled for this vault

    def test_B1_search_permission_is_not_read_permission_and_vice_versa(self):
        self.write_config(two_vault_config(work_read=(), work_search=True))
        self.refused(SCOPE_DENIED)
        self.write_config(two_vault_config(work_read=("login.password",), work_search=False))
        self.selected_ok = True
        self.assertTriple(self.read(), OK)  # read-only vault is readable without search

    def test_B1_scope_is_read_from_the_current_file(self):
        self.selected_ok = True
        self.assertTriple(self.read(), OK)
        self.cli.specs.clear()  # `refused` asserts zero dispatches from here on
        self.write_config(two_vault_config(work_read=("login.username",)))
        self.refused(SCOPE_DENIED, field="login.password")
        self.write_config(two_vault_config(work_read=("login.password",)))
        self.assertTriple(self.read(), OK)

    def test_B2_unknown_and_upstream_arguments(self):
        for extra in ({"share_id": "S-1"}, {"vault_id": "V-1"}, {"title": "Alpha"}, {"uri": "https://x.invalid"},
                      {"show_secrets": True}, {"mode": "enumerate"}, {"fields": ["login.password"]}, {"unknown": 1}):
            with self.subTest(extra=extra):
                self.refused(INVALID, **extra)

    def test_B2_notes_and_unknown_selectors_are_invalid_before_scope(self):
        for field in ("note.body", "note.text", "login.totp ", "login.url", "login", "password", "LOGIN.PASSWORD",
                      "login.password ", "", "custom.x", "login.password\n"):
            with self.subTest(field=field):
                self.refused(INVALID, field=field)

    def test_B2_wrong_json_types_and_null(self):
        for key in ("vault", "item_id", "field"):
            for value in (1, 1.5, True, False, None, ["x"], {"a": 1}, b"x"):
                with self.subTest(key=key, value=repr(value)):
                    self.refused(INVALID, **{key: value})

    def test_B2_missing_required_keys(self):
        for key in ("vault", "item_id", "field"):
            with self.subTest(missing=key):
                self.refused(INVALID, **{key: DEL})

    def test_B2_item_id_bounds_and_forbidden_characters(self):
        self.refused(INVALID, item_id="")
        self.refused(INVALID, item_id="x" * 513)
        self.refused(INVALID, item_id="é" * 257)
        self.refused(INVALID, item_id="bad\ud800")
        for ch in ("\x00", "\n", "\r", "\t", "\x7f", "\x85", chr(0x200B), chr(0x202E), chr(0xFEFF), chr(0x2028), chr(0x2029)):
            with self.subTest(char=hex(ord(ch))):
                self.refused(INVALID, item_id="I" + ch + "1")

    def test_B2_arguments_that_are_not_a_dict_and_oversize(self):
        for args in (None, [], "x", 5, ("a",)):
            self.assertTriple(self.call("read.login", args), INVALID)
        self.assertTriple(self.call("read.login", {"vault": "x" * 20000, "item_id": "I-1", "field": "login.password"}), INVALID)
        self.assertEqual(self.cli.specs, [])

    def test_B4_reason_is_validated_then_discarded_for_reads(self):
        for reason in ("", "x" * 257, "line\nbreak", "nul\x00", chr(0x200B), chr(0x2028), "c1\x85"):
            with self.subTest(reason=repr(reason)[:12]):
                self.refused(INVALID_REASON, reason=reason)
        self.refused(INVALID, reason=5)
        self.selected_ok = True
        receipt = self.read(reason="REASON-SENTINEL " + SENT.USERNAME)
        self.assertTriple(receipt, OK)
        self.assertEqual(len(self.cli.specs), 1)
        self.assertNotIn("REASON-SENTINEL", " ".join(" ".join(a) for a in self.cli.argvs))
        self.assertNotIn("REASON-SENTINEL", " ".join(r.getMessage() for r in self._log_handler.records))
        self.assertNotIn("REASON-SENTINEL", json.dumps({k: v for k, v in receipt.items() if k != "value"}))

    def test_B4_reason_does_not_widen_scope(self):
        self.refused(SCOPE_DENIED, field="login.email", reason="operator approved login.email")

    def test_disabled_read_without_eligible_backend(self):
        for core in (self.make_core(host_identity=None), self.make_core(port=None),
                     self.make_core(contracts=(self.contract(operations=frozenset({"discover"})),)),
                     self.make_core(contracts=(self.contract(selector_map={"login.username": "username"}),)),
                     self.make_core(contracts=(self.contract(), self.contract(contract_id="other-v0")))):
            receipt = self.read(core=core)
            self.assertDenied(receipt, DISABLED)
            self.assertNotIn("coverage", receipt)
        self.assertEqual(self.cli.specs, [])


class Unresolved(ReadCase):
    """D2: nothing selects another item, field or selector."""

    def test_D2_item_of_another_share_is_field_missing_with_no_fallback(self):
        receipt = self.read(item_id="I-4")  # belongs to the home share, requested through the work key
        self.assertDenied(receipt, FIELD_MISSING)
        self.assertEqual(self.cli.argvs, [VIEW[:4] + ("--item-id=I-4", "--output=json")])

    def test_D2_unknown_item_missing_field_and_wrong_type(self):
        # CHANGED (login-collision fix): a login whose builtin key is absent/null is a malformed document (schema_mismatch), no longer
        # the CLI's own "field missing" error; a wrong-type item, an unknown id and a title are still field_missing
        self.item.values["password"] = None
        self.work.append(FakeItem("N-1", item_type="note"))
        for item_id, expected in (("I-1", SCHEMA), ("N-1", FIELD_MISSING), ("nope", FIELD_MISSING), ("Alpha", FIELD_MISSING)):
            with self.subTest(item_id=item_id):  # a title is not an id: no title fallback
                self.cli.specs.clear()
                self.assertDenied(self.read(item_id=item_id), expected)
                self.assertEqual(len(self.cli.specs), 1, "one dispatch, no retry, no other selector")

    def test_D2_missing_field_does_not_fall_back_to_another_selector(self):
        self.item.values["password"] = None
        self.assertDenied(self.read(), SCHEMA)
        self.assertEqual([a[-1] for a in self.cli.argvs], ["--output=json"])


class SelectedItemJson(ReadCase):
    """Login-collision fix. Upstream field mode (`--field`) resolves custom (extra) fields BEFORE the builtin login fields, first
    case-insensitive name match, and other item types expose a `password` too (source analysis of the 2.6.0 tag, not proved for the
    installed binary). So a login read now uses the one selected item's JSON (same validation as a note read): schema, then the
    id/share/vault identity, then the type `Login`, then ONLY the requested builtin key of the Login payload. Nothing is read by
    custom-field name and an empty builtin stays empty. Harness only: this proves the adapter against official-shaped fixtures, not the binary."""

    ALLOW_JSON_VIEW = True
    JSON_VIEW = (EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--output=json")
    COLLISION = "COLLISION-SECRET-4f2a"

    def doc(self, item=None):
        return note_fixtures.item_details(item or self.item, "S-1", "V-1")

    def serve(self, mutate=None, raw=None, **fault):
        if raw is None:
            doc = self.doc()
            if mutate is not None:
                mutate(doc)
            raw = note_fixtures.render(doc)
        self.cli.queue(Fault(stdout=raw, **fault))

    def served(self, expected, mutate=None, raw=None, item_id="I-1", field="login.password", **fault):
        self.serve(mutate, raw, **fault)
        before = len(self.cli.specs)
        receipt = self.read(item_id=item_id, field=field)
        self.assertEqual(len(self.cli.specs), before + 1, "exactly one dispatch, no retry, no other path")
        self.assertDenied(receipt, expected)
        for planted in (self.COLLISION, "WIFI-SECRET-77", "OTHER-TYPE-SECRET"):
            self.assertNotIn(planted, json.dumps(receipt))
        return receipt

    def delivered(self, **kw):
        self.selected_ok = True
        return self.read(**kw)

    def test_a_login_read_is_one_selected_item_json_view_and_never_a_field_view(self):
        receipt = self.delivered()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], SENT.PASSWORD)
        self.assertEqual(self.cli.argvs, [self.JSON_VIEW])
        spec = self.cli.specs[0]
        self.assertEqual((spec.session_directory, spec.stdout_limit, spec.stderr_limit), ("/syn/d1", 1024 * 1024, 64 * 1024))
        self.assertFalse([a for a in self.cli.argvs[0] if a.startswith("--field")])

    def test_each_login_selector_reads_only_its_own_builtin_key_and_a_same_named_custom_field_never_shadows_it(self):
        for vault, item_id, field, key, expected in (
            ("work", "I-1", "login.password", "password", SENT.PASSWORD),
            ("work", "I-1", "login.username", "username", SENT.USERNAME),
            ("home", "I-4", "login.email", "email", SENT.EMAIL),
        ):
            with self.subTest(field=field):
                item = next(i for i in self.cli.shares["S-1" if vault == "work" else "S-2"][1] if i.id == item_id)
                # custom fields named like the key in several spellings come FIRST in the list, as the upstream resolver would see them
                item.extra_fields[:0] = [{"name": n, "content": {"Text": self.COLLISION}} for n in (key, key.upper(), key.title(), "login." + key)]
                self.cli.specs.clear()
                receipt = self.delivered(vault=vault, item_id=item_id, field=field)
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], expected)
                self.assertEqual(len(self.cli.specs), 1)
                self.assertNotIn(self.COLLISION, json.dumps(receipt))

    def test_a_custom_field_of_every_kind_named_password_never_shadows_the_builtin(self):
        for kind, value in (("Text", self.COLLISION), ("Hidden", self.COLLISION), ("Totp", self.COLLISION), ("Timestamp", 7)):
            with self.subTest(kind=kind):
                self.item.extra_fields[:0] = [{"name": "password", "content": {kind: value}}]
                self.assertEqual(self.delivered()["value"], SENT.PASSWORD)

    def test_an_empty_builtin_password_stays_empty_and_never_falls_back_to_a_custom_field(self):
        self.set_password("")
        self.item.extra_fields[:0] = [{"name": "password", "content": {"Text": self.COLLISION}}]
        receipt = self.delivered()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], "")
        self.assertNotIn(self.COLLISION, json.dumps(receipt))

    def test_value_is_byte_exact_for_awkward_values(self):
        for value in ("plain", " lead", "trail ", "cr\r", "\r\n", "line1\nline2", "ends\n", "\n", "zażółć", "\U0001f511 key", "é (nfd)",
                      "nul\x00inside", "'q' \"d\" `t` $d \\b", "", "   ", "x" * 1000, '{"password": "json-looking"}'):
            with self.subTest(value=repr(value)[:30]):
                self.set_password(value)
                receipt = self.delivered()
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], value)
                self.assertEqual(set(receipt), READ_KEYS)
                self.assertReceiptShape(receipt, "read.login")

    def test_a_trashed_login_passes_validation_as_before(self):
        self.item.state = "Trashed"
        self.assertEqual(self.delivered()["value"], SENT.PASSWORD)

    def test_an_item_of_another_type_is_field_missing_even_if_it_exposes_a_password_or_a_password_named_custom_field(self):
        wifi = {"Wifi": {"ssid": "net", "password": "WIFI-SECRET-77", "security": "WPA2"}}
        for name, payload in {"wifi with a password": wifi, "note": {"Note": None}, "alias": {"Alias": {}},
                              "credit card": {"CreditCard": {"number": "OTHER-TYPE-SECRET", "password": "OTHER-TYPE-SECRET"}},
                              "identity": {"Identity": {"password": "OTHER-TYPE-SECRET"}},
                              "ssh key": {"SshKey": {"private_key": "OTHER-TYPE-SECRET"}},
                              "custom item": {"Custom": {"sections": [{"section_name": "s", "section_fields": [
                                  {"name": "password", "content": {"Text": "OTHER-TYPE-SECRET"}}]}]}}}.items():
            def as_other(doc, payload=payload):
                doc["item"]["content"]["content"] = payload
                doc["item"]["content"]["extra_fields"].insert(0, {"name": "password", "content": {"Text": self.COLLISION}})

            with self.subTest(case=name):
                self.served(FIELD_MISSING, as_other)

    def test_real_items_of_other_types_that_expose_a_password_are_field_missing_not_their_password(self):
        # Not scripted documents: real fake-CLI items. The fake models the upstream resolver, under which a WiFi item answers `password`.
        self.work.append(FakeItem("W-1", item_type="wifi", password="WIFI-SECRET-77"))
        self.work.append(FakeItem("N-1", item_type="note", password="OTHER-TYPE-SECRET"))
        self.work.append(FakeItem("A-1", item_type="alias", password="OTHER-TYPE-SECRET"))
        for item_id in ("W-1", "N-1", "A-1"):
            with self.subTest(item_id=item_id):
                self.cli.specs.clear()
                receipt = self.read(item_id=item_id)
                self.assertDenied(receipt, FIELD_MISSING)
                self.assertEqual(len(self.cli.specs), 1)
                self.assertNotIn("WIFI-SECRET", json.dumps(receipt))
                self.assertNotIn("OTHER-TYPE", json.dumps(receipt))

    def test_a_returned_item_with_another_identity_is_a_scope_failure_judged_before_the_type(self):
        for name, mutate in {
            "item id": lambda d: d["item"].__setitem__("id", "I-9"),
            "share id": lambda d: d["item"].__setitem__("share_id", "S-9"),
            "vault id": lambda d: d["item"].__setitem__("vault_id", "V-9"),
            "the other configured share": lambda d: d["item"].__setitem__("share_id", "S-2"),
            "id case": lambda d: d["item"].__setitem__("id", "i-1"),
            "id padded": lambda d: d["item"].__setitem__("id", "I-1 "),
        }.items():
            with self.subTest(case=name):
                self.served(SCOPE_FAIL, mutate)

            def foreign_wifi(doc, mutate=mutate):
                mutate(doc)
                doc["item"]["content"]["content"] = {"Wifi": {"password": "WIFI-SECRET-77"}}

            with self.subTest(case=name + ", foreign and another type"):
                self.served(SCOPE_FAIL, foreign_wifi)

    def test_a_missing_or_malformed_builtin_key_is_a_schema_failure_and_never_a_fallback(self):
        def payload(doc):
            return doc["item"]["content"]["content"]["Login"]

        for name, mutate in {
            "key absent": lambda d: payload(d).pop("password"),
            "key null": lambda d: payload(d).__setitem__("password", None),
            "key number": lambda d: payload(d).__setitem__("password", 5),
            "key list": lambda d: payload(d).__setitem__("password", ["x"]),
            "key object": lambda d: payload(d).__setitem__("password", {"v": "x"}),
            "key bool": lambda d: payload(d).__setitem__("password", False),
            "only a differently cased key": lambda d: payload(d).__setitem__("Password", payload(d).pop("password")),
            "payload null": lambda d: d["item"]["content"]["content"].__setitem__("Login", None),
            "payload list": lambda d: d["item"]["content"]["content"].__setitem__("Login", []),
            "payload string": lambda d: d["item"]["content"]["content"].__setitem__("Login", "x"),
            "payload empty": lambda d: d["item"]["content"]["content"].__setitem__("Login", {}),
        }.items():
            def with_collision(doc, mutate=mutate):
                mutate(doc)
                doc["item"]["content"]["extra_fields"].insert(0, {"name": "password", "content": {"Text": self.COLLISION}})

            with self.subTest(case=name):
                self.served(SCHEMA, with_collision)

    def test_ill_formed_documents_are_schema_failures_with_no_value_and_one_dispatch(self):
        good = note_fixtures.render(self.doc())
        for name, raw in {
            "not json": b"nope\n", "empty": b"", "no trailing LF": good[:-1], "two LF": good + b"\n", "trailing data": good + b"{}\n",
            "invalid utf-8": good.replace(b"Alpha", b"\xff\xfe"), "duplicate key": good.replace(b'"state": "Active"', b'"state": "Active", "state": "Active"'),
            "NaN": good.replace(b'"attachments": [', b'"x": NaN, "attachments": ['), "float": good.replace(b'"flags": []', b'"flags": [1.5]'),
            "array top": b"[]\n", "string top": b'"x"\n',
        }.items():
            with self.subTest(case=name):
                self.served(SCHEMA, raw=raw)

    def test_unknown_or_ill_formed_content_variants_are_schema_failures(self):
        for name, content in {"unknown variant": {"Passkey": {}}, "two variants": {"Login": {"password": "x"}, "Note": None},
                              "no variant": {}, "variant lower case": {"login": {"password": "x"}}, "not an object": "Login",
                              "null": None, "list": []}.items():
            with self.subTest(case=name):
                self.served(SCHEMA, lambda d, c=content: d["item"]["content"].__setitem__("content", c))

    def test_text_encoding_inside_the_json(self):
        pair = b'"password": "\\ud83d\\ude00"'  # a valid surrogate pair escape is one character
        raw = note_fixtures.render(self.doc()).replace(b'"password": "%s"' % SENT.PASSWORD.encode(), pair)
        self.assertIn(pair, raw)
        self.selected_ok = True
        self.serve(raw=raw)
        self.assertEqual(self.read()["value"], "\U0001f600")
        lone = raw.replace(pair, b'"password": "\\ud800"')  # a lone surrogate is not representable as strict UTF-8
        self.served(SCHEMA, raw=lone)

    def test_the_value_limit_is_unchanged_65535_bytes_delivered_and_one_more_is_not(self):
        self.set_password("p" * (64 * 1024 - 1))
        self.assertEqual(len(self.delivered()["value"]), 64 * 1024 - 1)
        self.set_password("p" * (64 * 1024))
        self.assertDenied(self.read(), RESOURCE_UNAVAILABLE)
        self.set_password("é" * (32 * 1024))
        self.assertDenied(self.read(), RESOURCE_UNAVAILABLE)  # bytes, not characters
        self.set_password("é" * (32 * 1024 - 1) + "x")
        self.assertEqual(self.delivered()["value"][-1], "x")

    def test_a_document_over_the_item_budget_is_a_resource_limit_with_no_value(self):
        self.cli.queue(Fault(oversize=True))
        self.assertDenied(self.read(), RESOURCE_UNAVAILABLE)

    def test_unselected_item_content_never_leaves(self):
        # title, note, totp, custom, attachment and every other login key are sentinels in the document (checked again by tearDown)
        receipt = self.delivered()
        text = json.dumps({k: v for k, v in receipt.items() if k != "value"})
        for sentinel in (SENT.TITLE, SENT.NOTE, SENT.TOTP, SENT.CUSTOM, SENT.ATTACH, SENT.USERNAME, SENT.EMAIL):
            self.assertNotIn(sentinel, text)
            self.assertNotIn(sentinel, " ".join(r.getMessage() for r in self._log_handler.records))
            self.assertNotIn(sentinel, repr(self.cli.specs))

    def test_failures_carry_no_payload_in_receipts_or_logs(self):
        for raw in (b"{" + SENT.PASSWORD.encode() + b"\n", note_fixtures.render(self.doc()).replace(b'"id": "I-1"', b'"id": "I-9"')):
            self.cli.queue(Fault(stdout=raw))
            receipt = self.read()
            self.assertNotIn("value", receipt)
            self.assertNotIn(SENT.PASSWORD, json.dumps(receipt))
            self.assertNotIn(SENT.PASSWORD, " ".join(r.getMessage() for r in self._log_handler.records))

    def test_process_failures_stay_as_before_and_are_never_retried_on_another_path(self):
        for fault, expected in ((Fault(exit_code=1, stdout=b""), UPSTREAM), (Fault(termination="timeout"), RESOURCE_UNAVAILABLE),
                                (Fault(termination="spawn_failed"), UPSTREAM)):
            with self.subTest(expected=expected):
                self.cli.specs.clear()
                self.cli.queue(fault)
                self.assertDenied(self.read(), expected)
                self.assertEqual(self.cli.argvs, [self.JSON_VIEW])

    def test_an_item_id_starting_with_a_dash_is_still_a_single_token_option_on_the_json_view(self):
        self.work.append(FakeItem("-rf", password="dash-item-pw"))
        self.work.append(FakeItem("--output=json", password="inject-pw"))
        for item_id, value in (("-rf", "dash-item-pw"), ("--output=json", "inject-pw")):
            with self.subTest(item_id=item_id):
                self.cli.specs.clear()
                self.selected_ok = True
                self.serve(raw=note_fixtures.render(note_fixtures.item_details(next(i for i in self.work if i.id == item_id), "S-1", "V-1")))
                self.assertEqual(self.read(item_id=item_id)["value"], value)
                self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=" + item_id, "--output=json")])

    def test_scripted_port_results_for_a_login_read_follow_the_json_accounting(self):
        from protonpass_tools.contracts import PortResult

        class Scripted:
            def __init__(self, result):
                self.result, self.requests = result, []

            def execute(self, request):
                self.requests.append(request)
                return self.result

        def run(result):
            port = Scripted(result)
            self.selected_ok = True
            return self.read(core=self.make_core(port=port, contracts=(self.contract(),))), port

        ok = dict(completion="qualified_success", termination="exited", contained=True, consumed_stderr=0)
        receipt, port = run(PortResult(consumed_stdout=len("pw") + 2, value="pw", **ok))
        self.assertTriple(receipt, OK)
        request = port.requests[0]
        self.assertEqual((request.role, request.selector_id, request.vault_id, request.stdout_budget),
                         ("read", "login.password", "V-1", 1024 * 1024))
        # a value spelled as a JSON string literal consumed at least its bytes plus the two quotes; the old field framing (+1 LF) cannot be a JSON read
        self.assertDenied(run(PortResult(consumed_stdout=len("pw") + 1, value="pw", **ok))[0], SCHEMA)
        self.assertDenied(run(PortResult(consumed_stdout=1, value="pw", **ok))[0], SCHEMA)
        for completion, expected in (("unresolved", FIELD_MISSING), ("scope_mismatch", SCOPE_FAIL), ("malformed", SCHEMA)):
            result = PortResult(completion, "exited", True, 10, 0)
            self.assertDenied(run(result)[0], expected)


class Sessions(ReadCase):
    """E1, E2, E3 for reads."""

    def test_E1_locked_and_expired(self):
        for state in ("locked", "expired"):
            with self.subTest(state=state):
                self.cli.session_state = state
                self.assertDenied(self.read(), SESSION)
        self.assertEqual(len(self.cli.specs), 2)

    def test_E2_unknown_session_is_upstream_and_stderr_stays_out(self):
        self.cli.session_state = "unknown"
        receipt = self.read()
        self.assertDenied(receipt, UPSTREAM)
        self.assertNotIn(SENT.STDERR, json.dumps(receipt))

    def test_permission_and_other_classes(self):
        self.cli.queue(Fault(exit_code=1, stderr=b"FAKE_PERMISSION_DENIED\n"))
        self.assertDenied(self.read(), PERMISSION)
        self.cli.queue(Fault(exit_code=1, stderr=b"FAKE_OTHER_FAILURE\n"))
        self.assertDenied(self.read(), UPSTREAM)

    def test_E3_reads_only_ever_run_item_view(self):
        self.selected_ok = True
        self.read()
        self.cli.session_state = "locked"
        self.read()
        self.cli.session_state = "unknown"
        self.read()
        for argv in self.cli.argvs:
            self.assertEqual(argv[1:3], ("item", "view"))
            self.assertEqual(len(argv), 6)
        self.assertEqual(len(self.cli.specs), 3)  # no unlock, renew, login or retry between them


class PortResults(ReadCase):
    """I1: limit, timeout, spawn_failed and containment, with and without validated output."""

    def test_I1_limit_and_timeout_deliver_nothing_even_if_the_output_looks_valid(self):
        good = (SENT.PASSWORD + "\n").encode()
        for name, fault in {
            "limit": Fault(termination="limit", stdout=good),
            "timeout": Fault(termination="timeout", stdout=good),
            "oversize stdout": Fault(oversize=True),
            "oversize stderr": Fault(stderr=b"e" * (64 * 1024 + 1)),
        }.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                self.assertDenied(self.read(), RESOURCE_UNAVAILABLE)

    def test_I1_spawn_failure_and_runner_exception_are_upstream(self):
        self.cli.queue(Fault(termination="spawn_failed"))
        self.assertDenied(self.read(), UPSTREAM)
        self.cli.queue(Fault(raises=RuntimeError("EXC-SENTINEL " + SENT.PASSWORD)))
        receipt = self.read()
        self.assertDenied(receipt, UPSTREAM)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))

    def test_I1_malformed_and_unclassified_output(self):
        for fault, expected in (
            (Fault(stdout=b"no-delimiter"), SCHEMA),
            (Fault(stdout=b""), SCHEMA),
            (Fault(stdout=b"\xff\xfe\n"), SCHEMA),
            (Fault(exit_code=7, stderr=b"???"), UPSTREAM),
            (Fault(exit_code=1, stderr=b"FAKE_SESSION_LOCKED"), UPSTREAM),  # not the exact line: unclassified
        ):
            with self.subTest(fault=fault.stdout or fault.stderr):
                self.cli.queue(fault)
                self.assertDenied(self.read(), expected)

    def test_I1_contained_false_with_validated_output_still_delivers_the_value(self):
        # companion section 5: a selected read whose own process exited within limits and fully validated
        self.selected_ok = True
        self.cli.queue(Fault(contained=False))
        receipt = self.read()
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], SENT.PASSWORD)

    def test_I1_contained_false_without_validated_output_is_upstream(self):
        for fault in (Fault(contained=False, stdout=b"garbage"), Fault(contained=False, termination="timeout"),
                      Fault(contained=False, termination="limit", stdout=b"v\n"), Fault(contained=False, oversize=True),
                      Fault(contained=False, exit_code=1, stderr=b"FAKE_SESSION_LOCKED\n"),
                      Fault(contained=False, termination="spawn_failed")):
            with self.subTest(fault=fault.termination or "x"):
                self.cli.queue(fault)
                self.assertDenied(self.read(), UPSTREAM)

    def test_I1_nothing_is_retried(self):
        for fault in (Fault(termination="timeout"), Fault(stdout=b"garbage"), Fault(termination="spawn_failed")):
            self.cli.specs.clear()
            self.cli.queue(fault)
            self.read()
            self.assertEqual(len(self.cli.specs), 1)

    def test_I1_the_core_never_exposes_a_value_from_a_non_success_port_result(self):
        from protonpass_tools.contracts import PortResult

        class Lying:
            def __init__(self, result):
                self.result = result

            def execute(self, request):
                return self.result

        for result in (
            PortResult("malformed", "exited", True, 1, 0, value=SENT.PASSWORD),
            PortResult("unclassified", "exited", True, 1, 0, value=SENT.PASSWORD),
            PortResult("qualified_success", "limit", True, 1, 0, value=SENT.PASSWORD),
            PortResult("qualified_success", "timeout", True, 1, 0, value=SENT.PASSWORD),
            PortResult("qualified_error", "exited", True, 1, 0, "session_locked", value=SENT.PASSWORD),
            PortResult("qualified_success", "exited", True, 10 ** 9, 0, value=SENT.PASSWORD),  # beyond its own budget
            PortResult("qualified_success", "exited", True, 1, 0, value=None),
            PortResult("qualified_success", "exited", True, 1, 0, value=5),
        ):
            with self.subTest(result=result.completion + "/" + result.termination):
                receipt = self.read(core=self.make_core(port=Lying(result), contracts=(self.contract(),)))
                self.assertNotIn("value", receipt)
                self.assertNotEqual(receipt["outcome"], "ok")

    def scripted(self, result):
        from tests.support import ScriptedPort

        return self.read(core=self.make_core(port=ScriptedPort(result), contracts=(self.contract(),)))

    def test_I1_the_core_rechecks_stderr_and_value_size_against_its_own_budgets(self):
        from protonpass_tools.contracts import PortResult

        for name, result in {
            "stderr over budget": PortResult("qualified_success", "exited", True, 5, 64 * 1024 + 1, value=SENT.PASSWORD),
            "value larger than the stdout budget": PortResult("qualified_success", "exited", True, 1, 0, value="p" * (64 * 1024)),
            "multibyte value larger than the budget": PortResult("qualified_success", "exited", True, 1, 0, value="é" * (32 * 1024)),
        }.items():
            with self.subTest(case=name):
                receipt = self.scripted(result)
                self.assertDenied(receipt, RESOURCE_UNAVAILABLE)
        self.selected_ok = True
        # CHANGED: the value's literal in the JSON takes its bytes plus two quotes; exactly at the value cap and the stderr budget is within them
        exact = PortResult("qualified_success", "exited", True, 64 * 1024 + 1, 64 * 1024, value="p" * (64 * 1024 - 1))
        self.assertEqual(len(self.scripted(exact)["value"]), 64 * 1024 - 1)

    def test_I1_a_port_that_returns_garbage_is_upstream_unavailable_and_exposes_no_value(self):
        from protonpass_tools.contracts import PortResult

        def good(**over):
            fields = dict(completion="qualified_success", termination="exited", contained=True, consumed_stdout=5,
                          consumed_stderr=0, value=SENT.PASSWORD)
            fields.update(over)
            return PortResult(**fields)

        for name, bad in {
            "none": None, "string": SENT.PASSWORD, "dict": {"value": SENT.PASSWORD}, "object": object(),
            "negative stdout": good(consumed_stdout=-1), "negative stderr": good(consumed_stderr=-1),
            "none stdout": good(consumed_stdout=None), "float stderr": good(consumed_stderr=0.0),
            "bool stdout": good(consumed_stdout=True), "non-bool contained": good(contained=1),
            "none contained": good(contained=None),
        }.items():
            with self.subTest(case=name):
                receipt = self.scripted(bad)
                self.assertDenied(receipt, UPSTREAM)
                self.assertNotIn(SENT.PASSWORD, json.dumps(receipt))

    def test_I1_a_port_that_raises_is_upstream_without_text(self):
        class Raising:
            def execute(self, request):
                raise RuntimeError("EXC-SENTINEL")

        receipt = self.read(core=self.make_core(port=Raising(), contracts=(self.contract(),)))
        self.assertDenied(receipt, UPSTREAM)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))


def read_result(value, consumed=None, **over):
    """A qualified read result; consumed defaults to the least a JSON string literal can take: UTF-8 bytes of the value plus two quotes
    (CHANGED by the login-collision fix: it was the bytes plus one LF of the field framing)."""
    from protonpass_tools.contracts import PortResult

    fields = dict(completion="qualified_success", termination="exited", contained=True,
                  consumed_stdout=len(value.encode("utf-8", "surrogatepass")) + 2 if consumed is None else consumed,
                  consumed_stderr=0, value=value)
    fields.update(over)
    return PortResult(**fields)


class Deadline(ReadCase):
    """The call deadline binds after the port returns: a late payload is never delivered (port-seam fault
    injection with a mocked monotonic clock; not a claim about what the real CLI parser can produce)."""

    def run_with(self, result, advance, step=0.0):
        clock = FakeClock(step=step)
        port = ClockedPort(clock, [result], [advance])
        core = self.make_core(port=port, contracts=(self.contract(),))
        with clocked(clock):
            receipt = self.read(core=core)
        return receipt, port

    def test_I1_a_late_fully_qualified_read_delivers_nothing(self):
        receipt, port = self.run_with(read_result(SENT.PASSWORD), 61.0)
        self.assertDenied(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(len(port.requests), 1)

    def test_I1_the_deadline_is_exclusive_at_remaining_zero(self):
        self.selected_ok = True
        receipt, _ = self.run_with(read_result(SENT.PASSWORD), 59.999)
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], SENT.PASSWORD)
        self.assertDenied(self.run_with(read_result(SENT.PASSWORD), 60.0)[0], RESOURCE_UNAVAILABLE)

    def test_I1_a_late_read_that_also_lost_containment_keeps_the_containment_precedence(self):
        receipt, _ = self.run_with(read_result(SENT.PASSWORD, contained=False), 61.0)
        self.assertDenied(receipt, UPSTREAM)

    def test_I1_a_non_positive_remaining_time_is_never_dispatched(self):
        self.selected_ok = True  # on-time steps legitimately deliver the value
        for step in (15.0, 20.0, 25.0, 30.0):
            with self.subTest(step=step):
                _, port = self.run_with(read_result(SENT.PASSWORD), 0.0, step=step)
                if step < 30.0:
                    self.assertTrue(port.requests, "the read is dispatched while time remains")
                for request in port.requests:  # at step 30 the allowance is already 0: nothing may be dispatched
                    self.assertGreater(request.remaining_s, 0)
                    self.assertLessEqual(request.remaining_s, 60.0)

    def test_I1_an_already_expired_budget_is_refused_before_the_port(self):
        clock = FakeClock(step=0.0)
        port = ClockedPort(clock, [read_result(SENT.PASSWORD)], [])
        core = self.make_core(port=port, contracts=(self.contract(),))
        clock.now = 1000.0
        from protonpass_tools.contracts import Limits

        core = self.make_core(port=port, contracts=(self.contract(),), limits=Limits(wall_clock_s=0.0))
        with clocked(clock):
            receipt = self.read(core=core)
        self.assertDenied(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(port.requests, [])


class ValueFraming(ReadCase):
    """The core independently validates the selected value: strict UTF-8 and consumption >= UTF-8 bytes + 2 quotes (a JSON string
    literal; CHANGED by the login-collision fix from == bytes + 1 LF). Fault injection at the port seam; these values do not arise
    from the strict canonical parser."""

    def scripted(self, result):
        from tests.support import ScriptedPort

        return self.read(core=self.make_core(port=ScriptedPort(result), contracts=(self.contract(),)))

    def test_A4_exactly_framed_values_are_delivered_unchanged(self):
        self.selected_ok = True
        values = ["", "plain", "  spaced  ", "é" * 3, "zażółć 🔑", "in\nner\r\n", "\n", "\r", "zero​width", "﻿bom",
                  "nul\x00in", "p" * (64 * 1024 - 1), "é" * (32 * 1024 - 1) + "x"]
        for value in values:
            with self.subTest(value=repr(value)[:30]):
                receipt = self.scripted(read_result(value))
                self.assertTriple(receipt, OK)
                self.assertEqual(receipt["value"], value)

    def test_A4_a_fully_qualified_value_after_lost_containment_still_stands(self):
        self.selected_ok = True
        receipt = self.scripted(read_result("kept value", contained=False))
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["value"], "kept value")

    def test_I1_lone_surrogates_are_not_a_representable_value(self):
        for value in ("\ud800", "\udc00", "ok\ud800", "x\udc00y", "\ud83d" + "\ude00"):  # a UTF-16 pair as two lone halves is still unrepresentable
            with self.subTest(value=repr(value)):
                self.assertDenied(self.scripted(read_result(value, consumed=10)), SCHEMA)
                self.assertDenied(self.scripted(read_result(value, consumed=10, contained=False)), UPSTREAM)

    def test_I1_consumption_must_cover_the_utf8_bytes_plus_the_two_quotes(self):
        for case, value, consumed in (("longer than the literal needs (escapes, other keys)", "secret", 9),
                                      ("far longer but within the budget", "secret", 9000), ("empty value, just the quotes", "", 2)):
            with self.subTest(case=case):
                self.selected_ok = True
                self.assertTriple(self.scripted(read_result(value, consumed=consumed)), OK)
        for name, value, consumed in (
            ("zero consumption", "secret", 0), ("short by one", "secret", 7), ("the old field framing", "secret", 7),
            ("empty value without the quotes", "", 0), ("empty value one byte", "", 1),
            ("multibyte counted as characters", "ééé", 4), ("multibyte counted as bytes with one quote", "ééé", 7),
        ):
            with self.subTest(case=name):
                receipt = self.scripted(read_result(value, consumed=consumed))
                self.assertDenied(receipt, SCHEMA)
                self.assertNotIn(value or "\0", json.dumps({k: v for k, v in receipt.items() if k != "value"}))
                self.assertDenied(self.scripted(read_result(value, consumed=consumed, contained=False)), UPSTREAM)

    def test_I1_over_budget_stays_resource_limit_before_framing_is_judged(self):
        self.assertDenied(self.scripted(read_result("p" * (64 * 1024), consumed=64 * 1024 + 1)), RESOURCE_UNAVAILABLE)
        self.assertDenied(self.scripted(read_result("é" * (32 * 1024), consumed=1)), RESOURCE_UNAVAILABLE)
        self.assertDenied(self.scripted(read_result("x", consumed=1024 * 1024 + 1)), RESOURCE_UNAVAILABLE)  # CHANGED: the item budget

    def test_I1_non_str_values_and_other_completions_remain_fail_closed(self):
        for value in (None, 5, b"secret", ["x"]):
            result = read_result("x", consumed=2)
            object.__setattr__(result, "value", value)
            self.assertDenied(self.scripted(result), SCHEMA)


class Concurrency(ReadCase):
    """D3, I2, I3 for reads. Fake concurrency only."""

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
        bg = Background(fn)
        self.threads.append(bg)
        return bg

    def set_dir(self, directory, **kw):
        self.write_config(two_vault_config(directory=directory, work_read=("login.password", "login.username"), **kw))

    def test_I3_read_on_a_new_directory_completes_while_the_old_directory_read_is_blocked(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.read())
        self.assertTrue(gate.entered.wait(5))
        self.set_dir("/syn/d2")
        b = self.read()
        self.assertTriple(b, OK)
        self.assertEqual(self.cli.specs[1].session_directory, "/syn/d2")
        self.assertTrue(a.thread.is_alive())
        self.set_dir("/syn/d1")
        c = self.bg(lambda: self.read())
        time.sleep(0.3)
        self.assertEqual(len(self.cli.specs), 2, "C waits behind A on the same declared directory")
        gate.release.set()
        self.assertTriple(a.join(self), OK)
        self.assertTriple(c.join(self), OK)
        self.assertEqual([s.session_directory for s in self.cli.specs], ["/syn/d1", "/syn/d2", "/syn/d1"])

    def test_D3_config_changes_while_waiting_for_the_slot_are_refused_before_the_port_call(self):
        cases = {
            "pair remapped": (lambda: self._remap(), SCOPE_DENIED),
            "field permission removed": (lambda: self.write_config(two_vault_config(work_read=("login.username",))), SCOPE_DENIED),
            "vault removed": (lambda: self._without_work(), SCOPE_DENIED),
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
                a = self.bg(lambda: self.read())
                self.assertTrue(gate.entered.wait(5))
                b = self.bg(lambda: self.read())  # waits for the /syn/d1 slot, bound to the old file
                time.sleep(0.2)
                change()
                gate.release.set()
                self.assertTriple(a.join(self), OK)
                refused = b.join(self)
                self.assertDenied(refused, expected)
                self.assertEqual(len(self.cli.specs), 1, "the waiting read must not reach the port")

    def _remap(self):
        cfg = two_vault_config(work_read=("login.password",))
        cfg["vaults"]["work"]["share_id"] = "S-9"
        self.write_config(cfg)

    def _without_work(self):
        cfg = two_vault_config(work_read=("login.password",))
        del cfg["vaults"]["work"]
        self.write_config(cfg)

    def test_I2_fifth_concurrent_read_is_refused_and_slots_are_released_afterwards(self):
        gate = self.cli.gate_call(0)
        calls = [self.bg(lambda: self.read())]
        self.assertTrue(gate.entered.wait(5))
        calls += [self.bg(lambda: self.read()) for _ in range(3)]
        time.sleep(0.3)
        receipt = self.read()
        self.assertDenied(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        for call in calls:
            self.assertTriple(call.join(self), OK)
        self.assertTriple(self.read(), OK)

    def test_I2_slot_wait_expiry_for_a_read(self):
        from protonpass_tools.contracts import Limits

        core = self.make_core(limits=Limits(wall_clock_s=0.4), contracts=(self.contract(),))
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.read(core=core))
        self.assertTrue(gate.entered.wait(5))
        started = time.monotonic()
        self.assertDenied(self.read(core=core), RESOURCE_UNAVAILABLE)
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        a.join(self)

    def test_discovery_and_read_share_the_same_directory_slot_and_cap(self):
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        b = self.bg(lambda: self.read())
        time.sleep(0.3)
        self.assertEqual(len(self.cli.specs), 1)  # the read waits behind the discovery on /syn/d1
        gate.release.set()
        self.assertTriple(a.join(self), ("found", "none", "none"))
        self.assertTriple(b.join(self), OK)


if __name__ == "__main__":
    unittest.main()
