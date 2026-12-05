"""Browser login fill, Core + adapter half (browser login fill): the `fill` operation over the fake community CLI.

HARNESS ONLY, synthetic data. The page and the browser are not involved here (tests/test_browser_fill.py): ``Core.call("fill", ...)``
receives the origin the handler read from the page and answers with the secrets for that handler's process only.
"""

import dataclasses
import json
import platform
import re
import sys
import time
import types
import unittest
from unittest import mock

from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.contracts import Limits
from protonpass_tools.core import MIN_OTP_VALIDITY_RANGE_S, MIN_OTP_VALIDITY_S, Core, check_min_otp_validity, load_config, url_origin
from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import EXE, FIELD_MISSING, SCOPE_DENIED, SCOPE_FAIL, UPSTREAM, HarnessCase, make_config
from tests.support.fake_community_cli import FakeCommunityCli, seed_login

PW = "SYNTHETIC-FILL-PASSWORD-7c2e"
SEED = "SYNTHETICFILLSEEDJBSWY3DPEHPK3PXP"
USER = "fill-user@example.invalid"
ORIGIN = "https://one.example.invalid"
NO_MATCH = ("not_found", "no_matching_login", "correct_request")
CHANGED = ("denied", "snapshot_changed", "none")
EXPIRING = ("unavailable", "otp_expiring", "none")
PERMISSION_DENIED = ("denied", "permission_denied", "contact_operator")
FIELD_MISSING = ("unavailable", "field_missing", "correct_request")
AMBIGUOUS = ("ambiguous", "none", "narrow_scope")
OK = ("ok", "none", "none")
SESSION = {"directory": "/syn/d1", "type": "user", "executable": EXE}


def vault(vault_id, share_id, **flags):
    return dict({"vault_id": vault_id, "share_id": share_id, "search": False, "titles": False, "read": []}, **flags)


def fill_login(share="S-1", item="L-1", **overrides):
    doc = seed_login(share, item, username=USER, email="", password=PW, urls=[ORIGIN, "https://two.example.invalid/login"],
                     totp="otpauth://totp/Synthetic:me?secret=" + SEED + "&digits=6", fields=[])
    doc.update(overrides)
    return doc


class UrlOrigin(unittest.TestCase):
    def test_exact_http_and_https_origins_with_a_canonical_port_and_nothing_else(self):
        good = {"https://Example.COM/login?x=1#y": "https://example.com", "https://example.com:443/": "https://example.com",
                "http://example.com:80": "http://example.com", "http://example.com:8080/a": "http://example.com:8080",
                "HTTP://A.example.com": "http://a.example.com", "https://[::1]:3000/": "https://[::1]:3000"}
        for value, origin in good.items():
            self.assertEqual(url_origin(value), origin, value)
        for value in ("example.com", "example.com:8443/x", "ftp://example.com", "null", "", "https://", "https:///a.com",
                      "never:https://example.com", "regex:https://example.com", "pattern:https://example.com",
                      "starts-with:https://example.com", "exact-host:https://example.com", "exact-url:https://example.com/a",
                      "rule-9:https://example.com", "https://u@example.invalid", "https://example.com\\@evil.example",
                      "https://example.com.", "https://exa mple.com", "https://example.com%2f", "https://bücher.example",
                      "https://example.com:0", "https://example.com:65536", "https://example.com:08080", "https://example.com:443:1",
                      "https://example.com:", None, 5, b"https://example.com"):
            self.assertIsNone(url_origin(value), value)

    def test_the_limits_are_inclusive_and_a_later_scheme_marker_is_data(self):
        pad = "x" * (2048 - len("https://a.example/"))
        self.assertEqual(url_origin("https://a.example/" + pad), "https://a.example")  # exactly 2048 characters
        self.assertIsNone(url_origin("https://a.example/" + pad + "x"))
        self.assertEqual(url_origin("https://a.example:65535"), "https://a.example:65535")
        self.assertIsNone(url_origin("https://a.example:65536"))
        self.assertEqual(url_origin("https://a.example/?next=http://b.example"), "https://a.example")
        self.assertIsNone(url_origin("https://a.example/caf\u00e9"), "the whole value must be ASCII, not only its host")

    def test_no_subdomain_and_no_www_guessing(self):
        self.assertNotEqual(url_origin("https://www.example.com"), url_origin("https://example.com"))
        self.assertNotEqual(url_origin("https://a.example.com"), url_origin("https://example.com"))


class FillCase(HarnessCase):
    WORK = {"fill": True, "fill_otp": True}
    HOME = {}

    def setUp(self):
        super().setUp()
        self.receipts = []
        self.cli = FakeCommunityCli(EXE)
        self.cli.add_vault("S-1", "V-1")
        self.cli.add_vault("S-2", "V-2")
        self.login = self.cli.add_item(fill_login())
        self.cli.add_item(fill_login("S-1", "L-2", name="Other", urls=["https://other.example.invalid"]))
        self.cli.add_item(seed_login("S-1", "N-1", type="note", urls=None))
        self.cli.add_item(fill_login("S-2", "X-1", name="Home one", urls=[ORIGIN]))
        self.configure()
        self.core = self.new_core()

    def configure(self, work=None, home=None):
        self.write_config(make_config({"work": vault("V-1", "S-1", **(self.WORK if work is None else work)),
                                       "home": vault("V-2", "S-2", **(self.HOME if home is None else home))}, session=SESSION))

    def new_core(self, runner=None, limits=None, **extra):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        return Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=cc.CommunityAdapter(runner or self.cli),
                    contracts=(contract,), **({} if limits is None else {"limits": limits}), **extra)

    def fill(self, origin=ORIGIN, vault="work", username=True, password=True, otp=False, **extra):
        args = {"origin": origin, "username": username, "password": password, "otp": otp}
        if vault is not None:
            args["vault"] = vault
        args.update(extra)
        receipt = self.core.call("fill", args)
        self.receipts.append(receipt)
        return receipt

    def verbs(self):
        return self.cli.verbs

    def tearDown(self):
        try:
            logs = " ".join(r.getMessage() for r in self._log_handler.records)
            argv = " ".join(" ".join(call[0]) for call in self.cli.calls)
            for secret in (PW, SEED, USER, "246810"):
                self.assertNotIn(secret, logs + argv, "a secret is in argv or a log record")
            for receipt in self.receipts:
                shown = json.loads(json.dumps(receipt))
                if receipt["outcome"] == "ok":
                    shown.pop("credentials")
                shown_text = json.dumps(shown)
                for secret in (PW, SEED, "246810"):
                    self.assertNotIn(secret, shown_text)
                if receipt["outcome"] != "ok":
                    self.assertNotIn("credentials", receipt)
        finally:
            super().tearDown()


class Selection(FillCase):
    def test_the_login_for_the_exact_origin_is_filled_from_one_get_and_the_receipt_holds_only_fixed_words_besides_the_secrets(self):
        receipt = self.fill()
        self.assertEqual((receipt["outcome"], receipt["code"]), OK[:2])
        self.assertEqual(receipt["credentials"], {"username": USER, "password": PW})
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "credentials",
                                        "vault", "item_id"})
        self.assertEqual((receipt["vault"], receipt["item_id"]), ("work", "L-1"))
        self.assertEqual(receipt["operation"], "fill")
        self.assertRegex(receipt["observed_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(self.verbs(), ["vaults", "list", "vaults", "get"])
        self.assertEqual(self.cli.writes(), [])
        self.assertEqual(self.log_dicts()[-1]["operation"], "fill")
        self.assertEqual(set(self.log_dicts()[-1]), {"operation", "vault_keys", "outcome", "code", "timestamp"})

    def test_fill_needs_neither_search_nor_titles_nor_a_read_selector(self):
        self.assertEqual(self.WORK, {"fill": True, "fill_otp": True})
        self.assertEqual(self.fill()["outcome"], "ok")  # the vault entry has search false, titles false and no read selector

    def test_the_email_stands_in_when_the_username_is_empty(self):
        self.cli.items[("S-1", "L-1")].update(username="", email="mail@example.invalid")
        self.assertEqual(self.fill()["credentials"], {"username": "mail@example.invalid", "password": PW})

    def test_only_the_fields_the_page_has_are_returned(self):
        self.assertEqual(self.fill(username=False)["credentials"], {"password": PW})
        self.assertEqual(self.fill(password=False)["credentials"], {"username": USER})

    def test_a_foreign_origin_and_a_foreign_port_find_nothing_and_never_reach_items_get(self):
        for origin in ("https://evil.example.invalid", "https://one.example.invalid:8443", "http://one.example.invalid",
                       "https://www.one.example.invalid", "https://sub.one.example.invalid"):
            with self.subTest(origin=origin):
                self.cli.calls.clear()
                receipt = self.fill(origin)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), NO_MATCH)
                self.assertNotIn("get", self.verbs())

    def test_the_url_of_a_rule_or_without_a_scheme_is_no_candidate(self):
        for urls in (["never:" + ORIGIN], ["regex:" + ORIGIN], ["starts-with:" + ORIGIN], ["exact-host:" + ORIGIN],
                     ["exact-url:" + ORIGIN + "/"], ["one.example.invalid"], ["pattern:*.example.invalid"], [], None):
            with self.subTest(urls=urls):
                self.cli.items[("S-1", "L-1")]["urls"] = urls
                self.assertEqual(self.fill()["code"], "no_matching_login")

    def test_a_partial_listing_is_no_basis_for_a_selection_or_for_absence(self):
        for extra in ({"has_more": True}, {"limited": True}, {"skipped": 1}):
            with self.subTest(extra=extra):
                self.cli.list_extra = extra
                receipt = self.fill()
                self.assertEqual((receipt["outcome"], receipt["code"]), ("incomplete", "coverage_unknown"))
                self.assertNotIn("credentials", receipt)
                self.assertNotIn("get", self.verbs())
                receipt = self.fill("https://evil.example.invalid")
                self.assertEqual(receipt["code"], "coverage_unknown")  # never no_matching_login from a partial listing
        self.cli.list_extra = {}
        self.assertEqual(self.fill()["outcome"], "ok")

    def test_a_named_item_must_be_among_the_candidates(self):
        self.configure(work={"fill": True, "titles": True})
        self.assertEqual(self.fill(item_id="L-2", item_title="Other")["code"], "no_matching_login")  # a login of another origin
        self.assertEqual(self.fill(item_id="N-1", item_title="Synthetic login")["code"], "no_matching_login")  # not a login
        self.assertEqual(self.fill(item_id="nope", item_title="Synthetic login")["code"], "no_matching_login")
        self.assertEqual(self.fill(item_id="L-1", item_title="Synthetic login")["credentials"]["password"], PW)

    def test_a_trashed_login_is_not_listed_and_so_no_candidate(self):
        self.cli.items[("S-1", "L-1")]["state"] = 2
        self.assertEqual(self.fill()["code"], "no_matching_login")

    def test_ambiguity_lists_the_candidates_without_a_secret_and_a_title_only_where_the_vault_has_titles(self):
        self.cli.add_item(fill_login("S-1", "L-3", name="Second work login", urls=[ORIGIN]))
        receipt = self.fill()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), AMBIGUOUS)
        self.assertEqual(receipt["candidates"], [{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}])
        self.assertEqual(receipt["operation"], "fill")
        self.assertRegex(receipt["observed_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertNotIn("credentials", receipt)
        self.configure(work={"fill": True, "titles": True})
        receipt = self.fill()
        self.assertEqual([c.get("title") for c in receipt["candidates"]], ["Synthetic login", "Second work login"])
        self.assertEqual(self.fill(item_id="L-3", item_title="Second work login")["outcome"], "ok")

    def test_without_a_vault_every_fill_vault_is_a_source_and_a_vault_without_fill_is_none(self):
        self.configure(home={"fill": True, "titles": True})
        receipt = self.fill(vault=None)
        self.assertEqual(receipt["candidates"], [{"vault": "home", "item_id": "X-1", "title": "Home one"},
                                                 {"vault": "work", "item_id": "L-1"}])
        self.configure(home={})  # home has no fill: only work's login is a candidate
        self.cli.calls.clear()
        self.assertEqual(self.fill(vault=None)["outcome"], "ok")
        self.assertEqual(self.cli.calls and [c for c in self.cli.calls if "--vault=S-2" in c[0]], [])

    def test_an_item_id_without_a_vault_names_one_login_among_all_fill_vaults(self):
        self.configure(home={"fill": True, "titles": True})  # work's L-1 and home's X-1 both have the origin
        self.assertEqual(self.fill(vault=None)["outcome"], "ambiguous")
        receipt = self.fill(vault=None, item_id="X-1", item_title="Home one")
        self.assertEqual((receipt["outcome"], receipt["vault"], receipt["item_id"]), ("ok", "home", "X-1"))
        self.assertEqual(self.fill(vault=None, item_id="L-2", item_title="Other")["code"], "no_matching_login")  # another origin's item

    def test_a_vault_with_listing_and_reading_enabled_but_without_fill_is_refused_before_any_process(self):
        self.configure(work={"search": True, "titles": True, "read": ["login.password"]})
        self.assertEqual((self.fill()["outcome"], self.fill()["code"]), SCOPE_DENIED[:2])
        self.assertEqual(self.fill(vault=None)["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_the_default_configuration_has_no_fill(self):
        self.write_config(make_config({"work": vault("V-1", "S-1", search=True)}, session=SESSION))
        self.assertEqual(load_config(self.config_path).vaults["work"].fill, False)
        self.assertEqual(load_config(self.config_path).vaults["work"].fill_otp, False)
        self.assertEqual(self.fill()["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_the_shape_of_the_request_is_closed(self):
        bad = [{}, {"origin": ORIGIN}, {"origin": ORIGIN, "username": False, "password": False, "otp": False},
               {"origin": ORIGIN, "username": 1, "password": True, "otp": False},
               {"origin": "https://One.example.invalid", "username": True, "password": True, "otp": False},
               {"origin": "null", "username": True, "password": True, "otp": False},
               {"origin": ORIGIN, "username": True, "password": True, "otp": False, "item_id": "L\u0000-1"},
               {"origin": ORIGIN, "username": True, "password": True, "otp": False, "vault": "work", "item_id": ""},
               {"origin": ORIGIN, "username": True, "password": True, "otp": False, "url": ORIGIN},
               {"origin": ORIGIN, "username": True, "password": True, "otp": False, "selector": "#x"}]
        for args in bad:
            with self.subTest(args=args):
                receipt = self.core.call("fill", args)
                self.assertEqual((receipt["outcome"], receipt["code"]), ("denied", "invalid_request"))
        self.assertEqual(self.cli.calls, [])

    def test_the_official_backend_has_no_fill(self):
        self.assertNotIn("fill", live.CONTRACT.operations)
        self.assertIn("fill", live.COMMUNITY_CONTRACT.operations)


class ItemTitle(FillCase):
    """A login named by ``item_id`` needs the entry's exact ``item_title``; a title that does not belong to that item ends the call
    before any secret is read (no `items get`, no `items totp`)."""

    WORK = {"fill": True, "fill_otp": True, "titles": True}
    MISMATCH = ("denied", "title_mismatch", "correct_request")
    NOT_UNIQUE = ("denied", "title_not_unique", "contact_operator")
    INVALID = ("denied", "invalid_request", "correct_request")
    TITLE = "Synthetic login"

    def setUp(self):
        super().setUp()
        self.cli.add_item(fill_login("S-1", "L-3", name="Second work login", urls=[ORIGIN]))

    def refused_unread(self, receipt, triple):
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), triple, receipt)
        self.assertNotIn("credentials", receipt)
        self.assertNotIn("get", self.verbs())
        self.assertNotIn("totp", self.verbs())

    def test_the_matching_title_fills_and_is_not_returned(self):
        receipt = self.fill(item_id="L-1", item_title=self.TITLE)
        self.assertEqual((receipt["outcome"], receipt["vault"], receipt["item_id"]), ("ok", "work", "L-1"))
        self.assertEqual(receipt["credentials"], {"username": USER, "password": PW})
        self.assertNotIn(self.TITLE, json.dumps({k: v for k, v in receipt.items() if k != "credentials"}))
        self.assertEqual(self.verbs(), ["vaults", "list", "vaults", "get"])
        self.assertNotIn(self.TITLE, json.dumps(self.log_dicts()))
        self.assertEqual(self.fill(item_id="L-3", item_title="Second work login")["item_id"], "L-3")

    def test_a_title_that_is_not_the_items_exact_title_is_refused_before_any_secret_is_read(self):
        for title in ("Nope", "Second work login", "synthetic login", "SYNTHETIC LOGIN", "Synthetic login ", " Synthetic login",
                      "Synthetic  login"):
            with self.subTest(title=title):
                self.cli.calls.clear()
                self.refused_unread(self.fill(item_id="L-1", item_title=title), self.MISMATCH)

    def test_a_malformed_title_is_an_invalid_request_before_any_listing(self):
        for title in ("", "Synthetic\u0000login", "Synthetic\nlogin", "Synthetic\u202elogin", "Synthetic login\u200b", "x" * 257, "\u00e9" * 129, "\ud800", 5, None,
                      ["Synthetic login"]):
            with self.subTest(title=title):
                receipt = self.fill(item_id="L-1", item_title=title)
                self.assertEqual((receipt["outcome"], receipt["code"]), self.INVALID[:2])
        self.assertEqual(self.cli.calls, [])
        self.assertEqual(self.fill(item_id="L-1", item_title="x" * 256)["code"], "title_mismatch")  # the limit is inclusive

    def test_the_title_and_the_item_id_come_together_or_not_at_all(self):
        for extra in ({"item_title": self.TITLE}, {"item_id": "L-1"}):
            with self.subTest(extra=extra):
                self.assertEqual(self.fill(**extra)["code"], "invalid_request")
        self.assertEqual(self.cli.calls, [])
        self.assertEqual(self.fill(item_id="L-1", item_title=self.TITLE)["outcome"], "ok")

    def test_the_title_is_checked_before_the_code_field_permission_and_before_items_get(self):
        self.configure(work={"fill": True, "titles": True})  # no fill_otp
        self.refused_unread(self.fill(otp=True, item_id="L-1", item_title="Nope"), self.MISMATCH)
        self.refused_unread(self.fill(otp=True, item_id="L-1", item_title=self.TITLE), PERMISSION_DENIED)

    def test_an_item_in_a_vault_without_titles_cannot_be_chosen_by_id_whatever_the_title(self):
        self.configure(work={"fill": True, "fill_otp": True})
        for title in (self.TITLE, "Second work login", "Nope", "x"):
            with self.subTest(title=title):
                self.cli.calls.clear()
                self.refused_unread(self.fill(item_id="L-1", item_title=title), PERMISSION_DENIED)

    def test_a_duplicate_title_among_candidates_of_vaults_with_titles_is_refused(self):
        self.cli.add_item(fill_login("S-1", "L-4", name=self.TITLE, urls=[ORIGIN]))
        self.refused_unread(self.fill(item_id="L-1", item_title=self.TITLE), self.NOT_UNIQUE)
        self.refused_unread(self.fill(item_id="L-4", item_title=self.TITLE), self.NOT_UNIQUE)
        self.assertEqual(self.fill(item_id="L-3", item_title="Second work login")["outcome"], "ok")  # a unique title still works

    def test_a_duplicate_title_in_another_vault_with_titles_is_refused_without_naming_a_vault(self):
        self.configure(home={"fill": True, "titles": True})
        self.cli.items[("S-2", "X-1")].update(name=self.TITLE)
        self.refused_unread(self.fill(vault=None, item_id="L-1", item_title=self.TITLE), self.NOT_UNIQUE)

    def test_a_duplicate_title_in_a_vault_without_titles_changes_nothing(self):
        self.configure(home={"fill": True})  # titles off: its candidates are not counted
        self.cli.items[("S-2", "X-1")].update(name=self.TITLE)
        receipt = self.fill(vault=None, item_id="L-1", item_title=self.TITLE)
        self.assertEqual((receipt["outcome"], receipt["vault"], receipt["item_id"]), ("ok", "work", "L-1"))
        self.cli.items[("S-2", "X-1")].update(name="Another")
        self.assertEqual(self.fill(vault=None, item_id="L-1", item_title=self.TITLE)["outcome"], "ok")

    def test_the_same_item_id_in_several_vaults_is_still_ambiguous(self):
        self.configure(home={"fill": True, "titles": True})
        self.cli.add_item(fill_login("S-2", "L-1", name=self.TITLE, urls=[ORIGIN]))
        receipt = self.fill(vault=None, item_id="L-1", item_title=self.TITLE)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), AMBIGUOUS)
        self.assertNotIn("get", self.verbs())

    def test_a_title_beyond_the_result_limit_still_counts_as_a_duplicate(self):
        self.core = self.new_core(limits=dataclasses.replace(Limits(), result_limit=2))
        self.cli.add_item(fill_login("S-1", "L-9", name=self.TITLE, urls=[ORIGIN]))  # the third candidate, past the cut of an ambiguity
        self.refused_unread(self.fill(item_id="L-1", item_title=self.TITLE), self.NOT_UNIQUE)

    def test_a_rename_that_keeps_the_revision_between_the_listing_and_items_get_is_a_snapshot_change(self):
        seen = []

        def rename(verb):
            if verb == "get" and not seen:
                seen.append(verb)
                self.login.update(name="Renamed")
        self.cli.on_call = rename
        receipt = self.fill(item_id="L-1", item_title=self.TITLE)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), CHANGED)
        self.assertNotIn("credentials", receipt)
        self.assertEqual(self.verbs().count("get"), 1)
        self.assertNotIn("totp", self.verbs())

    def test_without_an_item_id_a_rename_is_not_checked(self):
        self.cli.items[("S-1", "L-3")]["urls"] = []
        self.cli.on_call = lambda verb: self.login.update(name="Renamed") if verb == "get" else None
        self.assertEqual(self.fill()["outcome"], "ok")


class Limited(FillCase):
    def test_a_listing_at_the_record_limit_is_used_and_one_over_it_is_incomplete(self):
        self.core = self.new_core(limits=Limits(scanned_records=3))  # the vault lists three items
        self.assertEqual(self.fill()["outcome"], "ok")
        self.core = self.new_core(limits=Limits(scanned_records=2))
        receipt = self.fill()
        self.assertEqual(receipt["outcome"], "incomplete")
        self.assertNotIn("credentials", receipt)

    def test_a_payload_that_arrives_after_the_deadline_is_never_used(self):
        self.core = self.new_core(limits=Limits(wall_clock_s=0.5))
        late = (  # (the verb that answers late, the item the call would act on if it believed the answer, the request, the refusal)
            ("list", {}, {"origin": "https://evil.example.invalid"}, ("incomplete", "resource_limit")),  # a late listing proves no absence
            ("get", {"password": ""}, {}, ("unavailable", "resource_limit")),  # a late item is not read for its fields
            ("totp", {}, {"otp": True}, ("unavailable", "resource_limit")),  # nor a late code for its shape
        )
        for verb, item, extra, refusal in late:
            with self.subTest(verb=verb):
                self.login.update(dict({"password": PW}, **item))
                self.cli.totp_answer = {"code": "abc", "expires_in_seconds": 20} if verb == "totp" else {"code": "246810", "expires_in_seconds": 20}
                self.cli.on_call = lambda called, verb=verb: time.sleep(0.7) if called == verb else None
                receipt = self.fill(**extra)
                self.assertEqual((receipt["outcome"], receipt["code"]), refusal)
                self.assertNotIn("credentials", receipt)


class SnapshotInvariant(FillCase):
    """Whatever changes between the listing and `items get` ends the call with a refusal and no value, without a retry."""

    def change_at(self, verb, change, nth=1):
        seen = []

        def hook(called):
            if called == verb:
                seen.append(called)
                if len(seen) == nth:
                    change()
        self.cli.on_call = hook

    def refused(self, receipt, triple=None):
        self.assertNotEqual(receipt["outcome"], "ok", receipt)
        self.assertNotIn("credentials", receipt)
        if triple is not None:
            self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), triple)
        self.assertEqual(self.verbs().count("get"), 1 if "get" in self.verbs() else 0)  # one get at most: no retry

    def test_the_urls_lose_the_page_origin(self):
        self.change_at("get", lambda: self.login.update(urls=["https://elsewhere.example.invalid"]))
        self.refused(self.fill(), CHANGED)

    def test_another_origin_is_added_but_the_page_origin_stays_it_is_still_the_same_snapshot_only_if_the_revision_is(self):
        self.change_at("get", lambda: self.login.update(urls=[ORIGIN, "https://added.example.invalid"]))
        self.assertEqual(self.fill()["outcome"], "ok")  # the page origin is still among the URLs and the revision is unchanged

    def test_the_password_changes(self):
        self.change_at("get", lambda: self.login.update(password="a-new-password", revision=4))
        self.refused(self.fill(), CHANGED)

    def test_the_item_is_trashed(self):
        self.change_at("get", lambda: self.login.update(state=2))
        self.refused(self.fill(), CHANGED)

    def test_a_foreign_item_or_share_comes_back(self):
        self.change_at("get", lambda: self.cli.items.__setitem__(("S-1", "L-1"), fill_login("S-9", "L-9")))
        self.refused(self.fill(), SCOPE_FAIL)
        self.change_at("get", lambda: self.cli.items.__setitem__(("S-1", "L-1"), fill_login("S-1", "L-9")))
        self.refused(self.fill(), SCOPE_FAIL)

    def test_the_item_becomes_a_note(self):
        self.change_at("get", lambda: self.cli.items.__setitem__(("S-1", "L-1"), seed_login("S-1", "L-1", type="note")))
        self.refused(self.fill(), FIELD_MISSING)

    def test_the_vault_key_is_repointed_to_another_share_after_the_listing(self):
        def repoint():
            self.write_config(make_config({"work": vault("V-2", "S-2", fill=True), "home": vault("V-1", "S-1")}, session=SESSION))
        self.change_at("list", repoint)
        self.refused(self.fill(), SCOPE_DENIED)

    def test_fill_is_switched_off_after_the_listing(self):
        self.change_at("list", lambda: self.configure(work={"fill": False}))
        self.refused(self.fill(), SCOPE_DENIED)
        self.assertNotIn("get", self.verbs())

    def test_the_session_changes_after_the_listing(self):
        def other_session():
            self.write_config(make_config({"work": vault("V-1", "S-1", fill=True)},
                                          session={"directory": "/syn/d2", "type": "user", "executable": EXE}))
        self.change_at("list", other_session)
        self.refused(self.fill(), ("unavailable", "capability_disabled", "inspect_capability"))
        self.assertNotIn("get", self.verbs())

    def test_the_configuration_changes_while_the_item_is_read_so_the_secret_is_not_released(self):
        self.change_at("get", lambda: self.configure(work={"fill": False}))
        self.refused(self.fill(), SCOPE_DENIED)

    def test_the_configuration_becomes_unreadable(self):
        self.change_at("list", lambda: self.write_config(raw="{"))
        self.refused(self.fill(), ("unavailable", "capability_disabled", "inspect_capability"))


class Totp(FillCase):
    def test_the_code_comes_from_items_totp_between_two_gets_and_the_seed_is_never_returned(self):
        receipt = self.fill(otp=True)
        self.assertEqual(receipt["credentials"], {"username": USER, "password": PW, "otp": "246810"})
        self.assertEqual(self.verbs(), ["vaults", "list", "vaults", "get", "vaults", "totp", "vaults", "get"])
        argv = [call[0] for call in self.cli.calls if call[0][3] == "totp"][0]
        self.assertEqual(argv[1:], ("pass", "items", "totp", "--output=json", "--", "S-1/L-1"))
        self.assertNotIn(SEED, json.dumps(receipt))

    def test_a_later_code_step_is_the_full_check_again_and_returns_only_the_code(self):
        receipt = self.fill(username=False, password=False, otp=True)
        self.assertEqual(receipt["credentials"], {"otp": "246810"})
        self.assertEqual(self.verbs()[:4], ["vaults", "list", "vaults", "get"])
        self.assertEqual(self.fill(ORIGIN + ":8443", username=False, password=False, otp=True)["code"], "no_matching_login")

    def test_a_code_field_without_fill_otp_is_refused_before_the_item_is_read_and_nothing_is_returned(self):
        self.configure(work={"fill": True})
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), PERMISSION_DENIED)
        self.assertEqual(self.verbs(), ["vaults", "list"])  # the listing chose the vault; no `items get`, no `items totp`
        self.assertNotIn("credentials", receipt)

    def test_fill_otp_without_fill_does_nothing(self):
        self.configure(work={"fill_otp": True})
        self.assertEqual(self.fill(otp=True)["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_a_code_step_in_a_vault_without_fill_otp_is_refused_without_reading_the_item(self):
        self.configure(work={"fill": True})
        self.assertEqual(self.fill(username=False, password=False, otp=True)["code"], "permission_denied")
        self.assertNotIn("get", self.verbs())

    def test_fill_otp_switched_off_after_the_selection_stops_the_code_and_returns_nothing(self):
        seen = []

        def hook(verb):
            seen.append(verb)
            if verb == "get" and seen.count("get") == 1:
                self.configure(work={"fill": True, "fill_otp": False})
        self.cli.on_call = hook
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), SCOPE_DENIED[:2])
        self.assertNotIn("credentials", receipt)
        self.assertNotIn("totp", self.verbs())

    def test_a_contract_without_the_fill_otp_operation_never_fetches_a_code(self):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()),
                                       operations=live.COMMUNITY_CONTRACT.operations - {"fill.otp"})
        self.core = Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=cc.CommunityAdapter(self.cli),
                         contracts=(contract,))
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), PERMISSION_DENIED[:2])
        self.assertNotIn("get", self.verbs())

    def test_an_item_without_a_seed_for_a_page_with_a_code_field_is_field_missing_and_no_code_is_asked_for(self):
        self.login.update(totp="")
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), FIELD_MISSING)
        self.assertNotIn("credentials", receipt)
        self.assertNotIn("totp", self.verbs())

    def test_an_item_without_a_value_for_a_field_the_page_has_returns_nothing(self):
        for empty, kwargs in (({"password": ""}, {}), ({"username": "", "email": ""}, {}), ({"password": ""}, {"username": False})):
            with self.subTest(empty=empty, page=kwargs):
                self.login.update(**empty)
                receipt = self.fill(**kwargs)
                self.assertEqual((receipt["outcome"], receipt["code"]), FIELD_MISSING[:2])
                self.assertNotIn("credentials", receipt)
        self.login.update(username=USER, password="")  # a field the page does not have is no loss: the username alone is a complete step
        self.assertEqual(self.fill(password=False)["credentials"], {"username": USER})
    def test_a_seed_in_a_totp_custom_field_counts_like_the_cli_reads_it(self):
        self.login.update(totp="", fields=[{"name": "2fa", "value": "otpauth://totp/X?secret=" + SEED, "type": "totp"}])
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "246810")

    def test_a_code_with_too_little_validity_is_refused_and_nothing_is_returned(self):
        self.cli.totp_answer = {"code": "246810", "expires_in_seconds": 3}
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), EXPIRING)
        self.assertNotIn("credentials", receipt)
        self.cli.totp_answer = {"code": "246810", "expires_in_seconds": 6}
        self.assertEqual(self.fill(otp=True)["outcome"], "ok")

    def test_the_item_changing_between_the_get_and_the_code_is_a_changed_snapshot(self):
        self.cli.on_call = lambda verb: self.login.update(revision=9) if verb == "totp" else None
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), CHANGED[:2])
        self.assertNotIn("credentials", receipt)

    def test_a_malformed_or_failing_totp_answer_is_a_fixed_refusal(self):
        for answer in ({"code": "abc", "expires_in_seconds": 20}, {"code": "246810"}, {"code": "246810", "expires_in_seconds": "20"},
                       {"code": "246810", "expires_in_seconds": 20, "seed": SEED}, {"code": 246810, "expires_in_seconds": 20}):
            with self.subTest(answer=answer):
                self.cli.totp_answer = answer
                receipt = self.fill(otp=True)
                self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "schema_mismatch"))
                self.assertNotIn("credentials", receipt)
        self.cli.totp_answer = {"code": "246810", "expires_in_seconds": 20}
        self.cli.faults["totp"] = ProcessOutcome("exited", 1, b"", b"error", True)
        self.assertEqual(self.fill(otp=True)["code"], "upstream_unavailable")


class FakeClock:
    """A monotonic clock that moves only when a test says so (``tick``) or the Core sleeps: ``core.time`` is replaced by it."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def module(self):
        return types.SimpleNamespace(monotonic=self.monotonic, sleep=self.sleep, strftime=time.strftime, gmtime=time.gmtime)


class TotpWait(FillCase):
    """The code read has too little left: it is dropped, the Core waits once for the next period and reads again (never twice)."""

    def setUp(self):
        super().setUp()
        self.clock = FakeClock()
        patch = mock.patch("protonpass_tools.core.time", self.clock.module())
        patch.start()
        self.addCleanup(patch.stop)
        self.codes = []  # one (code, expires) per `items totp` call; the last one repeats
        self.gets = 0

        def hook(verb):
            if verb == "totp":
                self.codes.append(None)
                code, expires = self.answers[min(len(self.codes), len(self.answers)) - 1]
                self.cli.totp_answer = {"code": code, "expires_in_seconds": expires}
            if verb == "get":
                self.gets += 1
                self.clock.now += self.get_cost
                if self.on_get:
                    self.on_get(self.gets)
        self.cli.on_call = hook
        self.answers = [("111111", 2), ("222222", 25)]
        self.get_cost = 0.0
        self.on_get = None

    def test_a_short_first_code_is_dropped_and_only_the_second_one_is_returned(self):
        receipt = self.fill(otp=True)
        self.assertEqual(receipt["credentials"], {"username": USER, "password": PW, "otp": "222222"})
        self.assertEqual(self.verbs(), ["vaults", "list", "vaults", "get", "vaults", "totp", "vaults", "get", "vaults", "totp", "vaults", "get"])
        self.assertEqual(self.clock.sleeps, [2.5])  # the backend's `expires` (2 s) plus the half second, not a fixed period
        self.assertNotIn("111111", json.dumps(receipt))

    def test_the_sleep_follows_the_expires_the_backend_gave_and_counts_the_time_already_spent(self):
        self.answers = [("111111", 3), ("222222", 25)]
        self.get_cost = 0.5  # the second `items get` takes 0.5 s: the sleep is shorter by that, the wait still ends 0.5 s after the period
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "222222")
        self.assertEqual(self.clock.sleeps, [3.0])

    def test_a_first_code_with_enough_left_is_typed_without_a_wait(self):
        self.answers = [("111111", 4)]
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "111111")
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.verbs().count("totp"), 1)

    def test_a_second_code_that_is_also_too_short_is_refused_with_one_wait_and_nothing_returned(self):
        self.answers = [("111111", 2), ("222222", 3)]
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), EXPIRING)
        self.assertNotIn("credentials", receipt)
        self.assertEqual(len(self.clock.sleeps), 1)
        self.assertEqual(self.verbs().count("totp"), 2)  # never a third read

    def test_the_time_the_second_get_takes_counts_against_the_code_of_the_second_round_too(self):
        self.answers = [("111111", 2), ("222222", 5)]
        self.on_get = lambda n: setattr(self.clock, "now", self.clock.now + (1.2 if n == 3 else 0))  # the second round's `items get`
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), EXPIRING[:2])
        self.assertNotIn("credentials", receipt)

    def test_a_revision_change_between_the_two_reads_is_a_snapshot_change_and_nothing_is_returned(self):
        def change(n):
            if n == 3:  # the `items get` after the second code
                self.login.update(revision=9)
        self.on_get = change
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), CHANGED[:2])
        self.assertNotIn("credentials", receipt)
        self.assertEqual(len(self.clock.sleeps), 1)

    def test_no_time_left_before_the_deadline_means_no_sleep_and_the_refusal(self):
        self.answers = [("111111", 2)]
        limits = dataclasses.replace(Limits(), wall_clock_s=12.0)  # after the first round less than the 2.5 s sleep plus the 10 s margin remains
        self.core = self.new_core(limits=limits)
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), EXPIRING[:2])
        self.assertNotIn("credentials", receipt)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.verbs().count("totp"), 1)

    def test_the_wait_needs_the_margin_beyond_the_sleep_exactly(self):
        self.answers = [("111111", 2), ("222222", 25)]
        self.core = self.new_core(limits=dataclasses.replace(Limits(), wall_clock_s=12.5))  # 12.5 - 2.5 is not more than 10
        self.assertEqual(self.fill(otp=True)["code"], "otp_expiring")
        self.core = self.new_core(limits=dataclasses.replace(Limits(), wall_clock_s=12.6))
        self.assertEqual(self.fill(otp=True)["outcome"], "ok")

    def test_neither_code_appears_in_the_audit_log_or_the_arguments(self):
        self.fill(otp=True)  # tearDown of FillCase checks the log records and argv for the synthetic secrets
        logs = " ".join(r.getMessage() for r in self._log_handler.records)
        for value in ("111111", "222222"):
            self.assertNotIn(value, logs)
            self.assertNotIn(value, " ".join(" ".join(call[0]) for call in self.cli.calls))


    # the minimum validity is a setting of the Core: 4 s when unset, and a configured value moves the point where ``login`` waits

    def test_unset_it_is_four_seconds(self):
        self.assertEqual(MIN_OTP_VALIDITY_S, 4)
        self.answers = [("111111", 3), ("222222", 25)]
        self.fill(otp=True)
        self.assertEqual(len(self.clock.sleeps), 1)  # 3 s left is below the default 4 s

    def test_a_larger_value_makes_a_code_with_five_seconds_left_wait(self):
        self.answers = [("111111", 5), ("222222", 25)]
        self.core = self.new_core(min_otp_validity_s=8)
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "222222")
        self.assertEqual(self.clock.sleeps, [5.5])

    def test_the_same_code_is_typed_at_once_with_the_default(self):
        self.answers = [("111111", 5)]
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "111111")
        self.assertEqual(self.clock.sleeps, [])

    def test_a_value_equal_to_the_time_left_is_enough(self):
        self.answers = [("111111", 9)]
        self.core = self.new_core(min_otp_validity_s=9)
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "111111")

    def test_a_second_code_below_the_configured_value_is_refused(self):
        self.answers = [("111111", 5), ("222222", 7)]
        self.core = self.new_core(min_otp_validity_s=8)
        self.assertEqual(self.fill(otp=True)["code"], "otp_expiring")

    def test_the_range_is_above_the_browser_write_budget_and_inside_one_period(self):
        from protonpass_tools import browser_fill
        low, high = MIN_OTP_VALIDITY_RANGE_S
        self.assertGreater(low, browser_fill.WRITE_TIMEOUT_S)
        self.assertLessEqual(high, 30)
        self.assertEqual(low, MIN_OTP_VALIDITY_S)
        for good in (low, high):
            self.assertEqual(check_min_otp_validity(good), good)

    def test_a_value_outside_the_range_or_not_a_whole_number_is_refused(self):
        for bad in (3, 21, 0, -4, 4.0, 4.5, "4", None, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.new_core(min_otp_validity_s=bad)
                with self.assertRaises(ValueError):
                    check_min_otp_validity(bad)


class TotpGuards(FillCase):
    class Tampered:
        """The community adapter with the value of one role replaced: an answer of a port the adapter itself would never give."""

        def __init__(self, inner, role, value):
            self.inner, self.role, self.value = inner, role, value

        def execute(self, request):
            result = self.inner.execute(request)
            return dataclasses.replace(result, value=self.value) if request.role == self.role else result

    def test_a_code_answer_that_is_not_a_text_and_a_number_of_seconds_is_a_schema_mismatch(self):
        for value in (None, "ab", ("246810",), ("246810", 20, 1), (246810, 20), ("246810", "20"), ("246810", 20.0)):
            with self.subTest(value=value):
                self.core = Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, contracts=(dataclasses.replace(
                    live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine())),),
                    port=self.Tampered(cc.CommunityAdapter(self.cli), "fill_totp", value))
                receipt = self.fill(otp=True)
                self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "schema_mismatch"))
                self.assertNotIn("credentials", receipt)

    def test_fill_otp_switched_off_after_the_code_was_read_stops_before_the_second_read(self):
        seen = []

        def hook(verb):
            seen.append(verb)
            if verb == "totp":
                self.configure(work={"fill": True, "fill_otp": False})
        self.cli.on_call = hook
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), SCOPE_DENIED[:2])
        self.assertNotIn("credentials", receipt)
        self.assertEqual(seen.count("get"), 1, "the item is not read again for a code that may no longer be typed")

    def test_fill_otp_switched_off_while_the_item_is_read_the_second_time_returns_nothing(self):
        seen = []

        def hook(verb):
            seen.append(verb)
            if verb == "get" and seen.count("get") == 2:
                self.configure(work={"fill": True, "fill_otp": False})
        self.cli.on_call = hook
        receipt = self.fill(otp=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), SCOPE_DENIED[:2])
        self.assertNotIn("credentials", receipt)


class Backend(FillCase):
    def test_a_failing_or_malformed_get_is_a_fixed_refusal(self):
        self.cli.faults["get"] = ProcessOutcome("exited", 1, b"", b"error", True)
        self.assertEqual(self.fill()["code"], "upstream_unavailable")
        self.cli.faults["get"] = ProcessOutcome("exited", 0, b"not json", b"", True)
        receipt = self.fill()
        self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "schema_mismatch"))

    def test_a_list_that_is_not_the_vault_asked_for_fails_closed(self):
        self.cli.vaults[0]["vault_id"] = "V-OTHER"
        self.assertEqual(self.fill()["code"], "upstream_unavailable")  # the same fixed answer discovery gives for a vault that does not bind
        self.assertNotIn("get", self.verbs())

    def test_a_row_with_urls_that_are_not_text_makes_the_listing_malformed(self):
        self.login["urls"] = [5]
        receipt = self.fill()
        self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "schema_mismatch"))

    def test_the_real_runner_reports_no_containment_and_the_validated_steps_still_stand(self):
        class Uncontained:
            def __init__(self, inner):
                self.inner = inner

            def run(self, spec):
                return dataclasses.replace(self.inner.run(spec), contained=False)

        self.core = self.new_core(runner=Uncontained(self.cli))
        self.assertEqual(self.fill(otp=True)["credentials"]["otp"], "246810")
        self.configure(home={"fill": True})
        self.cli.items[("S-2", "X-1")]["urls"] = ["https://x.example.invalid"]  # two fill vaults, one candidate
        self.assertEqual(self.fill(vault=None)["credentials"]["password"], PW)
        wrong = self.cli.items[("S-1", "L-1")]
        self.cli.on_call = lambda verb: wrong.update(revision=8) if verb == "get" else None
        self.assertEqual(self.fill()["code"], "snapshot_changed")

    def test_status_reports_fill_and_fill_otp_like_the_other_scopes(self):
        scope = self.core.call("status", {})["scope"]
        self.assertEqual(scope["work"]["operations"]["fill"], {"enabled": True, "reason_required": False})
        self.assertEqual(scope["work"]["operations"]["fill.otp"], {"enabled": True, "reason_required": False})
        self.assertEqual(scope["home"]["operations"], {})
        self.configure(work={"fill": True})
        self.assertNotIn("fill.otp", self.core.call("status", {})["scope"]["work"]["operations"])
        self.configure(work={"fill_otp": True})
        self.assertEqual(self.core.call("status", {})["scope"]["work"]["operations"], {})

    def test_a_configuration_with_a_non_boolean_fill_flag_is_unusable(self):
        self.write_config(make_config({"work": vault("V-1", "S-1", fill="yes")}, session=SESSION))
        self.assertEqual(self.fill()["code"], "capability_disabled")


if __name__ == "__main__":
    unittest.main()
