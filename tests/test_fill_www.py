"""The `fill_www` flag: a login saved for the www / bare-host twin of the page origin (Core half). HARNESS ONLY, synthetic data."""

import unittest

from protonpass_tools.core import www_twin
from tests.test_fill import CHANGED, NO_MATCH, ORIGIN, FillCase, fill_login, vault

WWW = "https://www.one.example.invalid"  # the page; the saved logins of the fixture have ORIGIN, its bare-host twin


class Twin(unittest.TestCase):
    def test_the_twin_swaps_one_www_label_and_keeps_scheme_and_port(self):
        for origin, twin in (("https://a.example", "https://www.a.example"), ("https://www.a.example", "https://a.example"),
                             ("http://a.example:8080", "http://www.a.example:8080"), ("http://www.a.example:8080", "http://a.example:8080"),
                             ("https://www.www.a.example", "https://www.a.example"), ("https://a.b.example", "https://www.a.b.example"),
                             ("https://www.a.b.example", "https://a.b.example"), ("http://localhost:18732", "http://www.localhost:18732"),
                             ("http://www.localhost", "http://localhost"), ("https://www2.a.example", "https://www.www2.a.example"),
                             ("https://m.a.example", "https://www.m.a.example")):
            self.assertEqual(www_twin(origin), twin, origin)

    def test_scheme_and_port_are_not_twinned(self):
        self.assertNotEqual(www_twin("https://a.example"), "http://www.a.example")
        self.assertNotEqual(www_twin("https://a.example:8443"), "https://www.a.example")

    def test_an_ip_host_has_no_twin_nor_one_that_becomes_an_ip(self):
        for origin in ("http://127.0.0.1:18731", "https://10.0.0.1", "https://[::1]:3000", "http://www.10.0.0.1"):
            self.assertIsNone(www_twin(origin), origin)


class TwinTier(FillCase):
    WORK = {"fill": True, "fill_otp": True, "fill_www": True}
    HOME = {"fill": True, "fill_www": True, "titles": True}

    def test_the_twin_login_is_used_when_no_login_has_the_origin_and_the_receipt_names_the_twin(self):
        self.configure(home={})
        receipt = self.fill(WWW, vault=None)
        self.assertEqual((receipt["outcome"], receipt["vault"], receipt["item_id"], receipt["matched_origin"]), ("ok", "work", "L-1", ORIGIN))

    def test_the_exact_origin_gives_no_matched_origin(self):
        self.assertNotIn("matched_origin", self.fill(ORIGIN))

    def test_the_other_direction_the_bare_page_uses_the_www_login(self):
        self.cli.add_item(fill_login("S-1", "W-1", name="Www", urls=["https://www.three.example.invalid"]))
        receipt = self.fill("https://three.example.invalid")
        self.assertEqual((receipt["outcome"], receipt["item_id"], receipt["matched_origin"]), ("ok", "W-1", "https://www.three.example.invalid"))

    def test_an_exact_match_anywhere_wins_and_the_tiers_never_mix(self):
        self.cli.add_item(fill_login("S-2", "E-1", name="Exact", urls=[WWW]))
        receipt = self.fill(WWW, vault=None)
        self.assertEqual((receipt["outcome"], receipt["vault"], receipt["item_id"]), ("ok", "home", "E-1"))
        self.assertNotIn("matched_origin", receipt)

    def test_several_twin_logins_are_ambiguous_with_matched_origin(self):
        receipt = self.fill(WWW, vault=None)
        self.assertEqual((receipt["outcome"], receipt["matched_origin"]), ("ambiguous", ORIGIN))
        self.assertEqual([c["item_id"] for c in receipt["candidates"]], ["X-1", "L-1"])
        self.assertNotIn("get", self.verbs())

    def test_a_named_twin_item_is_chosen_with_its_title(self):
        receipt = self.fill(WWW, vault="home", item_id="X-1", item_title="Home one")
        self.assertEqual((receipt["outcome"], receipt["item_id"], receipt["matched_origin"]), ("ok", "X-1", ORIGIN))

    def test_an_item_of_the_other_tier_is_no_matching_login(self):
        self.cli.add_item(fill_login("S-2", "E-1", name="Exact", urls=[WWW]))
        receipt = self.fill(WWW, vault=None, item_id="L-1", item_title="x")
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), NO_MATCH)
        self.assertNotIn("near_origin", receipt)
        self.assertNotIn("get", self.verbs())

    def test_an_item_that_is_not_a_twin_candidate_is_no_matching_login(self):
        self.assertEqual(self.fill(WWW, vault=None, item_id="L-2", item_title="Other")["code"], "no_matching_login")

    def test_the_item_url_changed_between_the_listing_and_get_is_a_snapshot_change(self):
        def hook(verb):
            if verb == "get":
                self.login.update(urls=["https://elsewhere.example.invalid"])
        self.cli.on_call = hook
        receipt = self.fill(WWW)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), CHANGED)
        self.assertNotIn("credentials", receipt)

    def test_the_page_origin_among_the_urls_is_not_the_choice_it_was_made_by(self):
        def hook(verb):
            if verb == "get":
                self.login.update(urls=[WWW])  # the exact origin now, the twin gone: the choice was the twin
        self.cli.on_call = hook
        self.assertEqual(self.fill(WWW)["code"], "snapshot_changed")

    def test_another_scheme_or_port_is_not_a_twin(self):
        for origin in ("http://www.one.example.invalid", "https://www.one.example.invalid:8443"):
            self.assertEqual(self.fill(origin)["code"], "no_matching_login", origin)


class FlagOff(FillCase):
    WORK = {"fill": True}
    HOME = {"fill": True, "titles": True}

    def test_no_twin_login_is_used_and_no_matching_login_carries_near_origin(self):
        receipt = self.fill(WWW, vault=None)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), NO_MATCH)
        self.assertEqual(receipt["near_origin"], ORIGIN)
        self.assertNotIn("get", self.verbs())

    def test_near_origin_is_absent_without_a_twin_item(self):
        receipt = self.fill("https://none.example.invalid", vault=None)
        self.assertEqual(receipt["code"], "no_matching_login")
        self.assertNotIn("near_origin", receipt)

    def test_near_origin_only_when_both_tiers_are_empty(self):
        self.configure(work={"fill": True, "fill_www": True})  # the twin tier is not empty: the other vault's twin is not announced
        receipt = self.fill(WWW, vault=None)
        self.assertEqual((receipt["outcome"], receipt["item_id"]), ("ok", "L-1"))
        self.assertNotIn("near_origin", receipt)

    def test_fill_www_without_fill_grants_nothing_and_status_shows_it_only_when_effective(self):
        self.configure(work={"fill_www": True}, home={"fill": True, "fill_www": True})
        scope = self.core.call("status", {})["scope"]
        self.assertNotIn("fill.www", scope["work"]["operations"])
        self.assertIn("fill.www", scope["home"]["operations"])
        self.assertEqual(self.fill(WWW, vault="work")["code"], "scope_denied")
        self.configure(work={"fill": True}, home={})
        scope = self.core.call("status", {})["scope"]
        self.assertNotIn("fill.www", scope["work"]["operations"])
        self.configure(work={"fill": True, "fill_www": True}, home={})
        self.assertIn("fill.www", self.core.call("status", {})["scope"]["work"]["operations"])


class Config(FillCase):
    def test_the_flag_must_be_a_boolean(self):
        from protonpass_tools.core import ConfigError, load_config
        self.configure(work={"fill": True, "fill_www": "yes"})
        with self.assertRaises(ConfigError):
            load_config(self.config_path)


class Handler(FillCase):
    """The login result and the audit line pass the twin facts on, fixed words only."""

    def tool(self, args, page_origin):
        import json

        from tests.support.fake_cdp import FakeCapture, FakePage
        from tests.test_browser_fill import make_handler
        page = FakePage(origin=page_origin)
        page.on_submit = lambda p: p.navigate(page_origin)
        return json.loads(make_handler(self.core, FakeCapture(page), lambda s: None)(args))

    def test_matched_origin_reaches_the_result(self):
        self.configure(work={"fill": True, "fill_www": True}, home={})
        result = self.tool({"origin": WWW}, WWW)
        self.assertEqual((result["outcome"], result["matched_origin"]), ("ok", ORIGIN))

    def test_near_origin_reaches_the_result(self):
        self.configure(work={"fill": True}, home={})
        result = self.tool({"origin": WWW}, WWW)
        self.assertEqual((result["code"], result["near_origin"]), ("no_matching_login", ORIGIN))

    def test_the_exact_origin_adds_neither(self):
        result = self.tool({"origin": ORIGIN}, ORIGIN)
        self.assertNotIn("matched_origin", result)
        self.assertNotIn("near_origin", result)


class Audit(unittest.TestCase):
    def test_the_audit_line_names_matched_origin_only_when_there_is_one(self):
        from types import SimpleNamespace
        from unittest import mock

        import server
        srv = SimpleNamespace(core=None, open_page=None)
        with mock.patch.object(server, "fill_login", return_value={"vault": "v", "item_id": "i", "matched_origin": ORIGIN}):
            self.assertEqual(server._login(srv, {})[1:], ("v", "i", {"matched_origin": ORIGIN}))
        with mock.patch.object(server, "fill_login", return_value={"vault": "v", "item_id": "i"}):
            self.assertEqual(server._login(srv, {})[1:], ("v", "i"))


if __name__ == "__main__":
    unittest.main()
