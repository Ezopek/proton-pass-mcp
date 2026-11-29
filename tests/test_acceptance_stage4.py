"""The scripted parts of stage 4 of the acceptance procedure (C1 and C2) against the real server, core and adapter over the fake community CLI.

``manage`` runs the steps of docs/ACCEPTANCE.md C1 and C2 over sessions it is given; here each session is the real server in this process.
HARNESS ONLY: no account, no process; the live results are what the procedure is for. Synthetic data only.
"""

import contextlib
import io
import json
import os
import re
import unittest

from acceptance import ALIAS_CORRESPONDENT, ALIAS_TITLE, OTHER_TITLE, OTHER_VAULT, UNLISTED_MAILBOX, VAULT, cli, manage
from acceptance.cli import build_config
from acceptance.expect import EXPECT
from tests.support import EXE
from tests.support.fake_community_cli import seed_alias
from tests.test_acceptance_stage3 import Session
from tests.test_server_tools import SESSION, ToolsCase

MAILBOX = "acceptance.mailbox@example.invalid"
OTHER_MAILBOX = "acceptance.second@example.invalid"
C1_STEPS = ["list-mailboxes", "list-aliases-before", "create-alias", "list-aliases-after-create", "disable-alias", "list-aliases-after-disable",
            "enable-alias", "list-aliases-after-enable", "set-alias-mailbox-default", "control-list-aliases", "audit-lines"]
C2_TOOLS = ("create_alias", "list_aliases", "list_mailboxes", "disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts",
            "set_alias_mailbox")
WRITES = ("aliases-create", "aliases-enable", "aliases-disable", "aliases-contacts-create", "update", "create", "trash")


class Stage4(ToolsCase):
    """The two-vault configuration of ``acceptance.cli.build_config``: ``create``, ``update`` and ``titles`` on in the first vault, off in the other."""

    def configure(self, work=None, home=None):
        config = build_config(EXE, SESSION["directory"], "V-1", "S-1", other=("V-2", "S-2"))
        config["vaults"][VAULT].update(work or {})
        config["vaults"][OTHER_VAULT].update(home or {})
        self.write_config(config)

    def setUp(self):
        super().setUp()
        self.cli.add_mailbox(MAILBOX, default=True)
        self.cli.items[("S-2", "X-1")]["name"] = OTHER_TITLE
        self.sessions = []

    def factory(self, after_call=None):
        def open_session():
            self.sessions.append(Session(self, after_call))
            return self.sessions[-1]
        return open_session

    def audit_text(self):
        if not os.path.exists(self.audit_path):
            return ""
        with open(self.audit_path, encoding="utf-8") as handle:
            return handle.read()

    def c1(self, tag="r1", after_call=None, audit_text=None):
        return manage.run_c1(self.factory(after_call), tag, audit_text or self.audit_text)

    def names(self, verdict):
        return [step["step"] for step in verdict["steps"]]

    def verbs(self):
        return [self.cli.verb(argv) for argv, _ in self.cli.calls]

    def aliases(self):
        return {key: doc for key, doc in self.cli.items.items() if doc["type"] == "alias"}


class C1(Stage4):
    def test_the_alias_path_passes_creates_exactly_one_alias_and_leaves_it_enabled(self):
        verdict = self.c1()
        self.assertEqual([s["step"] for s in verdict["steps"] if not s["pass"]], [])
        self.assertTrue(verdict["passed"])
        self.assertEqual(self.names(verdict), C1_STEPS)
        self.assertEqual(self.verbs().count("aliases-create"), 1)
        (key, alias), = self.aliases().items()
        self.assertEqual(key[1], verdict["alias_id"])
        self.assertEqual((alias["name"], alias["alias_status"], alias["alias_mailboxes"], alias["state"]),
                         (verdict["title"], "enabled", [MAILBOX], 1))
        self.assertEqual(alias["alias"], verdict["address"])
        self.assertRegex(verdict["address"], r"^[a-z0-9]{10}\.[a-z0-9]+@[a-z.]+$")  # a random prefix, what Proton adds, a domain
        self.assertEqual(verdict["left"], {"alias": verdict["alias_id"], "state": "enabled"})
        self.assertEqual((len(self.sessions), [s.closed for s in self.sessions]), (2, [True, True]))  # the control listing is a second process

    def test_the_verdict_holds_the_address_of_the_alias_and_never_the_mailbox(self):
        verdict = self.c1()
        text = json.dumps(verdict)
        self.assertIn(verdict["address"], text)
        self.assertNotIn(MAILBOX, text)
        self.assertEqual([step["mailbox_is_default"] for step in verdict["steps"] if "mailbox_is_default" in step], [True, True])

    def test_the_create_names_neither_a_mailbox_nor_a_prefix_and_the_default_mailbox_is_the_one_used(self):
        self.cli.add_mailbox(OTHER_MAILBOX)
        self.c1()
        argv = next(argv for argv, _ in self.cli.calls if self.cli.verb(argv) == "aliases-create")
        self.assertIn("--mailbox=" + MAILBOX, argv)
        self.assertRegex(next(a for a in argv if a.startswith("--prefix=")), r"^--prefix=[a-z0-9]{10}$")

    def test_the_mailbox_change_to_the_default_writes_nothing(self):
        self.c1()
        self.assertNotIn("update", self.verbs())

    def test_the_calls_and_the_audit_lines_are_the_ones_the_procedure_counts(self):
        verdict = self.c1()
        counts = {}
        for line in self.audit():
            counts[line["tool"]] = counts.get(line["tool"], 0) + 1
            self.assertEqual((line["outcome"], line["code"], line["vault"]), ("ok", "none", VAULT))
        self.assertEqual(counts, {"list_mailboxes": 1, "list_aliases": 5, "create_alias": 1, "disable_alias": 1, "enable_alias": 1,
                                  "set_alias_mailbox": 1})
        self.assertEqual(verdict["steps"][-1], {"step": "audit-lines", "outcome": None, "code": None, "lines": 10, "calls": 10,
                                                "no_address_title_or_mailbox": True, "pass": True})

    def test_only_the_lines_a_run_added_are_judged_so_an_earlier_runs_lines_do_not_count(self):
        first = self.c1("r1")
        second = self.c1("r2")
        self.assertEqual((first["passed"], second["passed"]), (True, True))
        self.assertEqual(second["steps"][-1]["lines"], 10)
        self.assertNotEqual(first["alias_id"], second["alias_id"])
        self.assertEqual(second["steps"][1]["aliases"], 1)  # the second run starts from the first run's alias

    def test_an_address_title_or_mailbox_in_the_audit_log_fails_the_audit_step(self):
        for secret in (MAILBOX, "who@example.invalid", ALIAS_TITLE + " r1"):
            with self.subTest(secret=secret):
                line = json.dumps({"tool": "list_aliases", "vault": VAULT, "outcome": "ok", "code": "none", "x": secret}) + "\n"
                texts = iter((lambda: "", lambda: self.audit_text() + line))  # the second read comes after the run has written its lines
                verdict = manage.run_c1(self.factory(), "r1", lambda: next(texts)())
                self.assertFalse(verdict["passed"])
                self.assertEqual((verdict["steps"][-1]["step"], verdict["steps"][-1]["pass"]), ("audit-lines", False))

    def test_a_missing_or_unrelated_audit_log_fails_the_audit_step(self):
        for after in ("", "unrelated\n"):
            verdict = manage.run_c1(self.factory(), "r9", iter(("", after)).__next__)
            self.assertEqual((verdict["steps"][-1]["step"], verdict["steps"][-1]["pass"]), ("audit-lines", False))
        self.assertFalse(manage.run_c1(self.factory(), "r9", iter(("old\n", "other\n")).__next__)["passed"])  # the log is not the one grown from before

    def test_it_stops_at_the_first_step_that_fails_and_makes_no_alias(self):
        self.configure(work={"create": False})
        verdict = self.c1()
        self.assertFalse(verdict["passed"])
        self.assertEqual(self.names(verdict), ["list-mailboxes", "list-aliases-before", "create-alias", "audit-lines"])
        self.assertEqual(verdict["steps"][2]["code"], "scope_denied")
        self.assertEqual(self.verbs().count("aliases-create"), 0)
        self.assertEqual(verdict["left"], {"alias": None, "state": None})
        self.assertEqual(len(self.sessions), 1)  # no control listing after a failure

    def test_an_account_without_one_verified_default_mailbox_stops_at_the_first_step(self):
        self.cli.mailboxes[0]["default"] = False
        verdict = self.c1()
        self.assertEqual(self.names(verdict), ["list-mailboxes", "audit-lines"])
        self.assertFalse(verdict["passed"])
        self.assertEqual(self.verbs().count("aliases-create"), 0)

    def test_an_uncertain_create_is_a_failed_step_is_not_retried_and_leaves_the_state_unknown(self):
        self.cli.faults["aliases-create"] = self.cli._fail(1, b"boom")
        verdict = self.c1()
        self.assertFalse(verdict["passed"])
        last = verdict["steps"][2]
        self.assertEqual((last["step"], last["outcome"], last["change"]), ("create-alias", "uncertain_write", "unknown"))
        self.assertEqual(self.verbs().count("aliases-create"), 1)
        self.assertEqual(verdict["left"]["alias"], None)

    def test_a_second_alias_that_appears_during_the_run_is_caught_by_the_count(self):
        def add_one(tool, receipt):
            if tool == "create_alias":
                self.cli.add_item(seed_alias("S-1", "A-X", "stray.word123@alias.example.invalid", "enabled", (MAILBOX,), name="Stray"))
        verdict = self.c1(after_call=add_one)
        self.assertFalse(verdict["passed"])
        self.assertEqual([s["step"] for s in verdict["steps"] if not s["pass"]][0], "list-aliases-after-create")
        self.assertNotIn("disable-alias", self.names(verdict))

    def test_a_disable_that_did_not_take_is_caught_by_the_listing_that_follows_it(self):
        def undo(tool, receipt):
            if tool == "disable_alias":
                for doc in self.aliases().values():
                    doc["alias_status"] = "enabled"
        verdict = self.c1(after_call=undo)
        self.assertEqual([s["step"] for s in verdict["steps"] if not s["pass"]][0], "list-aliases-after-disable")
        self.assertNotIn("enable-alias", self.names(verdict))
        self.assertEqual(verdict["left"]["state"], "disabled")  # the toggle itself said so

    def test_a_mailbox_change_that_writes_is_not_a_pass(self):
        self.cli.add_mailbox(OTHER_MAILBOX)

        def move(tool, receipt):
            if tool == "create_alias":
                for doc in self.aliases().values():
                    doc["alias_mailboxes"] = [OTHER_MAILBOX]
        verdict = self.c1(after_call=move)
        last = [s for s in verdict["steps"] if s["step"] == "set-alias-mailbox-default"][0]
        self.assertEqual((last["pass"], last["change"]), (False, "made"))

    def test_a_control_listing_that_does_not_see_the_alias_enabled_fails(self):
        def undo(tool, receipt):
            if tool == "set_alias_mailbox":
                for doc in self.aliases().values():
                    doc["alias_status"] = "disabled"
        verdict = self.c1(after_call=undo)
        self.assertEqual(self.names(verdict)[-2:], ["control-list-aliases", "audit-lines"])
        self.assertEqual([s["step"] for s in verdict["steps"] if not s["pass"]], ["control-list-aliases"])
        self.assertEqual(len(self.sessions), 2)


class C2(Stage4):
    def test_each_alias_tool_is_refused_and_both_listings_are_the_same_before_and_after(self):
        verdict = manage.run_c2(self.factory())
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(self.names(verdict), ["listing-before", "create-alias", "list-aliases", "list-mailboxes", "disable-alias", "enable-alias",
                                               "create-alias-contact", "list-alias-contacts", "set-alias-mailbox", "listing-after",
                                               "aliases-before", "create-alias-unlisted-mailbox", "aliases-after"])
        for step in verdict["steps"][1:9]:
            self.assertIn((step["outcome"], step["code"]), EXPECT["C2"], step["step"])
            self.assertEqual(step.get("change", "none"), "none")
        unlisted = verdict["steps"][-2]
        self.assertIn((unlisted["outcome"], unlisted["code"]), EXPECT["C2-unlisted"])
        self.assertEqual([v for v in self.verbs() if v in WRITES], [])  # nothing that writes reached the backend
        self.assertEqual(self.aliases(), {})

    def test_the_audit_has_the_eight_refusals_on_the_other_vault_and_the_three_calls_on_the_first(self):
        manage.run_c2(self.factory())
        self.assertEqual([(l["tool"], l["vault"], l["outcome"], l["code"]) for l in self.audit()[1:9]],
                         [(tool, OTHER_VAULT, "denied", "scope_denied") for tool in C2_TOOLS])
        self.assertEqual([(l["tool"], l["vault"], l["outcome"], l["code"]) for l in self.audit()[10:]],
                         [("list_aliases", VAULT, "ok", "none"), ("create_alias", VAULT, "denied", "invalid_request"),
                          ("list_aliases", VAULT, "ok", "none")])
        self.assertEqual([l["tool"] for l in self.audit()[:1] + self.audit()[9:10]], ["search", "search"])
        self.assertEqual(len(self.audit()), 13)

    def test_a_vault_that_has_the_permissions_on_is_not_the_one_c2_is_about(self):
        self.configure(home={"create": True, "update": True, "titles": True})
        verdict = manage.run_c2(self.factory())
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["steps"][-1]["step"], "create-alias")  # it stops at the first call that was not refused

    def test_a_flag_left_out_of_the_file_is_off_as_well(self):
        config = build_config(EXE, SESSION["directory"], "V-1", "S-1", other=("V-2", "S-2"))
        for flag in ("create", "update", "titles"):
            del config["vaults"][OTHER_VAULT][flag]
        self.write_config(config)
        self.assertTrue(manage.run_c2(self.factory())["passed"])

    def test_a_mailbox_whose_text_a_listed_address_contains_is_still_refused_because_the_comparison_is_exact(self):
        self.cli.add_mailbox(UNLISTED_MAILBOX + ".x")  # the backend would pick it, as it contains the text: the server must refuse anyway
        verdict = manage.run_c2(self.factory())
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(verdict["steps"][-2]["step"], "create-alias-unlisted-mailbox")
        self.assertEqual(self.verbs().count("aliases-create"), 0)

    def test_a_vault_without_titles_stops_the_second_half_at_its_first_listing(self):
        self.configure(work={"titles": False})
        verdict = manage.run_c2(self.factory())
        self.assertFalse(verdict["passed"])
        self.assertEqual(self.names(verdict)[-1], "aliases-before")

    def test_an_unlisted_mailbox_that_creates_an_alias_is_caught_at_the_create_step(self):
        self.cli.add_mailbox(UNLISTED_MAILBOX)  # the account does have it: the create is now allowed
        verdict = manage.run_c2(self.factory())
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["steps"][-1]["step"], "create-alias-unlisted-mailbox")


class Procedure(Stage4):
    """The text of the procedure against what the runs do."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "ACCEPTANCE.md"), encoding="utf-8") as handle:
            text = handle.read()
        cls.stage = text[text.index("## 7. Stage 4"):text.index("## 8.")]
        cls.sections = {name: cls.stage[cls.stage.index("### " + name):] for name in ("C1", "C2", "C4", "C5")}
        for name, after in (("C1", "### C2"), ("C2", "### C4"), ("C4", "### C5")):
            cls.sections[name] = cls.sections[name][:cls.sections[name].index(after)]

    def test_every_step_c1_and_c2_make_is_named_in_the_text_and_every_step_the_text_names_is_made(self):
        named = set(re.findall(r"`((?:list|create|disable|enable|set|control|audit|listing)-[a-z-]+)`", self.sections["C1"]))
        self.assertEqual(named, set(C1_STEPS))
        c2 = manage.run_c2(self.factory())
        named = set(re.findall(r"`((?:aliases|listing|create-alias-unlisted)-[a-z-]+)`", self.sections["C2"]))  # the eight calls are named by their tools
        self.assertEqual(named, {name for name in self.names(c2) if name.split("-")[0] in ("aliases", "listing") or name.endswith("unlisted-mailbox")})
        self.assertEqual(len(self.names(c2)), 13)
        for tool in C2_TOOLS:
            self.assertIn("`%s`" % tool, self.sections["C2"])

    def test_the_audit_counts_the_text_gives_for_c1_and_c2_are_the_ones_the_runs_make(self):
        self.c1()
        counts = {}
        for line in self.audit():
            counts[line["tool"]] = counts.get(line["tool"], 0) + 1
        text = re.sub(r"\s+", " ", self.sections["C1"])
        for tool, count in counts.items():
            self.assertIn("`%s` %d" % (tool, count), text)
        self.assertIn("(10)", text)
        os.remove(self.audit_path)
        manage.run_c2(self.factory())
        text = re.sub(r"\s+", " ", self.sections["C2"])
        self.assertIn("The audit has %d lines" % len(self.audit()), text)
        self.assertIn("`search` 2", text)
        self.assertIn("`list_aliases` 2 and `create_alias` 1", text)

    def test_the_steps_that_need_the_operator_are_marked_and_the_ones_that_need_nobody_say_so(self):
        for step in ("C1", "C2", "C4", "C5"):
            self.assertIn("**Operator", self.sections[step], step)
        for step in ("C1", "C2"):
            self.assertIn("**Operator:** none", self.sections[step], step)
            self.assertIn("pass aliases list", self.sections[step], step)  # the count outside the server runs the backend's program
        self.assertIn("pass aliases list", self.stage[:self.stage.index("### C1")])  # the count before the first run (U1) is the operator's
        self.assertIn("pass settings mailboxes list", self.stage)

    def test_the_text_says_what_stays_on_the_account_and_when_the_operator_clears_it(self):
        text = re.sub(r"\s+", " ", self.stage)
        for words in ("one alias that this server cannot delete", "fewer than 3 aliases are left", "never retries a create", "no new key",
                      "one disabled alias", "and its one contact", "one alias and one contact"):
            self.assertIn(words, text.replace("**", ""), words)
        self.assertIn("**Operator:** none for the call", self.sections["C4"])

    def test_the_c4_commands_are_calls_of_the_two_alias_tools_that_stop_and_show_the_mail(self):
        calls = re.findall(r"^\$CALL (\w+) '(.*)' >", self.sections["C4"], re.M)
        self.assertEqual([tool for tool, _ in calls], ["disable_alias", "list_aliases"])
        self.assertEqual(json.loads(calls[0][1]), {"vault": VAULT, "item_id": "ALIAS_ITEM_ID"})

    def test_the_text_holds_no_real_vault_address_or_mailbox_and_names_the_placeholders(self):
        for word in ("OPERATOR_VAULT", "CORRESPONDENT_ADDRESS", "ALIAS_ITEM_ID"):
            self.assertIn(word, self.stage)
        self.assertEqual(set(re.findall(r"[\w.+-]+@[\w.-]+", self.stage)), set())


class Command(Stage4):
    def run_main(self, *argv, factory=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(list(argv), hooks={"session_factory": factory} if factory else None)
        return status, out.getvalue()

    def manage(self, scenario, *extra):
        return self.run_main("manage", scenario, "--config", "/syn/c.json", "--work-dir", os.path.join(self.tmp, "w"),
                             "--audit-log", self.audit_path, *extra, factory=lambda config, audit, endpoint, home: Session(self))

    def test_c1_reads_the_audit_log_it_is_given_and_prints_the_verdict_with_the_address(self):
        status, text = self.manage("c1", "--tag", "r1")
        verdict = json.loads(text)
        self.assertEqual((status, verdict["passed"]), (0, True))
        self.assertIn(verdict["address"], text)
        self.assertNotIn(MAILBOX, text)
        self.assertEqual(verdict["steps"][-1]["lines"], 10)

    def test_c2_needs_no_tag_and_c1_needs_a_safe_one(self):
        self.assertEqual(self.manage("c2")[0], 0)
        for extra in ((), ("--tag", ""), ("--tag", "a b"), ("--tag", "x" * 33), ("--tag", "../x")):
            self.assertEqual(self.manage("c1", *extra)[0], 2, extra)

    def test_a_failed_run_exits_1(self):
        self.configure(work={"create": False})
        self.assertEqual(self.manage("c1", "--tag", "r1")[0], 1)

    def test_a_log_that_does_not_exist_yet_is_an_empty_one_and_the_run_still_passes(self):
        self.assertFalse(os.path.exists(self.audit_path))
        self.assertEqual(self.manage("c1", "--tag", "fresh")[0], 0)

    def test_call_runs_the_four_alias_tools_that_stop_the_mail_or_list_it_and_not_the_ones_that_create(self):
        self.assertEqual(cli.VALUE_FREE_TOOLS[3:], ("list_aliases", "list_mailboxes", "disable_alias", "enable_alias"))
        for tool in ("create_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"):
            self.assertNotIn(tool, cli.VALUE_FREE_TOOLS)


class Configuration(unittest.TestCase):
    def test_the_other_vault_has_create_update_and_titles_off_in_the_builder_and_in_the_example(self):
        built = build_config(EXE, "/opt/example/acceptance-session", "v1", "s1", other=("v2", "s2"))["vaults"]
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples", "config.acceptance.example.json"),
                  encoding="utf-8") as handle:
            example = json.load(handle)["vaults"]
        for vaults in (built, example):
            self.assertEqual([vaults[OTHER_VAULT][flag] for flag in ("create", "update", "titles")], [False, False, False])
            self.assertEqual([vaults[VAULT][flag] for flag in ("create", "update", "titles")], [True, True, True])
            self.assertNotIn("aliases", vaults[VAULT])  # the alias tools have no flag of their own


class StaleDocs(unittest.TestCase):
    def read(self, *path):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), *path), encoding="utf-8") as handle:
            return handle.read()

    def test_the_backend_document_states_the_number_of_tools_the_server_has(self):
        import server

        words = {21: "twenty-one"}
        self.assertEqual(len(server.TOOLS), 21)
        self.assertIn("The server has %s tools" % words[len(server.TOOLS)], self.read("docs", "COMMUNITY-BACKEND.md"))
        self.assertNotIn("six tools", self.read("docs", "COMMUNITY-BACKEND.md"))
        self.assertIn("offers %s tools" % words[len(server.TOOLS)], self.read("README.md"))

    def test_the_readme_describes_the_acceptance_procedure_for_the_four_stages(self):
        text = re.sub(r"\s+", " ", self.read("README.md"))
        for stage in ("stage 1: `login`", "stage 2: `search`", "stage 3: the management tools", "stage 4: the email alias tools"):
            self.assertIn(stage, text)


class Constants(unittest.TestCase):
    def test_the_title_the_correspondent_and_the_unlisted_mailbox_are_synthetic_and_do_not_disturb_the_searches_of_the_other_stages(self):
        for title in (manage.alias_title("t9"), manage.alias_title("refused")):
            self.assertNotIn("weather", title.lower())  # A2 asks for the one match of "weather"
            self.assertNotIn("example.invalid", title.lower())  # A2's query for the absence of a title
        self.assertEqual(manage.alias_title("t9"), ALIAS_TITLE + " t9")
        for address in (ALIAS_CORRESPONDENT, UNLISTED_MAILBOX):
            self.assertTrue(address.endswith("@example.invalid"))
        self.assertNotEqual(ALIAS_CORRESPONDENT, UNLISTED_MAILBOX)
        self.assertIsNotNone(re.fullmatch(manage.ADDRESS, "k3v9qx2m7d.jasmine329@passinbox.example"))
        self.assertIsNone(manage.ADDRESS.fullmatch("short.jasmine329@passinbox.example"))
