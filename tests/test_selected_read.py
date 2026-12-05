"""The process-local selected read (``build_core`` + ``read_selected``), offline.

Real core + real PassCliAdapter over the fake official CLI, driven through the consumer entrypoint instead of the tool handlers.
Synthetic data only: nothing here starts a process, touches an account or the host.
"""

import contextlib
import io
import logging
import unittest

import protonpass_tools
from protonpass_tools import SelectedReadError, build_core, read_selected
from tests.support import EXE, AdapterCase, two_vault_config
from tests.support.fake_pass_cli import SENT, FakeItem

OPERATIONS = frozenset({"discover", "read.login", "read.note"})


class SelectedReadCase(AdapterCase):
    CONTRACT_OVERRIDES = {"operations": OPERATIONS}
    ALLOW_JSON_VIEW = True

    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_read=("login.password", "login.username", "note.body"), home_read=("login.email",)))
        self.core = self.make_core(contracts=(self.contract(),))
        self.out, self.err = io.StringIO(), io.StringIO()

    def read_value(self, vault="work", item_id="I-1", field="login.password"):
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err):
            return read_selected(self.core, vault, item_id, field)

    def refused(self, **kw):
        with self.assertRaises(SelectedReadError) as caught:
            self.read_value(**kw)
        self.assertEqual(self.cli.specs, [], kw)  # nothing reached the runner
        return caught.exception

    def tearDown(self):
        self.assertEqual((self.out.getvalue(), self.err.getvalue()), ("", ""), "the entrypoint must print nothing")
        super().tearDown()


class Returns(SelectedReadCase):
    def test_each_field_returns_exactly_its_value(self):
        self.work.append(FakeItem("I-6", item_type="note"))
        self.work[-1].note = "  note body \n"
        for vault, item_id, field, expected in (
            ("work", "I-1", "login.password", SENT.PASSWORD),
            ("work", "I-1", "login.username", SENT.USERNAME),
            ("home", "I-4", "login.email", SENT.EMAIL),
        ):
            with self.subTest(field=field):
                self.assertEqual(self.read_value(vault, item_id, field), expected)

    def test_the_value_keeps_leading_and_trailing_whitespace(self):
        for value in (" lead", "trail ", "  both  ", "ends\n", "\nstarts", "\r\n", "tab\t", "é "):
            with self.subTest(value=repr(value)):
                self.work[0].values["password"] = value
                self.assertEqual(self.read_value(), value)

    def test_the_note_body_is_returned_whole(self):
        for note in (" lead\n", "trail \r\n", "a\n\nb\n", "zażółć \U0001f511 "):
            with self.subTest(note=repr(note)):
                self.work[1].note = note
                self.assertEqual(self.read_value(item_id="I-2", field="note.body"), note)

    def test_the_same_argv_as_the_tool_path(self):
        self.read_value()
        self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--output=json")])


class Refusals(SelectedReadCase):
    def test_vault_denial_refuses_before_any_runner_call(self):
        for vault in ("ghost", "WORK", "V-1", ""):
            with self.subTest(vault=vault):
                error = self.refused(vault=vault)
                self.assertEqual((error.outcome, error.code), ("denied", "scope_denied"))

    def test_field_denial_refuses_before_any_runner_call(self):
        self.assertEqual(self.refused(vault="work", field="login.email").code, "scope_denied")  # known selector, not enabled here
        self.assertEqual(self.refused(vault="home", field="login.password").code, "scope_denied")
        self.assertEqual(self.refused(vault="home", item_id="I-5", field="note.body").code, "scope_denied")
        self.assertEqual(self.refused(field="login.totp").code, "scope_denied")  # a readable selector, not enabled here
        self.assertEqual(self.refused(field="login.totp ").code, "invalid_request")
        self.assertEqual(self.refused(field="").code, "invalid_request")

    def test_the_permission_is_read_from_the_current_file_on_each_call(self):
        self.assertEqual(self.read_value(), SENT.PASSWORD)
        self.cli.specs.clear()
        self.write_config(two_vault_config(work_read=("login.username",)))
        self.assertEqual(self.refused().code, "scope_denied")
        self.write_config(two_vault_config(work_read=("login.password",)))
        self.assertEqual(self.read_value(), SENT.PASSWORD)

    def test_an_item_of_another_vault_or_unknown_id_is_refused(self):
        for vault, item_id, field in (("home", "I-1", "login.email"), ("work", "I-4", "login.password"), ("work", "NOPE", "login.password")):
            with self.subTest(vault=vault, item_id=item_id):
                with self.assertRaises(SelectedReadError) as caught:
                    self.read_value(vault, item_id, field)
                self.assertIn(caught.exception.outcome, ("unavailable", "denied"))

    def test_the_wrong_type_is_refused(self):
        for item_id, field in (("I-2", "login.password"), ("I-1", "note.body")):  # a note read as a login, a login read as a note
            with self.subTest(item_id=item_id, field=field):
                self.work[0].values["password"] = SENT.PASSWORD
                with self.assertRaises(SelectedReadError) as caught:
                    self.read_value(item_id=item_id, field=field)
                self.assertEqual(caught.exception.code, "field_missing")

    def test_bad_ids_are_invalid_requests(self):
        for item_id in ("", "a\nb", "x" * 513, 5, None):
            with self.subTest(item_id=repr(item_id)[:20]):
                self.assertEqual(self.refused(item_id=item_id).code, "invalid_request")


class NoLeaks(SelectedReadCase):
    def sweep(self, secret):
        text = " ".join(r.getMessage() for r in self._log_handler.records)
        self.assertNotIn(secret, text)
        self.assertNotIn(secret, repr(self.cli.argvs))

    def test_a_returned_value_is_in_no_log_and_no_argv(self):
        self.read_value()
        self.assertTrue(self._log_handler.records)  # the core's own fixed record exists
        self.sweep(SENT.PASSWORD)
        self.assertEqual(set(self.log_dicts()[-1]), {"operation", "vault_keys", "outcome", "code", "timestamp"})

    def test_exception_text_carries_only_the_fixed_outcome_and_code(self):
        self.work[1].note = "NOTE-SECRET-SENTINEL"
        self.work[0].values["password"] = SENT.PASSWORD
        for kw in ({"vault": "ghost"}, {"item_id": "I-2"}, {"item_id": "NOPE"}, {"field": "login.email"}, {"item_id": "I-1", "field": "note.body"}):
            with self.subTest(kw=kw):
                with self.assertRaises(SelectedReadError) as caught:
                    self.read_value(**kw)
                error = caught.exception
                self.assertEqual(str(error), "%s: %s" % (error.outcome, error.code))
                self.assertEqual(error.args, (str(error),))
                self.assertIsNone(error.__cause__)
                everything = repr(error) + str(error) + repr(vars(error))
                for secret in (SENT.PASSWORD, "NOTE-SECRET-SENTINEL", SENT.USERNAME, "ghost", "NOPE"):
                    self.assertNotIn(secret, everything)
        self.sweep(SENT.PASSWORD)
        self.sweep("NOTE-SECRET-SENTINEL")

    def test_a_core_that_raises_gives_a_fixed_error(self):
        class Raising:
            def call(self, operation, args, **kwargs):
                raise RuntimeError("boom " + SENT.PASSWORD)

        with self.assertRaises(SelectedReadError) as caught:
            read_selected(Raising(), "work", "I-1", "login.password")
        self.assertNotIn(SENT.PASSWORD, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_a_core_that_answers_ok_without_a_string_value_is_an_error(self):
        class Odd:
            def call(self, operation, args, **kwargs):
                return {"outcome": "ok", "code": "none", "value": b"bytes"}

        with self.assertRaises(SelectedReadError):
            read_selected(Odd(), "work", "I-1", "login.password")


class Bootstrap(unittest.TestCase):
    """``build_core`` is the one place the plugin settings become a Core; ``register`` and a consumer share it."""

    def setUp(self):
        self.records = []
        handler = logging.Handler(level=logging.DEBUG)
        handler.emit = self.records.append
        logger = logging.getLogger("protonpass_tools")
        self._saved = (logger.level, logger.propagate)
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        self.addCleanup(lambda: (logger.removeHandler(handler), logger.setLevel(self._saved[0]), setattr(logger, "propagate", self._saved[1])))

    def test_without_a_backend_every_read_fails_closed_and_nothing_is_logged(self):
        for config_path, setting in (("/syn/none.json", None), (None, None), (5, ""), ("/syn/none.json", 7)):
            with self.subTest(setting=repr(setting)):
                with self.assertRaises(SelectedReadError) as caught:
                    read_selected(build_core(config_path, setting), "work", "I-1", "login.password")
                self.assertEqual((caught.exception.outcome, caught.exception.code), ("unavailable", "capability_disabled"))
        self.assertEqual([r for r in self.records if r.levelno >= logging.WARNING], [])

    def test_an_unknown_backend_value_fails_closed_with_the_one_fixed_warning(self):
        with self.assertRaises(SelectedReadError):
            read_selected(build_core("/syn/none.json", "official-2.6"), "work", "I-1", "login.password")
        warnings = [r.getMessage() for r in self.records if r.levelno == logging.WARNING]
        self.assertEqual(warnings, [protonpass_tools.WARNING_TEXT])

    def test_the_module_prints_nothing_and_has_no_main(self):
        self.assertFalse(hasattr(protonpass_tools, "main"))
        import os

        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(protonpass_tools.__file__), "__main__.py")))
        self.assertTrue({"build_core", "read_selected", "SelectedReadError"} <= set(dir(protonpass_tools)))


if __name__ == "__main__":
    unittest.main()
