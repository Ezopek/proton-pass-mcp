"""H1, H2 and immutability: configuration snapshots and eligibility (design sections 4, 5)."""

import copy
import dataclasses
import json
import os
import sys
import unittest

from tests.support import DISABLED, OK, HarnessCase, default_vaults, make_config, triple
from tests.support import fake_contract
from tests.support.fake_contract import HOST, make_contract


def vault(**over):
    base = {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": False, "read": ["login.password"]}
    base.update(over)
    return base


def config(**top):
    cfg = make_config()
    cfg.update(top)
    return cfg


class InvalidConfigs(HarnessCase):
    """H1: each defect fails closed for every call; the next call after a valid file proceeds."""

    def status(self, core=None):
        return (core or self.make_core()).call("status", {})

    def assertDisabledThenRecovers(self, writer):
        core = self.make_core()
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)
        writer()
        receipt = core.call("status", {})
        self.assertTriple(receipt, DISABLED)
        self.assertNotIn("scope", receipt)
        self.write_config()  # next call after the file is made valid proceeds, no latch
        self.assertTriple(core.call("status", {}), OK)

    def test_H1_file_missing(self):
        self.assertDisabledThenRecovers(lambda: os.remove(self.config_path))

    def test_H1_path_is_a_directory(self):
        def writer():
            os.remove(self.config_path)
            os.mkdir(self.config_path)

        core = self.make_core()
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)
        writer()
        self.assertTriple(core.call("status", {}), DISABLED)
        os.rmdir(self.config_path)
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)

    def test_H1_malformed_json_variants(self):
        for name, raw in {
            "garbage": b"not json",
            "empty": b"",
            "truncated": b'{"schema": "protonpass-tools.config/v1", ',
            "trailing data": json.dumps(make_config()).encode() + b" {}",
            "invalid utf-8": b'{"schema": "\xff"}',
            "bom": b"\xef\xbb\xbf" + json.dumps(make_config()).encode(),
            "nan": b'{"schema": "protonpass-tools.config/v1", "x": NaN}',
            "infinity": b'{"schema": "protonpass-tools.config/v1", "x": Infinity}',
            "array": b"[]",
            "string": b'"x"',
        }.items():
            with self.subTest(case=name):
                self.assertDisabledThenRecovers(lambda raw=raw: self.write_config(raw=raw))

    def test_H1_duplicate_keys_at_every_level(self):
        good = json.dumps(make_config())
        dups = {
            "top": good[:-1] + ', "schema": "protonpass-tools.config/v1"}',
            "session": good.replace('"type": "user"', '"type": "user", "type": "pat"'),
            "vaults": good.replace('"vaults": {', '"vaults": {"work": {}, ', 1),
            "vault entry": good.replace('"search": true', '"search": true, "search": false'),
        }
        for name, raw in dups.items():
            with self.subTest(case=name):
                json.loads(raw)  # each is JSON a naive parser would accept
                self.assertDisabledThenRecovers(lambda raw=raw: self.write_config(raw=raw))

    def test_H1_schema_and_unknown_keys(self):
        bad = {
            "wrong schema": config(schema="protonpass-tools.config/v2"),
            "schema not str": config(schema=1),
            "unknown top key": config(extra={}),
            "missing session": {k: v for k, v in make_config().items() if k != "session"},
            "missing vaults": {k: v for k, v in make_config().items() if k != "vaults"},
            "missing schema": {k: v for k, v in make_config().items() if k != "schema"},
            # CHANGED (create): `create` and `update` are now the two vault write flags (test_H1_write_flags_...); delete and export stay unknown
            "unknown vault key delete": config(vaults={"work": vault(delete=True)}),
            "unknown vault key export": config(vaults={"work": vault(export=True)}),
            "unknown vault key note": config(vaults={"work": vault(note=["note.body"])}),
            "unknown session key": config(session={"directory": "/d", "type": "user", "executable": "/e", "x": 1}),
        }
        for name, cfg in bad.items():
            with self.subTest(case=name):
                self.assertDisabledThenRecovers(lambda cfg=cfg: self.write_config(cfg))

    def test_H1_unknown_or_future_selectors(self):
        # Story 2.1 made `note.body` a valid selector (test_note.py); every other note spelling stays unknown
        for selector in ("note.text", "note", "NOTE.BODY", "note.body ", "login.totp ", "login.url", "login", "",
                         "LOGIN.PASSWORD", "login.password "):
            with self.subTest(selector=selector):
                cfg = config(vaults={"work": vault(read=[selector])})
                self.assertDisabledThenRecovers(lambda cfg=cfg: self.write_config(cfg))

    def test_H1_session_defects(self):
        good = {"directory": "/syn/d1", "type": "user", "executable": "/syn/bin/pass-cli"}
        bad = {
            "relative directory": dict(good, directory="syn/d1"),
            "unnormalized directory": dict(good, directory="/syn/../syn/d1"),
            "trailing slash directory": dict(good, directory="/syn/d1/"),
            "double slash directory": dict(good, directory="/syn//d1"),
            "nul directory": dict(good, directory="/syn/d\u00001"),
            "relative executable": dict(good, executable="pass-cli"),
            "unnormalized executable": dict(good, executable="/syn/./bin/pass-cli"),
            "unknown type": dict(good, type="root"),
            "type not str": dict(good, type=1),
            "missing directory": {k: v for k, v in good.items() if k != "directory"},
            "directory not str": dict(good, directory=5),
            "empty executable": dict(good, executable=""),
        }
        for name, session in bad.items():
            with self.subTest(case=name):
                self.assertDisabledThenRecovers(lambda s=session: self.write_config(config(session=s)))
        for stype in ("user", "pat", "agent"):
            self.write_config(config(session=dict(good, type=stype)))
            self.assertTriple(self.make_core().call("status", {}), OK)

    def test_H1_vault_map_defects(self):
        many = {"v%d" % i: vault(vault_id="V%d" % i, share_id="S%d" % i) for i in range(65)}
        bad = {
            "no vaults": {},
            "65 vaults": many,
            "vaults not object": [],
            "uppercase key": {"Work": vault()},
            "leading dash key": {"-work": vault()},
            "leading underscore key": {"_work": vault()},
            "space key": {"my work": vault()},
            "unicode key": {"wörk": vault()},
            "65 char key": {"a" * 65: vault()},
            "empty key": {"": vault()},
            "trailing newline key": {"work\n": vault()},
            "duplicate vault_id": {"a": vault(), "b": vault(share_id="S-2")},
            "duplicate share_id": {"a": vault(), "b": vault(vault_id="V-2")},
            "missing vault_id": {"a": {k: v for k, v in vault().items() if k != "vault_id"}},
            "missing share_id": {"a": {k: v for k, v in vault().items() if k != "share_id"}},
            "empty vault_id": {"a": vault(vault_id="")},
            "empty share_id": {"a": vault(share_id="")},
            "vault_id not str": {"a": vault(vault_id=1)},
            "vault_id too long": {"a": vault(vault_id="x" * 513)},
            "vault_id multibyte too long": {"a": vault(vault_id="é" * 257)},
            "vault_id control char": {"a": vault(vault_id="V\n1")},
            "search not bool": {"a": vault(search="yes")},
            "search int": {"a": vault(search=1)},
            "titles null": {"a": vault(titles=None)},
            "read not list": {"a": vault(read="login.password")},
            "read duplicate": {"a": vault(read=["login.password", "login.password"])},
            "read non-str": {"a": vault(read=[1])},
            "read unhashable list element": {"a": vault(read=[[]])},
            "read unhashable object element": {"a": vault(read=[{}])},
            "read null element": {"a": vault(read=[None])},
            "read bool element": {"a": vault(read=[True])},
            "entry not object": {"a": []},
        }
        for name, vaults in bad.items():
            with self.subTest(case=name):
                self.assertDisabledThenRecovers(lambda v=vaults: self.write_config(config(vaults=v)))

    def test_H1_boundary_values_that_are_valid(self):
        edge = {
            "k" + "x" * 63: vault(vault_id="x" * 512, share_id="é" * 256),
            "0-_9": vault(vault_id="V-last", share_id="S-last", read=[], search=False, titles=True),
        }
        edge.update({"v%d" % i: vault(vault_id="V%d" % i, share_id="S%d" % i) for i in range(62)})
        self.assertEqual(len(edge), 64)
        self.write_config(config(vaults=edge))
        receipt = self.make_core().call("status", {})
        self.assertTriple(receipt, OK)
        self.assertEqual(len(receipt["scope"]), 64)

    def test_H1_defaults_for_omitted_search_titles_read(self):
        self.write_config(config(vaults={"w": {"vault_id": "V", "share_id": "S"}}))
        receipt = self.make_core().call("status", {})
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["scope"], {"w": {"titles": False, "operations": {}, "read": {}}})

    def test_H1_write_flags_default_off_and_must_be_booleans(self):
        # create/update: independent, default False, strict booleans; they add no read, search or title permission
        self.write_config(config(vaults={"w": {"vault_id": "V", "share_id": "S", "create": True}}))
        receipt = self.make_core().call("status", {})
        self.assertTriple(receipt, OK)
        self.assertEqual(receipt["scope"], {"w": {"titles": False, "read": {}, "operations": {  # listed, but not enabled: no contract is bound
            "create.login": {"enabled": False, "reason_required": False}, "create.note": {"enabled": False, "reason_required": False},
            "alias.create": {"enabled": False, "reason_required": False},
            "alias.contact_create": {"enabled": False, "reason_required": False}}}})
        for flags in ({"create": "yes"}, {"update": 1}, {"create": None}, {"update": [True]}, {"delete": True}, {"export": True}):
            self.write_config(config(vaults={"w": dict({"vault_id": "V", "share_id": "S"}, **flags)}))
            self.assertTriple(self.make_core().call("status", {}), DISABLED)

    def test_H1_oversize_file(self):
        core = self.make_core()
        pad = " " * (1024 * 1024 + 1)
        self.write_config(raw=json.dumps(make_config()) + pad)
        self.assertTriple(core.call("status", {}), DISABLED)
        self.write_config(raw=json.dumps(make_config()) + " " * 1000)  # whitespace within limits is fine
        self.assertTriple(core.call("status", {}), OK)

    def test_H1_load_config_raises_only_config_error_for_every_defect(self):
        from protonpass_tools.core import ConfigError, load_config

        for name, vaults in {
            "unhashable selector": {"a": vault(read=[[]])}, "dict selector": {"a": vault(read=[{}])},
            "null selector": {"a": vault(read=[None])}, "vaults list": [], "entry list": {"a": []},
        }.items():
            with self.subTest(case=name):
                self.write_config(config(vaults=vaults))
                with self.assertRaises(ConfigError):
                    load_config(self.config_path)

    def test_H1_a_fifo_or_other_non_regular_file_is_refused_without_blocking(self):
        core = self.make_core()
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)
        os.remove(self.config_path)
        os.mkfifo(self.config_path)  # opening a FIFO for reading would otherwise block forever
        self.assertTriple(core.call("status", {}), DISABLED)
        os.remove(self.config_path)
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)

    def test_H1_unusable_locators_on_a_direct_core(self):
        self.write_config()
        for name, locator in {
            "none": None, "empty": "", "relative": "config.json", "dot relative": "./config.json",
            "unnormalized": self.tmp + "/x/../config.json", "trailing slash": self.config_path + "/",
            "nul": self.config_path + "\x00", "bytes": os.fsencode(self.config_path), "int": 3,
        }.items():
            with self.subTest(case=name):
                core = self.make_core(config_locator=locator)
                for op, args in (("status", {}), ("discover", {"x": 1}), ("read.login", {})):
                    receipt = core.call(op, args)
                    self.assertIn(triple(receipt), (DISABLED, ("denied", "invalid_request", "correct_request")))
                self.assertTriple(core.call("status", {}), DISABLED)

    def test_H1_permissions_added_and_removed_between_calls_are_honored(self):
        core = self.make_core()
        self.write_config(config(vaults={"work": vault(read=[], search=False)}))
        self.assertEqual(core.call("status", {})["scope"]["work"]["operations"], {})
        self.write_config(config(vaults={"work": vault(read=["login.email"], search=True)}))
        scope = core.call("status", {})["scope"]["work"]
        self.assertEqual(sorted(scope["operations"]), ["discover", "read.login"])
        self.assertEqual(list(scope["read"]), ["login.email"])
        self.write_config(config(vaults={"work": vault(read=["login.email", "login.password"], search=False, titles=True)}))
        scope = core.call("status", {})["scope"]["work"]
        self.assertEqual(sorted(scope["operations"]), ["alias.contact_list", "alias.list", "alias.mailboxes", "read.login"])  # titles: the alias listings
        self.assertEqual(sorted(scope["read"]), ["login.email", "login.password"])
        self.assertTrue(scope["titles"])
        self.write_config(config(vaults={"other": vault(vault_id="V-9", share_id="S-9")}))
        self.assertEqual(list(core.call("status", {})["scope"]), ["other"])

    def test_H1_no_last_good_fallback_and_no_port_use(self):
        core = self.make_core()
        self.write_config()
        self.assertTriple(core.call("status", {}), OK)
        self.write_config(raw=b"{")
        for _ in range(3):
            self.assertTriple(core.call("status", {}), DISABLED)
        self.assertEqual(self.port.calls, [])

    def test_H1_locator_is_fixed_for_the_life_of_the_core(self):
        other = os.path.join(self.tmp, "other.json")
        self.write_config()
        with open(other, "w", encoding="utf-8") as fh:
            json.dump(config(vaults={"other": vault(vault_id="V-9", share_id="S-9")}), fh)
        core = self.make_core()
        self.assertEqual(list(core.call("status", {})["scope"]), ["work"])
        self.assertFalse(hasattr(core, "set_locator") or hasattr(core, "set_config"))
        self.assertEqual(list(core.call("status", {})["scope"]), ["work"])


class Eligibility(HarnessCase):
    """H2: affected operations show enabled false without host identity, matching pins, port or one contract."""

    def setUp(self):
        super().setUp()
        self.write_config(config(vaults={"work": vault(read=["login.password", "login.email"])}))

    def scope(self, **overrides):
        return self.make_core(**overrides).call("status", {})["scope"]["work"]

    def assertAll(self, scope, enabled):
        self.assertEqual(scope["operations"]["discover"]["enabled"], enabled, scope)
        self.assertEqual(scope["operations"]["read.login"]["enabled"], enabled, scope)
        for selector in ("login.password", "login.email"):
            self.assertEqual(scope["read"][selector]["enabled"], enabled, scope)

    def test_H2_control_fully_eligible_core_shows_enabled(self):
        self.port = object()  # presence is what matters for status; nothing is dispatched
        scope = self.scope(port=self.port)
        self.assertAll(scope, True)
        self.assertEqual(scope["operations"]["discover"]["reason_required"], False)

    def test_H2_missing_host_identity(self):
        self.assertAll(self.scope(port=object(), host_identity=None), False)

    def test_H2_host_identity_mismatch(self):
        from protonpass_tools.contracts import HostIdentity

        self.assertAll(self.scope(port=object(), host_identity=HostIdentity("host-synthetic", "9-other")), False)

    def test_H2_platform_pin_mismatch(self):
        contract = make_contract(platform_pin=("nonexistent-os", "nonexistent-machine"))
        self.assertAll(self.scope(port=object(), contracts=(contract,)), False)

    def test_H2_no_port(self):
        self.assertAll(self.scope(port=None), False)

    def test_H2_no_contract_at_all(self):
        self.assertAll(self.scope(port=object(), contracts=()), False)

    def test_H2_two_eligible_contracts(self):
        second = make_contract(contract_id="fake-second-v0")
        self.assertAll(self.scope(port=object(), contracts=(make_contract(), second)), False)

    def test_H2_one_ineligible_plus_one_eligible_is_enabled(self):
        other = make_contract(contract_id="fake-other-v0", platform_pin=("x", "y"))
        self.assertAll(self.scope(port=object(), contracts=(other, make_contract())), True)

    def test_H2_session_type_outside_contract_session_types(self):
        contract = make_contract(session_types=frozenset({"pat"}))
        self.assertAll(self.scope(port=object(), contracts=(contract,)), False)

    def test_H2_operation_missing_from_contract_disables_only_that_operation(self):
        scope = self.scope(port=object(), contracts=(make_contract(operations=frozenset({"discover"})),))
        self.assertTrue(scope["operations"]["discover"]["enabled"])
        self.assertFalse(scope["operations"]["read.login"]["enabled"])
        self.assertFalse(scope["read"]["login.password"]["enabled"])

    def test_H2_selector_missing_from_contract_map_disables_only_that_selector(self):
        contract = make_contract(selector_map={"login.password": "password"})
        scope = self.scope(port=object(), contracts=(contract,))
        self.assertTrue(scope["read"]["login.password"]["enabled"])
        self.assertFalse(scope["read"]["login.email"]["enabled"])
        self.assertTrue(scope["operations"]["read.login"]["enabled"])

    def test_H2_status_lists_no_ids_paths_or_secrets(self):
        self.port = object()
        receipt = self.make_core(port=self.port).call("status", {})
        text = json.dumps(receipt)
        for needle in ("V-1", "S-1", "/syn/", "pass-cli", "fake-pass-cli-offline-v0", "host-synthetic"):
            self.assertNotIn(needle, text)
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "scope"})

    def test_H2_unavailable_status_when_nothing_is_eligible_is_still_ok_and_never_dispatches(self):
        core = self.make_core(host_identity=None)
        self.assertTriple(core.call("status", {}), OK)
        self.assertEqual(self.port.calls, [])


class Immutability(HarnessCase):
    """Snapshots, contracts and contract lists cannot be mutated by a caller to widen access."""

    def test_snapshot_is_deeply_immutable(self):
        from protonpass_tools.core import load_config

        self.write_config()
        snap = load_config(self.config_path)
        key = next(iter(snap.vaults))
        entry = snap.vaults[key]
        for target, attr in ((snap, "vaults"), (snap, "session"), (entry, "search"), (entry, "read"), (snap.session, "directory")):
            with self.subTest(attr=attr):
                with self.assertRaises(dataclasses.FrozenInstanceError):
                    setattr(target, attr, None)
        with self.assertRaises(TypeError):
            snap.vaults["evil"] = entry
        with self.assertRaises(TypeError):
            del snap.vaults[key]
        self.assertIsInstance(entry.read, tuple)
        with self.assertRaises(AttributeError):
            entry.read.append("login.username")
        self.assertEqual(entry.read, ("login.password",))
        self.assertNotIn("evil", snap.vaults)

    def test_snapshots_are_independent_per_load(self):
        from protonpass_tools.core import load_config

        self.write_config()
        a = load_config(self.config_path)
        self.write_config(config(vaults={"other": vault(vault_id="V-9", share_id="S-9")}))
        b = load_config(self.config_path)
        self.assertEqual(list(a.vaults), ["work"])
        self.assertEqual(list(b.vaults), ["other"])

    def test_load_config_rejects_what_core_rejects(self):
        from protonpass_tools.core import ConfigError, load_config

        self.write_config(raw=b"{}")
        with self.assertRaises(ConfigError):
            load_config(self.config_path)

    def test_contract_mappings_cannot_be_mutated_or_aliased(self):
        selector_map = {"login.password": "password"}
        state_map = {"Active": "active"}
        contract = make_contract(selector_map=selector_map, state_map=state_map)
        selector_map["login.username"] = "username"  # mutate the caller's original dict
        state_map["Evil"] = "active"
        self.assertEqual(dict(contract.selector_map), {"login.password": "password"})
        self.assertEqual(dict(contract.state_map), {"Active": "active"})
        with self.assertRaises(TypeError):
            contract.selector_map["login.username"] = "username"
        with self.assertRaises(dataclasses.FrozenInstanceError):
            contract.operations = frozenset()
        self.assertIsInstance(contract.operations, frozenset)
        self.assertIsInstance(contract.session_types, frozenset)
        self.assertIsInstance(contract.covered_states, frozenset)
        self.assertIsInstance(contract.error_classes, tuple)

    def test_contract_collections_are_copied_from_mutable_inputs(self):
        ops = {"discover"}
        contract = make_contract(operations=ops, session_types={"user"}, covered_states={"active"},
                                 error_classes=list(fake_contract.error_classes()))
        ops.add("read.login")
        self.assertEqual(contract.operations, frozenset({"discover"}))
        self.assertIsInstance(contract.error_classes, tuple)

    def test_core_copies_the_contract_sequence(self):
        self.write_config()
        contracts = [make_contract()]
        core = self.make_core(port=object(), contracts=contracts)
        self.assertTrue(core.call("status", {})["scope"]["work"]["operations"]["discover"]["enabled"])
        contracts.append(make_contract(contract_id="fake-second-v0"))  # would make two eligible if aliased
        self.assertTrue(core.call("status", {})["scope"]["work"]["operations"]["discover"]["enabled"])
        contracts.clear()
        self.assertTrue(core.call("status", {})["scope"]["work"]["operations"]["discover"]["enabled"])

    def test_host_identity_and_platform_pin_are_immutable_values(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            HOST.version = "x"
        self.assertEqual(make_contract().platform_pin, (sys.platform, __import__("platform").machine()))

    def test_status_receipt_is_a_fresh_plain_structure_each_time(self):
        self.write_config()
        core = self.make_core()
        first = core.call("status", {})
        self.assertIs(first["scope"]["work"]["operations"]["discover"]["enabled"], True)  # eligible harness core
        first["scope"]["work"]["operations"]["discover"]["enabled"] = "MUTATED"
        first["scope"]["evil"] = {}
        second = core.call("status", {})
        self.assertNotIn("evil", second["scope"])
        self.assertIs(second["scope"]["work"]["operations"]["discover"]["enabled"], True)
        self.assertEqual(copy.deepcopy(second), second)


if __name__ == "__main__":
    unittest.main()
