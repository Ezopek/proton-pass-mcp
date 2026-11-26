"""K1: guard regression tests with positive controls (design sections 12-13).

Denials are proven before contact: sockets are never created, no packet is
sent, no lookup is made, nothing is spawned and no real-home path is opened.
Synthetic ``sys.audit`` dispatch exercises events whose real call would need a
socket. Every test drains the recorded violations it intentionally provoked.
"""

import os
import socket
import subprocess
import sys
import tempfile
import unittest

from tests.support import guards


class GuardTestCase(unittest.TestCase):
    def setUp(self):
        guards.drain_violations()

    def tearDown(self):
        self.assertEqual(guards.drain_violations(), [], "unexpected guard violation")

    def assertDenied(self, count=1):
        seen = guards.drain_violations()
        self.assertEqual(len(seen), count, seen)
        return seen


class NetworkGuards(GuardTestCase):
    def test_K1_udp_socket_creation_denied(self):
        with self.assertRaises(guards.GuardError):
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.assertDenied()

    def test_K1_tcp_socket_creation_denied(self):
        with self.assertRaises(guards.GuardError):
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.assertDenied()

    def test_K1_unix_and_raw_style_socket_creation_denied(self):
        with self.assertRaises(guards.GuardError):
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.assertDenied()

    def test_K1_socket_class_is_not_replaced(self):
        import _socket

        self.assertTrue(issubclass(socket.socket, _socket.socket))
        self.assertEqual(socket.socket.__module__, "socket")
        import ssl  # must still import with the guard installed

        self.assertTrue(hasattr(ssl, "SSLContext"))

    def test_K1_numeric_udp_sendto_cannot_occur(self):
        # no socket can be created, so no datagram can be sent from one
        with self.assertRaises(guards.GuardError):
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 9))
        self.assertDenied()

    def test_K1_synthetic_network_events_denied(self):
        events = [
            ("socket.sendto", (None, ("127.0.0.1", 9))),
            ("socket.connect", (None, ("127.0.0.1", 9))),
            ("socket.sendmsg", (None, ("127.0.0.1", 9))),
            ("socket.bind", (None, ("127.0.0.1", 0))),
            ("socket.getaddrinfo", ("example.invalid", 80, 0, 0, 0)),
            ("socket.gethostbyname", ("example.invalid",)),
            ("socket.gethostbyaddr", ("127.0.0.1",)),
            ("socket.getnameinfo", (("127.0.0.1", 80),)),
            ("http.client.connect", (None, "example.invalid", 80)),
            ("urllib.Request", ("https://example.invalid/", None, {}, "GET")),
            ("webbrowser.open", ("https://example.invalid/",)),
        ]
        for event, args in events:
            with self.subTest(event=event):
                with self.assertRaises(guards.GuardError):
                    sys.audit(event, *args)
                self.assertDenied()


class ProcessGuards(GuardTestCase):
    def test_K1_subprocess_popen_denied(self):
        with self.assertRaises(guards.GuardError):
            subprocess.Popen(["/bin/true"])
        self.assertDenied()

    def test_K1_synthetic_process_events_denied(self):
        # synthetic dispatch only: a real fork/exec must never be attempted here
        for event, args in [
            ("os.system", (b"true",)),
            ("os.exec", ("/bin/true", ["true"], None)),
            ("os.posix_spawn", ("/bin/true", ["true"], None)),
            ("os.spawn", (0, "/bin/true", ["true"], None)),
            ("os.fork", ()),
            ("os.forkpty", ()),
            ("ctypes.dlopen", ("libc.so.6",)),
        ]:
            with self.subTest(event=event):
                with self.assertRaises(guards.GuardError):
                    sys.audit(event, *args)
                self.assertDenied()


class HomeGuards(GuardTestCase):
    def test_K1_real_home_config_open_denied(self):
        home = guards.real_home()
        self.assertIsNotNone(home)
        with self.assertRaises(guards.GuardError):
            open(os.path.join(home, ".cfgdir", "config.yaml"))
        self.assertDenied()

    def test_K1_real_home_denied_via_dotdot_symlink_and_bytes(self):
        home = guards.real_home()
        target = os.path.join(home, ".cfgdir", "config.yaml")
        with tempfile.TemporaryDirectory(prefix="pptools-link-") as tmp:
            link = os.path.join(tmp, "link")
            os.symlink(os.path.join(home, ".cfgdir"), link)  # creating a link reads nothing
            for path in (
                os.path.join(link, "config.yaml"),
                os.path.join(home, "..", os.path.basename(home), ".cfgdir", "config.yaml"),
                os.fsencode(target),
            ):
                with self.subTest(path=path):
                    with self.assertRaises(guards.GuardError):
                        open(path, "rb")
                    self.assertDenied()

    def test_K1_environment_is_synthetic_and_scrubbed(self):
        home = os.environ["HOME"]
        self.assertNotIn(home, guards._state["real_homes"])
        self.assertTrue(home.startswith(os.path.realpath(guards._state["tmp"])) or home.startswith(guards._state["tmp"]))
        for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
            self.assertTrue(os.environ[name].startswith(home), name)
        for name in os.environ:
            self.assertFalse(name.startswith(("PROTON_", "PASS_")), name)
            self.assertNotIn("TOKEN", name.upper())


class PositiveControls(GuardTestCase):
    """The guard must allow benign work, otherwise denial tests prove nothing."""

    def test_K1_control_synthetic_tmp_file_is_readable(self):
        with tempfile.TemporaryDirectory(prefix="pptools-ctl-") as tmp:
            path = os.path.join(tmp, "f.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("ok")
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "ok")

    def test_K1_control_repository_file_is_readable(self):
        with open(os.path.join(guards.REPO_ROOT, "tests", "__init__.py"), encoding="utf-8") as fh:
            self.assertIn("guards", fh.read())

    def test_K1_control_synthetic_home_is_usable(self):
        path = os.path.join(os.environ["HOME"], ".config", "probe")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x")
        self.assertTrue(os.path.exists(path))

    def test_K1_control_policy_function_distinguishes_events(self):
        homes = ("/h",)
        roots = ("/h/repo",)
        self.assertIsNone(guards.check_event("os.listdir", ("/",), homes, roots))
        self.assertIsNone(guards.check_event("open", ("/etc/hostname", "r", 0), homes, roots))
        self.assertIsNone(guards.check_event("open", ("/h/repo/x", "r", 0), homes, roots))
        self.assertIsNone(guards.check_event("open", (7, "r", 0), homes, roots))
        self.assertIsNotNone(guards.check_event("open", ("/h/.ssh/id", "r", 0), homes, roots))
        self.assertIsNotNone(guards.check_event("socket.connect", (None, ("1.1.1.1", 1)), homes, roots))
        self.assertIsNotNone(guards.check_event("subprocess.Popen", ("x",), homes, roots))

    def test_K1_control_guard_error_is_not_swallowed_by_except_exception(self):
        swallowed = False
        try:
            try:
                sys.audit("socket.connect", None, ("127.0.0.1", 9))
            except Exception:  # noqa: BLE001 - this is exactly what must not catch it
                swallowed = True
        except guards.GuardError:
            pass
        self.assertFalse(swallowed)
        self.assertDenied()

    def test_K1_control_install_is_idempotent(self):
        before = dict(guards._state)
        self.assertIs(guards.install(), guards._state)
        self.assertEqual(before["tmp"], guards._state["tmp"])


if __name__ == "__main__":
    unittest.main()
