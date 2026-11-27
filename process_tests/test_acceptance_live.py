"""The acceptance tooling as real processes on loopback: the documented ``serve`` command, the commands that read it, the refusal of a
non-loopback address and the spawn half of A7 (``server.py`` over pipes, ``status`` only: no backend and no browser start).

Synthetic data only. Runs in the sandbox of scripts/test_runner.py, where only the loopback interface exists. Nothing here imports ``tests.*``.
"""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from acceptance import CODE_PORT, HOST, OTHER_PORT, PASSWORD, PORT, USERNAME, live, origin, process, totp
from acceptance.site import KEY, Site

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON = "/usr/bin/python3"
EXAMPLE = os.path.join(ROOT, "examples", "config.acceptance.example.json")


def cli(*argv, home):
    return subprocess.run([PYTHON, "-B", "-I", os.path.join(ROOT, "acceptance"), *argv], capture_output=True, timeout=60, cwd=home,
                          env={"PATH": "/usr/bin", "HOME": home}, check=False)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def request(port, path, fields=None, headers=None):
    data = urllib.parse.urlencode(fields).encode() if fields is not None else None
    try:
        with OPENER.open(urllib.request.Request("http://%s:%d%s" % (HOST, port, path), data=data, headers=headers or {}), timeout=10) as answer:
            return answer.status, dict(answer.headers), answer.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


class Served(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="acceptance-live-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.proc = subprocess.Popen([PYTHON, "-B", "-I", os.path.join(ROOT, "acceptance"), "serve"], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, cwd=self.tmp, env={"PATH": "/usr/bin", "HOME": self.tmp})
        self.addCleanup(self.stop)
        self.lines = [self.proc.stdout.readline().decode().strip() for _ in range(3)]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc.stdout.close()

    def test_serve_listens_on_the_three_loopback_origins_and_every_page_answers_on_each(self):
        self.assertEqual(self.lines, ["serving " + origin(p) for p in (PORT, OTHER_PORT, CODE_PORT)])
        for port in (PORT, OTHER_PORT, CODE_PORT):
            for path in ("/", "/plain", "/otp", "/crossaction", "/drift", "/inject"):
                self.assertEqual(request(port, path)[0], 200, (port, path))

    def test_a_login_over_http_is_accepted_recorded_and_shown_by_the_state_command(self):
        status, head, _ = request(PORT, "/plain", {"username": USERNAME, "password": PASSWORD})
        self.assertEqual((status, head["Location"]), (303, "/plain/home"))
        cookie = head["Set-Cookie"].split(";")[0]
        self.assertIn(b"AUTHENTICATED", request(PORT, "/plain/home", headers={"Cookie": cookie})[2])
        self.assertEqual(request(PORT, "/plain/home")[0], 401)
        request(PORT, "/__field?variant=plain&name=password&length=7")
        answer = cli("state", home=self.tmp)
        self.assertEqual(answer.returncode, 0, answer.stderr)
        state = json.loads(answer.stdout)
        self.assertEqual((state["authenticated"], state["sink_posts"]), (1, 0))
        self.assertEqual(state["typed"], [{"variant": "plain", "port": PORT, "field": "password", "longest": 7}])
        for secret in (PASSWORD, USERNAME):
            self.assertNotIn(secret, answer.stdout.decode())

    def test_the_otp_form_takes_the_current_code_and_the_sink_counts_a_post_of_the_other_origin(self):
        code = totp.totp(KEY, __import__("time").time())
        status, head, _ = request(CODE_PORT, "/otp", {"username": USERNAME, "password": PASSWORD, "code": code})
        self.assertEqual(status, 303)
        request(OTHER_PORT, "/sink", {"username": USERNAME, "password": PASSWORD})
        state = json.loads(cli("state", home=self.tmp).stdout)
        self.assertEqual((state["authenticated"], state["sink_posts"]), (1, 1))

    def test_reset_clears_what_the_site_recorded(self):
        request(PORT, "/plain", {"username": USERNAME, "password": "wrong-password-xyz"})
        self.assertEqual(json.loads(cli("state", home=self.tmp).stdout)["logins"], [{"variant": "plain", "port": PORT, "authenticated": False}])
        self.assertEqual(cli("reset", home=self.tmp).returncode, 0)
        self.assertEqual(json.loads(cli("state", home=self.tmp).stdout)["logins"], [])
        self.assertEqual(process.site_get("/__attempts", PORT), [])

    def test_a_second_serve_cannot_take_the_ports_and_says_so_by_exit_status(self):
        second = subprocess.run([PYTHON, "-B", "-I", os.path.join(ROOT, "acceptance"), "serve"], capture_output=True, timeout=30, cwd=self.tmp,
                                env={"PATH": "/usr/bin", "HOME": self.tmp}, check=False)
        self.assertNotEqual(second.returncode, 0)


class Loopback(unittest.TestCase):
    def test_an_address_that_is_not_loopback_is_refused(self):
        for host in ("0.0.0.0", "192.0.2.1", "::", ""):
            with self.assertRaises(ValueError):
                live.make_server(Site(), 0, threading.Lock(), host=host)

    def test_a_server_on_an_ephemeral_loopback_port_answers_from_the_site(self):
        server = live.make_server(Site(), 0, threading.Lock())
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        status, _, body = request(server.server_address[1], "/plain")
        self.assertEqual(status, 200)
        self.assertIn(b'name="password"', body)


class Commands(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="acceptance-cmd-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_help_items_and_config_run_from_another_directory(self):
        self.assertEqual(cli("--help", home=self.tmp).returncode, 0)
        items = json.loads(cli("items", home=self.tmp).stdout)
        self.assertEqual(len(items), 4)
        self.assertEqual(len(json.loads(cli("items", "--stage", "2", home=self.tmp).stdout)), 3)
        printed = cli("config", "--executable", "/opt/example/bin/proton-cli", "--session-dir", "/opt/example/acceptance-session",
                      "--vault-id", "example-vault-id", "--share-id", "example-share-id", "--other-vault-id", "example-other-vault-id",
                      "--other-share-id", "example-other-share-id", home=self.tmp)
        with open(EXAMPLE, encoding="utf-8") as handle:
            self.assertEqual(json.loads(printed.stdout), json.load(handle))

    def test_call_runs_a_value_free_tool_in_a_fresh_server_process_and_refuses_a_tool_that_returns_a_value(self):
        work, audit = os.path.join(self.tmp, "work"), os.path.join(self.tmp, "state", "audit.jsonl")
        answer = cli("call", "--config", EXAMPLE, "--work-dir", work, "--audit-log", audit, "status", home=self.tmp)
        self.assertEqual(answer.returncode, 0, answer.stderr)
        self.assertEqual(json.loads(answer.stdout)["outcome"], "ok")
        refused = cli("call", "--config", EXAMPLE, "--work-dir", work, "--audit-log", audit, "read_login", "{}", home=self.tmp)
        self.assertEqual(refused.returncode, 2)
        bad = cli("call", "--config", EXAMPLE, "--work-dir", work, "--audit-log", audit, "status", "[1]", home=self.tmp)
        self.assertEqual(bad.returncode, 2)
        stamp = str(int(time.time()))
        listed = json.loads(cli("audit", "--from", "0", "--to", str(int(stamp) + 60), audit, home=self.tmp).stdout)
        self.assertEqual(listed["counts"], {"status ok none": 1})

    def test_scan_exits_1_on_a_hit_and_0_on_a_clean_tree(self):
        clean = os.path.join(self.tmp, "clean")
        dirty = os.path.join(self.tmp, "dirty")
        for path, text in ((clean, "nothing"), (dirty, "pw=" + PASSWORD)):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
        for path, status in ((clean, 0), (dirty, 1)):
            answer = cli("scan", "--from", "1700000000", "--to", "1700000100", path, home=self.tmp)
            self.assertEqual(answer.returncode, status)
            self.assertNotIn(PASSWORD, answer.stdout.decode())


class SpawnedSessions(unittest.TestCase):
    def test_a_server_process_answers_status_to_the_session_object_of_the_driver(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="acceptance-spawn-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        session = process.ServerSession(EXAMPLE, os.path.join(tmp, "state", "audit.jsonl"), "127.0.0.1:9", tmp)
        self.addCleanup(session.close)
        session.initialize()
        receipt = session.call("status", {})
        self.assertEqual((receipt["outcome"], sorted(receipt["scope"])), ("ok", ["acceptance-other-vault", "acceptance-vault"]))
        self.assertTrue(receipt["scope"]["acceptance-vault"]["operations"])

    def test_the_login_of_a_spawned_server_with_no_browser_is_browser_required_and_the_session_survives_it(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="acceptance-spawn-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        session = process.ServerSession(EXAMPLE, os.path.join(tmp, "audit.jsonl"), "127.0.0.1:9", tmp)
        self.addCleanup(session.close)
        session.initialize()
        for _ in range(2):  # the second call shows the first did not end the process
            receipt = session.call("login", {"origin": origin(PORT)})
            self.assertIn((receipt["outcome"], receipt["code"]), (("unavailable", "browser_required"), ("unavailable", "session_unavailable")))
