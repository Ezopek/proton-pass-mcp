"""Offline tests: the browser endpoint is always given, and ``probe`` hands it to the server it configures. Run: ``python3 -B -m unittest acceptance.test_endpoint``."""

import contextlib
import io
import tempfile
import unittest

from . import cli, probe

COMMON = ["--config", "c.json", "--audit-log", "a.jsonl", "--server-command", "/bin/server"]
COMMANDS = {
    "call": ["call", "--work-dir", "w"] + COMMON + ["status"],
    "manage": ["manage", "b2", "--work-dir", "w"] + COMMON,
    "parallel": ["parallel", "--work-dir", "w", "--config", "c.json", "--server-command", "/bin/server"],
    "probe": ["probe", "--client", "x", "--model", "m", "--settings", "s", "--cwd", "d", "--log-dir", "l"] + COMMON,
}


class EndpointTest(unittest.TestCase):
    def test_refused_without_endpoint(self):
        for name, argv in COMMANDS.items():
            with self.subTest(name), contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as raised:
                    cli.main(argv)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--cdp-endpoint", err.getvalue())

    def test_refused_with_empty_endpoint(self):
        for name, argv in COMMANDS.items():
            for empty in ("", "  "):
                with self.subTest(name, empty=empty), contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as raised:
                        cli.main(argv + ["--cdp-endpoint", empty])
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn("empty", err.getvalue())

    def test_endpoint_accepted_by_all(self):
        for name, argv in COMMANDS.items():
            with self.subTest(name):
                args = cli._build().parse_args(argv + ["--cdp-endpoint", "127.0.0.1:1"])
                self.assertEqual(args.cdp_endpoint, "127.0.0.1:1")

    def test_probe_passes_endpoint_to_server_config(self):
        seen = {}

        def runner(argv, cwd, log_dir, mcp, timeout):
            seen["mcp"] = mcp
            return 0

        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as tmp:
            argv = ["probe", "--client", "x", "--model", "m", "--settings", "s", "--cwd", tmp, "--log-dir", tmp] + COMMON
            cli.main(argv + ["--cdp-endpoint", "127.0.0.1:9333"], hooks={"runner": runner})
        args = seen["mcp"]["mcpServers"]["protonpass"]["args"]
        self.assertEqual(args[args.index("--cdp-endpoint") + 1], "127.0.0.1:9333")

    def test_mcp_config_carries_endpoint(self):
        args = probe.mcp_config("c", "a", "h:1", ["/bin/s", "--x"])["mcpServers"]["protonpass"]["args"]
        self.assertEqual(args, ["--x", "--config", "c", "--audit-log", "a", "--cdp-endpoint", "h:1"])


if __name__ == "__main__":
    unittest.main()
