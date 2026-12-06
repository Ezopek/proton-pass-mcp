"""The acceptance driver takes the server command as a parameter: the Python server by default, any other command on request."""

import unittest
from unittest import mock

from acceptance import cli, probe, process


class Args:
    def __init__(self, text=None):
        self.server_command = text


class ServerCommand(unittest.TestCase):
    def argv_of(self, **kwargs):
        with mock.patch.object(process.subprocess, "Popen") as popen:
            process.ServerSession("/c.json", "/a.jsonl", "127.0.0.1:9", "/h", **kwargs)
        return popen.call_args.args[0]

    def test_the_default_is_the_python_server(self):
        self.assertEqual(self.argv_of(), ["/usr/bin/python3", "-B", "-I", process.SERVER, "--config", "/c.json", "--audit-log", "/a.jsonl",
                                          "--cdp-endpoint", "127.0.0.1:9"])

    def test_a_command_replaces_the_python_server_and_gets_the_same_options(self):
        self.assertEqual(self.argv_of(command=["/opt/ppm/proton-pass-mcp"]),
                         ["/opt/ppm/proton-pass-mcp", "--config", "/c.json", "--audit-log", "/a.jsonl", "--cdp-endpoint", "127.0.0.1:9"])

    def test_the_option_is_split_like_a_shell_line_and_absent_means_python(self):
        self.assertEqual(cli._server_command(Args('"/opt/my dir/ppm" --flag')), ["/opt/my dir/ppm", "--flag"])
        self.assertIsNone(cli._server_command(Args()))
        self.assertIsNone(cli._server_command(Args("")))

    def test_the_factory_binds_the_command_and_a_test_hook_wins(self):
        hook = object()
        self.assertIs(cli._factory(Args("/x/ppm"), hook), hook)
        self.assertIs(cli._factory(Args(), None), process.ServerSession)
        with mock.patch.object(process, "ServerSession") as session:
            cli._factory(Args("/x/ppm"), None)("/c", "/a", "e", "/h")
        session.assert_called_once_with("/c", "/a", "e", "/h", command=["/x/ppm"])

    def test_the_probe_configuration_names_the_command(self):
        self.assertEqual(probe.mcp_config("s.py", "/c", "/a", command=["/x/ppm"]),
                         {"mcpServers": {"protonpass": {"type": "stdio", "command": "/x/ppm", "args": ["--config", "/c", "--audit-log", "/a"]}}})
        self.assertEqual(probe.mcp_config("s.py", "/c", "/a")["mcpServers"]["protonpass"]["args"][:3], ["-B", "-I", "s.py"])


if __name__ == "__main__":
    unittest.main()
