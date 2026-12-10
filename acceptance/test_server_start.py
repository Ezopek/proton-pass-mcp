"""Offline tests: ``--server-command`` on Windows paths, and the environment of the server process."""

import unittest

from .cli import split_command
from .process import server_env


class SplitCommand(unittest.TestCase):
    def test_posix_rules_on_linux(self):
        self.assertEqual(split_command('"/opt/my dir/ppm" --flag', windows=False), ["/opt/my dir/ppm", "--flag"])
        self.assertEqual(split_command(r"a\ b", windows=False), ["a b"])

    def test_windows_keeps_backslashes(self):
        self.assertEqual(split_command(r"C:\tools\ppm.exe --flag", windows=True), [r"C:\tools\ppm.exe", "--flag"])

    def test_windows_double_quotes_group(self):
        self.assertEqual(split_command(r'"C:\Program Files\ppm\ppm.exe" --flag', windows=True), [r"C:\Program Files\ppm\ppm.exe", "--flag"])


class ShellStrippedQuotes(unittest.TestCase):
    exe = r"C:\Users\Jane Doe\ppm\ppm.exe"

    def test_path_with_spaces_without_quotes(self):
        self.assertEqual(split_command(self.exe, windows=True, isfile=lambda p: p == self.exe), [self.exe])

    def test_path_with_spaces_and_arguments(self):
        self.assertEqual(split_command(self.exe + " --flag x", windows=True, isfile=lambda p: p == self.exe), [self.exe, "--flag", "x"])


class ServerEnv(unittest.TestCase):
    def test_linux_is_unchanged(self):
        self.assertEqual(server_env("/h", {"SystemRoot": "x"}, windows=False), {"PATH": "/usr/bin", "HOME": "/h"})

    def test_windows_carries_systemroot(self):
        env = server_env(r"C:\h", {"SYSTEMROOT": r"C:\Windows", "Path": r"C:\Windows\System32", "SECRET": "no"}, windows=True)
        self.assertEqual(env, {"HOME": r"C:\h", "SystemRoot": r"C:\Windows", "PATH": r"C:\Windows\System32"})


if __name__ == "__main__":
    unittest.main()
