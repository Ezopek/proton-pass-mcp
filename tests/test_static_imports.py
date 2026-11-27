"""K1 static half: every module of the package imports only the standard library or the package itself; the pure ones no process or network module."""

import ast
import os
import sys
import unittest

from tests.support import guards

PRODUCT = os.path.join(guards.REPO_ROOT, "protonpass_tools")
PRODUCT_FILES = ("__init__.py", "contracts.py", "core.py", "pass_cli.py", "community_cli.py", "secret_run.py")  # community_cli: the pure community adapter; secret_run: the decision code of run_with_secret
# live.py: Story 3.2, the only runner importer reachable from build_core. browser_fill.py (browser login fill): the browser login fill's handler; it reaches
# the browser only through the open_page callable its caller passes in. cdp.py: the CDP client behind that callable, the only module with a socket.
# child.py: the process boundary of run_with_secret, the only module that starts the model's command.
HOST_BOUNDARY_FILES = ("live.py", "qualification.py", "runner.py", "browser_fill.py", "cdp.py", "child.py")
FORBIDDEN_ROOTS = {
    "subprocess", "socket", "_socket", "ssl", "urllib", "http", "ctypes", "asyncio", "multiprocessing",
    "selectors", "select", "ftplib", "smtplib", "telnetlib", "xmlrpc", "webbrowser", "pty", "shutil",
    "importlib", "pickle", "requests", "httpx", "aiohttp", "yaml",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_OS_ATTRS = {
    "system", "popen", "fork", "forkpty", "kill", "killpg", "remove", "unlink", "rename", "replace",
    "mkdir", "makedirs", "chmod", "symlink", "link", "write", "truncate", "putenv", "environ",
}
FORBIDDEN_OS_PREFIXES = ("exec", "spawn", "posix_spawn")
# every harness support module (fake CLI, fake ctx, synthetic consumer, ...) must stay socket- and process-free
HARNESS_FORBIDDEN = FORBIDDEN_ROOTS - {"shutil", "importlib", "yaml", "pickle"}


def imports_of(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(a.name, 0) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.module or "", node.level))
    return tree, found


class ProductImports(unittest.TestCase):
    def test_K1_static_product_files_exist(self):
        for name in PRODUCT_FILES + HOST_BOUNDARY_FILES:
            self.assertTrue(os.path.isfile(os.path.join(PRODUCT, name)), name)
        extra = {n for n in os.listdir(PRODUCT) if n.endswith(".py")} - set(PRODUCT_FILES) - set(HOST_BOUNDARY_FILES)
        self.assertEqual(extra, set(), "unexpected product module")

    def test_K1_static_pure_modules_do_not_import_the_host_boundary_modules(self):
        # the inventory above admits the two process-capable modules; the pure modules must still never reach them,
        # not even through a relative import (the check below skips relative imports)
        host = {os.path.splitext(name)[0] for name in HOST_BOUNDARY_FILES}
        for name in PRODUCT_FILES:
            # Story 3.2: the package entry may import exactly one host-boundary module, `live`, and only in the shape
            # pinned by test_static_init_imports_only_live_lazily_in_one_branch; nothing else may import any of them.
            allowed = {"live"} if name == "__init__.py" else set()
            with self.subTest(module=name):
                with open(os.path.join(PRODUCT, name), encoding="utf-8") as handle:
                    tree = ast.parse(handle.read(), filename=name)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        tokens = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        tokens = [node.module or ""] + [alias.name for alias in node.names]
                    else:
                        continue
                    for token in tokens:
                        self.assertFalse((host - allowed) & set(token.split(".")), token)

    def test_static_init_imports_only_live_lazily_in_one_branch(self):
        path = os.path.join(PRODUCT, "__init__.py")
        with open(path, encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename="__init__.py")
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
        live = [n for n in imports if isinstance(n, ast.ImportFrom) and n.level == 1 and n.module == "live"]
        self.assertEqual(len(live), 1, "exactly one import of the live module")
        self.assertEqual(sorted(alias.name for alias in live[0].names),
                         ["COMMUNITY_CONTRACT", "COMMUNITY_HOST", "CONTRACT", "HOST", "make_community_port", "make_port"])
        chain, node = [], live[0]
        while node in parents:
            node = parents[node]
            chain.append(type(node))
        self.assertIn(ast.FunctionDef, chain, "the import must be lazy: inside a function")
        self.assertIn(ast.If, chain, "the import must be lazy: inside the enabled branch")
        for node in imports:  # no other host-boundary token, in particular never the runner
            tokens = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                      else [node.module or ""] + [alias.name for alias in node.names])
            for token in tokens:
                if node is not live[0]:
                    self.assertFalse({"runner", "qualification", "live"} & set(token.split(".")), token)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse({"OfficialProcessRunner", "runner"} & names)

    def test_static_browser_fill_imports_only_the_allowlist_and_no_host_module(self):
        tree, imports = imports_of(os.path.join(PRODUCT, "browser_fill.py"))
        for module, level in imports:
            if level:
                self.assertEqual((level, module), (1, "core"))
            else:
                self.assertIn(module.split(".")[0], {"secrets", "time"}, module)
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse(attrs & {"environ", "getenv", "Popen", "system", "popen", "urlopen", "connect"}, attrs)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertFalse(names & {"eval", "exec", "compile", "__import__", "open"}, names)

    def test_static_every_import_in_the_package_is_the_standard_library_or_the_package_itself(self):
        files = sorted(n for n in os.listdir(PRODUCT) if n.endswith(".py"))
        self.assertEqual(set(files), set(PRODUCT_FILES) | set(HOST_BOUNDARY_FILES))
        for root, _dirs, names in os.walk(PRODUCT):  # no module hides in a subdirectory or a non-Python file
            if os.path.basename(root) == "__pycache__":
                continue
            self.assertEqual(root, PRODUCT, "unexpected subdirectory of the package")
            self.assertEqual(sorted(n for n in names if not n.endswith(".py")), [], "unexpected non-Python file in the package")
        for name in files:
            with self.subTest(module=name):
                tree, imports = imports_of(os.path.join(PRODUCT, name))
                for module, level in imports:
                    if level:  # relative import inside the package
                        continue
                    root = module.split(".")[0]
                    self.assertTrue(root in sys.stdlib_module_names or root == "protonpass_tools", module)
                for node in ast.walk(tree):  # no import that is decided at run time
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, {"__import__", "exec", "eval"}, name)
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, {"import_module", "__import__"}, name)

    def test_static_live_module_imports_only_the_allowlist_and_no_process_environment_or_network(self):
        path = os.path.join(PRODUCT, "live.py")
        self.assertTrue(os.path.isfile(path), "protonpass_tools/live.py must exist")
        tree, imports = imports_of(path)
        for module, level in imports:
            if level:
                self.assertEqual(level, 1, module)
                self.assertIn(module, {"runner", "pass_cli", "contracts", "community_cli"})
            else:
                root = module.split(".")[0]
                self.assertIn(root, {"threading", "logging"}, module)
                self.assertNotIn(root, FORBIDDEN_ROOTS, module)
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse(attrs & {"environ", "getenv", "Popen", "system", "popen"}, attrs)
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        self.assertFalse(names & {"eval", "exec", "compile", "__import__", "open"}, names)

    def test_K1_static_product_imports_are_stdlib_only_and_not_process_or_network(self):
        for name in PRODUCT_FILES:
            with self.subTest(module=name):
                tree, imports = imports_of(os.path.join(PRODUCT, name))
                for module, level in imports:
                    if level:  # relative import inside the package
                        continue
                    root = module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_ROOTS, module)
                    self.assertTrue(root in sys.stdlib_module_names or root == "protonpass_tools", module)

    def test_K1_static_core_modules_do_not_import_the_transport_package_init(self):
        for name in ("core.py", "contracts.py", "pass_cli.py"):
            with self.subTest(module=name):
                _, imports = imports_of(os.path.join(PRODUCT, name))
                for module, level in imports:
                    # `from . import x` / `from protonpass_tools import x` would load the transport package
                    self.assertNotEqual(module, "" if level else "protonpass_tools", (module, level))

    def test_K1_static_product_has_no_dynamic_code_or_process_or_write_calls(self):
        for name in PRODUCT_FILES:
            with self.subTest(module=name):
                tree, _ = imports_of(os.path.join(PRODUCT, name))
                os_names = {"os"}  # names the os module is bound to
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        os_names |= {a.asname for a in node.names if a.name == "os" and a.asname}
                    if isinstance(node, ast.ImportFrom) and node.module == "os" and not node.level:
                        for alias in node.names:  # `from os import system` must not slip past the attribute check
                            self.assertNotIn(alias.name, FORBIDDEN_OS_ATTRS)
                            self.assertFalse(alias.name.startswith(FORBIDDEN_OS_PREFIXES), alias.name)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, FORBIDDEN_CALLS)
                        if node.func.id == "open":
                            mode = node.args[1] if len(node.args) > 1 else None
                            for kw in node.keywords:
                                if kw.arg == "mode":
                                    mode = kw.value
                            if mode is not None:
                                self.assertIsInstance(mode, ast.Constant)
                                self.assertFalse(set(str(mode.value)) & set("wax+"), "product opens a file for writing")
                    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in os_names:
                        self.assertNotIn(node.attr, FORBIDDEN_OS_ATTRS)
                        self.assertFalse(node.attr.startswith(FORBIDDEN_OS_PREFIXES), node.attr)

    def test_K1_static_harness_support_modules_have_no_socket_or_process_imports(self):
        support = os.path.join(guards.REPO_ROOT, "tests", "support")
        names = sorted(n for n in os.listdir(support) if n.endswith(".py"))
        self.assertIn("guards.py", names)
        for name in names:
            path = os.path.join(support, name)
            with self.subTest(module=name):
                _, imports = imports_of(path)
                for module, level in imports:
                    self.assertNotIn(module.split(".")[0], HARNESS_FORBIDDEN, module)


if __name__ == "__main__":
    unittest.main()
