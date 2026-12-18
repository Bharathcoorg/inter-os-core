#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""No test may be shadowed by another test of the same name.

WHY THIS EXISTS: Python keeps the LAST definition of a name and discards the
earlier one. Two contract cases written with the same function name therefore
do not both run: the first is silently dropped, the suite still reports green,
and the assertion that first case carried is never evaluated. Nothing fails,
nothing warns, and the coverage is simply gone.

This is not hypothetical. `tests/test_runtime_storage_package_contract.py`
carried two cases named
`test_process_leader_reap_preserves_zombie_until_sibling_threads_exit`, one
of which asserted that a reaped leader becomes a zombie. The other definition
shadowed it, so that assertion had never run. The two cases now have
distinct names and both run.

WHAT IT CHECKS:
  1. no file under `tests/` defines the same test function name twice, at
     module level or as a method of the same class;
  2. the checker itself detects a shadowed pair when it is given one, so the
     check cannot pass by looking in the wrong place;
  3. the same, for a method shadowed inside a class body.

WHAT IT DOES NOT CHECK: that two cases in different files are distinct. Two
modules may carry a case of the same name; pytest collects both, and that is
not a loss.
"""

import ast
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"


def _shadowed_names(source: str):
    """The test names a module defines more than once.

    Returns a list of (name, first_line, second_line). A name defined once at
    module level and once as a method of a class is not shadowing: they live
    in different namespaces and pytest collects both.
    """
    tree = ast.parse(source)
    module_level = {}
    duplicates = []

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("test"):
                continue
            if node.name in module_level:
                duplicates.append((node.name, module_level[node.name], node.lineno))
            else:
                module_level[node.name] = node.lineno

    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        methods = {}
        for child in node.body:
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not child.name.startswith("test"):
                continue
            if child.name in methods:
                duplicates.append(
                    (f"{node.name}.{child.name}", methods[child.name], child.lineno))
            else:
                methods[child.name] = child.lineno

    return duplicates


def _python_sources(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in {".git", "target", "__pycache__", ".pytest_cache"}]
        for name in sorted(filenames):
            if name.endswith(".py"):
                yield Path(dirpath) / name


class TestNoShadowedTest(unittest.TestCase):
    def test_no_test_case_is_shadowed_by_another_of_the_same_name(self):
        """Every contract case in the tree is the case that runs."""
        offenders = []
        for path in _python_sources(TESTS):
            try:
                # WHY `utf-8-sig` and not `utf-8`: a byte-order mark is legal
                # in a Python source file, and Python's own importer accepts
                # one -- so a file that carries it is a file that runs. Reading
                # it as plain `utf-8` leaves the mark as a character at the
                # start of the source, and the parse then fails on a file
                # that is not broken. The mark is stripped here exactly as
                # the importer strips it, so this case reports shadowing and
                # not an encoding.
                source = path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError):
                continue
            try:
                duplicates = _shadowed_names(source)
            except SyntaxError as error:
                self.fail(f"{path.relative_to(ROOT)} does not parse: {error}")
            for name, first, second in duplicates:
                offenders.append(
                    f"{path.relative_to(ROOT)}: {name} is defined at line {first} "
                    f"and again at line {second}; the first definition never runs")
        self.assertEqual(
            offenders, [],
            "a test case is shadowed and its assertions never run:\n  "
            + "\n  ".join(offenders))

    def test_the_checker_finds_a_shadowed_case_at_module_level(self):
        """The check is not vacuous: it finds a shadowed pair when given one."""
        source = (
            "def test_the_first_one():\n"
            "    assert True\n"
            "\n"
            "\n"
            "def test_the_first_one():\n"
            "    assert True\n"
        )
        duplicates = _shadowed_names(source)
        self.assertEqual(len(duplicates), 1,
                         "the checker missed a shadowed module-level case")
        self.assertEqual(duplicates[0][0], "test_the_first_one")

    def test_the_checker_finds_a_shadowed_case_inside_a_class(self):
        """A class body shadows its methods the same way a module shadows its functions."""
        source = (
            "class TestSomething:\n"
            "    def test_a_case(self):\n"
            "        assert True\n"
            "\n"
            "    def test_a_case(self):\n"
            "        assert True\n"
        )
        duplicates = _shadowed_names(source)
        self.assertEqual(len(duplicates), 1,
                         "the checker missed a shadowed method")
        self.assertEqual(duplicates[0][0], "TestSomething.test_a_case")

    def test_a_case_defined_once_is_not_reported(self):
        """A file with unique names is clean, and two modules may share a name."""
        source = (
            "def test_one():\n"
            "    assert True\n"
            "\n"
            "\n"
            "def test_two():\n"
            "    assert True\n"
        )
        self.assertEqual(_shadowed_names(source), [])

    def test_this_contract_does_not_shadow_itself(self):
        """The contract holds on its own file."""
        duplicates = _shadowed_names(Path(__file__).read_text(encoding="utf-8-sig"))
        self.assertEqual(duplicates, [])


if __name__ == "__main__":
    unittest.main()
