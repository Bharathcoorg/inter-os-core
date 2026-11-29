# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI_PATH = ROOT / "tools" / "interos.py"


def load_cli():
    spec = importlib.util.spec_from_file_location("interos_cli", CLI_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestCliAcceptanceTruth(unittest.TestCase):
    def test_obsolete_m10_m12_target_is_not_accepted(self):
        result = subprocess.run(
            [sys.executable, str(CLI_PATH), "test", "--target", "m10_m12"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Executing InterOS test suite", result.stdout)

    def test_x86_64_target_runs_the_cross_platform_python_verifier(self):
        cli = load_cli()
        observed = []

        def fake_runner(label, relative_path):
            observed.append(relative_path)
            return 0

        original = cli._run_test_script
        cli._run_test_script = fake_runner
        try:
            result = cli.cmd_test(argparse.Namespace(target="x86_64"))
        finally:
            cli._run_test_script = original
        self.assertEqual(result, 0)
        self.assertEqual(observed, ["tests/verify_x86_boot.py"])

    def test_missing_runner_is_blocked_and_nonzero(self):
        cli = load_cli()
        original = cli.WORKSPACE_ROOT
        cli.WORKSPACE_ROOT = ROOT / "tests" / "missing-fixture"
        try:
            result = cli._run_test_script("missing verifier", "tests/absent.py")
        finally:
            cli.WORKSPACE_ROOT = original
        self.assertEqual(result, 2)

    def test_exit_two_is_reported_as_blocked(self):
        cli = load_cli()
        original = cli.subprocess.run
        cli.subprocess.run = lambda *args, **kwargs: argparse.Namespace(returncode=2)
        try:
            result = cli._run_test_command("blocked verifier", ["ignored"])
        finally:
            cli.subprocess.run = original
        self.assertEqual(result, 2)

    def test_completion_target_does_not_include_a_no_op_alias(self):
        cli = load_cli()
        self.assertNotIn("m10_m12", cli.TEST_TARGETS)
        self.assertIn("x86_64", cli.TEST_TARGETS)
        self.assertIn("smartphone", cli.TEST_TARGETS)

    def test_the_data_disk_build_refuses_to_resize_an_existing_disk(self):
        """The pristine disk is created once and never grown or shrunk in place."""
        cli = load_cli()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            profile = workspace / "platform" / "x86_64"
            profile.mkdir(parents=True)
            shutil.copy2(ROOT / "platform" / "x86_64" / "qemu-phone.json",
                         profile / "qemu-phone.json")
            original = cli.WORKSPACE_ROOT
            cli.WORKSPACE_ROOT = workspace
            try:
                disk, _size = cli._canonical_data_disk_geometry()
                disk.parent.mkdir(parents=True, exist_ok=True)
                disk.write_bytes(b"audit-copy")
                result = cli._build_canonical_data_disk(argparse.Namespace())
            finally:
                cli.WORKSPACE_ROOT = original
            self.assertEqual(result, 1)
            self.assertEqual(disk.read_bytes(), b"audit-copy")

    def test_the_data_disk_build_creates_the_declared_geometry(self):
        cli = load_cli()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            profile = workspace / "platform" / "x86_64"
            profile.mkdir(parents=True)
            shutil.copy2(ROOT / "platform" / "x86_64" / "qemu-phone.json",
                         profile / "qemu-phone.json")
            original = cli.WORKSPACE_ROOT
            cli.WORKSPACE_ROOT = workspace
            try:
                disk, size_bytes = cli._canonical_data_disk_geometry()
                result = cli._build_canonical_data_disk(argparse.Namespace())
            finally:
                cli.WORKSPACE_ROOT = original
            self.assertEqual(result, 0)
            self.assertEqual(size_bytes, 6 * 1024 * 1024 * 1024)
            self.assertEqual(disk.name, "inter-os-data-master.img")
            self.assertEqual(disk.stat().st_size, size_bytes)

    def test_the_requested_studio_port_reaches_the_server_process(self):
        """`--port` has to reach the server, or the readiness probe watches a
        port nothing ever opens while the Studio binds its own default."""
        cli = load_cli()
        captured = {}

        def fake_popen(command, **kwargs):
            captured["command"] = command
            captured["env"] = kwargs.get("env", {})
            return argparse.Namespace(pid=1)

        def unreachable(*args, **kwargs):
            raise OSError("no server yet")

        clock = {"now": 0.0}
        original_popen = cli.subprocess.Popen
        original_urlopen = cli.urllib.request.urlopen
        original_time = cli.time.time
        original_sleep = cli.time.sleep
        cli.subprocess.Popen = fake_popen
        cli.urllib.request.urlopen = unreachable
        cli.time.time = lambda: clock["now"]
        cli.time.sleep = lambda _seconds: clock.__setitem__("now", clock["now"] + 20)
        try:
            result = cli._ensure_studio(8088)
        finally:
            cli.subprocess.Popen = original_popen
            cli.urllib.request.urlopen = original_urlopen
            cli.time.time = original_time
            cli.time.sleep = original_sleep
        self.assertFalse(result)
        self.assertEqual(captured["env"]["STUDIO_PORT"], "8088")
        self.assertEqual(captured["env"]["SERIAL_PORT"], "8089")
        self.assertEqual(captured["env"]["QMP_PORT"], "8090")


if __name__ == "__main__":
    unittest.main()
