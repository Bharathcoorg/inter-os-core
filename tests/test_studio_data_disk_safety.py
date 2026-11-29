# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

WORKSPACE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(WORKSPACE_ROOT, "emulator"))

import server


class StudioDataDiskSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.size = 4096
        self.source = os.path.join(self.temp_dir.name, "inter-os-data-master.img")
        with open(self.source, "wb") as handle:
            handle.write(b"master-image")
            handle.truncate(self.size)
        with open(self.source, "rb") as handle:
            self.source_digest = hashlib.sha256(handle.read()).hexdigest()
        self.studio_dir = os.path.join(self.temp_dir.name, "studio")

    def test_existing_disk_is_never_resized_or_truncated(self):
        """A disk that already has the declared geometry is left exactly as it is.

        WHY the two cases are separate: the refusal and the acceptance have to
        be told apart, or a disk that is simply the right size reads as a
        failure and a disk of the wrong size reads as a success.
        """
        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size):
            path = server.ensure_data_disk(self.source)
        self.assertEqual(path, os.path.abspath(self.source))
        with open(self.source, "rb") as handle:
            data = handle.read()
        self.assertEqual(data[:12], b"master-image")
        self.assertEqual(len(data), self.size)

    def test_existing_disk_with_other_geometry_is_refused_untouched(self):
        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size * 2):
            with self.assertRaises(ValueError):
                server.ensure_data_disk(self.source)
        with open(self.source, "rb") as handle:
            data = handle.read()
        self.assertEqual(data[:12], b"master-image")
        self.assertEqual(len(data), self.size)

    def test_master_source_is_attached_through_a_writable_overlay(self):
        def fake_qemu_img(args, **kwargs):
            overlay = args[args.index("-b") + 2]
            with open(overlay, "wb") as handle:
                handle.write(b"overlay")
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size), \
             mock.patch.object(server, "STUDIO_DATA_DIR", self.studio_dir), \
             mock.patch.object(server, "_data_disk_source", return_value=self.source), \
             mock.patch.object(server.shutil, "which", return_value="qemu-img"), \
             mock.patch.object(server.subprocess, "run", side_effect=fake_qemu_img):
            disk = server.prepare_studio_data_disk("x86_64")

        self.assertEqual(disk["format"], "qcow2")
        self.assertEqual(disk["source"], self.source)
        self.assertNotEqual(disk["path"], self.source)
        with open(self.source, "rb") as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), self.source_digest)

    def test_explicit_disk_source_is_also_protected(self):
        def fake_qemu_img(args, **kwargs):
            overlay = args[args.index("-b") + 2]
            with open(overlay, "wb") as handle:
                handle.write(b"overlay")
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size), \
             mock.patch.object(server, "STUDIO_DATA_DIR", self.studio_dir), \
             mock.patch.object(server.shutil, "which", return_value="qemu-img"), \
             mock.patch.object(server.subprocess, "run", side_effect=fake_qemu_img):
            disk = server.prepare_studio_data_disk("x86_64", self.source)

        self.assertEqual(disk["source"], self.source)
        self.assertEqual(disk["source_kind"], "explicit")
        self.assertNotEqual(disk["path"], self.source)

    def test_master_source_refuses_direct_writes_without_qemu_img(self):
        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size), \
             mock.patch.object(server, "STUDIO_DATA_DIR", self.studio_dir), \
             mock.patch.object(server, "_data_disk_source", return_value=self.source), \
             mock.patch.object(server.shutil, "which", return_value=None):
            with self.assertRaises(RuntimeError):
                server.prepare_studio_data_disk("x86_64")
        with open(self.source, "rb") as handle:
            data = handle.read()
        self.assertEqual(data[:12], b"master-image")
        self.assertEqual(len(data), self.size)

    def test_mismatched_source_geometry_is_rejected_without_mutation(self):
        with mock.patch.object(server, "DATA_DISK_SIZE_BYTES", self.size * 2), \
             mock.patch.object(server, "STUDIO_DATA_DIR", self.studio_dir), \
             mock.patch.object(server, "_data_disk_source", return_value=self.source):
            with self.assertRaises(ValueError):
                server.prepare_studio_data_disk("x86_64")
        with open(self.source, "rb") as handle:
            data = handle.read()
        self.assertEqual(data[:12], b"master-image")
        self.assertEqual(len(data), self.size)


if __name__ == "__main__":
    unittest.main()
