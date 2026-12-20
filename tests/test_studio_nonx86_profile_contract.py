#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core — Device Studio non-x86 Profile Depth Contract
============================================================
Pins the parity increment that gave the aarch64/riscv64 Studio profiles the
storage and device reality their guests can actually bind:

1. Both non-x86 profiles attach the canonical virtio-blk data disk
   ("virtio-blk-device,drive=datad" — the exact wiring the boot verifiers
   prove), prepared by the existing canonical prepare_studio_data_disk path
   (per-arch "interos-data-{arch}.img", profile-declared size) — no new
   image-creation path.
2. aarch64 attaches the device set the guest binds (virtio-gpu-pci +
   virtio-keyboard-pci + virtio-tablet-pci, the set
   tests/verify_aarch64_virtio_gpu.py proves); the dead usb-ehci attach is
   gone — the guest has no EHCI/USB HID driver, so an attached-but-unused
   controller was an invite-to-fake.
3. riscv64 keeps bochs-display and attaches no pointer device (the guest has
   no VirtIO-Input driver); its comment says what is true.
4. The x86 profile construction is untouched (its pins also live in
   test_platform_reality.py; re-asserted here so a non-x86 edit cannot
   silently rewrite the canonical VM).
5. HMP pointer delivery honesty: the policy helper reports the ACTUAL
   delivery method per profile — legacy for x86, unverified for aarch64 (the
   monitor ack is not guest receipt and no observable reaction exists),
   fail-closed for riscv64 (no pointer device) — and the endpoint consults
   it before dispatching.
6. The canonical pointer route per profile is documented at the touch
   endpoint: serial COM1 injection on all three profiles; VNC pointer events
   are not claimed as a Studio UI delivery route.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import emulator.server as server


def read_server():
    with open(os.path.join(ROOT, "emulator", "server.py"), "r", encoding="utf-8") as f:
        return f.read()


def slice_between(source, start_marker, end_marker):
    """Return the source between two markers (start inclusive, end exclusive)."""
    start = source.index(start_marker)
    end = source.index(end_marker, start)
    return source[start:end]


class StudioNonX86ProfileContractTests(unittest.TestCase):
    def setUp(self):
        self.server = read_server()

    def test_aarch64_profile_attaches_canonical_virtio_blk_data_disk(self):
        branch = slice_between(
            self.server,
            'elif arch == "aarch64":',
            'elif arch == "riscv64":',
        )
        # The exact device string the aarch64 boot verifiers prove
        # (verify_aarch64_boot.py, verify_aarch64_virtio_gpu.py,
        # test_cross_arch_persistence.py).
        self.assertIn('"virtio-blk-device,drive=datad"', branch)
        # The image comes from the canonical per-arch preparation, not a new
        # creation path: the drive must reference prepare_studio_data_disk's
        # data_disk dict, exactly like the x86 branch.
        self.assertIn(
            "format={data_disk['format']},file={data_disk['path']},if=none,id=datad",
            branch,
        )

    def test_riscv64_profile_attaches_canonical_virtio_blk_data_disk(self):
        branch = slice_between(
            self.server,
            'elif arch == "riscv64":',
            "# Display and input devices per non-x86 profile.",
        )
        self.assertIn('"virtio-blk-device,drive=datad"', branch)
        self.assertIn(
            "format={data_disk['format']},file={data_disk['path']},if=none,id=datad",
            branch,
        )

    def test_data_disk_creation_reuses_the_canonical_preparation(self):
        # One canonical preparation function, one size source, no new path.
        self.assertEqual(self.server.count("def prepare_studio_data_disk("), 1)
        self.assertEqual(self.server.count("def ensure_data_disk("), 1)
        self.assertIn("DATA_DISK_SIZE_BYTES = _canonical_data_disk_bytes()", self.server)
        # The non-x86 launch region must not create or size images itself.
        region = slice_between(
            self.server,
            'elif arch == "aarch64":',
            "# The x86_64 profile tries the host's hardware accelerator",
        )
        self.assertNotIn("qemu-img", region)
        self.assertNotIn("ensure_data_disk(", region)

    def test_aarch64_profile_attaches_the_device_set_the_guest_binds(self):
        block = slice_between(
            self.server,
            'if arch == "aarch64":\n        cmd.extend(["-device", "virtio-gpu-pci"])',
            'elif arch == "riscv64":\n        cmd.extend(["-device", "bochs-display"])',
        )
        for device in ("virtio-gpu-pci", "virtio-keyboard-pci", "virtio-tablet-pci"):
            self.assertIn(f'cmd.extend(["-device", "{device}"])', block)

    def test_dead_usb_ehci_attach_is_removed(self):
        # The guest has no EHCI/USB HID driver; an attached-but-unused
        # controller is an invite-to-fake. The device argument must be gone
        # (the historical note in a comment may remain).
        self.assertNotIn("usb-ehci,id=usb0", self.server)
        self.assertNotIn('"usb-ehci', self.server)

    def test_riscv_profile_keeps_bochs_and_claims_no_pointer_hardware(self):
        # The comment must say what is true: the guest has no VirtIO-Input
        # driver, so pointer input on this profile is serial-only.
        comment = slice_between(
            self.server,
            "# WHY riscv64 keeps bochs-display and gets no pointer device",
            'if arch == "aarch64":',
        )
        self.assertIn("no VirtIO-Input driver", comment)
        self.assertIn("serial injection only", comment)
        block = slice_between(
            self.server,
            'elif arch == "riscv64":\n        cmd.extend(["-device", "bochs-display"])',
            "# The x86_64 profile tries the host's hardware accelerator",
        )
        self.assertIn('cmd.extend(["-device", "bochs-display"])', block)
        for pointer_device in ("virtio-tablet", "virtio-keyboard", "usb-ehci", "usb-kbd"):
            self.assertNotIn(pointer_device, block)

    def test_x86_profile_construction_is_untouched(self):
        # The canonical VM's pins (also held by test_platform_reality.py)
        # must survive non-x86 edits.
        self.assertIn('"piix3-ide,id=ide"', self.server)
        self.assertIn('"ide-hd,bus=ide.0,unit=0,drive=bootd,bootindex=1"', self.server)
        self.assertIn('"ide-hd,bus=ide.0,unit=1,drive=datad"', self.server)
        self.assertIn("interos-data-{arch}.img", self.server)

    def test_delivery_policy_reports_the_actual_method_per_profile(self):
        x86 = server.qemu_pointer_hmp_delivery_policy("x86_64")
        self.assertEqual(x86["mode"], "legacy")
        self.assertEqual(x86["delivery_method"], "qemu_hmp_monitor")
        self.assertTrue(x86["hardware_pointer"])

        aarch64 = server.qemu_pointer_hmp_delivery_policy("aarch64")
        self.assertEqual(aarch64["mode"], "unverified")
        # The hard requirement: no observable guest reaction => the honest
        # label is unverified, never a confirmation.
        self.assertEqual(aarch64["delivery_method"], "unverified")
        self.assertFalse(aarch64["delivery_confirmed"])
        self.assertIn("unverified", aarch64["delivery_note"])
        # The note must carry the verified QEMU routing facts, not just the
        # generic caveat: on this profile relative moves are dropped inside
        # QEMU (the attached handlers declare KEY and BTN|ABS masks only, no
        # relative mask), and button events reach the tablet as EV_KEY
        # BTN_LEFT at its fixed absolute position. A future edit that softens
        # the note back into a generic "may have been delivered" claim fails.
        self.assertIn("dropped inside QEMU", aarch64["delivery_note"])
        self.assertIn("EV_KEY BTN_LEFT", aarch64["delivery_note"])

        riscv = server.qemu_pointer_hmp_delivery_policy("riscv64")
        self.assertEqual(riscv["mode"], "unavailable")
        self.assertFalse(riscv["hardware_pointer"])
        self.assertIn("serial injection", riscv["error"])

        # An unknown profile fails closed rather than guessing.
        unknown = server.qemu_pointer_hmp_delivery_policy("mips64")
        self.assertEqual(unknown["mode"], "unavailable")
        self.assertFalse(unknown["hardware_pointer"])

    def test_endpoint_consults_the_delivery_policy_before_dispatch(self):
        self.assertIn(
            "policy = qemu_pointer_hmp_delivery_policy(active_profile_key)",
            self.server,
        )
        gate = slice_between(
            self.server,
            "if self.path == '/api/pointer/hmp_event':",
            "dev_state = qemu_device_state()",
        )
        # The unavailable policy fails closed (409) before any monitor dispatch.
        self.assertIn("policy['mode'] == 'unavailable'", gate)
        self.assertIn("self.send_response(409)", gate)
        # The non-legacy response carries the unverified label fields.
        self.assertIn("'delivery_confirmed': policy['delivery_confirmed']", self.server)
        self.assertIn("'delivery_note': policy['delivery_note']", self.server)

    def test_canonical_route_is_documented_per_profile(self):
        note = slice_between(
            self.server,
            "# THE CANONICAL POINTER ROUTE, PER PROFILE",
            "if self.path == '/api/touch/event':",
        )
        # Serial injection is canonical on every profile...
        self.assertIn("serial COM1 absolute injection", note)
        self.assertIn("serial COM1 injection remains canonical", note)
        self.assertIn("serial COM1 injection is the only pointer route", note)
        # ...and the VNC route is made honest, not claimed.
        self.assertIn("VNC pointer events are not a delivery route", note)
        # The web UI's letterbox->720x1440 mapping is documented as feeding
        # only the serial route, and no web-to-virtio-tablet absolute
        # mapping is claimed (none exists: no web code calls the HMP
        # endpoint, and the tablet's 0..32767 axis space is written only by
        # QEMU-internal conversions).
        self.assertIn(
            "THE WEB UI'S COORDINATE MAPPING FEEDS ONLY THE SERIAL ROUTE", note
        )
        self.assertIn("no Studio web code calls", note)


if __name__ == "__main__":
    unittest.main()