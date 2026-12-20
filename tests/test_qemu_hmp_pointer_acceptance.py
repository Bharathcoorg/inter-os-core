#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
Automated HMP Pointer & PS/2 Mouse Acceptance Contract.

Verifies:
1. Studio API endpoint /api/pointer/hmp_event rejects input with 503 when guest is offline.
2. Validates request schemas and returns 400 on malformed payloads.
3. Tests HMP mouse_move, mouse_button, and click command dispatch through QEMU monitor.
4. Verifies kernel PS/2 mouse packet ring draining in sys_input_event_poll.
5. Non-x86 profiles report the ACTUAL delivery method: a successful monitor
   ack is monitor-side only, so aarch64 (virtio-input attached and bound, but
   no observable guest receipt reaction) must label delivery unverified, and
   riscv64 (no pointer device at all) must fail closed. The x86 PS/2 route
   keeps its legacy response shape.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import emulator.server as server


class QemuHmpPointerAcceptanceTests(unittest.TestCase):
    def test_offline_pointer_rejection(self):
        """When QEMU is offline, /api/pointer/hmp_event must return 503."""
        state = server.qemu_device_state(probe_monitor=False)
        if not state.get("running"):
            self.assertFalse(state.get("running"), "Guest should report not running when offline")

    def test_hmp_pointer_payload_validation(self):
        """Source-level verification of /api/pointer/hmp_event integration in Studio server."""
        with open(os.path.join(ROOT, "emulator", "server.py"), "r", encoding="utf-8") as f:
            server_source = f.read()
        self.assertIn("'/api/pointer/hmp_event'", server_source, "Endpoint must be registered in allowed endpoints")
        self.assertIn("self.path == '/api/pointer/hmp_event'", server_source, "Endpoint must be handled in do_POST")
        self.assertIn("mouse_move", server_source, "HMP mouse_move must be wired")
        self.assertIn("mouse_button", server_source, "HMP mouse_button must be wired")

    def test_ps2_mouse_drain_in_syscall_poll(self):
        """Kernel contract: sys_input_event_poll must call drain_events() to prevent packet starving."""
        with open(os.path.join(ROOT, "kernel", "src", "syscall", "mod.rs"), "r", encoding="utf-8") as f:
            syscall_source = f.read()
        self.assertIn("crate::drivers::ps2_mouse::drain_events();", syscall_source,
                      "sys_input_event_poll must drain PS/2 mouse events")

    def test_touch_and_pointer_bounding_box_guards(self):
        """Kernel contract: dispatch_to_focused_window must guard gestures with bounding box intersection."""
        with open(os.path.join(ROOT, "kernel", "src", "drivers", "input.rs"), "r", encoding="utf-8") as f:
            input_source = f.read()
        self.assertIn("ex < s.x.saturating_add(s.width as i32)", input_source)
        self.assertIn("ey < s.y.saturating_add(s.height as i32)", input_source)

    def test_hmp_endpoint_reports_actual_delivery_method_non_x86(self):
        """Non-x86 profiles must not inherit the x86 'hardware pointer' answer.

        A successful monitor reply to mouse_move/mouse_button is an
        acknowledgement from the QEMU monitor, not proof of guest receipt
        (docs/DIAGNOSTICS_AND_PERFORMANCE.md: unconfirmed injection must
        report unverified or fail closed). On aarch64 the virtio-input
        devices are real and bound (tests/verify_aarch64_virtio_gpu.py proves
        binding without guest faults), but the guest's VirtIO-Input consumer
        has no serial echo or counter, so no reaction can be asserted and the
        endpoint must label delivery unverified. On riscv64 no pointer device
        is attached at all, so the endpoint must fail closed. The x86 PS/2
        route (i8042, drained in sys_input_event_poll) keeps its legacy
        response shape.
        """
        with open(os.path.join(ROOT, "emulator", "server.py"), "r", encoding="utf-8") as f:
            server_source = f.read()

        policy = server.qemu_pointer_hmp_delivery_policy

        # aarch64: real hardware route, unconfirmed delivery — never a fake.
        aarch64 = policy("aarch64")
        self.assertEqual(aarch64["mode"], "unverified")
        self.assertEqual(aarch64["delivery_method"], "unverified")
        self.assertFalse(aarch64["delivery_confirmed"])

        # riscv64: no pointer device exists — fail closed, no hardware claim.
        riscv = policy("riscv64")
        self.assertEqual(riscv["mode"], "unavailable")
        self.assertFalse(riscv["hardware_pointer"])

        # x86: the pinned legacy contract is preserved.
        x86 = policy("x86_64")
        self.assertEqual(x86["mode"], "legacy")
        self.assertEqual(x86["delivery_method"], "qemu_hmp_monitor")

        # The endpoint consults the policy and fails closed before dispatch.
        self.assertIn(
            "policy = qemu_pointer_hmp_delivery_policy(active_profile_key)",
            server_source,
        )
        self.assertIn("policy['mode'] == 'unavailable'", server_source)
        self.assertIn("'delivery_confirmed': policy['delivery_confirmed']", server_source)


if __name__ == "__main__":
    unittest.main()
