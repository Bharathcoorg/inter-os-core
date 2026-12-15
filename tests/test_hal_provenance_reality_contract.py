#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""
InterOS Core - HAL Registry Provenance Reality Contract

WHAT THIS VERIFIES (source-level, against the kernel as it is written):
   For every HAL subsystem the kernel registers in
   `kernel/src/hal/mod.rs` (`HalDeviceInventory::init`), the registered
   `DriverKind` must agree with what that HAL's capture/entry point actually
   returns. A subsystem registered as `Simulator` / `Online` whose only entry
   point refuses is fabricated hardware status.

   The defect this pins: the Camera entry was registered with a hardcoded
   literal

       reg.register(HalSubsystem::Camera, DriverKind::Simulator,
                    HalLifecycleState::Online);

   while `kernel/src/hal/camera.rs` `CameraSensor::capture_frame` returns
   `Err("camera sensor backend unavailable")` unconditionally. The inventory
   advertised a driver that could never produce a frame.

   Because a hardcoded literal at one call site is what caused the drift, the
   check is not a per-subsystem wish list. It reads both sides from source:

     * the registration block: which subsystems are registered, with what
       DriverKind and what lifecycle state, and whether the provenance is a
       literal or comes from the HAL's own `driver_kind()` report; and
     * each HAL module: whether its entry point can succeed or refuses.

   A subsystem whose entry point always refuses must be registered
   `NotPresent` / `Absent` and must not carry a hardcoded non-`NotPresent`
   literal.

WHY THIS DOES NOT PIN EXACT STRINGS PER SUBSYSTEM: a table of expected
`DriverKind` values is a claim the test makes about the product that the
product can outgrow. Any future backend binding - a real capture path, a
working simulator - changes the truthful answer. This contract pins the
relationship instead: registered provenance agrees with the entry point, and
provenance is read from the HAL rather than asserted at the call site.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAL_DIR = os.path.join(ROOT, "kernel", "src", "hal")
MOD_PATH = os.path.join(HAL_DIR, "mod.rs")

# Every HAL module the registration block reports provenance from. The
# Camera/Audio/Bluetooth/Sensor/Modem implementations are in one of these.
HAL_MODULES = {
    "Display": "display.rs",
    "TouchInput": "touch.rs",
    "Camera": "camera.rs",
    "Audio": "audio.rs",
    "Sensor": "sensor.rs",
    "Bluetooth": "radio.rs",
    "Modem": "radio.rs",
}

# The public entry point each HAL offers. Used to decide whether the
# registered provenance is plausible: a HAL whose entry point refuses in every
# path must not be registered as a working driver.
ENTRY_POINTS = {
    "Display": "flush_scanout",
    "TouchInput": "poll_points",
    "Camera": "capture_frame",
    "Audio": "play_tone",
    "Sensor": ("sample_accelerometer", "sample_ambient_lux"),
    "Bluetooth": "send_hci_cmd",
    "Modem": "send_at_command",
}


def read_source(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def code_lines(source):
    """Source lines with // comments dropped, so a detector over code is not
    tripped (or satisfied) by a sentence that merely mentions the thing."""
    return [line.split("//", 1)[0] for line in source.splitlines()]


def registration_block(source):
    """The text of `HalDeviceInventory::init`'s section 7: the `let (active,
    absent) = { ... }` block holding every `reg.register(...)` call."""
    start = source.index("let (active_count, absent_count) = {")
    end = source.index("\n    };", start)
    return source[start:end]


def resolve_state(source, expr):
    """Resolves a lifecycle-state argument to its enum variant.

    A registration may pass a variable (`touch_state`) decided by the probe
    above the block. Reading the variable's assignment is what lets the check
    compare two values instead of two spellings.
    """
    if expr.startswith("HalLifecycleState::"):
        return expr
    match = re.search(r"let " + re.escape(expr) + r"\s*=\s*([^;]+);", source)
    if match is None:
        return None
    assignment = match.group(1)
    variants = re.findall(r"HalLifecycleState::(\w+)", assignment)
    if len(variants) != 1:
        # More than one variant means the state depends on a probe result,
        # which is exactly what provenance-by-report looks like: it is not a
        # fixed claim and cannot be compared against a fixed expectation.
        return None
    return "HalLifecycleState::" + variants[0]


def registered_subsystems(source):
    """(subsystem, kind_expr, state_expr) for every reg.register call.

    The kind/state arguments may be expressions, not only the enum names: the
    TouchInput entry registers `touch.driver_kind()` and a `touch_state`
    variable decided by the probe above, and the pattern must accept both.
    """
    block = registration_block(source)
    entries = []
    for match in re.finditer(
        r"reg\.register\(HalSubsystem::(\w+),\s*([^,]+?),\s*([A-Za-z_][A-Za-z0-9_:]*)\)",
        block,
    ):
        entries.append((match.group(1), match.group(2).strip(), match.group(3)))
    return entries


def hal_entry_point_refuses_in_every_path(module_source, fn_name):
    """True when `fn_name` has no reachable `Ok(...)` return: a HAL whose entry
    point always refuses cannot back a `Simulator`/`Online` registration."""
    pattern = re.compile(
        r"fn " + re.escape(fn_name) + r"\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{(.*?)\n    \}",
        re.S,
    )
    bodies = [m.group(1) for m in pattern.finditer(module_source)]
    if not bodies:
        return None  # trait declaration or no inherent implementation found
    return all("Ok(" not in body for body in bodies)


def inherent_capture_refuses(module_source):
    """Whether the concrete (non-trait) sensor implementations still refuse."""
    bodies = re.findall(
        r"pub fn capture_frame\(&mut self\)\s*->\s*Result<CameraFrame[^{]*\{(.*?)\n    \}",
        module_source,
        re.S,
    )
    if not bodies:
        return None
    return all("Ok(" not in body for body in bodies)


class HalProvenanceRealityTests(unittest.TestCase):
    def read(self, path):
        return read_source(os.path.join(ROOT, path))

    def test_01_all_13_subsystems_are_registered_in_one_block(self):
        """Every subsystem of the canonical inventory has a registration call."""
        mod = self.read("kernel/src/hal/mod.rs")
        registered = [s for s, _, _ in registered_subsystems(mod)]
        expected = [
            "PlatformTimer", "SerialConsole", "PowerController", "Display",
            "TouchInput", "Storage", "Network", "Bluetooth", "Audio",
            "Camera", "Sensor", "Modem", "Pmic",
        ]
        for subsystem in expected:
            self.assertIn(
                subsystem, registered,
                f"HalSubsystem::{subsystem} is no longer registered in "
                "HalDeviceInventory::init; the inventory would report it absent "
                "while the platform reports it present",
            )
        self.assertEqual(
            len(registered), len(expected),
            f"the registration block no longer registers exactly the 13 "
            f"canonical subsystems: {registered}",
        )

    def test_02_nothing_is_registered_from_a_hardcoded_literal(self):
        """Provenance is read from the HAL, never asserted at the call site.

        This is the rule the Camera defect broke: the registration named
        `DriverKind::Simulator` as a literal while the HAL's own capture entry
        point refused. Once provenance is a literal it can no longer follow the
        implementation, so the inventory drifts silently.
        """
        mod = self.read("kernel/src/hal/mod.rs")
        for subsystem, kind_expr, state_expr in registered_subsystems(mod):
            with self.subTest(subsystem=subsystem):
                self.assertNotRegex(
                    kind_expr, r"^DriverKind::",
                    f"HalSubsystem::{subsystem} is registered with a hardcoded "
                    f"provenance literal ({kind_expr}); provenance must come from "
                    "the HAL's own driver_kind() report so the inventory cannot "
                    "claim a driver the implementation contradicts",
                )

    def test_03_registered_provenance_agrees_with_the_entry_point(self):
        """A subsystem whose entry point always refuses must be Absent.

        Both sides are read from source: the registration block for what the
        kernel claims, and the HAL module for what the code does.
        """
        mod = self.read("kernel/src/hal/mod.rs")
        registered = dict(
            (s, (k, st)) for s, k, st in registered_subsystems(mod)
        )

        for subsystem, module in HAL_MODULES.items():
            path = os.path.join(HAL_DIR, module)
            source = read_source(path)
            entries = ENTRY_POINTS[subsystem]
            if isinstance(entries, str):
                entries = [entries]
            with self.subTest(subsystem=subsystem, module=module):
                verdicts = [
                    hal_entry_point_refuses_in_every_path(source, fn)
                    for fn in entries
                ]
                if subsystem == "Camera":
                    # The camera's public capture entry point is the trait
                    # method plus the concrete sensor; the concrete one is what
                    # the syscall and the boot self-test reach.
                    verdicts.append(inherent_capture_refuses(source))

                if None in verdicts:
                    self.fail(
                        f"could not find the entry point(s) {entries} in "
                        f"kernel/src/hal/{module}; the provenance check cannot "
                        "read both sides when the entry point disappears"
                    )

                always_refuses = any(v for v in verdicts if v is not None)
                if not always_refuses:
                    # This HAL can succeed, so it may legitimately be registered
                    # online; nothing to compare for this subsystem.
                    continue

                self.assertIn(subsystem, registered,
                              f"{subsystem} is not registered in the inventory")
                kind_expr, state_expr = registered[subsystem]
                resolved_state = resolve_state(mod, state_expr)

                self.assertNotEqual(
                    kind_expr, "DriverKind::NotPresent",
                    f"HalSubsystem::{subsystem} is registered with a literal "
                    "DriverKind::NotPresent; read provenance from the HAL so "
                    "a future backend can change the truthful answer",
                )
                self.assertEqual(
                    resolved_state, "HalLifecycleState::Absent",
                    f"HalSubsystem::{subsystem} is registered "
                    f"{state_expr} while its entry point(s) {entries} refuse "
                    f"in every path in kernel/src/hal/{module}; absent "
                    "hardware cannot be reported online",
                )
                self.assertNotRegex(
                    kind_expr, r"Simulator|VirtualQemu|PhysicalHardware",
                    f"HalSubsystem::{subsystem} claims a working driver "
                    f"({kind_expr}) but its entry point(s) {entries} always "
                    f"refuse in kernel/src/hal/{module}",
                )

    def test_04_camera_hal_reports_its_own_provenance(self):
        """The camera HAL implements CameraHal and reports NotPresent.

        Registration can only be honest if the HAL answers the provenance
        question itself. `kernel/src/hal/camera.rs` previously never
        implemented `CameraHal`, which is why the call site had to invent a
        literal, and why that literal could contradict the entry point.
        """
        camera = self.read("kernel/src/hal/camera.rs")
        self.assertIn("impl CameraHal for CameraSensor", camera,
                      "kernel/src/hal/camera.rs no longer implements CameraHal, "
                      "so registration provenance has no HAL to read from")
        self.assertIn(
            "use crate::hal::traits::{CameraHal, DriverKind};", camera,
            "kernel/src/hal/camera.rs no longer imports CameraHal/DriverKind "
            "for its own provenance report",
        )

        mod = self.read("kernel/src/hal/mod.rs")
        block = registration_block(mod)
        self.assertRegex(
            block, r"HalSubsystem::Camera,\s*cam\.driver_kind\(\)",
            "the Camera entry must be registered from the camera HAL's own "
            "driver_kind() report, not from a literal at the call site",
        )
        # The provenance report must be read from the one guard `init()` already
        # holds. `spin::Mutex` is not reentrant, so taking a second CAMERA lock
        # while the first is live deadlocks the boot -- this is the fault the
        # first version of this fix introduced and the reason the check reads
        # the whole init() preamble, not just the registration block: the
        # second lock was acquired just above the block, outside it.
        init_body = mod[mod.index("pub fn init()"):mod.index("\n}\n", mod.index("pub fn init()"))]
        lock_calls = re.findall(r"CAMERA\.lock\(\)", init_body)
        self.assertEqual(
            len(lock_calls), 1,
            "hal::init() takes the CAMERA lock more than once ("
            f"{len(lock_calls)} calls) while the boot self-test's guard is still "
            "live; spin::Mutex is not reentrant, so the second lock deadlocks "
            "the kernel before it can register anything. Read provenance from "
            "the guard the self-test already holds",
        )

    def test_05_camera_provenance_report_matches_the_refusing_entry_point(self):
        """What the HAL reports is what the HAL does."""
        camera = self.read("kernel/src/hal/camera.rs")
        report = re.search(
            r"impl CameraHal for CameraSensor.*?fn driver_kind\(&self\)\s*->\s*"
            r"DriverKind\s*\{(.*?)\n    \}",
            camera,
            re.S,
        )
        self.assertIsNotNone(
            report, "CameraHal::driver_kind for CameraSensor disappeared")
        # The trait report must not claim a driver class the capture entry
        # point contradicts, and must not claim bare-metal silicon.
        self.assertNotRegex(
            report.group(1), r"PhysicalHardware",
            "the camera HAL reports PhysicalHardware; no silicon is bound on "
            "the x86 QEMU target",
        )
        # With no capture backend bound, the truthful class is NotPresent.
        self.assertIn("DriverKind::NotPresent", report.group(1),
                      "the camera HAL no longer reports NotPresent while its "
                      "capture entry point refuses")
        self.assertRegex(
            report.group(1), r"^\s*DriverKind::NotPresent\s*$",
            "the camera HAL's driver_kind() must report NotPresent outright "
            "while no capture backend is bound, rather than a conditional that "
            "a future change could quietly re-enable",
        )

    def test_06_the_reason_is_stated_where_the_value_was_changed(self):
        """The registration and the HAL report both say why, not just what.

        A value change with no stated reason is indistinguishable from a value
        change that was guessed, and the next reader cannot tell whether the
        Absent camera was deliberate.
        """
        mod = self.read("kernel/src/hal/mod.rs")
        camera = self.read("kernel/src/hal/camera.rs")

        block_start = mod.index("let (active_count, absent_count) = {")
        block_end = mod.index("\n    };", block_start)
        block = mod[block_start:block_end]
        camera_line = block[block.index("HalSubsystem::Camera"):]
        # The nearest preceding comment must name the contradiction it fixes.
        preceding = block[:block.index("HalSubsystem::Camera")]
        self.assertRegex(
            preceding, r"//.*camera sensor backend unavailable",
            "the Camera registration must state the defect it corrects "
            "(the refusing capture entry point), not just carry the value",
        )

        # The HAL report must state the reason too.
        self.assertRegex(
            camera, r"///.*(?:refus|backend unavailable|NotPresent)",
            "the CameraHal provenance report must state why it reports "
            "NotPresent",
        )


if __name__ == "__main__":
    unittest.main()