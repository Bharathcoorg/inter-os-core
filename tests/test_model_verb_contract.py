# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Test contract: the model-management verbs are wired from the console to the app.

WHAT THIS FILE PROVES
---------------------
A model verb travels a long way before the device answers it: a host command
reaches the kernel's console, the kernel forwards it to the Agent Manager as
an IPC message, the app asks the inference service over its own channel, and
the answer comes back as a notice the app prints line by line. Every hop has a
number or a marker that the next hop has to agree on, and a disagreement at
any hop is silent: the command is delivered and nothing comes back.

The cases below pin those agreements:

  * The kernel's command type is the SDK's command type, and the five verb
    codes are the same numbers on both sides. Two copies of a number that
    drift apart produce a command that is delivered to nobody.
  * The kernel refuses a command whose identifier is longer than the message
    can carry, and refuses a command with no identifier at all except for the
    listing, which names no model.
  * The production build refuses the command by name instead of answering it.
    A production image that accepted a debug command would be a production
    image with a debug command.
  * The service dispatches a model verb even when the request carries no
    payload, because the listing is exactly that request. The bug this pins
    is the one that made the listing answer nothing at all.
  * The app reads a wider window than one pipe slot and prints the answer's
    end marker, so a host that waits for the marker is not reading a
    truncated answer.
  * The host command waits for the end marker, and waits longer for the verb
    that makes a model resident, because that verb walks a descriptor table on
    the device and the device is the one that knows how long that takes.

WHAT THIS FILE DOES NOT PROVE
----------------------------
It does not prove that the device answers. That is guest-runtime evidence,
gathered on the x86_64 QEMU profile and reported in `docs/SYSTEM_SERVICES.md`.
These cases prove that the path the runtime exercised is the path the source
describes.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KERNEL_SERIAL = ROOT / "kernel" / "src" / "serial.rs"
SDK_AI = ROOT / "sdk" / "rust" / "interos-std" / "src" / "ai.rs"
SERVICE_LIB = ROOT / "userspace" / "system-service" / "src" / "lib.rs"
MODEL_OPS = ROOT / "userspace" / "system-service" / "src" / "model_ops.rs"
APP_MAIN = ROOT / "apps" / "agent_manager" / "src" / "main.rs"
APP_MODEL_CLIENT = ROOT / "apps" / "agent_manager" / "src" / "model_client.rs"
CLI = ROOT / "tools" / "interos.py"

# The message type both sides name, as the SDK spells it.
#
# WHY the number is written out here rather than imported: the SDK crate is
# not a Python dependency, and the point of the case is that two independent
# declarations agree.
COMMAND_TYPE = 0x4D44_4354

# The five verbs, in the order the platform numbers them.
VERBS = ("LIST", "INSTALL", "UNINSTALL", "LOAD", "UNLOAD")


def _read(path: Path) -> str:
    if not path.is_file():
        raise AssertionError(f"{path} is missing")
    return path.read_text(encoding="utf-8")


class ModelVerbContract(unittest.TestCase):
    def test_kernel_and_sdk_name_the_same_command_type(self):
        kernel = _read(KERNEL_SERIAL)
        sdk = _read(SDK_AI)
        self.assertRegex(
            kernel,
            r"MODEL_COMMAND_TYPE\s*:\s*u32\s*=\s*0x4D44_4354",
            "the kernel's model command type must be the agreed number",
        )
        self.assertRegex(
            sdk,
            r"MSG_TYPE_MODEL_COMMAND[^=]*=\s*0x4D44_4354",
            "the SDK's model command type must be the same number the kernel sends",
        )

    def test_the_verb_codes_agree_on_both_sides(self):
        kernel = _read(KERNEL_SERIAL)
        app = _read(APP_MODEL_CLIENT)
        names = ("LIST", "INSTALL", "UNINSTALL", "LOAD", "UNLOAD")
        app_names = ("List", "Install", "Uninstall", "Load", "Unload")
        for index, (name, app_name) in enumerate(zip(names, app_names), start=1):
            with self.subTest(verb=name):
                self.assertRegex(
                    kernel,
                    rf"MODEL_VERB_{name}\s*:\s*u8\s*=\s*{index}\b",
                    f"the kernel's {name} code must be {index}",
                )
                self.assertRegex(
                    app,
                    rf"Self::{app_name}\s*=>\s*{index}\b",
                    f"the app's {name} code must be {index} too",
                )

    def test_the_sdk_names_the_five_verbs_the_service_answers(self):
        sdk = _read(SDK_AI)
        model_ops = _read(MODEL_OPS)
        for name in ("LIST", "INSTALL", "UNINSTALL", "LOAD", "UNLOAD"):
            with self.subTest(verb=name):
                self.assertRegex(
                    sdk,
                    rf"MSG_TYPE_MODEL_{name}\s*:\s*u32\s*=\s*0x4D44_[0-9A-F]{{4}}",
                    f"the SDK must name the {name} verb's message type",
                )
                self.assertIn(
                    f"std::ai::MSG_TYPE_MODEL_{name}",
                    model_ops,
                    f"the service must answer the {name} verb by that type",
                )

    def test_an_identifier_that_cannot_be_carried_is_refused(self):
        kernel = _read(KERNEL_SERIAL)
        self.assertRegex(
            kernel,
            r"MODEL_COMMAND_ID_MAX\s*:\s*usize\s*=\s*56\b",
            "the command's identifier window must match the SDK's request",
        )
        self.assertIn("identifier_too_long", kernel)
        self.assertIn("missing_model", kernel)

    def test_the_production_build_refuses_the_command_by_name(self):
        kernel = _read(KERNEL_SERIAL)
        self.assertIn(
            "model control requires the debug-control-plane feature",
            kernel,
            "a production image must say that it refuses the model command",
        )

    def test_the_service_dispatches_a_verb_that_carries_no_payload(self):
        service = _read(SERVICE_LIB)
        self.assertRegex(
            service,
            r"is_model_verb\(msg_type\)",
            "the service's dispatch must recognise a model verb by its type, "
            "because the listing carries no payload to dispatch on",
        )
        model_ops = _read(MODEL_OPS)
        self.assertRegex(
            model_ops,
            r"pub fn is_model_verb",
            "the service needs one definition of which message types are model verbs",
        )

    def test_the_app_reads_a_wider_window_than_one_pipe_slot(self):
        app = _read(APP_MAIN)
        self.assertRegex(
            app,
            r"MODEL_ANSWER_WINDOW\s*:\s*usize\s*=\s*(\d+)",
            "the app must read the answer into a named window",
        )
        window = int(re.search(r"MODEL_ANSWER_WINDOW\s*:\s*usize\s*=\s*(\d+)", app).group(1))
        self.assertGreaterEqual(
            window,
            2048,
            "one pipe slot is 1024 bytes, and the registry answer is longer than that",
        )
        self.assertIn("END OF ANSWER", app)

    def test_the_host_waits_for_the_answer_and_waits_longer_for_the_load(self):
        cli = _read(CLI)
        self.assertIn("END OF ANSWER", cli)
        for verb in VERBS:
            with self.subTest(verb=verb):
                self.assertIn(verb, cli)
        self.assertRegex(
            cli,
            r"MODEL_VERB_TIMEOUTS\s*=\s*\{[^}]*\"LOAD\"\s*:\s*(\d+)",
            "the verb that walks a descriptor table needs a longer wait than the rest",
        )
        load_wait = float(
            re.search(r"MODEL_VERB_TIMEOUTS\s*=\s*\{[^}]*\"LOAD\"\s*:\s*([\d.]+)", cli).group(1)
        )
        self.assertGreater(load_wait, 60.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
