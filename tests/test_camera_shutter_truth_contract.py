# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""WHY THIS FILE IS FOR: it proves the camera app does not paint a capture
that never happened.

THE FAULT: the shutter's own guard asked one narrow question -- "did the
platform REFUSE this app the camera capability?" -- and every other state
fell through to the capture path. "The camera HAL has no sensor bound" and
"the platform answered with an error this app has no state for" are not
refusals of authority; they are a camera that cannot capture. The app took
that path anyway, and the amber shutter ring was painted on a frame that was
never taken. A person reading the flash saw a capture the device never made.

The self-timer's expiry path had the same fault in a second shape: it set
the flash unconditionally and threw the capture's own answer away with
`let _ =`, so the ring said "captured" whether or not anything was.

THE REPAIR: one helper decides, both paths use it, and the flash follows the
capture's own answer. The helper refuses unless the platform says this app
holds a usable camera, and it paints the flash only when the capture reports
that a frame was actually taken.

WHAT THIS FILE DOES NOT DO: it does not weaken the app. The Rust tree is not
edited here. A case that asserts the helper's shape is a case that fails
when the shape goes back.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "camera" / "src" / "main.rs"


def _source() -> str:
    return APP.read_text(encoding="utf-8")


def _body(source: str, signature: str) -> str:
    """The body of the function whose signature line contains `signature`."""
    index = source.find(signature)
    assert index >= 0, f"the camera app has no function matching {signature!r}"
    start = source.find("{", index)
    assert start >= 0, f"{signature!r} has no body"
    depth = 0
    for position in range(start, len(source)):
        character = source[position]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start + 1:position]
    raise AssertionError(f"{signature!r} has an unbalanced body")


def _shutter_faults(source: str) -> list[str]:
    """Every way the camera app can paint a capture that did not happen."""
    faults = []

    # 1. The guard has to be the WIDE one. Refusing only the authority
    #    refusal lets every other unusable state through to the capture.
    helper = _body(source, "fn fire_shutter(")
    if "camera.status != CameraStatus::AuthorityHeld" not in helper:
        faults.append(
            "the shutter does not refuse every state except a held camera, so a "
            "camera with no sensor still reaches the capture"
        )
    if "camera.status == CameraStatus::AuthorityRefused" in helper:
        faults.append(
            "the shutter refuses only the authority refusal, which is one of the "
            "three ways the camera can be unusable"
        )

    # 2. The flash follows the capture's own answer.
    if "if outcome.captured()" not in helper:
        faults.append(
            "the shutter flash is not tied to the capture's own answer, so it is "
            "painted whether or not a frame was taken"
        )
    else:
        flash = helper.find("camera.shutter_feedback_ticks")
        if flash < 0:
            faults.append("the shutter paints no feedback at all")
        elif flash < helper.find("if outcome.captured()"):
            faults.append(
                "the shutter paints its feedback before it has read the capture's "
                "own answer"
            )

    # 3. The self-timer's expiry must go through the same helper, so the two
    #    paths cannot disagree about whether a capture happened.
    expiry = None
    for match in re.finditer(r"countdown_ticks\s*-=\s*1", source):
        expiry = source[max(0, match.start() - 200): match.start() + 600]
        break
    if expiry is None:
        faults.append("the self-timer's expiry path is gone")
    else:
        if "fire_shutter(" not in expiry:
            faults.append(
                "the self-timer's expiry does not go through the shutter helper, so "
                "it can paint a capture the tap path would have refused"
            )
        if "capture_still_photo(" in expiry or "stream_video_frame(" in expiry:
            faults.append(
                "the self-timer's expiry captures on its own instead of through the "
                "shutter helper"
            )
        if "shutter_feedback_ticks = 4" in expiry:
            faults.append(
                "the self-timer's expiry paints the shutter flash itself, whatever "
                "the capture answered"
            )

    # 4. The viewfinder's disabled ring has to agree with the guard, or the
    #    screen says the camera is dead while the shutter says it is fine.
    if "camera.status != CameraStatus::AuthorityHeld" not in source:
        faults.append(
            "no part of the app asks whether the camera is held with the wide "
            "question, so the viewfinder cannot agree with the shutter"
        )

    return faults


class TestCameraShutterTruth(unittest.TestCase):
    def test_the_camera_app_paints_no_capture_it_did_not_make(self):
        faults = _shutter_faults(_source())
        self.assertEqual(
            faults, [],
            "the camera app can show a capture that did not happen:\n  "
            + "\n  ".join(faults),
        )

    def test_the_shutter_detector_can_fail(self):
        """The detector has to be able to see the faults it is written for.

        WHY this case exists: every detector above reads the source. A
        detector that cannot fail looks like a protected property and
        protects nothing. The mutations below are applied to strings, never
        to the repository, and each one has to raise its OWN fault -- a
        detector that raised some other fault would still be refusing the
        right source for the wrong reason.
        """
        broken = _source()
        # Mutation 1: the narrow guard comes back.
        broken = broken.replace(
            "if camera.status != CameraStatus::AuthorityHeld {",
            "if camera.status == CameraStatus::AuthorityRefused {",
            1,
        )
        self.assertTrue(
            any("refuses only the authority refusal" in fault
                for fault in _shutter_faults(broken)),
            "the detector did not notice the narrow guard coming back",
        )

        # Mutation 2: the flash is painted whatever the capture answered.
        broken = _source().replace(
            "if outcome.captured() {\n        camera.shutter_feedback_ticks = 4;\n    }",
            "camera.shutter_feedback_ticks = 4;",
            1,
        )
        self.assertTrue(
            any("not tied to the capture's own answer" in fault
                for fault in _shutter_faults(broken)),
            "the detector did not notice the flash leaving the capture's answer",
        )

        # Mutation 3: the self-timer's expiry captures on its own again.
        broken = _source().replace(
            "let _ = fire_shutter(&mut camera);",
            "camera.shutter_feedback_ticks = 4;\n"
            "let _ = if camera.mode == CameraMode::Video {\n"
            "    camera.stream_video_frame()\n"
            "} else {\n"
            "    camera.capture_still_photo()\n"
            "};",
            1,
        )
        faults = _shutter_faults(broken)
        self.assertTrue(
            any("does not go through the shutter helper" in fault for fault in faults),
            "the detector did not notice the self-timer capturing on its own",
        )
        self.assertTrue(
            any("paints the shutter flash itself" in fault for fault in faults),
            "the detector did not notice the self-timer painting the flash itself",
        )

        # And the unmodified source is clean, so the refusals above are
        # refusals and not a detector that refuses everything.
        self.assertEqual(_shutter_faults(_source()), [])


if __name__ == "__main__":
    unittest.main()
