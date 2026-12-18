# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The E2B orchestrator's own decisions, tested without a guest.

WHAT THIS FILE IS FOR: `tests/qemu/test_e2b_guest_generation.py` brings up a
QEMU guest, asks the device what it holds, and then decides whether the
device under test is the device the run prepared. Those decisions -- reading
the device's catalogue row, and reading the device's install and load
replies -- were inline in the run, so nothing tested them: a parser that read
the wrong field, or a check that accepted a reply about a different artifact,
would have been found only by a guest run that takes hours.

WHAT THIS FILE DOES: it drives the orchestrator's own helpers with the lines
the guest actually printed in the recorded run (target/verify/e2b_guest/
final_run.log), and with the lines a device could have printed instead.

The lines used here are the device's own words from the recorded QEMU run:
  MODEL LIST row:
    gemma-4-e2b-it-qat-mobile-q2k  installed  artifact-only  generative-text
    2186186784  0a5bbc20f91f92da96ab4870fa71b356c45b8500a7b8b9c3e0eb48359b72da28
    /data/models/gemma4-mobile-lite.gguf
  MODEL INSTALL reply:
    Model installed: gemma-4-e2b-it-qat-mobile-q2k, 2186186784 bytes at
    /data/models/gemma4-mobile-lite.gguf.
  MODEL LOAD reply:
    Model resident: gemma-4-e2b-it-qat-mobile-q2k, 541 tensor(s) held, 51579
    bytes of the table. No tensor of the model was read.
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
for path in (ROOT, os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)


def _load_orchestrator():
    """Loads the orchestrator by its path.

    WHY by path and not by name: the file's basename is the same as another
    test module's, and a test runner that has already imported one of them
    under that name would hand this file the wrong module.
    """
    path = os.path.join(ROOT, "tests", "qemu", "test_e2b_guest_generation.py")
    spec = importlib.util.spec_from_file_location("e2b_guest_orchestrator", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


orchestrator = _load_orchestrator()

MODEL_ID = "gemma-4-e2b-it-qat-mobile-q2k"
SIZE = "2186186784"
DIGEST = "0a5bbc20f91f92da96ab4870fa71b356c45b8500a7b8b9c3e0eb48359b72da28"
PATH = "/data/models/gemma4-mobile-lite.gguf"

ENTRY = {
    "id": MODEL_ID,
    "size_bytes": int(SIZE),
    "digest": DIGEST,
    "device_path": PATH,
}

LISTING_ROW_TABS = (
    f"[TASK app_agent_manager (ID 23) LOG] [AGENT_MGR] MODEL LIST : {MODEL_ID}\tinstalled\t"
    f"artifact-only\tgenerative-text\t{SIZE}\t{DIGEST}\t{PATH}\tThis platform has generated "
    "tokens from these bytes in the QEMU guest."
)
LISTING_ROW_SPACES = (
    f"[AGENT_MGR] MODEL LIST : {MODEL_ID} installed artifact-only generative-text "
    f"{SIZE} {DIGEST} {PATH} This platform has generated tokens from these bytes."
)
INSTALL_REPLY = (
    f"[AGENT_MGR] MODEL INSTALL {MODEL_ID}: Model installed: {MODEL_ID}, {SIZE} bytes "
    f"at {PATH}."
)
LOAD_REPLY = (
    f"[AGENT_MGR] MODEL LOAD {MODEL_ID}: Model resident: {MODEL_ID}, 541 tensor(s) held, "
    "51579 bytes of the table. No tensor of the model was read."
)


def test_the_catalogue_row_is_read_from_the_devices_own_line():
    row = orchestrator.parse_listing_row([LISTING_ROW_TABS])
    assert row == {
        "state": "installed",
        "admission": "artifact-only",
        "role": "generative-text",
        "size": SIZE,
        "digest": DIGEST,
        "path": PATH,
    }, f"the device's own catalogue row was read as {row}"


def test_the_catalogue_row_is_read_when_the_tabs_are_spaces():
    """A serial line can arrive with its tabs turned into spaces."""
    row = orchestrator.parse_listing_row([LISTING_ROW_SPACES])
    assert row is not None, "a readable row was refused"
    assert row["state"] == "installed"
    assert row["size"] == SIZE
    assert row["digest"] == DIGEST
    assert row["path"] == PATH


def test_a_catalogue_row_that_names_another_model_is_not_this_rows():
    other = LISTING_ROW_TABS.replace(MODEL_ID, "embeddinggemma-2-q4kxl")
    assert orchestrator.parse_listing_row([other]) is None


def test_an_unreadable_catalogue_row_is_refused():
    broken = f"[AGENT_MGR] MODEL LIST : {MODEL_ID} installed"
    try:
        orchestrator.parse_listing_row([broken])
    except AssertionError as error:
        assert "unreadable" in str(error), str(error)
    else:
        raise AssertionError("a row with no identity was read as if it were the device's row")


def test_the_install_reply_is_accepted_when_it_names_the_artifact():
    accepted = orchestrator.require_install_reply([INSTALL_REPLY], ENTRY)
    assert accepted and MODEL_ID in accepted[0]


def test_an_install_reply_about_another_model_is_refused():
    other = INSTALL_REPLY.replace(MODEL_ID, "embeddinggemma-2-q4kxl")
    try:
        orchestrator.require_install_reply([other], ENTRY)
    except AssertionError as error:
        assert "different model" in str(error), str(error)
    else:
        raise AssertionError("an install of a different model was accepted")


def test_an_install_reply_at_another_path_is_refused():
    elsewhere = INSTALL_REPLY.replace(PATH, "/data/models/something-else.gguf")
    try:
        orchestrator.require_install_reply([elsewhere], ENTRY)
    except AssertionError as error:
        assert "different path" in str(error), str(error)
    else:
        raise AssertionError("an install at another path was accepted")


def test_an_install_reply_of_another_size_is_refused():
    smaller = INSTALL_REPLY.replace(SIZE, "1024")
    try:
        orchestrator.require_install_reply([smaller], ENTRY)
    except AssertionError as error:
        assert "different size" in str(error), str(error)
    else:
        raise AssertionError("an install of another size was accepted")


def test_the_load_reply_is_accepted_when_it_names_the_model():
    accepted = orchestrator.require_load_reply([LOAD_REPLY], MODEL_ID)
    assert accepted and MODEL_ID in accepted[0]


def test_a_load_reply_that_read_the_weights_is_refused():
    """A load that read the whole checkpoint is a different event."""
    read = LOAD_REPLY.replace("No tensor of the model was read.", "Every tensor was read.")
    try:
        orchestrator.require_load_reply([read], MODEL_ID)
    except AssertionError as error:
        assert "read no tensor" in str(error), str(error)
    else:
        raise AssertionError("a load that read the model was accepted as a resident table")


def test_a_load_reply_about_another_model_is_refused():
    other = LOAD_REPLY.replace(MODEL_ID, "embeddinggemma-2-q4kxl")
    try:
        orchestrator.require_load_reply([other], MODEL_ID)
    except AssertionError as error:
        assert "different model" in str(error), str(error)
    else:
        raise AssertionError("a load of a different model was accepted")


def test_a_device_that_answers_nothing_is_refused():
    try:
        orchestrator.require_install_reply(["[AGENT_MGR] MODEL INSTALL: refused"], ENTRY)
    except AssertionError as error:
        assert "did not report the install" in str(error), str(error)
    else:
        raise AssertionError("a device that reported no install was accepted")


PROVENANCE_FIRST = (
    "[BUILD_PROVENANCE] git_sha=1111111111111111111111111111111111111111 "
    "git_dirty=false debug_control_plane=true"
)
PROVENANCE_LAST = (
    "[BUILD_PROVENANCE] git_sha=2222222222222222222222222222222222222222 "
    "git_dirty=false debug_control_plane=true"
)


def test_the_build_banner_is_read_from_the_guests_own_line():
    fields = orchestrator.parse_provenance([PROVENANCE_FIRST])
    assert fields is not None, "the guest's own banner was not read"
    assert fields.get("git_sha") == "1111111111111111111111111111111111111111"
    assert fields.get("debug_control_plane") == "true"


def test_the_last_banner_in_the_window_is_the_one_that_answers():
    """A guest that booted twice inside the window printed its banner twice."""
    fields = orchestrator.parse_provenance([PROVENANCE_FIRST, PROVENANCE_LAST])
    assert fields is not None
    assert (
        fields.get("git_sha") == "2222222222222222222222222222222222222222"
    ), "the earlier boot's banner answered for the boot that is running now"


def test_a_console_without_a_banner_has_no_provenance():
    assert orchestrator.parse_provenance(["[LAUNCHER] Device unlocked."]) is None
