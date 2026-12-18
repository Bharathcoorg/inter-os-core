# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""WHY THIS FILE IS FOR: it proves the media apps say what the platform did.

THE FAULTS THIS FILE PINS, each one a claim the screen made that the device
had not earned:

1. The gallery's video card mapped a file's extension straight onto a codec
   -- `.h264` printed "H.264", `.webm` printed "WEBM", `.mkv` printed "MKV" --
   over a tile this build cannot decode a frame of. Nothing parsed the file,
   so none of those words was a measurement. A file extension names a
   *container*; the codec inside an `.mp4` may be H.264, HEVC or AV1, and
   nothing here can tell which.

2. The gallery's favourite button flipped the flag in memory and then threw
   the store's answer away with `let _ =`. A store the device refused left
   the heart filled and the device with no record of it: the next scan read
   the missing key back as "not favourite" and the mark vanished with
   nothing having said why.

3. The music app's publish control logged the platform's answer and then
   cleared the feedback line on its way out. A person who pressed PUBLISH saw
   the idle caption again whether the documents had been written or the write
   had been refused -- and a refused write is the one case where the
   ringtone control below would store a path to a document the device does
   not hold.

4. The music app's AppMCP play and pause tools answered a literal
   `state:playing` and `state:paused` whenever the kernel accepted the
   stream, while the app's own screen and notification shade read the
   transport's real state. A tool caller was told a third, better-sounding
   story than either surface was showing.

WHAT THIS FILE DOES NOT DO: it does not weaken the apps. The Rust tree is not
edited here. A case that asserts a detector's shape is a case that fails when
the shape goes back, and each detector below is proved able to fail by
applying the old shape to a copy of the source in memory.

WHAT THIS FILE DOES NOT COVER: the camera app. The camera's own shutter
contract lives in `tests/test_camera_shutter_truth_contract.py`, which owns
that app's repair. This file covers the gallery and the music player.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
GALLERY_MAIN = ROOT / "apps" / "gallery" / "src" / "main.rs"
GALLERY_LIB = ROOT / "apps" / "gallery" / "src" / "lib.rs"
MUSIC_MAIN = ROOT / "apps" / "music" / "src" / "main.rs"
MUSIC_LIB = ROOT / "apps" / "music" / "src" / "lib.rs"

# Words that name a codec or a picture's quality, none of which any of these
# apps can read out of a file it has not parsed.
CODEC_WORDS = ("H.264", "H264", "H.265", "H265", "HEVC", "MJPEG", "VP8",
               "VP9", "AV1", "1080p", "720p", "4K", "HDR", "60 FPS")


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_comments(source: str) -> str:
    """Remove Rust comments, keep string literals intact.

    WHY: the forbidden words below appear in this repository's own prose
    about the faults -- "the old card printed H.264" -- and a detector that
    read the comments would trip over the explanation of the thing it is
    checking for.
    """
    out = []
    index = 0
    length = len(source)
    while index < length:
        if source[index] == '"':
            out.append(source[index])
            index += 1
            while index < length:
                character = source[index]
                out.append(character)
                if character == "\\":
                    if index + 1 < length:
                        out.append(source[index + 1])
                        index += 2
                    else:
                        index += 1
                    continue
                index += 1
                if character == '"':
                    break
            continue
        if source.startswith("//", index):
            end = source.find("\n", index)
            index = length if end == -1 else end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index)
            index = length if end == -1 else end + 2
            continue
        out.append(source[index])
        index += 1
    return "".join(out)


def body_of(source: str, signature: str) -> str:
    """The body of the function whose signature line contains `signature`."""
    index = source.find(signature)
    assert index >= 0, f"the source has no function matching {signature!r}"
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


def braced_block(source: str, marker: str) -> str:
    """The block that starts at `marker`, matched by brace depth.

    WHY this instead of slicing to the next marker: a slice's end has to be
    named, and every name a slice could use -- a comment, a neighbouring
    button -- is either stripped before the slice or moves the moment the
    app is edited. Brace depth follows the block itself.
    """
    index = source.find(marker)
    if index < 0:
        raise ValueError(f"{marker!r} is not in the source")
    start = source.find("{", index)
    if start < 0:
        raise ValueError(f"{marker!r} has no block")
    depth = 0
    for position in range(start, len(source)):
        character = source[position]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start + 1:position]
    raise ValueError(f"{marker!r} has an unbalanced block")


def slice_between(source: str, start_marker: str, end_marker: str) -> str:
    start = source.index(start_marker)
    end = source.index(end_marker, start + len(start_marker))
    return source[start:end]


# ------------------------------------------------------- gallery: video card


def gallery_badge_faults(main_source: str, lib_source: str) -> list[str]:
    """Every way the gallery can name a video format it did not measure."""
    faults = []
    main_source = strip_comments(main_source)
    lib_source = strip_comments(lib_source)

    # The badge and the line under it live on the video card, so that card is
    # the scope of this check. The gallery's OTHER panels name a format the
    # file's name states -- "MJPEG / Motion JPEG" on the file-info sheet is
    # a reading of the name, and says so -- and a whole-file sweep would
    # refuse those and say nothing about the badge.
    try:
        card = body_of(main_source, "fn video_card_pixel(")
    except AssertionError as error:
        faults.append(str(error))
        card = ""

    # 1. The badge and the line under it must come from ONE face, or the two
    #    answers to "what is this file" can disagree on one card.
    if "container_label(" not in card:
        faults.append(
            "the video card does not read the shared container face, so its badge "
            "and the subtitle under it can name two different things"
        )

    # 2. The old codec literal must not come back.
    if 'b"H.264"' in card:
        faults.append(
            "the video card prints a codec the file's bytes never said"
        )

    # 3. The shared face itself must hold containers only. A `.h264` file is
    #    an H.264 bitstream with no container in it, so there is nothing
    #    there to name.
    try:
        face = body_of(lib_source, "pub fn container_label(")
    except AssertionError as error:
        faults.append(str(error))
        face = ""
    for word in CODEC_WORDS:
        if word in face:
            faults.append(
                f"the shared container face names {word}, which is a codec or a "
                "quality the device cannot read out of a file it has not parsed"
            )

    # 4. An extension the app does not recognise is refused, not guessed.
    if "None =>" not in face and "return None" not in face:
        faults.append(
            "the shared container face has no refusal, so an unknown extension "
            "would be given a format the app never checked"
        )

    return faults


def test_gallery_names_a_container_and_never_a_codec():
    faults = gallery_badge_faults(read(GALLERY_MAIN), read(GALLERY_LIB))
    assert faults == [], (
        "the gallery can name a video format it never measured:\n  "
        + "\n  ".join(faults)
    )


def test_the_gallery_badge_detector_can_fail():
    """The detector has to be able to see the faults it is written for.

    WHY this case exists: every detector above reads the source. A detector
    that cannot fail looks like a protected property and protects nothing.
    The mutations below are applied to strings, never to the repository, and
    each one has to raise its OWN fault. The mutations are the shapes the
    repository used to have: the codec badge literal, and a codec-named
    extension back in the label table.
    """
    main_source = read(GALLERY_MAIN)
    lib_source = read(GALLERY_LIB)

    # Mutation 1: the codec badge comes back, and the card stops reading the
    # shared face altogether.
    broken_main = main_source.replace(
        "gallery::container_label(name_slice)",
        'b"H.264"',
        1,
    ).replace(
        "gallery::container_label(name)",
        'b"VIDEO"',
        1,
    )
    assert broken_main != main_source, "the badge call site moved"
    assert "gallery::container_label(" not in broken_main, (
        "the mutation left a shared-face call behind, so it would not test "
        "what it claims to test"
    )
    faults = gallery_badge_faults(broken_main, lib_source)
    assert any("does not read the shared container face" in fault
               for fault in faults), (
        "the detector did not notice the badge leaving the shared face"
    )
    assert any("prints a codec" in fault for fault in faults), (
        "the detector did not notice the codec literal coming back"
    )

    # Mutation 2: a codec-named extension is put back in the table.
    broken_lib = lib_source.replace(
        '(b"avi", b"AVI"),',
        '(b"avi", b"AVI"),\n        (b"h264", b"H264"),',
        1,
    )
    assert broken_lib != lib_source, "the label table moved"
    faults = gallery_badge_faults(main_source, broken_lib)
    assert any("names H264" in fault for fault in faults), (
        "the detector did not notice a codec-named extension back in the table"
    )


# ---------------------------------------------------- gallery: favourite mark


def gallery_favourite_faults(main_source: str) -> list[str]:
    """Every way the gallery can show a favourite the device did not keep."""
    faults = []
    main_source = strip_comments(main_source)
    try:
        block = braced_block(main_source, "if PHOTO_FAV_BTN.contains(x, y)")
    except ValueError as error:
        return [f"the favourite button's block could not be found: {error}"]

    # The write's answer must not be thrown away.
    if "let _ = std::settings_set(" in block:
        faults.append(
            "the favourite write's answer is discarded, so a store the device "
            "refused leaves the mark filled with nothing on the device"
        )

    flip = block.find(".is_favourite = !")
    if flip < 0:
        faults.append("the favourite flag never moves, so the mark cannot be set")
        return faults

    write = block.find("settings_set(")
    if write < 0:
        faults.append("the favourite button never asks the store to keep the mark")
        return faults

    # The mark may only move AFTER the store accepted the write.
    if flip < write:
        faults.append(
            "the favourite flag moves before the store accepted the write, so "
            "the screen and the device can disagree"
        )

    # The accepted-ness must come from the write's own result.
    if ".is_ok()" not in block:
        faults.append(
            "the favourite write's result is never read, so the app cannot tell "
            "a stored mark from a refused one"
        )

    # A refusal must be said, not swallowed.
    if "set_toast(" not in block:
        faults.append(
            "a refused favourite write is not said to the person who asked"
        )

    return faults


def test_gallery_shows_only_the_favourites_the_device_kept():
    faults = gallery_favourite_faults(read(GALLERY_MAIN))
    assert faults == [], (
        "the gallery can show a favourite the device did not keep:\n  "
        + "\n  ".join(faults)
    )


def test_the_gallery_favourite_detector_can_fail():
    """The mutations below are the shapes the repository used to have: the
    mark flipping before the write, and the write's answer thrown away."""
    main_source = read(GALLERY_MAIN)

    # Mutation 1: the old shape -- flip first, throw the answer away.
    broken = main_source.replace(
        "let mut stored = false;",
        "app.storage_items[idx].is_favourite = !app.storage_items[idx].is_favourite;\n"
        "        let mut stored = false;",
        1,
    )
    assert broken != main_source, "the stored flag moved"
    faults = gallery_favourite_faults(broken)
    assert any("moves before the store accepted" in fault
               for fault in faults), (
        "the detector did not notice the mark moving before the write"
    )

    # Mutation 2: the answer is discarded again.
    broken = main_source.replace(
        "stored = std::settings_set(key_str, val).is_ok();",
        "let _ = std::settings_set(key_str, val);",
        1,
    )
    assert broken != main_source, "the write call moved"
    faults = gallery_favourite_faults(broken)
    assert any("answer is discarded" in fault for fault in faults), (
        "the detector did not notice the write's answer being thrown away"
    )


# --------------------------------------------------------- music: publishing


def music_publish_faults(main_source: str, lib_source: str) -> list[str]:
    """Every way the music app can hide the platform's answer to a publish."""
    faults = []
    main_source = strip_comments(main_source)
    lib_source = strip_comments(lib_source)
    try:
        handler = braced_block(main_source, "if PUBLISH_BTN.contains(x, y)")
    except ValueError as error:
        return [f"the publish control's block could not be found: {error}"]

    if "clear_feedback()" in handler:
        faults.append(
            "the publish control clears the feedback line on its way out, so the "
            "person who pressed it cannot see what the platform said"
        )
    if "music::publish_feedback(" not in handler:
        faults.append(
            "the publish control never asks the shared face for words, so the "
            "platform's answer is logged and then lost"
        )
    if "app.set_feedback(" not in handler:
        faults.append(
            "the publish control's words are never put on the screen"
        )

    # Every outcome the platform can return needs a word. A variant with no
    # arm would fall through to a silent success.
    try:
        face = body_of(lib_source, "pub fn publish_feedback(")
    except AssertionError as error:
        faults.append(str(error))
        face = ""
    for variant in ("Published", "IndexRefused", "WriteRefused"):
        # WHY THE WORD BOUNDARY: "WriteRefused" is a prefix of
        # "WriteRefusedUnused", so a plain substring search would find the
        # renamed variant and call the arm present.
        if not re.search(rf"PublishOutcome::{variant}\b", face):
            faults.append(
                f"the publish answer has no word for PublishOutcome::{variant}, "
                "so that outcome would print nothing at all"
            )

    return faults


def test_music_shows_what_the_publish_actually_did():
    faults = music_publish_faults(read(MUSIC_MAIN), read(MUSIC_LIB))
    assert faults == [], (
        "the music app can hide what a publish did:\n  "
        + "\n  ".join(faults)
    )


def test_the_music_publish_detector_can_fail():
    """The mutations below are the shapes the repository used to have: the
    feedback line cleared on the way out, and an outcome with no word."""
    main_source = read(MUSIC_MAIN)
    lib_source = read(MUSIC_LIB)

    # Mutation 1: the feedback line is cleared again.
    broken = main_source.replace(
        "let n = music::publish_feedback(outcome, &mut msg);\n"
        "        app.set_feedback(&msg[..n]);",
        "let n = music::publish_feedback(outcome, &mut msg);\n"
        "        app.set_feedback(&msg[..n]);\n"
        "        app.clear_feedback();",
        1,
    )
    assert broken != main_source, "the publish handler moved"
    faults = music_publish_faults(broken, lib_source)
    assert any("clears the feedback line" in fault for fault in faults), (
        "the detector did not notice the feedback line being cleared"
    )

    # Mutation 2: one of the platform's answers has no word.
    broken_lib = lib_source.replace(
        "PublishOutcome::WriteRefused => {",
        "PublishOutcome::WriteRefusedUnused => {",
        1,
    )
    assert broken_lib != lib_source, "the publish face moved"
    faults = music_publish_faults(main_source, broken_lib)
    assert any("no word for PublishOutcome::WriteRefused" in fault
               for fault in faults), (
        "the detector did not notice an outcome with no word for it"
    )


# ------------------------------------------------------- music: tool answers


def music_tool_state_faults(main_source: str, lib_source: str) -> list[str]:
    """Every way the music app's tools can answer with a state nobody is in."""
    faults = []
    main_source = strip_comments(main_source)
    lib_source = strip_comments(lib_source)
    try:
        handler = body_of(main_source, "fn handle_appmcp_request(")
    except AssertionError as error:
        return [f"the AppMCP handler could not be found: {error}"]

    for literal in ('b"state:playing"', 'b"state:paused"'):
        if literal in handler:
            faults.append(
                f"the tool answers {literal} on the strength of the kernel "
                "accepting the stream, which is not the transport's state"
            )

    if "tool_state_payload(" not in handler:
        faults.append(
            "the tool does not read the transport's own state, so it answers "
            "with a word of its own"
        )

    # One face: the tool must not carry a second spelling of the state.
    try:
        face = body_of(lib_source, "pub const fn tool_state_payload(")
    except AssertionError as error:
        faults.append(str(error))
        face = ""
    if "surface_state_name(state)" not in face:
        faults.append(
            "the tool has its own spelling of the state, so the screen, the "
            "shade and the tool can say three different things"
        )

    # Only a running card may own the word "playing".
    try:
        predicate = body_of(lib_source, "pub const fn state_word_claims_playing(")
    except AssertionError as error:
        faults.append(str(error))
        predicate = ""
    if "SurfaceState::Playing" not in predicate:
        faults.append(
            "the predicate that names the playing state does not name the "
            "playing state"
        )
    others = re.findall(r"SurfaceState::(\w+)", predicate)
    if sorted(others) != ["Playing"]:
        faults.append(
            "the predicate that names the playing state names other states as "
            f"well: {others}"
        )

    return faults


def test_the_music_tools_answer_with_the_transports_own_state():
    faults = music_tool_state_faults(read(MUSIC_MAIN), read(MUSIC_LIB))
    assert faults == [], (
        "the music app's tools can answer with a state the device is not in:\n  "
        + "\n  ".join(faults)
    )


def test_the_music_tool_state_detector_can_fail():
    """The mutations below are the shapes the repository used to have: the
    tool answering a literal, and the tool growing its own spelling."""
    main_source = read(MUSIC_MAIN)
    lib_source = read(MUSIC_LIB)

    # Mutation 1: the literal comes back.
    broken = main_source.replace(
        "music::tool_state_payload(music.surface_state())",
        'b"state:playing"',
        1,
    )
    assert broken != main_source, "the tool payload moved"
    faults = music_tool_state_faults(broken, lib_source)
    assert any("which is not the transport's state" in fault
               for fault in faults), (
        "the detector did not notice the tool answering with a literal"
    )

    # Mutation 2: the tool grows a second spelling of the state.
    broken_lib = lib_source.replace(
        "pub const fn tool_state_payload(state: SurfaceState) -> &'static [u8] {\n"
        "    surface_state_name(state)\n"
        "}",
        "pub const fn tool_state_payload(state: SurfaceState) -> &'static [u8] {\n"
        "    match state {\n"
        "        SurfaceState::Playing => b\"playing\",\n"
        "        _ => b\"stopped\",\n"
        "    }\n"
        "}",
        1,
    )
    assert broken_lib != lib_source, "the shared state face moved"
    faults = music_tool_state_faults(main_source, broken_lib)
    assert any("its own spelling of the state" in fault for fault in faults), (
        "the detector did not notice the tool growing a second spelling"
    )


# ----------------------------------------------------------------- the pins


def test_gallery_never_claims_a_video_is_playing():
    """The gallery ships no decoder and constructs no player; the viewer says
    so instead of painting a frame that does not exist."""
    source = read(GALLERY_MAIN)
    assert 'b"This build has no video decoder; no frame is shown."' in source
    assert "video_player = Some(" not in source
    assert "self.video_player = None" in source
    assert 'b"No video decoder on this device"' in source


def test_gallery_screenshot_toast_only_when_the_file_was_written():
    """The toast may only claim a saved screenshot after fs_write succeeded."""
    source = read(GALLERY_MAIN)
    body = slice_between(source, "fn create_screenshot(", "\nfn handle_tap(")
    i_success = body.index('b"Screenshot saved to Photos"')
    i_failure = body.index('b"Screenshot could not be saved"')
    assert i_success < i_failure
    assert "let wrote = std::fs_write(fd, &ppm_buf[..ppm_len]).is_ok();" in body
    head = body[:i_success]
    assert head.count("if saved {") >= 1
    i_last_if = head.rfind("if saved {")
    assert "} else {" in body[i_last_if:i_failure]


def test_gallery_applied_wallpaper_toast_only_after_a_dispatch():
    """The 'Applied to ...' toast is emitted only when the platform accepted
    the wallpaper action; a refusal says so instead."""
    source = read(GALLERY_MAIN)
    body = slice_between(source, "pub fn apply_wallpaper_target", "\n    pub fn detail_title")
    i_dispatched = body.index("if dispatched {")
    assert 'b"Applied to ' in body[i_dispatched:]
    assert 'b"Failed to apply wallpaper"' in body
    assert "dispatch_wallpaper(std::content::ACTION_SET_WALLPAPER" in body
    assert "dispatch_wallpaper(std::content::ACTION_SET_LOCK_WALLPAPER" in body


def test_gallery_album_counts_are_measured_from_the_index():
    """Album counts come from the storage scan and the built-in wallpaper
    table, never from a typed-in number."""
    source = read(GALLERY_MAIN)
    start = source.index("pub fn album_count")
    body = source[start:start + 1200]
    assert "self.storage_items" in body
    assert "self.screenshots_count()" in body
    assert "walls::SCENES.len()" in body


def test_gallery_video_card_badges_name_the_container_not_a_quality():
    """The badge on an undecodable video names the container the file name
    carries; it never claims a codec, resolution or bitrate it cannot know.

    WHY THE CARD IS THE SCOPE: the gallery's file-info sheet names the
    format a file's *name* states -- "MJPEG / Motion JPEG" -- and says so in
    the line above it. That is a reading of the name, not a measurement, and
    it is not the badge. This case is about the badge on a video card the
    app cannot decode a frame of.
    """
    card = strip_comments(read(GALLERY_MAIN))
    card = body_of(card, "fn video_card_pixel(")
    for claim in CODEC_WORDS:
        assert claim not in card, (
            f"the gallery's video card claims a video property it cannot know: {claim}"
        )


def test_music_now_playing_state_comes_from_the_platform():
    """The word shown for playback state is derived from the device's own
    report, never from the transport's intent."""
    main = read(MUSIC_MAIN)
    body = slice_between(main, "pub fn surface_state(&self)", "\n    /// Starts the selected track")
    assert "music::surface_state(intent, self.stream_report(), self.audio_service)" in body
    lib = read(MUSIC_LIB)
    assert 'SurfaceState::Unavailable => b"Audio unavailable",' in lib
    assert 'SurfaceState::NotRunning => b"Audio not running",' in lib
    assert 'SurfaceState::Ended => b"Track ended",' in lib
    assert 'SurfaceState::Unavailable => b"unavailable",' in lib
    assert 'SurfaceState::NotRunning => b"not_running",' in lib


def test_music_transport_refuses_to_claim_playback_without_a_device():
    """A refused or streamless start lands in Stopped with a named reason;
    the play button never reports a track as playing that the device refused."""
    main = read(MUSIC_MAIN)
    toggle = slice_between(main, "pub fn toggle_play", "\n    /// Publishes current now-playing")
    assert "self.surface_state()" in toggle
    start = slice_between(main, "pub fn start_selected", "\n    /// Encrypts metadata")
    assert "self.state = PlaybackState::Stopped;" in start
    assert 'prefix = b"Cannot play: "' in start


def test_music_never_shows_a_volume_it_was_not_given():
    """The meter only ever shows a level the audio service handed over; a
    refusal clears the reading instead of holding onto a stale one."""
    main = read(MUSIC_MAIN)
    body = slice_between(main, "pub fn refresh_volume", "\n    /// Steps the real master")
    assert body.count("self.volume_percent = None;") == 2
    assert "Ok(v) if v <= 100 => {" in body
    assert "self.volume_percent = Some(v as u8);" in body


def test_music_ringtone_feedback_names_the_refusal():
    """Setting the ringtone reports what happened: written, or refused."""
    main = read(MUSIC_MAIN)
    start = main.index("pub fn set_current_as_ringtone")
    end = main.index("pub fn set_feedback", start)
    body = main[start:end]
    j = body.index("if music::set_ringtone(")
    after = body[j:]
    i_prefix = after.index('b"Ringtone: "')
    i_else = after.index("} else {")
    i_refusal = after.index("Ringtone setting write refused")
    assert i_prefix < i_else <= i_refusal


def test_music_ringtone_write_precedes_any_claim_of_success():
    """The 'Ringtone: <title>' line is reachable only after the settings
    store accepted the write."""
    main = read(MUSIC_MAIN)
    start = main.index("pub fn set_current_as_ringtone")
    end = main.index("pub fn set_feedback", start)
    body = main[start:end]
    i_call = body.index("if music::set_ringtone(")
    i_prefix = body.index('b"Ringtone: "')
    assert i_call < i_prefix
    i_eligibility = body.index("if library::publish_library(")
    assert i_eligibility < i_call


if __name__ == "__main__":
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))
