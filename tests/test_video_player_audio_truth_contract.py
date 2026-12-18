# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Truth contract for the video player's embedded-audio claims.

WHAT THIS FILE IS FOR: the media matrix in `docs/RAPP_FORMAT.md` is the table a
reader trusts to say what the phone can and cannot play. Its "Video Audio" row
said that embedded AVI audio is **Unavailable** and quoted the log line the
player prints for an audio stream it cannot decode. That was true when it was
written, and it stopped being true when commit `69766b57` gave the player a
real PCM demux and decoder: the same fixture is now decoded and played, and the
log line the matrix quoted is the line the player prints only for the audio it
still cannot decode.

A stale truth table is not a cosmetic defect. The matrix is what a reader
consults before claiming the phone plays a file, so this contract pins the
table to the code:

1. The matrix distinguishes PCM audio (supported) from every other audio format
   (unavailable) instead of collapsing the two into one row.
2. Every log and notice string the matrix quotes for the player exists verbatim
   in the player's source -- in code, not in a comment.
3. The player's own gate agrees with the matrix: PCM is the format tag 1
   stream, and the PCM path really demuxes, converts and writes to the audio
   capability, while the non-PCM path really logs the refusal and shows the
   notice.
4. The matrix does not claim QEMU evidence for the PCM path, because no guest
   run has exercised it. When one does, the matrix and this contract change
   together, on purpose.

A regression in any of the four is a truthfulness failure about the platform,
which is why this contract reads the source rather than a build log.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]

MATRIX = "docs/RAPP_FORMAT.md"
PLAYER_MAIN = "apps/video_player/src/main.rs"
PLAYER_AVI = "apps/video_player/src/avi.rs"

PCM_LOG = (
    "[VIDEO PLAYER] AVI has PCM audio stream; software audio decode active."
)
REFUSAL_LOG = (
    "[VIDEO PLAYER] AVI has an audio stream; audio playback is unavailable "
    "and is not claimed."
)
REFUSAL_NOTICE = "Audio stream: unavailable"


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    """Strips `//` line comments, block comments and doc comments from Rust source.

    WHY: the matrix quotes strings the *program* prints. A comment that repeats
    the string is prose about the answer, not the answer, and a gate that
    matched its own explanation would never fail.
    """
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def matrix_rows(text: str) -> list[str]:
    """The media matrix's rows, as raw markdown table lines."""
    return [
        line
        for line in text.splitlines()
        if line.startswith("| **") and "Audio" in line or line.startswith("| **Video")
    ]


def audio_rows(text: str) -> list[str]:
    """The matrix rows that talk about audio."""
    rows = []
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            continue
        if cells[0] == "**Video Audio**":
            rows.append(cells)
    return rows


def test_the_matrix_separates_pcm_audio_from_the_audio_it_cannot_decode():
    rows = audio_rows(read(MATRIX))
    assert len(rows) == 2, (
        "the media matrix must have one row for the PCM audio the player decodes "
        f"and one row for the audio it refuses; found {len(rows)} audio rows"
    )
    statuses = {row[2] for row in rows}
    assert "**Supported**" in statuses, (
        "the matrix no longer says the PCM audio the player decodes is supported"
    )
    assert "**Unavailable**" in statuses, (
        "the matrix no longer says the audio the player refuses is unavailable"
    )
    supported = [row for row in rows if row[2] == "**Supported**"][0]
    unavailable = [row for row in rows if row[2] == "**Unavailable**"][0]
    assert "PCM" in supported[1], (
        "the supported row must name PCM: the player decodes uncompressed PCM "
        f"and nothing else, but the row says {supported[1]!r}"
    )
    assert "non-PCM" in unavailable[1], (
        "the unavailable row must name the formats it refuses, so a reader "
        f"cannot mistake it for a refusal of PCM; it says {unavailable[1]!r}"
    )


def test_the_evidence_level_of_the_pcm_row_is_not_claimed_beyond_what_was_run():
    rows = audio_rows(read(MATRIX))
    supported = [row for row in rows if row[2] == "**Supported**"][0]
    evidence = supported[4]
    assert "QEMU" not in evidence, (
        "the PCM audio row claims QEMU evidence, but no guest run has exercised "
        "the PCM playback path; the evidence cell says " + repr(evidence)
    )
    assert "Unit-tested" in evidence, (
        "the PCM audio row must say it is unit-tested; it says " + repr(evidence)
    )


def test_every_string_the_matrix_quotes_exists_in_the_player_source():
    main = code_only(read(PLAYER_MAIN))
    for quoted in (PCM_LOG, REFUSAL_LOG, REFUSAL_NOTICE):
        assert quoted in main, (
            "the media matrix quotes a string the player's source does not "
            f"print: {quoted!r}"
        )


def test_the_matrix_quotes_the_strings_the_player_prints():
    text = read(MATRIX)
    for quoted in (PCM_LOG, REFUSAL_LOG, REFUSAL_NOTICE):
        assert quoted in text, (
            "the player prints this string but the media matrix does not quote "
            f"it: {quoted!r}"
        )


def test_the_player_s_pcm_gate_is_the_pcm_format_tag():
    avi = code_only(read(PLAYER_AVI))
    match = re.search(
        r"pub fn is_pcm_audio\(&self\)\s*->\s*bool\s*\{(.*?)\}",
        avi,
        flags=re.S,
    )
    assert match is not None, "the AVI header no longer reports whether its audio is PCM"
    body = " ".join(match.group(1).split())
    assert "audio_format_tag == 1" in body, (
        "the PCM gate must be the uncompressed PCM format tag (1); it is now "
        f"{body!r}"
    )
    assert "audio_streams > 0" in body, (
        "the PCM gate must also require the file to actually carry an audio "
        f"stream; it is now {body!r}"
    )


def test_the_pcm_path_demuxes_converts_and_writes_to_the_audio_capability():
    main = code_only(read(PLAYER_MAIN))
    for fragment in (
        "AviChunk::Audio(len)",
        "interos_std::wav::PcmConverter::new(wav_info)",
        "conv.convert(",
        "std::audio_stream_write(cap",
        "std::audio_stream_open(cap",
    ):
        assert fragment in main, (
            "the PCM playback path no longer contains " + repr(fragment) +
            ", so the matrix's supported row describes a path that is not there"
        )


def test_the_refused_path_logs_the_refusal_and_shows_the_notice():
    main = code_only(read(PLAYER_MAIN))
    assert "pub fn avi_audio_unavailable(&self) -> bool" in main, (
        "the player no longer reports whether the open AVI's audio is undecodable"
    )
    unavailable = re.search(
        r"pub fn avi_audio_unavailable\(&self\)\s*->\s*bool\s*\{(.*?)\n    \}",
        main,
        flags=re.S,
    )
    assert unavailable is not None
    body = " ".join(unavailable.group(1).split())
    assert "!self.info.is_pcm_audio()" in body or "!pb.info.is_pcm_audio()" in body, (
        "the refusal must apply to exactly the streams the PCM gate refuses; it "
        f"is now {body!r}"
    )
    assert "avi_audio_unavailable()" in main, (
        "the on-screen notice is no longer driven by the refusal"
    )


def test_the_matrix_does_not_claim_a_qemu_run_for_the_old_refusal_notice():
    """The old notice was recorded on a build that refused this fixture's audio.

    WHY this matters: the fixture in the tree carries PCM audio, so a QEMU run
    of the current build would print the *PCM* line, not the refusal. A matrix
    that keeps citing a guest log for the refusal line must say that the log is
    from an older build.
    """
    text = read(MATRIX)
    for line in text.splitlines():
        if REFUSAL_LOG in line and "**Unavailable**" in line:
            assert "QEMU-verified" not in line, (
                "the refusal row still cites QEMU evidence, but the guest run "
                "that produced it was made on a build that refused this "
                "fixture's PCM audio; the current build decodes it"
            )
