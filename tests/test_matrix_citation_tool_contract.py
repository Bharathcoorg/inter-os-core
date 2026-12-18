#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the tool that re-anchors the capability matrix's evidence citations.

WHAT THIS FILE IS FOR: `docs/CAPABILITY_MATRIX.md` cites the call site behind
every capability claim, and `tests/test_capability_matrix_contract.py` checks
that each cited line really names the SDK entry point the row claims. Adding
one line to an application moves every citation below it, and the failure
arrives as a red gate long after the edit that caused it.

`tools/update_matrix_citations.py` is the repair: the name in the row's first
column is the anchor, and the tool finds where that name now lives. This
contract holds the tool to the rules that make the repair safe -- it re-anchors
a moved citation, it refuses to guess when the anchor is gone or ambiguous, and
it never writes a matrix it could not fully repair -- and it holds the matrix
itself to being in sync.

HOW THE CONTRACT CAN FAIL: every rule below is exercised over a synthetic
matrix and a synthetic source file, including the cases the tool has to
refuse, so a repair that guesses cannot pass this file.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import update_matrix_citations as tool  # noqa: E402

MATRIX = ROOT / "docs" / "CAPABILITY_MATRIX.md"

# A synthetic source and the matrix row that cites it.
#
# WHY the anchor is called and not defined: the tool re-anchors a citation at
# the line that CALLS the SDK entry point. A definition of a wrapper of the
# same name is not the call the row claims, so the fixtures call it.
SYNTHETIC_SOURCE = "\n".join(
    [
        "fn alpha() {}",
        "fn beta() {}",
        "let value = gamma();",
        "fn delta() {}",
    ]
)

SYNTHETIC_ROW = "| `gamma` | `fs.read` | `apps/example/src/lib.rs:3` |"


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_a_moved_citation_is_re_anchored():
    """A citation that moved is written back at the line the name is on now.

    WHY this matters: the tool exists because an application edit moves every
    citation below it, and a gate that fails for that reason is a gate
    people learn to work around.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(tmp, "apps/example/src/lib.rs", SYNTHETIC_SOURCE)
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `gamma` | `fs.read` | `{relative}:2` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert len(report) == 1, report
        anchor, path, old_line, new_line, note = report[0]
        assert (anchor, path, old_line) == ("gamma", relative, 2), report
        assert note == "moved", report
        assert new_line == 3, report
        assert f"`{relative}:3`" in repaired, repaired
        assert f"`{relative}:2`" not in repaired, repaired


def test_a_citation_that_is_already_right_is_left_alone():
    """A matrix that is already in sync is not rewritten."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(tmp, "apps/example/src/lib.rs", SYNTHETIC_SOURCE)
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `gamma` | `fs.read` | `{relative}:3` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert repaired == matrix, repaired
        assert report[0][4] == "already points at its call site", report


def test_a_citation_whose_name_is_gone_is_refused():
    """A row whose anchor is not called in the file is reported, not guessed."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(tmp, "apps/example/src/lib.rs", SYNTHETIC_SOURCE)
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `epsilon` | `fs.read` | `{relative}:3` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert repaired == matrix, repaired
        assert report[0][3] is None, report
        assert "not called in the file" in report[0][4], report


def test_an_ambiguous_citation_is_refused():
    """A row whose nearest call could be two lines is reported, not guessed."""
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(
            tmp,
            "apps/example/src/lib.rs",
            "let first = beta();\nfn other() {}\nfn other() {}\nfn other() {}\nlet second = beta();\n",
        )
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `beta` | `fs.read` | `{relative}:3` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert repaired == matrix, repaired
        assert report[0][3] is None, report
        assert "ambiguous" in report[0][4], report


def test_a_definition_is_not_a_call():
    """A row whose anchor is only defined in the file is refused.

    WHY this matters: an application that wraps an SDK entry point in a
    function of its own names that function, and a repair that moved the
    citation onto the definition would point the row at the wrapper rather
    than at the call the row claims.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(tmp, "apps/example/src/lib.rs", "fn beta() {}\nfn other() {}\n")
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `beta` | `fs.read` | `{relative}:2` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert repaired == matrix, repaired
        assert report[0][3] is None, report
        assert "not called in the file" in report[0][4], report


def test_a_path_qualified_reference_is_a_call():
    """An entry point handed on as a value is still a use of that entry point.

    WHY this matters: the SDK entry points are reached as `std::package_install`
    and passed to a transaction helper as a function pointer, so the line that
    uses the entry point does not call it with parentheses. A tool that only
    recognises `name(` calls refuses those rows as "the cited name is not
    called in the file", which is not true and leaves the matrix un-repairable
    after an ordinary edit.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(
            tmp,
            "apps/example/src/lib.rs",
            "fn alpha() {}\n"
            "let outcome = transact(provider, &device, std::package_install);\n",
        )
        relative = source.relative_to(tmp).as_posix()
        matrix = f"| `package_install` | `fs.read` | `{relative}:1` |\n"
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        assert len(report) == 1, report
        assert report[0][3] == 2, report
        assert f"`{relative}:2`" in repaired, repaired


def test_a_longer_path_qualified_name_is_not_the_anchor():
    """`transact_package_install` is not `package_install`.

    WHY this matters: the word boundary in front of the anchor does not hold
    when the character before it is a word character, so the longer name must
    not satisfy a search for the shorter one. A tool that matched on the
    suffix would anchor a row for the SDK entry point on a call to the
    application's own helper of a similar name -- the same fault as anchoring
    on a definition instead of a call.
    """
    assert not tool.calls("let outcome = transact_package_install(p);", "package_install"), (
        "the tool treats a longer, differently-named helper as the anchor"
    )


def test_two_rows_citing_one_line_move_independently():
    """Two rows that cite the same line are re-anchored one at a time.

    WHY this matters: the evidence tables have rows that point at the same
    line of the same file -- a surface creation and the event poll on the
    line below it, for instance -- and an application edit can move both. A
    repair that rewrites the line-number string everywhere it appears sends
    BOTH rows to the same new line, and one of them then cites a line that
    does not name its entry point at all. The report said one thing and the
    file said another.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(
            tmp,
            "apps/example/src/lib.rs",
            "fn alpha() {}\nlet v = gamma();\nlet w = delta();\n",
        )
        relative = source.relative_to(tmp).as_posix()
        matrix = (
            f"| `gamma` | `fs.read` | `{relative}:1` |\n"
            f"| `delta` | `fs.write` | `{relative}:1` |\n"
        )
        original_root = tool.ROOT
        tool.ROOT = tmp
        try:
            repaired, report = tool.repair(matrix)
        finally:
            tool.ROOT = original_root
        notes = {row[0]: row for row in report}
        assert notes["gamma"][3] == 2, report
        assert notes["delta"][3] == 3, report
        assert f"| `gamma` | `fs.read` | `{relative}:2` |" in repaired, repaired
        assert f"| `delta` | `fs.write` | `{relative}:3` |" in repaired, repaired


def test_the_matrix_is_in_sync():
    """Every citation in the shipped matrix points at the line that names it.

    WHY the tool is asked rather than the contract's own check: the tool is
    what repairs the matrix, so the matrix has to be the input the tool
    accepts without moving anything.
    """
    text = MATRIX.read_text(encoding="utf-8")
    repaired, report = tool.repair(text)
    moved = [row for row in report if row[4] == "moved"]
    broken = [row for row in report if row[3] is None]
    assert not broken, f"the matrix has citations the tool cannot resolve: {broken}"
    assert not moved, f"the matrix has citations that moved: {moved}"
    assert repaired == text, "repairing the shipped matrix changed it"


def test_the_tool_never_writes_a_matrix_it_could_not_repair():
    """A matrix with one broken row is not written at all.

    WHY this matters: a partially repaired matrix is a matrix whose other
    rows now point at lines that were never checked.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        source = _write(tmp, "apps/example/src/lib.rs", SYNTHETIC_SOURCE)
        relative = source.relative_to(tmp).as_posix()
        matrix = (
            f"| `gamma` | `fs.read` | `{relative}:2` |\n"
            f"| `epsilon` | `fs.write` | `{relative}:3` |\n"
        )
        matrix_path = tmp / "docs" / "CAPABILITY_MATRIX.md"
        _write(tmp, "docs/CAPABILITY_MATRIX.md", matrix)
        original_root = tool.ROOT
        original_matrix = tool.MATRIX
        tool.ROOT = tmp
        tool.MATRIX = matrix_path
        try:
            code = tool.main(["--write"])
            written = matrix_path.read_text(encoding="utf-8")
        finally:
            tool.ROOT = original_root
            tool.MATRIX = original_matrix
        assert code == 1, code
        assert written == matrix, "the tool wrote a matrix it could not fully repair"


def test_the_contract_can_fail():
    """A contract that cannot fail is a comment.

    Every rule is exercised above over a synthetic source and a synthetic
    matrix, including the cases the tool has to refuse, so a repair that
    guesses cannot pass this file.
    """
    assert tool.citations(SYNTHETIC_ROW), "the tool does not read an evidence row"
    assert tool.citations(SYNTHETIC_ROW) != tool.citations("not a row"), (
        "the tool reads text that is not an evidence row"
    )
    assert tool.candidates(SYNTHETIC_SOURCE.split("\n"), "gamma") == [3], (
        "the tool does not find the line that calls the anchor"
    )
    assert tool.candidates(SYNTHETIC_SOURCE.split("\n"), "epsilon") == [], (
        "the tool finds an anchor the file does not call"
    )
    assert tool.candidates("fn gamma() {}\n".split("\n"), "gamma") == [], (
        "the tool treats a definition as a call"
    )
    assert tool.calls("let value = gamma();", "gamma"), (
        "the tool does not recognise a call of the anchor"
    )
    assert not tool.calls("/// a note about log files", "log"), (
        "the tool treats a mention in prose as a call"
    )
