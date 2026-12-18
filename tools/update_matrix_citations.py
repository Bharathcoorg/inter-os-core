#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Repairs the capability matrix's evidence citations after an application changes.

WHAT THIS IS FOR: `docs/CAPABILITY_MATRIX.md` cites the call site behind every
capability claim by file and line, and `tests/test_capability_matrix_contract.py`
checks that the cited line really names the SDK entry point the row claims. A
citation that does not name its call site is not evidence, so the check is
right. The trouble is that adding one line to an application moves every
citation below it, and the failure arrives as a red gate long after the edit
that caused it.

WHAT THIS TOOL DOES: it re-anchors the citations that have rotted. A citation
is rotted when the line it names no longer mentions the SDK entry point the
row claims. For those rows the tool finds where the entry point now lives in
the cited file and writes the new line number back. The nearest call of the
entry point to the old citation is the one it picks, because an edit moves a
call site by a number of lines rather than to an unrelated place in the file.

WHAT IT LEAVES ALONE: a citation whose line still names its entry point. The
tool does not second-guess a citation that still holds, because a row may
legitimately point at a line that passes the function on rather than calling
it, and moving that would change what the row claims.

WHAT IT REFUSES TO DO:
  - it refuses to guess. A row whose entry point is not called anywhere in the
    file, or whose nearest call is ambiguous, is reported and left alone, and
    the tool exits non-zero without writing anything;
  - it refuses to write a matrix it could not fully repair. The file is
    written only when every rotted citation resolved.

USAGE:
    python tools/update_matrix_citations.py --check
    python tools/update_matrix_citations.py --write
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "CAPABILITY_MATRIX.md"

# A row of the matrix's evidence table: the SDK entry point, the capabilities
# it is checked for, and the call site that proves it.
EVIDENCE_RE = re.compile(r"^\| `([a-z_0-9]+)` \| (.+?) \| `([^`]+):(\d+)` \|$", re.M)


def citations(text: str) -> list:
    """Every evidence citation the matrix makes."""
    return EVIDENCE_RE.findall(text)


def mentions(line: str, anchor: str) -> bool:
    """Whether a line names the entry point at all."""
    return anchor in line


def calls(line: str, anchor: str) -> bool:
    """Whether a line calls the entry point.

    WHY a call and not a mention: the word "log" appears in prose and in
    comments, and a line that merely mentions it is not the evidence the row
    claims. A call is the entry point being used.

    WHY a definition is not a call: an application that wraps an SDK entry
    point in a function of its own names that function, and the line that
    defines it is the wrapper, not the call the row claims to point at.

    WHY a PATH-QUALIFIED REFERENCE is a use: the SDK entry points are
    reached as `std::package_install` and handed to a transaction helper as
    a function pointer, so the line that uses the entry point does not call
    it with parentheses. A path-qualified name is the entry point itself,
    not the word appearing in prose -- and `transact_package_install` does
    not match, because the word boundary in front of the anchor does not
    hold when the character before it is a word character.
    """
    for match in re.finditer(r"\b" + re.escape(anchor) + r"\s*\(", line):
        before = line[: match.start()].rstrip()
        if before.endswith("fn"):
            continue
        return True
    for match in re.finditer(r"(?:\w+::)+" + re.escape(anchor) + r"\b", line):
        before = line[: match.start()].rstrip()
        if before.endswith("fn"):
            continue
        return True
    return False


def candidates(lines: list, anchor: str) -> list:
    """Every line of a file that calls the anchor."""
    return [index + 1 for index, line in enumerate(lines) if calls(line, anchor)]


def repair(text: str) -> tuple:
    """The repaired matrix, and the report of what happened.

    Returns the new text (unchanged when nothing needed repair) and a list of
    `(anchor, path, old_line, new_line_or_None, note)` records, one per
    citation.
    """
    report = []
    repaired = text
    for anchor, caps, path, old_line in citations(text):
        file_path = ROOT / path
        if not file_path.is_file():
            report.append((anchor, path, int(old_line), None, "the cited file does not exist"))
            continue
        lines = file_path.read_text(encoding="utf-8").split("\n")
        old = int(old_line)
        if old < 1 or old > len(lines):
            report.append((anchor, path, old, None, "the cited line is outside the file"))
            continue
        if mentions(lines[old - 1], anchor):
            report.append((anchor, path, old, old, "already points at its call site"))
            continue
        found = candidates(lines, anchor)
        if not found:
            report.append((anchor, path, old, None, "the cited name is not called in the file"))
            continue
        nearest = min(found, key=lambda line: (abs(line - old), line))
        ties = [line for line in found if abs(line - old) == abs(nearest - old)]
        if len(ties) > 1:
            report.append(
                (
                    anchor,
                    path,
                    old,
                    None,
                    f"the nearest call is ambiguous ({', '.join(str(t) for t in sorted(ties))})",
                )
            )
            continue
        old_text = f"`{path}:{old_line}`"
        new_text = f"`{path}:{nearest}`"
        # WHY the replacement is scoped to the row that names the anchor and
        # not a global string replace: two rows of the same table can cite
        # the same line of the same file -- one row for `surface_create` and
        # the next for `event_poll` both pointing at line 2368 before the
        # repair. A global replace of "`path:2368`" then rewrites BOTH
        # rows, and the row for `surface_create` ends up pointing at the
        # line that `event_poll` was moved to. The report said one thing and
        # the file said another, and the contract caught the file.
        rows = [
            index for index, row in enumerate(repaired.split("\n"))
            if f"`{anchor}`" in row and old_text in row
        ]
        if not rows:
            report.append((anchor, path, old, None, "the citation is not in the matrix text"))
            continue
        if len(rows) > 1:
            report.append(
                (
                    anchor,
                    path,
                    old,
                    None,
                    f"{len(rows)} rows cite {old_text} for {anchor}, so the row to "
                    "repair is not identified",
                )
            )
            continue
        repaired_rows = repaired.split("\n")
        repaired_rows[rows[0]] = repaired_rows[rows[0]].replace(old_text, new_text, 1)
        repaired = "\n".join(repaired_rows)
        report.append((anchor, path, old, nearest, "moved"))
    return repaired, report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="report the drift and change nothing")
    mode.add_argument("--write", action="store_true", help="write the repaired citations back")
    args = parser.parse_args(argv)

    text = MATRIX.read_text(encoding="utf-8")
    repaired, report = repair(text)
    broken = [row for row in report if row[3] is None]
    moved = [row for row in report if row[4] == "moved"]

    for anchor, path, old_line, new_line, note in report:
        if note == "moved":
            print(f"moved   {anchor:20} {path}:{old_line} -> {new_line}")
        elif note != "already points at its call site":
            print(f"broken  {anchor:20} {path}:{old_line}: {note}")

    if broken:
        print(f"{len(broken)} citation(s) could not be repaired; the matrix was not changed")
        return 1
    if not args.write:
        print(f"{len(moved)} citation(s) would move; nothing was written")
        return 1 if moved else 0
    if repaired != text:
        MATRIX.write_text(repaired, encoding="utf-8", newline="")
        print(f"{len(moved)} citation(s) repaired")
    else:
        print("every citation already points at its call site")
    return 0


if __name__ == "__main__":
    sys.exit(main())
