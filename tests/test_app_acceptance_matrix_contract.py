#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the acceptance matrix every application under `apps/` has to meet.

WHAT THIS FILE IS FOR: the platform ships seventeen applications, and every
one of them has to answer four questions before the platform may claim it
works. Does it draw a frame and say so? Does it answer a touch and say so?
Does it keep what it should across a restart? Does it name the capability it
does not have instead of drawing one it does? The answers live in
`docs/APP_ACCEPTANCE_MATRIX.md`, and this file holds that document to the
source the applications actually ship.

WHY THE MATRIX IS A DOCUMENT AND NOT A TABLE IN HERE: the matrix is a claim
about the platform that a reader, a contributor, and a reviewer all need to be
able to read without running anything. Keeping it in one document and reading
it from here means there is exactly one copy of the claim, and this file is
what stops that copy from drifting away from the code.

HOW THE CONTRACT CAN FAIL: every check below is a detector over the matrix and
the applications' own source, and `test_the_contract_can_fail` runs each
detector over a matrix that carries the fault it exists to catch. A contract
that cannot fail is a comment.

WHAT IS CHECKED, and what each check is for:

  1. The matrix covers exactly the applications the platform ships, under the
     package ids those applications publish and the kernel knows.
  2. Every marker the matrix names is a string the application itself writes.
     A renamed log line breaks the matrix rather than quietly changing it.
  3. The persistence claim matches the source: an application that claims to
     keep nothing cannot call a store, and an application that calls a store
     has to name what it keeps.
  4. The unavailable state the matrix names is a string the application
     itself writes, or -- for an application that refuses silently -- the
     refusal it makes.
  5. Every application has an executed guest journey: the suite the matrix
     names launches that application's package id, in the operation the matrix
     names. The two boot-time services are checked against the kernel's own
     service table instead, because the shell launches no application and the
     kernel starts them.

DELIBERATE SCOPE: this file says nothing about what an application draws, and
nothing about which capabilities it asks for. The runtime half of the same
question -- `#![no_std]`, `#![no_main]`, and no heap in the interactive path
-- is held by `tests/test_app_runtime_constraints_contract.py`, and the
capability half by `tests/test_app_capability_declaration_contract.py`.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = ROOT / "apps"
MATRIX_PATH = ROOT / "docs" / "APP_ACCEPTANCE_MATRIX.md"

# The applications the platform ships.
#
# WHY the names are written down: a rule that counts directories also accepts
# a directory that is not an application and rejects an application that was
# renamed, and neither failure is a fact anybody is told.
EXPECTED_APPS = (
    "agent_manager",
    "browser",
    "calculator",
    "calendar",
    "camera",
    "compositor",
    "dialer",
    "file_manager",
    "gallery",
    "launcher",
    "messages",
    "music",
    "notes",
    "settings",
    "vault",
    "video_player",
    "webview_demo",
)

# The columns of the matrix table, in the order the document writes them.
COLUMNS = (
    "application",
    "package_id",
    "present",
    "touch",
    "persistence",
    "unavailable",
    "journey",
)

# The document's own column headings, and the key each one is read under.
#
# WHY the headings are mapped rather than guessed: a column called "Present
# marker" and a column called "present" hold the same claim, and a document
# that renamed its heading should still be read -- but a document that added a
# column nobody here understands should be refused rather than read as
# something it is not.
HEADINGS = {
    "application": "application",
    "package_id": "package_id",
    "present_marker": "present",
    "touch_navigation_marker": "touch",
    "persistence": "persistence",
    "truthful_unavailable_state": "unavailable",
    "guest_journey": "journey",
}

# The calls through which a guest application keeps something.
#
# WHY these four and not a longer list: an application's own state reaches the
# device through a private file, through the shared settings store, or through
# a file it writes in shared storage. A fourth way -- a dedicated storage
# write -- is named as well so that an application which reaches for it is
# not mistaken for one that persists nothing.
PERSISTENCE_CALLS = (
    "app_storage_open",
    "settings_set",
    "fs_write",
    "storage_write",
)

# The shortest a reason may be before it counts as a reason.
#
# WHY a length and not a keyword: the reason for a `none` is a statement about
# the application, and no two applications have the same one. A length rule
# accepts any honest sentence and rejects an empty cell.
MINIMUM_REASON_CHARS = 30


def app_dirs() -> list:
    """Every application directory under `apps/`."""
    return sorted(
        path for path in APPS.iterdir() if path.is_dir() and not path.name.startswith(".")
    )


def _blank_strings(source: str) -> str:
    """The source with its string literals blanked.

    WHY the strings are blanked: the module boundaries below are found by
    counting braces, and a brace inside a string is not a brace that closes
    anything. A literal like `"{"` would end the cut early and the host test
    code would be read as guest code.
    """
    out = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == '"':
            cursor = index + 1
            while cursor < length:
                if source[cursor] == "\\":
                    cursor += 2
                    continue
                if source[cursor] == '"':
                    cursor += 1
                    break
                cursor += 1
            out.append(" " * (cursor - index))
            index = cursor
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _guest_source(app: Path) -> str:
    """An application's guest code, with its host test modules removed.

    WHY the test modules are cut out: a host test runs on the developer
    machine, where a store and a standard library are both available and
    expected. What this contract holds is the code the kernel loads onto the
    device, and a host test's `settings_set` is not the application
    persisting anything.
    """
    pieces = []
    for path in sorted((app / "src").glob("*.rs")):
        source = path.read_text(encoding="utf-8")
        code = _blank_strings(source)
        cut = code.find("#[cfg(test)]")
        if cut < 0:
            pieces.append(source)
            continue
        brace = code.find("{", cut)
        if brace < 0:
            pieces.append(source[:cut])
            continue
        depth = 0
        cursor = brace
        while cursor < len(code):
            if code[cursor] == "{":
                depth += 1
            elif code[cursor] == "}":
                depth -= 1
                if depth == 0:
                    cursor += 1
                    break
            cursor += 1
        pieces.append(source[:cut])
    return "\n".join(pieces)


def _code_spans(cell: str) -> list:
    """The literal strings a table cell quotes."""
    return [span.strip() for span in re.findall(r"`([^`]+)`", cell)]


def _prose(cell: str) -> str:
    """The cell without its quoted literals."""
    return re.sub(r"`[^`]+`", " ", cell).strip()


def _heading_key(cell: str) -> str:
    """A table heading, reduced to the key its column is read under."""
    normalized = re.sub(r"[^a-z0-9]+", "_", cell.strip().lower()).strip("_")
    return HEADINGS.get(normalized, normalized)


def parse_matrix(text: str) -> list:
    """The matrix rows, as dictionaries keyed by the column names.

    WHY the table is found by its header rather than by position: a document
    may grow a paragraph or a second table, and a parser that counted rows
    would then read the wrong lines as claims.
    """
    rows = []
    header = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            header = None
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if header is None:
            if cells and cells[0] == "Application":
                header = [_heading_key(cell) for cell in cells]
                missing = [key for key in COLUMNS if key not in header]
                if missing:
                    raise AssertionError(f"the matrix table has no {missing} column")
            continue
        if all(set(cell) <= {"-", ":", " "} for cell in cells):
            continue
        if len(cells) != len(header):
            continue
        rows.append(dict(zip(header, cells)))
    return rows


def check_coverage(rows: list) -> list:
    """The matrix must cover exactly the applications the platform ships."""
    faults = []
    names = [row.get("application", "").strip("`") for row in rows]
    expected = tuple(path.name for path in app_dirs())
    if tuple(sorted(names)) != expected:
        faults.append(f"the matrix covers {sorted(names)}, not {list(expected)}")
    if len(set(names)) != len(names):
        faults.append(f"the matrix names an application twice: {sorted(names)}")
    for row in rows:
        app = row.get("application", "").strip("`")
        package_id = _code_spans(row.get("package_id", ""))
        if len(package_id) != 1:
            faults.append(f"{app}: the package id cell names {package_id}")
            continue
        manifest = APPS / app / "manifest.json"
        if not manifest.is_file():
            faults.append(f"{app}: there is no manifest.json to compare the id with")
            continue
        declared = json.loads(manifest.read_text(encoding="utf-8")).get("id")
        if package_id[0] != declared:
            faults.append(f"{app}: the matrix says {package_id[0]}, the manifest says {declared}")
    return faults


def check_markers(rows: list, sources: dict) -> list:
    """Every marker the matrix names is a string the application writes."""
    faults = []
    for row in rows:
        app = row.get("application", "").strip("`")
        source = sources.get(app, "")
        for column in ("present", "touch"):
            cell = row.get(column, "")
            spans = _code_spans(cell)
            if not spans:
                faults.append(f"{app}: the {column} cell names nothing")
                continue
            if spans == ["none"]:
                reason = _prose(cell)
                if len(reason) < MINIMUM_REASON_CHARS:
                    faults.append(f"{app}: the {column} cell says none without saying why")
                continue
            for span in spans:
                if span not in source:
                    faults.append(f"{app}: the {column} marker {span!r} is not in the source")
    return faults


def check_persistence(rows: list, sources: dict) -> list:
    """The persistence claim must match what the application actually calls."""
    faults = []
    for row in rows:
        app = row.get("application", "").strip("`")
        source = sources.get(app, "")
        cell = row.get("persistence", "")
        spans = _code_spans(cell)
        if not spans:
            faults.append(f"{app}: the persistence cell names nothing")
            continue
        calls = [call for call in PERSISTENCE_CALLS if call in source]
        keeps_nothing = "none" in spans
        if keeps_nothing:
            reason = _prose(cell)
            if len(reason) < MINIMUM_REASON_CHARS:
                faults.append(f"{app}: the persistence cell says none without saying why")
            named = [span for span in spans if span != "none"]
            if not calls and named:
                faults.append(
                    f"{app}: the persistence cell names {named} but the application "
                    "calls no store"
                )
            if calls and not named:
                # WHY this is a fault: an application that calls a store and
                # claims to keep nothing is either wrong about the store or
                # wrong about the claim. The cell has to say which of the two
                # it is, because the reader's question -- does this survive a
                # restart -- has a different answer in each case.
                faults.append(
                    f"{app}: the matrix claims {app} keeps nothing, but it calls {calls}"
                )
            for span in named:
                if span not in source:
                    faults.append(f"{app}: the persistence claim {span!r} is not in the source")
            continue
        if not calls:
            faults.append(f"{app}: the matrix claims {spans} but the application calls no store")
        for span in spans:
            if span not in source:
                faults.append(f"{app}: the persistence claim {span!r} is not in the source")
    return faults


def check_unavailable(rows: list, sources: dict) -> list:
    """The unavailable state must be a string the application itself writes."""
    faults = []
    for row in rows:
        app = row.get("application", "").strip("`")
        source = sources.get(app, "")
        cell = row.get("unavailable", "")
        spans = _code_spans(cell)
        if not spans:
            faults.append(f"{app}: the unavailable cell names nothing")
            continue
        if spans == ["none"]:
            reason = _prose(cell)
            if len(reason) < MINIMUM_REASON_CHARS:
                faults.append(f"{app}: the unavailable cell says none without saying why")
            continue
        for span in spans:
            if span not in source:
                faults.append(f"{app}: the unavailable state {span!r} is not in the source")
    return faults


def _journey_operation(suite_text: str, package_id: str) -> str:
    """The operation in the suite that launches a package id.

    WHY the search walks backwards from the package id: the operation number
    is written above the application it launches, and an application whose id
    appears in a later journey's comment would otherwise be attributed to the
    wrong one.

    WHY every occurrence is tried and not only the first: an id can appear in
    a comment or in a list of names before the journey that launches it, and
    the first mention of an id is not always the journey that owns it.
    """
    start = 0
    while True:
        index = suite_text.find(package_id, start)
        if index < 0:
            return ""
        head = suite_text[:index].rsplit("operation_num=", 1)
        if len(head) >= 2:
            digits = re.match(r"(\d+)", head[1])
            if digits:
                return digits.group(1)
        start = index + 1


def check_journeys(rows: list, suite_texts: dict, boot_services: set) -> list:
    """Every application must have an executed guest journey."""
    faults = []
    for row in rows:
        app = row.get("application", "").strip("`")
        package_ids = _code_spans(row.get("package_id", ""))
        if not package_ids:
            continue
        cell = row.get("journey", "")
        spans = _code_spans(cell)
        if "boot-time" in spans:
            # WHY the boot-time services are checked against the kernel's own
            # table: the shell launches no application, and a journey that
            # said "launched from the drawer" would be a claim about a path
            # the device does not have.
            if app not in boot_services:
                faults.append(f"{app}: the matrix calls it a boot-time service, and the kernel does not")
            for span in spans:
                if span.endswith(".py") or span.endswith(".rs"):
                    if not (ROOT / span).is_file():
                        faults.append(f"{app}: the journey names {span}, which does not exist")
            if not any(span.endswith(".py") for span in spans):
                faults.append(f"{app}: the boot-time journey names no suite")
            continue
        suites = [span for span in spans if span.endswith(".py")]
        if not suites:
            faults.append(f"{app}: the journey cell names no suite")
            continue
        for suite in suites:
            if not (ROOT / suite).is_file():
                faults.append(f"{app}: the journey names {suite}, which does not exist")
                continue
            text = suite_texts.get(suite, "")
            operation = _journey_operation(text, package_ids[0])
            if not operation:
                faults.append(f"{app}: {suite} does not launch {package_ids[0]}")
                continue
            claimed = re.search(r"operation\s+(\d+)", _prose(cell))
            if not claimed:
                faults.append(f"{app}: the journey cell names no operation")
            elif claimed.group(1) != operation:
                faults.append(
                    f"{app}: the matrix says operation {claimed.group(1)}, "
                    f"{suite} launches it in operation {operation}"
                )
    return faults


def boot_service_apps() -> set:
    """The applications the kernel starts as services rather than as apps.

    WHY this is read out of the kernel rather than written down: a service
    that stops being one, or a new one that becomes one, changes what the
    platform can claim about it, and the kernel's own table is the authority.
    """
    images = (ROOT / "kernel" / "src" / "task" / "images.rs").read_text(encoding="utf-8")
    services = (ROOT / "kernel" / "src" / "services.rs").read_text(encoding="utf-8")
    names = set(re.findall(r'name:\s*"([a-z_]+)"', images))
    declared = set(re.findall(r"ServiceId::([A-Z][A-Za-z]+)", services))
    lowered = {name.lower() for name in declared}
    found = set()
    for name in names:
        if name.lower() in lowered or name.capitalize() in declared:
            found.add(name)
    return found


def matrix_text() -> str:
    """The matrix document."""
    assert MATRIX_PATH.is_file(), f"the matrix is missing: {MATRIX_PATH}"
    return MATRIX_PATH.read_text(encoding="utf-8")


def matrix_rows() -> list:
    """The matrix rows."""
    return parse_matrix(matrix_text())


def app_sources() -> dict:
    """Every application's guest source, keyed by application name."""
    return {path.name: _guest_source(path) for path in app_dirs()}


def test_the_matrix_covers_every_application_the_platform_ships():
    """The matrix names exactly the applications the platform ships.

    WHY this matters: the rest of the repository's evidence is gathered per
    application. An application that arrives without a row leaves every
    statement in this file quietly incomplete, and a row for an application
    that no longer exists leaves a claim nothing can be checked against.
    """
    rows = matrix_rows()
    assert rows, "the matrix has no rows to check"
    faults = check_coverage(rows)
    assert not faults, f"the matrix does not match the platform: {faults}"
    names = tuple(sorted(row["application"].strip("`") for row in rows))
    assert names == tuple(sorted(EXPECTED_APPS)), (
        f"the matrix covers {names}, not {tuple(sorted(EXPECTED_APPS))}"
    )


def test_every_marker_the_matrix_names_is_written_by_the_application():
    """A marker the application does not write is a claim nobody can check."""
    faults = check_markers(matrix_rows(), app_sources())
    assert not faults, f"the matrix names markers the applications do not write: {faults}"


def test_the_persistence_claim_matches_the_application():
    """An application that keeps nothing cannot call a store, and one that
    calls a store has to say what it keeps."""
    faults = check_persistence(matrix_rows(), app_sources())
    assert not faults, f"the matrix's persistence claims do not match the source: {faults}"


def test_the_unavailable_state_is_written_by_the_application():
    """The line that names a missing capability has to be the application's."""
    faults = check_unavailable(matrix_rows(), app_sources())
    assert not faults, f"the matrix names unavailable states the applications do not write: {faults}"


def test_every_application_has_an_executed_guest_journey():
    """The named suite must launch the named application, in the named operation."""
    suites = {}
    for row in matrix_rows():
        for span in _code_spans(row.get("journey", "")):
            if span.endswith(".py") and (ROOT / span).is_file():
                suites[span] = (ROOT / span).read_text(encoding="utf-8")
    faults = check_journeys(matrix_rows(), suites, boot_service_apps())
    assert not faults, f"the matrix's guest journeys do not hold: {faults}"


def test_the_matrix_points_at_the_runtime_constraint_contract():
    """The runtime half of the question is held elsewhere, and named here.

    WHY this is checked rather than assumed: the matrix says the applications
    are `#![no_std]`, `#![no_main]`, and heap-free in the interactive path.
    That claim is enforced by another file, and a matrix that points at a
    file that is not there -- or that no longer holds those detectors --
    would be pointing at nothing.
    """
    text = matrix_text()
    assert "tests/test_app_runtime_constraints_contract.py" in text, (
        "the matrix does not name the contract that holds the runtime constraints"
    )
    constraints = ROOT / "tests" / "test_app_runtime_constraints_contract.py"
    assert constraints.is_file(), f"the runtime constraint contract is missing: {constraints}"
    source = constraints.read_text(encoding="utf-8")
    for detector in ("no_std", "no_main", "global_allocator"):
        assert detector in source, (
            f"the runtime constraint contract no longer holds the {detector} detector"
        )


def test_the_contract_can_fail():
    """A contract that cannot fail is a comment.

    Every detector is run here against a matrix that carries the fault it
    exists to catch, and the detector has to catch it. The same detectors are
    then run over the matrix as it stands, and none of them may fire.
    """
    rows = matrix_rows()
    sources = app_sources()

    # A marker the application does not write.
    broken = [dict(row) for row in rows]
    broken[0]["present"] = "`[AGENT_MGR] A frame this application never presented.`"
    faults = check_markers(broken, sources)
    assert faults, "the marker detector does not catch a marker the application does not write"

    # An application that keeps nothing, calling a store.
    broken = [dict(row) for row in rows]
    for row in broken:
        if row["application"].strip("`") == "browser":
            row["persistence"] = "`none` -- the browser keeps nothing on the device."
    faults = check_persistence(broken, sources)
    assert faults, "the persistence detector does not catch a store behind a no-persistence claim"

    # An application that keeps nothing, naming a store it does not call.
    broken = [dict(row) for row in rows]
    for row in broken:
        if row["application"].strip("`") == "compositor":
            row["persistence"] = "`data/keystore.bin`"
    faults = check_persistence(broken, sources)
    assert faults, "the persistence detector does not catch a claim the source does not back"

    # An unavailable state the application does not write.
    broken = [dict(row) for row in rows]
    broken[0]["unavailable"] = "`This application never said this.`"
    faults = check_unavailable(broken, sources)
    assert faults, "the unavailable detector does not catch a state the application does not write"

    # An application that is missing from the matrix.
    broken = [dict(row) for row in rows][1:]
    faults = check_coverage(broken)
    assert faults, "the coverage detector does not catch a missing application"

    # A journey that names an operation the suite does not use.
    broken = [dict(row) for row in rows]
    broken[0]["journey"] = (
        "`tests/test_interactive_lifecycle.py` operation 99, launched through the host bridge"
    )
    suite = (ROOT / "tests" / "test_interactive_lifecycle.py").read_text(encoding="utf-8")
    faults = check_journeys(broken, {"tests/test_interactive_lifecycle.py": suite}, boot_service_apps())
    assert faults, "the journey detector does not catch an operation the suite does not run"

    # The same detectors over the matrix as it stands.
    assert not check_markers(rows, sources), "the marker detector fires on the real matrix"
    assert not check_persistence(rows, sources), "the persistence detector fires on the real matrix"
    assert not check_unavailable(rows, sources), "the unavailable detector fires on the real matrix"
    assert not check_coverage(rows), "the coverage detector fires on the real matrix"
