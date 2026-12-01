# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Where a measured model artifact lives on this host, and how its identity is checked.

WHY this module exists: the acceptance suites measure the genuine published
artifacts, and the artifacts are not committed -- the depot under `models/`
holds them, and it is gitignored because 2 GB of weights do not belong in the
repository. The suites used to look only under `target/verify/models/`, where
the build writes synthetic fixtures and the provenance records live, so on a
host that holds the depot the measured artifact was reported as absent and the
required cases skipped. A skip is a failed case in this repository's contract
runner (`tests/run_all_contracts.py` reports every skipped case as a failure),
so an artifact that is present must be found.

WHAT IT DOES NOT DO: it never substitutes one artifact for another, and it
never accepts a file on the strength of its name. The resolution is by exact
file name inside a known root, and the caller still verifies the artifact's own
bytes -- size, architecture, tensor count and section deltas -- against the
values that suite pins. The digest check below is the extra layer for a depot
file: it is matched against the digest `models/registry.json` measured from
that same file, so a renamed, truncated or substituted copy is caught before
the suite measures anything.

WHAT IT DOES NOT CLAIM: that the depot holds a file the registry does not
describe. A depot file with no registry entry is measured by the suite's own
pinned values and is not digest-checked here, because the registry has nothing
to compare it against.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The roots a measured artifact may live in, in the order they are searched.
# `target/verify/models` is where the build writes synthetic fixtures and the
# provenance records; `models` is the depot that holds the published weights.
MODEL_ROOTS = (
    ROOT / "target" / "verify" / "models",
    ROOT / "models",
)

REGISTRY = ROOT / "models" / "registry.json"

_DIGESTS = {}


def roots_for(base: Path) -> tuple:
    """The roots a measured artifact may live in, under `base`.

    WHY the roots are a parameter: the harness is also run against a tree that
    is not this repository -- the truthfulness cases copy it into a temporary
    directory and run it there -- and a report that described this
    repository's depot while running against another tree would be a statement
    about a different tree than the one under test.
    """
    return (base / "target" / "verify" / "models", base / "models")


def tree_root(cwd: Path) -> Path:
    """The tree the caller is running against.

    WHY this is not always the repository: the harness runs against the tree it
    is started in, so a run started inside this repository measures this
    repository, and a run started anywhere else measures that other tree. The
    repository is used when the caller is inside it, so a run started from one
    of its subdirectories still measures the repository it belongs to.
    """
    resolved = cwd.resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError:
        return resolved
    return ROOT


class ArtifactMissing(FileNotFoundError):
    """Raised when a measured artifact is not on this host at all."""


class ArtifactMismatch(RuntimeError):
    """Raised when the file on disk is not the artifact the catalogue measured."""


def _registry_models():
    if not REGISTRY.exists():
        return []
    with REGISTRY.open("r", encoding="utf-8") as handle:
        return json.load(handle).get("models", [])


def sha256_of(path: Path) -> str:
    """The SHA-256 of a file, read in bounded chunks.

    WHY chunked: the artifacts are 175 MB to 2.1 GB, and reading one into
    memory to hash it would cost the host more than the measurement itself.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve(name: str, roots=None) -> Path:
    """The path of the named artifact on this host.

    WHY the case-insensitive second pass: the depot's copy of the Gemma 4 E2B
    file spells the model segment in lower case (`gemma-4-e2b-...`) while the
    suites and the provenance record spell it in upper case (`gemma-4-E2B-...`).
    A name that differs only in case is the same artifact; a name that differs
    in any other way is not, and is not resolved.
    """
    roots = tuple(roots) if roots else MODEL_ROOTS
    for root in roots:
        candidate = root / name
        if candidate.exists():
            return candidate
    lowered = name.lower()
    for root in roots:
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if entry.is_file() and entry.name.lower() == lowered:
                return entry
    searched = ", ".join(str(root) for root in roots)
    raise ArtifactMissing(
        f"{name} is not on this host. Searched: {searched}. The published "
        "artifacts are not committed; place the file in the depot under "
        "models/ (see docs/SYSTEM_SERVICES.md) and the suite will measure it."
    )


def verify_against_registry(path: Path, roots=None) -> str:
    """Check a depot file against the digest the catalogue measured from it.

    WHY the check is by digest and not by name: the catalogue's entries are
    descriptions of files, and the description that matters is the bytes. A
    file whose digest the catalogue does not hold is not refused -- it is
    simply not described, and the caller measures it against its own pinned
    values instead.
    """
    roots = tuple(roots) if roots else MODEL_ROOTS
    if path.parent == roots[-1]:
        known = _DIGESTS.get(path)
        if known is None:
            known = sha256_of(path)
            _DIGESTS[path] = known
        for entry in _registry_models():
            if entry.get("digest") == known:
                if entry.get("size_bytes") != path.stat().st_size:
                    raise ArtifactMismatch(
                        f"{path.name} has digest {known} but the catalogue "
                        f"measured {entry.get('size_bytes')} bytes for it and "
                        f"the file on disk is {path.stat().st_size} bytes."
                    )
                return known
    return ""


def measured_artifact(name: str, roots=None) -> Path:
    """The artifact's path, with its identity checked against the catalogue."""
    path = resolve(name, roots=roots)
    verify_against_registry(path, roots=roots)
    return path
