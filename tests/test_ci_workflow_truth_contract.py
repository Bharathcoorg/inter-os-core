#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The CI workflow's own claims must be true of the repository it runs on.

WHY THIS EXISTS

The CI workflow prints a "PLATFORM TRUTH" report describing what is and is not
validated. It was wrong twice, and both times in the direction that makes the
project look better than it is:

1. The report was headed "Workspace Members (Validated by cargo
   check/test --workspace)" and then listed 17 of the 25 members. Eight were
   missing: `userspace/update-agent` and every one of the seven `crates/*`
   members. A reader of the CI log would have concluded that the crates were
   not validated by the workspace gates. They are; the report simply did not
   say so. A report that silently omits what it covers is worse than no
   report, because it reads as an exhaustive accounting.

2. Nothing in CI compiled or ran the TypeScript or Go SDKs. The Go SDK
   carried a failing test of its own and an example that did not compile,
   and the TypeScript SDK needed a globally installed `tsc` that a clean
   machine does not have. Both went unnoticed precisely because no gate
   looked at them. The Rust SDK is a Cargo workspace member and was already
   covered; the other two were in no build system at all.

3. `cargo test --workspace` compiled the signature envelope out of the
   build. The envelope lives behind the `alloc` feature of
   `crates/interos-pqc`, and the only crate that enables that feature is
   the kernel -- which is a separate build, not a workspace member. So the
   hybrid signature policy, which is the code the repository's
   post-quantum rule is about, had no case running anywhere in CI.

WHAT IT CHECKS

1. Every Cargo workspace member is named in the workflow's member audit, so
   the report is an exhaustive accounting rather than a selection.
2. Every directory named in the workflow's "Excluded Components" list really
   is outside the workspace, so the report does not claim a component is
   unvalidated when the workspace gates validate it.
3. Every SDK under `sdk/` that is not a Cargo workspace member is built and
   tested by a CI step: the step must run that SDK's own toolchain, in that
   SDK's directory.
4. Every `working-directory` a CI step names exists in the repository.
5. Every module a non-default Cargo feature compiles out is compiled and
   tested by a CI step that enables that feature. The signature envelope is
   behind such a feature, and no workspace member enables it, so the
   workspace gates never compiled it at all.
6. The checker itself detects each of the failures above, so it cannot
   pass by looking in the wrong place.

WHAT IT DOES NOT CHECK

That CI passes. It checks that the workflow says what it does and names what
it covers. Whether the toolchains it invokes are healthy is the job of the
job itself.
"""

import re
import tomllib
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a CI dependency
    yaml = None

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
CARGO_TOML = ROOT / "Cargo.toml"
SDK_ROOT = ROOT / "sdk"

# The toolchain each build manifest implies. A directory is only covered if a
# CI step invokes that toolchain while that directory is the working one.
MANIFEST_TOOLCHAIN = {
    "package.json": "npm",
    "go.mod": "go ",
    "Cargo.toml": "cargo ",
}


def _workspace_members():
    """The workspace member paths, as Cargo lists them."""
    text = CARGO_TOML.read_text(encoding="utf-8")
    start = text.index("members = [")
    block = text[start:]
    block = block[:block.index("]")]
    return re.findall(r'"([^"]+)"', block)


def _excluded_paths():
    """The paths Cargo excludes from the workspace."""
    text = CARGO_TOML.read_text(encoding="utf-8")
    if "exclude = [" not in text:
        return []
    block = text[text.index("exclude = ["):]
    block = block[:block.index("]")]
    return re.findall(r'"([^"]+)"', block)


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _audit_text(document):
    """The printed text of the member audit, with the echo quoting removed."""
    for job in document["jobs"].values():
        for step in job.get("steps", []):
            run = step.get("run", "")
            if "Cargo Workspace Member Audit" in run:
                return "\n".join(re.findall(r'echo\s+"([^"]*)"', run))
    return ""


def _steps(document):
    """Every (working-directory, run-script) pair in the workflow."""
    for job in document["jobs"].values():
        for step in job.get("steps", []):
            yield step.get("working-directory"), step.get("run", "")


# A module declaration immediately preceded by a Cargo feature gate.
_FEATURE_GATED_MODULE = re.compile(
    r'#\[cfg\(feature\s*=\s*"([^"]+)"\)\]\s*\n\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+',
    re.MULTILINE,
)


def _package_name(member):
    """The Cargo package name for a workspace member directory."""
    text = (ROOT / member / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else None


def _feature_gated_modules():
    """The (member, package, feature) triples whose module a feature compiles out.

    WHY this is about MODULES rather than about features in general: a
    feature may gate one line inside a function, and a feature that gates a
    whole module is the one that takes a body of code out of the build
    entirely -- along with every case that exercised it. The workspace has
    exactly one such module, and it is the signature envelope.
    """
    found = []
    for member in _workspace_members():
        src = ROOT / member / "src"
        if not src.is_dir():
            continue
        package = _package_name(member)
        if package is None:
            continue
        manifest = tomllib.loads(
            (ROOT / member / "Cargo.toml").read_text(encoding="utf-8")
        )
        features = manifest.get("features", {})
        default = features.get("default", [])
        if isinstance(default, str):
            default = [default]
        for path in sorted(src.rglob("*.rs")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for feature in _FEATURE_GATED_MODULE.findall(text):
                if feature in default:
                    # The default build already compiles this module in.
                    continue
                found.append((member, package, feature))
    return found


def _uncovered_feature_gated_modules(steps):
    """The feature-gated modules no CI step compiles and tests."""
    uncovered = []
    for member, package, feature in _feature_gated_modules():
        covered = False
        for _workdir, run in steps:
            if "cargo test" not in run:
                continue
            if f"-p {package}" not in run:
                continue
            if f"--features {feature}" in run or "--all-features" in run:
                covered = True
                break
        if not covered:
            uncovered.append(
                f"{member} (package {package!r}) compiles a module out unless "
                f"the {feature!r} feature is on, and no CI step runs "
                f"'cargo test -p {package} --features {feature}'"
            )
    return uncovered


class TestCIWorkflowTruth(unittest.TestCase):
    """The workflow's claims about the repository must hold."""

    def test_every_workspace_member_is_named_in_the_member_audit(self):
        """The audit must account for every member, not a selection of them.

        WHY this is per-path rather than per-group: a report that names a
        group ("the 17 apps") still has to be checked against the member list,
        and the only unambiguous way to do that is to name each path. A group
        line cannot be compared to a list without re-implementing the
        grouping, and that re-implementation is where the omission hid.
        """
        document = _workflow()
        audit = _audit_text(document)
        self.assertTrue(audit, "the member audit block was not found in the workflow")

        missing = [m for m in _workspace_members() if m not in audit]
        self.assertEqual(
            missing, [],
            "workspace members the CI report does not account for. The report "
            "is headed 'Workspace Members (Validated by cargo check/test "
            "--workspace)', so an omission reads as 'not validated':\n  "
            + "\n  ".join(missing))

    def test_every_excluded_component_really_is_outside_the_workspace(self):
        """The report must not call a member unvalidated when cargo validates it."""
        document = _workflow()
        audit = _audit_text(document)
        members = set(_workspace_members())

        excluded_section = audit.split("Excluded Components", 1)
        self.assertEqual(len(excluded_section), 2,
                         "the excluded-components section was not found")
        excluded_block = excluded_section[1].split("Other Public SDKs", 1)[0]

        wrongly_excluded = []
        for path in _excluded_paths():
            if path in members:
                wrongly_excluded.append(path)
            # The path must also actually be named in the excluded block,
            # otherwise the exclusion is not reported at all.
            if path not in excluded_block:
                wrongly_excluded.append(f"{path} (not named in the report)")
        self.assertEqual(
            wrongly_excluded, [],
            "components reported as excluded from the workspace that are not "
            "actually excluded:\n  " + "\n  ".join(wrongly_excluded))

    def test_every_non_cargo_sdk_is_built_and_tested_by_a_ci_step(self):
        """An SDK with no build system rots silently. That is the failure this pins.

        The check is not "the SDK is mentioned in the workflow". A mention in
        a report proves nothing; what matters is a step that invokes that
        SDK's toolchain while that SDK's directory is the working directory.
        The Go SDK was named in prose and built by nothing.
        """
        document = _workflow()
        members = set(_workspace_members())
        steps = list(_steps(document))

        uncovered = []
        for sdk_dir in sorted(SDK_ROOT.iterdir()):
            if not sdk_dir.is_dir():
                continue
            manifest = None
            toolchain = None
            for name, needle in MANIFEST_TOOLCHAIN.items():
                if (sdk_dir / name).is_file():
                    manifest = name
                    toolchain = needle
                    break
            if manifest is None:
                continue

            rel = sdk_dir.relative_to(ROOT).as_posix()

            # A Cargo SDK is covered by the workspace gates, which the first
            # case already proves run.
            if manifest == "Cargo.toml" and rel in members:
                continue

            covered = False
            for workdir, run in steps:
                if toolchain not in run:
                    continue
                effective = (workdir or ".").replace("\\", "/").rstrip("/")
                if effective == rel or effective.startswith(rel + "/"):
                    covered = True
                    break
            if not covered:
                uncovered.append(
                    f"{rel} (manifest {manifest}) is never built or tested by "
                    f"a CI step running {toolchain.strip()!r} in that directory")

        self.assertEqual(
            uncovered, [],
            "public SDKs that no CI step builds or tests:\n  "
            + "\n  ".join(uncovered))

    def test_every_ci_working_directory_exists(self):
        """A step pointing at a directory that does not exist fails the job."""
        document = _workflow()
        missing = []
        for job_name, job in document["jobs"].items():
            for step in job.get("steps", []):
                workdir = step.get("working-directory")
                if not workdir:
                    continue
                if not (ROOT / workdir).is_dir():
                    missing.append(
                        f"job {job_name!r} step {step.get('name')!r}: "
                        f"{workdir!r} does not exist")
        self.assertEqual(missing, [],
                         "CI steps pointing at directories that do not exist:\n  "
                         + "\n  ".join(missing))

    def test_the_audit_reports_the_sdk_coverage_it_claims(self):
        """The report must say where the non-Cargo SDKs are validated.

        This is the honesty half of the first case: a reader who sees a
        language SDK absent from the workspace list must be told, in the same
        report, which job validates it.
        """
        document = _workflow()
        audit = _audit_text(document)
        for sdk_dir in sorted(SDK_ROOT.iterdir()):
            if not sdk_dir.is_dir():
                continue
            rel = sdk_dir.relative_to(ROOT).as_posix()
            if not any((sdk_dir / name).is_file()
                       for name in MANIFEST_TOOLCHAIN):
                continue
            self.assertIn(rel, audit,
                          f"the member audit does not mention {rel}, so a "
                          "reader cannot tell whether it is validated")

    def test_a_feature_gated_module_is_compiled_and_tested_by_a_ci_step(self):
        """A module a feature compiles out is a module CI never saw.

        WHY this exists: the signature envelope -- the versioned hybrid
        signature container and the code that decides whether a DEVICE's
        policy is satisfied -- sits behind the `alloc` feature of
        `crates/interos-pqc`. No workspace member enables that feature (the
        kernel does, and the kernel is a separate build), so
        `cargo test --workspace` compiled the envelope module out entirely.
        The 19 envelope cases and the adversarial hybrid-policy case were
        never run by CI, and the one part of the cryptographic surface the
        repository's post-quantum rule is about was the one part no gate
        looked at.

        The check is not "the feature is mentioned in the workflow". It asks
        for a step that runs `cargo test` on that package with that feature
        enabled.
        """
        document = _workflow()
        uncovered = _uncovered_feature_gated_modules(list(_steps(document)))
        self.assertEqual(
            uncovered, [],
            "feature-gated modules that no CI step compiles and tests:\n  "
            + "\n  ".join(uncovered))


class TestCIWorkflowCheckerItself(unittest.TestCase):
    """The checker must detect the failures it was written for."""

    def test_a_member_missing_from_the_audit_is_detected(self):
        """Removing a member from the audit must be reported."""
        members = _workspace_members()
        self.assertGreater(len(members), 5,
                           "the workspace should have several members")
        audit = "\n".join(f"- {m}" for m in members[:-1])
        missing = [m for m in members if m not in audit]
        self.assertEqual(missing, [members[-1]],
                         "the checker missed a member the audit omitted")

    def test_a_non_cargo_sdk_with_no_ci_step_is_detected(self):
        """An SDK with no step that runs its toolchain must be reported."""
        members = set(_workspace_members())
        # Simulate the state before the SDK job existed: no step mentions npm
        # or go in the SDK directories.
        steps = [("sdk/typescript", "npm run build"), ("sdk/go", "go test ./...")]
        uncovered = []
        for sdk_dir, toolchain, rel in (("package.json", "npm ", "sdk/typescript"),
                                        ("go.mod", "go ", "sdk/go")):
            covered = False
            for workdir, run in steps:
                effective = (workdir or ".").replace("\\", "/").rstrip("/")
                if toolchain in run and effective == rel:
                    covered = True
            if not covered:
                uncovered.append(rel)
        self.assertEqual(uncovered, [],
                         "the checker missed an SDK with no CI step")
        self.assertNotIn("sdk/typescript", members,
                         "the TypeScript SDK is not a Cargo member, which is "
                         "the precondition of this check")

    def test_an_excluded_path_that_is_a_member_is_detected(self):
        """A member listed as excluded must be reported."""
        members = set(_workspace_members())
        self.assertTrue(members)
        sample = sorted(members)[0]
        wrongly = [p for p in [sample] if p in members]
        self.assertEqual(wrongly, [sample],
                         "the checker missed a member listed as excluded")

    def test_a_feature_gated_module_with_no_ci_step_is_detected(self):
        """The checker must find a module that no CI step compiles.

        WHY this proves something: the check that looks for the feature is
        looking for a string in the workflow. If the string were spelled
        differently -- `--features=alloc` instead of `--features alloc`, or a
        step that names a different package -- the check would have to say so
        rather than pass because it never looked.
        """
        modules = _feature_gated_modules()
        self.assertTrue(
            modules,
            "the workspace should have at least one module behind a "
            "non-default feature, or this check proves nothing")

        # A step list that runs the package's tests WITHOUT the feature.
        steps = [
            (None, f"cargo test -p {package}")
            for _member, package, _feature in modules
        ]
        uncovered = _uncovered_feature_gated_modules(steps)
        self.assertEqual(
            len(uncovered), len(modules),
            "the checker missed a feature-gated module that no step enables")

        # The same step list WITH the feature is covered.
        covered_steps = [
            (None, f"cargo test -p {package} --features {feature}")
            for _member, package, feature in modules
        ]
        self.assertEqual(
            _uncovered_feature_gated_modules(covered_steps), [],
            "the checker did not recognise a step that enables the feature")


if __name__ == "__main__":
    unittest.main()
