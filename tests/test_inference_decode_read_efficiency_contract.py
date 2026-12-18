# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Decode-path read-efficiency contract for the streamed generative loader.

WHAT THIS SUITE MEASURES, and how: it drives the service's own host harness
(`the_published_generative_file_runs_on_this_host_and_samples_a_token`) against
the published Gemma 4 E2B artifact and reads the per-step read profile the
harness prints out of its own counters. Every number asserted here was counted
at the loader's read seam during a real run -- none is constructed, derived, or
copied from a report.

The harness runs the same graph twice over the same file:

- `[baseline]` -- the reader is handed no read budget, which is the shipped
  streaming behaviour: every block re-read from the file for every token, and
  the tied output head projected in batches of as many rows as fit one
  per-request read bound.
- `[budgeted]` -- the reader is handed the budget a 2 GiB-free telemetry
  reading derives (the same derivation the device route performs): a bounded
  resident block cache of at most `SCRATCH_BYTE_BUDGET` bytes, and output-head
  reads as wide as one mapping allows.

Both arms must sample the same tokens -- the reference answer this platform
committed to in the guest -- and the budgeted arm must move fewer bytes in
fewer positioned reads. What the contract pins, per decode step, is the
improvement the budget bought, measured step by step.

HOST-BACKED, and said so: every number here is the development host running
the engine over the file with the host's own file handle. Nothing here is a
device clock. The device's own measurement is the QEMU guest's log, which the
guest acceptance suite reads separately.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import model_artifacts  # noqa: E402 - the resolver sits beside this suite

ROOT = Path(__file__).resolve().parents[1]
GENERATIVE_CASE = "the_published_generative_file_runs_on_this_host_and_samples_a_token"

# The reference answer the guest generated and this host reproduces, recorded
# at commit 190e664f ("docs(models): record the E2B tokens the guest
# generated") and pinned by tests/verify_e2b_guest_generation.py against the
# same artifact's bytes.
REFERENCE_IDS = [236888, 2088, 659, 611, 3490, 3124]
REFERENCE_TEXT = "! How are you doing today"
REFERENCE_DIGEST = (
    "2d6f02316a1d3f0bdd53f80ab50a13164b313a27d969d29c33b29bc18b16f5f9"
)

ARTIFACT = "gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf"


def resolve_artifact() -> Path:
    """The published generative artifact on this host, identity checked.

    WHY the shared resolver and not a path built here: the published weights
    are not committed to this repository, the depot spells the model segment in
    lower case while the suites spell it in upper case, and the resolver
    checks the file's digest against the catalogue. A suite that opened a file
    it found by name alone could be measuring a substituted artifact, and a
    suite that reported "skipped" as a pass would be reporting a measurement
    it never made.
    """
    named = os.environ.get("INTEROS_REAL_GENERATIVE_GGUF_PATH")
    if named and Path(named).exists():
        return Path(named)
    return model_artifacts.measured_artifact(ARTIFACT)


PROFILE = re.compile(
    r"READ PROFILE \[(?P<arm>[a-z]+)\]: token=(?P<token>\d+) id=(?P<id>\d+) "
    r"bytes=(?P<bytes>\d+) requests=(?P<requests>\d+) bounded=(?P<bounded>\d+) "
    r"block_bytes=(?P<block_bytes>\d+) block_requests=(?P<block_requests>\d+) "
    r"head_bytes=(?P<head_bytes>\d+) head_requests=(?P<head_requests>\d+) "
    r"embd_row_bytes=(?P<embd_bytes>\d+) embd_row_requests=(?P<embd_requests>\d+) "
    r"ple_row_bytes=(?P<ple_bytes>\d+) ple_row_requests=(?P<ple_requests>\d+) "
    r"once_bytes=(?P<once_bytes>\d+) once_requests=(?P<once_requests>\d+)"
)
CACHE = re.compile(
    r"CACHE PROFILE \[(?P<arm>[a-z]+)\]: budget=(?P<budget>\d+) "
    r"blocks_held=(?P<blocks_held>\d+) bytes_held=(?P<bytes_held>\d+) "
    r"hits=(?P<hits>\d+) misses=(?P<misses>\d+) "
    r"bytes_served=(?P<bytes_served>\d+) fill_failures=(?P<fill_failures>\d+)"
)
TOTAL = re.compile(
    r"READ TOTAL \[(?P<arm>[a-z]+)\]: bytes=(?P<bytes>\d+) "
    r"requests=(?P<requests>\d+) bounded=(?P<bounded>\d+)"
)
MEASURED = re.compile(
    r"GENERATION MEASURED: tokens=(?P<tokens>\d+) ids=\[(?P<ids>[^\]]*)\] text=(?P<text>.*)$"
)
DIGEST = re.compile(r"GENERATION DIGEST: sha256=(?P<sha>[0-9a-f]{64}) bytes=(?P<bytes>\d+)")


def parse(stdout: str) -> dict:
    profiles: dict = {"baseline": [], "budgeted": []}
    caches: dict = {}
    totals: dict = {}
    measured = None
    digest = None
    for line in stdout.splitlines():
        match = PROFILE.search(line)
        if match:
            profiles[match.group("arm")].append(
                {
                    "token": int(match.group("token")),
                    "id": int(match.group("id")),
                    "bytes": int(match.group("bytes")),
                    "requests": int(match.group("requests")),
                    "bounded": int(match.group("bounded")),
                    "block_bytes": int(match.group("block_bytes")),
                    "block_requests": int(match.group("block_requests")),
                    "head_bytes": int(match.group("head_bytes")),
                    "head_requests": int(match.group("head_requests")),
                }
            )
            continue
        match = CACHE.search(line)
        if match:
            caches[match.group("arm")] = {
                key: int(value)
                for key, value in (
                    ("budget", match.group("budget")),
                    ("blocks_held", match.group("blocks_held")),
                    ("bytes_held", match.group("bytes_held")),
                    ("hits", match.group("hits")),
                    ("misses", match.group("misses")),
                    ("bytes_served", match.group("bytes_served")),
                    ("fill_failures", match.group("fill_failures")),
                )
            }
            continue
        match = TOTAL.search(line)
        if match:
            totals[match.group("arm")] = {
                "bytes": int(match.group("bytes")),
                "requests": int(match.group("requests")),
                "bounded": int(match.group("bounded")),
            }
            continue
        match = MEASURED.search(line)
        if match:
            measured = {
                "tokens": int(match.group("tokens")),
                "ids": [int(value) for value in match.group("ids").split(",") if value.strip()],
                "text": match.group("text").strip(),
            }
            continue
        match = DIGEST.search(line)
        if match:
            digest = match.group("sha")
    return {
        "profiles": profiles,
        "caches": caches,
        "totals": totals,
        "measured": measured,
        "digest": digest,
    }


def run_harness(path: Path) -> str:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")
    }
    env["INTEROS_REAL_GENERATIVE_GGUF_PATH"] = str(path)
    result = subprocess.run(
        [
            "cargo", "test", "--release", "-p", "interos-system-service",
            "--lib", GENERATIVE_CASE, "--", "--nocapture",
        ],
        capture_output=True,
        text=True,
        timeout=1800,
        cwd=str(ROOT),
        env=env,
    )
    assert result.returncode == 0, (
        "the harness against the published generative artifact did not pass: "
        f"{result.stdout[-6000:]}\n{result.stderr[-3000:]}"
    )
    return result.stdout


def later_steps(arm_profiles, first_token=1):
    """Every profile entry after the first reported token.

    The first entry's delta is the pre-fill plus the run's one-time reads; a
    decode step's own cost -- the re-read blocks and the head batches this
    contract is about -- is every entry after it.
    """
    return [entry for entry in arm_profiles if entry["token"] > first_token]


def test_decode_step_reads_fall_under_the_read_budget():
    try:
        path = resolve_artifact()
    except model_artifacts.ArtifactMissing as missing:
        # WHY A SKIP AND NOT A PASS: this suite measures the published
        # generative artifact's own decode path. A host without the artifact
        # did not measure anything, and a case that reports green when it
        # opened nothing is the exact lie this repository's contract runner
        # exists to prevent. The runner names the suite's artifact dependency
        # and says so in its report.
        pytest.skip(
            f"{missing}. This suite measures the published generative "
            "artifact's decode path and never substitutes a smaller fixture."
        )
    parsed = parse(run_harness(path))

    # --- The output is the reference, in both arms -------------------------
    measured = parsed["measured"]
    assert measured is not None, "the harness printed no GENERATION MEASURED line"
    assert measured["ids"] == REFERENCE_IDS, (
        f"the budgeted arm sampled {measured['ids']}, not the reference {REFERENCE_IDS}"
    )
    assert measured["text"] == f'"{REFERENCE_TEXT}"', (
        f"the budgeted arm decoded {measured['text']}, not the reference text"
    )
    assert parsed["digest"] == REFERENCE_DIGEST, (
        f"the answer digest {parsed['digest']} is not the reference commitment"
    )
    baseline_ids = [entry["id"] for entry in parsed["profiles"]["baseline"]]
    budgeted_ids = [entry["id"] for entry in parsed["profiles"]["budgeted"]]
    assert baseline_ids == REFERENCE_IDS, (
        f"the baseline arm sampled {baseline_ids}, not the reference {REFERENCE_IDS}"
    )
    assert budgeted_ids == REFERENCE_IDS, (
        f"the budgeted arm sampled {budgeted_ids}, not the reference {REFERENCE_IDS}"
    )

    # --- Every later decode step moves fewer bytes in fewer reads ----------
    baseline_steps = later_steps(parsed["profiles"]["baseline"])
    budgeted_steps = later_steps(parsed["profiles"]["budgeted"])
    assert baseline_steps and budgeted_steps, (
        "the harness reported no per-step profile to compare"
    )
    assert len(baseline_steps) == len(budgeted_steps), (
        "the two arms reported different step counts"
    )
    byte_factors = []
    request_factors = []
    for base, bud in zip(baseline_steps, budgeted_steps):
        assert bud["token"] == base["token"]
        assert bud["requests"] < base["requests"], (
            f"token {base['token']}: the budgeted step issued {bud['requests']} positioned "
            f"reads against the baseline's {base['requests']}"
        )
        assert bud["bytes"] < base["bytes"], (
            f"token {base['token']}: the budgeted step read {bud['bytes']} bytes against "
            f"the baseline's {base['bytes']}"
        )
        # The head is one read under the budget and 1,589 without it on this
        # file; the blocks the cache holds issue none at all.
        assert bud["head_requests"] < base["head_requests"], (
            f"token {base['token']}: the head issued {bud['head_requests']} reads against "
            f"the baseline's {base['head_requests']}"
        )
        assert bud["block_requests"] < base["block_requests"], (
            f"token {base['token']}: the blocks issued {bud['block_requests']} reads "
            f"against the baseline's {base['block_requests']}"
        )
        byte_factors.append(base["bytes"] / bud["bytes"])
        request_factors.append(base["requests"] / bud["requests"])

    # --- The whole run, at the reader's own end-of-run counters ------------
    total_base = parsed["totals"]["baseline"]
    total_bud = parsed["totals"]["budgeted"]
    assert total_bud["requests"] < total_base["requests"], (
        f"the budgeted run issued {total_bud['requests']} positioned reads against "
        f"the baseline's {total_base['requests']}"
    )
    assert total_bud["bytes"] < total_base["bytes"], (
        f"the budgeted run read {total_bud['bytes']} bytes against the baseline's "
        f"{total_base['bytes']}"
    )

    # --- The cache did the work it was budgeted for, inside the budget -----
    cache = parsed["caches"]["budgeted"]
    assert cache["hits"] > 0, "the budgeted run's cache served no block load"
    assert cache["bytes_served"] > 0, "the budgeted run's cache saved no byte"
    assert cache["fill_failures"] == 0, (
        f"the cache reported {cache['fill_failures']} refused fills on a host with "
        "no memory pressure"
    )
    assert cache["bytes_held"] <= cache["budget"], (
        f"the cache held {cache['bytes_held']} bytes against a budget of {cache['budget']}"
    )
    assert parsed["caches"]["baseline"]["budget"] == 0, (
        "the baseline arm was handed a cache budget"
    )
    assert parsed["caches"]["baseline"]["hits"] == 0, (
        "the baseline arm served block loads from a cache it was not given"
    )

    # The saved bytes the cache reports are the reads it replaced, counted at
    # the same seam. The per-step profiles cover the tokens the run reported
    # (the run's final streamed step is never sampled from, so no token
    # reports it), while the cache's account covers every hit cycle including
    # that last one -- so the cache's total may exceed the profile difference
    # by at most one step's worth of cached bytes, and must never exceed it by
    # two.
    saved = cache["bytes_served"]
    base_block = sum(entry["block_bytes"] for entry in parsed["profiles"]["baseline"])
    bud_block = sum(entry["block_bytes"] for entry in parsed["profiles"]["budgeted"])
    one_step = baseline_steps[0]["block_bytes"] - budgeted_steps[0]["block_bytes"]
    assert one_step > 0
    assert saved - (base_block - bud_block) <= one_step, (
        f"the cache claims {saved} saved bytes but the two arms' reported block "
        f"reads only differ by {base_block - bud_block}, more than one step's "
        f"cached bytes ({one_step}) can explain"
    )

    print(
        "MEASURED IMPROVEMENT: per-step bytes x{:.3}, per-step requests x{:.3} "
        "(min over {} steps); run bytes {} -> {} (x{:.3}); run requests {} -> {} "
        "(x{:.3}); cache held {} bytes of a {} budget, served {} of {} block "
        "loads, {} bytes".format(
            min(byte_factors),
            min(request_factors),
            len(byte_factors),
            total_base["bytes"],
            total_bud["bytes"],
            total_base["bytes"] / total_bud["bytes"],
            total_base["requests"],
            total_bud["requests"],
            total_base["requests"] / total_bud["requests"],
            cache["bytes_held"],
            cache["budget"],
            cache["hits"],
            cache["hits"] + cache["misses"],
            cache["bytes_served"],
        )
    )


if __name__ == "__main__":
    # WHY NOT A HAND-ROLLED RUNNER HERE: `pytest` owns the skip semantics, and
    # this suite's whole point is that a host without the artifact reports a
    # skip rather than a pass. Running the file directly therefore runs the
    # same code path pytest does.
    raise SystemExit(pytest.main([__file__, "-q"]))
