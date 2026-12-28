# InterOS QEMU Acceptance

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** — Batch 1 read-only acceptance audit in flight; populate with
real per-step evidence (work order Part 13/14).

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Purpose

Map the required 36-step QEMU user journey and Gates A–I to verifiable evidence.
A screenshot alone is not sufficient for persistence/security/network/inference
operations. Do not mark a step complete without runtime evidence.

## Verified-now (evidence on record)

- Fresh/reboot x86_64 boot: `verify_x86_boot.py` PASSED 100%.
- aarch64 OTA verifier (`verify_aarch64_ota_qemu.py`): ALL PASS (exit 0).
- Committed aarch64 boot: 26c gate self-test present, no panic, launcher online.
- riscv64 boot: clean, no panic.
- `build demo` SUCCESS (35 Ring-3 binaries × 3 arches, 34 embedded images, bootable img).
- Full contract suite 2027/2027; `interos.py contracts` 25/25 + 3/3.

## Gates A–I — current

- A (arch/security): IN PROGRESS (audits #1/#2).
- B (reliability): PARTIAL (x86_64 boot PASS; reboot persistence re-verify via audit #3).
- C (smartphone experience): NOT RE-VERIFIED this session (audit #3).
- D (app ecosystem): PARTIAL (build/launch; per-app backend/persistence via audit #3).
- E (browser/Android): NOT RE-VERIFIED this session (audit #4).
- F (local AI/companion): NOT RE-VERIFIED this session (audit #4).
- G (cross-arch): PARTIAL (see `INTEROS-CROSS-ARCHITECTURE-MATRIX.md`).
- H (stability/perf): NOT STARTED.
- I (reproducibility): `build demo` SUCCESS; fresh-clone/repro pending.

## 36-step journey

Per-step REAL EVIDENCE / CLAIMED-ONLY / NOT TESTED mapping is being produced by
audit #3. Not asserted here until then.

## Pending

- Audit #3 (acceptance/journey/disabled features) and #4 (cross-arch targets) will
  fill the gate and journey tables with real evidence.

---

## Batch 2 — audit #3 (QEMU acceptance) findings: release blockers / next steps

Audit #3 found the default verification is STATIC/HOST-ONLY and never boots a guest,
so a green default check says nothing about runtime. Recorded as release blockers /
next steps (not code changes this batch):

- **P1 — default gate never boots QEMU.** `interos.py contracts` and
  `run_all_contracts.py` are static/host; 30 runtime suites are skipped. *Fix:* add a
  `tools/interos.py test --target qemu` (or `verify-runtime`) to the mandatory
  pre-release checklist and record its exit code; label `contracts` output "static only".
- **P1 — dev image, not shipping image.** Flagship journeys (E2E, E2B inference) require
  the `debug-control-plane` image; the shipping image path is untested for them. *Fix:*
  add a production-image touch-only smoke (unlock→launcher→Notes→reboot) or state the
  dev-image evidence limitation in release notes.
- **P1 — Settings/Files change→persist lack QEMU evidence.** *Fix:* extend the E2E with
  change→`SYNC`→cold-reboot→read-back assertions for a settings key and a created file.
- **P2 — boot gate doesn't assert unlock.** FIXED in `c969e568`:
  `verify_x86_boot.py` now requires the swipe AND the "Home surface rendered"
  marker (exit 1 otherwise), so a lock screen can no longer pass.
- **P2 — simulator suites counted as platform verification.** The Python simulator
  "contract tests" are self-contained models, not guest evidence. *Fix:* rename to
  `*_model_contract.py` / banner as host models; keep pin counts but stop citing as platform proof.
- **P2 — Agent Store install / authorized tool lack runtime proof.** *Fix:* add a QEMU
  journey (stage signed .rapp → install in Agent Store → assert registry; agentd
  plan→approve→tool with denied/allowed).
- **P2 — service failure/recovery claimed but only static.** *Fix:* a debug-control-plane
  verb to fail a named service + assert PID1 restart and `SVC_LIST` back to running
  (fail-closed in production).
- **P3 —** Voice is OFF (refusal only) — keep in any acceptance report as NOT IMPLEMENTED.
- **P3 —** Runtime evidence is gitignored (`target/verify/*.log`) and
  `tests/verify_avi_audio_qemu.py` was untracked. FIXED by committing the AVI
  verifier and adding `docs/EVIDENCE_MANIFEST.md` (commit/date/command/result)
  plus an `interos.py runtime-smoke` boot gate so the checklist has a real
  boot with a recorded exit code.

Cross-audit note: the two strongest runtime claims (guest inference, semantic retrieval)
have local recorded logs (gitignored) but are not reproducible from a fresh clone without
hours-long reruns; document that honestly in the release candidate.
