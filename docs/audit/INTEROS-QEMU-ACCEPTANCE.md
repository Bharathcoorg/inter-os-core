# InterOS QEMU Acceptance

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
