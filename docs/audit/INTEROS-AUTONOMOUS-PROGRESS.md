# InterOS Autonomous Programme — Progress Log

Status: **BASELINE / Phase Zero** — Batch 1 read-only audits launched (results pending).
Branch: `master`
HEAD: `39df9810` — feat(kernel, aarch64, riscv64): enforce B1/B-2 gates on sys_service_list
Date: 2026-12-20

This file is the run log and the live backlog. It is updated after each meaningful
batch. It does not invent percentages: completion is calculated from the explicit
acceptance criteria in the master work order (Part 13/14) and the evidence recorded
here.

---

## 1. Current increment (RC0.1 syscall gates) — COMPLETE & COMMITTED

B1/B-2 authorization gates on the two privileged metadata syscalls:

- `SYS_SERVICE_LIST` (81): gated on `CapabilityType::SystemResource`/`READ` on
  `kernel-aarch64` and `kernel-riscv64`, fail-closed `-13` **before** the snapshot copy.
- `SYS_PACKAGE_REGISTRY` (76): already gated on all three arches
  (`FileSystemRead`/`READ` via `authorize_package_query`).
- x86_64 `service_list` gate (`SystemControl`/`SERVICE_MANAGER_OBJECT`) unchanged.
- aarch64 app-launch mints `SystemResource` rw to launcher/compositor/settings/agent_manager;
  service supervisor gives launcher/compositor `rw_admin`.
- riscv64 app-launch grant extended to `app_agent_manager`/`agent_manager`/`agentmanager`
  with rw (mirroring aarch64) and widened to satisfy the READ gate.
- aarch64 boot self-test 26c: empty-caps child denied `-EACCES`, `SystemResource` READ
  admitted, asserted in the live QEMU boot (launcher still online).
- riscv64: gate compiled in, boots clean; **no boot self-test shipped by design**
  (boot-context `current_task_idx` not safely mutable in place; riscv64 exposes no closure
  spawn for a clean empty-caps child probe). Statically pinned + textually symmetric.
- New `tests/test_syscall_auth_gate_contract.py` (11 assertions) pins gate presence/order,
  grants, package_registry gating on all arches, and x86_64 sanity.

Commit `39df9810`: 4 files, +303/−13.

Prior commits in this arc: `b9ab6114` (aarch64 OTA syscalls 176-180/189),
`aca4249b` + `db501d98` (webview_demo removal, 18→17 apps), `6118137d`
(agent store stage-on-host), `55d489b3` (declare used-but-undeclared capabilities).

---

## 2. Validation evidence (commands actually run, with results)

| Command | Result | Exit |
|---|---|---|
| `cargo check --workspace` | clean | 0 |
| `cargo test --workspace` | all suites green (0 failed) | 0 |
| `cargo test --manifest-path kernel/Cargo.toml` | 1383 passed, 0 failed, 1 ignored | 0 |
| `python tools/interos.py contracts` | system 25/25 OK + licence 3/3 OK | 0 |
| `python tests/run_all_contracts.py` | 2027/2027 passed, 0 failed, runner floor OK, 2055 accounted (incl. 11/11 new gate test) | 0 |
| `python tools/interos.py build demo` | SUCCESS — 35 Ring-3 binaries × 3 arches, 34 kernel-embedded images ET_EXEC, bootable `inter-os-bios.img` | 0 |
| `python tests/verify_x86_boot.py` | PASSED 100% | 0 |
| `python tests/verify_aarch64_ota_qemu.py` | ALL PASS (exit 0) | 0 |
| committed aarch64 boot (full console) | 26c gate self-test line present, no panic, `Live launcher online` | — |
| committed riscv64 boot | clean, no panic, gate compiled in | — |

Note: an early `interos.py contracts` invocation reported exit 1 only because of a
PowerShell pipeline artifact; re-run with captured output exits 0 and is green.

---

## 3. Honest limits / known gaps (not hidden)

- **riscv64 behavioural gate coverage**: statically pinned + symmetric to the
  QEMU-verified aarch64 gate; no riscv64 boot self-test (documented technical reason
  above). This is a deliberate, recorded coverage gap, not a silent skip.
- **Boot self-test allow path** asserts gate *admission* (not `-13`/`-22`), because the
  boot probe may not map a user buffer for a clean data return. Follow-up: map a user
  buffer and assert a clean data count.
- **aarch64/riscv64 `package_registry`** is gated on `FileSystemRead`, which every
  launched app holds by default — broad by construction; left as-is (contracts pass).
- Untracked, unrelated pre-existing file `tests/verify_avi_audio_qemu.py` left alone
  per repo policy (do not commit unrelated work without authorization).

---

## 4. Batch 1 (Phase Zero) — read-only audits launched

Four independent read-only audits (no edits, no long QEMU boots). Results pending;
when they return they will populate `docs/audit/*` and finalize this backlog.

1. Kernel security foundations (caps/IPC/quotas/memory/fault/scheduler) — in flight
2. Verified boot / OTA / storage / recovery (real signature vs checksum, tamper rejection, rollback, aarch64/riscv64 geometry, durability) — in flight
3. QEMU acceptance / 36-step user-journey evidence / disabled-features & TODO inventory — in flight
4. Cross-architecture + named investigation targets (riscv64 PLIC/UART, aarch64 display/input, browser TLS anchors, Android MotionEvent, Agent Store, EmbeddingGemma, Whisper, Device Studio pointer ack, framebuffer/screendump) — in flight

Repo inventory at baseline: `docs/audit/` did not exist (creating now). TODO/FIXME/
unimplemented marker counts are low across kernel trees (0 in kernel/kernel-aarch64/
kernel-riscv64/kernel-x86_64/tools/platform; 1 each in crates and apps — to be
triaged by the audits).

---

## 5. Prioritized backlog (seed — finalize after audit consolidation)

- **P0 (critical correctness / security / boot / data-loss):** none confirmed open at
  `39df9810` (gates committed, suites green). Audit consolidation may raise items here.
- **P1 (required QEMU product functionality):** the master work order Phases 2–8
  acceptance items (lock/unlock, real guest HTTPS + cert validation, genuine guest AI
  inference + retrieval + authorized tool, Agent Store real lifecycle, voice if
  enabled, service recovery). Per-item evidence status is being established by
  Batch 1 audit #3; do not mark complete without evidence.
- **P2 (cross-architecture parity):** items from audit #4; riscv64/aarch64 gaps vs the
  x86_64 reference, with documented reasons.
- **P3 (performance / polish / DX):** performance report (Part 15), Device Studio DX.
- **P4 (physical hardware):** explicitly deferred; not started. No flashing.

---

## 6. Next steps

1. Collect the four audit results; reconcile findings; record severities.
2. Finalize this backlog from audit evidence (no invented items).
3. Populate `docs/audit/*` with real findings (replacing these baselines).
4. Begin Batch 3 (fix confirmed P0/P1 defects) with smallest correct changes,
   focused tests, then regression + independent review per Part 2.3.
5. Re-run the full validation battery before any commit.

Do not claim completion while audits are in flight or while evidence is absent.
