# InterOS Autonomous Programme

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it. — Progress Log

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

---

## 7. Batch 2 — audit-driven kernel fixes (implemented; pending boot re-verify)

All four read-only audits returned. Implemented and compiling (riscv64/aarch64/x86_64
`cargo check` green; x86 kernel tests 1383/0; static gate suite 16/16). Boot
re-verification of all three arches queued behind the demo rebuild.

- **K1 (Med-High, fixed)** — x86_64 `SYS_SERVICE_LIST`(81) was ungated. Now gated
  on `SystemControl`/INVOKE/`SERVICE_MANAGER_OBJECT` OR `FileSystemRead`/READ
  (mirroring syscall 76), fail-closed before the snapshot copy
  (`kernel/src/syscall/mod.rs`). Note: x86_64 has no `SystemResource` cap, so it
  uses the 76 predicate (documented cross-arch breadth asymmetry vs aarch64/riscv64).
- **K2 (Low-Med, fixed)** — riscv64 app launch matched bare grant names but image
  names carry `app_`, so `settings`/`agent_manager` were denied. Now strips the
  prefix (`short_name`) before grants (`kernel-riscv64/src/syscall.rs`). This also
  fixes the riscv64 `SYS_SERVICE_LIST` gate introduced earlier (settings now admits).
- **K3a/K3b (Low, fixed)** — IPC send copied the user buffer before the capability
  check. Both aarch64 and riscv64 now `check_targeted(IpcSend, INVOKE, recipient)`
  before `copy_from_user`, keeping the router check authoritative
  (`kernel-aarch64/src/syscall.rs`, `kernel-riscv64/src/syscall.rs`).
- **C1 (Med, fixed)** — riscv64 PLIC claim/complete/threshold used a `+ctx*4`
  stride; corrected to the SiFive/QEMU-virt layout (claim/complete single register
  `0x200004+ctx*0x1000`, threshold `0x200000+ctx*0x1000`) with a layout unit test
  (`kernel-riscv64/src/plic.rs`). riscv64 is a bare-metal bin (not host-testable),
  so the fix is compile-verified + statically pinned.

**Boot re-verification: ALL THREE ARCHES PASSED 100% on rebuilt images** —
x86_64 launcher online with all services running (K1 did not break the launcher),
riscv64 clean (K2/K3b/C1), aarch64 clean (K3a).
- Tests: added 5 static contract assertions (x86 81 gate, riscv64 strip, aarch64/riscv64
  IPC pre-copy, PLIC layout) and updated the riscv64 grant test to the post-K2
  mechanism (justified: the original `app_agent_manager` literal expectation was
  invalidated by the correct strip; the new test proves coverage is preserved).

### Confirmed gaps — DOCUMENTED, not fixed this batch (with smallest fix)

- **K4 RESOLVED** (this batch): propagated the WASM memory-quota error
  (fail-closed) and switched metering to per-VM delta so repeated invocations
  on one VM don't accumulate (`wasm/vm.rs`, `wasm/types.rs` + 2 regression
  tests). Global budgets remain telemetry-only with no admission path — now
  documented as platform truth in `resource/manager.rs`. The audit's own gate
  ("confirm per-frame free lifecycle first") is satisfied for the code that
  exists: the accounting is per-VM, and destruction/release stays documented
  as absent (no VM owner / no runtime harness).
- **K5** — serial sink used by arch panic handlers not traced for a blocking lock
  (the AGENTS.md `try_lock` directive is satisfied in `kernel/src/main.rs`). *Smallest
  fix:* trace and switch panic-path emission to a no/try-lock variant if it blocks.
- **O1 (High, Gate A blocker)** — no asymmetric signature on the payload that
  actually boots (BIOS/MBR `bootloader` 0.11); the signed OTA slot is a decision,
  not the executed image. Kernel honestly prints "NOT IMPLEMENTED". *Smallest fix:*
  keep the honest label, or add a pre-jump Ed25519 check with an external anchor
  (needs external bootloader + out-of-band trust anchor). **This blocks an honest
  Gate A "verified boot" claim.**
- **O2 (Med, ACCEPTED RISK with precise residual)** — OTA metadata/slot headers
  use unkeyed SHA-256. A full-disk forger can rewrite `version_floor`
  (anti-rollback/downgrade), `status`/`active_slot`, `generation` and
  `confirmed_attestation` (the latter has no kernel reader today — write-only).
  It cannot admit an *unsigned* image: slot content is gated by the publisher
  Ed25519 signature + trust store + image digest (`boot/mod.rs` verify path),
  and the live boot decision is host/BIOS-made today (kernel module is a
  read-back/attestation). Residual: host-written v1 claims stay forgeable until
  the kernel re-commits; the factory-baseline path (`content_len==0`, Valid,
  zero digest, version≥floor) is bootable without a package check. Full keyed
  migration is NOT minimal (it collides with the host tool's metadata writes,
  which have no device seed); the containable step is forward-only
  authenticated kernel commits + a provenance clamp (closes downgrade/attestation
  forgery). **Cross-arch blocker:** aarch64 must publish the OTA key from the
  device seed at the same lock-held point as the journal key before keyed
  verification is enabled there — not confirmed, so aarch64 stays unkeyed.
  End state (B): host stages content only, kernel owns all metadata authority. **O3 (Med)** — aarch64
  OTA trust is RAM-only (lost on reboot); *fix:* journal-persist the trust set.
  **O4 (Med)** — aarch64 refuses hybrid OTA (stack-limited, fail-closed; keep + label).
  **O5 (Med)** — riscv64 OTA absent (no `ota`/syscalls); *fix:* board-3 geometry +
  backend, or explicit NOT IMPLEMENTED + exclude from contracts. **O6 (Low)** — host
  `ota-qemu-tool` accepts self-signed without `--publisher-key`; *fix:* require the
  flag / warn. **O7 (Info)** — recovery unsigned (documented, acceptable).
- **C5 (Low-Med)** — Agent Store lacks surfaced uninstall/update/dependencies/
  permissions (exist kernel-side); *fix:* add verified actions. **C7** — Whisper
  honest limitation (no artifact, full graph gated off); keep honest, provision an
  artifact before enabling. **C8 (Low)** — aarch64 Device Studio `mouse_move` dropped
  / `mouse_button` as fixed-position touch (disclosed, not fixed).
- **Audit #3 process/test gaps (P1/P2)** — default gate never boots QEMU (add a
  `test --target qemu` to the release checklist); flagship journeys run on the
  `debug-control-plane` dev image, not the shipping image; boot gate doesn't assert
  unlock (swipe result discarded); Settings/Files change→persist lack QEMU evidence;
  Agent Store install/authorized tool lack runtime proof; simulator suites counted as
  platform verification. *Smallest fixes:* add the runtime checklist entry + a
  production-image touch-only journey; assert unlock in `verify_x86_boot.py`;
  rename simulator contracts or banner them as host models.

### Updated backlog

- **P0:** O1 — no asymmetric signature on the booting payload (honest Gate A
  blocker; documented, fix needs external bootloader/anchor).
- **P1:** O2 (metadata MAC), O3 (aarch64 trust persist), O6 (host tool flag),
  C5 (Agent Store lifecycle), audit #3 P1 (runtime gate in release checklist,
  production-image journey, Settings/Files persist evidence).
- **P2:** K4/K5 follow-ups, C8, audit #3 P2 (boot-gate unlock assertion,
  simulator renamer, service-recovery runtime test, commit/clean the untracked
  `verify_avi_audio_qemu.py`, evidence manifest).
- **P3/P4:** unchanged (performance/DX; physical hardware deferred).

### Next

1. Rebuild done → boot x86_64/aarch64/riscv64 to confirm the K1/K2/K3/C1 changes
   don't regress boots/launchers (x86 81 gate must not break the launcher; riscv64
   PLIC/strip/IPC; aarch64 IPC pre-check).
2. Run the full contract suite (kernel source greps could be affected).
3. Independent review of the diff (Part 2.3), then commit.
