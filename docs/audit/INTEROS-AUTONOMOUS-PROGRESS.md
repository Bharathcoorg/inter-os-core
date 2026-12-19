# InterOS Autonomous Progress

Master work order: InterOS QEMU Release Candidate 0.1 (user-issued 2026-12-20).
Adopted with one override: **only `nvidia/qwen/qwen4-35b-a3b#thinking` and
`nvidia2/qwen/qwen4-35b-a3b#thinking` subagents are used.** The work order's
nine named roles are mapped onto those two agents, sequenced by the
orchestrator; file ownership is one writer per file at a time.

## Agent mapping (work order §2 → Qwen pair)

| Work-order role | Executed by |
| --- | --- |
| Principal Architect | Qwen (either), alternating |
| Security Auditor (read-only first) | Qwen (either), alternating |
| Kernel / Userspace / UX / Browser+ACR / AI / Platform / QA | Qwen pair, assigned per batch |

Orchestrator: integrates, verifies, commits, pushes. No other model families
are dispatched (earlier Inkling/Minimax subagents hung or errored and were
killed/abandoned).

## Current state (2026-12-20)

- HEAD `38e02c98` pushed to origin/master. Prior: `7dfbec6c`, `43cea13a`,
  `5200aedc`, `792e89e4`, `f3012d72`.
- Full contract suite at `7dfbec6c`: **2034/2034 passed**.
- Suite at `38e02c98`: `cargo check/test --workspace` clean; full suite running.
- Runtime evidence: x86_64 lifecycle incl. Agent Store op 18 PASSED;
  aarch64 + riscv64 boot/interactive PASSED; direct Agent Store launch
  verified on all three arches (aarch64 input-routing bug found + fixed).
- Phase Zero deep scans (code markers + docs/tests gaps) running via Qwen pair.

## Phase status

| Phase | Status |
| --- | --- |
| 0 Audit | IN PROGRESS (scans running; audit doc pending) |
| 1 Kernel/security consolidation | NOT STARTED (gated on Phase 0) |
| 2 QEMU smartphone experience | PARTIALLY VERIFIED (launcher/settings/display/input journeys pass on QEMU) |
| 3 Agent Store + package lifecycle | PARTIAL (Library lists real registry; Discover/Create/Activity honestly unavailable; no install path yet) |
| 4 Browser + ACR | PARTIAL (baseline exists; acceptance criteria per §7 not yet demonstrated end-to-end) |
| 5 AI/companion | PARTIAL (one recorded guest generation run; voice synthesis gated) |
| 6 Cross-arch parity | IN PROGRESS (all arches boot + interactive; per-subsystem matrix pending) |
| 7 Adversarial/stability | NOT STARTED |
| 11 Performance | PARTIAL (bench harness exists; historical series pending) |
| 12 Physical hardware | BLOCKED by policy (no device/flashing without verified target; QEMU-only evidence) |

Feature states use the work-order vocabulary:
IMPLEMENTED_AND_VERIFIED / IMPLEMENTED_BUT_UNVERIFIED / PARTIALLY_IMPLEMENTED /
BLOCKED / NOT_IMPLEMENTED / NOT_APPLICABLE. A failed gate stays failed.

## Known blockers / deferred

- Physical hardware: deferred by user; no hardware claim is made anywhere.
- 31 runtime-dependent suites run separately on QEMU/Device Studio (runner skip list).
- Local artifact: stale 512 MiB `target/inter-os-data-master.img` (canonical 6 GiB);
  Studio now surfaces the refusal honestly. Regenerate locally when convenient.
- User external review: pending; findings will be routed through the Qwen pair.

## Batch log

- `f3012d72` Agent Store first slice (x86_64) — verified (suite, boot, lifecycle op 18).
- `792e89e4` Studio/launcher/Agent Store fixes from hands-on review — verified.
- `5200aedc` README/ARCHITECTURE counts from bench tool — verified (163 contracts).
- `43cea13a` Build counts + dev.ps1 guard covers all 36 images — verified (78 contracts).
- `7dfbec6c` Agent Store on aarch64/riscv64 — verified (cargo check both targets, 127 contracts, boot + interactive + direct launch on QEMU).
- `38e02c98` aarch64 bottom-band touch routing fix — verified (direct launch + stock interactive; input contracts 60). Full suite on this HEAD running.
