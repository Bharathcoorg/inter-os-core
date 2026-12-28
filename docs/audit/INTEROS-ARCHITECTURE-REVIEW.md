# InterOS Architecture Review

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** — Batch 1 read-only architecture/security audits in flight;
this will be populated with real findings (what inspected, discoveries, severity,
proposed fix, tests, uncertainties) per work order Part 2.2.

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Purpose

Review the kernel/userspace boundary, Android-compatibility isolation, crate layout,
boot path, and x86_64/aarch64/riscv64 parity rationale. Establish the architecture
source of truth; other docs reference it.

## Investigation checklist (what the audit must cover)

- Kernel/userspace boundary and the actual release kernel link contents (reachable
  vs compiled-but-unreachable modules).
- Android compatibility (APK/DEX/framework) isolation in userspace — no parsing,
  DEX interpretation, framework emulation, or untrusted app execution in the
  privileged kernel path; no duplicate kernel/userspace impls without a documented reason.
- Capability/IPC crate boundaries and how grants flow (app-launch, service supervisor).
- Boot path per arch (bootloader → kernel → init/services → launcher) and where the
  B1/B-2 gates sit.
- Cross-architecture parity rationale and documented architectural differences.

## Verified-now (evidence on record)

- `SYS_SERVICE_LIST`(81)/`SYS_PACKAGE_REGISTRY`(76) gates on aarch64+riscv64 are
  fail-closed before the copy; aarch64 live 26c self-test passes; riscv64 boots clean.
- `cargo check/test --workspace` green; full contract suite 2027/2027.

## Pending

- Batch 1 audits #1 (kernel security) and #4 (cross-arch targets) will supply the
  concrete findings (file:line, severity, proposed fix). Not yet asserted here.
