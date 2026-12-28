# InterOS Security Audit

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** — Batch 1 read-only security audits in flight; populate with
real findings (file:line, severity, proposed fix, tests, uncertainties) per
work order Part 2.3.

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Purpose

Independently review capability enforcement, IPC authorization, memory safety,
cryptographic paths, verified boot, storage integrity, and the QEMU trust model.
Security-critical changes stay under independent review (Part 2.3).

## Investigation checklist (what the audit must cover)

- Caps enforced at use sites (not merely declared): `SYS_SERVICE_LIST`(81) /
  `SYS_PACKAGE_REGISTRY`(76) gates, app-launch and service-supervisor grants,
  deny `-EACCES` before copy; revocation/transfer/stale handles.
- IPC: authorization, message/queue limits, shared-memory permissions, dead-process
  cleanup, concurrent send/receive, DoS.
- Memory safety: user-copy validation, page-table ownership/permissions, TLB,
  frame reclamation, fault handling (faulted task terminates/recovers, no infinite
  yield), SMP safety, scheduler lock discipline (no blocking `.lock()` in panic).
- Crypto: RNG, KDF, key storage, AEAD/nonce/tag, cert/TLS validation, package
  signatures, storage integrity, secret erasure. Prefer reviewed crypto.
- Verified boot: real asymmetric signature over boot payload/manifest before exec,
  trusted anchor, fail-closed tamper/invalid-sig rejection, rollback (QEMU dev
  anchor documented, not physical security).
- Storage: durable writes, journal/crash recovery, corruption detection, disk-full.

## Verified-now (evidence on record)

- B1/B-2 gates implemented fail-closed on aarch64+riscv64; aarch64 live 26c
  deny/allow self-test passes; riscv64 boots clean.
- `cargo test --manifest-path kernel/Cargo.toml` 1383 passed (exit 0); full contract
  suite 2027/2027.

## Pending

- Audits #1 (kernel security) and #2 (verified boot/OTA/storage) will supply concrete
  findings. No defect is asserted here until evidenced.

---

## Implemented this batch (from the four audits — compiling, static-pinned, boot-verified 100% all arches)

- **K1** x86_64 `SYS_SERVICE_LIST`(81) now capability-gated (SystemControl invoke /
  SERVICE_MANAGER_OBJECT OR FileSystemRead/READ) before the copy — `kernel/src/syscall/mod.rs`.
- **K2** riscv64 app launch strips the `app_` prefix (`short_name`) before grants —
  `kernel-riscv64/src/syscall.rs` (fixes the riscv64 81-gate regression for settings).
- **K3a/K3b** aarch64+riscv64 IPC send now `check_targeted(IpcSend, INVOKE, recipient)`
  before `copy_from_user` (deny-before-copy) — `kernel-aarch64/syscall.rs`,
  `kernel-riscv64/syscall.rs`.
- **C1** riscv64 PLIC claim/complete/threshold corrected to SiFive layout (`0x200004`/
  `0x200000` + `ctx*0x1000`) with a layout unit test — `kernel-riscv64/src/plic.rs`.

## Confirmed gaps — documented, not fixed this batch (see AUTONOMOUS-PROGRESS §7 for smallest fixes)

- **K4 RESOLVED** (this batch): the discarded quota result is now propagated
  (fail-closed, `WasmError::MemoryQuotaExceeded`) and memory is metered as a
  per-VM delta so repeated invocations on one VM no longer accumulate
  (`wasm/vm.rs`, `wasm/types.rs`; 2 regression tests). Resource accounting
  itself remains out of reach (no runtime harness, `WasmExecute` is
  `FeatureDisabled`), so the budgets stay telemetry-only — now documented as
  platform truth rather than implied enforced (`resource/manager.rs`).
- **K5 RESOLVED** (non-blocking): serial `_print_internal` uses `SERIAL1.try_lock` + bounded spin (drops on contention); panic uses `try_lock` for SCHEDULER/heap (serial.rs:271-293, main.rs:754-764).
- **O1** no asymmetric signature on the booting payload (BIOS/MBR) — Gate A blocker,
  honest "NOT IMPLEMENTED"; fix needs external bootloader + out-of-band anchor.
- **O2** OTA metadata unkeyed SHA-256 (forgeable under full-disk write) — accepted
  risk with precise residual (content signature-gated, boot decision host-made;
  downgrade/attestation forgery via metadata; factory baseline boots w/o package
  check). Containable step: forward-only authenticated kernel commits +
  provenance clamp; full migration (B) separate work order. **aarch64 seed
  publication unresolved** — unkeyed there until settled.
- **O3** aarch64 OTA trust RAM-only (lost on reboot) — journal-persist pending.
- **O4** aarch64 refuses hybrid OTA (fail-closed, keep + label). **O5** riscv64 OTA absent.
- **O6** host tool accepts self-signed without `--publisher-key`. **O7** recovery unsigned (documented).
- **C5** Agent Store missing surfaced uninstall/update/deps/permissions. **C7** Whisper honest
  limitation (no artifact). **C8** aarch64 Device Studio mouse_move dropped (disclosed).
- **Audit #3** process/test gaps: default gate never boots QEMU; flagship journeys on dev image;
  boot gate doesn't assert unlock; Settings/Files persist lack QEMU evidence; simulator contracts
  counted as platform verification.
