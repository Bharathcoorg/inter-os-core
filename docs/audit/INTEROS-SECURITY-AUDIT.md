# InterOS Security Audit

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
