# InterOS Known Limitations & Documented Risks

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** (will be updated with audit findings). Every item here is a
real, recorded limitation — not hidden. Untrusted/blocked items must stay visibly
incomplete (work order §1.2).

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Confirmed current limitations

1. **riscv64 behavioural gate self-test absent (by design).**
   The `SYS_SERVICE_LIST` gate is compiled into kernel-riscv64 and statically pinned
   + symmetric to the QEMU-verified aarch64 gate, but riscv64 has no boot self-test
   that exercises deny-then-allow live. Reason: the boot self-test context's
   `current_task_idx` is not safely mutable in place there, and riscv64 exposes no
   closure spawn for a clean empty-caps child probe. Coverage is static + symmetric,
   not a live riscv64 deny/allow proof.

2. **Boot self-test allow path asserts admission, not clean data.**
   The aarch64 26c self-test asserts the gate admits a `SystemResource`-READ holder
   (not `-13`/`-22`) rather than a clean data count, because the boot probe may not
   map a user buffer. Follow-up: map a user buffer and assert a clean data return.

3. **`package_registry` gate breadth.**
   On aarch64/riscv64 the registry gate is `FileSystemRead`/`READ`, which every
   launched app holds by default — broad by construction. Left as-is (contracts
   pass); noted so it is not mistaken for a narrow, per-package authorization.

4. **QEMU development trust model.**
   Any verified-boot/OTA trust anchor used in QEMU is an explicitly documented
   development anchor, NOT physical-device hardware-backed security. (To be confirmed
   by audit #2; no claim of physical security is made.)

5. **Untracked unrelated file.**
   `tests/verify_avi_audio_qemu.py` is untracked and unrelated to the current
   increment; left alone per repo policy (not committed without authorization).

---

## Items to be confirmed by audits (may become limitations or be closed)

- Whether any verified-boot/OTP path still uses a checksum where a signature is
  required (audit #2).
- Whether any app/service is disabled/feature-gated but represented as available
  (audit #3).
- Whether any named cross-arch target (PLIC/UART/display/input/TLS/MotionEvent/Agent
  Store/EmbeddingGemma/Whisper/Device Studio ack/screendump) still has a real defect
  (audit #4).

These are investigation targets, not assertions that defects exist.

---

## Batch 2 — confirmed gaps from the four audits (documented; fixes queued in AUTONOMOUS-PROGRESS §7)

### Implemented (compiling, static-pinned; boot-verified 100% on all three arches)
- x86 `SYS_SERVICE_LIST`(81) now gated (K1); riscv64 `app_` prefix stripped before
  grants (K2); aarch64+riscv64 IPC send checks capability before copying (K3a/K3b);
  riscv64 PLIC SiFive addressing + unit test (C1).

### Documented, not fixed this batch
- **O1 (High, Gate A blocker):** no asymmetric signature on the payload that actually
  boots (BIOS/MBR `bootloader` 0.11); the signed OTA slot is a decision, not the executed
  image. Kernel honestly prints "NOT IMPLEMENTED". Fixing needs an external bootloader +
  out-of-band trust anchor; until then no honest "verified boot" claim.
- **O2:** OTA metadata/slot headers unkeyed SHA-256 (forgeable under full-disk
  write) — accepted risk with precise residual: content stays publisher-signature
  gated and the boot decision is host/BIOS-made; a forger can lower
  `version_floor`/forge `status`/`active_slot`/write-only `confirmed_attestation`,
  and the factory baseline boots without a package check. Containable step:
  forward-only authenticated kernel commits + provenance clamp; full migration
  (B) is a separate work order. **aarch64 seed publication unresolved** — unkeyed
  there until settled.
- **O3:** aarch64 OTA trust RAM-only, lost on reboot — journal-persist pending.
- **O4:** aarch64 refuses hybrid OTA (stack-limited, fail-closed; keep + label).
- **O5:** riscv64 OTA absent (no OTA syscalls) — explicit NOT IMPLEMENTED / exclude from contracts.
- **O6:** host `ota-qemu-tool` accepts self-signed without `--publisher-key` — require/warn pending.
- **O7:** recovery unsigned (journal kind 7, HMAC only) — documented, acceptable for QEMU software trust.
- **K4 RESOLVED** (this batch): WASM memory-quota result is propagated
  (fail-closed, `WasmError::MemoryQuotaExceeded`) and metering is per-VM delta
  so repeated invocations no longer accumulate (`wasm/vm.rs` + 2 regression
  tests). Global budgets remain telemetry-only — no admission path exists —
  now documented as such in `resource/manager.rs`.
- **K5 RESOLVED:** the panic path is non-blocking — serial `_print_internal` uses `SERIAL1.try_lock` + a bounded spin (drops the line on contention) and the panic handler uses `try_lock` for SCHEDULER/heap (kernel/src/serial.rs:271-293, kernel/src/main.rs:754-764). No blocking lock in panic.
- **C5:** Agent Store lacks surfaced uninstall/update/dependencies/permissions (kernel-side exists) — app actions pending.
- **C7:** Whisper full graph off, no GGUF artifact — honest; provision artifact before enabling.
- **C8:** aarch64 Device Studio `mouse_move` dropped / `mouse_button` as fixed-position touch — disclosed.
- **Audit #3 (process/test):** default gate never boots QEMU; flagship journeys run on the
  `debug-control-plane` dev image not the shipping image; boot gate doesn't assert unlock;
  Settings/Files change→persist lack QEMU evidence; Agent Store install / authorized tool lack
  runtime proof; simulator suites counted as platform verification.
