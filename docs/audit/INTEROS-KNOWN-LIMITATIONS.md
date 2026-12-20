# InterOS Known Limitations & Documented Risks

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
