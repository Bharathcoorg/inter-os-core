# InterOS Cross-Architecture Matrix

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** — Batch 1 read-only audit #4 (cross-arch + named targets) in
flight; populate with real per-capability per-architecture evidence.

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Purpose

For each capability, prove status on x86_64 (reference), aarch64, and riscv64
(work order Part 9). Do not declare an architecture complete solely because it
boots. Document architectural differences and the reason any functionality is
x86_64-only.

## Columns

Capability | x86_64 | aarch64 | riscv64 | Evidence | Notes/reason for gaps.

## Capabilities to cover

Boot · memory init · interrupts/timer · scheduler · process creation · userspace ·
IPC · storage/filesystem · display · input · networking · native apps · settings ·
app lifecycle · AI integration (where supported) · OTA/recovery · reboot.

## Named targets (audit #4)

riscv64 PLIC context addressing/UART interrupts/trap entry-exit/multi-hart;
aarch64 display/input routing + screendump race; browser TLS trust anchors;
Android MotionEvent (userspace); Agent Store lifecycle; EmbeddingGemma retrieval;
Whisper vocabulary; Device Studio pointer-delivery acknowledgement; QEMU framebuffer/
screendump. For each: PRESENT / MITIGATED / VERIFIED-GOOD / UNCLEAR with file:line.

## Verified-now (evidence on record)

- x86_64: boot PASS 100%.
- aarch64: OTA verifier ALL PASS; committed boot 26c self-test + launcher online.
- riscv64: boots clean (no panic) with gate compiled in; no behavioural gate
  self-test (documented limitation).

## Pending

- Audit #4 will fill the matrix and the named-target statuses with real evidence.
