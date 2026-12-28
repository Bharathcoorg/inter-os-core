# InterOS Feature Completion Matrix

> **Dated snapshot (2026-12-20, HEAD `39df9810`).** Verify every claim below against current source before relying on it.

Status: **BASELINE** — to be populated from Batch 1 audit #3 (apps/services/disabled
features) and #4 (AI/Android/browser targets). Do not count an app complete merely
because it launches (work order Part 6).

Branch: `master` · HEAD: `39df9810` · Date: 2026-12-20

---

## Purpose

Every major product feature with implementation status, runtime integration, tests,
architecture coverage, evidence, and remaining work — using the §1.1 status
vocabulary. No invented percentages; completion from explicit acceptance criteria.

## Format

Each row: Feature | Status | Integration | Test | Evidence (file/log) | Remaining work.

## App set

17 native applications after webview_demo removal (`db501d98`/`aca4249b`):
launcher, settings, files, notes, calculator, clock, calendar, contacts, messaging
(if supported), media/gallery, camera (if QEMU supports), terminal/dev tools, system
monitor, package manager, agent/AI interface, device management, and the remaining
crate in the manifest. (Exact list to be confirmed against the manifest by audit #3.)

## Verified-now (evidence on record)

- All 35 Ring-3 binaries build/verify for all 3 arches (`build demo` SUCCESS);
  34 kernel-embedded images ET_EXEC.
- Full contract suite 2027/2027; `interos.py contracts` 25/25 + 3/3.

## Pending

- Audit #3 will produce the per-app UI/backend/storage/IPC/permissions/lifecycle
  evidence and flag any disabled-but-present or placeholder-screen feature.
- Audit #4 will cover AI/companion, Agent Store, browser, and Android rows.
