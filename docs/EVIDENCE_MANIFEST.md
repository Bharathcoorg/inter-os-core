# Runtime Evidence Manifest

Runtime logs live under `target/verify/` and are gitignored, so a fresh clone
does not inherit them. This manifest records the commit, date, command and
result line for the evidence that existed, so the release checklist can see
what was actually demonstrated and how to reproduce it. Reproduce by re-running
the command at the recorded commit. Nothing here claims more than the recorded
run showed; a missing prerequisite is reported BLOCKED (exit 2), never as a
pass.

Platform truth: rows are filled only from runs actually executed in this
repository. Logs are recorded by their PASS/FAIL line as printed by the tool.

| Date (UTC) | Commit | Command | Result | Log (gitignored path) |
|---|---|---|---|---|
| 2026-12-20 | e8f8fc0f | `python tests/run_all_contracts.py` | 2033/2033 passed, 0 failed; runner floor OK; 2061 accounted (169 framework suites + 28 script contracts) | `target/verify/contracts-run.txt` |
| 2026-12-20 | 19f07695 | `python tests/run_all_contracts.py` | 2033/2033 passed, 0 failed; runner floor OK; 2061 accounted (gate test 17/17) — K4 + audit-#3 tooling tree | — |
| 2026-12-20 | 19f07695 | `cargo test --manifest-path kernel/Cargo.toml` | 1385 passed, 0 failed, 1 ignored (incl. 2 new K4 WASM accounting/delta tests) | — |
| 2026-12-20 | 19f07695 | `cargo check --workspace` | exit 0 (pre-existing `ota-qemu-tool` dead_code warning only) | — |
| 2026-12-20 | 19f07695 | `cargo test -p ota-qemu-tool` | 3 passed, 0 failed | — |
| 2026-12-20 | ca20cea1 | `cargo test -p agent_store` | 23 passed, 0 failed (7 new: version parse/compare, code mapping, newer-staged rules, message/log content, layout invariants, tap open/cancel, card render) | — |
| 2026-12-20 | ca20cea1 | `cargo build -p agent_store --target x86_64-unknown-none` | exit 0 | — |
| 2026-12-20 | ca20cea1 | `python tests/run_all_contracts.py` | 2033/2033 passed, 0 failed; runner floor OK; 2061 accounted (C5 tree) | — |
| 2026-12-20 | ca20cea1 | `python tests/test_interactive_lifecycle.py` | PASS (exit 0) — op 18 Agent Store: launched by host bridge, "Switch to the Library tab" verified, exited on home; full lifecycle PASSED | `target/test_agent_store_library_tab.ppm` |
| 2026-12-20 | 4145661e | `python tests/verify_agent_store_uninstall.py` | PASS (exit 0) — first-party uninstall refusal: detected first row (org.interos.settings), card opened, Uninstall surfaced `REFUSED_PERMISSION` (-1) with the id, re-open showed the row still installed (no optimistic removal) | `target/verify_agent_store_uninstall/serial.txt` |
| 2026-12-20 | bbb136ee,f61f708b | `python tests/verify_agent_store_update_uninstall.py` | PASS (exit 0) — signed v1.0.0 installed from Discover, updated to v2.0.0 via the 3-button Update card (kernel installed v2, app logged OK), downgrade refused (still v2.0.0), uninstall succeeded (kernel + app log + registry + row gone); 15/15 checks | `target/verify_agent_store_update_uninstall/serial.txt` |
| 2026-12-21 | abbab57f,38bd94f3 | `python tests/verify_agent_store_negative_arch.py` | PASS (exit 0) — 9/9: an aarch64 package is refused by arch on direct commit and staging on the debug image and is absent from STUDIO_PKG_LIST; the production image refuses RAPP_COMMIT and RAPP_UNINSTALL by name and still answers STUDIO_PKG_LIST | `target/verify_agent_store_negative_arch/serial_debug.txt`, `serial_production.txt` |
| 2026-12-21 | aa650e53 | `cargo test --manifest-path kernel/Cargo.toml` | 1393 passed, 0 failed, 1 ignored (incl. spill-survival, metadata-overflow, integrity no-latch/recovery, unlink-accumulation) | `target/full_after_accumulation_test.log` |
| 2026-12-21 | aa650e53 | `python tests/run_all_contracts.py` | 2034/2034 passed, 0 failed; 28 script contracts; runner floor OK; 2062 accounted | `target/full_contracts_snapshot_fix.log` |
| 2026-12-21 | aa650e53 | `cargo check --workspace` | exit 0 | `target/check_ws_after_fix.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `cargo test --manifest-path kernel/Cargo.toml` | 1412 passed, 0 failed, 1 ignored (incl. 13 registry authority/floor/zero-signer tests, 2 VFS spill/rollback tests, 1 capability predicate, 2 verify-path negatives) | `target/full_kernel_after_registry.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `python tests/run_all_contracts.py` | 2034/2034 passed, 0 failed; 28 script contracts; runner floor OK; 2062 accounted | `target/final_contracts2.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `cargo check --workspace` / `cargo test --workspace` | exit 0 / exit 0 | `target/final_check_ws.log`, `target/final_test_ws.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | dev-CP build + `python tests/test_persistence.py` (INTEROS_KERNEL_IMAGE=dev control-plane image) | PASS: 3 independent QEMU sessions, byte-for-byte restore, multi-generation update, traversal/ambient negatives rejected, final FSCK CLEAN. Development control-plane image only (WRITE_FILE/FSCK/SHUTDOWN are compiled out of production). | `target/persistence_devcp_final2.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `python tools/interos.py build demo` + `python tests/verify_x86_boot.py` | PASS: real QEMU boot on the freshly rebuilt production image (not stale) | `target/boot_final3.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `python tests/verify_agent_store_update_uninstall.py` | PASS: signed v1→v2 update via the 3-button card, downgrade refused (still v2), uninstall success; 15/15 | `target/journey_final3.log` |
| 2026-12-21 | 06ce7e0d,c2e3122b,5814a588 | `python tests/verify_agent_store_uninstall.py` | PASS: first-party uninstall refusal (REFUSED_PERMISSION), row persists, no optimistic removal | `target/refusal_final3.log` |

Known residuals recorded in the commit bodies (not claimed fixed): registry
`MAX_FLOORS=64` drops the oldest floor when full; floors are keyed by
`package_id` across kinds; legacy PRG1-5 entries restore with empty authority
(authority-changing update refused until reinstall, fail closed);
`AuthorityExpansion` surfaces to userspace as `DeviceError` (no specific
sentence yet); a PRG6 image without a floor section restores with zero floors
(compatible with the pre-floor layout). VFS: a crash between publish and
payload release orphans unreferenced spill bytes (no directory walk/GC in this
change). Stage-swap: apps cannot write `/packages` (`enforce_app_path` denies
writes there), so the app-level swap is not reachable; a privileged service
could still rebind staged bytes, which the generation split narrows but does
not eliminate. F2's Agent Store grant is scoped to the package-manager
capability, not a blob-read capability (audit F2 was withdrawn on re-check).

## Boot gate (real QEMU)

`python tools/interos.py runtime-smoke` runs a real boot via
`tests/verify_x86_boot.py` and reports its exit code unchanged (0 pass,
1 fail, 2 blocked). Recorded rows below are genuine boots at the recorded
commit; the raw serial console is `target/x86_boot.log` (gitignored).

| Date (UTC) | Commit | Command | Result | Log (gitignored path) |
|---|---|---|---|---|
| 2026-12-20 | 5dc88810 | `python tools/interos.py runtime-smoke` | PASS (exit 0) — `[SUCCESS] x86_64 QEMU boot verification PASSED (100%)`, incl. `[OK] Unlock to Home (swipe)`; demo rebuilt first (`build demo` exit 0) | `target/x86_boot.log` |

## Reproducing

- `python tools/interos.py runtime-smoke` — quick boot gate (default x86_64).
- `python tools/interos.py test --target qemu` — full runtime battery.
- `python tests/run_all_contracts.py` — full contract suite (static + runtime
  suites; runtime suites are skipped by default and have their own verifiers).