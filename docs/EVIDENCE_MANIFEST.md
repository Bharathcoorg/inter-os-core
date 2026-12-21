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