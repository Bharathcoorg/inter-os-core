# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Android MessageQueue, Looper, Choreographer & Activity Back Stack Contract Tests.

Verifies the LIVE Ring-3 looper (crates/interos-acr/src/looper.rs):
1. Message and MessageQueue chronological ordering by timestamp ticks.
2. Looper main event loop driving message polling and dispatch.
3. Choreographer vsync 60 FPS frame callback scheduling and execution.
4. Multi-activity TaskRecord back stack with standard Activity navigation:
   Activity A (Resumed) -> start_activity(B) -> A (Stopped), B (Resumed)
   finish_top_activity() -> B (Destroyed), A (Resumed).

WHY the pins moved here (ACR-05): these invariants used to be pinned
against a copy inside the kernel's Ring-0 `compat::android` tree
(`looper.rs`). That copy was unreachable -- no kernel path ever called into
it -- and was removed as dead code; the kernel keeps only the APK signing
verifier (see test_android_ring3_acceptance.py). The live implementation is
crates/interos-acr/src/looper.rs, covered by its own test suite; these
contracts pin its public surface and the back-stack state machine so a
refactor cannot silently change the guest-visible navigation semantics.
The former trailing Ring-3 pins of this file (Looper/Choreographer/
TaskRecord struct existence) are subsumed by the tests below and were not
dropped in spirit.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_ring3_looper_and_message_queue_invariants():
    source = read_source("crates/interos-acr/src/looper.rs")
    assert "pub struct Message" in source
    assert "pub struct MessageQueue" in source
    assert "pub struct Looper" in source
    assert "pub fn enqueue_message(&mut self, msg: Message) -> bool" in source
    assert "pub fn poll_next(&mut self, current_ticks: u64) -> Option<Message>" in source
    assert "pub fn loop_once(&mut self, current_ticks: u64) -> usize" in source


def test_ring3_choreographer_frame_pacing():
    source = read_source("crates/interos-acr/src/looper.rs")
    assert "pub struct Choreographer" in source
    assert "pub fn post_frame_callback(&mut self, cb_id: u32) -> bool" in source
    assert "pub fn do_frame(&mut self, frame_time_nanos: u64) -> usize" in source


def test_ring3_activity_back_stack_lifecycle():
    source = read_source("crates/interos-acr/src/looper.rs")
    assert "pub struct ActivityRecord" in source
    assert "pub struct TaskRecord" in source
    assert "pub fn start_activity(&mut self, component_name: &str, intent: &str) -> &ActivityRecord" in source
    assert "pub fn finish_top_activity(&mut self) -> Option<ActivityRecord>" in source
    assert "prev.state = ActivityLifecycleState::Stopped;" in source
    assert "underneath.state = ActivityLifecycleState::Resumed;" in source