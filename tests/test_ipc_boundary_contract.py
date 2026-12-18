# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECURE = (ROOT / "kernel/src/ipc/secure_channel.rs").read_text(encoding="utf-8")
SHM = (ROOT / "kernel/src/ipc/shm_pipe.rs").read_text(encoding="utf-8")


def must(text: str, needle: str, label: str) -> None:
    assert needle in text, f"missing {label}: {needle}"


def main() -> None:
    must(SECURE, "pub const MAX_IPC_PAYLOAD: usize = 64;", "secure IPC payload bound")
    must(SECURE, "frame.payload_len as usize > self::MAX_IPC_PAYLOAD", "incoming frame length validation")
    must(SECURE, "return Err(SecureIpcError::PayloadTooLarge);", "oversized secure frame rejection")
    must(SECURE, "pub fn cleanup_task(&mut self, task_id: TaskId) -> usize", "secure session cleanup")
    must(SECURE, "session.client_task != task_id && session.server_task != task_id", "secure session ownership cleanup")

    must(SHM, "if idx >= self.pipes.len()", "transfer/receive pipe index validation")
    must(SHM, "let idx = pipe_id as usize;", "bounded pipe index conversion")
    must(SHM, "return Err(ShmError::PipeNotFound);", "invalid pipe rejection")
    must(SHM, "if idx >= self.pipes.len() {\n            return None;", "stats pipe index validation")

    # WHY a channel that still carries an answer may not be reclaimed: the
    # producer writes the answer and THEN announces it with a notice naming the
    # channel and its length, and the consumer drains it when it reads that
    # notice. Emptying the ring on the next request handed the consumer the
    # NEXT answer under the PREVIOUS answer's notice -- and two answers of the
    # same length and the same status were indistinguishable on the wire, so
    # they swapped places with nothing to show that they had. A channel is
    # reclaimed once it has been drained, which is exactly when the bytes left
    # in it belong to a turn that has ended.
    must(SHM, "PipeBusy", "the busy-channel refusal has its own named error")
    must(SHM, "if !pipe.is_empty() {\n                    return Err(ShmError::PipeBusy);",
         "a channel carrying an undrained answer is refused, not emptied")
    must(SHM, "a_pair_reclaims_its_channel_only_after_the_answer_was_drained",
         "the reclaim rule has a regression test")
    must(SHM, "a_second_answer_never_lands_on_the_channel_of_an_undrained_one",
         "two answers in flight take two channels")

    assert "let idx = (pipe_id as usize) % self.pipes.len();" not in SHM, "pipe APIs must not alias invalid IDs through modulo"
    IPC = (ROOT / "kernel/src/ipc/mod.rs").read_text(encoding="utf-8")
    must(IPC, "SECURE_IPC.lock().cleanup_task(task_id);", "secure IPC task cleanup wiring")
    print("IPC boundary contract: PASS")


if __name__ == "__main__":
    main()
