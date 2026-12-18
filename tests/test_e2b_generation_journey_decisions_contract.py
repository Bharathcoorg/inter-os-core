# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The guest-generation journey's decisions, tested without a guest.

WHAT THIS FILE IS FOR: `tests/verify_e2b_guest_generation.py` drives a real
QEMU guest and decides whether the device's answer is the host reference's
answer. That decision is the whole claim of the acceptance, and until now it
was only ever exercised against a guest that really produced the reference
answer -- so the branches that REJECT a wrong answer had no committed test, and
a change that made the journey accept anything would have passed the one run
that existed.

WHAT THIS FILE DOES: it drives the journey's own `main()` with a Studio that
answers from a script, and it holds the journey to the behaviour the claim
needs:

- the reference answer, reported as the six cumulative commitments the guest
  actually printed, passes;
- an answer that commits to something else is rejected;
- an empty answer is rejected;
- an answer with no commitment at all is rejected;
- a device that reported the whole sentence in one token is rejected, because
  the host reference produced it in six tokens and a commitment alone does not
  say which token sequence produced it;
- a device whose second token commits to the wrong prefix is rejected, even
  when its sixth token commits to the whole reference answer;
- a device that refuses the prompt is rejected;
- a device that never says the run ended is rejected;
- a device whose composer did not change after typing is rejected;
- a device whose drawer did not close back to the launcher is rejected;
- a token line from an earlier generation is ignored, because the run's
  boundary is the device's receipt of THIS run's query.

WHY THE CUMULATIVE COMMITMENTS ARE COMPUTED HERE AND NOT COPIED: they are the
SHA-256 of the prefixes of the reference text that the guest's own log shows
it produced -- one byte, then four more, and so on. The last one is the
reference digest itself, and the test checks that, so the pair cannot drift
apart the way a hand-typed digest would. The journey keeps the same numbers in
the same place, and this file checks the journey's own constants against the
text rather than restating them.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import verify_e2b_guest_generation as journey  # noqa: E402

LAUNCHER = "org.interos.launcher"


def reference_commitments():
    """The cumulative commitments of the reference answer, one per token."""
    text = journey.HOST_REFERENCE_TEXT.encode("utf-8")
    commitments = []
    offset = 0
    for count in journey.HOST_REFERENCE_TOKEN_BYTES:
        offset += count
        commitments.append(hashlib.sha256(text[:offset]).hexdigest())
    return commitments


def token_line(index, digest, count=None):
    """The line the guest prints for one generated token."""
    if count is None:
        byte_counts = journey.HOST_REFERENCE_TOKEN_BYTES
        count = byte_counts[index - 1] if 1 <= index <= len(byte_counts) else 1
    return (
        f"[aid] transformer: token {index} is generated: [redacted; "
        f"{count} bytes; answer digest sha256:{digest}]"
    )


class FakeClock:
    """A clock that jumps forward, so the journey's waits end at once.

    WHY the clock is replaced and not only the sleeping: the journey's waits
    are bounded by real time, and the branch that checks whether the device
    ended the run waits five minutes on purpose. A test that has to wait five
    minutes to see a refusal is a test nobody runs.

    WHY `sleep` moves the clock and `time` does not: the journey's waits are
    loops that sleep between polls, so the elapsed time of a wait is the sum
    of its sleeps. A clock that advanced on every reading would make a wait
    end before it had polled at all, and the tests would prove nothing about
    the journey's timing.
    """

    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += float(seconds)


class ScriptedStudio:
    """A Studio that answers from a script.

    WHY this is not a mock of the journey: it stands in for the device's
    console, and the journey's own code -- its waits, its comparisons and its
    refusals -- runs unchanged against it.
    """

    def __init__(
        self,
        token_lines,
        finish=True,
        cancel=True,
        already_unlocked=False,
        stale_lines=(),
        same_batch=False,
        refusal=None,
        composer_unchanged=False,
        composer_missing=False,
        drawer_foreground=LAUNCHER,
    ):
        self.seen = []
        self.cursor = 0
        self.pending = []
        self.scheduled = []
        self.token_lines = list(token_lines)
        self.finish = finish
        self.cancel = cancel
        self.already_unlocked = already_unlocked
        self.stale_lines = list(stale_lines)
        self.same_batch = same_batch
        self.refusal = refusal
        self.composer_unchanged = composer_unchanged
        self.composer_missing = composer_missing
        self.drawer_foreground = drawer_foreground
        self.sent = False
        self.composer_reads = 0
        self.foreground = LAUNCHER
        self.drawer_open = False

    def start_reading(self):
        """The journey calls this before it touches anything."""

    def poll(self):
        # WHY the scheduled lines arrive on the NEXT poll: the guest prints
        # the service's receipt of the query first and its tokens afterwards,
        # and a device that printed them all at once would let the journey
        # collect the tokens in the wait for the receipt instead of in the
        # wait for the answer. The same-batch case is kept as a separate
        # option because the real console CAN deliver them together, and the
        # journey has to survive that.
        if self.scheduled:
            self.pending.extend(self.scheduled)
            self.scheduled = []
        lines = list(self.pending)
        self.pending.clear()
        self.seen.extend(lines)
        self.cursor += len(lines)
        return lines

    def write(self, command):
        """Answers the console the way the guest answers it."""
        if command == "STUDIO_PKG_LIST":
            self.pending.append(f"[STUDIO_PKG] id={self.foreground} state=active")
            self.pending.append("[STUDIO_PKG] END")
        elif command.startswith("SWIPE"):
            if self.already_unlocked:
                # A device that was already unlocked opens its drawer instead.
                self.pending.append("[LAUNCHER] App Drawer opened via upward swipe gesture.")
                self.drawer_open = True
            else:
                self.pending.append(
                    "[LAUNCHER] Device unlocked via swipe/slide gesture. Home surface rendered."
                )
        elif command == "TAP 590 1110":
            self.pending.append("[LAUNCHER] App Drawer opened via Apps dock tile tap.")
            self.drawer_open = True
        elif command == "TAP 48 80":
            # The app bar's back control: the drawer closes and the launcher
            # comes back to the front.
            self.drawer_open = False
            self.foreground = self.drawer_foreground
        elif command == "TAP 146 988":
            self.foreground = "org.interos.agentmanager"
            self.pending.append("[AGENT_MGR (Ring 3)] Agent Manager online.")
        elif command == "TAP 645 142":
            self.pending.append("[AGENT_MGR] Tab switched to Chat.")
        elif command == "TAP 300 970" or command == "TAP 300 1246":
            self.pending.append("[AGENT_MGR] Composer field focused.")
        elif command == "TAP 645 1388":
            if not self.sent:
                self.sent = True
                # A reused guest may still be finishing an earlier run; its
                # token lines land before this run's query is received.
                self.pending.extend(self.stale_lines)
                self.pending.append(journey.RECEIPT_MARKER)
                later = list(self.token_lines)
                if self.refusal is not None:
                    later.append(self.refusal)
                if self.finish:
                    later.append(journey.FINISH_MARKER)
                if self.same_batch:
                    self.pending.extend(later)
                else:
                    self.scheduled = later
            elif self.cancel:
                self.pending.append(journey.CANCEL_MARKER)

    def frame(self, path):
        """The journey saves screenshots; this device has none to give."""
        raise OSError("this scripted Studio has no scanout")

    def composer_region(self):
        """The composer's own band, before and after the prompt was typed."""
        self.composer_reads += 1
        if self.composer_missing:
            return None
        if self.composer_unchanged:
            return b"composer"
        return f"composer-{self.composer_reads}".encode("utf-8")


def run_journey(studio):
    """Runs the journey against a scripted Studio, with the waits made instant.

    WHY the clock is replaced: the journey's waits are the device's pace, and a
    scripted device answers at once. The decisions under test do not depend on
    wall-clock time.
    """
    original_clock = journey.time
    journey.time = FakeClock()
    try:
        return journey.main(studio=studio)
    finally:
        journey.time = original_clock


def reference_lines():
    """The six lines the guest prints for the reference answer."""
    commitments = reference_commitments()
    return [token_line(index + 1, digest) for index, digest in enumerate(commitments)]


def expect_rejection(studio, phrase):
    """Runs the journey and insists it refused, for the stated reason."""
    try:
        run_journey(studio)
    except AssertionError as error:
        assert phrase in str(error), str(error)
        return str(error)
    raise AssertionError("the journey accepted a device it should have refused")


def test_the_reference_answer_passes_the_journey():
    commitments = reference_commitments()
    assert commitments[-1] == journey.HOST_REFERENCE_DIGEST, (
        "the reference text and the reference digest the journey checks against disagree, "
        "so one of them was typed by hand"
    )
    assert reference_commitments() == journey.HOST_REFERENCE_COMMITMENTS, (
        "the journey's own commitment chain does not match the chain this test computes "
        "from the reference text, so the two have drifted apart"
    )
    assert run_journey(ScriptedStudio(reference_lines(), finish=False, cancel=True)) == 0


def test_the_reference_answer_passes_when_the_console_delivers_a_batch():
    """The receipt and the tokens can arrive in the same poll."""
    assert run_journey(
        ScriptedStudio(reference_lines(), finish=False, cancel=True, same_batch=True)
    ) == 0


def test_an_answer_that_commits_to_something_else_is_rejected():
    wrong = hashlib.sha256(b"! How are you doing tomorrow").hexdigest()
    lines = [token_line(index + 1, wrong) for index in range(len(reference_commitments()))]
    expect_rejection(ScriptedStudio(lines), "differs from the host reference")


def test_an_empty_answer_is_rejected():
    empty = hashlib.sha256(b"").hexdigest()
    lines = [token_line(index + 1, empty) for index in range(len(reference_commitments()))]
    expect_rejection(ScriptedStudio(lines), "differs from the host reference")


def test_an_answer_with_no_commitment_is_rejected():
    lines = [
        f"[aid] transformer: token {index + 1} is generated: [redacted; "
        f"{journey.HOST_REFERENCE_TOKEN_BYTES[index]} bytes]"
        for index in range(len(journey.HOST_REFERENCE_TOKEN_BYTES))
    ]
    expect_rejection(ScriptedStudio(lines), "reported no answer digest")


def test_the_whole_answer_in_one_token_is_rejected():
    """A commitment says which answer, not which token sequence produced it."""
    commitments = reference_commitments()
    expect_rejection(
        ScriptedStudio([token_line(1, commitments[-1])]), "same token sequence"
    )


def test_a_wrong_prefix_commitment_is_rejected():
    """The sixth token's digest is not enough when the first five differ."""
    commitments = reference_commitments()
    lines = list(reference_lines())
    lines[1] = token_line(2, commitments[0], count=4)
    expect_rejection(ScriptedStudio(lines), "differs from the host reference")


def test_a_token_that_arrives_out_of_order_is_rejected():
    """The guest's own token numbers have to be 1, 2, 3 ..."""
    commitments = reference_commitments()
    lines = list(reference_lines())
    # The device numbers its first token 7: the run's own numbering is wrong,
    # even though the bytes and the commitment are the reference's.
    lines[0] = token_line(7, commitments[0], count=1)
    expect_rejection(ScriptedStudio(lines), "same token sequence")


def test_a_device_that_refuses_the_prompt_is_rejected():
    expect_rejection(
        ScriptedStudio(reference_lines(), refusal="[aid] Generation refused: model not trusted"),
        "refused the prompt",
    )


def test_a_device_that_does_not_report_a_cancellation_is_rejected():
    expect_rejection(
        ScriptedStudio(reference_lines(), finish=False, cancel=False), "did not report"
    )


def test_a_run_that_finishes_on_its_own_needs_no_cancellation():
    """A run that ended by itself says so, and that is an end too."""
    assert run_journey(ScriptedStudio(reference_lines(), finish=True, cancel=False)) == 0


def test_a_device_that_is_already_unlocked_is_handled():
    assert run_journey(
        ScriptedStudio(reference_lines(), finish=False, cancel=True, already_unlocked=True)
    ) == 0


def test_a_drawer_that_does_not_close_back_to_the_launcher_is_rejected():
    expect_rejection(
        ScriptedStudio(
            reference_lines(),
            finish=False,
            cancel=True,
            already_unlocked=True,
            drawer_foreground="org.interos.settings",
        ),
        "drawer did not close back to the launcher",
    )


def test_an_unchanged_composer_is_rejected():
    expect_rejection(
        ScriptedStudio(reference_lines(), finish=False, cancel=True, composer_unchanged=True),
        "composer is unchanged after typing",
    )


def test_a_token_from_an_earlier_generation_is_ignored():
    """The run's boundary is the device's receipt of THIS run's query."""
    stale = token_line(1, reference_commitments()[0])
    assert run_journey(
        ScriptedStudio(
            reference_lines(), finish=False, cancel=True, stale_lines=(stale,)
        )
    ) == 0
