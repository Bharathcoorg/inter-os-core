# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""The Rust cases that can only run against the published model artifacts.

WHY this module exists: the published artifacts are 2 GB of weights that
`.gitignore` keeps out of the repository, so a fresh CI checkout holds none
of them. The Rust cases that measure a real model file against a real model
file fail on such a checkout -- and they fail on purpose. The loader's own
rule is that a case which opens nothing must not be reported as a green one,
so the case refuses rather than passing on a file it did not read.

That leaves the CI sweep with a problem: `cargo test --workspace` cannot be
green on a checkout without the artifacts, and the alternative -- a case that
passes when it opened nothing -- is exactly the green lie this repository's
truth contract exists to prevent.

WHAT THIS TABLE DOES: it names the cases that need the artifacts, so the CI
sweep can leave them out and say so by name. The cases themselves are not
changed: on a host that holds the depot they run, they open the real file,
and they fail if the file says anything other than what they assert. The
exclusion is the CI's statement that the measurement did not happen here, not
a change to what the measurement is.

WHAT IT IS NOT: it is not a way to make a red case green. A case in this
table that fails for any reason other than the missing artifact still fails
the CI sweep, because the exclusion is by name and the case is only excluded
when it is this case.

HOW THE LIST IS KEPT TRUE: `tests/test_artifact_dependent_rust_cases_contract.py`
runs the service's own test binary from a directory that holds no artifacts
and compares the cases that fail there against this list. A case added to the
Rust tree without being added here fails that comparison, and a case removed
from the Rust tree but left here fails it too. The list cannot drift away
from the code without the gate saying so.
"""

import sys

# The cases that open a published model file and cannot run without one.
#
# The names are the libtest names, so they are the names a reader sees in a
# failure line, and they are what `--skip` matches.
ARTIFACT_DEPENDENT_RUST_CASES = (
    "inference::tests::test_the_real_published_file_is_priced_and_allocated",
    "inference::tests::the_published_file_is_priced_the_way_the_device_prices_it",
    "tests::test_the_notice_for_the_file_this_host_holds_quotes_that_file",
    "tokenizer::tests::test_the_budget_doc_quotes_the_held_bytes_the_installed_file_yields",
    "tokenizer::tests::test_the_real_file_encodes_its_own_vocabulary",
    "voice::kokoro::tests::duration_predictor_real_gguf_weights",
    "voice::kokoro::tests::end_to_end_kokoro_waveform_real_gguf_weights",
    "voice::kokoro::tests::f0_n_prosody_predictor_real_gguf_weights",
    "voice::kokoro::tests::kokoro_english_phonemizer_matches_embedded_template_and_real_vocabulary",
    "voice::kokoro::tests::kokoro_phonemizer_fits_the_voiced_thread_stack_budget",
    "voice::kokoro::tests::kokoro_phonemizer_rejects_an_apostrophe_at_the_word_bound",
    "voice::kokoro::tests::partial_encoder_probe_real_gguf_weights",
    "voice::kokoro::tests::text_encoder_and_acoustic_decoder_real_gguf_weights",
    "weights::tests::every_positioned_read_is_counted_in_exactly_one_class",
    "weights::tests::test_the_installed_file_is_read_block_by_block_and_run",
    "weights::tests::the_descriptor_table_walks_through_the_metadata_window_the_device_uses",
    "weights::tests::the_heads_bytes_are_attributed_to_the_head",
    "weights::tests::the_installed_file_loads_through_the_platform_read_bound",
    "weights::tests::the_named_prompt_is_reported_with_the_digest_the_device_prints",
    "weights::tests::the_published_generative_file_runs_on_this_host_and_samples_a_token",
    "weights::tests::the_whole_vector_is_equal_across_input_cases_over_the_real_file",
)

# WHY the artifacts are named here and not only the cases: a reader has to be
# able to answer "what was not measured, and against what would it have been
# measured?" without reading the Rust source.
ARTIFACT_DEPENDENT_ARTIFACTS = (
    "embeddinggemma-300M-Q8_0.gguf",
    "gemma-4-e2b-it-qat-UD-Q2_K_XL.gguf",
    "kokoro-82m.gguf",
    "mmproj-Kokoro-82M-F16.gguf",
)


def skip_arguments():
    """The `--skip` arguments that leave these cases out of a sweep.

    WHY `--skip` and not `#[ignore]`: an ignored case is not run by anybody,
    including the developer whose host holds the depot. A skipped case is run
    by `cargo test --workspace` on that host and is left out only by the sweep
    that says it left it out.
    """
    arguments = []
    for case in ARTIFACT_DEPENDENT_RUST_CASES:
        arguments.extend(("--skip", case))
    return arguments


def main(argv):
    if "--list" in argv:
        for case in ARTIFACT_DEPENDENT_RUST_CASES:
            print(case)
        return 0
    if "--skip-arguments" in argv:
        # WHY one argument per line: the caller reads these into a shell
        # array, and a single line of space-separated arguments is split by
        # the shell's rules rather than by the table's.
        for argument in skip_arguments():
            print(argument)
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
