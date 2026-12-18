# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Source contracts for the hybrid signature envelope and its secret-lifetime guards.

WHY THESE ARE SOURCE CONTRACTS: the properties pinned here are structural, and a
behavioural test cannot see them. A parser that skipped one bounds check on one
branch would still answer every call the Rust tests make, and a policy that let
the artifact pick its own required set would still verify a well-formed envelope.
Reading the implementation is the only way to show the check is still there.

Set `PQC_SOURCE_ROOT` to run the same assertions against a copy of the tree.
"""

import os
import re
from pathlib import Path

SOURCE_ROOT = Path(os.environ.get("PQC_SOURCE_ROOT", Path(__file__).resolve().parents[1]))

ENVELOPE = "crates/interos-pqc/src/envelope.rs"
ZEROIZE = "crates/interos-pqc/src/zeroize.rs"
MLDSA = "crates/interos-pqc/src/mldsa.rs"
MLKEM = "crates/interos-pqc/src/mlkem.rs"
KERNEL_SEAM = "kernel/src/crypto/signature_envelope.rs"
CRYPTO_DOC = "docs/CRYPTOGRAPHY_ARCHITECTURE.md"


def _read(relpath: str) -> str:
    path = SOURCE_ROOT / relpath
    assert path.is_file(), f"the source file {relpath} must exist"
    return path.read_text(encoding="utf-8")


def _item(source: str, pattern: str) -> str:
    """The first brace-free, indentation-delimited item matching `pattern`."""
    match = re.search(pattern, source, flags=re.S)
    assert match, f"the implementation does not contain {pattern!r}"
    return match.group(0)


def _code_only(source: str) -> str:
    """The source without comments, so a rule stated in a comment is not mistaken
    for the rule the code follows."""
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def _before(body: str, first: str, second: str) -> None:
    assert first in body, f"the implementation no longer contains {first!r}"
    assert second in body, f"the implementation no longer contains {second!r}"
    assert body.index(first) < body.index(second), (
        f"{first!r} must run before {second!r}: the order of these checks is the contract"
    )


def test_the_parser_validates_the_fixed_header_before_it_reads_any_length() -> None:
    """The version, the flags and the count decide whether the rest of the bytes are
    an envelope at all, so they are checked before the entry loop runs and before
    any length field is used to index the buffer."""
    body = _item(_read(ENVELOPE), r"\n    pub fn parse\(bytes: &\[u8\]\)[\s\S]*?\n    \}\n")

    _before(body, "bytes.len() < ENVELOPE_HEADER_LEN", "bytes[..4] != ENVELOPE_MAGIC")
    _before(body, "version != ENVELOPE_VERSION", "let mut cursor")
    _before(body, "flags != 0", "let mut cursor")
    _before(body, "count == 0 || count > MAX_SIGNATURES", "for _ in 0..count")

    # A truncated entry header is refused before the key identifier is copied.
    _before(body, "entry_hdr_end > bytes.len()", "key_id.copy_from_slice")
    # And the declared signature length is bounded and bounds-checked before the
    # signature bytes are copied out of the caller's buffer.
    _before(body, "signature_len == 0", ".to_vec()")
    _before(body, "signature_len > MAX_SIGNATURE_LEN", ".to_vec()")
    _before(body, "sig_end > bytes.len()", "bytes[cursor..sig_end].to_vec()")
    # An algorithm this implementation does not know never reaches the copy.
    _before(body, "SignatureAlgorithm::from_id(", ".to_vec()")

    # Bytes past the last signature are a refusal, not something to ignore.
    assert "cursor != bytes.len()" in body
    assert "SignatureError::TrailingBytes" in body

    # An identifier this implementation does not define is refused, not defaulted
    # to a scheme it does know: a defaulted identifier is an algorithm confusion.
    envelope = _read(ENVELOPE)
    decoder = _item(envelope, r"pub const fn from_id\(id: u16\) -> Option<Self> \{[\s\S]*?\n    \}\n")
    assert "_ => None" in decoder


def test_the_writer_refuses_an_envelope_the_format_cannot_carry() -> None:
    """The algorithm count and every signature length are fixed-width fields, so a
    writer that cast them instead of checking them would emit bytes that no longer
    describe the envelope it holds. The writer must refuse, and the reader must
    refuse an oversized envelope before it walks the bytes."""
    envelope = _read(ENVELOPE)

    writer = _item(
        envelope,
        r"\n    pub fn to_bytes\(&self\) -> Result<Vec<u8>, SignatureError> \{[\s\S]*?\n    \}\n",
    )
    # The envelope is validated before a single byte is written.
    _before(writer, "self.validate()?", "let mut out = Vec::with_capacity")
    # No length is truncated into a field that then means something else.
    assert "as u16" not in writer, "a signature length must not be cast into its field"
    assert "as u8" not in writer, "the algorithm count must not be cast into its field"
    assert "u16::try_from(entry.signature.len())" in writer
    assert "u8::try_from(self.entries.len())" in writer

    message = _item(
        envelope,
        r"\n    pub fn signed_message\(&self\) -> Result<Vec<u8>, SignatureError> \{[\s\S]*?\n    \}\n",
    )
    _before(message, "self.validate()?", "let mut message = Vec::with_capacity")
    assert "as u16" not in message
    assert "as u8" not in message

    # The reader refuses an envelope past the format's own ceiling before it
    # reads the header, so it never walks bytes the format says cannot be there.
    parser = _item(envelope, r"\n    pub fn parse\(bytes: &\[u8\]\)[\s\S]*?\n    \}\n")
    _before(parser, "bytes.len() > MAX_ENVELOPE_BYTES", "bytes[..4] != ENVELOPE_MAGIC")
    assert "SignatureError::EnvelopeTooLarge" in parser

    # The documentation states the same ceiling the constant computes, so the
    # number in the prose cannot drift away from the number in the code.
    doc = _read(CRYPTO_DOC)
    assert "MAX_ENVELOPE_BYTES" in doc
    ceiling = 40 + 4 * (2 + 32 + 2 + 8192)
    assert f"{ceiling:,}".replace(",", " ") in doc, (
        "the documented envelope ceiling must be the ceiling the format computes"
    )


def test_the_policy_verify_loop_covers_every_required_algorithm() -> None:
    """A policy that requires two signatures has to check two signatures. The loop
    runs over the whole required set and nothing inside it can return success."""
    body = _item(
        _read(ENVELOPE),
        r"\n    pub fn verify\([\s\S]*?-> Result<ProtectionReport, SignatureError> \{[\s\S]*?\n    \}\n",
    )

    loops = body.count("for algorithm in algorithm_list(self.required)")
    assert loops >= 2, "the required set must be walked once for presence and once to verify"

    # Every required algorithm must be present before any signature is checked.
    _before(body, "MissingRequiredAlgorithm", "let message = envelope.signed_message()?")

    # The signature check is a single guarded call, not a disjunction that could
    # accept one of the two.
    assert body.count("verifier.verify(") == 1, (
        "each required algorithm goes through the same single guarded verification call"
    )
    assert "break" not in body, "a break inside the loop would leave a required signature unchecked"
    prefix = body[: body.index("Ok(ProtectionReport {")]
    assert "return Ok" not in prefix, (
        "success is only reachable after every required signature has verified"
    )
    assert body.index("Ok(ProtectionReport {") > body.rindex("verifier.verify(")


def test_the_policy_cannot_be_widened_or_narrowed_by_the_artifact() -> None:
    """The policy is a value the verification site constructs. The envelope format
    has no field for one, the struct has no public field, and no constructor reads
    one out of artifact bytes."""
    envelope = _read(ENVELOPE)

    struct = _item(envelope, r"pub struct SignatureEnvelope \{[\s\S]*?\n\}\n")
    for forbidden in ("policy", "required", "allowed", "protection"):
        assert forbidden not in struct.lower(), (
            f"SignatureEnvelope carries a {forbidden} field: the artifact must not decide its own policy"
        )

    policy = _item(envelope, r"pub struct SignaturePolicy \{[\s\S]*?\n\}\n")
    for forbidden in ("pub required", "pub allowed"):
        assert forbidden not in policy, "the policy's sets are private to the verification site"

    for forbidden in (
        r"pub fn from_envelope",
        r"pub fn from_bytes",
        r"pub fn deserialize",
        r"pub fn read_policy",
        r"pub fn set_",
        r"pub fn with_required",
        r"impl From<&SignatureEnvelope>",
        r"impl From<SignatureEnvelope>",
    ):
        assert not re.search(forbidden, envelope), (
            f"{forbidden} would let the artifact supply the policy"
        )

    # Neither writer emits a policy byte, so the signed message covers no policy.
    for writer in (
        r"\n    pub fn to_bytes\(&self\) -> Result<Vec<u8>, SignatureError> \{[\s\S]*?\n    \}\n",
        r"\n    pub fn signed_message\(&self\) -> Result<Vec<u8>, SignatureError> \{[\s\S]*?\n    \}\n",
    ):
        written = _item(envelope, writer)
        assert not re.search(r"policy|required|allowed|protection", written), (
            "the envelope's own bytes must not carry a protection level"
        )


def test_the_policy_verify_loop_never_adds_to_the_devices_own_sets() -> None:
    """The allowed gate is a rejection, and nothing in the verification walk can
    enlarge the required or the permitted set from what the envelope carries."""
    body = _item(
        _read(ENVELOPE),
        r"\n    pub fn verify\([\s\S]*?-> Result<ProtectionReport, SignatureError> \{[\s\S]*?\n    \}\n",
    )
    assert "SignatureError::AlgorithmNotPermitted" in body
    assert "self.required.insert" not in body
    assert "self.allowed.insert" not in body


def test_the_ml_dsa_envelope_verifiers_are_bound_to_the_declared_algorithm() -> None:
    """A relabelled signature must not verify. Each verifier takes its parameters
    from the algorithm it was constructed for and refuses anything else."""
    mldsa = _read(MLDSA)

    for parameter, sign_len, verify in (
        (65, "ML_DSA_65_SIGNATURE_LEN", "ml_dsa_65_verify"),
        (87, "ML_DSA_87_SIGNATURE_LEN", "ml_dsa_87_verify"),
    ):
        body = _item(
            mldsa,
            r"\nimpl crate::envelope::SignatureVerifier for MlDsa"
            + str(parameter)
            + r"Verifier \{[\s\S]*?\n\}\n",
        )
        assert f"algorithm == crate::envelope::SignatureAlgorithm::MlDsa{parameter}" in body, (
            f"the ML-DSA-{parameter} verifier must refuse a signature under another algorithm id"
        )
        assert "key_id == &self.key_id" in body, (
            f"the ML-DSA-{parameter} verifier must refuse a signature for another key id"
        )
        assert f"signature.len() == {sign_len}" in body
        assert verify in body

    # The crypto layer binds its parameters to the parameter set too: a key or a
    # signature of the wrong length is refused before anything is decoded.
    verify_internal = _item(mldsa, r"\nfn verify_internal\([\s\S]*?\n\}\n")
    _before(
        verify_internal,
        "public_key.len() != params.public_key_len || signature.len() != params.signature_len",
        "decode_public_key(",
    )


def test_a_post_quantum_root_filed_under_another_algorithm_is_not_used() -> None:
    """A root stored for ML-DSA-65 is not a root for ML-DSA-87, so the kernel
    refuses to hand it out when the envelope names a different algorithm."""
    seam = _read(KERNEL_SEAM)
    resolver = _item(
        seam,
        r"fn resolve_trusted_pq_key\([\s\S]*?\n    \}\n",
    )
    assert "if root.algorithm != algorithm" in resolver, (
        "a post-quantum root must only serve the algorithm it was installed for"
    )
    # The stored bytes are re-hashed before they are used.
    assert "constant_time_eq_32(&pq_key_id(&root.public_key), key_id)" in resolver


def test_the_downgrade_and_the_early_error_paths_stay_covered_by_rust_tests() -> None:
    """The names of the tests that refuse a downgrade are part of the contract: a
    deleted or renamed case is a weakened policy, not a passing one."""
    envelope = _read(ENVELOPE)
    for name, assertion in (
        (
            "a_missing_post_quantum_signature_is_refused",
            "SignatureError::MissingRequiredAlgorithm",
        ),
        (
            "a_bad_post_quantum_signature_is_refused_even_when_the_classical_one_is_good",
            "SignatureError::SignatureInvalid",
        ),
        (
            "a_bad_classical_signature_is_refused_even_when_the_post_quantum_one_is_good",
            "SignatureError::SignatureInvalid",
        ),
        ("all_required_algorithms_are_present_before_any_signature_is_verified", "calls.get()"),
        ("editing_the_algorithm_list_invalidates_the_signatures", "classical_only()"),
        ("the_artifact_cannot_choose_its_own_policy", "MissingRequiredAlgorithm"),
    ):
        test = _item(envelope, r"\n    fn " + re.escape(name) + r"\(\) \{[\s\S]*?\n    \}\n\n")
        assert assertion in test, f"{name} must still assert {assertion!r}"

    seam = _read(KERNEL_SEAM)
    for name in (
        "policy_for_requires_mldsa65_and_refuses_a_bad_post_quantum_signature",
        "a_hybrid_envelope_verifies_against_installed_roots",
        "an_uninstalled_post_quantum_root_is_refused",
        "a_revoked_post_quantum_root_is_refused",
        "the_artifact_cannot_widen_or_narrow_the_device_policy",
    ):
        assert f"fn {name}(" in seam, f"the kernel test {name} must still exist"


def test_the_wipe_cannot_be_optimized_away_or_escaped() -> None:
    """A wipe that the compiler may drop is not a wipe, and a guard with an escape
    hatch hands the secret a second owner."""
    zeroize = _read(ZEROIZE)
    code = _code_only(zeroize)

    wipe = _item(zeroize, r"impl<T: Zeroize> Zeroize for \[T\] \{[\s\S]*?\n\}\n")
    assert "compiler_fence(Ordering::SeqCst)" in wipe, (
        "a wipe without a compiler fence can be sunk past its scope"
    )
    assert "black_box" in wipe, "a wipe the compiler can prove unused can be removed"

    # Each scalar write is a volatile store, so no plain store can be substituted.
    scalars = _item(zeroize, r"macro_rules! impl_zeroize_scalar \{[\s\S]*?\n\}\n")
    assert "core::ptr::write_volatile(self, 0)" in scalars
    assert "impl_zeroize_scalar!(u8, i16, i32, u32, u64)" in zeroize, (
        "every integer type a polynomial or a digest buffer holds must have a volatile wipe"
    )

    guard = _item(zeroize, r"impl<T: Zeroize> Drop for Zeroizing<T> \{[\s\S]*?\n\}\n")
    assert "self.0.zeroize()" in guard, "the guard must wipe on every scope exit"

    for escape in ("into_inner", "Clone for Zeroizing", "From<Zeroizing", "unwrap"):
        assert not re.search(escape, code), (
            f"{escape} would let a wrapped secret outlive its wipe"
        )


def test_the_secret_callsites_own_their_secrets_with_the_guard() -> None:
    """The guard has to be at the callsite, not merely available: a helper nobody
    calls is not a secret-lifetime audit."""
    mldsa = _read(MLDSA)
    for signature in (
        r"fn expand_s\(seed: &\[u8; 64\], eta: i32, count: usize, base: u16\) -> Zeroizing<Vector>",
        r"fn expand_mask\(seed: &\[u8; 64\], nonce_base: u16, params: &Params\) -> Zeroizing<Vector>",
        r"fn matrix_vector_mul\(rho: &\[u8; 32\], vector: &Vector, params: &Params\) -> Zeroizing<Vector>",
        r"fn vector_mul_by_poly\(poly: &Poly, vector: &Vector, length: usize\) -> Zeroizing<Vector>",
    ):
        assert re.search(signature, mldsa), f"the secret producer {signature!r} must return a guard"

    decoded = _item(mldsa, r"struct DecodedSecretKey \{[\s\S]*?\n\}\n")
    for field in ("key: Zeroizing<[u8; 32]>", "s1: Zeroizing<Vector>", "s2: Zeroizing<Vector>"):
        assert field in decoded, f"the decoded secret key must hold {field}"

    mlkem = _read(MLKEM)
    for guard_site in (
        "let mut sigma = Zeroizing::new",
        "let mut r_hat = Zeroizing::new",
        "let mut m_prime = Zeroizing::new",
        "let mut k_prime = Zeroizing::new",
        "let mut r_prime = Zeroizing::new",
    ):
        assert guard_site in mlkem, (
            f"the ML-KEM callsite {guard_site!r} must own its secret with a guard"
        )


def test_the_absorbed_xof_blocks_are_wiped_too() -> None:
    """A XOF stream holds a block of absorbed secret material in its own buffer,
    and the Sponge it wraps holds the rest; both are wiped when the stream dies."""
    mldsa = _read(MLDSA)
    for stream in ("Xof128", "Xof256"):
        drop = _item(mldsa, r"\nimpl Drop for " + stream + r" \{[\s\S]*?\n\}\n")
        assert "zeroize_bytes(&mut self.block)" in drop, (
            f"{stream} must wipe the block it absorbed"
        )

    sha3 = _read("crates/interos-pqc/src/sha3.rs")
    sponge = _item(sha3, r"impl Drop for Sponge \{[\s\S]*?\n\}\n")
    assert "zeroize_bytes(&mut self.buffer)" in sponge
    assert "zeroize_u64(&mut self.state)" in sponge

    mlkem = _read(MLKEM)
    sha512 = _item(mlkem, r"impl Drop for Sha3_512 \{[\s\S]*?\n\}\n")
    assert "zeroize_bytes(&mut self.buffer)" in sha512
    assert "zeroize_u64(&mut self.state)" in sha512


def test_the_document_records_the_guarded_secret_lifetimes() -> None:
    """The document is the normative description of Section 9.2, so it names the
    guard that makes the wipes structural rather than a call someone remembers."""
    doc = _read(CRYPTO_DOC)
    section = _item(doc, r"### 9\.2 Secret lifetime and zeroization[\s\S]*?\n## 10\.")
    assert "Zeroizing" in section, (
        "Section 9.2 must name the scoped guard the secret-producing paths now use"
    )
    assert "Xof128" in section and "Xof256" in section, (
        "Section 9.2 must name the ML-DSA XOF streams that wipe their absorbed blocks"
    )


def main() -> int:
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for test in tests:
        try:
            test()
        except AssertionError as error:
            failures += 1
            print(f"FAIL {test.__name__}: {error}")
        except Exception as error:  # noqa: BLE001 - the report must name it
            failures += 1
            print(f"ERROR {test.__name__}: {error}")
        else:
            print(f"ok   {test.__name__}")
    print(f"{len(tests) - failures} passed; {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())