# InterOS Cryptography Architecture

This document is the normative description of how InterOS Core handles
cryptography, and specifically how it is being made ready for a cryptographically
relevant quantum computer (CRQC). It is written for contributors, not for
marketers. Every claim in it is scoped to what the repository actually
implements and tests.

## 0. How to read the status words

| Word | Meaning |
| :--- | :--- |
| **Implemented** | The code exists in this repository and is exercised by tests in this repository. |
| **Tested** | The implementation is checked against published vectors or published standards. |
| **Audited** | A third party has reviewed it. Nothing in this repository is audited unless a document says so by name. |
| **Specified** | The design is fixed here; the code does not exist yet. |
| **Not implemented** | No code path verifies it. Any path that needs it fails closed. |

**Language discipline.** InterOS must not be described as "quantum-safe",
"post-quantum secure", "fully secure", or "unbreakable" anywhere in the
repository, in a commit message, in a release note, or in a conversation about
this work. Those are claims about an end-to-end property that only an
independent review of the whole path can establish. Until that review exists,
the honest description is: *the post-quantum primitives and the hybrid signature
envelope are implemented and validated against published vectors; the
device-owned policy and the fail-closed behaviour are implemented and tested;
the hybrid key exchange is implemented in the SDK client and still offers a
classical fallback; the post-quantum signature verifiers are not implemented
yet.*

## 1. Scope

This document covers:

1. the cryptographic inventory of the platform (what protects what today),
2. the CRQC threat model and what it breaks,
3. the versioned hybrid signature envelope (`crates/interos-pqc`),
4. the device-owned signature policy and its fail-closed semantics,
5. the key hierarchy and the custody limits of the device keystore,
6. the verification order for every signature-bearing artifact,
7. the TLS 1.3 hybrid key exchange requirement,
8. the staged adoption plan, with the status of each stage,
9. the test and measurement requirements a primitive must pass before it is used,
10. the dependency policy for post-quantum primitives.

It does not claim that any of this has been independently reviewed.

## 2. Threat model: what a CRQC breaks and what it does not

A CRQC breaks the public-key problems that Shor's algorithm solves. It does
**not** break the problems that hash functions and symmetric ciphers solve.

| Primitive | Broken by a CRQC | InterOS use |
| :--- | :--- | :--- |
| Ed25519 (RFC 8032) | Yes | native package signatures, OTA package signatures, TLS server authentication |
| ECDSA P-256 / P-384 | Yes | TLS server authentication (SDK), Android APK signatures |
| RSA | Yes | Android APK signatures (kernel admission path) |
| X25519 (RFC 7748) | Yes | TLS 1.3 key exchange (SDK client) |
| SHA-256 / SHA-384 | No | digests, HMAC, HKDF, Merkle trees, build-time image manifests |
| HMAC, HKDF | No | key derivation, record protection |
| ChaCha20-Poly1305 | No | record and vault protection |
| AES-GCM | No | not used in the constrained core |

**Consequence.** An attacker who records traffic today and breaks the
classical key exchange or signature scheme later can decrypt or forge. The
mitigations for that are, in order of arrival: a hybrid key exchange for
confidentiality (Section 8) and a hybrid signature envelope for authenticity
(Section 3, Section 4). The classical primitives that survive a CRQC stay as
they are; they are not replaced.

**What this does not address.** A CRQC does not help an attacker who already
has the device, the keystore master seed, or the signing keys. The classical
gaps documented in Section 5.3 — no verified boot, a software-held device
identity, a plaintext journal record, a same-key encrypt-then-MAC vault
construction — remain the larger practical risks in this repository today.

## 3. The versioned hybrid signature envelope

Implemented in `crates/interos-pqc/src/envelope.rs`.

### 3.1 Why an envelope

A device that must survive the arrival of a post-quantum signature scheme needs
one format that can carry a classical signature, a post-quantum signature, or
both, and that names the scheme each signature was made with instead of leaving
the reader to guess from a length. It also needs the **device**, not the
artifact, to decide what must verify. An artifact that carries its own
protection level is an artifact that can ask to be checked less strictly.

### 3.2 Format (version 1)

All integers little-endian.

```text
offset  size  field
     0     4  magic "IOSQ"
     4     1  format version (1)
     5     1  algorithm count (1..=4)
     6     2  flags (must be zero)
     8    32  payload digest (SHA-256 of the signed payload)
    40   ..  one entry per signature:
                 2  algorithm identifier
                32  key identifier (SHA-256 of the public key)
                 2  signature length
             ..  ..  signature bytes
```

The key identifier is the SHA-256 digest of the algorithm's public key, so the
envelope never carries the public key itself and never names a key the device
does not have to resolve on its own. A digest is used rather than the raw key
because the public keys of the post-quantum schemes are larger than 32 bytes
(ML-DSA-65: 1952 bytes; ML-KEM-768 encapsulation key: 1184 bytes) while the
identifier field is fixed at 32 bytes.

### 3.3 What each signature covers

Every signature in an envelope is computed over:

```text
"INTEROS-SIG-ENV-V1" || 0x00 || header || entry-header-0 || entry-header-1 || ...
```

where each entry header is `algorithm id || key id || signature length`. The
signature bytes themselves are not covered. This binds the algorithm list and
the key list into every signature: an attacker who removes a signature, swaps an
algorithm identifier, redirects a signature at another key, or changes a
signature length invalidates every signature in the envelope. The payload digest
is inside the header, so a signature is bound to the payload it claims to
cover.

### 3.4 Algorithm identifiers

| Id | Scheme | Standard | Status |
| :--- | :--- | :--- | :--- |
| 1 | Ed25519 | RFC 8032 | Implemented and verified in the kernel (`kernel/src/crypto/signature_envelope.rs`); RFC 8032 §7.1 known-answer tests in `kernel/src/crypto/ed25519.rs` |
| 2 | ML-DSA-65 | NIST FIPS 204 | Specified; verifier not implemented |
| 3 | SLH-DSA-SHA2-128s | NIST FIPS 205 | Specified; verifier not implemented |
| 4 | ML-DSA-87 | NIST FIPS 204 | Specified; verifier not implemented |
| 5 | ECDSA-P256-SHA256 | FIPS 186-5 | Specified for Android interoperability; verifier not implemented in the envelope path |

The identifiers exist so an envelope can name a scheme. A policy that requires
a scheme whose verifier does not exist fails closed; it never falls back to a
weaker signature. Alongside the envelope, `crates/interos-pqc` implements
FIPS 202 SHA-3/SHAKE (`sha3.rs`) and FIPS 203 ML-KEM-768 (`mlkem.rs`).

The classical verifier is checked against the RFC 8032 §7.1 test vectors
(TEST 1 and TEST 2, with errata `eid7031` applied), including a case that
rejects a signature whose bits were flipped after signing. Section 9.1 lists
the provenance of every published vector the repository uses.

## 4. The device-owned signature policy

Implemented in `crates/interos-pqc/src/envelope.rs` (`SignaturePolicy`) and in
`kernel/src/crypto/signature_envelope.rs` (the device's own table).

### 4.1 Semantics

A policy is two sets of algorithms:

- `required` — the algorithms that must be present **and** verify.
- `allowed` — the algorithms the device is willing to see at all.

Verification, in order:

1. the envelope must parse exactly, with no trailing bytes;
2. the envelope's payload digest must equal the digest of the payload the
   device holds;
3. every algorithm the envelope carries must be in `allowed` — an envelope that
   smuggles an extra scheme is refused, not ignored;
4. every algorithm in `required` must be present — a missing signature is
   refused;
5. every algorithm in `required` must verify **independently**. A bad
   post-quantum signature fails the verification even when the classical
   signature is good.

Step 5 is the whole point. If the policy asks for both a classical and a
post-quantum signature, accepting the good classical one alone is exactly the
downgrade the policy exists to prevent. The crate's own tests cover that case
(`a_bad_post_quantum_signature_is_refused_even_when_the_classical_one_is_good`,
`editing_the_algorithm_list_invalidates_the_signatures`).

### 4.2 The policy is the device's, never the artifact's

The policy is a value constructed at the verification site from a table that
lives in the device image. It is not read from the envelope, not from the
package header, and not from the network. A device that wants a stricter policy
gets it by changing its own image.

Two tests pin this down. `the_artifact_cannot_choose_its_own_policy`
(`crates/interos-pqc/src/envelope.rs`) asserts that the version-1 format has no
room for a policy field — the serialized envelope is exactly the header plus
its signature entries — and that the same envelope bytes are accepted under one
device policy and refused under another.
`the_artifact_cannot_widen_or_narrow_the_device_policy`
(`kernel/src/crypto/signature_envelope.rs`) makes the same point at the kernel
seam: a trusted Ed25519 envelope verifies under the classical policy and is
refused with `MissingRequiredAlgorithm` under the device's hybrid target
policy. An artifact cannot lower the bar by asking for it.

### 4.3 Artifact classes

The kernel's table distinguishes the classes, because a publisher key and an
update key are different authorities and one must not be able to sign for the
other:

| Class | Typical artifact | Authority today | Target policy |
| :--- | :--- | :--- | :--- |
| `Package` | native `.rapp` | publisher trust store | Ed25519 + ML-DSA-65 |
| `Update` | OTA package, update record | update trust store | Ed25519 + ML-DSA-65 |
| `Recovery` | recovery artifact | update trust store | Ed25519 + ML-DSA-65 |
| `BootImage` | boot image | update trust store | Ed25519 + ML-DSA-65 |

The package and update trust stores are separate
(`kernel/src/package/revocation.rs`: `is_key_trusted` for packages,
`is_update_key_trusted` for updates), so a publisher cannot sign an OS update
and an update key cannot sign an application. In
`kernel/src/crypto/signature_envelope.rs`, `policy_for(class)` returns the
target hybrid policy (`Ed25519` + `MlDsa65`) for all four `ArtifactClass`
variants, while `supported_algorithms()` reports `Ed25519` only; `verify_envelope`
and `KernelSignatureVerifier` fail closed on unimplemented post-quantum
schemes (`MlDsa65`, `MlDsa87`, `SlhDsa128s`) with no classical fallback.

## 5. Key hierarchy and custody limits

### 5.1 The hierarchy

```text
device image
├── publisher trust store   (package signing authority, revocable)
├── update trust store      (OS update + recovery authority, revocable, rotatable)
├── TLS anchor set          (server authentication; RAM-only, see 5.3)
└── keystore master seed    (wraps the device's own secrets)
    └── derived per-slot keys
```

The image never carries a private signing key. Private keys live outside the
device, in the signing infrastructure, and only public keys and digests are
installed on the device.

### 5.2 The key identifier and key resolution

The envelope's key identifier is the SHA-256 digest of the public key. The
device resolves it by hashing the public keys it holds for that artifact class
and comparing digests. A key identifier that does not resolve to a key in the
device's trust store for that class fails the verification. The envelope cannot
introduce a key.

### 5.3 Custody limits, stated honestly

These are the classical properties the current implementation does **not** have.
They are listed because a hybrid signature path that ignored them would be
security theatre:

- **No hardware secure boot.** `kernel/src/main.rs` reports verified boot and
  hardware secure boot as not implemented. The boot image digest check in
  `kernel/src/task/images.rs` is a build-time SHA-256 comparison and provides
  integrity against corruption, not authenticity against a substituted image.
- **The device identity is a hardcoded string** in `kernel/src/fs/vfs.rs`. It is
  not a device-bound key pair and cannot attest to anything.
- **The keystore master seed is software-held** (`kernel/src/crypto/keystore.rs`),
  and one journal record kind is written in plaintext. The keystore protects
  keys from casual disclosure in the page cache, not from an attacker who can
  read the device's storage.
- **TLS trust anchors are RAM-only** (`kernel/src/crypto/tls_trust.rs`) and are
  lost on reboot unless the caller re-installs them.
- **The vault uses one key for both the keystream and the MAC tag**
  (`kernel/src/storage/vault.rs`). It is not a split-key construction.
- **The secure channel authenticates but does not encrypt**
  (`kernel/src/ipc/secure_channel.rs`), and its payload is capped at 64 bytes.

A post-quantum envelope does not change any of these. They are separate work.

## 6. Verification order per artifact

Every signature-bearing artifact follows the same order: parse exactly, bind the
payload, resolve the authority, verify each required signature independently,
then admit.

| Artifact | Where it is verified today | Payload binding | Authority |
| :--- | :--- | :--- | :--- |
| native `.rapp` | `kernel/src/package/rapp.rs` | SHA-256 payload digest | publisher trust store, then signature, then trust |
| OTA package | `crates/interos-ota/src/package.rs`, `userspace/update-agent` | signed header | update trust store |
| OTA metadata | `crates/interos-ota/src/lib.rs` | SHA-256 digest, currently unkeyed | update trust store |
| boot image | `kernel/src/task/images.rs` | build-time SHA-256 manifest | **no authenticity** |
| recovery artifact | `kernel/src/recovery.rs` | journal record | update trust store |
| update record | `kernel/src/update.rs` | journal record | update trust store |
| APK | `kernel/src/compat/android/signing.rs` | AOSP chunked Merkle digest | certificate chain + revocation |
| TLS server | `sdk/rust/interos-std/src/tls/` | transcript (`X25519MLKEM768` `0x11EC` hybrid key exchange, `X25519` `0x001D` fallback) | anchor set, chain, clock, CRL |

The envelope is the target format for the first six rows, and the kernel
verification seam (`kernel/src/crypto/signature_envelope.rs`) implements
device-owned `ArtifactClass` policy checks over it (failing closed on
unimplemented post-quantum signatures). The wire-format migration is staged
(Section 7) because a wire format that required a signature nobody can yet
produce would be a format that cannot be built.

## 7. Staged adoption plan

| Stage | Content | Status |
| :--- | :--- | :--- |
| 0 | Inventory the cryptographic surface; rank by CRQC impact | **Implemented** |
| 1 | FIPS 202 SHA-3 / SHAKE in first-party code | **Implemented and tested** (`crates/interos-pqc/src/sha3.rs` for `Sha3_256`, `Shake128`, `Shake256`; `Sha3_512` in `crates/interos-pqc/src/mlkem.rs`; vectors from FIPS 202, Section 9.1) |
| 2 | FIPS 203 ML-KEM-768 (key encapsulation) | **Implemented and tested** (`crates/interos-pqc/src/mlkem.rs`, checked against NIST ACVP vectors; Section 9.1) |
| 3 | FIPS 204 ML-DSA-65 (signatures) | Specified, not implemented |
| 4 | FIPS 205 SLH-DSA-SHA2-128s (long-lived offline roots) | Specified, not implemented |
| 5 | Versioned hybrid envelope + device-owned policy | **Implemented and tested** (`crates/interos-pqc/src/envelope.rs`, Sections 3, 4) |
| 6 | Kernel verification seam over the envelope | **Implemented and tested** (`kernel/src/crypto/signature_envelope.rs`; fails closed for post-quantum signature algorithms because no ML-DSA/SLH-DSA verifier exists yet) |
| 7 | Wire-format migration: RAPP v5, OTA v2, update record v2 | Specified, not implemented |
| 8 | TLS 1.3 hybrid key exchange X25519MLKEM768 | **Implemented and tested in the SDK client** (`sdk/rust/interos-std/src/tls/handshake.rs`, `0x11EC` preferred with an `X25519` `0x001D` fallback still offered; see Section 8) |
| 9 | Boot-chain post-quantum verification (requires a boot component that can be measured) | Specified, not implemented; blocked on the absence of a repository-owned bootloader |
| 10 | Independent review of the end-to-end path | Not started |

The order matters. Stage 6 lands before Stage 7 on purpose: the seam and its
fail-closed behaviour can be proved while the wire formats still carry the
classical signature they carry today. Stage 7 lands before the device policy
requires a post-quantum signature, because a policy that demands a signature
the format cannot carry refuses every artifact.

## 8. TLS 1.3 hybrid key exchange

Implemented in the SDK client (`sdk/rust/interos-std/src/tls/handshake.rs`) and
tested there; the kernel does not implement a TLS stack of its own. The
requirement is **X25519MLKEM768**, the group registered by IANA as `4588`
(`0x11EC`), specified by **RFC 10024**, and used under the hybrid construction
of **RFC 9954**.

Two limitations are stated here because they are properties of the current
code, not of the protocol:

- **The client still advertises the classical group.** `SUPPORTED_GROUPS` is
  `[GROUP_X25519_MLKEM768, GROUP_X25519]`, so a peer that selects `X25519`
  gets a classical key exchange with no downgrade signal. Removing the fallback
  is a separate, deliberate change.
- **Session authentication is still classical.** The handshake verifies the
  server certificate with Ed25519 or ECDSA-P256-SHA256; no post-quantum
  signature scheme exists in the repository yet (Section 3.4), so the
  authenticity half of the channel has the same CRQC exposure as before.

### 8.1 The construction

- The client share is 1216 bytes: the ML-KEM-768 encapsulation key (1184 bytes)
  followed by the X25519 public share (32 bytes).
- The server share is 1120 bytes: the ML-KEM-768 ciphertext (1088 bytes)
  followed by the X25519 public share (32 bytes).
- The shared secret is 64 bytes: the ML-KEM-768 shared secret (32 bytes)
  followed by the X25519 shared secret (32 bytes). **The ML-KEM secret comes
  first**; the order is part of the protocol.
- The server performs the FIPS 203 §7.2 encapsulation-key check on the client's
  encapsulation key.
- Both sides perform the all-zero X25519 shared-secret check.

The security property of the hybrid construction is that the combined secret
remains secure if **at least one** component remains unbroken. It does not
remove the harvest-now-decrypt-later exposure of the classical component: a
recording made today still exposes the X25519 secret to a future CRQC
adversary, and only the ML-KEM component protects it.

### 8.2 What the SDK client implements

`sdk/rust/interos-std/src/tls/handshake.rs`:

- `GROUP_X25519_MLKEM768` (`0x11EC`) and `GROUP_X25519` (`0x001d`) are both
  defined, and `SUPPORTED_GROUPS` is a two-element list with the hybrid group
  first.
- The ClientHello bound and the handshake buffers are sized for the 1216-byte
  hybrid client share.
- The key-share writer emits a group-dependent share (1184-byte encapsulation
  key followed by the 32-byte X25519 share); the ServerHello parser accepts a
  group-dependent share length and takes the 1088-byte ciphertext plus the
  32-byte X25519 share.
- The key schedule takes a 64-byte input keying material for the hybrid group
  (`mlkem_ss || x25519_ss`, ML-KEM first) and 32 bytes for the classical
  fallback, and the derived hybrid input keying material is wiped after use.
- The ML-KEM encapsulation key the client publishes is generated by
  `ml_kem_768_keygen` from entropy the client draws, and the seed material is
  wiped after use.

`apps/browser/src/http.rs`: the output buffer was grown to 4096 bytes to hold
the hybrid ClientHello and the ServerHello frame.

### 8.3 Measurement requirements

The client must be measured for the packet size it produces, the time it spends
in ML-KEM encapsulation and decapsulation, and the peak stack it uses. The
repository's own test `peak_stack_within_16_kib_budget`
(`crates/interos-pqc/src/mlkem.rs`) paints the stack and asserts a peak of at
most 16 KiB for keygen, encapsulation and decapsulation. That is a host
measurement of the reference implementation, not a QEMU measurement on the
constrained target: the earlier figure of approximately 14 KB fits the 256 KiB
user-task stack (`kernel/src/task/user.rs`), but the constrained-target
measurement has not been recorded, and ML-KEM must not be called from a 16 KiB
kernel-task stack on the strength of the host figure alone.

## 9. What a primitive must pass before it is used

A primitive is not "done" when it compiles. It is done when:

1. **Known-answer tests.** NIST ACVP vectors for the exact parameter set. The
   implementation is checked against the vectors, not against another
   implementation of ours.
2. **Negative vectors.** Wycheproof-style malformed and edge-case inputs:
   wrong lengths, non-canonical encodings, values just outside the modulus,
   invalid points, tampered ciphertexts. Every one must be rejected.
3. **Determinism and encoding tests.** Round-trip encode/decode, rejection of
   non-canonical encodings, and stability of the byte layout the envelope
   depends on.
4. **Side-channel review.** Secret-dependent branches and table lookups are
   reviewed and, where they exist, replaced with constant-time equivalents.
5. **Footprint measurement.** Peak stack, code size, and time, measured on the
   constrained targets and recorded. The current figures are: ML-KEM-768 peak
   stack ≈14 KB; ML-DSA-65 peak stack ≈78 KB; SLH-DSA peak stack 7.8–49.9 KB
   depending on the parameter set. ML-DSA-65 and SLH-DSA therefore do not fit
   a 16 KiB kernel-task stack.
6. **No allocation in the interactive paths.** The applications in `apps/` are
   `#![no_std]`, `#![no_main]`, and must not allocate in their rendering or
   event loops. The envelope parser allocates its signature list, so it belongs
   in the kernel and in service processes, not in an application's render loop.
7. **A secret-lifetime audit.** Every buffer that holds key material, a
   shared secret, a seed or a tag is wiped when it goes out of scope, and the
   wipe cannot be optimized away. Section 9.2 describes how that is done and
   what it costs.

### 9.1 Published vectors and their provenance

Every known-answer vector the repository uses is a published one, and each is
tied to a named source so a reader can check the implementation against
something other than this repository.

| Algorithm | Test | Source | Identifying detail |
| :--- | :--- | :--- | :--- |
| SHA3-256, SHAKE128, SHAKE256 | FIPS 202 known-answer vectors | FIPS 202, Appendix A | `crates/interos-pqc/src/sha3.rs` |
| SHA3-512 | FIPS 202 known-answer vectors | FIPS 202, Appendix A | `crates/interos-pqc/src/mlkem.rs` |
| ML-KEM-768 key generation | NIST ACVP `ML-KEM-keyGen-FIPS203`, `tcId` 26 | `usnistgov/ACVP-Server`, `gen-val/json-files/ML-KEM-keyGen-FIPS203/{prompt,expectedResults}.json` | ML-KEM-768 group, `d` = `662F991D…`, `z` = `C843F558…`, expected `ek` = `7CA3A46E…`, `dk` = `7C0546F5…` |
| ML-KEM-768 encapsulation | NIST ACVP `ML-KEM-encapDecap-FIPS203`, `tcId` 26 (encapsulation) | `usnistgov/ACVP-Server`, `gen-val/json-files/ML-KEM-encapDecap-FIPS203/{prompt,expectedResults}.json` | `ek` = `018A1FC1…`, `m` = `E6FDBF2B…`, expected `c` = `B26B4FCF…`, `k` = `35EF26BA…` |
| ML-KEM-768 decapsulation | NIST ACVP `ML-KEM-encapDecap-FIPS203`, `tcId` 86 (decapsulation) | same file | `dk` = `12776FCB…`, `c` = `889E8A91…`, expected `k` = `B7B86CEC…` |
| Ed25519 | RFC 8032 §7.1 TEST 1 and TEST 2 | RFC 8032 with errata `eid7031` applied | `kernel/src/crypto/ed25519.rs`; the second case also asserts that a flipped signature bit is rejected |

The repository reproduces the vector bytes in its own test files and does not
vendor the ACVP JSON. The `tcId` values above identify the exact upstream test
cases the checked-in bytes come from, so a reader can pull the upstream files
and compare.

Negative cases are part of the same discipline: the ML-KEM tests cover a
corrupted encapsulation key (FIPS 203 §7.2 modulus check), a corrupted
decapsulation key (the §7.3 hash check) and a corrupted ciphertext (implicit
rejection), and the Ed25519 test covers a tampered signature.

### 9.2 Secret lifetime and zeroization

The wipe helpers are first-party and dependency-free, because the kernel cannot
take a `zeroize` crate without the approval this document's Section 10
requires.

- `crates/interos-pqc/src/zeroize.rs` provides `zeroize_bytes`, `zeroize_i16`
  and `zeroize_u64`. Each writes zeros through `core::ptr::write_volatile`,
  issues a `compiler_fence(Ordering::SeqCst)` and passes the pointer through
  `core::hint::black_box`, so the wipe survives optimisation.
- `kernel/src/crypto/mod.rs` provides `zeroize_slice` for bytes and
  `zeroize_words` / `zeroize_word` for the 32-bit words the SHA-256 and
  ChaCha20-Poly1305 state machines use.
- Types that own secret state wipe it in `Drop`: the Keccak sponge in
  `crates/interos-pqc/src/sha3.rs`, the SHA3-512 instance in
  `crates/interos-pqc/src/mlkem.rs`, and the kernel's `HardwareRng`.

The lifetime rules these helpers serve:

- a SHA-256 message schedule is wiped when the block is processed, and the
  compression function no longer copies the buffered block onto the stack;
- an HMAC's computed tag is wiped after the comparison, on both the success
  and the failure path;
- the keystore wipes the master seed it replaces, the local copy of a seed it
  adopts, and the expected tag of a record it authenticates;
- the hardware RNG wipes the entropy pool it replaces and the pool it owns when
  it is dropped;
- ML-KEM's decapsulation wipes the recovered message polynomial `w` and the
  accumulator `acc` after the shared secret is derived.

The zeroization helpers themselves are not independently verified: the
repository asserts the observable behaviour it can (for example
`runtime_zeroize_wipes_secret_buffers` in `crates/interos-pqc/src/mlkem.rs`)
and does not claim a compiler-level proof that no copy of a secret survives
somewhere else.

## 10. Dependency policy for post-quantum primitives

The constrained core does not take a third-party cryptographic dependency
without explicit approval. The evaluation that produced this rule:

- **First-party implementation from the published standard** is the preferred
  route. The standards (FIPS 203, 204, 205) are public specifications, and the
  validation vectors are public too, so an implementation can be checked by a
  reader who does not read Rust.
- **`ml-kem` 0.3.4** (RustCrypto) is the only acceptable fallback. It is
  `no_std`, pure Rust, audited by Cure53 and Bitwarden in November 2025, and
  would be taken with `default-features = false, features = ["zeroize"]` and
  with explicit approval.
- **`ml-dsa` 0.1.2** and **`slh-dsa` 0.2.0** are pure-Rust and `no_std`, but
  have never been independently audited. They are not accepted without a
  separate decision.
- **The `pqcrypto-*` family is rejected**: RUSTSEC-2026-0585 (missing FIPS
  203 §7.2 and §7.3 checks), RUSTSEC-2026-0586, and `pqc_kyber`
  RUSTSEC-2026-0290 (CVSS 7.4 HIGH, AVX2 secret-key recovery).
- **Feature unification is a risk on its own.** `const-oid` 0.9 versus 0.10,
  `pkcs8` 0.10 versus 0.11, and `signature` 2 versus 3 do not unify cleanly,
  and the `alloc` default features break `no_std` applications that have no
  global allocator.

A dependency added later must be recorded here with its version, its audit
status, and the reason a first-party implementation was not used.

**Current state.** No manifest in this repository depends on `pqcrypto`,
`pqcrypto_kyber`, `ml-kem`, `ml-dsa`, `slh-dsa` or `zeroize`.
`crates/interos-pqc` has no dependencies at all, and the post-quantum code in
this repository is the first-party implementation described in Section 9.1.
The `ml-kem` fallback above has not been approved and has not been added.

## 11. Related documents

- [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md) — the vocabulary
  for implemented, tested and verified.
- [RAPP Package Format](RAPP_FORMAT.md) — the native package format today.
- [Recovery and Secure Updates](RECOVERY_AND_UPDATES.md) — the update and
  recovery transactions.
- [System Architecture](ARCHITECTURE.md) — isolation, IPC and the kernel
  boundary.
