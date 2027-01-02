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
classical fallback; the ML-DSA signature verifiers are implemented in
first-party code and validated against published vectors, with no third-party
audit and no formal verification behind them — and the in-tree vector corpus
is deliberately minimal: one seed, one signature, one context signature and
one one-byte-modified signature per parameter set
(`crates/interos-pqc/tests/fixtures/mldsa_wycheproof_vectors.rs`,
`crates/interos-pqc/tests/mldsa_wycheproof_kat.rs`), supplemented by
first-party adversarial tests, with no invalid-public-key vectors and no
multi-seed corpus — and the kernel envelope path
verifies ML-DSA-65 and ML-DSA-87; the hybrid path has been run end-to-end
in a live QEMU guest for the OTA package class, and has not been run for the
other artifact classes or on physical hardware.*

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
10. the dependency policy for post-quantum primitives,
11. the signed boot-metadata chain per architecture, the AArch64 carrier
    protection over it, an explicit statement of what no architecture
    has (no hardware root of trust), and the Gate A re-scope record
    (Section 11.4): verified boot of the executed payload is not
    implemented on any architecture, and the signed-bootloader work
    order is the recorded — not scheduled, not implemented — path to
    closing it.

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

The format has a ceiling. At most four entries, each carrying at most 8192
signature bytes, so the largest envelope the format allows is 32 952 bytes
(`MAX_ENVELOPE_BYTES` in `crates/interos-pqc/src/envelope.rs`). A reader
refuses a larger envelope before it walks it, and the writer refuses to
produce one. There is therefore no envelope the writer wrote that the reader
would refuse to read back, and no length field that can be truncated into a
value that means something else.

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
| 2 | ML-DSA-65 | NIST FIPS 204 | Implemented and verified in the kernel (`kernel/src/crypto/signature_envelope.rs`); first-party verifier in `crates/interos-pqc/src/mldsa.rs`, checked against the published vectors in `crates/interos-pqc/tests/mldsa_wycheproof_kat.rs` |
| 3 | SLH-DSA-SHA2-128s | NIST FIPS 205 | Specified; verifier not implemented — the kernel envelope path refuses to verify it, and a policy that requires it fails closed with no classical fallback |
| 4 | ML-DSA-87 | NIST FIPS 204 | Implemented in the kernel as a verifier branch (`kernel/src/crypto/signature_envelope.rs`), but **no production policy requires it**: `target_policy_for` requires ML-DSA-65 and the strict RAPP v5 policy refuses an ML-DSA-87 entry, and no kernel-path admission test exists. First-party verifier in `crates/interos-pqc/src/mldsa.rs`, checked against the published vectors in `crates/interos-pqc/tests/mldsa_wycheproof_kat.rs` |
| 5 | ECDSA-P256-SHA256 | FIPS 186-5 | Specified for Android interoperability; verifier not implemented in the envelope path |

The identifiers exist so an envelope can name a scheme. A policy that requires
a scheme whose verifier does not exist fails closed; it never falls back to a
weaker signature. Alongside the envelope, `crates/interos-pqc` implements
FIPS 202 SHA-3/SHAKE (`sha3.rs`), FIPS 203 ML-KEM-768 (`mlkem.rs`) and
FIPS 204 ML-DSA (`mldsa.rs`, parameter sets 44, 65 and 87). ML-DSA-44 is
implemented in the crate but has no envelope algorithm identifier, so no
envelope can name it and no policy can require it.

The ML-DSA implementation is first-party and dependency-free: `mldsa.rs` draws
its SHA-3/SHAKE from the crate's own `sha3.rs`, and `crates/interos-pqc` has no
dependencies at all (Section 10). It implements the published FIPS 204
algorithms — the generic `Decompose`, `MakeHint` and `UseHint` routines (the
crate notes that the round-3 shortcut reproduced the split for only one
`gamma2`, and a signature whose `w1` differs in a single bit has a different
challenge and therefore a different signature), `r0 = LowBits(w - cs2)` (the
low bits are taken after the subtraction, not as `LowBits(w) - c*s2`), and a
hint built from `-ct0` and `w - cs2 + ct0` — and it is checked against the
published known-answer vectors in
`crates/interos-pqc/tests/mldsa_wycheproof_kat.rs`: the public keys, the
empty-context signatures and the signatures over the published `context`
string, for all three parameter sets (Section 9.1). It has no third-party
audit and no formal verification behind it, and nothing in this document
describes it as audited. The kernel envelope path verifies with the empty
ML-DSA context
(`ml_dsa_65_verify(&public_key, message, &[], signature)` in
`kernel/src/crypto/signature_envelope.rs`); the context binding itself is
exercised by the crate's own tests and by the published context vectors.

The classical verifier is checked against the RFC 8032 §7.1 test vectors
(TEST 1 and TEST 2, with errata `eid7031` applied), including a case that
rejects a signature whose bits were flipped after signing. Section 9.1 lists
the provenance of every published vector the repository uses.

**The standing requirement.** Every signature-bearing artifact — a native
`.rapp`, an OTA package, an update record, a recovery artifact, a boot image —
carries a versioned envelope with explicit algorithm identifiers, and the
**device's** policy decides which of those algorithms must validate. When a
policy requires both a classical and a post-quantum signature, both must
verify; the weaker one is never accepted as a substitute. That requirement
does not change as schemes are added: it is why the identifiers are explicit,
why the policy is device-owned (Section 4.2), and why a scheme with no
verifier fails closed instead of being skipped.

### 3.5 The RAPP v5 container

RAPP v5 is the first wire format that carries the envelope. It is a native
`.rapp` container whose header is `0xDC` bytes and whose trailer is the
envelope. The v2, v3 and v4 formats keep their own bytes and their own
parser path, so a v5 container is a new format rather than a reinterpretation
of an old one.

```text
offset  size  field
     0     4  magic "RAPP"
     4     2  format version (5)
     6     2  architecture
     8    32  package id
    40    32  publisher key (Ed25519)
    72     6  version (major, minor, patch)
    78     2  capability count
  0x50   32  payload digest (SHA-256 of the payload)
  0x70   64  reserved (zero; the signatures live in the envelope)
  0xB0     4  payload length
  0xB4     4  signed-section length (dependency table, intent table)
  0xB8     4  envelope length
  0xBC   32  covered-package digest
  0xDC   ..  capability table, signed section, payload, envelope
```

**What the envelope covers.** The covered region is every byte of the
container before the envelope: the header, the capability table, the signed
section and the payload. The one field excluded is the covered-package digest
itself, at `0xBC..0xDC`, because that field holds the digest and cannot
contain it. The device recomputes the digest over the covered region with that
field skipped and refuses the container when the recomputed digest differs
(`kernel/src/package/rapp.rs`, `v5_package_digest` and
`RappError::PackageDigestMismatch`). An edited digest field is therefore a
mismatch rather than a hole in the coverage.

**Why the coverage is the whole container and not the payload.** The
capability table, the dependency table and the intent table are claims the
device acts on: the first decides what the package may do, the second decides
whether it may be installed beside what is already installed, and the third
decides which package receives an intent. A signature over the payload alone
would leave all three outside the signature.

**The container must end exactly at the envelope.** The verifier requires
`data.len() == envelope_start + envelope_len`. Bytes after the envelope are
bytes no signature covers, and bytes before it that the envelope does not name
are bytes the device did not read. Either is a container the build tool and
the device disagree about.

**The policy is the device's, and it is stricter than the generic one.** The
kernel compiles the package policy in `rapp_package_policy()`
(`kernel/src/crypto/signature_envelope.rs`): the required set is Ed25519 and
ML-DSA-65, and the permitted set is exactly those two. A package envelope that
names a third algorithm is refused rather than ignored, because an ignored
entry is an entry whose signature was never verified and whose key was never
resolved. When the policy requires both a classical and a post-quantum
signature, both are verified independently and the weaker is never accepted as
a substitute for the one that is missing.

**The classical signature is bound to the publisher the container names.** The
container's header states which publisher signed it, so the envelope's Ed25519
signature is verified against that key rather than against whichever trusted
key the envelope happens to name, and the envelope's key identifier must
equal the SHA-256 of that publisher key
(`KernelSignatureVerifier::with_classical_key`). The post-quantum half is
still resolved from the device's own post-quantum trust store, so the artifact
never chooses the root its post-quantum signature is checked against.

**The order of checks.** The digest is recomputed first, then the revocation
list is consulted, then the envelope is parsed and verified against the device
policy, then the publisher's trust state is checked. A container whose bytes
do not hash to what it claims says nothing about who signed it, and a forged
container must never be reported as an untrusted publisher.

**What is implemented and what is not.** The kernel side is implemented and
unit-tested (`kernel/src/package/rapp.rs`, `kernel/src/crypto/signature_envelope.rs`)
— and for RAPP v5 *packages* that is the **x86_64 kernel only**: the AArch64
and RISC-V kernels refuse a v5 container explicitly at version dispatch
(`RappError::HybridEnvelopeUnsupported`), because the ML-DSA verifier is
stated to exceed their 16 KiB kernel task stacks (the x86 kernel runs at
128 KiB task stacks); see `docs/PLATFORM_PORTING_CONTRACT.md`. An earlier
revision of this paragraph also claimed the AArch64 and RISC-V kernels "do
not link `interos-pqc`". That claim was false from commit 72b534ae onward
and is corrected here: both constrained kernels link `interos-kernel-core`
(`kernel-aarch64/kernel-core`), and that core links `interos-pqc` because
its `boot_trust` seam verifies the boot-image class's hybrid Ed25519 +
ML-DSA-65 envelope (Section 11). The two seams must not be conflated in
either direction: the task-stack refusal is about the RAPP *package
verification* path on the constrained kernels, and linking `interos-pqc`
does not make those kernels verify RAPP v5 packages; conversely, refusing
RAPP v5 packages does not mean those kernels link nothing post-quantum — the
AArch64 boot path verifies ML-DSA-65 in the boot gate on an enlarged boot
stack.
The host side is implemented: `tools/interos.py` builds and signs a v5
container with a real Ed25519 key and a real ML-DSA-65 key, and verifies one,
and `tests/test_rapp_hybrid_envelope_contract.py` checks the host's offsets
against the kernel's, checks that a flipped capability byte changes the
covered-package digest and is refused, that removing the ML-DSA-65 entry is
refused, that a swapped algorithm identifier is refused, and that a v5
container is not accepted by the legacy reader. The other artifact classes
stand at different stages, and this document names each one where it stands
(Section 6). The OTA package, the update record and the boot slot package
carry the envelope as a trailer over the bytes they already carried, and the
kernel enforces the hybrid policy on each of them when the device holds the
matching post-quantum roots; their *wire formats* have not been migrated to a
new versioned container. The recovery artifact has no signature verification
path at all, and the OTA metadata record's digest is unkeyed, so no policy can
be enforced on either of them until a format and a verifier exist for them. No
claim of end-to-end post-quantum protection, audit or review is made for any
of them.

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
| `Recovery` | recovery artifact | **policy only; no verification path yet** | Ed25519 + ML-DSA-65 |
| `BootImage` | boot image | update trust store | Ed25519 + ML-DSA-65 |

The `Recovery` row names a policy the device holds and a path the device does
not yet have. `kernel/src/recovery.rs` is the durable boot-state machine and
verifies no signature, so no artifact is admitted or refused under the
`Recovery` policy today; the class exists in the seam so a recovery artifact
can be brought under the same device-owned policy when a format and a
verifier exist for it (Section 6). The `BootImage` row is reached by the boot
slot path (`kernel/src/boot/mod.rs`); the task images compiled into the kernel
image are a separate path with no authenticity check.

The package and update trust stores are separate
(`kernel/src/package/revocation.rs`: `is_key_trusted` for packages,
`is_update_key_trusted` for updates), so a publisher cannot sign an OS update
and an update key cannot sign an application. The post-quantum roots follow
the same separation: `trusted_pq_keys` holds the application-package roots and
`trusted_update_pq_keys` holds the update, recovery and boot-image roots, so
an application publisher is not thereby an operating-system publisher. In
`kernel/src/crypto/signature_envelope.rs`, `policy_for(class)` returns the
device's enforcement policy for all four `ArtifactClass` variants: the
**strict** hybrid policy whose required set and allowed set are both exactly
`{Ed25519, MlDsa65}` — so an envelope that smuggles an extra scheme (an
unverified `SlhDsa128s`, `EcdsaP256Sha256` or `MlDsa87` entry) is refused
with `AlgorithmNotPermitted` before any signature work, not ignored. The
tolerant table remains `target_policy_for`, for host tooling that must read
artifacts signed under the platform's wider interop set; the enforcement seam
must not inherit its tolerance. `supported_algorithms()` reports `Ed25519`,
`MlDsa65` and `MlDsa87` — this kernel build can verify ML-DSA-87 when a
policy names it, and no current policy does (Section 3.4). `SlhDsa128s` and
`EcdsaP256Sha256` are still not implemented in the kernel envelope path:
`KernelSignatureVerifier` refuses to verify them and returns `false`, and the
device's own policy does not require them. A policy that required one of them
fails closed with no classical fallback (`MissingRequiredAlgorithm` when the
envelope does not carry it, `UnsupportedRequiredAlgorithm` when it does).

The device can therefore satisfy the hybrid policy, but only on a device where
the owner installed **both** roots. Installing those roots is possible today
only through the `debug-control-plane`-gated console verbs
(`PQ_TRUST_BEGIN`/`PQ_TRUST_CHUNK`/`PQ_TRUST_COMMIT` in
`kernel/src/serial.rs`, and `PUBLISHER_REVOKE` for revocation): a production
image built without that feature can neither provision, rotate nor revoke a
post-quantum root, and no owner-facing authenticated provisioning channel (a
syscall or an owner service) exists yet. Until one does, "the owner installed
both roots" describes a debug-provisioned device, not a shipping state. A device without the post-quantum root
still fails closed: the post-quantum signature resolves to no trusted key, so
the envelope is refused rather than accepted on its classical signature alone
(`an_uninstalled_post_quantum_root_is_refused` in
`kernel/src/crypto/signature_envelope.rs`). The post-quantum path is
implemented and unit-tested on the host, and the OTA package class has
additionally been verified in a live QEMU guest
(`tests/verify_hybrid_ota_qemu.py`): a hybrid package is admitted by the
device's own policy, staged by the kernel into the inactive slot and booted
from it; a classical-only package is refused on a device holding a
post-quantum root — nothing staged — and admitted on one that does not; and
an unconfirmed hybrid trial boot spends its attempts and rolls back to the
baseline slot. The test's own bounds apply: the staged payload is a synthetic
image, the trust roots arrive over the debug console, and the guest's daemon —
not the host — stages the package through the kernel's admission path, so what
is proven is the device's admission, staging, slot-selection and recovery
behaviour, not a production boot chain. The other artifact classes (the
`.rapp` package, the update record, the boot slot package) remain verified by
host unit and contract tests only, and no physical hardware run of any class
has been performed.

## 5. Key hierarchy and custody limits

### 5.1 The hierarchy

```text
device image
├── publisher trust store   (package signing authority, revocable)
│   └── post-quantum roots  (`trusted_pq_keys`: ML-DSA application publishers)
├── update trust store      (OS update + recovery authority, revocable, rotatable)
│   └── post-quantum roots  (`trusted_update_pq_keys`: ML-DSA update publishers)
├── TLS anchor set          (server authentication; journal-persisted, see 5.3)
└── keystore master seed    (wraps the device's own secrets)
    └── derived per-slot keys
```

The image never carries a private signing key. Private keys live outside the
device, in the signing infrastructure, and only public keys and digests are
installed on the device.

The post-quantum roots are held in the same two trust stores as the classical
ones, and they are installed the same way: by an act of the owner of the
device, over the DEBUG-ONLY console path in `kernel/src/serial.rs`
(`PQ_TRUST_BEGIN` / `PQ_TRUST_CHUNK` / `PQ_TRUST_COMMIT`, behind the
`debug-control-plane` feature). The transfer is chunked because an ML-DSA
public key is thousands of bytes and the console line buffer holds 512. The
console carries no capability and no caller identity, so a production image
keeps the roots it was provisioned with and cannot mint new ones over COM1;
the console path also refuses the system publisher identity, which requires an
authenticated provisioning channel.

### 5.2 The key identifier and key resolution

The envelope's key identifier is the SHA-256 digest of the public key. The
device resolves it by hashing the public keys it holds for that artifact class
and comparing digests. A key identifier that does not resolve to a key in the
device's trust store for that class fails the verification. The envelope cannot
introduce a key.

The post-quantum roots are filed under exactly that identifier:
`kernel/src/package/revocation.rs` keys `trusted_pq_keys` and
`trusted_update_pq_keys` by `pq_key_id(public_key)`, the SHA-256 digest of the
public key, and each entry holds a `PqTrustRoot { algorithm, public_key,
publisher }`. A root stored for ML-DSA-65 is not a root for ML-DSA-87, and a
signature that names one algorithm is not checked against a key installed for
the other; the kernel re-checks that the stored bytes hash to the identifier
they are filed under — at restore time (`decode_pq_trust_record` in
`kernel/src/package/revocation.rs` recomputes the identifier and compares it
in constant time; a misfiled record refuses the whole image, leaving no root
behind) and again at the moment the key is resolved for verification
(`kernel/src/crypto/signature_envelope.rs`). A record whose filed identifier
does not match its bytes can never become a root. A revoked root stops being
handed out immediately: `pq_trust_root` and `update_pq_trust_root` return
`None` for a key on the revocation list.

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
- **TLS trust anchors are durable only where the journal accepts commits**
  (`kernel/src/crypto/tls_trust.rs`): the installed set rides journal kind 14
  as one keyed record, and a boot restore re-validates every entry through the
  same door a fresh install walks, refusing the whole set on any malformed
  record (Section 5.4). On a single-disk boot the boot guard refuses the
  commit and the store is RAM-only for that boot -- the same graceful path the
  vault takes after its boot-guard fix; the console names the refusal at the
  moment it happens. What the record is **not** is hardware-backed: an attacker
  who can write the whole data disk can replace the committed set, exactly as
  with every other journal record here, and the read side stays
  capability-gated regardless.
- **The vault uses one key for both the keystream and the MAC tag**
  (`kernel/src/storage/vault.rs`). It is not a split-key construction.
- **The secure channel authenticates but does not encrypt**
  (`kernel/src/ipc/secure_channel.rs`), and its payload is capped at 64 bytes.

A post-quantum envelope does not change any of these. They are separate work.

### 5.4 Journal kind hygiene

The persistent journal keeps one record kind per fact, because two records that
share a kind hide one another: the journal serves the newest record of the
requested kind, so whichever of the two was not the newest is gone at the next
boot. The kinds this section is about are:

- **Kind 9 — update publisher trust store.** Owned by the update trust store
  alone (`kernel/src/package/revocation.rs`; the application publisher trust
  store has its own kind and its own magic).
- **Kind 11 — post-quantum trust roots and the admission floor.** The image
  opens with the magic `PQT2` and carries both trust domains in one record —
  the application package roots and the update, recovery and boot-image roots
  — together with the device's durable **admission-policy floor** (one byte:
  ClassicalOnly or Hybrid). The floor rides in the roots' own record because
  its only writer is the root-provisioning act: committing them together makes
  "provisioned" and "floor raised" one fact that cannot half-land, so the
  OTA/boot admission floor has no crash window. Legacy `PQT1` images (devices
  provisioned before the floor existed) stay readable: the roots restore
  exactly as they always did, and the floor their provisioning implies is
  synthesized — any root in either domain restores a Hybrid floor, and a
  rootless image synthesizes no floor claim. Kind 12 is the verified-boot
  *version* floor, a different fact, which is why the admission floor lives
  here and not in a new or a reused kind.
- **Kind 12 — verified-boot rollback floor.** The floor used to share kind 9
  with the update publisher trust store, so the two records hid one another at
  every boot: a device with an installed update publisher key lost its
  rollback floor, and a device that advanced the floor lost its update
  publisher key. The floor now has journal kind `12` of its own
  (`kernel/src/update.rs`, `VERIFIED_BOOT_FLOOR_JOURNAL_KIND`) and reads the
  legacy kind-9 record on the way in, so a device that stored a floor under the
  shared kind does not lose it. A kind-9 record that is the update publisher
  trust store is not a floor and is not an error.
- **Kind 14 — the TLS trust-anchor registry.** The device's operator-installed
  TLS trust anchors (`kernel/src/crypto/tls_trust.rs`) ride the journal as one
  `ITTA` record: magic, version, count, then one entry per anchor in position
  order (DER length, label length, the DER bytes and the label bytes). The
  record carries no digest of its own — the journal's keyed record tag covers
  the header fields and the full payload under the device-seed-derived key —
  and it deliberately carries no `pathLenConstraint`: the boot restore
  re-derives every constraint from the DER bytes through the same door a fresh
  install walks (shape, key prefilter, basicConstraints CA, keyUsage
  keyCertSign), and ANY malformed entry refuses the ENTIRE set — fail-closed
  whole-set, never partial — mirroring the AArch64 OTA trust registry's restore
  discipline. Installs and withdrawals commit in the same act as the RAM
  mutation; on a boot device whose commits the guard refuses, the change stays
  in RAM and the console names the refusal at that moment. The OS still ships
  no anchor: what persists is only what the device's own operator installed.

`kernel/src/storage/persistent.rs` declares `JOURNAL_MAX_KIND: u8 = 14` and
`EXTENSION_SLOT_COUNT: u32 = 12`, and every existing record keeps its
historical sector address: the new kinds take the extension slots below the
primary region rather than moving anything that was already there. Kind 14 is
where the x86 kind space ran out — kinds 1..=13 own all twenty-six slots that
existed before it — so its pair required the geometry growth recorded in
`persistent.rs`'s own comment: two new slots (26 and 27) below every existing
pair, at fixed distances from the top of the journal. The honest cost of that
growth, stated here because `storage::verified`'s kind-12 note warns about it:
the journal's reserved region grows by two slots, which moves the storage
vault's base (derived from `TOTAL_SLOT_COUNT` in `storage::vault`) down by
those sectors, so a device that committed vault envelopes under the older
geometry finds them at the old addresses and treats the vault as unseeded on
the new geometry. The same two slots move the InterFS region's end, because the
region stops where the vault begins: a disk provisioned under the older geometry
carries a superblock region the new kernel derives as two slots smaller, and
`InterFs::mount_region` refuses a region that shrank — so the host writer that
mirrors this arithmetic, `tools/model_provisioning.py`, is part of the kind-space
contract and moved with it (a stale mirror would lay a disk the new kernel
cannot mount). Both are one-time migration costs of any kind-space growth,
accepted for kind 14 because no production fleet holds pre-growth state: the
acceptance journeys create fresh scratch disks per run and the images are
rebuilt from source. Journal records themselves do not move — the primary
region's address algebra is independent of the extension count, and every
extension pair is pinned from the top of the journal.

**The kind space is per journal (per device).** The x86 journal and the
kernel-core journal on the qemu-virt boards are different devices' records
with parallel layouts, and the same kind number files different facts on
each. On the qemu-virt data device the facts in use are kinds 1 (package
registry), 2 (publisher CRL), 3 (publisher trust), 4 (VFS), 5 (package blob)
and 9 (the journal selftest's rollback-floor record); kind 13 carries the
AArch64 OTA update trust registry (increment O2, `kernel-aarch64/src/ota.rs`,
`OTA_TRUST_JOURNAL_KIND`) — a kind of its own, with its declared pair already
in the layout, so the registry was persisted without widening the range or
moving any existing record. The x86 kind 13 is the kernel wrap key; the two
never meet, because the two journals never meet.

### 5.5 The OTA metadata commit seal: scope, limits, and the later work order

> **Increment record (2027-01-01).** The repository owner chose the minimal
> increment for O2 — the #2-ranked remaining security finding — by explicit
> choice: **forward-only authenticated kernel commits plus a provenance clamp
> for OTA metadata/version floor, a journal-persisted AArch64 trust registry,
> and a required publisher anchor in `ota-qemu-tool`.** This subsection is
> that record: what the seal covers, what the clamp does per path, the
> factory baseline's treatment, and the full keyed-metadata migration that
> remains a later work order — not scheduled, not implemented.

**What the seal is.** The x86 kernel's own OTA commits — the metadata records
and slot headers it writes to durable media — are sealed (format version 2):
beside the record's SHA-256 they carry an HMAC-SHA-256 commit seal under the
device's **commit-auth key**, derived from the device seed with the domain
`interos.ota.meta.v1` and published at the same point as the journal auth key
(`kernel/src/storage/persistent.rs`, `set_journal_auth_key` /
`ota_commit_auth_key`). This is the keyed-record construction the journal
already runs over a device seed — the same primitive, the same lifecycle, the
same fail-closed semantics — applied to the OTA decision records; it is not a
parallel crypto path. The seal covers the generation and the body exactly as
they sit on the media, so a record cannot be re-played across generations or
re-formatted without breaking its seal. A device whose seed is not established
publishes no key and refuses sealed commits rather than committing unsealed
(`Ring3OtaError::CommitAuthUnavailable`).

**What the clamp does, per path (forward-only).** Unkeyed (version-1) records
are never trusted as authenticated, and a sealed record whose seal does not
verify is refused as tamper (`[OTA] tamper_detected=1`):

- *Admission query, staging, confirmation, rollback (x86 ring-3):* refuse an
  unauthenticated committed state outright
  (`Ring3OtaError::UnauthenticatedState`); a device with no committed state
  is fresh and proceeds from the device minimum. Staging on top of an
  unkeyed record would carry its facts into a sealed commit — laundering
  unkeyed bytes into the device's authenticated history — so it is refused,
  not clamped.
- *Boot stage (x86 `kernel::ota::boot`):* read-back mode. Selection,
  verification and reporting proceed (the package-level checks are keyed by
  the publisher, not by the record); the record's version floor is clamped out
  of the decision (the effective floor is the device's own minimum); and
  nothing is committed — no attempt accounting, no corruption marks, no
  active-slot moves. The selection is reported with
  `record_auth=<sealed|unauthenticated>` so the console cannot blur the two.
- *`version_floor`:* honored only from a sealed record; the highest
  authenticated value stands, and an attacker-written floor on unkeyed media
  is believed nowhere.
- *`confirmed_attestation`:* write-only semantics preserved — written only by
  confirmation on sealed commits; no read path inherits it from an unkeyed
  record.
- *AArch64:* unchanged in this increment (its commits stay version-1; see the
  work order below). Its trust registry is journal-persisted with
  restore-time re-validation: every restored entry re-passes the checks a
  fresh grant passes, and an altered, missing or unverifiable record is
  refused fail-closed, never inherited.

**The factory baseline keeps its honest behavior.** A device with no committed
record stands down (`NoCommittedState`): there is no decision state to
authenticate, the executed image comes from the boot medium regardless
(§11.4), and inventing a sealed baseline for an unprovisioned device would be
a claim the device cannot support. A device whose sealed history was destroyed
is unprovisioned: it refuses update operations fail-closed rather than acting
on unkeyed state; recovery is an operator act.

**The limits, stated as the journal states them.** The seal is a
software-backed integrity mechanism. It raises the bar for forging a committed
OTA record from "recompute the unkeyed SHA-256" (free for anyone who can write
the media) to "forge a keyed MAC under the device seed". It cannot protect
against an attacker who can read and consistently rewrite the device's own
seeded storage, because that seed derives the key — the journal's own limit
(`kernel/src/storage/persistent.rs`, `record_tag`), inherited verbatim. A
journal-anchored floor ratchet (a keyed durable record surviving OTA-region
rewrites) is a possible hardening; it needs a journal kind the x86 contract
tests pin at 13, and it is folded into the work order below rather than
squeezed into this increment.

**The later work order — full keyed-metadata migration: NOT SCHEDULED, NOT
IMPLEMENTED.** What remains, stated precisely:

1. *AArch64 sealed commits.* The AArch64 kernel's metadata and slot-header
   commits are version-1 records; sealing them needs the same key publication
   on that architecture (its journal auth key is not published by any keystore
   in this tree today — the journal's record tag there is computed under the
   zero key, a stated limitation).
2. *Legacy journal migration/rotation.* Devices carrying version-1 histories
   migrate by supersession (sealed commits outrank them by generation); a
   migration that rewrites or retires the legacy records does not exist.
3. *Owner provisioning channel for the AArch64 registry.* The registry is
   journal-persisted, but no authenticated operator channel provisions it on
   AArch64 yet; today only the boot self-test writes it (and withdraws its own
   entries).
4. *AArch64 hybrid acceptance.* Unchanged: post-quantum claims are refused
   fail-closed (`PqEnvelopeUnsupported`) until the ML-DSA verifier has an
   execution path that fits the task stack.
5. *The journal-anchored floor ratchet*, if ever wanted, as described above.

Until this work order lands, the honest statement is: the x86 device's own
commits are authenticated and unkeyed state is refused or clamped fail-closed;
every other on-disk OTA record remains unkeyed, exactly as before. No part of
this is verified boot — §11.4 stands.

## 6. Verification order per artifact

Every signature-bearing artifact follows the same order: parse exactly, bind the
payload, resolve the authority, verify each required signature independently,
then admit.

| Artifact | Where it is verified today | Payload binding | Authority |
| :--- | :--- | :--- | :--- |
| native `.rapp` | `kernel/src/package/rapp.rs` | v2-v4: SHA-256 payload digest; v5: SHA-256 digest of the covered package bytes (Section 3.5) | publisher trust store, then signature, then trust; v5 additionally requires Ed25519 **and** ML-DSA-65 over the same covered digest |
| OTA package | `crates/interos-ota/src/package.rs` (classical manifest check), `kernel/src/ota.rs` (ring-3 staging) | Ed25519 over the signed manifest; hybrid envelope over `SHA-256(manifest.signed_bytes())` | update trust store, gated by the **durable admission floor** (the kind-11 `PQT2` record), consulted unconditionally: a ratcheted or corrupt floor requires a hybrid envelope even when no update post-quantum root is currently trusted; on a never-provisioned device the legacy triggers apply — a trusted (non-revoked) update post-quantum root, or an `IOSQ` envelope on the package. Under the hybrid path the kernel requires Ed25519 **and** ML-DSA-65 under the `Update` policy |
| OTA metadata | `crates/interos-ota/src/state.rs` | SHA-256 over the record's own bytes; a version-2 record — the device's own authenticated commit (§5.5) — adds an HMAC-SHA-256 commit seal under the device's commit-auth key | **none for a version-1 record**: its unkeyed digest detects a torn write, not a forged record — an attacker who can write the whole disk can forge a version-1 record and its digest, which `crates/interos-ota/src/lib.rs` states in the crate's own words; a version-2 record's commit seal raises that bar to forging a MAC under the device seed (§5.5) |
| boot image (slot package) | `kernel/src/boot/mod.rs` | SHA-256 over the package manifest; hybrid envelope over `SHA-256(manifest.signed_bytes())` | update trust store, gated by the same **durable admission floor** consulted unconditionally: a ratcheted or corrupt floor requires a hybrid envelope even with no trusted update post-quantum root; on a never-provisioned device the legacy triggers apply (a trusted, non-revoked update root, or an `IOSQ` envelope on the slot). Under the hybrid path the kernel requires Ed25519 **and** ML-DSA-65 under the `BootImage` policy |
| boot image (task images inside the kernel) | `kernel/src/task/images.rs` | compiled into the kernel image | **no authenticity**: nothing in this path checks a signature |
| boot-integrity metadata pair (record + envelope) | x86_64: `kernel/src/storage/verified.rs`; AArch64: `kernel-aarch64/kernel-core/src/boot_trust.rs`; RISC-V: **nothing — NOT IMPLEMENTED** (Section 11) | SHA-256 of the record bytes inside the envelope's payload digest | update trust store installed by the owner, under the boot-image class policy (Ed25519 + ML-DSA-65, both must verify); the RISC-V kernel verifies no pair and its boot line says so |
| recovery artifact | `kernel/src/recovery.rs` | a durable boot-state journal record (`BootRecord`), not a signed artifact | **none — this path verifies no signature at all** |
| update record | `kernel/src/update.rs` — **reference seam, not production** | `SHA-256(manifest.canonical_bytes())` | **no production verifier**: the `VerifiedUpdate`/`UpdateTransaction` seam (`verify_hybrid_envelope`, `commit`) is `#[cfg(test)]`-gated and never invoked by production code — `kernel/src/update.rs` says so in its own header; no update-record artifact is admitted anywhere today |
| APK | `kernel/src/compat/android/signing.rs` | AOSP chunked Merkle digest | certificate chain + revocation |
| TLS server | `sdk/rust/interos-std/src/tls/` | transcript (`X25519MLKEM768` `0x11EC` hybrid key exchange, `X25519` `0x001D` fallback) | anchor set, chain, clock, CRL |

**What the table does not claim.** Two rows name a path that verifies no
signature, and they say so rather than borrowing the authority of a
neighbouring row. `kernel/src/recovery.rs` is the durable boot-state machine:
it records which slot is active, how many boot attempts are left and which
slot was last good, and it commits that record to the journal. It never checks
a signature, and it is not a verifier for a signed recovery artifact.
`ArtifactClass::Recovery` carries a target hybrid policy in
`kernel/src/crypto/signature_envelope.rs`, but no production path verifies a
recovery artifact with it, so that policy is a target and not a reached check.
The task images embedded in the kernel image are covered by whatever protects
the kernel image itself; nothing in `kernel/src/task/images.rs` checks a
signature. Naming a file in the second column means that file verifies: a row
that names a verifier which verifies nothing is a defect in this table, not a
way of describing a limit. The update-record row names such a seam
explicitly rather than hiding it: `kernel/src/update.rs` is a
`#[cfg(test)]`-gated design reference, and its own header states that
`VerifiedUpdate::install` was never called by production code.

**The update surface asks the device.** The update service runs in userspace,
where an ML-DSA signature cannot be verified, so it does not decide for itself
whether a package would be admitted. It asks the device
(`sys_ota_package_admitted`), and the kernel answers from the same
`admit_package` decision the staging path uses, so the answer is the answer
staging would give. A package the device refuses is reported as refused and is
never reported as an available update.

**The TLS row's three judgment facts are reported, not implied.** The table
judges a TLS server by "anchor set, chain, clock, CRL", and the device's trust
surface now shows the three facts the client does not judge for itself: the
anchor count the device answers with, the clock-validity state the validity
window is judged against, and the CRL state of the path that judged
(`sdk/rust/interos-std/src/tls/trust.rs`, `status()`; the browser's start page
quiet line and the no-anchor failure body carry them). The clock state is
honest by construction: this platform has no independently verifiable time
source — under QEMU the CMOS RTC is emulated from the host clock, and the
compatibility runtime's clock is instruction-count-advanced — so the status
reports `Unavailable` or `Synthetic` and no screen claims a verified validity
window. The CRL state reports `NotChecked`: OCSP is out of scope for this
platform, and the plain anchor-verification path supplies no CRL. The anchor
set's durability is journal kind 14 (Section 5.4), and the OS still ships no
anchor: what persists is only what the device's own operator installed.

The envelope is the target format for the six artifact classes named in
Section 3.4 — the native `.rapp`, the OTA package, the OTA metadata, the boot
image, the recovery artifact and the update record — and the kernel
verification seam (`kernel/src/crypto/signature_envelope.rs`) implements
device-owned `ArtifactClass` policy checks over it, verifying Ed25519,
ML-DSA-65 and ML-DSA-87. It has no verifier for SLH-DSA-SHA2-128s or
ECDSA-P256-SHA256: it refuses to verify them, so any policy that requires one
of them fails closed rather than falling back to the classical signature. The
wire-format migration is staged (Section 7) because a wire format that
required a signature nobody can yet produce would be a format that cannot be
built.

## 7. Staged adoption plan

| Stage | Content | Status |
| :--- | :--- | :--- |
| 0 | Inventory the cryptographic surface; rank by CRQC impact | **Implemented** |
| 1 | FIPS 202 SHA-3 / SHAKE in first-party code | **Implemented and tested** (`crates/interos-pqc/src/sha3.rs` for `Sha3_256`, `Shake128`, `Shake256`; `Sha3_512` in `crates/interos-pqc/src/mlkem.rs`; vectors from FIPS 202, Section 9.1) |
| 2 | FIPS 203 ML-KEM-768 (key encapsulation) | **Implemented and tested** (`crates/interos-pqc/src/mlkem.rs`, checked against NIST ACVP vectors; Section 9.1) |
| 3 | FIPS 204 ML-DSA (signatures): ML-DSA-44, ML-DSA-65, ML-DSA-87 | **Implemented and tested** (`crates/interos-pqc/src/mldsa.rs`, first-party and dependency-free, checked against the published vectors in `crates/interos-pqc/tests/mldsa_wycheproof_kat.rs`; Section 9.1) |
| 4 | FIPS 205 SLH-DSA-SHA2-128s (long-lived offline roots) | Specified, not implemented; the kernel envelope path refuses to verify it, and a policy that requires it fails closed with no classical fallback |
| 5 | Versioned hybrid envelope + device-owned policy | **Implemented and tested** (`crates/interos-pqc/src/envelope.rs`, Sections 3, 4) |
| 6 | Kernel verification seam over the envelope | **Implemented and tested** (`kernel/src/crypto/signature_envelope.rs`; verifies Ed25519, ML-DSA-65 and ML-DSA-87 against the owner-installed roots; refuses to verify SLH-DSA-SHA2-128s and ECDSA-P256-SHA256, and fails closed for a device on which the owner installed no post-quantum root) |
| 7 | Wire-format migration: RAPP v5, OTA v2, update record v2 | **RAPP v5 implemented and tested** (`kernel/src/package/rapp.rs`, `kernel/src/crypto/signature_envelope.rs`, `tools/interos.py`, `tests/test_rapp_hybrid_envelope_contract.py`; Section 3.5). OTA v2 and update record v2 specified, not implemented. The kernel enforces the hybrid policy on the OTA package (`kernel/src/ota.rs`) and the boot slot package (`kernel/src/boot/mod.rs`) through the **durable admission floor** (Section 5.4), consulted unconditionally: a device whose floor is ratcheted — or whose kind-11 record could not be read, which fails closed — requires a hybrid envelope even with no trusted update post-quantum root today. Only a never-provisioned device (Absent floor, nothing ratcheted, no trailing envelope) admits the classical-only path — the staged fleet behaviour — and a provisioned device keeps hybrid-required for life: the ratchet never lowers, so revoking every root does not silently downgrade the device's admission policy. The update record has **no production enforcement**: `kernel/src/update.rs` is a `#[cfg(test)]`-gated reference seam. What is still missing for the OTA package and the update record is a new versioned container format |
| 8 | TLS 1.3 hybrid key exchange X25519MLKEM768 | **Implemented and tested in the SDK client** (`sdk/rust/interos-std/src/tls/handshake.rs`, `0x11EC` preferred with an `X25519` `0x001D` fallback still offered; see Section 8) |
| 9 | Boot-chain post-quantum verification (requires a boot component that can be measured) | Signed boot-metadata verification is implemented for x86_64 and AArch64 (Section 11) and NOT IMPLEMENTED for RISC-V; a *measured* boot chain remains specified, not implemented, and is blocked on the absence of a repository-owned bootloader and any hardware anchor (Section 11.3). The formal Gate A re-scope — verified boot of the executed payload is NOT IMPLEMENTED on every architecture, and the signed-bootloader work order is the recorded path to closing it — is Section 11.4 |
| 10 | Independent review of the end-to-end path | Not started |

The order matters. Stage 6 lands before Stage 7 on purpose: the seam and its
fail-closed behaviour can be proved while the wire formats still carry the
classical signature they carry today. Stage 7 has now landed for native
`.rapp` packages, which are the only artifact class whose *format* carries the
envelope. The OTA package and the boot slot package have moved onto the seam
without a new format: each carries an `IOSQ` envelope alongside the bytes it
already carried, and the kernel's enforcement on them is keyed to the durable
admission floor (Section 5.4), consulted unconditionally — not to the
accidental presence of roots in RAM (`kernel/src/ota.rs`,
`kernel/src/boot/mod.rs`). The update record has not moved onto any
enforcement: `kernel/src/update.rs` is a `#[cfg(test)]`-gated reference seam,
and no update-record artifact is admitted anywhere today. The recovery
artifact has no signature verification path, and the OTA metadata record's
digest is unkeyed, so no policy can be enforced on either of them until a
format and a verifier exist for them.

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
  server certificate with Ed25519 or ECDSA-P256-SHA256; the SDK client does not
  use the repository's ML-DSA verifiers for session authentication, so the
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
   kernel-task stack on the strength of the host figure alone. This repository's
   kernel task stack is 128 KiB (`kernel/src/task/mod.rs`, `TASK_STACK_SIZE`),
   so the 16 KiB concern is about a smaller constrained stack, not about the
   stack this kernel allocates.

## 9. What a primitive must pass before it is used

A primitive is not "done" when it compiles. It is done when:

1. **Known-answer tests.** NIST ACVP vectors for the exact parameter set. The
   implementation is checked against the vectors, not against another
   implementation of ours. The ML-DSA corpus is the NIST-supplied C2SP
   Wycheproof `testvectors_v1` corpus rather than an ACVP corpus; it is
   published and standard-derived, but it is not ACVP, and Section 9.1 names
   the source it actually came from.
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
   depending on the parameter set. The ML-DSA and SLH-DSA figures were recorded
   before the first-party ML-DSA implementation existed and are not
   measurements of the code in this repository.

   The first-party verifier has since been measured on the host: the
   verification path of `crates/interos-pqc/src/mldsa.rs` runs in a 65 KiB
   stack for all three parameter sets (the smallest stack on which the
   verification completes without overflowing — 64 KiB overflows), measured by
   running the verification on a thread with a fixed stack size in a host
   release build. That is a host figure and not a constrained-target one, and
   the constrained target has not been measured. It is nevertheless the number
   that matters for the kernel: a kernel task's stack is 128 KiB
   (`kernel/src/task/mod.rs`, `TASK_STACK_SIZE`), so the verification fits a
   task stack with headroom, while it does not fit a 16 KiB stack.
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
something other than this repository. The rows that name a first-party source
are the seams and the trust store: they have no published vector, and they are
listed here so a reader can see where each implementation is exercised.

| Algorithm | Test | Source | Identifying detail |
| :--- | :--- | :--- | :--- |
| SHA3-256, SHAKE128, SHAKE256 | FIPS 202 known-answer vectors | FIPS 202, Appendix A | `crates/interos-pqc/src/sha3.rs` |
| SHA3-512 | FIPS 202 known-answer vectors | FIPS 202, Appendix A | `crates/interos-pqc/src/mlkem.rs` |
| ML-KEM-768 key generation | NIST ACVP `ML-KEM-keyGen-FIPS203`, `tcId` 26 | `usnistgov/ACVP-Server`, `gen-val/json-files/ML-KEM-keyGen-FIPS203/{prompt,expectedResults}.json` | ML-KEM-768 group, `d` = `662F991D…`, `z` = `C843F558…`, expected `ek` = `7CA3A46E…`, `dk` = `7C0546F5…` |
| ML-KEM-768 encapsulation | NIST ACVP `ML-KEM-encapDecap-FIPS203`, `tcId` 26 (encapsulation) | `usnistgov/ACVP-Server`, `gen-val/json-files/ML-KEM-encapDecap-FIPS203/{prompt,expectedResults}.json` | `ek` = `018A1FC1…`, `m` = `E6FDBF2B…`, expected `c` = `B26B4FCF…`, `k` = `35EF26BA…` |
| ML-KEM-768 decapsulation | NIST ACVP `ML-KEM-encapDecap-FIPS203`, `tcId` 86 (decapsulation) | same file | `dk` = `12776FCB…`, `c` = `889E8A91…`, expected `k` = `B7B86CEC…` |
| Ed25519 | RFC 8032 §7.1 TEST 1 and TEST 2 | RFC 8032 with errata `eid7031` applied | `kernel/src/crypto/ed25519.rs`; the second case also asserts that a flipped signature bit is rejected |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 key generation and signing | Published known-answer vectors: public key, empty-context signature and the signature over the published `context` string | C2SP/Wycheproof `testvectors_v1`, `mldsa_{44,65,87}_sign_seed_test.json` (Apache-2.0, NIST-supplied vectors) | `crates/interos-pqc/tests/mldsa_wycheproof_kat.rs` with the vector bytes in `crates/interos-pqc/tests/fixtures/mldsa_wycheproof_vectors.rs`; the implementation is `crates/interos-pqc/src/mldsa.rs` |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 verification | Published known-answer vectors: the modified signature that must be refused | C2SP/Wycheproof `testvectors_v1`, `mldsa_{44,65,87}_verify_test.json` (Apache-2.0, NIST-supplied vectors) | `crates/interos-pqc/tests/mldsa_wycheproof_kat.rs`; the modified signature is refused, and so are the published signature under the wrong context and a signature presented over another message |
| ML-DSA-65 and ML-DSA-87 in the device envelope path | Kernel unit tests over the device-owned policy and the trust domains | first-party implementation, no external source | `kernel/src/crypto/signature_envelope.rs`: `a_hybrid_envelope_verifies_against_installed_roots`, `a_post_quantum_root_does_not_cross_the_trust_domains`, `an_uninstalled_post_quantum_root_is_refused`, `a_revoked_post_quantum_root_is_refused`, and `policy_for_requires_mldsa65_and_refuses_a_bad_post_quantum_signature` (a bad post-quantum signature is refused even when the classical one is good) |
| Post-quantum trust roots and their persistence | Kernel unit tests over the journal image | first-party implementation, no external source | `kernel/src/package/revocation.rs`: `trusted_pq_keys` for application packages and `trusted_update_pq_keys` for update, recovery and boot-image artifacts, each keyed by the SHA-256 identifier of the public key and each holding a `PqTrustRoot { algorithm, public_key, publisher }`; both domains are journalled together under kind `11`, and the current image (magic `PQT2`) carries the device's durable admission floor alongside them. The image round-trips (`the_post_quantum_trust_image_round_trips`), a malformed image is refused (`a_malformed_post_quantum_trust_image_is_refused`), a root of the wrong length is refused (`a_post_quantum_root_of_the_wrong_length_is_refused`), a legacy `PQT1` image restores its roots and synthesizes the floor its provisioning implies, and the floor round-trips, ratchets up and never down (`the_admission_floor_round_trips_through_the_pq_trust_image`, `the_admission_floor_ratchets_up_and_never_down`), update admission follows the floor rather than the raw root map (`update_admission_follows_the_floor_not_the_raw_root_map`), and a trust record filed under the wrong identifier is refused at decode time (`a_trust_record_filed_under_the_wrong_identifier_is_refused_at_restore`) |

The repository reproduces the vector bytes in its own test files and does not
vendor the ACVP JSON. The `tcId` values above identify the exact upstream test
cases the checked-in bytes come from, so a reader can pull the upstream files
and compare. The ML-DSA vectors are reproduced the same way, from the C2SP
Wycheproof `testvectors_v1` corpus. The recipe for applying them is the one
the test harness names: the published seed goes to the key generation, the
signature under test is the deterministic one — the random value is
thirty-two zero bytes — and the verify corpus holds both the signatures that
have to be accepted and the ones that have to be refused.

Negative cases are part of the same discipline: the ML-KEM tests cover a
corrupted encapsulation key (FIPS 203 §7.2 modulus check), a corrupted
decapsulation key (the §7.3 hash check) and a corrupted ciphertext (implicit
rejection), the Ed25519 test covers a tampered signature, and the ML-DSA tests
cover a modified signature, a signature presented under a context it was not
made with, and a signature presented over another message.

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
  `crates/interos-pqc/src/mlkem.rs`, the ML-DSA `SecretKey` in
  `crates/interos-pqc/src/mldsa.rs`, and the kernel's `HardwareRng`.
- `crates/interos-pqc/src/zeroize.rs` also provides the `Zeroizing<T>` guard, a
  wrapper whose `Drop` wipes the value it owns. WHY A GUARD AND NOT A WIPE CALL:
  a wipe written on the success path is skipped by every early return a `?`
  takes, so a secret that survived an error was a secret nobody wiped. The
  secret-producing paths now *return* the guard — `expand_s`, `expand_mask`,
  `matrix_vector_mul` and `vector_mul_by_poly` in `crates/interos-pqc/src/mldsa.rs`,
  and `sigma`, `r_hat`, `m_prime`, `k_prime` and `r_prime` in
  `crates/interos-pqc/src/mlkem.rs` — so the secret never exists unwrapped. The
  guard deliberately has no `clone` and no `into_inner`, and the ML-DSA
  `SecretKey` is not `Clone` either, so a wrapped secret cannot acquire a
  second owner by copying the object. The guard's guarantee is about the value
  it owns: it wipes that value on scope exit, including the early return a
  `?` takes. It is not a proof that no copy of the bytes ever existed — the
  guard derefs to the value it holds, and a `Copy` type can therefore be read
  out by value — so the call sites that do that wrap the copy again, and every
  copy of a secret in this crate is owned by a guard. The ML-DSA XOF streams
  `Xof128` and `Xof256` wipe the block they absorbed in their own `Drop`, and
  `DecodedSecretKey` holds its decoded vectors in the same guard, so a
  non-canonical secret key wipes what it had already decoded.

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
  accumulator `acc` as soon as the message is recovered, before the ciphertext is
  re-encrypted and before the shared secret is derived;
- the ML-DSA signer's seed material, its NTT-form working vectors and its hint
  input are scoped, so a rejection-sampling attempt that gives up leaves nothing
  behind.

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
this repository is the first-party implementation described in Section 9.1:
FIPS 203 ML-KEM-768 in `mlkem.rs`, FIPS 202 SHA-3/SHAKE in `sha3.rs`, and
FIPS 204 ML-DSA in `mldsa.rs`. The `ml-kem` fallback above has not been
approved and has not been added, and the `ml-dsa` crate has not been added
because the standard was implemented first-party instead.

## 11. Boot integrity: the signed boot-metadata chain

This section is the normative status of signed boot-integrity metadata per
architecture. It exists because the rest of this document describes
signature *envelopes* and *policies*, and a reader could reasonably conclude
from Section 6's table that every architecture verifies the same things at
boot. They do not. Section 11.4 records the formal Gate A re-scope that sits
on top of this section: verified boot of the executed payload is not
implemented on any architecture, and no OTA signature may be presented or
consumed as verified boot.

### 11.1 Status per architecture

**x86_64 — implemented and tested.** The signed boot-metadata pair (record +
envelope) is verified in `kernel/src/storage/verified.rs`
(`load_signed_boot_metadata`, `verify_signed_boot_metadata_bytes`) under the
boot-image class policy (Ed25519 + ML-DSA-65, Section 4.3). The verified
profile refuses invalid metadata and refuses replayed metadata whose
generation is below the anchored **cross-boot generation floor** (the F4-1b
check), and binds the record's inventory digest to the device's armed system
inventory. The floor is anchored on **journal kind 12** with the `IOBG`
record (`BOOT_GENERATION_FLOOR_JOURNAL_KIND`): accept-equal, refuse-older,
ratchet-upward-only, software-trusted replay refusal. The guest journey is
`tests/verify_signed_boot_metadata_x86_64.py`.

**AArch64 — implemented (commit 72b534ae) and guest-journey tested.** The
architecture-neutral half lives in the shared core,
`kernel-aarch64/kernel-core/src/boot_trust.rs` (`run_boot_integrity_gate`),
which both constrained kernels link; the AArch64 boot path calls the gate in
`kernel-aarch64/src/main.rs` after the VFS snapshot restore and the
protected-read arm. The gate seeds the update trust store from the carrier,
verifies the record + envelope pair (Ed25519 + ML-DSA-65, boot-image class:
both signatures must verify, an envelope smuggling another scheme is
refused, a missing post-quantum root is a refusal and never a classical
fallback), checks the anchored generation floor (journal kind 12, `IOBG`),
binds the record's inventory digest to this kernel's armed read-only system
inventory, and ratchets the floor only after a successful bind. An **absent**
pair stands down to the kernel's own self-provisioning and the boot says so
("this boot is NOT attested"); a **refused** pair halts through the panic
banner before any lifecycle surface or PID 1. The carrier is the VFS snapshot
(journal kind 4, `DTA1`) under `/data/provision/` — not journal kinds 9/11,
because on this architecture kind 9 is the journal selftest's per-boot
generation counter and would shadow a `UTK1` record at the next boot. The
primordial boot stack was enlarged to 256 KiB for this path (measured peak:
`kernel_main` frame ≈29.9 KiB + the ML-DSA-65 verify chain ≈123.3 KiB).
Provisioning verbs (`OTA_TRUST`, `PQ_TRUST_BEGIN/CHUNK/COMMIT`,
`BOOT_META_BEGIN/CHUNK/COMMIT`) exist only under the `debug-control-plane`
feature. The guest journey is
`tests/verify_signed_boot_metadata_aarch64.py` (six boots: fresh disk
absent → provision → upload; reboot verifies, binds and ratchets the floor;
reboot accepts an equal generation; a replayed generation 0 is refused and
halts; a tampered record is refused by the signature).

**RISC-V — NOT IMPLEMENTED.** `kernel-riscv64` links the boot-trust core as
dead weight and verifies nothing at boot: any signed boot-metadata pair on
the data disk is ignored. The kernel prints one explicit honest line during
early boot ("boot-integrity verification NOT IMPLEMENTED on RISC-V: signed
boot metadata on the data disk is ignored; this boot is NOT attested")
instead of booting silently. The five evidenced blockers, each checked
against the tree:

1. **No call site.** `run_boot_integrity_gate` is called from
   `kernel-aarch64/src/main.rs` only; nothing in `kernel-riscv64` invokes it.
2. **No provisioning verbs.** The RISC-V console has the RAPP publisher
   trust verbs but no `OTA_TRUST` / `PQ_TRUST_*` / `BOOT_META_*` verbs, so
   no carrier can be provisioned on this architecture even if a gate existed.
3. **Stack budget.** The RISC-V kernel task stack is 64 KiB
   (`kernel-riscv64/src/task.rs`, `STACK_SIZE`); the ML-DSA-65 verify chain
   measured ≈123.3 KiB on AArch64, which is why that architecture needed a
   256 KiB boot stack. The chain does not fit the RISC-V budget as the code
   stands.
4. **No inventory digests.** `kernel-riscv64`'s VFS has no
   `protected_inventory` / `provision_protected_root` equivalent, so there is
   no armed system inventory for a gate to bind a record's digest against.
5. **No journey.** Guest boot journeys exist for x86_64 and AArch64
   (`tests/verify_signed_boot_metadata_*.py`); none exists for RISC-V.

Full RISC-V gate integration is a separate increment; until it lands, the
status word for RISC-V boot integrity is **Not implemented** (Section 0),
and every boot reports that honestly.

### 11.2 Carrier protection on AArch64 (the `/data/provision/` write block)

The AArch64 carrier nodes live under `/data/provision/` inside the app-visible
VFS, so the VFS had to be told that the carrier is not app-writable — and had
to be told carefully, because the existing `protected_path()` predicate does
**double duty**: it is the app-write block (open/write/unlink/mkdir) *and*
the snapshot-decode validity gate (`decode_snapshot` refuses any record whose
path it covers). Folding `/data/provision/` into `protected_path()` would
make the decoder refuse the carrier, so `restore_persistent_snapshot` would
fail on every provisioning boot and the gate would then classify the pair as
Absent and silently stand down — a brick wrapped as an attestation downgrade.

The fix separates the two concerns (`kernel-aarch64/src/vfs.rs`):

- `protected_path()` is **unchanged** and remains the decode-validity gate:
  `/data/provision/` records must stay decodable so the carrier can be
  restored.
- A new `app_write_protected()` predicate — `protected_path()` plus
  `/data/provision` and its `/data/provision/` prefix — is the app-write
  block. It is enforced in `open()` (write opens), `unlink()`, `mkdir()`, and
  as defense in depth in `write()`, which re-checks the resolved node's path
  by inode. An app holding `FileSystemWrite` can no longer overwrite the
  trust roots, delete the metadata pair, or create nodes under the carrier.
- Two kernel-internal paths deliberately bypass the block, and must keep
  doing so: `create_file()` (not reachable from any syscall — the syscall
  surface is open/read/write/unlink/mkdir/close/sync/get_file_content — and
  exactly how the debug-console provisioning verbs persist the carrier,
  including re-provision overwrites) and `restore_persistent_snapshot()`
  (inserts nodes directly into the node map, which is what keeps the carrier
  restorable).
- Reads of `/data/provision/` stay allowed: the carrier holds public keys and
  metadata, not secrets, and the boot gate reads it through
  `get_file_content`, which has no write check.

The wiring is pinned by a host-runnable contract
(`tests/test_boot_carrier_protection.py`) and by in-guest unit tests in
`kernel-aarch64/src/vfs.rs`'s test module (app-context refusals for
open/unlink/mkdir/write, kernel `create_file` provisioning and re-provision,
decoder acceptance of carrier records — the bricking guard — and the
positive control that the rest of `/data/` stays app-writable). The unit
tests are type-checked on the host with `cargo check --tests` but cannot be
*executed* on a host: the aarch64 kernel's inline assembly cannot be
code-generated for an x86/ARM host target, so its test harness does not
build here. That is stated rather than papered over.

### 11.3 What no architecture has — the honest baseline

- **No hardware root of trust.** No architecture in this repository has a
  ROM anchor, measured boot, or a secure element / TPM. No boot path is
  hardware secure boot or measured boot, on any architecture.
- **The roots are software-held on writable media.** The trust anchor is the
  kernel image plus the owner-installed roots, and on AArch64 the carrier
  itself lives on the writable data disk. An attacker who can rewrite the
  whole disk defeats the generation floor, the CRL and the roots: signatures
  bind what the anchor attests, and the anchor is software on the same
  media being protected. The carrier write block (Section 11.2) raises the
  bar for an app-shaped attacker holding a filesystem capability; it is not
  a defense against disk-level attack.
- **All trust provisioning and revocation channels are debug-console-only.**
  They are compiled out of production images (the `debug-control-plane`
  feature gates them), the console carries no capability and no caller
  identity, and no owner-facing authenticated provisioning channel (a
  syscall or an owner service) exists yet.
- **There is no field trust-rotation path today.** Installed roots cannot be
  rotated or replaced on a shipped device through any authenticated channel.
- **A hash is not a signature, and a test-only verifier is not a secure boot
  chain.** Unkeyed digests (the OTA metadata record) detect torn writes, not
  forgery. The generation floor is a software-trusted journal record. A
  verifier exercised only by unit tests or a synthetic guest journey proves
  the device's admission behaviour, not a production boot chain. The formal
  re-scope recorded over this baseline — no asymmetric signature covers the
  payload that actually boots on any architecture — is Section 11.4.

### 11.4 Gate A re-scope: verified boot of the executed payload is NOT IMPLEMENTED

> **Decision record (2027-01-01).** The repository owner chose the direction
> for O1 — the top-ranked remaining security finding, P0 in the audit backlog
> (`docs/audit/INTEROS-AUTONOMOUS-PROGRESS.md`, "Updated backlog") — by
> explicit choice: **formal Gate A re-scope first.** Document Gate A honestly
> as NOT IMPLEMENTED in the release documents, stop treating any OTA
> signature as verified boot, and record the signed-bootloader work order in
> subsection (d) below as the path that would actually close it. This section
> is that record and the single source of truth for boot-trust status; the
> other living documents (`RECOVERY_AND_UPDATES.md` §4 and §6,
> `QEMU_PHONE_PLATFORM.md` §6) point here rather than restating it.

**What Gate A is.** Gate A is the architecture/security release gate of work
order Part 14 (`docs/audit/INTEROS-COMPLETION-AUDIT.md`, a dated snapshot of
HEAD `39df9810`): "Gate A (architecture/security): IN PROGRESS — caps/IPC
gates committed; full memory-safety/IPC/verified-boot audit pending." The
same document sets the rule this record obeys: "A failed gate remains failed.
No gate is declared passed on the basis of a module existing or a test of a
mock."

**(a) Gate A's verified-boot criterion is NOT IMPLEMENTED on every
architecture.** No asymmetric signature covers the bytes that actually
execute at power-on:

- **x86_64.** QEMU boots `target/inter-os-bios.img` — a BIOS/MBR image built
  by `bootloader` 0.11 that embeds the packaged kernel ELF
  (`docs/QEMU_PHONE_PLATFORM.md` §2, "Boot Mode: BIOS disk image — MBR
  partition table with embedded kernel"). Nothing signs that image or the ELF
  inside it. The kernel says so on every boot:
  `[BOOT] Verified boot: NOT IMPLEMENTED. No dm-verity measurement of the
  real system partition exists; no fixed Merkle root is provisioned and no
  partition block is attested at boot.` (`kernel/src/main.rs:187`) and
  `[BOOT] Hardware Secure Boot: NOT IMPLEMENTED (unmeasured BIOS/QEMU boot
  path; software-authenticated image manifest only).`
  (`kernel/src/main.rs:217`).
- **AArch64.** QEMU `-kernel` / Fastboot v2 loads the kernel image
  (`docs/ARCHITECTURE.md` §9, "Boot Chain"). No signature covers the loaded
  kernel bytes. The boot-integrity gate
  (`kernel-aarch64/src/main.rs:586` → `run_boot_integrity_gate`,
  `kernel-aarch64/kernel-core/src/boot_trust.rs:1349`) verifies signed boot
  *metadata* and halts on refusal — it attests the boot and binds the system
  inventory; it does not sign the executed kernel image, and nothing verifies
  that image before it executes.
- **RISC-V64.** Nothing verifies at boot; the kernel prints its honest line
  on every boot (`kernel-riscv64/src/main.rs:74`: "boot-integrity
  verification NOT IMPLEMENTED on RISC-V: signed boot metadata on the data
  disk is ignored; this boot is NOT attested").
- **No hardware anchor on any architecture** (Section 11.3): no ROM anchor,
  no measured boot, no secure element or TPM. There is nowhere to root trust
  in the executed bytes.

So the phrase "verified boot" must not describe any current boot path on any
architecture. Gate A cannot honestly close: its verified-boot criterion stays
open, and any release note, document, or commit message that treats an OTA
signature, the boot-metadata chain, or the carrier write block as verified
boot is wrong and must be corrected to point here.

**(b) What the OTA signatures cover: the update artifact and the update
decision — not the executed bytes.** The signed OTA path verifies the update
*artifact* (package manifest + payload digest + publisher signature;
Ed25519, plus ML-DSA-65 under the device's policy — Sections 4.3 and 7
stage 7) and the update *decision* (slot selection, version floor, trial
accounting, rollback — `kernel/src/ota.rs::report_durable_ota_state`). It
does not cover the BIOS/MBR image or the executed kernel image:

- On x86_64 the executed kernel is always the ELF embedded in the BIOS
  image; "pre-kernel BIOS chainload not implemented"
  (`kernel/src/ota.rs:591` telemetry; `docs/RECOVERY_AND_UPDATES.md` §6).
  The slot's bytes are never executed by the running system's boot path.
- `running_image_matches` (`kernel/src/ota.rs:560-581`) is a read-back
  comparison — the selected slot's image digest against the running boot
  drive's digest — logged as `true`/`false`/`unreadable`; a mismatch halts
  nothing. It is attestation, not enforcement.
- The finding, as recorded in the audits (provenance: dated snapshots of
  HEAD `39df9810` with verify-every-claim banners; every cited line was
  re-verified against current source for this record): "no asymmetric
  signature on the payload that actually boots (BIOS/MBR `bootloader` 0.11);
  the signed OTA slot is a decision, not the executed image"
  (`docs/audit/INTEROS-KNOWN-LIMITATIONS.md:66-69`;
  `docs/audit/INTEROS-AUTONOMOUS-PROGRESS.md:173-178,218-219`;
  `docs/audit/INTEROS-SECURITY-AUDIT.md:72-73`).
- Where a journey says the guest "boots the new slot" (Section 4.3's hybrid
  OTA description; `docs/QEMU_PHONE_PLATFORM.md` §6), "boots" means the
  guest's OTA boot stage selects, verifies, accounts and attests the staged
  slot on the next boot; the executed bytes still come from the BIOS image.
  `tests/verify_hybrid_ota_qemu.py` journey 1 reboots the same development
  image and asserts the OTA telemetry — its staged payload is a synthetic
  image that never executes.

An OTA signature must never be presented or consumed as verified boot. It is
update-artifact authentication plus update-decision attestation. The O2
increment (§5.5) strengthens update-decision trust — the device's own commits
are sealed and unkeyed state is refused or clamped fail-closed — and changes
nothing here: the executed bytes remain unsigned, and no part of the commit
seal or the clamp may be presented as verified boot.

**(c) What exists and is committed — the re-scope erases none of it.**

- **The signed boot-metadata chain** (Section 11.1) — x86_64
  (`kernel/src/storage/verified.rs:670,767`) and AArch64
  (`kernel-aarch64/kernel-core/src/boot_trust.rs:1349`, called from
  `kernel-aarch64/src/main.rs:586`): both refuse invalid metadata fail-closed,
  refuse replayed generations, and bind the inventory digest. What they sign
  is the metadata record, not the executed image bytes, and an absent pair
  stands down to self-provisioning (x86: "absence is the only state that
  stands down to self-provisioning", `kernel/src/storage/verified.rs:714-719`;
  AArch64: the boot says "this boot is NOT attested").
- **Boot-carrier write protection (AArch64)** — commit `59e34dfb`:
  `app_write_protected()` blocks app-shaped writes to the `/data/provision/`
  carrier (`kernel-aarch64/src/vfs.rs`; pinned by
  `tests/test_boot_carrier_protection.py`). This is write protection of the
  carrier, not payload signing: it raises the bar for an app-shaped attacker
  holding a filesystem capability, and it is no defense against disk-level
  attack (Section 11.3). RISC-V has no gate to protect; it prints its honest
  NOT IMPLEMENTED line instead (`kernel-riscv64/src/main.rs:74`).
- **The artifact envelope machinery** (Sections 3, 4 and 6): versioned
  envelopes, explicit algorithm identifiers, device-policy-decides —
  implemented and tested for signature-bearing *artifacts* (`.rapp` packages,
  OTA packages, boot-slot packages, and the boot-metadata record under the
  `BootImage` class, `kernel/src/storage/verified.rs:762-766`). The machinery
  does not cover the boot payload today. The line between artifact coverage
  and boot-payload coverage is exactly what this section records.
- **The embedded Ring-3 image manifest** (`kernel/src/main.rs:192-241`):
  build-time SHA-256 digests verified at boot — integrity against the
  build-time values compiled into the kernel, not an asymmetric signature,
  and the anchor is the kernel image itself (Section 5.3: "integrity against
  corruption, not authenticity against a substituted image"; Section 11.3:
  "a hash is not a signature").
- **The fail-closed NOT IMPLEMENTED boot lines** (`kernel/src/main.rs:187,217`
  on x86_64; `kernel-riscv64/src/main.rs:74` on RISC-V): the platform reports
  the gap on every boot instead of implying coverage.

**(d) The path to closure: the signed-bootloader work order — recorded, NOT
scheduled, NOT implemented.** Closing Gate A's verified-boot criterion
requires a repository-owned first-stage verifier that runs *before* the
kernel image executes. The increments, as a sketch:

1. **First-stage design and anchor provisioning.** Design a
   repository-owned first-stage verifier that verifies a hybrid Ed25519 +
   ML-DSA-65 signature over the boot payload (the kernel image bytes) and
   fails closed — halts before kernel execution — on tamper, refusal or
   absent anchor. The trust anchor must be provisioned out-of-band: a
   developer/QEMU anchor for today's tree (anchor bytes baked into the first
   stage at build time, or a QEMU-provided mechanism). This is the "external
   bootloader + out-of-band trust anchor" the finding requires
   (`docs/audit/INTEROS-AUTONOMOUS-PROGRESS.md:175-177`).
2. **x86 BIOS/MBR integration.** Wire the verifier into the `bootloader`
   0.11 BIOS/MBR image build, which today loads the single packaged kernel
   ELF with no check (`docs/QEMU_PHONE_PLATFORM.md` §6, "Honest Bootloader
   Boundary").
3. **AArch64/RISC-V boot-chain integration.** The same verifier over the
   QEMU `-kernel`/Fastboot v2 path and the RISC-V boot-firmware path,
   composing with the Section 11.1 metadata gate (the first stage signs the
   executed bytes; the metadata chain attests and binds the inventory) and
   resolving the RISC-V blockers of Section 11.1 — in particular the 64 KiB
   task stack against the ≈123.3 KiB ML-DSA-65 verify chain: the first stage
   must fit its own budget or verify with a smaller footprint.
4. **QEMU verification journeys with tamper-negative evidence.** Guest
   journeys that tamper with the boot payload bytes and prove the first stage
   refuses to execute (halt before any kernel serial output), with the
   positive control (untampered payload boots) and the absent-anchor refusal
   case — the evidence shape Section 11.3 demands before any boot-chain
   claim ("a test-only verifier is not a secure boot chain").

Status of (d): **not scheduled and not implemented.** No timeline, no branch,
no prototype exists in this tree. Until it lands there is no honest "verified
boot" claim on any architecture, and Gate A's verified-boot criterion stays
open.

## 12. Related documents

- [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md) — the vocabulary
  for implemented, tested and verified.
- [RAPP Package Format](RAPP_FORMAT.md) — the native package format today.
- [Recovery and Secure Updates](RECOVERY_AND_UPDATES.md) — the update and
  recovery transactions.
- [System Architecture](ARCHITECTURE.md) — isolation, IPC and the kernel
  boundary.
