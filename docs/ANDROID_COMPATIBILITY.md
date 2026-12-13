# Android Compatibility Runtime (ACR)

InterOS Core includes an **unprivileged userspace Android Compatibility Runtime**
for a bounded subset of Android APK applications. Native `.rapp` applications
remain the primary platform format; ACR is a compatibility subsystem, not a
claim of full Android or Google Play Services parity.

This document describes the implementation in this repository and separates
source presence, host tests, QEMU acceptance, and physical-hardware evidence.
A source implementation or an audit count is not, by itself, proof that an APK
can run.

## 1. Component map

| Component | Responsibility |
| :--- | :--- |
| `crates/interos-android-format` | `#![no_std]` parsers for ZIP/APK containers, APK signatures, binary XML (AXML), DEX, `resources.arsc`, ELF, and bounded DEFLATE inflation. |
| `crates/interos-acr` | `#![no_std]` Dalvik VM, framework API subset, Android view model, lifecycle manager, sandboxed VFS, Binder/Parcel subset, and software draw-list rendering. |
| `userspace/system-service` | Unprivileged child-runtime launch. The service verifies the kernel-authenticated artifact digest, parses the APK, attaches bounded runtime resources, and starts the ACR process. |
| `tools/acr_compat_audit.py` | Static APK/DEX coverage report. Its live method inventory is a **class-and-method-name proxy**, not an exact overload/prototype compatibility proof. |

The ACR never runs an APK parser or the Dalvik VM in Ring 0. Application code
runs in an unprivileged userspace process (Ring 3 on x86_64, EL0 on AArch64,
or U-Mode on RISC-V).

## 2. Artifact admission and isolation

An APK is admitted only when all of the following hold:

1. The artifact is the exact byte sequence authenticated by the launch path.
   The child runtime compares its SHA-256 digest with the kernel-authenticated
   code digest before parsing it.
2. APK signing verification succeeds. Unsigned or tampered artifacts are
   refused rather than treated as trusted merely because their ZIP structure is
   readable.
3. `AndroidManifest.xml` parses as binary XML, and the package name is a valid
   application identity before it is used to derive a UID or private path.
4. The manifest audit grants only permissions that the ACR can enforce. APK
   requests for ambient authority are refused.
5. Every shipped DEX file parses and passes the bytecode audit. A missing,
   malformed, or unauditable DEX file refuses the launch.

After admission, each application receives its own VM, package identity,
granted-permission set, and private storage context. The VFS normalizes and
jails paths to the application's permitted Android locations; traversal and
cross-application access are rejected. Components are checked against the
manifest before dispatch, including `enabled`, `exported`, and required
permission state.

## 3. Bounded parsing and runtime resources

### 3.1 Container bounds

The APK ZIP parser:

- accepts at most 4,096 central-directory entries;
- rejects ZIP64, multi-disk archives, encrypted entries, duplicate member
  names, unsafe member names, and inconsistent local/central headers;
- refuses a declared member larger than 128 MiB;
- bounds actual inflated output rather than trusting the attacker-controlled
  declared size. The archive-wide output ceiling is 8 MiB per member and also
  includes a compression-ratio bound.

`ZipArchive::extract_file_with_limit` applies a caller-owned limit to the
actual output buffer, including the inflater's initial allocation. This is
used for runtime resources so a process-specific quota is enforced during
inflation, not only after allocation.

### 3.2 Retained resource set

The manager and child runtime use one shared resource-preparation path. A
launch retains the complete verified set consisting of:

- `resources.arsc`;
- compiled `res/*.xml` layout buffers;
- style/theme bags parsed from the resource table.

The retained-set limits are:

| Limit | Value |
| :--- | ---: |
| Compiled XML members | 4,096 |
| One compiled XML member | 4 MiB |
| `resources.arsc` | 16 MiB |
| Aggregate table + XML | 32 MiB |
| Process-derived aggregate budget | `min(32 MiB, memory_quota / 4)` |

The complete retained set is preflighted before any member is inflated. XML
count, per-member size, table size, and the aggregate table-plus-XML size are
checked together. Actual extraction is bounded again, and malformed resource
tables are refused. The runtime never silently truncates a resource set and
then presents an incomplete application as complete.

## 4. Dalvik and Java-semantics boundary

The VM implements a bounded DEX 035/038 interpreter rather than ART. Its
principal bounds include a 4,096-instruction cooperative slice, a cumulative
1,000,000-instruction VM budget, a bounded object heap, and checked
register/frame access.

Method dispatch uses the referenced DEX prototype rather than method-name
inference:

- static and instance overloads remain distinct;
- `long` and `double` values consume two register words, and the high word is
  reconstructed at the exact declared offset;
- invoke-frame word count is checked before framework dispatch or
  superclass fallback;
- a malformed or truncated wide invoke is reported as invalid bytecode, not as
  an unsupported Android API;
- numeric methods follow Java's exact rules, including canonical float/NaN
  bits, signed-zero distinction, `Integer.hashCode(int)`, and
  `Long.hashCode(long)`.

Resource lookup can resolve a compiled resource ID from `resources.arsc` and
inflate the corresponding compiled AXML layout. A test APK exercises an actual
DEX `Activity.setContentView(int)` invoke and verifies the inflated view.

Framework methods that are not implemented return an explicit unsupported
result. Missing behavior is never replaced with a successful no-op merely to
keep a lifecycle looking healthy.

## 5. Current Fossify File Manager evidence

The repository contains the signed
`emulator/data/apps/fossify_file_manager.apk` fixture. A compatibility audit
run on 2026-12-13 reported:

| Measure | Observed result |
| :--- | ---: |
| APK size | 9,982,225 bytes |
| ZIP entries | 1,947 |
| Signing | APK Signature Scheme v2 |
| DEX files / defined classes | 1 / 6,207 |
| Method IDs | 44,279 |
| Unique DEX opcodes used | 207 |
| Runtime opcode coverage | 218 source-scanned opcodes; none of the 207 used by this APK was absent |
| AOSP/open referenced classes represented | 300 / 985 |
| Invoked signatures whose class and method name are represented | 1,782 / 5,190 |
| Invoked signatures missing or unverified by that coarse scan | 3,408 |
| Native libraries | 4 (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) |

The method figures are deliberately labeled as a **name-coverage proxy**.
Matching `Class.method` does not prove that the exact overload is implemented
or that its Java behavior is correct. Exact overload behavior requires
behavioral tests such as the numeric and layout-invocation suites.

Host tests also exercise the real signed APK through signature/audit refusal,
manifest and DEX parsing, bounded resource attachment, an activity lifecycle,
a view hierarchy, and software rendering. This is **host-tested** evidence. It
does not establish that native `.so` code executes, that every screen is
usable, or that the APK is QEMU- or hardware-verified.

## 6. Verification matrix

| Evidence level | Current status |
| :--- | :--- |
| Source-only | APK/AXML/DEX/resource parsers, bounded inflater, VM, lifecycle manager, sandbox VFS, and framework subset are present in the paths listed above. |
| Host-tested | On 2026-12-13, `cargo test -p interos-android-format` passed 73 tests. An ACR run at `1040ed56` passed 215 library tests and 10 real-APK integration tests, including compiled-layout inflation, exact numeric overloads, signed real-APK lifecycle/render behavior, tamper refusal, and sandbox isolation. `tests/test_acr_compat_audit.py` passed 9 tests. |
| QEMU-verified | `tests/qemu/test_fossify_guest_apk.py` is a live x86_64 QEMU acceptance test for staging, trust, launch, pixel presentation, and touch routing. The existence of this test is not a pass claim; this document does not claim a fresh QEMU pass unless the test output is reported with the change. |
| Hardware-verified | No physical-device APK execution claim is made. No APK result in this document is hardware evidence. |

Test counts are a dated observation, not a permanent compatibility metric.

## 7. Known limitations

- The runtime is not ART: it has no JIT, AOT compiler, runtime dex2oat, ART
  image format, or complete Dalvik/framework implementation.
- Native JNI libraries are parsed/mediated in bounded subsets, but native ARM
  or x86 machine code is not translated or executed by the ACR. An APK that
  depends on a native `.so` for required behavior is not fully compatible.
- The framework API subset is intentionally incomplete. The audit's missing
  method list is a work queue, not a promise that every listed item is safe
  to stub.
- `PreferenceManager.setDefaultValues` currently reports
  `UnsupportedFrameworkApi`; it does not claim to have applied defaults that
  were not applied.
- Resource inflation covers the implemented AXML/resource subset, not every
  Android resource type or theme behavior.
- Proprietary GMS/Play services are not supplied. The sovereign local bridges
  do not make proprietary dependencies compatible.

## 8. Contributor checks

Relevant focused checks are:

```text
cargo test -p interos-android-format
cargo test -p interos-acr
cargo test -p interos-acr --test real_apk_integration
python -m pytest tests/test_acr_compat_audit.py -q
python tools/acr_compat_audit.py emulator/data/apps/fossify_file_manager.apk --repo-root .
```

Before a repository-wide change is considered complete, also run the
workspace checks required by `AGENTS.md`. Do not describe source scans, host
tests, image builds, QEMU output, and physical hardware as interchangeable
evidence.
