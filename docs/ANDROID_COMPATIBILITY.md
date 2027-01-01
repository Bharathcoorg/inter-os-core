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
permission state. Activity-level `android:permission` is enforced for both
explicit and implicit activity starts, against the caller's audited permission
grants and through the same authorization path services and receivers use;
provider read and write permissions are selected per operation. A same-process
caller and a platform caller keep the runtime's existing exemptions.

### 2.1 The signature algorithms the platform verifies

Two verifiers read the APK signing block, and they agree on what "unsupported"
means.

- The **kernel admission verifier** (`kernel/src/compat/android/signing.rs`)
  decides whether an APK may be registered and launched. It computes the AOSP
  chunked Merkle content digest with SHA-256, so it accepts exactly the
  algorithms whose content digest is a 32-byte SHA-256 root and whose
  signature it can check: RSA-PSS with SHA-256 (`0x0101`), RSA PKCS#1 v1.5
  with SHA-256 (`0x0103`), and ECDSA with P-256 and SHA-256 (`0x0201`).
- The **format crate's verifier**
  (`crates/interos-android-format/src/signing.rs`) parses the same signing
  block for the runtime, and accepts the wider set the crate can verify:
  RSA-PSS with SHA-256 or SHA-512 (`0x0101`, `0x0102`), RSA PKCS#1 v1.5 with
  SHA-256 or SHA-512 (`0x0103`, `0x0104`), and ECDSA with P-256 and SHA-256
  (`0x0201`). A SHA-256 algorithm id authenticates a 32-byte content digest; a
  SHA-512 id authenticates a 64-byte one.

Both report an algorithm the platform has not implemented as an unsupported
signature algorithm rather than as an invalid signature: ECDSA with P-521 and
SHA-512 (`0x0202`), DSA with SHA-256 (`0x0301`), Ed25519 (`0x0203`), and any
unknown id. A signature that is malformed, or cryptographically wrong under an
implemented algorithm, is reported as an invalid signature. An unsupported
signature in a signer that also carries a supported one does not stop the
supported one from being verified.

The crate's verifier takes the device's algorithm policy as an argument. Every
required algorithm must be present and verify for every signer, a valid
alternative never substitutes for a required one, and requiring an algorithm
the platform has not implemented refuses the APK. The kernel's admission path
has no such policy argument: its authority is the publisher trust store.

This is classical APK signature verification. No post-quantum APK signature
scheme is implemented, and none is claimed.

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
- style/theme bags parsed from the resource table;
- classpath `*.properties` entries backing `ResourceBundle`.

The retained-set limits are:

| Limit | Value |
| :--- | ---: |
| Compiled XML members | 4,096 |
| One compiled XML member | 4 MiB |
| `.properties` classpath members | 4,096 |
| `resources.arsc` | 16 MiB |
| Aggregate table + XML | 32 MiB |
| Process-derived aggregate budget | `min(32 MiB, memory_quota / 4)` |

The complete retained set is preflighted before any member is inflated. XML
count, per-member size, table size, and the aggregate table-plus-XML size are
checked together. Actual extraction is bounded again, and malformed resource
tables are refused. The runtime never silently truncates a resource set and
then presents an incomplete application as complete.

## 4. Dalvik and Java-semantics boundary

The VM implements a bounded DEX interpreter rather than ART: the full 035
opcode set, and the 035/037/038/039 containers parse, but the opcodes the
038/039 format versions added (0xFA..0xFF -- invoke-polymorphic,
invoke-custom, const-method-handle, const-method-type) are refused by the
bytecode audit before launch and by the VM as a second line of defense. Its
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

The ACR has no RTC source, so its clock is synthetic. `System.currentTimeMillis`,
`new Date()`, and `Calendar.getInstance` all read one documented anchor
constant (`VM_CLOCK_BASE_MILLIS`) advanced by executed instructions, rather
than a hardware reading. Timestamps are therefore monotonic and deterministic,
but they are not wall-clock accurate. The VM likewise has no zone database:
`TimeZone` models UTC and a caller-supplied raw offset only, and
`java.util.Locale.getDefault()` reports a fixed `en_US`.

### 4.1 Implemented `java.util` date, calendar and time-zone surface

`Calendar`/`GregorianCalendar` is modelled as one absolute instant plus a zone
offset, so every field is derived from that instant instead of being cached
per field. Implemented and host-tested behavior:

- constructors selected by declared prototype: `()`, `(TimeZone)`, `(Locale)`,
  `(TimeZone, Locale)`, `(int,int,int)`, and the 5/6-argument forms;
- `get` for the modelled fields (era, year, month, day-of-month, day-of-year,
  day-of-week, am/pm, hour, hour-of-day, minute, second, millisecond,
  zone offset, DST offset);
- `set(int,int)` and `set(int...)` for 3, 4, 5 and 6 leading arguments;
- `getTimeInMillis`, `setTimeInMillis`, `getTime`, `setTime`;
- `add` and `roll`, with real carry/clamp — 2023-02-29 plus one year becomes
  2023-02-28, and `add(MONTH, 1)` from January 31 lands on February 28;
- `getMaximum`/`getMinimum`/`getLeastMaximum`, and `getActualMaximum`/
  `getActualMinimum` computed from the calendar's own month and year;
- `clear()` and `clear(int)`;
- `before`/`after` (accepting a `Calendar` or a `Date`), `equals`, `compareTo`,
  `hashCode`, `isLenient`/`setLenient`, `getFirstDayOfWeek`, `getTimeZone`/
  `setTimeZone`, `getGregorianChange`;
- the static `getInstance()` factory with `(Locale)`, `(TimeZone)` and
  `(TimeZone, Locale)` overloads.

`java.util.Date` covers `<init>()`, `<init>(long)`, `getTime`, `setTime`,
`before`/`after`/`equals`, `compareTo`, `hashCode`, `toString`, `getDate`,
`getDay`, `getHours`, `getMinutes`, `getMonth`, `getSeconds`, `getYear` and
`getTimezoneOffset`.

`java.util.TimeZone` covers `getDefault()`, `getTimeZone(id)`,
`getAvailableIDs()`, `getRawOffset`, `getOffset(long)`, `getID`,
`getDisplayName()`, `setID` and `setRawOffset`. `java.nio.charset.Charset`
covers `forName`, `defaultCharset`, `isSupported`, `name`, `equals`,
`hashCode` and `toString`, with canonical name lookup over the UTF-8,
US-ASCII, ISO-8859-1 and UTF-16 alias sets.

Two rules govern all of the above. First, a live object that is not the type
the method requires is refused with `InvalidBytecode` rather than answered
from an unrelated payload or a fallback clock. Second, a declared prototype
the VM does not model is refused, so an unsupported overload cannot be
silently served by a neighbouring one.

### 4.2 Resource bundles from the verified classpath

`ResourceBundle.getBundle(baseName)` and `getBundle(baseName, locale)` read
only from the `.properties` entries the manager extracted from the signed APK
and attached with `set_classpath_properties`. There is no other public mutator
for that map, so application bytecode cannot widen it or invent a bundle. A
`.properties` body is parsed per `java.util.Properties` logical-line,
separator and escape rules, including line continuations, `key = value`
handling and `\uXXXX` escapes; a malformed `\uXXXX` escape is an
`IllegalArgumentException` rather than a dropped line. Bundles are cached by
(base name, language, country, variant), `keySet`/`getKeys` enumerate them,
and a missing key raises `MissingResourceException`.

## 5. Current Fossify File Manager evidence

The measurements below come from the signed
`emulator/data/apps/fossify_file_manager.apk` fixture. That path is
git-ignored, so the APK is NOT part of this repository: a checkout has the
directory but not the file. The Rust integration tests in
`crates/interos-acr/tests/real_apk_integration.rs` print a skip notice and
return when the fixture is absent, so on a checkout without it their `ok`
line means the case did not run -- read those counts as "ran on a host that
holds the fixture", not as a property of a clean checkout. The audit run on
2026-12-18 reported:

| Measure | Observed result |
| :--- | ---: |
| APK size | 9,982,225 bytes |
| ZIP entries | 1,947 |
| Signing | APK Signature Scheme v2 |
| DEX files / defined classes | 1 / 6,207 |
| Method IDs | 44,279 |
| Unique DEX opcodes used | 207 |
| Runtime opcode coverage | 218 source-scanned opcodes; none of the 207 used by this APK was absent |
| Classes referenced by this APK that ACR dispatches | 264 / 985 |
| Classes that ACR only names without any handler | 60 (reported separately, not counted above) |
| Invoked signatures whose class and method name are represented | 1,899 / 5,190 |
| Invoked signatures missing or unverified by that coarse scan | 3,291 |
| Native libraries | 4 (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) |

The class figure deliberately counts only classes with at least one
`match method_name` dispatch arm. A class that appears in the ACR source as a
string literal — a default payload, a superclass-table row, a reserved field
slot — has no such arm, so every method on it returns an unsupported result.
Counting those would report API support that does not exist, so the audit
reports them in a separate bucket instead.

The method figures are deliberately labeled as a **name-coverage proxy**.
Matching `Class.method` does not prove that the exact overload is implemented
or that its Java behavior is correct. Exact overload behavior requires
behavioral tests such as the numeric and layout-invocation suites.

The new date and calendar APIs above are genuinely reachable from this APK:
its DEX invokes `java.util.Calendar` 183 times across 22 signatures,
`java.util.Date` 55 times across 11 signatures, `java.util.GregorianCalendar`
7 times across 5 signatures, `java.util.TimeZone` 16 times,
`java.nio.charset.Charset` 32 times, `java.util.ResourceBundle` 86 times and
`java.util.Enumeration` twice. An integration test scans the real DEX's
`method_ids` pool for those signatures and asserts the dispatch path answers
them, so the coverage is anchored to the artifact rather than to a hand-typed
subset. `android.view.MotionEvent` (570 call sites in this APK) has a
bounded dispatch arm: its getters answer from the event a touch dispatch is
delivering and fail closed at every other time, so only the delivered-event
window is covered, not the call sites as a whole. The class figure in the
table above predates that arm.

Host tests also exercise the real signed APK through signature/audit refusal,
manifest and DEX parsing, bounded resource attachment, an activity lifecycle,
a view hierarchy, and software rendering. This is **host-tested** evidence. It
does not establish that native `.so` code executes, that every screen is
usable, or that the APK is QEMU- or hardware-verified.

## 6. Verification matrix

| Evidence level | Current status |
| :--- | :--- |
| Source-only | APK/AXML/DEX/resource parsers, bounded inflater, VM, lifecycle manager, sandbox VFS, and framework subset are present in the paths listed above. |
| Host-tested | On 2026-12-18, `cargo test -p interos-acr` passed 256 library tests and 12 real-APK integration tests, including compiled-layout inflation, exact numeric overloads, signed real-APK lifecycle/render behavior, tamper refusal, sandbox isolation, and the real-DEX-driven Calendar/Date/Charset suite. `tests/test_acr_compat_audit.py` passed 13 tests and `tests/test_acr_per_apk_isolation.py` passed 7. |
| QEMU-verified | `tests/qemu/test_fossify_guest_apk.py` is a live x86_64 QEMU acceptance test for staging, trust, launch, pixel presentation, and touch routing. The existence of this test is not a pass claim; this document does not claim a fresh QEMU pass unless the test output is reported with the change. |
| Hardware-verified | No physical-device APK execution claim is made. No APK result in this document is hardware evidence. |

Test counts are a dated observation, not a permanent compatibility metric.

## 7. Known limitations

- The runtime is not ART: it has no JIT, AOT compiler, runtime dex2oat, ART
  image format, or complete Dalvik/framework implementation.
- The signed APK this document measures is not in the repository: the
  `emulator/data/apps/` directory is git-ignored, so a clean checkout cannot
  reproduce the audit numbers or the real-APK integration results without
  supplying that fixture first. The cases print a skip notice and return when
  it is absent, and their `ok` line on such a host means the case did not
  run.
- Native JNI libraries are parsed/mediated in bounded subsets, but native ARM
  or x86 machine code is not translated or executed by the ACR. An APK that
  depends on a native `.so` for required behavior is not fully compatible.
- The framework API subset is intentionally incomplete. The audit's missing
  method list is a work queue, not a promise that every listed item is safe
  to stub.
- Date and calendar APIs have no hardware clock and no zone database: the VM
  clock is a synthetic anchor advanced by instruction count, and `TimeZone`
  models only UTC plus a caller-supplied raw offset. `TimeZone.getTimeZone`
  accepts only UTC-namespaced ids; any real IANA zone fails closed rather than
  being resolved from an incomplete database.
- Week-based calendar fields (`WEEK_OF_YEAR`, `WEEK_OF_MONTH`,
  `DAY_OF_WEEK_IN_MONTH`) are not modelled, because they need locale week rules
  the VM does not have. They return an unsupported result, not a guess.
- `Calendar.getDisplayName` is not implemented. So are the deprecated
  `Date(int,int,int)` and `Date(int,int,int,int,int)` constructors, which
  cannot be expressed without the local timezone the VM does not model.
- `ResourceBundle` only reads `.properties` entries retained from the APK.
  `ListResourceBundle` and the class-based bundle forms are not loaded, and
  there is no fallback to a system bundle.
- `android.view.MotionEvent` has a bounded dispatch arm, not event delivery.
  While the manager delivers a touch through `dispatch_touch_checked`, the VM
  holds the event in flight, and `getAction`/`getActionMasked`, `getX`/`getY`,
  `getRawX`/`getRawY`, `getPointerId`, `getPointerCount`, `getHistorySize`,
  `getDownTime`/`getEventTime`/`getTimestamp` answer from that one event: the
  action discriminant (whose values already match Android's `ACTION_*` codes),
  the coordinate pair the platform recorded — raw answers with the same pair,
  because the bounded input model has no separate screen-absolute stream —
  one pointer at index 0, no retained history, and the event's timestamp,
  subject to the synthetic clock above. The getters read the dispatch context,
  not a receiver object: the runtime never mints a `MotionEvent` on the VM
  heap, so `<init>`, `obtain`, and every method outside that closed set fail
  closed with `UnsupportedFrameworkApi`, and outside the delivery window so do
  the getters — the runtime never answers with coordinates it never observed.
  Application bytecode is still never handed the event as an object, and
  `onTouchEvent` delivery remains unimplemented. This APK touches those
  signatures at 570 call sites; only the delivered-event getter window is
  covered.
- `PreferenceManager.setDefaultValues` currently reports
  `UnsupportedFrameworkApi`; it does not claim to have applied defaults that
  were not applied.
- `AlarmManager.set`, `setExact`, `setExactAndAllowWhileIdle`,
  `setInexactRepeating` and `cancel` report `UnsupportedFrameworkApi`. The
  runtime holds no alarm backend, so no scheduled alarm could ever fire;
  answering success would tell an application that a backup, a sync or a
  reminder was going to happen when nothing would deliver it. `cancel` is
  refused for the same reason: an alarm that was never scheduled cannot be
  cancelled.
- `NotificationManager.notify` reports `UnsupportedFrameworkApi`. The kernel
  owns a platform notification manager, but no binder handle, syscall or
  service carries a post from this runtime to it, so a post is neither
  recorded nor shown, and the call says so rather than returning the Android
  shape of a successful post. `cancel` and `cancelAll` remain no-ops over that
  empty set and claim nothing about the person.
- `Toast.show` is shown. The message is attached to the presented content view
  and drawn over the application's own content, so it reaches the buffer the
  presenting host writes to its surface. The toast is not timed -- this
  runtime holds no clock it could expire it on -- so it stays until the
  application cancels it or shows another one.
- `PowerManager.isScreenOn` and `KeyguardManager.isDeviceSecure` report
  `UnsupportedFrameworkApi` rather than a constant. The device does hold real
  lock state, and the keyguard's answer is a property of the device, so
  answering a constant would report a reading the runtime never took.
- `Vibrator.vibrate` and `Vibrator.cancel` report `UnsupportedFrameworkApi`.
  The device does have a haptic actuator, but it is reached through the
  kernel's `AudioControl` syscall and this crate makes no syscall, so the
  runtime cannot actuate it and cannot report that it did. `hasVibrator` and
  `hasAmplitudeControl` answer `0` because they are **capability queries about
  this runtime**, not claims about the device's hardware: this runtime holds no
  route to an actuator, so it holds no vibrator and no amplitude control.
- Resource inflation covers the implemented AXML/resource subset, not every
  Android resource type or theme behavior.
- Proprietary GMS/Play services are not supplied. The sovereign local bridges
  do not make proprietary dependencies compatible.
- The live QEMU lane gate over this fixture (`tests/qemu/test_fossify_guest_apk.py`)
  is scoped to the proven-green half of the journey -- provision accepted, APK
  staged, publisher adopted, registered with a stable UID, spawned, and the
  child runtime entered (the lifecycle state walk through `ResourcesReady`).
  It does not claim the full app ran: the 6.3 MB `classes.dex` parse does not
  complete within ~21 minutes of guest CPU time under TCG (recorded
  2026-12-23, commit c2ad5672; the lifecycle sits at `DexParsing`), so the
  full-app `ActivityResumed` expectation remains available only as the opt-in
  `scope="full"` gate. The owner re-scoped the mandatory gate to this half on
  2027-01-01; it returns to full scope when a parse-once/cached or streaming
  parse makes the full journey feasible.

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
