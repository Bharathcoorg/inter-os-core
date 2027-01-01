# InterOS System Services Specification

InterOS Core is an open-source research prototype of a smartphone operating system, running in QEMU only. It is not a commercial product. External contributions are not accepted at this stage and will open after the first stable release.

InterOS Core isolates platform policy outside the microkernel. System services execute as standalone unprivileged userspace processes (x86_64 Ring 3 / AArch64 EL0 / RISC-V U-Mode, built from `userspace/system-service/`), acquire only the capability rights required for their specific operational role, and communicate with PID 1 via structured heartbeats and lifecycle protocols.

---

## 1. Canonical Service Registry

| Service ID | Binary / Module | Primary Responsibility | Failure Recovery Policy | Implementation State | Verification State |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | `displayd` | Surface creation, framebuffer scanout boundary | Restart on failure | Present | **QEMU-verified** |
| **2** | `inputd` | Normalized touch/gesture delivery | Restart on failure | Present | **QEMU-verified** |
| **3** | `storaged` | Persistent VFS storage and file operations | Restart on failure | Present | **QEMU-verified** |
| **4** | `netd` | Network socket polling and packet datapath | Restart on failure | Present — x86_64 drives the kernel's full net family: since G-1 increment 1f its UDP subset (syscalls 21/22/23/93/95/96) dispatches over the arch-neutral kernel-core net module through `kernel/src/net_bind.rs` on an E1000-backed station (the native poll stays the sole device drainer and taps the core-owned frames into the binding's handoff ring; the native `SOCKET_TABLE` remains the DNS resolver's private store), while TCP/DNS (94/97-100), the resolver and the IPv6/NDP surface stay native; AArch64 drives the socket-table surface (syscalls 21/23/96) and, since G-1 increment 1d, the UDP datapath (22/93/95) over a DTB-probed virtio-net station on the same core module; RISC-V drives the socket-table surface (syscalls 21/23/96) and, since G-1 increment 1e, the UDP datapath (22/93/95) over a scanned virtio-net station (FDT `virtio,mmio` nodes, else the documented fixed slots — the storage discovery pattern) on the same core module | **QEMU-verified** on x86_64: the packet journeys in `tests/qemu/network/` (ARP/UDP, IPv6 NDP, robustness, TCP+DNS, guest HTTPS) run a real E1000 and keep the pcap as wire evidence. On AArch64/RISC-V the socket-table surface is live and netd survives boot (it once exited at socket creation): the boot self-tests prove the deny/allow/owner-check behaviour and are confirmed live in QEMU by `tests/verify_aarch64_boot.py` and `tests/verify_riscv_boot.py`, with netd's grants (caps 12/13/14, minted to netd alone) pinned by `tests/test_arch_network_parity_contract.py`. On AArch64, increment 1d additionally binds the UDP datapath, and `tests/verify_aarch64_virtio_net.py` proves inbound UDP delivery end-to-end on a real guest (host-originated datagram -> SLIRP hostfwd -> virtio-net RX -> datapath -> socket 4242 -> netd's drain log); the send path (22/95) is live over the same device but no app sends, so outbound is QEMU-exercised only via the guest's own ARP replies. RISC-V, since increment 1e, additionally binds the UDP datapath, and `tests/verify_riscv_virtio_net.py` proves inbound UDP delivery end-to-end on a real guest (same journey shape as AArch64: host-originated datagram -> SLIRP hostfwd -> virtio-net RX -> datapath -> socket 4242 -> netd's drain log). x86_64, since increment 1f, binds the same core module for its UDP subset, and `tests/verify_x86_e1000_core_datapath.py` proves inbound UDP delivery end-to-end on a real guest over the SAME E1000 + SLIRP topology every x86 journey uses (host-originated datagram -> SLIRP hostfwd -> E1000 RX -> native poll drain -> core-owned-frame tap -> kernel-core datapath -> socket 4242 -> netd's drain log). TCP/DNS (94/97-100) remain named `-ENOSYS` refusals on both arches — the only genuinely-unported surface left on those ports; on x86_64 they stay wired natively |
| **5** | `powerd` | Battery status, power profiles, DVFS boundary | Restart on failure | Present | **Unit-tested (emulated)** |
| **6** | `modemd` | Cellular baseband, AT parser, SMS inbox | Restart on failure | Present | **Unit-tested (emulated)** |
| **7** | `audiod` | Audio stream buffer playback and feedback | Restart on failure | Present | **Unit-tested (emulated)** |
| **8** | `camerad` | Camera sensor control and capture boundary | Restart on failure | Present | **Unit-tested (emulated)** |
| **9** | `compositor` | Window composition and DRM/KMS presentation | Restart on failure | Present | **QEMU-verified** |
| **10** | `launcher` | Package catalog, shell UI, gesture navigation| Restart on failure | Present | **QEMU-verified** |
| **11** | `sensord` | Accelerometer, gyroscope, light sensor | Restart on failure | Present | **Unit-tested (emulated)** |
| **12** | `aid` | Capability-gated AI requests from Launcher search and authorized apps, with a lexical search fallback | Restart on failure | Present in the `agents` boot profile | **QEMU-verified** startup. Product model execution in the guest has been exercised in QEMU, in a recorded run whose numbers are kept in the published model catalogue (`models/registry.json`): the phone's own Agent Manager asked for the prompt "Hi" and the service ran the model's own graph on that file, producing six tokens whose answer commits to the host reference answer for that prompt (sha256 `2d6f0231…f16f5f9`), the first token after 41 061 ms and the six after 215 138 ms, reading 4 957 358 060 bytes across 12 762 tensors. The journey is `tests/verify_e2b_guest_generation.py` with its orchestrator in `tests/qemu/`; the run's own transcript is a local artifact (`target/verify/e2b_guest/final_run.log`) that is not part of this repository, so the run has not been reproduced in this window. That run was enabled by the install request's own trust decision, not by the streamed-execution admission probe, and the catalogue entry stays `artifact-only` because that probe was not part of it. One recorded run is not a general guarantee: no other prompt was exercised, and no physical phone has run these bytes |
| **13** | `searchd` | Encrypted semantic index over the content index; derives its index key from the keystore | Restart on failure | Present in the `agents` boot profile | **QEMU-verified** startup. End-to-end semantic retrieval has been exercised in a recorded QEMU guest run: the launcher's global search answered a question sharing no word with the provisioned document -- the device's own embedding engine built the corpus on-device, the retrieval service reported the hits, and the shell re-ranked and painted them -- first with EmbeddingGemma 300M and then with EmbeddingGemma 2 Q4_K_XL, the platform's canonical search embedding model (numbers for both kept in `models/registry.json`; the acceptance journey defaults to the canonical model). It is an emulated-device measurement, not hardware |
| **14** | `agentd` | Companion orchestration: plan proposal, approval, cancellation and the encrypted companion journal | Restart on failure | Present in the `agents` boot profile | **QEMU-verified** startup. End-to-end companion journeys in the guest remain unverified |
| **15** | `voiced` | Voice service: speech capture transport and role-routed synthesis | Restart on failure | Present in the `agents` boot profile. Speech recognition answers `STATUS_UNAVAILABLE` (see `docs/SPEECH_RECOGNITION.md`) | **QEMU-verified** startup. Capture and synthesis journeys in the guest remain unverified |
| **16** | `keystored` | Sole custody of the device secret root; opaque key derivation, AEAD encryption/decryption, HMAC signing/verification | Restart on failure | Present in the `agents` boot profile | **QEMU-verified** startup. Key derivation journeys in the guest remain unverified |
| **17** | `updated` | Guest OTA update authority: package admission, staged install into the inactive slot, version/slot/progress publication under `ota.*`, and trial confirmation after the launcher milestone | Restart on failure | Present — started by PID 1 from the always-on set, not the AI tier | **QEMU-verified** startup. Guest OTA journeys are exercised by `tests/verify_hybrid_ota_qemu.py` |

> *Note: Daemons 1–8, 11, 12, 13, 14, 15 and 16 are built from `userspace/system-service/`. Daemon 17 (`updated`) runs `userspace/update-agent/`, which is the one implementation of the guest OTA service; the daemon's ELF is built from `userspace/system-service` and embedded in the device image. Compositor (9) and Launcher (10) are standalone userspace applications in `apps/` with system service registration.*
>
> *The `agents` boot profile starts services 12, 13, 14, 15 and 16. The search and companion services declare the keystore as a dependency, so the key custody service is started before them and both can derive the keys their stores need.*
>
> *Why service 17 is in the always-on set rather than the AI tier: the update authority is a system authority, not an AI one, and it is the only surface that can report whether an update is available or fail closed about it. A profile that could not declare it would be a profile whose update surface never comes up — the Settings screen reads the same settings key the service publishes, so a missing service is a surface that reads nothing, not a surface that reports a policy.*
>
> *A daemon in the always-on set must publish a heartbeat. The supervisor marks a service `Failed` after its heartbeat goes silent, and PID 1's retry then refuses a failed record that still owns its task — which is how `updated` spent its first revision as a live process the platform reported as dead.*

---

## 2. Security & Capability Boundaries

Services do not receive unrestricted hardware authority by default:
- **Domain-Scoped `SystemControl`**: Peripheral control APIs require object-scoped capabilities (`SystemControlPower`, `SystemControlTelephony`, `SystemControlAudio`, `SystemControlCamera`, `SystemControlSensor`). Generic `SystemControl` remains reserved strictly for privileged kernel initialization.
- **Storage Partitioning**: The storage service (`storaged`) holds dedicated `FileSystemRead` and `FileSystemWrite` capabilities. Unsandboxed raw-block storage operations require explicit `StorageRawBlock` rights held by the vault controller.
- **Network Boundaries**: Network access is split between socket creation (`NetworkSocket`, raw 12), datagram transmit (`NetworkSend`, raw 13), and packet reception (`NetworkReceive`, raw 14) -- the x86-canonical numbering (`kernel/src/capability/mod.rs`), which AArch64 and RISC-V resolve identically. The three belong to the network service alone: the x86 policy reserves `NetworkSend`/`NetworkReceive` for netd's data-plane, and on the arch kernels only the supervisor mints them, to netd alone, with the app-launch path refusing all three (pinned by `tests/test_arch_network_parity_contract.py`). Since G-1 increments 1d/1e, both arch ports' raws 13/14 are actually spent: the live datapath syscalls gate on them on each port (22/95 transmit under `NetworkSend`/WRITE, 93 polls under `NetworkReceive`/READ, with the single debit inside the net layer). Since increment 1f the same holds on x86_64 for its kernel-core-bound UDP subset (22/95 transmit and 93 poll through `kernel/src/net_bind.rs`, 21/23 gate on raws 12/14, and the single debit rides the core's authorize-then-debit against the real per-process byte budget); x86's strict lease spend (`authorize_capability`, the retransmission relaxation) and per-process socket quota run exactly as they did before the rewiring — the binding wires x86's real capability infrastructure into the core's seams rather than declaring it absent.
- **Display Boundary**: Direct framebuffer flipping is restricted to `displayd` and `compositor` holding `FrameBufferDirect` tokens.
- **Key Custody**: The keystore (`keystored`) is the only service that holds the device secret root. Callers derive opaque `KeyHandle`s through it and never receive raw key material; the search and companion domains are additionally gated on the caller's authenticated service identity.

---

## 3. Lifecycle & Supervision Architecture

- **Supervisor Role**: PID 1 (`userspace/init`) supervises service processes.
- **Heartbeat Protocol**: Active services issue regular `sys_service_heartbeat(service_id)` syscalls. The kernel rejects heartbeats whose task PID does not match the registered task ID.
- **Dependency Ordering**: A dependency service (e.g. `storaged`) cannot be stopped while dependent services are running.
- **Failure Backoff & Recovery**: Unresponsive or crashed workers enter the failed state. PID 1 reaps the terminated process and restarts a clean instance with fresh capability allocations.

---

## 4. Resource Budgets & Isolation

- **Enforced Budgets**:
  - Maximum thread counts and maximum open file descriptors are enforced at the process and VFS boundaries before service registration completes.
  - IPC endpoint counts are enforced per process (`ipc_endpoint_count` against `max_ipc_endpoints` in `kernel/src/task/process.rs`; reservation beyond the limit is refused).
  - Address-space bytes are enforced per process (`reserve_address_space` refuses usage beyond `max_address_space_bytes` in `kernel/src/task/process.rs`).

### AI model deployment

The format-neutral userspace backend and manifest contracts describe format, architecture, quantization, tokenizer, operations, hardware and resource requirements. Request-level model selection in `aid` is now catalogue-driven: a framed request's `model_id` carries a semantic model role, and the service resolves that role through the device's catalogue -- the file the kernel publishes as `/system/models/registry.json` -- and runs the resolved entry's device path, under the same trust gate, admission and ledger accounting the probe's path has always had. The fixed GGUF probe slots remain the no-id fallback: a request that names no role, or arrives unframed, is answered from them exactly as before. A request that names a model this device cannot serve -- uninstalled, refused, artifact-only, mismatched, or a role the catalogue does not name -- is refused by name, with the catalogue entry and the platform's own reason. Manifest verification is not yet wired into these paths, and a manifest digest alone establishes byte consistency, not publisher authenticity. User-selected models require a production registry, authenticated provenance and backend integration before they can be managed through this interface.

The initial test set is:

| Model | Intended operation | Package | Current InterOS execution state |
| :--- | :--- | :--- | :--- |
| EmbeddingGemma 2 Text 270M | semantic retrieval and content indexing | `.litertlm` | Container and provenance validation implemented; partial native embedding execution present and host-tested, but not connected to any service route; generative execution not implemented |
| Gemma 4 E2B | local generation | `.litertlm` | Container and provenance validation implemented; native Rust graph execution not implemented |
| compatible GGUF models | generation or embedding, according to parsed tensor graph | `.gguf` | native Rust CPU backend present; model compatibility and QEMU execution must be verified per artifact |

The two pinned LiteRT-LM packages occupy about 2.56 GiB together. A fixed 6 GiB data image must also reserve space for filesystem overhead, applications, indexes, updates and user data. The ledger has a storage admission check, but the current model installer does not yet use it. Model files are data, not part of the kernel or OS executable.

The generation path reads the platform's free-RAM telemetry at every admission and compares it against an estimated working set and a foreground reserve. The reading is refreshed on each admission rather than frozen at the first one, so the comparison is against what the device reports now; a telemetry read the platform refuses leaves the previous figure in place, and a ledger whose first figure is taken before the platform has reported anything starts from a conservative 1 GiB assumption rather than from a device reading it never received. The embedding route is priced from the model file's own parsed geometry -- its key/value cache, its activation scratch, the tokenizer's heap budget and a bounded per-request overhead -- rather than from a fixed working-set constant. The separate ledger models resident and session reservations and reclamation, but is not yet authoritative long-lived `aid` state. Actual allocation accounting for a running model still needs integration, and dynamic RAM does not guarantee that a particular model fits every configuration.

Run `python tools/download_official_gemma4.py --verify-only --with-embedding` to verify both pinned LiteRT-LM packages by exact length and SHA-256. A normal download also writes a small `.modelmanifest` beside each artifact. `userspace/system-service/src/litertlm.rs` validates the official 32-byte envelope, FlatBuffer section inventory, 16 KiB alignment and payload bounds without allocation or an external FlatBuffers crate. That inspection is not inference. Beyond inspection, `userspace/system-service/src/backend.rs` carries a partial native embedding executor for the 270M package -- a package-backed SentencePiece tokenizer, the Section-2 embedding lookup with mean-pool and L2 normalisation, and the Section-3 projection head -- host-tested against the real artifact where the depot holds it, but no service route calls it; the embeddinggemma package is also not yet a catalogue entry. A pure-Rust LiteRT-LM backend for generative execution still requires TFLite graph parsing, metadata and tokenizer parsing, supported operators, quantized kernels, dynamic tensor/KV-cache handling, scheduling and numerical conformance tests.

### The model catalogue and the device's model registry

`models/registry.json` is the platform's published model catalogue: for every
model this platform knows about, the file's own identity (format, architecture,
quantization, digest, byte count, role, modality) and the platform's decision
about running it (`admitted`, `refused`, or `artifact-only` -- may be listed,
cannot be used yet). The kernel embeds that file and publishes it read-only as
`/system/models/registry.json`, so the device's services read the catalogue
that was built into the image rather than one the device chose.

Two trees hold model files, and they are deliberately apart:

| Tree | Owner | What lands there |
| :--- | :--- | :--- |
| `/system/models/` | the platform | the catalogue itself; read-only |
| `/storage/models/` | the person | models imported offline, listed by the File Manager beside their photos and notes |
| `/data/models/` | the platform | the platform's own model slots, the registry record the services publish, and the durable trust ledger |

The storage service compares the catalogue against what the device actually
holds and writes the result to `/data/models/registry.state`, a tab-separated
record naming **every** catalogue entry, with the state this device found:

| State | What it means |
| :--- | :--- |
| `absent` | the catalogue names it; this device does not hold it |
| `present` | a file with the catalogue's length is at the catalogue's path, but it has no current kernel publication |
| `installed` | the current kernel publication has the catalogue's digest and length |
| `mismatched` | the ordinary file or published generation on the device is not the catalogue's file |
| `refused` | the platform will not run this model however many bytes are here |

Each line carries the catalogue's own **role** for the model (`embedding`,
`generative-text`, `speech-recognition`, `speech-synthesis`, `vision`,
`planning`, or `unspecified`) beside the admission. The role is how the
platform binds a model to a job, so the Agent Manager binds a provider to a
model through the catalogue's binding rather than by matching words inside a
model's name; a record whose version the reader does not know is refused
instead of being read as a different shape. `present` is not `installed`. The
kernel owns the immutable publication
transaction for model payloads: it hashes a staged candidate, copies it to
generation-specific backing, durably publishes the final path, and retains the
retired generation until its last descriptor closes. The descriptor-bound
publication identity carries the payload digest, length, and generation. The
storage service writes only below the model namespaces' private `.staging/`
areas and asks the kernel lifecycle ABI to publish or revoke a final path;
ordinary writes, truncation, permission changes, rename, unlink, and link
creation against a final model path are refused.

The storage service does not hash an ordinary device-held file at startup. A
318 MiB model read through the device's own read path did not finish within
six minutes of guest CPU time on the QEMU x86_64 profile, so a service that
cannot answer its callers for that long has stopped serving. Instead, an
install stages the bytes and the kernel measures the candidate as part of the
one durable publication transaction. The inference service binds its trust
decision to that exact digest and generation; a replacement request records
the generation that existed before it and cannot accept that old generation as
its acknowledgement. A later publication requires a fresh decision, and
replacement or revocation reclaims the resident model, tokenizer, KV cache,
backend load, and bound sessions.

The trust decision itself is durable, and the service that made it does not
write the record: `aid` holds `FileSystemRead` but not `FileSystemWrite`, so
each decision travels as the sender-authenticated `TRST` IPC verb
(`MSG_TYPE_MODEL_TRUST_RECORD`, `userspace/system-service/src/lib.rs`) to
`storaged`, which records it in `/data/models/trust.state` -- a versioned,
tab-separated ledger capped at the registry's own capacity
(`TRUST_LEDGER_MAX_RECORDS`) -- quoting the kernel's own measured identity for
the generation the decision named, and refusing the request when the current
publication's generation does not match. No digest travels in the message, so
nothing is trusted on arrival. `run_ai` restores the ledger at startup
(`restore_model_trust`), and every restored record must re-pass the same
device-side check a fresh grant passes (`open_descriptor_matches_expected`:
generation binding, digest and size, the stat comparison, the write-bit
refusal and the sha256 cross-check) -- a changed digest or generation, or a
missing file, does not inherit trust and refuses exactly like an untrusted
model. Uninstall withdraws the ledger line with the revoked publication. The
storage service's own trust reports allocate nothing -- the daemon holds no
`MemoryHeap`, and an allocating log line in its context aborts it -- so each
renders into a fixed stack window (`log_storaged_trust!`).
`tests/qemu/test_model_trust_reboot.py` proves the whole path on real QEMU in
three boots: a recorded decision is resident again after the reboot, with the
listing and the run gate agreeing, and after uninstall the model is absent and
refused on the third boot.

The Agent Manager's Models screen reads that record and says the same words.
Its provider install badges also come from this publication-backed record: a
readable ordinary model file is `present`, not `installed`, and only a current
kernel publication may produce the installed state. `python tools/interos.py
models list` prints the record from the device. The host command reads the
record over the Studio's console filesystem channel, which the kernel compiles
**out of production images** (`debug-control-plane`); on a production image the
command says so rather than reporting an empty registry.

A removal follows the same ownership. The Agent Manager never unlinks a model
file: the kernel refuses an ordinary unlink of a model artifact path, because a
published model's name belongs to its publication. The app asks the inference
service to remove the model, the inference service asks the storage service,
and the storage service revokes the publication through the lifecycle ABI --
which retires every generation of that path and releases the bytes once the
last descriptor closes. The platform's own local model slot
(`/data/models/local_model.gguf`), the slot the platform's import verb
publishes into, is named by the platform rather than by the catalogue, and it
is removed the same way. The host command names it too:
`python tools/interos.py models uninstall local-model`.

An offline import lands in the user-visible tree with
`python tools/model_provisioning.py provision --model <file.gguf> --vfs-path
/storage/models/<name>.gguf --output target/verify/<disk>.img --full-data-disk`,
which writes an InterFS image carrying the payload and the manifest the guest's
own importer reads at boot. The tool re-reads the image it wrote with an
independent reader and reports the payload's digest on the disk beside the
host file's, and it refuses an output that is one of the repository's guest
data disks.

### Model management verbs

Five verbs drive the catalogue from outside the device: `LIST`, `INSTALL`,
`UNINSTALL`, `LOAD` and `UNLOAD`. They reach the device over the kernel's
console channel (`MODEL <VERB> <identifier>`), are forwarded to the Agent
Manager as an IPC command, and are answered by the inference service, which is
the only component that measures the device's own storage.

| Verb | What it does | What the answer says |
| :--- | :--- | :--- |
| `LIST` | reports every catalogue entry with this device's publication-backed state | the state, the digest, the path and the reason |
| `INSTALL` | asks the storage service to publish the named model's already-present bytes, verifies them against the catalogue, then grants trust to the resulting kernel generation and records the decision in the durable trust ledger | the byte count and the path it was published at |
| `UNINSTALL` | asks the storage service to revoke the named publication and every associated generation, and withdraws the model's trust-ledger line with it | that the public model path is no longer on the device |
| `LOAD` | makes the model resident and holds its tensor table | the tensor count and the bytes of the table |
| `UNLOAD` | releases every hold the device has on the model: its resident table and, where a run had loaded it, the backend model with the ledger's reservation and bound sessions for its bytes | that it is no longer resident and no loaded model or reservation of it remains, or that the device held nothing to release |

`LOAD` reports a tensor table, not a computed result: the reader walks the
file's descriptor table and holds it, and the answer says how many bytes of
that table it read. It never claims that a tensor's values were decoded.

The console channel is part of the kernel's `debug-control-plane` feature and
is compiled out of production images; a production image refuses the command
by name rather than answering it. The host side is
`python tools/interos.py models <verb> --model <identifier> --port <studio>`,
which waits for the answer's end marker rather than for a fixed delay, and
waits longer for `LOAD` because making a model resident means walking its
descriptor table on the device.

The command is an IPC message the kernel delivers from the supervisor to the
Agent Manager. A userspace task cannot forge one: the kernel refuses a
userspace send of that message type, and the receive path accepts it only from
the supervisor and only for the model surface. The Agent Manager keeps a
command that another mailbox reader took, so the platform's verb is never lost
between the kernel and the surface that answers it.

The verb transport was exercised earlier on the x86_64 QEMU profile against a
staged `EmbeddingGemma` file: the listing, install, removal, and load paths
answered. The later immutable-publication lifecycle changes add a distinct
storage-service staging/publication/removal path and generation-bound trust.
That path was exercised end to end on the x86_64 QEMU profile against a
provisioned data disk holding a published `kokoro-82m` artifact: the listing
reported the model's publication-backed state, `INSTALL` answered with the
published byte count and path after the storage service republished the
registry, `UNINSTALL` answered after the storage service revoked the named
publication, and the listing that followed reported the model as absent. The
repository keeps the contract that the wiring holds
(`tests/test_model_verb_contract.py`,
`tests/test_model_artifact_lifecycle_integration_contract.py` and
`tests/test_model_command_delivery_contract.py`) alongside that guest run.
`tests/qemu/test_model_publication_reboot.py` is the acceptance test for the
durable half: it boots the guest three times against the same writable data
disk and asks for the model's state each time, so a publication or a
revocation that the kernel does not restore fails the test.

### System-wide AI path

Launcher global search and authorized applications send the versioned AI IPC protocol to the service alias resolved to the registered `aid` task. The kernel verifies the peer and checks authority on every operation: inference requires `InferenceService`, retrieval additionally requires `SearchService` plus `ContentIndexRead`, and installation additionally requires `FileSystemWrite`. Revocation therefore affects the next request. The broker treats model output and indexed content as untrusted, uses bounded frames and buffers, and gives the model no shell, root, arbitrary VFS or hardware access.

`aid` currently handles GGUF probing, generation, embedding requests, cancellation and replies. Request-level model selection is now catalogue-driven: a framed request may name a semantic model role in its `model_id`, which is resolved through the device's catalogue, and the resolved entry's file runs under the route's existing trust gate, admission and ledger accounting; a request that names no role keeps the fixed GGUF probe slots as its fallback, and a request naming a model this device cannot serve is refused by name. Manifest verification is not yet wired into those paths. Search uses the retrieval service for launcher and authorized applications; the lexical baseline is labelled separately from neural output. End-to-end system-wide semantic retrieval has been exercised in a recorded QEMU guest run (journey: `tests/test_qemu_launcher_retrieval_acceptance.py`; numbers kept in `models/registry.json`); it remains an emulated-device measurement, not hardware.

#### What a request can carry, and what an answer can

The two directions of the AI path have different capacities, and the difference is
a property of the transport rather than of any one client.

A **request** travels in the IPC mailbox, which carries 64 bytes
(`interos_std::IPC_MAX_PAYLOAD`). A framed generation request spends 24 of them
on the `AiInferenceRequest` header, so at most **40 bytes of a person's
question** reach the service; a framed retrieval request spends 16, leaving at
most **48 bytes of a search query**. A question longer than that cannot be
sent. A client that holds more text than this must either refuse it or say
that it was shortened: it must not report a request as made when nothing was
sent, and it must not record a question as asked that the service never
received.

An **answer** travels the other way and is not bounded by the mailbox. An
answer or a refusal that does not fit inline goes over a shared-memory answer
channel, and only a 16-byte `AiStreamNotice` travels by IPC naming the
channel, the answer's length and how many bytes actually made it. When no
channel can be claimed, the caller receives the refusal's status together with
a marker saying the reason was cut, rather than a fragment that stops
mid-word with nothing saying so.

A channel that still carries an answer the consumer has not read **cannot be
claimed again by the same pair**. The kernel refuses the claim rather than
emptying the ring (`ShmError::PipeBusy`, surfaced as `SyscallResult::PipeBusy`),
because the bytes in the ring are the answer the producer already announced
with a notice naming that channel and its length: emptying it would hand the
consumer the *next* answer under the *previous* answer's notice, and two
answers of the same length and the same status are indistinguishable on the
wire. The consequence is deliberate and bounded: **two answers in flight take
two channels**, a channel is released once its consumer has drained it, and a
channel whose notice failed to be delivered holds its bytes until the
consumer exits. With three dynamic channels, a caller that never drains holds
all three and the service answers inline or with an explicitly marked cut,
naming the reason.

There is **no shared-memory route for requests today.** The kernel's dynamic
pipe range is three ids (`PIPE_DYNAMIC_FIRST = 5`, `PIPE_DYNAMIC_COUNT = 3` in
`kernel/src/ipc/shm_pipe.rs`) and the inference service claims all three for
its answer channels. The SDK's `AiInferenceRequest.input_offset` field declares
a zero-copy input offset into a shared-memory pipe, but no route honours it
today: every caller writes `0`, and the service reads the request body from
offset 24 of the mailbox frame. A request-pipe route is therefore a platform
change, not a client change, and until it exists the 64-byte mailbox is the
honest limit on what can be asked.

#### The chat template is read and reported, not applied

A model file may carry `tokenizer.chat_template`. The service reads it,
records its declared length, and reports it in the model-gap notice
(`template N bytes from file`, `template built-in default`, or the length a
refusal stated) — but the generative route does **not** frame the prompt with
it. The route encodes the prompt's raw bytes, and that is deliberate.

WHY: the platform's published reference answer for the generative route was
measured on the raw prompt. `tests/verify_e2b_guest_generation.py` pins the
guest's per-token digest chain and final digest for the prompt `Hi`;
`tests/test_inference_decode_read_efficiency_contract.py` pins the same
reference ids and digest; `weights.rs`'s host harness reproduces them; and
`models/registry.json` records the run. Framing the prompt with the file's
template would tokenize a different byte sequence, produce different token
ids, and invalidate all four together — the device would stop reproducing
the answer the platform has published as measured.

The template machinery (`format_prompt`, `DEFAULT_CHAT_TEMPLATE`, the
`{prompt}` marker) exists and is unit-tested; it is not wired into the
encoding path, and a reader should not expect the model's own formatting to
run on this route. Wiring it in is a change to the published reference, not
a client-side option, and it must be made together with a re-measured
reference run — not silently, and not as a side effect of a refactor.

---

## 5. Verification Reality Boundary

In accordance with the [Platform Reality Contract](PLATFORM_REALITY_CONTRACT.md):
- Services running in QEMU consume emulated virtual platform backends (e.g. QEMU serial, loopback networking, virtual display).
- An unavailable hardware peripheral (such as a physical 5G modem, physical camera sensor, or physical PMIC) reports `Unavailable` rather than fabricating simulated hardware data.
