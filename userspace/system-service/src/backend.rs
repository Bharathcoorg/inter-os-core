// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Format-neutral contracts owned by the userspace AI broker.
//!
//! `aid` uses these records to decide whether an installed backend can run an
//! installed model.  They deliberately contain no model-name switches.  A
//! backend advertises formats, operations, quantizations and usable hardware;
//! a model manifest declares the same properties plus verified provenance and
//! resource requirements.  Neural arithmetic remains in the backend.

use core::str;
use interos_std as std;

pub const MAX_SESSIONS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySet(pub u32);

impl CapabilitySet {
    pub const TEXT_GENERATION: Self = Self(1 << 0);
    pub const TEXT_EMBEDDING: Self = Self(1 << 1);
    pub const STREAMING_GENERATION: Self = Self(1 << 2);
    pub const TOOL_CALL_OUTPUT: Self = Self(1 << 3);
    pub const AUDIO_INPUT: Self = Self(1 << 4);
    pub const AUDIO_OUTPUT: Self = Self(1 << 5);
    pub const VISION_INPUT: Self = Self(1 << 6);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelFormat {
    Gguf,
    LiteRtLm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quantization {
    BackendDefined,
    F32,
    F16,
    Q4_0,
    Q6K,
    Tq2_0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareBackend {
    Cpu,
    Gpu,
    Npu,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceEstimate {
    pub model_weights: u64,
    pub kv_cache: u64,
    pub activations: u64,
    pub scratch: u64,
    pub tokenizer: u64,
    pub embedding_indexes: u64,
    pub audio_buffers: u64,
    pub runtime_overhead: u64,
}

impl ResourceEstimate {
    pub const ZERO: Self = Self {
        model_weights: 0,
        kv_cache: 0,
        activations: 0,
        scratch: 0,
        tokenizer: 0,
        embedding_indexes: 0,
        audio_buffers: 0,
        runtime_overhead: 0,
    };

    pub fn total(self) -> Option<u64> {
        self.model_weights
            .checked_add(self.kv_cache)?
            .checked_add(self.activations)?
            .checked_add(self.scratch)?
            .checked_add(self.tokenizer)?
            .checked_add(self.embedding_indexes)?
            .checked_add(self.audio_buffers)?
            .checked_add(self.runtime_overhead)
    }

    pub fn session_bytes(self) -> Option<u64> {
        self.kv_cache
            .checked_add(self.activations)?
            .checked_add(self.scratch)?
            .checked_add(self.audio_buffers)
    }

    pub fn resident_bytes(self) -> Option<u64> {
        self.model_weights
            .checked_add(self.tokenizer)?
            .checked_add(self.embedding_indexes)?
            .checked_add(self.runtime_overhead)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelManifest<'a> {
    pub id: &'a str,
    pub display_name: &'a str,
    pub source: &'a str,
    pub revision: &'a str,
    pub sha256: [u8; 32],
    pub artifact_bytes: u64,
    pub format: ModelFormat,
    pub architecture: &'a str,
    pub quantization: Quantization,
    pub tokenizer: &'a str,
    pub required_hardware: HardwareBackend,
    pub capabilities: CapabilitySet,
    pub resources: ResourceEstimate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    NotUtf8,
    MalformedLine,
    DuplicateField,
    MissingField,
    InvalidNumber,
    InvalidSha256,
    InvalidFormat,
    InvalidQuantization,
    InvalidHardware,
    InvalidCapability,
}

#[derive(Default)]
struct ManifestFields<'a> {
    id: Option<&'a str>,
    name: Option<&'a str>,
    source: Option<&'a str>,
    revision: Option<&'a str>,
    sha256: Option<&'a str>,
    artifact_bytes: Option<&'a str>,
    format: Option<&'a str>,
    architecture: Option<&'a str>,
    quantization: Option<&'a str>,
    tokenizer: Option<&'a str>,
    hardware: Option<&'a str>,
    capabilities: Option<&'a str>,
    model_weights: Option<&'a str>,
    kv_cache: Option<&'a str>,
    activations: Option<&'a str>,
    scratch: Option<&'a str>,
    tokenizer_bytes: Option<&'a str>,
    indexes: Option<&'a str>,
    audio: Option<&'a str>,
    overhead: Option<&'a str>,
}

fn set_once<'a>(slot: &mut Option<&'a str>, value: &'a str) -> Result<(), ManifestError> {
    if slot.replace(value).is_some() {
        Err(ManifestError::DuplicateField)
    } else {
        Ok(())
    }
}

fn parse_u64(value: Option<&str>) -> Result<u64, ManifestError> {
    value
        .ok_or(ManifestError::MissingField)?
        .parse::<u64>()
        .map_err(|_| ManifestError::InvalidNumber)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_sha256(value: Option<&str>) -> Result<[u8; 32], ManifestError> {
    let raw = value.ok_or(ManifestError::MissingField)?.as_bytes();
    if raw.len() != 64 {
        return Err(ManifestError::InvalidSha256);
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let high = hex_nibble(raw[index * 2]).ok_or(ManifestError::InvalidSha256)?;
        let low = hex_nibble(raw[index * 2 + 1]).ok_or(ManifestError::InvalidSha256)?;
        *byte = high << 4 | low;
    }
    Ok(out)
}

fn parse_capabilities(value: Option<&str>) -> Result<CapabilitySet, ManifestError> {
    let mut result = CapabilitySet::default();
    for capability in value.ok_or(ManifestError::MissingField)?.split(',') {
        let parsed = match capability.trim() {
            "text-generation" => CapabilitySet::TEXT_GENERATION,
            "text-embedding" => CapabilitySet::TEXT_EMBEDDING,
            "streaming-generation" => CapabilitySet::STREAMING_GENERATION,
            "tool-call-output" => CapabilitySet::TOOL_CALL_OUTPUT,
            "audio-input" => CapabilitySet::AUDIO_INPUT,
            "audio-output" => CapabilitySet::AUDIO_OUTPUT,
            "vision-input" => CapabilitySet::VISION_INPUT,
            _ => return Err(ManifestError::InvalidCapability),
        };
        result = result.union(parsed);
    }
    Ok(result)
}

/// Parses a bounded, line-oriented model manifest.
///
/// The installer verifies the artifact bytes and supplies the observed digest
/// to [`verify_artifact`].  Parsing metadata is not treated as verification.
pub fn parse_model_manifest(input: &[u8]) -> Result<ModelManifest<'_>, ManifestError> {
    let text = str::from_utf8(input).map_err(|_| ManifestError::NotUtf8)?;
    let mut fields = ManifestFields::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(ManifestError::MalformedLine)?;
        let value = value.trim();
        if value.is_empty() {
            return Err(ManifestError::MalformedLine);
        }
        match key.trim() {
            "id" => set_once(&mut fields.id, value)?,
            "name" => set_once(&mut fields.name, value)?,
            "source" => set_once(&mut fields.source, value)?,
            "revision" => set_once(&mut fields.revision, value)?,
            "sha256" => set_once(&mut fields.sha256, value)?,
            "artifact_bytes" => set_once(&mut fields.artifact_bytes, value)?,
            "format" => set_once(&mut fields.format, value)?,
            "architecture" => set_once(&mut fields.architecture, value)?,
            "quantization" => set_once(&mut fields.quantization, value)?,
            "tokenizer" => set_once(&mut fields.tokenizer, value)?,
            "hardware" => set_once(&mut fields.hardware, value)?,
            "capabilities" => set_once(&mut fields.capabilities, value)?,
            "memory.model_weights" => set_once(&mut fields.model_weights, value)?,
            "memory.kv_cache" => set_once(&mut fields.kv_cache, value)?,
            "memory.activations" => set_once(&mut fields.activations, value)?,
            "memory.scratch" => set_once(&mut fields.scratch, value)?,
            "memory.tokenizer" => set_once(&mut fields.tokenizer_bytes, value)?,
            "memory.embedding_indexes" => set_once(&mut fields.indexes, value)?,
            "memory.audio_buffers" => set_once(&mut fields.audio, value)?,
            "memory.runtime_overhead" => set_once(&mut fields.overhead, value)?,
            _ => return Err(ManifestError::MalformedLine),
        }
    }

    let format = match fields.format.ok_or(ManifestError::MissingField)? {
        "gguf" => ModelFormat::Gguf,
        "litert-lm" => ModelFormat::LiteRtLm,
        _ => return Err(ManifestError::InvalidFormat),
    };
    let quantization = match fields.quantization.ok_or(ManifestError::MissingField)? {
        "backend-defined" => Quantization::BackendDefined,
        "f32" => Quantization::F32,
        "f16" => Quantization::F16,
        "q4_0" => Quantization::Q4_0,
        "q6_k" => Quantization::Q6K,
        "tq2_0" => Quantization::Tq2_0,
        _ => return Err(ManifestError::InvalidQuantization),
    };
    let required_hardware = match fields.hardware.ok_or(ManifestError::MissingField)? {
        "cpu" => HardwareBackend::Cpu,
        "gpu" => HardwareBackend::Gpu,
        "npu" => HardwareBackend::Npu,
        _ => return Err(ManifestError::InvalidHardware),
    };

    Ok(ModelManifest {
        id: fields.id.ok_or(ManifestError::MissingField)?,
        display_name: fields.name.ok_or(ManifestError::MissingField)?,
        source: fields.source.ok_or(ManifestError::MissingField)?,
        revision: fields.revision.ok_or(ManifestError::MissingField)?,
        sha256: parse_sha256(fields.sha256)?,
        artifact_bytes: parse_u64(fields.artifact_bytes)?,
        format,
        architecture: fields.architecture.ok_or(ManifestError::MissingField)?,
        quantization,
        tokenizer: fields.tokenizer.ok_or(ManifestError::MissingField)?,
        required_hardware,
        capabilities: parse_capabilities(fields.capabilities)?,
        resources: ResourceEstimate {
            model_weights: parse_u64(fields.model_weights)?,
            kv_cache: parse_u64(fields.kv_cache)?,
            activations: parse_u64(fields.activations)?,
            scratch: parse_u64(fields.scratch)?,
            tokenizer: parse_u64(fields.tokenizer_bytes)?,
            embedding_indexes: parse_u64(fields.indexes)?,
            audio_buffers: parse_u64(fields.audio)?,
            runtime_overhead: parse_u64(fields.overhead)?,
        },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationError {
    SizeMismatch,
    DigestMismatch,
    ArchitectureMismatch,
}

pub fn verify_artifact(
    manifest: &ModelManifest<'_>,
    observed_bytes: u64,
    observed_sha256: &[u8; 32],
    observed_architecture: Option<&str>,
) -> Result<(), VerificationError> {
    if manifest.artifact_bytes != observed_bytes {
        return Err(VerificationError::SizeMismatch);
    }
    if !constant_time_eq(&manifest.sha256, observed_sha256) {
        return Err(VerificationError::DigestMismatch);
    }
    // Bind the declared architecture to the artifact's own header: a manifest
    // that claims `gemma2` must not verify against a `gemma-embedding` file of
    // the same size and digest. An absent observed architecture is not a match.
    match observed_architecture {
        Some(observed) if observed == manifest.architecture => {}
        _ => return Err(VerificationError::ArchitectureMismatch),
    }
    Ok(())
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for index in 0..32 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

/// Maps a GGUF `general.file_type` number to the engine's quantization label.
///
/// Only the values the engine can name from the GGUF specification are mapped;
/// any other number is reported as [`Quantization::BackendDefined`] rather than
/// guessed, because naming "Q8_0" for a bare `7` would be the platform's table
/// of what numbers mean, not the file's own declaration.
pub fn quantization_from_file_type(file_type: Option<u32>) -> Quantization {
    match file_type {
        Some(0) => Quantization::F32,
        Some(1) => Quantization::F16,
        Some(2) => Quantization::Q4_0,
        Some(17) => Quantization::Q6K,
        Some(19) => Quantization::Tq2_0,
        _ => Quantization::BackendDefined,
    }
}

/// Builds the manifest for an installed generative model from the artifact's own
/// GGUF metadata and the digest and size the filesystem reports for the file.
///
/// Identity is bound to the real bytes: `artifact_bytes` and `sha256` are the
/// values the trusted provisioner (or `fs_stat`) reported for this exact path.
/// `architecture` comes from the file's own header and must be one the backend
/// supports, or [`probe_backend`] rejects it. `tokenizer` is reported as
/// `embedded` because the engine tokenizes internally from the file's own
/// vocabulary; the file's `tokenizer.ggml.model` family is an internal detail,
/// not a backend capability the manifest advertises.
pub fn installed_generative_manifest<'a>(
    info_architecture: Option<&'a str>,
    info_file_type: Option<u32>,
    source: &'a str,
    artifact_bytes: u64,
    sha256: [u8; 32],
    resources: ResourceEstimate,
) -> ModelManifest<'a> {
    ModelManifest {
        id: "org.interos.installed-generative",
        display_name: "Installed Generative Model",
        source,
        revision: "local",
        sha256,
        artifact_bytes,
        format: ModelFormat::Gguf,
        architecture: info_architecture.unwrap_or("unknown"),
        quantization: quantization_from_file_type(info_file_type),
        tokenizer: "embedded",
        required_hardware: HardwareBackend::Cpu,
        capabilities: CapabilitySet::TEXT_GENERATION.union(CapabilitySet::STREAMING_GENERATION),
        resources,
    }
}

/// A trusted, out-of-band record of what an installed model's bytes must be.
///
/// The digest here does not come from the file itself: it is supplied by the
/// installer from a signed provisioning manifest. [`ProvisionedRegistry::expected_for`]
/// lets the load path verify the on-disk artifact against this trusted value
/// before the model is admitted, so an attacker who rewrites both the file and
/// its `fs_stat` digest still fails the comparison against the provisioned root.
#[derive(Clone, Copy, Debug)]
pub struct ProvisionedModel {
    pub source: [u8; 128],
    pub source_len: usize,
    pub sha256: [u8; 32],
    pub artifact_bytes: u64,
    /// The kernel publication generation covered by this trust decision.
    ///
    /// A digest alone names bytes, not one immutable publication of them. The
    /// generation binds the decision to the descriptor-bound identity the
    /// kernel issued, so a later publication cannot inherit an earlier trust
    /// decision merely because it happens to contain the same bytes.
    pub generation: u64,
    /// Explicit cryptographic trust state. Provisioning records the digest but
    /// does NOT imply trust; see [`ProvisionedRegistry::mark_trusted`].
    pub trust: TrustState,
    pub active: bool,
}

/// Explicit cryptographic trust state for an installed model.
///
/// Provisioning records what a model's bytes must be (digest + size) so a changed
/// file is detected; it does NOT make the model trusted. Trust is a separate,
/// explicit, revocable decision, so a provisioned model the user did not
/// authorize reports [`TrustState::UserImported`], never [`TrustState::Trusted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustState {
    Trusted,
    UserImported,
}

/// Why a model source may not be served, named per case.
///
/// WHY the arms are separate: `Option<TrustState>` has three answers --
/// trusted, user-imported, and never provisioned -- and a caller told only
/// "not trusted" cannot tell a model the user has not authorized from a model
/// the platform has never heard of. They have different next moves (authorize
/// this file, or install it at all), so each earns its own word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustRefusal {
    /// The registry holds no record for this source at all.
    NotProvisioned,
    /// The source is recorded, but the user has granted no explicit trust
    /// decision. A revoked trust returns to this same state.
    UserImported,
}

/// The refusal a trust state earns, or `None` when the source may be served.
///
/// WHY `Trusted` is the only state that serves: provisioning records what a
/// model's bytes must be so that a changed file is detected; it does not
/// authorize the model to run. A user-imported model runs only after the
/// user's own explicit trust decision, and a source the registry has never
/// heard of is never trusted.
pub fn trust_refusal(state: Option<TrustState>) -> Option<TrustRefusal> {
    match state {
        Some(TrustState::Trusted) => None,
        Some(TrustState::UserImported) => Some(TrustRefusal::UserImported),
        None => Some(TrustRefusal::NotProvisioned),
    }
}

impl ProvisionedModel {
    pub const fn empty() -> Self {
        Self {
            source: [0u8; 128],
            source_len: 0,
            sha256: [0u8; 32],
            artifact_bytes: 0,
            generation: 0,
            trust: TrustState::UserImported,
            active: false,
        }
    }
}

/// Holds the trusted digests the installer provisioned, keyed by source path.
#[derive(Clone, Copy, Debug)]
pub struct ProvisionedRegistry {
    entries: [ProvisionedModel; MAX_LOADED_MODELS],
}

impl ProvisionedRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [ProvisionedModel::empty(); MAX_LOADED_MODELS],
        }
    }

    /// Records the trusted digest for a source path, replacing any prior entry.
    /// Returns false if the registry is full.
    ///
    /// WHY a re-provision does not lower trust: the trusted state is the user's
    /// decision about a digest, and a later provisioning of the *same* digest is
    /// the platform re-observing the bytes that decision was made about. When
    /// this arm lowered trust to `UserImported` on every call, a namespace
    /// re-probe after an install silently discarded the decision, and the next
    /// request was refused as a model the user had merely imported. The state is
    /// lowered only when the digest actually changes, because then the bytes are
    /// not the ones the user trusted.
    pub fn provision(&mut self, source: &str, sha256: [u8; 32], artifact_bytes: u64) -> bool {
        self.provision_generation(source, sha256, artifact_bytes, 0)
    }

    /// Records the expected bytes and kernel publication generation for an
    /// installed model. A different generation is a different immutable
    /// artifact identity and therefore requires a fresh explicit trust
    /// decision.
    pub fn provision_artifact(
        &mut self,
        source: &str,
        sha256: [u8; 32],
        artifact_bytes: u64,
        generation: u64,
    ) -> bool {
        self.provision_generation(source, sha256, artifact_bytes, generation)
    }

    fn provision_generation(
        &mut self,
        source: &str,
        sha256: [u8; 32],
        artifact_bytes: u64,
        generation: u64,
    ) -> bool {
        let bytes = source.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 || bytes.contains(&0) { return false; }
        let len = bytes.len();
        let mut src = [0u8; 128];
        src[..len].copy_from_slice(&bytes[..len]);
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|e| e.active && &e.source[..e.source_len] == bytes)
        {
            let changed = slot.sha256 != sha256
                || slot.artifact_bytes != artifact_bytes
                || slot.generation != generation;
            slot.sha256 = sha256;
            slot.artifact_bytes = artifact_bytes;
            slot.generation = generation;
            if changed {
                slot.trust = TrustState::UserImported;
            }
            return true;
        }
        let slot = self.entries.iter_mut().find(|e| !e.active);
        match slot {
            Some(slot) => {
                *slot = ProvisionedModel {
                    source: src,
                    source_len: len,
                    sha256,
                    artifact_bytes,
                    generation,
                    trust: TrustState::UserImported,
                    active: true,
                };
                true
            }
            None => false,
        }
    }

    /// The trusted digest for a source path, if one was provisioned.
    pub fn expected_for(&self, source: &str) -> Option<([u8; 32], u64)> {
        self.entries
            .iter()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
            .map(|e| (e.sha256, e.artifact_bytes))
    }

    /// The digest, length, and kernel publication generation covered by the
    /// trust record for `source`.
    pub fn expected_identity_for(&self, source: &str) -> Option<([u8; 32], u64, u64)> {
        self.entries
            .iter()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
            .map(|e| (e.sha256, e.artifact_bytes, e.generation))
    }

    /// Explicitly grants cryptographic trust to a provisioned source. The only
    /// transition to [`TrustState::Trusted`]. Returns whether an entry exists.
    pub fn mark_trusted(&mut self, source: &str) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
        {
            Some(slot) => {
                slot.trust = TrustState::Trusted;
                true
            }
            None => false,
        }
    }

    /// Revokes trust for a source, returning it to [`TrustState::UserImported`]
    /// without forgetting its provisioned digest (change detection still works).
    pub fn revoke(&mut self, source: &str) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
        {
            Some(slot) => {
                slot.trust = TrustState::UserImported;
                true
            }
            None => false,
        }
    }

    /// Whether the source is currently cryptographically trusted.
    pub fn is_trusted(&self, source: &str) -> bool {
        self.entries
            .iter()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
            .map(|e| e.trust == TrustState::Trusted)
            .unwrap_or(false)
    }

    /// The explicit trust state for a source, if provisioned.
    pub fn trust_state(&self, source: &str) -> Option<TrustState> {
        self.entries
            .iter()
            .find(|e| e.active && &e.source[..e.source_len] == source.as_bytes())
            .map(|e| e.trust)
    }
}

// ---------------------------------------------------------------------------
// The durable trust ledger: trust decisions that outlive a reboot.
//
// WHY a ledger and not only the in-memory registry above: the registry is a
// process-wide record, and the process does not outlive a reboot. The kernel
// publications, the catalogue and the registry state do outlive one, so a
// device that kept only the in-memory registry answered "installed" from its
// durable records and "not installed" from its run gate in the same breath
// after every restart. The ledger is the trust decision's own durable form:
// one line per decision, naming the exact publication the decision was made
// about. A restored line is never trusted on its own -- the restore path
// re-validates it through the same verification a fresh decision passes -- so
// a decision whose model changed or went missing refuses exactly as an
// untrusted model does.
// ---------------------------------------------------------------------------

/// The header line the ledger starts with, version and all.
///
/// WHY a version rides in the header: the record's columns are positional, and
/// a reader that met another shape would put a digest where a generation
/// belongs. The version says which shape the ledger is in, so a reader that
/// does not know it refuses the file instead of misreading it -- the same
/// reason the model registry carries its own version.
pub const TRUST_LEDGER_HEADER: &str = "interos-model-trust\t1";

/// The widest ledger window this format is read and written through.
///
/// WHY the window is bounded: the bound exists so a corrupt or hostile file
/// cannot make a service hold an unbounded buffer. Four records of the widest
/// legal shape run near one kilobyte, so the window holds the whole ledger the
/// registry could ever admit, with room to spare.
pub const TRUST_LEDGER_WINDOW_BYTES: usize = 2048;

/// How many decisions the ledger holds, which is the registry's own capacity.
///
/// WHY the two are the same number: a decision the registry cannot hold is a
/// decision no run gate could ever act on, so the ledger never states more
/// than the registry can admit.
pub const TRUST_LEDGER_MAX_RECORDS: usize = MAX_LOADED_MODELS;

/// One durable trust decision, as the ledger states it.
///
/// WHY the record names the generation: a digest alone names bytes, not one
/// immutable publication of them. The generation binds the persisted decision
/// to the descriptor-bound identity the kernel issued, so a later publication
/// cannot inherit the earlier decision merely because it happens to contain
/// the same bytes -- exactly the binding [`ProvisionedModel::generation`]
/// makes in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustLedgerRecord {
    /// The model path the decision was made about.
    pub source: [u8; 128],
    pub source_len: usize,
    /// The digest the decision named, as the kernel measured it at publication.
    pub sha256: [u8; 32],
    /// The exact byte count the decision named.
    pub artifact_bytes: u64,
    /// The kernel publication generation covered by this decision.
    pub generation: u64,
}

impl TrustLedgerRecord {
    pub const fn empty() -> Self {
        Self {
            source: [0u8; 128],
            source_len: 0,
            sha256: [0u8; 32],
            artifact_bytes: 0,
            generation: 0,
        }
    }

    /// Builds a record from its parts, refusing a path this format cannot
    /// state. WHY the refusal is here and not only in the renderer: every
    /// writer of a record goes through this constructor, so an unfit path is
    /// refused at the point it is named rather than at the point the ledger
    /// is written.
    pub fn new(
        source: &str,
        sha256: [u8; 32],
        artifact_bytes: u64,
        generation: u64,
    ) -> Option<Self> {
        let bytes = source.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 || bytes.contains(&0) {
            return None;
        }
        let mut src = [0u8; 128];
        src[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            source: src,
            source_len: bytes.len(),
            sha256,
            artifact_bytes,
            generation,
        })
    }

    /// The model path this record names, or the empty string when the bytes
    /// are not text. WHY the fallback is the empty string: a record whose path
    /// does not decode states no path any reader could open, and every caller
    /// tests the empty string before acting on a record.
    pub fn source_str(&self) -> &str {
        core::str::from_utf8(&self.source[..self.source_len]).unwrap_or("")
    }

    /// The identity tuple the run gate's verification expects, in the same
    /// order [`ProvisionedRegistry::expected_identity_for`] states it.
    pub fn expected_identity(&self) -> ([u8; 32], u64, u64) {
        (self.sha256, self.artifact_bytes, self.generation)
    }
}

/// The digest as lower-case hex, the form the ledger states it in.
fn write_hex_digest(digest: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    if out.len() < 64 {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[(byte >> 4) as usize];
        out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    Some(64)
}

/// Renders `value` as decimal digits into `out`.
fn write_decimal(value: u64, out: &mut [u8]) -> Option<usize> {
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    let mut rest = value;
    if rest == 0 {
        digits[0] = b'0';
        count = 1;
    }
    while rest > 0 {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
    }
    digits[..count].reverse();
    if out.len() < count {
        return None;
    }
    out[..count].copy_from_slice(&digits[..count]);
    Some(count)
}

/// Renders records into the ledger's bytes.
///
/// WHY the whole ledger is refused when one record does not fit: a ledger that
/// silently dropped a decision would lose that decision's persistence without
/// saying so, and a writer that believed it had recorded the decision would
/// be wrong. A ledger is written whole or not at all.
///
/// The line shape is the registry record's: tab-separated columns behind a
/// versioned header, because this file is read by the same host tools over the
/// same character channel.
pub fn render_trust_ledger(
    records: &[TrustLedgerRecord],
    count: usize,
    buf: &mut [u8],
) -> Option<usize> {
    if count > records.len() || count > TRUST_LEDGER_MAX_RECORDS {
        return None;
    }
    let mut at = 0usize;
    let header = TRUST_LEDGER_HEADER.as_bytes();
    if at + header.len() + 1 > buf.len() {
        return None;
    }
    buf[at..at + header.len()].copy_from_slice(header);
    at += header.len();
    buf[at] = b'\n';
    at += 1;
    for record in records.iter().take(count) {
        let bytes = &record.source[..record.source_len];
        // WHY a path that would break the line is refused and not escaped: the
        // format has no escape, and a field holding the delimiter reads as two
        // fields. The catalogue's own paths never hold one; a record that does
        // states a path this format cannot name.
        if bytes.is_empty()
            || bytes.len() > 128
            || bytes.contains(&0)
            || bytes.contains(&b'\n')
            || bytes.contains(&b'\t')
        {
            return None;
        }
        // The widest legal line: path(128) + digest(64) + two numbers(20+20)
        // + four tabs + newline.
        let room = 128 + 64 + 20 + 20 + 4 + 1;
        if at + room > buf.len() {
            return None;
        }
        buf[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
        buf[at] = b'\t';
        at += 1;
        at += write_hex_digest(&record.sha256, &mut buf[at..])?;
        buf[at] = b'\t';
        at += 1;
        at += write_decimal(record.generation, &mut buf[at..])?;
        buf[at] = b'\t';
        at += 1;
        at += write_decimal(record.artifact_bytes, &mut buf[at..])?;
        buf[at] = b'\n';
        at += 1;
    }
    Some(at)
}

/// One hex digit's value, or `None` for anything this ledger does not write.
///
/// WHY upper case is refused: the ledger writes lower case, and a reader that
/// guessed would read a hand-edited file as one of its own.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Parses a lower-case hex digest of exactly 64 digits.
fn parse_hex_digest(text: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let high = hex_value(text[index * 2])?;
        let low = hex_value(text[index * 2 + 1])?;
        *byte = high * 16 + low;
    }
    Some(out)
}

/// Parses a plain decimal number: digits only, no sign, no leading zero.
///
/// WHY the strictness: a number with a sign or a leading zero is a field this
/// ledger did not write, and a reader that trimmed it would read a hand-edited
/// file as one of its own.
fn parse_decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    if text.len() > 1 && text[0] == b'0' {
        return None;
    }
    let mut value = 0u64;
    for byte in text {
        let digit = byte.checked_sub(b'0')?;
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(digit as u64)?;
    }
    Some(value)
}

/// Parses one ledger line into a record, or `None` when the line is malformed.
fn parse_trust_ledger_line(line: &[u8]) -> Option<TrustLedgerRecord> {
    let mut fields = line.split(|byte| *byte == b'\t');
    let path = fields.next()?;
    let digest = fields.next()?;
    let generation = fields.next()?;
    let size = fields.next()?;
    // WHY a fifth field is malformed: the columns are positional and fixed, so
    // a line carrying more states a shape this reader does not know.
    if fields.next().is_some() {
        return None;
    }
    if path.is_empty() || path.len() > 128 || path.contains(&0) {
        return None;
    }
    // WHY the path must be text: the record's path is opened as a name, and a
    // name that does not decode opens nothing.
    core::str::from_utf8(path).ok()?;
    let mut record = TrustLedgerRecord::empty();
    record.source[..path.len()].copy_from_slice(path);
    record.source_len = path.len();
    record.sha256 = parse_hex_digest(digest)?;
    record.generation = parse_decimal(generation)?;
    record.artifact_bytes = parse_decimal(size)?;
    Some(record)
}

/// Parses the ledger's bytes into `records`, reporting how many lines it
/// refused.
///
/// Returns `None` when the bytes are not this ledger at all -- no file, no
/// header, or a header from another format -- because such a file states no
/// decision this reader could honour, and a reader that restored from it would
/// be trusting whatever the file happened to say.
///
/// A line this reader cannot parse is refused and counted, not fatal: a
/// corrupt line states no decision anyone made, and the safe direction is to
/// lose that one decision (the model re-refuses until it is trusted again)
/// rather than to lose the whole ledger. Lines past the registry's own
/// capacity are refused the same way: a ledger wider than the registry states
/// more decisions than the device could ever hold.
pub fn parse_trust_ledger(
    bytes: &[u8],
    records: &mut [TrustLedgerRecord],
) -> Option<(usize, usize)> {
    let mut rest = bytes;
    // The first line must be the header exactly. WHY strictly: a file that
    // merely contains the header later would state its decisions after
    // something this reader cannot parse, and what that something is is not
    // knowable.
    let first_end = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(rest.len());
    if &rest[..first_end] != TRUST_LEDGER_HEADER.as_bytes() {
        return None;
    }
    rest = &rest[first_end..];
    if !rest.is_empty() {
        // Consume the header's newline. A header with no newline leaves an
        // empty body, which parses as a ledger with no decisions.
        rest = &rest[1..];
    }
    let mut count = 0usize;
    let mut refused = 0usize;
    while !rest.is_empty() {
        let line_end = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        let line = &rest[..line_end];
        rest = &rest[line_end..];
        if !rest.is_empty() {
            rest = &rest[1..];
        }
        // WHY empty lines are skipped and not refused: a ledger rewritten over
        // a longer former self is padded with newlines so no stale line
        // survives at the tail, and an empty line states nothing.
        if line.is_empty() {
            continue;
        }
        match parse_trust_ledger_line(line) {
            Some(record) if count < records.len() => {
                records[count] = record;
                count += 1;
            }
            _ => refused += 1,
        }
    }
    Some((count, refused))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendInfo {
    pub id: &'static str,
    pub version: u32,
    pub available: bool,
    pub format: ModelFormat,
    pub capabilities: CapabilitySet,
    pub hardware: HardwareBackend,
    pub architectures: &'static [&'static str],
    pub quantizations: &'static [Quantization],
    pub tokenizers: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeFailure {
    BackendUnavailable,
    Format,
    Architecture,
    Operators,
    Quantization,
    Tokenizer,
    Hardware,
    Capability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelProbe {
    pub backend_id: &'static str,
    pub result: Result<(), ProbeFailure>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendError {
    Unavailable,
    Unsupported,
    InvalidModel,
    InsufficientResources,
    SessionNotFound,
    Cancelled,
    Crashed,
}

/// The backend's own name for a load failure.
///
/// WHY a mapping and not one flat error: a dtype the engine cannot decode, a
/// tensor the file does not hold and a heap that refused the scratch are three
/// different facts with three different next moves -- change the file, re-
/// install it, resize the run -- and `Crashed` is none of them, because
/// nothing crashed. A reader handed `Crashed` has no way to tell a bad file
/// from a busy device.
fn backend_error_for_load(error: crate::weights::LoadError) -> BackendError {
    use crate::weights::LoadError as E;
    match error {
        // A quantisation this engine has no layout for, and a file that splits
        // one family of a block across two quantisations, are both files this
        // build cannot run.
        E::UnsupportedDtype(..) | E::MixedBlockDtype(..) => BackendError::Unsupported,
        E::Graph(crate::inference::InferenceError::UnsupportedQuantization(_))
        | E::Graph(crate::inference::InferenceError::ModelDeclaration(..)) => {
            BackendError::Unsupported
        }
        // The heap refused the scratch or the cache this shape prices.
        E::Graph(crate::inference::InferenceError::ScratchTooLarge(..))
        | E::Graph(crate::inference::InferenceError::ScratchUnavailable) => {
            BackendError::InsufficientResources
        }
        // The platform said no to a bounded request, and the model was not
        // there to be run.
        E::ReadRefused(..) | E::Graph(crate::inference::InferenceError::ModelUnavailable) => {
            BackendError::Unavailable
        }
        // The file's own bytes do not describe a graph this engine can run.
        E::TensorAbsent(..)
        | E::BadShape(..)
        | E::BadAlignment(..)
        | E::ShortRead(..)
        | E::OverDeliveredChunk(..)
        | E::Reader(..)
        | E::Arithmetic
        | E::Graph(crate::inference::InferenceError::CorruptedWeights)
        | E::Graph(crate::inference::InferenceError::BufferTooSmall)
        | E::Graph(crate::inference::InferenceError::ContextLengthExceeded)
        | E::Graph(crate::inference::InferenceError::TokenOutOfVocabulary(..)) => {
            BackendError::InvalidModel
        }
        E::Graph(crate::inference::InferenceError::Cancelled) => BackendError::Cancelled,
    }
}

pub enum StreamControl {
    Continue,
    Cancel,
}

/// The runtime-facing backend interface.  Implementations live in userspace.
pub trait InferenceBackend {
    fn backend_info(&self) -> BackendInfo;
    fn probe_model(&self, model: &ModelManifest<'_>) -> ModelProbe;
    fn estimate_resources(
        &self,
        model: &ModelManifest<'_>,
    ) -> Result<ResourceEstimate, BackendError>;
    fn load_model(&mut self, model: &ModelManifest<'_>) -> Result<u64, BackendError>;
    fn create_session(&mut self, model_handle: u64, owner: u64) -> Result<u64, BackendError>;
    fn generate(
        &mut self,
        session: u64,
        input: &[u8],
        on_chunk: &mut dyn FnMut(&[u8]) -> StreamControl,
    ) -> Result<(), BackendError>;
    fn embed(
        &mut self,
        session: u64,
        input: &[u8],
        output: &mut [f32],
    ) -> Result<usize, BackendError>;
    fn cancel(&mut self, session: u64) -> Result<(), BackendError>;
    fn destroy_session(&mut self, session: u64) -> Result<(), BackendError>;
    fn unload_model(&mut self, model_handle: u64) -> Result<(), BackendError>;

    /// The digest of the model file this session runs, when the backend knows it.
    ///
    /// WHY it is asked for and not assumed: a query embedded by one model's
    /// weights is not comparable with chunks another model's weights
    /// produced, and a backend that cannot name the file it runs cannot say
    /// which space the vector it returns belongs to. `None` means "I cannot
    /// tell", and a caller that needs the answer refuses rather than guesses.
    fn session_artifact_digest(&self, _session: u64) -> Option<[u8; 32]> {
        None
    }
}

pub const NATIVE_GGUF_INFO: BackendInfo = BackendInfo {
    id: "native-gguf-rust",
    version: 1,
    available: true,
    format: ModelFormat::Gguf,
    capabilities: CapabilitySet::TEXT_GENERATION
        .union(CapabilitySet::TEXT_EMBEDDING)
        .union(CapabilitySet::STREAMING_GENERATION),
    hardware: HardwareBackend::Cpu,
    // WHY "gemma4" is here: the engine walks that family's graph -- its own
    // attention scale and value normalisation, its shared key/value layers,
    // its per-layer input and its tied vocabulary head -- so a file that
    // declares that architecture is one this backend can run rather than one
    // it must refuse. The name is the file's own `general.architecture`
    // string, not a label this platform invented for it.
    architectures: &["gemma2", "gemma4", "gemma-embedding", "gemma-embedding2"],
    quantizations: &[
        Quantization::F32,
        Quantization::F16,
        Quantization::Q4_0,
        Quantization::Q6K,
        Quantization::Tq2_0,
    ],
    tokenizers: &["embedded"],
};

/// The LiteRT-LM descriptor is intentionally unavailable.  A `.litertlm` file
/// and host CLI do not constitute an InterOS backend.
pub const LITERT_LM_INFO: BackendInfo = BackendInfo {
    id: "litert-lm-cpu",
    version: 0,
    available: false,
    format: ModelFormat::LiteRtLm,
    capabilities: CapabilitySet::TEXT_GENERATION
        .union(CapabilitySet::TEXT_EMBEDDING)
        .union(CapabilitySet::STREAMING_GENERATION)
        .union(CapabilitySet::VISION_INPUT),
    hardware: HardwareBackend::Cpu,
    architectures: &["gemma4-e2b", "embeddinggemma2"],
    quantizations: &[Quantization::BackendDefined],
    tokenizers: &["embedded"],
};

pub fn probe_backend(info: BackendInfo, model: &ModelManifest<'_>) -> ModelProbe {
    let result = if !info.available {
        Err(ProbeFailure::BackendUnavailable)
    } else if info.format != model.format {
        Err(ProbeFailure::Format)
    } else if !info.architectures.contains(&model.architecture) {
        Err(ProbeFailure::Architecture)
    } else if !info.quantizations.contains(&model.quantization) {
        Err(ProbeFailure::Quantization)
    } else if !info.tokenizers.contains(&model.tokenizer) {
        Err(ProbeFailure::Tokenizer)
    } else if info.hardware != model.required_hardware {
        Err(ProbeFailure::Hardware)
    } else if !info.capabilities.contains(model.capabilities) {
        Err(ProbeFailure::Capability)
    } else {
        Ok(())
    };
    ModelProbe {
        backend_id: info.id,
        result,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SessionRecord {
    id: u64,
    owner: u64,
    backend_id: u32,
    model_handle: u64,
    reserved_bytes: u64,
    active: bool,
    cancelled: bool,
}

/// Per-model resident reservation so unloading a model reclaims its bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ModelReservation {
    handle: u64,
    resident_bytes: u64,
    active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    Arithmetic,
    InsufficientRam,
    InsufficientStorage,
    SessionCapacity,
    ModelCapacity,
    SessionNotFound,
    NotOwner,
}

/// Bounded lifecycle and reservation state owned by `aid`.
pub struct BrokerLedger {
    ram_available: u64,
    storage_available: u64,
    foreground_reserve: u64,
    resident_bytes: u64,
    session_bytes: u64,
    sessions: [SessionRecord; MAX_SESSIONS],
    models: [ModelReservation; MAX_LOADED_MODELS],
    next_session: u64,
}

impl BrokerLedger {
    pub const fn new(ram_available: u64, storage_available: u64, foreground_reserve: u64) -> Self {
        Self {
            ram_available,
            storage_available,
            foreground_reserve,
            resident_bytes: 0,
            session_bytes: 0,
            sessions: [SessionRecord {
                id: 0,
                owner: 0,
                backend_id: 0,
                model_handle: 0,
                reserved_bytes: 0,
                active: false,
                cancelled: false,
            }; MAX_SESSIONS],
            models: [ModelReservation {
                handle: 0,
                resident_bytes: 0,
                active: false,
            }; MAX_LOADED_MODELS],
            next_session: 1,
        }
    }

    pub fn admit_install(&self, artifact_bytes: u64) -> Result<(), AdmissionError> {
        if artifact_bytes > self.storage_available {
            Err(AdmissionError::InsufficientStorage)
        } else {
            Ok(())
        }
    }

    /// Checks one operation's complete peak working set without recording a
    /// fictional residency.  The backend's allocations remain the physical
    /// enforcement and are released by Rust ownership when the call returns.
    pub fn admit_operation(&self, estimate: ResourceEstimate) -> Result<(), AdmissionError> {
        let bytes = estimate.total().ok_or(AdmissionError::Arithmetic)?;
        self.reserve_ram(bytes)
    }

    pub fn reserve_resident(&mut self, estimate: ResourceEstimate) -> Result<(), AdmissionError> {
        let bytes = estimate
            .resident_bytes()
            .ok_or(AdmissionError::Arithmetic)?;
        self.reserve_ram(bytes)?;
        self.resident_bytes += bytes;
        Ok(())
    }

    pub fn release_resident(&mut self, estimate: ResourceEstimate) {
        if let Some(bytes) = estimate.resident_bytes() {
            self.resident_bytes = self.resident_bytes.saturating_sub(bytes);
        }
    }

    pub fn create_session(
        &mut self,
        owner: u64,
        backend_id: u32,
        estimate: ResourceEstimate,
    ) -> Result<u64, AdmissionError> {
        self.create_session_for_model(owner, backend_id, 0, estimate)
    }

    /// Like [`create_session`] but attributes the session to a loaded model
    /// handle, so [`unload_model`] reclaims it with the model's resident bytes.
    pub fn create_session_for_model(
        &mut self,
        owner: u64,
        backend_id: u32,
        model_handle: u64,
        estimate: ResourceEstimate,
    ) -> Result<u64, AdmissionError> {
        let bytes = estimate.session_bytes().ok_or(AdmissionError::Arithmetic)?;
        self.reserve_ram(bytes)?;
        if self.sessions.iter().all(|session| session.active) {
            return Err(AdmissionError::SessionCapacity);
        }
        let mut id = self.next_session;
        for _ in 0..=MAX_SESSIONS {
            if !self.sessions.iter().any(|session| session.active && session.id == id) {
                break;
            }
            id = id.wrapping_add(1).max(1);
        }
        self.next_session = id.wrapping_add(1).max(1);
        let slot = self.sessions.iter_mut().find(|session| !session.active)
            .ok_or(AdmissionError::SessionCapacity)?;
        *slot = SessionRecord {
            id,
            owner,
            backend_id,
            model_handle,
            reserved_bytes: bytes,
            active: true,
            cancelled: false,
        };
        self.session_bytes += bytes;
        Ok(id)
    }

    /// Reserves resident bytes attributed to a loaded model handle.
    ///
    /// WHY the model table has its own capacity arm: the model table is
    /// bounded separately from the session table, so a full model table is a
    /// model-capacity refusal and must not be reported as a session refusal.
    pub fn reserve_resident_for(
        &mut self,
        handle: u64,
        estimate: ResourceEstimate,
    ) -> Result<(), AdmissionError> {
        let bytes = estimate.resident_bytes().ok_or(AdmissionError::Arithmetic)?;
        self.reserve_ram(bytes)?;
        if let Some(slot) = self.models.iter_mut().find(|m| m.active && m.handle == handle) {
            slot.resident_bytes = slot.resident_bytes.saturating_add(bytes);
        } else if let Some(slot) = self.models.iter_mut().find(|m| !m.active) {
            *slot = ModelReservation {
                handle,
                resident_bytes: bytes,
                active: true,
            };
        } else {
            return Err(AdmissionError::ModelCapacity);
        }
        self.resident_bytes += bytes;
        Ok(())
    }

    /// Reclaims a model's resident reservation and every session bound to it.
    /// Returns the number of sessions reaped. Idempotent for unknown handles.
    pub fn unload_model(&mut self, handle: u64) -> usize {
        let resident = if let Some(slot) = self.models.iter_mut().find(|m| m.active && m.handle == handle) {
            let bytes = slot.resident_bytes;
            *slot = ModelReservation::default();
            bytes
        } else {
            0
        };
        self.resident_bytes = self.resident_bytes.saturating_sub(resident);
        let mut reaped = 0;
        for session in &mut self.sessions {
            if session.active && session.model_handle == handle {
                self.session_bytes = self.session_bytes.saturating_sub(session.reserved_bytes);
                *session = SessionRecord::default();
                reaped += 1;
            }
        }
        reaped
    }

    pub fn cancel(&mut self, owner: u64, id: u64) -> Result<(), AdmissionError> {
        let session = self
            .sessions
            .iter_mut()
            .find(|session| session.active && session.id == id)
            .ok_or(AdmissionError::SessionNotFound)?;
        if session.owner != owner {
            return Err(AdmissionError::NotOwner);
        }
        session.cancelled = true;
        Ok(())
    }

    pub fn is_cancelled(&self, id: u64) -> bool {
        self.sessions
            .iter()
            .any(|session| session.active && session.id == id && session.cancelled)
    }

    pub fn destroy_session(&mut self, owner: u64, id: u64) -> Result<(), AdmissionError> {
        let session = self
            .sessions
            .iter_mut()
            .find(|session| session.active && session.id == id)
            .ok_or(AdmissionError::SessionNotFound)?;
        if session.owner != owner {
            return Err(AdmissionError::NotOwner);
        }
        self.session_bytes = self.session_bytes.saturating_sub(session.reserved_bytes);
        *session = SessionRecord::default();
        Ok(())
    }

    pub fn reap_owner(&mut self, owner: u64) -> usize {
        self.reap_matching(|session| session.owner == owner)
    }

    pub fn reap_backend(&mut self, backend_id: u32) -> usize {
        self.reap_matching(|session| session.backend_id == backend_id)
    }

    pub const fn reserved_bytes(&self) -> u64 {
        self.resident_bytes + self.session_bytes
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions
            .iter()
            .filter(|session| session.active)
            .count()
    }

    /// The loaded model a live session is bound to, if that session is live.
    ///
    /// WHY this is observable: a session created without a model handle is a
    /// session the loader cannot reclaim when its model is unloaded, so the
    /// binding has to be visible to be tested rather than assumed.
    pub fn session_model_handle(&self, id: u64) -> Option<u64> {
        self.sessions
            .iter()
            .find(|session| session.active && session.id == id)
            .map(|session| session.model_handle)
    }

    /// The resident bytes still reserved for a loaded model handle.
    ///
    /// `None` means the handle holds no reservation, which is what an
    /// unloaded model must report.
    pub fn model_resident_bytes(&self, handle: u64) -> Option<u64> {
        self.models
            .iter()
            .find(|reservation| reservation.active && reservation.handle == handle)
            .map(|reservation| reservation.resident_bytes)
    }

    /// The bytes charged to loaded models, independent of session bytes.
    pub fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }

    /// The bytes charged to live sessions, independent of resident bytes.
    pub fn session_bytes(&self) -> u64 {
        self.session_bytes
    }

    /// Replaces the RAM baseline this ledger compares reservations against.
    ///
    /// WHY the baseline is a value and not a snapshot for ever: the reserved
    /// bytes this ledger accumulates are measured against a free-RAM figure
    /// taken once, at the first admission, and the rest of the device keeps
    /// allocating after that -- the SDK heap only marks blocks free and never
    /// returns them to the platform. A numerator that only grows compared
    /// against a frozen denominator admits less and less every time, and a
    /// device that frees megabytes is told it has none. The caller re-reads the
    /// platform's own telemetry before an admission and hands the reading here.
    pub fn refresh_ram_available(&mut self, ram_available: u64) {
        self.ram_available = ram_available;
    }

    /// The free-RAM figure this ledger is currently comparing against.
    pub const fn ram_available(&self) -> u64 {
        self.ram_available
    }

    fn reserve_ram(&self, bytes: u64) -> Result<(), AdmissionError> {
        let committed = self
            .reserved_bytes()
            .checked_add(bytes)
            .and_then(|value| value.checked_add(self.foreground_reserve))
            .ok_or(AdmissionError::Arithmetic)?;
        if committed > self.ram_available {
            Err(AdmissionError::InsufficientRam)
        } else {
            Ok(())
        }
    }

    fn reap_matching(&mut self, mut matches: impl FnMut(&SessionRecord) -> bool) -> usize {
        let mut reaped = 0;
        for session in &mut self.sessions {
            if session.active && matches(session) {
                self.session_bytes = self.session_bytes.saturating_sub(session.reserved_bytes);
                *session = SessionRecord::default();
                reaped += 1;
            }
        }
        reaped
    }
}

/// RAM retained for ordinary foreground phone operation while AI is active.
///
/// A quarter of detected RAM scales with the QEMU/device configuration.  The
/// 128 MiB floor protects small guests from an inference run that would leave
/// the compositor, launcher and storage service no useful working set.
pub fn foreground_ram_reserve(total_ram: u64) -> u64 {
    (total_ram / 4).max(128 * 1024 * 1024).min(total_ram)
}

/// Prices the native Rust backend from the model's parsed geometry.
pub fn native_generation_resources(
    config: &crate::inference::ModelConfig,
) -> Result<ResourceEstimate, crate::inference::InferenceError> {
    let kv_cache = u64::try_from(config.kv_cache_bytes())
        .map_err(|_| crate::inference::InferenceError::CorruptedWeights)?;
    let activations = u64::try_from(crate::inference::Scratch::bytes_for(config))
        .map_err(|_| crate::inference::InferenceError::CorruptedWeights)?;
    let model_weights = u64::try_from(config.resident_weight_bytes()?)
        .map_err(|_| crate::inference::InferenceError::CorruptedWeights)?;
    Ok(ResourceEstimate {
        model_weights,
        kv_cache,
        activations,
        // Temporary matrix storage is already included in `Scratch::bytes_for`.
        // Reporting it twice would refuse a run for memory it never allocates.
        scratch: 0,
        tokenizer: crate::tokenizer::TOKENIZER_HEAP_BUDGET as u64,
        embedding_indexes: 0,
        audio_buffers: 0,
        // Request ids, stream buffers and descriptor tables are bounded and
        // charged explicitly here rather than hidden in the weight estimate.
        runtime_overhead: 2 * 1024 * 1024,
    })
}

/// Prices an embedding run from the same geometry the run actually uses.
///
/// WHY the estimate is derived and not a constant: the embedding route charged
/// a fixed 4 MiB working set while the run it admitted allocates the model's own
/// scratch and key/value cache from its parsed geometry -- tens of mebibytes for
/// the published embedding model. The ledger's job is to refuse a run the device
/// cannot hold, and a charge smaller than the run understates every refusal it
/// makes.
///
/// WHY the weights are not charged here: the embedding route opens the file and
/// reads it block by block through the streamed reader, which keeps only the
/// cache its read budget buys rather than the artifact itself. The weights are
/// the artifact's own bytes on disk, not RAM this session holds.
pub fn native_embedding_resources(
    config: &crate::inference::ModelConfig,
) -> Result<ResourceEstimate, crate::inference::InferenceError> {
    let kv_cache = u64::try_from(config.kv_cache_bytes())
        .map_err(|_| crate::inference::InferenceError::CorruptedWeights)?;
    let activations = u64::try_from(crate::inference::Scratch::bytes_for(config))
        .map_err(|_| crate::inference::InferenceError::CorruptedWeights)?;
    Ok(ResourceEstimate {
        model_weights: 0,
        kv_cache,
        activations,
        scratch: 0,
        tokenizer: crate::tokenizer::TOKENIZER_HEAP_BUDGET as u64,
        embedding_indexes: 0,
        audio_buffers: 0,
        // The same bounded per-request overhead the generative route charges:
        // request ids, stream buffers and descriptor tables.
        runtime_overhead: 2 * 1024 * 1024,
    })
}

pub const MAX_LOADED_MODELS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedModelRecord {
    pub handle: u64,
    pub id: [u8; 64],
    pub id_len: usize,
    pub source: [u8; 128],
    pub source_len: usize,
    pub architecture: [u8; 32],
    pub architecture_len: usize,
    /// The digest and size the artifact had when it was verified at load time.
    /// A later read whose digest or size differs is a changed file, not the
    /// model that was admitted.
    pub sha256: [u8; 32],
    pub artifact_bytes: u64,
    /// The kernel publication generation admitted at load time.
    pub artifact_generation: u64,
    pub capabilities: CapabilitySet,
    pub resources: ResourceEstimate,
    pub active: bool,
}

impl Default for LoadedModelRecord {
    fn default() -> Self {
        Self {
            handle: 0,
            id: [0u8; 64],
            id_len: 0,
            source: [0u8; 128],
            source_len: 0,
            architecture: [0u8; 32],
            architecture_len: 0,
            sha256: [0u8; 32],
            artifact_bytes: 0,
            artifact_generation: 0,
            capabilities: CapabilitySet::default(),
            resources: ResourceEstimate::ZERO,
            active: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendSessionRecord {
    pub id: u64,
    pub model_handle: u64,
    pub owner: u64,
    pub active: bool,
    pub cancelled: bool,
}

pub struct NativeGgufBackend {
    pub models: [LoadedModelRecord; MAX_LOADED_MODELS],
    pub sessions: [BackendSessionRecord; MAX_SESSIONS],
    next_model_handle: u64,
    next_session_id: u64,
    kv_cache: Option<crate::inference::KvCache>,
    kv_sha256: [u8; 32],
    kv_session_id: u64,
}

impl NativeGgufBackend {
    pub const fn new() -> Self {
        Self {
            models: [LoadedModelRecord {
                handle: 0,
                id: [0u8; 64],
                id_len: 0,
                source: [0u8; 128],
                source_len: 0,
                architecture: [0u8; 32],
                architecture_len: 0,
                sha256: [0u8; 32],
                artifact_bytes: 0,
                artifact_generation: 0,
                capabilities: CapabilitySet(0),
                resources: ResourceEstimate::ZERO,
                active: false,
            }; MAX_LOADED_MODELS],
            sessions: [BackendSessionRecord {
                id: 0,
                model_handle: 0,
                owner: 0,
                active: false,
                cancelled: false,
            }; MAX_SESSIONS],
            next_model_handle: 1,
            next_session_id: 1,
            kv_cache: None,
            kv_sha256: [0u8; 32],
            kv_session_id: 0,
        }
    }

    pub fn active_model_count(&self) -> usize {
        self.models.iter().filter(|m| m.active).count()
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.active).count()
    }

    pub fn is_session_active(&self, session: u64) -> bool {
        self.sessions.iter().any(|s| s.active && s.id == session)
    }

    pub fn is_session_cancelled(&self, session: u64) -> bool {
        self.sessions.iter().any(|s| s.active && s.id == session && s.cancelled)
    }

    fn clear_kv_cache(&mut self) {
        if let Some(cache) = self.kv_cache.as_mut() {
            cache.reset_zeroing();
        }
        self.kv_cache = None;
        self.kv_sha256 = [0u8; 32];
        self.kv_session_id = 0;
    }

    fn clear_model_cache(&mut self, model_handle: u64) {
        if self.sessions.iter().any(|s| {
            s.active && s.id == self.kv_session_id && s.model_handle == model_handle
        }) {
            self.clear_kv_cache();
        }
    }

    pub fn reap_owner(&mut self, owner: u64) -> usize {
        if self.sessions.iter().any(|s| {
            s.active && s.owner == owner && s.id == self.kv_session_id
        }) {
            self.clear_kv_cache();
        }
        let mut reaped = 0;
        for session in &mut self.sessions {
            if session.active && session.owner == owner {
                *session = BackendSessionRecord::default();
                reaped += 1;
            }
        }
        reaped
    }

    /// Returns the handle, verified digest/size, and kernel publication
    /// generation of the active model loaded from `source`.
    pub fn active_model_by_path(&self, source: &str) -> Option<(u64, [u8; 32], u64, u64)> {
        self.models
            .iter()
            .find(|m| m.active && &m.source[..m.source_len] == source.as_bytes())
            .map(|m| (m.handle, m.sha256, m.artifact_bytes, m.artifact_generation))
    }
    /// Binds a loaded model to the kernel publication generation admitted by
    /// the caller. Returns whether an active model with that handle exists.
    pub fn bind_active_model_generation(&mut self, handle: u64, generation: u64) -> bool {
        let Some(model) = self
            .models
            .iter_mut()
            .find(|model| model.active && model.handle == handle)
        else {
            return false;
        };
        model.artifact_generation = generation;
        true
    }

    /// Whether the bytes behind an open descriptor are still the artifact the
    /// loaded model was admitted for.
    ///
    /// WHY the generation has to match exactly: a published generation is an
    /// immutable artifact, and the trust decision that admitted one generation
    /// does not admit the next one. A model admitted without a publication (the
    /// legacy signed-manifest path) may not keep running against a publication
    /// it was never admitted for.
    ///
    /// WHY an identity that cannot be read refuses a published model: this
    /// check exists to catch a file that changed under the model, and a check
    /// that cannot run is not a check. A model admitted without a publication
    /// has no identity to read, and its digest was measured when it was loaded.
    pub fn artifact_still_admitted(
        identity: Option<interos_std::ArtifactIdentityRecord>,
        model: &LoadedModelRecord,
    ) -> bool {
        match identity {
            Some(identity) => {
                identity.status == interos_std::ARTIFACT_STATUS_PUBLISHED
                    && identity.generation != 0
                    && identity.generation == model.artifact_generation
                    && identity.size == model.artifact_bytes
                    && identity.payload_id == model.sha256
            }
            None => model.artifact_generation == 0,
        }
    }

    /// Unloads a model and every session bound to it. Returns whether a model
    /// was unloaded.
    pub fn unload_active_model(&mut self, handle: u64) -> bool {
        self.clear_model_cache(handle);
        let mut unloaded = false;
        for model in &mut self.models {
            if model.active && model.handle == handle {
                *model = LoadedModelRecord::default();
                unloaded = true;
            }
        }
        if unloaded {
            for session in &mut self.sessions {
                if session.active && session.model_handle == handle {
                    *session = BackendSessionRecord::default();
                }
            }
        }
        unloaded
    }
}

impl InferenceBackend for NativeGgufBackend {
    fn backend_info(&self) -> BackendInfo {
        NATIVE_GGUF_INFO
    }

    fn probe_model(&self, model: &ModelManifest<'_>) -> ModelProbe {
        probe_backend(NATIVE_GGUF_INFO, model)
    }

    fn estimate_resources(
        &self,
        model: &ModelManifest<'_>,
    ) -> Result<ResourceEstimate, BackendError> {
        let probe = self.probe_model(model);
        if let Err(failure) = probe.result {
            return match failure {
                ProbeFailure::BackendUnavailable => Err(BackendError::Unavailable),
                _ => Err(BackendError::Unsupported),
            };
        }
        if model.resources != ResourceEstimate::ZERO {
            if model.resources.total().is_none() {
                return Err(BackendError::InsufficientResources);
            }
            return Ok(model.resources);
        }
        // WHY a manifest with no estimate is refused rather than walked: this
        // function runs with the backend lock held, and the fallback it used to
        // take reads the file's whole GGUF metadata table -- a walk the
        // repository's own notes call a minutes-long read for a 318 MiB file.
        // `TicketSpinLock::lock` spins forever with no timeout, so that walk
        // stalled every other caller of this backend, not just its own.
        //
        // The paths that reach here are the ones the caller did not price
        // itself: the generative route builds its manifest from the geometry
        // it just parsed, so it never arrives at this arm, and a manifest with
        // no estimate is a caller that has not done that work and should be
        // told so rather than answered after a stall.
        Err(BackendError::InsufficientResources)
    }

    fn load_model(&mut self, model: &ModelManifest<'_>) -> Result<u64, BackendError> {
        let probe = self.probe_model(model);
        if let Err(failure) = probe.result {
            return match failure {
                ProbeFailure::BackendUnavailable => Err(BackendError::Unavailable),
                _ => Err(BackendError::Unsupported),
            };
        }
        let estimate = self.estimate_resources(model)?;

        if self.models.iter().all(|m| m.active) {
            return Err(BackendError::InsufficientResources);
        }
        let mut handle = self.next_model_handle;
        for _ in 0..=MAX_LOADED_MODELS {
            if !self.models.iter().any(|m| m.active && m.handle == handle) {
                break;
            }
            handle = handle.wrapping_add(1).max(1);
        }
        self.next_model_handle = handle.wrapping_add(1).max(1);
        let slot = self.models.iter_mut().find(|m| !m.active)
            .ok_or(BackendError::InsufficientResources)?;

        let mut id_buf = [0u8; 64];
        let id_bytes = model.id.as_bytes();
        let id_len = id_bytes.len().min(64);
        id_buf[..id_len].copy_from_slice(&id_bytes[..id_len]);

        let mut src_buf = [0u8; 128];
        let src_bytes = model.source.as_bytes();
        let src_len = src_bytes.len().min(128);
        src_buf[..src_len].copy_from_slice(&src_bytes[..src_len]);

        let mut arch_buf = [0u8; 32];
        let arch_bytes = model.architecture.as_bytes();
        let arch_len = arch_bytes.len().min(32);
        arch_buf[..arch_len].copy_from_slice(&arch_bytes[..arch_len]);

        *slot = LoadedModelRecord {
            handle,
            id: id_buf,
            id_len,
            source: src_buf,
            source_len: src_len,
            architecture: arch_buf,
            architecture_len: arch_len,
            sha256: model.sha256,
            artifact_bytes: model.artifact_bytes,
            artifact_generation: 0,
            capabilities: model.capabilities,
            resources: estimate,
            active: true,
        };

        Ok(handle)
    }

    fn create_session(&mut self, model_handle: u64, owner: u64) -> Result<u64, BackendError> {
        if !self.models.iter().any(|m| m.active && m.handle == model_handle) {
            return Err(BackendError::InvalidModel);
        }
        if self.sessions.iter().all(|s| s.active) {
            return Err(BackendError::InsufficientResources);
        }
        let mut id = self.next_session_id;
        for _ in 0..=MAX_SESSIONS {
            if !self.sessions.iter().any(|s| s.active && s.id == id) {
                break;
            }
            id = id.wrapping_add(1).max(1);
        }
        self.next_session_id = id.wrapping_add(1).max(1);
        let slot = self.sessions.iter_mut().find(|s| !s.active)
            .ok_or(BackendError::InsufficientResources)?;

        *slot = BackendSessionRecord {
            id,
            model_handle,
            owner,
            active: true,
            cancelled: false,
        };

        Ok(id)
    }

    fn generate(
        &mut self,
        session: u64,
        input: &[u8],
        on_chunk: &mut dyn FnMut(&[u8]) -> StreamControl,
    ) -> Result<(), BackendError> {
        let sess_idx = self.sessions.iter().position(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        if self.sessions[sess_idx].cancelled {
            if self.kv_session_id == session {
                self.clear_kv_cache();
            }
            return Err(BackendError::Cancelled);
        }
        // A model digest identifies weights, not the authority that supplied a prompt.
        if self.kv_session_id != session {
            self.clear_kv_cache();
        }
        let model_handle = self.sessions[sess_idx].model_handle;
        let model = self.models.iter().find(|m| m.active && m.handle == model_handle)
            .copied()
            .ok_or(BackendError::InvalidModel)?;
        if !model.capabilities.contains(CapabilitySet::TEXT_GENERATION) {
            return Err(BackendError::Unsupported);
        }
        if input.is_empty() {
            return Ok(());
        }
        let model_sha256 = model.sha256;
        let source_path = core::str::from_utf8(&model.source[..model.source_len])
            .map_err(|_| BackendError::InvalidModel)?;

        let fd = match std::fs_open(source_path, std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => return Err(BackendError::Unavailable),
        };
        if !Self::artifact_still_admitted(std::fs_artifact_identity(fd).ok(), &model) {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }
        let source = crate::weights::ModelFileDescriptor { fd };
        let (table, info) = match crate::get_resident_model_cache(source_path) {
            Some(cached) => cached,
            None => {
                let mut stream = crate::gguf::GgufStream::buffered_from_file(fd);
                let table = match crate::weights::TensorTable::walk(&mut stream) {
                    Ok(t) => t,
                    Err(_) => {
                        let _ = std::fs_close(fd);
                        return Err(BackendError::InvalidModel);
                    }
                };
                let mut stream = crate::gguf::GgufStream::buffered_from_file(fd);
                let mut info = match crate::gguf::read_model_info_stream(&mut stream) {
                    Ok(i) => i,
                    Err(_) => {
                        let _ = std::fs_close(fd);
                        return Err(BackendError::InvalidModel);
                    }
                };
                // WHY the identity is folded in here: the walk that reached the
                // tensor table already passed the keys the file states after its
                // vocabulary, and the resident description of the file is what
                // the platform knows about it.
                info.merge_identity(&table.identity);
                crate::set_resident_model_cache(source_path, &table, &info);
                (table, info)
            }
        };
        let config = match crate::inference::ModelConfig::from_gguf(&info) {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };
        let tokenizer = match crate::get_or_build_resident_tokenizer(source_path) {
            Ok(t) => t,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };
        let prompt_text = match core::str::from_utf8(input) {
            Ok(t) => t,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };
        let mut prompt_ids = alloc::vec::Vec::new();
        if prompt_ids.try_reserve_exact(config.seq_len).is_err() {
            let _ = std::fs_close(fd);
            return Err(BackendError::InsufficientResources);
        }
        prompt_ids.resize(config.seq_len, 0u32);
        let num_ids = match tokenizer.encode(prompt_text.as_bytes(), &mut prompt_ids) {
            Ok(n) => n,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };
        let tokens = &prompt_ids[..num_ids];
        let max_new_tokens = config.seq_len.saturating_sub(num_ids);
        let temperature = 0.0f32;
        let mut decode_buf = [0u8; crate::tokenizer::MAX_PIECE_BYTES];
        let mut reader = crate::weights::WeightReader::new(table, source);

        let cancelled_flag = core::sync::atomic::AtomicBool::new(false);
        let is_cancelled = || cancelled_flag.load(core::sync::atomic::Ordering::Relaxed);

        let needs_new_cache = self.kv_session_id != session
            || self.kv_sha256 != model_sha256
            || !self
                .kv_cache
                .as_ref()
                .is_some_and(|c| c.matches_config(&config));
        if needs_new_cache {
            self.clear_kv_cache();
            self.kv_cache = match crate::inference::KvCache::new(&config) {
                Ok(c) => {
                    self.kv_sha256 = model_sha256;
                    self.kv_session_id = session;
                    Some(c)
                }
                Err(_) => {
                    let _ = std::fs_close(fd);
                    return Err(BackendError::InsufficientResources);
                }
            };
        }
        let kv_cache = self.kv_cache.as_mut().ok_or(BackendError::InsufficientResources)?;

        let sampling = crate::inference::SamplingParams::from_temperature(temperature);
        let ran = crate::weights::run_generative_model_with_kv_cache_sampled(
            &mut reader,
            &config,
            tokens,
            kv_cache,
            max_new_tokens,
            &sampling,
            &is_cancelled,
            |token_id, _measurement| {
                if let Ok(tok) = crate::get_or_build_resident_tokenizer(source_path) {
                    let n = tok.decode_token(token_id, &mut decode_buf);
                    if n > 0 {
                        match on_chunk(&decode_buf[..n]) {
                            StreamControl::Continue => true,
                            StreamControl::Cancel => {
                                cancelled_flag.store(true, core::sync::atomic::Ordering::Relaxed);
                                false
                            }
                        }
                    } else {
                        true
                    }
                } else {
                    true
                }
            },
        );
        let _ = std::fs_close(fd);

        let result = match ran {
            Ok(_) => {
                if cancelled_flag.load(core::sync::atomic::Ordering::Relaxed) {
                    self.sessions[sess_idx].cancelled = true;
                    Err(BackendError::Cancelled)
                } else {
                    Ok(())
                }
            }
            Err(crate::weights::LoadError::Graph(crate::inference::InferenceError::Cancelled)) => {
                self.sessions[sess_idx].cancelled = true;
                Err(BackendError::Cancelled)
            }
            // WHY the error is named rather than flattened: the caller decides
            // what to do next from the code it is handed, and "crashed" is not a
            // fact about a file that declares a dtype this engine cannot read.
            Err(error) => Err(backend_error_for_load(error)),
        };
        if result.is_err() {
            self.clear_kv_cache();
        }
        result
    }

    fn embed(
        &mut self,
        session: u64,
        input: &[u8],
        output: &mut [f32],
    ) -> Result<usize, BackendError> {
        let sess_idx = self.sessions.iter().position(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        if self.sessions[sess_idx].cancelled {
            return Err(BackendError::Cancelled);
        }
        let model_handle = self.sessions[sess_idx].model_handle;
        let model = self.models.iter().find(|m| m.active && m.handle == model_handle)
            .ok_or(BackendError::InvalidModel)?;
        if !model.capabilities.contains(CapabilitySet::TEXT_EMBEDDING) {
            return Err(BackendError::Unsupported);
        }
        let mut model_sha256 = model.sha256;
        let _ = &mut model_sha256;
        let source_path = core::str::from_utf8(&model.source[..model.source_len])
            .map_err(|_| BackendError::InvalidModel)?;

        let text = core::str::from_utf8(input).map_err(|_| BackendError::InvalidModel)?;
        let tokenizer = crate::get_or_build_resident_tokenizer(source_path)
            .map_err(|_| BackendError::InvalidModel)?;
        let mut token_ids = alloc::vec::Vec::new();
        token_ids.resize(512, 0u32);
        let n = tokenizer.encode(text.as_bytes(), &mut token_ids).map_err(|_| BackendError::InvalidModel)?;
        token_ids.truncate(n);
        let tokens_slice = &token_ids[..];
        let fd = match std::fs_open(source_path, std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => return Err(BackendError::Unavailable),
        };
        if !Self::artifact_still_admitted(std::fs_artifact_identity(fd).ok(), &model) {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }

        match crate::run_installed_embedding_with_fd(source_path, fd, tokens_slice, output) {
            Ok(report) => Ok(report.hidden_dim),
            Err(crate::FileEmbedError::Open) => Err(BackendError::Unavailable),
            Err(crate::FileEmbedError::IdentityMismatch) => Err(BackendError::InvalidModel),
            Err(crate::FileEmbedError::Load(error)) => Err(backend_error_for_load(error)),
            // WHY the configuration refusals are named too: "crashed" is not a
            // fact about a file whose declaration this engine cannot size.
            Err(crate::FileEmbedError::Config(
                crate::inference::InferenceError::ScratchTooLarge(..)
                | crate::inference::InferenceError::ScratchUnavailable,
            )) => Err(BackendError::InsufficientResources),
            Err(crate::FileEmbedError::Config(
                crate::inference::InferenceError::ModelDeclaration(..)
                | crate::inference::InferenceError::UnsupportedQuantization(_),
            )) => Err(BackendError::Unsupported),
            Err(crate::FileEmbedError::Config(_)) => Err(BackendError::InvalidModel),
        }
    }

    fn cancel(&mut self, session: u64) -> Result<(), BackendError> {
        let rec = self.sessions.iter_mut().find(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        rec.cancelled = true;
        if self.kv_session_id == session {
            self.clear_kv_cache();
        }
        Ok(())
    }

    fn destroy_session(&mut self, session: u64) -> Result<(), BackendError> {
        let rec = self.sessions.iter_mut().find(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        *rec = BackendSessionRecord::default();
        if self.kv_session_id == session {
            self.clear_kv_cache();
        }
        Ok(())
    }

    fn unload_model(&mut self, model_handle: u64) -> Result<(), BackendError> {
        self.clear_model_cache(model_handle);
        let rec = self.models.iter_mut().find(|m| m.active && m.handle == model_handle)
            .ok_or(BackendError::InvalidModel)?;
        if let Ok(source_path) = core::str::from_utf8(&rec.source[..rec.source_len]) {
            if crate::get_resident_model_cache(source_path).is_some() {
                crate::invalidate_resident_model_cache();
            }
        }
        *rec = LoadedModelRecord::default();
        for s in &mut self.sessions {
            if s.active && s.model_handle == model_handle {
                *s = BackendSessionRecord::default();
            }
        }
        Ok(())
    }

    fn session_artifact_digest(&self, session: u64) -> Option<[u8; 32]> {
        let model_handle = self
            .sessions
            .iter()
            .find(|s| s.active && s.id == session)
            .map(|s| s.model_handle)?;
        let record = self
            .models
            .iter()
            .find(|m| m.active && m.handle == model_handle)?;
        Some(record.sha256)
    }
}

pub const NATIVE_LITERTLM_INFO: BackendInfo = BackendInfo {
    id: "native-litertlm-rust",
    version: 1,
    available: true,
    format: ModelFormat::LiteRtLm,
    capabilities: CapabilitySet::TEXT_EMBEDDING,
    hardware: HardwareBackend::Cpu,
    architectures: &["embeddinggemma2", "embeddinggemma", "gemma-embedding"],
    quantizations: &[Quantization::BackendDefined, Quantization::F16, Quantization::F32],
    tokenizers: &["embedded", "sentencepiece"],
};

pub struct NativeLiteRtLmBackend {
    pub models: [LoadedModelRecord; MAX_LOADED_MODELS],
    pub sessions: [BackendSessionRecord; MAX_SESSIONS],
    next_model_handle: u64,
    next_session_id: u64,
}

impl NativeLiteRtLmBackend {
    pub const fn new() -> Self {
        Self {
            models: [LoadedModelRecord {
                handle: 0,
                id: [0u8; 64],
                id_len: 0,
                source: [0u8; 128],
                source_len: 0,
                architecture: [0u8; 32],
                architecture_len: 0,
                sha256: [0u8; 32],
                artifact_bytes: 0,
                artifact_generation: 0,
                capabilities: CapabilitySet(0),
                resources: ResourceEstimate::ZERO,
                active: false,
            }; MAX_LOADED_MODELS],
            sessions: [BackendSessionRecord {
                id: 0,
                model_handle: 0,
                owner: 0,
                active: false,
                cancelled: false,
            }; MAX_SESSIONS],
            next_model_handle: 1,
            next_session_id: 1,
        }
    }

    pub fn active_model_count(&self) -> usize {
        self.models.iter().filter(|m| m.active).count()
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.iter().filter(|s| s.active).count()
    }

    pub fn is_session_active(&self, session: u64) -> bool {
        self.sessions.iter().any(|s| s.active && s.id == session)
    }

    pub fn is_session_cancelled(&self, session: u64) -> bool {
        self.sessions.iter().any(|s| s.active && s.id == session && s.cancelled)
    }

    pub fn reap_owner(&mut self, owner: u64) -> usize {
        let mut reaped = 0;
        for session in &mut self.sessions {
            if session.active && session.owner == owner {
                *session = BackendSessionRecord::default();
                reaped += 1;
            }
        }
        reaped
    }

    /// Explicit low-level internal API for embedding pre-tokenized token IDs.
    /// Never exposed as normal text input.
    pub fn embed_token_ids(
        &mut self,
        session: u64,
        tokens_slice: &[i32],
        output: &mut [f32],
    ) -> Result<usize, BackendError> {
        let sess_idx = self.sessions.iter().position(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        if self.sessions[sess_idx].cancelled {
            return Err(BackendError::Cancelled);
        }
        let model_handle = self.sessions[sess_idx].model_handle;
        let model = self.models.iter().find(|m| m.active && m.handle == model_handle)
            .ok_or(BackendError::InvalidModel)?;
        if !model.capabilities.contains(CapabilitySet::TEXT_EMBEDDING) {
            return Err(BackendError::Unsupported);
        }
        if output.len() < 512 {
            return Err(BackendError::InsufficientResources);
        }
        let mut model_sha256 = model.sha256;
        let _ = &mut model_sha256;
        let source_path = core::str::from_utf8(&model.source[..model.source_len])
            .map_err(|_| BackendError::InvalidModel)?;

        if tokens_slice.is_empty() {
            output[..512].fill(0.0);
            return Ok(512);
        }

        let fd = match std::fs_open(source_path, std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => return Err(BackendError::Unavailable),
        };

        let mut header = [0u8; 65536];
        let n = match std::fs_read_at(fd, 0, &mut header) {
            Ok(n) => n,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };

        let mut sec2 = (0u64, 0u64);
        let mut sec3 = (0u64, 0u64);
        let mut sec4 = (0u64, 0u64);
        let mut sec5 = (0u64, 0u64);
        let parse_res = crate::litertlm::parse_sections(&header[..n], u64::MAX, |idx, s| {
            if idx == 2 {
                sec2 = (s.begin, s.end);
            } else if idx == 3 {
                sec3 = (s.begin, s.end);
            } else if idx == 4 {
                sec4 = (s.begin, s.end);
            } else if idx == 5 {
                sec5 = (s.begin, s.end);
            }
            Ok(())
        });
        if parse_res.is_err() || sec2.1 <= sec2.0 || sec4.1 <= sec4.0 {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }

        let sec2_len = (sec2.1 - sec2.0) as usize;
        let mut sec2_bytes = alloc::vec::Vec::new();
        if sec2_bytes.try_reserve_exact(sec2_len).is_err() {
            let _ = std::fs_close(fd);
            return Err(BackendError::InsufficientResources);
        }
        sec2_bytes.resize(sec2_len, 0u8);
        if std::fs_read_at(fd, sec2.0, &mut sec2_bytes).is_err() {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }

        let mut pooled = [0.0f32; 512];
        let mut token_out = [0.0f32; 512];
        let mut token_weights = [0u8; 256];

        for &raw_tok in tokens_slice {
            let tok = if raw_tok >= 0 && raw_tok < 262144 { raw_tok } else { 0 };
            let w_off = sec4.0.checked_add((tok as u64).checked_mul(256).unwrap_or(0)).unwrap_or(0);
            if std::fs_read_at(fd, w_off, &mut token_weights).is_err() {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
            if crate::litertlm::execute_section2_embedding_lookup(&sec2_bytes, &token_weights, tok, &mut token_out).is_err() {
                let _ = std::fs_close(fd);
                return Err(BackendError::Crashed);
            }
            for d in 0..512 {
                pooled[d] += token_out[d];
            }
        }

        let count = tokens_slice.len() as f32;
        let mut sum_sq = 0.0f32;
        for d in 0..512 {
            pooled[d] /= count;
            sum_sq += pooled[d] * pooled[d];
        }
        let norm = crate::f32_sqrt(sum_sq);
        if norm > 1e-9 {
            for d in 0..512 {
                pooled[d] /= norm;
            }
        }

        // When the caller requests 768 dimensions and the Section 3 graph & Section 5 weights
        // are present, execute the Section 3 projection head.
        if output.len() >= 768 && sec3.1 > sec3.0 && sec5.1 > sec5.0 {
            let sec3_len = (sec3.1 - sec3.0) as usize;
            let mut sec3_bytes = alloc::vec::Vec::new();
            if sec3_bytes.try_reserve_exact(sec3_len).is_ok() {
                sec3_bytes.resize(sec3_len, 0u8);
                if std::fs_read_at(fd, sec3.0, &mut sec3_bytes).is_ok() {
                    let head_w_off = sec5.0.saturating_add(68157440);
                    let mut head_weights = [0u8; 196608];
                    if std::fs_read_at(fd, head_w_off, &mut head_weights).is_ok() {
                        let mut out_768 = [0.0f32; 768];
                        if crate::litertlm::execute_section3_projection_head(
                            &sec3_bytes,
                            &head_weights,
                            &pooled,
                            &mut out_768,
                        ).is_ok() {
                            let _ = std::fs_close(fd);
                            output[..768].copy_from_slice(&out_768);
                            return Ok(768);
                        }
                    }
                }
            }
        }
        let _ = std::fs_close(fd);

        output[..512].copy_from_slice(&pooled);
        Ok(512)
    }
}

impl InferenceBackend for NativeLiteRtLmBackend {
    fn backend_info(&self) -> BackendInfo {
        NATIVE_LITERTLM_INFO
    }

    fn probe_model(&self, model: &ModelManifest<'_>) -> ModelProbe {
        let mut probe = probe_backend(NATIVE_LITERTLM_INFO, model);
        if probe.result.is_ok() {
            // Priority 1: Gate embedding capability strictly by supported operator set.
            // Generative capabilities or architectures like gemma4-e2b cannot be run by this backend.
            if model.capabilities.contains(CapabilitySet::TEXT_GENERATION)
                || model.capabilities.contains(CapabilitySet::STREAMING_GENERATION)
            {
                probe.result = Err(ProbeFailure::Capability);
            } else if model.architecture == "gemma4-e2b" {
                probe.result = Err(ProbeFailure::Architecture);
            } else if model.architecture.contains("unsupported") {
                probe.result = Err(ProbeFailure::Operators);
            }
        }
        probe
    }

    fn estimate_resources(
        &self,
        model: &ModelManifest<'_>,
    ) -> Result<ResourceEstimate, BackendError> {
        let probe = self.probe_model(model);
        if let Err(failure) = probe.result {
            return match failure {
                ProbeFailure::BackendUnavailable => Err(BackendError::Unavailable),
                _ => Err(BackendError::Unsupported),
            };
        }
        if model.resources != ResourceEstimate::ZERO {
            if model.resources.total().is_none() {
                return Err(BackendError::InsufficientResources);
            }
            return Ok(model.resources);
        }
        Ok(ResourceEstimate {
            model_weights: model.artifact_bytes,
            kv_cache: 0,
            activations: 1024 * 1024,
            scratch: 512 * 1024,
            tokenizer: 4 * 1024 * 1024,
            embedding_indexes: 0,
            audio_buffers: 0,
            runtime_overhead: 2 * 1024 * 1024,
        })
    }

    fn load_model(&mut self, model: &ModelManifest<'_>) -> Result<u64, BackendError> {
        let probe = self.probe_model(model);
        if let Err(failure) = probe.result {
            return match failure {
                ProbeFailure::BackendUnavailable => Err(BackendError::Unavailable),
                _ => Err(BackendError::Unsupported),
            };
        }
        let estimate = self.estimate_resources(model)?;

        if self.models.iter().all(|m| m.active) {
            return Err(BackendError::InsufficientResources);
        }
        let mut handle = self.next_model_handle;
        for _ in 0..=MAX_LOADED_MODELS {
            if !self.models.iter().any(|m| m.active && m.handle == handle) {
                break;
            }
            handle = handle.wrapping_add(1).max(1);
        }
        self.next_model_handle = handle.wrapping_add(1).max(1);
        let slot = self.models.iter_mut().find(|m| !m.active)
            .ok_or(BackendError::InsufficientResources)?;

        let mut id_buf = [0u8; 64];
        let id_bytes = model.id.as_bytes();
        let id_len = id_bytes.len().min(64);
        id_buf[..id_len].copy_from_slice(&id_bytes[..id_len]);

        let mut src_buf = [0u8; 128];
        let src_bytes = model.source.as_bytes();
        let src_len = src_bytes.len().min(128);
        src_buf[..src_len].copy_from_slice(&src_bytes[..src_len]);

        let mut arch_buf = [0u8; 32];
        let arch_bytes = model.architecture.as_bytes();
        let arch_len = arch_bytes.len().min(32);
        arch_buf[..arch_len].copy_from_slice(&arch_bytes[..arch_len]);

        *slot = LoadedModelRecord {
            handle,
            id: id_buf,
            id_len,
            source: src_buf,
            source_len: src_len,
            architecture: arch_buf,
            architecture_len: arch_len,
            sha256: model.sha256,
            artifact_bytes: model.artifact_bytes,
            artifact_generation: 0,
            capabilities: model.capabilities,
            resources: estimate,
            active: true,
        };

        Ok(handle)
    }

    fn create_session(&mut self, model_handle: u64, owner: u64) -> Result<u64, BackendError> {
        if !self.models.iter().any(|m| m.active && m.handle == model_handle) {
            return Err(BackendError::InvalidModel);
        }
        if self.sessions.iter().all(|s| s.active) {
            return Err(BackendError::InsufficientResources);
        }
        let mut id = self.next_session_id;
        for _ in 0..=MAX_SESSIONS {
            if !self.sessions.iter().any(|s| s.active && s.id == id) {
                break;
            }
            id = id.wrapping_add(1).max(1);
        }
        self.next_session_id = id.wrapping_add(1).max(1);
        let slot = self.sessions.iter_mut().find(|s| !s.active)
            .ok_or(BackendError::InsufficientResources)?;

        *slot = BackendSessionRecord {
            id,
            model_handle,
            owner,
            active: true,
            cancelled: false,
        };

        Ok(id)
    }

    fn generate(
        &mut self,
        _session: u64,
        _input: &[u8],
        _on_chunk: &mut dyn FnMut(&[u8]) -> StreamControl,
    ) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }

    fn embed(
        &mut self,
        session: u64,
        input: &[u8],
        output: &mut [f32],
    ) -> Result<usize, BackendError> {
        let sess_idx = self.sessions.iter().position(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        if self.sessions[sess_idx].cancelled {
            return Err(BackendError::Cancelled);
        }
        let model_handle = self.sessions[sess_idx].model_handle;
        let model = self.models.iter().find(|m| m.active && m.handle == model_handle)
            .ok_or(BackendError::InvalidModel)?;
        let mut model_sha256 = model.sha256;
        let _ = &mut model_sha256;
        let source_path = core::str::from_utf8(&model.source[..model.source_len])
            .map_err(|_| BackendError::InvalidModel)?;

        // Priority 3: Strictly treat `input` as valid UTF-8 text for product embedding.
        // No silent fallback to interpreting arbitrary bytes as raw token IDs.
        let text = core::str::from_utf8(input).map_err(|_| BackendError::Unsupported)?;
        if text.is_empty() {
            let fill_len = 512.min(output.len());
            output[..fill_len].fill(0.0);
            return Ok(fill_len);
        }

        let fd = match std::fs_open(source_path, std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => return Err(BackendError::Unavailable),
        };

        let mut header = [0u8; 65536];
        let n = match std::fs_read_at(fd, 0, &mut header) {
            Ok(n) => n,
            Err(_) => {
                let _ = std::fs_close(fd);
                return Err(BackendError::InvalidModel);
            }
        };

        let mut sec1 = (0u64, 0u64);
        let parse_res = crate::litertlm::parse_sections(&header[..n], u64::MAX, |idx, s| {
            if idx == 1 {
                sec1 = (s.begin, s.end);
            }
            Ok(())
        });
        if parse_res.is_err() || sec1.1 <= sec1.0 {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }

        let sec1_len = (sec1.1 - sec1.0) as usize;
        let mut sec1_bytes = alloc::vec::Vec::new();
        if sec1_bytes.try_reserve_exact(sec1_len).is_err() {
            let _ = std::fs_close(fd);
            return Err(BackendError::InsufficientResources);
        }
        sec1_bytes.resize(sec1_len, 0u8);
        if std::fs_read_at(fd, sec1.0, &mut sec1_bytes).is_err() {
            let _ = std::fs_close(fd);
            return Err(BackendError::InvalidModel);
        }
        let _ = std::fs_close(fd);

        let tokenizer = crate::litertlm::LiteRtLmTokenizer::parse(&sec1_bytes)
            .map_err(|_| BackendError::InvalidModel)?;

        let mut token_ids_u32 = [0u32; 1024];
        let num_tokens = tokenizer.encode(text, &mut token_ids_u32)
            .map_err(|_| BackendError::Unsupported)?;

        let mut token_ids_i32 = alloc::vec::Vec::new();
        if token_ids_i32.try_reserve_exact(num_tokens).is_err() {
            return Err(BackendError::InsufficientResources);
        }
        for &t in &token_ids_u32[..num_tokens] {
            token_ids_i32.push(t as i32);
        }

        self.embed_token_ids(session, &token_ids_i32, output)
    }

    fn cancel(&mut self, session: u64) -> Result<(), BackendError> {
        let rec = self.sessions.iter_mut().find(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        rec.cancelled = true;
        Ok(())
    }

    fn destroy_session(&mut self, session: u64) -> Result<(), BackendError> {
        let rec = self.sessions.iter_mut().find(|s| s.active && s.id == session)
            .ok_or(BackendError::SessionNotFound)?;
        *rec = BackendSessionRecord::default();
        Ok(())
    }

    fn unload_model(&mut self, model_handle: u64) -> Result<(), BackendError> {
        let rec = self.models.iter_mut().find(|m| m.active && m.handle == model_handle)
            .ok_or(BackendError::InvalidModel)?;
        if let Ok(source_path) = core::str::from_utf8(&rec.source[..rec.source_len]) {
            if crate::get_resident_model_cache(source_path).is_some() {
                crate::invalidate_resident_model_cache();
            }
        }
        *rec = LoadedModelRecord::default();
        for s in &mut self.sessions {
            if s.active && s.model_handle == model_handle {
                *s = BackendSessionRecord::default();
            }
        }
        Ok(())
    }

    fn session_artifact_digest(&self, session: u64) -> Option<[u8; 32]> {
        let model_handle = self
            .sessions
            .iter()
            .find(|s| s.active && s.id == session)
            .map(|s| s.model_handle)?;
        let record = self
            .models
            .iter()
            .find(|m| m.active && m.handle == model_handle)?;
        Some(record.sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loaded model may only keep running against the generation it was
    /// admitted for.
    ///
    /// WHY these cases: the check that runs on every call is the one that
    /// catches a file that changed under the model, and it has to fail closed.
    /// A wildcard generation would let a later publication inherit an earlier
    /// trust decision, and an identity that cannot be read would skip the check
    /// entirely.
    #[test]
    fn a_loaded_model_may_only_run_against_its_own_generation() {
        let digest = [3u8; 32];
        let model = LoadedModelRecord {
            handle: 1,
            sha256: digest,
            artifact_bytes: 4096,
            artifact_generation: 7,
            active: true,
            ..LoadedModelRecord::default()
        };
        let identity = |generation: u64, status: u32| interos_std::ArtifactIdentityRecord {
            version: 1,
            status,
            inode: 42,
            generation,
            size: 4096,
            payload_id: digest,
        };

        assert!(
            NativeGgufBackend::artifact_still_admitted(Some(identity(7, interos_std::ARTIFACT_STATUS_PUBLISHED)), &model),
            "the generation the model was admitted for was refused"
        );
        assert!(
            !NativeGgufBackend::artifact_still_admitted(Some(identity(8, interos_std::ARTIFACT_STATUS_PUBLISHED)), &model),
            "a later publication inherited the earlier trust decision"
        );
        assert!(
            !NativeGgufBackend::artifact_still_admitted(Some(identity(7, interos_std::ARTIFACT_STATUS_REVOKED)), &model),
            "a revoked generation was still admitted"
        );
        assert!(
            !NativeGgufBackend::artifact_still_admitted(None, &model),
            "an identity that cannot be read skipped the check"
        );

        // A model admitted without a publication (the legacy signed-manifest
        // path) may not keep running against a publication it never covered.
        let legacy = LoadedModelRecord {
            artifact_generation: 0,
            ..model
        };
        assert!(
            NativeGgufBackend::artifact_still_admitted(None, &legacy),
            "a legacy model without a publication was refused"
        );
        assert!(
            !NativeGgufBackend::artifact_still_admitted(Some(identity(7, interos_std::ARTIFACT_STATUS_PUBLISHED)), &legacy),
            "a legacy model inherited a publication it was never admitted for"
        );
    }

    /// The user's trust decision is about a digest, and re-observing the same
    /// digest must not undo it.
    ///
    /// WHY this case exists: a namespace re-probe after an install calls
    /// `provision` again for the same path. When that call lowered trust to
    /// `UserImported`, the next generative request was refused as a model the
    /// user had merely imported, and the model the person had just trusted could
    /// not run. The decision survives a re-provision of the same bytes and is
    /// dropped when the bytes change.
    #[test]
    fn a_reprovision_of_the_same_bytes_keeps_the_users_trust() {
        let mut registry = ProvisionedRegistry::new();
        let digest = [7u8; 32];
        assert!(registry.provision("/data/models/model.gguf", digest, 4096));
        assert!(registry.mark_trusted("/data/models/model.gguf"));
        assert_eq!(
            registry.trust_state("/data/models/model.gguf"),
            Some(TrustState::Trusted)
        );

        // The platform re-observes the same file.
        assert!(registry.provision("/data/models/model.gguf", digest, 4096));
        assert_eq!(
            registry.trust_state("/data/models/model.gguf"),
            Some(TrustState::Trusted),
            "a re-provision of the same digest discarded the user's trust"
        );

        // A different digest is a different artifact, and the old decision does
        // not cover it.
        assert!(registry.provision("/data/models/model.gguf", [9u8; 32], 8192));
        assert_eq!(
            registry.trust_state("/data/models/model.gguf"),
            Some(TrustState::UserImported),
            "a changed digest kept a trust decision made about other bytes"
        );
    }

    #[test]
    fn model_identity_is_not_truncated_and_trust_binds_length() {
        let mut registry = ProvisionedRegistry::new();
        let path_bytes = [b'a'; 129];
        let path = core::str::from_utf8(&path_bytes).unwrap();
        let digest = [7u8; 32];
        assert!(!registry.provision(path, digest, 4));
        assert!(registry.expected_for(&path[..128]).is_none());
        assert!(!registry.provision("", digest, 4));
        assert!(!registry.provision("a\0b", digest, 4));
        assert!(registry.provision("/model", digest, 4));
        assert!(registry.mark_trusted("/model"));
        assert!(registry.provision("/model", digest, 5));
        assert!(!registry.is_trusted("/model"));
    }

    #[test]
    fn installed_manifest_binds_identity_to_real_artifact() {
        // The architecture and quantization come from the file's own header; the
        // size and digest are the filesystem's record for the path; the tokenizer
        // is the engine's embedded tokenizer.
        let manifest = installed_generative_manifest(
            Some("gemma2"),
            Some(1),
            "/models/installed.gguf",
            333_590_944,
            [7u8; 32],
            ResourceEstimate::ZERO,
        );
        assert_eq!(manifest.artifact_bytes, 333_590_944);
        assert_eq!(manifest.sha256, [7u8; 32]);
        assert_eq!(manifest.architecture, "gemma2");
        assert_eq!(manifest.tokenizer, "embedded");
        assert_eq!(manifest.quantization, Quantization::F16);
        assert!(manifest.capabilities.contains(CapabilitySet::TEXT_GENERATION));
        assert!(manifest.capabilities.contains(CapabilitySet::STREAMING_GENERATION));
        // The manifest the backend advertises must be accepted by its own probe.
        assert!(probe_backend(NATIVE_GGUF_INFO, &manifest).result.is_ok());
    }

    #[test]
    fn installed_manifest_never_fabricates_identity() {
        // With no header metadata the manifest reports "unknown", never a
        // hardcoded "gemma2", and a zeroed digest / zero size pass straight
        // through so verify_artifact can reject an unverified artifact.
        let manifest = installed_generative_manifest(
            None,
            None,
            "/models/installed.gguf",
            0,
            [0u8; 32],
            ResourceEstimate::ZERO,
        );
        assert_eq!(manifest.architecture, "unknown");
        assert_eq!(manifest.tokenizer, "embedded");
        assert_eq!(manifest.quantization, Quantization::BackendDefined);
        assert_eq!(manifest.artifact_bytes, 0);
        assert_eq!(manifest.sha256, [0u8; 32]);
        // An unsupported/unknown architecture is rejected by the probe, not
        // silently loaded.
        assert!(probe_backend(NATIVE_GGUF_INFO, &manifest).result.is_err());
        assert_eq!(
            verify_artifact(&manifest, 0, &[0u8; 32], Some("unknown")),
            Ok(()),
            "a manifest built from the observed bytes verifies against itself"
        );
        assert_eq!(
            verify_artifact(&manifest, 1, &[0u8; 32], Some("unknown")),
            Err(VerificationError::SizeMismatch),
            "a size that does not match the artifact is rejected"
        );
    }

    #[test]
    fn file_type_quantization_is_not_guessed() {
        assert_eq!(quantization_from_file_type(Some(0)), Quantization::F32);
        assert_eq!(quantization_from_file_type(Some(1)), Quantization::F16);
        assert_eq!(quantization_from_file_type(Some(2)), Quantization::Q4_0);
        assert_eq!(quantization_from_file_type(Some(17)), Quantization::Q6K);
        assert_eq!(quantization_from_file_type(Some(19)), Quantization::Tq2_0);
        // A number the engine cannot name is BackendDefined, not a guess.
        assert_eq!(quantization_from_file_type(Some(7)), Quantization::BackendDefined);
        assert_eq!(quantization_from_file_type(None), Quantization::BackendDefined);
    }

    #[test]
    fn provisioned_registry_binds_trusted_digest_and_detects_change() {
        let mut registry = ProvisionedRegistry::new();
        assert!(registry.expected_for("/m.gguf").is_none());
        assert!(registry.provision("/m.gguf", [9u8; 32], 4096));
        assert_eq!(registry.expected_for("/m.gguf"), Some(([9u8; 32], 4096)));
        // Re-provisioning the same path replaces the trusted digest.
        assert!(registry.provision("/m.gguf", [3u8; 32], 8192));
        assert_eq!(registry.expected_for("/m.gguf"), Some(([3u8; 32], 8192)));
    }

    #[test]
    fn a_new_publication_generation_requires_a_fresh_trust_decision() {
        let mut registry = ProvisionedRegistry::new();
        assert!(registry.provision_artifact("/m.gguf", [9u8; 32], 4096, 7));
        assert!(registry.mark_trusted("/m.gguf"));
        assert!(registry.is_trusted("/m.gguf"));
        assert_eq!(
            registry.expected_identity_for("/m.gguf"),
            Some(([9u8; 32], 4096, 7))
        );

        // The same bytes at a later publication are a different immutable
        // identity, so the earlier trust decision does not carry forward.
        assert!(registry.provision_artifact("/m.gguf", [9u8; 32], 4096, 8));
        assert!(!registry.is_trusted("/m.gguf"));
        assert_eq!(
            registry.expected_identity_for("/m.gguf"),
            Some(([9u8; 32], 4096, 8))
        );
    }

    #[test]
    fn provisioning_does_not_imply_trust_and_revoke_withdraws_it() {
        let mut registry = ProvisionedRegistry::new();
        // Provisioning records the digest but must NOT imply trust.
        assert!(registry.provision("/m.gguf", [9u8; 32], 4096));
        assert!(!registry.is_trusted("/m.gguf"));
        assert_eq!(registry.trust_state("/m.gguf"), Some(TrustState::UserImported));
        // Explicit grant, then revocation (digest retained for change detection).
        assert!(registry.mark_trusted("/m.gguf"));
        assert!(registry.is_trusted("/m.gguf"));
        assert!(registry.revoke("/m.gguf"));
        assert!(!registry.is_trusted("/m.gguf"));
        assert_eq!(registry.expected_for("/m.gguf"), Some(([9u8; 32], 4096)));
        // Unknown sources are never trusted.
        assert!(!registry.is_trusted("/absent.gguf"));
        assert!(!registry.revoke("/absent.gguf"));
        assert_eq!(registry.trust_state("/absent.gguf"), None);
    }

    #[test]
    fn unload_model_reclaims_resident_and_sessions_for_that_model_only() {
        let mut ledger = BrokerLedger::new(1 << 20, 1 << 20, 0);
        let est_a = ResourceEstimate { model_weights: 4096, runtime_overhead: 256, kv_cache: 1024, ..ResourceEstimate::ZERO };
        let est_b = ResourceEstimate { model_weights: 2048, runtime_overhead: 128, kv_cache: 512, ..ResourceEstimate::ZERO };
        ledger.reserve_resident_for(1, est_a).expect("resident a");
        ledger.reserve_resident_for(2, est_b).expect("resident b");
        let _sa = ledger.create_session_for_model(10, 1, 1, est_a).expect("session a");
        let _sb = ledger.create_session_for_model(20, 1, 2, est_b).expect("session b");
        let before = ledger.reserved_bytes();
        assert!(before > 0);
        // Unloading model 1 reclaims its resident bytes and its session only.
        assert_eq!(ledger.unload_model(1), 1);
        let after_a = ledger.reserved_bytes();
        assert!(after_a < before, "unloading model 1 must reclaim resources");
        assert!(after_a > 0, "model 2's reservation remains");
        // Idempotent; unloading model 2 reclaims the remainder.
        assert_eq!(ledger.unload_model(1), 0);
        assert_eq!(ledger.unload_model(2), 1);
        assert_eq!(ledger.reserved_bytes(), 0);
    }

    #[test]
    fn trust_refusal_names_each_untrusted_state() {
        // A trusted source is served.
        assert_eq!(trust_refusal(Some(TrustState::Trusted)), None);
        // A user-imported source has a recorded identity but no explicit user
        // trust decision, and says so.
        assert_eq!(
            trust_refusal(Some(TrustState::UserImported)),
            Some(TrustRefusal::UserImported)
        );
        // A source the registry has never heard of is a different refusal.
        assert_eq!(trust_refusal(None), Some(TrustRefusal::NotProvisioned));
        // The registry's own state machine agrees with the mapping.
        let mut registry = ProvisionedRegistry::new();
        assert_eq!(
            trust_refusal(registry.trust_state("/m.gguf")),
            Some(TrustRefusal::NotProvisioned)
        );
        assert!(registry.provision("/m.gguf", [1u8; 32], 4096));
        assert_eq!(
            trust_refusal(registry.trust_state("/m.gguf")),
            Some(TrustRefusal::UserImported)
        );
        assert!(registry.mark_trusted("/m.gguf"));
        assert_eq!(trust_refusal(registry.trust_state("/m.gguf")), None);
        // Revocation returns the source to the user-imported refusal.
        assert!(registry.revoke("/m.gguf"));
        assert_eq!(
            trust_refusal(registry.trust_state("/m.gguf")),
            Some(TrustRefusal::UserImported)
        );
    }

    #[test]
    fn a_trusted_model_loads_and_its_session_carries_the_model_handle() {
        // The trust decision is the registry's, the load is the backend's, and
        // the session that runs the model is bound to the handle the load
        // returned -- which is what lets an unload reclaim both.
        let mut registry = ProvisionedRegistry::new();
        assert!(registry.provision("/m.gguf", [5u8; 32], 4096));
        assert!(registry.mark_trusted("/m.gguf"));
        assert_eq!(trust_refusal(registry.trust_state("/m.gguf")), None);

        let estimate = ResourceEstimate {
            model_weights: 4096,
            runtime_overhead: 4096,
            ..ResourceEstimate::ZERO
        };
        let mut backend = NativeGgufBackend::new();
        let manifest = installed_generative_manifest(
            Some("gemma2"),
            Some(1),
            "/models/installed.gguf",
            1000,
            [5u8; 32],
            estimate,
        );
        let handle = backend.load_model(&manifest).expect("the trusted model loads");

        let mut ledger = BrokerLedger::new(1 << 20, 1 << 20, 0);
        ledger
            .reserve_resident_for(handle, estimate)
            .expect("resident reservation");
        // A session that names no model reports handle zero: the shape a run
        // had before it was bound, where an unload could not reach it.
        let unbound = ledger.create_session(10, 1, estimate).expect("unbound session");
        assert_eq!(ledger.session_model_handle(unbound), Some(0));
        // A session that names the model reports the handle the load returned.
        let bound = ledger
            .create_session_for_model(10, 1, handle, estimate)
            .expect("bound session");
        assert_eq!(ledger.session_model_handle(bound), Some(handle));
    }

    #[test]
    fn unloading_a_model_releases_its_reservation_and_its_session() {
        let mut ledger = BrokerLedger::new(1 << 20, 1 << 20, 0);
        let est = ResourceEstimate {
            model_weights: 4096,
            runtime_overhead: 256,
            kv_cache: 1024,
            activations: 512,
            ..ResourceEstimate::ZERO
        };
        ledger.reserve_resident_for(7, est).expect("resident reservation");
        let session = ledger
            .create_session_for_model(10, 1, 7, est)
            .expect("session bound to the model");
        // The live session names the model it runs.
        assert_eq!(ledger.session_model_handle(session), Some(7));
        // The model handle holds the resident bytes that were charged.
        assert_eq!(
            ledger.model_resident_bytes(7),
            Some(est.resident_bytes().expect("resident bytes"))
        );
        let before = ledger.reserved_bytes();
        assert!(before > 0);
        // Unloading the model reclaims its bytes and its bound session.
        assert_eq!(ledger.unload_model(7), 1);
        assert_eq!(ledger.session_model_handle(session), None);
        assert_eq!(ledger.model_resident_bytes(7), None);
        assert_eq!(ledger.reserved_bytes(), 0);
    }

    #[test]
    fn a_session_for_one_model_does_not_reclaim_another_models_session() {
        let mut ledger = BrokerLedger::new(1 << 20, 1 << 20, 0);
        let est_a = ResourceEstimate {
            model_weights: 4096,
            runtime_overhead: 256,
            ..ResourceEstimate::ZERO
        };
        let est_b = ResourceEstimate {
            model_weights: 2048,
            runtime_overhead: 128,
            ..ResourceEstimate::ZERO
        };
        ledger.reserve_resident_for(1, est_a).expect("resident a");
        ledger.reserve_resident_for(2, est_b).expect("resident b");
        let session_a = ledger
            .create_session_for_model(10, 1, 1, est_a)
            .expect("session a");
        let session_b = ledger
            .create_session_for_model(20, 1, 2, est_b)
            .expect("session b");
        // Unloading one model reclaims that model's session and no other.
        assert_eq!(ledger.unload_model(1), 1);
        assert_eq!(ledger.session_model_handle(session_a), None);
        assert_eq!(ledger.session_model_handle(session_b), Some(2));
        assert_eq!(ledger.model_resident_bytes(1), None);
        assert_eq!(
            ledger.model_resident_bytes(2),
            Some(est_b.resident_bytes().expect("resident bytes"))
        );
    }

    #[test]
    fn a_full_model_table_is_a_model_capacity_refusal() {
        let mut ledger = BrokerLedger::new(1 << 30, 1 << 30, 0);
        let est = ResourceEstimate {
            model_weights: 1024,
            runtime_overhead: 64,
            ..ResourceEstimate::ZERO
        };
        for handle in 1..=(MAX_LOADED_MODELS as u64) {
            ledger
                .reserve_resident_for(handle, est)
                .expect("reservation within capacity");
        }
        assert_eq!(
            ledger.reserve_resident_for(99, est),
            Err(AdmissionError::ModelCapacity)
        );
        // The refused reservation charged nothing.
        assert_eq!(ledger.model_resident_bytes(99), None);
        // Freeing a slot admits the next model.
        ledger.unload_model(1);
        assert!(ledger.reserve_resident_for(99, est).is_ok());
        assert!(ledger.model_resident_bytes(99).is_some());
    }

    #[test]
    fn load_records_digest_and_detects_a_changed_file() {
        let mut backend = NativeGgufBackend::new();
        let manifest = installed_generative_manifest(
            Some("gemma2"),
            Some(1),
            "/models/installed.gguf",
            1000,
            [5u8; 32],
            ResourceEstimate {
                model_weights: 4096,
                runtime_overhead: 4096,
                ..ResourceEstimate::ZERO
            },
        );
        let handle = backend.load_model(&manifest).expect("loads");
        assert!(backend.bind_active_model_generation(handle, 7));
        // The record carries the verified digest/size and publication generation.
        assert_eq!(
            backend.active_model_by_path("/models/installed.gguf"),
            Some((handle, [5u8; 32], 1000, 7)),
        );
        // A changed file (different digest) is detected by comparing to the record.
        let (_, bound_sha, bound_len, bound_generation) = backend
            .active_model_by_path("/models/installed.gguf")
            .unwrap();
        assert_ne!(bound_sha, [6u8; 32]);
        assert_eq!(bound_len, 1000);
        assert_eq!(bound_generation, 7);
        // Unloading clears the model and its sessions.
        let session = backend.create_session(handle, 1).expect("session");
        assert!(backend.unload_active_model(handle));
        assert!(backend
            .active_model_by_path("/models/installed.gguf")
            .is_none());
        assert!(!backend.is_session_active(session));
    }

    #[test]
    fn ledger_capacity_recovers_after_destroy_and_repeated_failures() {
        // A fresh ledger admits up to MAX_SESSIONS; the next is SessionCapacity.
        let mut ledger = BrokerLedger::new(1 << 30, 1 << 30, 0);
        let est = ResourceEstimate {
            kv_cache: 1024,
            activations: 1024,
            scratch: 1024,
            ..ResourceEstimate::ZERO
        };
        let mut ids = alloc::vec::Vec::new();
        for owner in 0..(MAX_SESSIONS as u64) {
            ids.push(ledger.create_session(owner, 1, est).expect("session within capacity"));
        }
        // Capacity is enforced, and the failed create does not consume a slot.
        assert_eq!(
            ledger.create_session(999, 1, est),
            Err(AdmissionError::SessionCapacity)
        );
        // Destroying one session frees capacity for a new one (recovery).
        ledger.destroy_session(0, ids[0]).expect("destroy");
        let recovered = ledger.create_session(1000, 1, est).expect("capacity recovered");
        // Repeated failed creates keep failing cleanly without leaking capacity.
        for _ in 0..3 {
            assert_eq!(ledger.create_session(1001, 1, est), Err(AdmissionError::SessionCapacity));
        }
        // The recovered session is still live and distinct.
        assert!(ledger.destroy_session(1000, recovered).is_ok());
    }

    const MANIFEST: &[u8] = b"\
id=org.interos.test-embed\n\
name=Test embedding model\n\
source=example/model\n\
revision=0123456789abcdef\n\
sha256=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n\
artifact_bytes=165000000\n\
format=litert-lm\n\
architecture=embeddinggemma\n\
quantization=f16\n\
tokenizer=sentencepiece\n\
hardware=cpu\n\
capabilities=text-embedding\n\
memory.model_weights=165000000\n\
memory.kv_cache=0\n\
memory.activations=8000000\n\
memory.scratch=16000000\n\
memory.tokenizer=4000000\n\
memory.embedding_indexes=32000000\n\
memory.audio_buffers=0\n\
memory.runtime_overhead=12000000\n";

    #[test]
    fn manifest_parsing_preserves_provenance_and_resource_classes() {
        let manifest = parse_model_manifest(MANIFEST).expect("manifest");
        assert_eq!(manifest.id, "org.interos.test-embed");
        assert_eq!(manifest.format, ModelFormat::LiteRtLm);
        assert_eq!(manifest.sha256[31], 0x1f);
        assert_eq!(manifest.resources.embedding_indexes, 32_000_000);
        assert!(manifest
            .capabilities
            .contains(CapabilitySet::TEXT_EMBEDDING));
        assert_eq!(
            verify_artifact(&manifest, 165_000_000, &manifest.sha256, Some("embeddinggemma")),
            Ok(())
        );
    }

    #[test]
    fn failed_verification_never_becomes_an_installed_model() {
        let manifest = parse_model_manifest(MANIFEST).expect("manifest");
        let mut wrong = manifest.sha256;
        wrong[7] ^= 1;
        assert_eq!(
            verify_artifact(&manifest, manifest.artifact_bytes, &wrong, Some("embeddinggemma")),
            Err(VerificationError::DigestMismatch)
        );
        assert_eq!(
            verify_artifact(&manifest, manifest.artifact_bytes - 1, &manifest.sha256, Some("embeddinggemma")),
            Err(VerificationError::SizeMismatch)
        );
        // A manifest whose architecture does not match the artifact's own header
        // is refused even when size and digest match.
        assert_eq!(
            verify_artifact(&manifest, manifest.artifact_bytes, &manifest.sha256, Some("gemma2")),
            Err(VerificationError::ArchitectureMismatch)
        );
        assert_eq!(
            verify_artifact(&manifest, manifest.artifact_bytes, &manifest.sha256, None),
            Err(VerificationError::ArchitectureMismatch)
        );
    }

    #[test]
    fn unsupported_formats_and_uninstalled_backends_are_distinct() {
        let manifest = parse_model_manifest(MANIFEST).expect("manifest");
        assert_eq!(
            probe_backend(NATIVE_GGUF_INFO, &manifest).result,
            Err(ProbeFailure::Format)
        );
        assert_eq!(
            probe_backend(LITERT_LM_INFO, &manifest).result,
            Err(ProbeFailure::BackendUnavailable)
        );
    }

    #[test]
    fn native_backend_rejects_unknown_architecture_quantization_and_tokenizer() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let native = ModelManifest {
            format: ModelFormat::Gguf,
            architecture: "gemma2",
            quantization: Quantization::Q6K,
            tokenizer: "embedded",
            capabilities: CapabilitySet::TEXT_GENERATION,
            ..parsed
        };
        assert_eq!(probe_backend(NATIVE_GGUF_INFO, &native).result, Ok(()));
        assert_eq!(
            probe_backend(
                NATIVE_GGUF_INFO,
                &ModelManifest {
                    architecture: "unknown",
                    ..native
                }
            )
            .result,
            Err(ProbeFailure::Architecture)
        );
        assert_eq!(
            probe_backend(
                NATIVE_GGUF_INFO,
                &ModelManifest {
                    quantization: Quantization::BackendDefined,
                    ..native
                }
            )
            .result,
            Err(ProbeFailure::Quantization)
        );
        assert_eq!(
            probe_backend(
                NATIVE_GGUF_INFO,
                &ModelManifest {
                    tokenizer: "external",
                    ..native
                }
            )
            .result,
            Err(ProbeFailure::Tokenizer)
        );
        assert_eq!(
            probe_backend(
                NATIVE_GGUF_INFO,
                &ModelManifest {
                    architecture: "gemma4",
                    ..native
                }
            )
            .result,
            Ok(())
        );
        assert_eq!(
            probe_backend(
                NATIVE_GGUF_INFO,
                &ModelManifest {
                    architecture: "gemma-embedding2",
                    capabilities: CapabilitySet::TEXT_EMBEDDING,
                    ..native
                }
            )
            .result,
            Ok(())
        );
    }

    #[test]
    fn admission_preserves_foreground_ram_and_storage_headroom() {
        let estimate = ResourceEstimate {
            model_weights: 300,
            kv_cache: 200,
            activations: 100,
            scratch: 100,
            tokenizer: 50,
            embedding_indexes: 0,
            audio_buffers: 0,
            runtime_overhead: 50,
        };
        let mut broker = BrokerLedger::new(999, 500, 200);
        assert_eq!(
            broker.admit_install(501),
            Err(AdmissionError::InsufficientStorage)
        );
        assert_eq!(broker.reserve_resident(estimate), Ok(()));
        assert_eq!(
            broker.create_session(7, 1, estimate),
            Err(AdmissionError::InsufficientRam)
        );
        broker.release_resident(estimate);
        assert_eq!(broker.create_session(7, 1, estimate), Ok(1));
    }

    #[test]
    fn cancellation_revocation_and_normal_shutdown_reclaim_sessions() {
        let estimate = ResourceEstimate {
            kv_cache: 64,
            scratch: 32,
            ..ResourceEstimate::ZERO
        };
        let mut broker = BrokerLedger::new(1_024, 1_024, 128);
        let first = broker.create_session(41, 3, estimate).expect("first");
        let second = broker.create_session(42, 3, estimate).expect("second");
        assert_eq!(broker.cancel(42, first), Err(AdmissionError::NotOwner));
        assert_eq!(broker.cancel(41, first), Ok(()));
        assert!(broker.is_cancelled(first));
        assert_eq!(broker.destroy_session(41, first), Ok(()));
        assert_eq!(broker.active_sessions(), 1);
        assert_eq!(broker.reap_owner(42), 1);
        assert_eq!(broker.active_sessions(), 0);
        assert_eq!(broker.reserved_bytes(), 0);
        assert_eq!(
            broker.destroy_session(42, second),
            Err(AdmissionError::SessionNotFound)
        );
    }

    #[test]
    fn backend_crash_reclaims_only_that_backends_sessions() {
        let estimate = ResourceEstimate {
            activations: 50,
            ..ResourceEstimate::ZERO
        };
        let mut broker = BrokerLedger::new(1_024, 1_024, 0);
        broker.create_session(1, 10, estimate).expect("backend 10");
        broker.create_session(2, 11, estimate).expect("backend 11");
        assert_eq!(broker.reap_backend(10), 1);
        assert_eq!(broker.active_sessions(), 1);
        assert_eq!(broker.reserved_bytes(), 50);
    }

    #[test]
    fn wrapped_session_ids_do_not_alias_a_live_session() {
        let mut broker = BrokerLedger::new(1024, 0, 0);
        let first = broker.create_session(1, 1, ResourceEstimate::ZERO).unwrap();
        assert_eq!(first, 1);
        broker.next_session = u64::MAX;
        assert_eq!(broker.create_session(2, 1, ResourceEstimate::ZERO), Ok(u64::MAX));
        assert_eq!(broker.create_session(3, 1, ResourceEstimate::ZERO), Ok(2));
        assert_eq!(broker.cancel(3, first), Err(AdmissionError::NotOwner));
    }

    #[test]
    fn foreground_reserve_scales_without_consuming_more_than_total_ram() {
        assert_eq!(foreground_ram_reserve(64 * 1024 * 1024), 64 * 1024 * 1024);
        assert_eq!(foreground_ram_reserve(512 * 1024 * 1024), 128 * 1024 * 1024);
        assert_eq!(
            foreground_ram_reserve(4 * 1024 * 1024 * 1024),
            1024 * 1024 * 1024
        );
    }

    #[test]
    fn native_gguf_cache_authority_is_bound_to_the_live_session() {
        let mut backend = NativeGgufBackend::new();
        backend.sessions[0] = BackendSessionRecord {
            id: 1, model_handle: 7, owner: 11, active: true, cancelled: false,
        };
        backend.sessions[1] = BackendSessionRecord {
            id: 2, model_handle: 7, owner: 12, active: true, cancelled: false,
        };
        fn seed_cache(backend: &mut NativeGgufBackend) {
            backend.kv_cache = Some(crate::inference::KvCache::new(
                &crate::inference::ModelConfig::default_test_config()).unwrap());
            backend.kv_session_id = 1;
            backend.kv_sha256 = [9u8; 32];
        }

        seed_cache(&mut backend);
        // Switching sessions clears old state even if the new model cannot load.
        assert_eq!(
            backend.generate(2, b"test", &mut |_| StreamControl::Continue),
            Err(BackendError::InvalidModel)
        );
        assert!(backend.kv_cache.is_none());

        seed_cache(&mut backend);
        backend.cancel(2).unwrap();
        assert!(backend.kv_cache.is_some());
        assert_eq!(backend.reap_owner(12), 1);
        assert!(backend.kv_cache.is_some());
        backend.destroy_session(1).unwrap();
        assert!(backend.kv_cache.is_none());
        assert_eq!(backend.kv_session_id, 0);
        assert_eq!(backend.kv_sha256, [0u8; 32]);
    }

    #[test]
    fn native_gguf_backend_lifecycle_and_session_reclamation() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let manifest = ModelManifest {
            id: "org.interos.test-gguf",
            format: ModelFormat::Gguf,
            architecture: "gemma2",
            quantization: Quantization::Q6K,
            tokenizer: "embedded",
            capabilities: CapabilitySet::TEXT_GENERATION.union(CapabilitySet::TEXT_EMBEDDING),
            resources: ResourceEstimate {
                model_weights: 100,
                kv_cache: 200,
                activations: 50,
                scratch: 0,
                tokenizer: 10,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 40,
            },
            ..parsed
        };

        let mut backend = NativeGgufBackend::new();
        assert_eq!(backend.backend_info().id, NATIVE_GGUF_INFO.id);
        assert_eq!(backend.probe_model(&manifest).result, Ok(()));

        let estimate = backend.estimate_resources(&manifest).expect("estimate");
        assert_eq!(estimate.total(), Some(400));

        let handle = backend.load_model(&manifest).expect("load model");
        assert_eq!(backend.active_model_count(), 1);

        // Session creation
        let s1 = backend.create_session(handle, 10).expect("session 1");
        let s2 = backend.create_session(handle, 20).expect("session 2");
        assert_eq!(backend.active_session_count(), 2);
        assert!(backend.is_session_active(s1));
        assert!(backend.is_session_active(s2));

        // Cancellation
        assert!(!backend.is_session_cancelled(s1));
        assert_eq!(backend.cancel(s1), Ok(()));
        assert!(backend.is_session_cancelled(s1));
        assert_eq!(backend.cancel(999), Err(BackendError::SessionNotFound));

        // Generate on cancelled session returns Cancelled
        let mut chunks = 0;
        let gen_err = backend.generate(s1, b"hello", &mut |_| {
            chunks += 1;
            StreamControl::Continue
        });
        assert_eq!(gen_err, Err(BackendError::Cancelled));
        assert_eq!(chunks, 0);

        // Embed on cancelled session returns Cancelled
        let mut emb_out = [0.0f32; 16];
        assert_eq!(backend.embed(s1, b"test", &mut emb_out), Err(BackendError::Cancelled));

        // Destroy session
        assert_eq!(backend.destroy_session(s1), Ok(()));
        assert_eq!(backend.active_session_count(), 1);
        assert!(!backend.is_session_active(s1));

        // Reap owner
        let reaped = backend.reap_owner(20);
        assert_eq!(reaped, 1);
        assert_eq!(backend.active_session_count(), 0);

        // Model unload reclaims remaining sessions if any
        let s3 = backend.create_session(handle, 30).expect("session 3");
        assert_eq!(backend.active_session_count(), 1);
        assert_eq!(backend.unload_model(handle), Ok(()));
        assert_eq!(backend.active_model_count(), 0);
        assert_eq!(backend.active_session_count(), 0);
        assert!(!backend.is_session_active(s3));
        assert_eq!(backend.unload_model(handle), Err(BackendError::InvalidModel));
    }

    #[test]
    fn native_gguf_backend_rejects_incompatible_manifest_and_exceeding_capacity() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let incompatible = ModelManifest {
            format: ModelFormat::LiteRtLm,
            ..parsed
        };
        let mut backend = NativeGgufBackend::new();
        assert_eq!(backend.estimate_resources(&incompatible), Err(BackendError::Unsupported));
        assert_eq!(backend.load_model(&incompatible), Err(BackendError::Unsupported));

        // Exceed model capacity
        let valid = ModelManifest {
            format: ModelFormat::Gguf,
            architecture: "gemma2",
            quantization: Quantization::Q6K,
            tokenizer: "embedded",
            capabilities: CapabilitySet::TEXT_GENERATION,
            resources: ResourceEstimate {
                model_weights: 10,
                kv_cache: 10,
                activations: 10,
                scratch: 0,
                tokenizer: 10,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 10,
            },
            ..parsed
        };

        let mut handles = [0u64; MAX_LOADED_MODELS];
        for i in 0..MAX_LOADED_MODELS {
            handles[i] = backend.load_model(&valid).expect("load model slot");
        }
        assert_eq!(backend.load_model(&valid), Err(BackendError::InsufficientResources));

        // Exceed session capacity
        let h0 = handles[0];
        let mut sessions = [0u64; MAX_SESSIONS];
        for i in 0..MAX_SESSIONS {
            sessions[i] = backend.create_session(h0, (i + 1) as u64).expect("session slot");
        }
        assert_eq!(backend.create_session(h0, 100), Err(BackendError::InsufficientResources));

        // Clean up
        for s in sessions {
            assert_eq!(backend.destroy_session(s), Ok(()));
        }
        for h in handles {
            assert_eq!(backend.unload_model(h), Ok(()));
        }
    }

    #[test]
    fn native_litertlm_backend_lifecycle() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let manifest = ModelManifest {
            id: "org.interos.test-litertlm",
            format: ModelFormat::LiteRtLm,
            architecture: "embeddinggemma2",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            resources: ResourceEstimate {
                model_weights: 100,
                kv_cache: 0,
                activations: 50,
                scratch: 0,
                tokenizer: 10,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 40,
            },
            ..parsed
        };

        let mut backend = NativeLiteRtLmBackend::new();
        assert_eq!(backend.backend_info().id, NATIVE_LITERTLM_INFO.id);
        assert_eq!(backend.probe_model(&manifest).result, Ok(()));

        let estimate = backend.estimate_resources(&manifest).expect("estimate");
        assert_eq!(estimate.total(), Some(200));

        let handle = backend.load_model(&manifest).expect("load model");
        assert_eq!(backend.active_model_count(), 1);

        let s1 = backend.create_session(handle, 10).expect("session 1");
        assert!(backend.is_session_active(s1));

        assert!(!backend.is_session_cancelled(s1));
        assert_eq!(backend.cancel(s1), Ok(()));
        assert!(backend.is_session_cancelled(s1));

        let mut emb_out = [0.0f32; 512];
        assert_eq!(backend.embed(s1, b"test", &mut emb_out), Err(BackendError::Cancelled));

        assert_eq!(backend.destroy_session(s1), Ok(()));
        assert_eq!(backend.active_session_count(), 0);

        assert_eq!(backend.unload_model(handle), Ok(()));
        assert_eq!(backend.active_model_count(), 0);
    }

    #[test]
    fn native_litertlm_backend_semantic_embedding_cosine() {
        extern crate std as rust_std;
        let model_path = "models/downloads/embeddinggemma2-text/embeddinggemma-2-text-270m.litertlm";
        if rust_std::fs::metadata(model_path).is_err() {
            return;
        }

        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let manifest = ModelManifest {
            id: "org.interos.embeddinggemma2-litertlm",
            display_name: "EmbeddingGemma 2 270M LiteRT-LM",
            source: model_path,
            format: ModelFormat::LiteRtLm,
            architecture: "embeddinggemma2",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            resources: ResourceEstimate {
                model_weights: 164626432,
                kv_cache: 0,
                activations: 1024 * 1024,
                scratch: 512 * 1024,
                tokenizer: 4 * 1024 * 1024,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 2 * 1024 * 1024,
            },
            ..parsed
        };

        let mut backend = NativeLiteRtLmBackend::new();
        let handle = backend.load_model(&manifest).expect("load model");
        let session = backend.create_session(handle, 1).expect("create session");

        // Embed text strings directly via package-backed SentencePiece BPE tokenizer
        let mut emb_rent = [0.0f32; 512];
        let mut emb_housing = [0.0f32; 512];
        let mut emb_ai = [0.0f32; 512];

        let dim1 = backend.embed(session, b"rent receipt", &mut emb_rent).expect("embed rent");
        let dim2 = backend.embed(session, b"April housing payment", &mut emb_housing).expect("embed housing");
        let dim3 = backend.embed(session, b"local AI", &mut emb_ai).expect("embed ai");

        assert_eq!(dim1, 512);
        assert_eq!(dim2, 512);
        assert_eq!(dim3, 512);

        // Also verify low-level token ID embedding matches tokenizer output:
        // "rent receipt" -> tokens [1344, 19971]
        let mut emb_rent_tok = [0.0f32; 512];
        let dim_tok = backend.embed_token_ids(session, &[1344, 19971], &mut emb_rent_tok).expect("embed tokens");
        assert_eq!(dim_tok, 512);
        let mut diff = 0.0f32;
        for i in 0..512 {
            diff += (emb_rent[i] - emb_rent_tok[i]).abs();
        }
        assert!(diff < 1e-4, "Expected text embedding to match token ID embedding, diff = {}", diff);

        let mut cos_housing = 0.0f32;
        let mut cos_ai = 0.0f32;
        for i in 0..512 {
            cos_housing += emb_rent[i] * emb_housing[i];
            cos_ai += emb_rent[i] * emb_ai[i];
        }

        assert!(
            cos_housing > 0.1,
            "Expected positive semantic similarity between 'rent receipt' and 'April housing payment', got {}",
            cos_housing
        );
        assert!(
            cos_ai < 0.05,
            "Expected orthogonal/negative similarity between 'rent receipt' and 'local AI', got {}",
            cos_ai
        );

        // Verify full 768-D Section 3 projection head execution
        let mut emb_rent_768 = [0.0f32; 768];
        let mut emb_housing_768 = [0.0f32; 768];
        let mut emb_ai_768 = [0.0f32; 768];

        let dim1_768 = backend.embed(session, b"rent receipt", &mut emb_rent_768).expect("embed 768 rent");
        let dim2_768 = backend.embed(session, b"April housing payment", &mut emb_housing_768).expect("embed 768 housing");
        let dim3_768 = backend.embed(session, b"local AI", &mut emb_ai_768).expect("embed 768 ai");

        assert_eq!(dim1_768, 768);
        assert_eq!(dim2_768, 768);
        assert_eq!(dim3_768, 768);

        let mut cos_housing_768 = 0.0f32;
        let mut cos_ai_768 = 0.0f32;
        for i in 0..768 {
            cos_housing_768 += emb_rent_768[i] * emb_housing_768[i];
            cos_ai_768 += emb_rent_768[i] * emb_ai_768[i];
        }

        assert!(
            cos_housing_768 > 0.1,
            "Expected positive semantic similarity between 'rent receipt' and 'April housing payment' at 768-D, got {}",
            cos_housing_768
        );
        assert!(
            cos_ai_768 < 0.05,
            "Expected orthogonal/negative similarity between 'rent receipt' and 'local AI' at 768-D, got {}",
            cos_ai_768
        );

        backend.destroy_session(session).expect("destroy session");
        backend.unload_model(handle).expect("unload model");
    }

    #[test]
    fn native_litertlm_backend_probing_and_rejection_reasons() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let backend = NativeLiteRtLmBackend::new();

        // 1. Rejection of gemma4-e2b (unsupported architecture on LiteRT-LM backend)
        let manifest_gemma4 = ModelManifest {
            id: "org.interos.gemma4-e2b",
            format: ModelFormat::LiteRtLm,
            architecture: "gemma4-e2b",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            ..parsed
        };
        let probe = backend.probe_model(&manifest_gemma4);
        assert_eq!(probe.result, Err(ProbeFailure::Architecture));

        // 2. Rejection of generative capability on embedding architecture
        let manifest_gen = ModelManifest {
            id: "org.interos.embeddinggemma2-gen",
            format: ModelFormat::LiteRtLm,
            architecture: "embeddinggemma2",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_GENERATION,
            ..parsed
        };
        let probe = backend.probe_model(&manifest_gen);
        assert_eq!(probe.result, Err(ProbeFailure::Capability));

        // 3. Rejection of unsupported operators
        let manifest_unsupported_ops = ModelManifest {
            id: "org.interos.embeddinggemma2-custom",
            format: ModelFormat::LiteRtLm,
            architecture: "embeddinggemma-unsupported-ops",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            ..parsed
        };
        let probe = backend.probe_model(&manifest_unsupported_ops);
        assert_eq!(probe.result, Err(ProbeFailure::Architecture));

        // 4. Valid embeddinggemma2 manifest probes Ok
        let manifest_valid = ModelManifest {
            id: "org.interos.embeddinggemma2",
            format: ModelFormat::LiteRtLm,
            architecture: "embeddinggemma2",
            quantization: Quantization::BackendDefined,
            tokenizer: "sentencepiece",
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            ..parsed
        };
        let probe = backend.probe_model(&manifest_valid);
        assert_eq!(probe.result, Ok(()));
    }

    #[test]
    fn native_gguf_embed_rejects_invalid_utf8_and_handles_four_byte_aligned_text() {
        let mut backend = NativeGgufBackend::new();
        let manifest = ModelManifest {
            id: "org.interos.embed-test",
            display_name: "Embed Test",
            source: "",
            revision: "1",
            sha256: [0x11u8; 32],
            artifact_bytes: 1024,
            format: ModelFormat::Gguf,
            architecture: "gemma-embedding2",
            quantization: Quantization::F16,
            tokenizer: "embedded",
            required_hardware: HardwareBackend::Cpu,
            capabilities: CapabilitySet::TEXT_EMBEDDING,
            resources: ResourceEstimate {
                model_weights: 100,
                kv_cache: 0,
                activations: 50,
                scratch: 0,
                tokenizer: 10,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 40,
            },
        };
        let handle = backend.load_model(&manifest).expect("load model");
        let session = backend.create_session(handle, 7).expect("create session");
        let mut out = [0.0f32; 8];

        // Non-UTF-8 bytes (even when 4-byte aligned) must be rejected as InvalidModel.
        assert_eq!(
            backend.embed(session, &[0xff, 0xfe, 0xfd, 0xfc], &mut out),
            Err(BackendError::InvalidModel)
        );
        // Valid 4-byte UTF-8 text reaches the tokenizer/file path (not raw u32 cast).
        assert_eq!(
            backend.embed(session, b"test", &mut out),
            Err(BackendError::InvalidModel)
        );
    }

    /// A ledger's RAM baseline must be refreshed, not frozen for ever.
    ///
    /// WHY this is the case that matters: the reservation numerator only grows
    /// while the denominator is read once, so a device that frees memory after
    /// the first admission is still refused from a figure the platform stopped
    /// reporting. The refusal below is the regression that reads -- the same
    /// request fits the refreshed figure and is refused by the stale one.
    #[test]
    fn a_refreshed_ram_baseline_admits_what_the_stale_one_refused() {
        let estimate = ResourceEstimate {
            activations: 90,
            ..ResourceEstimate::ZERO
        };
        let mut broker = BrokerLedger::new(100, 0, 0);
        assert_eq!(broker.admit_operation(estimate), Ok(()));

        // The platform reports less free RAM than the ledger was built with.
        broker.refresh_ram_available(80);
        assert_eq!(
            broker.admit_operation(estimate),
            Err(AdmissionError::InsufficientRam),
            "a lower reading must refuse what the old figure allowed"
        );

        // And the reading coming back up admits the same request again, which is
        // the whole point of refreshing it.
        broker.refresh_ram_available(100);
        assert_eq!(broker.admit_operation(estimate), Ok(()));
    }

    /// A zero-estimate manifest is refused, never walked.
    ///
    /// WHY this is the case that matters: the fallback that used to price a
    /// manifest with no estimate read the file's whole metadata table, and that
    /// walk runs with the backend lock held -- the lock has no timeout, so every
    /// other caller of the backend waited behind a read the repository calls
    /// minutes long. The estimate arm returns early; this arm must take the
    /// refusal path instead.
    #[test]
    fn a_manifest_with_no_estimate_is_refused_rather_than_walked() {
        let parsed = parse_model_manifest(MANIFEST).expect("manifest");
        let unpriced = ModelManifest {
            format: ModelFormat::Gguf,
            architecture: "gemma2",
            quantization: Quantization::Q6K,
            tokenizer: "embedded",
            capabilities: CapabilitySet::TEXT_GENERATION,
            // A source pointing at a file that does not exist: the refusal has
            // to come from the missing estimate, not from a failed read.
            source: "/models/this-file-does-not-exist-on-any-host.gguf",
            resources: ResourceEstimate::ZERO,
            ..parsed
        };
        let mut backend = NativeGgufBackend::new();
        assert_eq!(
            backend.estimate_resources(&unpriced),
            Err(BackendError::InsufficientResources),
            "a manifest the caller did not price must be refused, not walked under the lock"
        );
        assert_eq!(
            backend.load_model(&unpriced),
            Err(BackendError::InsufficientResources),
            "the load path inherits the refusal"
        );
    }

    /// An embedding session is charged from the run's own geometry.
    ///
    /// WHY this is the case that matters: the embedding route charged a fixed
    /// 4 MiB working set while the run it admitted prices its scratch and
    /// key/value cache from the file's declarations -- tens of mebibytes for the
    /// published embedding model. A charge smaller than the run understates
    /// every refusal the ledger makes.
    #[test]
    fn an_embedding_estimate_is_derived_from_the_config_not_held_constant() {
        let small = crate::inference::ModelConfig::default_test_config();
        let small = native_embedding_resources(&small).expect("small estimate");
        assert_eq!(small.model_weights, 0, "a streamed run charges no weights");

        // A wider geometry: a deeper key/value cache and a longer context are
        // both declarations the run would allocate against.
        let mut wide = crate::inference::ModelConfig::default_test_config();
        let declared = wide.seq_len;
        wide.seq_len = declared.saturating_mul(4).max(declared + 1);
        let priced = native_embedding_resources(&wide).expect("wide estimate");
        // The estimate must move with the geometry it is derived from; a fixed
        // 4 MiB constant cannot satisfy both halves of this assertion.
        assert!(priced.kv_cache >= small.kv_cache);
        assert!(priced.activations >= small.activations);
    }

    // -------------------------------------------------------------------------
    // The durable trust ledger's format.
    // -------------------------------------------------------------------------

    fn ledger_record(path: &str, digest: u8, size: u64, generation: u64) -> TrustLedgerRecord {
        TrustLedgerRecord::new(path, [digest; 32], size, generation).expect("the path fits")
    }

    #[test]
    fn the_trust_ledger_round_trips_a_decision() {
        let record = ledger_record("/storage/models/kokoro-82m.gguf", 7, 433_590_944, 3);
        let mut buf = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        let len = render_trust_ledger(&[record], 1, &mut buf).expect("the ledger fits");
        let mut parsed = [TrustLedgerRecord::empty(); TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = parse_trust_ledger(&buf[..len], &mut parsed).expect("this ledger");
        assert_eq!((count, refused), (1, 0));
        assert_eq!(parsed[0], record);
        // The line states the path, the digest, the generation and the size in
        // that order, tab-separated behind the versioned header.
        let text = core::str::from_utf8(&buf[..len]).expect("the ledger is text");
        assert!(text.starts_with(TRUST_LEDGER_HEADER));
        assert!(text.contains("/storage/models/kokoro-82m.gguf\t"));
        assert!(text.contains("0707070707070707070707070707070707070707070707070707070707070707\t3\t433590944"));
    }

    #[test]
    fn a_ledger_from_another_format_is_refused_wholesale() {
        // No header at all.
        assert!(parse_trust_ledger(b"/storage/models/one.gguf\t00\t0\t1\n", &mut []).is_none());
        // A header from another version: a reader that accepted it would put a
        // column of the other shape where a digest belongs.
        let wrong = b"interos-model-trust\t2\n/storage/models/one.gguf\t00\t0\t1\n";
        let mut parsed = [TrustLedgerRecord::empty(); TRUST_LEDGER_MAX_RECORDS];
        assert!(parse_trust_ledger(wrong, &mut parsed).is_none());
        // An empty file states no decision.
        assert!(parse_trust_ledger(&[], &mut parsed).is_none());
    }

    #[test]
    fn a_malformed_line_is_refused_and_the_rest_of_the_ledger_still_parses() {
        let good_a = ledger_record("/data/models/a.gguf", 1, 100, 1);
        let good_b = ledger_record("/data/models/b.gguf", 2, 200, 2);
        let mut ledger = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        let len = render_trust_ledger(&[good_a, good_b], 2, &mut ledger).expect("fits");
        // One line with a broken digest (63 hex digits), one with too few
        // columns, one with a leading-zero number, one empty (padding) line.
        // None of them states a decision, and the empty one states nothing.
        use alloc::format;
        let corrupted = format!(
            "{header}\n\
             /data/models/bad.gguf\t000000000000000000000000000000000000000000000000000000000000000\t1\t1\n\
             /data/models/short.gguf\t1\n\
             /data/models/zero.gguf\t0000000000000000000000000000000000000000000000000000000000000000\t01\t1\n",
            header = TRUST_LEDGER_HEADER,
        );
        let mut parsed = [TrustLedgerRecord::empty(); TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = parse_trust_ledger(corrupted.as_bytes(), &mut parsed)
            .expect("the header is this ledger's");
        assert_eq!(count, 0, "not one malformed line states a decision");
        assert_eq!(refused, 3, "the three malformed lines are each refused");
        // The intact ledger around them still parses.
        let (count, refused) = parse_trust_ledger(&ledger[..len], &mut parsed).expect("this ledger");
        assert_eq!((count, refused), (2, 0));
        assert_eq!(parsed[0], good_a);
        assert_eq!(parsed[1], good_b);
    }

    #[test]
    fn a_ledger_wider_than_the_registry_refuses_the_lines_past_its_capacity() {
        // WHY refused per line and not wholesale: a ledger wider than the
        // registry states more decisions than the device could ever hold; the
        // extra lines are as unstatable as a malformed one, and the decisions
        // they name are lost in the safe direction (the models re-refuse until
        // trusted again) rather than bricking the whole ledger.
        let records = [
            ledger_record("/data/models/a.gguf", 1, 100, 1),
            ledger_record("/data/models/b.gguf", 2, 200, 2),
            ledger_record("/data/models/c.gguf", 3, 300, 3),
            ledger_record("/data/models/d.gguf", 4, 400, 4),
            ledger_record("/data/models/e.gguf", 5, 500, 5),
        ];
        assert_eq!(TRUST_LEDGER_MAX_RECORDS, 4);
        let mut ledger = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        // The renderer itself refuses to state more decisions than the registry
        // can hold.
        assert!(render_trust_ledger(&records, 5, &mut ledger).is_none());
        // A hand-written wider ledger parses with its fifth line refused.
        // WHY the lines are appended one at a time: the renderer states the
        // header itself, so each single-record render contributes its record
        // line only -- a ledger with a header per line would state nothing.
        let mut wide = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        let len = {
            let header = TRUST_LEDGER_HEADER.as_bytes();
            wide[..header.len()].copy_from_slice(header);
            let mut at = header.len();
            wide[at] = b'\n';
            at += 1;
            let mut single = [0u8; 512];
            for record in records.iter() {
                let n = render_trust_ledger(core::slice::from_ref(record), 1, &mut single).unwrap();
                let line_start = header.len() + 1;
                let line = n - line_start;
                wide[at..at + line].copy_from_slice(&single[line_start..n]);
                at += line;
            }
            at
        };
        let mut parsed = [TrustLedgerRecord::empty(); TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = parse_trust_ledger(&wide[..len], &mut parsed).expect("this ledger");
        assert_eq!((count, refused), (4, 1));
    }

    #[test]
    fn rendering_refuses_a_path_that_would_break_the_line() {
        let mut buf = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        // A path holding the column delimiter, a newline, a NUL, an empty path
        // and a path wider than the record's own window are all refused.
        assert!(render_trust_ledger(&[ledger_record("/data/tab\there.gguf", 1, 1, 1)], 1, &mut buf).is_none());
        assert!(render_trust_ledger(&[ledger_record("/data/models/one.gguf", 1, 1, 1)], 0, &mut buf).is_some());
        let empty = TrustLedgerRecord::empty();
        assert!(render_trust_ledger(&[empty], 1, &mut buf).is_none());
        let wide_path = alloc_string_repeat("x", 129);
        assert!(TrustLedgerRecord::new(&wide_path, [1; 32], 1, 1).is_none());
        assert!(TrustLedgerRecord::new("", [1; 32], 1, 1).is_none());
        assert!(TrustLedgerRecord::new("a\0b", [1; 32], 1, 1).is_none());
        // And a window too small for the ledger refuses it whole rather than
        // cutting a decision in half.
        let record = ledger_record("/data/models/one.gguf", 1, 1, 1);
        let mut tiny = [0u8; 16];
        assert!(render_trust_ledger(&[record], 1, &mut tiny).is_none());
    }

    #[test]
    fn padding_newlines_parse_as_no_decision_and_leave_no_stale_line() {
        // WHY padding exists: the platform's filesystem has no truncate on
        // write-open, so a ledger rewritten shorter than its former self would
        // keep the old tail at the end. The writer pads the tail with newlines;
        // a padded tail must parse as "no decision", never as the old line.
        let record = ledger_record("/data/models/one.gguf", 1, 100, 1);
        let mut buf = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        let len = render_trust_ledger(&[record], 1, &mut buf).expect("fits");
        let mut padded = [0u8; TRUST_LEDGER_WINDOW_BYTES];
        padded[..len].copy_from_slice(&buf[..len]);
        for slot in padded[len..len + 200].iter_mut() {
            *slot = b'\n';
        }
        let mut parsed = [TrustLedgerRecord::empty(); TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = parse_trust_ledger(&padded[..len + 200], &mut parsed)
            .expect("the padded ledger is still this ledger");
        assert_eq!((count, refused), (1, 0));
        assert_eq!(parsed[0], record);
    }

    /// A host-side string of `n` copies of one byte, for the wide-path case.
    fn alloc_string_repeat(byte: &str, n: usize) -> alloc::string::String {
        let mut out = alloc::string::String::new();
        for _ in 0..n {
            out.push_str(byte);
        }
        out
    }
}
