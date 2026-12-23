// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The device's own model registry, read by this app.
//!
//! WHY this app reads a record instead of probing directories: a directory
//! listing says which files are on the device and nothing else. It cannot say
//! whether the file the user sees is the file the platform published, whether
//! the platform will run it, or why it will not. The storage service writes
//! that record -- the catalogue the platform published, compared against the
//! kernel publications the device actually holds -- and this app reads it, so
//! the screen can say "installed, with these bytes" or "refused, for this
//! reason" instead of counting files.
//!
//! Strictly `#![no_std]`, zero heap allocation: every buffer is a fixed
//! window, and a record that does not fit is refused rather than truncated.

use interos_std::companion::ModelRole;

use crate::voice::VoiceEndpointState;

/// Where the storage service publishes the device's model registry.
pub const PATH_REGISTRY_STATE: &str = "/data/models/registry.state";

/// How many models the record may name.
///
/// WHY this matches the storage service's catalogue window: a reader narrower
/// than the publisher would silently omit a catalogue entry the device really
/// holds, and the screen's absence claim would be false.
pub const MAX_MODELS: usize = 32;

/// Longest model identifier.
pub const MAX_ID_LEN: usize = 40;

/// Longest refusal reason.
pub const MAX_REASON_LEN: usize = 320;

/// The widest record this reader takes.
///
/// WHY this matches the storage service's record window: a reader narrower
/// than the publisher could silently omit a catalogue entry the device really
/// holds, which would make the screen's absence claim false.
pub const MAX_RECORD_BYTES: usize = 8192;

/// The header the record starts with.
///
/// WHY the version is part of the header: the record's columns are positional,
/// and a reader that met an older record would put a role where a size
/// belongs. The version says which shape the record is in, so a reader that
/// does not know it refuses the record rather than misreading it.
pub const RECORD_HEADER: &[u8] = b"interos-model-registry\t2";

/// What the device found for one model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryState {
    /// The catalogue names it; this device does not hold it.
    Absent,
    /// The current kernel publication has the exact bytes the catalogue described.
    Installed,
    /// The ordinary file or published generation at that path is not the one
    /// the catalogue described.
    Mismatched,
    /// The platform will not run this model however many bytes are here.
    Refused,
    /// This device holds an ordinary file at that path with the catalogue's
    /// length, but it has no current kernel publication.
    ///
    /// WHY this is not "installed": a file of the right length is not the file
    /// the catalogue described, and an ordinary file has no descriptor-bound
    /// publication identity.
    Present,
}

impl RegistryState {
    /// The word the screen shows.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "ABSENT",
            Self::Installed => "INSTALLED",
            Self::Mismatched => "MISMATCHED",
            Self::Refused => "REFUSED",
            Self::Present => "PRESENT",
        }
    }
}

/// What the platform decided about running this model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admission {
    /// The platform may run this model.
    Admitted,
    /// The platform will not run this model, and says why.
    Refused,
    /// The file may be installed and listed, but the platform cannot use it yet.
    ArtifactOnly,
}

impl Admission {
    /// The word the screen shows.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "ADMITTED",
            Self::Refused => "REFUSED",
            Self::ArtifactOnly => "ARTIFACT ONLY",
        }
    }
}

/// One model as the device's own record describes it.
#[derive(Clone, Copy)]
pub struct RegistryModel {
    /// The catalogue's identifier for this model.
    pub id: [u8; MAX_ID_LEN],
    /// How much of `id` is text.
    pub id_len: u16,
    /// What the device found for this model.
    pub state: RegistryState,
    /// What the platform decided about running it.
    pub admission: Admission,
    /// The job the catalogue binds this model to.
    ///
    /// WHY the role is carried here: the catalogue says which model does which
    /// job, and a reader that recovered the job from the model's name would be
    /// inventing the binding it claims to report.
    pub role: ModelRole,
    /// The byte count the catalogue states for it.
    pub size_bytes: u64,
    /// Why the platform refused it, in its own words.
    pub reason: [u8; MAX_REASON_LEN],
    /// How much of `reason` is text.
    pub reason_len: u16,
}

impl RegistryModel {
    /// The identifier as text.
    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len as usize]).unwrap_or("")
    }

    /// The reason as text.
    pub fn reason_str(&self) -> &str {
        core::str::from_utf8(&self.reason[..self.reason_len as usize]).unwrap_or("")
    }
}

/// What the registry read produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryStatus {
    /// The record was read and names at least one model.
    Listed,
    /// The record is not on this device.
    Absent,
    /// The platform refused the read.
    Refused,
    /// This app holds no filesystem-read capability.
    NoAuthority,
    /// The record was read but named no model.
    Empty,
}

impl RegistryStatus {
    /// The word the screen shows.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listed => "LISTED",
            Self::Absent => "ABSENT",
            Self::Refused => "REFUSED",
            Self::NoAuthority => "NO AUTHORITY",
            Self::Empty => "EMPTY",
        }
    }
}

/// Runtime residency observed from `LOAD` / `UNLOAD` platform answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModelResidency {
    /// No `LOAD` or `UNLOAD` outcome has been observed in this session.
    Unknown,
    /// The platform confirmed this model is currently resident (`LOAD` succeeded).
    Ready,
    /// The platform confirmed this model was released (`UNLOAD` succeeded or displaced).
    Unloaded,
}

/// Truthful end-to-end lifecycle stage of a model on the device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModelLifecycleStage {
    /// Catalogue lists the model, but no artifact is on the device.
    Absent,
    /// Artifact bytes are present at the expected length, not yet verified/installed.
    Downloaded,
    /// Artifact is verified/installed on device, but admission is artifact-only.
    Verified,
    /// Artifact is installed and admitted, not yet loaded into resident memory.
    Installed,
    /// Model is resident in the inference service and ready to serve.
    Ready,
    /// Model was previously resident and has been explicitly unloaded.
    Unloaded,
    /// On-disk bytes do not match the catalogue's length or digest.
    Mismatched,
    /// Platform refused admission for this model.
    Refused,
}

impl ModelLifecycleStage {
    /// Derives the lifecycle stage from observed registry state, admission, and residency.
    pub const fn from_observed(
        state: RegistryState,
        admission: Admission,
        residency: ModelResidency,
    ) -> Self {
        match state {
            RegistryState::Absent => Self::Absent,
            RegistryState::Mismatched => Self::Mismatched,
            RegistryState::Refused => Self::Refused,
            RegistryState::Present => Self::Downloaded,
            RegistryState::Installed => match admission {
                Admission::Refused => Self::Refused,
                Admission::ArtifactOnly => Self::Verified,
                Admission::Admitted => match residency {
                    ModelResidency::Ready => Self::Ready,
                    ModelResidency::Unloaded => Self::Unloaded,
                    ModelResidency::Unknown => Self::Installed,
                },
            },
        }
    }

    /// Short uppercase label shown on the Models surface.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "ABSENT",
            Self::Downloaded => "DOWNLOADED",
            Self::Verified => "VERIFIED",
            Self::Installed => "INSTALLED",
            Self::Ready => "READY",
            Self::Unloaded => "UNLOADED",
            Self::Mismatched => "MISMATCHED",
            Self::Refused => "REFUSED",
        }
    }

    /// Action-row badge for a model management verb given the current stage.
    pub const fn verb_badge(self, verb: crate::model_client::Verb) -> &'static str {
        use crate::model_client::Verb;
        match (self, verb) {
            (_, Verb::List) => "ASK",
            (Self::Ready, Verb::Load) => "READY",
            (Self::Unloaded, Verb::Unload) => "UNLOADED",
            (Self::Installed | Self::Ready | Self::Unloaded | Self::Verified, Verb::Install) => "DONE",
            (Self::Absent | Self::Refused | Self::Mismatched, Verb::Load | Verb::Unload) => "N/A",
            _ => "ASK",
        }
    }

    /// Whether this stage names a current kernel publication.
    pub const fn is_published(self) -> bool {
        matches!(
            self,
            Self::Installed | Self::Ready | Self::Unloaded | Self::Verified
        )
    }

    /// Whether this stage represents a resident, loaded model.
    pub const fn is_resident(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Whether this stage represents a problem or refusal state.
    pub const fn is_problem(self) -> bool {
        matches!(self, Self::Mismatched | Self::Refused)
    }

    /// Whether a default bound to a model at this stage names a model the
    /// device cannot put to work: the bytes are not on the device, they do
    /// not match the catalogue, or the platform refused to run them.
    ///
    /// WHY `Downloaded` is not on the list: the artifact is on the device and
    /// the platform has not refused it, so the binding is not the thing that
    /// is unusable -- the model is just not verified or loaded yet, and the
    /// stage word beside the id says which.
    pub const fn is_unusable_default(self) -> bool {
        matches!(self, Self::Absent | Self::Mismatched | Self::Refused)
    }
}

/// Speech modality supported by on-device voice models.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpeechModality {
    Asr,
    Tts,
}

/// The artifact side of a speech model's state (Whisper ASR / Kokoro TTS):
/// what the device's registry says about the file, read off the lifecycle
/// stage.
///
/// WHY this is only the artifact's side and says so: an artifact that is on
/// the device is not by that fact a pipeline the device can run -- the
/// catalogue can mark a model artifact-only, and the runtime behind it can
/// refuse the work. What the runtime has actually been seen to do is a
/// separate word, `SpeechRuntimeEvidence`, and the row that renders both is
/// the row that cannot be read as ready from artifact state alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpeechPipelineStatus {
    Ready,
    InstalledNotLoaded,
    /// Artifact is installed on the device, but the catalogue's own admission
    /// marks it artifact-only: present, not admitted for execution.
    ArtifactOnly,
    DownloadedNotVerified,
    NotInstalled,
    Refused,
    Mismatched,
}

impl SpeechPipelineStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::InstalledNotLoaded => "INSTALLED",
            Self::ArtifactOnly => "ARTIFACT ONLY",
            Self::DownloadedNotVerified => "DOWNLOADED",
            Self::NotInstalled => "NOT INSTALLED",
            Self::Refused => "REFUSED",
            Self::Mismatched => "MISMATCHED",
        }
    }

    pub const fn from_stage(stage: ModelLifecycleStage) -> Self {
        match stage {
            ModelLifecycleStage::Ready => Self::Ready,
            ModelLifecycleStage::Installed | ModelLifecycleStage::Unloaded => {
                Self::InstalledNotLoaded
            }
            // WHY the catalogue's own word is kept: a model the catalogue
            // marks artifact-only is one the platform has not admitted for
            // execution, and "INSTALLED" alone would read as an operational
            // pipeline the catalogue itself declines to promise.
            ModelLifecycleStage::Verified => Self::ArtifactOnly,
            ModelLifecycleStage::Downloaded => Self::DownloadedNotVerified,
            ModelLifecycleStage::Absent => Self::NotInstalled,
            ModelLifecycleStage::Refused => Self::Refused,
            ModelLifecycleStage::Mismatched => Self::Mismatched,
        }
    }

    /// Whether this speech pipeline's model is loaded and resident.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Whether this speech pipeline's artifact is present or verified on disk.
    pub const fn is_on_device(self) -> bool {
        matches!(
            self,
            Self::Ready | Self::InstalledNotLoaded | Self::ArtifactOnly | Self::DownloadedNotVerified
        )
    }

    /// Whether the bare artifact word would read as an operational speech
    /// pipeline and needs the runtime word beside it.
    ///
    /// WHY these three and not all of them: "READY", "INSTALLED" and "ARTIFACT
    /// ONLY" each put bytes on the device in the ink of a thing that could be
    /// asked to speak; "DOWNLOADED" claims bytes and nothing more, and "NOT
    /// INSTALLED", "REFUSED" and "MISMATCHED" already say the pipeline is not
    /// there to judge.
    pub const fn implies_runtime(self) -> bool {
        matches!(
            self,
            Self::Ready | Self::InstalledNotLoaded | Self::ArtifactOnly
        )
    }
}

/// What the runtime behind a speech model has actually been seen to do.
///
/// WHY it is evidence and not a state: the app does not hold the runtime's
/// gates -- it holds the catalogue's own admission word and, when a probe
/// has been answered, the service's own reply. The row renders this beside
/// the artifact word so an installed artifact whose runtime has never been
/// seen to work never reads as an operational speech pipeline.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpeechRuntimeEvidence {
    /// A probe answer carried work: the pipeline ran what was asked of it.
    Working,
    /// The catalogue or a probe answer says the runtime does not run this
    /// model: an artifact-only admission, or a probe answered with no work
    /// done.
    Unavailable,
    /// The app holds no evidence either way: the probe has not been answered.
    Unverified,
}

/// The runtime evidence for one speech endpoint: the catalogue's own
/// admission first, then the endpoint's probe answer.
///
/// WHY the catalogue's admission decides before the probe: an artifact-only
/// model is one the catalogue itself marks as present on the device but not
/// admitted for execution -- the platform's publication says the runtime
/// cannot run it, and no probe answer about a different operation can turn
/// that around.
///
/// WHY a probe answer with zero work counts as unavailable: the probe sends
/// no speech, so a SUCCESS with zero frames and zero samples says the
/// service answered and nothing more. The counts are the evidence, and a
/// count of zero is the evidence that nothing ran.
pub const fn speech_runtime_evidence(
    stage: ModelLifecycleStage,
    probe: VoiceEndpointState,
) -> SpeechRuntimeEvidence {
    match stage {
        ModelLifecycleStage::Verified | ModelLifecycleStage::Refused | ModelLifecycleStage::Mismatched => {
            SpeechRuntimeEvidence::Unavailable
        }
        _ => match probe {
            VoiceEndpointState::Responded { count: 0, .. } => SpeechRuntimeEvidence::Unavailable,
            VoiceEndpointState::Responded { .. } => SpeechRuntimeEvidence::Working,
            _ => SpeechRuntimeEvidence::Unverified,
        },
    }
}

/// Writes the value the Runtime surface's speech model row shows: the
/// artifact's own lifecycle word, and -- beside it, whenever that word alone
/// would read as an operational pipeline -- the word for what the runtime
/// has actually been seen to do.
///
/// WHY the qualifier is never dropped for the artifact-only stage: the
/// catalogue's admission is the platform saying the runtime cannot run the
/// model, and a probe answer about another operation does not overturn the
/// publication.
pub fn write_speech_pipeline_word(
    status: SpeechPipelineStatus,
    runtime: SpeechRuntimeEvidence,
    out: &mut [u8],
) -> usize {
    let word = status.as_str().as_bytes();
    let mut n = 0;
    for byte in word {
        if n < out.len() {
            out[n] = *byte;
            n += 1;
        }
    }
    if status.implies_runtime() {
        let qualifier: Option<&[u8]> = match runtime {
            SpeechRuntimeEvidence::Working => None,
            SpeechRuntimeEvidence::Unavailable => Some(b" / RUNTIME UNAVAILABLE"),
            SpeechRuntimeEvidence::Unverified => Some(b" / RUNTIME UNVERIFIED"),
        };
        if let Some(qualifier) = qualifier {
            for byte in qualifier {
                if n < out.len() {
                    out[n] = *byte;
                    n += 1;
                }
            }
        }
    }
    n
}

/// What one role default names, as the device's own registry answers it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RoleDefaultVerdict {
    /// The defaults file binds no model to the role.
    NotSelected,
    /// The registry names the bound model, and this is its lifecycle stage.
    Bound(ModelLifecycleStage),
    /// No registry entry carries the bound model's id, so the device holds no
    /// evidence that it holds the model at all.
    NotInRegistry,
}

/// Looks the bound model up in the registry by its id.
///
/// WHY by id and not by role: the binding names a model, and the catalogue
/// may bind a different file to the same role. A check by role would report
/// the best stage of any model of that role -- a different model's state --
/// as the bound model's.
pub fn role_default_verdict(registry: &ModelRegistry, bound_id: Option<&str>) -> RoleDefaultVerdict {
    let Some(id) = bound_id else {
        return RoleDefaultVerdict::NotSelected;
    };
    if id.is_empty() {
        return RoleDefaultVerdict::NotSelected;
    }
    let index = (0..registry.count).find(|&i| registry.models[i].id_str() == id);
    match index {
        Some(i) => RoleDefaultVerdict::Bound(registry.stage_at(i)),
        None => RoleDefaultVerdict::NotInRegistry,
    }
}

/// Writes the value the role row shows: the bound model's id when there is
/// one, then the stage the device's registry reports for that id, with the
/// word that keeps an unusable binding from reading as a default the device
/// can put to work.
///
/// WHY the stage is always carried: "the defaults file names this model" and
/// "this device can run it" are two facts, and a row that showed only the id
/// would present the first as the second.
pub fn write_role_default_value(
    verdict: RoleDefaultVerdict,
    bound_id: &str,
    out: &mut [u8],
) -> usize {
    let mut n = 0;
    let put = |out: &mut [u8], n: &mut usize, text: &[u8]| {
        for byte in text {
            if *n < out.len() {
                out[*n] = *byte;
                *n += 1;
            }
        }
    };
    match verdict {
        RoleDefaultVerdict::NotSelected => put(out, &mut n, b"Not selected"),
        RoleDefaultVerdict::Bound(stage) => {
            put(out, &mut n, bound_id.as_bytes());
            put(out, &mut n, b" ");
            put(out, &mut n, stage.as_str().as_bytes());
        }
        RoleDefaultVerdict::NotInRegistry => {
            put(out, &mut n, bound_id.as_bytes());
            put(out, &mut n, b" NOT IN REGISTRY");
        }
    }
    n
}

/// Combined ASR (Whisper) and TTS (Kokoro) readiness derived from the registry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpeechReadiness {
    pub asr: SpeechPipelineStatus,
    pub tts: SpeechPipelineStatus,
}

/// Both speech endpoints as the Runtime surface renders them: the artifact
/// side each registry entry supports, and the runtime side the catalogue's
/// admission and the app's own probes speak to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpeechPipelineReport {
    pub asr_status: SpeechPipelineStatus,
    pub asr_runtime: SpeechRuntimeEvidence,
    pub tts_status: SpeechPipelineStatus,
    pub tts_runtime: SpeechRuntimeEvidence,
}

/// Distinguishes on-device native execution from Bring-Your-Own-Key remote providers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProviderExecutionKind {
    LocalNative,
    ByokRemote,
}

/// Credential state for a BYOK remote provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ByokCredentialState {
    Unconfigured,
    KeyPresentUnverified,
    Ready,
}

/// Truthful readiness summary for a local native or BYOK provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProviderReadinessReport {
    pub kind: ProviderExecutionKind,
    pub ready: bool,
    pub label: &'static str,
}

impl ProviderReadinessReport {
    pub const fn is_usable(self) -> bool {
        self.ready
    }
}

/// Evaluates provider readiness without conflating local native weights with
/// BYOK remote credentials.
pub const fn evaluate_provider_readiness(
    kind: ProviderExecutionKind,
    local_stage: Option<ModelLifecycleStage>,
    byok_state: ByokCredentialState,
    byok_endpoint_valid: bool,
) -> ProviderReadinessReport {
    match kind {
        ProviderExecutionKind::LocalNative => match local_stage {
            Some(ModelLifecycleStage::Ready) => ProviderReadinessReport {
                kind,
                ready: true,
                label: "LOCAL READY",
            },
            Some(ModelLifecycleStage::Installed | ModelLifecycleStage::Verified | ModelLifecycleStage::Unloaded) => {
                ProviderReadinessReport {
                    kind,
                    ready: false,
                    label: "LOCAL NOT LOADED",
                }
            }
            Some(ModelLifecycleStage::Downloaded) => ProviderReadinessReport {
                kind,
                ready: false,
                label: "LOCAL UNVERIFIED",
            },
            Some(ModelLifecycleStage::Refused) => ProviderReadinessReport {
                kind,
                ready: false,
                label: "LOCAL REFUSED",
            },
            Some(ModelLifecycleStage::Mismatched) => ProviderReadinessReport {
                kind,
                ready: false,
                label: "LOCAL MISMATCHED",
            },
            Some(ModelLifecycleStage::Absent) | None => ProviderReadinessReport {
                kind,
                ready: false,
                label: "LOCAL ABSENT",
            },
        },
        ProviderExecutionKind::ByokRemote => match byok_state {
            ByokCredentialState::Unconfigured => ProviderReadinessReport {
                kind,
                ready: false,
                label: "BYOK UNCONFIGURED",
            },
            ByokCredentialState::KeyPresentUnverified => ProviderReadinessReport {
                kind,
                ready: false,
                label: "BYOK UNVERIFIED",
            },
            ByokCredentialState::Ready => {
                if byok_endpoint_valid {
                    ProviderReadinessReport {
                        kind,
                        ready: true,
                        label: "BYOK READY",
                    }
                } else {
                    ProviderReadinessReport {
                        kind,
                        ready: false,
                        label: "BYOK NO ENDPOINT",
                    }
                }
            }
        },
    }
}

/// The device's model registry as this app read it.
#[derive(Clone, Copy)]
pub struct ModelRegistry {
    /// The outcome of the read.
    pub status: RegistryStatus,
    /// The models the record names.
    pub models: [RegistryModel; MAX_MODELS],
    /// Observed runtime residency per model slot.
    pub residency: [ModelResidency; MAX_MODELS],
    /// How many of `models` are filled.
    pub count: usize,
    /// How many catalogue entries the publisher could not read, from the
    /// record header's third field. Zero when the writer reported none --
    /// including a legacy header written before the field existed.
    pub catalogue_dropped: u16,
}

impl ModelRegistry {
    /// A registry that names nothing.
    pub const fn empty(status: RegistryStatus) -> Self {
        ModelRegistry {
            status,
            models: [RegistryModel {
                id: [0; MAX_ID_LEN],
                id_len: 0,
                state: RegistryState::Absent,
                admission: Admission::Admitted,
                role: ModelRole::Unspecified,
                size_bytes: 0,
                reason: [0; MAX_REASON_LEN],
                reason_len: 0,
            }; MAX_MODELS],
            count: 0,
            catalogue_dropped: 0,
            residency: [ModelResidency::Unknown; MAX_MODELS],
        }
    }

    /// Returns the derived lifecycle stage for the model at `index`.
    pub fn stage_at(&self, index: usize) -> ModelLifecycleStage {
        if index >= self.count {
            return ModelLifecycleStage::Absent;
        }
        let model = &self.models[index];
        ModelLifecycleStage::from_observed(model.state, model.admission, self.residency[index])
    }

    /// Finds the lifecycle stage of the models the catalogue binds to one role.
    ///
    /// WHY several models of one role are combined: a catalogue may hold more
    /// than one model for a job -- different quantisations of the same family,
    /// or a family and its decoder -- and the badge must not report "absent"
    /// because the first entry in the record is a different file from the one
    /// the device published. The stage reported is the best stage any model of
    /// that role reached.
    pub fn stage_for_role(&self, role: ModelRole) -> Option<ModelLifecycleStage> {
        let mut best: Option<ModelLifecycleStage> = None;
        for index in 0..self.count {
            if self.models[index].role != role {
                continue;
            }
            let stage = self.stage_at(index);
            best = Some(match best {
                Some(previous) if stage_rank(previous) >= stage_rank(stage) => previous,
                _ => stage,
            });
        }
        best
    }

    /// Updates residency from a completed platform verb answer.
    ///
    /// Only one model is resident at a time, so a successful `Load` marks all
    /// other previously `Ready` models as `Unloaded`. Install and uninstall do
    /// not mutate lifecycle state: that state comes only from the refreshed
    /// publication-backed registry observation.
    pub fn apply_verb_outcome(
        &mut self,
        verb: crate::model_client::Verb,
        model_id: Option<&str>,
        success: bool,
    ) {
        if !success {
            return;
        }
        let Some(target_id) = model_id else {
            return;
        };
        let Some(idx) = (0..self.count).find(|&i| self.models[i].id_str() == target_id) else {
            return;
        };
        match verb {
            crate::model_client::Verb::Install | crate::model_client::Verb::Uninstall => {
                // WHY install and uninstall do not mutate lifecycle state here:
                // the answer says the platform accepted a request, while the
                // registry record says which kernel publication the device
                // actually holds. Only that publication-backed observation may
                // change an installed or absent state. Residency is cleared
                // because a replacement may have changed the bytes behind an
                // otherwise unchanged installed entry.
                self.residency[idx] = ModelResidency::Unknown;
            }
            crate::model_client::Verb::Load => {
                for i in 0..self.count {
                    if i == idx {
                        self.residency[i] = ModelResidency::Ready;
                    } else if self.residency[i] == ModelResidency::Ready {
                        self.residency[i] = ModelResidency::Unloaded;
                    }
                }
            }
            crate::model_client::Verb::Unload => {
                self.residency[idx] = ModelResidency::Unloaded;
            }
            crate::model_client::Verb::List => {}
        }
    }

    /// Replaces `self` with `fresh` while preserving observed residency for any
    /// model whose identifier remains `RegistryState::Installed`.
    pub fn refresh_preserving_residency(&mut self, mut fresh: ModelRegistry) {
        for i in 0..fresh.count {
            let id = fresh.models[i].id_str();
            if fresh.models[i].state == RegistryState::Installed {
                if let Some(prev_idx) = (0..self.count).find(|&j| self.models[j].id_str() == id) {
                    fresh.residency[i] = self.residency[prev_idx];
                }
            }
        }
        *self = fresh;
    }

    /// Derives Whisper ASR and Kokoro TTS readiness from observed registry entries.
    ///
    /// WHY the roles and not the names: the catalogue states which model does
    /// which job, so a speech pipeline is found by the job it does. A model
    /// whose name happens to contain "whisper" but whose catalogue role is
    /// planning is not a speech recognition model, and a pipeline that counted
    /// it would report a stage the platform never described.
    pub fn speech_readiness(&self) -> SpeechReadiness {
        let report = self.speech_pipeline_report(
            VoiceEndpointState::Idle,
            VoiceEndpointState::Idle,
        );
        SpeechReadiness {
            asr: report.asr_status,
            tts: report.tts_status,
        }
    }

    /// Derives both speech endpoints: the artifact side the registry observed,
    /// and the runtime side the catalogue's admission and the app's own probe
    /// answers speak to.
    ///
    /// WHY the report carries both sides: an artifact word alone has been read
    /// as "the speech pipeline is ready" on a device where every speech
    /// request is refused, and the two words beside each other are what stops
    /// an installed artifact from presenting itself as an operational
    /// pipeline.
    pub fn speech_pipeline_report(
        &self,
        asr_probe: VoiceEndpointState,
        tts_probe: VoiceEndpointState,
    ) -> SpeechPipelineReport {
        let asr_stage = self
            .stage_for_role(ModelRole::SpeechRecognition)
            .unwrap_or(ModelLifecycleStage::Absent);
        let tts_stage = self
            .stage_for_role(ModelRole::SpeechSynthesis)
            .unwrap_or(ModelLifecycleStage::Absent);
        SpeechPipelineReport {
            asr_status: SpeechPipelineStatus::from_stage(asr_stage),
            asr_runtime: speech_runtime_evidence(asr_stage, asr_probe),
            tts_status: SpeechPipelineStatus::from_stage(tts_stage),
            tts_runtime: speech_runtime_evidence(tts_stage, tts_probe),
        }
    }

    /// Reads the device's registry record.
    ///
    /// WHY the read is one file and not a directory walk: the record is the
    /// platform's own comparison of the catalogue against the device's own
    /// bytes, and re-deriving that comparison here would give this app a
    /// second opinion about the same files.
    pub fn measure() -> Self {
        if interos_std::cap_lookup(interos_std::cap_type::FILE_SYSTEM_READ, 0).is_err() {
            return Self::empty(RegistryStatus::NoAuthority);
        }
        let mut buf = [0u8; MAX_RECORD_BYTES];
        let fd = match interos_std::fs_open(PATH_REGISTRY_STATE, interos_std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => return Self::empty(RegistryStatus::Absent),
        };
        let read = match interos_std::fs_read(fd, &mut buf) {
            Ok(read) => read,
            Err(_) => {
                let _ = interos_std::fs_close(fd);
                return Self::empty(RegistryStatus::Refused);
            }
        };
        let _ = interos_std::fs_close(fd);
        if read == 0 || read > MAX_RECORD_BYTES {
            return Self::empty(RegistryStatus::Absent);
        }
        Self::parse(&buf[..read])
    }

    /// Parses a registry record.
    ///
    /// WHY a record that does not begin with the header is refused rather than
    /// read: the fields are tab-separated and positional, and a record in
    /// another shape would put a path where a state belongs.
    pub fn parse(bytes: &[u8]) -> Self {
        let mut registry = Self::empty(RegistryStatus::Absent);
        let mut lines = bytes.split(|&byte| byte == b'\n');
        let header = match lines.next() {
            Some(header) => header,
            None => return registry,
        };
        if !header.starts_with(RECORD_HEADER) {
            registry.status = RegistryStatus::Refused;
            return registry;
        }
        // WHY the dropped count is read from the header: entries the
        // publisher could not read are absent from the rows below, and
        // without the count this record is indistinguishable from a
        // complete catalogue -- the screen would report models absent that
        // were never absent, only unread. The field rides after the
        // version, so a header written before it existed parses with the
        // count at zero and every row still reads the same.
        {
            let mut header_fields = header.split(|&byte| byte == b'\t');
            let _ = header_fields.next();
            let _ = header_fields.next();
            if let Some(field) = header_fields.next() {
                let dropped = parse_u64(field).unwrap_or(0);
                registry.catalogue_dropped = dropped.min(u16::MAX as u64) as u16;
            }
        }
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split(|&byte| byte == b'\t');
            let id = match fields.next() {
                Some(id) if !id.is_empty() => id,
                _ => continue,
            };
            let state = match fields.next().map(parse_state) {
                Some(Some(state)) => state,
                _ => continue,
            };
            let admission = match fields.next().map(parse_admission) {
                Some(Some(admission)) => admission,
                _ => continue,
            };
            // WHY a line without a role is skipped rather than read: the role
            // is the catalogue's own statement of what the model is for, and a
            // line that does not carry one cannot be bound to a provider. A
            // reader that guessed the role from the model's name would report
            // a binding the platform never made.
            let role = match fields.next().map(parse_role) {
                Some(Some(role)) => role,
                _ => continue,
            };
            let size = fields.next().and_then(parse_u64).unwrap_or(0);
            let _digest = fields.next();
            let _path = fields.next();
            let reason = fields.next().unwrap_or(b"");
            if registry.count >= MAX_MODELS {
                // WHY the record is refused and not cut: a list that holds
                // fewer models than the device has would make the screen's
                // absence claim false, and a refusal says the truth.
                registry.status = RegistryStatus::Refused;
                break;
            }
            let mut model = RegistryModel {
                id: [0; MAX_ID_LEN],
                id_len: 0,
                state,
                admission,
                role,
                size_bytes: size,
                reason: [0; MAX_REASON_LEN],
                reason_len: 0,
            };
            if id.len() > MAX_ID_LEN {
                // WHY the model is dropped rather than truncated: an identifier
                // cut in half names a model that does not exist.
                continue;
            }
            model.id[..id.len()].copy_from_slice(id);
            model.id_len = id.len() as u16;
            if reason.len() > MAX_REASON_LEN {
                // WHY the reason is cut here and not the model: the reason is
                // prose, and a reason that ends early still says why the model
                // was refused.
                let cut = reason[..MAX_REASON_LEN].len();
                model.reason[..cut].copy_from_slice(&reason[..cut]);
                model.reason_len = cut as u16;
            } else {
                model.reason[..reason.len()].copy_from_slice(reason);
                model.reason_len = reason.len() as u16;
            }
            registry.models[registry.count] = model;
            registry.count += 1;
        }
        registry.status = if registry.count == 0 {
            RegistryStatus::Empty
        } else {
            RegistryStatus::Listed
        };
        registry
    }
}

/// The state a record's word names.
fn parse_state(word: &[u8]) -> Option<RegistryState> {
    match word {
        b"absent" => Some(RegistryState::Absent),
        b"installed" => Some(RegistryState::Installed),
        b"mismatched" => Some(RegistryState::Mismatched),
        b"refused" => Some(RegistryState::Refused),
        b"present" => Some(RegistryState::Present),
        _ => None,
    }
}

/// The admission a record's word names.
fn parse_admission(word: &[u8]) -> Option<Admission> {
    match word {
        b"admitted" => Some(Admission::Admitted),
        b"refused" => Some(Admission::Refused),
        b"artifact-only" => Some(Admission::ArtifactOnly),
        _ => None,
    }
}

/// The role a record's word names.
///
/// WHY the words are the catalogue's own: the catalogue states a model's role
/// in prose words and the storage service writes the same word into the
/// record, so the reader and the catalogue agree without a second table that
/// could drift from it.
fn parse_role(word: &[u8]) -> Option<ModelRole> {
    match word {
        b"embedding" => Some(ModelRole::Embedding),
        b"generative-text" => Some(ModelRole::GenerativeText),
        b"speech-recognition" => Some(ModelRole::SpeechRecognition),
        b"speech-synthesis" => Some(ModelRole::SpeechSynthesis),
        b"vision" => Some(ModelRole::Vision),
        b"planning" => Some(ModelRole::Planning),
        b"unspecified" => Some(ModelRole::Unspecified),
        _ => None,
    }
}

/// How far a stage is towards the device holding a usable model.
///
/// WHY the order is this one: a resident model is the strongest claim, a
/// published model is next, a model that was resident and released still has
/// its publication, and bytes that were never published are weaker than a
/// model the platform refused to run, because a refusal is a statement the
/// platform made about a file this device holds.
fn stage_rank(stage: ModelLifecycleStage) -> u8 {
    match stage {
        ModelLifecycleStage::Ready => 70,
        ModelLifecycleStage::Installed => 60,
        ModelLifecycleStage::Unloaded => 55,
        ModelLifecycleStage::Verified => 50,
        ModelLifecycleStage::Downloaded => 40,
        ModelLifecycleStage::Mismatched => 30,
        ModelLifecycleStage::Refused => 25,
        ModelLifecycleStage::Absent => 10,
    }
}

/// Reads a decimal number.
fn parse_u64(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for byte in text {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
    }
    Some(value)
}

/// Parses serialized `ModelRegistryDefaults` (`MRDF`) bytes, returning unselected defaults
/// and `false` when the buffer is empty, malformed, or truncated.
pub fn parse_model_role_defaults(
    bytes: &[u8],
) -> (interos_std::companion::ModelRegistryDefaults, bool) {
    let mut defaults = interos_std::companion::ModelRegistryDefaults::new();
    if defaults.deserialize(bytes).is_ok() {
        (defaults, true)
    } else {
        (interos_std::companion::ModelRegistryDefaults::new(), false)
    }
}

/// Reads the platform's persisted model role defaults (`/data/ai/model_defaults.bin`).
///
/// Returns `(defaults, true)` only when `FILE_SYSTEM_READ` is held and the file
/// deserializes cleanly; otherwise fails closed to unselected defaults and `false`.
pub fn load_model_role_defaults() -> (interos_std::companion::ModelRegistryDefaults, bool) {
    if interos_std::cap_lookup(interos_std::cap_type::FILE_SYSTEM_READ, 0).is_err() {
        return (interos_std::companion::ModelRegistryDefaults::new(), false);
    }
    let Ok(fd) = interos_std::fs_open(
        interos_std::companion::PATH_MODEL_DEFAULTS,
        interos_std::FS_READ,
    ) else {
        return (interos_std::companion::ModelRegistryDefaults::new(), false);
    };
    let mut buf = [0u8; 256];
    let read_res = interos_std::fs_read(fd, &mut buf);
    let _ = interos_std::fs_close(fd);
    match read_res {
        Ok(n) if n > 0 => parse_model_role_defaults(&buf[..n.min(buf.len())]),
        _ => (interos_std::companion::ModelRegistryDefaults::new(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &[u8] = b"interos-model-registry\t2\n\
        one\tinstalled\tadmitted\tembedding\t333590944\tb5ce9d77\t/storage/models/one.gguf\t\n\
        two\trefused\trefused\tgenerative-text\t59235648\t586f2460\t/storage/models/two.gguf\tthe graph is unwalkable\n";

    #[test]
    fn the_record_is_read_model_by_model() {
        let registry = ModelRegistry::parse(RECORD);
        assert_eq!(registry.status, RegistryStatus::Listed);
        assert_eq!(registry.count, 2);
        assert_eq!(registry.models[0].id_str(), "one");
        assert_eq!(registry.models[0].state, RegistryState::Installed);
        assert_eq!(registry.models[0].admission, Admission::Admitted);
        assert_eq!(registry.models[0].role, ModelRole::Embedding);
        assert_eq!(registry.models[0].size_bytes, 333590944);
        assert_eq!(registry.models[0].reason_str(), "");
        assert_eq!(registry.models[1].state, RegistryState::Refused);
        assert_eq!(registry.models[1].admission, Admission::Refused);
        assert_eq!(registry.models[1].role, ModelRole::GenerativeText);
        assert_eq!(registry.models[1].reason_str(), "the graph is unwalkable");
    }

    #[test]
    fn a_record_in_another_shape_is_refused_rather_than_read() {
        let registry = ModelRegistry::parse(b"something else\none\tinstalled\n");
        assert_eq!(registry.status, RegistryStatus::Refused);
        assert_eq!(registry.count, 0);
    }

    #[test]
    fn a_record_of_an_older_shape_is_refused_rather_than_misread() {
        // WHY this matters: the columns are positional, so a record without the
        // role column would put a size where a role belongs and bind a model
        // to a job the catalogue never gave it.
        let registry = ModelRegistry::parse(
            b"interos-model-registry\t1\none\tinstalled\tadmitted\t1024\t1111\t/data/models/one.gguf\t\n",
        );
        assert_eq!(registry.status, RegistryStatus::Refused);
        assert_eq!(registry.count, 0);
    }

    #[test]
    fn a_record_that_names_no_model_is_empty_and_not_listed() {
        let registry = ModelRegistry::parse(b"interos-model-registry\t2\n");
        assert_eq!(registry.status, RegistryStatus::Empty);
        assert_eq!(registry.count, 0);
        assert_eq!(registry.catalogue_dropped, 0);
    }

    #[test]
    fn the_header_dropped_count_is_read_and_rows_still_parse() {
        // The count rides after the version; the row columns are unchanged,
        // so a record carrying it binds its models exactly as one without.
        let registry = ModelRegistry::parse(
            b"interos-model-registry\t2\t3\none\tinstalled\tadmitted\tembedding\t1\td\t/p\t\n",
        );
        assert_eq!(registry.catalogue_dropped, 3);
        assert_eq!(registry.count, 1);
        assert_eq!(registry.stage_for_role(ModelRole::Embedding), Some(ModelLifecycleStage::Installed));
    }

    #[test]
    fn a_line_whose_state_is_not_a_state_is_skipped() {
        let registry = ModelRegistry::parse(
            b"interos-model-registry\t2\none\tinstalled\tadmitted\tembedding\t1\td\t/p\t\ntwo\tinvented\tadmitted\tembedding\t2\td\t/p\t\n");
        assert_eq!(registry.count, 1);
        assert_eq!(registry.models[0].id_str(), "one");
    }

    #[test]
    fn a_line_without_a_role_is_skipped_rather_than_guessed() {
        // WHY this matters: a model whose job nobody stated cannot be bound
        // to a provider, and a reader that recovered the job from the name
        // would report a binding the platform never made.
        let registry = ModelRegistry::parse(
            b"interos-model-registry\t2\none\tinstalled\tadmitted\t1\td\t/p\t\ntwo\tinstalled\tadmitted\tembedding\t2\td\t/p\t\n",
        );
        assert_eq!(registry.count, 1);
        assert_eq!(registry.models[0].id_str(), "two");
    }

    #[test]
    fn lifecycle_stages_map_observed_state_admission_and_residency() {
        assert_eq!(
            ModelLifecycleStage::from_observed(
                RegistryState::Absent,
                Admission::Admitted,
                ModelResidency::Unknown
            ),
            ModelLifecycleStage::Absent
        );
        assert_eq!(
            ModelLifecycleStage::from_observed(
                RegistryState::Present,
                Admission::Admitted,
                ModelResidency::Unknown
            ),
            ModelLifecycleStage::Downloaded
        );
        assert_eq!(
            ModelLifecycleStage::from_observed(
                RegistryState::Installed,
                Admission::ArtifactOnly,
                ModelResidency::Unknown
            ),
            ModelLifecycleStage::Verified
        );
        assert_eq!(
            ModelLifecycleStage::from_observed(
                RegistryState::Installed,
                Admission::Admitted,
                ModelResidency::Ready
            ),
            ModelLifecycleStage::Ready
        );
        assert_eq!(
            ModelLifecycleStage::from_observed(
                RegistryState::Installed,
                Admission::Admitted,
                ModelResidency::Unloaded
            ),
            ModelLifecycleStage::Unloaded
        );
    }

    #[test]
    fn apply_verb_outcome_tracks_single_resident_model_and_preserves_across_refresh() {
        let raw = b"interos-model-registry\t2\n\
            alpha\tinstalled\tadmitted\tgenerative-text\t1024\t1111\t/data/models/alpha.gguf\t\n\
            beta\tpresent\tadmitted\tgenerative-text\t2048\t2222\t/data/models/beta.gguf\t\n";
        let mut reg = ModelRegistry::parse(raw);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Installed);
        assert_eq!(reg.stage_at(1), ModelLifecycleStage::Downloaded);

        reg.apply_verb_outcome(crate::model_client::Verb::Load, Some("alpha"), true);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Ready);
        assert_eq!(
            reg.stage_at(0).verb_badge(crate::model_client::Verb::Load),
            "READY"
        );

        // Refreshing from disk preserves `Ready` residency for installed `alpha`.
        let fresh = ModelRegistry::parse(raw);
        reg.refresh_preserving_residency(fresh);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Ready);

        // An install answer does not optimistically rewrite the observed
        // lifecycle state. `beta` remains present until the refreshed registry
        // names a current kernel publication for it.
        reg.apply_verb_outcome(crate::model_client::Verb::Install, Some("beta"), true);
        assert_eq!(reg.stage_at(1), ModelLifecycleStage::Downloaded);

        // Unloading `alpha` transitions it to `Unloaded`.
        reg.apply_verb_outcome(crate::model_client::Verb::Unload, Some("alpha"), true);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Unloaded);
    }

    #[test]
    fn speech_readiness_distinguishes_whisper_asr_and_kokoro_tts_stages() {
        let raw = b"interos-model-registry\t2\n\
            whisper-tiny\tinstalled\tadmitted\tspeech-recognition\t4096\t1111\t/data/models/whisper-tiny.gguf\t\n\
            kokoro-82m\tpresent\tadmitted\tspeech-synthesis\t8192\t2222\t/data/models/kokoro-82m.gguf\t\n";
        let mut reg = ModelRegistry::parse(raw);
        let initial = reg.speech_readiness();
        assert_eq!(initial.asr, SpeechPipelineStatus::InstalledNotLoaded);
        assert_eq!(initial.tts, SpeechPipelineStatus::DownloadedNotVerified);

        reg.apply_verb_outcome(crate::model_client::Verb::Load, Some("whisper-tiny"), true);
        let loaded = reg.speech_readiness();
        assert_eq!(loaded.asr, SpeechPipelineStatus::Ready);
        assert_eq!(loaded.tts, SpeechPipelineStatus::DownloadedNotVerified);
    }

    #[test]
    fn an_artifact_only_speech_record_is_never_rendered_as_an_operational_pipeline() {
        // WHAT THIS IS FOR: the catalogue marks the Kokoro entries artifact-only,
        // and a row that read "INSTALLED" beside a model name was read as "the
        // speech pipeline is ready" on a device where every synthesis request is
        // refused. The artifact's own word stays exact; the runtime word beside
        // it is what stops the read.
        let raw = b"interos-model-registry\t2\n\
            whisper-tiny\tinstalled\tadmitted\tspeech-recognition\t4096\t1111\t/data/models/whisper-tiny.gguf\t\n\
            kokoro-82m\tinstalled\tartifact-only\tspeech-synthesis\t8192\t2222\t/data/models/kokoro-82m.gguf\t\n";
        let reg = ModelRegistry::parse(raw);
        let report = reg.speech_pipeline_report(
            crate::voice::VoiceEndpointState::Idle,
            crate::voice::VoiceEndpointState::Idle,
        );
        // The artifact stays visible and exact: the catalogue really does have
        // the bytes on the device.
        assert_eq!(report.tts_status, SpeechPipelineStatus::ArtifactOnly);
        assert_eq!(report.tts_status.as_str(), "ARTIFACT ONLY");
        // The catalogue's own admission is the runtime fact: artifact-only is
        // the platform saying the runtime cannot run it.
        assert_eq!(
            report.tts_runtime,
            SpeechRuntimeEvidence::Unavailable,
            "the catalogue's artifact-only admission is the runtime answer"
        );
        let mut word = [0u8; 64];
        let n = write_speech_pipeline_word(report.tts_status, report.tts_runtime, &mut word);
        let said = core::str::from_utf8(&word[..n]).expect("the row is text");
        assert_eq!(said, "ARTIFACT ONLY / RUNTIME UNAVAILABLE");
        assert!(!said.contains("INSTALLED"));

        // The admitted, installed ASR model says so without the unavailable
        // word -- its admission is not the gate.
        assert_eq!(report.asr_status, SpeechPipelineStatus::InstalledNotLoaded);
        assert_eq!(report.asr_runtime, SpeechRuntimeEvidence::Unverified);
        let n = write_speech_pipeline_word(report.asr_status, report.asr_runtime, &mut word);
        let said = core::str::from_utf8(&word[..n]).expect("the row is text");
        assert_eq!(said, "INSTALLED / RUNTIME UNVERIFIED");
        assert!(!said.contains("UNAVAILABLE"));
    }

    #[test]
    fn a_refused_speech_record_is_not_rendered_as_an_operational_pipeline() {
        let raw = b"interos-model-registry\t2\n\
            whisper-tiny\trefused\trefused\tspeech-recognition\t4096\t1111\t/data/models/whisper-tiny.gguf\tthe graph is unwalkable\n\
            kokoro-82m\tinstalled\tartifact-only\tspeech-synthesis\t8192\t2222\t/data/models/kokoro-82m.gguf\t\n";
        let reg = ModelRegistry::parse(raw);
        let report = reg.speech_pipeline_report(
            crate::voice::VoiceEndpointState::Idle,
            crate::voice::VoiceEndpointState::Idle,
        );
        assert_eq!(report.asr_status, SpeechPipelineStatus::Refused);
        let mut word = [0u8; 64];
        let n = write_speech_pipeline_word(report.asr_status, report.asr_runtime, &mut word);
        let said = core::str::from_utf8(&word[..n]).expect("the row is text");
        assert_eq!(said, "REFUSED", "the refused word is whole on its own");
        assert!(!said.contains("READY") && !said.contains("INSTALLED"));

        // An artifact-only model never gains the runtime word's working claim,
        // whatever a probe of another operation answered.
        let work = crate::voice::VoiceEndpointState::Responded {
            count: 2_048,
            extra: 24_000,
            reply_ticks: 12,
        };
        let with_work = reg.speech_pipeline_report(crate::voice::VoiceEndpointState::Idle, work);
        assert_eq!(
            with_work.tts_runtime,
            SpeechRuntimeEvidence::Unavailable,
            "the catalogue's admission outranks a probe's success"
        );
    }

    #[test]
    fn a_proven_working_runtime_clears_the_qualifier_for_an_admitted_model() {
        // WHAT THIS IS FOR: the runtime side is a real answer, not a permanent
        // caveat. When a probe of an admitted, installed model comes back with
        // work the reply counts as done, the row no longer carries the
        // unavailable word -- and an artifact-only model still does, because
        // the catalogue's admission is the gate that probe cannot overturn.
        let raw = b"interos-model-registry\t2\n\
            whisper-tiny\tinstalled\tadmitted\tspeech-recognition\t4096\t1111\t/data/models/whisper-tiny.gguf\t\n\
            kokoro-82m\tinstalled\tartifact-only\tspeech-synthesis\t8192\t2222\t/data/models/kokoro-82m.gguf\t\n";
        let reg = ModelRegistry::parse(raw);
        let work = crate::voice::VoiceEndpointState::Responded {
            count: 320,
            extra: 16_000,
            reply_ticks: 9,
        };
        let report = reg.speech_pipeline_report(work, crate::voice::VoiceEndpointState::Idle);
        assert_eq!(report.asr_runtime, SpeechRuntimeEvidence::Working);
        let mut word = [0u8; 64];
        let n = write_speech_pipeline_word(report.asr_status, report.asr_runtime, &mut word);
        let said = core::str::from_utf8(&word[..n]).expect("the row is text");
        assert_eq!(said, "INSTALLED", "a proven runtime needs no qualifier");
        assert!(!said.contains("RUNTIME"));

        // A probe answered with no work is the unavailable evidence it is.
        let zero = crate::voice::VoiceEndpointState::Responded {
            count: 0,
            extra: 0,
            reply_ticks: 9,
        };
        let report = reg.speech_pipeline_report(zero, zero);
        assert_eq!(report.asr_runtime, SpeechRuntimeEvidence::Unavailable);
        let n = write_speech_pipeline_word(report.asr_status, report.asr_runtime, &mut word);
        let said = core::str::from_utf8(&word[..n]).expect("the row is text");
        assert_eq!(said, "INSTALLED / RUNTIME UNAVAILABLE");
    }

    #[test]
    fn a_role_default_whose_model_is_absent_or_refused_is_labelled_unusable() {
        // WHAT THIS IS FOR: the defaults card painted every bound id as though
        // the device could put it to work. The check is by id, because the
        // binding names a model and the catalogue may bind a different file to
        // the same role -- a check by role would report another model's stage
        // as the bound model's.
        let raw = b"interos-model-registry\t2\n\
            gemma-2-2b-it\tinstalled\tadmitted\tgenerative-text\t2210000000\t1111\t/data/models/gemma.gguf\t\n\
            kokoro-82m\tabsent\tadmitted\tspeech-synthesis\t8192\t2222\t/data/models/kokoro.gguf\t\n\
            whisper-tiny\trefused\trefused\tspeech-recognition\t4096\t3333\t/data/models/whisper.gguf\tthe graph is unwalkable\n";
        let reg = ModelRegistry::parse(raw);

        // The bound generative model is present and admitted: no qualifier.
        let verdict = role_default_verdict(&reg, Some("gemma-2-2b-it"));
        assert_eq!(verdict, RoleDefaultVerdict::Bound(ModelLifecycleStage::Installed));
        let mut value = [0u8; 64];
        let n = write_role_default_value(verdict, "gemma-2-2b-it", &mut value);
        let said = core::str::from_utf8(&value[..n]).expect("the row is text");
        assert_eq!(said, "gemma-2-2b-it INSTALLED");
        assert!(!said.contains("ABSENT") && !said.contains("NOT IN REGISTRY"));

        // The bound speech model is absent: the stage word is the qualifier.
        let verdict = role_default_verdict(&reg, Some("kokoro-82m"));
        assert_eq!(verdict, RoleDefaultVerdict::Bound(ModelLifecycleStage::Absent));
        let n = write_role_default_value(verdict, "kokoro-82m", &mut value);
        let said = core::str::from_utf8(&value[..n]).expect("the row is text");
        assert_eq!(said, "kokoro-82m ABSENT");
        assert!(verdict != RoleDefaultVerdict::Bound(ModelLifecycleStage::Installed));

        // The bound model the platform refused: named for what it is.
        let verdict = role_default_verdict(&reg, Some("whisper-tiny"));
        assert_eq!(verdict, RoleDefaultVerdict::Bound(ModelLifecycleStage::Refused));
        let n = write_role_default_value(verdict, "whisper-tiny", &mut value);
        let said = core::str::from_utf8(&value[..n]).expect("the row is text");
        assert_eq!(said, "whisper-tiny REFUSED");

        // A binding whose model no registry entry carries names a model this
        // device does not hold.
        let verdict = role_default_verdict(&reg, Some("piper-en-low"));
        assert_eq!(verdict, RoleDefaultVerdict::NotInRegistry);
        let n = write_role_default_value(verdict, "piper-en-low", &mut value);
        let said = core::str::from_utf8(&value[..n]).expect("the row is text");
        assert_eq!(said, "piper-en-low NOT IN REGISTRY");

        // An unselected role claims nothing.
        assert_eq!(
            role_default_verdict(&reg, None),
            RoleDefaultVerdict::NotSelected
        );
        assert_eq!(
            role_default_verdict(&reg, Some("")),
            RoleDefaultVerdict::NotSelected
        );
        let n = write_role_default_value(RoleDefaultVerdict::NotSelected, "", &mut value);
        assert_eq!(&value[..n], &b"Not selected"[..]);

        // The stage that makes a default unusable is the one the chip does not
        // celebrate.
        assert!(ModelLifecycleStage::Absent.is_unusable_default());
        assert!(ModelLifecycleStage::Mismatched.is_unusable_default());
        assert!(ModelLifecycleStage::Refused.is_unusable_default());
        assert!(!ModelLifecycleStage::Installed.is_unusable_default());
        assert!(!ModelLifecycleStage::Ready.is_unusable_default());
        assert!(!ModelLifecycleStage::Downloaded.is_unusable_default());
    }

    #[test]
    fn provider_readiness_separates_local_native_from_byok_credentials() {
        let local_ready = evaluate_provider_readiness(
            ProviderExecutionKind::LocalNative,
            Some(ModelLifecycleStage::Ready),
            ByokCredentialState::Unconfigured,
            false,
        );
        assert!(local_ready.ready);
        assert_eq!(local_ready.label, "LOCAL READY");

        let local_unloaded = evaluate_provider_readiness(
            ProviderExecutionKind::LocalNative,
            Some(ModelLifecycleStage::Installed),
            ByokCredentialState::Ready,
            true,
        );
        assert!(!local_unloaded.ready);
        assert_eq!(local_unloaded.label, "LOCAL NOT LOADED");

        let byok_no_endpoint = evaluate_provider_readiness(
            ProviderExecutionKind::ByokRemote,
            Some(ModelLifecycleStage::Ready),
            ByokCredentialState::Ready,
            false,
        );
        assert!(!byok_no_endpoint.ready);
        assert_eq!(byok_no_endpoint.label, "BYOK NO ENDPOINT");

        let byok_ready = evaluate_provider_readiness(
            ProviderExecutionKind::ByokRemote,
            None,
            ByokCredentialState::Ready,
            true,
        );
        assert!(byok_ready.ready);
        assert_eq!(byok_ready.label, "BYOK READY");
    }

    #[test]
    fn parse_model_role_defaults_accepts_valid_mrdf_and_rejects_corrupt_bytes() {
        // Bind a model the published catalogue actually names; a preset
        // bound to identifiers no catalogue holds would parse cleanly and
        // still describe nothing on any device.
        let mut provisioned = interos_std::companion::ModelRegistryDefaults::new();
        provisioned.set_binding(
            interos_std::companion::ModelRole::TextEmbedding,
            b"embeddinggemma-2-q4kxl",
            0,
            false,
        );
        let mut wire = [0u8; 256];
        let len = provisioned.serialize(&mut wire).expect("serialize mrdf");
        let (parsed, ok) = parse_model_role_defaults(&wire[..len]);
        assert!(ok);
        assert_eq!(
            parsed
                .get_binding(interos_std::companion::ModelRole::TextEmbedding)
                .map(|b| b.model_id_str()),
            Some("embeddinggemma-2-q4kxl")
        );

        let (bad, bad_ok) = parse_model_role_defaults(b"NOPE");
        assert!(!bad_ok);
        assert!(bad
            .get_binding(interos_std::companion::ModelRole::TextGeneration)
            .is_none());
    }

    #[test]
    fn a_role_binds_a_provider_to_the_catalogue_model_and_not_to_the_model_name() {
        let raw = b"interos-model-registry\t2\n\
            embeddinggemma-300m\tinstalled\tadmitted\tembedding\t1024\t1111\t/data/models/embed.gguf\t\n\
            qwen-0.5b\tinstalled\tadmitted\tgenerative-text\t2048\t2222\t/data/models/qwen.gguf\t\n";
        let mut reg = ModelRegistry::parse(raw);
        assert_eq!(
            reg.stage_for_role(ModelRole::Embedding),
            Some(ModelLifecycleStage::Installed)
        );
        assert_eq!(
            reg.stage_for_role(ModelRole::GenerativeText),
            Some(ModelLifecycleStage::Installed)
        );
        reg.apply_verb_outcome(crate::model_client::Verb::Load, Some("qwen-0.5b"), true);
        assert_eq!(
            reg.stage_for_role(ModelRole::GenerativeText),
            Some(ModelLifecycleStage::Ready)
        );
        assert_eq!(
            reg.stage_for_role(ModelRole::Embedding),
            Some(ModelLifecycleStage::Installed)
        );
    }

    #[test]
    fn a_provider_is_not_bound_to_a_model_the_catalogue_gave_another_role() {
        // WHY this matters: the old binding matched a model whose name held
        // "embedding", so a planning model called "embedding-planner" would
        // have been reported as the embedding provider's model. The catalogue
        // states the role, and the role is the binding.
        let raw = b"interos-model-registry\t2\n\
            embedding-planner\tinstalled\tadmitted\tplanning\t1024\t1111\t/data/models/planner.gguf\t\n\
            real-embedder\tabsent\tadmitted\tembedding\t2048\t2222\t/data/models/embedder.gguf\t\n";
        let reg = ModelRegistry::parse(raw);
        assert_eq!(
            reg.stage_for_role(ModelRole::Embedding),
            Some(ModelLifecycleStage::Absent)
        );
        assert_eq!(
            reg.stage_for_role(ModelRole::Planning),
            Some(ModelLifecycleStage::Installed)
        );
    }

    #[test]
    fn a_role_with_several_models_reports_the_best_state_any_of_them_reached() {
        // WHY this matters: a catalogue may hold several quantisations of the
        // same job, and the badge must not say "absent" because the first
        // entry in the record is a file the device did not publish.
        let raw = b"interos-model-registry\t2\n\
            embed-q4\tabsent\tadmitted\tembedding\t1024\t1111\t/data/models/embed-q4.gguf\t\n\
            embed-q8\tinstalled\tadmitted\tembedding\t2048\t2222\t/data/models/embed-q8.gguf\t\n";
        let reg = ModelRegistry::parse(raw);
        assert_eq!(
            reg.stage_for_role(ModelRole::Embedding),
            Some(ModelLifecycleStage::Installed)
        );
    }

    #[test]
    fn a_role_the_catalogue_names_no_model_for_has_no_state() {
        // WHY this matters: a model nobody published leaves the role with
        // nothing to report, and a reader that answered "absent" would be
        // reporting a model the catalogue never named.
        let reg = ModelRegistry::parse(RECORD);
        assert_eq!(reg.stage_for_role(ModelRole::SpeechRecognition), None);
    }

    #[test]
    fn failed_verb_outcome_preserves_state_and_non_installed_refresh_clears_residency() {
        let raw = b"interos-model-registry\t2\n\
            alpha\tinstalled\tadmitted\tgenerative-text\t1024\t1111\t/data/models/alpha.gguf\t\n";
        let mut reg = ModelRegistry::parse(raw);

        // Failed Load must NOT mark the model as Ready.
        reg.apply_verb_outcome(crate::model_client::Verb::Load, Some("alpha"), false);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Installed);

        // A successful uninstall answer is not an observation. The model stays
        // installed until a refreshed registry reports its removal.
        reg.apply_verb_outcome(crate::model_client::Verb::Uninstall, Some("alpha"), true);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Installed);

        // Successful Load followed by failed Unload keeps Ready.
        reg.apply_verb_outcome(crate::model_client::Verb::Load, Some("alpha"), true);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Ready);
        reg.apply_verb_outcome(crate::model_client::Verb::Unload, Some("alpha"), false);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Ready);

        // Refreshing when device reports Mismatched must drop Ready residency.
        let mismatched = ModelRegistry::parse(
            b"interos-model-registry\t2\n\
            alpha\tmismatched\tadmitted\tgenerative-text\t1024\t1111\t/data/models/alpha.gguf\tbad hash\n",
        );
        reg.refresh_preserving_residency(mismatched);
        assert_eq!(reg.stage_at(0), ModelLifecycleStage::Mismatched);
    }
}
