// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The device's own model registry, read by this app.
//!
//! WHY this app reads a record instead of probing directories: a directory
//! listing says which files are on the device and nothing else. It cannot say
//! whether the file the user sees is the file the platform published, whether
//! the platform will run it, or why it will not. The storage service writes
//! that record -- the catalogue the platform published, compared against the
//! bytes the device actually holds -- and this app reads it, so the screen can
//! say "installed, with these bytes" or "refused, for this reason" instead of
//! counting files.
//!
//! Strictly `#![no_std]`, zero heap allocation: every buffer is a fixed
//! window, and a record that does not fit is refused rather than truncated.

/// Where the storage service publishes the device's model registry.
pub const PATH_REGISTRY_STATE: &str = "/data/models/registry.state";

/// How many models the record may name.
pub const MAX_MODELS: usize = 16;

/// Longest model identifier.
pub const MAX_ID_LEN: usize = 40;

/// Longest refusal reason.
pub const MAX_REASON_LEN: usize = 320;

/// The widest record this reader takes.
pub const MAX_RECORD_BYTES: usize = 4096;

/// The header the record starts with.
pub const RECORD_HEADER: &[u8] = b"interos-model-registry\t1";

/// What the device found for one model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistryState {
    /// The catalogue names it; this device does not hold it.
    Absent,
    /// This device holds the exact bytes the catalogue described.
    Installed,
    /// This device holds a file at that path whose bytes are not the described ones.
    Mismatched,
    /// The platform will not run this model however many bytes are here.
    Refused,
    /// This device holds a file at that path with the catalogue's length, but
    /// the bytes have not been hashed yet.
    ///
    /// WHY this is not "installed": a file of the right length is not the file
    /// the catalogue described, and the platform keeps no digest for a payload
    /// whose bytes live on the device.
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

/// The device's model registry as this app read it.
#[derive(Clone, Copy)]
pub struct ModelRegistry {
    /// The outcome of the read.
    pub status: RegistryStatus,
    /// The models the record names.
    pub models: [RegistryModel; MAX_MODELS],
    /// How many of `models` are filled.
    pub count: usize,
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
                size_bytes: 0,
                reason: [0; MAX_REASON_LEN],
                reason_len: 0,
            }; MAX_MODELS],
            count: 0,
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
            let size = fields.next().and_then(parse_u64).unwrap_or(0);
            let _digest = fields.next();
            let _path = fields.next();
            let reason = fields.next().unwrap_or(b"");
            if registry.count >= MAX_MODELS {
                break;
            }
            let mut model = RegistryModel {
                id: [0; MAX_ID_LEN],
                id_len: 0,
                state,
                admission,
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

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &[u8] = b"interos-model-registry\t1\n\
        one\tinstalled\tadmitted\t333590944\tb5ce9d77\t/storage/models/one.gguf\t\n\
        two\trefused\trefused\t59235648\t586f2460\t/storage/models/two.gguf\tthe graph is unwalkable\n";

    #[test]
    fn the_record_is_read_model_by_model() {
        let registry = ModelRegistry::parse(RECORD);
        assert_eq!(registry.status, RegistryStatus::Listed);
        assert_eq!(registry.count, 2);
        assert_eq!(registry.models[0].id_str(), "one");
        assert_eq!(registry.models[0].state, RegistryState::Installed);
        assert_eq!(registry.models[0].admission, Admission::Admitted);
        assert_eq!(registry.models[0].size_bytes, 333590944);
        assert_eq!(registry.models[0].reason_str(), "");
        assert_eq!(registry.models[1].state, RegistryState::Refused);
        assert_eq!(registry.models[1].admission, Admission::Refused);
        assert_eq!(registry.models[1].reason_str(), "the graph is unwalkable");
    }

    #[test]
    fn a_record_in_another_shape_is_refused_rather_than_read() {
        let registry = ModelRegistry::parse(b"something else\none\tinstalled\n");
        assert_eq!(registry.status, RegistryStatus::Refused);
        assert_eq!(registry.count, 0);
    }

    #[test]
    fn a_record_that_names_no_model_is_empty_and_not_listed() {
        let registry = ModelRegistry::parse(b"interos-model-registry\t1\n");
        assert_eq!(registry.status, RegistryStatus::Empty);
        assert_eq!(registry.count, 0);
    }

    #[test]
    fn a_line_whose_state_is_not_a_state_is_skipped() {
        let registry = ModelRegistry::parse(
            b"interos-model-registry\t1\none\tinstalled\tadmitted\t1\td\t/p\t\ntwo\tinvented\tadmitted\t2\td\t/p\t\n");
        assert_eq!(registry.count, 1);
        assert_eq!(registry.models[0].id_str(), "one");
    }
}
