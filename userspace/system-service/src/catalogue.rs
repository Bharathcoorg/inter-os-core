// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The device's model catalogue: what the platform published, and what this
//! device actually holds.
//!
//! WHY this module exists: the catalogue the platform ships says which models
//! exist and whether this platform may run them. The device says which of them
//! it holds, and whether the bytes it holds are the bytes the catalogue
//! described. Those are two different questions, and a screen that answers one
//! of them with the other is the exact failure the platform truth contract
//! exists to prevent.
//!
//! WHY the catalogue is read as data and not compiled in: the catalogue
//! describes files. A file's size, digest and identity are facts about the
//! file, and the device has to compare what it holds against the same
//! description the host authored -- a second copy of that description, written
//! by hand in the reader, is free to drift from the depot it describes.
//!
//! Strictly `#![no_std]`, zero heap allocation: every buffer here is a fixed
//! window, and a field that does not fit its window is refused rather than
//! truncated, because a truncated digest reads like a digest.

use crate::artifact_lifecycle;
use interos_std as std;

/// The catalogue the platform published, read by the device as a file.
pub const PATH_CATALOGUE: &str = "/system/models/registry.json";

/// The device's own record of what it holds, in the form the host reads back.
pub const PATH_REGISTRY_STATE: &str = "/data/models/registry.state";

/// How many models the catalogue may hold.
pub const MAX_MODELS: usize = 32;
/// Longest identifier.
pub const MAX_ID_LEN: usize = 40;
/// Longest display name.
pub const MAX_NAME_LEN: usize = 72;
/// Longest format name.
pub const MAX_FORMAT_LEN: usize = 16;
/// Longest architecture name.
pub const MAX_ARCH_LEN: usize = 32;
/// Longest quantization name.
pub const MAX_QUANT_LEN: usize = 16;
/// Longest modality name.
pub const MAX_MODALITY_LEN: usize = 16;
/// Longest publisher name.
pub const MAX_PUBLISHER_LEN: usize = 48;
/// Longest license name.
pub const MAX_LICENSE_LEN: usize = 32;
/// Longest device path.
pub const MAX_PATH_LEN: usize = 96;
/// Longest refusal reason.
///
/// WHY this window is wider than a screen line: the reason is the platform's
/// own sentence about why a model will not run, and a reason cut in half
/// stops saying what it was for. The window is a bound on the field, not a
/// bound on the sentence.
pub const MAX_REASON_LEN: usize = 320;
/// The widest catalogue the reader takes.
///
/// WHY the window is 16 KiB and not 8: the bound exists so a corrupt or hostile
/// file cannot make the service hold an unbounded buffer, not to forbid a
/// catalogue the platform actually publishes. Seven models with a measured
/// provenance sentence each runs past 8 KiB, and a reader that refused the
/// whole file at that point would report no catalogue at all rather than the
/// seven models it holds.
pub const MAX_CATALOGUE_BYTES: usize = 16384;
/// The widest registry record the reader writes.
pub const MAX_STATE_BYTES: usize = 8192;

/// The platform may run this model.
pub const ADMISSION_ADMITTED: u8 = 0;
/// The platform will not run this model, and says why.
pub const ADMISSION_REFUSED: u8 = 1;
/// The file may be installed and listed, but the platform cannot use it yet.
pub const ADMISSION_ARTIFACT_ONLY: u8 = 2;

/// The catalogue names it; this device does not hold it.
pub const STATE_ABSENT: u8 = 0;
/// The current kernel publication has the exact bytes the catalogue described.
pub const STATE_INSTALLED: u8 = 1;
/// The ordinary file or published generation at that path is not the one the
/// catalogue described.
pub const STATE_MISMATCHED: u8 = 2;
/// The platform will not run this model however many bytes are here.
pub const STATE_REFUSED: u8 = 3;
/// This device holds an ordinary file at the catalogue's path whose length
/// matches, but it has no current kernel publication.
///
/// WHY this is its own state and not "installed": a file of the right length
/// is not the file the catalogue described, and an ordinary file has no
/// descriptor-bound publication identity. Saying "installed" without that
/// identity would be a claim the platform cannot make, and saying
/// "mismatched" would be a claim it has not earned either.
pub const STATE_PRESENT: u8 = 4;

/// The model role the catalogue's `role` field names.
///
/// WHY the roles are the platform's own numbers: a role is how the platform
/// binds a model to a job, and the binding lives in the SDK's role table. A
/// catalogue that named its roles in prose would need a second table to be
/// translated by, and that table would be another place for the truth to drift.
pub const ROLE_EMBEDDING: u8 = 1;
/// A text generation model.
pub const ROLE_GENERATIVE_TEXT: u8 = 2;
/// A speech recognition model.
pub const ROLE_SPEECH_RECOGNITION: u8 = 3;
/// A speech synthesis model.
pub const ROLE_SPEECH_SYNTHESIS: u8 = 4;
/// A vision model.
pub const ROLE_VISION: u8 = 5;
/// A planning model.
pub const ROLE_PLANNING: u8 = 6;

/// One model as the catalogue describes it.
#[derive(Clone, Copy)]
pub struct ModelEntry {
    /// The catalogue's own identifier for this model.
    pub id: [u8; MAX_ID_LEN],
    /// How much of `id` is text.
    pub id_len: u16,
    /// The name the catalogue shows.
    pub display_name: [u8; MAX_NAME_LEN],
    /// How much of `display_name` is text.
    pub display_name_len: u16,
    /// The file format the bytes are in.
    pub format: [u8; MAX_FORMAT_LEN],
    /// How much of `format` is text.
    pub format_len: u16,
    /// The architecture the file's own header declares.
    pub architecture: [u8; MAX_ARCH_LEN],
    /// How much of `architecture` is text.
    pub architecture_len: u16,
    /// The quantization the file's own header declares.
    pub quantization: [u8; MAX_QUANT_LEN],
    /// How much of `quantization` is text.
    pub quantization_len: u16,
    /// The digest the catalogue states for these bytes.
    pub digest: [u8; 32],
    /// The byte count the catalogue states for these bytes.
    pub size_bytes: u64,
    /// The job this model is for.
    pub role: u8,
    /// The modality the model takes and gives.
    pub modality: [u8; MAX_MODALITY_LEN],
    /// How much of `modality` is text.
    pub modality_len: u16,
    /// The context window the catalogue states.
    pub context_limit: u32,
    /// The vector width the catalogue states.
    pub output_dimension: u32,
    /// The memory the catalogue says the model needs.
    pub minimum_memory_mb: u32,
    /// Who published the model.
    pub publisher: [u8; MAX_PUBLISHER_LEN],
    /// How much of `publisher` is text.
    pub publisher_len: u16,
    /// The license the catalogue states.
    pub license: [u8; MAX_LICENSE_LEN],
    /// How much of `license` is text.
    pub license_len: u16,
    /// Where the file belongs on the device.
    pub device_path: [u8; MAX_PATH_LEN],
    /// How much of `device_path` is text.
    pub device_path_len: u16,
    /// What the platform decided about running this model.
    pub admission: u8,
    /// Why the platform decided that, in its own words.
    pub refusal_reason: [u8; MAX_REASON_LEN],
    /// How much of `refusal_reason` is text.
    pub refusal_reason_len: u16,
    /// What this device found for the model.
    pub state: u8,
}

impl ModelEntry {
    /// An empty entry: no text, no digest, absent.
    pub const EMPTY: ModelEntry = ModelEntry {
        id: [0; MAX_ID_LEN],
        id_len: 0,
        display_name: [0; MAX_NAME_LEN],
        display_name_len: 0,
        format: [0; MAX_FORMAT_LEN],
        format_len: 0,
        architecture: [0; MAX_ARCH_LEN],
        architecture_len: 0,
        quantization: [0; MAX_QUANT_LEN],
        quantization_len: 0,
        digest: [0; 32],
        size_bytes: 0,
        role: 0,
        modality: [0; MAX_MODALITY_LEN],
        modality_len: 0,
        context_limit: 0,
        output_dimension: 0,
        minimum_memory_mb: 0,
        publisher: [0; MAX_PUBLISHER_LEN],
        publisher_len: 0,
        license: [0; MAX_LICENSE_LEN],
        license_len: 0,
        device_path: [0; MAX_PATH_LEN],
        device_path_len: 0,
        admission: ADMISSION_ADMITTED,
        refusal_reason: [0; MAX_REASON_LEN],
        refusal_reason_len: 0,
        state: STATE_ABSENT,
    };

    /// The identifier as text.
    pub fn id_str(&self) -> &str {
        core::str::from_utf8(&self.id[..self.id_len as usize]).unwrap_or("")
    }

    /// The display name as text.
    pub fn display_name_str(&self) -> &str {
        core::str::from_utf8(&self.display_name[..self.display_name_len as usize]).unwrap_or("")
    }

    /// The architecture as text.
    pub fn architecture_str(&self) -> &str {
        core::str::from_utf8(&self.architecture[..self.architecture_len as usize]).unwrap_or("")
    }

    /// The device path as text.
    pub fn device_path_str(&self) -> &str {
        core::str::from_utf8(&self.device_path[..self.device_path_len as usize]).unwrap_or("")
    }

    /// The refusal reason as text.
    pub fn refusal_reason_str(&self) -> &str {
        core::str::from_utf8(&self.refusal_reason[..self.refusal_reason_len as usize]).unwrap_or("")
    }
}

/// The state this device found for the model at `entry.device_path`.
///
/// WHY the publication identity is compared and not just the size: a file of
/// the right length that is not the file the catalogue described would report
/// itself installed, and the first symptom would be a model that answers with
/// numbers nobody published. The kernel's descriptor-bound digest is the
/// comparison that says "these are the bytes in this publication".
///
/// WHY an ordinary file is "present" and not "installed": it has no kernel
/// publication identity, even when its path and length are the catalogue's.
/// The storage service may stage and publish it, but until that transaction
/// completes, the honest word is "present".
fn observe(entry: &mut ModelEntry) {
    // WHY a refused model stays refused without a stat: the platform's
    // decision was made from the file's own geometry, and a device that holds
    // those bytes does not become able to run them.
    if entry.admission == ADMISSION_REFUSED {
        entry.state = STATE_REFUSED;
        return;
    }
    let path = entry.device_path_str();
    if path.is_empty() {
        entry.state = STATE_ABSENT;
        return;
    }
    // WHY the descriptor-bound identity comes first: an ordinary file can be
    // made to look like the catalogue's bytes, while a published generation
    // carries the digest and generation the kernel measured. The catalogue's
    // installed state therefore means a current kernel publication, not merely
    // a path whose stat record happens to name the expected digest.
    if let Some(published) = artifact_lifecycle::observe_published(path) {
        if published.size == entry.size_bytes && published.payload_id == entry.digest {
            entry.state = STATE_INSTALLED;
        } else {
            entry.state = STATE_MISMATCHED;
            set_reason(
                entry,
                "the published model artifact is not the one the catalogue described.",
            );
        }
        return;
    }
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    let observed = match std::fs_stat(path, &mut stat_buf) {
        Ok(_) => std::FileStatRecord::parse(&stat_buf),
        Err(_) => None,
    };
    match observed {
        Some(record) if record.size == entry.size_bytes && record.sha256 == entry.digest => {
            // The path's stat record names the catalogue digest, but the
            // descriptor-bound publication identity could not be read. A
            // publication-backed registry does not call that installed.
            entry.state = STATE_PRESENT;
            set_reason(
                entry,
                "the file has the catalogue's digest, but its kernel publication identity could not be read.",
            );
        }
        Some(record) if record.size == entry.size_bytes && record.sha256 == [0u8; 32] => {
            entry.state = STATE_PRESENT;
            set_reason(
                entry,
                "the file is on the device with the catalogue's length, but it has no \
                 current kernel publication; install it to publish and verify these bytes.",
            );
        }
        Some(record) => {
            entry.state = STATE_MISMATCHED;
            set_reason(
                entry,
                if record.size != entry.size_bytes {
                    "the file on the device is not the catalogue's length."
                } else {
                    "the file on the device hashes to something the catalogue did not describe."
                },
            );
        }
        None => {
            entry.state = STATE_ABSENT;
        }
    }
}

/// Reads the state the device's published registry record gives one model.
///
/// WHY the record is read rather than reconstructed: the storage service owns
/// the comparison between the catalogue and the kernel publications. A second
/// comparison in the requester could race the record it is meant to observe.
pub fn registry_state_for(model_id: &str) -> Option<u8> {
    if model_id.is_empty() {
        return None;
    }
    let fd = std::fs_open(PATH_REGISTRY_STATE, std::FS_READ).ok()?;
    let mut buf = [0u8; MAX_STATE_BYTES];
    // WHY the read result is folded in instead of returned early: a read
    // error that returns with the descriptor still open leaks it, and this
    // reader is called in a poll loop that can ask hundreds of times.
    let read = std::fs_read(fd, &mut buf).unwrap_or(0);
    let _ = std::fs_close(fd);
    if read == 0 || read > MAX_STATE_BYTES {
        return None;
    }
    for line in buf[..read].split(|byte| *byte == b'\n') {
        let mut fields = line.split(|byte| *byte == b'\t');
        let Some(id) = fields.next() else { continue };
        let Some(state) = fields.next() else { continue };
        if id == model_id.as_bytes() {
            return match state {
                b"absent" => Some(STATE_ABSENT),
                b"installed" => Some(STATE_INSTALLED),
                b"mismatched" => Some(STATE_MISMATCHED),
                b"refused" => Some(STATE_REFUSED),
                b"present" => Some(STATE_PRESENT),
                _ => None,
            };
        }
    }
    None
}

/// Writes a reason into an entry, keeping the catalogue's own wording when
/// there is one.
///
/// WHY the reason buffer is reused for what this device found: the registry
/// record has one column for the platform's words, and a model that is
/// present but not yet hashed needs a sentence in it just as much as a model
/// the platform refuses.
pub fn set_reason(entry: &mut ModelEntry, reason: &str) {
    let bytes = reason.as_bytes();
    let len = bytes.len().min(MAX_REASON_LEN);
    entry.refusal_reason[..len].copy_from_slice(&bytes[..len]);
    entry.refusal_reason_len = len as u16;
}

/// Reads the catalogue from the device and parses it.
///
/// WHY the file's size is checked before it is read: a catalogue wider than
/// the reader's window would be read partially, and a partially read
/// catalogue is a catalogue whose last entry is missing -- which reads exactly
/// like a catalogue that does not list that model.
pub fn load(entries: &mut [ModelEntry]) -> usize {
    load_with_drops(entries).0
}

/// Reads the catalogue and reports how many entries it could not read.
///
/// WHY the dropped count travels with the read: a catalogue the device read
/// three quarters of is a catalogue whose missing quarter is invisible, and a
/// model that is not on the list is a model the screen cannot say is absent.
pub fn load_with_drops(entries: &mut [ModelEntry]) -> (usize, usize) {
    for entry in entries.iter_mut() {
        *entry = ModelEntry::EMPTY;
    }
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    let size = match std::fs_stat(PATH_CATALOGUE, &mut stat_buf) {
        Ok(_) => std::FileStatRecord::parse(&stat_buf).map(|record| record.size),
        Err(_) => None,
    };
    let size = match size {
        Some(size) => size,
        None => return (0, 0),
    };
    if size == 0 || size > MAX_CATALOGUE_BYTES as u64 {
        return (0, 0);
    }
    let fd = match std::fs_open(PATH_CATALOGUE, std::FS_READ) {
        Ok(fd) => fd,
        Err(_) => return (0, 0),
    };
    let mut buf = [0u8; MAX_CATALOGUE_BYTES];
    let read = match std::fs_read(fd, &mut buf) {
        Ok(read) => read,
        Err(_) => {
            let _ = std::fs_close(fd);
            return (0, 0);
        }
    };
    let _ = std::fs_close(fd);
    if read == 0 || read > MAX_CATALOGUE_BYTES {
        return (0, 0);
    }
    parse_with_drops(&buf[..read], entries)
}

/// Reads the catalogue and asks the device what it holds, for each model.
pub fn load_and_observe(entries: &mut [ModelEntry]) -> usize {
    load_and_observe_with_drops(entries).0
}

/// Reads the catalogue, observes each entry, and reports how many entries
/// could not be read -- the same pair `load_with_drops` reports, carried
/// through observation so a rendered record can state the count honestly.
pub fn load_and_observe_with_drops(entries: &mut [ModelEntry]) -> (usize, usize) {
    let (count, dropped) = load_with_drops(entries);
    for entry in entries[..count].iter_mut() {
        observe(entry);
    }
    (count, dropped)
}

/// The word the registry record uses for a state.
pub fn state_word(state: u8) -> &'static [u8] {
    match state {
        STATE_INSTALLED => b"installed",
        STATE_MISMATCHED => b"mismatched",
        STATE_REFUSED => b"refused",
        STATE_PRESENT => b"present",
        _ => b"absent",
    }
}

/// The word the registry record uses for an admission.
pub fn admission_word(admission: u8) -> &'static [u8] {
    match admission {
        ADMISSION_REFUSED => b"refused",
        ADMISSION_ARTIFACT_ONLY => b"artifact-only",
        _ => b"admitted",
    }
}

/// The word the registry record uses for a model role.
///
/// WHY the record carries the role: a role is how the platform binds a model
/// to a job, and the catalogue is where the platform says which model does
/// which job. A reader that had to recover the job from the model's name
/// would be inventing the binding it claims to report, and a name that says
/// "embedding" is not the same statement as the catalogue's role.
pub fn role_word(role: u8) -> &'static [u8] {
    match role {
        ROLE_EMBEDDING => b"embedding",
        ROLE_GENERATIVE_TEXT => b"generative-text",
        ROLE_SPEECH_RECOGNITION => b"speech-recognition",
        ROLE_SPEECH_SYNTHESIS => b"speech-synthesis",
        ROLE_VISION => b"vision",
        ROLE_PLANNING => b"planning",
        _ => b"unspecified",
    }
}

/// Renders the device's registry record.
///
/// WHY the record is tab-separated lines and not JSON: this file is read by a
/// host tool over a character channel, and a field that held a tab would make
/// the line ambiguous. The catalogue's own fields never contain one, and a
/// field that would is dropped rather than escaped into something the reader
/// on the other side would have to decode.
///
/// WHY the record carries the model's role: the record says which job each
/// model does, so a reader that binds a provider to a model does so from the
/// catalogue's own binding instead of guessing it from the model's name. The
/// columns are the identifier, the state, the admission, the role, the byte
/// count, the digest, the device path and the platform's reason.
pub fn render_state(
    entries: &[ModelEntry],
    count: usize,
    dropped: usize,
    buf: &mut [u8],
) -> usize {
    render_state_counted(entries, count, dropped, buf).0
}

/// Renders the record and reports how many entries it actually wrote.
///
/// WHY the count is reported: a record that does not fit is cut, and a caller
/// that said "the catalogue holds N models" while the record holds fewer would
/// claim a completeness the record does not have.
pub fn render_state_counted(
    entries: &[ModelEntry],
    count: usize,
    dropped: usize,
    buf: &mut [u8],
) -> (usize, usize) {
    let mut at = 0usize;
    let mut written = 0usize;
    // WHY the record carries a version: the columns are positional, and a
    // reader that met an older record would put a role where a size belongs.
    // The version says which shape the record is in, so a reader that does not
    // know it refuses the record instead of misreading it.
    //
    // WHY the header also carries the dropped count, after the version: a
    // record whose rows are a strict subset of the catalogue reads exactly
    // like a catalogue that never named the missing models, and the screen
    // would report them absent when the truth is that this device could not
    // read them. The count rides in the header so the row columns -- the
    // thing the version guards -- are unchanged, and a reader that knows
    // only the version still parses every row and simply never reports the
    // count.
    let prefix = b"interos-model-registry\t2\t";
    let mut digits = [0u8; 20];
    let mut digits_len = 0usize;
    let mut rest = dropped;
    if rest == 0 {
        digits[0] = b'0';
        digits_len = 1;
    }
    while rest > 0 {
        digits[digits_len] = b'0' + (rest % 10) as u8;
        digits_len += 1;
        rest /= 10;
    }
    digits[..digits_len].reverse();
    let header_len = prefix.len() + digits_len + 1;
    if at + header_len > buf.len() {
        return (0, 0);
    }
    buf[at..at + prefix.len()].copy_from_slice(prefix);
    at += prefix.len();
    buf[at..at + digits_len].copy_from_slice(&digits[..digits_len]);
    at += digits_len;
    buf[at] = b'\n';
    at += 1;

    for entry in entries.iter().take(count) {
        let mut line = [0u8; 768];
        let mut len = 0usize;
        let mut push = |bytes: &[u8], len: &mut usize| {
            if *len + bytes.len() + 1 <= line.len() {
                line[*len..*len + bytes.len()].copy_from_slice(bytes);
                *len += bytes.len();
                line[*len] = b'\t';
                *len += 1;
            }
        };
        push(entry.id_str().as_bytes(), &mut len);
        push(state_word(entry.state), &mut len);
        push(admission_word(entry.admission), &mut len);
        push(role_word(entry.role), &mut len);
        let mut number = [0u8; 24];
        let mut number_len = 0usize;
        let mut digits = entry.size_bytes;
        if digits == 0 {
            number[0] = b'0';
            number_len = 1;
        }
        while digits > 0 {
            let digit = (digits % 10) as u8;
            digits /= 10;
            if number_len < number.len() {
                number[number_len] = b'0' + digit;
                number_len += 1;
            }
        }
        // WHY the digits are reversed here: the number is written least
        // significant digit first while it is being taken apart, and a record
        // that read "433590944" would be a digest nobody can check.
        number[..number_len].reverse();
        push(&number[..number_len], &mut len);
        push(&hex_digest(&entry.digest), &mut len);
        push(entry.device_path_str().as_bytes(), &mut len);
        let reason = entry.refusal_reason_str().as_bytes();
        if reason.contains(&b'\t') || reason.contains(&b'\n') {
            push(b"", &mut len);
        } else {
            push(reason, &mut len);
        }
        if len == 0 {
            continue;
        }
        // The trailing tab becomes the line's newline.
        len -= 1;
        if at + len + 1 > buf.len() {
            break;
        }
        buf[at..at + len].copy_from_slice(&line[..len]);
        at += len;
        buf[at] = b'\n';
        at += 1;
        written += 1;
    }
    (at, written)
}

/// The digest as lower-case hex.
fn hex_digest(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[(byte >> 4) as usize];
        out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

/// Writes the device's registry record so the host and the apps can read it.
///
/// WHY the record is written by the service that holds the files and not by
/// the service that answers questions about them: the storage service is the
/// one that holds filesystem write authority over the model namespace, and an
/// inference service given write authority over the filesystem to publish a
/// list would hold far more than the list needs.
///
/// WHY the return value is the pair of counts: a caller that prints "the
/// registry is up to date" needs to know whether there was anything to be up
/// to date about, and how many entries of the catalogue this device could not
/// read.
pub fn publish_state(entries: &mut [ModelEntry]) -> (usize, usize) {
    let (count, dropped) = load_with_drops(entries);
    if count == 0 {
        return (0, dropped);
    }
    for entry in entries[..count].iter_mut() {
        observe(entry);
    }
    let mut buf = [0u8; MAX_STATE_BYTES];
    let (len, written) = render_state_counted(entries, count, dropped, &mut buf);
    if len == 0 {
        return (0, dropped);
    }
    let fd = match std::fs_open(PATH_REGISTRY_STATE, std::FS_WRITE) {
        Ok(fd) => fd,
        Err(_) => return (0, dropped),
    };
    let written_bytes = match std::fs_write(fd, &buf[..len]) {
        Ok(written) => written,
        Err(_) => {
            let _ = std::fs_close(fd);
            return (0, dropped);
        }
    };
    let _ = std::fs_fsync(fd);
    let _ = std::fs_close(fd);
    if written_bytes == len {
        // WHY the count is the number the record holds: a record that did not
        // fit was cut, and reporting the catalogue's count would claim models
        // the record does not name.
        (written, dropped)
    } else {
        (0, dropped)
    }
}

// -----------------------------------------------------------------------------
// The catalogue reader
// -----------------------------------------------------------------------------

/// A cursor over the catalogue's bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    fn skip_space(&mut self) {
        while self.at < self.bytes.len()
            && matches!(self.bytes[self.at], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Reads a JSON string into `dst`.
    ///
    /// WHY an escape is refused rather than decoded: every field in the
    /// catalogue is plain text, and an escaped field is a field this reader
    /// does not understand. Reading it as the characters after the backslash
    /// would produce a name nobody published.
    fn string(&mut self, dst: &mut [u8]) -> Option<usize> {
        if self.peek()? != b'"' {
            return None;
        }
        let mut at = self.at + 1;
        let mut len = 0usize;
        while at < self.bytes.len() {
            let byte = self.bytes[at];
            if byte == b'\\' {
                return None;
            }
            if byte == b'"' {
                self.at = at + 1;
                return Some(len);
            }
            if len >= dst.len() {
                return None;
            }
            dst[len] = byte;
            len += 1;
            at += 1;
        }
        None
    }

    /// Reads a number.
    fn number(&mut self) -> Option<u64> {
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_digit() {
            self.at += 1;
        }
        if self.at == start {
            return None;
        }
        let mut value: u64 = 0;
        for byte in &self.bytes[start..self.at] {
            value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
        }
        Some(value)
    }

    /// Steps over a string without holding it.
    fn skip_string(&mut self) -> Option<()> {
        if self.peek()? != b'"' {
            return None;
        }
        let mut at = self.at + 1;
        while at < self.bytes.len() {
            let byte = self.bytes[at];
            if byte == b'\\' {
                return None;
            }
            if byte == b'"' {
                self.at = at + 1;
                return Some(());
            }
            at += 1;
        }
        None
    }

    /// Steps over a value this reader does not need to hold.
    fn skip_value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => self.skip_string(),
            b'{' | b'[' => self.skip_structure(),
            b't' | b'f' | b'n' => self.skip_literal(),
            _ => self.number().map(|_| ()),
        }
    }

    /// Steps over an object or an array, counting the brackets.
    fn skip_structure(&mut self) -> Option<()> {
        let mut depth = 0usize;
        let mut at = self.at;
        while at < self.bytes.len() {
            match self.bytes[at] {
                b'"' => {
                    at += 1;
                    while at < self.bytes.len() {
                        if self.bytes[at] == b'\\' {
                            return None;
                        }
                        if self.bytes[at] == b'"' {
                            break;
                        }
                        at += 1;
                    }
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        self.at = at + 1;
                        return Some(());
                    }
                }
                _ => {}
            }
            at += 1;
        }
        None
    }

    /// Steps over `true`, `false` or `null`.
    fn skip_literal(&mut self) -> Option<()> {
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_alphabetic() {
            self.at += 1;
        }
        if self.at == start {
            return None;
        }
        Some(())
    }
}

/// Copies a text field into a fixed window, refusing a field that does not fit.
///
/// WHY a refusal and not a cut: a truncated identifier is a different
/// identifier, and a registry that listed a model under a name it invented
/// would be a registry that lies about its own contents.
fn set_field(dst: &mut [u8], len: &mut u16, value: &[u8]) -> Option<()> {
    if value.len() > dst.len() {
        return None;
    }
    dst[..value.len()].copy_from_slice(value);
    *len = value.len() as u16;
    Some(())
}

/// The role the catalogue names.
fn role_from_name(name: &[u8]) -> u8 {
    match name {
        b"embedding" => ROLE_EMBEDDING,
        b"generative-text" => ROLE_GENERATIVE_TEXT,
        b"speech-recognition" => ROLE_SPEECH_RECOGNITION,
        b"speech-synthesis" => ROLE_SPEECH_SYNTHESIS,
        b"vision" => ROLE_VISION,
        b"planning" => ROLE_PLANNING,
        _ => 0,
    }
}

/// The admission the catalogue names.
fn admission_from_name(name: &[u8]) -> u8 {
    match name {
        b"admitted" => ADMISSION_ADMITTED,
        b"refused" => ADMISSION_REFUSED,
        b"artifact-only" => ADMISSION_ARTIFACT_ONLY,
        _ => ADMISSION_ADMITTED,
    }
}

/// Decodes a hex digest into bytes.
fn digest_from_hex(text: &[u8]) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for index in 0..32 {
        let high = hex_value(text[index * 2])?;
        let low = hex_value(text[index * 2 + 1])?;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

/// One hex digit's value.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parses the catalogue into entries.
///
/// WHY a field this reader does not know is ignored and a field it knows but
/// cannot fit refuses the entry: a catalogue that gains a field stays
/// readable, and a catalogue whose known field does not fit this reader's
/// window names a model this device cannot describe honestly.
pub fn parse(bytes: &[u8], entries: &mut [ModelEntry]) -> usize {
    parse_with_drops(bytes, entries).0
}

/// Parses the catalogue and reports how many entries it could not read.
///
/// WHY the count of dropped entries is returned rather than swallowed: a
/// catalogue the device read three quarters of is a catalogue whose missing
/// quarter is invisible, and a model that is not on the list is a model the
/// screen cannot say is absent.
pub fn parse_with_drops(bytes: &[u8], entries: &mut [ModelEntry]) -> (usize, usize) {
    let mut reader = Reader::new(bytes);
    let mut count = 0usize;
    let mut dropped = 0usize;

    // Find the models array.
    let mut found = false;
    while reader.at + 8 <= reader.bytes.len() {
        if reader.bytes[reader.at..].starts_with(b"\"models\"") {
            reader.at += 8;
            found = true;
            break;
        }
        reader.at += 1;
    }
    if !found {
        return (0, 0);
    }
    reader.skip_space();
    if reader.peek() != Some(b':') {
        return (0, 0);
    }
    reader.at += 1;
    reader.skip_space();
    if reader.peek() != Some(b'[') {
        return (0, 0);
    }
    reader.at += 1;

    loop {
        reader.skip_space();
        match reader.peek() {
            Some(b']') => break,
            Some(b'{') => {}
            _ => break,
        }
        let object_start = reader.at;
        let mut entry = ModelEntry::EMPTY;
        let mut key = [0u8; 48];
        let mut value = [0u8; 512];
        let mut refused = false;
        let mut at = reader.at + 1;
        loop {
            let mut member = Reader::new(&reader.bytes[at..]);
            member.skip_space();
            let key_len = match member.string(&mut key) {
                Some(len) => len,
                None => {
                    refused = true;
                    break;
                }
            };
            member.skip_space();
            if member.peek() != Some(b':') {
                refused = true;
                break;
            }
            member.at += 1;
            member.skip_space();
            let known = key_is_known(&key[..key_len]);
            let accepted = if known {
                match member.peek() {
                    Some(b'"') => match member.string(&mut value) {
                        Some(value_len) => apply_string(&mut entry, &key[..key_len], &value[..value_len]),
                        None => false,
                    },
                    _ => match member.number() {
                        Some(number) => apply_number(&mut entry, &key[..key_len], number),
                        None => false,
                    },
                }
            } else {
                // WHY an unknown field's value is stepped over rather than
                // refused: a catalogue that gains a field stays readable, and
                // the field it gained is not this reader's to understand.
                member.skip_value().is_some()
            };
            if !accepted {
                refused = true;
                break;
            }
            at += member.at;
            let mut after = Reader::new(&reader.bytes[at..]);
            after.skip_space();
            match after.peek() {
                Some(b',') => {
                    at += after.at + 1;
                    continue;
                }
                Some(b'}') => {
                    at += after.at + 1;
                    break;
                }
                _ => {
                    refused = true;
                    break;
                }
            }
        }
        if refused {
            // WHY the entry is dropped rather than the catalogue refused: one
            // unreadable entry is one model this device cannot describe, and
            // the models it can describe are still true.
            //
            // WHY the reader steps to the end of the object: a reader that
            // stopped where the refusal happened would find itself inside the
            // refused object, and every entry after it would look like part of
            // it.
            dropped += 1;
            reader.at = skip_object(reader.bytes, object_start).unwrap_or(reader.bytes.len());
        } else {
            if count < entries.len() {
                entries[count] = entry;
                count += 1;
            }
            reader.at = at.min(reader.bytes.len());
        }
        reader.skip_space();
        if reader.peek() == Some(b',') {
            reader.at += 1;
            continue;
        }
        if reader.peek() == Some(b']') {
            break;
        }
        break;
    }
    (count, dropped)
}

/// Whether the catalogue's key names a field this reader fills.
fn key_is_known(key: &[u8]) -> bool {
    matches!(
        key,
        b"id"
            | b"display_name"
            | b"format"
            | b"architecture"
            | b"quantization"
            | b"digest"
            | b"size_bytes"
            | b"role"
            | b"modality"
            | b"context_limit"
            | b"output_dimension"
            | b"minimum_memory_mb"
            | b"publisher"
            | b"license"
            | b"device_path"
            | b"admission"
            | b"refusal_reason"
    )
}

/// Steps over the end of the object that starts at `from`.
///
/// WHY the braces are counted and not just searched for: a refusal reason or
/// a name may hold a brace, and an object that ended at the first brace it
/// contained would be an object whose end the reader guessed.
fn skip_object(bytes: &[u8], from: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut at = from;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => {
                at += 1;
                while at < bytes.len() {
                    if bytes[at] == b'\\' {
                        return None;
                    }
                    if bytes[at] == b'"' {
                        break;
                    }
                    at += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Applies one string field to an entry.
fn apply_string(entry: &mut ModelEntry, key: &[u8], value: &[u8]) -> bool {
    match key {
        b"id" => set_field(&mut entry.id, &mut entry.id_len, value).is_some(),
        b"display_name" => {
            set_field(&mut entry.display_name, &mut entry.display_name_len, value).is_some()
        }
        b"format" => set_field(&mut entry.format, &mut entry.format_len, value).is_some(),
        b"architecture" => {
            set_field(&mut entry.architecture, &mut entry.architecture_len, value).is_some()
        }
        b"quantization" => {
            set_field(&mut entry.quantization, &mut entry.quantization_len, value).is_some()
        }
        b"digest" => match digest_from_hex(value) {
            Some(digest) => {
                entry.digest = digest;
                true
            }
            None => false,
        },
        b"role" => {
            entry.role = role_from_name(value);
            true
        }
        b"modality" => {
            set_field(&mut entry.modality, &mut entry.modality_len, value).is_some()
        }
        b"publisher" => {
            set_field(&mut entry.publisher, &mut entry.publisher_len, value).is_some()
        }
        b"license" => set_field(&mut entry.license, &mut entry.license_len, value).is_some(),
        b"device_path" => {
            set_field(&mut entry.device_path, &mut entry.device_path_len, value).is_some()
        }
        b"admission" => {
            entry.admission = admission_from_name(value);
            true
        }
        b"refusal_reason" => {
            set_field(&mut entry.refusal_reason, &mut entry.refusal_reason_len, value).is_some()
        }
        _ => true,
    }
}

/// Applies one number field to an entry.
fn apply_number(entry: &mut ModelEntry, key: &[u8], value: u64) -> bool {
    match key {
        b"size_bytes" => {
            entry.size_bytes = value;
            true
        }
        b"context_limit" => {
            entry.context_limit = value.min(u32::MAX as u64) as u32;
            true
        }
        b"output_dimension" => {
            entry.output_dimension = value.min(u32::MAX as u64) as u32;
            true
        }
        b"minimum_memory_mb" => {
            entry.minimum_memory_mb = value.min(u32::MAX as u64) as u32;
            true
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOGUE: &[u8] = br#"{"version":1,"models":[
        {"id":"one","display_name":"Model One","format":"gguf","architecture":"gemma-embedding",
         "digest":"b5ce9d77a3fc4b3b39ccb5643c36777911cc4eb46a66962eadfa3f5f60490d63",
         "size_bytes":333590944,"role":"embedding","device_path":"/storage/models/one.gguf",
         "admission":"admitted","refusal_reason":""},
        {"id":"two","display_name":"Model Two","format":"gguf","architecture":"gemma4-assistant",
         "digest":"586f2460b909008640981ec34060aa864e03c144fbabfb3173c4335087e4aae0",
         "size_bytes":59235648,"role":"generative-text","device_path":"/storage/models/two.gguf",
         "admission":"refused","refusal_reason":"the graph is unwalkable"}]}"#;

    #[test]
    fn catalogue_entries_are_read_in_full() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let count = parse(CATALOGUE, &mut entries);
        assert_eq!(count, 2);
        assert_eq!(entries[0].id_str(), "one");
        assert_eq!(entries[0].display_name_str(), "Model One");
        assert_eq!(entries[0].size_bytes, 333590944);
        assert_eq!(entries[0].role, ROLE_EMBEDDING);
        assert_eq!(entries[0].admission, ADMISSION_ADMITTED);
        assert_eq!(entries[0].architecture_str(), "gemma-embedding");
        assert_eq!(entries[0].digest[0], 0xb5);
        assert_eq!(entries[1].admission, ADMISSION_REFUSED);
        assert_eq!(entries[1].refusal_reason_str(), "the graph is unwalkable");
    }

    #[test]
    fn a_refused_model_stays_refused_whatever_the_device_holds() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let count = parse(CATALOGUE, &mut entries);
        assert_eq!(count, 2);
        observe(&mut entries[1]);
        assert_eq!(entries[1].state, STATE_REFUSED);
    }

    #[test]
    fn an_unknown_field_does_not_refuse_the_entry() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let count = parse(
            br#"{"models":[{"id":"one","future_field":{"nested":1},"size_bytes":7}]}"#,
            &mut entries,
        );
        assert_eq!(count, 1);
        assert_eq!(entries[0].size_bytes, 7);
    }

    #[test]
    fn a_digest_that_is_not_hex_refuses_the_entry() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let count = parse(
            br#"{"models":[{"id":"one","digest":"not-a-digest"},{"id":"two"}]}"#,
            &mut entries,
        );
        assert_eq!(count, 1);
        assert_eq!(entries[0].id_str(), "two");
    }

    #[test]
    fn a_long_refusal_reason_is_read_and_not_dropped() {
        /// The published catalogue's own sentence about the unwalkable graph.
        const REASON: &[u8] = b"The file's own header declares a 256-wide per-layer input and no \
output head, which the engine names as an unwalkable graph. This is not the published Gemma 4 \
E2B artifact, and the depot copies that carry the name embeddinggemma-2.gguf hold these same \
bytes.";
        let mut catalogue = [0u8; 1024];
        let prefix = b"{\"models\":[{\"id\":\"one\",\"admission\":\"refused\",\"refusal_reason\":\"";
        let suffix = b"\"}]}";
        let mut at = 0;
        catalogue[..prefix.len()].copy_from_slice(prefix);
        at += prefix.len();
        catalogue[at..at + REASON.len()].copy_from_slice(REASON);
        at += REASON.len();
        catalogue[at..at + suffix.len()].copy_from_slice(suffix);
        at += suffix.len();

        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let (count, dropped) = parse_with_drops(&catalogue[..at], &mut entries);
        assert_eq!(count, 1, "a long reason must not cost the device the model");
        assert_eq!(dropped, 0);
        assert_eq!(entries[0].refusal_reason_str().as_bytes(), REASON);
    }

    #[test]
    fn the_published_catalogue_parses_without_dropping_any_entry() {
        // WHY the real file and not a synthetic one: the reader's windows once
        // grew past the published catalogue's own two longest refusal reasons
        // (545 and 552 bytes against this reader's 320-byte field), and the
        // reader dropped both generative entries in silence -- the device
        // described 6 of 8 models, and the phone screen could not tell an
        // unlisted model from a missing one. This case feeds the file the
        // kernel actually embeds (kernel/src/fs/vfs.rs include_bytes!) through
        // the production parser, so the catalogue and the reader cannot drift
        // apart without a red test.
        const CATALOGUE: &str = include_str!("../../../models/registry.json");
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let (count, dropped) = parse_with_drops(CATALOGUE.as_bytes(), &mut entries);
        assert_eq!(dropped, 0, "every published entry must fit the reader's windows");
        assert_eq!(count, 8, "the published catalogue holds eight models");
        let generative = entries[..count]
            .iter()
            .find(|entry| entry.role == ROLE_GENERATIVE_TEXT)
            .expect("the catalogue's generative model must be listed");
        assert_eq!(generative.id_str(), "gemma-4-e2b-it-qat-mobile-q2k");
        assert_eq!(generative.admission, ADMISSION_ARTIFACT_ONLY);
        self_check_reason_is_readable(generative);
    }

    /// The generative entry's reason must survive the round trip intact: a
    /// reason that parsed into the window but reads back empty would list the
    /// model and hide the platform's own decision about it.
    fn self_check_reason_is_readable(entry: &ModelEntry) {
        assert!(
            !entry.refusal_reason_str().is_empty(),
            "a refusal the user cannot read is a refusal the user cannot act on"
        );
    }

    #[test]
    fn a_refusal_reason_one_byte_past_the_window_drops_the_entry() {
        // WHY both edges are pinned: the field window is the contract between
        // the published catalogue and the device reader. Exactly
        // MAX_REASON_LEN bytes must parse; one byte more must refuse the
        // entry -- counted, never silently cut, because a truncated reason
        // stops saying what it was for.
        fn pin(reason_len: usize, expect_count: usize, expect_dropped: usize) {
            let mut catalogue = [0u8; 1024];
            let prefix = b"{\"models\":[{\"id\":\"one\",\"refusal_reason\":\"";
            let suffix = b"\"}]}";
            let mut at = 0;
            catalogue[..prefix.len()].copy_from_slice(prefix);
            at += prefix.len();
            for byte in &mut catalogue[at..at + reason_len] {
                *byte = b'a';
            }
            at += reason_len;
            catalogue[at..at + suffix.len()].copy_from_slice(suffix);
            at += suffix.len();
            let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
            let (count, dropped) = parse_with_drops(&catalogue[..at], &mut entries);
            assert_eq!(count, expect_count, "reason of {} bytes", reason_len);
            assert_eq!(dropped, expect_dropped, "reason of {} bytes", reason_len);
        }
        pin(MAX_REASON_LEN, 1, 0);
        pin(MAX_REASON_LEN + 1, 0, 1);
    }

    #[test]
    fn an_entry_this_device_cannot_read_is_counted_as_dropped() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let (count, dropped) = parse_with_drops(
            br#"{"models":[{"id":"one","digest":"not-a-digest"},{"id":"two"}]}"#,
            &mut entries,
        );
        assert_eq!(count, 1);
        assert_eq!(dropped, 1, "a model this device cannot describe must be counted, not hidden");
        assert_eq!(entries[0].id_str(), "two");
    }

    #[test]
    fn the_registry_record_states_the_state_the_role_and_the_reason() {
        let mut entries = [ModelEntry::EMPTY; MAX_MODELS];
        let count = parse(CATALOGUE, &mut entries);
        entries[0].state = STATE_INSTALLED;
        entries[1].state = STATE_REFUSED;
        let mut buf = [0u8; MAX_STATE_BYTES];
        let len = render_state(&entries[..count], count, 0, &mut buf);
        let text = core::str::from_utf8(&buf[..len]).unwrap_or("");
        assert!(text.starts_with("interos-model-registry\t2\t0\n"));
        assert!(text.contains("one\tinstalled\tadmitted\tembedding\t333590944\tb5ce9d77a3fc4b3b39ccb5643c36777911cc4eb46a66962eadfa3f5f60490d63\t/storage/models/one.gguf"));
        assert!(text.contains("two\trefused\trefused\tgenerative-text\t59235648"));
        assert!(text.contains("the graph is unwalkable"));
        // The header states how many catalogue entries were not read, so a
        // record that omitted entries cannot pass for a complete catalogue.
        let len = render_state(&entries[..count], count, 2, &mut buf);
        let text = core::str::from_utf8(&buf[..len]).unwrap_or("");
        assert!(text.starts_with("interos-model-registry\t2\t2\n"));
    }

    #[test]
    fn a_model_the_catalogue_gives_no_role_is_recorded_as_unspecified() {
        // WHY this matters: a role the catalogue did not state must not be
        // turned into a binding a reader would report as the platform's.
        assert_eq!(role_word(0), b"unspecified");
        assert_eq!(role_word(ROLE_EMBEDDING), b"embedding");
        assert_eq!(role_word(ROLE_GENERATIVE_TEXT), b"generative-text");
        assert_eq!(role_word(ROLE_SPEECH_RECOGNITION), b"speech-recognition");
        assert_eq!(role_word(ROLE_SPEECH_SYNTHESIS), b"speech-synthesis");
        assert_eq!(role_word(ROLE_VISION), b"vision");
        assert_eq!(role_word(ROLE_PLANNING), b"planning");
    }
}
