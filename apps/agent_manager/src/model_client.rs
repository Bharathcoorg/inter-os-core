// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The device's model-management verbs, as this app asks for them.
//!
//! WHAT THIS IS: the five questions the platform answers about the models on a
//! device -- what it holds, and how one named model is installed, removed, made
//! resident or released -- together with the wire those answers travel on.
//!
//! WHY this app asks and never decides: the model namespace and the catalogue
//! are the platform's. An app that counted files or resolved paths on its own
//! would be answering a different question from the one that was asked, and
//! its answer would change the moment the platform's own view of the model
//! changed. Every sentence this app shows about a model is the platform's own.
//!
//! WHY a command arrives from the platform as well: the platform's console can
//! ask this app to perform a verb on the device, and the app is the surface
//! that knows how to ask the inference service and how to read the answer. A
//! command that carried one of the five verbs as its message type would be
//! indistinguishable from the answer to one, so the command names its verb as
//! a code instead.
//!
//! Strictly `#![no_std]`, zero heap allocation: every buffer is a fixed
//! window, and an answer that does not fit is cut rather than truncated in the
//! middle of a number.

use interos_std as std;

/// The verbs the platform answers about the models on this device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verb {
    /// What this device holds.
    List,
    /// Installs one named model on this device.
    Install,
    /// Removes one named model from this device.
    Uninstall,
    /// Makes one named model resident.
    Load,
    /// Releases the resident model.
    Unload,
}

impl Verb {
    /// Every verb, in the order the screen shows them.
    pub const ALL: [Verb; 5] = [
        Verb::List,
        Verb::Install,
        Verb::Uninstall,
        Verb::Load,
        Verb::Unload,
    ];

    /// The platform's message type for this verb.
    pub const fn msg_type(self) -> u32 {
        match self {
            Self::List => std::ai::MSG_TYPE_MODEL_LIST,
            Self::Install => std::ai::MSG_TYPE_MODEL_INSTALL,
            Self::Uninstall => std::ai::MSG_TYPE_MODEL_UNINSTALL,
            Self::Load => std::ai::MSG_TYPE_MODEL_LOAD,
            Self::Unload => std::ai::MSG_TYPE_MODEL_UNLOAD,
        }
    }

    /// The word the screen shows.
    pub const fn label(self) -> &'static str {
        match self {
            Self::List => "LIST",
            Self::Install => "INSTALL",
            Self::Uninstall => "UNINSTALL",
            Self::Load => "LOAD",
            Self::Unload => "UNLOAD",
        }
    }

    /// The code the platform's command carries for this verb.
    pub const fn code(self) -> u8 {
        match self {
            Self::List => 1,
            Self::Install => 2,
            Self::Uninstall => 3,
            Self::Load => 4,
            Self::Unload => 5,
        }
    }

    /// The verb a code names, if it names one.
    ///
    /// WHY an unknown code is refused rather than guessed: a command that
    /// named a verb this platform does not have would be answered about a
    /// model nobody asked about.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::List),
            2 => Some(Self::Install),
            3 => Some(Self::Uninstall),
            4 => Some(Self::Load),
            5 => Some(Self::Unload),
            _ => None,
        }
    }

    /// Whether the verb names one model rather than the whole device.
    pub const fn names_model(self) -> bool {
        !matches!(self, Self::List)
    }
}

/// The action id the first registry row carries.
///
/// WHY the rows and the verbs have their own ranges: a tap on this app's body
/// carries one number, and the provider rows, the registry rows and the verb
/// rows all answer to it. Giving each its own range is what lets one number
/// say which of them was tapped.
pub const MODEL_ROW_ACTION_BASE: i8 = 16;

/// The action id the first verb carries.
pub const MODEL_VERB_ACTION_BASE: i8 = 32;

/// The request a verb carries.
pub fn request(verb: Verb, id: Option<&str>) -> Option<std::ai::ModelRequest> {
    match verb {
        Verb::List => Some(std::ai::ModelRequest::for_list()),
        _ => std::ai::ModelRequest::for_id(id?),
    }
}

/// Asks the inference service to perform one verb.
///
/// WHY the request carries the identifier and nothing else: a request that
/// could name a path would let the caller choose which file the platform acts
/// on, and the catalogue's own device path is the only path the platform acts
/// on.
pub fn send(verb: Verb, id: Option<&str>) -> Result<(), ()> {
    let request = request(verb, id).ok_or(())?;
    let mut payload = [0u8; std::ai::MODEL_REQUEST_ID_BYTES];
    let len = request.to_bytes(&mut payload);
    std::ipc_send(
        std::ai::SERVICE_INFERENCE_TASK_ID,
        verb.msg_type(),
        &payload[..len],
    )
    .map_err(|_| ())
}

/// The answer the platform sent, and where its bytes are.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Answer {
    /// The verb this answer answers.
    ///
    /// WHY the verb is carried rather than guessed: the five verbs share one
    /// answer type, and a reader with two requests outstanding has to be able
    /// to tell which one this answer belongs to.
    pub verb: u32,
    /// The platform's status code.
    pub status: u32,
    /// The channel the answer is waiting on, or [`std::ai::NO_ANSWER_PIPE`].
    pub pipe_id: u32,
    /// How many bytes the platform handed to the channel.
    pub streamed_len: u32,
    /// The answer's full length.
    pub total_len: u32,
}

impl Answer {
    /// An answer that travelled by mailbox, with no channel behind it.
    const fn inline(verb: u32, status: u32, total_len: u32) -> Self {
        Answer {
            verb,
            status,
            pipe_id: std::ai::NO_ANSWER_PIPE,
            streamed_len: 0,
            total_len,
        }
    }
}

/// Reads the notice that names a model answer waiting on a channel.
pub fn parse_notice(bytes: &[u8]) -> Option<Answer> {
    if bytes.len() != std::ai::ModelAnswerNotice::WIRE_LEN { return None; }
    let notice = std::ai::ModelAnswerNotice::from_bytes(bytes)?;
    if !Verb::ALL.iter().any(|verb| verb.msg_type() == notice.verb) { return None; }
    Some(Answer {
        verb: notice.verb,
        status: notice.notice.status,
        pipe_id: notice.notice.pipe_id,
        streamed_len: notice.notice.streamed_len,
        total_len: notice.notice.total_len,
    })
}

/// Reads the header of an answer that travelled by mailbox.
///
/// WHY the header's own length is believed: the mailbox cuts a message at
/// sixty-four bytes and says nothing, so the only witness left that a reply
/// was cut is the length the platform wrote into its header.
pub fn parse_inline(verb: u32, bytes: &[u8]) -> Option<Answer> {
    let header = core::mem::size_of::<std::ai::AiInferenceResponse>();
    if bytes.len() < header {
        return None;
    }
    let response = unsafe {
        core::ptr::read_unaligned(bytes.as_ptr() as *const std::ai::AiInferenceResponse)
    };
    Some(Answer::inline(verb, response.status, response.output_dim))
}

/// Takes the answer off the channel the notice named.
///
/// WHY a loop and not a single read: the platform hands a long answer to the
/// channel in pieces, and a reader that stopped after the first piece would
/// show a fragment and call it the whole sentence.
///
/// WHY the answer is bounded by what the notice declared: the channel may hold
/// more than this answer, and a reader that took everything on it would read
/// the next answer as part of this one.
pub fn drain(answer: &Answer, out: &mut [u8]) -> usize {
    if answer.pipe_id == std::ai::NO_ANSWER_PIPE {
        return 0;
    }
    let want = (answer.streamed_len as usize)
        .min(answer.total_len as usize)
        .min(out.len());
    let mut collected = 0usize;
    while collected < want {
        let read = match std::shm_pipe_receive(answer.pipe_id, &mut out[collected..want]) {
            Ok(read) if read > 0 => read,
            _ => break,
        };
        collected += read.min(want - collected);
    }
    collected
}

/// Reads a command the platform sent this app.
///
/// WHY the command is returned whole and not as a borrowed identifier: the
/// command is read out of the mailbox's own buffer, and an identifier borrowed
/// from it would die with that buffer. The caller keeps the command and reads
/// the name from it.
///
/// WHY the command names the model as text: the identifier is what the
/// catalogue published, and a command that named a path would let the platform
/// ask about a file the catalogue does not describe.
pub fn parse_command(bytes: &[u8]) -> Option<(Verb, std::ai::ModelCommand)> {
    let command = std::ai::ModelCommand::from_bytes(bytes)?;
    let verb = Verb::from_code(command.verb)?;
    if bytes.len() != 2 + command.id_len as usize
        || verb.names_model() != (command.id_len != 0)
        || core::str::from_utf8(&command.id[..command.id_len as usize]).is_err()
    {
        return None;
    }
    Some((verb, command))
}

/// The command the platform would send for one verb on one model.
pub fn command(verb: Verb, id: Option<&str>) -> Option<std::ai::ModelCommand> {
    match (verb.names_model(), id) {
        (true, Some(id)) if !id.is_empty() => std::ai::ModelCommand::for_id(verb.code(), id),
        (false, None) => Some(std::ai::ModelCommand::for_list(verb.code())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verbs_are_the_ones_the_platform_answers() {
        assert_eq!(Verb::List.msg_type(), std::ai::MSG_TYPE_MODEL_LIST);
        assert_eq!(Verb::Install.msg_type(), std::ai::MSG_TYPE_MODEL_INSTALL);
        assert_eq!(Verb::Uninstall.msg_type(), std::ai::MSG_TYPE_MODEL_UNINSTALL);
        assert_eq!(Verb::Load.msg_type(), std::ai::MSG_TYPE_MODEL_LOAD);
        assert_eq!(Verb::Unload.msg_type(), std::ai::MSG_TYPE_MODEL_UNLOAD);
    }

    #[test]
    fn a_verb_code_names_one_verb_and_nothing_else() {
        for verb in Verb::ALL {
            assert_eq!(Verb::from_code(verb.code()), Some(verb));
        }
        assert_eq!(Verb::from_code(0), None);
        assert_eq!(Verb::from_code(6), None);
    }

    #[test]
    fn a_listing_names_no_model_and_the_others_name_one() {
        let list = request(Verb::List, None).expect("a listing needs no model");
        assert_eq!(list.id_len, 0);
        assert!(request(Verb::Install, None).is_none());
        let install = request(Verb::Install, Some("one")).expect("the id fits");
        assert_eq!(install.id_str(), "one");
    }

    #[test]
    fn a_command_carries_the_verb_and_the_model_it_names() {
        let command = command(Verb::Uninstall, Some("one")).expect("the command is built");
        let mut wire = [0u8; 64];
        let len = command.to_bytes(&mut wire);
        let (verb, read) = parse_command(&wire[..len]).expect("the command reads");
        assert_eq!(verb, Verb::Uninstall);
        assert_eq!(read.id_str(), "one");
    }

    #[test]
    fn a_command_that_names_no_model_is_a_listing() {
        let command = command(Verb::List, None).expect("the command is built");
        let mut wire = [0u8; 8];
        let len = command.to_bytes(&mut wire);
        let (verb, read) = parse_command(&wire[..len]).expect("the command reads");
        assert_eq!(verb, Verb::List);
        assert_eq!(read.id_str(), "");
    }

    #[test]
    fn a_command_naming_an_unknown_verb_is_refused() {
        let mut wire = [0u8; 8];
        wire[0] = 9;
        wire[1] = 0;
        assert!(parse_command(&wire[..2]).is_none());
    }

    #[test]
    fn commands_must_name_exactly_the_model_the_verb_requires() {
        assert!(command(Verb::Load, None).is_none());
        assert!(command(Verb::Load, Some("")).is_none());
        assert!(command(Verb::List, Some("one")).is_none());
        assert!(parse_command(&[Verb::Load.code(), 0]).is_none());
        assert!(parse_command(&[Verb::List.code(), 1, b'a']).is_none());
        assert!(parse_command(&[Verb::Load.code(), 1, 0xff]).is_none());
        assert!(parse_command(&[Verb::Load.code(), 1, b'a', b'b']).is_none());
        assert!(parse_command(&[Verb::Load.code(), 1, b'a']).is_some());
    }

    #[test]
    fn the_action_ranges_do_not_overlap() {
        // WHY this matters: a tap carries one number, and the provider rows,
        // the registry rows and the verb rows all answer to it.
        assert!(MODEL_ROW_ACTION_BASE > 0);
        assert!(MODEL_VERB_ACTION_BASE > MODEL_ROW_ACTION_BASE);
        assert!(MODEL_VERB_ACTION_BASE + Verb::ALL.len() as i8 <= i8::MAX);
    }
}
