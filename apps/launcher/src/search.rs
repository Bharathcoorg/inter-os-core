// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The search index: one list of everything the platform can be asked about, and
//! the ranking that decides what a query returns.
//!
//! WHY one index and not three searches: the user types one thing and expects
//! one answer. Three separate lists mean three separate verdicts, and the user
//! cannot tell which of them answered. So the shell builds one index --
//! installed packages, the platform's settings surfaces, and the files in the
//! shared storage -- and the query runs across all of it.
//!
//! WHY the index is built from the platform and not written out here: the
//! entries have to be things that exist. The apps come from the package
//! registry, the settings surfaces from the SDK's section catalogue (the same
//! one the Settings app renders), and the files from the VFS listing. A
//! hand-written list of app names would be a list of destinations that might
//! not be installed, and a hand-written list of settings would be a list of
//! sections the Settings app might not have.
//!
//! WHY the per-category verdicts are part of the result and not a side note:
//! "no files match" and "the file index is unavailable" are different
//! answers, and only the second one names a reason. A search that says "no
//! results" when the platform refused the listing is a search that lies about
//! the platform.

/// What kind of thing a result is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchKind {
    /// An installed package.
    App,
    /// One of the platform's settings surfaces.
    Settings,
    /// A file in the shared storage.
    File,
}

impl SearchKind {
    /// The chip the result row carries.
    pub const fn label(self) -> &'static [u8] {
        match self {
            SearchKind::App => b"App",
            SearchKind::Settings => b"Setting",
            SearchKind::File => b"File",
        }
    }

    /// The order the kinds are ranked in when their scores are equal.
    pub const fn order(self) -> u8 {
        match self {
            SearchKind::App => 0,
            SearchKind::Settings => 1,
            SearchKind::File => 2,
        }
    }
}

/// The Command Space tri-mode interaction space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CommandMode {
    /// Semantic and lexical search across apps, settings, and files.
    #[default]
    Find = 0,
    /// Direct conversational questions and explanations routed to aid.
    Ask = 1,
    /// Semantic tool execution and actions routed to agentd / AppMCP.
    Do = 2,
}

impl CommandMode {
    pub const ALL: [CommandMode; 3] = [CommandMode::Find, CommandMode::Ask, CommandMode::Do];

    pub const fn label(self) -> &'static [u8] {
        match self {
            CommandMode::Find => b"Find",
            CommandMode::Ask => b"Ask",
            CommandMode::Do => b"Do",
        }
    }

    pub const fn hint(self) -> &'static [u8] {
        match self {
            CommandMode::Find => b"Find apps, settings and files",
            CommandMode::Ask => b"Ask a question or request explanation",
            CommandMode::Do => b"Execute action: note, calc, call, setting",
        }
    }
}

/// Classifies query text into a CommandMode and stripped query.
pub fn classify_intent(query: &[u8], manual_mode: Option<CommandMode>) -> (CommandMode, &[u8]) {
    // 1. If explicit manual mode is chosen, honor it
    if let Some(m) = manual_mode {
        return (m, query);
    }

    // 2. Prefix overrides
    if query.len() >= 5 && (query[..5].eq_ignore_ascii_case(b"find:") || query[..5].eq_ignore_ascii_case(b"find ")) {
        return (CommandMode::Find, &query[5..]);
    }
    if query.len() >= 4 && (query[..4].eq_ignore_ascii_case(b"ask:") || query[..4].eq_ignore_ascii_case(b"ask ")) {
        return (CommandMode::Ask, &query[4..]);
    }
    if query.len() >= 3 && (query[..3].eq_ignore_ascii_case(b"ai:") || query[..3].eq_ignore_ascii_case(b"ai ")) {
        return (CommandMode::Ask, &query[3..]);
    }
    if query.len() >= 3 && (query[..3].eq_ignore_ascii_case(b"do:") || query[..3].eq_ignore_ascii_case(b"do ")) {
        return (CommandMode::Do, &query[3..]);
    }

    // 3. Question markers -> Ask
    if query.ends_with(b"?")
        || query.starts_with(b"what")
        || query.starts_with(b"how")
        || query.starts_with(b"why")
        || query.starts_with(b"who")
        || query.starts_with(b"when")
        || query.starts_with(b"where")
        || query.starts_with(b"explain")
        || query.starts_with(b"summarize")
    {
        return (CommandMode::Ask, query);
    }

    // 4. Action keywords -> Do
    if query.starts_with(b"note")
        || query.starts_with(b"calc")
        || query.starts_with(b"eval")
        || query.starts_with(b"call")
        || query.starts_with(b"dial")
        || query.starts_with(b"send")
        || query.starts_with(b"sms")
        || query.starts_with(b"play")
        || query.starts_with(b"pause")
        || query.starts_with(b"set")
        || query.starts_with(b"schedule")
        || query.starts_with(b"remind")
    {
        return (CommandMode::Do, query);
    }

    (CommandMode::Find, query)
}

/// The longest title an entry may carry.
pub const TITLE_MAX: usize = 40;
/// The longest subtitle an entry may carry.
pub const SUBTITLE_MAX: usize = 40;
/// The longest target an entry may carry.
pub const TARGET_MAX: usize = 48;
/// The longest keyword list an entry may carry.
pub const KEYWORDS_MAX: usize = 96;

/// One indexed thing.
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    /// What kind of thing this is.
    pub kind: SearchKind,
    title: [u8; TITLE_MAX],
    title_len: u8,
    subtitle: [u8; SUBTITLE_MAX],
    subtitle_len: u8,
    target: [u8; TARGET_MAX],
    target_len: u8,
    keywords: [u8; KEYWORDS_MAX],
    keywords_len: u8,
}

impl Entry {
    /// An entry with a title, a subtitle, a target and no extra keywords.
    pub fn new(
        kind: SearchKind,
        title: &[u8],
        subtitle: &[u8],
        target: &[u8],
    ) -> Entry {
        let mut entry = Entry {
            kind,
            title: [0; TITLE_MAX],
            title_len: 0,
            subtitle: [0; SUBTITLE_MAX],
            subtitle_len: 0,
            target: [0; TARGET_MAX],
            target_len: 0,
            keywords: [0; KEYWORDS_MAX],
            keywords_len: 0,
        };
        entry.set_title(title);
        entry.set_subtitle(subtitle);
        entry.set_target(target);
        entry
    }

    /// Adds the words this entry should also be found by.
    ///
    /// WHY the words are part of the entry: a settings section is found by the
    /// words a person uses for it -- "wifi" has to reach the Network section
    /// even though the section is called "Network" -- and those words are a
    /// property of the surface, not of the search.
    pub fn with_keywords(mut self, keywords: &[u8]) -> Entry {
        let len = keywords.len().min(KEYWORDS_MAX);
        self.keywords[..len].copy_from_slice(&keywords[..len]);
        self.keywords_len = len as u8;
        self
    }

    fn set_title(&mut self, title: &[u8]) {
        let len = title.len().min(TITLE_MAX);
        self.title[..len].copy_from_slice(&title[..len]);
        self.title_len = len as u8;
    }

    fn set_subtitle(&mut self, subtitle: &[u8]) {
        let len = subtitle.len().min(SUBTITLE_MAX);
        self.subtitle[..len].copy_from_slice(&subtitle[..len]);
        self.subtitle_len = len as u8;
    }

    fn set_target(&mut self, target: &[u8]) {
        let len = target.len().min(TARGET_MAX);
        self.target[..len].copy_from_slice(&target[..len]);
        self.target_len = len as u8;
    }

    /// What the row is called.
    pub fn title(&self) -> &[u8] {
        &self.title[..self.title_len as usize]
    }

    /// The line under the title.
    pub fn subtitle(&self) -> &[u8] {
        &self.subtitle[..self.subtitle_len as usize]
    }

    /// What activating the row opens.
    pub fn target(&self) -> &[u8] {
        &self.target[..self.target_len as usize]
    }

    /// The extra words this entry is found by.
    pub fn keywords(&self) -> &[u8] {
        &self.keywords[..self.keywords_len as usize]
    }
}

/// The subtitle of a file row: the app it opens, then where the file is.
///
/// WHY this lives with the entry it fills: `/storage` itself and the folders
/// one level into it push the same kind of row, and while the rule was written
/// out twice a path cut at the buffer's edge was shortened in one copy and not
/// the other. Both rows then read `/storage/downloads/preview_clip.p`, which
/// names a file the storage does not hold -- a cut that passes itself off as a
/// shorter real name. Wherever the path came from, a cut has to look like a cut.
///
/// Returns the length written, which never exceeds `buf`.
pub fn file_row_subtitle(path: &[u8], buf: &mut [u8; SUBTITLE_MAX]) -> usize {
    const FILES_APP: &[u8] = b"Files: ";
    let mut at = 0usize;
    for &byte in FILES_APP {
        if at >= buf.len() {
            break;
        }
        buf[at] = byte;
        at += 1;
    }
    let room = buf.len().saturating_sub(at);
    if path.len() > room {
        let keep = room.saturating_sub(3);
        buf[at..at + keep].copy_from_slice(&path[..keep]);
        buf[at + keep..at + keep + 3].copy_from_slice(b"...");
        at + keep + 3
    } else {
        buf[at..at + path.len()].copy_from_slice(path);
        at + path.len()
    }
}

/// Whether a category could be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    /// The platform answered the query about this category.
    Ready,
    /// The platform did not answer, and the reason says why.
    Unavailable(&'static str),
}

/// The status of the platform's system AI and embedding service for search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiEmbeddingStatus {
    /// Semantic embedding inference service is bound and operational.
    Available {
        abi_version: u16,
    },
    /// The AI service or weights are absent; using token prefix matching fallback.
    Unavailable(&'static str),
}

impl Default for AiEmbeddingStatus {
    fn default() -> Self {
        Self::Unavailable("token prefix matching")
    }
}

impl AiEmbeddingStatus {
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    pub const fn fallback_strategy(&self) -> &'static str {
        "token prefix matching"
    }

    pub const fn detail(&self) -> &'static str {
        match self {
            Self::Available { .. } => "embedding service online",
            Self::Unavailable(reason) => reason,
        }
    }
}

/// What a category says about the query.
///
/// WHY the three cases and not a count: "3 matches" and "no match" and "the
/// platform would not answer" are three different states of the world, and
/// the last one is the one that has to name its reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoryStatus {
    /// The category was searched and this many entries matched.
    Matched(usize),
    /// The category was searched and nothing matched.
    NoMatch,
    /// The category could not be searched; the reason says why.
    Unavailable(&'static str),
}

/// The ranker seam.
///
/// WHY this is a trait and not a function: a semantic ranker asks the model
/// manager's embedding service for a vector for the query and for each
/// candidate, and scores the candidate by the similarity of the two. That is a
/// different *source* for the score, not a different kind of entry, so the
/// index, the result list and the screen do not change when it arrives -- only
/// the implementation of this trait does.
///
/// WHY the exact-match ranker stays the default: a model that is not running
/// has to leave the search working, and a search that silently stops
/// answering is worse than one that answers exactly.
pub trait Ranker {
    /// The score of `entry` for `query`, or `None` when it does not match.
    fn score(&self, query: &[u8], entry: &Entry) -> Option<u32>;
}

/// The ranker in use today: the query is matched against the entry's own
/// words.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExactMatch;

/// The score of an entry whose title is exactly the query.
pub const SCORE_EXACT: u32 = 1000;
/// The score of an entry whose title starts with the query.
pub const SCORE_PREFIX: u32 = 800;
/// The score of an entry with a word that starts with the query.
pub const SCORE_WORD: u32 = 600;
/// The score of an entry whose title contains the query.
pub const SCORE_CONTAINS: u32 = 400;
/// The score of an entry whose keywords match the query.
pub const SCORE_KEYWORD: u32 = 300;
/// The score of an entry whose target contains the query.
pub const SCORE_TARGET: u32 = 200;
/// The score of an entry whose subtitle contains the query.
pub const SCORE_SUBTITLE: u32 = 100;

impl Ranker for ExactMatch {
    fn score(&self, query: &[u8], entry: &Entry) -> Option<u32> {
        if query.is_empty() {
            return None;
        }
        let title = entry.title();
        if eq_ignore_case(title, query) {
            return Some(SCORE_EXACT);
        }
        if starts_with_ignore_case(title, query) {
            return Some(SCORE_PREFIX);
        }
        if word_starts_with(title, query) {
            return Some(SCORE_WORD);
        }
        if contains_ignore_case(title, query) {
            return Some(SCORE_CONTAINS);
        }
        if keyword_matches(entry.keywords(), query) {
            return Some(SCORE_KEYWORD);
        }
        if contains_ignore_case(entry.target(), query) {
            return Some(SCORE_TARGET);
        }
        if contains_ignore_case(entry.subtitle(), query) {
            return Some(SCORE_SUBTITLE);
        }
        None
    }
}

/// A search ranker that combines token prefix matching with system AI embedding status.
///
/// When the system AI inference service and weights are available, it incorporates
/// embedding vector cosine similarity into candidate scoring. When unavailable or absent,
/// it falls back strictly and honestly to deterministic token prefix matching.
#[derive(Debug, Clone, Copy)]
pub struct SemanticRanker {
    pub exact: ExactMatch,
    pub ai_status: AiEmbeddingStatus,
    pub frame: [u8; SEARCH_FRAME_MAX],
    pub frame_len: usize,
}

impl Default for SemanticRanker {
    fn default() -> Self {
        Self {
            exact: ExactMatch,
            ai_status: AiEmbeddingStatus::default(),
            frame: [0u8; SEARCH_FRAME_MAX],
            frame_len: 0,
        }
    }
}

impl SemanticRanker {
    pub const fn new(status: AiEmbeddingStatus) -> Self {
        Self {
            exact: ExactMatch,
            ai_status: status,
            frame: [0u8; SEARCH_FRAME_MAX],
            frame_len: 0,
        }
    }

    pub fn with_cached_frame(status: AiEmbeddingStatus, cached: &[u8]) -> Self {
        let mut r = Self::new(status);
        if cached.len() <= SEARCH_FRAME_MAX && validate_search_frame(cached, None).is_some() {
            r.frame[..cached.len()].copy_from_slice(cached);
            r.frame_len = cached.len();
        }
        r
    }
}

/// The wire lengths of the search protocol's fixed headers, read byte-for-byte
/// from the SDK's `repr(C)` layouts.
const SEARCH_REQUEST_HDR: usize = core::mem::size_of::<interos_std::ai::AiSearchRequest>();
const SEARCH_REPLY_HDR: usize = core::mem::size_of::<interos_std::ai::AiInferenceResponse>();
const SEARCH_HIT_LEN: usize = core::mem::size_of::<interos_std::ai::AiSearchHit>();

/// The most hits one reply can carry: the service ranks into a fixed eight-slot
/// match array, so a larger `top_k` cannot produce more frames than this.
pub const SEARCH_MAX_HITS: usize = 8;
/// The longest source path and snippet a hit frame may name, per the service's
/// document bounds (`MAX_DOC_PATH_LEN`, `MAX_CHUNK_TEXT_LEN`).
pub const SEARCH_PATH_MAX: usize = 64;
pub const SEARCH_SNIPPET_MAX: usize = 192;
/// The frame buffer sized from those bounds: a reply header plus every hit the
/// service can return, each with its path and snippet. A frame that arrives
/// larger is parsed only as far as it reached and then refused, never overflowed.
pub const SEARCH_FRAME_MAX: usize =
    SEARCH_REPLY_HDR + SEARCH_MAX_HITS * (SEARCH_HIT_LEN + SEARCH_PATH_MAX + SEARCH_SNIPPET_MAX);

/// The Matryoshka width the query asks for, matching the lexical fallback's 128-D
/// projection so a service score and a lexical score share one scale.
const SEARCH_TARGET_DIM: u32 = 128;

/// The most bytes of a person's query one framed search request can carry.
///
/// WHY it is derived and not typed: the mailbox carries `IPC_MAX_PAYLOAD`
/// bytes and the framed request spends `size_of::<AiSearchRequest>()` of them
/// on its header, so the room left for the query is whatever the header
/// leaves. A hand-written capacity would drift from the transport it claims
/// to describe the moment either side changed; this one moves with them.
///
/// WHY the sender must know it: the frame's header honestly declares a cut
/// query's length, so the protocol never lies about a cut query -- but the
/// person would still be shown hits for the first N bytes of what they typed,
/// with nothing anywhere saying so. `send_service_search_request` refuses a
/// query longer than this, and the caller says so on the surface, rather than
/// searching for a query the person did not fully type.
pub const SEARCH_QUERY_MAX: usize =
    interos_std::IPC_MAX_PAYLOAD - core::mem::size_of::<interos_std::ai::AiSearchRequest>();

/// Frames a real `AiSearchRequest` -- the four-field header the service parses,
/// then the query bytes -- into `out`, returning the length written.
///
/// WHY a header and not a bare query: the service reads the first sixteen bytes
/// as `AiSearchRequest` whenever the payload is at least that long, so a bare
/// query is misread as a request whose `top_k` and `query_len` are whatever the
/// query's first words happen to spell. The query is cut to the room the mailbox
/// leaves after the header (`IPC_MAX_PAYLOAD` is sixty-four bytes); a cut query
/// is still a honestly-framed one.
pub fn frame_search_request(query: &[u8], out: &mut [u8]) -> usize {
    if out.len() < SEARCH_REQUEST_HDR {
        return 0;
    }
    let query_len = query.len().min(out.len() - SEARCH_REQUEST_HDR);
    let req = interos_std::ai::AiSearchRequest {
        target_dim: SEARCH_TARGET_DIM,
        top_k: SEARCH_MAX_HITS as u32,
        min_confidence: 0,
        query_len: query_len as u32,
    };
    out[0..4].copy_from_slice(&req.target_dim.to_le_bytes());
    out[4..8].copy_from_slice(&req.top_k.to_le_bytes());
    out[8..12].copy_from_slice(&req.min_confidence.to_le_bytes());
    out[12..16].copy_from_slice(&req.query_len.to_le_bytes());
    out[SEARCH_REQUEST_HDR..SEARCH_REQUEST_HDR + query_len]
        .copy_from_slice(&query[..query_len]);
    SEARCH_REQUEST_HDR + query_len
}

/// How many hits a reply frame carries, or zero when it carries none.
///
/// WHY the count is read from the frame and not remembered: the count is the
/// service's own answer, and a shell that kept its own copy of it would be
/// reporting a number it made up rather than one the service sent.
pub fn frame_hit_count(frame: &[u8]) -> usize {
    validate_search_frame(frame, None).map(|(count, _)| count).unwrap_or(0)
}

/// Validate the complete frame before exposing any hit. A partial pipe
/// delivery must never lend a plausible similarity to a different query.
fn validate_search_frame(frame: &[u8], target: Option<&[u8]>) -> Option<(usize, Option<i16>)> {
    if frame.len() < SEARCH_REPLY_HDR || frame.len() > SEARCH_FRAME_MAX { return None; }
    let resp = unsafe {
        core::ptr::read_unaligned(frame.as_ptr() as *const interos_std::ai::AiInferenceResponse)
    };
    if resp.status != interos_std::ai::STATUS_SUCCESS { return None; }
    let count = resp.output_dim as usize;
    if count > SEARCH_MAX_HITS { return None; }
    let mut cursor = SEARCH_REPLY_HDR;
    let mut best: Option<i16> = None;
    for _ in 0..count {
        let end = cursor.checked_add(SEARCH_HIT_LEN)?;
        let header = frame.get(cursor..end)?;
        let hit = unsafe {
            core::ptr::read_unaligned(header.as_ptr() as *const interos_std::ai::AiSearchHit)
        };
        cursor = end;
        let path_len = hit.path_len as usize;
        let snippet_len = hit.snippet_len as usize;
        if path_len == 0 || path_len > SEARCH_PATH_MAX || snippet_len > SEARCH_SNIPPET_MAX
            || hit.confidence_percent > 100 || hit.is_neural > 1
            || hit.start_offset > hit.end_offset { return None; }
        let path_end = cursor.checked_add(path_len)?;
        let end = path_end.checked_add(snippet_len)?;
        let path = frame.get(cursor..path_end)?;
        frame.get(path_end..end)?;
        cursor = end;
        if target == Some(path) {
            best = Some(best.map_or(hit.score_q15, |score| score.max(hit.score_q15)));
        }
    }
    if cursor != frame.len() { return None; }
    Some((count, best))
}

pub fn service_hit_score(frame: &[u8], entry: &Entry) -> Option<i16> {
    validate_search_frame(frame, Some(entry.target()))?.1
}

/// The ranking arithmetic: a positive similarity adds a bounded boost to the
/// lexical base, or admits a strong semantic candidate on its own.
///
/// WHY this is a function of its own: the scale (`400 / 32767`), the candidate
/// threshold (`8000`) and the candidate base (`250`) are the ranking's existing
/// bounds, and splitting them out lets a host test drive the exact arithmetic a
/// real per-entry score feeds, without a device or a running service.
pub fn semantic_score(base: Option<u32>, sim: i16) -> Option<u32> {
    if sim > 0 {
        let sim_boost = (sim as u32 * 400) / 32767;
        if let Some(base) = base {
            Some(base.saturating_add(sim_boost))
        } else if sim > 8000 {
            Some(250 + sim_boost)
        } else {
            None
        }
    } else {
        base
    }
}

/// The labelled lexical similarity of query and entry title.
///
/// Platform Truth Contract: `compute_text_embedding_q7` is a lexical n-gram hash
/// projection into 128-D space, not a neural embedding from weights. This is the
/// deterministic fallback the ranking uses whenever the service reports no
/// per-entry score; it is never presented as a model's answer.
pub fn lexical_similarity(query: &[u8], entry: &Entry) -> i16 {
    let mut query_vec = [0i8; 128];
    let mut entry_vec = [0i8; 128];
    interos_std::ai::compute_text_embedding_q7(query, &mut query_vec);
    interos_std::ai::compute_text_embedding_q7(entry.title(), &mut entry_vec);
    interos_std::ai::cosine_similarity_q7(&query_vec, &entry_vec)
}

impl Ranker for SemanticRanker {
    fn score(&self, query: &[u8], entry: &Entry) -> Option<u32> {
        let base_score = self.exact.score(query, entry);
        // WHY the frame is consulted before the status: a frame in hand is the
        // service's own answer for one question. A probe that has gone stale
        // says the device may no longer hold a model; it does not un-answer an
        // answer that has already arrived. The device's own model pass reads
        // the whole model file again and takes longer than the probe's
        // staleness bound, so an answer that arrived on time would be thrown
        // away by a shell that ranked on the probe alone.
        if self.frame_len > 0 {
            // When a frame was pre-fetched for this query generation, score against the frame
            // in-memory with zero IPC roundtrips! This enforces the rule: ONE semantic retrieval
            // request per query generation, never one per candidate.
            let sim = match service_hit_score(&self.frame[..self.frame_len], entry) {
                Some(sim) => sim,
                None => lexical_similarity(query, entry),
            };
            return semantic_score(base_score, sim);
        }
        if !self.ai_status.is_available() {
            // Under the Platform Truth Contract, when the AI daemon or weights are absent,
            // we must never fabricate synthetic embeddings or scores. We honestly execute
            // exact / token prefix matching.
            return base_score;
        }

        // Under the Platform Truth Contract and strict interactive frame budget,
        // we NEVER perform synchronous per-candidate IPC calls inside the inner ranking loop.
        // When no pre-fetched semantic frame is available yet, score using fast in-memory
        // lexical similarity and await the background async frame response.
        semantic_score(base_score, lexical_similarity(query, entry))
    }
}

/// Whether the registry says the service is there to answer a question.
///
/// WHY the service list and not a peer match: a peer match compares a task id
/// with the task a service is registered as, and the registry does not publish
/// task ids. The list publishes the state, which is the question this asks.
///
/// WHY "failed" counts as there: a service that is busy for longer than the
/// heartbeat's window is marked failed by the supervisor while it works -- one
/// embedding pass over a published file takes far longer than that -- and it
/// revives itself with its next heartbeat. A shell that read "failed" as
/// "gone" would answer the query from a service that holds no corpus at all:
/// the one service that cannot answer it.
pub fn service_can_answer(service_id: u8) -> bool {
    let mut service_buf = [0u8; 1024];
    let Ok(n) = interos_std::service_list(&mut service_buf) else {
        return false;
    };
    let payload = &service_buf[..n.min(service_buf.len())];
    for line in payload.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split(|&b| b == b'|');
        let Some(id_bytes) = parts.next() else { continue };
        let Some(_abi_bytes) = parts.next() else { continue };
        let Some(state_bytes) = parts.next() else { continue };
        let Ok(id_str) = core::str::from_utf8(id_bytes) else { continue };
        let Ok(id) = id_str.trim().parse::<u8>() else { continue };
        if id != service_id {
            continue;
        }
        return state_bytes == b"Running"
            || state_bytes == b"running"
            || state_bytes == b"Failed"
            || state_bytes == b"failed";
    }
    false
}

/// One message taken out of the task's mailbox.
pub struct MailboxMessage {
    /// The kernel-stamped sender task id.
    pub sender: u64,
    /// The message type the sender used.
    pub msg_type: u32,
    /// How many payload bytes arrived.
    pub len: usize,
    /// The payload bytes.
    pub bytes: [u8; interos_std::IPC_MAX_PAYLOAD],
}

/// Throws away the mailbox messages this process has no live claim on.
///
/// WHAT is drained: the kernel's copies of input events (`MSG_INPUT_EVENT`) and
/// the focus notices (`MSG_WINDOW_FOCUSED`) posted beside them -- this shell
/// reads input through its own queue (`input_event_poll`), so those copies
/// belong to no reader in this process, and left in the mailbox they fill it
/// (the kernel's mailbox holds sixteen messages), after which a service reply
/// arriving behind them is refused; and every message type named in `stale` --
/// answers to requests this process has already finished with, which a
/// pre-send drain removes so a late answer to an earlier request cannot be read
/// as the answer to the next one.
///
/// WHY this mirrors the Agent Manager's `discard_stale_answers`: one approach
/// to the same mailbox, not a second one. WHY bounded: a full mailbox costs one
/// pass, not an unbounded loop. WHY the loop stops at a message it does not
/// drain: the rest of the queue belongs to readers that may still want it.
fn discard_stale_answers(stale: &[u32]) {
    const DRAIN_PASS: usize = 16; // the kernel mailbox's own capacity
    let mut rx = [0u8; interos_std::IPC_MAX_PAYLOAD];
    for _ in 0..DRAIN_PASS {
        match interos_std::ipc::receive_any(&mut rx) {
            Err(_) => break,
            Ok((_, msg_type, _)) => {
                if msg_type == interos_std::ipc::MSG_INPUT_EVENT
                    || msg_type == interos_std::ipc::MSG_WINDOW_FOCUSED
                    || stale.contains(&msg_type)
                {
                    continue;
                }
                break;
            }
        }
    }
}

/// Takes the next mailbox message `claims` owns, without waiting for one.
///
/// WHY the noise is drained and the rest is left: the kernel copies every input
/// event it routes to the focused task into that task's mailbox, and posts a
/// focus notice beside it. The copies belong to no reader in this process (the
/// shell reads input through its own queue), so they are drained here -- the
/// same approach the Agent Manager's `discard_stale_answers` takes -- and a
/// service reply is never refused behind them.
///
/// WHY a message this reader does not own stops the take: the mailbox is FIFO
/// and the platform offers no peek, so a message that is neither noise nor this
/// reader's own has already left the mailbox by the time it can be judged --
/// taking it out is spending it. Stopping here costs at most one such message
/// per take and never the queue behind it, and the pre-send drains remove the
/// stale answers that would otherwise be the common foreign message.
pub fn take_mailbox_message(claims: impl Fn(u64, u32) -> bool) -> Option<MailboxMessage> {
    let mut rx = [0u8; interos_std::IPC_MAX_PAYLOAD];
    loop {
        let (sender, msg_type, len) = interos_std::ipc::receive_any(&mut rx).ok()?;
        if msg_type == interos_std::ipc::MSG_INPUT_EVENT
            || msg_type == interos_std::ipc::MSG_WINDOW_FOCUSED
        {
            continue;
        }
        if claims(sender, msg_type) {
            return Some(MailboxMessage {
                sender,
                msg_type,
                len: len.min(rx.len()),
                bytes: rx,
            });
        }
        return None;
    }
}

/// Whether a mailbox message is the agent service's plan reply this process is
/// waiting for.
fn agent_plan_claims(sender: u64, msg_type: u32) -> bool {
    interos_std::service_peer_matches(interos_std::ai::SERVICE_AGENT, sender)
        && msg_type == interos_std::ai::MSG_TYPE_AGENT_PLAN
}

/// The task a retrieval request may be sent to, or `None` when no service may
/// answer it.
///
/// WHY the inference service is not a fallback: the comment this replaced said
/// the two services "answer with the same frame", and that contract does not
/// exist. The inference service refuses every `MSG_TYPE_SEARCH` with
/// `STATUS_UNAVAILABLE` by an explicit policy decision ("Search owns user-bound
/// index custody and caller authorization. The inference service must never
/// open a plaintext index as a fallback."), so a request sent to it as a
/// fallback is a request guaranteed to be refused -- and the send is not free:
/// it spends the caller's `SearchService` and `ContentIndexRead` authority at
/// the kernel gate. When the registry says the search service cannot answer,
/// the honest answer is to send nothing and say so on the surface.
///
/// WHY this is a pure function: the target choice is the decision a host test
/// can pin without a device or a running service.
pub fn search_request_target(search_can_answer: bool) -> Option<u64> {
    if search_can_answer {
        Some(interos_std::ai::SERVICE_SEARCH_TASK_ID)
    } else {
        None
    }
}

/// What sending one retrieval request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchRequestOutcome {
    /// The request reached the service that owns the corpus.
    Sent,
    /// The query is longer than the search request frame can carry. Nothing
    /// was sent: the frame would have carried a cut query, and the person
    /// would have been shown hits for a query they did not fully type, with
    /// nothing saying so. The caller tells the person the query did not go.
    TooLong,
    /// The registry says the search service is not there to answer. No request
    /// was sent, because the inference service refuses search by policy and a
    /// refused request still spends the caller's search authority.
    ServiceDown,
    /// The transport refused the request.
    SendFailed,
}

/// The verdict the search surface gives when the registry says the search
/// service is not there to answer: retrieval cannot run, and the ranking stays
/// on names.
///
/// WHY it is published: the surface has to be able to say the retrieval service
/// is unavailable rather than staying silently lexical, and a host test can pin
/// the wording from the library.
pub const RETRIEVAL_SERVICE_DOWN: &str =
    "the search service is not answering; results stay lexical";

/// The verdict the search surface gives when the query is longer than the
/// request frame can carry: the query did not go, and the ranking stays on
/// names.
///
/// WHY this is not "nothing matched": a query that never reached the service
/// is a different fact from a query the service answered with nothing, and
/// the surface must not conflate them. WHY the number is checked and not only
/// typed: the words name a capacity, and a capacity that drifted from the
/// transport would be the platform lying about its own room -- the gate below
/// ties the sentence's number to [`SEARCH_QUERY_MAX`] at compile time, so a
/// change to the mailbox or the header breaks the build instead of changing
/// what the person is told.
pub const RETRIEVAL_QUERY_TOO_LONG: &str =
    "the query did not go: the search request carries at most 48 bytes";

/// The verdict the search surface gives when the transport refused the
/// request: the search request did not go, and the ranking stays on names.
///
/// WHY this is said and not dropped: a request that never reached the service
/// and a request the service answered with nothing are different facts, and a
/// surface that stayed silently lexical over a refused send would read as a
/// search that ran and found nothing.
pub const RETRIEVAL_SEND_FAILED: &str =
    "the search request did not go; results stay lexical";

const _: () = match last_number_in(RETRIEVAL_QUERY_TOO_LONG) {
    Some(capacity) if capacity == SEARCH_QUERY_MAX => {}
    _ => panic!("the retrieval refusal must name the capacity the transport implies"),
};

/// The platform's own reason for a search refusal, by the service's status code.
///
/// WHY the reason is mapped here and not carried from the wire: searchd's
/// refusal carries the status code and no reason text -- the service logs its
/// own reason and sends the code -- so the surface's honest sentence is chosen
/// from the code the platform did send.
pub fn retrieval_refusal_reason(status: u32) -> &'static str {
    match status {
        interos_std::ai::STATUS_UNAVAILABLE => "the search service reported unavailable",
        _ => "the search service refused the query",
    }
}

/// Sends one framed search request to the service that owns the corpus.
///
/// WHY the search service only: it holds the documents and answers with the
/// corpus it embedded. The inference service is not a fallback -- it refuses
/// every search by policy, and the refusal still spends the caller's search
/// authority -- so when the registry says searchd cannot answer, no request is
/// sent and the caller is told [`SearchRequestOutcome::ServiceDown`].
pub fn send_service_search_request(query: &[u8]) -> SearchRequestOutcome {
    // WHY the length is checked before the target: a query the frame cannot
    // carry must not spend the caller's search authority on a guaranteed cut
    // -- the refusal is about the query, and the caller says so on the surface
    // rather than searching for the first N bytes of what the person typed.
    if query.len() > SEARCH_QUERY_MAX {
        return SearchRequestOutcome::TooLong;
    }

    let Some(target) =
        search_request_target(service_can_answer(interos_std::ai::SERVICE_SEARCH))
    else {
        return SearchRequestOutcome::ServiceDown;
    };

    // WHY the buffer is the mailbox's own bound: the frame's room for the
    // query is [`SEARCH_QUERY_MAX`], derived from this same constant, so the
    // check above and the frame below can never disagree about the room.
    let mut req_buf = [0u8; interos_std::IPC_MAX_PAYLOAD];
    let req_len = frame_search_request(query, &mut req_buf);
    if req_len == 0 {
        return SearchRequestOutcome::SendFailed;
    }

    // WHY the queue is emptied first: the request waits for the typing to
    // settle, and by the time it goes out a reply to an earlier finished
    // request may still be in the mailbox; reading that as this request's
    // answer would put one question's numbers on another question's rows.
    discard_stale_answers(&[
        interos_std::ai::MSG_TYPE_SEARCH,
        interos_std::ai::MSG_TYPE_SEARCH_CHUNK,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
    ]);

    if interos_std::ipc_send(target, interos_std::ai::MSG_TYPE_SEARCH, &req_buf[..req_len]).is_ok()
    {
        SearchRequestOutcome::Sent
    } else {
        SearchRequestOutcome::SendFailed
    }
}

/// What the search service answered for one retrieval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetrievalAnswer {
    /// A validated frame of ranked hits for the query.
    Frame(usize),
    /// The service refused the query; the status is the service's own code.
    ///
    /// WHY a refusal is an answer of its own: the platform did answer -- it said
    /// no -- and a shell that dropped that silence would stay lexical with no
    /// line saying the retrieval service could not answer.
    Refused(u32),
}

/// Collects a retrieval frame that has arrived, without waiting for one.
///
/// WHY the answer is collected and not waited for: the service embeds the
/// query with the device's own engine, and that run reads the whole model file
/// again. A shell that blocked on it would stop answering taps for the length
/// of a model pass, so the request goes out, the shell keeps ranking with what
/// it has, and the answer is collected when it lands.
///
/// WHY the take goes through [`take_mailbox_message`]: the old read consumed
/// whatever was first in the mailbox -- the kernel's copies of input events, a
/// reply belonging to another request -- and spent it on a message that was not
/// this reader's, so the answer this request was waiting for could sit behind a
/// message the collector threw away.
pub fn collect_service_search_frame(
    out_frame: &mut [u8; SEARCH_FRAME_MAX],
) -> Option<RetrievalAnswer> {
    let msg = take_mailbox_message(|sender, msg_type| {
        (interos_std::service_peer_matches(interos_std::ai::SERVICE_INFERENCE, sender)
            || interos_std::service_peer_matches(interos_std::ai::SERVICE_SEARCH, sender))
            && (msg_type == interos_std::ai::MSG_TYPE_SEARCH
                || msg_type == interos_std::ai::MSG_TYPE_SEARCH_CHUNK)
    })?;

    if msg.msg_type == interos_std::ai::MSG_TYPE_SEARCH_CHUNK {
        let Some(notice) = interos_std::ai::AiStreamNotice::from_bytes(&msg.bytes[..msg.len])
        else {
            return None;
        };
        if notice.status != interos_std::ai::STATUS_SUCCESS {
            return Some(RetrievalAnswer::Refused(notice.status));
        }
        let want = notice.streamed_len as usize;
        if notice.streamed_len != notice.total_len || want > out_frame.len()
            || notice.pipe_id == interos_std::ai::NO_ANSWER_PIPE { return None; }
        let mut collected = 0usize;
        while collected < want {
            let cap = (want - collected).min(interos_std::ai::ANSWER_SLOT_BYTES);
            match interos_std::shm_pipe_receive(
                notice.pipe_id,
                &mut out_frame[collected..collected + cap],
            ) {
                Ok(read) if read > 0 => collected += read.min(cap),
                _ => break,
            }
        }
        if collected != want { return None; }
        let frame_len = collected;
        validate_search_frame(&out_frame[..frame_len], None)?;
        Some(RetrievalAnswer::Frame(frame_len))
    } else {
        // The inline form: the 24-byte `AiInferenceResponse` header, then the
        // frame. A refusal's status travels in the header, so it is read before
        // the frame is validated -- a refused query is an answer, not a
        // malformed one.
        let hdr_len = core::mem::size_of::<interos_std::ai::AiInferenceResponse>();
        if msg.len < hdr_len {
            return None;
        }
        let resp = unsafe {
            core::ptr::read_unaligned(
                msg.bytes.as_ptr() as *const interos_std::ai::AiInferenceResponse,
            )
        };
        if resp.status != interos_std::ai::STATUS_SUCCESS {
            return Some(RetrievalAnswer::Refused(resp.status));
        }
        let take = msg.len.min(out_frame.len());
        out_frame[..take].copy_from_slice(&msg.bytes[..take]);
        let frame_len = take;
        validate_search_frame(&out_frame[..frame_len], None)?;
        Some(RetrievalAnswer::Frame(frame_len))
    }
}

/// Maps an action query into a tool ID and its argument slice for Do mode.
pub fn parse_action_query(query: &[u8]) -> Option<(u32, &[u8])> {
    let mut q = query;
    while let Some((&b' ', rest)) = q.split_first() {
        q = rest;
    }
    // 1. Dynamic schema matching against installed AppMCP tool registry
    let registry = interos_std::appmcp::DynamicToolRegistry::canonical();
    if let Some((tool_id, args)) = registry.match_intent(q) {
        return Some((tool_id, args));
    }

    // 2. Deterministic bootstrap / fallback parser
    if starts_with_ignore_case(q, b"note ") {
        Some((interos_std::appmcp::TOOL_ID_NOTES_CREATE, &q[5..]))
    } else if starts_with_ignore_case(q, b"calc ") {
        Some((interos_std::appmcp::TOOL_ID_CALCULATOR_EVAL, &q[5..]))
    } else if starts_with_ignore_case(q, b"eval ") {
        Some((interos_std::appmcp::TOOL_ID_CALCULATOR_EVAL, &q[5..]))
    } else if starts_with_ignore_case(q, b"call ") {
        Some((interos_std::appmcp::TOOL_ID_DIALER_CALL, &q[5..]))
    } else if starts_with_ignore_case(q, b"dial ") {
        Some((interos_std::appmcp::TOOL_ID_DIALER_CALL, &q[5..]))
    } else if starts_with_ignore_case(q, b"play ") {
        Some((interos_std::appmcp::TOOL_ID_MUSIC_PLAY, &q[5..]))
    } else if eq_ignore_case(q, b"pause") {
        Some((interos_std::appmcp::TOOL_ID_MUSIC_PAUSE, b""))
    } else if starts_with_ignore_case(q, b"setting ") {
        Some((interos_std::appmcp::TOOL_ID_SETTINGS_SET, &q[8..]))
    } else if starts_with_ignore_case(q, b"set ") {
        Some((interos_std::appmcp::TOOL_ID_SETTINGS_SET, &q[4..]))
    } else {
        None
    }
}

/// The most bytes one generation answer, or one refusal reason, the shell keeps.
///
/// WHY a bound at all: the mailbox carries sixty-four bytes and the answer pipe
/// carries more, but the Ask card's body buffer is this size, and a reply that
/// does not fit is cut to what fits rather than overflowing the state that
/// paints it.
pub const GENERATE_ANSWER_MAX: usize = 192;

/// The most bytes of a person's question one generation request can carry.
///
/// WHY it is derived and not typed: the mailbox carries `IPC_MAX_PAYLOAD`
/// bytes and the framed request spends `size_of::<AiInferenceRequest>()` of
/// them on its header, so the room left for the question is whatever the
/// header leaves. A hand-written capacity would drift from the transport it
/// claims to describe the moment either side changed; this one moves with
/// them.
///
/// WHY the launcher must know it at all: the question is what the person
/// asked. A request that cut the question to the channel's room would have
/// the model answer a question the person did not ask, while the shell
/// recorded that it had asked the whole one -- so `send_generation_request`
/// refuses a question longer than this rather than cutting it.
pub const GENERATE_QUESTION_MAX: usize =
    interos_std::IPC_MAX_PAYLOAD - core::mem::size_of::<interos_std::ai::AiInferenceRequest>();

/// The words the Ask card carries when the question is longer than the
/// platform's request channel can carry.
///
/// WHY the card must say this: the question did not go, and a blank card over
/// an unasked question would read as a question the platform had been asked
/// and was still deciding. WHY the number is checked and not only typed: the
/// words name a capacity, and a capacity that drifted from the transport
/// would be the platform lying about its own room -- the gate below ties the
/// sentence's number to [`GENERATE_QUESTION_MAX`] at compile time, so a
/// change to the mailbox or the header breaks the build instead of changing
/// what the person is told.
pub const GENERATE_QUESTION_TOO_LONG: &str =
    "The question did not go: the platform's request channel carries at most 40 bytes.";

/// The words the Ask card carries when the question fit but the platform did
/// not take the request: the question did not go, and the channel was not the
/// reason.
pub const GENERATE_REQUEST_NOT_TAKEN: &str =
    "The question did not go: the platform did not take the request.";

/// The last number a sentence names, parsed as an unsigned decimal.
///
/// WHY this exists: the refusal words on the surface name the platform's
/// capacity, and this parser is what lets a compile-time gate -- and a host
/// test -- tie the number in the words to the capacity derived from the
/// transport, so neither can drift from the other unnoticed.
pub const fn last_number_in(sentence: &str) -> Option<usize> {
    let bytes = sentence.as_bytes();
    let len = bytes.len();
    // SAFETY: every read below stays inside `[base, base + len)`: the loop
    // indices are bounded by `at`, which never exceeds `len`, and a token is
    // read only when `end < at`, i.e. when it holds at least one byte.
    // WHY raw pointers and not slice indexing: indexing a slice goes through
    // `core::ops::Index`, which is not stable as a const trait, and this
    // parser must run inside a `const` gate.
    let base = bytes.as_ptr();
    let mut at = len;
    while at > 0 {
        let mut end = at;
        while end > 0 && unsafe { *base.add(end - 1) } != b' ' {
            end -= 1;
        }
        if end < at {
            let mut value = 0usize;
            let mut is_number = true;
            let mut i = end;
            while i < at {
                let digit = unsafe { *base.add(i) };
                if digit < b'0' || digit > b'9' {
                    is_number = false;
                    break;
                }
                value = value * 10 + (digit - b'0') as usize;
                i += 1;
            }
            if is_number {
                return Some(value);
            }
        }
        at = end;
        while at > 0 && unsafe { *base.add(at - 1) } == b' ' {
            at -= 1;
        }
    }
    None
}

// WHY a `match` gate and not `assert!(... == Some(...))`: comparing an
// `Option` in a const context goes through `PartialEq`, which is not stable
// as a const trait; primitive integer comparison in the guard is.
const _: () = match last_number_in(GENERATE_QUESTION_TOO_LONG) {
    Some(capacity) if capacity == GENERATE_QUESTION_MAX => {}
    _ => panic!("the ask refusal must name the capacity the transport implies"),
};

/// What sending one generation request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateSend {
    /// The question fit the channel and the platform took the request.
    Sent,
    /// The question is longer than the request channel can carry. Nothing was
    /// sent: the channel has no room, and the caller must tell the person the
    /// limit rather than let the platform answer a cut question.
    TooLong,
    /// Nothing was sent, and the channel was not the reason: an empty question
    /// has nothing to ask, and a refused transport took no request.
    NotSent,
}

/// Frames one generation request -- the `AiInferenceRequest` header, then the
/// whole question -- into `out`, returning the bytes written.
///
/// WHY this refuses and does not cut: the header declares `input_len` as the
/// bytes the platform should read, and a frame cut to the channel's room would
/// have the model answer a question the person did not ask while the shell
/// recorded that it asked the whole one. A question the channel cannot carry
/// is refused, and the caller says so; a question that fits is framed whole,
/// and the frame's own `input_len` says the whole length.
///
/// WHY this is a pure function: the frame is the contract between the person's
/// question and the platform's channel, and a host test can pin both
/// directions -- refusal at the limit and wholeness below it -- without a
/// device.
pub fn frame_generate_request(prompt: &[u8], out: &mut [u8]) -> Option<usize> {
    let req_size = core::mem::size_of::<interos_std::ai::AiInferenceRequest>();
    if prompt.is_empty()
        || prompt.len() > GENERATE_QUESTION_MAX
        || out.len() < req_size + prompt.len()
    {
        return None;
    }
    let req = interos_std::ai::AiInferenceRequest {
        model_id: interos_std::ai::MODEL_ROLE_GENERATIVE_TEXT, // Decoupled GenerativeText semantic role
        target_dim: 0,
        input_len: prompt.len() as u32,
        flags: 0,
        input_offset: 0,
    };
    let req_bytes = unsafe { core::slice::from_raw_parts(&req as *const _ as *const u8, req_size) };
    out[..req_size].copy_from_slice(req_bytes);
    out[req_size..req_size + prompt.len()].copy_from_slice(prompt);
    Some(req_size + prompt.len())
}

/// Sends one generation request to the inference daemon (aid) for Ask mode.
///
/// WHY the request is sent and not waited on: a real generation takes far
/// longer than the shell's poll window, and a shell that blocked on it would
/// stop answering taps for the length of a model pass. The request goes out,
/// the shell keeps running, and [`collect_generate_answer`] collects the answer
/// when it lands -- at most one request is outstanding at a time, decided by
/// [`ask_generation_due`] at the caller.
///
/// WHY the queue is emptied first: a generation that outlasted the shell's wait
/// still answers eventually, and its notice would otherwise be read as the
/// answer to this prompt. This is the Agent Manager's `discard_stale_answers`
/// approach applied to the same mailbox. The framing refusal happens before
/// the drain, so a refused send has no side effects at all.
///
/// WHY a question longer than the channel is refused and not cut: the cut
/// question would be answered as a question nobody asked, and the caller would
/// have said it asked the whole one. [`GenerateSend::TooLong`] tells the caller
/// the question did not go, and the caller says so on the surface; no model
/// pass is spent on a question that did not arrive.
pub fn send_generation_request(prompt: &[u8]) -> GenerateSend {
    if prompt.is_empty() {
        return GenerateSend::NotSent;
    }
    let target = interos_std::ai::SERVICE_INFERENCE_TASK_ID;
    let mut payload = [0u8; interos_std::IPC_MAX_PAYLOAD];
    let Some(frame_len) = frame_generate_request(prompt, &mut payload) else {
        return GenerateSend::TooLong;
    };

    discard_stale_answers(&[
        interos_std::ai::MSG_TYPE_GENERATE,
        interos_std::ai::MSG_TYPE_GENERATE_CHUNK,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
    ]);

    if interos_std::ipc_send(target, interos_std::ai::MSG_TYPE_GENERATE, &payload[..frame_len]).is_ok() {
        GenerateSend::Sent
    } else {
        GenerateSend::NotSent
    }
}

/// What one generation reply said, parsed from the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateOutcome {
    /// The platform answered: `len` bytes of the answer are in the caller's buffer.
    Answered { len: usize },
    /// The platform refused: `status` is the reply's own code and `reason_len`
    /// bytes of the platform's reason text are in the caller's buffer.
    ///
    /// WHY the reason is the platform's own text: the service answers a refusal
    /// with the sentence that says why -- "Inference service busy: active
    /// generation in progress", "Inference service unavailable", or the weights
    /// declaration -- and a shell that replaced every one of them with a single
    /// invented sentence reported a refusal the platform never gave.
    Refused { status: u32, reason_len: usize },
    /// The reply was too short for its shape, or was not a generation reply at
    /// all. A short reply is refused rather than read past.
    Unreadable,
}

/// Parses an inline `MSG_TYPE_GENERATE` reply: the 24-byte
/// `AiInferenceResponse` header, then the answer -- or, on a refusal, the
/// platform's reason text -- at offset 24.
///
/// WHY this is a pure function: the reply is a header-then-payload frame, and
/// the launcher used to read the header's bytes as the payload and answer every
/// failure with one invented sentence. The parse is the defect; the parse is
/// what the tests pin.
pub fn parse_inline_generate(reply: &[u8], out: &mut [u8]) -> GenerateOutcome {
    let hdr_len = core::mem::size_of::<interos_std::ai::AiInferenceResponse>();
    if reply.len() < hdr_len {
        return GenerateOutcome::Unreadable;
    }
    let hdr = unsafe {
        core::ptr::read_unaligned(reply.as_ptr() as *const interos_std::ai::AiInferenceResponse)
    };
    let data = &reply[hdr_len..];
    let take = data.len().min(out.len());
    out[..take].copy_from_slice(&data[..take]);
    if hdr.status == interos_std::ai::STATUS_SUCCESS {
        GenerateOutcome::Answered { len: take }
    } else {
        GenerateOutcome::Refused {
            status: hdr.status,
            reason_len: take,
        }
    }
}

/// Parses a streamed (`MSG_TYPE_GENERATE_CHUNK`) answer whose bytes were
/// drained from the notice's pipe: `piped` are those bytes.
///
/// WHY the reason travels over the pipe and not in the notice: the notice is
/// sixteen bytes and names the channel; the platform's own words -- answer or
/// refusal reason -- travel over the channel the notice names. A refusal whose
/// notice carried no reason bytes is reported as a refusal with no reason,
/// never as a reason the shell invented.
pub fn parse_streamed_generate(status: u32, piped: &[u8], out: &mut [u8]) -> GenerateOutcome {
    let take = piped.len().min(out.len());
    out[..take].copy_from_slice(&piped[..take]);
    if status == interos_std::ai::STATUS_SUCCESS {
        GenerateOutcome::Answered { len: take }
    } else {
        GenerateOutcome::Refused {
            status,
            reason_len: take,
        }
    }
}

/// Collects one generation answer or refusal that has arrived, without waiting
/// for one.
///
/// WHY the answer is collected and not waited for: a real generation takes far
/// longer than the shell's poll window, and a shell that blocked on it would
/// stop answering taps for the length of a model pass. The old read polled once
/// for fifty ticks and then took whatever was first in the mailbox -- which was
/// usually nothing yet, or the kernel's copy of an input event -- and answered
/// every such outcome with the same invented sentence about weights.
pub fn collect_generate_answer(out: &mut [u8]) -> Option<GenerateOutcome> {
    let msg = take_mailbox_message(|sender, msg_type| {
        interos_std::service_peer_matches(interos_std::ai::SERVICE_INFERENCE, sender)
            && (msg_type == interos_std::ai::MSG_TYPE_GENERATE
                || msg_type == interos_std::ai::MSG_TYPE_GENERATE_CHUNK)
    })?;

    if msg.msg_type == interos_std::ai::MSG_TYPE_GENERATE_CHUNK {
        let Some(notice) = interos_std::ai::AiStreamNotice::from_bytes(&msg.bytes[..msg.len])
        else {
            return Some(GenerateOutcome::Unreadable);
        };
        let mut piped = [0u8; GENERATE_ANSWER_MAX];
        let want = (notice.streamed_len as usize).min(piped.len());
        let mut collected = 0usize;
        while collected < want {
            let cap = (want - collected).min(interos_std::ai::ANSWER_SLOT_BYTES);
            match interos_std::shm_pipe_receive(
                notice.pipe_id,
                &mut piped[collected..collected + cap],
            ) {
                Ok(r) if r > 0 => collected += r.min(cap),
                _ => break,
            }
        }
        Some(parse_streamed_generate(notice.status, &piped[..collected], out))
    } else {
        Some(parse_inline_generate(&msg.bytes[..msg.len], out))
    }
}

/// Whether a generation request should go out now.
///
/// WHY this is a pure function of the facts and not of the state: the rule is
/// the contract. A generation is one model pass on the device -- the most
/// expensive thing the shell asks for -- so the request goes out only for a
/// query the person has finished typing (`typed_settled`), only after the
/// typing has been quiet for the quiet period, and never while an earlier
/// request is still outstanding (`outstanding`). Splitting the rule from the
/// state lets a host test pin it: a second keystroke while a request is
/// outstanding produces no second request, and a request goes out only after
/// the quiet period.
pub fn ask_generation_due(
    query_len: usize,
    typed_settled: bool,
    outstanding: bool,
    now: u64,
    typed_tick: u64,
    quiet_ticks: u64,
) -> bool {
    query_len > 0
        && typed_settled
        && !outstanding
        && now.saturating_sub(typed_tick) >= quiet_ticks
}

static mut CURRENT_PROPOSED_PLAN_ID: u64 = 0;
static mut CURRENT_PROPOSED_PLAN_GEN: u64 = 0;

/// What an agent plan reply said, parsed from the wire shape the service writes.
///
/// WHY this exists as a pure function: the service answers every plan request
/// with a 24-byte `AiInferenceResponse` header followed by the payload -- the
/// plan's status byte for APPROVE and CANCEL, and for PROPOSE the status byte
/// plus the plan id and generation -- and the launcher used to read the header's
/// own bytes as the payload. A successful proposal then read back as the header's
/// status 0 ("Proposed", never "AwaitingConsent"), the stored plan id and
/// generation were the header's dimensions and latency, and a refusal's status
/// code read as a plan status: an unauthorised caller (3) painted as "Action
/// completed successfully" and a locked device (4) as "Action cancelled by
/// user". The parse is the defect; the parse is what the tests pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentPlanReply {
    /// The header said SUCCESS and the payload names the plan's own status.
    Plan {
        /// The plan's status byte (`interos_std::companion::PlanStatus`).
        status: u8,
        /// The plan id, present in a PROPOSE reply.
        plan_id: Option<u64>,
        /// The plan generation, present in a PROPOSE reply.
        generation: Option<u64>,
    },
    /// The header's status was not SUCCESS: the platform refused. The payload
    /// after the header is the platform's reason text.
    Refused {
        /// The service's refusal code, carried in the header's status.
        status: u32,
        /// The platform's reason text, copied out of the reply payload.
        reason: [u8; PLAN_REFUSAL_REASON_MAX],
        /// How many bytes of the reason are meaningful; zero when the reply
        /// carried none.
        reason_len: usize,
    },
    /// The reply is too short for its shape: fewer bytes than the header alone,
    /// or a SUCCESS that names no plan status at all.
    Truncated,
}

/// The most bytes a refusal reason can carry on the wire.
///
/// WHY it is derived and not typed: the mailbox carries sixty-four bytes and the
/// reply header takes twenty-four, so the payload -- the reason text -- can be
/// at most forty bytes longer than nothing.
pub const PLAN_REFUSAL_REASON_MAX: usize =
    interos_std::IPC_MAX_PAYLOAD - core::mem::size_of::<interos_std::ai::AiInferenceResponse>();

/// Parses one agent plan reply: the 24-byte header, then the payload.
///
/// The header's `status` is the service's own verdict: `STATUS_SUCCESS` means
/// the payload is the plan's bytes; anything else is a refusal whose reason text
/// follows the header. A reply shorter than the header is refused rather than
/// read past -- there is no plan status in it to report.
pub fn parse_agent_plan_reply(reply: &[u8]) -> AgentPlanReply {
    let hdr_len = core::mem::size_of::<interos_std::ai::AiInferenceResponse>();
    if reply.len() < hdr_len {
        return AgentPlanReply::Truncated;
    }
    let hdr = unsafe {
        core::ptr::read_unaligned(reply.as_ptr() as *const interos_std::ai::AiInferenceResponse)
    };
    let payload = &reply[hdr_len..];
    if hdr.status != interos_std::ai::STATUS_SUCCESS {
        let mut reason = [0u8; PLAN_REFUSAL_REASON_MAX];
        let take = payload.len().min(reason.len());
        reason[..take].copy_from_slice(&payload[..take]);
        return AgentPlanReply::Refused {
            status: hdr.status,
            reason,
            reason_len: take,
        };
    }
    // SUCCESS: the payload is the plan's own bytes. A SUCCESS that names no plan
    // status is as unreadable as a header that did not arrive: the shell reports
    // neither.
    let Some((&status_byte, rest)) = payload.split_first() else {
        return AgentPlanReply::Truncated;
    };
    AgentPlanReply::Plan {
        status: status_byte,
        plan_id: if rest.len() >= 8 {
            Some(u64::from_le_bytes(rest[..8].try_into().unwrap()))
        } else {
            None
        },
        generation: if rest.len() >= 16 {
            Some(u64::from_le_bytes(rest[8..16].try_into().unwrap()))
        } else {
            None
        },
    }
}

/// Waits up to the plan reply's budget and takes it, or reports that no readable
/// reply arrived.
///
/// WHY bounded rounds after the first wait: the wait ends when the mailbox
/// first becomes non-empty, and the first message in is not always the agent's
/// reply -- the kernel copies every input event it routes to this task into the
/// same mailbox, and [`take_mailbox_message`] drains those. A round that drains
/// noise and finds the mailbox empty gets a few more ticks, so waking on the
/// wrong message does not spend the whole wait.
fn take_agent_plan_reply() -> Option<MailboxMessage> {
    let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG, 50);
    let mut msg = take_mailbox_message(agent_plan_claims);
    for _ in 0..3 {
        if msg.is_some() {
            break;
        }
        let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG, 10);
        msg = take_mailbox_message(agent_plan_claims);
    }
    msg
}

/// Queries the agent daemon (agentd) with Opcode 1 to propose an execution plan.
///
/// WHY the reply is parsed as header-then-payload: see [`parse_agent_plan_reply`].
/// The plan id and generation are stored exactly as the service sent them, so
/// the approve request carries the bytes the service will match.
pub fn query_agent_propose_plan(tool_id: u32, args: &[u8]) -> Result<AgentPlanReply, ()> {
    let mut req = [0u8; 64];
    req[0] = 1; // Opcode 1: PROPOSE
    req[1..5].copy_from_slice(&tool_id.to_le_bytes());
    let copy_args = args.len().min(req.len() - 5);
    req[5..5 + copy_args].copy_from_slice(&args[..copy_args]);

    discard_stale_answers(&[interos_std::ai::MSG_TYPE_AGENT_PLAN]);
    if interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req[..5 + copy_args],
    ).is_err() {
        return Err(());
    }

    let Some(msg) = take_agent_plan_reply() else {
        // Fail closed: timeout, invalid sender, missing response produces explicit error
        return Err(());
    };
    let reply = parse_agent_plan_reply(&msg.bytes[..msg.len]);
    if let AgentPlanReply::Plan {
        plan_id: Some(pid),
        generation: Some(gen),
        ..
    } = reply
    {
        unsafe {
            CURRENT_PROPOSED_PLAN_ID = pid;
            CURRENT_PROPOSED_PLAN_GEN = gen;
        }
    }
    match reply {
        AgentPlanReply::Plan { .. } | AgentPlanReply::Refused { .. } => Ok(reply),
        AgentPlanReply::Truncated => Err(()),
    }
}

/// Dispatches Opcode 2 (APPROVE) to agentd to execute the consented tool action.
///
/// WHY the stored identifiers are cleared when the service answered with a plan
/// status or with nothing readable: the plan is consumed by the answer --
/// executed, or terminally refused -- and a late second approve must not name a
/// plan the service has moved past. WHEN they are kept: a refusal leaves the
/// plan where it was (the service refused before consuming it, e.g. the device
/// was locked), so the person can retry the same consent once the reason
/// passes -- the service re-validates the plan id and generation on every
/// attempt, so a retry is checked, not trusted.
pub fn query_agent_approve_plan() -> Result<AgentPlanReply, ()> {
    let pid = unsafe { CURRENT_PROPOSED_PLAN_ID };
    let pgen = unsafe { CURRENT_PROPOSED_PLAN_GEN };
    if pid == 0 {
        return Err(());
    }
    let mut req = [0u8; 17];
    req[0] = 2; // Opcode 2: APPROVE
    req[1..9].copy_from_slice(&pid.to_le_bytes());
    req[9..17].copy_from_slice(&pgen.to_le_bytes());
    discard_stale_answers(&[interos_std::ai::MSG_TYPE_AGENT_PLAN]);
    if interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req,
    ).is_err() {
        return Err(());
    }
    let Some(msg) = take_agent_plan_reply() else {
        // Fail closed: timeout, invalid sender, missing response produces explicit error
        return Err(());
    };
    let reply = parse_agent_plan_reply(&msg.bytes[..msg.len]);
    match reply {
        AgentPlanReply::Plan { .. } | AgentPlanReply::Truncated => {
            unsafe {
                CURRENT_PROPOSED_PLAN_ID = 0;
                CURRENT_PROPOSED_PLAN_GEN = 0;
            }
        }
        AgentPlanReply::Refused { .. } => {}
    }
    match reply {
        AgentPlanReply::Plan { .. } | AgentPlanReply::Refused { .. } => Ok(reply),
        AgentPlanReply::Truncated => Err(()),
    }
}

/// Dispatches Opcode 3 (CANCEL) to agentd to abort the proposed plan.
///
/// WHY the reply is taken even though its content is not branched on: the
/// service answers every plan request, and a reply this process does not take
/// out of the mailbox sits in front of the next reader's answer -- the Ask
/// collector and the retrieval collector would each stop on it. The content is
/// not branched on because the cancel is this process's own act: the surface
/// says the person cancelled the plan, whatever the service's ack says about a
/// plan that may no longer have existed.
pub fn query_agent_cancel_plan() -> Result<(), ()> {
    let pid = unsafe { CURRENT_PROPOSED_PLAN_ID };
    let pgen = unsafe { CURRENT_PROPOSED_PLAN_GEN };
    let mut req = [0u8; 17];
    req[0] = 3; // Opcode 3: CANCEL
    req[1..9].copy_from_slice(&pid.to_le_bytes());
    req[9..17].copy_from_slice(&pgen.to_le_bytes());
    unsafe {
        CURRENT_PROPOSED_PLAN_ID = 0;
        CURRENT_PROPOSED_PLAN_GEN = 0;
    }
    discard_stale_answers(&[interos_std::ai::MSG_TYPE_AGENT_PLAN]);
    let _ = interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req,
    );
    let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG, 50);
    let _ = take_mailbox_message(agent_plan_claims);
    Ok(())
}

/// Compares two byte runs without regard to case.
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Whether `haystack` starts with `needle`, ignoring case.
pub fn starts_with_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

/// Whether `haystack` contains `needle`, ignoring case.
pub fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let mut at = 0usize;
    while at + needle.len() <= haystack.len() {
        if haystack[at..at + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        at += 1;
    }
    false
}

/// Whether a word of `haystack` starts with `needle`.
///
/// WHY the word boundary: a search for "set" should find "Settings" and
/// "Wallpaper", and not "Sunset". A plain substring test would answer yes to
/// the second as well, and every query would match half the index.
pub fn word_starts_with(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let mut at = 0usize;
    while at < haystack.len() {
        if is_word_start(haystack, at) && starts_with_ignore_case(&haystack[at..], needle) {
            return true;
        }
        at += 1;
    }
    false
}

/// Whether the byte at `at` begins a word.
fn is_word_start(text: &[u8], at: usize) -> bool {
    if at == 0 {
        return true;
    }
    let previous = text[at - 1];
    previous == b' ' || previous == b'-' || previous == b'_' || previous == b'.'
}

/// Whether any of the space-separated keywords matches the query.
fn keyword_matches(keywords: &[u8], query: &[u8]) -> bool {
    let mut at = 0usize;
    while at < keywords.len() {
        let mut end = at;
        while end < keywords.len() && keywords[end] != b' ' {
            end += 1;
        }
        let word = &keywords[at..end];
        if eq_ignore_case(word, query) || starts_with_ignore_case(word, query) {
            return true;
        }
        at = end + 1;
    }
    false
}

/// How many entries the index holds at most.
pub const MAX_ENTRIES: usize = 40;
/// How many results a search returns at most.
pub const MAX_HITS: usize = 20;

/// The list the search runs against.
#[derive(Debug, Clone, Copy)]
pub struct Index {
    entries: [Entry; MAX_ENTRIES],
    count: usize,
    apps: SourceState,
    settings: SourceState,
    files: SourceState,
    ai: SourceState,
}

impl Default for Index {
    fn default() -> Self {
        Self::new()
    }
}

impl Index {
    /// An empty index whose sources have all answered.
    pub const fn new() -> Index {
        Index {
            entries: [Entry {
                kind: SearchKind::App,
                title: [0; TITLE_MAX],
                title_len: 0,
                subtitle: [0; SUBTITLE_MAX],
                subtitle_len: 0,
                target: [0; TARGET_MAX],
                target_len: 0,
                keywords: [0; KEYWORDS_MAX],
                keywords_len: 0,
            }; MAX_ENTRIES],
            count: 0,
            apps: SourceState::Ready,
            settings: SourceState::Ready,
            files: SourceState::Ready,
            ai: SourceState::Unavailable("token prefix matching"),
        }
    }

    /// Empties the index, keeping the source states.
    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Adds an entry, if there is room for it.
    pub fn push(&mut self, entry: Entry) -> bool {
        if self.count >= MAX_ENTRIES {
            return false;
        }
        self.entries[self.count] = entry;
        self.count += 1;
        true
    }

    /// How many entries the index holds.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The entry at `index`.
    pub fn get(&self, index: usize) -> Option<&Entry> {
        if index < self.count {
            Some(&self.entries[index])
        } else {
            None
        }
    }

    /// Records whether the package registry answered.
    pub fn set_apps_state(&mut self, state: SourceState) {
        self.apps = state;
    }

    /// Records whether the settings catalogue answered.
    pub fn set_settings_state(&mut self, state: SourceState) {
        self.settings = state;
    }

    /// Records whether the file listing answered.
    pub fn set_files_state(&mut self, state: SourceState) {
        self.files = state;
    }

    /// Records whether the system AI embedding service answered.
    pub fn set_ai_state(&mut self, state: SourceState) {
        self.ai = state;
    }

    /// The state of the package registry.
    pub fn apps_state(&self) -> SourceState {
        self.apps
    }

    /// The state of the settings catalogue.
    pub fn settings_state(&self) -> SourceState {
        self.settings
    }

    /// The state of the file listing.
    pub fn files_state(&self) -> SourceState {
        self.files
    }

    /// The state of the system AI and embedding service.
    pub fn ai_state(&self) -> SourceState {
        self.ai
    }

    /// Runs `query` across the index and ranks what it finds.
    pub fn search<R: Ranker>(&self, query: &[u8], ranker: &R) -> Results {
        let mut results = Results::new();
        let mut apps = 0usize;
        let mut settings = 0usize;
        let mut files = 0usize;

        for index in 0..self.count {
            let entry = &self.entries[index];
            let Some(score) = ranker.score(query, entry) else {
                continue;
            };
            match entry.kind {
                SearchKind::App => apps += 1,
                SearchKind::Settings => settings += 1,
                SearchKind::File => files += 1,
            }
            results.insert(index as u16, score, entry.kind);
        }

        results.apps = self.category_status(self.apps, apps);
        results.settings = self.category_status(self.settings, settings);
        results.files = self.category_status(self.files, files);
        let total_matches = apps + settings + files;
        results.ai = self.category_status(self.ai, total_matches);
        results
    }

    fn category_status(&self, state: SourceState, matched: usize) -> CategoryStatus {
        match state {
            SourceState::Unavailable(reason) => CategoryStatus::Unavailable(reason),
            SourceState::Ready => {
                if matched > 0 {
                    CategoryStatus::Matched(matched)
                } else {
                    CategoryStatus::NoMatch
                }
            }
        }
    }
}

/// One result.
#[derive(Debug, Clone, Copy)]
pub struct Hit {
    /// Where the result sits in the index.
    pub index: u16,
    /// The score the ranker gave it.
    pub score: u32,
    /// What kind of thing it is.
    pub kind: SearchKind,
}

/// What a search returned.
#[derive(Debug, Clone, Copy)]
pub struct Results {
    /// The hits, best first.
    pub hits: [Hit; MAX_HITS],
    /// How many hits there are.
    pub count: usize,
    /// What the app category says about the query.
    pub apps: CategoryStatus,
    /// What the settings category says about the query.
    pub settings: CategoryStatus,
    /// What the file category says about the query.
    pub files: CategoryStatus,
    /// What the AI category says about the query and embedding availability.
    pub ai: CategoryStatus,
}

impl Default for Results {
    fn default() -> Self {
        Self::new()
    }
}

impl Results {
    /// A result set with nothing in it.
    pub const fn new() -> Results {
        Results {
            hits: [Hit { index: 0, score: 0, kind: SearchKind::App }; MAX_HITS],
            count: 0,
            apps: CategoryStatus::NoMatch,
            settings: CategoryStatus::NoMatch,
            files: CategoryStatus::NoMatch,
            ai: CategoryStatus::Unavailable("token prefix matching"),
        }
    }

    /// The hit at `rank`.
    pub fn hit(&self, rank: usize) -> Option<&Hit> {
        if rank < self.count {
            Some(&self.hits[rank])
        } else {
            None
        }
    }

    /// Puts a hit in the list, keeping the list ordered by score.
    fn insert(&mut self, index: u16, score: u32, kind: SearchKind) {
        let hit = Hit { index, score, kind };
        if self.count >= MAX_HITS {
            // WHY the best hit is kept and the rest are dropped: a search that
            // listed more than the surface can show would have to leave the
            // ranking to the display, and the display shows the top of the
            // list anyway.
            if score <= self.hits[MAX_HITS - 1].score {
                return;
            }
            self.hits[MAX_HITS - 1] = hit;
        } else {
            self.hits[self.count] = hit;
            self.count += 1;
        }
        self.bubble();
    }

    /// Moves the last hit into its place, best first.
    ///
    /// WHY a bubble and not a sort: the list is at most twenty long and is
    /// built one hit at a time, so the one element that can be out of place
    /// is the one just added.
    fn bubble(&mut self) {
        let mut at = self.count;
        while at > 1 {
            let upper = self.hits[at - 2];
            let lower = self.hits[at - 1];
            if self.ordering(upper) >= self.ordering(lower) {
                break;
            }
            self.hits[at - 2] = lower;
            self.hits[at - 1] = upper;
            at -= 1;
        }
    }

    /// The sort key of a hit.
    ///
    /// WHY the kind is in the key: two things can score the same -- an app
    /// called "Files" and a file called "Files" -- and the user reading the
    /// list should meet the app first, because that is the thing people mean
    /// when they type a name.
    fn ordering(&self, hit: Hit) -> u32 {
        (hit.score << 8) | (hit.kind.order() as u32)
    }
}

// -----------------------------------------------------------------------------
// The lines the search surface may ink
// -----------------------------------------------------------------------------

/// How many rows the search surface's list region can ink.
///
/// WHY this reads [`crate::layout::SEARCH_MAX_ROWS`] and not its own number: the
/// row the painter inks and the row a tap resolves are the same rectangle only
/// while both read one count, and the band a keystroke repaints is measured
/// against the layout's number by `apps/launcher/src/tests.rs`.
pub const MAX_LIST_ROWS: usize = crate::layout::SEARCH_MAX_ROWS;

/// The one hint the query field carries while nobody has typed a needle.
///
/// WHY the copy lives here: it is a *hint*, not a result, and the rule that keeps
/// it a hint -- inked only while the field is empty, and only inside the field --
/// has to be in one place a host test can reach. A surface that writes its own
/// copy of that rule is a surface that can ink it in a row slot.
pub const FIELD_HINT: &[u8] = b"Search apps, settings and files";

/// One row the list region holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListRow {
    /// The rank of the hit this row paints; a tap on the row opens this hit.
    pub rank: usize,
    /// Where the entry this row names sits in the index.
    pub entry: usize,
}

/// The rows the list region holds for one answer.
///
/// WHY a type and not a loop in the painter: the surface used to walk the ranking
/// inside its own `build`, stop at the first hit the index could not name, and
/// hand the tap path a *different* number -- the ranking's own count -- to hit-test
/// against. So the panel inked two rows, answered taps on six, and the slots under
/// the ink held nothing but whatever the last frame left there. One list, built
/// from the answer and the index together, is the only arrangement where the paint
/// and the tap cannot disagree about which rows exist.
#[derive(Clone, Copy)]
pub struct ListRows {
    rows: [Option<ListRow>; MAX_LIST_ROWS],
    len: usize,
}

impl ListRows {
    /// A list with nothing in it.
    pub const fn none() -> ListRows {
        ListRows {
            rows: [None; MAX_LIST_ROWS],
            len: 0,
        }
    }

    /// The rows the surface has to ink for this answer.
    ///
    /// WHY a hit whose entry the index cannot name is skipped rather than taken as
    /// the end of the list: the hits under it are still the answer the ranking
    /// returned, and a list that stops at a hole hides results behind it -- and
    /// WHY it is skipped rather than inked with a stale entry: a row painted from
    /// an entry the index no longer holds is ink standing over a region the service
    /// gave nothing for, which is the one thing this surface must not do.
    pub fn build(results: &Results, index: &Index) -> ListRows {
        let mut list = ListRows::none();
        let mut rank = 0usize;
        while rank < results.count && list.len < MAX_LIST_ROWS {
            let Some(hit) = results.hit(rank) else {
                break;
            };
            if index.get(hit.index as usize).is_some() {
                list.rows[list.len] = Some(ListRow {
                    rank,
                    entry: hit.index as usize,
                });
                list.len += 1;
            }
            rank += 1;
        }
        list
    }

    /// How many rows the list holds.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the list holds no row at all.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The row in the list's `slot`th place.
    pub fn get(&self, slot: usize) -> Option<ListRow> {
        if slot < self.len {
            self.rows[slot]
        } else {
            None
        }
    }

    /// The rank of the row (`x`, `y`) lands on, or `None` for a slot the list does
    /// not hold.
    ///
    /// WHY the rank and not the slot: the two are the same number only while every
    /// hit names an entry. Once a hit is skipped the third inked row is the answer
    /// to the person's *third* result, and opening the hit at slot three would open
    /// something else.
    pub fn row_at(&self, x: usize, y: usize) -> Option<usize> {
        let mut slot = 0usize;
        while slot < self.len {
            if row_rect(slot).contains(x, y) {
                return self.get(slot).map(|row| row.rank);
            }
            slot += 1;
        }
        None
    }
}

/// The rectangle of the list's `slot`th row.
///
/// WHY the slot and not the rank: the list is inked top-down in the slots it holds,
/// so the third inked row sits in the third slot whatever rank the ranking gave it
/// -- and the tap has to be answered from the same slot the painter filled.
pub fn row_rect(slot: usize) -> crate::layout::Rect {
    crate::layout::Rect::new(
        crate::layout::SEARCH_FIELD.x,
        crate::layout::search_row_top(slot),
        crate::layout::SEARCH_FIELD.w,
        crate::layout::SEARCH_ROW_H - 8,
    )
}

/// The field's hint: the copy it carries while nobody has typed a needle.
///
/// WHY `None` the moment a needle exists: a hint inked behind a typed query reads
/// as a suggestion the person did not ask for, sitting on top of what they typed.
pub const fn field_hint(needle_len: usize) -> Option<&'static [u8]> {
    if needle_len == 0 {
        Some(FIELD_HINT)
    } else {
        None
    }
}

/// Whether the line under the verdict card may be inked.
///
/// WHAT that line says: "Tap a result to open it. Backspace edits the query." Both
/// halves are promises about state the surface may not hold -- a row to tap, and a
/// query to edit -- so the line is inked only while both are true.
///
/// WHY it is not inked in the empty state at all: the alternative is to invent a
/// sentence for the region the answer left empty, and an invented sentence over
/// dead space is what the person reads as a result they did not get. The headline
/// above the list already says the one thing the surface knows -- "Type to search"
/// while nobody has typed, "No results" when a needle brought nothing back.
pub const fn foot_line_applies(needle_len: usize, rows: usize) -> bool {
    needle_len > 0 && rows > 0
}

#[cfg(test)]
mod complete_frame_tests {
    use super::*;
    #[test]
    fn incomplete_or_overclaimed_search_frames_are_not_results() {
        let mut frame = [0u8; SEARCH_REPLY_HDR];
        frame[0..4].copy_from_slice(&interos_std::ai::STATUS_SUCCESS.to_le_bytes());
        assert_eq!(validate_search_frame(&frame, None), Some((0, None)));
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(validate_search_frame(&frame, None), None);
        assert_eq!(frame_hit_count(&frame), 0);
        frame[4..8].copy_from_slice(&((SEARCH_MAX_HITS + 1) as u32).to_le_bytes());
        assert_eq!(validate_search_frame(&frame, None), None);
    }
}
