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

/// Sends one framed search request to the service that owns the corpus.
///
/// WHY the search service first: it holds the documents and answers with the
/// corpus it embedded. The inference service is the fallback, and the two
/// answer with the same frame.
pub fn send_service_search_request(query: &[u8]) -> bool {
    let mut req_buf = [0u8; 64];
    let req_len = frame_search_request(query, &mut req_buf);
    if req_len == 0 {
        return false;
    }

    let target = if service_can_answer(interos_std::ai::SERVICE_SEARCH) {
        interos_std::ai::SERVICE_SEARCH_TASK_ID
    } else {
        interos_std::ai::SERVICE_INFERENCE_TASK_ID
    };

    interos_std::ipc_send(target, interos_std::ai::MSG_TYPE_SEARCH, &req_buf[..req_len]).is_ok()
}

/// Collects a retrieval frame that has arrived, without waiting for one.
///
/// WHY the answer is collected and not waited for: the service embeds the
/// query with the device's own engine, and that run reads the whole model file
/// again. A shell that blocked on it would stop answering taps for the length
/// of a model pass, so the request goes out, the shell keeps ranking with what
/// it has, and the answer is collected when it lands.
pub fn collect_service_search_frame(out_frame: &mut [u8; SEARCH_FRAME_MAX]) -> Option<usize> {
    let mut rx_buf = [0u8; 64];
    let (sender, msg_type, rx_len) = interos_std::ipc::receive_any(&mut rx_buf).ok()?;
    if !interos_std::service_peer_matches(interos_std::ai::SERVICE_INFERENCE, sender)
        && !interos_std::service_peer_matches(interos_std::ai::SERVICE_SEARCH, sender)
    {
        return None;
    }

    let frame_len = if msg_type == interos_std::ai::MSG_TYPE_SEARCH_CHUNK {
        let notice = interos_std::ai::AiStreamNotice::from_bytes(&rx_buf[..rx_len])?;
        if notice.status != interos_std::ai::STATUS_SUCCESS {
            return None;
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
        collected
    } else if msg_type == interos_std::ai::MSG_TYPE_SEARCH {
        let take = rx_len.min(out_frame.len());
        out_frame[..take].copy_from_slice(&rx_buf[..take]);
        take
    } else {
        return None;
    };

    validate_search_frame(&out_frame[..frame_len], None)?;
    Some(frame_len)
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

/// Queries the inference daemon (aid) for text generation in Ask mode.
/// Fails closed and reports truthful unavailability if weights are missing.
pub fn query_service_generate(prompt: &[u8], out_buf: &mut [u8]) -> Result<usize, (u32, &'static str)> {
    if prompt.is_empty() {
        return Ok(0);
    }
    let target = interos_std::ai::SERVICE_INFERENCE_TASK_ID;
    let req = interos_std::ai::AiInferenceRequest {
        model_id: interos_std::ai::MODEL_ROLE_GENERATIVE_TEXT, // Decoupled GenerativeText semantic role
        target_dim: 0,
        input_len: prompt.len() as u32,
        flags: 0,
        input_offset: 0,
    };
    let mut payload = [0u8; 64];
    let req_size = core::mem::size_of::<interos_std::ai::AiInferenceRequest>();
    let req_bytes = unsafe { core::slice::from_raw_parts(&req as *const _ as *const u8, req_size) };
    payload[..req_size].copy_from_slice(req_bytes);
    let copy_prompt = prompt.len().min(payload.len().saturating_sub(req_size));
    payload[req_size..req_size + copy_prompt].copy_from_slice(&prompt[..copy_prompt]);

    if interos_std::ipc_send(target, interos_std::ai::MSG_TYPE_GENERATE, &payload[..req_size + copy_prompt]).is_err() {
        return Err((interos_std::ai::STATUS_UNAVAILABLE, "Inference service unavailable"));
    }

    let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG | interos_std::EVENT_SHM_READABLE, 50);

    let mut rx_buf = [0u8; 128];
    if let Ok((sender, msg_type, len)) = interos_std::ipc::receive_any(&mut rx_buf) {
        if !interos_std::service_peer_matches(interos_std::ai::SERVICE_INFERENCE, sender) {
            return Err((interos_std::ai::STATUS_UNAVAILABLE, "Invalid response sender"));
        }
        if msg_type == interos_std::ai::MSG_TYPE_GENERATE_CHUNK {
            if let Some(notice) = interos_std::ai::AiStreamNotice::from_bytes(&rx_buf[..len]) {
                if notice.status != interos_std::ai::STATUS_SUCCESS {
                    return Err((notice.status, "On-device generative stream unavailable: no local model weights loaded."));
                }
                let want = (notice.streamed_len as usize).min(out_buf.len());
                let mut collected = 0;
                while collected < want {
                    let cap = (want - collected).min(interos_std::ai::ANSWER_SLOT_BYTES);
                    match interos_std::shm_pipe_receive(notice.pipe_id, &mut out_buf[collected..collected + cap]) {
                        Ok(r) if r > 0 => collected += r.min(cap),
                        _ => break,
                    }
                }
                return Ok(collected);
            }
        } else if msg_type == interos_std::ai::MSG_TYPE_GENERATE {
            if len >= core::mem::size_of::<interos_std::ai::AiInferenceResponse>() {
                let resp = unsafe { core::ptr::read_unaligned(rx_buf.as_ptr() as *const interos_std::ai::AiInferenceResponse) };
                if resp.status != interos_std::ai::STATUS_SUCCESS {
                    return Err((resp.status, "On-device generative stream unavailable: no local model weights loaded."));
                }
                let data = &rx_buf[core::mem::size_of::<interos_std::ai::AiInferenceResponse>()..len];
                let take = data.len().min(out_buf.len());
                out_buf[..take].copy_from_slice(&data[..take]);
                return Ok(take);
            }
        }
    }
    Err((interos_std::ai::STATUS_UNAVAILABLE, "On-device generative stream unavailable: no local model weights loaded."))
}

static mut CURRENT_PROPOSED_PLAN_ID: u64 = 0;
static mut CURRENT_PROPOSED_PLAN_GEN: u64 = 0;

/// Queries the agent daemon (agentd) with Opcode 1 to propose an execution plan.
pub fn query_agent_propose_plan(tool_id: u32, args: &[u8]) -> Result<u32, ()> {
    let mut req = [0u8; 64];
    req[0] = 1; // Opcode 1: PROPOSE
    req[1..5].copy_from_slice(&tool_id.to_le_bytes());
    let copy_args = args.len().min(req.len() - 5);
    req[5..5 + copy_args].copy_from_slice(&args[..copy_args]);

    if interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req[..5 + copy_args],
    ).is_err() {
        return Err(());
    }

    let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG, 50);

    let mut rx_buf = [0u8; 64];
    if let Ok((sender, msg_type, len)) = interos_std::ipc::receive_any(&mut rx_buf) {
        if !interos_std::service_peer_matches(interos_std::ai::SERVICE_AGENT, sender) {
            return Err(());
        }
        if msg_type == interos_std::ai::MSG_TYPE_AGENT_PLAN && len >= 1 {
            if len >= 9 {
                let pid = u64::from_le_bytes([
                    rx_buf[1], rx_buf[2], rx_buf[3], rx_buf[4],
                    rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8],
                ]);
                unsafe { CURRENT_PROPOSED_PLAN_ID = pid; }
            }
            if len >= 17 {
                let pgen = u64::from_le_bytes([
                    rx_buf[9], rx_buf[10], rx_buf[11], rx_buf[12],
                    rx_buf[13], rx_buf[14], rx_buf[15], rx_buf[16],
                ]);
                unsafe { CURRENT_PROPOSED_PLAN_GEN = pgen; }
            }
            return Ok(rx_buf[0] as u32);
        }
    }
    // Fail closed: timeout, invalid sender, missing response produces explicit error
    Err(())
}

/// Dispatches Opcode 2 (APPROVE) to agentd to execute the consented tool action.
pub fn query_agent_approve_plan() -> Result<u32, ()> {
    let pid = unsafe { CURRENT_PROPOSED_PLAN_ID };
    let pgen = unsafe { CURRENT_PROPOSED_PLAN_GEN };
    if pid == 0 {
        return Err(());
    }
    let mut req = [0u8; 17];
    req[0] = 2; // Opcode 2: APPROVE
    req[1..9].copy_from_slice(&pid.to_le_bytes());
    req[9..17].copy_from_slice(&pgen.to_le_bytes());
    if interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req,
    ).is_err() {
        return Err(());
    }
    let _ = interos_std::event_poll(interos_std::EVENT_IPC_MSG, 50);
    let mut rx_buf = [0u8; 64];
    if let Ok((sender, msg_type, len)) = interos_std::ipc::receive_any(&mut rx_buf) {
        if interos_std::service_peer_matches(interos_std::ai::SERVICE_AGENT, sender)
            && msg_type == interos_std::ai::MSG_TYPE_AGENT_PLAN
            && len >= 1
        {
            unsafe {
                CURRENT_PROPOSED_PLAN_ID = 0;
                CURRENT_PROPOSED_PLAN_GEN = 0;
            }
            return Ok(rx_buf[0] as u32);
        }
    }
    // Fail closed: timeout, invalid sender, missing response produces explicit error
    Err(())
}

/// Dispatches Opcode 3 (CANCEL) to agentd to abort the proposed plan.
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
    let _ = interos_std::ipc_send(
        interos_std::ai::SERVICE_AGENT_TASK_ID,
        interos_std::ai::MSG_TYPE_AGENT_PLAN,
        &req,
    );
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
