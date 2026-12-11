// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Semantic search & RAG retrieval client for `searchd` (Service #13).
//!
//! WHAT THIS MODULE IS FOR: validating `searchd` availability and `CAP_SEARCH_SERVICE`
//! authority, encoding bounded `AiSearchRequest` queries honoring the device's
//! `SearchConfiguration`, and decoding `AiInferenceResponse` + `AiSearchHit` frames
//! without heap allocation or fabricated rankings.
//!
//! Strictly `#![no_std]`, zero heap allocation.

use interos_std as std;

use crate::{
    ProbeStatus, SearchConfiguration, ServiceRegistry, ServiceState, MAILBOX_PAYLOAD_MAX,
    MATRYOSHKA_DEFAULT_DIM, MAX_RESULTS_DEFAULT, SIMILARITY_DEFAULT_Q15,
};

pub const MAX_RAG_HITS: usize = 3;
pub const RAG_HIT_LABEL_MAX: usize = 44;
pub const RAG_QUERY_MAX: usize = MAILBOX_PAYLOAD_MAX - core::mem::size_of::<std::ai::AiSearchRequest>();

/// Where a RAG retrieval / corpus refresh request stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RagState {
    Idle,
    Awaiting,
    Answered,
    Unavailable,
    NoReply,
    Unreadable,
}

impl RagState {
    pub const fn chip_label(self) -> &'static str {
        match self {
            Self::Idle => "ASK",
            Self::Awaiting => "WAITING",
            Self::Answered => "ANSWERED",
            Self::Unavailable => "UNAVAILABLE",
            Self::NoReply => "NO REPLY",
            Self::Unreadable => "UNREADABLE",
        }
    }
}

/// One bounded ranked document hit decoded from `searchd`'s frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RagHit {
    pub label: [u8; RAG_HIT_LABEL_MAX],
    pub label_len: u8,
    pub confidence_percent: u8,
    pub score_q15: i16,
    pub is_neural: bool,
}

impl RagHit {
    pub const fn empty() -> Self {
        Self {
            label: [0; RAG_HIT_LABEL_MAX],
            label_len: 0,
            confidence_percent: 0,
            score_q15: 0,
            is_neural: false,
        }
    }

    pub fn label_bytes(&self) -> &[u8] {
        &self.label[..self.label_len as usize]
    }
}

/// Interactive RAG retrieval & corpus probe state.
#[derive(Clone, Copy, Debug)]
pub struct RagProbe {
    pub state: RagState,
    pub search_service: Option<ServiceState>,
    pub registry_ok: bool,
    pub search_cap_held: bool,
    pub query: [u8; RAG_QUERY_MAX],
    pub query_len: u8,
    pub query_from_composer: bool,
    pub status: u32,
    pub offered_hits: u32,
    pub hits: [RagHit; MAX_RAG_HITS],
    pub hit_count: u8,
    pub sent_at_tick: u64,
    pub send_ticks: u64,
    pub reply_ticks: u64,
    pub deadline: u64,
    pub reason: &'static str,
}

impl RagProbe {
    pub const fn new() -> Self {
        Self {
            state: RagState::Idle,
            search_service: None,
            registry_ok: false,
            search_cap_held: false,
            query: [0; RAG_QUERY_MAX],
            query_len: 0,
            query_from_composer: false,
            status: 0,
            offered_hits: 0,
            hits: [RagHit::empty(); MAX_RAG_HITS],
            hit_count: 0,
            sent_at_tick: 0,
            send_ticks: 0,
            reply_ticks: 0,
            deadline: 0,
            reason: "Not queried yet. Tap Run RAG search to query searchd.",
        }
    }

    pub const fn is_awaiting(&self) -> bool {
        matches!(self.state, RagState::Awaiting)
    }

    pub fn query_bytes(&self) -> &[u8] {
        &self.query[..self.query_len as usize]
    }

    pub fn refresh_snapshot(&mut self, services: &ServiceRegistry, search_cap_held: bool) {
        self.registry_ok = services.status == ProbeStatus::Listed;
        self.search_service = services
            .find(std::ai::SERVICE_SEARCH)
            .map(|entry| entry.state);
        self.search_cap_held = search_cap_held;
    }

    pub fn service_label(&self) -> &'static str {
        if !self.registry_ok {
            return "registry unavailable";
        }
        match self.search_service {
            Some(s) => s.as_str(),
            None => "not registered",
        }
    }

    /// Validates `searchd` availability and `CAP_SEARCH_SERVICE`, then builds a
    /// bounded `AiSearchRequest` wire frame in `out`.
    pub fn prepare_request(
        &mut self,
        services: &ServiceRegistry,
        search_cap_held: bool,
        query: &[u8],
        from_composer: bool,
        config: &SearchConfiguration,
        out: &mut [u8; MAILBOX_PAYLOAD_MAX],
    ) -> Result<usize, &'static str> {
        self.refresh_snapshot(services, search_cap_held);
        if let Err(reason) = resolve_search_service(services, search_cap_held) {
            self.mark_unavailable(reason);
            return Err(reason);
        }
        let Some(len) = build_search_request(query, config, out) else {
            let reason = "RAG query is empty or request header did not fit.";
            self.mark_unavailable(reason);
            return Err(reason);
        };
        let hdr = core::mem::size_of::<std::ai::AiSearchRequest>();
        let qlen = len.saturating_sub(hdr).min(RAG_QUERY_MAX);
        self.query = [0; RAG_QUERY_MAX];
        self.query[..qlen].copy_from_slice(&out[hdr..hdr + qlen]);
        self.query_len = qlen as u8;
        self.query_from_composer = from_composer;
        Ok(len)
    }

    pub fn mark_sent(&mut self, sent_at: u64, send_ticks: u64, timeout_ticks: u64) {
        self.status = 0;
        self.offered_hits = 0;
        self.hits = [RagHit::empty(); MAX_RAG_HITS];
        self.hit_count = 0;
        self.sent_at_tick = sent_at;
        self.send_ticks = send_ticks;
        self.reply_ticks = 0;
        self.deadline = sent_at.saturating_add(timeout_ticks);
        self.state = RagState::Awaiting;
        self.reason = "RAG search sent: waiting for searchd reply.";
    }

    pub fn mark_unavailable(&mut self, reason: &'static str) {
        self.deadline = 0;
        self.hits = [RagHit::empty(); MAX_RAG_HITS];
        self.hit_count = 0;
        self.offered_hits = 0;
        self.state = RagState::Unavailable;
        self.reason = reason;
    }

    pub fn report_no_reply(&mut self, now: u64) {
        self.deadline = 0;
        self.reply_ticks = now.wrapping_sub(self.sent_at_tick);
        self.state = RagState::NoReply;
        self.reason = "No retrieval reply reached this app within the wait.";
    }

    pub fn report_unreadable(&mut self, now: u64) {
        self.deadline = 0;
        self.reply_ticks = now.wrapping_sub(self.sent_at_tick);
        self.state = RagState::Unreadable;
        self.reason = "searchd sent a retrieval reply this app could not read.";
    }

    pub fn record_reply(&mut self, frame: &[u8], now: u64) -> bool {
        let Some((status, offered_hits, hits, hit_count)) = parse_search_frame(frame) else {
            self.report_unreadable(now);
            return false;
        };
        self.deadline = 0;
        self.reply_ticks = now.wrapping_sub(self.sent_at_tick);
        self.status = status;
        self.offered_hits = offered_hits;
        self.hits = hits;
        self.hit_count = hit_count;
        self.state = RagState::Answered;
        self.reason = if hit_count > 0 {
            "searchd returned ranked retrieval hits."
        } else if status == std::ai::STATUS_ERROR {
            "searchd refused the retrieval query (session locked or unauthorized)."
        } else {
            "searchd answered with no ranked document for the query above."
        };
        true
    }
}

/// Checks whether `searchd` can be queried and whether this app holds `CAP_SEARCH_SERVICE`.
pub fn resolve_search_service(
    services: &ServiceRegistry,
    search_cap_held: bool,
) -> Result<(), &'static str> {
    if services.status == ProbeStatus::Refused {
        return Err("Service registry unavailable; cannot verify searchd.");
    }
    match services.find(std::ai::SERVICE_SEARCH) {
        None => return Err("Search service (searchd) is not registered."),
        Some(entry)
            if !matches!(entry.state, ServiceState::Running | ServiceState::Failed) =>
        {
            return Err(match entry.state {
                ServiceState::Declared => "Search service (searchd) is declared but not started.",
                ServiceState::Starting => "Search service (searchd) is still starting.",
                ServiceState::Stopped => "Search service (searchd) is stopped.",
                ServiceState::Unknown => "Search service (searchd) is in an unknown state.",
                ServiceState::Running | ServiceState::Failed => unreachable!(),
            });
        }
        Some(_) => {}
    }
    if !search_cap_held {
        return Err("Missing SearchService capability (fail-closed).");
    }
    Ok(())
}

/// Converts a Q15 cosine threshold (`0..=32767`) into a bounded percentage (`0..=100`).
pub const fn q15_to_confidence_percent(threshold_q15: i16) -> u32 {
    if threshold_q15 <= 0 {
        return 0;
    }
    let pct = ((threshold_q15 as u32) * 100) / 32_767;
    if pct > 100 {
        100
    } else {
        pct
    }
}

/// Builds a bounded `AiSearchRequest` + query payload fitting inside a 64-byte mailbox frame.
pub fn build_search_request(
    query: &[u8],
    config: &SearchConfiguration,
    out: &mut [u8],
) -> Option<usize> {
    let hdr_len = core::mem::size_of::<std::ai::AiSearchRequest>();
    if query.is_empty() || out.len() <= hdr_len {
        return None;
    }
    let qlen = query.len().min(out.len() - hdr_len).min(RAG_QUERY_MAX);
    if qlen == 0 {
        return None;
    }
    let target_dim = config.dimension.unwrap_or(MATRYOSHKA_DEFAULT_DIM).as_usize() as u32;
    let top_k = (config.max_results.unwrap_or(MAX_RESULTS_DEFAULT) as u32).clamp(1, 10);
    let min_confidence =
        q15_to_confidence_percent(config.threshold_q15.unwrap_or(SIMILARITY_DEFAULT_Q15));
    let req = std::ai::AiSearchRequest {
        target_dim,
        top_k,
        min_confidence,
        query_len: qlen as u32,
    };
    let req_bytes = unsafe {
        core::slice::from_raw_parts(
            &req as *const std::ai::AiSearchRequest as *const u8,
            hdr_len,
        )
    };
    out[..hdr_len].copy_from_slice(req_bytes);
    out[hdr_len..hdr_len + qlen].copy_from_slice(&query[..qlen]);
    Some(hdr_len + qlen)
}

/// Parses an `AiInferenceResponse` header followed by `AiSearchHit` records.
pub fn parse_search_frame(bytes: &[u8]) -> Option<(u32, u32, [RagHit; MAX_RAG_HITS], u8)> {
    let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
    let hit_hdr_len = core::mem::size_of::<std::ai::AiSearchHit>();
    if bytes.len() < resp_hdr_len {
        return None;
    }
    let resp = unsafe {
        core::ptr::read_unaligned(bytes.as_ptr() as *const std::ai::AiInferenceResponse)
    };
    let mut hits = [RagHit::empty(); MAX_RAG_HITS];
    let mut shown = 0usize;
    if resp.status == std::ai::STATUS_SUCCESS && resp.output_dim > 0 {
        let mut cursor = resp_hdr_len;
        let count = resp.output_dim as usize;
        for _ in 0..count {
            if cursor + hit_hdr_len > bytes.len() || shown >= MAX_RAG_HITS {
                break;
            }
            let hit = unsafe {
                core::ptr::read_unaligned(bytes.as_ptr().add(cursor) as *const std::ai::AiSearchHit)
            };
            cursor += hit_hdr_len;
            let path_len = hit.path_len as usize;
            let snip_len = hit.snippet_len as usize;
            if cursor.saturating_add(path_len).saturating_add(snip_len) > bytes.len() {
                break;
            }
            let path_bytes = &bytes[cursor..cursor + path_len];
            cursor += path_len;
            let snippet_bytes = &bytes[cursor..cursor + snip_len];
            cursor += snip_len;
            let src = if !path_bytes.is_empty() {
                path_bytes
            } else {
                snippet_bytes
            };
            let take = src.len().min(RAG_HIT_LABEL_MAX);
            hits[shown].label[..take].copy_from_slice(&src[..take]);
            hits[shown].label_len = take as u8;
            hits[shown].confidence_percent = hit.confidence_percent;
            hits[shown].score_q15 = hit.score_q15;
            hits[shown].is_neural = hit.is_neural != 0;
            shown += 1;
        }
    }
    Some((resp.status, resp.output_dim, hits, shown as u8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MatryoshkaDim, SearchSource, ServiceEntry, MAX_SERVICES};

    fn test_search_config() -> SearchConfiguration {
        SearchConfiguration {
            dimension: Some(MatryoshkaDim::Dim256),
            threshold_q15: Some(16384),
            max_results: Some(3),
            filesystem_scan: Some(false),
            writable: false,
            sources: [SearchSource {
                name: "Shared documents",
                count: 2,
                status: ProbeStatus::Listed,
                from_platform: true,
            }; SearchSource::COUNT],
        }
    }

    fn registry_with_search(state: ServiceState) -> ServiceRegistry {
        let mut entries = [ServiceEntry {
            id: 0,
            state: ServiceState::Unknown,
            abi_version: 0,
            age_ticks: 0,
            failures: 0,
        }; MAX_SERVICES];
        entries[0] = ServiceEntry {
            id: std::ai::SERVICE_SEARCH,
            state,
            abi_version: 1,
            age_ticks: 5,
            failures: 0,
        };
        ServiceRegistry {
            status: ProbeStatus::Listed,
            count: 1,
            highest_id: std::ai::SERVICE_SEARCH,
            entries,
        }
    }

    #[test]
    fn rag_probe_fails_closed_when_searchd_unavailable_or_cap_missing() {
        let cfg = test_search_config();
        let mut wire = [0u8; MAILBOX_PAYLOAD_MAX];
        let mut probe = RagProbe::new();

        let stopped = registry_with_search(ServiceState::Stopped);
        assert!(probe
            .prepare_request(&stopped, true, b"storage", false, &cfg, &mut wire)
            .is_err());
        assert_eq!(probe.state, RagState::Unavailable);

        let running = registry_with_search(ServiceState::Running);
        assert!(probe
            .prepare_request(&running, false, b"storage", false, &cfg, &mut wire)
            .is_err());
        assert_eq!(probe.state, RagState::Unavailable);
        assert!(!probe.search_cap_held);
    }

    #[test]
    fn rag_request_encodes_config_and_parses_neural_and_lexical_hits() {
        let cfg = test_search_config();
        let running = registry_with_search(ServiceState::Running);
        let mut wire = [0u8; MAILBOX_PAYLOAD_MAX];
        let mut probe = RagProbe::new();

        let len = probe
            .prepare_request(&running, true, b"storage", false, &cfg, &mut wire)
            .expect("search request builds");
        let hdr_len = core::mem::size_of::<std::ai::AiSearchRequest>();
        assert_eq!(len, hdr_len + b"storage".len());
        let parsed_req = unsafe {
            core::ptr::read_unaligned(wire.as_ptr() as *const std::ai::AiSearchRequest)
        };
        assert_eq!(parsed_req.target_dim, 256);
        assert_eq!(parsed_req.top_k, 3);
        assert_eq!(parsed_req.min_confidence, 50);
        assert_eq!(parsed_req.query_len, 7);
        assert_eq!(&wire[hdr_len..len], b"storage");

        probe.mark_sent(100, 2, 500);
        assert!(probe.is_awaiting());

        // Construct a reply frame with 1 Neural RAG hit.
        let mut frame = [0u8; 256];
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let hit_hdr_len = core::mem::size_of::<std::ai::AiSearchHit>();
        let resp = std::ai::AiInferenceResponse {
            status: std::ai::STATUS_SUCCESS,
            output_dim: 1,
            latency_micros: 1200,
            output_offset: 0,
        };
        let path = b"/storage/notes.txt";
        let snippet = b"disk quota";
        let hit = std::ai::AiSearchHit {
            chunk_id: 1,
            start_offset: 0,
            end_offset: 10,
            score_q15: 24576,
            confidence_percent: 75,
            is_neural: 1,
            path_len: path.len() as u16,
            snippet_len: snippet.len() as u16,
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                &resp as *const _ as *const u8,
                frame.as_mut_ptr(),
                resp_hdr_len,
            );
            core::ptr::copy_nonoverlapping(
                &hit as *const _ as *const u8,
                frame.as_mut_ptr().add(resp_hdr_len),
                hit_hdr_len,
            );
        }
        let mut cursor = resp_hdr_len + hit_hdr_len;
        frame[cursor..cursor + path.len()].copy_from_slice(path);
        cursor += path.len();
        frame[cursor..cursor + snippet.len()].copy_from_slice(snippet);
        cursor += snippet.len();

        assert!(probe.record_reply(&frame[..cursor], 125));
        assert_eq!(probe.state, RagState::Answered);
        assert_eq!(probe.hit_count, 1);
        assert_eq!(probe.hits[0].label_bytes(), path);
        assert_eq!(probe.hits[0].confidence_percent, 75);
        assert!(probe.hits[0].is_neural);
        assert_eq!(probe.reply_ticks, 25);
    }

    #[test]
    fn rag_probe_distinguishes_zero_hits_unreadable_and_timeout() {
        let mut probe = RagProbe::new();
        probe.mark_sent(50, 1, 100);
        assert!(!probe.record_reply(&[0u8; 4], 60));
        assert_eq!(probe.state, RagState::Unreadable);

        // Zero-hit frame with STATUS_UNAVAILABLE.
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let mut frame = [0u8; 32];
        let resp = std::ai::AiInferenceResponse {
            status: std::ai::STATUS_UNAVAILABLE,
            output_dim: 0,
            latency_micros: 0,
            output_offset: 0,
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                &resp as *const _ as *const u8,
                frame.as_mut_ptr(),
                resp_hdr_len,
            );
        }
        assert!(probe.record_reply(&frame[..resp_hdr_len], 80));
        assert_eq!(probe.state, RagState::Answered);
        assert_eq!(probe.hit_count, 0);

        probe.mark_sent(100, 1, 50);
        probe.report_no_reply(150);
        assert_eq!(probe.state, RagState::NoReply);
    }
}
