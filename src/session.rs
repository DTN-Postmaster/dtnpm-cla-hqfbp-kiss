//! Multi-transmitter receiver state machine and memory-bounded assembly manager.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::string::String;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bytes::Bytes;
use dtnpm_core::bounded::BoundedVecDeque;
use tracing::{debug, warn};

use hqfbp_rs::deframer::{Deframer, Event};
use hqfbp_rs::{ContentEncoding, Header};

use crate::encoding::{has_post_h_compression, is_compression_encoding};
use crate::error::{Error, Result};

/// Default maximum number of distinct announced encoding pipelines cached.
pub const DEFAULT_MAX_ANNOUNCED_ENCODINGS: usize = 16;

/// Default maximum number of completed messages buffered awaiting drain.
pub const DEFAULT_MAX_COMPLETED_MESSAGES: usize = 256;

/// Default maximum number of entries retained in each TTL deduplication/rejection cache.
pub const DEFAULT_MAX_DEDUP_ENTRIES: usize = 1024;

struct BoundedTtlCache<K: Eq + Hash + Clone> {
    entries: HashMap<K, (Instant, u64)>,
    order: BoundedVecDeque<(K, u64)>,
    next_seq: u64,
}

impl<K: Eq + Hash + Clone> BoundedTtlCache<K> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BoundedVecDeque::new(capacity),
            next_seq: 0,
        }
    }

    fn capacity(&self) -> usize {
        self.order.capacity()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    fn compact_order(&mut self) {
        let cap = self.order.capacity();
        let mut next = BoundedVecDeque::new(cap);
        for (k, seq) in self.order.drain(..) {
            if self
                .entries
                .get(&k)
                .is_some_and(|&(_, cur_seq)| cur_seq == seq)
            {
                let _ = next.push_back_or_drop((k, seq));
            }
        }
        self.order = next;
    }

    fn insert(&mut self, key: K, ts: Instant) {
        if let Some((existing_ts, _)) = self.entries.get_mut(&key) {
            *existing_ts = ts;
            return;
        }
        let cap = self.order.capacity();
        while self.entries.len() >= cap {
            if let Some((old_k, old_seq)) = self.order.pop_front() {
                if self
                    .entries
                    .get(&old_k)
                    .is_some_and(|&(_, cur_seq)| cur_seq == old_seq)
                {
                    self.entries.remove(&old_k);
                }
            } else {
                self.entries.clear();
                break;
            }
        }
        if self.order.len() >= cap {
            self.compact_order();
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(key.clone(), (ts, seq));
        if let Some((evicted_k, evicted_seq)) = self.order.push_back_evicting_oldest((key, seq))
            && self
                .entries
                .get(&evicted_k)
                .is_some_and(|&(_, cur_seq)| cur_seq == evicted_seq)
        {
            self.entries.remove(&evicted_k);
        }
    }

    fn remove(&mut self, key: &K) -> Option<Instant> {
        self.entries.remove(key).map(|(ts, _)| ts)
    }

    fn retain(&mut self, mut f: impl FnMut(&K, &mut Instant) -> bool) {
        self.entries.retain(|k, (ts, _)| f(k, ts));
        self.compact_order();
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &Instant> {
        self.entries.values().map(|(ts, _)| ts)
    }
}

/// Represents a successfully reassembled bundle extracted from the HQFBP deframer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedMessage {
    /// Originating station callsign, if specified in headers.
    pub src_callsign: Option<String>,
    /// Target station callsign, if specified in headers.
    pub dst_callsign: Option<String>,
    /// HQFBP message ID.
    pub message_id: Option<u32>,
    /// Raw reassembled bundle payload bytes.
    pub payload: Bytes,
}

struct SenderState {
    last_active: Instant,
    buffered_bytes: usize,
    active_message_ids: HashSet<u32>,
    fallback_message_ids: HashSet<u32>,
    session_bytes: HashMap<u32, usize>,
    chunk_bytes: HashMap<(u32, u32), usize>,
    deframer: Option<Deframer>,
}

#[derive(Debug)]
struct AttributedPdu {
    sender: Option<String>,
    msg_id: u32,
    chunk_id: Option<u32>,
    len: usize,
    created_sender: bool,
}

#[derive(Debug)]
enum PeekOutcome {
    Announcement {
        sender: Option<String>,
    },
    Data {
        sender: Option<String>,
        msg_id: Option<u32>,
        chunk_id: Option<u32>,
        matched_peer_encoding: Option<String>,
    },
    Rejected(Error),
}

fn hash_payload(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        hash = (hash ^ (b as u64)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn pre_h_encodings(encs: &[ContentEncoding]) -> &[ContentEncoding] {
    if let Some(pos) = encs.iter().position(|e| matches!(e, ContentEncoding::H)) {
        encs.get(..pos).unwrap_or(&[])
    } else {
        encs
    }
}

fn post_h_encodings(encs: &[ContentEncoding]) -> &[ContentEncoding] {
    if let Some(pos) = encs.iter().position(|e| matches!(e, ContentEncoding::H)) {
        encs.get(pos + 1..).unwrap_or(&[])
    } else {
        &[]
    }
}

fn is_incomplete_post_h_fragment(
    header: &Header,
    payload_len: usize,
    post_encs: &[ContentEncoding],
) -> bool {
    let has_post_chunk = post_encs
        .iter()
        .any(|e| matches!(e, ContentEncoding::Chunk(_)));
    if has_post_chunk && let Some(expected) = header.payload_size {
        return (payload_len as u64) < expected;
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum DecodeLayerError {
    Failed,
    PostHDecompressionForbidden,
    DecompressedCapExceeded { size: usize, max: usize },
}

fn decode_single_pdu_layers(
    raw: &Bytes,
    encs: &[ContentEncoding],
    allow_decompression: bool,
    max_decompressed_bytes: usize,
) -> core::result::Result<Bytes, DecodeLayerError> {
    let mut data = raw.clone();
    for enc in encs.iter().rev() {
        match enc {
            ContentEncoding::H
            | ContentEncoding::Identity
            | ContentEncoding::Repeat(_)
            | ContentEncoding::OtherString(_)
            | ContentEncoding::OtherInteger(_) => {}
            ContentEncoding::Scrambler(poly) => {
                data = Bytes::from(hqfbp_rs::codec::scr_xor(&data, *poly));
            }
            ContentEncoding::Crc32 => {
                let split_at = data.len().checked_sub(4).ok_or(DecodeLayerError::Failed)?;
                let payload = data.slice(..split_at);
                let expected = data.get(split_at..).ok_or(DecodeLayerError::Failed)?;
                if hqfbp_rs::codec::crc32_std(&payload) != expected {
                    return Err(DecodeLayerError::Failed);
                }
                data = payload;
            }
            ContentEncoding::Crc16 => {
                let split_at = data.len().checked_sub(2).ok_or(DecodeLayerError::Failed)?;
                let payload = data.slice(..split_at);
                let expected = data.get(split_at..).ok_or(DecodeLayerError::Failed)?;
                if hqfbp_rs::codec::crc16_ccitt(&payload) != expected {
                    return Err(DecodeLayerError::Failed);
                }
                data = payload;
            }
            ContentEncoding::ReedSolomon(n, k) => {
                let (decoded, _) = hqfbp_rs::codec::rs_decode(&data, *n, *k)
                    .map_err(|_| DecodeLayerError::Failed)?;
                data = Bytes::from(decoded);
            }
            ContentEncoding::Conv(k_val, rate) => {
                let (decoded, _) = hqfbp_rs::codec::conv_decode(&data, *k_val, rate)
                    .map_err(|_| DecodeLayerError::Failed)?;
                data = Bytes::from(decoded);
            }
            ContentEncoding::Gzip => {
                if !allow_decompression {
                    return Err(DecodeLayerError::PostHDecompressionForbidden);
                }
                let decoded = hqfbp_rs::codec::gzip_decompress(&data)
                    .map_err(|_| DecodeLayerError::Failed)?;
                if decoded.len() > max_decompressed_bytes {
                    return Err(DecodeLayerError::DecompressedCapExceeded {
                        size: decoded.len(),
                        max: max_decompressed_bytes,
                    });
                }
                data = Bytes::from(decoded);
            }
            ContentEncoding::Deflate => {
                if !allow_decompression {
                    return Err(DecodeLayerError::PostHDecompressionForbidden);
                }
                let decoded = hqfbp_rs::codec::deflate_decompress(&data)
                    .map_err(|_| DecodeLayerError::Failed)?;
                if decoded.len() > max_decompressed_bytes {
                    return Err(DecodeLayerError::DecompressedCapExceeded {
                        size: decoded.len(),
                        max: max_decompressed_bytes,
                    });
                }
                data = Bytes::from(decoded);
            }
            ContentEncoding::Brotli => {
                if !allow_decompression {
                    return Err(DecodeLayerError::PostHDecompressionForbidden);
                }
                let decoded = hqfbp_rs::codec::brotli_decompress(&data)
                    .map_err(|_| DecodeLayerError::Failed)?;
                if decoded.len() > max_decompressed_bytes {
                    return Err(DecodeLayerError::DecompressedCapExceeded {
                        size: decoded.len(),
                        max: max_decompressed_bytes,
                    });
                }
                data = Bytes::from(decoded);
            }
            ContentEncoding::Lzma => {
                if !allow_decompression {
                    return Err(DecodeLayerError::PostHDecompressionForbidden);
                }
                let decoded = hqfbp_rs::codec::lzma_decompress(&data)
                    .map_err(|_| DecodeLayerError::Failed)?;
                if decoded.len() > max_decompressed_bytes {
                    return Err(DecodeLayerError::DecompressedCapExceeded {
                        size: decoded.len(),
                        max: max_decompressed_bytes,
                    });
                }
                data = Bytes::from(decoded);
            }
            ContentEncoding::Chunk(_)
            | ContentEncoding::RaptorQ(_, _, _)
            | ContentEncoding::RaptorQDynamic(_, _)
            | ContentEncoding::LT(_, _, _)
            | ContentEncoding::LTDynamic(_, _) => {
                return Err(DecodeLayerError::Failed);
            }
        }
    }
    Ok(data)
}

fn decode_post_h_for_peek(
    raw: &Bytes,
    post_encs: &[ContentEncoding],
    max_decompressed_bytes: usize,
) -> Option<(Header, Bytes)> {
    if post_encs.is_empty() || post_encs.iter().any(is_compression_encoding) {
        return None;
    }
    let data = decode_single_pdu_layers(raw, post_encs, false, max_decompressed_bytes).ok()?;
    hqfbp_rs::unpack(data).ok()
}

fn header_peek_outcome(h: Header, matched_peer_encoding: Option<String>) -> PeekOutcome {
    let sender = h.src_callsign;
    let msg_id = h.original_message_id.or(h.message_id);
    let chunk_id = msg_id.map(|_| h.chunk_id.unwrap_or(0));
    PeekOutcome::Data {
        sender,
        msg_id,
        chunk_id,
        matched_peer_encoding,
    }
}

/// Bounded multi-transmitter deframing engine ensuring memory safety and LRU session eviction.
pub struct RxSessionManager {
    deframer: Deframer,
    peer_encodings: HashMap<String, Vec<ContentEncoding>>,
    announced_encodings: VecDeque<(Vec<ContentEncoding>, Instant)>,
    announcement_pdus: VecDeque<(Option<String>, Bytes, Instant)>,
    senders: HashMap<Option<String>, SenderState>,
    lru_senders: VecDeque<Option<String>>,
    completed_sessions: BoundedTtlCache<(Option<String>, u32)>,
    completed_payloads: BoundedTtlCache<(Option<String>, u64)>,
    rejected_sessions: BoundedTtlCache<(Option<String>, u32)>,
    completed_messages: BoundedVecDeque<CompletedMessage>,
    total_buffered_bytes: usize,
    max_concurrent_senders: usize,
    max_in_flight_bytes: usize,
    max_announced_encodings: usize,
    session_ttl: Duration,
}

impl RxSessionManager {
    /// Creates a new receiver session manager with the configured memory and sender caps.
    #[must_use]
    pub fn new(
        max_concurrent_senders: usize,
        max_in_flight_bytes: usize,
        session_ttl: Duration,
    ) -> Self {
        Self::with_limits(
            max_concurrent_senders,
            max_in_flight_bytes,
            session_ttl,
            DEFAULT_MAX_COMPLETED_MESSAGES,
            DEFAULT_MAX_DEDUP_ENTRIES,
        )
    }

    /// Creates a new receiver session manager with explicit caps on completed message buffering
    /// and TTL deduplication/rejection cache cardinality.
    #[must_use]
    pub fn with_limits(
        max_concurrent_senders: usize,
        max_in_flight_bytes: usize,
        session_ttl: Duration,
        max_completed_messages: usize,
        max_dedup_entries: usize,
    ) -> Self {
        Self {
            deframer: Deframer::new(),
            peer_encodings: HashMap::new(),
            announced_encodings: VecDeque::new(),
            announcement_pdus: VecDeque::new(),
            senders: HashMap::new(),
            lru_senders: VecDeque::new(),
            completed_sessions: BoundedTtlCache::new(max_dedup_entries),
            completed_payloads: BoundedTtlCache::new(max_dedup_entries),
            rejected_sessions: BoundedTtlCache::new(max_dedup_entries),
            completed_messages: BoundedVecDeque::new(max_completed_messages),
            total_buffered_bytes: 0,
            max_concurrent_senders,
            max_in_flight_bytes,
            max_announced_encodings: DEFAULT_MAX_ANNOUNCED_ENCODINGS,
            session_ttl,
        }
    }

    /// Configures the maximum number of distinct announced encoding pipelines cached.
    #[must_use]
    pub fn with_max_announced_encodings(mut self, max_announced_encodings: usize) -> Self {
        self.max_announced_encodings = max_announced_encodings;
        while self.announced_encodings.len() > max_announced_encodings {
            self.announced_encodings.pop_front();
        }
        while self.announcement_pdus.len() > max_announced_encodings {
            self.announcement_pdus.pop_front();
        }
        self
    }

    /// Registers peer-specific content encodings for a remote callsign in the underlying deframer.
    pub fn register_peer_encodings(
        &mut self,
        callsign: impl Into<String>,
        encodings: Vec<ContentEncoding>,
    ) {
        let callsign = callsign.into();
        if has_post_h_compression(&encodings) {
            warn!(
                callsign = %callsign,
                "Ignoring peer encoding pipeline with forbidden post-H compression layer"
            );
            return;
        }
        self.peer_encodings
            .insert(callsign.clone(), encodings.clone());
        self.deframer
            .register_peer_encodings(callsign.clone(), encodings.clone());
        let is_global = callsign == "__hailing__" || callsign == "__default__";
        for (sender_key, state) in &mut self.senders {
            if let Some(deframer) = state.deframer.as_mut()
                && (is_global
                    || sender_key
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&callsign)))
            {
                deframer.register_peer_encodings(callsign.clone(), encodings.clone());
            }
        }
    }

    /// Unregisters peer-specific content encodings for a remote callsign.
    pub fn unregister_peer_encodings(&mut self, callsign: &str) {
        self.peer_encodings.remove(callsign);
        self.deframer.unregister_peer_encodings(callsign);
        let is_global = callsign == "__hailing__" || callsign == "__default__";
        for (sender_key, state) in &mut self.senders {
            if let Some(deframer) = state.deframer.as_mut()
                && (is_global
                    || sender_key
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(callsign)))
            {
                deframer.unregister_peer_encodings(callsign);
            }
        }
    }

    /// Returns the registered content encodings for a remote callsign, if any.
    #[must_use]
    pub fn peer_encodings(&self, callsign: &str) -> Option<&[ContentEncoding]> {
        self.deframer.peer_encodings(callsign)
    }

    /// Returns the currently allocated in-flight buffer memory in bytes.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Returns the per-sender in-flight byte cap (`max_in_flight_bytes / 2`).
    #[must_use]
    pub fn per_sender_byte_cap(&self) -> usize {
        self.max_in_flight_bytes / 2
    }

    /// Returns the configured session inactivity timeout.
    #[must_use]
    pub fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    /// Returns the number of distinct transmitting stations currently tracked.
    #[must_use]
    pub fn sender_count(&self) -> usize {
        self.senders.len()
    }

    /// Returns the configured maximum number of concurrent tracked senders.
    #[must_use]
    pub const fn max_concurrent_senders(&self) -> usize {
        self.max_concurrent_senders
    }

    /// Returns the configured global in-flight buffer memory cap in bytes.
    #[must_use]
    pub const fn max_in_flight_bytes(&self) -> usize {
        self.max_in_flight_bytes
    }

    /// Returns the number of completed messages currently buffered awaiting drain.
    #[must_use]
    pub fn completed_messages_len(&self) -> usize {
        self.completed_messages.len()
    }

    /// Returns the hard upper bound on buffered completed messages.
    #[must_use]
    pub fn max_completed_messages(&self) -> usize {
        self.completed_messages.capacity()
    }

    /// Returns the hard upper bound on each TTL deduplication/rejection cache.
    #[must_use]
    pub fn max_dedup_entries(&self) -> usize {
        self.completed_sessions.capacity()
    }

    /// Returns `(completed_sessions, completed_payloads, rejected_sessions)` entry counts.
    #[must_use]
    pub fn dedup_counts(&self) -> (usize, usize, usize) {
        (
            self.completed_sessions.len(),
            self.completed_payloads.len(),
            self.rejected_sessions.len(),
        )
    }

    /// Returns the number of cached announced encoding pipelines (`<= max_announced_encodings`).
    #[must_use]
    pub fn announced_encodings_len(&self) -> usize {
        self.announced_encodings.len()
    }

    /// Returns the configured maximum number of cached announced encoding pipelines.
    #[must_use]
    pub const fn max_announced_encodings(&self) -> usize {
        self.max_announced_encodings
    }

    /// Returns the total number of active incomplete reassembly sessions held across
    /// all underlying `Deframer` instances.
    #[must_use]
    pub fn active_deframer_sessions_count(&self) -> usize {
        let per_sender: usize = self
            .senders
            .values()
            .filter_map(|s| s.deframer.as_ref())
            .map(Deframer::active_sessions_count)
            .sum();
        self.deframer
            .active_sessions_count()
            .saturating_add(per_sender)
    }

    fn build_sender_deframer(&self, sender: &str, matched_peer_key: Option<&str>) -> Deframer {
        let mut deframer = Deframer::new();
        for (key, encs) in &self.peer_encodings {
            if key == "__hailing__"
                || key == "__default__"
                || key.eq_ignore_ascii_case(sender)
                || matched_peer_key.is_some_and(|m| m == key.as_str())
            {
                deframer.register_peer_encodings(key.clone(), encs.clone());
            }
        }
        for (ann_sender, raw_ann, _) in &self.announcement_pdus {
            if ann_sender.as_deref() == Some(sender) || ann_sender.is_none() {
                deframer.receive_bytes(raw_ann);
                while deframer.next_event().is_some() {}
            }
        }
        deframer
    }

    fn record_announcement_pdu(&mut self, sender: Option<String>, pdu: &[u8]) {
        if self.max_announced_encodings > 0 {
            let raw = Bytes::copy_from_slice(pdu);
            if let Some(pos) = self
                .announcement_pdus
                .iter()
                .position(|(s, bytes, _)| s == &sender && bytes == &raw)
            {
                self.announcement_pdus.remove(pos);
            }
            while self.announcement_pdus.len() >= self.max_announced_encodings {
                self.announcement_pdus.pop_front();
            }
            self.announcement_pdus
                .push_back((sender.clone(), raw, Instant::now()));
        }

        // Verified announcements are processed directly by `Deframer::handle_announcement`
        // without creating a reassembly session in `Deframer::sessions`.
        self.deframer.receive_bytes(pdu);
        let fallback_events = Self::drain_events_from(&mut self.deframer);
        let _ = self.process_deframer_events(fallback_events, None, true);

        if let Some(ref call) = sender {
            let events = if let Some(state) = self.senders.get_mut(&Some(call.clone()))
                && let Some(deframer) = state.deframer.as_mut()
            {
                deframer.receive_bytes(pdu);
                Self::drain_events_from(deframer)
            } else {
                Vec::new()
            };
            if !events.is_empty() {
                let _ = self.process_deframer_events(events, None, false);
            }
        } else {
            let mut all_events = Vec::new();
            for state in self.senders.values_mut() {
                if let Some(deframer) = state.deframer.as_mut() {
                    deframer.receive_bytes(pdu);
                    all_events.extend(Self::drain_events_from(deframer));
                }
            }
            if !all_events.is_empty() {
                let _ = self.process_deframer_events(all_events, None, false);
            }
        }
    }

    fn drain_events_from(deframer: &mut Deframer) -> Vec<Event> {
        let mut events = Vec::new();
        while let Some(ev) = deframer.next_event() {
            events.push(ev);
        }
        events
    }

    fn reset_fallback_deframer(&mut self, extra_callsigns: &[String]) {
        let mut preserved: HashMap<String, Vec<ContentEncoding>> = self.peer_encodings.clone();
        for call in extra_callsigns {
            if !preserved.contains_key(call)
                && let Some(encs) = self.deframer.peer_encodings(call)
            {
                preserved.insert(call.clone(), encs.to_vec());
            }
        }
        for sender in self.senders.keys().flatten() {
            if !preserved.contains_key(sender)
                && let Some(encs) = self.deframer.peer_encodings(sender)
            {
                preserved.insert(sender.clone(), encs.to_vec());
            }
        }
        for (sender, _) in self.rejected_sessions.entries.keys() {
            if let Some(call) = sender
                && !preserved.contains_key(call)
                && let Some(encs) = self.deframer.peer_encodings(call)
            {
                preserved.insert(call.clone(), encs.to_vec());
            }
        }
        for (sender, _) in self.completed_sessions.entries.keys() {
            if let Some(call) = sender
                && !preserved.contains_key(call)
                && let Some(encs) = self.deframer.peer_encodings(call)
            {
                preserved.insert(call.clone(), encs.to_vec());
            }
        }

        let mut fresh = Deframer::new();
        for (call, encs) in preserved {
            fresh.register_peer_encodings(call, encs);
        }
        for (_, raw_ann, _) in &self.announcement_pdus {
            fresh.receive_bytes(raw_ann);
            while fresh.next_event().is_some() {}
        }
        self.deframer = fresh;

        let fallback_sessions: Vec<(Option<String>, u32)> = self
            .senders
            .iter()
            .flat_map(|(sender, state)| {
                state
                    .fallback_message_ids
                    .iter()
                    .map(move |&mid| (sender.clone(), mid))
            })
            .collect();
        for (sender, mid) in fallback_sessions {
            self.reclaim_session(&sender, mid);
            self.prune_sender_if_empty(&sender);
        }

        if let Some(none_state) = self.senders.get_mut(&None)
            && none_state.active_message_ids.is_empty()
            && none_state.buffered_bytes > 0
        {
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(none_state.buffered_bytes);
            none_state.buffered_bytes = 0;
        }
        self.prune_sender_if_empty(&None);
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn lru_list(&self) -> Vec<Option<String>> {
        self.lru_senders.iter().cloned().collect()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn completed_sessions_len(&self) -> usize {
        self.completed_sessions.len()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn completed_payloads_len(&self) -> usize {
        self.completed_payloads.len()
    }

    /// Sweeps sessions that have been inactive for longer than the configured session TTL.
    pub fn sweep_expired_default(&mut self) -> usize {
        self.sweep_expired(self.session_ttl)
    }

    fn record_announcement_payload(
        &mut self,
        header: &Header,
        mut verified_payload: Bytes,
    ) -> Result<()> {
        let per_sender_cap = self.per_sender_byte_cap();
        if let Some(size) = header.payload_size
            && let Ok(size_usize) = usize::try_from(size)
            && verified_payload.len() > size_usize
        {
            verified_payload = verified_payload.slice(..size_usize);
        }

        if let Some(ce) = &header.content_encoding {
            if has_post_h_compression(&ce.0) {
                return Err(Error::InvalidEncoding(
                    "post-H decompression layers are forbidden".to_string(),
                ));
            }
            let pre = pre_h_encodings(&ce.0);
            if !pre.is_empty() {
                if pre.iter().any(is_compression_encoding)
                    && let Some(declared_size) = header.file_size
                    && declared_size > per_sender_cap as u64
                {
                    return Err(Error::MemoryCapExceeded {
                        current: usize::try_from(declared_size).unwrap_or(usize::MAX),
                        max: per_sender_cap,
                    });
                }
                match decode_single_pdu_layers(&verified_payload, pre, true, per_sender_cap) {
                    Ok(decoded) => verified_payload = decoded,
                    Err(DecodeLayerError::DecompressedCapExceeded { size, max }) => {
                        return Err(Error::MemoryCapExceeded { current: size, max });
                    }
                    Err(DecodeLayerError::PostHDecompressionForbidden) => {
                        return Err(Error::InvalidEncoding(
                            "post-H decompression layers are forbidden".to_string(),
                        ));
                    }
                    Err(DecodeLayerError::Failed) => {}
                }
            }
        }

        if let Ok((ann_header, _)) = hqfbp_rs::unpack(verified_payload)
            && let Some(ce) = ann_header.content_encoding
        {
            if has_post_h_compression(&ce.0) {
                return Err(Error::InvalidEncoding(
                    "announced post-H decompression layers are forbidden".to_string(),
                ));
            }
            if !post_h_encodings(&ce.0).is_empty() && self.max_announced_encodings > 0 {
                if let Some(pos) = self
                    .announced_encodings
                    .iter()
                    .position(|(encs, _)| encs == &ce.0)
                {
                    self.announced_encodings.remove(pos);
                }
                while self.announced_encodings.len() >= self.max_announced_encodings {
                    self.announced_encodings.pop_front();
                }
                self.announced_encodings.push_back((ce.0, Instant::now()));
            }
        }
        Ok(())
    }

    fn validate_data_header(&self, h: &Header) -> Result<()> {
        if let Some(ce) = &h.content_encoding {
            if has_post_h_compression(&ce.0) {
                return Err(Error::InvalidEncoding(
                    "post-H decompression layers are forbidden".to_string(),
                ));
            }
            let per_sender_cap = self.per_sender_byte_cap();
            if ce.0.iter().any(is_compression_encoding)
                && let Some(declared_size) = h.file_size
                && declared_size > per_sender_cap as u64
            {
                return Err(Error::MemoryCapExceeded {
                    current: usize::try_from(declared_size).unwrap_or(usize::MAX),
                    max: per_sender_cap,
                });
            }
        }
        Ok(())
    }

    fn peek_pdu_header(&mut self, pdu: &[u8]) -> PeekOutcome {
        let raw = Bytes::copy_from_slice(pdu);
        let per_sender_cap = self.per_sender_byte_cap();
        if let Ok((h, payload)) = hqfbp_rs::unpack(raw.clone()) {
            if let Some(ce) = &h.content_encoding
                && has_post_h_compression(&ce.0)
            {
                return PeekOutcome::Rejected(Error::InvalidEncoding(
                    "post-H decompression layers are forbidden".to_string(),
                ));
            }
            if let Some(ce) = &h.content_encoding
                && is_incomplete_post_h_fragment(&h, payload.len(), post_h_encodings(&ce.0))
            {
                return PeekOutcome::Data {
                    sender: None,
                    msg_id: None,
                    chunk_id: None,
                    matched_peer_encoding: None,
                };
            }
            if h.is_announcement() {
                let verified_payload = if let Some(ce) = &h.content_encoding {
                    let post = post_h_encodings(&ce.0);
                    if post.is_empty() {
                        Some(payload)
                    } else {
                        decode_post_h_for_peek(&raw, post, per_sender_cap)
                            .map(|(_, clean_payload)| clean_payload)
                    }
                } else {
                    Some(payload)
                };
                if let Some(clean_payload) = verified_payload {
                    let ann_sender = h.src_callsign.clone();
                    return match self.record_announcement_payload(&h, clean_payload) {
                        Ok(()) => PeekOutcome::Announcement { sender: ann_sender },
                        Err(err) => PeekOutcome::Rejected(err),
                    };
                }
            }
            if let Err(err) = self.validate_data_header(&h) {
                return PeekOutcome::Rejected(err);
            }
            return header_peek_outcome(h, None);
        }

        if self.announced_encodings.is_empty() && self.peer_encodings.is_empty() {
            return PeekOutcome::Data {
                sender: None,
                msg_id: None,
                chunk_id: None,
                matched_peer_encoding: None,
            };
        }

        let mut tried_posts: Vec<&[ContentEncoding]> = Vec::new();
        let mut decoded: Option<(Header, Bytes, Option<String>)> = None;

        // Try newest announcements first, matching Deframer Phase 2 priority.
        for (encs, _) in self.announced_encodings.iter().rev() {
            let post = post_h_encodings(encs);
            if post.is_empty() || tried_posts.contains(&post) {
                continue;
            }
            tried_posts.push(post);
            if let Some((h, clean_payload)) = decode_post_h_for_peek(&raw, post, per_sender_cap) {
                decoded = Some((h, clean_payload, None));
                break;
            }
        }

        if decoded.is_none() {
            let mut fallback: Option<(Header, Bytes, Option<String>)> = None;
            for (peer_callsign, encs) in &self.peer_encodings {
                let post = post_h_encodings(encs);
                if post.is_empty() || tried_posts.contains(&post) {
                    continue;
                }
                tried_posts.push(post);
                if let Some((h, clean_payload)) = decode_post_h_for_peek(&raw, post, per_sender_cap)
                {
                    if h.src_callsign.as_deref() == Some(peer_callsign.as_str()) {
                        decoded = Some((h, clean_payload, Some(peer_callsign.clone())));
                        break;
                    }
                    if fallback.is_none() {
                        fallback = Some((h, clean_payload, Some(peer_callsign.clone())));
                    }
                }
            }
            if decoded.is_none() {
                decoded = fallback;
            }
        }

        if let Some((h, clean_payload, matched_key)) = decoded {
            if let Some(ce) = &h.content_encoding
                && has_post_h_compression(&ce.0)
            {
                return PeekOutcome::Rejected(Error::InvalidEncoding(
                    "post-H decompression layers are forbidden".to_string(),
                ));
            }
            if h.is_announcement() {
                let ann_sender = h.src_callsign.clone();
                return match self.record_announcement_payload(&h, clean_payload) {
                    Ok(()) => PeekOutcome::Announcement { sender: ann_sender },
                    Err(err) => PeekOutcome::Rejected(err),
                };
            }
            if let Err(err) = self.validate_data_header(&h) {
                return PeekOutcome::Rejected(err);
            }
            return header_peek_outcome(h, matched_key);
        }

        PeekOutcome::Data {
            sender: None,
            msg_id: None,
            chunk_id: None,
            matched_peer_encoding: None,
        }
    }

    fn touch_sender(&mut self, sender: &Option<String>) {
        if let Some(pos) = self.lru_senders.iter().position(|s| s == sender) {
            self.lru_senders.remove(pos);
        }
        self.lru_senders.push_back(sender.clone());
    }

    fn existing_chunk_bytes(
        &self,
        sender: &Option<String>,
        mid: Option<u32>,
        cid: Option<u32>,
    ) -> usize {
        match (mid, cid) {
            (Some(id), Some(chunk_id)) => self
                .senders
                .get(sender)
                .and_then(|s| s.chunk_bytes.get(&(id, chunk_id)))
                .copied()
                .unwrap_or(0),
            _ => 0,
        }
    }

    fn take_unattributed_from_sender(&mut self, sender: &Option<String>, len: usize) -> usize {
        let Some(state) = self.senders.get_mut(sender) else {
            return 0;
        };
        let actual = len.min(state.buffered_bytes);
        state.buffered_bytes = state.buffered_bytes.saturating_sub(actual);
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(actual);
        actual
    }

    fn prune_sender_if_empty(&mut self, sender: &Option<String>) {
        let is_empty = self
            .senders
            .get(sender)
            .is_some_and(|s| s.buffered_bytes == 0 && s.active_message_ids.is_empty());
        if is_empty {
            self.senders.remove(sender);
            if let Some(pos) = self.lru_senders.iter().position(|s| s == sender) {
                self.lru_senders.remove(pos);
            }
        }
    }

    fn reclaim_session(&mut self, sender: &Option<String>, mid: u32) {
        if let Some(state) = self.senders.get_mut(sender) {
            state.active_message_ids.remove(&mid);
            state.fallback_message_ids.remove(&mid);
            state.chunk_bytes.retain(|(msg_id, _), _| *msg_id != mid);
            if let Some(bytes) = state.session_bytes.remove(&mid) {
                let actual = bytes.min(state.buffered_bytes);
                state.buffered_bytes = state.buffered_bytes.saturating_sub(actual);
                self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(actual);
            }
        }
    }

    fn reclaim_expired_sessions(&mut self, expired: &[(Option<String>, u32)]) {
        for (sender, mid) in expired {
            self.reclaim_session(sender, *mid);
        }
    }

    fn rollback_attributed_pdu(&mut self, attr: AttributedPdu) {
        if let Some(state) = self.senders.get_mut(&attr.sender) {
            let actual = attr.len.min(state.buffered_bytes);
            state.buffered_bytes = state.buffered_bytes.saturating_sub(actual);
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(actual);
            if let Some(sb) = state.session_bytes.get_mut(&attr.msg_id) {
                *sb = sb.saturating_sub(actual);
                if *sb == 0 {
                    state.session_bytes.remove(&attr.msg_id);
                    state.active_message_ids.remove(&attr.msg_id);
                    state.fallback_message_ids.remove(&attr.msg_id);
                }
            }
            if let Some(cid) = attr.chunk_id {
                state.chunk_bytes.remove(&(attr.msg_id, cid));
            }
        }
        if attr.created_sender || attr.sender.is_none() {
            self.prune_sender_if_empty(&attr.sender);
        }
    }

    fn attribute_pending_pdu(
        &mut self,
        orig_sender: Option<String>,
        unattrib_len: usize,
        src: Option<String>,
        mid: Option<u32>,
        cid: Option<u32>,
        from_fallback: bool,
    ) -> Result<Option<AttributedPdu>> {
        // Move bytes out of `orig_sender` first so pruning, TTL sweeps, cap checks,
        // and rejection cannot double-subtract from `total_buffered_bytes`.
        let held_len = self.take_unattributed_from_sender(&orig_sender, unattrib_len);
        if orig_sender != src {
            self.prune_sender_if_empty(&orig_sender);
        }

        let per_sender_cap = self.per_sender_byte_cap();
        let mut swept_expired = false;
        let mut prev_len = self.existing_chunk_bytes(&src, mid, cid);
        let mut dest_buffered = self
            .senders
            .get(&src)
            .map_or(0, |s| s.buffered_bytes)
            .saturating_sub(prev_len);

        if dest_buffered.saturating_add(held_len) > per_sender_cap {
            self.sweep_expired(self.session_ttl);
            swept_expired = true;
            prev_len = self.existing_chunk_bytes(&src, mid, cid);
            dest_buffered = self
                .senders
                .get(&src)
                .map_or(0, |s| s.buffered_bytes)
                .saturating_sub(prev_len);
            if dest_buffered.saturating_add(held_len) > per_sender_cap {
                self.prune_sender_if_empty(&orig_sender);
                return Err(Error::MemoryCapExceeded {
                    current: dest_buffered.saturating_add(held_len),
                    max: per_sender_cap,
                });
            }
        }

        if !self.senders.contains_key(&src) && self.senders.len() >= self.max_concurrent_senders {
            if !swept_expired {
                self.sweep_expired(self.session_ttl);
            }
            if !self.senders.contains_key(&src) && self.senders.len() >= self.max_concurrent_senders
            {
                self.evict_oldest_sender(None);
            }
        }

        let created_sender = !self.senders.contains_key(&src);
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(held_len);
        self.touch_sender(&src);
        let dest_state = self
            .senders
            .entry(src.clone())
            .or_insert_with(|| SenderState {
                last_active: Instant::now(),
                buffered_bytes: 0,
                active_message_ids: HashSet::new(),
                fallback_message_ids: HashSet::new(),
                session_bytes: HashMap::new(),
                chunk_bytes: HashMap::new(),
                deframer: None,
            });
        dest_state.buffered_bytes = dest_state.buffered_bytes.saturating_add(held_len);
        dest_state.last_active = Instant::now();

        let Some(id) = mid else {
            return Ok(None);
        };

        let session_entry = dest_state.session_bytes.entry(id).or_default();
        *session_entry = session_entry.saturating_add(held_len);
        dest_state.active_message_ids.insert(id);
        if from_fallback {
            dest_state.fallback_message_ids.insert(id);
        }
        let mut replaced = false;
        if let Some(chunk_id) = cid
            && let Some(prev_chunk_len) = dest_state.chunk_bytes.insert((id, chunk_id), held_len)
        {
            let actual = prev_chunk_len.min(dest_state.buffered_bytes);
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(actual);
            dest_state.buffered_bytes = dest_state.buffered_bytes.saturating_sub(actual);
            if let Some(sb) = dest_state.session_bytes.get_mut(&id) {
                *sb = sb.saturating_sub(actual);
            }
            replaced = true;
        }

        if replaced {
            Ok(None)
        } else {
            Ok(Some(AttributedPdu {
                sender: src,
                msg_id: id,
                chunk_id: cid,
                len: held_len,
                created_sender,
            }))
        }
    }

    fn evict_oldest_sender(&mut self, skip: Option<&Option<String>>) -> bool {
        let target_idx = match skip {
            Some(skip_sender) => self.lru_senders.iter().position(|s| s != skip_sender),
            None => {
                if self.lru_senders.is_empty() {
                    None
                } else {
                    Some(0)
                }
            }
        };

        if let Some(idx) = target_idx
            && let Some(oldest_sender) = self.lru_senders.remove(idx)
            && let Some(state) = self.senders.remove(&oldest_sender)
        {
            let had_fallback = oldest_sender.is_none() || !state.fallback_message_ids.is_empty();
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(state.buffered_bytes);
            warn!(
                "Evicted oldest sender {:?} ({}) to enforce resource limits",
                oldest_sender, state.buffered_bytes
            );
            for mid in &state.active_message_ids {
                debug!("Evicted session for ({:?}, {mid})", oldest_sender);
            }
            // Dropping `state` immediately frees its isolated per-sender `Deframer`.
            drop(state);
            if had_fallback {
                let extra: Vec<String> = oldest_sender.into_iter().collect();
                self.reset_fallback_deframer(&extra);
            }
            return true;
        }
        false
    }

    /// Ingests a raw HQFBP PDU, enforcing sender limits and memory bounds.
    ///
    /// # Errors
    /// Returns [`Error::PayloadTooLarge`] if a single PDU exceeds the total buffer cap,
    /// or [`Error::MemoryCapExceeded`] if memory could not be reclaimed.
    pub fn process_pdu(&mut self, pdu: &[u8]) -> Result<()> {
        let pdu_len = pdu.len();
        if pdu_len > self.max_in_flight_bytes {
            return Err(Error::PayloadTooLarge {
                size: pdu_len as u64,
                max: self.max_in_flight_bytes as u64,
            });
        }

        // Quick peek at the sender callsign, message ID, and chunk ID (including outer-encoded PDUs)
        let (peek_sender, peek_msg_id, peek_chunk_id, matched_peer_encoding) =
            match self.peek_pdu_header(pdu) {
                PeekOutcome::Announcement { sender } => {
                    self.record_announcement_pdu(sender, pdu);
                    return Ok(());
                }
                PeekOutcome::Rejected(err) => return Err(err),
                PeekOutcome::Data {
                    sender,
                    msg_id,
                    chunk_id,
                    matched_peer_encoding,
                } => (sender, msg_id, chunk_id, matched_peer_encoding),
            };

        // Deduplicate chunks belonging to an already completed message
        if let Some(mid) = peek_msg_id
            && self
                .completed_sessions
                .contains_key(&(peek_sender.clone(), mid))
        {
            return Ok(());
        }

        // Reject subsequent chunks of a session previously rejected for exceeding per-sender cap
        if let Some(mid) = peek_msg_id
            && self
                .rejected_sessions
                .contains_key(&(peek_sender.clone(), mid))
        {
            let per_sender_cap = self.per_sender_byte_cap();
            let sender_buffered = self
                .senders
                .get(&peek_sender)
                .map_or(0, |s| s.buffered_bytes);
            return Err(Error::MemoryCapExceeded {
                current: sender_buffered.saturating_add(pdu_len),
                max: per_sender_cap,
            });
        }

        let per_sender_cap = self.per_sender_byte_cap();
        let mut swept_expired = false;

        // Enforce per-sender byte cap (max_in_flight_bytes / 2) BEFORE any eviction or Deframer
        // ingestion to prevent single-sender starvation and eviction-by-oversized-PDU.
        let mut old_chunk_len = self.existing_chunk_bytes(&peek_sender, peek_msg_id, peek_chunk_id);
        let mut sender_buffered = self
            .senders
            .get(&peek_sender)
            .map_or(0, |s| s.buffered_bytes)
            .saturating_sub(old_chunk_len);
        if sender_buffered.saturating_add(pdu_len) > per_sender_cap {
            self.sweep_expired(self.session_ttl);
            swept_expired = true;
            old_chunk_len = self.existing_chunk_bytes(&peek_sender, peek_msg_id, peek_chunk_id);
            sender_buffered = self
                .senders
                .get(&peek_sender)
                .map_or(0, |s| s.buffered_bytes)
                .saturating_sub(old_chunk_len);
            if sender_buffered.saturating_add(pdu_len) > per_sender_cap {
                return Err(Error::MemoryCapExceeded {
                    current: sender_buffered.saturating_add(pdu_len),
                    max: per_sender_cap,
                });
            }
        }

        // Ensure we do not exceed sender count limit; clean up TTL-expired sessions first
        if !self.senders.contains_key(&peek_sender)
            && self.senders.len() >= self.max_concurrent_senders
        {
            if !swept_expired {
                self.sweep_expired(self.session_ttl);
                swept_expired = true;
            }
            if !self.senders.contains_key(&peek_sender)
                && self.senders.len() >= self.max_concurrent_senders
                && !self.evict_oldest_sender(None)
            {
                return Err(Error::MemoryCapExceeded {
                    current: pdu_len,
                    max: 0,
                });
            }
            old_chunk_len = self.existing_chunk_bytes(&peek_sender, peek_msg_id, peek_chunk_id);
        }

        // Ensure we do not exceed total buffer memory limit; clean up TTL-expired sessions first
        if self
            .total_buffered_bytes
            .saturating_sub(old_chunk_len)
            .saturating_add(pdu_len)
            > self.max_in_flight_bytes
        {
            if !swept_expired {
                self.sweep_expired(self.session_ttl);
                old_chunk_len = self.existing_chunk_bytes(&peek_sender, peek_msg_id, peek_chunk_id);
            }
            while self
                .total_buffered_bytes
                .saturating_sub(old_chunk_len)
                .saturating_add(pdu_len)
                > self.max_in_flight_bytes
            {
                if !self.evict_oldest_sender(Some(&peek_sender)) {
                    return Err(Error::MemoryCapExceeded {
                        current: self
                            .total_buffered_bytes
                            .saturating_sub(old_chunk_len)
                            .saturating_add(pdu_len),
                        max: self.max_in_flight_bytes,
                    });
                }
                old_chunk_len = self.existing_chunk_bytes(&peek_sender, peek_msg_id, peek_chunk_id);
            }
        }

        // Deduct replaced/duplicate chunk bytes before accounting the incoming chunk
        if old_chunk_len > 0
            && let Some(state) = self.senders.get_mut(&peek_sender)
        {
            let actual = old_chunk_len.min(state.buffered_bytes);
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(actual);
            state.buffered_bytes = state.buffered_bytes.saturating_sub(actual);
            if let Some(mid) = peek_msg_id
                && let Some(bytes) = state.session_bytes.get_mut(&mid)
            {
                *bytes = bytes.saturating_sub(actual);
            }
        }

        // Prepare isolated per-sender Deframer if this sender does not yet have one.
        let need_sender_deframer = peek_sender.as_ref().is_some_and(|_| {
            self.senders
                .get(&peek_sender)
                .is_none_or(|s| s.deframer.is_none())
        });
        let fresh_sender_deframer = if need_sender_deframer && let Some(ref call) = peek_sender {
            Some(self.build_sender_deframer(call, matched_peer_encoding.as_deref()))
        } else {
            None
        };
        let matched_encs_to_sync = matched_peer_encoding.as_ref().and_then(|key| {
            self.peer_encodings
                .get(key)
                .map(|encs| (key.clone(), encs.clone()))
        });

        // Update memory and sender accounting
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(pdu_len);
        self.touch_sender(&peek_sender);

        let sender_entry = self
            .senders
            .entry(peek_sender.clone())
            .or_insert_with(|| SenderState {
                last_active: Instant::now(),
                buffered_bytes: 0,
                active_message_ids: HashSet::new(),
                fallback_message_ids: HashSet::new(),
                session_bytes: HashMap::new(),
                chunk_bytes: HashMap::new(),
                deframer: None,
            });
        if sender_entry.deframer.is_none()
            && let Some(df) = fresh_sender_deframer
        {
            sender_entry.deframer = Some(df);
        }
        if let Some((ref key, ref encs)) = matched_encs_to_sync
            && let Some(df) = sender_entry.deframer.as_mut()
            && df.peer_encodings(key).is_none()
        {
            df.register_peer_encodings(key.clone(), encs.clone());
        }
        sender_entry.buffered_bytes = sender_entry.buffered_bytes.saturating_add(pdu_len);
        sender_entry.last_active = Instant::now();
        if let Some(mid) = peek_msg_id {
            let session_entry = sender_entry.session_bytes.entry(mid).or_default();
            *session_entry = session_entry.saturating_add(pdu_len);
            sender_entry.active_message_ids.insert(mid);
            if let Some(cid) = peek_chunk_id {
                sender_entry.chunk_bytes.insert((mid, cid), pdu_len);
            }
        }

        let unattributed = if peek_msg_id.is_none() {
            Some((peek_sender.clone(), pdu_len))
        } else {
            None
        };

        // Feed to the sender's isolated Deframer when identified, else fallback Deframer.
        let (events, from_fallback) = if peek_sender.is_some()
            && let Some(state) = self.senders.get_mut(&peek_sender)
            && let Some(deframer) = state.deframer.as_mut()
        {
            deframer.receive_bytes(pdu);
            (Self::drain_events_from(deframer), false)
        } else {
            self.deframer.receive_bytes(pdu);
            (Self::drain_events_from(&mut self.deframer), true)
        };

        self.process_deframer_events(events, unattributed, from_fallback)?;

        Ok(())
    }

    fn poll_deframer_events(&mut self) {
        let fallback_events = Self::drain_events_from(&mut self.deframer);
        if !fallback_events.is_empty() {
            let _ = self.process_deframer_events(fallback_events, None, true);
        }
        let mut sender_events = Vec::new();
        for state in self.senders.values_mut() {
            if let Some(deframer) = state.deframer.as_mut() {
                sender_events.extend(Self::drain_events_from(deframer));
            }
        }
        if !sender_events.is_empty() {
            let _ = self.process_deframer_events(sender_events, None, false);
        }
    }

    fn process_deframer_events(
        &mut self,
        events: Vec<Event>,
        mut pending_unattributed: Option<(Option<String>, usize)>,
        from_fallback: bool,
    ) -> Result<()> {
        let mut last_mid_by_sender: HashMap<Option<String>, u32> = HashMap::new();
        let mut cap_error: Option<Error> = None;
        let mut rejected_session: Option<(Option<String>, Option<u32>)> = None;
        let mut saw_completed_pdu = false;
        let mut last_attributed: Option<AttributedPdu> = None;
        let mut should_reset_fallback = false;
        let mut fallback_extra_callsigns: Vec<String> = Vec::new();

        for ev in events {
            match ev {
                Event::PDU(p) => {
                    let src = p.header.src_callsign;
                    let mid = p.header.original_message_id.or(p.header.message_id);
                    let cid = mid.map(|_| p.header.chunk_id.unwrap_or(0));
                    if let Some(id) = mid {
                        last_mid_by_sender.insert(src.clone(), id);
                    }

                    // Bound decompressed/decoded PDU payload to per_sender_byte_cap.
                    let per_sender_cap = self.per_sender_byte_cap();
                    if p.payload.len() > per_sender_cap {
                        if let Some((orig_sender, unattrib_len)) = pending_unattributed.take() {
                            let _ = self.take_unattributed_from_sender(&orig_sender, unattrib_len);
                            self.prune_sender_if_empty(&orig_sender);
                        }
                        if let Some(id) = mid {
                            self.rejected_sessions
                                .insert((src.clone(), id), Instant::now());
                            self.reclaim_session(&src, id);
                            self.prune_sender_if_empty(&src);
                        }
                        if from_fallback {
                            should_reset_fallback = true;
                            if let Some(ref call) = src {
                                fallback_extra_callsigns.push(call.clone());
                            }
                        }
                        cap_error = Some(Error::MemoryCapExceeded {
                            current: p.payload.len(),
                            max: per_sender_cap,
                        });
                        rejected_session = Some((src, mid));
                        continue;
                    }

                    // If this decoded PDU belongs to an already-completed session, do not
                    // charge `src`; let `Event::Duplicate` (or post-loop cleanup) release
                    // `pending_unattributed`.
                    if let Some(id) = mid
                        && self.completed_sessions.contains_key(&(src.clone(), id))
                    {
                        saw_completed_pdu = true;
                        continue;
                    }

                    // If this session was already rejected for exceeding per-sender cap,
                    // drop newly decoded chunks without attributing them to `src`.
                    if let Some(id) = mid
                        && self.rejected_sessions.contains_key(&(src.clone(), id))
                    {
                        let rejected_len = if let Some((orig_sender, unattrib_len)) =
                            pending_unattributed.take()
                        {
                            let taken =
                                self.take_unattributed_from_sender(&orig_sender, unattrib_len);
                            self.prune_sender_if_empty(&orig_sender);
                            taken
                        } else {
                            0
                        };
                        let per_sender_cap = self.per_sender_byte_cap();
                        let dest_buffered = self.senders.get(&src).map_or(0, |s| s.buffered_bytes);
                        cap_error = Some(Error::MemoryCapExceeded {
                            current: dest_buffered.saturating_add(rejected_len),
                            max: per_sender_cap,
                        });
                        if from_fallback {
                            should_reset_fallback = true;
                            if let Some(ref call) = src {
                                fallback_extra_callsigns.push(call.clone());
                            }
                        }
                        rejected_session = Some((src, mid));
                        continue;
                    }

                    if let Some((orig_sender, unattrib_len)) = pending_unattributed.take() {
                        match self.attribute_pending_pdu(
                            orig_sender,
                            unattrib_len,
                            src.clone(),
                            mid,
                            cid,
                            from_fallback,
                        ) {
                            Ok(attributed) => {
                                last_attributed = attributed;
                            }
                            Err(err) => {
                                if let Some(id) = mid {
                                    self.rejected_sessions
                                        .insert((src.clone(), id), Instant::now());
                                    self.reclaim_session(&src, id);
                                    self.prune_sender_if_empty(&src);
                                }
                                if from_fallback {
                                    should_reset_fallback = true;
                                    if let Some(ref call) = src {
                                        fallback_extra_callsigns.push(call.clone());
                                    }
                                }
                                cap_error = Some(err);
                                rejected_session = Some((src, mid));
                            }
                        }
                    }
                }
                Event::Message(me) => {
                    let src = me.header.src_callsign.clone();
                    let dst = me.header.dst_callsign.clone();
                    let mid = me
                        .header
                        .original_message_id
                        .or(me.header.message_id)
                        .or_else(|| last_mid_by_sender.get(&src).copied());
                    let persisted_rejected = mid.is_some_and(|id| {
                        self.rejected_sessions.remove(&(src.clone(), id)).is_some()
                    });
                    let is_rejected = persisted_rejected
                        || rejected_session
                            .as_ref()
                            .is_some_and(|(r_src, r_mid)| r_src == &src && r_mid == &mid);

                    let p_hash = hash_payload(&me.payload);
                    let dup_key = (src.clone(), p_hash);
                    let is_dup_payload = self.completed_payloads.contains_key(&dup_key);
                    let completion_time = Instant::now();

                    // Always release memory allocated for this sender, even on duplicate payload
                    if let Some(state) = self.senders.get_mut(&src) {
                        let finished_ids: Vec<u32> = if let Some(id) = mid {
                            state.active_message_ids.remove(&id);
                            state.fallback_message_ids.remove(&id);
                            vec![id]
                        } else {
                            state.fallback_message_ids.clear();
                            state.active_message_ids.drain().collect()
                        };
                        let mut deducted = 0usize;
                        let mut found_session = false;
                        for id in &finished_ids {
                            if let Some(bytes) = state.session_bytes.remove(id) {
                                deducted = deducted.saturating_add(bytes);
                                found_session = true;
                            }
                            state.chunk_bytes.retain(|(msg_id, _), _| msg_id != id);
                            self.completed_sessions
                                .insert((src.clone(), *id), completion_time);
                        }
                        if !found_session
                            && !is_rejected
                            && state.active_message_ids.is_empty()
                            && state.session_bytes.is_empty()
                        {
                            deducted = state.buffered_bytes;
                            state.chunk_bytes.clear();
                        }
                        let actual = deducted.min(state.buffered_bytes);
                        state.buffered_bytes = state.buffered_bytes.saturating_sub(actual);
                        self.total_buffered_bytes =
                            self.total_buffered_bytes.saturating_sub(actual);
                    }

                    let per_sender_cap = self.per_sender_byte_cap();
                    let exceeds_decompressed_cap = me.payload.len() > per_sender_cap;
                    if exceeds_decompressed_cap && cap_error.is_none() {
                        cap_error = Some(Error::MemoryCapExceeded {
                            current: me.payload.len(),
                            max: per_sender_cap,
                        });
                    }

                    if is_rejected || exceeds_decompressed_cap {
                        debug!(
                            "Dropping completed message {:?} from {:?} because payload/chunk exceeded per-sender cap",
                            mid, src
                        );
                        continue;
                    }

                    if is_dup_payload {
                        debug!(
                            "Ignoring duplicate payload hash {:?} from {:?}",
                            p_hash, src
                        );
                        continue;
                    }
                    self.completed_payloads.insert(dup_key, completion_time);

                    if self
                        .completed_messages
                        .push_back_evicting_oldest(CompletedMessage {
                            src_callsign: src,
                            dst_callsign: dst,
                            message_id: mid,
                            payload: me.payload,
                        })
                        .is_some()
                    {
                        warn!(
                            cap = self.completed_messages.capacity(),
                            "Completed HQFBP message queue full; evicted oldest undrained message"
                        );
                    }
                }
                Event::SessionExpired(se) => {
                    // Sessions returned by `Deframer::cleanup_expired` are already reclaimed
                    // synchronously in `sweep_expired_at` / `evict_oldest_sender`; do not
                    // reclaim again here or a deferred event could wipe a restarted session
                    // reusing the same `(src_callsign, original_message_id)`.
                    debug!("HQFBP session expired: {:?}", se);
                }
                Event::Duplicate(dup) => {
                    debug!("HQFBP duplicate received: {:?}", dup);
                    if let Some((orig_sender, unattrib_len)) = pending_unattributed.take() {
                        let _ = self.take_unattributed_from_sender(&orig_sender, unattrib_len);
                        self.prune_sender_if_empty(&orig_sender);
                    } else if let Some(attr) = last_attributed.take()
                        && attr.sender == dup.src_callsign
                        && attr.msg_id == dup.original_message_id
                    {
                        self.rollback_attributed_pdu(attr);
                    } else {
                        self.reclaim_session(&dup.src_callsign, dup.original_message_id);
                        if dup.src_callsign.is_none() {
                            self.prune_sender_if_empty(&dup.src_callsign);
                        }
                    }
                }
            }
        }

        if saw_completed_pdu && let Some((orig_sender, unattrib_len)) = pending_unattributed.take()
        {
            let _ = self.take_unattributed_from_sender(&orig_sender, unattrib_len);
            self.prune_sender_if_empty(&orig_sender);
        }

        if should_reset_fallback {
            self.reset_fallback_deframer(&fallback_extra_callsigns);
        }

        if let Some(err) = cap_error {
            return Err(err);
        }
        Ok(())
    }

    /// Drains all completed messages reassembled by the deframer.
    pub fn drain_completed_messages(&mut self) -> Vec<CompletedMessage> {
        self.poll_deframer_events();
        self.completed_messages.drain(..).collect()
    }

    /// Sweeps expired sessions that have been inactive for longer than `timeout`.
    pub fn sweep_expired(&mut self, timeout: Duration) -> usize {
        self.sweep_expired_at(Instant::now(), timeout)
    }

    pub(crate) fn sweep_expired_at(&mut self, now: Instant, timeout: Duration) -> usize {
        let mut expired = self.deframer.cleanup_expired(timeout);
        for state in self.senders.values_mut() {
            if let Some(deframer) = state.deframer.as_mut() {
                expired.extend(deframer.cleanup_expired(timeout));
            }
        }
        let count = expired.len();
        self.reclaim_expired_sessions(&expired);

        // Remove stale senders with expired activity
        let mut stale_senders = Vec::new();
        for (sender, state) in &self.senders {
            if now.duration_since(state.last_active) >= timeout {
                stale_senders.push(sender.clone());
            }
        }

        let mut had_stale_fallback = false;
        let mut stale_extra_callsigns = Vec::new();
        for stale in stale_senders {
            if let Some(removed) = self.senders.remove(&stale) {
                if stale.is_none() || !removed.fallback_message_ids.is_empty() {
                    had_stale_fallback = true;
                    if let Some(ref call) = stale {
                        stale_extra_callsigns.push(call.clone());
                    }
                }
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(removed.buffered_bytes);
            }
            if let Some(pos) = self.lru_senders.iter().position(|s| s == &stale) {
                self.lru_senders.remove(pos);
            }
        }

        self.completed_sessions
            .retain(|_, time| now.duration_since(*time) < timeout);
        self.completed_payloads
            .retain(|_, time| now.duration_since(*time) < timeout);
        self.rejected_sessions
            .retain(|_, time| now.duration_since(*time) < timeout);
        self.announced_encodings
            .retain(|(_, time)| now.duration_since(*time) < timeout);
        self.announcement_pdus
            .retain(|(_, _, time)| now.duration_since(*time) < timeout);

        if had_stale_fallback || timeout.is_zero() {
            self.reset_fallback_deframer(&stale_extra_callsigns);
        }

        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hqfbp_rs::generator::PDUGenerator;

    #[test]
    fn test_single_message_reassembly() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));
        let mut generator = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            Some("CQ".to_string()),
            Some(vec![
                ContentEncoding::Chunk(128),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );

        let data = b"Hello from BPv7 bundle over HQFBP";
        let pdus = generator.generate(data, None).expect("generation succeeds");

        for pdu in &pdus {
            mgr.process_pdu(pdu).expect("processing succeeds");
        }

        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), data);
        assert_eq!(completed[0].src_callsign.as_deref(), Some("F4JXQ"));
    }

    #[test]
    fn test_multi_sender_concurrent_reassembly() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));

        let mut generator1 = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut generator2 = PDUGenerator::new(
            Some("ON4KST".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            100,
        );

        let msg1 = b"Bundle payload one from F4JXQ - chunked message test";
        let msg2 = b"Bundle payload two from ON4KST - interleaved chunk test";

        let pdus1 = generator1.generate(msg1, None).unwrap();
        let pdus2 = generator2.generate(msg2, None).unwrap();

        // Interleave the PDUs from both senders
        let max_len = pdus1.len().max(pdus2.len());
        for i in 0..max_len {
            if i < pdus1.len() {
                mgr.process_pdu(&pdus1[i]).unwrap();
            }
            if i < pdus2.len() {
                mgr.process_pdu(&pdus2[i]).unwrap();
            }
        }

        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 2);

        let res1 = completed
            .iter()
            .find(|m| m.src_callsign.as_deref() == Some("F4JXQ"))
            .unwrap();
        assert_eq!(res1.payload.as_ref(), msg1);

        let res2 = completed
            .iter()
            .find(|m| m.src_callsign.as_deref() == Some("ON4KST"))
            .unwrap();
        assert_eq!(res2.payload.as_ref(), msg2);
    }

    #[test]
    fn test_memory_cap_boundaries_and_accounting() {
        // Max total bytes = 200 -> per-sender byte cap = 100
        let mut mgr = RxSessionManager::new(10, 200, Duration::from_secs(60));
        assert_eq!(mgr.per_sender_byte_cap(), 100);

        // Exact per-sender boundary: PDU length == max_in_flight_bytes / 2 is allowed
        let exact_pdu = vec![0x42; 100];
        mgr.process_pdu(&exact_pdu).unwrap();
        assert_eq!(mgr.buffered_bytes(), 100);

        // Exceeding global ceiling returns PayloadTooLarge
        let mut mgr2 = RxSessionManager::new(10, 200, Duration::from_secs(60));
        let pdu_201 = vec![0x42; 201];
        let err = mgr2.process_pdu(&pdu_201).unwrap_err();
        match err {
            Error::PayloadTooLarge { size, max } => {
                assert_eq!(size, 201);
                assert_eq!(max, 200);
            }
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }

        // Single sender cannot allocate more than per-sender cap (100 out of 200)
        let pdu_101 = vec![0x42; 101];
        let err_sender = mgr2.process_pdu(&pdu_101).unwrap_err();
        match err_sender {
            Error::MemoryCapExceeded { current, max } => {
                assert_eq!(current, 101);
                assert_eq!(max, 100);
            }
            other => panic!("expected MemoryCapExceeded, got {other:?}"),
        }

        // Test multi-sender eviction under global memory cap while obeying 50% per-sender cap
        let mut mgr3 = RxSessionManager::new(10, 120, Duration::from_secs(60));
        let mut gen1 = PDUGenerator::new(
            Some("S1".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("S2".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );
        let mut gen3 = PDUGenerator::new(
            Some("S3".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            3,
        );

        let pdus1 = gen1
            .generate(
                b"Message from S1 with several chunks to avoid immediate completion",
                None,
            )
            .unwrap();
        let pdus2 = gen2
            .generate(
                b"Message from S2 with several chunks to avoid immediate completion",
                None,
            )
            .unwrap();
        let pdus3 = gen3
            .generate(
                b"Message from S3 with several chunks to avoid immediate completion",
                None,
            )
            .unwrap();

        mgr3.process_pdu(&pdus1[0]).unwrap();
        let s1_bytes = mgr3.buffered_bytes();
        assert!(s1_bytes > 0 && s1_bytes <= 60);

        mgr3.process_pdu(&pdus2[0]).unwrap();
        let s2_bytes = mgr3.buffered_bytes() - s1_bytes;

        // Third sender within per-sender cap (<= 60) pushes total past 120 when combined with a raw chunk
        mgr3.process_pdu(&pdus3[0]).unwrap();
        let s3_bytes = mgr3.buffered_bytes() - s1_bytes - s2_bytes;

        let remaining_for_raw = (120 - s2_bytes - s3_bytes).min(60);
        assert!(s2_bytes + s3_bytes + remaining_for_raw > 120 - s1_bytes);
        let large_chunk = vec![0x33; remaining_for_raw];
        mgr3.process_pdu(&large_chunk).unwrap();

        // S1 must be evicted to keep total within 120
        assert!(mgr3.buffered_bytes() <= 120);
        assert_eq!(
            mgr3.buffered_bytes(),
            s2_bytes + s3_bytes + remaining_for_raw
        );

        // When a single sender exceeds its per-sender cap (50% of max_in_flight_bytes)
        let mut gen_solo = PDUGenerator::new(
            Some("SOLO".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(16), ContentEncoding::Crc32]),
            None,
            1,
        );
        let pdus_solo = gen_solo
            .generate(
                b"Long message from SOLO that will be chunked into multiple pieces",
                None,
            )
            .unwrap();
        let chunk0_len = pdus_solo[0].len();
        let chunk1_len = pdus_solo[1].len();

        let per_sender_tight = chunk0_len + 5;
        let mut mgr_tight =
            RxSessionManager::new(10, per_sender_tight * 2, Duration::from_secs(60));
        mgr_tight.process_pdu(&pdus_solo[0]).unwrap();
        assert_eq!(mgr_tight.buffered_bytes(), chunk0_len);
        assert_eq!(mgr_tight.sender_count(), 1);

        let err = mgr_tight.process_pdu(&pdus_solo[1]).unwrap_err();
        match err {
            Error::MemoryCapExceeded { current, max } => {
                assert_eq!(max, per_sender_tight);
                assert_eq!(current, chunk0_len + chunk1_len);
            }
            other => panic!("expected MemoryCapExceeded, got {other:?}"),
        }
    }

    #[test]
    fn test_buffered_bytes_and_sender_count_lifecycle() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_eq!(mgr.sender_count(), 0);
        assert_eq!(mgr.session_ttl(), Duration::from_secs(60));

        let mut generator = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let pdus = generator
            .generate(b"Test message to verify buffered bytes lifecycle", None)
            .unwrap();
        assert!(pdus.len() > 1);

        mgr.process_pdu(&pdus[0]).unwrap();
        let bytes_after_first = mgr.buffered_bytes();
        assert!(bytes_after_first > 0);
        assert_eq!(mgr.sender_count(), 1);

        for pdu in &pdus[1..] {
            mgr.process_pdu(pdu).unwrap();
        }

        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(mgr.buffered_bytes(), 0);

        // Also test with explicit message id without H (exercises session_bytes tracking)
        let mut generator2 = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );
        let pdus2 = generator2
            .generate(b"Another chunked message without H", None)
            .unwrap();
        mgr.process_pdu(&pdus2[0]).unwrap();
        assert!(mgr.buffered_bytes() > 0);
        for pdu in &pdus2[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed2 = mgr.drain_completed_messages();
        assert_eq!(completed2.len(), 1);
        assert_eq!(mgr.buffered_bytes(), 0);
    }

    #[test]
    fn test_peer_encodings_registration() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));
        assert_eq!(mgr.peer_encodings("F4JXQ"), None);

        let encs = vec![ContentEncoding::H, ContentEncoding::Crc32];
        mgr.register_peer_encodings("F4JXQ", encs.clone());
        assert_eq!(mgr.peer_encodings("F4JXQ"), Some(encs.as_slice()));

        mgr.unregister_peer_encodings("F4JXQ");
        assert_eq!(mgr.peer_encodings("F4JXQ"), None);
    }

    #[test]
    fn test_hash_payload_distinctness() {
        let h1 = hash_payload(b"Payload Alpha");
        let h2 = hash_payload(b"Payload Beta");
        assert_ne!(h1, h2);

        let h_zero = hash_payload(&[0x00]);
        let h_one = hash_payload(&[0x01]);
        assert_ne!(h_zero, h_one);

        let h_ff = hash_payload(&[0xFF]);
        assert_ne!(h_zero, h_ff);
    }

    #[test]
    fn test_lru_touch_and_eviction_ordering() {
        let mut mgr = RxSessionManager::new(2, 1024 * 1024, Duration::from_secs(60));
        let mut gen1 = PDUGenerator::new(
            Some("STA1".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("STA2".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );
        let mut gen3 = PDUGenerator::new(
            Some("STA3".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            3,
        );

        let pdus1 = gen1
            .generate(b"Chunked message for STA1 that is sufficiently long", None)
            .unwrap();
        let pdus2 = gen2
            .generate(b"Chunked message for STA2 that is sufficiently long", None)
            .unwrap();
        let pdus3 = gen3
            .generate(b"Chunked message for STA3 that is sufficiently long", None)
            .unwrap();

        mgr.process_pdu(&pdus1[0]).unwrap();
        mgr.process_pdu(&pdus2[0]).unwrap();
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA1".to_string()), Some("STA2".to_string())]
        );

        // Touch STA1 by feeding another chunk from STA1
        mgr.process_pdu(&pdus1[1]).unwrap();
        // LRU list must now have STA2 at front, STA1 at back
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA2".to_string()), Some("STA1".to_string())]
        );

        // Ingest from STA3: STA2 should be evicted, leaving STA1 and STA3
        mgr.process_pdu(&pdus3[0]).unwrap();
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA1".to_string()), Some("STA3".to_string())]
        );
        assert_eq!(mgr.sender_count(), 2);
    }

    #[test]
    fn test_sweep_expired_sessions_and_dedup() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_millis(50));
        let mut gen1 = PDUGenerator::new(
            Some("STA1".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(128), ContentEncoding::Crc32]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("STA2".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );

        let pdus1 = gen1.generate(b"Complete message from STA1", None).unwrap();
        let pdus2 = gen2
            .generate(b"Chunked message from STA2 that is sufficiently long", None)
            .unwrap();

        // Complete STA1
        for pdu in &pdus1 {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(mgr.completed_payloads_len(), 1);
        assert_eq!(mgr.completed_sessions_len(), 1);

        // Keep STA2 partially in flight
        mgr.process_pdu(&pdus2[0]).unwrap();
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA1".to_string()), Some("STA2".to_string())]
        );

        // Duplicate replay from STA1 is immediately rejected
        mgr.process_pdu(&pdus1[0]).unwrap();
        assert_eq!(mgr.drain_completed_messages().len(), 0);

        // Calling sweep with long timeout retains everything (duration < timeout)
        let swept = mgr.sweep_expired(Duration::from_secs(60));
        assert_eq!(swept, 0);
        assert_eq!(mgr.completed_payloads_len(), 1);
        assert_eq!(mgr.completed_sessions_len(), 1);
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA1".to_string()), Some("STA2".to_string())]
        );

        // Sleep to exceed 50ms TTL
        std::thread::sleep(Duration::from_millis(70));

        // Touch STA2 so STA2 stays active while STA1 is stale
        mgr.process_pdu(&pdus2[1]).unwrap();
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA1".to_string()), Some("STA2".to_string())]
        );

        // Sweep with default ttl (50ms): cleans up stale STA1 while keeping touched STA2
        let default_swept = mgr.sweep_expired_default();
        assert_eq!(default_swept, 0);
        assert_eq!(mgr.completed_payloads_len(), 0);
        assert_eq!(mgr.completed_sessions_len(), 0);
        assert_eq!(mgr.lru_list(), vec![Some("STA2".to_string())]);
        assert_eq!(mgr.sender_count(), 1);

        // Replay of STA1's completed message is no longer filtered by dedup cache!
        for pdu in &pdus1 {
            mgr.process_pdu(pdu).unwrap();
        }
        assert_eq!(mgr.drain_completed_messages().len(), 1);
    }

    #[test]
    fn test_sweep_expired_boundary_exact_match() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));
        let mut generator = PDUGenerator::new(
            Some("STA1".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(128), ContentEncoding::Crc32]),
            None,
            1,
        );
        let pdus = generator
            .generate(b"Message for exact boundary test", None)
            .unwrap();
        for pdu in &pdus {
            mgr.process_pdu(pdu).unwrap();
        }
        let _ = mgr.drain_completed_messages();
        assert_eq!(mgr.completed_payloads_len(), 1);
        assert_eq!(mgr.completed_sessions_len(), 1);

        // Fetch insertion timestamp
        let insert_time = *mgr.completed_payloads.values().next().unwrap();
        let timeout = Duration::from_secs(10);

        // At exactly insert_time + timeout, elapsed == timeout.
        // With < timeout: (timeout < timeout) is false, so entries are purged (0 remaining).
        // With <= timeout: (timeout <= timeout) is true, so entries would be kept (1 remaining).
        mgr.sweep_expired_at(insert_time + timeout, timeout);
        assert_eq!(mgr.completed_payloads_len(), 0);
        assert_eq!(mgr.completed_sessions_len(), 0);
    }

    #[test]
    fn test_sender_with_two_concurrent_messages_partial_completion() {
        let mut mgr = RxSessionManager::new(10, 1024 * 1024, Duration::from_secs(60));
        let mut gen_a = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            10,
        );
        let mut gen_b = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            20,
        );

        let pdus_a = gen_a
            .generate(b"Message A from F4JXQ that is chunked into pieces", None)
            .unwrap();
        let pdus_b = gen_b
            .generate(b"Message B from F4JXQ that is chunked into pieces", None)
            .unwrap();

        // Feed chunk 0 of A and chunk 0 of B
        mgr.process_pdu(&pdus_a[0]).unwrap();
        let a0_len = pdus_a[0].len();
        assert_eq!(mgr.buffered_bytes(), a0_len);

        mgr.process_pdu(&pdus_b[0]).unwrap();
        let b0_len = pdus_b[0].len();
        assert_eq!(mgr.buffered_bytes(), a0_len + b0_len);

        // Feed remaining chunks of A so A completes, while B stays in flight
        for pdu in &pdus_a[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(
            completed[0].payload.as_ref(),
            b"Message A from F4JXQ that is chunked into pieces"
        );

        // Message B is still in flight: buffered_bytes must be exactly b0_len!
        assert_eq!(mgr.buffered_bytes(), b0_len);

        // Now complete B
        for pdu in &pdus_b[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed_b = mgr.drain_completed_messages();
        assert_eq!(completed_b.len(), 1);
        assert_eq!(
            completed_b[0].payload.as_ref(),
            b"Message B from F4JXQ that is chunked into pieces"
        );
        assert_eq!(mgr.buffered_bytes(), 0);
    }

    #[test]
    fn test_evict_oldest_sender_preserves_other_active_deframer_sessions() {
        // HQFBP-01: Evicting STA1 must not wipe active STA2 chunks from the underlying Deframer.
        let mut mgr = RxSessionManager::new(2, 1024 * 1024, Duration::from_secs(60));
        let mut gen1 = PDUGenerator::new(
            Some("STA1".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("STA2".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );
        let mut gen3 = PDUGenerator::new(
            Some("STA3".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            3,
        );

        let pdus1 = gen1
            .generate(b"Incomplete session from STA1 that gets evicted", None)
            .unwrap();
        let pdus2 = gen2
            .generate(b"Concurrent active session from STA2 survives!", None)
            .unwrap();
        let pdus3 = gen3
            .generate(b"New session from STA3 triggers sender eviction", None)
            .unwrap();

        mgr.process_pdu(&pdus1[0]).unwrap();
        mgr.process_pdu(&pdus2[0]).unwrap();
        // Triggers eviction of STA1 (oldest)
        mgr.process_pdu(&pdus3[0]).unwrap();
        assert_eq!(
            mgr.lru_list(),
            vec![Some("STA2".to_string()), Some("STA3".to_string())]
        );

        // STA2 completes cleanly because Deframer was NOT wiped with Duration::ZERO
        for pdu in &pdus2[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(
            completed[0].payload.as_ref(),
            b"Concurrent active session from STA2 survives!"
        );
    }

    #[test]
    fn test_ttl_cleanup_runs_before_evicting_active_senders() {
        // HQFBP-01: Expired senders are purged by TTL before evicting still-active senders.
        let mut mgr = RxSessionManager::new(2, 1024 * 1024, Duration::from_millis(40));
        let mut gen1 = PDUGenerator::new(
            Some("OLD1".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("ACT2".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );
        let mut gen3 = PDUGenerator::new(
            Some("NEW3".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            3,
        );

        let pdus1 = gen1
            .generate(b"Expired session from OLD1 before timeout", None)
            .unwrap();
        let pdus2 = gen2
            .generate(b"Active session from ACT2 refreshed mid-window", None)
            .unwrap();
        let pdus3 = gen3
            .generate(b"Fresh session from NEW3 arrives when full", None)
            .unwrap();

        mgr.process_pdu(&pdus1[0]).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        mgr.process_pdu(&pdus2[0]).unwrap();
        std::thread::sleep(Duration::from_millis(25));
        // Now OLD1 is ~50ms old (>= 40ms TTL), ACT2 is ~25ms old (< 40ms TTL)
        mgr.process_pdu(&pdus3[0]).unwrap();

        assert_eq!(
            mgr.lru_list(),
            vec![Some("ACT2".to_string()), Some("NEW3".to_string())]
        );

        for pdu in &pdus2[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        for pdu in &pdus3[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 2);
        assert_eq!(mgr.buffered_bytes(), 0);
    }

    #[test]
    fn test_duplicate_chunk_does_not_inflate_buffered_bytes() {
        // HQFBP-02: Re-transmitted chunks must deduct old bytes so buffered_bytes stays exact.
        let mut mgr = RxSessionManager::new(10, 1024, Duration::from_secs(60));
        let mut pdu_gen = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            10,
        );
        let pdus = pdu_gen
            .generate(b"Multi-chunk payload with repeated chunk delivery", None)
            .unwrap();
        assert!(pdus.len() >= 2);

        mgr.process_pdu(&pdus[0]).unwrap();
        let initial_bytes = mgr.buffered_bytes();
        assert_eq!(initial_bytes, pdus[0].len());

        // Resend chunk 0 twenty times: exceeds total memory if leaked, must remain constant!
        for _ in 0..20 {
            mgr.process_pdu(&pdus[0]).unwrap();
            assert_eq!(mgr.buffered_bytes(), initial_bytes);
        }

        for pdu in &pdus[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        assert_eq!(mgr.drain_completed_messages().len(), 1);
        assert_eq!(mgr.buffered_bytes(), 0);
    }

    #[test]
    fn test_duplicate_payload_still_frees_buffered_bytes() {
        // HQFBP-02: Identical payload under a new message_id must still free buffer accounting.
        let mut mgr = RxSessionManager::new(10, 4096, Duration::from_secs(60));
        let payload = b"Repeated payload across distinct HQFBP message IDs";

        let mut gen1 = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut gen2 = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );

        for pdu in gen1.generate(payload, None).unwrap() {
            mgr.process_pdu(&pdu).unwrap();
        }
        assert_eq!(mgr.drain_completed_messages().len(), 1);
        assert_eq!(mgr.buffered_bytes(), 0);

        for pdu in gen2.generate(payload, None).unwrap() {
            mgr.process_pdu(&pdu).unwrap();
        }
        assert_eq!(mgr.drain_completed_messages().len(), 0);
        assert_eq!(mgr.buffered_bytes(), 0);
    }

    #[test]
    fn test_per_sender_cap_prevents_single_sender_starvation() {
        // HQFBP-02: No single sender can consume > max_in_flight_bytes / 2.
        let mut mgr = RxSessionManager::new(10, 200, Duration::from_secs(60));
        let mut evil_gen = PDUGenerator::new(
            Some("EVIL".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let mut good_gen = PDUGenerator::new(
            Some("GOOD".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(64),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            2,
        );

        let evil_pdus = evil_gen
            .generate(
                b"Very long incomplete message from attacker intended to exhaust buffer space!",
                None,
            )
            .unwrap();
        let good_pdus = good_gen.generate(b"Short honest bundle", None).unwrap();

        let mut evil_accepted = 0usize;
        let mut rejected = false;
        for pdu in &evil_pdus[..evil_pdus.len() - 1] {
            match mgr.process_pdu(pdu) {
                Ok(()) => evil_accepted += pdu.len(),
                Err(Error::MemoryCapExceeded { current, max }) => {
                    assert_eq!(max, 100);
                    assert!(current > 100);
                    rejected = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(rejected);
        assert!(evil_accepted <= 100);

        // Honest sender can still complete using the remaining 50% capacity!
        for pdu in &good_pdus {
            mgr.process_pdu(pdu).unwrap();
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), b"Short honest bundle");
    }

    fn assert_accounting_invariants(mgr: &RxSessionManager) {
        let sum_buffered: usize = mgr.senders.values().map(|s| s.buffered_bytes).sum();
        assert_eq!(
            mgr.total_buffered_bytes, sum_buffered,
            "total_buffered_bytes drifted from sum of per-sender buffered_bytes"
        );
        assert_eq!(
            mgr.senders.len(),
            mgr.lru_senders.len(),
            "lru_senders length out of sync with senders map"
        );
        assert!(
            mgr.total_buffered_bytes <= mgr.max_in_flight_bytes,
            "total_buffered_bytes exceeded global cap"
        );
        assert!(
            mgr.senders.len() <= mgr.max_concurrent_senders,
            "sender_count exceeded max_concurrent_senders"
        );

        let per_sender_cap = mgr.per_sender_byte_cap();
        for (sender, state) in &mgr.senders {
            assert!(
                mgr.lru_senders.contains(sender),
                "sender {sender:?} missing from lru_senders"
            );
            assert!(
                state.buffered_bytes <= per_sender_cap,
                "sender {sender:?} buffered {} > per_sender_cap {per_sender_cap}",
                state.buffered_bytes
            );
            let session_sum: usize = state.session_bytes.values().sum();
            assert!(
                session_sum <= state.buffered_bytes,
                "sender {sender:?} session_bytes sum {session_sum} > buffered_bytes {}",
                state.buffered_bytes
            );
            for (&mid, &sb) in &state.session_bytes {
                let chunk_sum: usize = state
                    .chunk_bytes
                    .iter()
                    .filter(|((m, _), _)| *m == mid)
                    .map(|(_, &len)| len)
                    .sum();
                assert!(
                    chunk_sum <= sb,
                    "sender {sender:?} msg {mid} chunk_bytes sum {chunk_sum} > session_bytes {sb}"
                );
            }
        }
    }

    fn flip_bytes(pdu: &[u8], positions: &[usize]) -> Vec<u8> {
        let mut out = pdu.to_vec();
        for &pos in positions {
            if let Some(byte) = out.get_mut(pos) {
                *byte ^= 0xFF;
            }
        }
        out
    }

    #[test]
    fn test_outer_encoded_retransmitted_chunks_do_not_drift_buffered_bytes()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let outer_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::ReedSolomon(255, 223),
            ContentEncoding::Scrambler(0x21),
        ];

        let mut mgr = RxSessionManager::new(10, 16 * 1024, Duration::from_secs(60));
        mgr.register_peer_encodings("F4JXQ", outer_encs.clone());

        let mut gen_a = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            10,
        );
        let mut gen_b = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            20,
        );

        let payload_a = b"Outer-encoded message A with retransmitted chunks";
        let payload_b = b"Outer-encoded message B remaining in flight while A finishes";
        let pdus_a = gen_a.generate(payload_a, None)?;
        let pdus_b = gen_b.generate(payload_b, None)?;
        assert!(pdus_a.len() >= 2);
        assert!(pdus_b.len() >= 2);

        // Confirm PDUs are truly outer-encoded (raw CBOR peek fails)
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&pdus_a[0])).is_err());
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&pdus_b[0])).is_err());

        // Start message B first
        mgr.process_pdu(&pdus_b[0])?;
        let b0_len = pdus_b[0].len();
        assert_eq!(mgr.buffered_bytes(), b0_len);
        assert_eq!(mgr.sender_count(), 1);
        assert_eq!(mgr.lru_list(), vec![Some("F4JXQ".to_string())]);
        assert_accounting_invariants(&mgr);

        // Deliver outer-encoded chunk 0 of A with improving, equal, and degraded RS quality
        // (3 -> 2 -> 1 -> 0 -> 0 -> 1 errors), ensuring neither upgrading nor equal/degraded
        // retransmits inflate buffered_bytes or leak a `None` sender.
        let a0_len = pdus_a[0].len();
        let variants = [
            flip_bytes(&pdus_a[0], &[0, 5, 10]),
            flip_bytes(&pdus_a[0], &[0, 5]),
            flip_bytes(&pdus_a[0], &[0]),
            pdus_a[0].to_vec(),
            pdus_a[0].to_vec(),
            flip_bytes(&pdus_a[0], &[0]),
        ];
        for variant in &variants {
            assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(variant)).is_err());
            mgr.process_pdu(variant)?;
            assert_eq!(mgr.buffered_bytes(), b0_len + a0_len);
            assert_eq!(mgr.sender_count(), 1);
            assert!(!mgr.senders.contains_key(&None));
            assert_accounting_invariants(&mgr);
        }

        // Complete message A: buffered_bytes must equal exact remaining bytes of message B
        for pdu in &pdus_a[1..] {
            mgr.process_pdu(pdu)?;
            assert_accounting_invariants(&mgr);
        }
        let completed_a = mgr.drain_completed_messages();
        assert_eq!(completed_a.len(), 1);
        assert_eq!(completed_a[0].payload.as_ref(), payload_a);
        assert_eq!(mgr.buffered_bytes(), b0_len);
        assert_accounting_invariants(&mgr);

        // Complete message B: buffered_bytes must drop cleanly to 0
        for pdu in &pdus_b[1..] {
            mgr.process_pdu(pdu)?;
            assert_accounting_invariants(&mgr);
        }
        let completed_b = mgr.drain_completed_messages();
        assert_eq!(completed_b.len(), 1);
        assert_eq!(completed_b[0].payload.as_ref(), payload_b);
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr);

        // Repeated identical in-flight retransmits with Crc32 + Scrambler (equal quality)
        // must keep buffered_bytes constant, never leak `None`, and reach 0 on completion.
        let scr_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x21),
        ];
        let mut mgr_scr = RxSessionManager::new(10, 1024, Duration::from_secs(60));
        mgr_scr.register_peer_encodings("F4JXQ", scr_encs.clone());
        let mut gen_scr =
            PDUGenerator::new(Some("F4JXQ".to_string()), None, Some(scr_encs), None, 40);
        let scr_payload = b"Outer-encoded Crc32+Scrambler payload with 20x duplicate chunk 0";
        let scr_pdus = gen_scr.generate(scr_payload, None)?;
        assert!(scr_pdus.len() >= 2);
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&scr_pdus[0])).is_err());

        mgr_scr.process_pdu(&scr_pdus[0])?;
        let scr_c0_len = scr_pdus[0].len();
        assert_eq!(mgr_scr.buffered_bytes(), scr_c0_len);
        for _ in 0..20 {
            mgr_scr.process_pdu(&scr_pdus[0])?;
            assert_eq!(mgr_scr.buffered_bytes(), scr_c0_len);
            assert_eq!(mgr_scr.sender_count(), 1);
            assert!(!mgr_scr.senders.contains_key(&None));
            assert_accounting_invariants(&mgr_scr);
        }
        for pdu in &scr_pdus[1..] {
            mgr_scr.process_pdu(pdu)?;
        }
        let completed_scr = mgr_scr.drain_completed_messages();
        assert_eq!(completed_scr.len(), 1);
        assert_eq!(completed_scr[0].payload.as_ref(), scr_payload);
        assert_eq!(mgr_scr.buffered_bytes(), 0);
        assert!(!mgr_scr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr_scr);

        // Exercise the unpeekable `pending_unattributed` -> `attribute_pending_pdu` replacement
        // path directly (e.g., when Deframer decodes via an encoding unknown at peek time).
        let mut mgr_unpeek = RxSessionManager::new(10, 16 * 1024, Duration::from_secs(60));
        mgr_unpeek
            .deframer
            .register_peer_encodings("F4JXQ", outer_encs.clone());
        let corrupt_a0 = flip_bytes(&pdus_a[0], &[0]);
        mgr_unpeek.process_pdu(&corrupt_a0)?;
        assert_eq!(mgr_unpeek.buffered_bytes(), a0_len);
        assert!(!mgr_unpeek.senders.contains_key(&None));
        mgr_unpeek.process_pdu(&pdus_a[0])?;
        assert_eq!(mgr_unpeek.buffered_bytes(), a0_len);
        assert_eq!(mgr_unpeek.sender_count(), 1);
        assert!(!mgr_unpeek.senders.contains_key(&None));
        assert_accounting_invariants(&mgr_unpeek);
        for pdu in &pdus_a[1..] {
            mgr_unpeek.process_pdu(pdu)?;
        }
        assert_eq!(mgr_unpeek.drain_completed_messages().len(), 1);
        assert_eq!(mgr_unpeek.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr_unpeek);

        // Verify incomplete outer-encoded retransmitted session reaches 0 on TTL expiry
        let mut mgr_exp = RxSessionManager::new(10, 16 * 1024, Duration::from_millis(30));
        mgr_exp.register_peer_encodings("F4JXQ", outer_encs.clone());
        let mut gen_c =
            PDUGenerator::new(Some("F4JXQ".to_string()), None, Some(outer_encs), None, 30);
        let pdus_c = gen_c.generate(
            b"Outer-encoded message C that expires before completion",
            None,
        )?;
        let c0_corrupt = flip_bytes(&pdus_c[0], &[1]);
        mgr_exp.process_pdu(&c0_corrupt)?;
        mgr_exp.process_pdu(&pdus_c[0])?;
        assert_eq!(mgr_exp.buffered_bytes(), pdus_c[0].len());
        assert_eq!(mgr_exp.sender_count(), 1);
        assert_accounting_invariants(&mgr_exp);

        std::thread::sleep(Duration::from_millis(50));
        let _ = mgr_exp.sweep_expired_default();
        assert_eq!(mgr_exp.buffered_bytes(), 0);
        assert_eq!(mgr_exp.sender_count(), 0);
        assert_accounting_invariants(&mgr_exp);
        Ok(())
    }

    #[test]
    fn test_outer_encoded_event_duplicate_deducts_and_prunes_none_sender()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let outer_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x21),
        ];

        // 1. Unpeekable outer-encoded replay hits Deframer's `Event::Duplicate` with
        // `pending_unattributed = Some((None, len))`, verifying deduction and `None` pruning.
        let mut mgr = RxSessionManager::new(10, 4096, Duration::from_secs(60));
        mgr.deframer
            .register_peer_encodings("F4JXQ", outer_encs.clone());

        let mut pdu_gen = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            7,
        );
        let payload = b"Completed outer-encoded bundle whose chunks get replayed";
        let pdus = pdu_gen.generate(payload, None)?;
        assert!(pdus.len() >= 2);
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&pdus[0])).is_err());

        for pdu in &pdus {
            mgr.process_pdu(pdu)?;
            assert_accounting_invariants(&mgr);
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), payload);
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_eq!(mgr.sender_count(), 1);
        assert_eq!(mgr.lru_list(), vec![Some("F4JXQ".to_string())]);
        assert!(!mgr.senders.contains_key(&None));

        // Replay outer-encoded chunks after completion -> Deframer emits Event::Duplicate.
        // Pending unattributed bytes must be deducted and `None` sender pruned.
        for _ in 0..5 {
            for pdu in &pdus {
                mgr.process_pdu(pdu)?;
                assert_eq!(mgr.buffered_bytes(), 0);
                assert_eq!(mgr.sender_count(), 1);
                assert!(!mgr.senders.contains_key(&None));
                assert_eq!(mgr.lru_list(), vec![Some("F4JXQ".to_string())]);
                assert_accounting_invariants(&mgr);
            }
        }
        assert!(mgr.drain_completed_messages().is_empty());

        // Exercise Event::Duplicate rollback when `completed_sessions` was cleared
        // while Deframer's `completed_messages` still recognizes the duplicate.
        mgr.completed_sessions.clear();
        mgr.process_pdu(&pdus[0])?;
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_eq!(mgr.sender_count(), 1);
        assert!(!mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);
        assert!(mgr.drain_completed_messages().is_empty());

        // If `None` already holds unrelated undecoded bytes, Event::Duplicate must only
        // deduct the duplicate PDU's bytes and preserve the remaining `None` accounting.
        let noise = vec![0xA5; 19];
        mgr.process_pdu(&noise)?;
        assert_eq!(mgr.buffered_bytes(), 19);
        assert_accounting_invariants(&mgr);

        mgr.process_pdu(&pdus[0])?;
        assert_eq!(mgr.buffered_bytes(), 19);
        assert!(mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);

        // 2. Also verify public `register_peer_encodings` pre-peek replay deduplication.
        let mut mgr_pub = RxSessionManager::new(10, 4096, Duration::from_secs(60));
        mgr_pub.register_peer_encodings("F4JXQ", outer_encs);
        for pdu in &pdus {
            mgr_pub.process_pdu(pdu)?;
        }
        assert_eq!(mgr_pub.drain_completed_messages().len(), 1);
        assert_eq!(mgr_pub.buffered_bytes(), 0);
        for pdu in &pdus {
            mgr_pub.process_pdu(pdu)?;
            assert_eq!(mgr_pub.buffered_bytes(), 0);
            assert!(!mgr_pub.senders.contains_key(&None));
            assert_accounting_invariants(&mgr_pub);
        }
        assert!(mgr_pub.drain_completed_messages().is_empty());
        Ok(())
    }

    #[test]
    fn test_outer_encoded_reattribution_respects_per_sender_byte_cap()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let outer_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x21),
        ];

        // 49 bytes with Chunk(16) yields 4 chunks: 16, 16, 16, and a tiny 1-byte tail chunk!
        let mut evil_gen = PDUGenerator::new(
            Some("EVIL".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            1,
        );
        let mut good_gen = PDUGenerator::new(
            Some("GOOD".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(64),
                ContentEncoding::H,
                ContentEncoding::Crc32,
                ContentEncoding::Scrambler(0x33),
            ]),
            None,
            2,
        );

        let evil_pdus =
            evil_gen.generate(b"0123456789abcdef0123456789abcdef0123456789abcdefX", None)?;
        let good_payload = b"Honest outer-encoded";
        let good_pdus = good_gen.generate(good_payload, None)?;
        assert_eq!(evil_pdus.len(), 4);
        assert!(evil_pdus[3].len() < evil_pdus[0].len());
        assert_eq!(good_pdus.len(), 1);
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&evil_pdus[0])).is_err());
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&good_pdus[0])).is_err());

        // Cap allows chunk 0 + tiny tail chunk 3, but rejects intermediate chunks 1 & 2.
        let per_sender_cap = (evil_pdus[0].len() + evil_pdus[3].len()).max(good_pdus[0].len());
        assert!(evil_pdus[0].len() + evil_pdus[1].len() > per_sender_cap);

        let mut mgr = RxSessionManager::new(10, per_sender_cap * 2, Duration::from_secs(60));
        mgr.register_peer_encodings("EVIL", outer_encs.clone());
        mgr.register_peer_encodings(
            "GOOD",
            vec![
                ContentEncoding::Chunk(64),
                ContentEncoding::H,
                ContentEncoding::Crc32,
                ContentEncoding::Scrambler(0x33),
            ],
        );

        // Chunk 0 succeeds
        mgr.process_pdu(&evil_pdus[0])?;
        assert_eq!(mgr.buffered_bytes(), evil_pdus[0].len());
        assert_eq!(mgr.sender_count(), 1);
        assert!(!mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);

        // Intermediate chunks 1 & 2 exceed per-sender cap and are rejected BEFORE Deframer
        for mid_chunk in &evil_pdus[1..3] {
            let err = mgr.process_pdu(mid_chunk);
            assert!(matches!(
                err,
                Err(Error::MemoryCapExceeded { current, max })
                    if max == per_sender_cap && current == evil_pdus[0].len() + mid_chunk.len()
            ));
            assert_eq!(mgr.buffered_bytes(), evil_pdus[0].len());
            assert!(!mgr.senders.contains_key(&None));
            assert_accounting_invariants(&mgr);
        }

        // Small final chunk 3 fits within cap, but because chunks 1 & 2 were never stored
        // in Deframer, the oversized message MUST NOT reassemble or deliver!
        mgr.process_pdu(&evil_pdus[3])?;
        assert!(mgr.drain_completed_messages().is_empty());
        assert_eq!(
            mgr.buffered_bytes(),
            evil_pdus[0].len() + evil_pdus[3].len()
        );
        assert_accounting_invariants(&mgr);

        // Honest sender GOOD can still complete using the remaining 50% capacity
        mgr.process_pdu(&good_pdus[0])?;
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), good_payload);
        assert_eq!(
            mgr.buffered_bytes(),
            evil_pdus[0].len() + evil_pdus[3].len()
        );
        assert_accounting_invariants(&mgr);

        // Unpeekable re-attribution path: >= 3-chunk message whose intermediate chunks
        // fail re-attribution cap followed by a small final chunk MUST still be rejected
        // and never delivered (persisted `rejected_sessions`), with `None` pruned.
        let mut mgr_unpeek = RxSessionManager::new(10, per_sender_cap * 2, Duration::from_secs(60));
        mgr_unpeek
            .deframer
            .register_peer_encodings("EVIL", outer_encs.clone());
        mgr_unpeek.process_pdu(&evil_pdus[0])?;
        assert_eq!(mgr_unpeek.buffered_bytes(), evil_pdus[0].len());
        assert!(!mgr_unpeek.senders.contains_key(&None));
        for chunk in &evil_pdus[1..] {
            let err = mgr_unpeek.process_pdu(chunk);
            assert!(matches!(
                err,
                Err(Error::MemoryCapExceeded { max, .. }) if max == per_sender_cap
            ));
            assert!(!mgr_unpeek.senders.contains_key(&None));
            assert_accounting_invariants(&mgr_unpeek);
        }
        assert!(mgr_unpeek.drain_completed_messages().is_empty());
        assert_eq!(mgr_unpeek.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr_unpeek);

        // Two-chunk unpeekable outer-encoded message whose final chunk exceeds per_sender_cap
        // must reject, drop the completed message, and synchronize buffered_bytes to 0.
        let mut two_chunk_gen = PDUGenerator::new(
            Some("EVIL2".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            99,
        );
        let two_pdus = two_chunk_gen.generate(b"Two-chunk outer-encoded msg!", None)?;
        assert_eq!(two_pdus.len(), 2);
        let tight_cap = two_pdus[0].len() + 2;
        let mut mgr_two = RxSessionManager::new(10, tight_cap * 2, Duration::from_secs(60));
        mgr_two
            .deframer
            .register_peer_encodings("EVIL2", outer_encs);

        mgr_two.process_pdu(&two_pdus[0])?;
        assert_eq!(mgr_two.buffered_bytes(), two_pdus[0].len());
        assert_accounting_invariants(&mgr_two);

        let err_final = mgr_two.process_pdu(&two_pdus[1]);
        assert!(matches!(
            err_final,
            Err(Error::MemoryCapExceeded { max, .. }) if max == tight_cap
        ));
        assert!(mgr_two.drain_completed_messages().is_empty());
        assert_eq!(mgr_two.buffered_bytes(), 0);
        assert!(!mgr_two.senders.contains_key(&None));
        assert_accounting_invariants(&mgr_two);

        // Retransmitting an existing outer-encoded chunk when at exact per_sender_cap
        // must still succeed (both pre-peeked and unpeekable) because prior chunk bytes
        // are deducted before cap check.
        let rs_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::ReedSolomon(255, 223),
            ContentEncoding::Scrambler(0x21),
        ];
        let mut rs_gen = PDUGenerator::new(
            Some("EXACT".to_string()),
            None,
            Some(rs_encs.clone()),
            None,
            55,
        );
        let rs_pdus = rs_gen.generate(b"Exact boundary outer-encoded retransmit test", None)?;
        assert!(rs_pdus.len() >= 2);
        let exact_cap = rs_pdus[0].len();
        let corrupt_chunk0 = flip_bytes(&rs_pdus[0], &[0]);

        let mut mgr_exact = RxSessionManager::new(10, exact_cap * 2, Duration::from_secs(60));
        mgr_exact.register_peer_encodings("EXACT", rs_encs.clone());
        mgr_exact.process_pdu(&corrupt_chunk0)?;
        assert_eq!(mgr_exact.buffered_bytes(), exact_cap);
        mgr_exact.process_pdu(&rs_pdus[0])?;
        assert_eq!(mgr_exact.buffered_bytes(), exact_cap);
        assert_eq!(mgr_exact.sender_count(), 1);
        assert!(!mgr_exact.senders.contains_key(&None));
        assert_accounting_invariants(&mgr_exact);

        let mut mgr_exact_unpeek =
            RxSessionManager::new(10, exact_cap * 2, Duration::from_secs(60));
        mgr_exact_unpeek
            .deframer
            .register_peer_encodings("EXACT", rs_encs);
        mgr_exact_unpeek.process_pdu(&corrupt_chunk0)?;
        assert_eq!(mgr_exact_unpeek.buffered_bytes(), exact_cap);
        mgr_exact_unpeek.process_pdu(&rs_pdus[0])?;
        assert_eq!(mgr_exact_unpeek.buffered_bytes(), exact_cap);
        assert_eq!(mgr_exact_unpeek.sender_count(), 1);
        assert!(!mgr_exact_unpeek.senders.contains_key(&None));
        assert_accounting_invariants(&mgr_exact_unpeek);
        Ok(())
    }

    #[test]
    fn test_deferred_session_expired_does_not_wipe_restarted_session()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut mgr = RxSessionManager::new(10, 4096, Duration::from_millis(30));
        let mut pdu_gen = PDUGenerator::new(
            Some("STA1".to_string()),
            None,
            Some(vec![
                ContentEncoding::Chunk(16),
                ContentEncoding::H,
                ContentEncoding::Crc32,
            ]),
            None,
            1,
        );
        let payload = b"Session that expires and restarts with the same message ID";
        let pdus = pdu_gen.generate(payload, None)?;
        assert!(pdus.len() >= 2);

        // Feed chunk 0, let it expire, and sweep (leaving Event::SessionExpired in Deframer queue)
        mgr.process_pdu(&pdus[0])?;
        assert_eq!(mgr.buffered_bytes(), pdus[0].len());
        std::thread::sleep(Duration::from_millis(50));
        let swept = mgr.sweep_expired_default();
        assert_eq!(swept, 1);
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr);

        // Restart the exact same (STA1, 1) session immediately: deferred Event::SessionExpired
        // must NOT wipe the fresh session's buffered_bytes!
        mgr.process_pdu(&pdus[0])?;
        assert_eq!(mgr.buffered_bytes(), pdus[0].len());
        assert_accounting_invariants(&mgr);

        for pdu in &pdus[1..] {
            mgr.process_pdu(pdu)?;
            assert_accounting_invariants(&mgr);
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), payload);
        assert_eq!(mgr.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr);
        Ok(())
    }

    #[test]
    fn test_implicit_chunk_id_none_deduplicates_with_chunk_zero()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut mgr = RxSessionManager::new(10, 4096, Duration::from_secs(60));
        let chunk_payload = b"0123456789abcdef";

        let header_implicit = Header {
            src_callsign: Some("F4JXQ".to_string()),
            message_id: Some(42),
            original_message_id: Some(42),
            total_chunks: Some(2),
            chunk_id: None,
            payload_size: Some(chunk_payload.len() as u64),
            ..Default::default()
        };
        let header_explicit = Header {
            chunk_id: Some(0),
            ..header_implicit.clone()
        };
        let pdu_implicit = hqfbp_rs::pack(&header_implicit, chunk_payload)?;
        let pdu_explicit = hqfbp_rs::pack(&header_explicit, chunk_payload)?;

        mgr.process_pdu(&pdu_implicit)?;
        assert_eq!(mgr.buffered_bytes(), pdu_implicit.len());
        assert_accounting_invariants(&mgr);

        // Retransmitting with chunk_id: None must not inflate buffered_bytes
        mgr.process_pdu(&pdu_implicit)?;
        assert_eq!(mgr.buffered_bytes(), pdu_implicit.len());
        assert_accounting_invariants(&mgr);

        // Retransmitting with explicit chunk_id: Some(0) replaces the same (42, 0) entry
        mgr.process_pdu(&pdu_explicit)?;
        assert_eq!(mgr.buffered_bytes(), pdu_explicit.len());
        assert_accounting_invariants(&mgr);
        Ok(())
    }

    #[test]
    fn test_outer_encoded_hailing_announcement_enforces_dedup_and_cap()
    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let hailing_encs = vec![
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x21),
        ];
        let dynamic_bundle_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x99),
        ];

        // 49 bytes with Chunk(16) produces: 1 announcement + 4 chunks (last chunk is tiny)
        let mut pdu_gen = PDUGenerator::new(
            Some("F4JXQ".to_string()),
            None,
            Some(dynamic_bundle_encs),
            Some(hailing_encs.clone()),
            1,
        );
        let payload = b"0123456789abcdef0123456789abcdef0123456789abcdefZ";
        let pdus = pdu_gen.generate(payload, None)?;
        assert_eq!(pdus.len(), 5);
        let announcement = &pdus[0];
        let data_chunks = &pdus[1..];
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(announcement)).is_err());
        assert!(hqfbp_rs::unpack(Bytes::copy_from_slice(&data_chunks[0])).is_err());

        // 1. Repeated equal-quality retransmits of dynamically-announced chunk 0 stay exact
        let mut mgr = RxSessionManager::new(10, 4096, Duration::from_secs(60));
        mgr.register_peer_encodings("__hailing__", hailing_encs.clone());

        mgr.process_pdu(announcement)?;
        assert_eq!(mgr.buffered_bytes(), 0);
        assert!(!mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);

        mgr.process_pdu(&data_chunks[0])?;
        let c0_len = data_chunks[0].len();
        assert_eq!(mgr.buffered_bytes(), c0_len);
        assert_eq!(mgr.sender_count(), 1);
        assert!(!mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);

        for _ in 0..10 {
            mgr.process_pdu(&data_chunks[0])?;
            assert_eq!(mgr.buffered_bytes(), c0_len);
            assert_eq!(mgr.sender_count(), 1);
            assert!(!mgr.senders.contains_key(&None));
            assert_accounting_invariants(&mgr);
        }

        for chunk in &data_chunks[1..] {
            mgr.process_pdu(chunk)?;
            assert_accounting_invariants(&mgr);
        }
        let completed = mgr.drain_completed_messages();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].payload.as_ref(), payload);
        assert_eq!(mgr.buffered_bytes(), 0);
        assert!(!mgr.senders.contains_key(&None));
        assert_accounting_invariants(&mgr);

        // 2. Per-sender cap is enforced BEFORE Deframer on dynamically-announced chunks:
        // intermediate chunks 1 & 2 are rejected so tiny final chunk 3 cannot complete the bundle.
        let per_sender_cap = data_chunks[0].len() + data_chunks[3].len();
        assert!(data_chunks[0].len() + data_chunks[1].len() > per_sender_cap);
        let mut mgr_cap = RxSessionManager::new(10, per_sender_cap * 2, Duration::from_secs(60));
        mgr_cap.register_peer_encodings("__hailing__", hailing_encs);

        mgr_cap.process_pdu(announcement)?;
        assert_eq!(mgr_cap.buffered_bytes(), 0);

        mgr_cap.process_pdu(&data_chunks[0])?;
        assert_eq!(mgr_cap.buffered_bytes(), data_chunks[0].len());
        for mid_chunk in &data_chunks[1..3] {
            let err = mgr_cap.process_pdu(mid_chunk);
            assert!(matches!(
                err,
                Err(Error::MemoryCapExceeded { current, max })
                    if max == per_sender_cap && current == data_chunks[0].len() + mid_chunk.len()
            ));
            assert_eq!(mgr_cap.buffered_bytes(), data_chunks[0].len());
            assert!(!mgr_cap.senders.contains_key(&None));
            assert_accounting_invariants(&mgr_cap);
        }

        mgr_cap.process_pdu(&data_chunks[3])?;
        assert!(mgr_cap.drain_completed_messages().is_empty());
        assert_eq!(
            mgr_cap.buffered_bytes(),
            data_chunks[0].len() + data_chunks[3].len()
        );
        assert_accounting_invariants(&mgr_cap);
        Ok(())
    }

    #[test]
    fn test_bounded_completed_messages_and_dedup_caches() {
        let mut mgr = RxSessionManager::with_limits(
            10,
            1024 * 1024,
            Duration::from_secs(60),
            3, // max_completed_messages
            4, // max_dedup_entries
        );
        assert_eq!(mgr.max_completed_messages(), 3);
        assert_eq!(mgr.max_dedup_entries(), 4);

        for i in 1..=10u32 {
            let mut pdu_gen = PDUGenerator::new(
                Some(format!("STA{i}")),
                None,
                Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
                None,
                i,
            );
            let payload = format!("unique payload number {i}");
            for pdu in pdu_gen.generate(payload.as_bytes(), None).unwrap() {
                mgr.process_pdu(&pdu).unwrap();
            }
            assert!(mgr.completed_messages_len() <= 3);
            let (cs, cp, rs) = mgr.dedup_counts();
            assert!(cs <= 4);
            assert!(cp <= 4);
            assert!(rs <= 4);
        }

        let drained = mgr.drain_completed_messages();
        assert_eq!(drained.len(), 3);
        // FIFO eviction preserves the 3 most recent undrained messages (8, 9, 10)
        assert_eq!(drained[0].payload.as_ref(), b"unique payload number 8");
        assert_eq!(drained[1].payload.as_ref(), b"unique payload number 9");
        assert_eq!(drained[2].payload.as_ref(), b"unique payload number 10");
        assert_eq!(mgr.completed_messages_len(), 0);
    }

    #[test]
    fn test_evict_oldest_sender_immediately_bounds_deframer_sessions() {
        let mut mgr = RxSessionManager::new(4, 1024 * 1024, Duration::from_secs(60));
        let mut first_sender_pdus = Vec::new();

        for i in 1..=50u32 {
            let mut pdu_gen = PDUGenerator::new(
                Some(format!("STA{i:02}")),
                None,
                Some(vec![
                    ContentEncoding::Chunk(16),
                    ContentEncoding::H,
                    ContentEncoding::Crc32,
                ]),
                None,
                i,
            );
            let payload = format!("Incomplete multi-chunk payload number {i:02} for eviction test");
            let pdus = pdu_gen.generate(payload.as_bytes(), None).unwrap();
            assert!(pdus.len() >= 2);
            if i == 1 {
                first_sender_pdus = pdus.clone();
            }

            // Inject only chunk 0 so each sender leaves an incomplete session in flight
            mgr.process_pdu(&pdus[0]).unwrap();
            assert!(
                mgr.sender_count() <= 4,
                "sender_count exceeded max_concurrent_senders: {}",
                mgr.sender_count()
            );
            assert!(
                mgr.active_deframer_sessions_count() <= 4,
                "Deframer retained {} active sessions (expected <= 4) at sender {i}",
                mgr.active_deframer_sessions_count()
            );
            assert_accounting_invariants(&mgr);
        }

        // Remaining chunks of evicted STA01 must not complete because STA01's Deframer was freed
        for pdu in &first_sender_pdus[1..] {
            mgr.process_pdu(pdu).unwrap();
        }
        assert!(mgr.drain_completed_messages().is_empty());
        assert!(mgr.active_deframer_sessions_count() <= 4);
    }

    #[test]
    fn test_rejected_session_and_per_sender_quota_free_deframer_immediately() {
        let outer_encs = vec![
            ContentEncoding::Chunk(16),
            ContentEncoding::H,
            ContentEncoding::Crc32,
            ContentEncoding::Scrambler(0x21),
        ];
        let mut evil_gen = PDUGenerator::new(
            Some("EVIL".to_string()),
            None,
            Some(outer_encs.clone()),
            None,
            1,
        );
        let evil_pdus = evil_gen
            .generate(
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                None,
            )
            .unwrap();
        assert!(evil_pdus.len() >= 4);

        let per_sender_cap = evil_pdus[0].len() + 4;
        let mut mgr_unpeek = RxSessionManager::new(4, per_sender_cap * 2, Duration::from_secs(60));
        mgr_unpeek
            .deframer
            .register_peer_encodings("EVIL", outer_encs);

        // Chunk 0 fits inside per_sender_cap
        mgr_unpeek.process_pdu(&evil_pdus[0]).unwrap();
        assert_eq!(mgr_unpeek.active_deframer_sessions_count(), 1);

        // Chunk 1 triggers per-sender cap rejection and inserts into `rejected_sessions`:
        // Deframer memory for that session must be freed immediately (not retained until TTL).
        let err = mgr_unpeek.process_pdu(&evil_pdus[1]);
        assert!(matches!(err, Err(Error::MemoryCapExceeded { .. })));
        assert_eq!(
            mgr_unpeek.active_deframer_sessions_count(),
            0,
            "rejected_sessions insertion must immediately free Deframer session memory"
        );
        assert_eq!(mgr_unpeek.buffered_bytes(), 0);
        assert_accounting_invariants(&mgr_unpeek);

        // Subsequent chunks for the rejected session must also leave zero sessions in Deframer.
        let err2 = mgr_unpeek.process_pdu(&evil_pdus[2]);
        assert!(matches!(err2, Err(Error::MemoryCapExceeded { .. })));
        assert_eq!(mgr_unpeek.active_deframer_sessions_count(), 0);
        assert_eq!(mgr_unpeek.buffered_bytes(), 0);

        // Pre-Deframer per-sender quota check: an oversized first chunk from a new sender
        // must be rejected BEFORE Deframer stores it and without evicting honest senders.
        let mut mgr_quota = RxSessionManager::new(2, 160, Duration::from_secs(60)); // cap = 80
        let mut good_a = PDUGenerator::new(
            Some("GOODA".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(16), ContentEncoding::H]),
            None,
            10,
        );
        let mut good_b = PDUGenerator::new(
            Some("GOODB".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(16), ContentEncoding::H]),
            None,
            20,
        );
        let pdus_a = good_a
            .generate(b"Honest payload A chunked nicely!", None)
            .unwrap();
        let pdus_b = good_b
            .generate(b"Honest payload B chunked nicely!", None)
            .unwrap();
        mgr_quota.process_pdu(&pdus_a[0]).unwrap();
        mgr_quota.process_pdu(&pdus_b[0]).unwrap();
        assert_eq!(mgr_quota.sender_count(), 2);
        assert_eq!(mgr_quota.active_deframer_sessions_count(), 2);

        let mut big_gen = PDUGenerator::new(
            Some("BIG".to_string()),
            None,
            Some(vec![ContentEncoding::Chunk(80), ContentEncoding::H]),
            None,
            30,
        );
        let big_pdus = big_gen.generate(&[0x55u8; 160], None).unwrap();
        assert!(big_pdus[0].len() > mgr_quota.per_sender_byte_cap());
        assert!(big_pdus[0].len() <= mgr_quota.max_in_flight_bytes());
        let err_big = mgr_quota.process_pdu(&big_pdus[0]);
        assert!(matches!(err_big, Err(Error::MemoryCapExceeded { .. })));
        // Neither GOODA nor GOODB was evicted, and BIG was never stored in Deframer
        assert_eq!(
            mgr_quota.lru_list(),
            vec![Some("GOODA".to_string()), Some("GOODB".to_string())]
        );
        assert_eq!(mgr_quota.active_deframer_sessions_count(), 2);
    }

    #[test]
    fn test_post_h_decompression_rejected_and_announced_encodings_default_cap_16() {
        let mut mgr = RxSessionManager::new(8, 1024 * 1024, Duration::from_secs(60));

        // 1. Announcing any decompression codec in post-H must be rejected and never cached.
        for (idx, comp) in [
            ContentEncoding::Gzip,
            ContentEncoding::Deflate,
            ContentEncoding::Brotli,
            ContentEncoding::Lzma,
        ]
        .into_iter()
        .enumerate()
        {
            let inner_header = Header {
                message_id: Some(100 + idx as u32),
                content_encoding: Some(hqfbp_rs::EncodingList(vec![ContentEncoding::H, comp])),
                ..Default::default()
            };
            let inner_cbor = hqfbp_rs::pack(&inner_header, &[]).unwrap();
            let ann_header = Header {
                src_callsign: Some("ATTACKER".to_string()),
                message_id: Some(200 + idx as u32),
                content_type: Some("application/vnd.hqfbp+cbor".to_string()),
                ..Default::default()
            };
            let ann_pdu = hqfbp_rs::pack(&ann_header, &inner_cbor).unwrap();
            assert!(
                mgr.process_pdu(&ann_pdu).is_err(),
                "post-H decompression announcement must be rejected"
            );
            assert_eq!(
                mgr.announced_encodings_len(),
                0,
                "post-H decompression announcement must not be cached"
            );
        }

        // 2. Sending 32 distinct valid post-H announcements must be capped at default 16.
        for i in 1..=32u64 {
            let inner_header = Header {
                message_id: Some(1000 + i as u32),
                content_encoding: Some(hqfbp_rs::EncodingList(vec![
                    ContentEncoding::H,
                    ContentEncoding::Crc32,
                    ContentEncoding::Scrambler(0x20 + i),
                ])),
                ..Default::default()
            };
            let inner_cbor = hqfbp_rs::pack(&inner_header, &[]).unwrap();
            let ann_header = Header {
                src_callsign: Some("F4JXQ".to_string()),
                message_id: Some(2000 + i as u32),
                content_type: Some("application/vnd.hqfbp+cbor".to_string()),
                ..Default::default()
            };
            let ann_pdu = hqfbp_rs::pack(&ann_header, &inner_cbor).unwrap();
            mgr.process_pdu(&ann_pdu).unwrap();
            assert!(
                mgr.announced_encodings_len() <= 16,
                "announced_encodings exceeded default cap 16 (got {}) at announcement {i}",
                mgr.announced_encodings_len()
            );
        }
        assert_eq!(mgr.announced_encodings_len(), 16);

        // 3. Decompression bomb exceeding per_sender_byte_cap must be rejected immediately.
        let mut mgr_bomb = RxSessionManager::new(4, 512, Duration::from_secs(60)); // per-sender cap = 256
        let big_zeros = vec![0u8; 4096];
        let compressed = hqfbp_rs::codec::gzip_compress(&big_zeros).unwrap();
        assert!(compressed.len() < 128);
        let bomb_header = Header {
            src_callsign: Some("BOMB".to_string()),
            message_id: Some(1),
            content_encoding: Some(hqfbp_rs::EncodingList(vec![
                ContentEncoding::Gzip,
                ContentEncoding::H,
            ])),
            ..Default::default()
        };
        let bomb_pdu = hqfbp_rs::pack(&bomb_header, &compressed).unwrap();
        assert!(bomb_pdu.len() <= mgr_bomb.per_sender_byte_cap());
        let err = mgr_bomb.process_pdu(&bomb_pdu);
        assert!(
            matches!(err, Err(Error::MemoryCapExceeded { .. })),
            "decompressed payload exceeding per_sender_byte_cap must be rejected, got {err:?}"
        );
        assert!(mgr_bomb.drain_completed_messages().is_empty());

        // 4. Direct decode_single_pdu_layers check: post-H decompression forbidden, pre-H bounded.
        let compressed_bytes = Bytes::from(compressed);
        assert_eq!(
            decode_single_pdu_layers(&compressed_bytes, &[ContentEncoding::Gzip], false, 8192),
            Err(DecodeLayerError::PostHDecompressionForbidden)
        );
        assert_eq!(
            decode_single_pdu_layers(&compressed_bytes, &[ContentEncoding::Gzip], true, 256),
            Err(DecodeLayerError::DecompressedCapExceeded {
                size: 4096,
                max: 256
            })
        );
        assert_eq!(
            decode_single_pdu_layers(&compressed_bytes, &[ContentEncoding::Gzip], true, 4096)
                .map(|b| b.len()),
            Ok(4096)
        );

        // 5. Configurable max_announced_encodings cap via builder.
        let mut mgr_custom = RxSessionManager::new(8, 1024 * 1024, Duration::from_secs(60))
            .with_max_announced_encodings(4);
        assert_eq!(mgr_custom.max_announced_encodings(), 4);
        for i in 1..=10u64 {
            let inner_header = Header {
                message_id: Some(3000 + i as u32),
                content_encoding: Some(hqfbp_rs::EncodingList(vec![
                    ContentEncoding::H,
                    ContentEncoding::Scrambler(0x40 + i),
                ])),
                ..Default::default()
            };
            let inner_cbor = hqfbp_rs::pack(&inner_header, &[]).unwrap();
            let ann_header = Header {
                src_callsign: Some("F4JXQ".to_string()),
                message_id: Some(4000 + i as u32),
                content_type: Some("application/vnd.hqfbp+cbor".to_string()),
                ..Default::default()
            };
            let ann_pdu = hqfbp_rs::pack(&ann_header, &inner_cbor).unwrap();
            mgr_custom.process_pdu(&ann_pdu).unwrap();
            assert!(mgr_custom.announced_encodings_len() <= 4);
        }
        assert_eq!(mgr_custom.announced_encodings_len(), 4);
    }
}
