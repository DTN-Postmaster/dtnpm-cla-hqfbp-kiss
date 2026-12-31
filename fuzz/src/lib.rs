//! Fuzz testing helper harness for the HQFBP Convergence Layer Adapter.

use std::time::Duration;

use dtnpm_cla_hqfbp_kiss::{RxSessionManager, parse_encodings_from_str};
use hqfbp_rs::kiss::KissDecoder;

const FUZZ_MAX_SENDERS: usize = 8;
const FUZZ_MAX_IN_FLIGHT_BYTES: usize = 64 * 1024;
const FUZZ_MAX_COMPLETED_MESSAGES: usize = 32;
const FUZZ_MAX_DEDUP_ENTRIES: usize = 64;
const MAX_ANNOUNCED_ENCODINGS_BOUND: usize = 128;

fn assert_resource_invariants(session_mgr: &RxSessionManager) {
    assert!(session_mgr.buffered_bytes() <= session_mgr.max_in_flight_bytes());
    assert!(session_mgr.sender_count() <= session_mgr.max_concurrent_senders());
    assert!(session_mgr.completed_messages_len() <= session_mgr.max_completed_messages());
    assert!(session_mgr.announced_encodings_len() <= MAX_ANNOUNCED_ENCODINGS_BOUND);
    let (completed_sessions, completed_payloads, rejected_sessions) = session_mgr.dedup_counts();
    let max_dedup = session_mgr.max_dedup_entries();
    assert!(completed_sessions <= max_dedup);
    assert!(completed_payloads <= max_dedup);
    assert!(rejected_sessions <= max_dedup);
}

/// Feeds arbitrary byte streams into KISS decoding and HQFBP deframing layers while enforcing
/// strict resource-boundedness invariants.
pub fn fuzz_kiss_and_hqfbp(data: &[u8]) {
    // 1. Fuzz string-based encoding parser
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_encodings_from_str(s);
    }

    // 2. Fuzz KISS decoder stream + bounded RxSessionManager
    let mut decoder = KissDecoder::new();
    let mut session_mgr = RxSessionManager::with_limits(
        FUZZ_MAX_SENDERS,
        FUZZ_MAX_IN_FLIGHT_BYTES,
        Duration::from_secs(5),
        FUZZ_MAX_COMPLETED_MESSAGES,
        FUZZ_MAX_DEDUP_ENTRIES,
    );

    for &byte in data {
        if let Some(frame) = decoder.process_byte(byte)
            && !frame.is_empty()
            && (frame[0] & 0x0F == 0x00)
        {
            let _ = session_mgr.process_pdu(&frame[1..]);
            assert_resource_invariants(&session_mgr);
        }
    }

    // 3. Fuzz direct PDU deframing and verify bounded queues + clean expiry reclamation
    let _ = session_mgr.process_pdu(data);
    assert_resource_invariants(&session_mgr);

    let drained = session_mgr.drain_completed_messages();
    assert!(drained.len() <= FUZZ_MAX_COMPLETED_MESSAGES);
    assert_eq!(session_mgr.completed_messages_len(), 0);
    assert_resource_invariants(&session_mgr);

    let _ = session_mgr.sweep_expired(Duration::ZERO);
    assert_eq!(session_mgr.buffered_bytes(), 0);
    assert_eq!(session_mgr.sender_count(), 0);
    assert_eq!(session_mgr.dedup_counts(), (0, 0, 0));
    assert_eq!(session_mgr.announced_encodings_len(), 0);
}
