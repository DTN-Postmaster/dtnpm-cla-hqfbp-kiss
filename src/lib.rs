//! Hamradio Quick File Broadcasting Protocol (HQFBP) Convergence Layer Adapter for Hardy BPv7.

pub mod address;
pub mod cla;
pub mod config;
pub mod driver;
pub mod encoding;
pub mod error;
pub mod session;

pub use address::{
    BROADCAST_CALLSIGN, callsign_to_cla_address, cla_address_to_callsign, is_broadcast_callsign,
};
pub use cla::HqfbpCla;
pub use config::{Config, PeerConfig, TransportMode, is_unidentified_callsign};
pub use encoding::{
    ContentEncoding, DefaultEncodingSelector, DynamicEncodingSelector, has_post_h_compression,
    is_compression_encoding, parse_encodings_from_str,
};
pub use error::{Error, Result};
pub use session::{
    CompletedMessage, DEFAULT_MAX_ANNOUNCED_ENCODINGS, DEFAULT_MAX_COMPLETED_MESSAGES,
    DEFAULT_MAX_DEDUP_ENTRIES, RxSessionManager,
};

use dtnpm_core::coordinator::ContactExecutionEndpoint;
use hardy_bpa::async_trait;
use hardy_bpv7::eid::NodeId;

#[async_trait]
impl ContactExecutionEndpoint for HqfbpCla {
    async fn start_contact(
        &self,
        callsign: &str,
        node_id: Option<&NodeId>,
    ) -> std::result::Result<(), String> {
        self.open_contact(callsign, node_id.cloned())
            .await
            .map_err(|e| e.to_string())
    }

    async fn end_contact(&self, callsign: &str) -> std::result::Result<(), String> {
        self.close_contact(callsign)
            .await
            .map_err(|e| e.to_string())
    }

    async fn is_active(&self) -> bool {
        self.is_contact_active().await
    }
}
