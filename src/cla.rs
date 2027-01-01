//! BPA Convergence Layer Adapter implementation for HQFBP (Hamradio Quick File Broadcasting Protocol).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tracing::{debug, info};

use hardy_async::TaskPool;
use hardy_bpa::async_trait;
use hardy_bpa::cla::{
    Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Segment, Sink,
};
use hardy_bpa::stream::{Receiver, buffer_stream};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;

use crate::address::{
    BROADCAST_CALLSIGN, callsign_to_cla_address, cla_address_to_callsign, is_broadcast_callsign,
};
use crate::config::Config;
use crate::driver::{Driver, DriverCommand, DriverHandles, is_contact_broadcast};
use crate::encoding::{ContentEncoding, DefaultEncodingSelector, DynamicEncodingSelector};
use crate::error::{Error, Result};

const CONTACT_OPEN_TIMEOUT: Duration = Duration::from_secs(15);
const CONTACT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

struct ClaInner {
    sink: Arc<dyn Sink>,
    tasks: Arc<TaskPool>,
    cmd_tx: mpsc::Sender<DriverCommand>,
    abort_notify: Arc<tokio::sync::Notify>,
    abort_flag: Arc<AtomicBool>,
    paused_atomic: Arc<AtomicBool>,
    active_contact_count: Arc<AtomicUsize>,
    telemetry_rx: watch::Receiver<crate::driver::HqfbpDriverSnapshot>,
    local_addr: Arc<std::sync::RwLock<SocketAddr>>,
    max_bundle_size: Option<NonZeroU64>,
    _driver_handle: tokio::task::JoinHandle<()>,
}

/// The Hamradio Quick File Broadcasting Protocol Convergence Layer Adapter.
pub struct HqfbpCla {
    config: Config,
    inner: Arc<RwLock<Option<ClaInner>>>,
    peer_mappings: Arc<RwLock<HashMap<ClaAddress, String>>>,
    peer_encodings: Arc<RwLock<HashMap<String, Vec<ContentEncoding>>>>,
    default_encodings: Arc<RwLock<Vec<ContentEncoding>>>,
    encoding_selector: Arc<RwLock<Box<dyn DynamicEncodingSelector>>>,
    initial_paused: Arc<AtomicBool>,
    contact_gated: Arc<AtomicBool>,
}

impl HqfbpCla {
    /// Creates a new HQFBP CLA instance with the given configuration.
    #[must_use]
    pub fn new(config: Config) -> Self {
        let mut peer_encodings = HashMap::new();
        for peer in &config.peers {
            if let Some(ref encs) = peer.encodings {
                peer_encodings.insert(peer.callsign.clone(), encs.clone());
            }
        }
        let default_encs = config.default_bundle_encodings.clone();

        Self {
            config,
            inner: Arc::new(RwLock::new(None)),
            peer_mappings: Arc::new(RwLock::new(HashMap::new())),
            peer_encodings: Arc::new(RwLock::new(peer_encodings)),
            default_encodings: Arc::new(RwLock::new(default_encs)),
            encoding_selector: Arc::new(RwLock::new(Box::new(DefaultEncodingSelector::new()))),
            initial_paused: Arc::new(AtomicBool::new(false)),
            contact_gated: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Configures whether the driver starts dormant/paused before `on_register` is called.
    pub fn set_initial_paused(&self, paused: bool) {
        self.initial_paused.store(paused, Ordering::Release);
    }

    /// Configures whether the driver remains dormant until a contact window is opened via
    /// [`open_contact`](Self::open_contact) / [`dtnpm_core::coordinator::ContactExecutionEndpoint::start_contact`]
    /// (ADR 26 dormant startup for scheduled / one-shot modes).
    pub fn set_contact_gated(&self, gated: bool) {
        self.contact_gated.store(gated, Ordering::Release);
    }

    /// Enables or disables accepting inbound UDP datagrams from unconfigured or non-loopback peers.
    ///
    /// Disabled by default (`false`) to prevent UDP source spoofing and callsign impersonation.
    #[must_use]
    pub fn with_allow_unauthenticated_udp(mut self, allow: bool) -> Self {
        self.config.allow_unauthenticated_udp = allow;
        self
    }

    /// Returns the local bound socket address once registered.
    pub async fn local_addr(&self) -> Result<SocketAddr> {
        let inner_guard = self.inner.read().await;
        let inner = inner_guard.as_ref().ok_or(Error::NotRegistered)?;
        Ok(*inner.local_addr.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Returns the initialisation parameters for registering this CLA with the BPA.
    #[must_use]
    pub fn cla_init(&self) -> ClaInit {
        ClaInit {
            address_type: None,
            lane_count: NonZeroU32::new(4),
            max_bundle_size: None,
        }
    }

    /// Dynamically updates the default bundle encoding pipeline on the fly.
    pub async fn set_default_bundle_encodings(
        &self,
        encodings: Vec<ContentEncoding>,
    ) -> Result<()> {
        *self.default_encodings.write().await = encodings.clone();
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            inner_guard.as_ref().map(|inner| inner.cmd_tx.clone())
        };
        if let Some(cmd_tx) = cmd_tx {
            cmd_tx
                .send(DriverCommand::SetDefaultEncodings { encodings })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }
        Ok(())
    }

    /// Associates custom content encodings with a specific remote callsign.
    pub async fn set_peer_encodings(
        &self,
        callsign: impl Into<String>,
        encodings: Vec<ContentEncoding>,
    ) -> Result<()> {
        let call = callsign.into();
        self.peer_encodings
            .write()
            .await
            .insert(call.clone(), encodings.clone());
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            inner_guard.as_ref().map(|inner| inner.cmd_tx.clone())
        };
        if let Some(cmd_tx) = cmd_tx {
            cmd_tx
                .send(DriverCommand::SetPeerEncodings {
                    callsign: call,
                    encodings,
                })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }
        Ok(())
    }

    /// Replaces the active dynamic encoding selector engine.
    pub async fn set_encoding_selector(&self, selector: Box<dyn DynamicEncodingSelector>) {
        *self.encoding_selector.write().await = selector;
    }

    /// Registers a peer address/callsign mapping and notifies the BPA sink.
    pub async fn register_peer(
        &self,
        callsign: &str,
        addr: Option<SocketAddr>,
        node_id: Option<NodeId>,
    ) -> Result<()> {
        let cla_addr = callsign_to_cla_address(callsign);
        {
            let mut mappings = self.peer_mappings.write().await;
            mappings.insert(cla_addr.clone(), callsign.to_string());
            if let Some(a) = addr {
                mappings.insert(ClaAddress::Tcp(a), callsign.to_string());
            }
        }

        let inner_refs = {
            let inner_guard = self.inner.read().await;
            inner_guard
                .as_ref()
                .map(|inner| (inner.sink.clone(), inner.cmd_tx.clone()))
        };
        if let Some((sink, cmd_tx)) = inner_refs {
            if !self.contact_gated.load(Ordering::Acquire)
                && let Some(ref nid) = node_id
            {
                let _ = sink.add_peer(cla_addr, std::slice::from_ref(nid)).await;
            }
            cmd_tx
                .send(DriverCommand::RegisterPeer {
                    callsign: callsign.to_string(),
                    addr,
                    node_id,
                })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }

        Ok(())
    }

    /// Unregisters a peer and removes it from the BPA routing table.
    pub async fn unregister_peer(&self, callsign: &str) -> Result<()> {
        let cla_addr = callsign_to_cla_address(callsign);
        {
            let mut mappings = self.peer_mappings.write().await;
            mappings.remove(&cla_addr);
            mappings.retain(|_, mapped_callsign| mapped_callsign != callsign);
        }
        self.peer_encodings.write().await.remove(callsign);

        let inner_refs = {
            let inner_guard = self.inner.read().await;
            inner_guard
                .as_ref()
                .map(|inner| (inner.sink.clone(), inner.cmd_tx.clone()))
        };
        if let Some((sink, cmd_tx)) = inner_refs {
            let _ = sink.remove_peer(&cla_addr).await;
            cmd_tx
                .send(DriverCommand::UnregisterPeer {
                    callsign: callsign.to_string(),
                })
                .await
                .map_err(|_| Error::DriverClosed)?;
        }

        Ok(())
    }

    /// Returns the latest telemetry snapshot from the HQFBP driver.
    pub async fn telemetry_snapshot(&self) -> crate::driver::HqfbpDriverSnapshot {
        let inner_guard = self.inner.read().await;
        if let Some(ref inner) = *inner_guard {
            inner.telemetry_rx.borrow().clone()
        } else {
            crate::driver::HqfbpDriverSnapshot::default()
        }
    }

    /// Sends a KISS `SetHardware (0x06)` or timing command to the HQFBP KISS driver.
    pub async fn apply_kiss_hardware(
        &self,
        req: dtnpm_core::kiss_hw::KissHardwareRequest,
    ) -> std::result::Result<(), String> {
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "HQFBP CLA not registered".to_string())?;
            inner.cmd_tx.clone()
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::ApplyKissHardware { req, reply_tx })
            .await
            .map_err(|_| "HQFBP driver closed".to_string())?;
        reply_rx
            .await
            .map_err(|_| "HQFBP driver dropped reply".to_string())?
    }

    /// Aborts any active FEC burst transmission.
    pub async fn abort_burst(&self) -> std::result::Result<(), String> {
        let (cmd_tx, abort_notify, abort_flag) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "HQFBP CLA not registered".to_string())?;
            (
                inner.cmd_tx.clone(),
                inner.abort_notify.clone(),
                inner.abort_flag.clone(),
            )
        };
        abort_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        abort_notify.notify_waiters();
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::AbortBurst { reply_tx })
            .await
            .map_err(|_| "HQFBP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Opens a contact window for `callsign` (or broadcast `"CQ"` / `"ALL"`), activating
    /// the underlying HQFBP transport if dormant and registering peer routes with the BPA.
    pub async fn open_contact(&self, callsign: &str, node_id: Option<NodeId>) -> Result<()> {
        if callsign.chars().any(char::is_control) {
            return Err(Error::InvalidCallsign(callsign.to_string()));
        }
        let effective_callsign = if is_contact_broadcast(callsign) {
            BROADCAST_CALLSIGN.to_string()
        } else {
            let trimmed = callsign.trim();
            let resolved = self
                .config
                .peers
                .iter()
                .find(|p| p.callsign.eq_ignore_ascii_case(trimmed))
                .map_or_else(|| trimmed.to_ascii_uppercase(), |p| p.callsign.clone());
            let cla_addr = callsign_to_cla_address(&resolved);
            self.peer_mappings
                .write()
                .await
                .insert(cla_addr, resolved.clone());
            resolved
        };

        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard.as_ref().ok_or(Error::NotRegistered)?;
            inner.cmd_tx.clone()
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::StartContact {
                callsign: effective_callsign,
                node_id,
                reply_tx,
            })
            .await
            .map_err(|_| Error::DriverClosed)?;

        match tokio::time::timeout(CONTACT_OPEN_TIMEOUT, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::DriverClosed),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Closes an active contact window for `callsign` (or broadcast `"CQ"` / `"ALL"`),
    /// withdrawing its BPA peer routes and returning a contact-gated driver to dormant state.
    pub async fn close_contact(&self, callsign: &str) -> Result<()> {
        let (cmd_tx, abort_notify, abort_flag, active_contact_count) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard.as_ref().ok_or(Error::NotRegistered)?;
            (
                inner.cmd_tx.clone(),
                inner.abort_notify.clone(),
                inner.abort_flag.clone(),
                inner.active_contact_count.clone(),
            )
        };

        if self.contact_gated.load(Ordering::Acquire)
            && active_contact_count.load(Ordering::SeqCst) <= 1
        {
            abort_flag.store(true, Ordering::SeqCst);
            abort_notify.notify_waiters();
        }

        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::EndContact {
                callsign: callsign.to_string(),
                reply_tx,
            })
            .await
            .map_err(|_| Error::DriverClosed)?;

        match tokio::time::timeout(CONTACT_CLOSE_TIMEOUT, reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::DriverClosed),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Returns `true` if at least one HQFBP contact window is currently active and not paused.
    pub async fn is_contact_active(&self) -> bool {
        let inner_guard = self.inner.read().await;
        let Some(inner) = inner_guard.as_ref() else {
            return false;
        };
        !inner.paused_atomic.load(Ordering::SeqCst)
            && inner.active_contact_count.load(Ordering::SeqCst) > 0
    }

    /// Pauses the driver (`PAUSED_BY_USER`): aborts active bursts, drops inbound packets,
    /// rejects outbound forwards, tears down active contacts, and resets reconnect backoff.
    pub async fn pause(&self) -> std::result::Result<(), String> {
        let (cmd_tx, abort_notify, abort_flag, paused_atomic) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "HQFBP CLA not registered".to_string())?;
            (
                inner.cmd_tx.clone(),
                inner.abort_notify.clone(),
                inner.abort_flag.clone(),
                inner.paused_atomic.clone(),
            )
        };
        paused_atomic.store(true, Ordering::SeqCst);
        abort_flag.store(true, Ordering::SeqCst);
        abort_notify.notify_waiters();
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Pause { reply_tx })
            .await
            .map_err(|_| "HQFBP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Resumes the driver from `PAUSED_BY_USER`, re-enabling inbound/outbound and resetting backoff.
    pub async fn resume(&self) -> std::result::Result<(), String> {
        let (cmd_tx, abort_flag, paused_atomic) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or_else(|| "HQFBP CLA not registered".to_string())?;
            (
                inner.cmd_tx.clone(),
                inner.abort_flag.clone(),
                inner.paused_atomic.clone(),
            )
        };
        paused_atomic.store(false, Ordering::SeqCst);
        abort_flag.store(false, Ordering::SeqCst);
        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Resume { reply_tx })
            .await
            .map_err(|_| "HQFBP driver closed".to_string())?;
        let _ = reply_rx.await;
        Ok(())
    }

    /// Unregisters this CLA from the BPA and shuts down the background driver.
    pub async fn unregister(&self) {
        let inner = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner {
            inner.paused_atomic.store(true, Ordering::SeqCst);
            inner.abort_flag.store(true, Ordering::SeqCst);
            inner.abort_notify.notify_waiters();
            inner.sink.unregister().await;
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner._driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }
}

#[async_trait]
impl Cla for HqfbpCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        _node_ids: &[NodeId],
        max_bundle_size: Option<NonZeroU64>,
    ) {
        info!("Registering HQFBP CLA with BPA");
        if self.config.allow_unauthenticated_udp
            && matches!(
                self.config.transport,
                crate::config::TransportMode::Udp { .. }
            )
        {
            tracing::warn!(
                "HQFBP UDP CLA running with allow_unauthenticated_udp=true; inbound packets from unknown/non-loopback peers will be accepted"
            );
        }
        let sink: Arc<dyn Sink> = sink.into();
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (addr_tx, addr_rx) = oneshot::channel();

        let tasks = Arc::new(TaskPool::new());
        let abort_notify = Arc::new(tokio::sync::Notify::new());
        let abort_flag = Arc::new(AtomicBool::new(false));
        let initial_paused = self.initial_paused.load(Ordering::Acquire);
        let contact_gated = self.contact_gated.load(Ordering::Acquire);
        let paused_atomic = Arc::new(AtomicBool::new(initial_paused));
        let active_contact_count = Arc::new(AtomicUsize::new(0));
        let local_addr_cell = Arc::new(std::sync::RwLock::new(SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
        let (telemetry_tx, telemetry_rx) =
            watch::channel(crate::driver::HqfbpDriverSnapshot::default());
        let driver_handle = Driver::spawn(
            self.config.clone(),
            sink.clone(),
            cmd_rx,
            DriverHandles {
                abort_notify: abort_notify.clone(),
                abort_flag: abort_flag.clone(),
                paused_atomic: paused_atomic.clone(),
                active_contact_count: active_contact_count.clone(),
                local_addr: local_addr_cell.clone(),
                telemetry_tx,
            },
            addr_tx,
            tasks.clone(),
            initial_paused,
            contact_gated,
        );

        let local_addr = match addr_rx.await {
            Ok(Ok(addr)) => addr,
            Ok(Err(e)) => {
                tracing::error!("HQFBP CLA driver failed to bind: {e}");
                return;
            }
            Err(_) => {
                tracing::error!("HQFBP CLA driver dropped address channel without reporting");
                return;
            }
        };
        *local_addr_cell.write().unwrap_or_else(|e| e.into_inner()) = local_addr;

        // Populate configured peers
        for peer in &self.config.peers {
            let cla_addr = callsign_to_cla_address(&peer.callsign);
            {
                let mut mappings = self.peer_mappings.write().await;
                mappings.insert(cla_addr.clone(), peer.callsign.clone());
                if let Some(addr) = peer.address {
                    mappings.insert(ClaAddress::Tcp(addr), peer.callsign.clone());
                }
            }
            if !contact_gated && let Some(ref node_id) = peer.node_id {
                let _ = sink.add_peer(cla_addr, std::slice::from_ref(node_id)).await;
            }
        }

        let mut inner_guard = self.inner.write().await;
        *inner_guard = Some(ClaInner {
            sink,
            tasks,
            cmd_tx,
            abort_notify,
            abort_flag,
            paused_atomic,
            active_contact_count,
            telemetry_rx,
            local_addr: local_addr_cell,
            max_bundle_size,
            _driver_handle: driver_handle,
        });
    }

    async fn on_unregister(&self) {
        info!("Unregistering HQFBP CLA from BPA");
        let inner = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner {
            inner.paused_atomic.store(true, Ordering::SeqCst);
            inner.abort_flag.store(true, Ordering::SeqCst);
            inner.abort_notify.notify_waiters();
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner._driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }

    async fn forward(
        &self,
        lane: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        let (cmd_tx, max_bundle_size) = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or(hardy_bpa::cla::Error::Disconnected)?;
            (inner.cmd_tx.clone(), inner.max_bundle_size)
        };

        if let Some(cap) = max_bundle_size
            && total_len > cap.get()
        {
            return Err(hardy_bpa::cla::Error::PayloadTooLarge {
                size: total_len,
                max: cap.get(),
            });
        }

        // Resolve destination callsign
        let dst_callsign = {
            let mappings = self.peer_mappings.read().await;
            if let Some(call) = mappings.get(cla_addr) {
                Some(call.clone())
            } else {
                cla_address_to_callsign(cla_addr).filter(|call| !is_broadcast_callsign(call))
            }
        };

        // Resolve dynamic encodings
        let encodings = {
            let peer_encs = self.peer_encodings.read().await;
            if let Some(call) = &dst_callsign
                && let Some(encs) = peer_encs.get(call)
            {
                encs.clone()
            } else {
                let default_encs = self.default_encodings.read().await;
                let selector = self.encoding_selector.read().await;
                selector.select_encodings(
                    dst_callsign.as_deref(),
                    lane,
                    bundle_id,
                    total_len,
                    &default_encs,
                )
            }
        };

        debug!(
            "Buffering bundle {bundle_id} ({total_len} bytes) for HQFBP broadcast to {dst_callsign:?}"
        );
        let bundle_bytes = buffer_stream(stream, total_len).await?;

        let (reply_tx, reply_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Forward {
                bundle_id: bundle_id.clone(),
                dst_callsign,
                encodings,
                data: bundle_bytes,
                reply_tx,
            })
            .await
            .map_err(|_| hardy_bpa::cla::Error::from(Error::DriverClosed))?;

        let outcome = reply_rx
            .await
            .map_err(|_| hardy_bpa::cla::Error::from(Error::DriverClosed))?
            .map_err(hardy_bpa::cla::Error::from)?;

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PeerConfig, TransportMode};
    use bytes::Bytes;
    use dtnpm_core::coordinator::ContactExecutionEndpoint;
    use hardy_bpa::cla::{Acceptance, TransferOutcome};
    use std::sync::Mutex;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, UdpSocket};

    #[derive(Default)]
    struct RecordingSink {
        added: Mutex<Vec<(ClaAddress, Vec<NodeId>)>>,
        removed: Mutex<Vec<ClaAddress>>,
    }

    impl RecordingSink {
        fn added_addrs(&self) -> Vec<ClaAddress> {
            self.added
                .lock()
                .unwrap()
                .iter()
                .map(|(a, _)| a.clone())
                .collect()
        }

        fn removed_addrs(&self) -> Vec<ClaAddress> {
            self.removed.lock().unwrap().clone()
        }
    }

    struct SharedSink(Arc<RecordingSink>);

    #[async_trait]
    impl Sink for SharedSink {
        async fn unregister(&self) {}

        async fn dispatch(
            &self,
            _peer_node: Option<&NodeId>,
            _peer_addr: Option<&ClaAddress>,
            _stream: &mut dyn Receiver<Segment>,
        ) -> ClaResult<Acceptance> {
            Ok(Acceptance::Accepted)
        }

        async fn add_peer(&self, cla_addr: ClaAddress, node_ids: &[NodeId]) -> ClaResult<bool> {
            self.0
                .added
                .lock()
                .unwrap()
                .push((cla_addr, node_ids.to_vec()));
            Ok(true)
        }

        async fn remove_peer(&self, cla_addr: &ClaAddress) -> ClaResult<bool> {
            self.0.removed.lock().unwrap().push(cla_addr.clone());
            Ok(true)
        }

        async fn transfer_outcome(
            &self,
            _bundle_id: &Id,
            _outcome: TransferOutcome,
        ) -> ClaResult<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_unregister_peer_removes_tcp_and_callsign_mappings() {
        let cla = HqfbpCla::new(Config::default());
        let tcp_addr: SocketAddr = "127.0.0.1:9001".parse().unwrap();

        cla.register_peer("F4JXQ", Some(tcp_addr), None)
            .await
            .unwrap();

        {
            let mappings = cla.peer_mappings.read().await;
            assert!(mappings.contains_key(&callsign_to_cla_address("F4JXQ")));
            assert!(mappings.contains_key(&ClaAddress::Tcp(tcp_addr)));
        }

        cla.unregister_peer("F4JXQ").await.unwrap();

        let mappings = cla.peer_mappings.read().await;
        assert!(!mappings.contains_key(&callsign_to_cla_address("F4JXQ")));
        assert!(!mappings.contains_key(&ClaAddress::Tcp(tcp_addr)));
    }

    #[tokio::test]
    async fn test_contact_endpoint_unregistered_and_invalid_callsign() {
        let cla = HqfbpCla::new(Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                peer_addr: None,
            },
            ..Config::default()
        });
        assert!(!cla.is_active().await);
        assert!(cla.start_contact("STATB", None).await.is_err());
        assert!(cla.end_contact("STATB").await.is_err());

        // Control characters must be rejected as InvalidCallsign even when registered.
        cla.set_contact_gated(true);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec)), &[], None)
            .await;
        let err = cla
            .start_contact("STATB\r\n", None)
            .await
            .expect_err("control characters in callsign must be rejected");
        assert!(
            err.contains("invalid or unidentified station callsign"),
            "expected InvalidCallsign error, got: {err}"
        );
        assert!(!cla.is_active().await);
        cla.unregister().await;
    }

    #[tokio::test]
    async fn test_contact_endpoint_scheduled_udp_lifecycle_and_dormant_startup() {
        // Hold the configured UDP bind port so we can verify dormant startup defers binding
        // and that start_contact surfaces bind errors cleanly for coordinator backoff.
        let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = occupied.local_addr().unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let node_b: NodeId = "dtn://statb/".parse().unwrap();

        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr,
                peer_addr: Some(receiver_addr),
            },
            peers: vec![PeerConfig {
                callsign: "STATB".to_string(),
                node_id: Some(node_b.clone()),
                address: Some(receiver_addr),
                encodings: None,
            }],
            ..Config::default()
        };

        let cla = HqfbpCla::new(cfg);
        cla.set_contact_gated(true);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec.clone())), &[], None)
            .await;

        // Dormant outside window: zero peers registered, transport offline, forward rejected.
        assert!(!cla.is_active().await);
        assert!(sink_rec.added_addrs().is_empty());
        assert!(!cla.telemetry_snapshot().await.transport_connected);

        let mut payload = Bytes::from_static(b"blocked while dormant");
        let fwd_dormant = cla
            .forward(
                None,
                &callsign_to_cla_address("STATB"),
                &Id::default(),
                payload.len() as u64,
                &mut payload,
            )
            .await
            .unwrap();
        assert!(matches!(fwd_dormant, ForwardBundleResult::NoNeighbour));

        // Failing bind returns Err without activating contact or registering peers.
        assert!(cla.start_contact("STATB", Some(&node_b)).await.is_err());
        assert!(!cla.is_active().await);
        assert!(sink_rec.added_addrs().is_empty());

        // Release port -> start_contact binds UDP, advertises peer, enables forwarding.
        drop(occupied);
        cla.start_contact("statb", None).await.unwrap();
        assert!(cla.is_active().await);
        assert!(cla.telemetry_snapshot().await.transport_connected);
        assert_eq!(
            sink_rec.added_addrs(),
            vec![callsign_to_cla_address("STATB")]
        );

        let mut tx_bytes = Bytes::from_static(b"scheduled hqfbp bundle payload");
        let fwd_active = cla
            .forward(
                None,
                &callsign_to_cla_address("STATB"),
                &Id::default(),
                tx_bytes.len() as u64,
                &mut tx_bytes,
            )
            .await
            .unwrap();
        assert!(matches!(fwd_active, ForwardBundleResult::Sent));

        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut rx_buf))
            .await
            .expect("receiver timed out waiting for HQFBP UDP datagram")
            .unwrap();
        assert!(n > 0);

        // end_contact withdraws peer, tears down UDP socket, and returns to dormant.
        cla.end_contact("STATB").await.unwrap();
        assert!(!cla.is_active().await);
        assert!(!cla.telemetry_snapshot().await.transport_connected);
        assert_eq!(
            sink_rec.removed_addrs(),
            vec![callsign_to_cla_address("STATB")]
        );

        // Verify socket was actually released by re-binding the same port.
        let rebound = UdpSocket::bind(bind_addr).await;
        assert!(
            rebound.is_ok(),
            "UDP bind_addr must be released once contact window ends"
        );
        drop(rebound);

        cla.unregister().await;
    }

    #[tokio::test]
    async fn test_contact_endpoint_broadcast_cq_advertises_and_withdraws_all_peers() {
        let node_b: NodeId = "dtn://statb/".parse().unwrap();
        let node_c: NodeId = "dtn://statc/".parse().unwrap();
        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                peer_addr: None,
            },
            peers: vec![
                PeerConfig {
                    callsign: "STATB".to_string(),
                    node_id: Some(node_b),
                    address: None,
                    encodings: None,
                },
                PeerConfig {
                    callsign: "STATC".to_string(),
                    node_id: Some(node_c),
                    address: None,
                    encodings: None,
                },
            ],
            ..Config::default()
        };

        let cla = HqfbpCla::new(cfg);
        cla.set_contact_gated(true);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec.clone())), &[], None)
            .await;

        assert!(sink_rec.added_addrs().is_empty());

        cla.start_contact(BROADCAST_CALLSIGN, None).await.unwrap();
        assert!(cla.is_active().await);
        let added = sink_rec.added_addrs();
        assert!(added.contains(&callsign_to_cla_address("STATB")));
        assert!(added.contains(&callsign_to_cla_address("STATC")));

        cla.end_contact(BROADCAST_CALLSIGN).await.unwrap();
        assert!(!cla.is_active().await);
        let removed = sink_rec.removed_addrs();
        assert!(removed.contains(&callsign_to_cla_address("STATB")));
        assert!(removed.contains(&callsign_to_cla_address("STATC")));

        cla.unregister().await;
    }

    #[tokio::test]
    async fn test_contact_endpoint_pause_tears_down_and_resume_stays_dormant_when_gated() {
        let node_b: NodeId = "dtn://statb/".parse().unwrap();
        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                peer_addr: None,
            },
            peers: vec![PeerConfig {
                callsign: "STATB".to_string(),
                node_id: Some(node_b.clone()),
                address: None,
                encodings: None,
            }],
            ..Config::default()
        };

        let cla = HqfbpCla::new(cfg);
        cla.set_contact_gated(true);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec.clone())), &[], None)
            .await;

        cla.start_contact("STATB", Some(&node_b)).await.unwrap();
        assert!(cla.is_active().await);
        assert!(cla.telemetry_snapshot().await.transport_connected);

        // Pause immediately tears down active contact, removes peer, and closes transport.
        cla.pause().await.unwrap();
        assert!(!cla.is_active().await);
        assert!(!cla.telemetry_snapshot().await.transport_connected);
        assert_eq!(
            sink_rec.removed_addrs(),
            vec![callsign_to_cla_address("STATB")]
        );

        // Starting a contact while paused must be rejected.
        let err = cla
            .start_contact("STATB", Some(&node_b))
            .await
            .expect_err("start_contact must fail while paused");
        assert!(err.contains("paused") || err.contains("disabled"));
        assert!(!cla.is_active().await);

        // Resuming a contact-gated CLA must NOT open transport outside a contact window.
        cla.resume().await.unwrap();
        assert!(!cla.is_active().await);
        assert!(!cla.telemetry_snapshot().await.transport_connected);

        // Subsequent start_contact succeeds again cleanly.
        cla.start_contact("STATB", Some(&node_b)).await.unwrap();
        assert!(cla.is_active().await);
        assert!(cla.telemetry_snapshot().await.transport_connected);

        cla.unregister().await;
    }

    #[tokio::test]
    async fn test_contact_endpoint_scheduled_kiss_tcp_connect_and_disconnect() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::KissTcp {
                server_addr,
                bind_addr: None,
                port: 0,
                tx_delay: None,
                persistence: None,
                slot_time: None,
                tx_tail: None,
                reconnect_initial: Duration::from_millis(50),
                reconnect_max: Duration::from_millis(200),
                rate_limit_bytes_per_sec: None,
                burst_capacity_bytes: 2048,
                hardware_profile: Default::default(),
            },
            ..Config::default()
        };

        let cla = HqfbpCla::new(cfg);
        cla.set_contact_gated(true);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec)), &[], None)
            .await;

        assert!(!cla.is_active().await);
        assert!(!cla.telemetry_snapshot().await.transport_connected);

        // Unreachable KISS TCP server returns Err cleanly without activating contact.
        assert!(cla.start_contact("CQ", None).await.is_err());
        assert!(!cla.is_active().await);

        // Bring up mock KISS TCP server -> start_contact connects.
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_reuseaddr(true).unwrap();
        sock.bind(server_addr).unwrap();
        let listener = sock.listen(4).unwrap();

        let accept_task = tokio::spawn(async move { listener.accept().await });
        cla.start_contact("CQ", None).await.unwrap();
        assert!(cla.is_active().await);
        assert!(cla.telemetry_snapshot().await.transport_connected);

        let (mut server_stream, _) = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("KISS TCP server did not receive connection")
            .unwrap()
            .unwrap();

        // Closing the contact drops the TCP socket (server observes EOF).
        cla.end_contact("CQ").await.unwrap();
        assert!(!cla.is_active().await);
        assert!(!cla.telemetry_snapshot().await.transport_connected);

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), server_stream.read(&mut buf))
            .await
            .expect("KISS TCP server timed out waiting for EOF after end_contact")
            .unwrap();
        assert_eq!(n, 0, "expected EOF on KISS TCP socket after end_contact");

        cla.unregister().await;
    }

    #[tokio::test]
    async fn test_contact_endpoint_continuous_mode_keeps_transport_up_after_end_contact() {
        let node_b: NodeId = "dtn://statb/".parse().unwrap();
        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                peer_addr: None,
            },
            ..Config::default()
        };

        let cla = HqfbpCla::new(cfg);
        let sink_rec = Arc::new(RecordingSink::default());
        cla.on_register(Box::new(SharedSink(sink_rec.clone())), &[], None)
            .await;

        // Continuous mode starts connected immediately; no explicit contact open yet.
        assert!(cla.telemetry_snapshot().await.transport_connected);
        assert!(!cla.is_active().await);

        cla.start_contact("STATB", Some(&node_b)).await.unwrap();
        assert!(cla.is_active().await);
        assert_eq!(
            sink_rec.added_addrs(),
            vec![callsign_to_cla_address("STATB")]
        );

        cla.end_contact("STATB").await.unwrap();
        assert!(!cla.is_active().await);
        assert_eq!(
            sink_rec.removed_addrs(),
            vec![callsign_to_cla_address("STATB")]
        );
        // Continuous mode retains bound UDP transport after end_contact.
        assert!(cla.telemetry_snapshot().await.transport_connected);

        cla.unregister().await;
    }
}
