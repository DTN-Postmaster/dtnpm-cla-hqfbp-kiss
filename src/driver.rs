//! Background runtime driver coordinating HQFBP deframing, generation, and network/serial I/O.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use std::vec::Vec;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::interval;
use tracing::{debug, error, info, warn};

use dtnpm_core::pacing::LeakyBucket;
use hardy_async::TaskPool;
use hardy_bpa::cla::{Acceptance, ClaAddress, ForwardBundleResult, Sink};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use hqfbp_rs::generator::PDUGenerator;
use hqfbp_rs::kiss::{FEND, KissDecoder};

use crate::address::{BROADCAST_CALLSIGN, callsign_to_cla_address, is_broadcast_callsign};
use crate::config::{Config, TransportMode};
use crate::encoding::ContentEncoding;
use crate::error::{Error, Result};
use crate::session::RxSessionManager;

/// Maximum time allowed for a single KISS TCP connect attempt during `StartContact`.
const KISS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared runtime control handles passed from [`crate::HqfbpCla`] into [`Driver::spawn`].
pub struct DriverHandles {
    pub abort_notify: Arc<tokio::sync::Notify>,
    pub abort_flag: Arc<AtomicBool>,
    pub paused_atomic: Arc<AtomicBool>,
    pub active_contact_count: Arc<AtomicUsize>,
    pub local_addr: Arc<std::sync::RwLock<SocketAddr>>,
    pub telemetry_tx: watch::Sender<HqfbpDriverSnapshot>,
}

/// Live telemetry snapshot exposed by the HQFBP driver.
#[derive(Debug, Clone, Default)]
pub struct HqfbpDriverSnapshot {
    pub transport_connected: bool,
    pub last_error: Option<String>,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub active_rx_senders: usize,
    pub fec_burst: Option<dtnpm_core::cla_supervisor::HqfbpBurstDto>,
    pub kiss_hw: dtnpm_core::kiss_hw::KissHardwareState,
    pub ptt_tx: bool,
    pub updated_at_ms: u64,
}

/// Commands sent to the HQFBP driver actor from the CLA interface.
pub enum DriverCommand {
    /// Initiate transmission of a forwarded bundle.
    Forward {
        /// Unique bundle identifier.
        bundle_id: Id,
        /// Target destination callsign, if known or resolved.
        dst_callsign: Option<String>,
        /// Resolved content encodings to apply.
        encodings: Vec<ContentEncoding>,
        /// Serialized raw bundle payload bytes.
        data: Bytes,
        /// Reply channel to report forwarding outcome.
        reply_tx: oneshot::Sender<Result<ForwardBundleResult>>,
    },
    /// Updates the default bundle encoding pipeline dynamically.
    SetDefaultEncodings {
        /// New default encodings.
        encodings: Vec<ContentEncoding>,
    },
    /// Configures or updates peer-specific encodings dynamically.
    SetPeerEncodings {
        /// Remote callsign.
        callsign: String,
        /// Encodings to associate with this peer.
        encodings: Vec<ContentEncoding>,
    },
    /// Registers a peer callsign with its network address and NodeId.
    RegisterPeer {
        /// Remote callsign.
        callsign: String,
        /// Network socket address if applicable.
        addr: Option<SocketAddr>,
        /// Associated BPA NodeId.
        node_id: Option<NodeId>,
    },
    /// Unregisters a remote peer.
    UnregisterPeer {
        /// Remote callsign.
        callsign: String,
    },
    /// Send a KISS `SetHardware (0x06)` or timing command.
    ApplyKissHardware {
        req: dtnpm_core::kiss_hw::KissHardwareRequest,
        reply_tx: oneshot::Sender<std::result::Result<(), String>>,
    },
    /// Abort any active FEC burst transmission.
    AbortBurst { reply_tx: oneshot::Sender<()> },
    /// Pause the driver (`PAUSED_BY_USER`): abort active bursts, reject inbound/outbound, reset backoff.
    Pause { reply_tx: oneshot::Sender<()> },
    /// Resume the driver from `PAUSED_BY_USER`.
    Resume { reply_tx: oneshot::Sender<()> },
    /// Open a contact window for a remote peer callsign (or broadcast `"CQ"` / `"ALL"`).
    StartContact {
        callsign: String,
        node_id: Option<NodeId>,
        reply_tx: oneshot::Sender<Result<()>>,
    },
    /// Close an active contact window for a remote peer callsign (or broadcast `"CQ"` / `"ALL"`).
    EndContact {
        callsign: String,
        reply_tx: oneshot::Sender<Result<()>>,
    },
    /// Gracefully shutdown the driver task.
    Shutdown,
}

const FESC: u8 = 0xDB;
const TFEND: u8 = 0xDC;
const TFESC: u8 = 0xDD;

fn push_kiss_escaped(buf: &mut Vec<u8>, byte: u8) {
    match byte {
        FEND => {
            buf.push(FESC);
            buf.push(TFEND);
        }
        FESC => {
            buf.push(FESC);
            buf.push(TFESC);
        }
        _ => buf.push(byte),
    }
}

fn make_kiss_param_frame(port: u8, cmd: u8, val: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6);
    frame.push(FEND);
    push_kiss_escaped(&mut frame, (port << 4) | (cmd & 0x0F));
    push_kiss_escaped(&mut frame, val);
    frame.push(FEND);
    frame
}

fn encode_kiss_data_frame(port: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.push(FEND);
    push_kiss_escaped(&mut frame, (port & 0x0F) << 4);
    for &b in payload {
        push_kiss_escaped(&mut frame, b);
    }
    frame.push(FEND);
    frame
}

/// Returns `true` if `callsign` targets broadcast mode (`""`, `"CQ"`, `"ALL"`, case-insensitive).
pub(crate) fn is_contact_broadcast(callsign: &str) -> bool {
    is_broadcast_callsign(callsign) || callsign.trim().eq_ignore_ascii_case("ALL")
}

fn normalize_contact_key(callsign: &str) -> String {
    if is_contact_broadcast(callsign) {
        BROADCAST_CALLSIGN.to_string()
    } else {
        callsign.trim().to_ascii_uppercase()
    }
}

async fn wait_for_pause_signal(abort_notify: &tokio::sync::Notify, paused_atomic: &AtomicBool) {
    loop {
        let notified = abort_notify.notified();
        if paused_atomic.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }
}

async fn send_kiss_init_params<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    port: u8,
    params: (Option<u8>, Option<u8>, Option<u8>, Option<u8>),
) {
    let (tx_delay, persistence, slot_time, tx_tail) = params;
    if let Some(v) = tx_delay {
        let _ = writer.write_all(&make_kiss_param_frame(port, 1, v)).await;
    }
    if let Some(v) = persistence {
        let _ = writer.write_all(&make_kiss_param_frame(port, 2, v)).await;
    }
    if let Some(v) = slot_time {
        let _ = writer.write_all(&make_kiss_param_frame(port, 3, v)).await;
    }
    if let Some(v) = tx_tail {
        let _ = writer.write_all(&make_kiss_param_frame(port, 4, v)).await;
    }
}

enum TcpLoopExit {
    Shutdown,
    Dormant,
    Reconnect,
}

#[cfg(feature = "serial")]
enum SerialLoopExit {
    Shutdown,
    Dormant,
    Disconnected(String),
}

/// The background task running the HQFBP CLA engine.
struct KissTcpArgs {
    server_addr: SocketAddr,
    bind_addr: Option<SocketAddr>,
    port: u8,
    params: (Option<u8>, Option<u8>, Option<u8>, Option<u8>),
    reconnect_initial: Duration,
    reconnect_max: Duration,
    rate_limit: Option<u64>,
    burst_capacity: usize,
    hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile,
    addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
}

pub struct Driver {
    config: Config,
    sink: Arc<dyn Sink>,
    cmd_rx: mpsc::Receiver<DriverCommand>,
    abort_notify: Arc<tokio::sync::Notify>,
    abort_flag: Arc<AtomicBool>,
    paused_atomic: Arc<AtomicBool>,
    active_contact_count: Arc<AtomicUsize>,
    local_addr: Arc<std::sync::RwLock<SocketAddr>>,
    telemetry_tx: watch::Sender<HqfbpDriverSnapshot>,
    rx_manager: RxSessionManager,
    next_msg_id: u32,
    callsign_to_addr: HashMap<String, SocketAddr>,
    addr_to_callsign: HashMap<SocketAddr, String>,
    callsign_to_node: HashMap<String, NodeId>,
    paused: bool,
    contact_gated: bool,
    active_contacts: HashMap<String, Vec<ClaAddress>>,
}

impl Driver {
    /// Spawns the driver task based on configuration.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        config: Config,
        sink: Arc<dyn Sink>,
        cmd_rx: mpsc::Receiver<DriverCommand>,
        handles: DriverHandles,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        tasks: Arc<TaskPool>,
        initial_paused: bool,
        contact_gated: bool,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if let Err(e) = config.validate_callsign() {
                error!("HQFBP callsign validation failed: {e}");
                let _ = addr_tx.send(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    e.to_string(),
                )));
                return;
            }
            let initial_id = config.initial_msg_id;
            let mut rx_manager = RxSessionManager::with_limits(
                config.max_concurrent_senders,
                config.max_in_flight_bytes,
                config.session_ttl,
                config.max_completed_messages,
                config.max_dedup_entries,
            )
            .with_max_announced_encodings(config.max_announced_encodings);

            let mut callsign_to_addr = HashMap::new();
            let mut addr_to_callsign = HashMap::new();
            let mut callsign_to_node = HashMap::new();

            // Populate pre-configured peer encodings and address mappings
            for peer in &config.peers {
                let encs = peer
                    .encodings
                    .as_ref()
                    .unwrap_or(&config.default_bundle_encodings);
                rx_manager.register_peer_encodings(peer.callsign.clone(), encs.clone());
                if let Some(addr) = peer.address {
                    callsign_to_addr.insert(peer.callsign.clone(), addr);
                    addr_to_callsign.insert(addr, peer.callsign.clone());
                }
                if let Some(ref node) = peer.node_id {
                    callsign_to_node.insert(peer.callsign.clone(), node.clone());
                }
            }
            // Register hailing and default encodings so post-H FEC (RS, RQ) can be decoded in Phase 2
            rx_manager.register_peer_encodings("__hailing__", config.hailing_encodings.clone());
            rx_manager
                .register_peer_encodings("__default__", config.default_bundle_encodings.clone());

            handles
                .paused_atomic
                .store(initial_paused, Ordering::SeqCst);
            handles.active_contact_count.store(0, Ordering::SeqCst);

            let mut driver = Self {
                config,
                sink,
                cmd_rx,
                abort_notify: handles.abort_notify,
                abort_flag: handles.abort_flag,
                paused_atomic: handles.paused_atomic,
                active_contact_count: handles.active_contact_count,
                local_addr: handles.local_addr,
                telemetry_tx: handles.telemetry_tx,
                rx_manager,
                next_msg_id: initial_id,
                callsign_to_addr,
                addr_to_callsign,
                callsign_to_node,
                paused: initial_paused,
                contact_gated,
                active_contacts: HashMap::new(),
            };

            driver.run(addr_tx, tasks).await;
        })
    }

    fn is_dormant(&self) -> bool {
        self.paused || (self.contact_gated && self.active_contacts.is_empty())
    }

    fn sync_active_contact_count(&self) {
        let count = if self.paused {
            0
        } else {
            self.active_contacts.len()
        };
        self.active_contact_count.store(count, Ordering::SeqCst);
    }

    fn set_local_addr(&self, addr: SocketAddr) {
        *self.local_addr.write().unwrap_or_else(|e| e.into_inner()) = addr;
    }

    fn update_telemetry(&self, mutate: impl FnOnce(&mut HqfbpDriverSnapshot)) {
        let mut st = self.telemetry_tx.borrow().clone();
        mutate(&mut st);
        st.updated_at_ms = dtnpm_core::cla_supervisor::now_epoch_ms();
        let _ = self.telemetry_tx.send(st);
    }

    fn resolve_peer_node_id(&self, callsign: &str, explicit: Option<NodeId>) -> Option<NodeId> {
        if let Some(nid) = explicit {
            return Some(nid);
        }
        if let Some((_, nid)) = self
            .callsign_to_node
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(callsign))
        {
            return Some(nid.clone());
        }
        if let Some(peer) = self
            .config
            .peers
            .iter()
            .find(|p| p.callsign.eq_ignore_ascii_case(callsign))
            && let Some(ref nid) = peer.node_id
        {
            return Some(nid.clone());
        }
        let trimmed = callsign.trim();
        if is_contact_broadcast(trimmed) {
            None
        } else {
            format!("dtn://{}/", trimmed.to_ascii_lowercase())
                .parse()
                .ok()
        }
    }

    fn resolve_effective_callsign(&self, callsign: &str) -> String {
        let trimmed = callsign.trim();
        if let Some(peer) = self
            .config
            .peers
            .iter()
            .find(|p| p.callsign.eq_ignore_ascii_case(trimmed))
        {
            peer.callsign.clone()
        } else {
            trimmed.to_ascii_uppercase()
        }
    }

    async fn activate_contact(&mut self, callsign: &str, node_id: Option<NodeId>) {
        let key = normalize_contact_key(callsign);
        let mut to_advertise: Vec<(ClaAddress, NodeId)> = Vec::new();

        if is_contact_broadcast(callsign) {
            for peer in &self.config.peers {
                if let Some(nid) = self.resolve_peer_node_id(&peer.callsign, peer.node_id.clone()) {
                    let addr = callsign_to_cla_address(&peer.callsign);
                    if !to_advertise.iter().any(|(a, _)| a == &addr) {
                        to_advertise.push((addr, nid));
                    }
                }
            }
            for (cs, nid) in &self.callsign_to_node {
                let addr = callsign_to_cla_address(cs);
                if !to_advertise.iter().any(|(a, _)| a == &addr) {
                    to_advertise.push((addr, nid.clone()));
                }
            }
            if let Some(nid) = node_id {
                let addr = callsign_to_cla_address(BROADCAST_CALLSIGN);
                if !to_advertise.iter().any(|(a, _)| a == &addr) {
                    to_advertise.push((addr, nid));
                }
            }
        } else {
            let effective_callsign = self.resolve_effective_callsign(callsign);
            let resolved_node = self.resolve_peer_node_id(&effective_callsign, node_id);
            if let Some(nid) = resolved_node {
                self.callsign_to_node
                    .insert(effective_callsign.clone(), nid.clone());
                let addr = callsign_to_cla_address(&effective_callsign);
                to_advertise.push((addr, nid));
            }
        }

        let mut advertised_addrs = Vec::with_capacity(to_advertise.len());
        for (addr, nid) in to_advertise {
            let _ = self
                .sink
                .add_peer(addr.clone(), std::slice::from_ref(&nid))
                .await;
            advertised_addrs.push(addr);
        }

        let entry = self.active_contacts.entry(key).or_default();
        for addr in advertised_addrs {
            if !entry.contains(&addr) {
                entry.push(addr);
            }
        }
        self.abort_flag.store(false, Ordering::SeqCst);
        self.sync_active_contact_count();
    }

    async fn deactivate_contact(&mut self, callsign: &str) {
        let key = normalize_contact_key(callsign);
        if let Some(removed_addrs) = self.active_contacts.remove(&key) {
            for addr in removed_addrs {
                let still_referenced = self
                    .active_contacts
                    .values()
                    .any(|addrs| addrs.contains(&addr));
                if !still_referenced {
                    let _ = self.sink.remove_peer(&addr).await;
                }
            }
        }
        self.sync_active_contact_count();
        if self.is_dormant() {
            self.abort_flag.store(true, Ordering::SeqCst);
            self.abort_notify.notify_waiters();
            self.update_telemetry(|st| {
                st.transport_connected = false;
                st.ptt_tx = false;
                st.fec_burst = None;
            });
        }
    }

    async fn deactivate_all_contacts(&mut self) {
        let drained = std::mem::take(&mut self.active_contacts);
        let mut unique_addrs: Vec<ClaAddress> = Vec::new();
        for (_, addrs) in drained {
            for addr in addrs {
                if !unique_addrs.contains(&addr) {
                    unique_addrs.push(addr);
                }
            }
        }
        for addr in unique_addrs {
            let _ = self.sink.remove_peer(&addr).await;
        }
        self.sync_active_contact_count();
    }

    async fn handle_pause(&mut self, reply_tx: oneshot::Sender<()>) {
        self.paused = true;
        self.paused_atomic.store(true, Ordering::SeqCst);
        self.abort_flag.store(true, Ordering::SeqCst);
        self.abort_notify.notify_waiters();
        self.deactivate_all_contacts().await;
        self.update_telemetry(|st| {
            st.transport_connected = false;
            st.ptt_tx = false;
            st.fec_burst = None;
        });
        let _ = reply_tx.send(());
    }

    fn handle_resume(&mut self, reply_tx: oneshot::Sender<()>) {
        self.paused = false;
        self.paused_atomic.store(false, Ordering::SeqCst);
        self.abort_flag.store(false, Ordering::SeqCst);
        self.sync_active_contact_count();
        let _ = reply_tx.send(());
    }

    async fn connect_kiss_tcp_once(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
    ) -> Result<TcpStream> {
        let socket = if server_addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(bind) = bind_addr {
            let _ = socket.bind(bind);
        }
        tokio::select! {
            () = wait_for_pause_signal(&self.abort_notify, &self.paused_atomic) => {
                Err(Error::Paused)
            }
            res = tokio::time::timeout(KISS_CONNECT_TIMEOUT, socket.connect(server_addr)) => {
                match res {
                    Ok(Ok(stream)) => Ok(stream),
                    Ok(Err(e)) => Err(Error::Io(e)),
                    Err(_) => Err(Error::Timeout),
                }
            }
        }
    }

    async fn handle_control_command(&mut self, cmd: DriverCommand) {
        match cmd {
            DriverCommand::SetDefaultEncodings { encodings } => {
                self.rx_manager
                    .register_peer_encodings("__default__", encodings.clone());
                self.config.default_bundle_encodings = encodings;
            }
            DriverCommand::SetPeerEncodings {
                callsign,
                encodings,
            } => {
                self.rx_manager.register_peer_encodings(callsign, encodings);
            }
            DriverCommand::RegisterPeer {
                callsign,
                addr,
                node_id,
            } => {
                if let Some(a) = addr {
                    self.callsign_to_addr.insert(callsign.clone(), a);
                    self.addr_to_callsign.insert(a, callsign.clone());
                }
                if let Some(node) = node_id {
                    self.callsign_to_node.insert(callsign, node);
                }
            }
            DriverCommand::UnregisterPeer { callsign } => {
                if let Some(addr) = self.callsign_to_addr.remove(&callsign) {
                    self.addr_to_callsign.remove(&addr);
                }
                self.callsign_to_node.remove(&callsign);
                self.rx_manager.unregister_peer_encodings(&callsign);
                let key = normalize_contact_key(&callsign);
                self.active_contacts.remove(&key);
                self.sync_active_contact_count();
            }
            DriverCommand::ApplyKissHardware { req: _, reply_tx } => {
                self.update_telemetry(|_| {});
                let _ = reply_tx.send(Err(
                    "KISS SetHardware not supported on this transport".to_string()
                ));
            }
            DriverCommand::AbortBurst { reply_tx } => {
                self.abort_flag.store(true, Ordering::SeqCst);
                self.abort_notify.notify_waiters();
                let _ = reply_tx.send(());
            }
            DriverCommand::Pause { reply_tx } => {
                self.handle_pause(reply_tx).await;
            }
            DriverCommand::Resume { reply_tx } => {
                self.handle_resume(reply_tx);
            }
            DriverCommand::StartContact { reply_tx, .. } => {
                let _ = reply_tx.send(Err(Error::Paused));
            }
            DriverCommand::EndContact { callsign, reply_tx } => {
                self.deactivate_contact(&callsign).await;
                let _ = reply_tx.send(Ok(()));
            }
            DriverCommand::Forward { .. } | DriverCommand::Shutdown => {}
        }
    }

    async fn run(
        &mut self,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        tasks: Arc<TaskPool>,
    ) {
        match &self.config.transport {
            TransportMode::Udp {
                bind_addr,
                peer_addr,
            } => {
                let bind = *bind_addr;
                let default_peer = *peer_addr;
                self.run_udp(bind, default_peer, addr_tx, tasks).await;
            }
            TransportMode::KissTcp {
                server_addr,
                bind_addr,
                port,
                tx_delay,
                persistence,
                slot_time,
                tx_tail,
                reconnect_initial,
                reconnect_max,
                rate_limit_bytes_per_sec,
                burst_capacity_bytes,
                hardware_profile,
            } => {
                let server = *server_addr;
                let bind = *bind_addr;
                let kiss_port = *port;
                let params = (*tx_delay, *persistence, *slot_time, *tx_tail);
                let rec_init = *reconnect_initial;
                let rec_max = *reconnect_max;
                let args = KissTcpArgs {
                    server_addr: server,
                    bind_addr: bind,
                    port: kiss_port,
                    params,
                    reconnect_initial: rec_init,
                    reconnect_max: rec_max,
                    rate_limit: *rate_limit_bytes_per_sec,
                    burst_capacity: *burst_capacity_bytes,
                    hardware_profile: *hardware_profile,
                    addr_tx,
                };
                self.run_kiss_tcp(args, tasks).await;
            }
            TransportMode::KissSerial {
                path,
                baud_rate,
                port,
                tx_delay,
                persistence,
                slot_time,
                tx_tail,
                rate_limit_bytes_per_sec,
                burst_capacity_bytes,
                hardware_profile,
            } => {
                let p = path.clone();
                let baud = *baud_rate;
                let kiss_port = *port;
                let params = (*tx_delay, *persistence, *slot_time, *tx_tail);
                let rate_limit = *rate_limit_bytes_per_sec;
                let burst_cap = *burst_capacity_bytes;
                let hw_prof = *hardware_profile;
                self.run_kiss_serial(
                    p, baud, kiss_port, params, rate_limit, burst_cap, hw_prof, addr_tx, tasks,
                )
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn transmit_kiss_burst<W: AsyncWriteExt + Unpin>(
        &mut self,
        writer: &mut W,
        port: u8,
        dst_callsign: Option<String>,
        encodings: Vec<ContentEncoding>,
        data: &[u8],
        leaky_bucket: &mut Option<LeakyBucket>,
        is_serial: bool,
    ) -> Result<ForwardBundleResult> {
        if self.is_dormant() || self.paused_atomic.load(Ordering::SeqCst) {
            return Ok(ForwardBundleResult::NoNeighbour);
        }
        let mut pdu_generator = PDUGenerator::new(
            self.config.callsign.clone(),
            dst_callsign,
            Some(encodings),
            Some(self.config.hailing_encodings.clone()),
            self.next_msg_id,
        );
        self.next_msg_id = self.next_msg_id.wrapping_add(10);

        let pdus = pdu_generator
            .generate(data, None)
            .map_err(|e| Error::Hqfbp(e.to_string()))?;

        if self.paused_atomic.load(Ordering::SeqCst) {
            return Ok(ForwardBundleResult::NoNeighbour);
        }
        self.abort_flag.store(false, Ordering::SeqCst);
        let total_blocks = pdus.len();
        let mut ok = true;
        let mut aborted = false;

        for (idx, pdu) in pdus.into_iter().enumerate() {
            if self.abort_flag.load(Ordering::SeqCst) || self.paused_atomic.load(Ordering::SeqCst) {
                aborted = true;
                break;
            }
            let kiss_frame = encode_kiss_data_frame(port, &pdu);
            if let Some(shaper) = leaky_bucket.as_mut() {
                tokio::select! {
                    _ = self.abort_notify.notified() => {
                        aborted = true;
                        break;
                    }
                    _ = shaper.acquire(kiss_frame.len()) => {}
                }
            }
            if self.abort_flag.load(Ordering::SeqCst) || self.paused_atomic.load(Ordering::SeqCst) {
                aborted = true;
                break;
            }
            self.update_telemetry(|st| {
                st.ptt_tx = true;
                st.fec_burst = Some(dtnpm_core::cla_supervisor::HqfbpBurstDto {
                    encoding_summary: "HQFBP FEC".to_string(),
                    emitted_blocks: idx + 1,
                    total_blocks,
                });
                st.tx_frames = st.tx_frames.saturating_add(1);
            });
            if let Err(e) = writer.write_all(&kiss_frame).await {
                if is_serial {
                    error!("Failed to write serial KISS frame: {e}");
                } else {
                    error!("Failed to write KISS TCP frame: {e}");
                }
                ok = false;
                break;
            }
        }

        self.update_telemetry(|st| {
            st.ptt_tx = false;
            st.fec_burst = None;
        });

        if aborted {
            Ok(ForwardBundleResult::NoNeighbour)
        } else if ok {
            Ok(ForwardBundleResult::Sent)
        } else if is_serial {
            Err(Error::Serial("Serial write error".to_string()))
        } else {
            Err(Error::Io(std::io::Error::other("KISS write failed")))
        }
    }

    async fn run_udp(
        &mut self,
        bind_addr: SocketAddr,
        default_peer: Option<SocketAddr>,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        _tasks: Arc<TaskPool>,
    ) {
        let mut addr_sender = Some(addr_tx);
        let mut pending_socket: Option<UdpSocket> = None;
        let mut backoff = dtnpm_core::backoff::ExponentialBackoff::new(
            dtnpm_core::backoff::BackoffConfig::with_bounds(
                Duration::from_millis(500),
                Duration::from_secs(15),
                None,
            ),
        );
        let mut buf = vec![0u8; 65536];
        let mut sweep_timer = interval(self.config.sweep_interval);

        'udp_lifecycle: loop {
            while self.is_dormant() {
                if let Some(tx) = addr_sender.take() {
                    self.set_local_addr(bind_addr);
                    let _ = tx.send(Ok(bind_addr));
                }
                self.update_telemetry(|st| {
                    st.transport_connected = false;
                    st.ptt_tx = false;
                    st.fec_burst = None;
                });
                match self.cmd_rx.recv().await {
                    Some(DriverCommand::Shutdown) | None => return,
                    Some(DriverCommand::Pause { reply_tx }) => {
                        backoff.reset();
                        self.handle_pause(reply_tx).await;
                    }
                    Some(DriverCommand::Resume { reply_tx }) => {
                        backoff.reset();
                        self.handle_resume(reply_tx);
                    }
                    Some(DriverCommand::Forward { reply_tx, .. }) => {
                        let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                    }
                    Some(DriverCommand::StartContact {
                        callsign,
                        node_id,
                        reply_tx,
                    }) => {
                        if self.paused {
                            let _ = reply_tx.send(Err(Error::Paused));
                            continue;
                        }
                        match UdpSocket::bind(bind_addr).await {
                            Ok(s) => {
                                backoff.reset();
                                let local = s.local_addr().unwrap_or(bind_addr);
                                self.set_local_addr(local);
                                self.update_telemetry(|st| {
                                    st.transport_connected = true;
                                    st.last_error = None;
                                });
                                self.activate_contact(&callsign, node_id).await;
                                pending_socket = Some(s);
                                let _ = reply_tx.send(Ok(()));
                            }
                            Err(e) => {
                                self.update_telemetry(|st| {
                                    st.transport_connected = false;
                                    st.last_error = Some(e.to_string());
                                });
                                let _ = reply_tx.send(Err(Error::Io(e)));
                            }
                        }
                    }
                    Some(DriverCommand::EndContact { callsign, reply_tx }) => {
                        backoff.reset();
                        self.deactivate_contact(&callsign).await;
                        let _ = reply_tx.send(Ok(()));
                    }
                    Some(other) => self.handle_control_command(other).await,
                }
            }

            let socket = if let Some(s) = pending_socket.take() {
                let local = s.local_addr().unwrap_or(bind_addr);
                self.set_local_addr(local);
                if let Some(tx) = addr_sender.take() {
                    let _ = tx.send(Ok(local));
                }
                Arc::new(s)
            } else {
                match UdpSocket::bind(bind_addr).await {
                    Ok(s) => {
                        backoff.reset();
                        let local = s.local_addr().unwrap_or(bind_addr);
                        self.set_local_addr(local);
                        if let Some(tx) = addr_sender.take() {
                            let _ = tx.send(Ok(local));
                        }
                        Arc::new(s)
                    }
                    Err(e) => {
                        if let Some(tx) = addr_sender.take() {
                            let _ = tx.send(Err(e));
                            return;
                        }
                        let delay = backoff.next_delay().unwrap_or(Duration::from_secs(15));
                        warn!("HQFBP UDP bind {bind_addr} failed: {e}; retrying in {delay:?}");
                        self.update_telemetry(|st| {
                            st.transport_connected = false;
                            st.last_error = Some(e.to_string());
                        });
                        let sleep = tokio::time::sleep(delay);
                        tokio::pin!(sleep);
                        loop {
                            tokio::select! {
                                () = &mut sleep => break,
                                cmd = self.cmd_rx.recv() => {
                                    let Some(cmd) = cmd else { return; };
                                    match cmd {
                                        DriverCommand::Shutdown => return,
                                        DriverCommand::Pause { reply_tx } => {
                                            backoff.reset();
                                            self.handle_pause(reply_tx).await;
                                            break;
                                        }
                                        DriverCommand::Resume { reply_tx } => {
                                            backoff.reset();
                                            self.handle_resume(reply_tx);
                                            break;
                                        }
                                        DriverCommand::StartContact { reply_tx, .. } => {
                                            let err = if self.paused {
                                                Error::Paused
                                            } else {
                                                Error::Io(std::io::Error::new(
                                                    std::io::ErrorKind::NotConnected,
                                                    "UDP bind pending retry",
                                                ))
                                            };
                                            let _ = reply_tx.send(Err(err));
                                        }
                                        DriverCommand::EndContact { callsign, reply_tx } => {
                                            backoff.reset();
                                            self.deactivate_contact(&callsign).await;
                                            let _ = reply_tx.send(Ok(()));
                                            if self.is_dormant() {
                                                break;
                                            }
                                        }
                                        DriverCommand::Forward { reply_tx, .. } => {
                                            let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                                        }
                                        other => self.handle_control_command(other).await,
                                    }
                                }
                            }
                        }
                        continue 'udp_lifecycle;
                    }
                }
            };

            info!(
                "HQFBP CLA listening on UDP {}",
                socket.local_addr().unwrap_or(bind_addr)
            );
            self.update_telemetry(|st| {
                st.transport_connected = true;
                st.last_error = None;
            });

            loop {
                tokio::select! {
                    _ = sweep_timer.tick() => {
                        self.rx_manager.sweep_expired(self.config.session_ttl);
                    }
                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src_addr)) => {
                                let packet = &buf[..n];
                                self.handle_incoming_packet(packet, Some(src_addr)).await;
                            }
                            Err(e) => {
                                error!("HQFBP UDP recv error: {e}");
                            }
                        }
                    }
                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else { return; };
                        match cmd {
                            DriverCommand::Shutdown => return,
                            DriverCommand::Pause { reply_tx } => {
                                backoff.reset();
                                self.handle_pause(reply_tx).await;
                                continue 'udp_lifecycle;
                            }
                            DriverCommand::Resume { reply_tx } => {
                                backoff.reset();
                                self.handle_resume(reply_tx);
                            }
                            DriverCommand::StartContact { callsign, node_id, reply_tx } => {
                                if self.paused {
                                    let _ = reply_tx.send(Err(Error::Paused));
                                } else {
                                    self.activate_contact(&callsign, node_id).await;
                                    let _ = reply_tx.send(Ok(()));
                                }
                            }
                            DriverCommand::EndContact { callsign, reply_tx } => {
                                backoff.reset();
                                self.deactivate_contact(&callsign).await;
                                let _ = reply_tx.send(Ok(()));
                                if self.is_dormant() {
                                    continue 'udp_lifecycle;
                                }
                            }
                            DriverCommand::Forward { bundle_id: _, dst_callsign, encodings, data, reply_tx } => {
                                if self.is_dormant() || self.paused_atomic.load(Ordering::SeqCst) {
                                    let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                                    continue;
                                }
                                let target_addr = dst_callsign.as_ref()
                                    .and_then(|c| self.callsign_to_addr.get(c).copied())
                                    .or(default_peer);

                                let outcome = self.transmit_bundle_udp(&socket, target_addr, dst_callsign, encodings, &data).await;
                                let _ = reply_tx.send(outcome);
                            }
                            other => {
                                self.handle_control_command(other).await;
                                if self.is_dormant() {
                                    continue 'udp_lifecycle;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn transmit_bundle_udp(
        &mut self,
        socket: &UdpSocket,
        target_addr: Option<SocketAddr>,
        dst_callsign: Option<String>,
        encodings: Vec<ContentEncoding>,
        data: &[u8],
    ) -> Result<ForwardBundleResult> {
        let Some(addr) = target_addr else {
            return Ok(ForwardBundleResult::NoNeighbour);
        };

        let mut pdu_generator = PDUGenerator::new(
            self.config.callsign.clone(),
            dst_callsign,
            Some(encodings),
            Some(self.config.hailing_encodings.clone()),
            self.next_msg_id,
        );
        self.next_msg_id = self.next_msg_id.wrapping_add(10);

        let pdus = pdu_generator
            .generate(data, None)
            .map_err(|e| Error::Hqfbp(e.to_string()))?;
        for pdu in pdus {
            socket.send_to(&pdu, addr).await?;
        }

        Ok(ForwardBundleResult::Sent)
    }

    async fn handle_incoming_packet(&mut self, packet: &[u8], from: Option<SocketAddr>) {
        if self.is_dormant() {
            debug!("HQFBP driver paused/dormant; dropping incoming packet");
            return;
        }

        let udp_expected_callsign: Option<String> = if let TransportMode::Udp {
            peer_addr, ..
        } = self.config.transport
        {
            match from {
                Some(src_addr) => {
                    if !self.addr_to_callsign.is_empty() {
                        if let Some(expected) = self.addr_to_callsign.get(&src_addr) {
                            Some(expected.clone())
                        } else if self.config.allow_unauthenticated_udp {
                            None
                        } else {
                            warn!(
                                from = %src_addr,
                                "Dropping inbound HQFBP UDP datagram from unconfigured peer address (set allow_unauthenticated_udp or --allow-unauthenticated-udp to permit unknown peers)"
                            );
                            return;
                        }
                    } else if !self.config.allow_unauthenticated_udp
                        && !src_addr.ip().is_loopback()
                        && peer_addr != Some(src_addr)
                    {
                        warn!(
                            from = %src_addr,
                            "Dropping inbound HQFBP UDP datagram from non-loopback unknown peer (configure peer address or pass --allow-unauthenticated-udp)"
                        );
                        return;
                    } else {
                        None
                    }
                }
                None if !self.addr_to_callsign.is_empty()
                    && !self.config.allow_unauthenticated_udp =>
                {
                    warn!(
                        "Dropping inbound HQFBP UDP datagram with missing source address while peer address filtering is active"
                    );
                    return;
                }
                None => None,
            }
        } else {
            None
        };

        // If the packet is a KISS frame (starts with FEND 0xC0), unwrap it
        let pdu_data = if packet.first().copied() == Some(FEND) {
            let mut decoder = KissDecoder::new();
            let mut decoded = None;
            for &b in packet {
                if let Some(frame) = decoder.process_byte(b)
                    && !frame.is_empty()
                    && (frame[0] & 0x0F == 0x00)
                {
                    decoded = Some(frame[1..].to_vec());
                    break;
                }
            }
            decoded.unwrap_or_else(|| packet.to_vec())
        } else {
            packet.to_vec()
        };

        if let Some(ref expected) = udp_expected_callsign
            && !self.config.allow_unauthenticated_udp
            && let Ok((h, _)) = hqfbp_rs::unpack(Bytes::copy_from_slice(&pdu_data))
            && let Some(ref claimed) = h.src_callsign
            && !claimed.eq_ignore_ascii_case(expected)
        {
            warn!(
                from = ?from,
                expected = %expected,
                claimed = %claimed,
                "Dropping inbound HQFBP UDP PDU with mismatched src_callsign"
            );
            return;
        }

        if let Err(e) = self.rx_manager.process_pdu(&pdu_data) {
            warn!("HQFBP drop incoming PDU: {e}");
            return;
        }

        let completed = self.rx_manager.drain_completed_messages();
        for msg in completed {
            if let Some(ref expected) = udp_expected_callsign
                && !self.config.allow_unauthenticated_udp
                && !msg
                    .src_callsign
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(expected))
            {
                warn!(
                    from = ?from,
                    expected = %expected,
                    claimed = ?msg.src_callsign,
                    "Dropping reassembled HQFBP UDP bundle with missing or mismatched src_callsign"
                );
                continue;
            }
            debug!(
                "Reassembled HQFBP bundle ({} bytes) from sender {:?}",
                msg.payload.len(),
                msg.src_callsign
            );
            let peer_addr = msg.src_callsign.as_deref().map(callsign_to_cla_address);
            let peer_node = msg
                .src_callsign
                .as_deref()
                .and_then(|c| self.callsign_to_node.get(c));
            let mut bundle_stream = msg.payload;
            match self
                .sink
                .dispatch(peer_node, peer_addr.as_ref(), &mut bundle_stream)
                .await
            {
                Ok(Acceptance::Accepted) => {}
                Ok(Acceptance::Refused) => {
                    warn!("HQFBP bundle from {:?} refused by BPA", msg.src_callsign);
                }
                Err(err) => {
                    error!("Dispatch to BPA failed: {err}");
                }
            }
        }
    }

    async fn run_kiss_tcp(&mut self, args: KissTcpArgs, _tasks: Arc<TaskPool>) {
        let KissTcpArgs {
            server_addr,
            bind_addr,
            port,
            params,
            reconnect_initial,
            reconnect_max,
            rate_limit,
            burst_capacity,
            hardware_profile,
            addr_tx,
        } = args;
        let mut backoff = dtnpm_core::backoff::ExponentialBackoff::new(
            dtnpm_core::backoff::BackoffConfig::with_bounds(reconnect_initial, reconnect_max, None),
        );
        let mut addr_sender = Some(addr_tx);
        let mut pending_stream: Option<TcpStream> = None;
        let mut sweep_timer = interval(self.config.sweep_interval);

        'reconnect: loop {
            while self.is_dormant() {
                if let Some(tx) = addr_sender.take() {
                    let placeholder =
                        bind_addr.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
                    self.set_local_addr(placeholder);
                    let _ = tx.send(Ok(placeholder));
                }
                self.update_telemetry(|st| {
                    st.transport_connected = false;
                    st.ptt_tx = false;
                    st.fec_burst = None;
                });
                match self.cmd_rx.recv().await {
                    Some(DriverCommand::Shutdown) | None => return,
                    Some(DriverCommand::Pause { reply_tx }) => {
                        backoff.reset();
                        self.handle_pause(reply_tx).await;
                    }
                    Some(DriverCommand::Resume { reply_tx }) => {
                        backoff.reset();
                        self.handle_resume(reply_tx);
                    }
                    Some(DriverCommand::Forward { reply_tx, .. }) => {
                        let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                    }
                    Some(DriverCommand::StartContact {
                        callsign,
                        node_id,
                        reply_tx,
                    }) => {
                        if self.paused {
                            let _ = reply_tx.send(Err(Error::Paused));
                            continue;
                        }
                        info!("Opening KISS TCP contact with {callsign} via {server_addr}...");
                        match self.connect_kiss_tcp_once(server_addr, bind_addr).await {
                            Ok(mut stream) => {
                                info!("Connected to KISS TCP server {server_addr}");
                                backoff.reset();
                                if let Ok(local) = stream.local_addr() {
                                    self.set_local_addr(local);
                                }
                                send_kiss_init_params(&mut stream, port, params).await;
                                self.update_telemetry(|st| {
                                    st.transport_connected = true;
                                    st.last_error = None;
                                });
                                self.activate_contact(&callsign, node_id).await;
                                pending_stream = Some(stream);
                                let _ = reply_tx.send(Ok(()));
                            }
                            Err(e) => {
                                warn!("Failed to connect to KISS TCP {server_addr}: {e}");
                                self.update_telemetry(|st| {
                                    st.transport_connected = false;
                                    st.last_error = Some(e.to_string());
                                });
                                let _ = reply_tx.send(Err(e));
                            }
                        }
                    }
                    Some(DriverCommand::EndContact { callsign, reply_tx }) => {
                        backoff.reset();
                        self.deactivate_contact(&callsign).await;
                        let _ = reply_tx.send(Ok(()));
                    }
                    Some(other) => self.handle_control_command(other).await,
                }
            }

            let stream = if let Some(s) = pending_stream.take() {
                if let Some(tx) = addr_sender.take() {
                    let _ = tx.send(s.local_addr());
                }
                s
            } else {
                let socket_res = if server_addr.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                };

                let Ok(socket) = socket_res else {
                    if let Some(tx) = addr_sender.take() {
                        let _ = tx.send(Err(std::io::Error::other("failed to create TCP socket")));
                    }
                    return;
                };

                if let Some(bind) = bind_addr {
                    let _ = socket.bind(bind);
                }

                info!("Connecting to KISS TCP server at {server_addr}...");
                let mut stream = match socket.connect(server_addr).await {
                    Ok(s) => {
                        info!("Connected to KISS TCP server {server_addr}");
                        backoff.reset();
                        if let Ok(local) = s.local_addr() {
                            self.set_local_addr(local);
                        }
                        self.update_telemetry(|st| {
                            st.transport_connected = true;
                            st.last_error = None;
                        });
                        if let Some(tx) = addr_sender.take() {
                            let _ = tx.send(s.local_addr());
                        }
                        s
                    }
                    Err(e) => {
                        let delay = backoff.next_delay().unwrap_or(reconnect_max);
                        warn!(
                            "Failed to connect to KISS TCP {server_addr}: {e}; retrying in {delay:?}"
                        );
                        self.update_telemetry(|st| {
                            st.transport_connected = false;
                            st.last_error = Some(e.to_string());
                        });
                        if let Some(tx) = addr_sender.take() {
                            let placeholder =
                                bind_addr.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
                            self.set_local_addr(placeholder);
                            let _ = tx.send(Ok(placeholder));
                        }
                        let sleep = tokio::time::sleep(delay);
                        tokio::pin!(sleep);
                        loop {
                            tokio::select! {
                                () = &mut sleep => break,
                                _ = sweep_timer.tick() => {
                                    self.rx_manager.sweep_expired(self.config.session_ttl);
                                }
                                cmd = self.cmd_rx.recv() => {
                                    let Some(cmd) = cmd else { return; };
                                    match cmd {
                                        DriverCommand::Shutdown => return,
                                        DriverCommand::Pause { reply_tx } => {
                                            backoff.reset();
                                            self.handle_pause(reply_tx).await;
                                            break;
                                        }
                                        DriverCommand::Resume { reply_tx } => {
                                            backoff.reset();
                                            self.handle_resume(reply_tx);
                                            break;
                                        }
                                        DriverCommand::StartContact { reply_tx, .. } => {
                                            let err = if self.paused {
                                                Error::Paused
                                            } else {
                                                Error::Io(std::io::Error::new(
                                                    std::io::ErrorKind::NotConnected,
                                                    "KISS TCP connection pending reconnect",
                                                ))
                                            };
                                            let _ = reply_tx.send(Err(err));
                                        }
                                        DriverCommand::EndContact { callsign, reply_tx } => {
                                            backoff.reset();
                                            self.deactivate_contact(&callsign).await;
                                            let _ = reply_tx.send(Ok(()));
                                            if self.is_dormant() {
                                                break;
                                            }
                                        }
                                        DriverCommand::Forward { reply_tx, .. } => {
                                            let _ = reply_tx.send(Err(Error::Io(std::io::Error::new(
                                                std::io::ErrorKind::NotConnected,
                                                "KISS TCP connection pending reconnect",
                                            ))));
                                        }
                                        other => self.handle_control_command(other).await,
                                    }
                                }
                            }
                        }
                        continue 'reconnect;
                    }
                };

                // Send initial KISS parameter frames if configured
                send_kiss_init_params(&mut stream, port, params).await;
                stream
            };

            let (mut reader, mut writer) = stream.into_split();
            let mut kiss_decoder = KissDecoder::new();
            let mut read_buf = [0u8; 4096];
            let mut leaky_bucket = rate_limit.map(|rate| LeakyBucket::new(rate, burst_capacity));

            let exit = loop {
                tokio::select! {
                    _ = sweep_timer.tick() => {
                        self.rx_manager.sweep_expired(self.config.session_ttl);
                    }
                    read_res = reader.read(&mut read_buf) => {
                        match read_res {
                            Ok(0) => {
                                warn!("KISS TCP stream closed by remote; reconnecting");
                                self.update_telemetry(|st| {
                                    st.transport_connected = false;
                                    st.ptt_tx = false;
                                });
                                break TcpLoopExit::Reconnect;
                            }
                            Ok(n) => {
                                for &byte in &read_buf[..n] {
                                    if let Some(frame) = kiss_decoder.process_byte(byte)
                                        && !frame.is_empty()
                                    {
                                        let cmd_nibble = frame[0] & 0x0F;
                                        if cmd_nibble == 0x00 {
                                            let pdu = &frame[1..];
                                            if !self.is_dormant() {
                                                self.update_telemetry(|st| {
                                                    st.transport_connected = true;
                                                    st.rx_frames = st.rx_frames.saturating_add(1);
                                                });
                                                self.handle_incoming_packet(pdu, Some(server_addr)).await;
                                            }
                                        } else if cmd_nibble == 0x06 {
                                            let decoded = dtnpm_core::kiss_hw::decode_hardware_payload(
                                                hardware_profile,
                                                &frame[1..],
                                            );
                                            self.update_telemetry(|st| {
                                                st.transport_connected = true;
                                                st.kiss_hw.apply_decoded(
                                                    decoded,
                                                    dtnpm_core::cla_supervisor::now_epoch_ms(),
                                                );
                                            });
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("KISS TCP read error: {e}; reconnecting");
                                self.update_telemetry(|st| {
                                    st.transport_connected = false;
                                    st.ptt_tx = false;
                                });
                                break TcpLoopExit::Reconnect;
                            }
                        }
                    }
                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break TcpLoopExit::Shutdown; };
                        match cmd {
                            DriverCommand::Shutdown => break TcpLoopExit::Shutdown,
                            DriverCommand::Pause { reply_tx } => {
                                backoff.reset();
                                self.handle_pause(reply_tx).await;
                                break TcpLoopExit::Dormant;
                            }
                            DriverCommand::Resume { reply_tx } => {
                                backoff.reset();
                                self.handle_resume(reply_tx);
                            }
                            DriverCommand::StartContact { callsign, node_id, reply_tx } => {
                                if self.paused {
                                    let _ = reply_tx.send(Err(Error::Paused));
                                } else {
                                    self.activate_contact(&callsign, node_id).await;
                                    let _ = reply_tx.send(Ok(()));
                                }
                            }
                            DriverCommand::EndContact { callsign, reply_tx } => {
                                backoff.reset();
                                self.deactivate_contact(&callsign).await;
                                let _ = reply_tx.send(Ok(()));
                                if self.is_dormant() {
                                    break TcpLoopExit::Dormant;
                                }
                            }
                            DriverCommand::ApplyKissHardware { req, reply_tx } => {
                                let res = match dtnpm_core::kiss_hw::build_kiss_hardware_frames(port, &req) {
                                    Ok(bytes) => match writer.write_all(&bytes).await {
                                        Ok(()) => {
                                            let _ = writer.flush().await;
                                            Ok(())
                                        }
                                        Err(e) => Err(format!("KISS TCP write error: {e}")),
                                    },
                                    Err(e) => Err(e),
                                };
                                let _ = reply_tx.send(res);
                            }
                            DriverCommand::Forward { bundle_id: _, dst_callsign, encodings, data, reply_tx } => {
                                let res = self
                                    .transmit_kiss_burst(
                                        &mut writer,
                                        port,
                                        dst_callsign,
                                        encodings,
                                        &data,
                                        &mut leaky_bucket,
                                        false,
                                    )
                                    .await;
                                let _ = reply_tx.send(res);
                            }
                            other => {
                                self.handle_control_command(other).await;
                                if self.is_dormant() {
                                    break TcpLoopExit::Dormant;
                                }
                            }
                        }
                    }
                }
            };

            match exit {
                TcpLoopExit::Shutdown => return,
                TcpLoopExit::Dormant | TcpLoopExit::Reconnect => continue 'reconnect,
            }
        }
    }

    #[cfg(feature = "serial")]
    #[allow(clippy::too_many_arguments)]
    async fn run_kiss_serial(
        &mut self,
        path: String,
        baud_rate: u32,
        port: u8,
        params: (Option<u8>, Option<u8>, Option<u8>, Option<u8>),
        rate_limit: Option<u64>,
        burst_capacity: usize,
        hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        tasks: Arc<TaskPool>,
    ) {
        use tokio_serial::SerialPortBuilderExt;

        let dummy_addr: SocketAddr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        self.set_local_addr(dummy_addr);
        let _ = addr_tx.send(Ok(dummy_addr));

        let cancel = tasks.cancel_token().clone();
        let mut backoff = dtnpm_core::backoff::ExponentialBackoff::new(
            dtnpm_core::backoff::BackoffConfig::with_bounds(
                Duration::from_secs(1),
                Duration::from_secs(15),
                None,
            ),
        );
        let mut pending_port: Option<tokio_serial::SerialStream> = None;
        let mut leaky_bucket = rate_limit.map(|rate| LeakyBucket::new(rate, burst_capacity));

        'serial_reconnect: loop {
            if cancel.is_cancelled() {
                break;
            }
            while self.is_dormant() {
                self.update_telemetry(|st| {
                    st.transport_connected = false;
                    st.ptt_tx = false;
                    st.fec_burst = None;
                });
                tokio::select! {
                    _ = cancel.cancelled() => break 'serial_reconnect,
                    cmd = self.cmd_rx.recv() => {
                        match cmd {
                            Some(DriverCommand::Shutdown) | None => break 'serial_reconnect,
                            Some(DriverCommand::Pause { reply_tx }) => {
                                backoff.reset();
                                self.handle_pause(reply_tx).await;
                            }
                            Some(DriverCommand::Resume { reply_tx }) => {
                                backoff.reset();
                                self.handle_resume(reply_tx);
                            }
                            Some(DriverCommand::Forward { reply_tx, .. }) => {
                                let _ = reply_tx.send(Ok(ForwardBundleResult::NoNeighbour));
                            }
                            Some(DriverCommand::StartContact {
                                callsign,
                                node_id,
                                reply_tx,
                            }) => {
                                if self.paused {
                                    let _ = reply_tx.send(Err(Error::Paused));
                                    continue;
                                }
                                match tokio_serial::new(&path, baud_rate).open_native_async() {
                                    Ok(mut s) => {
                                        backoff.reset();
                                        info!("Opened KISS serial port {path} at {baud_rate} baud");
                                        send_kiss_init_params(&mut s, port, params).await;
                                        self.update_telemetry(|st| {
                                            st.transport_connected = true;
                                            st.last_error = None;
                                        });
                                        self.activate_contact(&callsign, node_id).await;
                                        pending_port = Some(s);
                                        let _ = reply_tx.send(Ok(()));
                                    }
                                    Err(e) => {
                                        let msg = format!("Serial error: {e}");
                                        warn!("KISS serial open {path} failed: {e}");
                                        self.update_telemetry(|st| {
                                            st.transport_connected = false;
                                            st.ptt_tx = false;
                                            st.fec_burst = None;
                                            st.last_error = Some(msg.clone());
                                        });
                                        let _ = reply_tx.send(Err(Error::Serial(msg)));
                                    }
                                }
                            }
                            Some(DriverCommand::EndContact { callsign, reply_tx }) => {
                                backoff.reset();
                                self.deactivate_contact(&callsign).await;
                                let _ = reply_tx.send(Ok(()));
                            }
                            Some(other) => self.handle_control_command(other).await,
                        }
                    }
                }
            }

            let port_stream = if let Some(s) = pending_port.take() {
                s
            } else {
                let mut port_stream = match tokio_serial::new(&path, baud_rate).open_native_async()
                {
                    Ok(s) => {
                        backoff.reset();
                        s
                    }
                    Err(e) => {
                        let delay = backoff.next_delay().unwrap_or(Duration::from_secs(15));
                        warn!(
                            "KISS serial open {} failed: {e}; retrying in {:?}",
                            path, delay
                        );
                        self.update_telemetry(|st| {
                            st.transport_connected = false;
                            st.ptt_tx = false;
                            st.fec_burst = None;
                            st.last_error = Some(format!("Serial error: {e}"));
                        });
                        let sleep = tokio::time::sleep(delay);
                        tokio::pin!(sleep);
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => break 'serial_reconnect,
                                () = &mut sleep => break,
                                cmd = self.cmd_rx.recv() => {
                                    let Some(cmd) = cmd else { break 'serial_reconnect; };
                                    match cmd {
                                        DriverCommand::Shutdown => break 'serial_reconnect,
                                        DriverCommand::Pause { reply_tx } => {
                                            backoff.reset();
                                            self.handle_pause(reply_tx).await;
                                            break;
                                        }
                                        DriverCommand::Resume { reply_tx } => {
                                            backoff.reset();
                                            self.handle_resume(reply_tx);
                                            break;
                                        }
                                        DriverCommand::StartContact { reply_tx, .. } => {
                                            let err = if self.paused {
                                                Error::Paused
                                            } else {
                                                Error::Serial(
                                                    "KISS serial connection pending reconnect"
                                                        .to_string(),
                                                )
                                            };
                                            let _ = reply_tx.send(Err(err));
                                        }
                                        DriverCommand::EndContact { callsign, reply_tx } => {
                                            backoff.reset();
                                            self.deactivate_contact(&callsign).await;
                                            let _ = reply_tx.send(Ok(()));
                                            if self.is_dormant() {
                                                break;
                                            }
                                        }
                                        DriverCommand::Forward { reply_tx, .. } => {
                                            let _ = reply_tx.send(Err(Error::Io(std::io::Error::new(
                                                std::io::ErrorKind::NotConnected,
                                                "KISS serial connection pending reconnect",
                                            ))));
                                        }
                                        other => self.handle_control_command(other).await,
                                    }
                                }
                            }
                        }
                        continue;
                    }
                };

                info!("Opened KISS serial port {} at {} baud", path, baud_rate);
                self.update_telemetry(|st| {
                    st.transport_connected = true;
                    st.last_error = None;
                });

                // Send initial KISS parameter frames
                send_kiss_init_params(&mut port_stream, port, params).await;
                port_stream
            };

            let (mut reader, mut writer) = tokio::io::split(port_stream);
            let mut kiss_decoder = KissDecoder::new();
            let mut read_buf = [0u8; 1024];
            let mut sweep_timer = interval(self.config.sweep_interval);

            let exit = loop {
                tokio::select! {
                    _ = cancel.cancelled() => break SerialLoopExit::Shutdown,
                    _ = sweep_timer.tick() => {
                        self.rx_manager.sweep_expired(self.config.session_ttl);
                    }
                    read_res = reader.read(&mut read_buf) => {
                        match read_res {
                            Ok(0) => break SerialLoopExit::Disconnected("Serial port closed (EOF)".to_string()),
                            Ok(n) => {
                                for &byte in &read_buf[..n] {
                                    if let Some(frame) = kiss_decoder.process_byte(byte)
                                        && !frame.is_empty()
                                    {
                                        let cmd_nibble = frame[0] & 0x0F;
                                        if cmd_nibble == 0x00 {
                                            let pdu = &frame[1..];
                                            if !self.is_dormant() {
                                                self.update_telemetry(|st| {
                                                    st.transport_connected = true;
                                                    st.rx_frames = st.rx_frames.saturating_add(1);
                                                });
                                                self.handle_incoming_packet(pdu, None).await;
                                            }
                                        } else if cmd_nibble == 0x06 {
                                            let decoded = dtnpm_core::kiss_hw::decode_hardware_payload(
                                                hardware_profile,
                                                &frame[1..],
                                            );
                                            self.update_telemetry(|st| {
                                                st.transport_connected = true;
                                                st.kiss_hw.apply_decoded(
                                                    decoded,
                                                    dtnpm_core::cla_supervisor::now_epoch_ms(),
                                                );
                                            });
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                error!("Serial read error: {e}");
                                break SerialLoopExit::Disconnected(format!("Serial read error: {e}"));
                            }
                        }
                    }
                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break SerialLoopExit::Shutdown; };
                        match cmd {
                            DriverCommand::Shutdown => break SerialLoopExit::Shutdown,
                            DriverCommand::Pause { reply_tx } => {
                                backoff.reset();
                                self.handle_pause(reply_tx).await;
                                break SerialLoopExit::Dormant;
                            }
                            DriverCommand::Resume { reply_tx } => {
                                backoff.reset();
                                self.handle_resume(reply_tx);
                            }
                            DriverCommand::StartContact { callsign, node_id, reply_tx } => {
                                if self.paused {
                                    let _ = reply_tx.send(Err(Error::Paused));
                                } else {
                                    self.activate_contact(&callsign, node_id).await;
                                    let _ = reply_tx.send(Ok(()));
                                }
                            }
                            DriverCommand::EndContact { callsign, reply_tx } => {
                                backoff.reset();
                                self.deactivate_contact(&callsign).await;
                                let _ = reply_tx.send(Ok(()));
                                if self.is_dormant() {
                                    break SerialLoopExit::Dormant;
                                }
                            }
                            DriverCommand::ApplyKissHardware { req, reply_tx } => {
                                let res = match dtnpm_core::kiss_hw::build_kiss_hardware_frames(port, &req) {
                                    Ok(bytes) => match writer.write_all(&bytes).await {
                                        Ok(()) => {
                                            let _ = writer.flush().await;
                                            Ok(())
                                        }
                                        Err(e) => Err(format!("Serial write error: {e}")),
                                    },
                                    Err(e) => Err(e),
                                };
                                let _ = reply_tx.send(res);
                            }
                            DriverCommand::Forward { bundle_id: _, dst_callsign, encodings, data, reply_tx } => {
                                let res = self
                                    .transmit_kiss_burst(
                                        &mut writer,
                                        port,
                                        dst_callsign,
                                        encodings,
                                        &data,
                                        &mut leaky_bucket,
                                        true,
                                    )
                                    .await;
                                let _ = reply_tx.send(res);
                            }
                            other => {
                                self.handle_control_command(other).await;
                                if self.is_dormant() {
                                    break SerialLoopExit::Dormant;
                                }
                            }
                        }
                    }
                }
            };

            let disconnect_reason = match exit {
                SerialLoopExit::Shutdown => break 'serial_reconnect,
                SerialLoopExit::Dormant => continue 'serial_reconnect,
                SerialLoopExit::Disconnected(reason) => reason,
            };

            self.update_telemetry(|st| {
                st.transport_connected = false;
                st.ptt_tx = false;
                st.fec_burst = None;
                st.last_error = Some(disconnect_reason);
            });
            let delay = backoff.next_delay().unwrap_or(Duration::from_secs(15));
            let sleep = tokio::time::sleep(delay);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break 'serial_reconnect,
                    () = &mut sleep => break,
                    cmd = self.cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break 'serial_reconnect; };
                        match cmd {
                            DriverCommand::Shutdown => break 'serial_reconnect,
                            DriverCommand::Pause { reply_tx } => {
                                backoff.reset();
                                self.handle_pause(reply_tx).await;
                                break;
                            }
                            DriverCommand::Resume { reply_tx } => {
                                backoff.reset();
                                self.handle_resume(reply_tx);
                                break;
                            }
                            DriverCommand::StartContact { reply_tx, .. } => {
                                let err = if self.paused {
                                    Error::Paused
                                } else {
                                    Error::Serial(
                                        "KISS serial connection pending reconnect".to_string(),
                                    )
                                };
                                let _ = reply_tx.send(Err(err));
                            }
                            DriverCommand::EndContact { callsign, reply_tx } => {
                                backoff.reset();
                                self.deactivate_contact(&callsign).await;
                                let _ = reply_tx.send(Ok(()));
                                if self.is_dormant() {
                                    break;
                                }
                            }
                            DriverCommand::Forward { reply_tx, .. } => {
                                let _ = reply_tx.send(Err(Error::Io(std::io::Error::new(
                                    std::io::ErrorKind::NotConnected,
                                    "KISS serial connection pending reconnect",
                                ))));
                            }
                            other => self.handle_control_command(other).await,
                        }
                    }
                }
            }
        }
    }

    #[cfg(not(feature = "serial"))]
    #[allow(clippy::too_many_arguments)]
    async fn run_kiss_serial(
        &mut self,
        _path: String,
        _baud_rate: u32,
        _port: u8,
        _params: (Option<u8>, Option<u8>, Option<u8>, Option<u8>),
        _rate_limit: Option<u64>,
        _burst_capacity: usize,
        _hardware_profile: dtnpm_core::kiss_hw::KissHardwareProfile,
        addr_tx: oneshot::Sender<std::io::Result<SocketAddr>>,
        _tasks: Arc<TaskPool>,
    ) {
        let _ = addr_tx.send(Err(std::io::Error::other(
            "serial transport requested but 'serial' feature is disabled in this build",
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_kiss_param_frame_escapes_special_bytes() {
        for (port, cmd, val) in [
            (0, 1, 0x10),
            (0, 1, FEND),
            (0, 2, FESC),
            (12, 0, FEND), // command byte 0xC0 itself equals FEND
            (13, 11, FESC),
        ] {
            let frame = make_kiss_param_frame(port, cmd, val);
            assert_eq!(frame.first().copied(), Some(FEND));
            assert_eq!(frame.last().copied(), Some(FEND));

            let mut decoder = KissDecoder::new();
            let mut decoded = None;
            for byte in frame {
                if let Some(out) = decoder.process_byte(byte) {
                    decoded = Some(out);
                }
            }
            let expected_cmd = (port << 4) | (cmd & 0x0F);
            assert_eq!(decoded, Some(vec![expected_cmd, val]));
        }
    }

    #[tokio::test]
    async fn test_hqfbp_paused_driver_drops_inbound_packet() {
        struct CountingSink(Arc<std::sync::atomic::AtomicUsize>);
        #[hardy_bpa::async_trait]
        impl Sink for CountingSink {
            async fn unregister(&self) {}
            async fn dispatch(
                &self,
                _peer_node: Option<&NodeId>,
                _peer_addr: Option<&hardy_bpa::cla::ClaAddress>,
                _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment>,
            ) -> hardy_bpa::cla::Result<Acceptance> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Acceptance::Accepted)
            }
            async fn add_peer(
                &self,
                _cla_addr: hardy_bpa::cla::ClaAddress,
                _node_ids: &[NodeId],
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn remove_peer(
                &self,
                _cla_addr: &hardy_bpa::cla::ClaAddress,
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn transfer_outcome(
                &self,
                _bundle_id: &Id,
                _outcome: hardy_bpa::cla::TransferOutcome,
            ) -> hardy_bpa::cla::Result<()> {
                Ok(())
            }
        }

        let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        let (tel_tx, _) = watch::channel(HqfbpDriverSnapshot::default());
        let cfg = Config {
            callsign: Some("STATA".to_string()),
            ..Default::default()
        };
        let mut driver = Driver {
            config: cfg,
            sink: Arc::new(CountingSink(dispatches.clone())),
            cmd_rx,
            abort_notify: Arc::new(tokio::sync::Notify::new()),
            abort_flag: Arc::new(AtomicBool::new(false)),
            paused_atomic: Arc::new(AtomicBool::new(true)),
            active_contact_count: Arc::new(AtomicUsize::new(0)),
            local_addr: Arc::new(std::sync::RwLock::new(SocketAddr::from((
                [127, 0, 0, 1],
                0,
            )))),
            telemetry_tx: tel_tx,
            rx_manager: RxSessionManager::new(16, 1024 * 1024, Duration::from_secs(60)),
            next_msg_id: 1,
            callsign_to_addr: HashMap::new(),
            addr_to_callsign: HashMap::new(),
            callsign_to_node: HashMap::new(),
            paused: true,
            contact_gated: false,
            active_contacts: HashMap::new(),
        };
        driver
            .handle_incoming_packet(b"\xc0\x00hello\xc0", None)
            .await;
        assert_eq!(dispatches.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_hqfbp_dormant_udp_defers_bind_and_rejects_forward_until_resumed() {
        struct NoopSink;
        #[hardy_bpa::async_trait]
        impl Sink for NoopSink {
            async fn unregister(&self) {}
            async fn dispatch(
                &self,
                _peer_node: Option<&NodeId>,
                _peer_addr: Option<&hardy_bpa::cla::ClaAddress>,
                _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment>,
            ) -> hardy_bpa::cla::Result<Acceptance> {
                Ok(Acceptance::Accepted)
            }
            async fn add_peer(
                &self,
                _cla_addr: hardy_bpa::cla::ClaAddress,
                _node_ids: &[NodeId],
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn remove_peer(
                &self,
                _cla_addr: &hardy_bpa::cla::ClaAddress,
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn transfer_outcome(
                &self,
                _bundle_id: &Id,
                _outcome: hardy_bpa::cla::TransferOutcome,
            ) -> hardy_bpa::cla::Result<()> {
                Ok(())
            }
        }

        // Hold a UDP port to prove dormant mode does not bind while paused.
        let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = occupied.local_addr().unwrap();

        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let (tel_tx, _) = watch::channel(HqfbpDriverSnapshot::default());
        let mut driver = Driver {
            config: Config {
                callsign: Some("STATA".to_string()),
                ..Default::default()
            },
            sink: Arc::new(NoopSink),
            cmd_rx,
            abort_notify: Arc::new(tokio::sync::Notify::new()),
            abort_flag: Arc::new(AtomicBool::new(false)),
            paused_atomic: Arc::new(AtomicBool::new(true)),
            active_contact_count: Arc::new(AtomicUsize::new(0)),
            local_addr: Arc::new(std::sync::RwLock::new(bind_addr)),
            telemetry_tx: tel_tx,
            rx_manager: RxSessionManager::new(16, 1024 * 1024, Duration::from_secs(60)),
            next_msg_id: 1,
            callsign_to_addr: HashMap::new(),
            addr_to_callsign: HashMap::new(),
            callsign_to_node: HashMap::new(),
            paused: true,
            contact_gated: false,
            active_contacts: HashMap::new(),
        };

        let (addr_tx, addr_rx) = oneshot::channel();
        let tasks = Arc::new(TaskPool::new());
        let handle = tokio::spawn(async move {
            driver.run_udp(bind_addr, None, addr_tx, tasks).await;
        });

        let reported_addr = addr_rx.await.unwrap().unwrap();
        assert_eq!(reported_addr, bind_addr);

        let (fwd_tx, fwd_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Forward {
                bundle_id: Id::default(),
                dst_callsign: None,
                encodings: vec![],
                data: bytes::Bytes::from_static(b"hello"),
                reply_tx: fwd_tx,
            })
            .await
            .unwrap();
        assert!(matches!(
            fwd_rx.await.unwrap().unwrap(),
            ForwardBundleResult::NoNeighbour
        ));

        // Release the occupied port, resume, and confirm shutdown still works cleanly.
        drop(occupied);
        let (res_tx, res_rx) = oneshot::channel();
        cmd_tx
            .send(DriverCommand::Resume { reply_tx: res_tx })
            .await
            .unwrap();
        res_rx.await.unwrap();

        cmd_tx.send(DriverCommand::Shutdown).await.unwrap();
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_rejects_spoofed_source_addr_and_mismatched_callsign_by_default() {
        struct CountingSink(Arc<std::sync::atomic::AtomicUsize>);
        #[hardy_bpa::async_trait]
        impl Sink for CountingSink {
            async fn unregister(&self) {}
            async fn dispatch(
                &self,
                _peer_node: Option<&NodeId>,
                _peer_addr: Option<&hardy_bpa::cla::ClaAddress>,
                _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::stream::Segment>,
            ) -> hardy_bpa::cla::Result<Acceptance> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Acceptance::Accepted)
            }
            async fn add_peer(
                &self,
                _cla_addr: hardy_bpa::cla::ClaAddress,
                _node_ids: &[NodeId],
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn remove_peer(
                &self,
                _cla_addr: &hardy_bpa::cla::ClaAddress,
            ) -> hardy_bpa::cla::Result<bool> {
                Ok(true)
            }
            async fn transfer_outcome(
                &self,
                _bundle_id: &Id,
                _outcome: hardy_bpa::cla::TransferOutcome,
            ) -> hardy_bpa::cla::Result<()> {
                Ok(())
            }
        }

        let p1: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let p2: SocketAddr = "127.0.0.1:41002".parse().unwrap();

        let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        let (tel_tx, _) = watch::channel(HqfbpDriverSnapshot::default());
        let cfg = Config {
            callsign: Some("STATA".to_string()),
            transport: TransportMode::Udp {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                peer_addr: None,
            },
            ..Default::default()
        };
        let mut callsign_to_addr = HashMap::new();
        let mut addr_to_callsign = HashMap::new();
        callsign_to_addr.insert("F4AAA".to_string(), p1);
        addr_to_callsign.insert(p1, "F4AAA".to_string());

        let mut driver = Driver {
            config: cfg,
            sink: Arc::new(CountingSink(dispatches.clone())),
            cmd_rx,
            abort_notify: Arc::new(tokio::sync::Notify::new()),
            abort_flag: Arc::new(AtomicBool::new(false)),
            paused_atomic: Arc::new(AtomicBool::new(false)),
            active_contact_count: Arc::new(AtomicUsize::new(0)),
            local_addr: Arc::new(std::sync::RwLock::new(SocketAddr::from((
                [127, 0, 0, 1],
                0,
            )))),
            telemetry_tx: tel_tx,
            rx_manager: RxSessionManager::new(16, 1024 * 1024, Duration::from_secs(60)),
            next_msg_id: 1,
            callsign_to_addr,
            addr_to_callsign,
            callsign_to_node: HashMap::new(),
            paused: false,
            contact_gated: false,
            active_contacts: HashMap::new(),
        };

        // 1. Spoofed source port p2 claiming F4AAA must be rejected by default
        let mut spoof_gen = PDUGenerator::new(
            Some("F4AAA".to_string()),
            None,
            Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
            None,
            1,
        );
        let spoof_pdus = spoof_gen.generate(b"spoofed from p2", None).unwrap();
        for pdu in &spoof_pdus {
            driver.handle_incoming_packet(pdu, Some(p2)).await;
        }
        assert_eq!(
            dispatches.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "UDP datagram from unconfigured source p2 claiming F4AAA must be rejected"
        );

        // 2. Registered source p1 claiming mismatched callsign F4BBB must be rejected
        let mut mismatch_gen = PDUGenerator::new(
            Some("F4BBB".to_string()),
            None,
            Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
            None,
            2,
        );
        let mismatch_pdus = mismatch_gen.generate(b"mismatched callsign", None).unwrap();
        for pdu in &mismatch_pdus {
            driver.handle_incoming_packet(pdu, Some(p1)).await;
        }
        assert_eq!(
            dispatches.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "UDP datagram from p1 claiming mismatched callsign F4BBB must be rejected"
        );

        // 3. Legitimate source p1 claiming F4AAA must be accepted
        let mut legit_gen = PDUGenerator::new(
            Some("F4AAA".to_string()),
            None,
            Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
            None,
            3,
        );
        let legit_pdus = legit_gen.generate(b"legitimate from p1", None).unwrap();
        for pdu in &legit_pdus {
            driver.handle_incoming_packet(pdu, Some(p1)).await;
        }
        assert_eq!(dispatches.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 4. When no address-bound peers exist, non-loopback unknown UDP sources are rejected by default
        driver.addr_to_callsign.clear();
        driver.callsign_to_addr.clear();
        let remote_ip: SocketAddr = "192.0.2.10:10042".parse().unwrap();
        let mut remote_gen = PDUGenerator::new(
            Some("F4REM".to_string()),
            None,
            Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
            None,
            4,
        );
        let remote_pdus = remote_gen.generate(b"remote unknown udp", None).unwrap();
        for pdu in &remote_pdus {
            driver.handle_incoming_packet(pdu, Some(remote_ip)).await;
        }
        assert_eq!(
            dispatches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "non-loopback unknown UDP peer must be rejected when allow_unauthenticated_udp=false"
        );

        // 5. Explicit opt-in allow_unauthenticated_udp=true permits unknown/non-loopback UDP peers
        driver.config.allow_unauthenticated_udp = true;
        let mut optin_gen = PDUGenerator::new(
            Some("F4REM".to_string()),
            None,
            Some(vec![ContentEncoding::H, ContentEncoding::Crc32]),
            None,
            5,
        );
        let optin_pdus = optin_gen.generate(b"opt-in remote udp", None).unwrap();
        for pdu in &optin_pdus {
            driver.handle_incoming_packet(pdu, Some(remote_ip)).await;
        }
        assert_eq!(dispatches.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
