//! End-to-end integration tests for the HQFBP Convergence Layer Adapter.

#[test]
fn test_custom_encodings_pipeline() {
    use hqfbp_rs::deframer::Deframer;
    use hqfbp_rs::generator::PDUGenerator;

    let encs = vec![
        ContentEncoding::Gzip,
        ContentEncoding::Chunk(150),
        ContentEncoding::Crc32,
        ContentEncoding::H,
        ContentEncoding::ReedSolomon(255, 233),
    ];

    let mut pdu_gen = PDUGenerator::new(
        Some("STATA".to_string()),
        Some("STATB".to_string()),
        Some(encs.clone()),
        Some(encs.clone()),
        1,
    );

    let payload = b"Hello STATB from STATA via G3RUH Direwolf HQFBP with Leaky Bucket pacing!";
    let pdus = pdu_gen.generate(payload, None).unwrap();
    eprintln!("Generated {} PDUs", pdus.len());

    let mut deframer = Deframer::new();
    deframer.register_peer_encodings("STATA", encs.clone());
    deframer.register_peer_encodings("__hailing__", encs.clone());
    deframer.register_peer_encodings("__default__", encs.clone());

    let mut messages = Vec::new();
    for (i, pdu) in pdus.iter().enumerate() {
        eprintln!("Feeding PDU {} ({} bytes) to deframer...", i, pdu.len());
        deframer.receive_bytes(pdu);
        while let Some(ev) = deframer.next_event() {
            eprintln!("Deframer event: {:?}", ev);
            if let hqfbp_rs::deframer::Event::Message(msg) = ev {
                messages.push(msg);
            }
        }
    }

    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].payload, payload.as_slice());
}

use std::time::Duration;
use std::vec::Vec;

use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use dtnpm_cla_hqfbp_kiss::{
    Config, ContentEncoding, HqfbpCla, TransportMode, callsign_to_cla_address,
};
use hardy_bpa::async_trait;
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ForwardBundleResult, Result as ClaResult, Segment, Sink,
    TransferOutcome,
};
use hardy_bpa::stream::Receiver;
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;

struct MockSink {
    dispatches: mpsc::Sender<(Option<NodeId>, Option<ClaAddress>, Bytes)>,
}

#[async_trait]
impl Sink for MockSink {
    async fn unregister(&self) {}

    async fn dispatch(
        &self,
        peer_node: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<Acceptance> {
        let mut buf = Vec::new();
        while let Ok(segment) = stream.recv().await {
            match segment {
                Segment::Next(b) => buf.extend_from_slice(&b),
                Segment::Final(b) => {
                    buf.extend_from_slice(&b);
                    break;
                }
            }
        }
        let _ = self
            .dispatches
            .send((peer_node.cloned(), peer_addr.cloned(), Bytes::from(buf)))
            .await;
        Ok(Acceptance::Accepted)
    }

    async fn add_peer(&self, _addr: ClaAddress, _nodes: &[NodeId]) -> ClaResult<bool> {
        Ok(true)
    }

    async fn remove_peer(&self, _addr: &ClaAddress) -> ClaResult<bool> {
        Ok(true)
    }

    async fn transfer_outcome(&self, _bundle_id: &Id, _outcome: TransferOutcome) -> ClaResult<()> {
        Ok(())
    }
}

#[tokio::test]
async fn test_hqfbp_cla_udp_loopback_and_dynamic_encoding() {
    let (tx_a, _rx_a) = mpsc::channel(16);
    let (tx_b, mut rx_b) = mpsc::channel(16);

    let sink_a = Box::new(MockSink { dispatches: tx_a });
    let sink_b = Box::new(MockSink { dispatches: tx_b });

    // Station A
    let cfg_a = Config {
        callsign: Some("F4JXQ".to_string()),
        require_callsign: false,
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            peer_addr: None,
        },
        hailing_encodings: vec![ContentEncoding::H, ContentEncoding::Crc32],
        default_bundle_encodings: vec![
            ContentEncoding::Chunk(128),
            ContentEncoding::H,
            ContentEncoding::Crc32,
        ],
        initial_msg_id: 1,
        peers: Vec::new(),
        max_concurrent_senders: 10,
        max_in_flight_bytes: 1024 * 1024,
        session_ttl: Duration::from_secs(60),
        sweep_interval: Duration::from_secs(1),
        grace_period: None,
        ..Config::default()
    };
    let cla_a = HqfbpCla::new(cfg_a);
    cla_a.on_register(sink_a, &[], None).await;
    let addr_a = cla_a.local_addr().await.unwrap();

    // Station B
    let cfg_b = Config {
        callsign: Some("ON4KST".to_string()),
        require_callsign: false,
        transport: TransportMode::Udp {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            peer_addr: Some(addr_a),
        },
        hailing_encodings: vec![ContentEncoding::H, ContentEncoding::Crc32],
        default_bundle_encodings: vec![
            ContentEncoding::Chunk(128),
            ContentEncoding::H,
            ContentEncoding::Crc32,
        ],
        initial_msg_id: 100,
        peers: Vec::new(),
        max_concurrent_senders: 10,
        max_in_flight_bytes: 1024 * 1024,
        session_ttl: Duration::from_secs(60),
        sweep_interval: Duration::from_secs(1),
        grace_period: None,
        ..Config::default()
    };
    let cla_b = HqfbpCla::new(cfg_b);
    cla_b.on_register(sink_b, &[], None).await;
    let addr_b = cla_b.local_addr().await.unwrap();

    // Register station B with Station A
    cla_a
        .register_peer("ON4KST", Some(addr_b), None)
        .await
        .unwrap();

    // 1. Forward bundle from Station A to Station B using default encodings
    let bundle_data = Bytes::from_static(b"BPv7 bundle content payload test number 1");
    let bundle_id = Id::default();
    let dest_addr = callsign_to_cla_address("ON4KST");

    let mut stream = bundle_data.clone();
    let outcome = cla_a
        .forward(
            None,
            &dest_addr,
            &bundle_id,
            bundle_data.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();

    assert!(matches!(outcome, ForwardBundleResult::Sent));

    // Wait for delivery at Station B
    let (_, _, received) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("timed out waiting for bundle")
        .expect("channel not closed");

    assert_eq!(received, bundle_data);

    // 2. Change bundle encodings dynamically on the fly to Reed-Solomon FEC with Chunk(64)
    let new_encodings = vec![
        ContentEncoding::Gzip,
        ContentEncoding::Chunk(64),
        ContentEncoding::H,
        ContentEncoding::ReedSolomon(255, 223),
    ];
    cla_a
        .set_default_bundle_encodings(new_encodings)
        .await
        .unwrap();

    let bundle_data_2 =
        Bytes::from_static(b"Second bundle transmitted with dynamic on-the-fly RS FEC encoding");
    let mut stream_2 = bundle_data_2.clone();
    let outcome_2 = cla_a
        .forward(
            None,
            &dest_addr,
            &bundle_id,
            bundle_data_2.len() as u64,
            &mut stream_2,
        )
        .await
        .unwrap();

    assert!(matches!(outcome_2, ForwardBundleResult::Sent));

    let (_, _, received_2) = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("timed out waiting for second bundle")
        .expect("channel not closed");

    assert_eq!(received_2, bundle_data_2);

    // Clean unregister
    cla_a.unregister().await;
    cla_b.unregister().await;
}

#[tokio::test]
async fn test_hqfbp_cla_kiss_tcp_leaky_bucket_pacing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    let (tx_a, _rx_a) = mpsc::channel(16);
    let sink_a = Box::new(MockSink { dispatches: tx_a });

    // Configure HQFBP CLA with KISS TCP and rate limiting: 2,000 bytes/sec, 500 byte burst capacity
    let cfg = Config {
        callsign: Some("F4JXQ".to_string()),
        require_callsign: false,
        transport: TransportMode::KissTcp {
            server_addr,
            bind_addr: None,
            port: 0,
            tx_delay: None,
            persistence: None,
            slot_time: None,
            tx_tail: None,
            reconnect_initial: Duration::from_millis(100),
            reconnect_max: Duration::from_millis(500),
            rate_limit_bytes_per_sec: Some(2000),
            burst_capacity_bytes: 500,
            hardware_profile: Default::default(),
        },
        hailing_encodings: vec![ContentEncoding::H, ContentEncoding::Crc32],
        default_bundle_encodings: vec![
            ContentEncoding::Chunk(128),
            ContentEncoding::H,
            ContentEncoding::Crc32,
        ],
        initial_msg_id: 1,
        peers: Vec::new(),
        max_concurrent_senders: 10,
        max_in_flight_bytes: 1024 * 1024,
        session_ttl: Duration::from_secs(60),
        sweep_interval: Duration::from_secs(1),
        grace_period: None,
        ..Config::default()
    };

    let cla = HqfbpCla::new(cfg);
    cla.on_register(sink_a, &[], None).await;

    // Accept incoming connection on mock KISS server
    let (mut socket, _) = listener.accept().await.unwrap();

    // Prepare a 1600-byte bundle payload (which generates ~14 frames exceeding the 500-byte burst)
    let payload_data = vec![0x42u8; 1600];
    let bundle_data = Bytes::from(payload_data);
    let mut stream = bundle_data.clone();
    let dest_addr = callsign_to_cla_address("N0CALL");
    let bundle_id = Id::default();

    let start = tokio::time::Instant::now();

    // Spawn server reader to drain bytes from socket concurrently until connection is closed
    let reader_handle = tokio::spawn(async move {
        let mut total_bytes = 0usize;
        let mut buf = [0u8; 512];
        while let Ok(n) = socket.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total_bytes += n;
        }
        total_bytes
    });

    let outcome = cla
        .forward(
            None,
            &dest_addr,
            &bundle_id,
            bundle_data.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();

    assert!(matches!(outcome, ForwardBundleResult::Sent));

    let elapsed = start.elapsed();

    // 1600+ bytes with 500 byte initial burst at 2000 B/s requires at least (1600 - 500) / 2000 = ~550 ms
    assert!(
        elapsed >= Duration::from_millis(500),
        "Paced transfer should take at least 500ms, took {elapsed:?}"
    );

    cla.unregister().await;

    let total_read = tokio::time::timeout(Duration::from_secs(2), reader_handle)
        .await
        .expect("reader timed out")
        .expect("reader failed");

    assert!(
        total_read >= 1600,
        "All generated frame bytes should have been received by the KISS peer, got {total_read}"
    );
}

#[tokio::test]
async fn test_kiss_tcp_retries_initial_connect_until_server_starts() {
    // Allocate a free local port then close it so the initial TCP connect fails cleanly.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = probe.local_addr().unwrap();
    drop(probe);

    let (tx, _rx) = mpsc::channel(16);
    let sink = Box::new(MockSink { dispatches: tx });

    let cfg = Config {
        callsign: Some("F4JXQ".to_string()),
        require_callsign: false,
        transport: TransportMode::KissTcp {
            server_addr,
            bind_addr: None,
            port: 0,
            tx_delay: None,
            persistence: None,
            slot_time: None,
            tx_tail: None,
            reconnect_initial: Duration::from_millis(50),
            reconnect_max: Duration::from_millis(150),
            rate_limit_bytes_per_sec: None,
            burst_capacity_bytes: 2048,
            hardware_profile: Default::default(),
        },
        hailing_encodings: vec![ContentEncoding::H, ContentEncoding::Crc32],
        default_bundle_encodings: vec![ContentEncoding::H, ContentEncoding::Crc32],
        initial_msg_id: 1,
        peers: Vec::new(),
        max_concurrent_senders: 10,
        max_in_flight_bytes: 1024 * 1024,
        session_ttl: Duration::from_secs(60),
        sweep_interval: Duration::from_secs(1),
        grace_period: None,
        ..Config::default()
    };

    let cla = HqfbpCla::new(cfg);
    // Must succeed even while KISS TCP server is not yet listening.
    cla.on_register(sink, &[], None).await;
    assert!(cla.local_addr().await.is_ok());

    // Wait briefly so at least one failed initial connection + backoff retry elapses.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Now start the KISS TCP listener with SO_REUSEADDR on the reserved port.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_reuseaddr(true).unwrap();
    sock.bind(server_addr).unwrap();
    let listener = sock.listen(4).unwrap();

    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("CLA did not reconnect after delayed server startup")
        .expect("accept failed");

    // Forward a bundle to confirm the reconnected TCP stream delivers frames.
    let bundle_data = Bytes::from_static(b"delayed KISS TCP reconnect payload");
    let mut stream = bundle_data.clone();
    let dest_addr = callsign_to_cla_address("ON4KST");
    let bundle_id = Id::default();

    let outcome = cla
        .forward(
            None,
            &dest_addr,
            &bundle_id,
            bundle_data.len() as u64,
            &mut stream,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, ForwardBundleResult::Sent));

    let mut recv_buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut recv_buf))
        .await
        .expect("timed out waiting for frame")
        .expect("socket read failed");
    assert!(n > 0);

    cla.unregister().await;
}
