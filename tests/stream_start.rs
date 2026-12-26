//! `EzvizClient::start_stream` against a fake cloud API and a fake VTM server.

mod common;

use common::*;
use ezvizapi::vtm::protocol::{self, build_stream_info_request};
use ezvizapi::{Error, StreamOptions, StreamStatus};
use serde_json::{json, Value};
use std::io::Read;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

/// Whether the camera already had its one session. A later one gets an answer
/// that no reconnect can fix, so the response is exactly the first session.
fn had_its_session(peer: &mut VtmPeer) -> bool {
    if peer.index == 0 {
        return false;
    }
    handshake(peer, "ssn");
    peer.send(protocol::CHANNEL_ENCRYPTED_STREAM, 0, &[0]);
    true
}

/// Routes the bootstrap requests; `vtm_port` is where the camera fake listens.
fn cloud(vtm_port: u16, token_reply: Value) -> FakeCloud {
    cloud_with_key(
        vtm_port,
        token_reply,
        json!({"resultCode": "0", "encryptkey": "synthetic-key-01"}),
    )
}

fn cloud_with_key(vtm_port: u16, token_reply: Value, key_reply: Value) -> FakeCloud {
    FakeCloud::start(move |line| {
        if line.contains("/api/device/query/encryptkey") {
            (200, key_reply.clone())
        } else if line.contains("/v3/userdevices/v1/resources/pagelist") {
            (
                200,
                json!({
                    "meta": {"code": 200},
                    "page": {"hasNext": false},
                    "resourceInfos": [
                        {"deviceSerial": "SER1", "localIndex": "1", "resourceId": "res-1",
                         "streamBizUrl": "?biz=1&dev=ignored"},
                        {"deviceSerial": "SER1", "localIndex": "2", "resourceId": "res-2",
                         "streamBizUrl": "?biz=2"},
                    ],
                    "VTM": {
                        "res-1": {"externalIp": "203.0.113.9", "port": 1},
                        "res-2": {"externalIp": "203.0.113.9", "port": 1},
                    }
                }),
            )
        } else if line.contains("/vtdutoken2") {
            (200, token_reply.clone())
        } else if line.contains("/v3/streaming/vtm/SER1/2") {
            (
                200,
                json!({"meta": {"code": 200},
                       "streamServerConfig": {"externalIp": "127.0.0.1", "port": vtm_port}}),
            )
        } else {
            (404, json!({}))
        }
    })
}

#[test]
fn bootstrap_builds_the_stream_url_and_serves_the_camera() {
    let request = Arc::new(Mutex::new(None));
    let request2 = request.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        if had_its_session(&mut peer) {
            return;
        }
        *request2.lock().unwrap() = handshake(&mut peer, "ssn");
        peer.send_media(&ps_packet(5, 300));
    });
    let cloud = cloud(
        vtm.port,
        json!({"retcode": 0, "tokens": ["vtdu token+1", "second"]}),
    );
    let mut client = client_for(&cloud.host, "the-sign");
    let server = client
        .start_stream("SER1", 2, StreamOptions::default())
        .unwrap();
    let response = http_get(server.url(), &[], None);
    assert_eq!(response.status, 200);
    assert_eq!(response.body, ps_packet(5, 300));

    // The cloud was asked for the VTM pagelist, a signed token and the app's VTM config.
    let requests = cloud.requests();
    assert!(requests[0].starts_with("GET /v3/userdevices/v1/resources/pagelist?"));
    assert!(requests[0].contains("filter=VTM"), "{}", requests[0]);
    assert!(requests[0].contains("limit=50"), "{}", requests[0]);
    assert!(requests[1].starts_with("GET /vtdutoken2?"));
    assert!(requests[1].contains("sign=the-sign"), "{}", requests[1]);
    assert!(requests[1].contains("ssid=e30."), "{}", requests[1]);
    assert!(requests[2].starts_with("GET /v3/streaming/vtm/SER1/2 "));
    assert_eq!(requests.len(), 3);

    // And the camera got the ysproto URL built from all of it, host from the
    // refreshed config (127.0.0.1) rather than the pagelist (203.0.113.9).
    let req = request.lock().unwrap().clone().unwrap();
    // Field 1 (0x0a), then the length as a varint.
    assert_eq!(req.body[0], 0x0a);
    let (mut url_len, mut at, mut shift) = (0usize, 1, 0);
    loop {
        let byte = req.body[at];
        url_len |= usize::from(byte & 0x7F) << shift;
        at += 1;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    let url = std::str::from_utf8(&req.body[at..at + url_len]).unwrap();
    let prefix = format!("ysproto://127.0.0.1:{}/live?", vtm.port);
    let query = url.strip_prefix(&prefix).unwrap();
    let (fixed, timestamp) = query.rsplit_once("&timestamp=").unwrap();
    assert!(timestamp.parse::<u64>().unwrap() > 1_700_000_000_000);
    assert_eq!(
        fixed,
        "biz=2&dev=SER1&chn=2&stream=1&cln=9&isp=0&auth=1&ssn=vtdu+token%2B1&vip=0"
    );
    assert_eq!(req.body, build_stream_info_request(url, None, None));
}

const ENCRYPTED: &[u8] = include_bytes!("fixtures/hevc.enc.ps");
const PLAIN: &[u8] = include_bytes!("fixtures/hevc.plain.ps");

/// Camera that sends the encrypted fixture in 1000-byte VTM packets.
fn encrypted_camera() -> FakeVtm {
    FakeVtm::start(|mut peer| {
        if had_its_session(&mut peer) {
            return;
        }
        handshake(&mut peer, "ssn");
        for piece in ENCRYPTED.chunks(1000) {
            peer.send_media(piece);
        }
    })
}

#[test]
fn decrypt_fetches_the_camera_key_and_serves_decrypted_video() {
    let vtm = encrypted_camera();
    let cloud = cloud(vtm.port, json!({"retcode": 0, "tokens": ["t"]}));
    let mut client = client_for(&cloud.host, "s");
    let server = client
        .start_stream("SER1", 2, StreamOptions { decrypt: true })
        .unwrap();
    // The key is asked for before anything is bootstrapped.
    let requests = cloud.requests();
    assert!(
        requests[0].starts_with("POST /api/device/query/encryptkey"),
        "{requests:?}"
    );
    assert!(requests[1].contains("/resources/pagelist"));
    let response = http_get(server.url(), &[], None);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("video/mp2p"));
    assert!(
        response.body == PLAIN,
        "served bytes are not the decrypted capture"
    );
}

#[test]
fn without_decrypt_the_video_stays_encrypted() {
    let vtm = encrypted_camera();
    let cloud = cloud(vtm.port, json!({"retcode": 0, "tokens": ["t"]}));
    let mut client = client_for(&cloud.host, "s");
    let server = client
        .start_stream("SER1", 2, StreamOptions::default())
        .unwrap();
    assert!(http_get(server.url(), &[], None).body == ENCRYPTED);
    assert!(cloud.requests().iter().all(|r| !r.contains("encryptkey")));
}

#[test]
fn a_key_that_needs_verification_is_reported_and_can_be_supplied() {
    let vtm = encrypted_camera();
    let cloud = cloud_with_key(
        vtm.port,
        json!({"retcode": 0, "tokens": ["t"]}),
        json!({"resultCode": "20002"}),
    );
    let mut client = client_for(&cloud.host, "s");
    let err = client
        .start_stream("SER1", 2, StreamOptions { decrypt: true })
        .unwrap_err();
    assert!(matches!(err, Error::MfaRequired), "{err}");
    // Nothing was bootstrapped without a key.
    assert_eq!(cloud.requests().len(), 1);

    // With a key obtained some other way the stream starts.
    let key = ezvizapi::MediaKey::from_camera_key("synthetic-key-01");
    let server = client.start_stream_with_key("SER1", 2, key).unwrap();
    assert!(http_get(server.url(), &[], None).body == PLAIN);
}

#[test]
fn no_key_from_the_cloud_is_a_clear_error_without_secrets() {
    for reply in [
        json!({"resultCode": "0", "encryptkey": ""}),
        json!({"resultCode": "0"}),
        json!({"resultCode": "2009"}),
        json!({"resultCode": "1", "encryptkey": "leaked-key"}),
    ] {
        let cloud = cloud_with_key(1, json!({}), reply);
        let mut client = client_for(&cloud.host, "s");
        let err = client
            .start_stream("SER1", 1, StreamOptions { decrypt: true })
            .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("camera key")
                || text.contains("camera encryption key")
                || text.contains("not reachable"),
            "{text}"
        );
        assert!(!text.contains("leaked-key"));
        assert_eq!(
            cloud.requests().len(),
            1,
            "no stream bootstrap without a key"
        );
    }
}

#[test]
fn bootstrap_failures_are_errors_not_servers() {
    let cloud = cloud(1, json!({"retcode": 5, "msg": "secret detail"}));
    let mut client = client_for(&cloud.host, "s");
    for (serial, channel) in [("SER1", 3), ("NOPE", 1)] {
        let err = client
            .start_stream(serial, channel, StreamOptions::default())
            .unwrap_err();
        assert!(matches!(err, Error::Api { .. }), "{err}");
    }
    // The token endpoint refuses.
    let err = client
        .start_stream("SER1", 1, StreamOptions::default())
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "EZVIZ API error: could not get a VTDU stream token"
    );
}

#[test]
fn a_session_token_without_the_sign_claim_is_rejected_before_any_token_request() {
    let cloud = cloud(1, json!({"retcode": 0, "tokens": ["t"]}));
    let client = client_for(&cloud.host, "s");
    let mut token = client.export_token();
    token.session_id = Some("not-a-jwt".into());
    let mut client = ezvizapi::EzvizClient::from_token(token).unwrap();
    client.use_plain_http();
    let err = client
        .start_stream("SER1", 1, StreamOptions::default())
        .unwrap_err();
    assert!(matches!(err, Error::Api { .. }), "{err}");
    assert!(cloud.requests().iter().all(|r| !r.contains("vtdutoken2")));
}

#[test]
fn server_reports_connecting_until_a_client_arrives() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(1, 64));
        peer.closed_within(WAIT);
    });
    let cloud = cloud(vtm.port, json!({"retcode": "0", "tokens": ["t"]}));
    let mut client = client_for(&cloud.host, "s");
    let server = client
        .start_stream("SER1", 2, StreamOptions::default())
        .unwrap();
    assert_eq!(server.status(), StreamStatus::Connecting);
}

#[test]
fn a_rejected_session_is_refreshed_and_the_token_request_signed_anew() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(1, 64));
        peer.closed_within(WAIT);
    });
    let tokens_asked = Arc::new(AtomicUsize::new(0));
    let asked = tokens_asked.clone();
    let port = vtm.port;
    let new_session = session_jwt("new-sign");
    let cloud = FakeCloud::start(move |line| {
        if line.contains("/v3/userdevices/v1/resources/pagelist") {
            (
                200,
                json!({"meta": {"code": 200}, "page": {"hasNext": false},
                       "resourceInfos": [{"deviceSerial": "SER1", "localIndex": "1",
                                          "resourceId": "r"}],
                       "VTM": {"r": {"externalIp": "127.0.0.1", "port": port}}}),
            )
        } else if line.contains("/vtdutoken2") && asked.fetch_add(1, Ordering::Relaxed) == 0 {
            (401, json!({}))
        } else if line.contains("/vtdutoken2") {
            (200, json!({"retcode": 0, "tokens": ["t"]}))
        } else if line.starts_with("PUT /v3/apigateway/login") {
            (
                200,
                json!({"meta": {"code": 200},
                       "sessionInfo": {"sessionId": new_session, "refreshSessionId": "r2"}}),
            )
        } else {
            (
                200,
                json!({"meta": {"code": 200}, "streamServerConfig": {}}),
            )
        }
    });
    let mut client = client_for(&cloud.host, "old-sign");
    client
        .start_stream("SER1", 1, StreamOptions::default())
        .unwrap();
    let requests = cloud.requests();
    let signs: Vec<_> = requests
        .iter()
        .filter(|r| r.contains("/vtdutoken2"))
        .collect();
    assert_eq!(signs.len(), 2);
    assert!(signs[0].contains("sign=old-sign"));
    assert!(signs[1].contains("sign=new-sign"));
    assert_eq!(client.export_token().rf_session_id.as_deref(), Some("r2"));
}

#[test]
fn an_rtp_camera_gets_an_h264_url() {
    const RTP: &[u8] = include_bytes!("fixtures/rtp_h264_enc.rtp");
    const ES: &[u8] = include_bytes!("fixtures/rtp_h264_enc.es.dec");
    let vtm = FakeVtm::start(|mut peer| {
        if had_its_session(&mut peer) {
            return;
        }
        handshake(&mut peer, "s");
        let mut rest = RTP;
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            peer.send_media(&rest[4..4 + len]);
            rest = &rest[4 + len..];
        }
    });
    let cloud = cloud(vtm.port, json!({"retcode": 0, "tokens": ["t"]}));
    let mut client = client_for(&cloud.host, "s");
    let server = client
        .start_stream("SER1", 2, StreamOptions { decrypt: true })
        .unwrap();
    assert_eq!(server.format(), ezvizapi::StreamFormat::H264);
    assert!(server.url().ends_with(".h264"));
    assert!(http_get(server.url(), &[], None).body == ES);
}

/// Cloud whose first session can expire. As on the real one, a refresh id works
/// only once.
fn expiring_cloud(vtm_port: u16, expired: Arc<AtomicBool>) -> FakeCloud {
    let refreshed = AtomicBool::new(false);
    FakeCloud::start_with(move |request| {
        let line = &request.line;
        if line.starts_with("PUT /v3/apigateway/login") {
            let known_id = request.body.contains("refreshSessionId=refresh&");
            if !known_id || refreshed.swap(true, Ordering::Relaxed) {
                return (403, json!({}));
            }
            (
                200,
                json!({"meta": {"code": 200},
                       "sessionInfo": {"sessionId": session_jwt("new-sign"),
                                       "refreshSessionId": "r2"}}),
            )
        } else if line.contains("/vtdutoken2") {
            let token = if line.contains("sign=new-sign") {
                "new-token"
            } else {
                "old-token"
            };
            (200, json!({"retcode": 0, "tokens": [token]}))
        } else if expired.load(Ordering::Relaxed) && request.session != session_jwt("new-sign") {
            // Slow, so that something else can happen before the answer.
            std::thread::sleep(Duration::from_millis(300));
            (401, json!({}))
        } else if line.contains("/v3/userdevices/v1/resources/pagelist") {
            (
                200,
                json!({"meta": {"code": 200}, "page": {"hasNext": false},
                       "resourceInfos": [{"deviceSerial": "SER1", "localIndex": "1",
                                          "resourceId": "r"}],
                       "VTM": {"r": {"externalIp": "127.0.0.1", "port": vtm_port}}}),
            )
        } else {
            (
                200,
                json!({"meta": {"code": 200}, "streamServerConfig": {}}),
            )
        }
    })
}

/// Camera behind `expiring_cloud`. It sends packets tagged 1 until the session
/// expires, then takes only a URL from the new session and tags its packets 2.
fn expiring_camera(expired: Arc<AtomicBool>) -> FakeVtm {
    FakeVtm::start(move |mut peer| {
        let Some(request) = peer.read(WAIT) else {
            return;
        };
        let fresh = String::from_utf8_lossy(&request.body).contains("ssn=new-token");
        if expired.load(Ordering::Relaxed) && !fresh {
            return;
        }
        peer.send(
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_RSP,
            &stream_info_rsp(0, Some("s"), None),
        );
        let packet = ps_packet(if fresh { 2 } else { 1 }, 100);
        while peer.send_media(&packet) && (fresh || !expired.load(Ordering::Relaxed)) {
            std::thread::sleep(Duration::from_millis(5));
        }
    })
}

/// Whether `wanted` arrives before the response ends.
fn receives(viewer: &mut TcpStream, wanted: &[u8]) -> bool {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 8192];
    while !seen.windows(wanted.len()).any(|w| w == wanted) {
        match viewer.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => seen.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

#[test]
fn streams_that_drop_together_refresh_the_session_once_and_report_it() {
    let expired = Arc::new(AtomicBool::new(false));
    let vtm = expiring_camera(expired.clone());
    let cloud = expiring_cloud(vtm.port, expired.clone());
    let mut client = client_for(&cloud.host, "old-sign");
    let reported = Arc::new(Mutex::new(Vec::new()));
    let tokens = reported.clone();
    client.on_token_rotated(move |token| tokens.lock().unwrap().push(token.clone()));
    let servers = [(); 2].map(|()| {
        client
            .start_stream("SER1", 1, StreamOptions::default())
            .unwrap()
    });
    let mut viewers = servers.each_ref().map(|server| open_get(server.url(), &[]));
    expired.store(true, Ordering::Relaxed);
    for viewer in &mut viewers {
        assert!(receives(viewer, &ps_packet(2, 100)), "{servers:?}");
    }
    let refreshes = cloud
        .requests()
        .iter()
        .filter(|r| r.starts_with("PUT /v3/apigateway/login"))
        .count();
    assert_eq!(refreshes, 1);
    let token = client.export_token();
    assert_eq!(token.rf_session_id.as_deref(), Some("r2"));
    assert_eq!(*reported.lock().unwrap(), [token]);
}

#[test]
fn dropping_the_server_ends_a_reconnect_between_cloud_requests() {
    let expired = Arc::new(AtomicBool::new(false));
    let vtm = expiring_camera(expired.clone());
    let cloud = expiring_cloud(vtm.port, expired.clone());
    let mut client = client_for(&cloud.host, "old-sign");
    let server = client
        .start_stream("SER1", 1, StreamOptions::default())
        .unwrap();
    let bootstrap = cloud.requests().len();
    let _viewer = open_get(server.url(), &[]);
    expired.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + WAIT;
    while cloud.requests().len() == bootstrap {
        assert!(Instant::now() < deadline, "the stream did not reconnect");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The cloud is about to reject the session; nobody needs a new one any more.
    let started = Instant::now();
    drop(server);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(cloud.requests().len(), bootstrap + 1);
}

#[test]
fn raw_dump_records_the_stream_packets_as_received() {
    let sent: Vec<Vec<u8>> = vec![
        ps_packet(1, 100),
        vec![0x80, 0x60, 1, 2, 3],
        vec![],
        ps_packet(2, 50),
    ];
    let sent2 = sent.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        for body in &sent2 {
            peer.send_media(body);
        }
        peer.closed_within(WAIT);
    });
    let cloud = cloud(vtm.port, json!({"retcode": 0, "tokens": ["t"]}));
    let mut client = client_for(&cloud.host, "s");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("raw.bin");
    let total = client
        .dump_raw_stream("SER1", 2, &out, Duration::from_millis(400))
        .unwrap();
    let data = std::fs::read(&out).unwrap();
    assert_eq!(data.len() as u64, total);
    // Every packet comes back with its wire header: magic, channel 1, length
    // (pyezvizapi ysproto framing, parsed by hand), then the body in order.
    let mut rest = &data[..];
    let mut got = Vec::new();
    while !rest.is_empty() {
        assert_eq!(rest[0], 0x24, "packet magic");
        assert_eq!(rest[1], 1, "packet channel");
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let end = 8 + length;
        got.push(rest[8..end].to_vec());
        rest = &rest[end..];
    }
    assert_eq!(got, sent);
}
