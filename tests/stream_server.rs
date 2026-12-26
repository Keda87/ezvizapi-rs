//! `StreamServer` HTTP behaviour against a fake VTM server.

mod common;

use common::*;
use ezvizapi::{SessionConfig, StreamServer, StreamStatus};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn fast() -> SessionConfig {
    SessionConfig {
        connect: Duration::from_secs(2),
        startup: Duration::from_millis(800),
        first_media: Duration::from_millis(800),
        idle: Duration::from_secs(5),
        reconnect: Duration::from_secs(2),
        keepalive: Duration::from_millis(200),
    }
}

fn wait_for(server: &StreamServer, wanted: impl Fn(&StreamStatus) -> bool) -> StreamStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        let status = server.status();
        if wanted(&status) {
            return status;
        }
        assert!(Instant::now() < deadline, "status stuck at {status:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ended(reason: &str) -> impl Fn(&StreamStatus) -> bool + '_ {
    move |s| *s == StreamStatus::Ended(reason.to_owned())
}

/// Camera that sends `packets` PS packets, then closes.
fn finite_camera(packets: Arc<Vec<Vec<u8>>>) -> FakeVtm {
    FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        for packet in packets.iter() {
            if !peer.send_media(packet) {
                return;
            }
        }
    })
}

#[test]
fn url_is_a_random_loopback_token_path() {
    let vtm = finite_camera(Arc::default());
    let a = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let b = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    for url in [a.url(), b.url()] {
        let rest = url.strip_prefix("http://127.0.0.1:").unwrap();
        let (port, path) = rest.split_once('/').unwrap();
        assert!(port.parse::<u16>().unwrap() > 0);
        let token = path.strip_suffix(".ps").unwrap();
        assert_eq!(token.len(), 32);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert_ne!(a.url(), b.url());
    assert_eq!(a.status(), StreamStatus::Connecting);
}

#[test]
fn no_camera_session_starts_until_a_client_asks() {
    let connections = Arc::new(AtomicUsize::new(0));
    let c = connections.clone();
    let vtm = FakeVtm::start(move |_| {
        c.fetch_add(1, Ordering::Relaxed);
    });
    let _server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(connections.load(Ordering::Relaxed), 0);
}

#[test]
fn only_the_token_path_is_served() {
    let vtm = finite_camera(Arc::default());
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let base = server.url().rsplit_once('/').unwrap().0.to_owned();
    let token = server.url().rsplit_once('/').unwrap().1.to_owned();
    let bare = token.trim_end_matches(".ps");
    for path in [
        "".to_owned(),
        "x.ps".to_owned(),
        bare.to_owned(),
        format!("{bare}.ts"),
        format!("{token}/"),
        format!("{token}x"),
        format!("a/{token}"),
        token.to_uppercase(),
    ] {
        let response = http_get(&format!("{base}/{path}"), &[], None);
        assert_eq!(response.status, 404, "path {path:?}");
        assert_eq!(response.header("connection"), Some("close"));
    }
    // Nothing above reached the camera.
    assert_eq!(server.status(), StreamStatus::Connecting);
}

#[test]
fn a_stalled_partial_request_does_not_hold_up_other_clients() {
    let vtm = finite_camera(Arc::default());
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let authority = server
        .url()
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap()
        .0
        .to_owned();
    // Half a request line, never finished.
    let mut stalled = std::net::TcpStream::connect(&authority).unwrap();
    stalled.write_all(b"GET /nothing").unwrap();
    let started = Instant::now();
    let base = server.url().rsplit_once('/').unwrap().0.to_owned();
    assert_eq!(http_get(&format!("{base}/x"), &[], None).status, 404);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn other_methods_and_garbage_are_rejected() {
    let vtm = finite_camera(Arc::default());
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let authority = server
        .url()
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap()
        .0
        .to_owned();
    for (request, status) in [
        (
            format!("POST /x HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
            405,
        ),
        (format!("DELETE {} HTTP/1.1\r\n\r\n", server.url()), 405),
        ("nonsense\r\n\r\n".to_owned(), 400),
    ] {
        let mut sock = std::net::TcpStream::connect(&authority).unwrap();
        sock.write_all(request.as_bytes()).unwrap();
        let response = read_response(&mut sock, None);
        assert_eq!(response.status, status, "{request:?}");
    }
}

#[test]
fn media_is_served_byte_for_byte() {
    let packets: Arc<Vec<Vec<u8>>> = Arc::new(
        (0..150u8)
            .map(|i| ps_packet(i, [64, 1500, 4096, 60_000, 65_535][usize::from(i) % 5]))
            .collect(),
    );
    let expected: Vec<u8> = packets.concat();
    let vtm = finite_camera(packets);
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    // A Range header is ignored: the answer is a full 200.
    let response = http_get(server.url(), &["Range: bytes=100-"], None);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("connection"), Some("close"));
    assert_eq!(response.header("content-type"), Some("video/mp2p"));
    assert_eq!(response.header("content-length"), None);
    assert_eq!(response.body.len(), expected.len());
    assert!(response.body == expected, "body differs from camera bytes");
    wait_for(&server, ended("camera closed the stream"));
}

#[test]
fn mpeg_ts_is_served_under_the_same_url() {
    let mut ts = vec![0u8; 188 * 2];
    for p in ts.chunks_mut(188) {
        p[0] = 0x47;
        p[3] = 0x10;
    }
    let expected = ts.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ts);
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let response = http_get(server.url(), &[], None);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("video/mp2t"));
    assert_eq!(response.body, expected);
}

#[test]
fn status_follows_the_session() {
    let release = Arc::new(Mutex::new(false));
    let release2 = release.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(1, 100));
        while !*release2.lock().unwrap() {
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    assert_eq!(server.status(), StreamStatus::Connecting);
    let mut client = open_get(server.url(), &[]);
    wait_for(&server, |s| *s == StreamStatus::Streaming);
    *release.lock().unwrap() = true;
    let response = read_response(&mut client, None);
    assert_eq!(response.body, ps_packet(1, 100));
    wait_for(&server, ended("camera closed the stream"));
}

#[test]
fn client_disconnect_stops_the_camera_session() {
    let sent = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(Mutex::new(None));
    let (sent2, stopped2) = (sent.clone(), stopped.clone());
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        let packet = ps_packet(1, 16_000);
        // Ends when the proxy closes its VTM socket.
        while peer.send_media(&packet) {
            sent2.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(1));
        }
        *stopped2.lock().unwrap() = Some(Instant::now());
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let response = http_get(server.url(), &[], Some(100_000));
    assert_eq!(response.status, 200);
    let left = Instant::now();
    drop(response);
    wait_for(&server, ended("client disconnected"));
    let deadline = Instant::now() + WAIT;
    while stopped.lock().unwrap().is_none() {
        assert!(Instant::now() < deadline, "camera session was not closed");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(stopped.lock().unwrap().unwrap().duration_since(left) < Duration::from_secs(3));
}

#[test]
fn a_second_client_gets_409_and_the_first_is_unaffected() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        let packet = ps_packet(1, 1000);
        while peer.send_media(&packet) {
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let mut first = open_get(server.url(), &[]);
    wait_for(&server, |s| *s == StreamStatus::Streaming);
    let second = http_get(server.url(), &[], None);
    assert_eq!(second.status, 409);
    assert_eq!(second.header("connection"), Some("close"));
    let mut buf = [0u8; 4096];
    assert!(first.read(&mut buf).unwrap() > 0);
    assert_eq!(server.status(), StreamStatus::Streaming);
}

#[test]
fn a_new_get_after_the_session_ends_starts_a_fresh_one() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(peer.index as u8 + 1, 500));
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let first = http_get(server.url(), &[], None);
    assert_eq!(first.body, ps_packet(1, 500));
    wait_for(&server, ended("camera closed the stream"));
    let second = http_get(server.url(), &[], None);
    assert_eq!(second.status, 200);
    assert_eq!(second.body, ps_packet(2, 500));
}

#[test]
fn camera_failure_before_media_is_a_502_with_the_reason() {
    // Refuses the stream.
    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
        peer.send(
            0,
            ezvizapi::vtm::protocol::STREAMINFO_RSP,
            &stream_info_rsp(2005, None, None),
        );
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let response = http_get(server.url(), &[], None);
    assert_eq!(response.status, 502);
    assert_eq!(
        String::from_utf8_lossy(&response.body),
        "the VTM server refused the stream"
    );
    wait_for(&server, ended("the VTM server refused the stream"));

    // Sends RTP of a codec nobody can play (IDMX descriptor: SVAC).
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        let mut rtp = vec![0x90, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
        rtp.extend([0x40, 0x00, 0, 1, 0x45, 0x02, 0x80, 0x60]); // extension, one word
        rtp.extend([9, 9, 9]);
        peer.send_media(&rtp);
        peer.closed_within(WAIT);
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    assert_eq!(http_get(server.url(), &[], None).status, 502);
    wait_for(&server, ended("unsupported RTP video codec"));

    // Sends nothing.
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.closed_within(WAIT);
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    assert_eq!(http_get(server.url(), &[], None).status, 502);
    wait_for(&server, ended("camera sent no media"));
}

#[test]
fn dropping_the_server_ends_an_active_stream_promptly() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        let packet = ps_packet(1, 8000);
        while peer.send_media(&packet) {
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let mut client = open_get(server.url(), &[]);
    wait_for(&server, |s| *s == StreamStatus::Streaming);
    let started = Instant::now();
    drop(server);
    assert!(started.elapsed() < Duration::from_secs(2));
    // The client sees the connection end.
    let mut sink = Vec::new();
    let _ = client.read_to_end(&mut sink);
}

#[test]
fn download_writes_the_raw_bytes_and_stops_after_the_duration() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("dump.ps");
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        let mut tag = 0u8;
        while peer.send_media(&ps_packet(tag, 4000)) {
            tag = tag.wrapping_add(1);
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let started = Instant::now();
    let total = ezvizapi::proxy::download(server.url(), &out, Duration::from_millis(500)).unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    let saved = std::fs::read(&out).unwrap();
    assert_eq!(saved.len() as u64, total);
    assert!(total >= 4000);
    // Whole camera packets, from the first one, in order.
    for (i, packet) in saved.chunks(4000).enumerate() {
        if packet.len() == 4000 {
            assert_eq!(packet, ps_packet(i as u8, 4000), "packet {i}");
        }
    }
    wait_for(&server, ended("client disconnected"));
}

#[test]
fn download_reports_a_failed_stream() {
    let dir = tempfile::tempdir().unwrap();
    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
    });
    let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
    let result = ezvizapi::proxy::download(
        server.url(),
        &dir.path().join("x.ps"),
        Duration::from_millis(300),
    );
    assert!(matches!(
        result,
        Err(ezvizapi::Error::Stream("the stream request was rejected"))
    ));
}

mod decrypt {
    use super::*;
    use ezvizapi::MediaKey;

    fn key() -> Option<MediaKey> {
        Some(MediaKey::from_camera_key("synthetic-key-01"))
    }

    const ENC: &[u8] = include_bytes!("fixtures/hevc_no_audio.enc.ps");
    const PLAIN: &[u8] = include_bytes!("fixtures/hevc_no_audio.plain.ps");

    #[test]
    fn serves_decrypted_ps_including_the_tail_at_stream_end() {
        // Odd packet sizes; the capture ends inside a video run that only the
        // end-of-stream flush releases.
        let vtm = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            for (i, piece) in ENC.chunks(777).enumerate() {
                if i % 2 == 0 {
                    peer.send_media(piece);
                } else {
                    peer.send_media(&piece[..piece.len() / 2]);
                    peer.send_media(&piece[piece.len() / 2..]);
                }
            }
        });
        let server = StreamServer::bind(vtm.url("a=b"), fast(), key()).unwrap();
        let response = http_get(server.url(), &[], None);
        assert_eq!(response.status, 200);
        assert!(response.body == PLAIN);
        wait_for(&server, ended("camera closed the stream"));
    }

    #[test]
    fn a_wrong_key_still_streams_but_not_the_plaintext() {
        let vtm = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            peer.send_media(&ENC[..30_000]);
            peer.send_media(&ENC[30_000..]);
        });
        let wrong = Some(MediaKey::from_camera_key("not-the-real-key"));
        let server = StreamServer::bind(vtm.url("a=b"), fast(), wrong).unwrap();
        let response = http_get(server.url(), &[], None);
        assert_eq!(response.body.len(), ENC.len());
        assert!(response.body != PLAIN);
    }

    #[test]
    fn mpeg_ts_cannot_be_decrypted() {
        let mut ts = vec![0u8; 188];
        ts[0] = 0x47;
        ts[3] = 0x10;
        let vtm = FakeVtm::start(move |mut peer| {
            handshake(&mut peer, "s");
            peer.send_media(&ts);
            peer.closed_within(WAIT);
        });
        let server = StreamServer::bind(vtm.url("a=b"), fast(), key()).unwrap();
        assert_eq!(http_get(server.url(), &[], None).status, 502);
        wait_for(&server, ended("decrypting MPEG-TS is not supported"));
    }
}

mod rtp {
    use super::*;
    use ezvizapi::vtm::probe::probe;
    use ezvizapi::{MediaKey, StreamFormat};

    fn packets(framed: &'static [u8]) -> Vec<&'static [u8]> {
        let mut out = Vec::new();
        let mut rest = framed;
        while !rest.is_empty() {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            out.push(&rest[4..4 + len]);
            rest = &rest[4 + len..];
        }
        out
    }

    const H264_CLEAR: &[u8] = include_bytes!("fixtures/rtp_h264_clear.rtp");
    const H264_ES: &[u8] = include_bytes!("fixtures/rtp_h264_clear.es");
    const H264_ENC: &[u8] = include_bytes!("fixtures/rtp_h264_enc.rtp");
    const H264_DEC: &[u8] = include_bytes!("fixtures/rtp_h264_enc.es.dec");
    const HEVC_ENC: &[u8] = include_bytes!("fixtures/rtp_hevc_idmx_enc.rtp");
    const HEVC_DEC: &[u8] = include_bytes!("fixtures/rtp_hevc_idmx_enc.es.dec");

    fn camera(framed: &'static [u8], connections: Arc<AtomicUsize>) -> FakeVtm {
        FakeVtm::start(move |mut peer| {
            connections.fetch_add(1, Ordering::Relaxed);
            handshake(&mut peer, "s");
            for body in packets(framed) {
                if !peer.send_media(body) {
                    return;
                }
            }
        })
    }

    fn served(framed: &'static [u8], key: Option<MediaKey>) -> (StreamServer, Response, usize) {
        let connections = Arc::new(AtomicUsize::new(0));
        let vtm = camera(framed, connections.clone());
        let url = vtm.url("a=b");
        let probed = probe(&url, fast()).unwrap();
        let server = StreamServer::bind_probed(url, fast(), key, probed).unwrap();
        let response = http_get(server.url(), &[], None);
        let count = connections.load(Ordering::Relaxed);
        (server, response, count)
    }

    #[test]
    fn h264_rtp_is_served_as_an_annex_b_stream_with_its_own_extension() {
        let (server, response, connections) = served(H264_CLEAR, None);
        assert_eq!(server.format(), StreamFormat::H264);
        assert!(server.url().ends_with(".h264"), "{}", server.url());
        assert_eq!(response.status, 200);
        assert_eq!(response.header("content-type"), Some("video/h264"));
        assert!(response.body == H264_ES);
        // The probe's own session served the client: one camera connection.
        assert_eq!(connections, 1);
        wait_for(&server, ended("camera closed the stream"));
    }

    #[test]
    fn a_camera_whose_descriptors_name_another_payload_type_is_served() {
        let (packets, expected) = real_shaped_hevc_rtp();
        let vtm = FakeVtm::start(move |mut peer| {
            handshake(&mut peer, "s");
            for body in &packets {
                if !peer.send_media(body) {
                    return;
                }
            }
        });
        let url = vtm.url("a=b");
        let probed = probe(&url, fast()).unwrap();
        assert_eq!(probed.format, StreamFormat::Hevc);
        let server = StreamServer::bind_probed(url, fast(), None, probed).unwrap();
        assert!(server.url().ends_with(".hevc"));
        assert!(http_get(server.url(), &[], None).body == expected);
    }

    #[test]
    fn rtp_video_is_decrypted_per_nal() {
        let key = Some(MediaKey::from_camera_key("synthetic-key-01"));
        let (server, response, _) = served(H264_ENC, key.clone());
        assert_eq!(server.format(), StreamFormat::H264);
        assert!(response.body == H264_DEC);

        let (server, response, _) = served(HEVC_ENC, key);
        assert_eq!(server.format(), StreamFormat::Hevc);
        assert!(server.url().ends_with(".hevc"));
        assert_eq!(response.header("content-type"), Some("video/h265"));
        assert!(response.body == HEVC_DEC);
    }

    #[test]
    fn a_server_that_was_not_probed_refuses_a_camera_that_sends_rtp() {
        let vtm = camera(H264_CLEAR, Arc::default());
        let server = StreamServer::bind(vtm.url("a=b"), fast(), None).unwrap();
        assert!(server.url().ends_with(".ps"));
        let response = http_get(server.url(), &[], None);
        assert_eq!(response.status, 502);
        wait_for(
            &server,
            ended("the camera sends a different format than announced"),
        );
    }

    #[test]
    fn probing_ps_and_ts_cameras_names_their_format() {
        let ps = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            peer.send_media(&ps_packet(1, 64));
            peer.closed_within(WAIT);
        });
        let probed = probe(&ps.url("a=b"), fast()).unwrap();
        assert_eq!(probed.format, StreamFormat::MpegPs);
        let server = StreamServer::bind_probed(ps.url("a=b"), fast(), None, probed).unwrap();
        assert!(server.url().ends_with(".ps"));
        assert_eq!(http_get(server.url(), &[], Some(64)).body, ps_packet(1, 64));

        let ts = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            let mut packet = vec![0u8; 188];
            packet[0] = 0x47;
            packet[3] = 0x10;
            peer.send_media(&packet);
            peer.closed_within(WAIT);
        });
        let probed = probe(&ts.url("a=b"), fast()).unwrap();
        assert_eq!(probed.format, StreamFormat::MpegTs);
        let server = StreamServer::bind_probed(ts.url("a=b"), fast(), None, probed).unwrap();
        assert!(server.url().ends_with(".ts"));
        assert_eq!(http_get(server.url(), &[], Some(188)).body.len(), 188);
    }

    #[test]
    fn a_probe_that_finds_no_media_fails_instead_of_returning_a_url() {
        let vtm = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            peer.closed_within(WAIT);
        });
        assert!(probe(&vtm.url("a=b"), fast()).is_err());
    }

    #[test]
    fn probe_gives_up_on_a_camera_that_only_sends_unusable_packets() {
        let vtm = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            // Looks like RTP (version 2) but is too short to parse; sent often
            // enough that the idle timeout never fires.
            let until = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until && peer.send_media(&[0x80]) {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        assert!(probe(&vtm.url("a=b"), fast()).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}

mod reconnect {
    use super::*;
    use ezvizapi::vtm::probe::probe;

    /// Serves `vtm` and reconnects to it, on the same URL every time.
    fn reconnecting(vtm: &FakeVtm, cfg: SessionConfig) -> StreamServer {
        let url = vtm.url("a=b");
        StreamServer::bind(url.clone(), cfg, None)
            .unwrap()
            .reconnect_with(move |_, _| Ok(url.clone()))
    }

    fn giving_up_after(reconnect: Duration) -> SessionConfig {
        SessionConfig {
            reconnect,
            ..fast()
        }
    }

    /// Sends one packet, then drops. Later connections get no answer at all, so
    /// that a reconnect attempt hangs. Returns once the first attempt does.
    fn hanging_reconnect() -> (FakeVtm, StreamServer, std::net::TcpStream) {
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let vtm = FakeVtm::start(move |mut peer| {
            count.fetch_add(1, Ordering::Relaxed);
            if peer.index == 0 {
                handshake(&mut peer, "s");
                peer.send_media(&ps_packet(1, 100));
            } else {
                peer.closed_within(2 * WAIT);
            }
        });
        let cfg = SessionConfig {
            startup: 2 * WAIT,
            ..giving_up_after(2 * WAIT)
        };
        let server = reconnecting(&vtm, cfg);
        let client = open_get(server.url(), &[]);
        let deadline = Instant::now() + WAIT;
        while connections.load(Ordering::Relaxed) < 2 {
            assert!(Instant::now() < deadline, "no reconnect attempt");
            std::thread::sleep(Duration::from_millis(5));
        }
        (vtm, server, client)
    }

    #[test]
    fn a_dropped_camera_reconnects_into_the_same_response() {
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let vtm = FakeVtm::start(move |mut peer| {
            count.fetch_add(1, Ordering::Relaxed);
            handshake(&mut peer, "s");
            if peer.index == 0 {
                peer.send_media(&ps_packet(1, 100));
            } else {
                let packet = ps_packet(2, 100);
                while peer.send_media(&packet) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });
        let url = vtm.url("a=b");
        let refreshes = Arc::new(AtomicUsize::new(0));
        let calls = refreshes.clone();
        let server = StreamServer::bind(url.clone(), fast(), None)
            .unwrap()
            .reconnect_with(move |_, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(url.clone())
            });
        let response = http_get(server.url(), &[], Some(200));
        assert_eq!(response.status, 200);
        let expected = [ps_packet(1, 100), ps_packet(2, 100)].concat();
        assert_eq!(&response.body[..200], &expected[..]);
        // The retry on the same URL worked; no cloud refresh was needed.
        assert_eq!(refreshes.load(Ordering::Relaxed), 0);
        assert_eq!(connections.load(Ordering::Relaxed), 2);
        wait_for(&server, ended("client disconnected"));
    }

    #[test]
    fn a_url_that_stopped_working_is_replaced_for_later_clients_too() {
        let stale = FakeVtm::start(|mut peer| {
            // Later connections close at once.
            if peer.index == 0 {
                handshake(&mut peer, "s");
                peer.send_media(&ps_packet(1, 100));
            }
        });
        let fresh_camera = FakeVtm::start(|mut peer| {
            handshake(&mut peer, "s");
            let packet = ps_packet(2, 100);
            while peer.send_media(&packet) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let fresh = fresh_camera.url("a=b");
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let server = StreamServer::bind(stale.url("a=b"), fast(), None)
            .unwrap()
            .reconnect_with(move |_, _| {
                count.fetch_add(1, Ordering::Relaxed);
                Ok(fresh.clone())
            });
        let response = http_get(server.url(), &[], Some(200));
        assert_eq!(response.status, 200);
        let expected = [ps_packet(1, 100), ps_packet(2, 100)].concat();
        assert_eq!(&response.body[..200], &expected[..]);
        wait_for(&server, ended("client disconnected"));

        let response = http_get(server.url(), &[], Some(100));
        assert_eq!(response.status, 200);
        assert_eq!(&response.body[..100], &ps_packet(2, 100)[..]);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_camera_that_does_not_come_back_ends_the_stream() {
        let vtm = FakeVtm::start(|mut peer| {
            if peer.index == 0 {
                handshake(&mut peer, "s");
                peer.send_media(&ps_packet(1, 100));
            }
        });
        let server = reconnecting(&vtm, giving_up_after(Duration::from_secs(1)));
        let started = Instant::now();
        let response = http_get(server.url(), &[], None);
        assert_eq!(response.status, 200);
        assert_eq!(response.body, ps_packet(1, 100));
        wait_for(&server, |s| matches!(s, StreamStatus::Ended(_)));
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn a_camera_that_keeps_dropping_is_neither_hammered_nor_retried_forever() {
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let vtm = FakeVtm::start(move |mut peer| {
            count.fetch_add(1, Ordering::Relaxed);
            handshake(&mut peer, "s");
            peer.send_media(&ps_packet(1, 100));
        });
        let server = reconnecting(&vtm, giving_up_after(Duration::from_secs(1)));
        // The limit is there so that endless reconnects fail instead of hanging.
        http_get(server.url(), &[], Some(100 * 100));
        wait_for(&server, ended("camera closed the stream"));
        // The first session, then attempts at once, after 200 and after 400 ms;
        // the next pause no longer fits into the second.
        let connections = connections.load(Ordering::Relaxed);
        assert!((2..=4).contains(&connections), "{connections}");
    }

    #[test]
    fn a_camera_that_recovers_between_drops_is_reconnected_every_time() {
        // Every session outlasts the reconnect time before it drops.
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let vtm = FakeVtm::start(move |mut peer| {
            count.fetch_add(1, Ordering::Relaxed);
            handshake(&mut peer, "s");
            let until = Instant::now() + Duration::from_millis(900);
            while Instant::now() < until && peer.send_media(&ps_packet(1, 100)) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let server = reconnecting(&vtm, giving_up_after(Duration::from_millis(500)));
        let mut client = open_get(server.url(), &[]);
        let mut sink = [0u8; 8192];
        while connections.load(Ordering::Relaxed) < 3 {
            assert!(client.read(&mut sink).unwrap() > 0, "the stream ended");
        }
    }

    #[test]
    fn a_late_reconnect_keeps_the_full_idle_timeout() {
        // The camera is back after 500 ms of the 2 s, then stays silent for longer
        // than the rest of them but far less than `idle` (5 s).
        let started = Instant::now();
        let vtm = FakeVtm::start(move |mut peer| {
            if peer.index > 0 && started.elapsed() < Duration::from_millis(500) {
                return;
            }
            handshake(&mut peer, "s");
            peer.send_media(&ps_packet(1, 100));
            if peer.index > 0 {
                std::thread::sleep(Duration::from_millis(1800));
                peer.send_media(&ps_packet(9, 100));
                peer.closed_within(WAIT);
            }
        });
        let server = reconnecting(&vtm, fast());
        let response = http_get(server.url(), &[], Some(300));
        let expected = [ps_packet(1, 100), ps_packet(1, 100), ps_packet(9, 100)].concat();
        assert!(response.body == expected, "the pause ended the session");
    }

    #[test]
    fn a_client_that_leaves_during_a_reconnect_frees_the_stream() {
        let (_vtm, server, client) = hanging_reconnect();
        let left = Instant::now();
        drop(client);
        wait_for(&server, ended("client disconnected"));
        assert!(left.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn dropping_the_server_interrupts_a_reconnect_promptly() {
        let (_vtm, server, _client) = hanging_reconnect();
        let started = Instant::now();
        drop(server);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn an_rtp_camera_reconnects_after_a_session_too_short_to_detect_its_codec() {
        const RTP: &[u8] = include_bytes!("fixtures/rtp_h264_clear.rtp");
        const ES: &[u8] = include_bytes!("fixtures/rtp_h264_clear.es");
        let vtm = FakeVtm::start(|mut peer| {
            if peer.index > 2 {
                return;
            }
            handshake(&mut peer, "s");
            if peer.index == 1 {
                // One audio packet (payload type 104), then the camera is gone.
                peer.send_media(&[0x80, 104, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3]);
                return;
            }
            let mut rest = RTP;
            while !rest.is_empty() {
                let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
                peer.send_media(&rest[4..4 + len]);
                rest = &rest[4 + len..];
            }
        });
        let cfg = giving_up_after(Duration::from_secs(1));
        let url = vtm.url("a=b");
        let probed = probe(&url, cfg).unwrap();
        let server = StreamServer::bind_probed(url.clone(), cfg, None, probed)
            .unwrap()
            .reconnect_with(move |_, _| Ok(url.clone()));
        let response = http_get(server.url(), &[], None);
        assert_eq!(response.status, 200);
        assert!(response.body == [ES, ES].concat());
    }
}
