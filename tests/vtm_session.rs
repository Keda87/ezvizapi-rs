//! VTM handshake and media source against a fake VTM server.

mod common;

use common::*;
use ezvizapi::vtm::media::{MediaSource, Transport};
use ezvizapi::vtm::protocol::{self, build_keepalive_request, build_stream_info_request};
use ezvizapi::{Error, SessionConfig};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn fast() -> SessionConfig {
    SessionConfig {
        connect: Duration::from_secs(2),
        startup: Duration::from_millis(600),
        first_media: Duration::from_millis(600),
        idle: Duration::from_millis(600),
        reconnect: Duration::from_secs(2),
        keepalive: Duration::from_millis(100),
    }
}

fn stream_error(result: ezvizapi::Result<impl std::fmt::Debug>) -> &'static str {
    match result {
        Err(Error::Stream(reason)) => reason,
        other => panic!("expected a stream error, got {other:?}"),
    }
}

#[test]
fn sends_the_python_stream_info_request_and_passes_media_through_unchanged() {
    let seen = Arc::new(Mutex::new(None));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let (seen2, sent2) = (seen.clone(), sent.clone());
    let vtm = FakeVtm::start(move |mut peer| {
        *seen2.lock().unwrap() = handshake(&mut peer, "ssn-1");
        // Not media: a message-channel packet, an empty stream packet and a
        // stream packet of unknown format; all are dropped.
        peer.send(protocol::CHANNEL_MESSAGE, 0x999, &ps_packet(0, 16));
        peer.send_media(&[]);
        peer.send_media(&[0x00, 0x11, 0x22]);
        for tag in 1..=3u8 {
            let body = ps_packet(tag, 1000 + usize::from(tag));
            sent2.lock().unwrap().push(body.clone());
            peer.send_media(&body);
        }
        // Later packets need not look like PS: they are passed as they are.
        sent2.lock().unwrap().push(vec![9; 7]);
        peer.send_media(&[9; 7]);
        peer.closed_within(WAIT);
    });
    let url = vtm.url("dev=X&auth=1");
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&url, fast(), stop.clone()).unwrap();
    let mut got = Vec::new();
    for _ in 0..4 {
        got.push(source.next_media().unwrap());
    }
    assert_eq!(got, *sent.lock().unwrap());
    assert_eq!(source.transport(), Some(Transport::MpegPs));
    let req = seen.lock().unwrap().clone().unwrap();
    assert_eq!(req.body, build_stream_info_request(&url, None, None));
    assert_eq!(req.sequence, 0);
}

#[test]
fn follows_redirects_with_the_new_url_and_key() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests2 = requests.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        let Some(req) = peer.read(WAIT) else { return };
        requests2.lock().unwrap().push(req);
        let port = peer.sock.local_addr().unwrap().port();
        let rsp = if peer.index == 0 {
            let url = format!("ysproto://127.0.0.1:{port}/live?second=1");
            stream_info_rsp(1, None, Some(("redirect-key", &url)))
        } else {
            stream_info_rsp(0, Some("ssn"), None)
        };
        peer.send(protocol::CHANNEL_MESSAGE, protocol::STREAMINFO_RSP, &rsp);
        peer.send_media(&ps_packet(1, 64));
        peer.closed_within(WAIT);
    });
    let first = vtm.url("first=1");
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&first, fast(), stop.clone()).unwrap();
    assert_eq!(source.next_media().unwrap(), ps_packet(1, 64));
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].body,
        build_stream_info_request(&first, None, None)
    );
    let second = vtm.url("second=1");
    assert_eq!(
        requests[1].body,
        build_stream_info_request(&second, Some("redirect-key"), None)
    );
}

#[test]
fn gives_up_after_three_redirects() {
    let connections = Arc::new(Mutex::new(0));
    let connections2 = connections.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        *connections2.lock().unwrap() += 1;
        if peer.read(WAIT).is_none() {
            return;
        }
        let port = peer.sock.local_addr().unwrap().port();
        let url = format!("ysproto://127.0.0.1:{port}/live");
        peer.send(
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_RSP,
            &stream_info_rsp(1, None, Some(("k", &url))),
        );
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let result = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone());
    assert_eq!(stream_error(result), "the VTM server refused the stream");
    assert_eq!(*connections.lock().unwrap(), 4);
}

#[test]
fn a_refusal_without_redirect_is_an_error() {
    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
        peer.send(
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_RSP,
            &stream_info_rsp(2005, None, None),
        );
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let result = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone());
    assert_eq!(stream_error(result), "the VTM server refused the stream");
}

#[test]
fn keepalives_are_sent_and_answered() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "ssn-k");
        let mut log = log2.lock().unwrap();
        // The client's own keepalive, due after `keepalive`.
        log.push(peer.read(WAIT));
        // A server keepalive must be answered with a response.
        peer.send(protocol::CHANNEL_MESSAGE, protocol::KEEPALIVE_REQ, &[]);
        log.push(peer.read(WAIT));
        drop(log);
        peer.send_media(&ps_packet(1, 32));
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    assert_eq!(source.next_media().unwrap(), ps_packet(1, 32));
    assert!(started.elapsed() >= Duration::from_millis(100));
    let log = log.lock().unwrap();
    let body = build_keepalive_request("ssn-k");
    let first = log[0].as_ref().unwrap();
    assert_eq!((first.channel, first.code, first.sequence), (0, 0x132, 1));
    assert_eq!(first.body, body);
    let second = log[1].as_ref().unwrap();
    assert_eq!(
        (second.channel, second.code, second.sequence),
        (0, 0x133, 2)
    );
    assert_eq!(second.body, body);
}

#[test]
fn mpeg_ts_is_detected_and_invalid_ts_is_skipped() {
    let ts = |n: usize| {
        let mut body = Vec::new();
        for i in 0..n {
            let mut packet = vec![0u8; 188];
            packet[0] = 0x47;
            packet[3] = 0x10 | (i as u8 & 0xF);
            body.extend(packet);
        }
        body
    };
    let good = ts(3);
    let good2 = good.clone();
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        let mut truncated = ts(2);
        truncated.pop();
        peer.send_media(&truncated);
        let mut no_payload_flags = ts(1);
        no_payload_flags[3] = 0;
        peer.send_media(&no_payload_flags);
        peer.send_media(&good2);
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    assert_eq!(source.next_media().unwrap(), good);
    assert_eq!(source.transport(), Some(Transport::MpegTs));
}

#[test]
fn rtp_media_is_recognised_and_passed_through_one_packet_at_a_time() {
    let rtp = [0x80, 0x60, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 9, 9];
    let vtm = FakeVtm::start(move |mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&rtp);
        peer.send_media(&rtp);
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    assert_eq!(source.next_media().unwrap(), rtp);
    assert_eq!(source.next_media().unwrap(), rtp);
    assert_eq!(source.transport(), Some(Transport::Rtp));
}

#[test]
fn raw_packets_are_returned_as_received_whatever_they_contain() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&[0xDE, 0xAD]);
        peer.send_media(&[]);
        peer.send(protocol::CHANNEL_ENCRYPTED_STREAM, 7, &[1, 2, 3]);
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    let a = source.next_raw().unwrap();
    assert_eq!(
        (a.header.channel, a.body.as_slice()),
        (1, &[0xDE, 0xAD][..])
    );
    assert!(source.next_raw().unwrap().body.is_empty());
    let c = source.next_raw().unwrap();
    assert_eq!(
        (c.header.channel, c.header.message_code, c.body),
        (0x0B, 7, vec![1, 2, 3])
    );
}

#[test]
fn encrypted_stream_channel_is_refused() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send(protocol::CHANNEL_ENCRYPTED_STREAM, 0, &ps_packet(1, 32));
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    assert_eq!(
        stream_error(source.next_media()),
        "encrypted VTM stream is not supported"
    );
}

#[test]
fn camera_closing_ends_the_stream() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(1, 32));
    });
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    source.next_media().unwrap();
    assert_eq!(
        stream_error(source.next_media()),
        "camera closed the stream"
    );
}

#[test]
fn a_silent_server_times_out_at_each_stage() {
    // Never answers the handshake.
    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let result = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone());
    assert!(
        matches!(result, Err(Error::DeviceUnreachable)),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));

    // Answers, then sends no media.
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.closed_within(WAIT);
    });
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    assert_eq!(stream_error(source.next_media()), "camera sent no media");

    // Streams, then goes quiet.
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.send_media(&ps_packet(1, 32));
        peer.closed_within(WAIT);
    });
    let mut source = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone()).unwrap();
    source.next_media().unwrap();
    assert_eq!(
        stream_error(source.next_media()),
        "camera stopped sending media"
    );
}

#[test]
fn unreachable_and_garbage_servers_are_errors() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let stop = Arc::new(AtomicBool::new(false));
    let result = MediaSource::open(
        &format!("ysproto://127.0.0.1:{port}/live"),
        fast(),
        stop.clone(),
    );
    assert!(
        matches!(result, Err(Error::DeviceUnreachable)),
        "{result:?}"
    );

    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
        use std::io::Write;
        let _ = peer.sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        peer.closed_within(WAIT);
    });
    let result = MediaSource::open(&vtm.url("a=b"), fast(), stop.clone());
    assert_eq!(stream_error(result), "VTM magic byte not found");
}

#[test]
fn stop_flag_interrupts_a_blocked_read_quickly() {
    let vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let cfg = SessionConfig {
        first_media: Duration::from_secs(30),
        ..fast()
    };
    let worker = std::thread::spawn(move || {
        let mut source = MediaSource::open(&vtm.url("a=b"), cfg, stop2).unwrap();
        let started = Instant::now();
        let result = source.next_media();
        (result, started.elapsed(), vtm)
    });
    std::thread::sleep(Duration::from_millis(200));
    stop.store(true, Ordering::Relaxed);
    let (result, elapsed, _vtm) = worker.join().unwrap();
    assert_eq!(stream_error(result), "stopped");
    assert!(elapsed < Duration::from_secs(1), "stop took {elapsed:?}");
}

#[test]
fn the_connect_budget_covers_redirect_attempts() {
    // Most of the budget passes before a redirect to a black-hole address.
    let vtm = FakeVtm::start(|mut peer| {
        peer.read(WAIT);
        std::thread::sleep(Duration::from_millis(400));
        let redirect = ("key", "ysproto://10.255.255.1:9/live");
        peer.send(
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_RSP,
            &stream_info_rsp(1, None, Some(redirect)),
        );
        peer.closed_within(WAIT);
    });
    let stop = Arc::new(AtomicBool::new(false));
    let cfg = SessionConfig {
        connect: Duration::from_secs(3),
        startup: Duration::from_millis(600),
        ..fast()
    };
    let started = Instant::now();
    let result = MediaSource::open(&vtm.url("a=b"), cfg, stop);
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Err(Error::DeviceUnreachable)),
        "{result:?}"
    );
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn a_stop_request_ends_a_pending_connect() {
    let stop = Arc::new(AtomicBool::new(true));
    let result = MediaSource::open("ysproto://127.0.0.1:9/live", fast(), stop);
    assert_eq!(stream_error(result), "stopped");
}
