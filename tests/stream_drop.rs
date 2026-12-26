//! Dropping a `StreamServer` leaves no thread behind. Own test binary, one
//! test: the count is of the whole process (`/proc/self/task`), so nothing
//! else may run alongside.
#![cfg(target_os = "linux")]

mod common;

use common::*;
use ezvizapi::{SessionConfig, StreamServer, StreamStatus};
use std::time::{Duration, Instant};

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

/// Thread entries can linger a moment after `join` returns.
fn settles_at(expected: usize) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if threads() == expected {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    threads() == expected
}

fn cfg() -> SessionConfig {
    SessionConfig {
        connect: Duration::from_secs(2),
        startup: Duration::from_secs(2),
        first_media: Duration::from_secs(2),
        idle: Duration::from_secs(5),
        reconnect: Duration::from_secs(2),
        keepalive: Duration::from_millis(200),
    }
}

#[test]
fn drop_joins_every_thread() {
    let before = threads();
    let mut vtm = FakeVtm::start(|mut peer| {
        handshake(&mut peer, "s");
        let packet = ps_packet(1, 8000);
        while peer.send_media(&packet) {
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    let with_fake = threads();
    assert!(with_fake > before);

    // Idle server: accept thread only.
    let server = StreamServer::bind(vtm.url("a=b"), cfg(), None).unwrap();
    assert_eq!(threads(), with_fake + 1);
    drop(server);
    assert!(settles_at(with_fake), "idle server leaked a thread");

    // Active stream: accept thread, session thread and the camera's handler.
    let server = StreamServer::bind(vtm.url("a=b"), cfg(), None).unwrap();
    let client = open_get(server.url(), &[]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.status() != StreamStatus::Streaming {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(threads() >= with_fake + 3);
    drop(server);
    // The fake camera's handler ends too, once the proxy closes its socket.
    assert!(settles_at(with_fake), "active stream leaked a thread");
    drop(client);

    // Repeated start/stop does not accumulate threads.
    for _ in 0..10 {
        let server = StreamServer::bind(vtm.url("a=b"), cfg(), None).unwrap();
        let _client = open_get(server.url(), &[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    vtm.shutdown();
    assert!(
        settles_at(before),
        "threads leaked: {} vs {before}",
        threads()
    );
}
