//! Loopback HTTP server that relays one camera session's MPEG bytes unchanged.
//!
//! Threads: one accept thread, plus at most one consumer thread (the active
//! camera session). Both poll a shared stop flag every few milliseconds and
//! [`StreamServer`]'s `Drop` joins them; nothing is detached. Buffers are
//! bounded: a camera packet is at most 64 KiB and goes straight from the VTM
//! socket to the client socket.

use crate::error::{Error, Result};
use crate::media::{MediaKey, StreamDecryptor};
use crate::vtm::conn::STOPPED;
use crate::vtm::media::{MediaSource, Transport};
use crate::vtm::probe::Probe;
use crate::vtm::rtp::{RtpVideo, VideoCodec};
use crate::vtm::{SessionConfig, StreamFormat};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Accept-loop poll interval; bounds how late `Drop` is noticed.
const POLL: Duration = Duration::from_millis(10);
/// Time a client gets to send its request head.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_REQUEST_HEAD: usize = 8 * 1024;
/// A probed session still has its first media for the first client this long
/// after the probe; later the camera session is opened afresh.
const HANDOFF_WINDOW: Duration = Duration::from_secs(5);
/// A client that stops reading is dropped after this long.
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStatus {
    /// No media has reached a client yet.
    Connecting,
    Streaming,
    /// The last session ended; the reason is fixed text without secrets. A new
    /// `GET` starts a fresh session and moves the status back to `Connecting`.
    Ended(String),
}

struct Shared {
    stop: Arc<AtomicBool>,
    /// A session opened at start-up to learn the format, for the first client.
    probe: Mutex<Option<Probe>>,
    status: Mutex<StreamStatus>,
    /// The active consumer's socket, so `Drop` can unblock a stalled write.
    client: Mutex<Option<TcpStream>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Shared {
    fn set_status(&self, status: StreamStatus) {
        *lock(&self.status) = status;
    }
}

/// Serves `GET /<random 128-bit hex token>.ps` on `127.0.0.1:<ephemeral>`.
///
/// The response body is the camera's media bytes, byte for byte (MPEG-PS;
/// MPEG-TS cameras are served under the same URL with a `video/mp2t` type).
/// One consumer at a time: while a session is active another `GET` gets
/// `409 Conflict`. A `GET` starts the camera session; the session ends when the
/// client disconnects, the camera stops, or the server is dropped. Any other
/// path is `404`, other methods `405`; a `Range` header is ignored (always a
/// full `200`); every response has `Connection: close`. If the camera session
/// fails before media arrives the answer is `502`.
///
/// With a [`MediaKey`] the camera's encrypted video NALs are decrypted on the
/// way (MPEG-PS only); the output is still a plain MPEG-PS byte stream.
pub struct StreamServer {
    url: String,
    format: StreamFormat,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl StreamServer {
    /// Serves the camera stream addressed by `vtm_url` (a `ysproto://` URL)
    /// as MPEG-PS (`.ps`). No camera connection is made until a client asks;
    /// if the camera then sends a different format the request fails with `502`.
    pub fn bind(vtm_url: String, cfg: SessionConfig, key: Option<MediaKey>) -> Result<Self> {
        Self::bind_with(vtm_url, cfg, key, StreamFormat::MpegPs, None)
    }

    /// Like [`bind`](Self::bind) for a camera whose format a [`Probe`] already
    /// found: the URL carries that format's extension and the probe's session
    /// goes to the first client.
    pub fn bind_probed(
        vtm_url: String,
        cfg: SessionConfig,
        key: Option<MediaKey>,
        probe: Probe,
    ) -> Result<Self> {
        let format = probe.format;
        Self::bind_with(vtm_url, cfg, key, format, Some(probe))
    }

    fn bind_with(
        vtm_url: String,
        cfg: SessionConfig,
        key: Option<MediaKey>,
        format: StreamFormat,
        probe: Option<Probe>,
    ) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let path = format!("/{:032x}.{}", rand::random::<u128>(), format.extension());
        let url = format!("http://127.0.0.1:{port}{path}");
        let shared = Arc::new(Shared {
            stop: probe
                .as_ref()
                .map_or_else(|| Arc::new(AtomicBool::new(false)), |p| p.stop.clone()),
            probe: Mutex::new(probe),
            status: Mutex::new(StreamStatus::Connecting),
            client: Mutex::new(None),
        });
        let accept = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("ezviz-stream-accept".into())
                .spawn(move || {
                    accept_loop(listener, &path, &vtm_url, cfg, key, format, &shared);
                })?
        };
        Ok(Self {
            url,
            format,
            shared,
            accept: Some(accept),
        })
    }

    /// What the URL serves; also its extension.
    pub fn format(&self) -> StreamFormat {
        self.format
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn status(&self) -> StreamStatus {
        lock(&self.shared.status).clone()
    }
}

impl Drop for StreamServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(client) = lock(&self.shared.client).as_ref() {
            let _ = client.shutdown(Shutdown::Both);
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    path: &str,
    vtm_url: &str,
    cfg: SessionConfig,
    key: Option<MediaKey>,
    format: StreamFormat,
    shared: &Arc<Shared>,
) {
    let mut consumer: Option<JoinHandle<()>> = None;
    while !shared.stop.load(Ordering::Relaxed) {
        if consumer.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(done) = consumer.take() {
                let _ = done.join();
            }
        }
        match listener.accept() {
            Ok((mut sock, _)) => {
                let _ = sock.set_nonblocking(false);
                let _ = sock.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT));
                match read_request(&mut sock, &shared.stop) {
                    Request::Get(target) if target == path => {
                        if consumer.as_ref().is_some_and(JoinHandle::is_finished) {
                            if let Some(done) = consumer.take() {
                                let _ = done.join();
                            }
                        }
                        if consumer.is_some() {
                            respond(&mut sock, 409, "Conflict", "the stream is already in use");
                            continue;
                        }
                        let (Ok(registered), Ok(mut reply)) = (sock.try_clone(), sock.try_clone())
                        else {
                            continue;
                        };
                        *lock(&shared.client) = Some(registered);
                        shared.set_status(StreamStatus::Connecting);
                        let shared = Arc::clone(shared);
                        let vtm_url = vtm_url.to_owned();
                        let key = key.clone();
                        let spawned = thread::Builder::new()
                            .name("ezviz-stream-session".into())
                            .spawn({
                                let shared = Arc::clone(&shared);
                                move || run_session(sock, &vtm_url, cfg, key, format, &shared)
                            });
                        match spawned {
                            Ok(handle) => consumer = Some(handle),
                            Err(_) => {
                                *lock(&shared.client) = None;
                                shared.set_status(StreamStatus::Ended(
                                    "could not start the stream session".into(),
                                ));
                                respond(
                                    &mut reply,
                                    503,
                                    "Service Unavailable",
                                    "could not start the stream session",
                                );
                            }
                        }
                    }
                    Request::Get(_) => respond(&mut sock, 404, "Not Found", "not found"),
                    Request::Other => {
                        respond(
                            &mut sock,
                            405,
                            "Method Not Allowed",
                            "only GET is supported",
                        );
                    }
                    Request::Invalid => respond(&mut sock, 400, "Bad Request", "bad request"),
                    Request::Gone => {}
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // A failed accept (for example EMFILE) is retried after a pause.
            Err(_) => thread::sleep(POLL),
        }
    }
    if let Some(consumer) = consumer {
        let _ = consumer.join();
    }
}

enum Request {
    /// `GET`, with the request path (query string removed).
    Get(String),
    /// Any other method.
    Other,
    Invalid,
    /// The client left, timed out, or the server is stopping.
    Gone,
}

fn read_request(sock: &mut TcpStream, stop: &AtomicBool) -> Request {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let now = Instant::now();
        if stop.load(Ordering::Relaxed) || now >= deadline || head.len() > MAX_REQUEST_HEAD {
            return Request::Gone;
        }
        let _ = sock.set_read_timeout(Some((deadline - now).min(Duration::from_millis(50))));
        match sock.read(&mut chunk) {
            Ok(0) => return Request::Gone,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Request::Gone,
        }
    }
    let line = head
        .split(|&b| b == b'\r')
        .next()
        .and_then(|l| std::str::from_utf8(l).ok())
        .unwrap_or_default();
    let mut parts = line.split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some(target), Some(version), None) if version.starts_with("HTTP/1.") => {
            Request::Get(
                target
                    .split(['?', '#'])
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
            )
        }
        (Some(method), Some(_), Some(version), None)
            if !method.is_empty() && version.starts_with("HTTP/1.") =>
        {
            Request::Other
        }
        _ => Request::Invalid,
    }
}

fn respond(sock: &mut TcpStream, code: u16, reason: &str, body: &str) {
    let _ = write!(
        sock,
        "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: text/plain\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
}

fn reason_text(err: &Error) -> String {
    match err {
        Error::Stream(reason) => (*reason).to_owned(),
        other => other.to_string(),
    }
}

fn run_session(
    mut client: TcpStream,
    vtm_url: &str,
    cfg: SessionConfig,
    key: Option<MediaKey>,
    format: StreamFormat,
    shared: &Shared,
) {
    let reason = relay(&mut client, vtm_url, cfg, key, format, shared);
    let _ = client.shutdown(Shutdown::Both);
    *lock(&shared.client) = None;
    shared.set_status(StreamStatus::Ended(reason));
}

/// Camera media in the served format: decrypted when a key is set, and RTP
/// video rebuilt into an Annex B elementary stream.
struct Output {
    source: MediaSource,
    /// Packets read by the probe, handled before live ones.
    pending: VecDeque<Vec<u8>>,
    key: Option<MediaKey>,
    ps: Option<StreamDecryptor>,
    rtp: Option<RtpVideo>,
    /// The end of the stream, reported after the tail went out.
    ended: Option<Error>,
}

impl Output {
    fn new(source: MediaSource, pending: Vec<Vec<u8>>, key: Option<MediaKey>) -> Self {
        Self {
            source,
            pending: pending.into(),
            key,
            ps: None,
            rtp: None,
            ended: None,
        }
    }

    /// What is being served, once the first media settled it.
    fn format(&self) -> Option<StreamFormat> {
        match self.source.transport()? {
            Transport::MpegPs => Some(StreamFormat::MpegPs),
            Transport::MpegTs => Some(StreamFormat::MpegTs),
            Transport::Rtp => match self.rtp.as_ref()?.codec()? {
                VideoCodec::H264 => Some(StreamFormat::H264),
                VideoCodec::Hevc => Some(StreamFormat::Hevc),
            },
        }
    }

    /// Next bytes for the client. An `Err` ends the stream.
    fn next(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(end) = self.ended.take() {
                return Err(end);
            }
            let media = match self.pending.pop_front() {
                Some(body) => Ok(body),
                None => self.source.next_media(),
            };
            match media {
                Ok(body) => {
                    let out = self.convert(body)?;
                    if !out.is_empty() {
                        return Ok(out);
                    }
                }
                Err(end) => {
                    let tail = if matches!(end, Error::Stream("camera closed the stream")) {
                        self.flush()?
                    } else {
                        Vec::new()
                    };
                    if tail.is_empty() {
                        return Err(end);
                    }
                    self.ended = Some(end);
                    return Ok(tail);
                }
            }
        }
    }

    fn convert(&mut self, body: Vec<u8>) -> Result<Vec<u8>> {
        match self.source.transport() {
            Some(Transport::MpegPs) => match &self.key {
                Some(key) => self
                    .ps
                    .get_or_insert_with(|| StreamDecryptor::new(key.clone(), None))
                    .push(&body),
                None => Ok(body),
            },
            Some(Transport::MpegTs) => match self.key {
                Some(_) => Err(Error::Stream("decrypting MPEG-TS is not supported")),
                None => Ok(body),
            },
            Some(Transport::Rtp) => {
                let rtp = self
                    .rtp
                    .get_or_insert_with(|| RtpVideo::new(self.key.clone()));
                let mut out = Vec::new();
                rtp.push(&body, &mut out)?;
                Ok(out)
            }
            None => Ok(Vec::new()),
        }
    }

    /// Bytes still held back when the camera ends the stream.
    fn flush(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(ps) = &mut self.ps {
            out = ps.finish();
        }
        if let Some(rtp) = &mut self.rtp {
            rtp.finish(&mut out)?;
        }
        Ok(out)
    }
}

/// Relays media until something ends it and returns why.
fn relay(
    client: &mut TcpStream,
    vtm_url: &str,
    cfg: SessionConfig,
    key: Option<MediaKey>,
    announced: StreamFormat,
    shared: &Shared,
) -> String {
    let probe = lock(&shared.probe)
        .take()
        .filter(|p| p.created.elapsed() <= HANDOFF_WINDOW);
    let mut output = match probe {
        Some(probe) => Output::new(probe.source, probe.prefix, key),
        None => match MediaSource::open(vtm_url, cfg, shared.stop.clone()) {
            Ok(source) => Output::new(source, Vec::new(), key),
            Err(err) => return fail_before_media(client, &err),
        },
    };
    let first = match output.next() {
        Ok(first) => first,
        Err(err) => return fail_before_media(client, &err),
    };
    let format = output.format().unwrap_or(announced);
    if !announced.accepts(format) {
        return fail_before_media(
            client,
            &Error::Stream("the camera sends a different format than announced"),
        );
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: {}\r\n\
         Cache-Control: no-store\r\n\r\n",
        format.content_type()
    );
    if client.write_all(head.as_bytes()).is_err() || client.write_all(&first).is_err() {
        return "client disconnected".to_owned();
    }
    shared.set_status(StreamStatus::Streaming);
    loop {
        match output.next() {
            Ok(media) => {
                if client.write_all(&media).is_err() {
                    return if shared.stop.load(Ordering::Relaxed) {
                        STOPPED.to_owned()
                    } else {
                        "client disconnected".to_owned()
                    };
                }
            }
            Err(err) => return reason_text(&err),
        }
    }
}

fn fail_before_media(client: &mut TcpStream, err: &Error) -> String {
    let reason = reason_text(err);
    if reason != STOPPED {
        respond(client, 502, "Bad Gateway", &reason);
    }
    reason
}

// Manual: the URL path is the access token.
impl std::fmt::Debug for StreamServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamServer")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

/// Fetches a stream URL like a player would and writes the body to `out` for
/// `duration` (or until the stream ends). Returns the bytes written; a stream
/// that produced none is an error.
pub fn download(url: &str, out: &Path, duration: Duration) -> Result<u64> {
    let (authority, path) = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .ok_or(Error::Stream("unexpected stream URL"))?;
    let mut sock = TcpStream::connect(authority)?;
    write!(
        sock,
        "GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )?;
    // Bootstrapping the camera happens before the response head arrives.
    sock.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(sock);
    let mut status = String::new();
    reader.read_line(&mut status)?;
    if status.split(' ').nth(1) != Some("200") {
        return Err(Error::Stream("the stream request was rejected"));
    }
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line)? {
            0 => return Err(Error::Stream("the stream response ended early")),
            _ if line == "\r\n" => break,
            _ => {}
        }
    }
    let mut file = File::create(out)?;
    // Elapsed time, not a deadline: a huge `duration` must not overflow.
    let started = Instant::now();
    let mut total = 0u64;
    let mut chunk = [0u8; 64 * 1024];
    reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)))?;
    while started.elapsed() < duration {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                file.write_all(&chunk[..n])?;
                total += n as u64;
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
    }
    file.flush()?;
    if total == 0 {
        return Err(Error::Stream("the stream produced no data"));
    }
    Ok(total)
}
