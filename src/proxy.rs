//! Loopback HTTP server that relays one camera session's MPEG bytes unchanged.
//!
//! Threads: one accept thread, plus at most one consumer thread (the active
//! camera session). Both poll a stop flag every few milliseconds and
//! [`StreamServer`]'s `Drop` joins them; nothing is detached. While the consumer
//! waits for the camera to come back, the accept thread checks that the client
//! is still there. Buffers are bounded: a camera packet is at most 64 KiB and
//! goes straight from the VTM socket to the client socket.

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

/// Supplies a fresh VTM URL; see [`StreamServer::reconnect_with`].
type RefreshUrl = Box<dyn FnMut(&Arc<AtomicBool>, Instant) -> Result<String> + Send>;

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
/// Pause before the second attempt to reopen a dropped camera session; the first
/// is immediate. The pause then doubles up to `MAX_PAUSE`.
const FIRST_PAUSE: Duration = Duration::from_millis(200);
const MAX_PAUSE: Duration = Duration::from_secs(2);
/// A camera that drops sooner than this after a reconnect has not recovered: the
/// outage goes on.
const RECOVERED_AFTER: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStatus {
    /// No media has reached a client yet.
    Connecting,
    /// Also while a dropped camera session is being reopened.
    Streaming,
    /// The last session ended; the reason is fixed text without secrets. A new
    /// `GET` starts a fresh session and moves the status back to `Connecting`.
    Ended(String),
}

struct Shared {
    stop: Arc<AtomicBool>,
    /// The camera's address; a reconnect may replace it.
    vtm_url: Mutex<String>,
    /// A session opened at start-up to learn the format, for the first client.
    probe: Mutex<Option<Probe>>,
    status: Mutex<StreamStatus>,
    /// The active consumer's socket, so `Drop` can unblock a stalled write.
    client: Mutex<Option<TcpStream>>,
    /// Re-bootstraps the VTM URL when the camera session drops mid-stream.
    refresh_url: Mutex<Option<RefreshUrl>>,
    /// The session waits for the camera to come back. It writes nothing to the
    /// client meanwhile, so it cannot notice the client leaving.
    reconnecting: AtomicBool,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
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
/// client disconnects, the server is dropped, or the camera stops and does not
/// come back (see [`reconnect_with`](Self::reconnect_with)). Any other path is
/// `404`, other methods `405`; a `Range` header is ignored (always a full
/// `200`); every response has `Connection: close`. If the camera session fails
/// before media arrives the answer is `502`.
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
            vtm_url: Mutex::new(vtm_url),
            probe: Mutex::new(probe),
            status: Mutex::new(StreamStatus::Connecting),
            client: Mutex::new(None),
            refresh_url: Mutex::new(None),
            reconnecting: AtomicBool::new(false),
        });
        let accept = {
            let shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("ezviz-stream-accept".into())
                .spawn(move || {
                    accept_loop(listener, &path, cfg, key, format, &shared);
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

    /// Reopens the camera session when it drops after media started flowing, so
    /// that the same HTTP response goes on. Gives up after
    /// [`SessionConfig::reconnect`]. Without this the response ends when the
    /// camera session does.
    ///
    /// The current URL gets the first attempt; before each later one `refresh` is
    /// asked for a new URL. It gets the session's stop flag and the time to give
    /// up. Dropping the server waits for it, so it should heed both.
    pub fn reconnect_with<F>(self, refresh: F) -> Self
    where
        F: FnMut(&Arc<AtomicBool>, Instant) -> Result<String> + Send + 'static,
    {
        *lock(&self.shared.refresh_url) = Some(Box::new(refresh));
        self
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
    cfg: SessionConfig,
    key: Option<MediaKey>,
    format: StreamFormat,
    shared: &Arc<Shared>,
) {
    let mut consumer: Option<JoinHandle<()>> = None;
    // Stops the active session; `shared.stop` stops the whole server.
    let mut session_stop = Arc::new(AtomicBool::new(false));
    while !shared.stop.load(Ordering::Relaxed) {
        if consumer.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(done) = consumer.take() {
                let _ = done.join();
            }
        }
        if shared.reconnecting.load(Ordering::Relaxed) && client_left(shared) {
            session_stop.store(true, Ordering::Relaxed);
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
                        session_stop = Arc::new(AtomicBool::new(false));
                        let shared = Arc::clone(shared);
                        let key = key.clone();
                        let spawned = thread::Builder::new()
                            .name("ezviz-stream-session".into())
                            .spawn({
                                let shared = Arc::clone(&shared);
                                let stop = Arc::clone(&session_stop);
                                move || run_session(sock, cfg, key, format, &stop, &shared)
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
    session_stop.store(true, Ordering::Relaxed);
    if let Some(consumer) = consumer {
        let _ = consumer.join();
    }
}

/// Whether the active client has closed its connection. Its request was all it
/// had to say, so anything it still sends is dropped.
fn client_left(shared: &Shared) -> bool {
    let client = lock(&shared.client);
    let Some(mut client) = client.as_ref() else {
        return false;
    };
    let _ = client.set_read_timeout(Some(Duration::from_millis(1)));
    match client.read(&mut [0u8; 256]) {
        Ok(n) => n == 0,
        Err(e) => !matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        ),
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
    cfg: SessionConfig,
    key: Option<MediaKey>,
    format: StreamFormat,
    stop: &Arc<AtomicBool>,
    shared: &Shared,
) {
    let reason = relay(&mut client, cfg, key, format, stop, shared);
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
    cfg: SessionConfig,
    key: Option<MediaKey>,
    announced: StreamFormat,
    stop: &Arc<AtomicBool>,
    shared: &Shared,
) -> String {
    let probe = lock(&shared.probe)
        .take()
        .filter(|p| p.created.elapsed() <= HANDOFF_WINDOW);
    let mut output = match probe {
        Some(probe) => Output::new(probe.source, probe.prefix, key.clone()),
        None => {
            let url = lock(&shared.vtm_url).clone();
            match MediaSource::open(&url, cfg, Arc::clone(stop)) {
                Ok(source) => Output::new(source, Vec::new(), key.clone()),
                Err(err) => return fail_before_media(client, &err),
            }
        }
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
    let mut outage: Option<Outage> = None;
    loop {
        let media = match output.next() {
            Ok(media) => media,
            Err(err) if is_final(&err) || lock(&shared.refresh_url).is_none() => {
                return end_reason(&err, shared);
            }
            Err(err) => {
                if outage.as_ref().is_some_and(|o| o.is_over(cfg.reconnect)) {
                    outage = None;
                }
                let outage = outage.get_or_insert_with(|| Outage::begin(cfg.reconnect));
                shared.reconnecting.store(true, Ordering::Relaxed);
                let reopened = reopen(outage, err, cfg, key.as_ref(), announced, stop, shared);
                shared.reconnecting.store(false, Ordering::Relaxed);
                match reopened {
                    Ok((reopened, first)) => {
                        output = reopened;
                        first
                    }
                    Err(err) => return end_reason(&err, shared),
                }
            }
        };
        if client.write_all(&media).is_err() {
            return end_reason(&Error::Stream(STOPPED), shared);
        }
    }
}

/// Why a session ended. When it was cut off although the server goes on, the
/// client left.
fn end_reason(err: &Error, shared: &Shared) -> String {
    if matches!(err, Error::Stream(STOPPED)) && !shared.stop.load(Ordering::Relaxed) {
        return "client disconnected".to_owned();
    }
    reason_text(err)
}

/// Errors that another attempt cannot fix. Failing to detect a codec or the
/// encryption is not one of them: that session may just have ended too early.
fn is_final(err: &Error) -> bool {
    matches!(
        err,
        Error::SessionExpired
            | Error::CredentialsRequired
            | Error::MfaRequired
            | Error::Unsupported(_)
            | Error::Api {
                code: Some(401 | 403),
                ..
            }
            | Error::Stream(
                STOPPED
                    | "encrypted VTM stream is not supported"
                    | "unsupported RTP video codec"
                    | "conflicting RTP video codecs advertised"
                    | "decrypting MPEG-TS is not supported"
                    | "the camera sends a different format than announced"
            )
    )
}

/// A time in which the camera keeps dropping. When a reopened session drops again
/// right away, the pauses and the time limit carry on, so that such a camera is
/// neither hammered nor retried forever.
struct Outage {
    deadline: Instant,
    /// Before the next attempt.
    pause: Duration,
    /// When the camera last came back.
    reopened: Instant,
}

impl Outage {
    fn begin(limit: Duration) -> Self {
        let now = Instant::now();
        Self {
            deadline: now + limit,
            pause: Duration::ZERO,
            reopened: now,
        }
    }

    /// Whether the camera has stayed up long enough to count as recovered.
    fn is_over(&self, limit: Duration) -> bool {
        self.reopened.elapsed() >= RECOVERED_AFTER.min(limit)
    }
}

/// Connects afresh and waits for the first media of the reconnected session.
fn open_output(
    url: &str,
    cfg: SessionConfig,
    key: Option<MediaKey>,
    announced: StreamFormat,
    stop: Arc<AtomicBool>,
) -> Result<(Output, Vec<u8>)> {
    let mut output = Output::new(MediaSource::open(url, cfg, stop)?, Vec::new(), key);
    let first = output.next()?;
    let format = output.format().unwrap_or(announced);
    if !announced.accepts(format) {
        return Err(Error::Stream(
            "the camera sends a different format than announced",
        ));
    }
    Ok((output, first))
}

/// Reopens the camera session for a stream already in progress. The current URL
/// gets the first attempt of an outage, each later one asks for a fresh URL.
/// `last` is why the session dropped: the reason to give if no attempt fails.
fn reopen(
    outage: &mut Outage,
    mut last: Error,
    cfg: SessionConfig,
    key: Option<&MediaKey>,
    announced: StreamFormat,
    stop: &Arc<AtomicBool>,
    shared: &Shared,
) -> Result<(Output, Vec<u8>)> {
    loop {
        let pause = outage.pause;
        if Instant::now() + pause >= outage.deadline {
            return Err(last);
        }
        if !sleep_unless_stopped(pause, stop) {
            return Err(Error::Stream(STOPPED));
        }
        outage.pause = (pause * 2).clamp(FIRST_PAUSE, MAX_PAUSE);
        if !pause.is_zero() {
            let fresh = lock(&shared.refresh_url)
                .as_mut()
                .map(|refresh| refresh(stop, outage.deadline));
            match fresh {
                Some(Ok(url)) => *lock(&shared.vtm_url) = url,
                Some(Err(err)) if is_final(&err) => return Err(err),
                Some(Err(err)) => last = err,
                None => {}
            }
        }
        let left = outage.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(last);
        }
        // `idle` stays as it is: it applies long after this attempt.
        let attempt = SessionConfig {
            connect: cfg.connect.min(left),
            startup: cfg.startup.min(left),
            first_media: cfg.first_media.min(left),
            ..cfg
        };
        let url = lock(&shared.vtm_url).clone();
        match open_output(&url, attempt, key.cloned(), announced, Arc::clone(stop)) {
            Ok(reopened) => {
                outage.reopened = Instant::now();
                return Ok(reopened);
            }
            Err(err) if is_final(&err) => return Err(err),
            Err(err) => last = err,
        }
    }
}

/// Sleeps for `duration`, returning false early when `stop` is set.
fn sleep_unless_stopped(duration: Duration, stop: &AtomicBool) -> bool {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Relaxed) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        thread::sleep(POLL.min(remaining));
    }
    false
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
