//! Fakes shared by the streaming integration tests: a VTM TCP server that
//! speaks the ysproto framing, and a routing HTTP server for the cloud API.
#![allow(dead_code)]

use ezvizapi::vtm::protocol;
use ezvizapi::{EzvizClient, Token};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const PS_HEAD: [u8; 4] = [0, 0, 1, 0xBA];

/// ysproto wire header, hand-coded so the fake does not share the crate's
/// codec (`pyezvizapi/streaming/cloud/protocol.py`: magic, channel, length BE,
/// sequence BE, message code BE).
const WIRE_MAGIC: u8 = 0x24;
const WIRE_HEADER: usize = 8;

/// A PS-looking media packet of `len` bytes, distinguishable by `tag`.
pub fn ps_packet(tag: u8, len: usize) -> Vec<u8> {
    let mut body = PS_HEAD.to_vec();
    body.extend((0..len - 4).map(|i| (i as u8).wrapping_mul(31).wrapping_add(tag)));
    body
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let low = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// `StreamInfoRsp` body (fields as in pyezvizapi: 1 result, 4 ssn, 5 key, 7 url).
pub fn stream_info_rsp(result: u64, ssn: Option<&str>, redirect: Option<(&str, &str)>) -> Vec<u8> {
    let mut out = vec![0x08];
    put_varint(&mut out, result);
    let mut put_str = |field: u8, text: &str| {
        out.push(field << 3 | 2);
        put_varint(&mut out, text.len() as u64);
        out.extend_from_slice(text.as_bytes());
    };
    if let Some(ssn) = ssn {
        put_str(4, ssn);
    }
    if let Some((key, url)) = redirect {
        put_str(5, key);
        put_str(7, url);
    }
    out
}

/// A packet read from the client: channel, message code, sequence, body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub channel: u8,
    pub code: u16,
    pub sequence: u16,
    pub body: Vec<u8>,
}

pub struct VtmPeer {
    pub sock: TcpStream,
    pub stop: Arc<AtomicBool>,
    pub index: usize,
}

impl VtmPeer {
    /// Blocks up to `timeout`; `None` on EOF or timeout.
    pub fn read(&mut self, timeout: Duration) -> Option<Received> {
        let deadline = Instant::now() + timeout;
        let mut header = [0u8; WIRE_HEADER];
        self.read_exact(&mut header, deadline)?;
        assert_eq!(header[0], WIRE_MAGIC, "client sent a valid header");
        assert!(
            matches!(header[1], 0x00 | 0x01 | 0x02 | 0x0A | 0x0B),
            "client sent a known channel, got {}",
            header[1]
        );
        let length = u16::from_be_bytes([header[2], header[3]]);
        let mut body = vec![0; usize::from(length)];
        self.read_exact(&mut body, deadline)?;
        Some(Received {
            channel: header[1],
            code: u16::from_be_bytes([header[6], header[7]]),
            sequence: u16::from_be_bytes([header[4], header[5]]),
            body,
        })
    }

    fn read_exact(&mut self, buf: &mut [u8], deadline: Instant) -> Option<()> {
        let mut filled = 0;
        while filled < buf.len() {
            let now = Instant::now();
            if now >= deadline || self.stop.load(Ordering::Relaxed) {
                return None;
            }
            self.sock
                .set_read_timeout(Some((deadline - now).min(Duration::from_millis(50))))
                .ok()?;
            match self.sock.read(&mut buf[filled..]) {
                Ok(0) => return None,
                Ok(n) => filled += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return None,
            }
        }
        Some(())
    }

    pub fn send(&mut self, channel: u8, code: u16, body: &[u8]) -> bool {
        let length = u16::try_from(body.len()).expect("fake VTM body fits in a packet");
        let mut packet = Vec::with_capacity(WIRE_HEADER + body.len());
        packet.push(WIRE_MAGIC);
        packet.push(channel);
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&code.to_be_bytes());
        packet.extend_from_slice(body);
        self.sock.write_all(&packet).is_ok()
    }

    pub fn send_media(&mut self, body: &[u8]) -> bool {
        self.send(protocol::CHANNEL_STREAM, 0, body)
    }

    /// Waits for the client to close: true once the socket reports EOF/reset.
    pub fn closed_within(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut byte = [0u8; 4096];
        while Instant::now() < deadline {
            let _ = self.sock.set_read_timeout(Some(Duration::from_millis(20)));
            match self.sock.read(&mut byte) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => return true,
            }
        }
        false
    }
}

pub struct FakeVtm {
    pub port: u16,
    stop: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    accept: Option<JoinHandle<()>>,
}

impl FakeVtm {
    /// Runs `script` on its own thread for every accepted connection.
    pub fn start(script: impl Fn(VtmPeer) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let threads = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(script);
        let accept = {
            let (stop, threads) = (stop.clone(), threads.clone());
            thread::spawn(move || {
                let mut index = 0;
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            sock.set_nonblocking(false).unwrap();
                            let peer = VtmPeer {
                                sock,
                                stop: stop.clone(),
                                index,
                            };
                            index += 1;
                            let script = script.clone();
                            threads
                                .lock()
                                .unwrap()
                                .push(thread::spawn(move || script(peer)));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        Self {
            port,
            stop,
            threads,
            accept: Some(accept),
        }
    }

    pub fn url(&self, query: &str) -> String {
        format!("ysproto://127.0.0.1:{}/live?{query}", self.port)
    }

    /// Stops and joins every fake thread.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(accept) = self.accept.take() {
            accept.join().unwrap();
        }
        let handles: Vec<_> = self.threads.lock().unwrap().drain(..).collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }
}

impl Drop for FakeVtm {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Standard happy-path script prefix: expects `StreamInfoReq`, answers it.
pub fn handshake(peer: &mut VtmPeer, ssn: &str) -> Option<Received> {
    let req = peer.read(Duration::from_secs(5))?;
    assert_eq!(req.code, protocol::STREAMINFO_REQ);
    assert_eq!(req.channel, protocol::CHANNEL_MESSAGE);
    peer.send(
        protocol::CHANNEL_MESSAGE,
        protocol::STREAMINFO_RSP,
        &stream_info_rsp(0, Some(ssn), None),
    );
    Some(req)
}

// --- plain HTTP client -----------------------------------------------------

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Reads up to EOF (or `limit` body bytes, then drops the connection).
pub fn http_get(url: &str, extra: &[&str], limit: Option<usize>) -> Response {
    let mut stream = open_get(url, extra);
    read_response(&mut stream, limit)
}

pub fn open_get(url: &str, extra: &[&str]) -> TcpStream {
    let rest = url.strip_prefix("http://").unwrap();
    let (authority, path) = rest.split_once('/').unwrap();
    let mut stream = TcpStream::connect(authority).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request = format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\n");
    for header in extra {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    stream
}

pub fn read_response(stream: &mut TcpStream, limit: Option<usize>) -> Response {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').unwrap();
        headers.push((k.to_owned(), v.trim().to_owned()));
    }
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    while limit.is_none_or(|l| body.len() < l) {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    Response {
        status,
        headers,
        body,
    }
}

// --- fake cloud API -----------------------------------------------------------

pub struct FakeCloud {
    pub host: String,
    pub requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

pub struct CloudRequest {
    pub line: String,
    /// The `sessionId` header.
    pub session: String,
    pub body: String,
}

impl FakeCloud {
    /// `route(request_line) -> (status, json)` answers each request.
    pub fn start(route: impl Fn(&str) -> (u16, Value) + Send + 'static) -> Self {
        Self::start_with(move |request| route(&request.line))
    }

    /// Like `start`, for a route that also looks at the session or the body.
    pub fn start_with(route: impl Fn(&CloudRequest) -> (u16, Value) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (requests, stop) = (requests.clone(), stop.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let Ok((sock, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    sock.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(sock);
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let (mut length, mut session) = (0, String::new());
                    loop {
                        let mut header = String::new();
                        reader.read_line(&mut header).unwrap();
                        let Some((name, value)) = header.split_once(':') else {
                            break;
                        };
                        match name.to_ascii_lowercase().as_str() {
                            "content-length" => length = value.trim().parse().unwrap(),
                            "sessionid" => session = value.trim().to_owned(),
                            _ => {}
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let request = CloudRequest {
                        line: line.trim_end().to_owned(),
                        session,
                        body: String::from_utf8(body).unwrap(),
                    };
                    requests.lock().unwrap().push(request.line.clone());
                    let (status, payload) = route(&request);
                    let payload = payload.to_string();
                    let _ = write!(
                        reader.get_mut(),
                        "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    );
                }
            })
        };
        Self {
            host,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for FakeCloud {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Session JWT whose `s` claim is `sign`.
pub fn session_jwt(sign: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    format!(
        "e30.{}.sig",
        URL_SAFE_NO_PAD.encode(json!({"s": sign}).to_string())
    )
}

/// A client logged in against `host` over plain HTTP, with `authAddr` set to
/// `host` as well so `/vtdutoken2` lands on the same fake.
pub fn client_for(host: &str, sign: &str) -> EzvizClient {
    let mut token = Token::new_empty();
    token.feature_code = Some("f".repeat(32));
    token.session_id = Some(session_jwt(sign));
    token.rf_session_id = Some("refresh".into());
    token.api_url = host.to_owned();
    token.service_urls = Some(json!({"authAddr": host}).as_object().unwrap().clone());
    let mut client = EzvizClient::from_token(token).unwrap();
    client.use_plain_http();
    client
}

/// RTP packets shaped like a real EZVIZ camera's HEVC stream (structure and
/// sizes only; all values synthetic): IDMX descriptors on payload type 112 name
/// video payload type 15 while the video itself arrives as 96, AAC audio on
/// 104, empty metadata packets, SSRC 0x55667788, some packets padded.
/// Returns the packets and the Annex B stream they must produce.
pub fn real_shaped_hevc_rtp() -> (Vec<Vec<u8>>, Vec<u8>) {
    fn rtp(
        pt: u8,
        seq: u16,
        ts: u32,
        marker: bool,
        ext: Option<(u16, &[u8])>,
        payload: &[u8],
        pad: u8,
    ) -> Vec<u8> {
        let mut first = 0x80;
        if ext.is_some() {
            first |= 0x10;
        }
        if pad > 0 {
            first |= 0x20;
        }
        let mut p = vec![first, pt | if marker { 0x80 } else { 0 }];
        p.extend(seq.to_be_bytes());
        p.extend(ts.to_be_bytes());
        p.extend(0x5566_7788u32.to_be_bytes());
        if let Some((profile, data)) = ext {
            p.extend(profile.to_be_bytes());
            p.extend(((data.len() / 4) as u16).to_be_bytes());
            p.extend_from_slice(data);
        }
        p.extend_from_slice(payload);
        if pad > 0 {
            p.extend(vec![0; usize::from(pad) - 1]);
            p.push(pad);
        }
        p
    }
    let mut packets = Vec::new();
    let mut es = Vec::new();
    let (mut video_seq, mut audio_seq, mut meta_seq) = (4000u16, 700u16, 90u16);
    // Descriptor packet: 0x40 info, 0x45 stream list (hevc, "payload type" 15), 0x41.
    let mut descriptors = vec![0x40, 0x0e];
    descriptors.extend([0x48, 0x4B, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
    descriptors.extend([
        0x45, 0x0a, 0x24, 0x0f, 0, 0x45, 0x91, 0xBD, 0xFF, 0xFF, 0xFF, 0xFF,
    ]);
    descriptors.extend([0x41, 0x0a, 0x48, 0x4B, 0, 1, 1, 2, 3, 4, 5, 6]);
    while descriptors.len() % 4 != 0 {
        descriptors.push(0);
    }
    packets.push(rtp(
        112,
        meta_seq,
        0,
        false,
        Some((1, &descriptors)),
        &[],
        0,
    ));
    meta_seq += 1;
    let native = [0x80, 0x06, 0, 1, 0x11, 0x21, 2, 1];
    let nal = |header: [u8; 2], size: usize, fill: u8| {
        let mut n = header.to_vec();
        n.extend((0..size).map(|i| (i as u8).wrapping_mul(7).wrapping_add(fill) | 1));
        n
    };
    let mut frame = |packets: &mut Vec<Vec<u8>>, es: &mut Vec<u8>, ts: u32, nals: Vec<Vec<u8>>| {
        for (i, n) in nals.iter().enumerate() {
            let last = i == nals.len() - 1;
            es.extend([0, 0, 0, 1]);
            es.extend(n);
            if n.len() <= 900 {
                packets.push(rtp(96, video_seq, ts, last, Some((0x4000, &native)), n, 0));
                video_seq = video_seq.wrapping_add(1);
            } else {
                // FU (type 49) fragments of 800 bytes.
                let kind = (n[0] >> 1) & 0x3F;
                let body = &n[2..];
                let pieces: Vec<_> = body.chunks(800).collect();
                for (j, piece) in pieces.iter().enumerate() {
                    let (s, e) = (j == 0, j == pieces.len() - 1);
                    let mut payload = vec![(n[0] & 0x81) | (49 << 1), n[1]];
                    payload.push(if s { 0x80 } else { 0 } | if e { 0x40 } else { 0 } | kind);
                    payload.extend_from_slice(piece);
                    let pad = if j % 3 == 2 { 4 } else { 0 };
                    packets.push(rtp(
                        96,
                        video_seq,
                        ts,
                        last && e,
                        Some((0x4000, &native)),
                        &payload,
                        pad,
                    ));
                    video_seq = video_seq.wrapping_add(1);
                }
            }
        }
    };
    let mut ts = 90_000u32;
    for picture in 0..12u8 {
        let nals = if picture % 6 == 0 {
            vec![
                nal([0x40, 1], 20, 1),
                nal([0x42, 1], 40, 2),
                nal([0x44, 1], 8, 3),
                nal([0x26, 1], 2600, 4),
            ]
        } else {
            vec![nal(
                [0x02, 1],
                if picture % 2 == 0 { 300 } else { 1700 },
                picture,
            )]
        };
        frame(&mut packets, &mut es, ts, nals);
        // AAC audio (payload starts 0x00) and a metadata packet between pictures.
        packets.push(rtp(
            104,
            audio_seq,
            ts / 2,
            false,
            Some((0x4000, &native)),
            &[0, 0x10, 0, 0x20, 1, 2, 3, 4],
            0,
        ));
        audio_seq += 1;
        if picture % 4 == 0 {
            packets.push(rtp(
                112,
                meta_seq,
                ts,
                false,
                Some((0x1005, &[0x10, 3, 0x80, 0])),
                &[],
                0,
            ));
            meta_seq += 1;
        }
        ts += 6000;
    }
    (packets, es)
}
