//! One VTM TCP connection: framed reads/writes and the `StreamInfo` handshake.

use super::protocol::{
    self, build_stream_info_request, decode_header, encode_packet, parse_stream_info_response,
    Packet, StreamInfoResponse, HEADER_SIZE,
};
use super::SessionConfig;
use crate::error::{Error, Result};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Longest blocking read; bounds how late a stop request is noticed.
const POLL: Duration = Duration::from_millis(50);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Control packets inspected while waiting for `StreamInfoRsp` (as Python).
const MAX_CONTROL_PACKETS: usize = 20;
/// `StreamInfoRsp` result of a playback request for a time without footage.
const NO_RECORDING: u64 = 5402;
/// Redirects followed during the handshake (as Python).
const MAX_REDIRECTS: u32 = 3;

pub(crate) const STOPPED: &str = "stopped";

pub enum Incoming {
    Packet(Packet),
    /// The deadline passed; partial data stays buffered for the next read.
    Timeout,
    Stopped,
    /// The peer closed at a packet boundary.
    Eof,
}

pub struct VtmConn {
    sock: TcpStream,
    buf: Vec<u8>,
    sequence: u16,
}

/// Connects within one overall `timeout` shared by all resolved addresses,
/// checking `stop` between attempts. Name resolution itself cannot be
/// interrupted.
fn connect(host: &str, port: u16, timeout: Duration, stop: &AtomicBool) -> Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|_| Error::Stream("could not resolve the VTM server"))?;
    for addr in addrs {
        if stop.load(Ordering::Relaxed) {
            return Err(Error::Stream(STOPPED));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if let Ok(sock) = TcpStream::connect_timeout(&addr, remaining) {
            // Small framed requests: do not wait for Nagle.
            let _ = sock.set_nodelay(true);
            sock.set_write_timeout(Some(WRITE_TIMEOUT))?;
            return Ok(sock);
        }
    }
    Err(Error::DeviceUnreachable)
}

impl VtmConn {
    pub fn connect(host: &str, port: u16, timeout: Duration, stop: &AtomicBool) -> Result<Self> {
        Ok(Self {
            sock: connect(host, port, timeout, stop)?,
            buf: Vec::new(),
            sequence: 0,
        })
    }

    /// Sends one packet; the sequence number counts up from 0 and wraps at 16 bits.
    pub fn send(&mut self, body: &[u8], channel: u8, message_code: u16) -> Result<()> {
        let packet = encode_packet(body, channel, message_code, self.sequence)?;
        self.sock
            .write_all(&packet)
            .map_err(|_| Error::Stream("could not write to the VTM server"))?;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(())
    }

    fn buffered_packet(&mut self) -> Result<Option<Packet>> {
        let Some(header) = self.buf.first_chunk::<HEADER_SIZE>() else {
            return Ok(None);
        };
        let header = decode_header(header)?;
        let total = HEADER_SIZE + usize::from(header.length);
        if self.buf.len() < total {
            return Ok(None);
        }
        let body = self.buf[HEADER_SIZE..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(Packet { header, body }))
    }

    pub fn read_packet(&mut self, deadline: Instant, stop: &AtomicBool) -> Result<Incoming> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if let Some(packet) = self.buffered_packet()? {
                return Ok(Incoming::Packet(packet));
            }
            if stop.load(Ordering::Relaxed) {
                return Ok(Incoming::Stopped);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(Incoming::Timeout);
            }
            self.sock.set_read_timeout(Some(POLL.min(deadline - now)))?;
            match self.sock.read(&mut chunk) {
                Ok(0) if self.buf.is_empty() => return Ok(Incoming::Eof),
                Ok(0) => return Err(Error::Stream("camera closed the stream mid-packet")),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::Stream("VTM connection failed")),
            }
        }
    }
}

/// Connects to `url`, sends `StreamInfoReq` and returns the connection once
/// `StreamInfoRsp` arrives, following redirects (`result != 0` with a new URL
/// and key) up to three times, as `VtmStreamClient.start`.
pub fn start(
    url: &str,
    cfg: &SessionConfig,
    stop: &AtomicBool,
) -> Result<(VtmConn, StreamInfoResponse)> {
    let deadline = Instant::now() + cfg.startup;
    let playback = protocol::is_playback_url(url);
    let mut url = url.to_owned();
    let mut key: Option<String> = None;
    let mut redirects = 0;
    loop {
        let (host, port) = protocol::parse_vtm_url(&url)?;
        // One startup budget covers every attempt, redirects included.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::DeviceUnreachable);
        }
        let mut conn = VtmConn::connect(&host, port, cfg.connect.min(remaining), stop)?;
        let request = build_stream_info_request(&url, key.as_deref(), None);
        conn.send(
            &request,
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_REQ,
        )?;
        let mut redirect = None;
        for _ in 0..MAX_CONTROL_PACKETS {
            match conn.read_packet(deadline, stop)? {
                Incoming::Packet(packet)
                    if packet.header.message_code == protocol::STREAMINFO_RSP =>
                {
                    let info = parse_stream_info_response(&packet.body)?;
                    if info.result.is_some_and(|r| r != 0) {
                        match (&info.streamurl, &info.vtmstreamkey) {
                            (Some(next), Some(next_key)) if redirects < MAX_REDIRECTS => {
                                redirect = Some((next.clone(), next_key.clone()));
                            }
                            _ if playback && info.result == Some(NO_RECORDING) => {
                                return Err(Error::Stream(
                                    "the camera has no recording at that time",
                                ))
                            }
                            _ => return Err(Error::Stream("the VTM server refused the stream")),
                        }
                    } else {
                        return Ok((conn, info));
                    }
                    break;
                }
                Incoming::Packet(_) => {}
                Incoming::Timeout => return Err(Error::DeviceUnreachable),
                Incoming::Stopped => return Err(Error::Stream(STOPPED)),
                Incoming::Eof => return Err(Error::Stream("the VTM server closed the connection")),
            }
        }
        match redirect {
            Some((next, next_key)) => {
                url = next;
                key = Some(next_key);
                redirects += 1;
            }
            None => return Err(Error::Stream("no stream info from the VTM server")),
        }
    }
}
