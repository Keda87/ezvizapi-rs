//! Camera media source: keeps a VTM session alive and yields clean media bodies.

use super::conn::{self, Incoming, VtmConn, STOPPED};
use super::protocol::{self, Packet};
use super::SessionConfig;
use crate::error::{Error, Result};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

/// What the camera sends on the stream channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    MpegPs,
    MpegTs,
    /// RTP packets, one per VTM stream packet (see [`super::rtp`]).
    Rtp,
}

enum Detected {
    Known(Transport),
    Unknown,
}

const PS_START: [u8; 4] = [0, 0, 1, 0xBA];

/// Whole 188-byte TS packets with sync bytes and payload/adaptation flags
/// (`_is_valid_mpegts_body`).
fn is_valid_mpegts(body: &[u8]) -> bool {
    body.len() >= 188
        && body.len() % 188 == 0
        && body
            .as_chunks::<188>()
            .0
            .iter()
            .all(|p| p[0] == 0x47 && p[3] & 0x30 != 0)
}

fn detect(body: &[u8]) -> Detected {
    if body.starts_with(&PS_START) {
        Detected::Known(Transport::MpegPs)
    } else if body.first() == Some(&0x47) {
        if is_valid_mpegts(body) {
            Detected::Known(Transport::MpegTs)
        } else {
            Detected::Unknown
        }
    } else if body.first().is_some_and(|b| b >> 6 == 2) {
        Detected::Known(Transport::Rtp)
    } else {
        Detected::Unknown
    }
}

pub struct MediaSource {
    conn: VtmConn,
    stream_ssn: Option<String>,
    cfg: SessionConfig,
    stop: Arc<AtomicBool>,
    transport: Option<Transport>,
    /// A recording's last packet arrives on a channel of its own.
    playback: bool,
    next_keepalive: Instant,
    media_deadline: Instant,
}

impl MediaSource {
    /// Runs the handshake; the media clocks start once it succeeds.
    pub fn open(url: &str, cfg: SessionConfig, stop: Arc<AtomicBool>) -> Result<Self> {
        let (conn, info) = conn::start(url, &cfg, &stop)?;
        let now = Instant::now();
        Ok(Self {
            conn,
            stream_ssn: info.streamssn.filter(|s| !s.is_empty()),
            cfg,
            stop,
            transport: None,
            playback: protocol::is_playback_url(url),
            next_keepalive: now + cfg.keepalive,
            media_deadline: now + cfg.first_media,
        })
    }

    pub fn transport(&self) -> Option<Transport> {
        self.transport
    }

    fn keepalive(&mut self, message_code: u16) -> Result<()> {
        if let Some(ssn) = &self.stream_ssn {
            let body = protocol::build_keepalive_request(ssn);
            self.conn
                .send(&body, protocol::CHANNEL_MESSAGE, message_code)?;
        }
        self.next_keepalive = Instant::now() + self.cfg.keepalive;
        Ok(())
    }

    /// Next stream-channel packet as the camera sent it (any content, including
    /// the encrypted channel), keeping the session alive meanwhile. Ends with
    /// an `Err` carrying the reason.
    fn next_packet(&mut self) -> Result<Packet> {
        loop {
            let deadline = self.next_keepalive.min(self.media_deadline);
            match self.conn.read_packet(deadline, &self.stop)? {
                Incoming::Stopped => return Err(Error::Stream(STOPPED)),
                Incoming::Eof => return Err(Error::Stream("camera closed the stream")),
                Incoming::Timeout => {
                    let now = Instant::now();
                    if now >= self.media_deadline {
                        return Err(Error::Stream(if self.transport.is_some() {
                            "camera stopped sending media"
                        } else {
                            "camera sent no media"
                        }));
                    }
                    if now >= self.next_keepalive {
                        self.keepalive(protocol::KEEPALIVE_REQ)?;
                    }
                }
                Incoming::Packet(packet) => {
                    if packet.header.message_code == protocol::KEEPALIVE_REQ {
                        self.keepalive(protocol::KEEPALIVE_RSP)?;
                    } else if matches!(
                        packet.header.channel,
                        protocol::CHANNEL_STREAM | protocol::CHANNEL_ENCRYPTED_STREAM
                    ) || (self.playback
                        && packet.header.channel == protocol::CHANNEL_PLAYBACK_STREAM)
                    {
                        return Ok(packet);
                    }
                }
            }
        }
    }

    /// Next stream packet exactly as received, for capturing camera data.
    pub fn next_raw(&mut self) -> Result<Packet> {
        let packet = self.next_packet()?;
        self.media_deadline = Instant::now() + self.cfg.idle;
        Ok(packet)
    }

    /// Next media body, unchanged. Until the transport is recognised, packets
    /// that are not media are dropped, as `_peek_cloud_transport` does. Every
    /// end of the stream is an `Err` carrying the reason.
    pub fn next_media(&mut self) -> Result<Vec<u8>> {
        loop {
            let packet = self.next_packet()?;
            if packet.encrypted() {
                return Err(Error::Stream("encrypted VTM stream is not supported"));
            }
            if packet.body.is_empty() {
                continue;
            }
            if self.transport.is_none() {
                match detect(&packet.body) {
                    Detected::Known(transport) => self.transport = Some(transport),
                    Detected::Unknown => continue,
                }
            }
            self.media_deadline = Instant::now() + self.cfg.idle;
            return Ok(packet.body);
        }
    }
}

// Manual: the session id must not reach logs.
impl std::fmt::Debug for MediaSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaSource")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}
