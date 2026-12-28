//! Cloud VTM/VTDU streaming, live and from the SD card: bootstrap, ysproto
//! framing and media source.

pub mod bootstrap;
pub mod conn;
pub mod media;
pub mod playback;
pub mod probe;
pub mod protocol;
pub mod rtp;

use std::time::Duration;

/// Timeouts for one camera session. Every wait is also cut short by the
/// session's stop flag, so `Drop` never waits for these. A TCP connect cannot
/// be interrupted: all addresses together are bounded by `connect` (and the
/// startup budget); only name resolution has no bound. Nor can the cloud request
/// of a reconnect: `Drop` waits for the one in progress, up to 5 seconds, or 30
/// when it refreshes the session.
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// TCP connect, per address.
    pub connect: Duration,
    /// Connecting plus the `StreamInfoRsp` exchange, redirects included.
    pub startup: Duration,
    /// From the start of the session to the first recognised media packet.
    pub first_media: Duration,
    /// Longest gap between media packets before the stream is declared dead.
    pub idle: Duration,
    /// How long a stream server tries to reopen a dropped camera session before
    /// it ends the stream; zero turns that off. No attempt starts later, but the
    /// last one may still finish. A camera that drops again right after a
    /// reconnect gets no extra time.
    pub reconnect: Duration,
    pub keepalive: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            startup: Duration::from_secs(10),
            first_media: Duration::from_secs(10),
            idle: Duration::from_secs(20),
            reconnect: Duration::from_secs(30),
            keepalive: Duration::from_secs(5),
        }
    }
}

/// The byte stream a [`StreamServer`](crate::StreamServer) serves, and the
/// extension of its URL (which players use to pick a demuxer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamFormat {
    /// MPEG program stream (`.ps`): the camera's PS bytes.
    MpegPs,
    /// MPEG transport stream (`.ts`): the camera's TS bytes.
    MpegTs,
    /// Annex B H.264 elementary stream (`.h264`), from RTP cameras.
    H264,
    /// Annex B HEVC elementary stream (`.hevc`), from RTP cameras.
    Hevc,
}

impl StreamFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::MpegPs => "ps",
            Self::MpegTs => "ts",
            Self::H264 => "h264",
            Self::Hevc => "hevc",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::MpegPs => "video/mp2p",
            Self::MpegTs => "video/mp2t",
            Self::H264 => "video/h264",
            Self::Hevc => "video/h265",
        }
    }

    /// A server announced as `self` can serve `actual` under the same URL:
    /// the format is exact, except that an announced PS also carries a camera's TS.
    pub(crate) fn accepts(self, actual: Self) -> bool {
        self == actual || (self == Self::MpegPs && actual == Self::MpegTs)
    }
}
