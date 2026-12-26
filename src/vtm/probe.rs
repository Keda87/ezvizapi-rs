//! Startup probe: connects to the camera and reads just enough media to know
//! what it sends, so the server's URL can carry the right extension. The
//! session and the packets read are kept for the first client.

use super::media::{MediaSource, Transport};
use super::rtp::{Detector, VideoCodec};
use super::{SessionConfig, StreamFormat};
use crate::error::{Error, Result};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

/// A live camera session whose format is known.
pub struct Probe {
    pub format: StreamFormat,
    pub(crate) source: MediaSource,
    /// Media bodies read while probing, to be replayed before live data.
    pub(crate) prefix: Vec<Vec<u8>>,
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) created: Instant,
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

fn format_of(codec: VideoCodec) -> StreamFormat {
    match codec {
        VideoCodec::H264 => StreamFormat::H264,
        VideoCodec::Hevc => StreamFormat::Hevc,
    }
}

/// Connects to `url` and reads media until its format is known.
pub fn probe(url: &str, cfg: SessionConfig) -> Result<Probe> {
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = MediaSource::open(url, cfg, stop.clone())?;
    let mut prefix = Vec::new();
    let mut detector = Detector::default();
    // `idle` restarts with every packet, so a camera that keeps sending data
    // the detector cannot use needs its own bound.
    let started = Instant::now();
    let format = loop {
        if started.elapsed() >= cfg.first_media {
            return Err(Error::Stream("could not detect the stream format in time"));
        }
        let body = match source.next_media() {
            Ok(body) => body,
            // The camera ended while an RTP codec was still open: use what was seen.
            Err(Error::Stream("camera closed the stream"))
                if source.transport() == Some(Transport::Rtp) =>
            {
                break format_of(detector.finish()?.codec);
            }
            Err(err) => return Err(err),
        };
        let transport = source.transport();
        if transport == Some(Transport::Rtp) {
            let detected = detector.push(&body)?;
            prefix.push(body);
            if let Some(detected) = detected {
                break format_of(detected.codec);
            }
        } else {
            prefix.push(body);
            break match transport {
                Some(Transport::MpegTs) => StreamFormat::MpegTs,
                _ => StreamFormat::MpegPs,
            };
        }
    };
    Ok(Probe {
        format,
        source,
        prefix,
        stop,
        created: Instant::now(),
    })
}
