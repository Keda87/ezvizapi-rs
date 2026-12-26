//! Incremental MPEG-PS decryption (`_BufferedStreamPayloadDecryptor`).
//!
//! Camera packets split PES packets arbitrarily and a NAL can continue across
//! adjacent video PES packets, so complete bytes are decrypted in chunks that
//! end where [`decryptable_prefix_length`] says it is safe.
//!
//! Deviation from Python: a camera without audio never ends its trailing video
//! run, so Python would buffer for the whole session. Once a run exceeds
//! [`SPLIT_THRESHOLD`], this decryptor also cuts at the start of a PES packet
//! that begins a new picture with its first NAL at the payload start: the
//! decrypt state is reset there anyway, so the output equals decrypting the
//! run in one piece. For encrypted NAL headers (mode 0) the new NAL must also
//! open with a start code followed by a block that decrypts to a plausible
//! header, which is what the decryptor itself requires to accept a NAL start. For the same reason, header-size detection reads the whole
//! buffered run: the video never appears in the decryptable prefix.

use super::crypto::MediaKey;
use super::mpegps::{
    complete_packet_ranges, decryptable_prefix_length, is_video_stream_id, packet_pts,
    pes_payload_start,
};
use super::nal::{
    decrypt_ps_video, detect_header_size, find_encrypted_start_codes, find_h264_start_codes,
    find_hevc_start_codes,
};
use crate::error::{Error, Result};

/// Buffered video run size from which picture-boundary cuts are considered.
const SPLIT_THRESHOLD: usize = 64 * 1024;
/// Detection gives up (as Python) once this much is buffered undetected.
const MAX_AUTO_PROBE_BYTES: usize = 8 * 1024 * 1024;
/// Nothing decryptable within this much data: the stream is not usable.
const MAX_BUFFER: usize = 16 * 1024 * 1024;

pub struct StreamDecryptor {
    /// Buffer length below which a failed attempt is not repeated (keeps
    /// scanning linear when nothing can be cut yet).
    retry_at: usize,
    key: MediaKey,
    /// Clear NAL header length; `None` until detected.
    header_size: Option<usize>,
    buffer: Vec<u8>,
    /// Buffer length at the last whole-buffer detection attempt.
    probe_scanned: usize,
}

impl StreamDecryptor {
    /// `header_size`: `None` to detect it from the stream.
    pub fn new(key: MediaKey, header_size: Option<usize>) -> Self {
        Self {
            retry_at: 0,
            key,
            header_size,
            buffer: Vec::new(),
            probe_scanned: 0,
        }
    }

    fn decrypt_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.header_size.is_none() {
            match detect_header_size(chunk, &self.key, None) {
                Some(size) => self.header_size = Some(size),
                None => return decrypt_ps_video(chunk, &self.key, Some(2)),
            }
        }
        decrypt_ps_video(chunk, &self.key, self.header_size)
    }

    /// Feeds camera bytes; returns the decrypted bytes that are ready (possibly none).
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        if self.buffer.len() < self.retry_at {
            return Ok(Vec::new());
        }
        let mut end = decryptable_prefix_length(&self.buffer);
        if self.buffer.len() - end >= SPLIT_THRESHOLD {
            if let Some(split) = self.picture_split(end) {
                end = split;
            }
        }
        if end == 0 {
            if self.buffer.len() > MAX_BUFFER
                || (self.header_size.is_none() && self.buffer.len() > MAX_AUTO_PROBE_BYTES)
            {
                return Err(Error::Stream("could not find video to decrypt"));
            }
            self.defer();
            return Ok(Vec::new());
        }
        if self.header_size.is_none() {
            let mut detected = detect_header_size(&self.buffer[..end], &self.key, None);
            if detected.is_none()
                && self.buffer.len() - end >= SPLIT_THRESHOLD
                && self.buffer.len() >= self.probe_scanned + SPLIT_THRESHOLD
            {
                // A no-audio stream withholds its video from the decryptable
                // prefix, so detect from the whole buffer instead; rescan only
                // after another threshold of data arrived.
                self.probe_scanned = self.buffer.len();
                detected = detect_header_size(&self.buffer, &self.key, None);
            }
            match detected {
                Some(size) => self.header_size = Some(size),
                None if self.buffer.len() > MAX_AUTO_PROBE_BYTES => {
                    return Err(Error::Stream("could not detect the video encryption mode"));
                }
                None => {
                    self.defer();
                    return Ok(Vec::new());
                }
            }
        }
        self.retry_at = 0;
        let chunk: Vec<u8> = self.buffer.drain(..end).collect();
        Ok(self.decrypt_chunk(&chunk))
    }

    fn defer(&mut self) {
        let len = self.buffer.len();
        let limit = if self.header_size.is_none() {
            MAX_AUTO_PROBE_BYTES
        } else {
            MAX_BUFFER
        };
        // Never back off past the point where the limit check must run.
        self.retry_at = (len + (len / 8).max(4096)).min(limit + 1);
    }

    /// Decrypts whatever is left at the end of the stream.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.buffer.is_empty() {
            return Vec::new();
        }
        let chunk = std::mem::take(&mut self.buffer);
        self.decrypt_chunk(&chunk)
    }

    /// Start of the last PES packet after `from` that begins a new picture
    /// cleanly (see module docs). Only for the clear-header modes.
    fn picture_split(&self, from: usize) -> Option<usize> {
        let size = self.header_size?;
        let find = match size {
            0 => None,
            1 => Some(find_h264_start_codes as fn(&[u8], usize, usize) -> Vec<(usize, usize)>),
            _ => Some(find_hevc_start_codes as fn(&[u8], usize, usize) -> Vec<(usize, usize)>),
        };
        let data = &self.buffer;
        let mut previous_pts = None;
        let mut split = None;
        for range in complete_packet_ranges(data, false, 0) {
            if !is_video_stream_id(range.stream_id) {
                continue;
            }
            let pts = packet_pts(data, range.start, range.end);
            let payload_start = pes_payload_start(data, range.start)?;
            let clean_start = match find {
                Some(find) => find(data, payload_start, range.end)
                    .first()
                    .is_some_and(|&(pos, _)| pos == payload_start),
                // Encrypted header: the payload must open with a start code
                // the decryptor itself accepts (short clear PPS included).
                None => find_encrypted_start_codes(data, payload_start, range.end, &self.key)
                    .first()
                    .is_some_and(|&(pos, _)| pos == payload_start),
            };
            let begins_picture = range.start > from
                && pts.is_some()
                && pts != previous_pts
                && data[range.start + 6] & 0x04 != 0
                && clean_start;
            if begins_picture {
                split = Some(range.start);
            }
            if pts.is_some() {
                previous_pts = pts;
            }
        }
        split
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A video PES with a PTS and the data-alignment flag set.
    fn pes(pts: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0xE0];
        out.extend_from_slice(&u16::try_from(payload.len() + 8).unwrap().to_be_bytes());
        out.extend_from_slice(&[
            0x84,
            0x80,
            5,
            0x21 | ((pts >> 29) & 0x0E) as u8,
            (pts >> 22) as u8,
            (pts >> 14) as u8 | 1,
            (pts >> 7) as u8,
            (pts << 1) as u8 | 1,
        ]);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn encrypted_header_pictures_opening_with_a_short_pps_are_released_early() {
        let key = MediaKey::from_camera_key("ABCDEF");
        let mut idr = [0x55u8; 16];
        idr[0] = 0x65;
        let mut payload = vec![0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, 0, 0, 0, 1];
        payload.extend_from_slice(&key.encrypt_block(&idr));
        payload.resize(4096, 0x55);
        let mut input = vec![0, 0, 1, 0xBA, 0x44, 0, 4, 0, 4, 1, 1, 0x89, 0xC3, 0xF8];
        for picture in 0..48 {
            input.extend(pes(picture * 3600, &payload));
        }
        let mut decryptor = StreamDecryptor::new(key.clone(), Some(0));
        let mut out = Vec::new();
        for piece in input.chunks(2000) {
            out.extend(decryptor.push(piece).unwrap());
        }
        assert!(out.len() > input.len() / 2, "released {}", out.len());
        out.extend(decryptor.finish());
        assert!(out == decrypt_ps_video(&input, &key, Some(0)));
    }
}
