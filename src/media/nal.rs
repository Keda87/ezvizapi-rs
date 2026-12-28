//! H.264/HEVC NAL handling and the Hikvision/EZVIZ video decrypt transform,
//! ported from `pyezvizapi/streaming/cloud/protocol.py`
//! (`decrypt_hikvision_ps_video` and helpers).
//!
//! The camera keeps PS/PES and Annex B framing clear and AES-128-ECB encrypts
//! the first 4096 bytes of each NAL body after the codec NAL header. Only whole
//! 16-byte blocks are decrypted; a trailing partial block stays as it is.

use super::crypto::{MediaKey, BLOCK};
use super::mpegps::{
    has_non_video_pes_packet, is_metadata_stream_id, is_video_stream_id, packet_pts,
    pes_payload_start, video_decrypt_ranges, video_pes_payload_ranges,
};
use std::collections::HashMap;

pub const ENCRYPTED_PREFIX_LENGTH: usize = 4096;

/// `(position, length)` of each Annex B start code in `data[start..end]`.
pub fn find_start_codes(data: &[u8], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut positions = Vec::new();
    let mut i = start;
    while i + 3 < end {
        if data[i..i + 4] == [0, 0, 0, 1] {
            positions.push((i, 4));
            i += 4;
        } else if data[i..i + 3] == [0, 0, 1] {
            positions.push((i, 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    positions
}

fn hevc_nal_type(data: &[u8], pos: usize, len: usize) -> Option<u8> {
    let header = pos + len;
    (header + 1 < data.len()).then(|| (data[header] >> 1) & 0x3F)
}

fn h264_nal_type(data: &[u8], pos: usize, len: usize) -> Option<u8> {
    data.get(pos + len).map(|b| b & 0x1F)
}

fn is_plausible_hevc_header_bytes(header: &[u8]) -> bool {
    if header.len() < 2 {
        return false;
    }
    let layer_id = ((header[0] & 1) << 5) | (header[1] >> 3);
    header[0] & 0x80 == 0 && layer_id == 0 && header[1] & 7 > 0 && (header[0] >> 1) & 0x3F <= 40
}

fn is_plausible_hevc_header(data: &[u8], pos: usize, len: usize) -> bool {
    let header = pos + len;
    header + 1 < data.len()
        && data[header] & 0x80 == 0
        && is_plausible_hevc_header_bytes(&data[header..header + 2])
}

fn is_plausible_h264_header(data: &[u8], pos: usize, len: usize) -> bool {
    data.get(pos + len)
        .is_some_and(|&b| b & 0x80 == 0 && (1..=23).contains(&(b & 0x1F)))
}

fn h264_header_score(nal_type: u8) -> i64 {
    match nal_type {
        1 | 5 | 7 | 8 => 4,
        2..=4 => 2,
        _ => 1,
    }
}

fn hevc_header_score(nal_type: u8) -> i64 {
    match nal_type {
        32..=34 => 4,
        0..=31 => 2,
        _ => 1,
    }
}

pub fn find_hevc_start_codes(data: &[u8], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut codes = find_start_codes(data, start, end);
    codes.retain(|&(p, l)| hevc_nal_type(data, p, l).is_some_and(|t| t <= 40));
    codes
}

pub fn find_h264_start_codes(data: &[u8], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut codes = find_start_codes(data, start, end);
    codes.retain(|&(p, l)| h264_nal_type(data, p, l).is_some_and(|t| (1..=23).contains(&t)));
    codes
}

/// Guesses the clear NAL header length: 2 for HEVC, 1 for H.264 with a clear
/// header, 0 when the header is encrypted too. `default` is returned when the
/// stream has no video NAL evidence yet.
pub fn detect_header_size(data: &[u8], key: &MediaKey, default: Option<usize>) -> Option<usize> {
    let (mut hevc, mut hevc_enc, mut h264_clear, mut h264) = (0i64, 0i64, 0i64, 0i64);
    for (payload_start, payload_end) in video_pes_payload_ranges(data) {
        for (pos, len) in find_start_codes(data, payload_start, payload_end) {
            let header = pos + len;
            if is_plausible_hevc_header(data, pos, len) {
                hevc += hevc_header_score((data[header] >> 1) & 0x3F);
            }
            if is_plausible_h264_header(data, pos, len) {
                h264_clear += h264_header_score(data[header] & 0x1F);
            }
            if header + BLOCK <= payload_end {
                let dec = key.decrypt_block(&data[header..header + BLOCK]);
                if is_plausible_hevc_header_bytes(&dec[..2]) {
                    hevc_enc += hevc_header_score((dec[0] >> 1) & 0x3F);
                }
                if dec[0] & 0x80 == 0 {
                    let nal_type = dec[0] & 0x1F;
                    if (1..=23).contains(&nal_type) {
                        h264 += h264_header_score(nal_type);
                    }
                }
            }
        }
    }
    if hevc == 0 && hevc_enc == 0 && h264_clear == 0 && h264 == 0 {
        return default;
    }
    if hevc_enc > hevc && hevc_enc >= h264 && hevc_enc >= h264_clear {
        return Some(0);
    }
    if h264 > hevc && h264 > h264_clear {
        return Some(0);
    }
    if h264_clear > hevc {
        return Some(1);
    }
    Some(2)
}

/// Pending AES bytes for one video stream and PES picture epoch.
#[derive(Default)]
struct State {
    positions: Vec<usize>,
    block: Vec<u8>,
    active_nal: bool,
    decrypted: usize,
    body_start: usize,
    picture_pts: Option<u64>,
}

impl State {
    fn reset(&mut self) {
        self.positions.clear();
        self.block.clear();
        self.active_nal = false;
        self.decrypted = 0;
        self.body_start = 0;
    }

    /// Decrypts `output[start..end]` into the NAL's remaining 4096-byte prefix,
    /// one whole block at a time; a partial block waits for more bytes.
    fn decrypt_segment(&mut self, key: &MediaKey, output: &mut [u8], start: usize, end: usize) {
        if end <= start || self.decrypted >= ENCRYPTED_PREFIX_LENGTH {
            return;
        }
        let stop = end.min(start + (ENCRYPTED_PREFIX_LENGTH - self.decrypted));
        for pos in start..stop {
            self.positions.push(pos);
            self.block.push(output[pos]);
            self.decrypted += 1;
            if self.block.len() == BLOCK {
                let plain = key.decrypt_block(&self.block);
                for (&at, byte) in self.positions.iter().zip(plain) {
                    output[at] = byte;
                }
                self.positions.clear();
                self.block.clear();
            }
        }
    }
}

/// Header-size 1 or 2 path: per-PES-stream state across packets.
fn decrypt_packets(data: &[u8], output: &mut [u8], key: &MediaKey, header_size: usize) {
    let find = if header_size == 1 {
        find_h264_start_codes
    } else {
        find_hevc_start_codes
    };
    let tail_lookalike = |pos: usize, len: usize| {
        if header_size == 1 {
            h264_nal_type(data, pos, len).is_none_or(|t| !(1..=5).contains(&t))
        } else {
            hevc_nal_type(data, pos, len).is_none_or(|t| t >= 32)
        }
    };
    let mut states: HashMap<u8, State> = HashMap::new();
    for packet in video_decrypt_ranges(data) {
        if is_metadata_stream_id(packet.stream_id) {
            continue;
        }
        if !is_video_stream_id(packet.stream_id) {
            // Untimed legacy packets keep their non-video boundary semantics;
            // timed picture continuations may span audio packets.
            for state in states.values_mut() {
                if state.picture_pts.is_none() {
                    state.reset();
                }
            }
            continue;
        }
        let state = states.entry(packet.stream_id).or_default();
        let Some(payload_start) = pes_payload_start(data, packet.start) else {
            continue;
        };
        if payload_start >= packet.end {
            continue;
        }
        let payload_end = packet.end;
        let picture_pts = packet_pts(data, packet.start, payload_end);
        let mut new_picture = picture_pts.is_some() && picture_pts != state.picture_pts;
        let starts = find(data, payload_start, payload_end);
        if starts.is_empty() {
            if state.active_nal {
                state.decrypt_segment(key, output, payload_start, payload_end);
            }
            continue;
        }
        let mut segment_start = payload_start;
        for (idx, &(pos, len)) in starts.iter().enumerate() {
            let decrypt_end = starts.get(idx + 1).map_or(payload_end, |next| next.0);
            // PTS alone does not locate an access unit inside a PES that may
            // begin with an older NAL's tail: only an aligned start counts.
            let aligned = new_picture && data[packet.start + 6] & 0x04 != 0 && pos == payload_start;
            if state.active_nal
                && state.decrypted >= ENCRYPTED_PREFIX_LENGTH
                && pos > state.body_start + ENCRYPTED_PREFIX_LENGTH
                && tail_lookalike(pos, len)
                && !aligned
            {
                continue;
            }
            if new_picture {
                if state.active_nal && segment_start < pos {
                    state.decrypt_segment(key, output, segment_start, pos);
                }
                state.reset();
                state.picture_pts = picture_pts;
                new_picture = false;
            }
            if state.active_nal {
                let candidate = state.decrypted + pos.saturating_sub(segment_start);
                if candidate == 0 {
                    continue;
                }
            }
            if state.active_nal && segment_start < pos {
                state.decrypt_segment(key, output, segment_start, pos);
            }
            state.reset();
            state.active_nal = true;
            let decrypt_start = pos + len + header_size;
            state.body_start = decrypt_start;
            state.decrypt_segment(key, output, decrypt_start, decrypt_end);
            segment_start = decrypt_end;
        }
        if state.active_nal && segment_start < payload_end {
            state.decrypt_segment(key, output, segment_start, payload_end);
        }
    }
}

fn is_short_clear_h264_pps(payload: &[u8], pos: usize, len: usize, nal_end: usize) -> bool {
    let size = nal_end as isize - (pos + len) as isize;
    (2..BLOCK as isize).contains(&size) && h264_nal_type(payload, pos, len) == Some(8)
}

/// Length of the Annex B start code at `pos` (3 or 4), if any.
pub fn start_code_len_at(data: &[u8], pos: usize) -> Option<usize> {
    if data.get(pos..pos + 4) == Some(&[0, 0, 0, 1]) {
        Some(4)
    } else if data.get(pos..pos + 3) == Some(&[0, 0, 1]) {
        Some(3)
    } else {
        None
    }
}

/// Start codes of NALs whose header is encrypted: kept when the decrypted
/// first block looks like a NAL header (or is a short clear PPS).
pub(crate) fn find_encrypted_start_codes(
    data: &[u8],
    start: usize,
    end: usize,
    key: &MediaKey,
) -> Vec<(usize, usize)> {
    let candidates = find_start_codes(data, start, end);
    let mut starts = Vec::new();
    for (index, &(pos, len)) in candidates.iter().enumerate() {
        let header = pos + len;
        let nal_end = candidates.get(index + 1).map_or(end, |next| next.0);
        if is_short_clear_h264_pps(data, pos, len, nal_end) {
            starts.push((pos, len));
            continue;
        }
        if header + BLOCK > end {
            continue;
        }
        let dec = key.decrypt_block(&data[header..header + BLOCK]);
        let h264_type = dec[0] & 0x1F;
        if is_plausible_hevc_header_bytes(&dec[..2])
            || (dec[0] & 0x80 == 0 && (1..=23).contains(&h264_type))
        {
            starts.push((pos, len));
        }
    }
    starts
}

/// Header-size 0 path over one run of concatenated video payload.
fn decrypt_video_payload_run(payload: &[u8], key: &MediaKey) -> Vec<u8> {
    let mut out = payload.to_vec();
    let mut state = State::default();
    let starts_plausible = |out: &[u8], start: usize, end: usize| {
        if end < start + BLOCK {
            return false;
        }
        let dec = key.decrypt_block(&out[start..start + BLOCK]);
        let h264_type = dec[0] & 0x1F;
        is_plausible_hevc_header_bytes(&dec[..2]) || (1..=23).contains(&h264_type)
    };
    let starts = find_encrypted_start_codes(payload, 0, payload.len(), key);
    let mut segment_start = 0;
    for (idx, &(pos, len)) in starts.iter().enumerate() {
        let decrypt_end = starts.get(idx + 1).map_or(payload.len(), |next| next.0);
        let clear_short_pps = is_short_clear_h264_pps(payload, pos, len, decrypt_end);
        if state.active_nal {
            let candidate = state.decrypted + pos.saturating_sub(segment_start);
            if candidate < ENCRYPTED_PREFIX_LENGTH
                && !clear_short_pps
                && (candidate == 0 || !starts_plausible(&out, pos + len, decrypt_end))
            {
                continue;
            }
        }
        if state.active_nal
            && state.decrypted >= ENCRYPTED_PREFIX_LENGTH
            && pos > state.body_start + ENCRYPTED_PREFIX_LENGTH
            && !clear_short_pps
            && !starts_plausible(&out, pos + len, decrypt_end)
        {
            continue;
        }
        if state.active_nal && segment_start < pos {
            state.decrypt_segment(key, &mut out, segment_start, pos);
        }
        state.reset();
        state.active_nal = true;
        state.body_start = pos + len;
        state.decrypt_segment(key, &mut out, pos + len, decrypt_end);
        segment_start = decrypt_end;
    }
    if state.active_nal && segment_start < payload.len() {
        state.decrypt_segment(key, &mut out, segment_start, payload.len());
    }
    out
}

fn decrypt_encrypted_header_video(data: &[u8], key: &MediaKey) -> Vec<u8> {
    let mut output = data.to_vec();
    // Where the pieces of `payload` came from.
    let mut pieces: Vec<(usize, usize)> = Vec::new();
    let mut payload: Vec<u8> = Vec::new();
    let flush = |output: &mut [u8], pieces: &mut Vec<(usize, usize)>, payload: &mut Vec<u8>| {
        if payload.is_empty() {
            return;
        }
        let plain = decrypt_video_payload_run(payload, key);
        let mut rest = &plain[..];
        for (start, end) in pieces.drain(..) {
            let (piece, tail) = rest.split_at(end - start);
            output[start..end].copy_from_slice(piece);
            rest = tail;
        }
        payload.clear();
    };
    let mut previous_end: Option<usize> = None;
    for (start, end) in video_pes_payload_ranges(data) {
        if previous_end.is_some_and(|prev| has_non_video_pes_packet(data, prev, start)) {
            flush(&mut output, &mut pieces, &mut payload);
        }
        pieces.push((start, end));
        payload.extend_from_slice(&data[start..end]);
        previous_end = Some(end);
    }
    flush(&mut output, &mut pieces, &mut payload);
    output
}

/// Decrypts the video NAL payloads of one MPEG-PS capture. `nalu_header_size`
/// is the clear NAL header length (`None`: detect, defaulting to HEVC's 2).
pub fn decrypt_ps_video(data: &[u8], key: &MediaKey, nalu_header_size: Option<usize>) -> Vec<u8> {
    let header_size = nalu_header_size
        .or_else(|| detect_header_size(data, key, Some(2)))
        .unwrap_or(2);
    if header_size == 0 {
        return decrypt_encrypted_header_video(data, key);
    }
    let mut output = data.to_vec();
    decrypt_packets(data, &mut output, key, header_size);
    output
}
