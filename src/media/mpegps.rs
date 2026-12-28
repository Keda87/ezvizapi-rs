//! MPEG-PS packet bounds and timestamps, ported from
//! `pyezvizapi/streaming/media/mpegps.py`. Positions are byte offsets into the
//! slice; "end" is exclusive. Behaviour (including quirks) follows Python.

const PREFIX: [u8; 3] = [0, 0, 1];
const PACK_HEADER: u8 = 0xBA;
const SYSTEM_HEADER: u8 = 0xBB;
const PROGRAM_STREAM_MAP: u8 = 0xBC;
const PRIVATE_STREAM_1: u8 = 0xBD;
const PADDING: u8 = 0xBE;
const PRIVATE_STREAM_2: u8 = 0xBF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketRange {
    pub start: usize,
    pub end: usize,
    pub stream_id: u8,
}

pub fn is_video_stream_id(id: u8) -> bool {
    (0xE0..=0xEF).contains(&id)
}

pub fn is_metadata_stream_id(id: u8) -> bool {
    matches!(
        id,
        PACK_HEADER | SYSTEM_HEADER | PROGRAM_STREAM_MAP | PADDING
    )
}

fn is_packet_start_id(id: u8) -> bool {
    matches!(
        id,
        PACK_HEADER
            | SYSTEM_HEADER
            | PROGRAM_STREAM_MAP
            | PRIVATE_STREAM_1
            | PADDING
            | PRIVATE_STREAM_2
    ) || (0xC0..=0xEF).contains(&id)
}

fn has_prefix(data: &[u8], at: usize) -> bool {
    data.get(at..at + 3) == Some(&PREFIX[..])
}

fn be16(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([data[at], data[at + 1]]))
}

/// `data.find(pattern, start, end)`: the match must lie inside `[start, end)`.
fn find(data: &[u8], pattern: &[u8], start: usize, end: usize) -> Option<usize> {
    let end = end.min(data.len());
    if end < start + pattern.len() {
        return None;
    }
    data[start..end]
        .windows(pattern.len())
        .position(|w| w == pattern)
        .map(|p| p + start)
}

fn is_mpeg2_pack_header(data: &[u8], start: usize) -> bool {
    data[start + 4] & 0xC4 == 0x44
        && data[start + 6] & 0x04 == 0x04
        && data[start + 8] & 0x04 == 0x04
        && data[start + 12] & 0x01 == 0x01
        && data[start + 13] & 0xF8 == 0xF8
}

/// Payload start of a complete-enough PES header.
pub fn pes_payload_start(data: &[u8], packet_start: usize) -> Option<usize> {
    if packet_start + 9 > data.len() {
        return None;
    }
    let stream_id = data[packet_start + 3];
    let flags = data[packet_start + 6];
    if flags & 0xC0 == 0x80 {
        return Some(packet_start + 9 + usize::from(data[packet_start + 8]));
    }
    if (0xC0..=0xEF).contains(&stream_id) || stream_id == PRIVATE_STREAM_1 {
        return None;
    }
    Some(packet_start + 6)
}

/// End offset of a complete MPEG-PS packet at `start`.
pub fn packet_end(data: &[u8], start: usize) -> Option<usize> {
    if start + 4 > data.len() || !has_prefix(data, start) {
        return None;
    }
    let stream_id = data[start + 3];
    if stream_id == PACK_HEADER && start + 14 <= data.len() && is_mpeg2_pack_header(data, start) {
        let candidate = start + 14 + usize::from(data[start + 13] & 7);
        return (candidate <= data.len()).then_some(candidate);
    }
    if is_packet_start_id(stream_id) && start + 6 <= data.len() {
        let length = be16(data, start + 4);
        let candidate = start + 6 + length;
        if length != 0 && candidate <= data.len() {
            let payload_start = if is_video_stream_id(stream_id) || stream_id == PRIVATE_STREAM_1 {
                pes_payload_start(data, start)
            } else if (0xC0..=0xDF).contains(&stream_id) {
                Some(pes_payload_start(data, start).unwrap_or(start + 6))
            } else {
                Some(start + 6)
            };
            if payload_start.is_some_and(|p| p <= candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_zero_length_video_pes_start(data: &[u8], start: usize) -> bool {
    start + 9 <= data.len()
        && has_prefix(data, start)
        && is_video_stream_id(data[start + 3])
        && be16(data, start + 4) == 0
        && pes_payload_start(data, start).is_some()
}

fn next_unbounded_video_pes_boundary(data: &[u8], start: usize) -> Option<usize> {
    (start..data.len().saturating_sub(3))
        .find(|&i| packet_end(data, i).is_some() || is_zero_length_video_pes_start(data, i))
}

/// Complete packet ranges from `start_offset` (`_mpeg_ps_complete_packet_ranges`).
pub fn complete_packet_ranges(
    data: &[u8],
    include_trailing_unbounded_video: bool,
    start_offset: usize,
) -> Vec<PacketRange> {
    let mut ranges = Vec::new();
    let mut i = start_offset;
    while i < data.len() {
        if let Some(end) = packet_end(data, i) {
            ranges.push(PacketRange {
                start: i,
                end,
                stream_id: data[i + 3],
            });
            i = end;
            continue;
        }
        if i + 9 <= data.len()
            && has_prefix(data, i)
            && (0xC0..=0xEF).contains(&data[i + 3])
            && be16(data, i + 4) == 0
        {
            let Some(payload_start) = pes_payload_start(data, i) else {
                break;
            };
            match next_unbounded_video_pes_boundary(data, payload_start) {
                None => {
                    if include_trailing_unbounded_video
                        && is_video_stream_id(data[i + 3])
                        && payload_start <= data.len()
                    {
                        ranges.push(PacketRange {
                            start: i,
                            end: data.len(),
                            stream_id: data[i + 3],
                        });
                        i = data.len();
                        continue;
                    }
                    break;
                }
                Some(next) => {
                    ranges.push(PacketRange {
                        start: i,
                        end: next,
                        stream_id: data[i + 3],
                    });
                    i = next;
                    continue;
                }
            }
        }
        break;
    }
    ranges
}

/// Complete packet bytes safe to decrypt independently: a trailing run of video
/// PES packets stays buffered until a non-video packet follows
/// (`mpeg_ps_decryptable_prefix_length`).
pub fn decryptable_prefix_length(data: &[u8]) -> usize {
    let ranges = complete_packet_ranges(data, false, 0);
    let Some(last) = ranges.last() else {
        return 0;
    };
    let mut trailing_video_start = last.end;
    for range in ranges.iter().rev() {
        if is_metadata_stream_id(range.stream_id) {
            continue;
        }
        if !is_video_stream_id(range.stream_id) {
            break;
        }
        trailing_video_start = range.start;
    }
    trailing_video_start
}

fn anchored_recovery_start(data: &[u8], start: usize, pack_start: usize) -> usize {
    let mut candidates: Vec<(usize, Option<usize>)> = Vec::new();
    let mut at = find(data, &PREFIX, start, pack_start);
    while let Some(candidate) = at {
        let end = packet_end(data, candidate);
        if end.is_some() || is_zero_length_video_pes_start(data, candidate) {
            candidates.push((candidate, end));
        }
        at = find(data, &PREFIX, candidate + 3, pack_start);
    }
    let mut anchored = vec![pack_start];
    let mut next_boundary = pack_start;
    let mut recovery_start = pack_start;
    for &(candidate, end) in candidates.iter().rev() {
        let boundary = end.unwrap_or(next_boundary);
        if anchored.contains(&boundary) {
            anchored.push(candidate);
            recovery_start = candidate;
        }
        next_boundary = candidate;
    }
    recovery_start
}

/// Packet ranges for a whole-capture decrypt pass, bridging overlong vendor
/// video PES runs anchored by the next pack header (`_mpeg_ps_video_decrypt_ranges`).
pub fn video_decrypt_ranges(data: &[u8]) -> Vec<PacketRange> {
    let mut ranges: Vec<PacketRange> = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let parsed = complete_packet_ranges(data, true, offset);
        let Some(parsed_end) = parsed.last().map(|r| r.end) else {
            break;
        };
        ranges.extend(parsed);
        if parsed_end >= data.len() {
            break;
        }
        let mut next_pack = find(data, &[0, 0, 1, PACK_HEADER], parsed_end, data.len());
        while let Some(pos) = next_pack {
            if pos + 14 <= data.len() && is_mpeg2_pack_header(data, pos) {
                break;
            }
            next_pack = find(data, &[0, 0, 1, PACK_HEADER], pos + 4, data.len());
        }
        let Some(next_pack) = next_pack else {
            break;
        };
        let last = *ranges.last().expect("ranges is not empty here");
        if is_video_stream_id(last.stream_id) {
            let recovery_end = anchored_recovery_start(data, parsed_end, next_pack);
            *ranges.last_mut().expect("not empty") = PacketRange {
                end: recovery_end,
                ..last
            };
            offset = recovery_end;
            continue;
        }
        offset = next_pack;
    }
    ranges
}

/// Marker-validated PES presentation timestamp (`_mpeg_ps_packet_pts`).
pub fn packet_pts(data: &[u8], start: usize, end: usize) -> Option<u64> {
    if start + 14 > end || data[start + 6] & 0xC0 != 0x80 || data[start + 8] < 5 {
        return None;
    }
    if start + 9 + usize::from(data[start + 8]) > end {
        return None;
    }
    let flags = data[start + 7] & 0xC0;
    if !(flags == 0x80 || flags == 0xC0) || (flags == 0xC0 && data[start + 8] < 10) {
        return None;
    }
    let e = &data[start + 9..start + 14];
    let prefix = if flags == 0x80 { 0x20 } else { 0x30 };
    if e[0] & 0xF0 != prefix || ![0, 2, 4].iter().all(|&i| e[i] & 1 == 1) {
        return None;
    }
    if flags == 0xC0 {
        let dts = data.get(start + 14..start + 19)?;
        if dts[0] & 0xF0 != 0x10 || ![0, 2, 4].iter().all(|&i| dts[i] & 1 == 1) {
            return None;
        }
    }
    Some(
        u64::from((e[0] >> 1) & 7) << 30
            | u64::from(e[1]) << 22
            | u64::from(e[2] >> 1) << 15
            | u64::from(e[3]) << 7
            | u64::from(e[4] >> 1),
    )
}

/// Seconds of video by its PES timestamps. A jump of more than a second (a gap
/// in the footage, or a clock reset) does not count.
pub fn video_seconds(data: &[u8]) -> f64 {
    const WRAP: u64 = 1 << 33;
    const SECOND: u64 = 90_000;
    let mut latest = None;
    let mut ticks = 0;
    for packet in video_decrypt_ranges(data) {
        if !is_video_stream_id(packet.stream_id) {
            continue;
        }
        let Some(pts) = packet_pts(data, packet.start, packet.end) else {
            continue;
        };
        if let Some(latest) = latest {
            let step = (pts + WRAP - latest) % WRAP;
            if step <= SECOND {
                ticks += step;
            } else if WRAP - step <= SECOND {
                // A frame sent after a later one (B-frames) adds no time.
                continue;
            }
        }
        latest = Some(pts);
    }
    ticks as f64 / SECOND as f64
}

/// True when `data` is nothing but whole packets, one after the other. Damage
/// after a video packet can go unnoticed: cameras send overlong ones, which
/// [`video_decrypt_ranges`] accepts.
pub fn is_completely_framed(data: &[u8]) -> bool {
    let mut end = 0;
    for packet in video_decrypt_ranges(data) {
        if packet.start != end {
            return false;
        }
        end = packet.end;
    }
    end == data.len()
}

/// Payload ranges of video PES packets (`_video_pes_payload_ranges`).
pub fn video_pes_payload_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let packets: std::collections::HashMap<usize, usize> = video_decrypt_ranges(data)
        .into_iter()
        .map(|p| (p.start, p.end))
        .collect();
    let mut ranges = Vec::new();
    let mut offset = 0;
    while offset + 9 < data.len() {
        let end = match packets
            .get(&offset)
            .copied()
            .or_else(|| packet_end(data, offset))
        {
            Some(end) => end,
            None if is_zero_length_video_pes_start(data, offset) => {
                let payload_start = pes_payload_start(data, offset).expect("checked above");
                next_unbounded_video_pes_boundary(data, payload_start).unwrap_or(data.len())
            }
            None => {
                offset += 1;
                continue;
            }
        };
        if is_video_stream_id(data[offset + 3]) {
            if let Some(payload_start) = pes_payload_start(data, offset) {
                if payload_start < end {
                    ranges.push((payload_start, end));
                }
            }
        }
        offset = end;
    }
    ranges
}

/// True when a non-video PES packet starts inside `data[start..end]`.
pub fn has_non_video_pes_packet(data: &[u8], start: usize, end: usize) -> bool {
    let mut i = start;
    while i + 3 < end {
        if !has_prefix(data, i) {
            i += 1;
            continue;
        }
        let id = data[i + 3];
        if is_metadata_stream_id(id) {
            i += 4;
            continue;
        }
        if is_packet_start_id(id) && !is_video_stream_id(id) {
            return true;
        }
        i += 4;
    }
    false
}
