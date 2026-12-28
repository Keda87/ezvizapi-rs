//! RTP (EZVIZ "IDMX") video: parsing, codec routing and H.264/HEVC NAL
//! depacketisation, ported from `pyezvizapi/streaming/media/rtp.py` and the live
//! RTP path of `streaming/cloud/bootstrap.py`.
//!
//! Output is an Annex B elementary stream (`00 00 00 01` + NAL per NAL unit),
//! which is what Python feeds ffmpeg for RTP cameras. Audio, native-timing PS
//! muxing and ffmpeg are out of scope. When a key is given, each NAL is
//! decrypted exactly as Python's `_decrypt_rtp_annexb` does.

use crate::error::{Error, Result};
use crate::media::nal::decrypt_ps_video;
use crate::media::MediaKey;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const ANNEX_B_START_CODE: [u8; 4] = [0, 0, 0, 1];
const KNOWN_VIDEO_PAYLOAD_TYPES: [u8; 4] = [26, 32, 96, 99];
const KNOWN_AUDIO_PAYLOAD_TYPES: [u8; 12] = [0, 4, 8, 11, 14, 18, 98, 100, 102, 103, 104, 115];
const DEFAULT_VIDEO_PAYLOAD_TYPE: u8 = 96;
const METADATA_PAYLOAD_TYPE: u8 = 112;
/// Packets consumed before an undescribed stream's codec may be guessed
/// (`_RTP_CODEC_PROBE_MAX_PACKETS`).
pub const CODEC_PROBE_MAX_PACKETS: usize = 32;
const IDMX_RTP_SOURCE_MARKER: u32 = 0x5566_7788;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    H264,
    Hevc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpPacket {
    pub payload: Vec<u8>,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub marker: bool,
    pub extension_profile: Option<u16>,
    pub extension_data: Vec<u8>,
}

/// Parses RTP v2 with CSRCs, extension and padding. `None` for anything else:
/// Python ignores such bodies as non-media.
pub fn parse_rtp_packet(data: &[u8]) -> Option<RtpPacket> {
    if data.len() < 12 || data[0] >> 6 != 2 {
        return None;
    }
    let mut offset = 12 + usize::from(data[0] & 0x0F) * 4;
    if data.len() < offset {
        return None;
    }
    let mut extension_profile = None;
    let mut extension_data = Vec::new();
    if data[0] & 0x10 != 0 {
        if data.len() < offset + 4 {
            return None;
        }
        extension_profile = Some(u16::from_be_bytes([data[offset], data[offset + 1]]));
        let length = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]])) * 4;
        let start = offset + 4;
        offset = start + length;
        if data.len() < offset {
            return None;
        }
        extension_data = data[start..offset].to_vec();
    }
    let mut payload = &data[offset..];
    if data[0] & 0x20 != 0 {
        let padding = usize::from(*payload.last()?);
        if padding == 0 || padding > payload.len() {
            return None;
        }
        payload = &payload[..payload.len() - padding];
    }
    Some(RtpPacket {
        payload: payload.to_vec(),
        payload_type: data[1] & 0x7F,
        sequence: u16::from_be_bytes([data[2], data[3]]),
        timestamp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        marker: data[1] & 0x80 != 0,
        extension_profile,
        extension_data,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Video,
    Audio,
    Metadata,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Descriptor {
    codec: &'static str,
    kind: Kind,
}

/// Stream type (descriptor `0x45` byte 2) to codec and media kind.
fn stream_type(stream_type: u8) -> Option<Descriptor> {
    let (codec, kind) = match stream_type {
        0x02 => ("mpeg2video", Kind::Video),
        0x03 | 0x04 => ("mpeg-audio", Kind::Audio),
        0x0F => ("aac", Kind::Audio),
        0x10 => ("mpeg4video", Kind::Video),
        0x1B => ("h264", Kind::Video),
        0x24 => ("hevc", Kind::Video),
        0x80 => ("svac", Kind::Video),
        0x90 => ("g711-alaw", Kind::Audio),
        0x91 => ("g711-mulaw", Kind::Audio),
        0x92 => ("g722", Kind::Audio),
        0x93 => ("g723", Kind::Audio),
        0x96 | 0x98 => ("g726", Kind::Audio),
        0x99 => ("g729", Kind::Audio),
        0x9C | 0x9D => ("pcm", Kind::Audio),
        0x9E => ("private-video", Kind::Video),
        0xA6 => ("aac-ld", Kind::Audio),
        0xB0 => ("h264", Kind::Video),
        0xB1 => ("mjpeg", Kind::Video),
        0xB2 => ("hevc", Kind::Video),
        _ => return None,
    };
    Some(Descriptor { codec, kind })
}

fn static_video_codec(payload_type: u8) -> Option<&'static str> {
    match payload_type {
        26 => Some("mjpeg"),
        32 => Some("mpeg2video"),
        99 => Some("svac"),
        _ => None,
    }
}

/// Descriptor `0x45` entries of one packet's extension: `(payload type, descriptor)`.
fn packet_descriptors(packet: &RtpPacket) -> Vec<(u8, Descriptor)> {
    let data = &packet.extension_data;
    let mut found = Vec::new();
    let mut offset = 0;
    while offset + 2 <= data.len() {
        let length = usize::from(data[offset + 1]);
        let end = offset + length + 2;
        if end > data.len() {
            break;
        }
        if data[offset] == 0x45 && length >= 2 {
            let descriptor = stream_type(data[offset + 2]).unwrap_or(Descriptor {
                codec: "unknown",
                kind: Kind::Unknown,
            });
            found.push((data[offset + 3] & 0x7F, descriptor));
        }
        offset = end;
    }
    found
}

/// Payload-type ownership learned from IDMX descriptors.
#[derive(Default)]
struct Route {
    descriptors: BTreeMap<u8, Descriptor>,
    /// Payload types the probe found carrying video although no descriptor
    /// names them (`select_video_fallback`).
    video_fallbacks: HashSet<u8>,
}

impl Route {
    fn absorb(&mut self, packet: &RtpPacket) {
        for (payload_type, descriptor) in packet_descriptors(packet) {
            self.descriptors.insert(payload_type, descriptor);
        }
    }

    fn has_video_descriptor(&self) -> bool {
        self.descriptors.values().any(|d| d.kind == Kind::Video)
    }

    fn kind(&self, payload_type: u8) -> Kind {
        if let Some(descriptor) = self.descriptors.get(&payload_type) {
            return descriptor.kind;
        }
        if self.video_fallbacks.contains(&payload_type) {
            return Kind::Video;
        }
        if payload_type == DEFAULT_VIDEO_PAYLOAD_TYPE && self.has_video_descriptor() {
            return Kind::Unknown;
        }
        if KNOWN_VIDEO_PAYLOAD_TYPES.contains(&payload_type) {
            Kind::Video
        } else if KNOWN_AUDIO_PAYLOAD_TYPES.contains(&payload_type) {
            Kind::Audio
        } else if payload_type == METADATA_PAYLOAD_TYPE {
            Kind::Metadata
        } else {
            Kind::Unknown
        }
    }

    fn codec_payload_types(&self, codec: &str) -> HashSet<u8> {
        self.descriptors
            .iter()
            .filter(|(_, d)| d.codec == codec)
            .map(|(&pt, _)| pt)
            .collect()
    }

    fn advertised_video_codec(&self) -> Result<Option<VideoCodec>> {
        let codecs: HashSet<&str> = self
            .descriptors
            .values()
            .filter(|d| d.kind == Kind::Video)
            .map(|d| d.codec)
            .collect();
        match codecs.len() {
            0 => Ok(None),
            1 => match codecs.into_iter().next() {
                Some("h264") => Ok(Some(VideoCodec::H264)),
                Some("hevc") => Ok(Some(VideoCodec::Hevc)),
                _ => Err(Error::Stream("unsupported RTP video codec")),
            },
            _ => Err(Error::Stream("conflicting RTP video codecs advertised")),
        }
    }
}

fn is_plausible_hevc_header(payload: &[u8]) -> bool {
    let layer_id = ((payload[0] & 1) << 5) | (payload[1] >> 3);
    payload[0] & 0x80 == 0 && layer_id == 0 && payload[1] & 7 > 0 && (payload[0] >> 1) & 0x3F <= 49
}

fn is_ambiguous_h264_hevc_payload(payload: &[u8]) -> bool {
    if payload.len() < 2 || !is_plausible_hevc_header(payload) {
        return false;
    }
    (1..=5).contains(&(payload[0] & 0x1F)) && (payload[0] >> 1) & 0x3F <= 40
}

/// Best-effort codec of one RTP video payload (`rtp_payload_video_codec`).
fn payload_video_codec(payload: &[u8]) -> Option<VideoCodec> {
    if payload.len() < 2 {
        return None;
    }
    let h264 = payload[0] & 0x1F;
    let hevc = (payload[0] >> 1) & 0x3F;
    if matches!(hevc, 48 | 49) && is_plausible_hevc_header(payload) {
        Some(VideoCodec::Hevc)
    } else if is_ambiguous_h264_hevc_payload(payload) {
        None
    } else if (1..=5).contains(&h264) {
        Some(VideoCodec::H264)
    } else if matches!(hevc, 32 | 33 | 34 | 39 | 40) {
        Some(VideoCodec::Hevc)
    } else if matches!(h264, 7 | 8 | 24 | 28) {
        Some(VideoCodec::H264)
    } else {
        None
    }
}

fn unsupported_video_start_code(payload: &[u8]) -> bool {
    payload.len() >= 4
        && payload[..3] == [0, 0, 1]
        && (matches!(payload[3], 0xB3 | 0xB8)
            || payload[3] <= 0x2F
            || matches!(payload[3], 0xB0 | 0xB5 | 0xB6))
}

/// `detect_rtp_video_codec` (without the encrypted-payload probes, which the
/// live path does not use).
fn detect_codec(packets: &[RtpPacket], route: &Route, allow_fallback: bool) -> Result<VideoCodec> {
    if let Some(codec) = route.advertised_video_codec()? {
        return Ok(codec);
    }
    let assigned: HashSet<u8> = route.descriptors.keys().copied().collect();
    let mut routed: HashSet<u8> = HashSet::new();
    if !assigned.contains(&DEFAULT_VIDEO_PAYLOAD_TYPE) {
        routed.insert(DEFAULT_VIDEO_PAYLOAD_TYPE);
    }
    routed.extend(
        route
            .descriptors
            .iter()
            .filter(|(_, d)| d.kind == Kind::Video)
            .map(|(&pt, _)| pt),
    );
    let non_video_descriptor: HashSet<u8> = route
        .descriptors
        .iter()
        .filter(|(_, d)| d.kind != Kind::Video)
        .map(|(&pt, _)| pt)
        .collect();
    if packets.iter().any(|p| {
        static_video_codec(p.payload_type).is_some()
            && !non_video_descriptor.contains(&p.payload_type)
            && p.payload_type != DEFAULT_VIDEO_PAYLOAD_TYPE
    }) {
        return Err(Error::Stream("unsupported RTP video codec"));
    }
    let mut fallback = None;
    for packet in packets.iter().filter(|p| routed.contains(&p.payload_type)) {
        let payload = &packet.payload;
        if unsupported_video_start_code(payload) {
            return Err(Error::Stream("unsupported RTP video codec"));
        }
        if let Some(codec) = payload_video_codec(payload) {
            return Ok(codec);
        }
        if is_ambiguous_h264_hevc_payload(payload) {
            continue;
        }
        if payload.len() >= 2 && fallback.is_none() {
            if (payload[0] >> 1) & 0x3F <= 50 {
                fallback = Some(VideoCodec::Hevc);
            } else if (1..=23).contains(&(payload[0] & 0x1F)) {
                fallback = Some(VideoCodec::H264);
            }
        }
    }
    match fallback {
        Some(codec) if allow_fallback => Ok(codec),
        _ => Err(Error::Stream("could not detect the RTP video codec")),
    }
}

/// What the probing phase settled on.
#[derive(Debug, Clone)]
pub struct Detected {
    pub codec: VideoCodec,
    /// Payload types carrying the selected video.
    video_payload_types: HashSet<u8>,
    /// The video was found by its content: no descriptor names its payload
    /// type, or they name one that carried nothing.
    undescribed: bool,
}

/// Whether an undescribed packet looks like video of `codec`
/// (`_cloud_rtp_packet_matches_video_route` with no descriptor epoch).
fn matches_video_route(packet: &RtpPacket, codec: VideoCodec) -> bool {
    let payload = &packet.payload;
    if let Some(detected) = payload_video_codec(payload) {
        return detected == codec;
    }
    if codec == VideoCodec::Hevc && payload.len() >= 2 {
        let hevc_type = (payload[0] >> 1) & 0x3F;
        if ((16..=23).contains(&hevc_type) || matches!(hevc_type, 32 | 33 | 34 | 39 | 40 | 49))
            && payload[1] & 7 != 0
        {
            return true;
        }
    }
    if codec == VideoCodec::H264 {
        return payload.first().is_some_and(|b| matches!(b & 0x1F, 6 | 9));
    }
    payload.len() >= 2 && (payload[0] >> 1) & 0x3F <= 40 && payload[1] & 7 != 0
}

/// Collects the first RTP packets until the video codec and route are known
/// (the startup loop of `_copy_cloud_rtp_packets_to_mpegts`).
#[derive(Default)]
pub struct Detector {
    route: Route,
    prefix: Vec<RtpPacket>,
    consumed: usize,
}

impl Detector {
    /// Feeds one VTM stream body. `Ok(Some(_))` once the route is settled.
    pub fn push(&mut self, body: &[u8]) -> Result<Option<Detected>> {
        let Some(packet) = parse_rtp_packet(body) else {
            return Ok(None);
        };
        self.consumed += 1;
        self.route.absorb(&packet);
        self.prefix.push(packet);
        let authoritative = self.route.has_video_descriptor();
        let codec = match detect_codec(&self.prefix, &self.route, false) {
            Ok(codec) => Some(codec),
            Err(err @ Error::Stream("unsupported RTP video codec")) => {
                if authoritative || self.consumed >= CODEC_PROBE_MAX_PACKETS {
                    return Err(err);
                }
                None
            }
            Err(err) => {
                if self.consumed >= CODEC_PROBE_MAX_PACKETS {
                    Some(detect_codec(&self.prefix, &self.route, true).map_err(|_| err)?)
                } else {
                    None
                }
            }
        };
        let Some(codec) = codec else {
            return Ok(None);
        };
        let mut video_probe: Vec<u8> = self
            .prefix
            .iter()
            .filter(|p| self.route.kind(p.payload_type) == Kind::Video)
            .map(|p| p.payload_type)
            .collect();
        let selected = self.route.codec_payload_types(codec_name(codec));
        if authoritative {
            video_probe.retain(|pt| selected.contains(pt));
        }
        let mut undescribed = !authoritative;
        if authoritative
            && self.consumed >= CODEC_PROBE_MAX_PACKETS
            && video_probe.is_empty()
            && !self
                .prefix
                .iter()
                .any(|p| selected.contains(&p.payload_type))
        {
            // The descriptors name a payload type that never carries media
            // (real cameras announce 15 and send video as 96). Python then
            // falls back to the default video type, `stale_video_route`.
            video_probe = self
                .prefix
                .iter()
                .filter(|p| {
                    p.payload_type == DEFAULT_VIDEO_PAYLOAD_TYPE
                        && !self.route.descriptors.contains_key(&p.payload_type)
                        && matches_video_route(p, codec)
                })
                .map(|p| p.payload_type)
                .collect();
            undescribed = !video_probe.is_empty();
        }
        if video_probe.is_empty() {
            if self.consumed >= CODEC_PROBE_MAX_PACKETS {
                return Err(Error::Stream("RTP stream has no media on its video route"));
            }
            return Ok(None);
        }
        if !authoritative && self.consumed < CODEC_PROBE_MAX_PACKETS {
            return Ok(None);
        }
        Ok(Some(Detected {
            codec,
            video_payload_types: if undescribed {
                video_probe.into_iter().collect()
            } else {
                selected
            },
            undescribed,
        }))
    }

    /// The camera ended before the route settled: decide with what there is.
    pub fn finish(&mut self) -> Result<Detected> {
        let codec = detect_codec(&self.prefix, &self.route, true)?;
        let video_payload_types = self
            .prefix
            .iter()
            .filter(|p| self.route.kind(p.payload_type) == Kind::Video)
            .map(|p| p.payload_type)
            .collect();
        Ok(Detected {
            codec,
            video_payload_types,
            undescribed: !self.route.has_video_descriptor(),
        })
    }
}

fn codec_name(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::H264 => "h264",
        VideoCodec::Hevc => "hevc",
    }
}

struct Fragment {
    data: Vec<u8>,
    timestamp: u32,
}

type SequenceKey = (u32, Option<u8>);

/// Distinct SSRC/payload-type routes tracked at once; more than this means a
/// hostile or broken stream, and the state is reset (Python keeps every route).
const MAX_ROUTES: usize = 16;
/// Largest NAL assembled from fragments; a longer fragment run is dropped.
const MAX_NAL_BYTES: usize = 8 * 1024 * 1024;

/// Compact stand-in for a packet's content in duplicate detection.
type Identity = (u16, u32, bool, usize, u64);

fn identity(packet: &RtpPacket) -> Identity {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    packet.payload.hash(&mut hasher);
    (
        packet.sequence,
        packet.timestamp,
        packet.marker,
        packet.payload.len(),
        hasher.finish(),
    )
}

fn sequence_key(packet: &RtpPacket) -> SequenceKey {
    (
        packet.ssrc,
        (packet.ssrc == IDMX_RTP_SOURCE_MARKER).then_some(packet.payload_type),
    )
}

#[derive(PartialEq, Eq)]
enum Continuity {
    First,
    Next,
    Gap,
    Duplicate,
    Reordered,
    Conflict,
}

/// Rebuilds NAL units from RTP, dropping fragments across loss exactly as
/// `RtpVideoDepacketizer` does (no reordering buffer): duplicates and late
/// packets are ignored, a gap discards the fragment in progress.
pub struct Depacketizer {
    codec: VideoCodec,
    last_sequence: HashMap<SequenceKey, u16>,
    last_identity: HashMap<SequenceKey, Identity>,
    fragments: HashMap<SequenceKey, Fragment>,
}

fn aggregation_units(payload: &[u8], header_size: usize) -> Vec<Vec<u8>> {
    let mut units = Vec::new();
    let mut offset = header_size;
    while offset < payload.len() {
        if offset + 2 > payload.len() {
            return Vec::new();
        }
        let size = usize::from(u16::from_be_bytes([payload[offset], payload[offset + 1]]));
        offset += 2;
        if size == 0 || offset + size > payload.len() {
            return Vec::new();
        }
        units.push(payload[offset..offset + size].to_vec());
        offset += size;
    }
    units
}

impl Depacketizer {
    pub fn new(codec: VideoCodec) -> Self {
        Self {
            codec,
            last_sequence: HashMap::new(),
            last_identity: HashMap::new(),
            fragments: HashMap::new(),
        }
    }

    fn continuity(&mut self, packet: &RtpPacket) -> Continuity {
        let key = sequence_key(packet);
        let identity = identity(packet);
        let Some(&previous) = self.last_sequence.get(&key) else {
            if self.last_sequence.len() >= MAX_ROUTES {
                self.last_sequence.clear();
                self.last_identity.clear();
                self.fragments.clear();
            }
            self.last_sequence.insert(key, packet.sequence);
            self.last_identity.insert(key, identity);
            return Continuity::First;
        };
        let delta = packet.sequence.wrapping_sub(previous);
        if delta == 0 {
            return if self.last_identity.get(&key) == Some(&identity) {
                Continuity::Duplicate
            } else {
                Continuity::Conflict
            };
        }
        if delta >= 0x8000 {
            return Continuity::Reordered;
        }
        self.last_sequence.insert(key, packet.sequence);
        self.last_identity.insert(key, identity);
        if delta > 1 {
            Continuity::Gap
        } else {
            Continuity::Next
        }
    }

    /// Routes currently tracked (bounded by `MAX_ROUTES`).
    pub fn tracked_routes(&self) -> usize {
        self.last_sequence.len()
    }

    /// One routed video packet in, complete NAL units out.
    pub fn push(&mut self, packet: &RtpPacket) -> Vec<Vec<u8>> {
        let key = sequence_key(packet);
        match self.continuity(packet) {
            Continuity::Duplicate | Continuity::Reordered => return Vec::new(),
            Continuity::Conflict => {
                self.fragments.remove(&key);
                return Vec::new();
            }
            Continuity::Gap => {
                self.fragments.remove(&key);
            }
            Continuity::First | Continuity::Next => {}
        }
        if self
            .fragments
            .get(&key)
            .is_some_and(|f| f.timestamp != packet.timestamp)
        {
            self.fragments.remove(&key);
        }
        match self.codec {
            VideoCodec::H264 => self.push_h264(packet, key),
            VideoCodec::Hevc => self.push_hevc(packet, key),
        }
    }

    fn push_h264(&mut self, packet: &RtpPacket, key: SequenceKey) -> Vec<Vec<u8>> {
        let payload = &packet.payload;
        let Some(&first) = payload.first() else {
            self.fragments.remove(&key);
            return Vec::new();
        };
        let nal_type = first & 0x1F;
        if (1..=23).contains(&nal_type) {
            self.fragments.remove(&key);
            return vec![payload.clone()];
        }
        if nal_type == 24 {
            self.fragments.remove(&key);
            return aggregation_units(payload, 1);
        }
        if nal_type != 28 || payload.len() < 2 {
            self.fragments.remove(&key);
            return Vec::new();
        }
        let fu_header = payload[1];
        let (start, end) = (fu_header & 0x80 != 0, fu_header & 0x40 != 0);
        if start && end {
            self.fragments.remove(&key);
            return Vec::new();
        }
        let header = (first & 0xE0) | (fu_header & 0x1F);
        if start {
            let mut data = vec![header];
            data.extend_from_slice(&payload[2..]);
            self.fragments.insert(
                key,
                Fragment {
                    data,
                    timestamp: packet.timestamp,
                },
            );
        } else {
            let Some(fragment) = self.fragments.get_mut(&key) else {
                return Vec::new();
            };
            if header != fragment.data[0] {
                self.fragments.remove(&key);
                return Vec::new();
            }
            if fragment.data.len() + payload.len() > MAX_NAL_BYTES {
                self.fragments.remove(&key);
                return Vec::new();
            }
            fragment.data.extend_from_slice(&payload[2..]);
        }
        if !end {
            return Vec::new();
        }
        self.fragments
            .remove(&key)
            .map(|f| vec![f.data])
            .unwrap_or_default()
    }

    fn push_hevc(&mut self, packet: &RtpPacket, key: SequenceKey) -> Vec<Vec<u8>> {
        let payload = &packet.payload;
        let Some(&first) = payload.first() else {
            self.fragments.remove(&key);
            return Vec::new();
        };
        let nal_type = (first >> 1) & 0x3F;
        if (nal_type == 49 && payload.len() < 3) || payload.len() < 2 {
            self.fragments.remove(&key);
            return Vec::new();
        }
        if nal_type == 48 {
            self.fragments.remove(&key);
            return aggregation_units(payload, 2);
        }
        if nal_type != 49 {
            self.fragments.remove(&key);
            return vec![payload.clone()];
        }
        let fu_header = payload[2];
        let (start, mut end) = (fu_header & 0x80 != 0, fu_header & 0x40 != 0);
        if start && end {
            self.fragments.remove(&key);
            return Vec::new();
        }
        if start {
            let original_type = fu_header & 0x3F;
            let mut data = vec![(first & 0x81) | (original_type << 1), payload[1]];
            data.extend_from_slice(&payload[3..]);
            self.fragments.insert(
                key,
                Fragment {
                    data,
                    timestamp: packet.timestamp,
                },
            );
        } else {
            let Some(fragment) = self.fragments.get_mut(&key) else {
                return Vec::new();
            };
            if first & 0x81 != fragment.data[0] & 0x81 || payload[1] != fragment.data[1] {
                self.fragments.remove(&key);
                return Vec::new();
            }
            let original_type = fu_header & 0x3F;
            let active_type = (fragment.data[0] >> 1) & 0x3F;
            let active_header0 = fragment.data[0];
            // EZVIZ continuations sometimes omit the FU header (headerless FU),
            // which Python accepts (`allow_ezviz_headerless_hevc_fu=True`).
            if fragment.data.len() + payload.len() > MAX_NAL_BYTES {
                self.fragments.remove(&key);
                return Vec::new();
            }
            let pseudo_header = fu_header == active_header0 || fu_header == (active_header0 | 0x40);
            let has_fu_header = original_type == active_type || pseudo_header;
            fragment.data.extend_from_slice(if has_fu_header {
                &payload[3..]
            } else {
                &payload[2..]
            });
            if !has_fu_header {
                end = packet.marker;
            }
        }
        if !end {
            return Vec::new();
        }
        self.fragments
            .remove(&key)
            .map(|f| vec![f.data])
            .unwrap_or_default()
    }
}

/// Settled RTP video: routes packets, depacketises and optionally decrypts.
pub struct VideoStream {
    detected: Detected,
    route: Route,
    depacketizer: Depacketizer,
    key: Option<MediaKey>,
}

impl VideoStream {
    /// Starts from a settled [`Detector`], replaying the packets it collected;
    /// Annex B bytes for those go to `out`.
    pub fn start(
        detector: Detector,
        detected: Detected,
        key: Option<MediaKey>,
        out: &mut Vec<u8>,
    ) -> Self {
        let mut route = Route::default();
        if detected.undescribed {
            route.video_fallbacks = detected.video_payload_types.clone();
        }
        let mut stream = Self {
            depacketizer: Depacketizer::new(detected.codec),
            detected,
            route,
            key,
        };
        for packet in &detector.prefix {
            stream.push_packet(packet, out);
        }
        stream
    }

    pub fn codec(&self) -> VideoCodec {
        self.detected.codec
    }

    /// Feeds one VTM stream body; appends Annex B bytes for completed NALs.
    pub fn push(&mut self, body: &[u8], out: &mut Vec<u8>) {
        if let Some(packet) = parse_rtp_packet(body) {
            self.push_packet(&packet, out);
        }
    }

    fn push_packet(&mut self, packet: &RtpPacket, out: &mut Vec<u8>) {
        self.route.absorb(packet);
        let described = self
            .route
            .codec_payload_types(codec_name(self.detected.codec));
        // Descriptors come with key frames, so a session joined in between is
        // already running when the first one arrives. Real cameras announce a
        // payload type that never carries media: only leave the running video
        // once the announced type delivers.
        if self.detected.undescribed
            && described.contains(&packet.payload_type)
            && !packet.payload.is_empty()
        {
            self.detected.undescribed = false;
            self.route.video_fallbacks.clear();
        }
        if self.route.kind(packet.payload_type) != Kind::Video {
            return;
        }
        let routed = if self.route.has_video_descriptor() && !self.detected.undescribed {
            &described
        } else {
            &self.detected.video_payload_types
        };
        if !routed.contains(&packet.payload_type) {
            return;
        }
        for nal in self.depacketizer.push(packet) {
            if nal.is_empty() {
                continue;
            }
            let start = out.len();
            out.extend_from_slice(&ANNEX_B_START_CODE);
            out.extend_from_slice(&nal);
            if let Some(key) = &self.key {
                let header_size = match self.detected.codec {
                    VideoCodec::Hevc => 2,
                    VideoCodec::H264 => 1,
                };
                let plain = decrypt_nal(&out[start..], key, header_size);
                out.truncate(start);
                out.extend_from_slice(&plain);
            }
        }
    }
}

/// Python's `_decrypt_rtp_annexb`: the Annex B NAL wrapped in a zero-length
/// video PES, run through the PS decryptor, then unwrapped.
fn decrypt_nal(annex_b: &[u8], key: &MediaKey, header_size: usize) -> Vec<u8> {
    const PES_HEAD: [u8; 9] = [0, 0, 1, 0xE0, 0, 0, 0x80, 0, 0];
    let mut wrapped = Vec::with_capacity(PES_HEAD.len() + annex_b.len());
    wrapped.extend_from_slice(&PES_HEAD);
    wrapped.extend_from_slice(annex_b);
    let mut plain = decrypt_ps_video(&wrapped, key, Some(header_size));
    plain.drain(..PES_HEAD.len());
    plain
}

/// RTP video from first packet to Annex B: detects the codec, then streams.
pub enum RtpVideo {
    Detecting(Detector, Option<MediaKey>),
    Active(VideoStream),
    /// Transitional while moving between the two.
    Done,
}

impl RtpVideo {
    pub fn new(key: Option<MediaKey>) -> Self {
        Self::Detecting(Detector::default(), key)
    }

    pub fn codec(&self) -> Option<VideoCodec> {
        match self {
            Self::Active(stream) => Some(stream.codec()),
            _ => None,
        }
    }

    /// Feeds one VTM stream body; completed NALs are appended to `out`.
    pub fn push(&mut self, body: &[u8], out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Detecting(detector, _) => {
                if let Some(detected) = detector.push(body)? {
                    self.activate(detected, out);
                }
            }
            Self::Active(stream) => stream.push(body, out),
            Self::Done => {}
        }
        Ok(())
    }

    /// The camera ended: settle on what was seen, if the codec was still open.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if let Self::Detecting(detector, _) = self {
            let detected = detector.finish()?;
            self.activate(detected, out);
        }
        Ok(())
    }

    fn activate(&mut self, detected: Detected, out: &mut Vec<u8>) {
        if let Self::Detecting(detector, key) = std::mem::replace(self, Self::Done) {
            *self = Self::Active(VideoStream::start(detector, detected, key, out));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp(pt: u8, seq: u16, ts: u32, marker: bool, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80, pt | if marker { 0x80 } else { 0 }];
        p.extend(seq.to_be_bytes());
        p.extend(ts.to_be_bytes());
        p.extend(1u32.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn parse_handles_csrc_extension_and_padding() {
        let mut p = vec![0x80 | 0x10 | 0x20 | 2, 0xE0, 0, 7, 0, 0, 0, 9, 0, 0, 0, 1];
        p.extend([0; 8]); // two CSRCs
        p.extend([0x40, 0x00, 0, 1, 0xAA, 0xBB, 0xCC, 0xDD]); // extension, one word
        p.extend([1, 2, 3, 0, 0, 3]); // payload + 3 bytes padding
        let packet = parse_rtp_packet(&p).unwrap();
        assert_eq!(packet.payload, [1, 2, 3]);
        assert_eq!(
            (packet.payload_type, packet.sequence, packet.timestamp),
            (0x60, 7, 9)
        );
        assert!(packet.marker);
        assert_eq!(packet.extension_profile, Some(0x4000));
        assert_eq!(packet.extension_data, [0xAA, 0xBB, 0xCC, 0xDD]);
        let mut bad_padding = rtp(96, 1, 1, false, &[1, 3]);
        bad_padding[0] |= 0x20;
        assert!(parse_rtp_packet(&bad_padding).is_none());
    }

    #[test]
    fn fu_a_reassembles_across_sequence_wraparound() {
        let mut d = Depacketizer::new(VideoCodec::H264);
        let nal = [0x65u8, 1, 2, 3, 4, 5, 6];
        let fu = |seq: u16, bits: u8, data: &[u8]| {
            let mut payload = vec![0x7C, bits | 5];
            payload.extend_from_slice(data);
            parse_rtp_packet(&rtp(96, seq, 100, false, &payload)).unwrap()
        };
        assert!(d.push(&fu(65534, 0x80, &nal[1..3])).is_empty());
        assert!(d.push(&fu(65535, 0x00, &nal[3..5])).is_empty());
        assert_eq!(d.push(&fu(0, 0x40, &nal[5..])), vec![nal.to_vec()]);
    }

    #[test]
    fn loss_duplicates_and_late_packets_are_handled_like_python() {
        let mut d = Depacketizer::new(VideoCodec::H264);
        let fu = |seq: u16, bits: u8, data: &[u8]| {
            let mut payload = vec![0x7C, bits | 5];
            payload.extend_from_slice(data);
            parse_rtp_packet(&rtp(96, seq, 100, false, &payload)).unwrap()
        };
        d.push(&fu(10, 0x80, &[1]));
        assert!(d.push(&fu(10, 0x80, &[1])).is_empty(), "duplicate");
        // A gap (11 lost) discards the fragment in progress.
        assert!(d.push(&fu(12, 0x00, &[2])).is_empty());
        assert!(d.push(&fu(13, 0x40, &[3])).is_empty());
        // A late packet is ignored.
        let single = |seq: u16| parse_rtp_packet(&rtp(96, seq, 200, true, &[0x41, 9])).unwrap();
        assert_eq!(d.push(&single(14)), vec![vec![0x41, 9]]);
        assert!(d.push(&single(13)).is_empty());
    }

    #[test]
    fn route_state_is_bounded_when_the_ssrc_keeps_changing() {
        let mut d = Depacketizer::new(VideoCodec::H264);
        for ssrc in 0..1000u32 {
            let mut body = rtp(96, 1, 1, true, &[0x41, 1]);
            body[8..12].copy_from_slice(&ssrc.to_be_bytes());
            assert_eq!(d.push(&parse_rtp_packet(&body).unwrap()).len(), 1);
            assert!(d.tracked_routes() <= MAX_ROUTES);
        }
        assert!(d.last_identity.len() <= MAX_ROUTES);
    }

    #[test]
    fn a_fragment_run_without_an_end_is_dropped_at_the_size_cap() {
        for codec in [VideoCodec::H264, VideoCodec::Hevc] {
            let mut d = Depacketizer::new(codec);
            let chunk = vec![7u8; 60_000];
            let packet = |seq: u16, first: bool| {
                let mut payload = match codec {
                    VideoCodec::H264 => vec![0x7C, if first { 0x80 | 1 } else { 1 }],
                    VideoCodec::Hevc => vec![0x62, 1, if first { 0x80 | 1 } else { 1 }],
                };
                payload.extend_from_slice(&chunk);
                parse_rtp_packet(&rtp(96, seq, 5, false, &payload)).unwrap()
            };
            let mut max_fragment = 0;
            for seq in 0..400u16 {
                assert!(d.push(&packet(seq, seq == 0)).is_empty());
                max_fragment = max_fragment.max(
                    d.fragments
                        .values()
                        .map(|f| f.data.len())
                        .max()
                        .unwrap_or(0),
                );
            }
            assert!(max_fragment <= MAX_NAL_BYTES, "{max_fragment}");
            assert!(
                max_fragment > MAX_NAL_BYTES / 2,
                "the cap, not the input, ended it"
            );
        }
    }

    #[test]
    fn stap_a_and_hevc_aggregation_split_into_units() {
        assert_eq!(
            aggregation_units(&[0x78, 0, 2, 0x67, 1, 0, 1, 0x68], 1),
            vec![vec![0x67, 1], vec![0x68]]
        );
        // A truncated unit drops the whole packet.
        assert!(aggregation_units(&[0x78, 0, 5, 0x67], 1).is_empty());
        assert!(aggregation_units(&[0x78, 0, 0], 1).is_empty());
    }
}
