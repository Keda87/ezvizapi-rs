//! RTP depacketisation against pyezvizapi's output on the same packets
//! (`tests/fixtures/generate_rtp.py`).

use ezvizapi::vtm::rtp::{RtpVideo, VideoCodec};
use ezvizapi::MediaKey;

mod common;

const KEY: &str = "synthetic-key-01";

macro_rules! rtp_fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/", $name, ".rtp")).as_slice()
    };
}
macro_rules! es_fixture {
    ($name:literal, $ext:literal) => {
        include_bytes!(concat!("fixtures/", $name, ".", $ext)).as_slice()
    };
}

fn packets(framed: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = framed;
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        out.push(&rest[4..4 + len]);
        rest = &rest[4 + len..];
    }
    out
}

fn depacketize(framed: &[u8], key: bool) -> (Vec<u8>, VideoCodec) {
    let mut video = RtpVideo::new(key.then(|| MediaKey::from_camera_key(KEY)));
    let mut out = Vec::new();
    for body in packets(framed) {
        video.push(body, &mut out).unwrap();
    }
    video.finish(&mut out).unwrap();
    (out, video.codec().expect("codec detected"))
}

macro_rules! clear_scenario {
    ($test:ident, $name:literal, $codec:expr) => {
        #[test]
        fn $test() {
            let (clear, codec) = depacketize(rtp_fixture!($name), false);
            assert_eq!(codec, $codec);
            assert!(
                clear == es_fixture!($name, "es"),
                "clear stream differs from Python"
            );
        }
    };
}

macro_rules! encrypted_scenario {
    ($test:ident, $name:literal, $codec:expr) => {
        #[test]
        fn $test() {
            let rtp = rtp_fixture!($name);
            let (clear, codec) = depacketize(rtp, false);
            assert_eq!(codec, $codec);
            assert!(
                clear == es_fixture!($name, "es"),
                "clear stream differs from Python"
            );
            let (plain, _) = depacketize(rtp, true);
            assert!(
                plain == es_fixture!($name, "es.dec"),
                "decrypted stream differs from Python"
            );
            assert!(plain != clear, "fixture is not encrypted");
        }
    };
}

clear_scenario!(h264_clear, "rtp_h264_clear", VideoCodec::H264);
clear_scenario!(
    h264_with_loss_duplicates_and_reordering,
    "rtp_h264_lossy",
    VideoCodec::H264
);
encrypted_scenario!(h264_encrypted, "rtp_h264_enc", VideoCodec::H264);
encrypted_scenario!(
    hevc_with_idmx_descriptor,
    "rtp_hevc_idmx_enc",
    VideoCodec::Hevc
);
encrypted_scenario!(
    hevc_without_descriptor_and_headerless_fu,
    "rtp_hevc_nodesc_enc",
    VideoCodec::Hevc
);

#[test]
fn a_wrong_key_changes_the_bytes() {
    let rtp = rtp_fixture!("rtp_h264_enc");
    let mut video = RtpVideo::new(Some(MediaKey::from_camera_key("some-other-key-1")));
    let mut out = Vec::new();
    for body in packets(rtp) {
        video.push(body, &mut out).unwrap();
    }
    video.finish(&mut out).unwrap();
    assert!(out != es_fixture!("rtp_h264_enc", "es.dec"));
}

#[test]
fn non_rtp_and_audio_packets_are_ignored() {
    let mut video = RtpVideo::new(None);
    let mut out = Vec::new();
    video.push(&[1, 2, 3], &mut out).unwrap();
    video.push(&[0x80; 5], &mut out).unwrap();
    // Payload type 8 (G.711 A-law) is audio.
    let mut audio = vec![0x80, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    audio.extend([0x55; 160]);
    video.push(&audio, &mut out).unwrap();
    assert!(out.is_empty());
    assert!(video.finish(&mut out).is_err(), "no video, no codec");
}

#[test]
fn real_camera_shape_descriptor_names_another_payload_type_than_the_video_uses() {
    // The IDMX descriptor announces HEVC on payload type 15; the video is 96.
    // Python falls back to 96 once 32 packets showed nothing on 15.
    let (packets, expected) = common::real_shaped_hevc_rtp();
    assert!(packets.len() > 32);
    let mut video = RtpVideo::new(None);
    let mut out = Vec::new();
    for body in &packets {
        video.push(body, &mut out).unwrap();
    }
    video.finish(&mut out).unwrap();
    assert_eq!(video.codec(), Some(VideoCodec::Hevc));
    assert!(out == expected, "{} vs {} bytes", out.len(), expected.len());
}

#[test]
fn the_fallback_only_applies_after_the_probe_window() {
    let (packets, _) = common::real_shaped_hevc_rtp();
    let mut video = RtpVideo::new(None);
    let mut out = Vec::new();
    for body in &packets[..20] {
        video.push(body, &mut out).unwrap();
    }
    assert!(out.is_empty(), "undecided before 32 packets, as in Python");
}

/// A session joined between key frames: `count` pictures on payload type 96
/// before the camera's first descriptor, and the Annex B bytes they carry.
fn undescribed_pictures(count: u16) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut bodies = Vec::new();
    let mut expected = Vec::new();
    for sequence in 0..count {
        // An SEI first: a plain picture header could also be H.264.
        let header = if sequence == 0 { 0x4E } else { 0x02 };
        let nal = [header, 0x01, 0xD0, sequence as u8, 0x55, 0x66];
        let mut body = vec![0x80, 0x80 | 96];
        body.extend(sequence.to_be_bytes());
        body.extend((u32::from(sequence) * 6000).to_be_bytes());
        body.extend(0x1234_5678u32.to_be_bytes());
        body.extend(nal);
        bodies.push(body);
        expected.extend([0, 0, 0, 1]);
        expected.extend(nal);
    }
    (bodies, expected)
}

#[test]
fn a_descriptor_for_an_unused_payload_type_does_not_silence_running_video() {
    // Reconnecting between key frames: the video on 96 is already running when
    // the key frame's descriptor announces HEVC on 15, which never carries any.
    let (mut bodies, mut expected) = undescribed_pictures(40);
    let (described, video_bytes) = common::real_shaped_hevc_rtp();
    bodies.extend(described);
    expected.extend(video_bytes);
    let mut video = RtpVideo::new(None);
    let mut out = Vec::new();
    for body in &bodies {
        video.push(body, &mut out).unwrap();
    }
    assert!(out == expected, "{} vs {} bytes", out.len(), expected.len());
}

#[test]
fn running_video_moves_to_the_described_payload_type_once_it_carries_media() {
    let (mut bodies, mut expected) = undescribed_pictures(40);
    let packet = |payload_type: u8, sequence: u16, described: bool, nal: &[u8]| {
        let mut body = vec![if described { 0x90 } else { 0x80 }, 0x80 | payload_type];
        body.extend(sequence.to_be_bytes());
        body.extend(900_000u32.to_be_bytes());
        body.extend(0x1234_5678u32.to_be_bytes());
        if described {
            // One word: descriptor 0x45, HEVC (0x24) on payload type 97.
            body.extend([0x40, 0x00, 0, 1, 0x45, 2, 0x24, 97]);
        }
        body.extend_from_slice(nal);
        body
    };
    let moved = [0x02, 0x01, 0xD0, 0xAA];
    bodies.push(packet(97, 40, true, &moved));
    // Whatever still arrives on the old type is no longer the video.
    bodies.push(packet(96, 41, false, &[0x02, 0x01, 0xD0, 0xBB]));
    expected.extend([0, 0, 0, 1]);
    expected.extend(moved);
    let mut video = RtpVideo::new(None);
    let mut out = Vec::new();
    for body in &bodies {
        video.push(body, &mut out).unwrap();
    }
    assert!(out == expected, "{} vs {} bytes", out.len(), expected.len());
}
