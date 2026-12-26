//! MPEG-PS video decryption against fixtures built from a known key and
//! against the output of pyezvizapi's implementation on the same bytes
//! (`tests/fixtures/generate.py`).

use ezvizapi::media::nal::{decrypt_ps_video, detect_header_size};
use ezvizapi::media::{MediaKey, StreamDecryptor};

const KEY: &str = "synthetic-key-01";
const CHUNK: usize = 1000;

macro_rules! fixture {
    ($name:literal, $kind:literal) => {
        include_bytes!(concat!("fixtures/", $name, ".", $kind, ".ps")).as_slice()
    };
}

fn key() -> MediaKey {
    MediaKey::from_camera_key(KEY)
}

fn stream(enc: &[u8], chunk: usize) -> Vec<u8> {
    let mut decryptor = StreamDecryptor::new(key(), None);
    let mut out = Vec::new();
    for piece in enc.chunks(chunk) {
        out.extend(decryptor.push(piece).unwrap());
    }
    out.extend(decryptor.finish());
    out
}

macro_rules! scenario {
    ($test:ident, $name:literal, $size:expr, roundtrip: $roundtrip:literal) => {
        mod $test {
            use super::*;
            const ENC: &[u8] = fixture!($name, "enc");

            #[test]
            fn matches_python_byte_for_byte() {
                assert_eq!(detect_header_size(ENC, &key(), None), $size);
                let out = decrypt_ps_video(ENC, &key(), None);
                assert!(
                    out == fixture!($name, "py"),
                    "auto-detected decrypt differs from Python"
                );
            }

            #[test]
            fn stream_decryptor_matches_python_buffered_decryptor() {
                let out = stream(ENC, CHUNK);
                assert!(
                    out == fixture!($name, "stream"),
                    "stream output differs from Python"
                );
            }

            #[test]
            fn recovers_the_known_plaintext() {
                let out = decrypt_ps_video(ENC, &key(), None);
                assert_eq!(out == fixture!($name, "plain"), $roundtrip);
                assert!(ENC != fixture!($name, "plain"), "fixture is not encrypted");
            }
        }
    };
}

scenario!(hevc, "hevc", Some(2), roundtrip: true);
scenario!(h264, "h264", Some(1), roundtrip: true);
scenario!(hevc_no_audio, "hevc_no_audio", Some(2), roundtrip: true);
scenario!(h264_encrypted_header, "h264_encrypted_header", Some(0), roundtrip: true);
// Overlong PES: bridged to the next pack like Python (which does not
// reproduce this synthetic plaintext either).
scenario!(h264_encrypted_header_no_audio, "h264_encrypted_header_no_audio", Some(0), roundtrip: true);
scenario!(hevc_capped_pes, "hevc_capped_pes", Some(2), roundtrip: false);
scenario!(hevc_zero_length_pes, "hevc_zero_length_pes", Some(2), roundtrip: true);

#[test]
fn start_codes_and_nal_headers_are_left_clear() {
    let enc = fixture!("hevc", "enc");
    let plain = fixture!("hevc", "plain");
    // Four-byte start code plus the two-byte HEVC header of VPS/SPS/PPS/IDR.
    let mut nals = 0;
    for i in 0..plain.len() - 6 {
        if plain[i..i + 4] == [0, 0, 0, 1] && matches!(plain[i + 4], 0x40 | 0x42 | 0x44 | 0x26) {
            assert_eq!(enc[i..i + 6], plain[i..i + 6], "NAL at {i}");
            nals += 1;
        }
    }
    assert_eq!(nals, 4);
}

#[test]
fn explicit_header_size_overrides_detection() {
    // Forcing the wrong mode must not equal the auto result.
    let enc = fixture!("hevc", "enc");
    assert_ne!(
        decrypt_ps_video(enc, &key(), Some(1)),
        decrypt_ps_video(enc, &key(), Some(2))
    );
}

#[test]
fn a_wrong_key_does_not_produce_the_plaintext() {
    let enc = fixture!("hevc", "enc");
    let wrong = MediaKey::from_camera_key("another-key-0001");
    assert!(decrypt_ps_video(enc, &wrong, Some(2)) != fixture!("hevc", "plain"));
}

#[test]
fn stream_output_does_not_depend_on_how_the_camera_splits_packets() {
    for name_enc in [fixture!("hevc", "enc"), fixture!("h264", "enc")] {
        let reference = stream(name_enc, CHUNK);
        for chunk in [1, 7, 188, 4096, 65535, name_enc.len()] {
            assert!(stream(name_enc, chunk) == reference, "chunk size {chunk}");
        }
    }
}

#[test]
fn stream_without_audio_is_decrypted_before_the_stream_ends() {
    // No non-video packet ever ends the video run, so Python would hold
    // everything until the end; this decryptor cuts at picture boundaries.
    let enc = fixture!("hevc_no_audio", "enc");
    let mut decryptor = StreamDecryptor::new(key(), None);
    let mut early = 0;
    for piece in enc.chunks(2000) {
        early += decryptor.push(piece).unwrap().len();
    }
    assert!(
        early > enc.len() / 2,
        "only {early} of {} bytes came out early",
        enc.len()
    );
    // ...and cutting there does not change the bytes.
    let mut decryptor = StreamDecryptor::new(key(), None);
    let mut out = Vec::new();
    for piece in enc.chunks(2000) {
        out.extend(decryptor.push(piece).unwrap());
    }
    out.extend(decryptor.finish());
    assert!(out == fixture!("hevc_no_audio", "plain"));
}

#[test]
fn truncated_streams_flush_like_python() {
    // Python's flush decrypts whatever is left, even a cut-off packet.
    let enc = fixture!("hevc", "enc");
    let out = stream(&enc[..enc.len() - 37], CHUNK);
    assert!(out == fixture!("hevc", "trunc"));
}

#[test]
fn non_video_input_passes_through() {
    let junk: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 1) as u8).collect();
    assert_eq!(decrypt_ps_video(&junk, &key(), None), junk);
    assert_eq!(stream(&junk, 300), junk);
}

#[test]
fn encrypted_header_stream_without_audio_is_also_released_before_the_end() {
    let enc = fixture!("h264_encrypted_header_no_audio", "enc");
    let mut decryptor = StreamDecryptor::new(key(), Some(0));
    let mut early = 0;
    let mut out = Vec::new();
    for piece in enc.chunks(2000) {
        let chunk = decryptor.push(piece).unwrap();
        early += chunk.len();
        out.extend(chunk);
    }
    assert!(
        early > enc.len() / 2,
        "only {early} of {} bytes came out early",
        enc.len()
    );
    out.extend(decryptor.finish());
    assert!(out == fixture!("h264_encrypted_header_no_audio", "plain"));
}

#[test]
fn a_stream_that_never_yields_a_cut_point_stays_bounded_in_cpu() {
    // Garbage that never forms a PS packet: buffered, scanned rarely, then an error.
    let mut decryptor = StreamDecryptor::new(key(), Some(2));
    let junk = vec![0x55u8; 64 * 1024];
    let started = std::time::Instant::now();
    let mut failed = false;
    for _ in 0..300 {
        if decryptor.push(&junk).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the 16 MiB bound ends the stream");
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}
