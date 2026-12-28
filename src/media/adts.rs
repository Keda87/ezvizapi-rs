//! Decryption of ADTS-framed AAC inside MPEG-PS, ported from
//! `pyezvizapi/streaming/cloud/playback_audio.py`.

use super::crypto::{MediaKey, BLOCK};
use super::mpegps::{pes_payload_start, video_decrypt_ranges};

/// The AAC data behind one ADTS header.
struct AccessUnit {
    channels: u8,
    start: usize,
    end: usize,
}

/// Decrypts the AAC frames of an MPEG-PS capture in place. Audio that is not
/// made of whole ADTS frames per PES packet stays as it is, and so does audio
/// that was never encrypted: a camera can encrypt its video alone.
pub fn decrypt_ps_audio(data: &mut [u8], key: &MediaKey) {
    let mut units = Vec::new();
    for packet in video_decrypt_ranges(data) {
        if !(0xC0..=0xDF).contains(&packet.stream_id) {
            continue;
        }
        if let Some(start) = pes_payload_start(data, packet.start) {
            units.extend(access_units(data, start, packet.end).unwrap_or_default());
        }
    }
    let (mut clear, mut encrypted) = (0, 0);
    for unit in &units {
        if let Some(block) = data[unit.start..unit.end].first_chunk::<BLOCK>() {
            clear += usize::from(opens_like_aac(unit.channels, block));
            encrypted += usize::from(opens_like_aac(unit.channels, &key.decrypt_block(block)));
        }
    }
    if clear > encrypted {
        return;
    }
    for unit in &units {
        // A last partial block is never encrypted.
        for block in data[unit.start..unit.end].as_chunks_mut::<BLOCK>().0 {
            *block = key.decrypt_block(block);
        }
    }
}

/// Whether an AAC frame can open with `block`. Looks at 8 bits that hardly vary:
/// the element type that fits the channel count, its tag (0), and a reserved bit.
fn opens_like_aac(channels: u8, block: &[u8; BLOCK]) -> bool {
    let bits = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let is_set = |n: u32| bits >> (31 - n) & 1 == 1;
    match (channels, bits >> 25) {
        // Single channel: the reserved bit follows 8 bits of gain.
        (1, 0b000_0000) => !is_set(15),
        // Channel pair: it follows the common-window flag, or the first gain.
        (2, 0b001_0000) => !is_set(if is_set(7) { 8 } else { 16 }),
        _ => false,
    }
}

/// The ADTS frames in `data[start..end]`; `None` unless they fill it exactly.
fn access_units(data: &[u8], start: usize, end: usize) -> Option<Vec<AccessUnit>> {
    let payload = data.get(start..end)?;
    let mut units = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        let header = payload.get(at..at + 7)?;
        let header_len = if header[1] & 1 == 1 { 7 } else { 9 };
        let length = usize::from(header[3] & 3) << 11
            | usize::from(header[4]) << 3
            | usize::from(header[5] >> 5);
        let valid = header[0] == 0xFF
            && header[1] & 0xF6 == 0xF0
            && (header[2] >> 2) & 15 < 13
            && header[6] & 3 == 0
            && length > header_len
            && at + length <= payload.len();
        if !valid {
            return None;
        }
        units.push(AccessUnit {
            channels: (header[2] & 1) << 2 | header[3] >> 6,
            start: start + at + header_len,
            end: start + at + length,
        });
        at += length;
    }
    Some(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let length = body.len() + 7;
        let mut out = vec![
            0xFF,
            0xF1,
            0x60,
            0x40 | (length >> 11) as u8,
            (length >> 3) as u8,
            ((length & 7) << 5) as u8 | 0x1F,
            0xFC,
        ];
        out.extend_from_slice(body);
        out
    }

    fn pes(stream_id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, stream_id];
        out.extend(((payload.len() + 3) as u16).to_be_bytes());
        out.extend([0x80, 0, 0]);
        out.extend_from_slice(payload);
        out
    }

    /// The start of a mono AAC frame: element 0, tag 0, gain 0x55, reserved bit 0.
    fn aac() -> Vec<u8> {
        [0x00, 0xAA].into_iter().chain(2..37).collect()
    }

    #[test]
    fn audio_that_was_never_encrypted_is_left_alone() {
        let key = MediaKey::from_camera_key("synthetic-key-01");
        let clear = pes(0xC0, &[frame(&aac()), frame(&aac())].concat());
        let mut data = clear.clone();
        decrypt_ps_audio(&mut data, &key);
        assert_eq!(data, clear);
    }

    #[test]
    fn frame_openings_follow_the_aac_syntax() {
        let opens = |channels, start: [u8; 3]| {
            let mut block = [0xFF; BLOCK];
            block[..3].copy_from_slice(&start);
            opens_like_aac(channels, &block)
        };
        // Single channel: 000 tttt gggggggg r.
        assert!(opens(1, [0b0000_0001, 0b1111_1110, 0xFF]));
        assert!(!opens(1, [0b0000_0001, 0b1111_1111, 0xFF]));
        assert!(!opens(1, [0b0000_0010, 0, 0]));
        assert!(!opens(1, [0b0010_0000, 0, 0]));
        // Channel pair: 001 tttt, then 1 r or 0 gggggggg r.
        assert!(opens(2, [0b0010_0001, 0b0111_1111, 0xFF]));
        assert!(!opens(2, [0b0010_0001, 0b1000_0000, 0]));
        assert!(opens(2, [0b0010_0000, 0b1111_1111, 0b0111_1111]));
        assert!(!opens(2, [0b0010_0000, 0, 0b1000_0000]));
        assert!(!opens(2, [0, 0, 0]));
        // Other layouts are never recognised.
        assert!(!opens(0, [0, 0, 0]));
    }

    #[test]
    fn decrypts_whole_blocks_of_every_frame_and_nothing_else() {
        let key = MediaKey::from_camera_key("synthetic-key-01");
        let plain = aac();
        let mut encrypted = plain.clone();
        for block in encrypted.as_chunks_mut::<BLOCK>().0 {
            *block = key.encrypt_block(block);
        }
        let video = pes(0xE0, &encrypted);
        let audio = |body: &[u8]| pes(0xC0, &[frame(body), frame(body)].concat());
        // Cut inside the second frame: left alone.
        let whole = [frame(&encrypted), frame(&encrypted)].concat();
        let cut = pes(0xC0, &whole[..whole.len() - 1]);

        let mut data = [video.clone(), audio(&encrypted), cut.clone()].concat();
        decrypt_ps_audio(&mut data, &key);
        assert_eq!(data, [video, audio(&plain), cut].concat());
    }
}
