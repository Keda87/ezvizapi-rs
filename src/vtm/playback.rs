//! Recordings on the camera's SD card, listed and downloaded through the EZVIZ
//! cloud. Ported from `pyezvizapi/streaming/cloud/{recordings,playback}.py`.

use super::media::{MediaSource, Transport};
use super::protocol::build_playback_url;
use super::SessionConfig;
use crate::client::EzvizClient;
use crate::error::{Error, Result};
use crate::media::{adts::decrypt_ps_audio, mpegps, nal::decrypt_ps_video, MediaKey};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};

/// Client type the app announces for playback (`cln`).
const CLIENT_TYPE: u8 = 3;
const DAY: i64 = 86_400;
const PAGE_SIZE: usize = 100;
/// Index requests per listing, each for a day at most.
const MAX_QUERIES: i64 = 64;
const MAX_INDEX_BYTES: u64 = 8 * 1024 * 1024;
/// A download is held in memory until it is known to be whole.
const MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_SECONDS: i64 = 600;
/// What the camera sends after the last MPEG-PS packet of a recording.
const END_MARKER: &[u8] = b"$kih\x04\x03\x02\x01";
const PROGRAM_END: &[u8] = &[0, 0, 1, 0xB9];

/// A date and time on the camera's own clock, without a time zone, as in
/// `alarmStartTimeStr` of an alarm: `2026-12-28T10:11:05` (a space also works).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CameraTime(i64);

impl CameraTime {
    /// Year, month, day, hour, minute, second.
    fn parts(self) -> [i64; 6] {
        // Howard Hinnant's `civil_from_days`.
        let (days, seconds) = (self.0.div_euclid(DAY), self.0.rem_euclid(DAY));
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        [
            yoe + era * 400 + i64::from(month <= 2),
            month,
            doy - (153 * mp + 2) / 5 + 1,
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60,
        ]
    }

    /// The form the playback URL takes: local time with a literal `Z`.
    pub(crate) fn compact(self) -> String {
        let [y, mo, d, h, mi, s] = self.parts();
        format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
    }
}

impl std::fmt::Display for CameraTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [y, mo, d, h, mi, s] = self.parts();
        write!(f, "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}")
    }
}

impl std::str::FromStr for CameraTime {
    type Err = &'static str;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        const INVALID: &str = "expected a camera time like 2026-12-28T10:11:05";
        let bytes = text.as_bytes();
        let shaped = bytes.len() == 19
            && bytes.iter().enumerate().all(|(i, b)| match i {
                4 | 7 => *b == b'-',
                10 => matches!(b, b'T' | b' '),
                13 | 16 => *b == b':',
                _ => b.is_ascii_digit(),
            });
        if !shaped {
            return Err(INVALID);
        }
        let number = |range: std::ops::Range<usize>| {
            bytes[range]
                .iter()
                .fold(0, |n, b| n * 10 + i64::from(b - b'0'))
        };
        let (year, month, day) = (number(0..4), number(5..7), number(8..10));
        // Howard Hinnant's `days_from_civil`.
        let y = year - i64::from(month <= 2);
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
        let time = Self(days * DAY + number(11..13) * 3600 + number(14..16) * 60 + number(17..19));
        // A date or time that does not exist comes out as another one.
        if time.to_string().as_bytes()[..10] == bytes[..10]
            && time.to_string().as_bytes()[11..] == bytes[11..]
        {
            Ok(time)
        } else {
            Err(INVALID)
        }
    }
}

/// One stretch of footage on the SD card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Recording {
    pub begin: CameraTime,
    pub end: CameraTime,
}

/// Footage downloaded with [`Playback::download`].
pub struct Clip {
    /// MPEG-PS.
    pub data: Vec<u8>,
    /// Length of the video by its own timestamps. The camera can start a few
    /// seconds before the requested time.
    pub seconds: f64,
    pub coverage: Coverage,
}

/// How much of the requested time a [`Clip`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// All of it.
    Full,
    /// The camera sent everything it has, which is less than requested.
    Gaps,
    /// Part of it can be missing or damaged: the camera never said that it was
    /// done, or its packets do not line up.
    Uncertain,
}

/// A recording ready to download. Holds the stream URL, which carries tokens.
pub struct Playback {
    url: String,
    seconds: u64,
}

impl EzvizClient {
    /// Footage on the camera's SD card between two camera times (at most 64 days
    /// apart), oldest first, cut to that range.
    pub fn search_recordings(
        &mut self,
        serial: &str,
        channel: u8,
        begin: CameraTime,
        end: CameraTime,
    ) -> Result<Vec<Recording>> {
        check_order(begin, end)?;
        if end.0 - begin.0 > MAX_QUERIES * DAY {
            return Err(invalid("a recording list can span at most 64 days"));
        }
        let mut pending = vec![(begin.0, end.0)];
        let mut found = BTreeSet::new();
        let mut queries = 0;
        while let Some((left, right)) = pending.pop() {
            if right - left > DAY {
                pending.push((left + DAY, right));
                pending.push((left, left + DAY));
                continue;
            }
            if queries == MAX_QUERIES {
                return Err(invalid("too many recordings; use a shorter time range"));
            }
            queries += 1;
            let (from, to) = (CameraTime(left).to_string(), CameraTime(right).to_string());
            let response = self.recordings_page(serial, channel, &from, &to, PAGE_SIZE)?;
            let records = index_records(&response)?;
            let cut_off = response
                .get("isFinished")
                .is_some_and(|v| v.as_i64() == Some(0) || v.as_bool() == Some(false));
            // The index has no cursor, so a cut-off answer means asking for less.
            if cut_off || records.len() >= PAGE_SIZE {
                if right - left <= 1 {
                    return Err(invalid("the recording list is incomplete"));
                }
                let middle = left + (right - left) / 2;
                pending.push((middle, right));
                pending.push((left, middle));
                continue;
            }
            for record in &records {
                let recording = Recording {
                    begin: record_time(record, "B")?.max(begin),
                    end: record_time(record, "E")?.min(end),
                };
                if recording.begin < recording.end {
                    found.insert(recording);
                }
            }
        }
        Ok(found.into_iter().collect())
    }

    /// The cloud half of downloading `begin..end` (at most 10 minutes) from the
    /// SD card. Persist the token after this and before [`Playback::download`]:
    /// the session may have been rotated.
    pub fn prepare_playback(
        &mut self,
        serial: &str,
        channel: u8,
        begin: CameraTime,
        end: CameraTime,
    ) -> Result<Playback> {
        check_order(begin, end)?;
        let seconds = end.0 - begin.0;
        if seconds > MAX_SECONDS {
            return Err(invalid("a playback can be at most 10 minutes long"));
        }
        let url = self.stream_url(serial, channel, CLIENT_TYPE, |params| {
            build_playback_url(params, &begin.compact(), &end.compact())
        })?;
        Ok(Playback {
            url,
            seconds: seconds.unsigned_abs(),
        })
    }
}

impl Playback {
    /// Downloads the recording, decrypting video and audio when `key` is given.
    /// The camera sends it at about playing speed. A recording that breaks off
    /// early is an error.
    pub fn download(self, key: Option<&MediaKey>) -> Result<Clip> {
        let cfg = SessionConfig {
            idle: Duration::from_secs(10),
            ..SessionConfig::default()
        };
        let deadline = Instant::now() + Duration::from_secs(self.seconds * 2 + 30);
        let mut source = MediaSource::open(&self.url, cfg, Arc::new(AtomicBool::new(false)))?;
        let next = || {
            let body = source.next_media()?;
            if source.transport() == Some(Transport::MpegPs) {
                Ok(body)
            } else {
                Err(Error::Unsupported("recordings that are not MPEG-PS"))
            }
        };
        let (mut data, ended) = collect(next, MAX_BYTES, deadline)?;
        let seconds = mpegps::video_seconds(&data);
        let wanted = self.seconds as f64;
        let long_enough = seconds >= wanted - (wanted * 0.05).min(1.0);
        let coverage = match ended {
            // The early start can hide a missing end, so length alone proves nothing.
            Err(_) if long_enough => Coverage::Uncertain,
            Err(err) => return Err(err),
            Ok(()) => {
                let packets = data.strip_suffix(PROGRAM_END).unwrap_or(&data);
                match (mpegps::is_completely_framed(packets), long_enough) {
                    (false, _) => Coverage::Uncertain,
                    (true, true) => Coverage::Full,
                    (true, false) => Coverage::Gaps,
                }
            }
        };
        if let Some(key) = key {
            data = decrypt_ps_video(&data, key, None);
            decrypt_ps_audio(&mut data, key);
        }
        Ok(Clip {
            data,
            seconds,
            coverage,
        })
    }
}

/// Joins the packets from `next` up to the camera's end marker, which is left
/// out. The second value is why it stopped when that marker never came.
fn collect(
    mut next: impl FnMut() -> Result<Vec<u8>>,
    max_bytes: usize,
    deadline: Instant,
) -> Result<(Vec<u8>, Result<()>)> {
    let mut data = Vec::new();
    let ended = loop {
        match next() {
            Ok(body) => data.extend_from_slice(&body),
            Err(err) if data.is_empty() => return Err(err),
            Err(err) => break Err(err),
        }
        if data.ends_with(END_MARKER) {
            data.truncate(data.len() - END_MARKER.len());
            break Ok(());
        }
        if data.len() > max_bytes {
            break Err(Error::Stream("the recording is too large; use less time"));
        }
        if Instant::now() >= deadline {
            break Err(Error::Stream("the recording took too long to arrive"));
        }
    };
    Ok((data, ended))
}

// Manual: a derive would print all the footage.
impl std::fmt::Debug for Clip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clip")
            .field("bytes", &self.data.len())
            .field("seconds", &self.seconds)
            .field("coverage", &self.coverage)
            .finish()
    }
}

// Manual: the URL must not reach logs.
impl std::fmt::Debug for Playback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Playback")
            .field("seconds", &self.seconds)
            .finish_non_exhaustive()
    }
}

fn invalid(message: &'static str) -> Error {
    Error::Api {
        code: None,
        message,
    }
}

fn check_order(begin: CameraTime, end: CameraTime) -> Result<()> {
    if begin < end {
        Ok(())
    } else {
        Err(invalid("the end time must be after the begin time"))
    }
}

fn record_time(record: &Value, key: &str) -> Result<CameraTime> {
    record
        .get(key)
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| invalid("the recording list has an unknown time format"))
}

/// `records`: a JSON list, or that list compressed with zlib in base64. The
/// camera can pad the compressed bytes with zeros.
fn index_records(response: &Value) -> Result<Vec<Value>> {
    let bad = || invalid("could not read the recording list");
    match response.get("records") {
        Some(Value::Array(records)) => Ok(records.clone()),
        Some(Value::String(packed)) => {
            let packed = STANDARD.decode(packed).map_err(|_| bad())?;
            let mut json = Vec::new();
            flate2::read::ZlibDecoder::new(&packed[..])
                .take(MAX_INDEX_BYTES)
                .read_to_end(&mut json)
                .map_err(|_| bad())?;
            serde_json::from_slice(&json).map_err(|_| bad())
        }
        _ => Err(bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn time(text: &str) -> CameraTime {
        text.parse().unwrap()
    }

    #[test]
    fn camera_times_round_trip_and_reject_impossible_dates() {
        for text in [
            "2026-12-28T10:11:05",
            "2024-02-29T23:59:59",
            "2000-03-01T00:00:00",
            "1970-01-01T00:00:00",
        ] {
            assert_eq!(time(text).to_string(), text);
        }
        assert_eq!(time("2026-12-28 10:11:05").compact(), "20261228T101105Z");
        assert_eq!(
            time("2025-01-01T00:00:00").0 - time("2024-12-31T23:59:59").0,
            1
        );
        assert_eq!(time("2026-12-28T10:11:05").0, 1_798_452_665);
        for bad in [
            "2026-02-29T00:00:00",
            "2026-13-01T00:00:00",
            "2026-00-10T00:00:00",
            "2026-01-01T24:00:00",
            "2026-01-01T00:60:00",
            "2026-01-01",
            "20260101T000000Z",
            "2026-01-01T00:00:0é",
        ] {
            assert!(bad.parse::<CameraTime>().is_err(), "{bad}");
        }
    }

    /// `collect` over these packets, after which the connection is closed.
    fn collected(
        packets: &[&[u8]],
        max_bytes: usize,
        deadline: Instant,
    ) -> Result<(Vec<u8>, Result<()>)> {
        let mut packets = packets.iter();
        let next = || {
            packets
                .next()
                .map(|p| p.to_vec())
                .ok_or(Error::Stream("closed"))
        };
        collect(next, max_bytes, deadline)
    }

    #[test]
    fn a_recording_ends_at_the_marker_even_when_packets_split_it() {
        let later = Instant::now() + Duration::from_secs(60);
        let (head, tail) = END_MARKER.split_at(3);
        for packets in [
            [b"ab".as_slice(), END_MARKER, b"more"],
            [&[b"ab", head].concat(), tail, b"more"],
        ] {
            let (data, ended) = collected(&packets, 100, later).unwrap();
            assert_eq!(data, b"ab");
            assert!(ended.is_ok());
        }
    }

    #[test]
    fn a_recording_without_the_marker_says_why_it_stopped() {
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let reason = |max_bytes, deadline| {
            let (data, ended) = collected(&[b"ab", b"cd"], max_bytes, deadline).unwrap();
            (data, ended.unwrap_err().to_string())
        };
        assert_eq!(
            reason(100, later),
            (b"abcd".to_vec(), "stream error: closed".into())
        );
        let (data, why) = reason(1, later);
        assert!(data == b"ab" && why.contains("too large"), "{why}");
        let (data, why) = reason(100, now);
        assert!(data == b"ab" && why.contains("too long"), "{why}");
        // Nothing arrived at all.
        assert!(collected(&[], 100, later).is_err());
    }

    #[test]
    fn recording_lists_are_read_plain_and_compressed() {
        use std::io::Write;
        let list = json!([{"B": "2026-12-28T08:47:12", "E": "2026-12-28T09:27:19"}]);
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(list.to_string().as_bytes()).unwrap();
        let mut packed = encoder.finish().unwrap();
        packed.extend([0; 31]);
        for records in [list.clone(), json!(STANDARD.encode(packed))] {
            let read = index_records(&json!({"records": records})).unwrap();
            assert_eq!(json!(read), list);
        }
        for bad in [json!("!"), json!("AAAA"), json!(null)] {
            assert!(index_records(&json!({"records": bad})).is_err(), "{bad}");
        }
    }
}
