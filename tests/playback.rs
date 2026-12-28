//! SD card recordings against a fake cloud API and a fake VTM server.

mod common;

use common::*;
use ezvizapi::media::{adts::decrypt_ps_audio, mpegps};
use ezvizapi::vtm::{media::MediaSource, protocol};
use ezvizapi::{CameraTime, Clip, Coverage, Error, MediaKey, SessionConfig};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ENCRYPTED: &[u8] = include_bytes!("fixtures/hevc.enc.ps");
const PLAIN: &[u8] = include_bytes!("fixtures/hevc.plain.ps");
const END_MARKER: &[u8] = b"$kih\x04\x03\x02\x01";
const WAIT: Duration = Duration::from_secs(5);
/// Frames per second, and 90 kHz ticks per frame, of [`video`].
const FPS: u64 = 15;
const TICKS: u64 = 90_000 / FPS;

fn time(text: &str) -> CameraTime {
    text.parse().unwrap()
}

fn key() -> MediaKey {
    MediaKey::from_camera_key("synthetic-key-01")
}

/// A pack header and a video PES packet shown at `pts`, without any NAL.
fn frame(pts: u64) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0xBA, 0x44, 0, 4, 0, 4, 1, 1, 0x89, 0xC3, 0xF8];
    out.extend([0, 0, 1, 0xE0, 0, 28, 0x80, 0x80, 5]);
    out.extend([
        0x21 | ((pts >> 30) as u8 & 7) << 1,
        (pts >> 22) as u8,
        1 | ((pts >> 15) as u8 & 0x7F) << 1,
        (pts >> 7) as u8,
        1 | (pts as u8 & 0x7F) << 1,
    ]);
    out.extend([0x55; 20]);
    out
}

/// Video whose frames are shown at these positions, in the order they are sent.
fn video(frames: impl IntoIterator<Item = u64>) -> Vec<u8> {
    frames.into_iter().flat_map(|n| frame(n * TICKS)).collect()
}

/// `count` groups of three frames, each sent as I/P first, then two B-frames.
fn with_b_frames(count: u64) -> impl Iterator<Item = u64> {
    std::iter::once(0).chain((0..count).flat_map(|g| [3 * g + 3, 3 * g + 1, 3 * g + 2]))
}

/// An audio PES packet holding one mono ADTS frame around `aac`.
fn audio(aac: &[u8]) -> Vec<u8> {
    let length = aac.len() + 7;
    let mut out = vec![0, 0, 1, 0xC0];
    out.extend(((length + 3) as u16).to_be_bytes());
    out.extend([0x80, 0, 0, 0xFF, 0xF1, 0x60, 0x40, (length >> 3) as u8]);
    out.extend([((length & 7) << 5) as u8 | 0x1F, 0xFC]);
    out.extend_from_slice(aac);
    out
}

fn cloud(vtm_port: u16) -> FakeCloud {
    FakeCloud::start(move |line| {
        let reply = if line.contains("/resources/pagelist") {
            json!({"meta": {"code": 200}, "page": {"hasNext": false}, "VTM": {},
                   "resourceInfos": [{"deviceSerial": "SER1", "localIndex": "1",
                                      "resourceId": "r", "streamBizUrl": "?biz=1"}]})
        } else if line.contains("/vtdutoken2") {
            json!({"retcode": 0, "tokens": ["t"]})
        } else {
            json!({"meta": {"code": 200},
                   "streamServerConfig": {"externalIp": "127.0.0.1", "port": vtm_port}})
        };
        (200, reply)
    })
}

/// Downloads 30 seconds from a camera that runs `script`.
fn download(
    script: impl Fn(VtmPeer) + Send + Sync + 'static,
    key: Option<MediaKey>,
) -> ezvizapi::Result<Clip> {
    let vtm = FakeVtm::start(script);
    let cloud = cloud(vtm.port);
    client_for(&cloud.host, "s")
        .prepare_playback(
            "SER1",
            1,
            time("2026-12-28T10:11:00"),
            time("2026-12-28T10:11:30"),
        )
        .unwrap()
        .download(key.as_ref())
}

/// Like `download`, from a camera that sends `data` and closes.
fn download_sent(data: Vec<u8>, key: Option<MediaKey>) -> ezvizapi::Result<Clip> {
    download(
        move |mut peer| {
            handshake(&mut peer, "ssn");
            for chunk in data.chunks(1000) {
                peer.send_media(chunk);
            }
        },
        key,
    )
}

fn marked(mut data: Vec<u8>) -> Vec<u8> {
    data.extend_from_slice(END_MARKER);
    data
}

#[test]
fn a_recording_is_requested_by_camera_time_and_decrypted() {
    let request = Arc::new(Mutex::new(Vec::new()));
    let seen = request.clone();
    let clip = download(
        move |mut peer| {
            *seen.lock().unwrap() = handshake(&mut peer, "ssn").unwrap().body;
            for chunk in ENCRYPTED.chunks(1000) {
                peer.send_media(chunk);
            }
            // The end marker comes alone, on the playback channel, and the
            // connection stays open after it.
            peer.send(protocol::CHANNEL_PLAYBACK_STREAM, 0, END_MARKER);
            peer.closed_within(WAIT);
        },
        Some(key()),
    )
    .unwrap();
    assert!(clip.data == PLAIN, "clip differs");
    let request = String::from_utf8_lossy(&request.lock().unwrap()).into_owned();
    assert!(request.contains("/playback?biz=1&dev=SER1&chn=1"));
    assert!(request.contains("&begin=20261228T101100Z&end=20261228T101130Z&"));
}

#[test]
fn the_audio_is_decrypted_with_the_video() {
    let mut sent = video(0..=30 * FPS);
    sent.extend(audio(&[0xA5; 40]));
    let mut decrypted = sent.clone();
    decrypt_ps_audio(&mut decrypted, &key());
    assert_ne!(decrypted, sent);
    let clip = download_sent(marked(sent.clone()), Some(key())).unwrap();
    assert!(clip.data == decrypted, "audio is not decrypted");
    let clip = download_sent(marked(sent.clone()), None).unwrap();
    assert!(clip.data == sent, "changed without a key");
}

#[test]
fn coverage_says_whether_the_clip_shows_the_requested_time() {
    let whole = video(0..=30 * FPS);
    // The rest of the video starts in the middle of a packet.
    let mut holed = video(0..=15 * FPS);
    holed.extend(audio(&[0xA5; 40]));
    holed.extend(&video(15 * FPS..=30 * FPS)[20..]);
    for (name, sent, expected, seconds) in [
        ("whole", marked(whole.clone()), Coverage::Full, 30.0),
        (
            "less footage than requested",
            marked(video(0..=20 * FPS)),
            Coverage::Gaps,
            20.0,
        ),
        // The camera started 2 seconds early, then the connection was lost.
        (
            "lost near the end",
            video(0..=29 * FPS),
            Coverage::Uncertain,
            29.0,
        ),
        ("no marker", whole, Coverage::Uncertain, 30.0),
        ("damaged", marked(holed), Coverage::Uncertain, 30.0),
    ] {
        let clip = download_sent(sent, None).unwrap();
        assert_eq!(clip.coverage, expected, "{name}");
        assert!((clip.seconds - seconds).abs() < 0.5, "{name}: {clip:?}");
    }
}

#[test]
fn a_recording_that_breaks_off_is_an_error() {
    for sent in [
        ENCRYPTED.to_vec(),
        ENCRYPTED[..ENCRYPTED.len() - 100].to_vec(),
        // 18 of 30 seconds: B-frames must not make it look longer.
        video(with_b_frames(6 * FPS)),
    ] {
        let result = download_sent(sent, None);
        assert!(matches!(result, Err(Error::Stream(_))), "{result:?}");
    }
}

#[test]
fn video_length_follows_the_timestamps() {
    let seconds = |data: &[u8]| (mpegps::video_seconds(data) * 100.0).round() / 100.0;
    assert_eq!(seconds(&video(0..=150)), 10.0);
    assert_eq!(seconds(&video(with_b_frames(50))), 10.0);
    // An hour without footage does not count.
    assert_eq!(
        seconds(&video((0..=15).chain(3600 * FPS..=3601 * FPS))),
        2.0
    );
    // The clock wraps after 33 bits.
    let start = (1 << 33) - 10 * TICKS;
    let wrapping: Vec<u8> = (0..=30)
        .flat_map(|n| frame((start + n * TICKS) % (1 << 33)))
        .collect();
    assert_eq!(seconds(&wrapping), 2.0);
    assert_eq!(seconds(&[]), 0.0);
}

#[test]
fn a_time_without_footage_is_named_as_such_only_for_playback() {
    let refuse = |mut peer: VtmPeer| {
        peer.read(WAIT);
        peer.send(
            protocol::CHANNEL_MESSAGE,
            protocol::STREAMINFO_RSP,
            &stream_info_rsp(5402, None, None),
        );
        peer.closed_within(WAIT);
    };
    let error = download(refuse, None).unwrap_err().to_string();
    assert!(error.contains("no recording"), "{error}");
    let vtm = FakeVtm::start(refuse);
    let stop = Arc::new(AtomicBool::new(false));
    let error = MediaSource::open(&vtm.url("a=b"), SessionConfig::default(), stop)
        .unwrap_err()
        .to_string();
    assert!(error.contains("refused"), "{error}");
}

#[test]
fn playback_refuses_reversed_and_overlong_ranges() {
    let mut client = client_for("127.0.0.1:1", "s");
    for end in ["2026-12-28T10:00:00", "2026-12-28T10:10:01"] {
        let result = client.prepare_playback("SER1", 1, time("2026-12-28T10:00:00"), time(end));
        assert!(
            matches!(result, Err(Error::Api { code: None, .. })),
            "{end}"
        );
    }
}

// --- the list of recordings ---------------------------------------------------

/// The times of a listing request.
fn window(line: &str) -> (CameraTime, CameraTime) {
    let value = |name: &str| {
        let rest = line.split_once(&format!("{name}=")).unwrap().1;
        let value = rest.split(['&', ' ']).next().unwrap();
        time(&value.replace("%3A", ":"))
    };
    (value("startTime"), value("stopTime"))
}

/// An SD card with these recordings, whose index returns `limit` at a time and
/// says so when `honest`.
fn sd_card(recordings: Vec<(String, String)>, limit: usize, honest: bool) -> FakeCloud {
    FakeCloud::start(move |line| {
        let (from, to) = window(line);
        let mut records: Vec<Value> = recordings
            .iter()
            .filter(|(begin, end)| time(begin) < to && time(end) > from)
            .map(|(begin, end)| json!({"B": begin, "E": end}))
            .collect();
        let finished = !honest || records.len() <= limit;
        records.truncate(limit);
        (
            200,
            json!({"meta": {"code": 200}, "isFinished": u8::from(finished), "records": records}),
        )
    })
}

fn search(cloud: &FakeCloud, begin: &str, end: &str) -> ezvizapi::Result<Vec<String>> {
    let found =
        client_for(&cloud.host, "s").search_recordings("SER1", 1, time(begin), time(end))?;
    Ok(found
        .iter()
        .map(|r| format!("{} {}", r.begin, r.end))
        .collect())
}

/// Recordings of 20 seconds that fill 10:00 to 11:00.
fn full_hour() -> Vec<(String, String)> {
    let at = |n: u32| {
        format!(
            "2026-12-28T{:02}:{:02}:{:02}",
            10 + n / 180,
            n / 3 % 60,
            n % 3 * 20
        )
    };
    (0..180).map(|n| (at(n), at(n + 1))).collect()
}

#[test]
fn a_cut_off_list_is_asked_again_in_halves() {
    let recordings = [
        ("2026-12-28T09:50:00", "2026-12-28T10:20:00"),
        ("2026-12-28T10:20:00", "2026-12-28T10:40:00"),
        ("2026-12-28T10:50:00", "2026-12-28T11:30:00"),
    ];
    let recordings = recordings.map(|(b, e)| (b.to_owned(), e.to_owned()));
    let cloud = sd_card(recordings.to_vec(), 2, true);
    assert_eq!(
        search(&cloud, "2026-12-28T10:00:00", "2026-12-28T11:00:00").unwrap(),
        [
            "2026-12-28T10:00:00 2026-12-28T10:20:00",
            "2026-12-28T10:20:00 2026-12-28T10:40:00",
            "2026-12-28T10:50:00 2026-12-28T11:00:00",
        ]
    );
    assert_eq!(cloud.requests().len(), 3);
    assert!(cloud.requests()[0].starts_with("GET /v3/streaming/v2/records?deviceSerial=SER1&"));
}

#[test]
fn a_full_page_counts_as_cut_off_even_when_the_index_denies_it() {
    let cloud = sd_card(full_hour(), 100, false);
    let found = search(&cloud, "2026-12-28T10:00:00", "2026-12-28T11:00:00").unwrap();
    assert_eq!(found.len(), 180);
    assert!(cloud.requests()[0].contains("size=100"));
}

#[test]
fn a_long_range_is_listed_day_by_day() {
    let cloud = sd_card(Vec::new(), 100, true);
    assert!(search(&cloud, "2026-12-26T12:00:00", "2026-12-29T00:00:00")
        .unwrap()
        .is_empty());
    let windows: Vec<_> = cloud.requests().iter().map(|line| window(line)).collect();
    let days = [
        ("2026-12-26T12:00:00", "2026-12-27T12:00:00"),
        ("2026-12-27T12:00:00", "2026-12-28T12:00:00"),
        ("2026-12-28T12:00:00", "2026-12-29T00:00:00"),
    ];
    assert_eq!(windows, days.map(|(from, to)| (time(from), time(to))));
}

#[test]
fn a_listing_never_takes_more_than_64_requests() {
    let empty = sd_card(Vec::new(), 100, true);
    assert!(search(&empty, "2026-01-01T00:00:00", "2026-03-06T00:00:00").is_ok());
    assert_eq!(empty.requests().len(), 64);
    // One second more is refused before the first request.
    assert!(search(&empty, "2026-01-01T00:00:00", "2026-03-06T00:00:01").is_err());
    assert_eq!(empty.requests().len(), 64);

    let crowded = sd_card(full_hour(), 1, true);
    let error = search(&crowded, "2026-12-28T10:00:00", "2026-12-28T11:00:00").unwrap_err();
    assert!(error.to_string().contains("too many"), "{error}");
    assert_eq!(crowded.requests().len(), 64);

    // Cut off however little is asked for.
    let broken = sd_card(full_hour(), 0, true);
    let error = search(&broken, "2026-12-28T10:00:00", "2026-12-28T11:00:00").unwrap_err();
    assert!(error.to_string().contains("incomplete"), "{error}");
}

#[test]
fn a_time_without_footage_lists_nothing_but_other_device_errors_are_reported() {
    for (exception, expected) in [("70", Some(0)), ("71", None)] {
        let cloud = FakeCloud::start(move |_| {
            let info = json!({"DEVICE_EXCEPTION": exception});
            (
                200,
                json!({"records": null, "meta": {"code": 2004, "moreInfo": info}}),
            )
        });
        let found = search(&cloud, "2026-12-28T10:00:00", "2026-12-28T11:00:00");
        assert_eq!(found.ok().map(|r| r.len()), expected);
    }
}

// --- the command ----------------------------------------------------------------

#[test]
fn unusable_arguments_are_refused_before_the_verification_code_is_sent() {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token.json");
    let session = json!({"session_id": "s", "rf_session_id": "r", "feature_code": "f",
                         "api_url": server.local_addr().unwrap().to_string()});
    std::fs::write(&token, session.to_string()).unwrap();
    let clip = dir.path().join("clip.ps");
    let missing = dir.path().join("missing").join("clip.ps");
    for (end, out, reason) in [
        (
            "2026-12-28T09:00:00",
            clip.as_path(),
            "after the begin time",
        ),
        ("2026-12-28T10:30:00", clip.as_path(), "10 minutes"),
        ("2026-12-28T10:00:30", missing.as_path(), "cannot write"),
        ("2026-12-28T10:00:30", dir.path(), "cannot write"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
            .arg("--token-file")
            .arg(&token)
            .args(["playback", "--serial", "SER1", "--decrypt-video"])
            .args(["--sms-code", "123456", "--begin", "2026-12-28T10:00:00"])
            .args(["--end", end, "--out"])
            .arg(out)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{reason}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(reason), "{stderr}");
        assert!(server.accept().is_err(), "{reason}: a request was sent");
    }
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(left.len(), 1, "only the token file remains: {left:?}");
}
