//! ysproto framing, protobuf-lite messages and `ysproto://` URLs, ported from
//! `pyezvizapi/streaming/cloud/protocol.py`.

use crate::error::{Error, Result};
use std::net::IpAddr;

pub const MAGIC: u8 = 0x24;
pub const HEADER_SIZE: usize = 8;
/// Version string `pyezvizapi` announces.
pub const CLIENT_VERSION: &str = "v3.6.3.20221124";

pub const CHANNEL_MESSAGE: u8 = 0x00;
pub const CHANNEL_STREAM: u8 = 0x01;
pub const CHANNEL_PLAYBACK_STREAM: u8 = 0x02;
pub const CHANNEL_ENCRYPTED_MESSAGE: u8 = 0x0A;
pub const CHANNEL_ENCRYPTED_STREAM: u8 = 0x0B;

pub const KEEPALIVE_REQ: u16 = 0x132;
pub const KEEPALIVE_RSP: u16 = 0x133;
pub const STREAMINFO_REQ: u16 = 0x13B;
pub const STREAMINFO_RSP: u16 = 0x13C;

fn proto(message: &'static str) -> Error {
    Error::Stream(message)
}

/// Decoded 8-byte packet header: `0x24 channel len(2) seq(2) code(2)`, big endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub channel: u8,
    pub length: u16,
    pub sequence: u16,
    pub message_code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: Header,
    pub body: Vec<u8>,
}

impl Packet {
    pub fn encrypted(&self) -> bool {
        matches!(
            self.header.channel,
            CHANNEL_ENCRYPTED_MESSAGE | CHANNEL_ENCRYPTED_STREAM
        )
    }
}

pub fn encode_packet(
    body: &[u8],
    channel: u8,
    message_code: u16,
    sequence: u16,
) -> Result<Vec<u8>> {
    let length = u16::try_from(body.len()).map_err(|_| proto("VTM packet body is too large"))?;
    let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
    out.push(MAGIC);
    out.push(channel);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&message_code.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn decode_header(bytes: &[u8; HEADER_SIZE]) -> Result<Header> {
    if bytes[0] != MAGIC {
        return Err(proto("VTM magic byte not found"));
    }
    if !matches!(
        bytes[1],
        CHANNEL_MESSAGE
            | CHANNEL_STREAM
            | CHANNEL_PLAYBACK_STREAM
            | CHANNEL_ENCRYPTED_MESSAGE
            | CHANNEL_ENCRYPTED_STREAM
    ) {
        return Err(proto("unknown VTM channel"));
    }
    Ok(Header {
        channel: bytes[1],
        length: u16::from_be_bytes([bytes[2], bytes[3]]),
        sequence: u16::from_be_bytes([bytes[4], bytes[5]]),
        message_code: u16::from_be_bytes([bytes[6], bytes[7]]),
    })
}

pub fn decode_packet(bytes: &[u8]) -> Result<Packet> {
    let header: &[u8; HEADER_SIZE] = bytes
        .get(..HEADER_SIZE)
        .and_then(|h| h.try_into().ok())
        .ok_or_else(|| proto("VTM header must be exactly 8 bytes"))?;
    let header = decode_header(header)?;
    let body = &bytes[HEADER_SIZE..];
    if body.len() != usize::from(header.length) {
        return Err(proto("VTM packet length mismatch"));
    }
    Ok(Packet {
        header,
        body: body.to_vec(),
    })
}

// --- protobuf-lite -------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn put_key(out: &mut Vec<u8>, field: u32, wire_type: u8) {
    put_varint(out, u64::from(field << 3 | u32::from(wire_type)));
}

fn put_uint(out: &mut Vec<u8>, field: u32, value: u64) {
    put_key(out, field, 0);
    put_varint(out, value);
}

fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_key(out, field, 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    while let Some(&byte) = data.get(*pos) {
        *pos += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            break;
        }
    }
    Err(proto("malformed protobuf varint"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Int(u64),
    Bytes(Vec<u8>),
}

/// Fields in wire order; only varint and length-delimited are accepted, as in Python.
fn read_fields(data: &[u8]) -> Result<Vec<(u32, Value)>> {
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let key = read_varint(data, &mut pos)?;
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => fields.push((field, Value::Int(read_varint(data, &mut pos)?))),
            2 => {
                let length = read_varint(data, &mut pos)?;
                let end = usize::try_from(length)
                    .ok()
                    .and_then(|l| pos.checked_add(l))
                    .filter(|&end| end <= data.len())
                    .ok_or_else(|| proto("protobuf field exceeds payload"))?;
                fields.push((field, Value::Bytes(data[pos..end].to_vec())));
                pos = end;
            }
            _ => return Err(proto("unsupported protobuf wire type")),
        }
    }
    Ok(fields)
}

fn last_int(fields: &[(u32, Value)], field: u32) -> Option<u64> {
    // As Python: the last value of the field, whatever its type.
    match fields.iter().rev().find(|(f, _)| *f == field)? {
        (_, Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// Python takes the last value of the field and yields `None` when it is not
/// length-delimited; invalid UTF-8 is replaced.
fn last_str(fields: &[(u32, Value)], field: u32) -> Option<String> {
    match fields.iter().rev().find(|(f, _)| *f == field)? {
        (_, Value::Bytes(b)) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

/// `StreamInfoReq` (`build_stream_info_request`).
pub fn build_stream_info_request(
    stream_url: &str,
    vtm_stream_key: Option<&str>,
    stream_info_timeout: Option<u32>,
) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, stream_url.as_bytes());
    if let Some(key) = vtm_stream_key.filter(|k| !k.is_empty()) {
        put_bytes(&mut out, 2, key.as_bytes());
    }
    put_bytes(&mut out, 3, CLIENT_VERSION.as_bytes());
    put_uint(&mut out, 4, 0);
    put_bytes(&mut out, 6, CLIENT_VERSION.as_bytes());
    if let Some(timeout) = stream_info_timeout {
        put_uint(&mut out, 8, u64::from(timeout));
    }
    out
}

/// `StreamKeepAliveReq`: the stream session id as field 1.
pub fn build_keepalive_request(stream_ssn: &str) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, stream_ssn.as_bytes());
    out
}

/// Scalar fields of `StreamInfoRsp` that streaming uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamInfoResponse {
    pub result: Option<u64>,
    pub datakey: Option<u64>,
    pub streamhead: Option<String>,
    pub streamssn: Option<String>,
    pub vtmstreamkey: Option<String>,
    pub streamurl: Option<String>,
}

pub fn parse_stream_info_response(data: &[u8]) -> Result<StreamInfoResponse> {
    let fields = read_fields(data)?;
    Ok(StreamInfoResponse {
        result: last_int(&fields, 1),
        datakey: last_int(&fields, 2),
        streamhead: last_str(&fields, 3),
        streamssn: last_str(&fields, 4),
        vtmstreamkey: last_str(&fields, 5),
        streamurl: last_str(&fields, 7),
    })
}

// --- ysproto URLs --------------------------------------------------------

fn hex_val(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|d| d as u8)
}

/// Python `unquote_plus` (invalid escapes stay literal, bytes decode lossily).
fn unquote_plus(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => match (
                bytes.get(i + 1).copied().and_then(hex_val),
                bytes.get(i + 2).copied().and_then(hex_val),
            ) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Python `quote_plus`: unreserved `A-Za-z0-9_.-~` stay, space is `+`.
fn quote_plus(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Python `parse_qsl(keep_blank_values=True)`.
fn parse_qsl(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (unquote_plus(key), unquote_plus(value))
        })
        .collect()
}

/// `dict(parse_qsl(..))` of `streamBizUrl`: a repeated key keeps its first
/// position and takes the last value.
fn biz_params(stream_biz_url: &str) -> Vec<(String, String)> {
    let query = match stream_biz_url.split_once('?') {
        Some((_, rest)) => rest.split('#').next().unwrap_or_default(),
        None => stream_biz_url,
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for (key, value) in parse_qsl(query) {
        set_param(&mut params, key, value);
    }
    params
}

fn set_param(params: &mut Vec<(String, String)>, key: String, value: String) {
    match params.iter_mut().find(|(k, _)| *k == key) {
        Some(slot) => slot.1 = value,
        None => params.push((key, value)),
    }
}

fn format_host(host: &str) -> String {
    let host = host.trim();
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]"),
        _ => host.to_owned(),
    }
}

/// Everything `build_vtm_url` needs.
#[derive(Debug, Clone, Copy)]
pub struct UrlParams<'a> {
    pub host: &'a str,
    pub port: u16,
    pub serial: &'a str,
    pub stream_biz_url: &'a str,
    pub vtdu_token: &'a str,
    pub channel: u8,
    pub client_type: u8,
    pub stream_index: u8,
    pub timestamp_ms: u64,
}

/// The `ysproto://host:port/live?...` URL sent in `StreamInfoReq`.
pub fn build_vtm_url(p: &UrlParams<'_>) -> String {
    format_url(p, "live", &url_params(p))
}

/// The `ysproto://host:port/playback?...` URL of an SD card recording, from
/// `begin` to `end` (`20261228T101105Z`, in the camera's local time).
pub fn build_playback_url(p: &UrlParams<'_>, begin: &str, end: &str) -> String {
    let mut params = url_params(p);
    params.retain(|(key, _)| key != "vip");
    for (key, value) in [
        ("begin", begin.to_owned()),
        ("end", end.to_owned()),
        ("serial", p.serial.to_owned()),
        ("etp", "1".to_owned()),
        ("rnd", (p.timestamp_ms & 0x7FFF_FFFF).to_string()),
    ] {
        set_param(&mut params, key.to_owned(), value);
    }
    format_url(p, "playback", &params)
}

/// Whether `url` asks for a recording rather than the live stream.
pub(crate) fn is_playback_url(url: &str) -> bool {
    url.split('?')
        .next()
        .is_some_and(|path| path.ends_with("/playback"))
}

fn url_params(p: &UrlParams<'_>) -> Vec<(String, String)> {
    let mut params = biz_params(p.stream_biz_url);
    for (key, value) in [
        ("dev", p.serial.to_owned()),
        ("chn", p.channel.to_string()),
        ("stream", p.stream_index.to_string()),
        ("cln", p.client_type.to_string()),
        ("isp", "0".to_owned()),
        ("auth", "1".to_owned()),
        ("ssn", p.vtdu_token.to_owned()),
        ("vip", "0".to_owned()),
        ("timestamp", p.timestamp_ms.to_string()),
    ] {
        set_param(&mut params, key.to_owned(), value);
    }
    params
}

fn format_url(p: &UrlParams<'_>, path: &str, params: &[(String, String)]) -> String {
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", quote_plus(k), quote_plus(v)))
        .collect();
    format!(
        "ysproto://{}:{}/{path}?{}",
        format_host(p.host),
        p.port,
        query.join("&")
    )
}

/// Host (lowercased, no brackets) and port of a `ysproto://` URL.
pub fn parse_vtm_url(url: &str) -> Result<(String, u16)> {
    let rest = url
        .strip_prefix("ysproto://")
        .ok_or_else(|| proto("invalid VTM URL scheme"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let bad = || proto("invalid VTM URL host or port");
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or_else(bad)?;
        (host, tail.strip_prefix(':').ok_or_else(bad)?)
    } else {
        authority.rsplit_once(':').ok_or_else(bad)?
    };
    let port: u16 = port.parse().map_err(|_| bad())?;
    if host.is_empty() {
        return Err(bad());
    }
    Ok((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Vectors below come from running pyezvizapi.streaming.cloud.protocol.

    #[test]
    fn packet_encoding_matches_python() {
        let packet = encode_packet(b"abc", 1, 0x132, 0x0102).unwrap();
        assert_eq!(hex(&packet), "2401000301020132616263");
        let empty = encode_packet(b"", 0, 0x13B, 65535).unwrap();
        assert_eq!(hex(&empty), "24000000ffff013b");
        assert!(encode_packet(&[0; 0x10000], 0, 0, 0).is_err());
    }

    #[test]
    fn packet_decoding_roundtrips_and_validates() {
        let wire = encode_packet(b"abc", 0x0B, 0x13C, 7).unwrap();
        let packet = decode_packet(&wire).unwrap();
        assert_eq!(packet.body, b"abc");
        assert_eq!(packet.header.sequence, 7);
        assert_eq!(packet.header.message_code, 0x13C);
        assert!(packet.encrypted());
        assert!(decode_packet(&wire[..wire.len() - 1]).is_err());
        assert!(decode_packet(&wire[..4]).is_err());
        let mut bad_magic = wire.clone();
        bad_magic[0] = 0x25;
        assert!(decode_packet(&bad_magic).is_err());
        let mut bad_channel = wire;
        bad_channel[1] = 0x33;
        assert!(decode_packet(&bad_channel).is_err());
    }

    const URL: &str = "ysproto://1.2.3.4:8554/live?a=b&dev=E123&chn=1&stream=1&cln=9&isp=0&auth=1&ssn=tok&vip=0&timestamp=5";

    #[test]
    fn stream_info_request_matches_python() {
        assert_eq!(
            hex(&build_stream_info_request(URL, None, None)),
            "0a64797370726f746f3a2f2f312e322e332e343a383535342f6c6976653f613d62266465763d453132332663686e3d312673747265616d3d3126636c6e3d39266973703d3026617574683d312673736e3d746f6b267669703d302674696d657374616d703d351a0f76332e362e332e32303232313132342000320f76332e362e332e3230323231313234"
        );
        assert_eq!(
            hex(&build_stream_info_request(URL, Some("KEY"), Some(7))),
            "0a64797370726f746f3a2f2f312e322e332e343a383535342f6c6976653f613d62266465763d453132332663686e3d312673747265616d3d3126636c6e3d39266973703d3026617574683d312673736e3d746f6b267669703d302674696d657374616d703d3512034b45591a0f76332e362e332e32303232313132342000320f76332e362e332e32303232313132344007"
        );
    }

    #[test]
    fn keepalive_request_matches_python() {
        assert_eq!(hex(&build_keepalive_request("ssn-1")), "0a0573736e2d31");
    }

    #[test]
    fn stream_info_response_matches_python() {
        let body = hex_decode(
            "080010ac021a0468656164220373736e2a036b65793a16797370726f746f3a2f2f783a312f6c6976653f613d6262020102",
        );
        let rsp = parse_stream_info_response(&body).unwrap();
        assert_eq!(rsp.result, Some(0));
        assert_eq!(rsp.datakey, Some(300));
        assert_eq!(rsp.streamhead.as_deref(), Some("head"));
        assert_eq!(rsp.streamssn.as_deref(), Some("ssn"));
        assert_eq!(rsp.vtmstreamkey.as_deref(), Some("key"));
        assert_eq!(rsp.streamurl.as_deref(), Some("ysproto://x:1/live?a=b"));
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn protobuf_decoder_rejects_malformed_input() {
        assert!(parse_stream_info_response(&[0x0a, 0x05, b'a']).is_err());
        assert!(parse_stream_info_response(&[0x08, 0x80]).is_err());
        // fixed32 (wire type 5) is unsupported, like Python.
        assert!(parse_stream_info_response(&[0x0d, 1, 2, 3, 4]).is_err());
        // The last occurrence wins; a wrongly typed field reads as absent.
        let rsp = parse_stream_info_response(&[0x08, 1, 0x08, 2, 0x22, 0]).unwrap();
        assert_eq!(rsp.result, Some(2));
        assert_eq!(rsp.streamssn.as_deref(), Some(""));
        assert_eq!(
            parse_stream_info_response(&[0x18, 1]).unwrap().streamhead,
            None
        );
    }

    #[test]
    fn varints_roundtrip_across_widths() {
        for value in [
            0u64,
            1,
            127,
            128,
            300,
            16383,
            16384,
            u32::MAX.into(),
            u64::MAX >> 1,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            let mut pos = 0;
            assert_eq!(read_varint(&buf, &mut pos).unwrap(), value);
            assert_eq!(pos, buf.len());
        }
    }

    fn params<'a>(biz: &'a str, host: &'a str, token: &'a str, ts: u64) -> UrlParams<'a> {
        UrlParams {
            host,
            port: 8554,
            serial: "E123",
            stream_biz_url: biz,
            vtdu_token: token,
            channel: 2,
            client_type: 9,
            stream_index: 1,
            timestamp_ms: ts,
        }
    }

    #[test]
    fn vtm_url_matches_python() {
        let url = build_vtm_url(&params(
            "?a=b&x=a b&biz=1&dev=zz",
            "1.2.3.4",
            "tok+en/=",
            1_700_000_000_123,
        ));
        assert_eq!(
            url,
            "ysproto://1.2.3.4:8554/live?a=b&x=a+b&biz=1&dev=E123&chn=2&stream=1&cln=9&isp=0&auth=1&ssn=tok%2Ben%2F%3D&vip=0&timestamp=1700000000123"
        );
        let mut p = params("ysproto://h/live?k=v%20w&k=2&&e", "2001:db8::1", "t", 5);
        p.channel = 1;
        assert_eq!(
            build_vtm_url(&p),
            "ysproto://[2001:db8::1]:8554/live?k=2&e=&dev=E123&chn=1&stream=1&cln=9&isp=0&auth=1&ssn=t&vip=0&timestamp=5"
        );
    }

    #[test]
    fn playback_url_matches_python() {
        let mut p = params("?biz=1", "1.2.3.4", "tok", 1_700_000_000_123);
        p.client_type = 3;
        let url = build_playback_url(&p, "20261228T101100Z", "20261228T101130Z");
        assert_eq!(
            url,
            "ysproto://1.2.3.4:8554/playback?biz=1&dev=E123&chn=2&stream=1&cln=3&isp=0&auth=1&ssn=tok&timestamp=1700000000123&begin=20261228T101100Z&end=20261228T101130Z&serial=E123&etp=1&rnd=1340434555"
        );
        assert!(is_playback_url(&url));
        assert!(!is_playback_url("ysproto://h:1/live?x=/playback"));
    }

    #[test]
    fn vtm_url_parsing_matches_python() {
        assert_eq!(
            parse_vtm_url("ysproto://Host.Example:8554/live?a=b&c=%20d").unwrap(),
            ("host.example".to_owned(), 8554)
        );
        assert_eq!(
            parse_vtm_url("ysproto://[2001:db8::1]:99/live").unwrap(),
            ("2001:db8::1".to_owned(), 99)
        );
        for bad in [
            "http://h:1/live",
            "ysproto://h/live",
            "ysproto://:1/",
            "ysproto://h:99999/",
            "ysproto://[::1/live",
        ] {
            assert!(parse_vtm_url(bad).is_err(), "{bad}");
        }
    }
}
