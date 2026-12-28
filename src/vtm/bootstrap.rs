//! VTM bootstrap, ported from `pyezvizapi/streaming/cloud/bootstrap.py`
//! (`get_cloud_stream_info`): pagelist VTM section, VTDU token, ysproto URL.

use super::media::MediaSource;
use super::probe::probe;
use super::protocol::{build_vtm_url, encode_packet, UrlParams};
use super::SessionConfig;
use crate::client::EzvizClient;
use crate::error::{Error, Result};
use crate::media::MediaKey;
use crate::proxy::StreamServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{Map, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// Client type the web profile announces in the stream URL (`cln`).
const CLIENT_TYPE: u8 = 9;
const STREAM_INDEX: u8 = 1;

fn api_error(message: &'static str) -> Error {
    Error::Api {
        code: None,
        message,
    }
}

/// A raw capture ready to start. Holds the stream URL, which carries tokens.
pub struct RawCapture {
    url: String,
}

impl RawCapture {
    /// Records the stream into `out` for `duration`; returns the bytes written.
    pub fn record(self, out: &std::path::Path, duration: std::time::Duration) -> Result<u64> {
        use std::io::Write;
        use std::time::Duration;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // A stalled camera must not hold the capture past its duration.
        let cfg = SessionConfig {
            idle: duration.clamp(Duration::from_secs(1), Duration::from_secs(3600)),
            ..SessionConfig::default()
        };
        let mut source = MediaSource::open(&self.url, cfg, stop)?;
        let mut file = std::fs::File::create(out)?;
        let started = std::time::Instant::now();
        let mut total = 0u64;
        while started.elapsed() < duration {
            match source.next_raw() {
                Ok(packet) => {
                    let h = packet.header;
                    let frame = encode_packet(&packet.body, h.channel, h.message_code, h.sequence)?;
                    file.write_all(&frame)?;
                    total += frame.len() as u64;
                }
                // The camera ending the stream is the end of the capture.
                Err(_) if total > 0 => break,
                Err(err) => return Err(err),
            }
        }
        file.flush()?;
        if total == 0 {
            return Err(Error::Stream("the stream produced no data"));
        }
        Ok(total)
    }
}

/// Options for [`EzvizClient::start_stream`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamOptions {
    /// Decrypt the video with the camera's key from the cloud
    /// ([`EzvizClient::get_media_key`]). To supply a key you already have, for
    /// example after a verification code, use [`EzvizClient::start_stream_with_key`].
    pub decrypt: bool,
}

/// The JWT session id's `s` claim, which `/vtdutoken2` wants as `sign`.
pub(crate) fn session_sign(session_id: &str) -> Result<String> {
    if session_id.is_empty() {
        return Err(Error::SessionExpired);
    }
    let payload = session_id
        .split('.')
        .nth(1)
        .ok_or_else(|| api_error("session token is not a JWT"))?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|_| api_error("could not decode the session token claims"))?;
    let claims: Value = serde_json::from_slice(&decoded)
        .map_err(|_| api_error("could not decode the session token claims"))?;
    claims
        .get("s")
        .and_then(Value::as_str)
        .filter(|sign| !sign.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| api_error("session token has no VTDU sign claim"))
}

/// `authAddr` that is absent, blank, `none`/`null`, or has such a host.
pub(crate) fn missing_auth_addr(value: &str) -> bool {
    let addr = value.trim();
    if addr.is_empty() || matches!(addr.to_ascii_lowercase().as_str(), "none" | "null") {
        return true;
    }
    let rest = addr.split_once("://").map_or(addr, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
    matches!(host.to_ascii_lowercase().as_str(), "" | "none" | "null")
}

/// `apii<region>.ezvizlife.com` -> `https://<region>auth.ezvizlife.com`.
pub(crate) fn derive_auth_addr(api_url: &str) -> Result<String> {
    let rest = api_url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
    host.strip_prefix("apii")
        .and_then(|h| h.strip_suffix(".ezvizlife.com"))
        .filter(|region| !region.is_empty())
        .map(|region| format!("https://{region}auth.ezvizlife.com"))
        .ok_or_else(|| api_error("missing authAddr in service URLs"))
}

fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The pagelist resource for `serial` on `channel` (`localIndex`) and its id.
pub(crate) fn find_resource<'a>(
    pagelist: &'a Value,
    serial: &str,
    channel: u8,
) -> Result<(&'a Value, String)> {
    let resources = pagelist
        .get("resourceInfos")
        .and_then(Value::as_array)
        .filter(|_| {
            pagelist
                .get("VTM")
                .is_none_or(|v| v.is_object() || v.is_null())
        })
        .ok_or_else(|| api_error("VTM pagelist response is missing resource metadata"))?;
    let channel = channel.to_string();
    let resource = resources
        .iter()
        .find(|item| {
            item.get("deviceSerial").and_then(Value::as_str) == Some(serial)
                && text(item.get("localIndex")).as_deref() == Some(channel.as_str())
        })
        .ok_or_else(|| api_error("could not find a VTM resource for the camera channel"))?;
    let id = text(resource.get("resourceId"))
        .ok_or_else(|| api_error("VTM resource has no resource id"))?;
    Ok((resource, id))
}

/// Host and port of a VTM server entry: `externalIp`, else `domain`, else `internalIp`.
pub(crate) fn vtm_endpoint(vtm: &Map<String, Value>) -> Result<(String, u16)> {
    let host = ["externalIp", "domain", "internalIp"]
        .iter()
        .filter_map(|key| vtm.get(*key))
        .find(|v| !matches!(v, Value::Null | Value::Bool(false)) && v.as_str() != Some(""))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| api_error("could not find a VTM endpoint"))?;
    let port = text(vtm.get("port"))
        .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p != 0)
        .ok_or_else(|| api_error("could not find a VTM port"))?;
    Ok((host.to_owned(), port))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl EzvizClient {
    /// Resolves the ysproto URL of a camera channel's live stream: pagelist VTM
    /// section, VTDU token, and the app's `streamServerConfig` on top.
    pub(crate) fn live_stream_url(&mut self, serial: &str, channel: u8) -> Result<String> {
        self.stream_url(serial, channel, CLIENT_TYPE, build_vtm_url)
    }

    /// Looks up the camera channel's stream server and token, and has `build`
    /// make the URL from them.
    pub(crate) fn stream_url(
        &mut self,
        serial: &str,
        channel: u8,
        client_type: u8,
        build: impl FnOnce(&UrlParams<'_>) -> String,
    ) -> Result<String> {
        let pagelist = self.get_vtm_page_list()?;
        let (resource, resource_id) = find_resource(&pagelist, serial, channel)?;
        let vtdu_token = self.get_vtdu_token()?;
        let mut vtm = pagelist
            .get("VTM")
            .and_then(|vtms| vtms.get(&resource_id))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // As Python's default (`refresh_vtm=True`): the app's current server
        // config overrides what the pagelist cached.
        vtm.extend(self.get_vtm_info(serial, channel)?);
        let (host, port) = vtm_endpoint(&vtm)?;
        let biz = text(resource.get("streamBizUrl")).unwrap_or_default();
        Ok(build(&UrlParams {
            host: &host,
            port,
            serial,
            stream_biz_url: &biz,
            vtdu_token: &vtdu_token,
            channel,
            client_type,
            stream_index: STREAM_INDEX,
            timestamp_ms: now_ms(),
        }))
    }

    /// The camera's media key. Pass `sms_code` when the account needs
    /// elevation ([`Error::MfaRequired`] says so).
    pub fn get_media_key(&mut self, serial: &str, sms_code: Option<&str>) -> Result<MediaKey> {
        let key = zeroize::Zeroizing::new(self.get_cam_key(serial, sms_code)?);
        if key.is_empty() {
            return Err(api_error("could not get the camera encryption key"));
        }
        Ok(MediaKey::from_camera_key(&key))
    }

    /// Starts a local HTTP server that relays the camera's live MPEG-PS.
    ///
    /// The server binds `127.0.0.1` on an ephemeral port and serves
    /// `GET /<random token>.ps`; see [`StreamServer`]. Dropping it stops the
    /// camera session and joins every thread. With `opts.decrypt` the camera
    /// key is fetched first and the video is served decrypted.
    ///
    /// When the camera drops mid-stream the server reconnects on its own
    /// ([`StreamServer::reconnect_with`]). That can refresh the cloud session long
    /// after this call; [`on_token_rotated`](Self::on_token_rotated) reports the
    /// token to save.
    pub fn start_stream(
        &mut self,
        serial: &str,
        channel: u8,
        opts: StreamOptions,
    ) -> Result<StreamServer> {
        let key = if opts.decrypt {
            Some(self.get_media_key(serial, None)?)
        } else {
            None
        };
        self.start_stream_inner(serial, channel, key)
    }

    /// Like [`start_stream`](Self::start_stream) with decryption, using a key
    /// from [`get_media_key`](Self::get_media_key).
    pub fn start_stream_with_key(
        &mut self,
        serial: &str,
        channel: u8,
        key: MediaKey,
    ) -> Result<StreamServer> {
        self.start_stream_inner(serial, channel, Some(key))
    }

    /// Debug aid: records the camera's stream packets exactly as received, before
    /// any depacketising or decryption, for `duration`. `out` receives each
    /// packet as it came on the wire: the 8-byte ysproto header (channel, length,
    /// sequence, message code) followed by the body. Returns the bytes written.
    pub fn dump_raw_stream(
        &mut self,
        serial: &str,
        channel: u8,
        out: &std::path::Path,
        duration: std::time::Duration,
    ) -> Result<u64> {
        self.prepare_raw_dump(serial, channel)?
            .record(out, duration)
    }

    /// The cloud half of [`dump_raw_stream`](Self::dump_raw_stream). Persist the
    /// token after this and before [`RawCapture::record`]: the session may have
    /// been rotated, and a capture can be interrupted.
    pub fn prepare_raw_dump(&mut self, serial: &str, channel: u8) -> Result<RawCapture> {
        Ok(RawCapture {
            url: self.live_stream_url(serial, channel)?,
        })
    }

    fn start_stream_inner(
        &mut self,
        serial: &str,
        channel: u8,
        key: Option<MediaKey>,
    ) -> Result<StreamServer> {
        let url = self.live_stream_url(serial, channel)?;
        let cfg = SessionConfig::default();
        // Learn what the camera sends (PS, TS or RTP video) now: the format
        // decides the URL's extension.
        let probe = probe(&url, cfg)?;
        let mut client = self.reconnect_handle();
        let serial = serial.to_owned();
        let server = StreamServer::bind_probed(url, cfg, key, probe)?;
        Ok(server.reconnect_with(move |stop, deadline| {
            client.limit_requests(stop, deadline);
            client.live_stream_url(&serial, channel)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jwt(claims: &Value) -> String {
        format!(
            "e30.{}.sig",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn sign_is_the_s_claim_of_the_session_jwt() {
        assert_eq!(
            session_sign(&jwt(&json!({"s": "abc", "x": 1}))).unwrap(),
            "abc"
        );
        // Padded base64 payloads decode too.
        let padded = format!("e30.{}==.sig", "eyJzIjoiYSJ9".trim_end_matches('='));
        assert_eq!(session_sign(&padded).unwrap(), "a");
        assert!(matches!(session_sign(""), Err(Error::SessionExpired)));
        for bad in [
            "nodots",
            "e30.!!!.sig",
            &jwt(&json!({})),
            &jwt(&json!({"s": ""})),
            &jwt(&json!([1])),
        ] {
            assert!(session_sign(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn auth_addr_rules_match_python() {
        for missing in ["", " ", "None", "null", "https://none", "http://NULL:80/x"] {
            assert!(missing_auth_addr(missing), "{missing:?}");
        }
        for present in [
            "auth.example.com",
            "https://euauth.ezvizlife.com",
            "127.0.0.1:99",
        ] {
            assert!(!missing_auth_addr(present), "{present:?}");
        }
        assert_eq!(
            derive_auth_addr("apiieu.ezvizlife.com").unwrap(),
            "https://euauth.ezvizlife.com"
        );
        assert_eq!(
            derive_auth_addr("https://apiius.ezvizlife.com:443/x").unwrap(),
            "https://usauth.ezvizlife.com"
        );
        for bad in ["apii.ezvizlife.com", "api.other.com", ""] {
            assert!(derive_auth_addr(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resource_is_matched_by_serial_and_channel() {
        let pagelist = json!({
            "resourceInfos": [
                {"deviceSerial": "S1", "localIndex": "1", "resourceId": "r1"},
                {"deviceSerial": "S1", "localIndex": 2, "resourceId": "r2", "streamBizUrl": "a=b"},
                {"deviceSerial": "S2", "localIndex": "2", "resourceId": "r3"},
            ],
            "VTM": {}
        });
        assert_eq!(find_resource(&pagelist, "S1", 2).unwrap().1, "r2");
        assert_eq!(find_resource(&pagelist, "S2", 2).unwrap().1, "r3");
        assert!(find_resource(&pagelist, "S1", 3).is_err());
        assert!(find_resource(&json!({"VTM": {}}), "S1", 1).is_err());
        assert!(find_resource(&json!({"resourceInfos": [], "VTM": []}), "S1", 1).is_err());
    }

    #[test]
    fn endpoint_prefers_external_ip_then_domain_then_internal_ip() {
        let obj = |v: Value| v.as_object().unwrap().clone();
        let full =
            obj(json!({"externalIp": "1.1.1.1", "domain": "d", "internalIp": "i", "port": 8554}));
        assert_eq!(vtm_endpoint(&full).unwrap(), ("1.1.1.1".into(), 8554));
        let blank = obj(
            json!({"externalIp": "", "domain": null, "internalIp": " 10.0.0.1 ", "port": "443"}),
        );
        assert_eq!(vtm_endpoint(&blank).unwrap(), ("10.0.0.1".into(), 443));
        for bad in [
            json!({"port": 1}),
            json!({"externalIp": "h"}),
            json!({"externalIp": "h", "port": 0}),
            json!({"externalIp": "h", "port": 70000}),
            json!({"externalIp": "h", "port": "-1"}),
            json!({"externalIp": "  ", "port": 1}),
        ] {
            assert!(vtm_endpoint(&obj(bad.clone())).is_err(), "{bad}");
        }
    }
}
