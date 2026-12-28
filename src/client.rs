//! EZVIZ cloud authentication, mirroring `pyezvizapi`'s ordinary (web profile) login.

use crate::error::{Error, Result};
use crate::pagination::{collect_pagelist, recover_inventory};
use crate::proxy::lock;
use crate::token::Token;
use crate::vtm::bootstrap::{derive_auth_addr, missing_auth_addr, session_sign};
use crate::vtm::conn::STOPPED;
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use rsa::{pkcs8::DecodePublicKey, Pkcs1v15Encrypt, RsaPublicKey};
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LOGIN: &str = "/v3/users/login/v6";
const PUBLIC_KEY: &str = "/v3/users/publickey";
const REFRESH: &str = "/v3/apigateway/login";
const SERVER_INFO: &str = "/v3/configurations/system/info";
const SEND_CODE: &str = "/v3/sms/nologin/checkcode";
const SEND_CODE_CHANNEL: &str = "/v3/users/checkcode/mt/unlogin/v5";
const PAGELIST: &str = "/v3/userdevices/v1/resources/pagelist";
const DEVICES: &str = "/v3/devices/";
const PTZ_CONTROL: &str = "/ptzControl";
const CHANGE_DEFENCE: &str = "/changeDefenceStatusReq";
const ALARMS: &str = "/v3/alarms/v2/advanced";
const RECORDINGS: &str = "/v3/streaming/v2/records";
const CAM_ENCRYPTKEY: &str = "/api/device/query/encryptkey";
const STREAMING_VTM: &str = "/v3/streaming/vtm/";
const VTDU_TOKEN: &str = "/vtdutoken2";

/// Re-login attempts after a rejected session, as `pyezvizapi`'s `MAX_RETRIES`.
const MAX_RETRIES: u32 = 3;
const PAGE_LIMIT: u32 = 30;
const VTM_PAGE_LIMIT: u32 = 50;
/// Longest cloud lookup of a reconnecting stream; dropping the stream waits for
/// the one in progress.
const BACKGROUND_TIMEOUT: Duration = Duration::from_secs(5);
/// `http` only when plain HTTP was allowed and `host` is this machine.
fn is_loopback_host(authority: &str) -> bool {
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Verbatim from `pyezvizapi` (`_DEVICE_PAGE_FILTER`).
const DEVICE_PAGE_FILTER: &str = "CLOUD, TIME_PLAN, CONNECTION, SWITCH,\
STATUS, WIFI, NODISTURB, KMS,\
P2P, CHANNEL, VTM, DETECTOR,\
FEATURE, CUSTOM_TAG, UPGRADE, VIDEO_QUALITY,\
QOS, PRODUCTS_INFO, SIM_CARD, MULTI_UPGRADE_EXT,\
FEATURE_INFO";

/// Base64 of "Hassio", the terminal name `pyezvizapi` registers.
const TERMINAL_NAME: &str = "SGFzc2lv";
/// Email verification. SMS and other channels are not supported.
const MFA_EMAIL: &str = "3";

/// Outcome of [`EzvizClient::login`].
#[derive(Debug)]
pub enum LoginResult {
    LoggedIn(Token),
    /// Call `login` again with the code the user received.
    MfaRequired {
        prompt: String,
    },
}

/// Gets the new token after each refresh or login.
type OnRotated = Box<dyn FnMut(&Token) + Send>;

/// One cloud session, shared by a client and the handles of its streams.
struct Session {
    token: Mutex<Token>,
    /// Held for a whole refresh or login: a refresh id works only once, so no
    /// two handles may send the same one.
    rotation: Mutex<Option<OnRotated>>,
}

/// When a stream's handle must stop sending requests.
struct Limit {
    stop: Arc<AtomicBool>,
    deadline: Instant,
}

impl Limit {
    fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(Error::Stream(STOPPED));
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Stream("the camera stream did not come back in time"));
        }
        Ok(())
    }
}

pub struct EzvizClient {
    agent: ureq::Agent,
    session: Arc<Session>,
    account: Option<String>,
    password_digest: Option<String>,
    allow_plain_http: bool,
    /// Only for the handle of a reconnecting stream.
    limit: Option<Limit>,
}

impl EzvizClient {
    pub fn new(
        account: Option<&str>,
        password: Option<&str>,
        token: Option<Token>,
    ) -> Result<Self> {
        let mut token = token.unwrap_or_else(Token::new_empty);
        // Other identities send different headers and registration fields.
        if token.brand.as_deref().is_some_and(|b| b != "ezviz")
            || token.extra.contains_key("push_profile")
        {
            return Err(Error::Unsupported("Beans View and push-enabled tokens"));
        }
        if token.feature_code.is_none() {
            token.feature_code = Some(host_feature_code()?);
        }
        // Old tokens may store only the region code, e.g. "eu".
        if !token.api_url.contains('.') {
            token.api_url = format!("apii{}.ezvizlife.com", token.api_url);
        }
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(30)))
            // Status handling is ours: 401 triggers a re-login, not a transport error.
            .http_status_as_error(false)
            // A redirect must never carry credentials to another host.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent("okhttp/3.12.1")
            .build()
            .into();
        Ok(Self {
            agent,
            session: Arc::new(Session {
                token: Mutex::new(token),
                rotation: Mutex::new(None),
            }),
            account: account.map(str::to_owned),
            password_digest: password.map(md5_hex),
            allow_plain_http: false,
            limit: None,
        })
    }

    pub fn from_token(token: Token) -> Result<Self> {
        Self::new(None, None, Some(token))
    }

    /// Allows plain HTTP for loopback hosts only (tests against a local fake
    /// server). Traffic to any other host stays on HTTPS.
    pub fn use_plain_http(&mut self) {
        self.allow_plain_http = true;
    }

    /// A second handle to this cloud session for a stream's own thread; a refresh
    /// on either one counts for both. It has no password, because logging in
    /// again could send a verification code nobody asked for.
    pub(crate) fn reconnect_handle(&self) -> Self {
        Self {
            agent: self.agent.clone(),
            session: Arc::clone(&self.session),
            account: None,
            password_digest: None,
            allow_plain_http: self.allow_plain_http,
            limit: None,
        }
    }

    /// Sends no further request once `stop` is set or `deadline` has passed.
    pub(crate) fn limit_requests(&mut self, stop: &Arc<AtomicBool>, deadline: Instant) {
        self.limit = Some(Limit {
            stop: Arc::clone(stop),
            deadline,
        });
    }

    pub fn export_token(&self) -> Token {
        self.lock_token().clone()
    }

    /// Calls `callback` with the new token after every refresh or login, also
    /// when a stream refreshes the session in the background. Save the token
    /// there: the previous one no longer works.
    ///
    /// It runs on the thread that refreshed, while other refreshes wait for it,
    /// so it must not use the client or drop a stream.
    pub fn on_token_rotated(&mut self, callback: impl FnMut(&Token) + Send + 'static) {
        *lock(&self.session.rotation) = Some(Box::new(callback));
    }

    /// Refreshes an existing session, falling back to a password login when the
    /// session has expired. Persist the returned token: refreshing rotates it.
    pub fn login(&mut self, sms_code: Option<&str>) -> Result<LoginResult> {
        self.login_locked(sms_code, &mut lock(&self.session.rotation))
    }

    fn login_locked(
        &self,
        sms_code: Option<&str>,
        rotation: &mut Option<OnRotated>,
    ) -> Result<LoginResult> {
        let has_session = self.lock_token().has_session();
        if has_session {
            match self.refresh_locked(rotation) {
                Ok(()) => return Ok(LoginResult::LoggedIn(self.export_token())),
                Err(Error::SessionExpired) if self.password_digest.is_some() => {
                    let mut token = self.lock_token();
                    token.session_id = None;
                    token.rf_session_id = None;
                }
                Err(err) => return Err(err),
            }
        }
        self.password_login(sms_code, rotation)
    }

    pub fn refresh_token(&mut self) -> Result<()> {
        self.refresh_locked(&mut lock(&self.session.rotation))
    }

    fn refresh_locked(&self, rotation: &mut Option<OnRotated>) -> Result<()> {
        let Some(refresh_id) = self.lock_token().rf_session_id.clone() else {
            return Err(Error::CredentialsRequired);
        };
        let feature_code = self.feature_code();
        let form = [
            ("refreshSessionId", refresh_id.as_str()),
            ("featureCode", &feature_code),
        ];
        let response = match self.send_form("PUT", REFRESH, &form) {
            Err(Error::Api {
                code: Some(401 | 403),
                ..
            }) => return Err(Error::SessionExpired),
            other => other?,
        };
        match meta_code(&response) {
            Some(200) => {}
            Some(401 | 403) => return Err(Error::SessionExpired),
            code => return Err(api_error(code, "session refresh failed")),
        }
        let session_id = field(&response, "sessionInfo", "sessionId")?;
        let refresh_id = field(&response, "sessionInfo", "refreshSessionId")?;
        {
            let mut token = self.lock_token();
            token.session_id = Some(session_id);
            token.rf_session_id = Some(refresh_id);
        }
        self.report_rotation(rotation);
        Ok(())
    }

    /// Fills `service_urls`, which streaming needs. Persist the token from
    /// [`login`](Self::login) first: this makes another request, and a refreshed
    /// session is lost if the process stops before it is saved.
    pub fn discover_services(&mut self) -> Result<()> {
        let mut response = self.authed(|client| client.get(SERVER_INFO))?;
        if meta_code(&response) != Some(200) {
            return Err(api_error(meta_code(&response), "service discovery failed"));
        }
        let Some(Value::Object(mut urls)) = response.get_mut("systemConfigInfo").map(Value::take)
        else {
            return Err(api_error(None, "service discovery returned no data"));
        };
        // `pyezvizapi` stores this pipe-separated string as a list.
        if let Some(Value::String(joined)) = urls.get("sysConf") {
            let parts = joined.split('|').map(Value::from).collect();
            urls.insert("sysConf".into(), Value::Array(parts));
        }
        self.lock_token().service_urls = Some(urls);
        Ok(())
    }

    /// Returns the account's devices as the merged, standard-filter pagelist JSON.
    pub fn get_page_list(&mut self) -> Result<Value> {
        collect_pagelist(
            recover_inventory(|offset| self.fetch_page(offset, DEVICE_PAGE_FILTER, PAGE_LIMIT)),
            PAGE_LIMIT,
            0,
        )
    }

    /// Sends one cloud PTZ command; `Ok(true)` means the cloud acknowledged it
    /// (not that the camera finished moving). A rejection is never replayed
    /// after re-authenticating, so a continuous move is not started twice.
    pub fn ptz_control(
        &mut self,
        command: &str,
        serial: &str,
        action: &str,
        speed: u8,
        channel: u8,
    ) -> Result<bool> {
        check_serial(serial)?;
        let path = format!("{DEVICES}{serial}{PTZ_CONTROL}");
        let uuid = format!("{:032x}", rand::random::<u128>());
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string();
        let form = [
            ("command", command),
            ("action", action),
            ("channelNo", &channel.to_string()),
            ("speed", &speed.to_string()),
            ("uuid", &uuid),
            ("time", &time),
        ];
        let response = self.send_form("PUT", &path, &form)?;
        if is_ok(&response) {
            Ok(true)
        } else {
            Err(api_error(response_code(&response), "could not control PTZ"))
        }
    }

    /// Arms (`true`) or disarms the camera's motion detection. Sending the same
    /// state twice is harmless, so it is retried after a re-login. `Ok` means the
    /// cloud accepted the command; the device list can show the old state for
    /// several seconds.
    pub fn set_camera_defence(&mut self, serial: &str, armed: bool, channel: u8) -> Result<()> {
        check_serial(serial)?;
        let path = format!("{DEVICES}{serial}/{channel}{CHANGE_DEFENCE}");
        let form = [
            ("type", "Global"),
            ("status", if armed { "1" } else { "0" }),
            ("actor", "V"),
        ];
        let response = self.authed(|client| client.send_form("PUT", &path, &form))?;
        match meta_code(&response) {
            Some(200) => Ok(()),
            code => Err(api_error(code, "could not arm or disarm the camera")),
        }
    }

    /// The camera's latest `limit` alarms (motion and other events), as the
    /// cloud's JSON.
    pub fn get_alarm_info(&mut self, serial: &str, limit: u32) -> Result<Value> {
        check_serial(serial)?;
        let limit = limit.to_string();
        let query = [
            ("deviceSerials", serial),
            ("queryType", "-1"),
            ("limit", limit.as_str()),
            ("stype", "-1"),
        ];
        let response = self.authed(|client| client.request("GET", ALARMS, &query, None))?;
        match meta_code(&response) {
            Some(200) => Ok(response),
            code => Err(api_error(code, "could not get alarms")),
        }
    }

    /// One answer of the SD card index; times are `2026-12-28T10:11:05` on the
    /// camera's clock.
    pub(crate) fn recordings_page(
        &mut self,
        serial: &str,
        channel: u8,
        begin: &str,
        end: &str,
        size: usize,
    ) -> Result<Value> {
        check_serial(serial)?;
        let (channel, size) = (channel.to_string(), size.to_string());
        let query = [
            ("deviceSerial", serial),
            ("channelNo", channel.as_str()),
            ("startTime", begin),
            ("stopTime", end),
            ("size", size.as_str()),
            ("sortBy", "0"),
            ("requireLabel", "0"),
        ];
        let response = self.authed(|client| client.request("GET", RECORDINGS, &query, None))?;
        match meta_code(&response) {
            Some(200) => Ok(response),
            // What the camera answers for a time without footage.
            Some(2004) if response["meta"]["moreInfo"]["DEVICE_EXCEPTION"] == "70" => {
                Ok(serde_json::json!({"records": []}))
            }
            code => Err(api_error(code, "could not list the recordings")),
        }
    }

    /// The camera's media encryption key. Pass `sms_code` when the account
    /// needs elevation ([`Error::MfaRequired`] says so).
    pub fn get_cam_key(&mut self, serial: &str, sms_code: Option<&str>) -> Result<String> {
        // pyezvizapi's stream paths pass `max_retries=1`: `resultCode -1` is a
        // transient "cam_key_not_found" that a second attempt can resolve.
        let mut retried = false;
        loop {
            let response = self.authed(|client| {
                let feature_code = client.feature_code();
                let session_id = client.session_id();
                let mut form = vec![
                    ("serial", serial),
                    ("clientNo", "web_site"),
                    ("clientType", "3"),
                    ("netType", "WIFI"),
                    ("featureCode", feature_code.as_str()),
                    ("sessionId", session_id.as_str()),
                ];
                if let Some(code) = sms_code {
                    form.push(("checkcode", code));
                }
                client.send_form("POST", CAM_ENCRYPTKEY, &form)
            })?;
            match result_code(&response).as_deref() {
                Some("0") => {
                    return response
                        .get("encryptkey")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| api_error(Some(0), "camera key missing from response"));
                }
                Some("-1") if !retried => retried = true,
                Some("20002") => return Err(Error::MfaRequired),
                Some("2009") => return Err(Error::DeviceUnreachable),
                code => {
                    return Err(api_error(
                        code.and_then(|c| c.parse().ok()),
                        "could not get camera encryption key",
                    ));
                }
            }
        }
    }

    /// Pagelist restricted to the VTM section (cloud stream servers).
    pub(crate) fn get_vtm_page_list(&mut self) -> Result<Value> {
        collect_pagelist(
            |offset| self.fetch_page(offset, "VTM", VTM_PAGE_LIMIT),
            VTM_PAGE_LIMIT,
            0,
        )
    }

    /// `streamServerConfig` the app fetches for one camera channel.
    pub(crate) fn get_vtm_info(&mut self, serial: &str, channel: u8) -> Result<Map<String, Value>> {
        check_serial(serial)?;
        let path = format!("{STREAMING_VTM}{serial}/{}", channel.max(1));
        let mut response = self.authed(|client| client.get(&path))?;
        match response.get_mut("streamServerConfig").map(Value::take) {
            Some(Value::Object(config)) => Ok(config),
            _ => Err(api_error(
                response_code(&response),
                "VTM response is missing streamServerConfig",
            )),
        }
    }

    /// First VTDU stream token from the auth service, signed with the `s`
    /// claim of the session JWT.
    pub(crate) fn get_vtdu_token(&mut self) -> Result<String> {
        // The auth host is rebuilt for every attempt: a re-login can move the
        // account to another region.
        let mut attempt = 0;
        let response = loop {
            let url = format!("{}{VTDU_TOKEN}", self.auth_base_url()?);
            let session_id = self.session_id();
            let sign = session_sign(&session_id)?;
            let result = self.request_url(
                "GET",
                &url,
                &[("ssid", session_id.as_str()), ("sign", sign.as_str())],
                None,
            );
            match result {
                Err(Error::Api {
                    code: Some(401), ..
                }) if attempt < MAX_RETRIES => {
                    attempt += 1;
                    self.relogin(&session_id)?;
                }
                other => break other?,
            }
        };
        let ok = match response.get("retcode") {
            Some(Value::Number(n)) => n.as_i64() == Some(0),
            Some(Value::String(s)) => s == "0",
            _ => false,
        };
        response
            .get("tokens")
            .and_then(Value::as_array)
            .and_then(|tokens| tokens.first())
            .and_then(Value::as_str)
            .filter(|token| ok && !token.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| api_error(None, "could not get a VTDU stream token"))
    }

    /// Auth service base URL (`authAddr`), discovered or derived as `pyezvizapi` does.
    fn auth_base_url(&mut self) -> Result<String> {
        let known = |token: &Token| {
            token
                .service_urls
                .as_ref()
                .and_then(|urls| urls.get("authAddr"))
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string())
                })
                .filter(|addr| !missing_auth_addr(addr))
        };
        if known(&self.lock_token()).is_none() {
            self.discover_services()?;
        }
        let cached = known(&self.lock_token());
        let addr = match cached {
            Some(addr) => addr.trim().to_owned(),
            None => derive_auth_addr(&self.lock_token().api_url)?,
        };
        // Even a stored `http://` authAddr goes through the loopback rule.
        let addr = if let Some(rest) = addr.strip_prefix("http://") {
            format!("{}://{rest}", self.scheme_for(rest))
        } else if addr.starts_with("https://") {
            addr
        } else {
            format!("{}://{addr}", self.scheme_for(&addr))
        };
        Ok(addr.trim_end_matches('/').to_owned())
    }

    fn fetch_page(&mut self, offset: u32, filter: &str, limit: u32) -> Result<Value> {
        let offset = offset.to_string();
        let limit = limit.to_string();
        let query = [
            ("groupId", "-1"),
            ("limit", limit.as_str()),
            ("offset", offset.as_str()),
            ("filter", filter),
        ];
        for _ in 0..=MAX_RETRIES {
            let used = self.session_id();
            let page = self.authed(|client| client.request("GET", PAGELIST, &query, None))?;
            match meta_code(&page) {
                Some(200) => return Ok(page),
                // `authed` has already used up the retries for this one.
                Some(401) => break,
                _ => self.relogin(&used)?,
            }
        }
        Err(api_error(None, "pagelist retries exceeded"))
    }

    /// Runs `call`, re-authenticating and retrying when the cloud rejects the
    /// session: with HTTP 401, or with HTTP 200 and `meta.code` 401.
    fn authed(&mut self, call: impl Fn(&Self) -> Result<Value>) -> Result<Value> {
        for _ in 0..MAX_RETRIES {
            let used = self.session_id();
            match call(self) {
                Err(Error::Api {
                    code: Some(401), ..
                }) => self.relogin(&used)?,
                Ok(response) if meta_code(&response) == Some(401) => self.relogin(&used)?,
                other => return other,
            }
        }
        call(self)
    }

    /// Renews the session after the cloud rejected `used`, unless another handle
    /// has replaced it since.
    fn relogin(&self, used: &str) -> Result<()> {
        let mut rotation = lock(&self.session.rotation);
        if self.session_id() != used {
            return Ok(());
        }
        match self.login_locked(None, &mut rotation)? {
            LoginResult::LoggedIn(_) => Ok(()),
            LoginResult::MfaRequired { .. } => Err(Error::MfaRequired),
        }
    }

    fn password_login(
        &self,
        sms_code: Option<&str>,
        rotation: &mut Option<OnRotated>,
    ) -> Result<LoginResult> {
        let (Some(account), Some(digest)) = (self.account.clone(), self.password_digest.clone())
        else {
            return Err(Error::CredentialsRequired);
        };
        let feature_code = self.feature_code();
        // The first request plus at most two regional redirects.
        for _ in 0..3 {
            let password = self.encrypt_password(&digest)?;
            let mut form = vec![
                ("account", account.as_str()),
                ("password", &password),
                ("featureCode", &feature_code),
                ("cuName", TERMINAL_NAME),
            ];
            match sms_code {
                Some(code) => form.extend([
                    ("msgType", MFA_EMAIL),
                    ("bizType", "TERMINAL_BIND"),
                    ("smsCode", code),
                ]),
                None => form.extend([("msgType", "0"), ("bizType", "")]),
            }
            let response = self.send_form("POST", LOGIN, &form)?;
            match meta_code(&response) {
                Some(200) => {
                    self.install_session(&response, rotation)?;
                    return Ok(LoginResult::LoggedIn(self.export_token()));
                }
                Some(1100) => {
                    self.lock_token().api_url = field(&response, "loginArea", "apiDomain")?
                }
                Some(6002) if sms_code.is_none() => {
                    self.send_mfa_code(&account, &response)?;
                    return Ok(LoginResult::MfaRequired {
                        prompt: "Enter the verification code sent to your email".into(),
                    });
                }
                code => return Err(api_error(code, login_message(code))),
            }
        }
        Err(api_error(Some(1100), "too many region redirects"))
    }

    fn install_session(&self, response: &Value, rotation: &mut Option<OnRotated>) -> Result<()> {
        // Read every field before changing the token.
        let session_id = field(response, "loginSession", "sessionId")?;
        let refresh_id = field(response, "loginSession", "rfSessionId")?;
        let username = field(response, "loginUser", "username")?;
        let api_url = field(response, "loginArea", "apiDomain")?;
        {
            let mut token = self.lock_token();
            token.session_id = Some(session_id);
            token.rf_session_id = Some(refresh_id);
            token.username = Some(username);
            token.api_url = api_url;
            // Cached endpoints may belong to another account or region.
            token.service_urls = None;
        }
        self.report_rotation(rotation);
        Ok(())
    }

    fn send_mfa_code(&self, account: &str, challenge: &Value) -> Result<()> {
        let login_user = challenge.get("loginUser");
        let contact_ext = challenge.get("contactExt");
        let has_metadata = login_user.is_some() || contact_ext.is_some();
        let email = if has_metadata {
            // As in `pyezvizapi`, a null `loginUser` falls back to `contactExt`.
            login_user
                .filter(|v| !v.is_null())
                .or(contact_ext)
                .and_then(|info| info.get("email"))
                .and_then(Value::as_str)
                .filter(|v| !v.trim().is_empty() && !v.contains('*'))
        } else {
            // Without contact metadata the account name is the email address.
            Some(account)
        };
        let Some(email) = email else {
            return Err(Error::Unsupported(
                "verification without a bound email (use the EZVIZ app)",
            ));
        };
        let mut form = vec![("from", email), ("bizType", "TERMINAL_BIND")];
        let path = if has_metadata {
            form.extend([("msgType", MFA_EMAIL), ("imageCode", "")]);
            SEND_CODE_CHANNEL
        } else {
            SEND_CODE
        };
        let response = self.send_form("POST", path, &form)?;
        match meta_code(&response) {
            Some(200) => Ok(()),
            code => Err(api_error(code, "could not send the verification code")),
        }
    }

    /// RSA/PKCS#1 v1.5 of `digest,epoch`, as the Android app sends it.
    fn encrypt_password(&self, digest: &str) -> Result<String> {
        let response = self.get(PUBLIC_KEY)?;
        let invalid = || api_error(meta_code(&response), "login public key unavailable");
        let encoded: String = response
            .get("publicKey")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?
            .split_whitespace()
            .collect();
        let der = STANDARD.decode(encoded).map_err(|_| invalid())?;
        let key = RsaPublicKey::from_public_key_der(&der).map_err(|_| invalid())?;
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let plain = format!("{digest},{epoch}");
        let cipher = key
            .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, plain.as_bytes())
            .map_err(|_| invalid())?;
        Ok(STANDARD.encode(cipher))
    }

    fn lock_token(&self) -> MutexGuard<'_, Token> {
        lock(&self.session.token)
    }

    /// Hands the new token to the callback, still under the rotation lock so that
    /// a later token cannot overtake it.
    fn report_rotation(&self, rotation: &mut Option<OnRotated>) {
        if let Some(callback) = rotation {
            callback(&self.export_token());
        }
    }

    fn session_id(&self) -> String {
        self.lock_token().session_id.clone().unwrap_or_default()
    }

    fn feature_code(&self) -> String {
        self.lock_token().feature_code.clone().unwrap_or_default()
    }

    /// `http` only when plain HTTP was allowed and `host` is this machine.
    fn scheme_for(&self, host: &str) -> &'static str {
        if self.allow_plain_http && is_loopback_host(host) {
            "http"
        } else {
            "https"
        }
    }

    fn url(&self, path: &str) -> String {
        let api_url = self.lock_token().api_url.clone();
        format!("{}://{}{path}", self.scheme_for(&api_url), api_url)
    }

    fn headers<B>(&self, mut request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        let token = self.lock_token();
        for (name, value) in [
            ("featureCode", token.feature_code.as_deref()),
            ("sessionId", token.session_id.as_deref()),
            ("clientType", Some("3")),
            ("netType", Some("WIFI")),
            ("customno", Some("1000001")),
            ("clientNo", Some("web_site")),
            ("appId", Some("ys7")),
            ("language", Some("en_GB")),
            ("lang", Some("en")),
        ] {
            request = request.header(name, value.unwrap_or_default());
        }
        request
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.request("GET", path, &[], None)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        form: Option<&[(&str, &str)]>,
    ) -> Result<Value> {
        self.request_url(method, &self.url(path), query, form)
    }

    fn request_url(
        &self,
        method: &str,
        url: &str,
        query: &[(&str, &str)],
        form: Option<&[(&str, &str)]>,
    ) -> Result<Value> {
        if let Some(limit) = &self.limit {
            limit.check()?;
        }
        let response = match form {
            None => {
                let mut request = self.agent.get(url);
                // Forms keep the full time: cutting a session refresh short would
                // lose the new token.
                if self.limit.is_some() {
                    request = request
                        .config()
                        .timeout_global(Some(BACKGROUND_TIMEOUT))
                        .build();
                }
                for (key, value) in query {
                    request = request.query(key, value);
                }
                self.headers(request).call()?
            }
            Some(form) => {
                let request = match method {
                    "PUT" => self.agent.put(url),
                    _ => self.agent.post(url),
                };
                self.headers(request).send_form(form.iter().copied())?
            }
        };
        read_json(response)
    }

    fn send_form(&self, method: &str, path: &str, form: &[(&str, &str)]) -> Result<Value> {
        self.request(method, path, &[], Some(form))
    }
}

fn read_json(response: ureq::http::Response<ureq::Body>) -> Result<Value> {
    let status = response.status();
    if !status.is_success() {
        return Err(api_error(
            Some(status.as_u16().into()),
            "unexpected HTTP status",
        ));
    }
    let body = response.into_body().read_to_vec()?;
    // The serde error is dropped on purpose: it can quote credentials.
    serde_json::from_slice(&body).map_err(|_| api_error(None, "response is not valid JSON"))
}

fn meta_code(response: &Value) -> Option<i64> {
    let code = response.get("meta")?.get("code")?;
    code.as_i64().or_else(|| code.as_str()?.parse().ok())
}

/// New API: `meta.code == 200`; legacy: `resultCode == 0`.
fn is_ok(response: &Value) -> bool {
    match response.get("meta").and_then(|meta| meta.get("code")) {
        Some(code) => code.as_i64() == Some(200) || code.as_str() == Some("200"),
        None => result_code(response).as_deref() == Some("0"),
    }
}

/// Legacy `resultCode`, as text (it is a number or a string on the wire).
fn result_code(response: &Value) -> Option<String> {
    match response.get("resultCode")? {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn response_code(response: &Value) -> Option<i64> {
    meta_code(response).or_else(|| result_code(response)?.parse().ok())
}

/// Serials go into a URL path; refuse anything that could change the route.
fn check_serial(serial: &str) -> Result<()> {
    if serial.is_empty() || !serial.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(api_error(None, "invalid device serial"));
    }
    Ok(())
}

fn field(response: &Value, section: &str, key: &str) -> Result<String> {
    response
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| api_error(meta_code(response), "response is missing a required field"))
}

fn api_error(code: Option<i64>, message: &'static str) -> Error {
    Error::Api { code, message }
}

fn login_message(code: Option<i64>) -> &'static str {
    match code {
        Some(1011) => "the verification code is incorrect",
        Some(1012) => "the verification code has expired",
        Some(1013) => "incorrect username",
        Some(1014) => "incorrect password",
        Some(1226) => "incorrect username or password",
        Some(1015 | 1101) => "CAPTCHA required; log in with the EZVIZ app first",
        Some(1069) => "terminal limit reached; remove a terminal in the EZVIZ app",
        Some(1400) => "login temporarily locked; wait before retrying",
        Some(6002) => "verification is still required",
        _ => "login failed",
    }
}

fn md5_hex(text: &str) -> String {
    format!("{:x}", Md5::digest(text.as_bytes()))
}

/// Same derivation as `pyezvizapi` (MD5 of the host MAC), so the server sees a
/// stable terminal between runs.
fn host_feature_code() -> Result<String> {
    let mac = mac_address::get_mac_address()
        .ok()
        .flatten()
        .ok_or(Error::Unsupported("hosts without a network MAC address"))?;
    Ok(md5_hex(&mac.to_string().to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::{pkcs8::EncodePublicKey, RsaPrivateKey};
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    struct Request {
        line: String,
        body: String,
    }

    /// Serves one canned JSON response per expected request. `{host}` in a
    /// response stands for the server's own address.
    fn serve(responses: Vec<Value>) -> (String, JoinHandle<Vec<Request>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let own_host = host.clone();
        let handle = thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (stream, _) = listener.accept().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let mut length = 0;
                    loop {
                        let mut header = String::new();
                        reader.read_line(&mut header).unwrap();
                        if header == "\r\n" {
                            break;
                        }
                        let header = header.to_ascii_lowercase();
                        if let Some(value) = header.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    let mut body = vec![0; length];
                    reader.read_exact(&mut body).unwrap();
                    let status = response["__status"].as_u64().unwrap_or(200);
                    let payload = response.to_string().replace("{host}", &own_host);
                    write!(
                        reader.get_mut(),
                        "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    )
                    .unwrap();
                    Request {
                        line: line.trim_end().to_owned(),
                        body: String::from_utf8(body).unwrap(),
                    }
                })
                .collect()
        });
        (host, handle)
    }

    fn client(host: &str, password: Option<&str>, token: Token) -> EzvizClient {
        let mut client = EzvizClient::new(Some("user@example.com"), password, Some(token)).unwrap();
        client.lock_token().api_url = host.to_owned();
        client.use_plain_http();
        client
    }

    fn token() -> Token {
        let mut token = Token::new_empty();
        token.feature_code = Some("f".repeat(32));
        token
    }

    fn session_token() -> Token {
        let mut token = token();
        token.session_id = Some("old-session".into());
        token.rf_session_id = Some("old-refresh".into());
        token
    }

    fn key() -> (RsaPrivateKey, Value) {
        let private = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let response = json!({"meta": {"code": 200}, "publicKey": STANDARD.encode(der.as_bytes())});
        (private, response)
    }

    #[test]
    fn mfa_challenge_sends_a_code_then_logs_in() {
        let (private, key) = key();
        let (host, server) = serve(vec![
            key.clone(),
            json!({"meta": {"code": 6002}}),
            json!({"meta": {"code": 200}}),
        ]);
        let mut client = client(&host, Some("secret"), token());
        let result = client.login(None).unwrap();
        assert!(matches!(result, LoginResult::MfaRequired { .. }));
        let requests = server.join().unwrap();
        assert!(requests[2]
            .line
            .starts_with("POST /v3/sms/nologin/checkcode "));
        assert!(requests[2].body.contains("from=user%40example.com"));

        let encrypted = requests[1]
            .body
            .split('&')
            .find_map(|pair| pair.strip_prefix("password="))
            .unwrap()
            .replace("%2B", "+")
            .replace("%2F", "/")
            .replace("%3D", "=");
        let plain = private
            .decrypt(Pkcs1v15Encrypt, &STANDARD.decode(encrypted).unwrap())
            .unwrap();
        assert!(plain.starts_with(format!("{},", md5_hex("secret")).as_bytes()));

        let logged_in = json!({
            "meta": {"code": 200},
            "loginSession": {"sessionId": "new-session", "rfSessionId": "new-refresh"},
            "loginUser": {"username": "internal-user"},
            "loginArea": {"apiDomain": "region.example.invalid"},
        });
        let (host, server) = serve(vec![key, logged_in]);
        client.lock_token().api_url = host;
        let LoginResult::LoggedIn(token) = client.login(Some("012345")).unwrap() else {
            panic!("expected a session");
        };
        assert_eq!(token.session_id.as_deref(), Some("new-session"));
        assert_eq!(token.username.as_deref(), Some("internal-user"));
        assert_eq!(token.api_url, "region.example.invalid");
        let body = &server.join().unwrap()[1].body;
        assert!(body.contains("smsCode=012345") && body.contains("msgType=3"));
    }

    #[test]
    fn refresh_rotates_the_session_without_waiting_for_discovery() {
        let (host, server) = serve(vec![
            json!({"meta": {"code": 200},
                   "sessionInfo": {"sessionId": "s2", "refreshSessionId": "r2"}}),
            json!({"meta": {"code": "200"}, "systemConfigInfo": {"sysConf": "a|b"}}),
        ]);
        let mut client = client(&host, None, session_token());
        client.refresh_token().unwrap();

        // The caller can save the rotated session before any further request.
        let token = client.export_token();
        assert_eq!(token.session_id.as_deref(), Some("s2"));
        assert_eq!(token.rf_session_id.as_deref(), Some("r2"));
        assert!(token.service_urls.is_none());

        client.discover_services().unwrap();
        let urls = client.export_token().service_urls.unwrap();
        assert_eq!(urls["sysConf"], json!(["a", "b"]));
        let requests = server.join().unwrap();
        assert!(requests[0].line.starts_with("PUT /v3/apigateway/login "));
        assert!(requests[0].body.contains("refreshSessionId=old-refresh"));
    }

    #[test]
    fn null_login_user_falls_back_to_contact_ext() {
        let (_, key) = key();
        let (host, server) = serve(vec![
            key,
            json!({"meta": {"code": 6002}, "loginUser": null,
                   "contactExt": {"email": "bound@example.com"}}),
            json!({"meta": {"code": 200}}),
        ]);
        let mut client = client(&host, Some("secret"), token());
        let result = client.login(None).unwrap();
        assert!(matches!(result, LoginResult::MfaRequired { .. }));
        let requests = server.join().unwrap();
        assert!(requests[2].body.contains("from=bound%40example.com"));
    }

    #[test]
    fn expired_session_without_a_password_keeps_the_token() {
        let (host, server) = serve(vec![json!({"meta": {"code": 401}})]);
        let mut client = client(&host, None, session_token());
        assert!(matches!(client.login(None), Err(Error::SessionExpired)));
        assert_eq!(
            client.export_token().rf_session_id.as_deref(),
            Some("old-refresh")
        );
        server.join().unwrap();
    }

    #[test]
    fn region_redirects_are_bounded() {
        let (_, key) = key();
        let redirect = json!({"meta": {"code": 1100}, "loginArea": {"apiDomain": "{host}"}});
        let responses = std::iter::repeat_n([key, redirect], 3).flatten().collect();
        let (host, server) = serve(responses);
        let mut client = client(&host, Some("secret"), token());
        assert!(matches!(
            client.login(None),
            Err(Error::Api {
                code: Some(1100),
                ..
            })
        ));
        assert_eq!(server.join().unwrap().len(), 6);
    }

    fn refreshed() -> Value {
        json!({"meta": {"code": 200},
               "sessionInfo": {"sessionId": "new-s", "refreshSessionId": "new-r"}})
    }

    fn page(has_next: bool, serial: &str) -> Value {
        json!({"meta": {"code": 200}, "page": {"hasNext": has_next},
               "deviceInfos": [{"deviceSerial": serial}], "resourceInfos": [],
               "CLOUD": {serial: {"n": 1}}})
    }

    #[test]
    fn pagelist_follows_pages_and_merges() {
        let (host, server) = serve(vec![page(true, "A1"), page(false, "B2")]);
        let mut client = client(&host, None, session_token());
        let merged = client.get_page_list().unwrap();
        let requests = server.join().unwrap();
        assert!(requests[0]
            .line
            .starts_with("GET /v3/userdevices/v1/resources/pagelist?"));
        assert!(requests[0]
            .line
            .contains("groupId=-1&limit=30&offset=0&filter=CLOUD"));
        assert!(requests[1].line.contains("offset=30"));
        assert_eq!(merged["deviceInfos"].as_array().unwrap().len(), 2);
        assert_eq!(merged["CLOUD"].as_object().unwrap().len(), 2);
    }

    #[test]
    fn pagelist_without_has_next_is_retried_once_then_rejected() {
        let bare = json!({"meta": {"code": 200}, "deviceInfos": [{"deviceSerial": "A1"}],
                          "resourceInfos": []});
        let (host, server) = serve(vec![bare.clone(), bare]);
        let mut client = client(&host, None, session_token());
        assert!(client.get_page_list().is_err());
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn service_discovery_relogs_in_when_the_cloud_rejects_the_session() {
        let (host, server) = serve(vec![
            json!({"__status": 401}),
            refreshed(),
            json!({"meta": {"code": 200}, "systemConfigInfo": {"authAddr": "auth.example"}}),
        ]);
        let mut client = client(&host, None, session_token());
        client.discover_services().unwrap();
        let requests = server.join().unwrap();
        assert!(requests[1].line.starts_with("PUT /v3/apigateway/login "));
        let urls = client.export_token().service_urls.unwrap();
        assert_eq!(urls["authAddr"], "auth.example");
    }

    #[test]
    fn service_discovery_relogs_in_on_meta_401() {
        let (host, server) = serve(vec![
            json!({"meta": {"code": 401}}),
            refreshed(),
            json!({"meta": {"code": 200}, "systemConfigInfo": {"authAddr": "auth.example"}}),
        ]);
        let mut client = client(&host, None, session_token());
        client.discover_services().unwrap();
        let requests = server.join().unwrap();
        assert!(requests[1].line.starts_with("PUT /v3/apigateway/login "));
    }

    #[test]
    fn pagelist_relogs_in_when_the_cloud_rejects_the_session() {
        let (host, server) = serve(vec![
            json!({"meta": {"code": 401}}),
            refreshed(),
            page(false, "A1"),
        ]);
        let mut client = client(&host, None, session_token());
        client.get_page_list().unwrap();
        let requests = server.join().unwrap();
        assert!(requests[1].line.starts_with("PUT /v3/apigateway/login "));
        assert_eq!(client.export_token().session_id.as_deref(), Some("new-s"));
    }

    #[test]
    fn http_401_triggers_relogin_and_retry() {
        let (host, server) = serve(vec![
            json!({"__status": 401}),
            refreshed(),
            page(false, "A1"),
        ]);
        let mut client = client(&host, None, session_token());
        client.get_page_list().unwrap();
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn a_session_that_was_already_replaced_is_not_refreshed_again() {
        // Nothing listens there, so sending a refresh fails.
        let client = client("127.0.0.1:1", None, session_token());
        client.relogin("an older session").unwrap();
        assert!(client.relogin("old-session").is_err());
    }

    #[test]
    fn a_stream_never_logs_in_with_the_password() {
        // The page request, then the refresh; a login would be a third request.
        let (host, server) = serve(vec![json!({"__status": 401}), json!({"__status": 401})]);
        let client = client(&host, Some("secret"), session_token());
        let mut stream = client.reconnect_handle();
        assert!(matches!(
            stream.get_vtm_page_list(),
            Err(Error::SessionExpired)
        ));
        let requests = server.join().unwrap();
        assert!(requests[1].line.starts_with("PUT /v3/apigateway/login "));
    }

    #[test]
    fn pagelist_gives_up_after_bounded_retries() {
        // 4 rejected pages, each followed by a successful refresh.
        let mut responses = Vec::new();
        for _ in 0..4 {
            responses.push(json!({"meta": {"code": 500}}));
            responses.push(refreshed());
        }
        let (host, server) = serve(responses);
        let mut client = client(&host, None, session_token());
        assert!(matches!(
            client.get_page_list(),
            Err(Error::Api { code: None, .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn pagelist_gives_up_on_a_session_the_cloud_keeps_rejecting() {
        // 4 rejected pages with a successful refresh between them; one more
        // request would fail to connect.
        let rejected = json!({"meta": {"code": 401}});
        let mut responses = vec![rejected.clone()];
        for _ in 0..3 {
            responses.push(refreshed());
            responses.push(rejected.clone());
        }
        let (host, server) = serve(responses);
        let mut client = client(&host, None, session_token());
        assert!(matches!(
            client.get_page_list(),
            Err(Error::Api { code: None, .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn ptz_sends_the_control_form_and_acknowledges() {
        let (host, server) = serve(vec![json!({"meta": {"code": 200}})]);
        let mut client = client(&host, None, session_token());
        assert!(client.ptz_control("UP", "SER123", "START", 4, 2).unwrap());
        let request = &server.join().unwrap()[0];
        assert!(request
            .line
            .starts_with("PUT /v3/devices/SER123/ptzControl "));
        for field in ["command=UP", "action=START", "channelNo=2", "speed=4"] {
            assert!(request.body.split('&').any(|p| p == field), "{field}");
        }
        assert!(request.body.contains("uuid=") && request.body.contains("time="));
    }

    #[test]
    fn ptz_rejection_is_an_error_and_a_401_is_not_replayed() {
        let (host, server) = serve(vec![json!({"meta": {"code": 500}})]);
        let mut client = client(&host, None, session_token());
        assert!(matches!(
            client.ptz_control("UP", "SER123", "START", 4, 1),
            Err(Error::Api {
                code: Some(500),
                ..
            })
        ));
        server.join().unwrap();

        let (host, server) = serve(vec![json!({"__status": 401})]);
        let mut client = self::client(&host, None, session_token());
        assert!(matches!(
            client.ptz_control("UP", "SER123", "START", 4, 1),
            Err(Error::Api {
                code: Some(401),
                ..
            })
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }

    #[test]
    fn ptz_refuses_serials_that_alter_the_route() {
        // Nothing listens there, so a request that is sent fails as `Error::Http`.
        let mut client = client("127.0.0.1:1", None, session_token());
        assert!(matches!(
            client.ptz_control("UP", "../x", "START", 4, 1),
            Err(Error::Api { code: None, .. })
        ));
    }

    #[test]
    fn defence_sends_the_armed_state_for_the_channel() {
        let ok = json!({"meta": {"code": 200}});
        let (host, server) = serve(vec![ok.clone(), ok]);
        let mut client = client(&host, None, session_token());
        client.set_camera_defence("SER123", true, 2).unwrap();
        client.set_camera_defence("SER123", false, 1).unwrap();
        let requests = server.join().unwrap();
        assert!(requests[0]
            .line
            .starts_with("PUT /v3/devices/SER123/2/changeDefenceStatusReq "));
        for field in ["type=Global", "status=1", "actor=V"] {
            assert!(requests[0].body.split('&').any(|p| p == field), "{field}");
        }
        assert!(requests[1].body.split('&').any(|p| p == "status=0"));
    }

    #[test]
    fn a_rejected_arm_or_disarm_is_an_error() {
        let (host, server) = serve(vec![json!({"meta": {"code": 504}})]);
        let mut client = client(&host, None, session_token());
        assert!(matches!(
            client.set_camera_defence("SER123", false, 1),
            Err(Error::Api {
                code: Some(504),
                ..
            })
        ));
        server.join().unwrap();
    }

    #[test]
    fn defence_and_alarms_renew_a_rejected_session() {
        for rejection in [json!({"__status": 401}), json!({"meta": {"code": 401}})] {
            let ok = json!({"meta": {"code": 200}});
            let (host, server) = serve(vec![
                rejection.clone(),
                refreshed(),
                ok.clone(),
                rejection,
                refreshed(),
                ok,
            ]);
            let mut client = client(&host, None, session_token());
            client.set_camera_defence("SER123", true, 1).unwrap();
            client.get_alarm_info("SER123", 1).unwrap();
            let requests = server.join().unwrap();
            for refresh in [&requests[1], &requests[4]] {
                assert!(refresh.line.starts_with("PUT /v3/apigateway/login "));
            }
        }
    }

    #[test]
    fn alarm_info_queries_one_camera_and_rejects_failures() {
        let (host, server) = serve(vec![
            json!({"meta": {"code": 200}, "alarms": [{"alarmType": 10002}]}),
            json!({"meta": {"code": 500}}),
        ]);
        let mut client = client(&host, None, session_token());
        let info = client.get_alarm_info("SER123", 5).unwrap();
        assert_eq!(info["alarms"][0]["alarmType"], 10002);
        assert!(client.get_alarm_info("SER123", 5).is_err());
        let line = &server.join().unwrap()[0].line;
        assert!(line.starts_with("GET /v3/alarms/v2/advanced?"));
        for param in [
            "deviceSerials=SER123",
            "limit=5",
            "queryType=-1",
            "stype=-1",
        ] {
            assert!(line.contains(param), "{param}");
        }
    }

    #[test]
    fn defence_and_alarms_refuse_serials_that_alter_the_route() {
        // Nothing listens there, so a request that is sent fails as `Error::Http`.
        let mut client = client("127.0.0.1:1", None, session_token());
        for error in [
            client.set_camera_defence("../x", true, 1).unwrap_err(),
            client.get_alarm_info("a&b", 1).unwrap_err(),
        ] {
            assert!(matches!(error, Error::Api { code: None, .. }), "{error:?}");
        }
    }

    #[test]
    fn cam_key_returns_key_and_sends_checkcode_only_when_given() {
        let ok = json!({"resultCode": "0", "encryptkey": "KEY"});
        let (host, server) = serve(vec![ok.clone(), ok]);
        let mut client = client(&host, None, session_token());
        assert_eq!(client.get_cam_key("SER1", Some("123456")).unwrap(), "KEY");
        assert_eq!(client.get_cam_key("SER1", None).unwrap(), "KEY");
        let requests = server.join().unwrap();
        assert!(requests[0]
            .line
            .starts_with("POST /api/device/query/encryptkey "));
        assert!(requests[0].body.contains("checkcode=123456"));
        assert!(requests[0].body.contains("serial=SER1"));
        assert!(requests[0].body.contains("sessionId=old-session"));
        assert!(!requests[1].body.contains("checkcode"));
    }

    #[test]
    fn cam_key_maps_result_codes() {
        let (host, server) = serve(vec![
            json!({"resultCode": 20002}),
            json!({"resultCode": 2009}),
            json!({"resultCode": -1}),
            json!({"resultCode": -1}),
        ]);
        let mut client = client(&host, None, session_token());
        assert!(matches!(
            client.get_cam_key("S", None),
            Err(Error::MfaRequired)
        ));
        assert!(matches!(
            client.get_cam_key("S", None),
            Err(Error::DeviceUnreachable)
        ));
        assert!(matches!(
            client.get_cam_key("S", None),
            Err(Error::Api { code: Some(-1), .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn cam_key_retries_once_on_transient_not_found() {
        let (host, server) = serve(vec![
            json!({"resultCode": -1}),
            json!({"resultCode": "0", "encryptkey": "KEY"}),
        ]);
        let mut client = client(&host, None, session_token());
        assert_eq!(client.get_cam_key("S", None).unwrap(), "KEY");
        assert_eq!(server.join().unwrap().len(), 2);
    }

    #[test]
    fn plain_http_is_limited_to_loopback_hosts() {
        let mut client = client("example.com", None, token());
        assert_eq!(client.url("/x"), "https://example.com/x");
        client.use_plain_http();
        assert_eq!(client.url("/x"), "https://example.com/x");
        for host in ["127.0.0.1:8080", "localhost:9", "[::1]:443"] {
            client.lock_token().api_url = host.to_owned();
            assert_eq!(client.url("/x"), format!("http://{host}/x"));
        }
        // A stored authAddr with an explicit scheme obeys the same rule.
        for (auth_addr, expected) in [
            ("http://remote.example", "https://remote.example"),
            ("http://127.0.0.1:9", "http://127.0.0.1:9"),
            ("https://remote.example", "https://remote.example"),
        ] {
            client.lock_token().service_urls = Some(
                serde_json::json!({"authAddr": auth_addr})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            assert_eq!(client.auth_base_url().unwrap(), expected);
        }
    }

    #[test]
    fn cam_key_retries_with_the_new_session_after_401() {
        let (host, server) = serve(vec![
            json!({"__status": 401}),
            refreshed(),
            json!({"resultCode": 0, "encryptkey": "KEY"}),
        ]);
        let mut client = client(&host, None, session_token());
        assert_eq!(client.get_cam_key("S", None).unwrap(), "KEY");
        let requests = server.join().unwrap();
        assert!(requests[2].body.contains("sessionId=new-s"));
    }

    #[test]
    fn relogin_needing_mfa_surfaces_as_mfa_required() {
        let (private, key) = key();
        let _ = private;
        let (host, server) = serve(vec![
            json!({"meta": {"code": 401}}),
            json!({"meta": {"code": 401}}),
            key,
            json!({"meta": {"code": 6002}}),
            json!({"meta": {"code": 200}}),
        ]);
        let mut client = client(&host, Some("secret"), session_token());
        assert!(matches!(client.get_page_list(), Err(Error::MfaRequired)));
        server.join().unwrap();
    }

    #[test]
    fn password_digest_matches_known_md5_vector() {
        assert_eq!(md5_hex("password"), "5f4dcc3b5aa765d61d8327deb882cf99");
    }
}
