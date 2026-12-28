# ezvizapi-rs Design

Date: 2026-12-26

## Goal

Create a Rust implementation of the minimal `pyezvizapi` surface needed by the
`ezviz-desktop` live viewer:

- EZVIZ account login, MFA handling, token refresh, and token persistence
- Device/channel discovery via the pagelist API
- Cloud PTZ control
- Cloud VTM/VTDU live stream bootstrap and local HTTP MPEG-TS proxy
- Optional AES-128-ECB video decryption
- FFmpeg-based MPEG-PS to MPEG-TS remuxing

The project is a new standalone repository at
`/home/deen/Projects/Personal/ezvizapi-rs`.

The target is one crate exposing both:

- library crate `ezvizapi`
- CLI binary `ezvizapi`

## Non-goals

Initial implementation explicitly excludes:

- MQTT, push notifications, alarm receiver
- Cloud recordings/playback and replay download
- Local SDK/LAN/HCNETSDK streaming
- P2P, talk/TTS, audio intercom
- Snapshots and device settings beyond PTZ
- Battery/light/plug/detector/intercom device models
- Captcha solving/flow
- Encrypted VTM ECDH channels
- RTP depacketization and AAC audio unless live camera validation proves it is
  required for parity

Added since: arming and disarming motion detection, and reading the latest alarms
on request (CLI `defence` and `alarms`); listing and downloading SD card footage
through the cloud (CLI `recordings` and `playback`).

## Reference implementation

Behavior is sourced from the installed Python package:

```text
<ezviz-desktop>/.venv/lib/python3.15/site-packages/pyezvizapi
```

Primary reference areas:

- `client.py`: token shape, login/refresh, pagelist, PTZ, camera key
- `cloud/auth.py`, `cloud/login.py`, `cloud/challenges.py`: login auth,
  regional redirect, MFA, token refresh
- `cloud/pagination.py`, `cloud/operations/devices.py`: pagelist and PTZ
- `streaming/cloud/bootstrap.py`: VTM/VTDU bootstrap and stream setup
- `streaming/cloud/protocol.py`: ysproto framing, protobuf-lite messages,
  video decryption/NAL handling
- `streaming/media/mpegps.py`, `streaming/media/crypto.py`: MPEG-PS parsing and
  crypto
- `streaming/media/remux.py`: FFmpeg command and pipe lifecycle
- `cli/commands/cloud_stream.py`, `cli/main.py`: proxy behavior and CLI flags

## Architecture

Use blocking I/O and standard threads initially. Do not introduce Tokio/Axum
until a concrete multi-stream or async requirement exists.

### Module layout

```text
src/
  lib.rs
  auth/
    mod.rs          # login, refresh, MFA state/errors, password digest
    rsa.rs          # v6 public-key fetch and PKCS#1 v1.5 encryption
    token.rs        # compatible token schema/load/save
  cloud/
    mod.rs
    endpoints.rs    # API endpoint constants
    http.rs         # HTTP client/session headers/timeouts
    pagination.rs   # pagelist merge/pagination rules
    devices.rs      # pagelist, PTZ, camera key operations
  vtm/
    mod.rs
    protocol.rs     # ysproto framing + protobuf-lite encode/decode
    stream.rs       # VTM/VTDU bootstrap, connect, keepalive, packet iterator
  media/
    mod.rs
    mpegps.rs       # MPEG-PS/PES parsing and payload extraction
    crypto.rs       # AES-128-ECB key normalization/decryption
    nal.rs          # H.264/HEVC NAL header detection and decrypt transform
  remux.rs          # FFmpeg process management and MPEG-PS -> MPEG-TS piping
  proxy.rs          # local HTTP server /<serial>.ts
  main.rs           # clap CLI
```

### Dependencies

- `ureq` with Rustls TLS (blocking, no async runtime; avoid requiring system
  OpenSSL)
- `serde`, `serde_json`
- `clap`
- `rsa` + PKCS#1/PKCS#8 public key parsing
- `md-5`, `hex`, `base64`
- `aes` + ECB mode crate for protocol-mandated AES-128-ECB
- `url`
- `thiserror`, `log` or `tracing`
- `rpassword` for the `login` password prompt
- `tiny_http` for the local stream proxy
- `ctrlc` or equivalent for clean shutdown

No Python runtime dependency.

## Public library surface

Initial API should expose:

```rust
pub struct EzvizClient { /* HTTP client, token, account/password metadata */ }

pub enum LoginResult {
    LoggedIn(Token),
    MfaRequired { prompt: String },
}

impl EzvizClient {
    pub fn new(account: Option<&str>, password: Option<&str>, token: Option<Token>) -> Result<Self>;
    pub fn from_token(token: Token) -> Result<Self>;
    pub fn login(&mut self, sms_code: Option<&str>) -> Result<LoginResult>;
    pub fn refresh_token(&mut self) -> Result<()>;
    pub fn discover_services(&mut self) -> Result<()>;
    pub fn export_token(&self) -> Token;
    pub fn get_page_list(&mut self) -> Result<serde_json::Value>;
    pub fn ptz_control(&mut self, command: &str, serial: &str, action: &str, speed: u8, channel: u8) -> Result<bool>;
    pub fn get_cam_key(&mut self, serial: &str, sms_code: Option<&str>) -> Result<String>;
}
```

Exact names may be refined during implementation, but the following contracts
must remain true:

- `MfaRequired` is a typed error/result distinguishable from generic login
  failure.
- Token export/import roundtrips the existing JSON format.
- Unknown token fields are preserved.
- Secrets are never written to logs or error strings.

## CLI surface

```sh
ezvizapi --token-file TOKEN login [--username U] [--mfa-code C]
ezvizapi --token-file TOKEN pagelist
ezvizapi --token-file TOKEN ptz --serial S --channel N --command UP --action START --speed 4
ezvizapi --token-file TOKEN stream proxy \
  --serial S --channel C --listen-port 8558 \
  --ffmpeg-path ffmpeg --no-refresh-vtm [--decrypt-video]
```

`login` takes no password flag: command-line arguments show up in `ps` and shell
history. It reads `EZVIZ_PASSWORD`, or prompts with echo disabled when that is
unset. Without `--username`, `login` refreshes the saved session. It always saves
the token: refreshing rotates it, so discarding the result would break the file.

The `stream proxy` flags intentionally match the arguments currently passed by
`ezviz` to `python -m pyezvizapi`.

If any required flag is missing, return a non-zero exit code with a clear error.

## Authentication and token flow

1. Load token file if present.
2. If a valid `session_id` + `rf_session_id` exists, attempt refresh.
3. If refresh fails with expired credentials and account/password are present,
   perform full login.
4. Full login:
   - compute MD5 password digest as in pyezvizapi
   - v6: fetch RSA public key and encrypt `"{md5_hex},{unix_epoch}"` with
     PKCS#1 v1.5
   - POST login payload with account, digest/ciphertext, feature code, SMS/image
     fields when supplied
   - handle regional redirect response code `1100` by retrying with returned
     API domain (bounded retries)
   - handle MFA-required response code `6002` as `MfaRequired`
   - install credentials/headers
5. `login` saves the token as soon as a session is issued, before any further
   request. It then discovers the service URLs needed by VTM and saves again.
   Preserve unknown fields.

Password is never persisted. Token writes must not leak into logs.

## Pagelist and PTZ

### Pagelist

- Use standard device page filter used by `get_page_list()`.
- Follow `hasNext`/pagination rules from `cloud/pagination.py`.
- Merge `deviceInfos`, `resourceInfos`, `VTM`, `STATUS`, and other sections
  needed by the desktop viewer.
- Preserve raw JSON output for CLI `pagelist`; desktop can parse channels from
  returned JSON.

### PTZ

`ptz_control` sends the authenticated cloud request for:

- serial, channel, command, action, speed
- endpoint and payload matching pyezvizapi
- returns `true` only when cloud acknowledges; errors map to clear typed errors

## VTM/VTDU stream flow

1. Obtain VTM token via `/vtdutoken2`, including required `sign` from JWT claim
   `s` and auth URL/service metadata.
2. If `--no-refresh-vtm` is absent, perform the same VTM info/page-list step as
   pyezvizapi before connecting.
3. Build stream URL (`ysproto://...`) from bootstrap response.
4. Open TCP connection; use 8-byte ysproto header and protobuf-lite payloads:
   - send `StreamInfoReq`
   - parse `StreamInfoRsp`
   - follow stream URL/key redirects up to the same bounded retry count as
     Python
   - maintain keepalive
   - yield stream packets
5. Detect media transport:
   - MPEG-PS path required initially
   - MPEG-TS passthrough supported where already TS
   - RTP handling deferred until live camera validation requires it
6. Remux:
   - spawn FFmpeg with stdin/stdout pipes
   - insert low-latency probe options equivalent to `bin/ffmpeg-fast`
   - drain stderr in a background thread to avoid deadlock and retain bounded
     stderr tail for errors
   - terminate/kill and reap child process on proxy stop or error
7. Serve local HTTP proxy:
   - bind `127.0.0.1:<listen-port>`
   - handle `GET /<serial>.ts`
   - stream MPEG-TS bytes with `Connection: close`
   - return 404 for other paths
   - return 502 when stream bootstrap/media fails before response starts

## Video decryption

When `--decrypt-video` is set:

1. Fetch camera media key unless explicitly supplied (future flag) or via
   `get_cam_key`.
2. Normalize key to 16 bytes using the same truncation/padding rules as
   pyezvizapi.
3. Parse MPEG-PS/PES and transform NAL payloads:
   - detect H.264 vs HEVC NAL header size
   - AES-128-ECB decrypt only the first 4096 bytes of each NAL body
   - preserve NAL header bytes
   - maintain state across PES packets as required by the Python implementation
4. Add fixture-based tests with known ciphertext/plaintext before live testing.

## FFmpeg and single-binary path

For this crate's parity milestone, FFmpeg remains an external executable passed
via `--ffmpeg-path`.

Rationale:

- Matches current pyezvizapi behavior.
- Keeps Rust scope focused on EZVIZ protocol/auth/VTM.

Future path for a truly single desktop binary:

- either bundle/extract a per-platform FFmpeg sidecar, or
- implement native MPEG-PS -> MPEG-TS remuxing in Rust.

Keep `remux.rs` isolated so either option can replace the backend without
changing auth/VTM/proxy code.

## Cross-platform process/signal handling

- Do not depend on Unix-only `killpg`, `/bin/sh`, or POSIX `chmod`.
- Spawn FFmpeg directly with argument arrays.
- On stop/error:
  - close stdin to let FFmpeg exit if possible
  - terminate/kill child with std process APIs
  - always wait/reap child
- On Unix, set token file mode `0600`; on Windows ignore mode failure with a
  warning-free fallback.
- Paths use `PathBuf`; FFmpeg path comes from `--ffmpeg-path`.
- Handle Ctrl+C/SIGINT by stopping proxy and reaping child process.

## Error handling

Define a typed error enum covering at least:

- token missing/invalid/expired
- MFA required / MFA rejected
- cloud HTTP/API error with status/code (never include password/token)
- pagelist/PTZ error
- VTM/VTDU connection/protocol error
- no media / media key failure / decrypt failure
- FFmpeg launch/exit error with bounded stderr tail
- proxy bind/IO error

CLI maps errors to readable stderr messages and non-zero exit codes.

## Testing strategy

### Unit tests

- token JSON roundtrip, unknown field preservation, mode handling
- MD5 password digest known vector
- RSA PKCS#1 v1.5 encryption shape/parse
- pagination merge and `hasNext` guard
- ysproto frame encode/decode and protobuf-lite message roundtrip
- MPEG-PS parser fixtures
- NAL header detection and AES-128-ECB decrypt fixture
- FFmpeg argument construction

### Integration tests

- fake local HTTP server for login, refresh, pagelist, PTZ, vtdutoken2
- fake local TCP VTM server sending framed responses/keepalive/media packets
- loopback proxy request returning MPEG-TS bytes
- FFmpeg process lifecycle: success, early exit, stderr drain, kill/reap
- CLI argument parsing and non-zero errors

### Live smoke tests (manual, gated)

- Use `EZVIZ_TOKEN_FILE` pointing to a real token file; never commit it.
- Validate:
  - `pagelist` returns expected device JSON
  - `ptz` returns success
  - `stream proxy` produces valid MPEG-TS and opens in mpv
  - encrypted camera works with `--decrypt-video`
- If target camera uses RTP instead of MPEG-PS, add RTP video path before
  declaring parity complete.

Fixtures must not contain real account credentials, session tokens, or camera
serial numbers.

## Milestones

1. **M0 — Scaffold**: crate, CLI, error types, token load/save, tests.
2. **M1 — Auth + REST**: login/refresh/MFA, pagelist, PTZ, camera key, logging.
3. **M2 — VTM + proxy**: VTM/VTDU bootstrap, framing, MPEG-PS, FFmpeg remux,
   loopback HTTP proxy.
4. **M3 — Decrypt**: MPEG-PS/NAL/AES decrypt with fixtures and live test.
5. **M4 — Hardening**: timeouts, refresh during long sessions, cross-platform
   process cleanup, signal handling, parity verification.

## Acceptance criteria

- `cargo test` passes.
- CLI can load existing `ezviz_token.json` without migration.
- `pagelist` and `ptz` work against a real account/camera with token.
- `stream proxy` produces valid MPEG-TS consumable by mpv; works for encrypted
  target camera when `--decrypt-video` is enabled.
- No Python runtime required by `ezvizapi-rs`.
- No secrets in logs, test fixtures, or committed files.
- Child FFmpeg process is always reaped on normal stop, error, and Ctrl+C.
