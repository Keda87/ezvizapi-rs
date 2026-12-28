# ezvizapi-rs

A Rust implementation of the parts of [`pyezvizapi`](https://pypi.org/project/pyezvizapi/)
needed by an EZVIZ live viewer. One crate provides both the `ezvizapi` library
and the `ezvizapi` CLI.

Unofficial project, not affiliated with or endorsed by EZVIZ.

## Install

```sh
cargo add ezvizapi      # library
cargo install ezvizapi  # CLI
```

The `cargo run --` commands below are for a source checkout; with the installed
CLI, type `ezvizapi` instead.

## Status

Early development. Password login with email MFA, session refresh, device
listing, PTZ, camera key, live streaming and video decryption have been verified
against the real EZVIZ cloud with one encrypted camera that sends HEVC over RTP.
The MPEG-PS stream path and automatic reconnects have only been tested against
fake servers.

| Milestone | Scope                                           | State   |
| --------- | ----------------------------------------------- | ------- |
| M0        | Crate, CLI, token load/save                     | Done    |
| M1        | Login, refresh, MFA, pagelist, PTZ, camera key  | Done (email MFA only) |
| M2        | VTM/VTDU live stream, loopback HTTP server      | Done (real camera: RTP only) |
| M3        | Video decryption                                | Done (real camera: HEVC only) |
| M4        | Hardening                                       | Partial (real camera: no reconnect or MPEG-PS test yet) |

Details are in the [design spec](docs/superpowers/specs/2026-12-26-ezvizapi-rs-design.md).

## Usage

Log in once. The password is prompted, or read from `EZVIZ_PASSWORD`:

```sh
cargo run -- login --username you@example.com
```

If EZVIZ asks for verification, enter the code sent to your email. Later, refresh
the session without a password:

```sh
cargo run -- login
```

Only email verification is supported. Beans View and push-enabled tokens are not.

Check the saved token:

```sh
cargo run -- --token-file ezviz_token.json
```

```text
token: loaded
username: user@example.com
api_url: apiieu.ezvizlife.com
session: present
```

List devices (JSON) to find a camera's serial, and move a PTZ camera:

```sh
cargo run -- pagelist
cargo run -- ptz --serial SERIAL --command LEFT --action START
cargo run -- ptz --serial SERIAL --command LEFT --action STOP
```

Arm or disarm motion detection, and read the latest alarms (JSON):

```sh
cargo run -- defence --serial SERIAL --state arm      # or: disarm
cargo run -- alarms --serial SERIAL --limit 5
```

`defence: ok` means the cloud accepted the command. `pagelist` can still show the
old state for several seconds.

List the footage on the camera's SD card (JSON), and save part of it, for example
around an alarm. Times are on the camera's clock, like `alarmStartTimeStr` in
`alarms`:

```sh
cargo run -- recordings --serial SERIAL --begin 2026-12-28T10:00:00 --end 2026-12-28T11:00:00
cargo run -- playback --serial SERIAL --begin 2026-12-28T10:11:00 --end 2026-12-28T10:11:30 --out clip.ps
```

`recordings` covers at most 64 days at a time. `playback` writes MPEG-PS with
audio and takes about as long as the footage, at most 10 minutes of it. The clip
can start a few seconds early; a warning says when part of the requested time has
no footage or can be missing. An encrypted camera needs `--decrypt-video`, as for
`stream` below; here it decrypts the audio too.

Stream a camera's live video. The server prints a loopback URL serving the
camera's raw MPEG-PS; it needs no FFmpeg:

```sh
cargo run -- stream serve --serial SERIAL --channel 1   # then: mpv URL
cargo run -- stream dump --serial SERIAL --channel 1 --out live.video --seconds 10
```

Some cameras send RTP instead of PS. The server then serves the video as a raw
Annex B stream (video only, no audio, no timestamps) and the URL ends in
`.h264` or `.hevc`; play it with `mpv --demuxer-lavf-format=hevc --untimed URL`
(use `h264` for `.h264`; mpv usually picks the demuxer from the extension).
`stream dump --raw` records the camera's packets as received (8-byte ysproto
header plus body each) for inspection.

For an encrypted camera add `--decrypt-video` (without it the output does not
play): the camera key comes from the cloud. If EZVIZ wants a verification code
first, the command says so; rerun with `--sms-code CODE`.

`--token-file` defaults to `ezviz_token.json` in the current directory. Session
IDs are never printed.

If the camera drops mid-stream, the server reconnects and the same HTTP response
goes on. It keeps trying for about 30 seconds with growing pauses, and asks the
cloud for a new stream URL when the old one no longer works. If that refreshes the
session, the new token is saved to the token file right away.

The token file uses the same JSON format as `pyezvizapi`, so an existing one
works without conversion.

## Library

```rust
use ezvizapi::{load_token, save_token};
use std::path::Path;

fn main() -> ezvizapi::Result<()> {
    let path = Path::new("ezviz_token.json");
    let token = load_token(path)?;
    println!("has session: {}", token.has_session());
    save_token(path, &token)?;
    Ok(())
}
```

`save_token` preserves unknown fields and replaces the file atomically, with
mode `0600` on Unix.

To log in from code:

```rust,no_run
use ezvizapi::{save_token, EzvizClient, LoginResult};
use std::path::Path;

fn main() -> ezvizapi::Result<()> {
    let path = Path::new("ezviz_token.json");
    let mut client = EzvizClient::new(Some("you@example.com"), Some("password"), None)?;
    match client.login(None)? {
        LoginResult::LoggedIn(token) => {
            // Save first: a refresh rotates the session.
            save_token(path, &token)?;
            // Streaming endpoints, needed from M2 on.
            client.discover_services()?;
            save_token(path, &client.export_token())?;
        }
        LoginResult::MfaRequired { prompt } => println!("{prompt}"),
    }
    Ok(())
}
```

A stream can refresh the session in the background while it reconnects. Save the
new token when that happens, because the old one stops working:

```rust,ignore
client.on_token_rotated(|token| {
    if let Err(err) = save_token(Path::new("ezviz_token.json"), token) {
        eprintln!("could not save the session: {err}");
    }
});
```

## Security

The token file grants access to your EZVIZ account. Do not commit or share it.

## License

Apache-2.0. Portions of the cloud API, streaming and media decryption code are
ported from [`pyezvizapi`](https://github.com/RenierM26/pyEzvizApi/) (Apache-2.0,
Renier Moorcroft); see `NOTICE`.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
