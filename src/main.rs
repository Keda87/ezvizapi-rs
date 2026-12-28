use clap::{Parser, Subcommand};
use ezvizapi::{
    load_token, save_token, Error, EzvizClient, LoginResult, StreamFormat, StreamOptions,
    StreamServer, StreamStatus, Token,
};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "ezvizapi",
    version,
    about = "EZVIZ cloud API client and stream proxy"
)]
struct Cli {
    #[arg(long, global = true, default_value = "ezviz_token.json")]
    token_file: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Log in, or refresh the saved session, and save the token file.
    ///
    /// With --username the password is read from EZVIZ_PASSWORD or prompted.
    /// Without it the saved session is refreshed.
    Login {
        #[arg(long)]
        username: Option<String>,
        /// Verification code from an earlier attempt.
        #[arg(long, requires = "username")]
        mfa_code: Option<String>,
    },
    /// Print the account's device list as JSON.
    Pagelist,
    /// Send one cloud PTZ command.
    Ptz {
        #[arg(long)]
        serial: String,
        #[arg(long, default_value_t = 1)]
        channel: u8,
        /// For example UP, DOWN, LEFT, RIGHT, ZOOMIN, ZOOMOUT.
        #[arg(long)]
        command: String,
        /// START or STOP.
        #[arg(long)]
        action: String,
        #[arg(long, default_value_t = 5)]
        speed: u8,
    },
    /// Arm or disarm a camera's motion detection.
    Defence {
        #[arg(long)]
        serial: String,
        #[arg(long, default_value_t = 1)]
        channel: u8,
        #[arg(long, value_parser = ["arm", "disarm"])]
        state: String,
    },
    /// Print a camera's latest alarms (motion and other events) as JSON.
    Alarms {
        #[arg(long)]
        serial: String,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        limit: u32,
    },
    /// Live camera stream (cloud VTM/VTDU).
    Stream {
        #[command(subcommand)]
        action: StreamCommand,
    },
}

#[derive(Debug, Subcommand)]
enum StreamCommand {
    /// Serve the live video over a loopback URL until Ctrl+C or the client leaves.
    ///
    /// Prints the URL; open it in a player, for example `mpv URL`. One client at
    /// a time; the camera is contacted when the first client connects.
    Serve {
        #[arg(long)]
        serial: String,
        #[arg(long, default_value_t = 1)]
        channel: u8,
        #[command(flatten)]
        decrypt: DecryptArgs,
    },
    /// Save the live stream to a file: MPEG-PS, or raw H.264/HEVC for cameras
    /// that send RTP (the output line says which).
    Dump {
        #[arg(long)]
        serial: String,
        #[arg(long, default_value_t = 1)]
        channel: u8,
        #[arg(long)]
        out: PathBuf,
        /// Stop after this many seconds (or when the camera ends the stream).
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
        seconds: u64,
        /// Record the camera's stream packets as received (8-byte ysproto
        /// header + body each), before depacketising or decryption.
        #[arg(long, conflicts_with_all = ["decrypt_video", "sms_code"])]
        raw: bool,
        #[command(flatten)]
        decrypt: DecryptArgs,
    },
}

#[derive(Debug, clap::Args)]
struct DecryptArgs {
    /// Decrypt the video of an encrypted camera with its key from the cloud.
    #[arg(long)]
    decrypt_video: bool,
    /// Verification code, when the cloud asks for one before giving the key.
    #[arg(long, requires = "decrypt_video")]
    sms_code: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let path = cli.token_file.as_path();
    let outcome = match cli.command {
        Some(Command::Login { username, mfa_code }) => login(path, username.as_deref(), mfa_code)
            .map(|()| {
                println!("login: ok ({})", path.display());
            }),
        Some(Command::Pagelist) => with_client(path, |client| {
            println!("{}", serde_json::to_string(&client.get_page_list()?)?);
            Ok(())
        }),
        Some(Command::Ptz {
            serial,
            channel,
            command,
            action,
            speed,
        }) => with_client(path, |client| {
            client.ptz_control(&command, &serial, &action, speed, channel)?;
            println!("ptz: ok");
            Ok(())
        }),
        Some(Command::Defence {
            serial,
            channel,
            state,
        }) => with_client(path, |client| {
            client.set_camera_defence(&serial, state == "arm", channel)?;
            println!("defence: ok");
            Ok(())
        }),
        Some(Command::Alarms { serial, limit }) => with_client(path, |client| {
            let alarms = client.get_alarm_info(&serial, limit)?;
            println!("{}", serde_json::to_string(&alarms)?);
            Ok(())
        }),
        Some(Command::Stream { action }) => stream(path, action),
        None => return show_token(path),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ezvizapi: {err}");
            ExitCode::FAILURE
        }
    }
}

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Runs `action` with a client built from the saved token and saves every new
/// token at once: a session refresh invalidates the old one, and a stream may
/// refresh long after `action` returned.
fn with_client<T>(
    path: &Path,
    action: impl FnOnce(&mut EzvizClient) -> CliResult<T>,
) -> CliResult<T> {
    let token = load_token(path)?;
    let mut client = EzvizClient::from_token(token.clone())?;
    let file = path.to_owned();
    client.on_token_rotated(move |token| {
        if let Err(err) = save_token(&file, token) {
            eprintln!("ezvizapi: warning: could not save the refreshed session: {err}");
        }
    });
    let result = action(&mut client);
    let current = client.export_token();
    if current != token {
        save_token(path, &current)?;
    }
    result
}

fn show_token(path: &Path) -> ExitCode {
    match load_token(path) {
        Ok(token) => {
            println!("token: loaded");
            println!("username: {}", token.username.as_deref().unwrap_or("-"));
            println!("api_url: {}", token.api_url);
            println!(
                "session: {}",
                if token.has_session() {
                    "present"
                } else {
                    "missing"
                }
            );
            ExitCode::SUCCESS
        }
        Err(Error::TokenNotFound(path)) => {
            println!("token: not found ({})", path.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ezvizapi: {err}");
            ExitCode::FAILURE
        }
    }
}

fn login(path: &Path, username: Option<&str>, mfa_code: Option<String>) -> CliResult {
    let mut token = match load_token(path) {
        Ok(token) => token,
        Err(Error::TokenNotFound(_)) => Token::new_empty(),
        Err(err) => return Err(err.into()),
    };
    let password = match username {
        Some(_) => {
            // An explicit username means a fresh login, never a silent refresh
            // of whichever account the file already holds.
            token.session_id = None;
            token.rf_session_id = None;
            Some(match std::env::var("EZVIZ_PASSWORD") {
                Ok(password) => password,
                Err(_) => rpassword::prompt_password("EZVIZ password: ")?,
            })
        }
        None => None,
    };

    let mut client = EzvizClient::new(username, password.as_deref(), Some(token))?;
    let mut result = client.login(mfa_code.as_deref())?;
    if let LoginResult::MfaRequired { prompt } = &result {
        if !io::stdin().is_terminal() {
            return Err(format!("{prompt}, then rerun with --username and --mfa-code").into());
        }
        print!("{prompt}: ");
        io::stdout().flush()?;
        let mut code = String::new();
        io::stdin().lock().read_line(&mut code)?;
        result = client.login(Some(code.trim()))?;
    }
    let LoginResult::LoggedIn(token) = result else {
        return Err("verification is still required".into());
    };
    // Save before making another request: a refresh rotates the session, so
    // losing this token means logging in again.
    save_token(path, &token)?;
    if token.service_urls.is_none() {
        // Only streaming needs these, and the next `login` retries.
        let discovered = client.discover_services();
        // Even a failed discovery may have rotated the session.
        save_token(path, &client.export_token())?;
        if let Err(err) = discovered {
            eprintln!("ezvizapi: warning: {err}");
        }
    }
    Ok(())
}

fn stream(path: &Path, action: StreamCommand) -> CliResult {
    if let StreamCommand::Dump {
        serial,
        channel,
        out,
        seconds,
        raw: true,
        ..
    } = &action
    {
        // The token is saved before the capture, which Ctrl+C can cut short.
        let capture = with_client(
            path,
            |client| Ok(client.prepare_raw_dump(serial, *channel)?),
        )?;
        let total = capture.record(out, Duration::from_secs(*seconds))?;
        println!("dump: {total} raw bytes -> {}", out.display());
        return Ok(());
    }
    let (serial, channel, decrypt) = match &action {
        StreamCommand::Serve {
            serial,
            channel,
            decrypt,
        }
        | StreamCommand::Dump {
            serial,
            channel,
            decrypt,
            ..
        } => (serial.as_str(), *channel, decrypt),
    };
    // Start (and save a rotated token) before the long wait below.
    let server = with_client(path, |client| {
        Ok(if decrypt.decrypt_video {
            let key = client
                .get_media_key(serial, decrypt.sms_code.as_deref())
                .map_err(|err| match err {
                    Error::MfaRequired => {
                        "the camera key needs a verification code: rerun with --sms-code"
                            .to_owned()
                            .into()
                    }
                    other => Box::<dyn std::error::Error>::from(other),
                })?;
            client.start_stream_with_key(serial, channel, key)?
        } else {
            client.start_stream(serial, channel, StreamOptions::default())?
        })
    })?;
    match action {
        StreamCommand::Serve { .. } => serve(&server),
        StreamCommand::Dump { out, seconds, .. } => {
            let total =
                ezvizapi::proxy::download(server.url(), &out, Duration::from_secs(seconds))?;
            println!(
                "dump: {total} bytes ({}) -> {}",
                server.format().extension(),
                out.display()
            );
            Ok(())
        }
    }
}

fn serve(server: &StreamServer) -> CliResult {
    let interrupted = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&interrupted);
    ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))?;
    println!("{}", server.url());
    match server.format() {
        StreamFormat::H264 | StreamFormat::Hevc => eprintln!(
            "raw {:?} video without timestamps: play with `mpv --demuxer-lavf-format={} --untimed URL`",
            server.format(),
            server.format().extension()
        ),
        _ => {}
    }
    io::stdout().flush()?;
    loop {
        if interrupted.load(Ordering::Relaxed) {
            return Ok(());
        }
        if let StreamStatus::Ended(reason) = server.status() {
            return match reason.as_str() {
                "client disconnected" => Ok(()),
                _ => Err(format!("stream ended: {reason}").into()),
            };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
