use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Keeps only the position: serde's message quotes the offending value,
    /// which can be a session token.
    #[error("invalid token JSON in {} at line {line} column {column}", .path.display())]
    InvalidToken {
        path: PathBuf,
        line: usize,
        column: usize,
    },
    #[error("HTTP request failed: {0}")]
    Http(#[from] ureq::Error),
    /// Never carries server text, which can echo credentials.
    #[error("EZVIZ API error: {message}{}", .code.map(|c| format!(" (code {c})")).unwrap_or_default())]
    Api {
        code: Option<i64>,
        message: &'static str,
    },
    /// Further verification is needed (login, or camera key elevation).
    #[error("verification code required")]
    MfaRequired,
    #[error("device is not reachable")]
    DeviceUnreachable,
    #[error("session expired; log in with username and password")]
    SessionExpired,
    #[error("username and password are required to log in")]
    CredentialsRequired,
    /// VTM/VTDU connection or protocol failure. Messages are fixed text: they
    /// never carry stream URLs or tokens.
    #[error("stream error: {0}")]
    Stream(&'static str),
    #[error("not supported: {0}")]
    Unsupported(&'static str),
    #[error("token file not found: {}", .0.display())]
    TokenNotFound(PathBuf),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
