use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use tempfile::NamedTempFile;

pub const DEFAULT_API_URL: &str = "apiieu.ezvizlife.com";

fn default_api_url() -> String {
    DEFAULT_API_URL.to_string()
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Token {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub rf_session_id: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default = "default_api_url")]
    pub api_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_urls: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Token {
    pub fn new_empty() -> Self {
        Self {
            session_id: None,
            rf_session_id: None,
            username: None,
            api_url: DEFAULT_API_URL.to_string(),
            brand: None,
            feature_code: None,
            service_urls: None,
            extra: BTreeMap::new(),
        }
    }

    pub fn has_session(&self) -> bool {
        self.session_id.as_deref().is_some_and(|v| !v.is_empty())
            && self.rf_session_id.as_deref().is_some_and(|v| !v.is_empty())
    }
}

// Manual: a derive would print both session ids and every unknown field.
impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("api_url", &self.api_url)
            .field("has_session", &self.has_session())
            .finish_non_exhaustive()
    }
}

pub fn load_token(path: &Path) -> Result<Token> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(Error::TokenNotFound(path.to_path_buf()));
        }
        Err(err) => return Err(Error::Io(err)),
    };
    serde_json::from_slice(&data).map_err(|err| Error::InvalidToken {
        path: path.to_path_buf(),
        line: err.line(),
        column: err.column(),
    })
}

/// Replaces the token file atomically: readers see the old token or the new one,
/// never a partial write, and new secrets only ever land in a 0600 file.
pub fn save_token(path: &Path, token: &Token) -> Result<()> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    let data = serde_json::to_vec(token).map_err(io::Error::from)?;

    // NamedTempFile is created with mode 0600 on Unix and removed on failure.
    let mut file = NamedTempFile::new_in(dir)?;
    file.write_all(&data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|err| err.error)?;
    // Make the rename itself survive power loss.
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
