# ezvizapi-rs Phase 1 (M0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Create the `ezvizapi` Rust crate with a compatible token storage layer and CLI scaffold.

**Architecture:** A single crate produces library `ezvizapi` and binary `ezvizapi`. Phase 1 contains only local code: error type, token schema/load/save, CLI parser, and tests. Network/auth modules start in the next plan.

**Tech Stack:** Rust 2021, `clap`, `serde`, `serde_json`, `thiserror`, `tempfile` for tests.

**Spec:** `docs/superpowers/specs/2026-12-26-ezvizapi-rs-design.md`

## Global Constraints

- Package name, library name, and binary name: `ezvizapi`
- No Python runtime dependency
- Token JSON must preserve unknown fields on load/save
- Token file mode must be `0600` on Unix; non-Unix platforms use normal file creation
- Never log or print session tokens, refresh tokens, or passwords
- Use `Result<T, ezvizapi::Error>` for fallible operations
- Each task ends with `cargo test` or `cargo check` and a commit

---

### Task 1: Cargo scaffold and error type

**Files:**
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: `src/lib.rs`
- Create: `src/error.rs`

**Interfaces:**
- Produces: `ezvizapi::Error`, `ezvizapi::Result<T>`

- [x] **Step 1: Write the failing compile check**

Create `src/lib.rs` with an incomplete module declaration:

```rust
pub mod error;
```

Run: `cargo check`
Expected: FAIL because `src/error.rs` and `Cargo.toml` do not exist yet.

- [x] **Step 2: Create Cargo manifest and ignore rules**

Create `Cargo.toml`:

```toml
[package]
name = "ezvizapi"
version = "0.1.0"
edition = "2021"
description = "Minimal EZVIZ cloud API client and stream proxy"
license = "MIT"

[lib]
name = "ezvizapi"
path = "src/lib.rs"

[[bin]]
name = "ezvizapi"
path = "src/main.rs"

[dependencies]
clap = { version = "4.5", features = ["derive"] }
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
thiserror = "2.0"

[dev-dependencies]
tempfile = "3.15"
```

Create `.gitignore`:

```gitignore
/target/
Cargo.lock
.env
*.log
```

- [x] **Step 3: Add error type and library exports**

Create `src/error.rs`:

```rust
use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid token JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("token file not found: {}", .0.display())]
    TokenNotFound(PathBuf),
}

pub type Result<T> = std::result::Result<T, Error>;
```

Update `src/lib.rs`:

```rust
pub mod error;

pub use error::{Error, Result};
```

- [x] **Step 4: Run compile check**

Run: `cargo check`
Expected: PASS. `src/main.rs` is named in `Cargo.toml`; create a temporary minimal `src/main.rs` to satisfy Cargo:

```rust
fn main() {}
```

Run: `cargo check`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add .gitignore Cargo.toml src/lib.rs src/error.rs src/main.rs
git commit -m "chore: scaffold ezvizapi Rust crate"
```

---

### Task 2: Token schema and compatible load/save

**Files:**
- Create: `src/token.rs`
- Modify: `src/lib.rs`
- Test: `tests/token_roundtrip.rs`

**Interfaces:**
- Consumes: `ezvizapi::Error`, `ezvizapi::Result`
- Produces:
  - `Token`
  - `Token::new_empty() -> Token`
  - `Token::has_session(&self) -> bool`
  - `load_token(&Path) -> Result<Token>`
  - `save_token(&Path, &Token) -> Result<()>`

- [x] **Step 1: Write the failing token tests**

Create `tests/token_roundtrip.rs`:

```rust
use ezvizapi::{load_token, save_token, Error, Token};
use serde_json::json;
use std::fs;

#[test]
fn roundtrips_known_and_unknown_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ezviz_token.json");
    let input = json!({
        "session_id": "sess-123",
        "rf_session_id": "refresh-456",
        "username": "user@example.com",
        "api_url": "apiieu.ezvizlife.com",
        "feature_code": "abc123",
        "push_state": {"identity": "keep-me"},
        "custom_field": 42
    });
    fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();

    let token = load_token(&path).unwrap();
    assert_eq!(token.session_id.as_deref(), Some("sess-123"));
    assert_eq!(token.rf_session_id.as_deref(), Some("refresh-456"));
    assert_eq!(token.username.as_deref(), Some("user@example.com"));
    assert_eq!(token.api_url, "apiieu.ezvizlife.com");
    assert_eq!(token.feature_code.as_deref(), Some("abc123"));
    assert!(token.has_session());

    let output_path = dir.path().join("out.json");
    save_token(&output_path, &token).unwrap();
    let raw: serde_json::Value = serde_json::from_slice(&fs::read(&output_path).unwrap()).unwrap();
    assert_eq!(raw["push_state"], json!({"identity": "keep-me"}));
    assert_eq!(raw["custom_field"], json!(42));
    assert_eq!(raw["session_id"], json!("sess-123"));
}

#[test]
fn missing_token_file_returns_specific_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = load_token(&dir.path().join("missing.json")).unwrap_err();
    assert!(matches!(err, Error::TokenNotFound(_)));
}

#[test]
fn new_empty_token_has_default_api_url_and_no_session() {
    let token = Token::new_empty();
    assert_eq!(token.api_url, "apiieu.ezvizlife.com");
    assert!(!token.has_session());
}

#[cfg(unix)]
#[test]
fn saved_token_has_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    save_token(&path, &Token::new_empty()).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}
```

Run: `cargo test --test token_roundtrip`
Expected: FAIL because the `token` module does not exist.

- [x] **Step 2: Implement token module**

Create `src/token.rs`:

```rust
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub const DEFAULT_API_URL: &str = "apiieu.ezvizlife.com";

fn default_api_url() -> String {
    DEFAULT_API_URL.to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

pub fn load_token(path: &Path) -> Result<Token> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(Error::TokenNotFound(path.to_path_buf()));
        }
        Err(err) => return Err(Error::Io(err)),
    };
    Ok(serde_json::from_slice(&data)?)
}

pub fn save_token(path: &Path, token: &Token) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let data = serde_json::to_vec(token)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&data)?;
        file.flush()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        file.write_all(&data)?;
        file.flush()?;
    }

    Ok(())
}
```

Update `src/lib.rs`:

```rust
pub mod error;
pub mod token;

pub use error::{Error, Result};
pub use token::{load_token, save_token, Token};
```

- [x] **Step 3: Run token tests**

Run: `cargo test --test token_roundtrip`
Expected: PASS (4 tests on Unix, 3 on non-Unix).

- [x] **Step 4: Commit**

```bash
git add src/lib.rs src/token.rs tests/token_roundtrip.rs
git commit -m "feat: add compatible token storage"
```

---

### Task 3: CLI scaffold and token diagnostics

**Files:**
- Modify: `src/main.rs`
- Test: `tests/cli_token.rs`

**Interfaces:**
- Consumes: `ezvizapi::{load_token, Error}`
- Produces: binary `ezvizapi` accepting `--token-file <PATH>`, printing non-secret token status

- [x] **Step 1: Write failing CLI test**

Create `tests/cli_token.rs`:

```rust
use std::fs;
use std::process::Command;

#[test]
fn cli_reports_loaded_token_without_printing_session_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    fs::write(
        &path,
        br#"{
            "session_id": "super-secret-session",
            "rf_session_id": "super-secret-refresh",
            "username": "user@example.com",
            "api_url": "apiieu.ezvizlife.com"
        }"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
        .args(["--token-file", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("username: user@example.com"));
    assert!(stdout.contains("api_url: apiieu.ezvizlife.com"));
    assert!(stdout.contains("session: present"));
    assert!(!stdout.contains("super-secret-session"));
    assert!(!stdout.contains("super-secret-refresh"));
}

#[test]
fn cli_reports_missing_token_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
        .args(["--token-file", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("token: not found"));
}
```

Run: `cargo test --test cli_token`
Expected: FAIL because `src/main.rs` does not parse `--token-file`.

- [x] **Step 2: Implement CLI scaffold**

Replace `src/main.rs`:

```rust
use clap::Parser;
use ezvizapi::{load_token, Error};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(name = "ezvizapi", version, about = "EZVIZ cloud API client and stream proxy")]
struct Cli {
    #[arg(long, global = true, default_value = "ezviz_token.json")]
    token_file: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match load_token(&cli.token_file) {
        Ok(token) => {
            println!("token: loaded");
            println!("username: {}", token.username.as_deref().unwrap_or("-"));
            println!("api_url: {}", token.api_url);
            println!(
                "session: {}",
                if token.has_session() { "present" } else { "missing" }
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
```

- [x] **Step 3: Run all tests and help command**

Run:

```bash
cargo test
cargo run -- --help
```

Expected: all tests PASS; help shows `--token-file` and `--version`.

- [x] **Step 4: Commit**

```bash
git add src/main.rs tests/cli_token.rs
git commit -m "feat: add CLI token diagnostics scaffold"
```

---

## Plan self-review

- Spec coverage for M0: crate scaffold, CLI base, token compatibility, unknown
  field preservation, Unix `0600`, tests.
- Placeholder scan: no TBD/TODO steps; all code blocks and commands are concrete.
- Type consistency: `Token`, `load_token`, `save_token`, `Error::TokenNotFound`
  are defined in Task 2 and used unchanged in Task 3.
- Deferred work: M1 auth/REST, M2 VTM/proxy, M3 decrypt get their own plans
  after M0 is implemented and verified.
