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

#[test]
fn cli_rejects_mfa_code_without_username() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    // A saved session that a silent refresh would use; the address refuses.
    fs::write(
        &path,
        br#"{"session_id": "s", "rf_session_id": "r", "api_url": "127.0.0.1:1"}"#,
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
        .args(["--token-file", path.to_str().unwrap()])
        .args(["login", "--mfa-code", "123456"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("--username"), "{stderr}");
}

#[test]
fn pagelist_and_ptz_fail_cleanly_without_a_token_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    let missing = missing.to_str().unwrap();
    for args in [
        vec!["pagelist"],
        vec![
            "ptz",
            "--serial",
            "S",
            "--command",
            "UP",
            "--action",
            "START",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
            .args(["--token-file", missing])
            .args(&args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("token file not found"));
    }
}

#[test]
fn ptz_requires_serial_command_and_action() {
    let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
        .args(["ptz", "--serial", "S"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
