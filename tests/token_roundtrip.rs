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

#[test]
fn invalid_token_error_names_the_file_without_quoting_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    // JSON encoded twice: serde's own message would quote the whole string.
    fs::write(&path, r#""{\"session_id\":\"super-secret-session\"}""#).unwrap();

    let err = load_token(&path).unwrap_err();
    assert!(matches!(err, Error::InvalidToken { .. }));
    for message in [err.to_string(), format!("{err:?}")] {
        assert!(message.contains("token.json"), "{message}");
        assert!(!message.contains("super-secret"), "{message}");
    }
}

#[test]
fn debug_output_redacts_secrets() {
    let mut token = Token::new_empty();
    token.session_id = Some("super-secret-session".into());
    token.rf_session_id = Some("super-secret-refresh".into());
    token
        .extra
        .insert("push_register_json".into(), json!("super-secret-extra"));

    assert!(!format!("{token:?}").contains("super-secret"));
}

#[cfg(unix)]
#[test]
fn save_never_writes_new_secrets_into_the_existing_file() {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.json");
    fs::write(&path, "old").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    // Another process that opened the file while it was world-readable. A
    // truncate-and-rewrite would show it the new secrets, or a partial file.
    let mut old_handle = fs::File::open(&path).unwrap();

    let mut token = Token::new_empty();
    token.session_id = Some("super-secret-session".into());
    save_token(&path, &token).unwrap();

    let mut seen = String::new();
    old_handle.read_to_string(&mut seen).unwrap();
    assert_eq!(seen, "old");
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(load_token(&path).unwrap(), token);
}
