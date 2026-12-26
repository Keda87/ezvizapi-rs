use std::process::Command;

fn run(args: &[&str]) -> (bool, i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_ezvizapi"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.success(),
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn stream_commands_need_a_token_file() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    let missing = missing.to_str().unwrap();
    let out = dir.path().join("out.ps");
    for args in [
        vec!["stream", "serve", "--serial", "S"],
        vec!["stream", "serve", "--serial", "S", "--decrypt-video"],
        vec![
            "stream",
            "dump",
            "--serial",
            "S",
            "--out",
            out.to_str().unwrap(),
        ],
    ] {
        let mut full = vec!["--token-file", missing];
        full.extend(args);
        let (ok, _, stderr) = run(&full);
        assert!(!ok);
        assert!(stderr.contains("token file not found"), "{stderr}");
    }
    assert!(!out.exists());
}

#[test]
fn stream_commands_validate_their_arguments() {
    for args in [
        &["stream"][..],
        &["stream", "serve"],
        &["stream", "serve", "--serial", "S", "--channel", "999"],
        &["stream", "dump", "--serial", "S"],
        &["stream", "serve", "--serial", "S", "--sms-code", "123456"],
        &["stream", "serve", "--serial", "S", "--raw"],
        &[
            "stream",
            "dump",
            "--serial",
            "S",
            "--out",
            "x",
            "--raw",
            "--decrypt-video",
        ],
        &[
            "stream",
            "dump",
            "--serial",
            "S",
            "--out",
            "x",
            "--seconds",
            "-1",
        ],
        &[
            "stream",
            "dump",
            "--serial",
            "S",
            "--out",
            "x",
            "--seconds",
            "0",
        ],
    ] {
        let (ok, code, stderr) = run(args);
        assert!(!ok && code == 2, "{args:?}: {stderr}");
    }
}
