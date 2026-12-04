use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const PASSWORD: &str = "integration-test-passphrase";

fn temp_dir() -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    std::env::temp_dir().join(format!("qsa-cli-{}-{nonce}", std::process::id()))
}

fn run_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_qsa"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_keygen_signed_lock_unlock_and_reject_untrusted_sender() {
    let dir = temp_dir();
    let keys = dir.join("keys");
    fs::create_dir_all(&dir).unwrap();
    let generated = run_with_stdin(
        &["keygen", "--out-dir", keys.to_str().unwrap(), "--passphrase-stdin"],
        format!("{PASSWORD}\n{PASSWORD}\n").as_bytes(),
    );
    assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));

    let input = dir.join("message.txt");
    let encrypted = dir.join("message.qsa");
    let output = dir.join("message.restored");
    let payload = b"CLI end-to-end authenticated encryption test";
    fs::write(&input, payload).unwrap();

    let lock = run_with_stdin(&[
        "lock", input.to_str().unwrap(),
        "--recipient-public-key", keys.join("mlkem1024-public.bin").to_str().unwrap(),
        "--signing-key", keys.join("mldsa65-secret.enc").to_str().unwrap(),
        "--sender-public-key", keys.join("mldsa65-public.bin").to_str().unwrap(),
        "--output", encrypted.to_str().unwrap(), "--passphrase-stdin",
    ], format!("{PASSWORD}\n").as_bytes());
    assert!(lock.status.success(), "{}", String::from_utf8_lossy(&lock.stderr));

    let unlock = run_with_stdin(&[
        "unlock", encrypted.to_str().unwrap(),
        "--private-key", keys.join("mlkem1024-secret.enc").to_str().unwrap(),
        "--sender-public-key", keys.join("mldsa65-public.bin").to_str().unwrap(),
        "--output", output.to_str().unwrap(), "--passphrase-stdin",
    ], format!("{PASSWORD}\n").as_bytes());
    assert!(unlock.status.success(), "{}", String::from_utf8_lossy(&unlock.stderr));
    assert_eq!(fs::read(&output).unwrap(), payload);

    let forged_output = dir.join("must-not-be-created");
    let untrusted = run_with_stdin(&[
        "unlock", encrypted.to_str().unwrap(),
        "--private-key", keys.join("mlkem1024-secret.enc").to_str().unwrap(),
        "--sender-public-key", keys.join("mlkem1024-public.bin").to_str().unwrap(),
        "--output", forged_output.to_str().unwrap(), "--passphrase-stdin",
    ], format!("{PASSWORD}\n").as_bytes());
    assert!(!untrusted.status.success());
    assert!(!forged_output.exists());
    fs::remove_dir_all(dir).unwrap();
}
