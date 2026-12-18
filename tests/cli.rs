use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use age::secrecy::SecretString;

static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);
const PASSWORD: &str = "test password";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is before UNIX epoch")
            .as_nanos();
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ml-dsa-cli-test-{}-{nonce}-{id}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create test directory");
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PROGRAM: &str = env!("CARGO_BIN_EXE_ml-dsa-87-cli");

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn run_with_password(args: &[&str], responses: &[u8]) -> std::process::Output {
    let command = std::iter::once(PROGRAM)
        .chain(args.iter().copied())
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ");
    let mut child = Command::new("script")
        .args(["-qefc", &command, "/dev/null"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start pseudo-terminal");
    child
        .stdin
        .take()
        .expect("pseudo-terminal stdin")
        .write_all(responses)
        .expect("write password responses");
    child.wait_with_output().expect("wait for CLI command")
}

fn command_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn generate_sign_and_verify_round_trip() {
    let dir = TestDir::new();
    let secret = dir.0.join("secret.seed");
    let public = dir.0.join("public.key");
    let message = dir.0.join("message.bin");
    let signature = dir.0.join("message.bin.sig");

    let generated = run_with_password(
        &[
            "generate-keypair",
            "--secret",
            secret.to_str().unwrap(),
            "--public",
            public.to_str().unwrap(),
        ],
        b"test password\ntest password\n",
    );
    assert!(generated.status.success(), "{}", command_output(&generated));
    assert!(fs::metadata(&secret).unwrap().len() > 32);
    assert!(fs::metadata(&public).unwrap().len() > 0);

    fs::write(&message, b"binary-safe message\0with bytes\n").unwrap();
    let signed = run_with_password(
        &[
            "sign",
            "--secret",
            secret.to_str().unwrap(),
            "--message",
            message.to_str().unwrap(),
        ],
        b"test password\n",
    );
    assert!(signed.status.success(), "{}", command_output(&signed));
    assert!(fs::metadata(&signature).unwrap().len() > 0);

    let verified = Command::new(PROGRAM)
        .args([
            "verify",
            "--public",
            public.to_str().unwrap(),
            "--message",
            message.to_str().unwrap(),
        ])
        .output()
        .expect("verify signature");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("Signature is valid."));

    fs::write(&message, b"altered message").unwrap();
    let rejected = Command::new(PROGRAM)
        .args([
            "verify",
            "--public",
            public.to_str().unwrap(),
            "--message",
            message.to_str().unwrap(),
            "--signature",
            signature.to_str().unwrap(),
        ])
        .output()
        .expect("verify altered message");
    assert!(!rejected.status.success());
}

#[test]
fn sign_rejects_encrypted_seed_with_wrong_length() {
    let dir = TestDir::new();
    let secret = dir.0.join("short.seed");
    let message = dir.0.join("message.txt");
    let encryptor = age::Encryptor::with_user_passphrase(SecretString::from(PASSWORD));
    let mut writer = encryptor.wrap_output(Vec::new()).unwrap();
    writer.write_all(b"too short").unwrap();
    fs::write(&secret, writer.finish().unwrap()).unwrap();
    fs::write(&message, b"message").unwrap();

    let output = run_with_password(
        &[
            "sign",
            "--secret",
            secret.to_str().unwrap(),
            "--message",
            message.to_str().unwrap(),
        ],
        b"test password\n",
    );

    assert!(!output.status.success());
    assert!(command_output(&output).contains("exactly 32 bytes"));
}
