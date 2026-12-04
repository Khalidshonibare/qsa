use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QSAK";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + SALT_LEN + NONCE_LEN;
const MIN_PASSWORD_BYTES: usize = 12;

#[derive(Debug)]
pub struct KeyStoreError(String);

impl std::fmt::Display for KeyStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for KeyStoreError {}

impl From<argon2::Error> for KeyStoreError {
    fn from(error: argon2::Error) -> Self {
        Self(format!("Argon2 key derivation failed: {error}"))
    }
}

impl From<chacha20poly1305::Error> for KeyStoreError {
    fn from(error: chacha20poly1305::Error) -> Self {
        Self(format!("ChaCha20-Poly1305 operation failed: {error}"))
    }
}

impl From<crypto_common::InvalidLength> for KeyStoreError {
    fn from(error: crypto_common::InvalidLength) -> Self {
        Self(format!("invalid key length: {error}"))
    }
}

/// Encrypt a secret key using Argon2id and ChaCha20-Poly1305.
/// The format is QSAK | version | salt | nonce | ciphertext+tag.
pub fn encrypt_secret(secret: &[u8], password: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    if password.len() < MIN_PASSWORD_BYTES {
        return Err(KeyStoreError(format!(
            "password must be at least {MIN_PASSWORD_BYTES} bytes long"
        )));
    }

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::default().hash_password_into(password, &salt, &mut *key)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let ciphertext = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload { msg: secret, aad: &header },
    )?;

    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Decrypt and authenticate an encrypted secret-key file.
pub fn decrypt_secret(encoded: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    if password.len() < MIN_PASSWORD_BYTES {
        return Err(KeyStoreError("password is too short".into()));
    }
    if encoded.len() < HEADER_LEN + 16 || &encoded[..4] != MAGIC || encoded[4] != VERSION {
        return Err(KeyStoreError("invalid or unsupported encrypted key file".into()));
    }

    let salt = &encoded[5..5 + SALT_LEN];
    let nonce_start = 5 + SALT_LEN;
    let nonce_bytes = &encoded[nonce_start..nonce_start + NONCE_LEN];
    let header = &encoded[..HEADER_LEN];
    let ciphertext = &encoded[HEADER_LEN..];

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::default().hash_password_into(password, salt, &mut *key)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let plaintext = cipher.decrypt(
        Nonce::from_slice(nonce_bytes),
        Payload { msg: ciphertext, aad: header },
    )?;
    Ok(Zeroizing::new(plaintext))
}

/// Read an encrypted secret-key container and decrypt it into zeroizing memory.
pub fn load_secret(path: &Path, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    let encoded = fs::read(path)?;
    Ok(decrypt_secret(&encoded, password)?)
}

pub fn write_key(path: &Path, contents: &[u8], private: bool) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    configure_file_permissions(&mut options, private);

    let mut file: File = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub fn set_private_directory_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn configure_file_permissions(options: &mut OpenOptions, private: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    {
        let _ = (options, private);
    }
}

#[cfg(test)]
mod tests {
    use super::{decrypt_secret, encrypt_secret, load_secret, write_key};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_PASSWORD: &[u8] = b"a-long-test-password";

    fn temp_file() -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("qsa-key-load-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn encrypts_and_decrypts_secret() {
        let secret = b"test private key material";
        let encrypted = encrypt_secret(secret, TEST_PASSWORD).unwrap();
        assert_ne!(encrypted, secret);
        assert_eq!(&*decrypt_secret(&encrypted, TEST_PASSWORD).unwrap(), secret);
    }

    #[test]
    fn load_secret_reads_and_decrypts_file() {
        let path = temp_file();
        let encoded = encrypt_secret(b"private bytes", TEST_PASSWORD).unwrap();
        write_key(&path, &encoded, true).unwrap();
        assert_eq!(&*load_secret(&path, TEST_PASSWORD).unwrap(), b"private bytes");
        assert!(load_secret(&path, b"incorrect-long-password").is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_wrong_password_and_tampering() {
        let encrypted = encrypt_secret(b"secret", TEST_PASSWORD).unwrap();
        assert!(decrypt_secret(&encrypted, b"a-different-password").is_err());
        let mut tampered = encrypted;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decrypt_secret(&tampered, TEST_PASSWORD).is_err());
    }

    #[test]
    fn rejects_short_password_and_invalid_format() {
        assert!(encrypt_secret(b"secret", b"short").is_err());
        assert!(decrypt_secret(b"not a key file", TEST_PASSWORD).is_err());
    }
}
