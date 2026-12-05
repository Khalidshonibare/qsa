use argon2::{Algorithm, Argon2, Params, Version};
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
const ARGON2_MEMORY_KIB: u32 = 19 * 1024;
const ARGON2_ITERATIONS: u32 = 2;
const ARGON2_LANES: u32 = 1;

#[derive(Debug)]
pub struct KeyStoreError(&'static str);

impl std::fmt::Display for KeyStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { formatter.write_str(self.0) }
}
impl std::error::Error for KeyStoreError {}
impl From<argon2::Error> for KeyStoreError {
    fn from(_: argon2::Error) -> Self { Self("key derivation failed") }
}
impl From<chacha20poly1305::Error> for KeyStoreError {
    fn from(_: chacha20poly1305::Error) -> Self { Self("encrypted key operation failed") }
}
impl From<crypto_common::InvalidLength> for KeyStoreError {
    fn from(_: crypto_common::InvalidLength) -> Self { Self("invalid cryptographic key length") }
}

fn derive_key(password: &[u8], salt: &[u8], key: &mut [u8; KEY_LEN]) -> Result<(), KeyStoreError> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES, Some(KEY_LEN))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password, salt, key)?;
    Ok(())
}

/// QSAK v1 format: magic | version | 16-byte salt | 12-byte nonce | encrypted key + tag.
/// Argon2id v=19 parameters: m=19456 KiB, t=2, p=1, output=32 bytes.
pub fn encrypt_secret(secret: &[u8], password: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    if password.len() < MIN_PASSWORD_BYTES { return Err(KeyStoreError("password is too short")); }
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
    derive_key(password, &salt, &mut key)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: secret, aad: &header })?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

pub fn decrypt_secret(encoded: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    if password.len() < MIN_PASSWORD_BYTES { return Err(KeyStoreError("password is too short")); }
    if encoded.len() < HEADER_LEN + 16 || encoded.len() > crate::safe_io::MAX_KEY_FILE_BYTES || &encoded[..4] != MAGIC || encoded[4] != VERSION {
        return Err(KeyStoreError("invalid or unsupported encrypted key file"));
    }
    let salt = &encoded[5..5 + SALT_LEN];
    let nonce_start = 5 + SALT_LEN;
    let nonce_bytes = &encoded[nonce_start..nonce_start + NONCE_LEN];
    let header = &encoded[..HEADER_LEN];
    let ciphertext = &encoded[HEADER_LEN..];
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    derive_key(password, salt, &mut key)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)?;
    let plaintext = cipher.decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ciphertext, aad: header })?;
    Ok(Zeroizing::new(plaintext))
}

/// Require key containers to be regular files and, on Unix, inaccessible to
/// group/other users before decrypting them.
pub fn check_private_file_permissions(path: &Path) -> std::io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "private key must be a regular, non-symlink file"));
    }
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "private key permissions are too broad"));
        }
    }
    Ok(())
}

pub fn load_secret(path: &Path, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    check_private_file_permissions(path)?;
    let encoded = crate::safe_io::read_bounded(path, crate::safe_io::MAX_KEY_FILE_BYTES)?;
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

pub fn create_private_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)] {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    set_private_directory_permissions(path)
}

pub fn set_private_directory_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(path, fs::Permissions::from_mode(0o700)) }
    #[cfg(not(unix))] { let _ = path; Ok(()) }
}

fn configure_file_permissions(options: &mut OpenOptions, private: bool) {
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(if private { 0o600 } else { 0o644 }); }
    #[cfg(not(unix))] { let _ = (options, private); }
}

#[cfg(test)]
mod tests {
    use super::{decrypt_secret, encrypt_secret, ARGON2_ITERATIONS, ARGON2_LANES, ARGON2_MEMORY_KIB};
    #[test]
    fn pinned_kdf_and_authenticated_round_trip() {
        assert_eq!((ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES), (19456, 2, 1));
        let password = b"a-long-test-password";
        let encoded = encrypt_secret(b"private bytes", password).unwrap();
        assert_eq!(&*decrypt_secret(&encoded, password).unwrap(), b"private bytes");
        assert!(decrypt_secret(&encoded, b"incorrect-long-password").is_err());
        let mut changed = encoded;
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(decrypt_secret(&changed, password).is_err());
    }
}
