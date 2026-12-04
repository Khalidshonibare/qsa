use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QSAF";
const VERSION: u8 = 1;
const KEM_CIPHERTEXT_LEN: usize = 1568;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 1 + KEM_CIPHERTEXT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;

/// QSAF v1 layout: magic | version | ML-KEM-1024 ciphertext | nonce | AEAD ciphertext+tag.
pub fn encrypt_file(plaintext: &[u8], recipient_public_key: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let public_key = mlkem1024::PublicKey::from_bytes(recipient_public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key"))?;
    let (shared_secret, kem_ciphertext) = mlkem1024::encapsulate(&public_key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(Ciphertext::as_bytes(&kem_ciphertext));
    header.extend_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(SharedSecret::as_bytes(&shared_secret))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM shared secret length"))?;
    let encrypted = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload { msg: plaintext, aad: &header },
    ).map_err(|_| io::Error::new(io::ErrorKind::Other, "file encryption failed"))?;
    header.extend_from_slice(&encrypted);
    Ok(header)
}

/// Authenticate the container before returning plaintext in zeroizing memory.
pub fn decrypt_file(encoded: &[u8], recipient_secret_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    if encoded.len() < HEADER_LEN + TAG_LEN || &encoded[..4] != MAGIC || encoded[4] != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid or unsupported QSA file").into());
    }
    let secret_key = mlkem1024::SecretKey::from_bytes(recipient_secret_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 secret key"))?;
    let kem_start = 5;
    let kem_end = kem_start + KEM_CIPHERTEXT_LEN;
    let kem_ciphertext = mlkem1024::Ciphertext::from_bytes(&encoded[kem_start..kem_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 ciphertext"))?;
    let nonce_bytes = &encoded[kem_end..HEADER_LEN];
    let header = &encoded[..HEADER_LEN];
    let ciphertext = &encoded[HEADER_LEN..];
    let shared_secret = mlkem1024::decapsulate(&kem_ciphertext, &secret_key);
    let cipher = ChaCha20Poly1305::new_from_slice(SharedSecret::as_bytes(&shared_secret))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM shared secret length"))?;
    let plaintext = cipher.decrypt(
        Nonce::from_slice(nonce_bytes),
        Payload { msg: ciphertext, aad: header },
    ).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "QSA file authentication failed"))?;
    Ok(Zeroizing::new(plaintext))
}
