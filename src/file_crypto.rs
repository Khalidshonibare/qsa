use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{Ciphertext, PublicKey, SecretKey, SharedSecret};
use pqcrypto_traits::sign::{DetachedSignature, PublicKey as SignPublicKey, SecretKey as SignSecretKey};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io;
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"QSAF";
/// Version 2 adds a mandatory ML-DSA-65 sender signature. Version 1 is rejected.
const VERSION: u8 = 2;
const KEM_CIPHERTEXT_LEN: usize = 1568;
const MLDSA65_SIGNATURE_LEN: usize = 3309;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 1 + KEM_CIPHERTEXT_LEN + NONCE_LEN;
const TAG_LEN: usize = 16;
const SIGNING_DOMAIN: &[u8] = b"QSAF v2 sender signature\0";

/// QSAF v2 layout: magic | version | ML-KEM-1024 ciphertext | nonce |
/// ChaCha20-Poly1305 ciphertext+tag | ML-DSA-65 detached signature.
/// The signature covers all preceding bytes and uses a domain-separation prefix.
pub fn encrypt_file(
    plaintext: &[u8],
    recipient_public_key: &[u8],
    sender_secret_key: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let public_key = mlkem1024::PublicKey::from_bytes(recipient_public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key"))?;
    let signing_key = mldsa65::SecretKey::from_bytes(sender_secret_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 signing key"))?;
    let (shared_secret, kem_ciphertext) = mlkem1024::encapsulate(&public_key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut encoded = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN + MLDSA65_SIGNATURE_LEN);
    encoded.extend_from_slice(MAGIC);
    encoded.push(VERSION);
    encoded.extend_from_slice(Ciphertext::as_bytes(&kem_ciphertext));
    encoded.extend_from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(SharedSecret::as_bytes(&shared_secret))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM shared secret length"))?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &encoded })
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "file encryption failed"))?;
    encoded.extend_from_slice(&encrypted);

    let mut signed_message = Vec::with_capacity(SIGNING_DOMAIN.len() + encoded.len());
    signed_message.extend_from_slice(SIGNING_DOMAIN);
    signed_message.extend_from_slice(&encoded);
    let signature = mldsa65::detached_sign(&signed_message, &signing_key);
    let signature_bytes = DetachedSignature::as_bytes(&signature);
    if signature_bytes.len() != MLDSA65_SIGNATURE_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected ML-DSA-65 signature length").into());
    }
    encoded.extend_from_slice(signature_bytes);
    Ok(encoded)
}

/// Verify sender identity against the caller-supplied trusted public key before
/// decapsulation/decryption. Authenticated plaintext is returned in zeroizing memory.
pub fn decrypt_file(
    encoded: &[u8],
    recipient_secret_key: &[u8],
    trusted_sender_public_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    if encoded.len() < HEADER_LEN + TAG_LEN + MLDSA65_SIGNATURE_LEN
        || &encoded[..4] != MAGIC
        || encoded[4] != VERSION
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid or unsupported QSA file").into());
    }
    let sender_public_key = mldsa65::PublicKey::from_bytes(trusted_sender_public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid trusted ML-DSA-65 public key"))?;
    let signed_len = encoded.len() - MLDSA65_SIGNATURE_LEN;
    let signature = mldsa65::DetachedSignature::from_bytes(&encoded[signed_len..])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 signature"))?;
    let mut signed_message = Vec::with_capacity(SIGNING_DOMAIN.len() + signed_len);
    signed_message.extend_from_slice(SIGNING_DOMAIN);
    signed_message.extend_from_slice(&encoded[..signed_len]);
    mldsa65::verify_detached_signature(&signature, &signed_message, &sender_public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "QSA sender signature verification failed"))?;

    let secret_key = mlkem1024::SecretKey::from_bytes(recipient_secret_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 secret key"))?;
    let kem_start = 5;
    let kem_end = kem_start + KEM_CIPHERTEXT_LEN;
    let kem_ciphertext = mlkem1024::Ciphertext::from_bytes(&encoded[kem_start..kem_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 ciphertext"))?;
    let nonce_bytes = &encoded[kem_end..HEADER_LEN];
    let header = &encoded[..HEADER_LEN];
    let ciphertext = &encoded[HEADER_LEN..signed_len];
    let shared_secret = mlkem1024::decapsulate(&kem_ciphertext, &secret_key);
    let cipher = ChaCha20Poly1305::new_from_slice(SharedSecret::as_bytes(&shared_secret))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM shared secret length"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ciphertext, aad: header })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "QSA file authentication failed"))?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::{decrypt_file, encrypt_file, MAGIC, VERSION};
    use pqcrypto_mldsa::mldsa65;
    use pqcrypto_mlkem::mlkem1024;
    use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
    use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};

    #[test]
    fn signed_container_round_trips_and_rejects_tampering_or_untrusted_signer() {
        let (recipient_public, recipient_secret) = mlkem1024::keypair();
        let (sender_public, sender_secret) = mldsa65::keypair();
        let payload = b"QSAF authenticated payload";
        let encoded = encrypt_file(payload, KemPublicKey::as_bytes(&recipient_public), SignSecretKey::as_bytes(&sender_secret)).unwrap();
        assert_eq!(&*decrypt_file(&encoded, KemSecretKey::as_bytes(&recipient_secret), SignPublicKey::as_bytes(&sender_public)).unwrap(), payload);

        let mut tampered = encoded.clone();
        tampered[10] ^= 1;
        assert!(decrypt_file(&tampered, KemSecretKey::as_bytes(&recipient_secret), SignPublicKey::as_bytes(&sender_public)).is_err());

        let (other_sender_public, _) = mldsa65::keypair();
        assert!(decrypt_file(&encoded, KemSecretKey::as_bytes(&recipient_secret), SignPublicKey::as_bytes(&other_sender_public)).is_err());
        assert!(decrypt_file(b"QSAF", KemSecretKey::as_bytes(&recipient_secret), SignPublicKey::as_bytes(&sender_public)).is_err());
        assert_eq!(&encoded[..4], MAGIC);
        assert_eq!(encoded[4], VERSION);
    }
}
