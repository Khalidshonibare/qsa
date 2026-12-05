use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use std::io;
use zeroize::Zeroizing;

const SIGNING_DOMAIN: &[u8] = b"QSA signed update manifest v1\0";
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Verify an update manifest against an explicitly trusted ML-DSA-65 key.
/// This verifies metadata only; it does not download, install, or execute updates.
pub fn verify_signed_manifest(
    manifest: &[u8],
    signature_bytes: &[u8],
    trusted_public_key_bytes: &[u8],
) -> Result<(), io::Error> {
    if manifest.is_empty() || manifest.len() > crate::safe_io::MAX_UPDATE_MANIFEST_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid update manifest size"));
    }
    if signature_bytes.len() != MLDSA65_SIGNATURE_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid update signature size"));
    }

    let public_key = mldsa65::PublicKey::from_bytes(trusted_public_key_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid trusted update-signing key"))?;
    let signature = mldsa65::DetachedSignature::from_bytes(signature_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid update signature"))?;

    let mut message = Zeroizing::new(Vec::with_capacity(SIGNING_DOMAIN.len() + manifest.len()));
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(manifest);
    mldsa65::verify_detached_signature(&signature, &message, &public_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "update manifest signature verification failed"))
}

#[cfg(test)]
mod tests {
    use super::{verify_signed_manifest, MLDSA65_SIGNATURE_LEN, SIGNING_DOMAIN};
    use pqcrypto_mldsa::mldsa65;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

    #[test]
    fn signed_manifest_is_verified_and_tampering_is_rejected() {
        let (public, secret) = mldsa65::keypair();
        let manifest = b"version=1.2.3\nchannel=stable\n";
        let mut message = Vec::from(SIGNING_DOMAIN);
        message.extend_from_slice(manifest);
        let signature = mldsa65::detached_sign(&message, &secret);
        let signature_bytes = DetachedSignature::as_bytes(&signature);
        assert_eq!(signature_bytes.len(), MLDSA65_SIGNATURE_LEN);
        assert!(verify_signed_manifest(manifest, signature_bytes, PublicKey::as_bytes(&public)).is_ok());

        let mut tampered = manifest.to_vec();
        tampered[0] ^= 1;
        assert!(verify_signed_manifest(&tampered, signature_bytes, PublicKey::as_bytes(&public)).is_err());

        let (other_public, other_secret) = mldsa65::keypair();
        let other_signature = mldsa65::detached_sign(&message, &other_secret);
        assert!(verify_signed_manifest(manifest, DetachedSignature::as_bytes(&other_signature), PublicKey::as_bytes(&public)).is_err());
        assert!(verify_signed_manifest(manifest, DetachedSignature::as_bytes(&other_signature), PublicKey::as_bytes(&other_public)).is_ok());
    }
}
