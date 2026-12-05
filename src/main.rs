mod file_crypto;
#[allow(dead_code)]
mod key_fusion;
mod key_store;
mod safe_io;
mod update;

use clap::{Parser, Subcommand};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};
use std::error::Error;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "qsa", version, about = "QSA file-encryption prototype")]
struct Cli { #[command(subcommand)] command: Commands }

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate ML-KEM-1024 and ML-DSA-65 key pairs
    Keygen { #[arg(long, default_value = "qsa-keys")] out_dir: PathBuf, #[arg(long)] passphrase_stdin: bool },
    /// Decrypt and validate the keys in a key directory
    KeyCheck { #[arg(long, default_value = "qsa-keys")] key_dir: PathBuf, #[arg(long)] passphrase_stdin: bool },
    /// Encrypt and sign a bounded-size file for a recipient
    Lock {
        input: PathBuf,
        #[arg(long)] recipient_public_key: PathBuf,
        /// Encrypted ML-DSA-65 secret-key file
        #[arg(long)] signing_key: PathBuf,
        /// Sender's ML-DSA-65 public key; paired key is checked before use
        #[arg(long)] sender_public_key: PathBuf,
        #[arg(short, long)] output: Option<PathBuf>,
        #[arg(long)] passphrase_stdin: bool,
    },
    /// Verify sender and decrypt a bounded-size QSAF v2 file
    Unlock {
        input: PathBuf,
        #[arg(long)] private_key: PathBuf,
        /// Trusted sender ML-DSA-65 public key to verify against
        #[arg(long)] sender_public_key: PathBuf,
        #[arg(short, long)] output: Option<PathBuf>,
        #[arg(long)] passphrase_stdin: bool,
    },
    /// Verify a detached ML-DSA-65 signature over an update manifest (does not install updates)
    UpdateVerify {
        manifest: PathBuf,
        #[arg(long)] signature: PathBuf,
        #[arg(long)] trusted_public_key: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Keygen { out_dir, passphrase_stdin } => generate_keys(&out_dir, passphrase_stdin),
        Commands::KeyCheck { key_dir, passphrase_stdin } => check_keys(&key_dir, passphrase_stdin),
        Commands::Lock { input, recipient_public_key, signing_key, sender_public_key, output, passphrase_stdin } =>
            lock_file(&input, &recipient_public_key, &signing_key, &sender_public_key, output.as_deref(), passphrase_stdin),
        Commands::Unlock { input, private_key, sender_public_key, output, passphrase_stdin } =>
            unlock_file(&input, &private_key, &sender_public_key, output.as_deref(), passphrase_stdin),
        Commands::UpdateVerify { manifest, signature, trusted_public_key } => verify_update(&manifest, &signature, &trusted_public_key),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Avoid exposing filesystem paths, key material, or low-level crypto errors in logs.
        Err(_) => { eprintln!("qsa: operation failed; check the inputs, permissions, and trusted keys"); ExitCode::FAILURE }
    }
}

fn generate_keys(out_dir: &Path, passphrase_stdin: bool) -> Result<(), Box<dyn Error>> {
    let password = prompt_new_password(passphrase_stdin)?;
    key_store::create_private_directory(out_dir)?;
    let (kem_public, kem_secret) = mlkem1024::keypair();
    let (sign_public, sign_secret) = mldsa65::keypair();
    let encrypted_kem_secret = key_store::encrypt_secret(KemSecretKey::as_bytes(&kem_secret), password.as_bytes())?;
    let encrypted_sign_secret = key_store::encrypt_secret(SignSecretKey::as_bytes(&sign_secret), password.as_bytes())?;
    key_store::write_key(&out_dir.join("mlkem1024-public.bin"), KemPublicKey::as_bytes(&kem_public), false)?;
    key_store::write_key(&out_dir.join("mlkem1024-secret.enc"), &encrypted_kem_secret, true)?;
    key_store::write_key(&out_dir.join("mldsa65-public.bin"), SignPublicKey::as_bytes(&sign_public), false)?;
    key_store::write_key(&out_dir.join("mldsa65-secret.enc"), &encrypted_sign_secret, true)?;
    println!("Generated ML-KEM-1024 and ML-DSA-65 key pairs in {}", out_dir.display());
    println!("Private keys are encrypted with your passphrase. Keep it safe; QSA cannot recover it.");
    Ok(())
}

fn check_keys(key_dir: &Path, passphrase_stdin: bool) -> Result<(), Box<dyn Error>> {
    let password = prompt_existing_password(passphrase_stdin)?;
    let kem_secret = key_store::load_secret(&key_dir.join("mlkem1024-secret.enc"), password.as_bytes())?;
    let sign_secret = key_store::load_secret(&key_dir.join("mldsa65-secret.enc"), password.as_bytes())?;
    let kem_public = safe_io::read_bounded(&key_dir.join("mlkem1024-public.bin"), safe_io::MAX_KEY_FILE_BYTES)?;
    let sign_public = safe_io::read_bounded(&key_dir.join("mldsa65-public.bin"), safe_io::MAX_KEY_FILE_BYTES)?;
    validate_key_pairs(&kem_public, &kem_secret, &sign_public, &sign_secret)?;
    println!("Key files decrypted, parsed, and public/private pairs correspond.");
    Ok(())
}

fn lock_file(input: &Path, recipient_public_key: &Path, signing_key_path: &Path, sender_public_key_path: &Path, output: Option<&Path>, passphrase_stdin: bool) -> Result<(), Box<dyn Error>> {
    let password = prompt_existing_password(passphrase_stdin)?;
    let signing_key = key_store::load_secret(signing_key_path, password.as_bytes())?;
    let sender_public_key = safe_io::read_bounded(sender_public_key_path, safe_io::MAX_KEY_FILE_BYTES)?;
    validate_signing_pair(&sender_public_key, &signing_key)?;
    let plaintext = safe_io::read_bounded(input, safe_io::MAX_INPUT_BYTES)?;
    let recipient_public_key = safe_io::read_bounded(recipient_public_key, safe_io::MAX_KEY_FILE_BYTES)?;
    let encrypted = file_crypto::encrypt_file(&plaintext, &recipient_public_key, &signing_key)?;
    let output_path = output.map(Path::to_path_buf).unwrap_or_else(|| append_suffix(input, "qsa"));
    key_store::write_key(&output_path, &encrypted, false)?;
    println!("Encrypted and signed {} to {}", input.display(), output_path.display());
    Ok(())
}

fn unlock_file(input: &Path, private_key_path: &Path, sender_public_key_path: &Path, output: Option<&Path>, passphrase_stdin: bool) -> Result<(), Box<dyn Error>> {
    let password = prompt_existing_password(passphrase_stdin)?;
    let secret_key = key_store::load_secret(private_key_path, password.as_bytes())?;
    let sender_public_key = safe_io::read_bounded(sender_public_key_path, safe_io::MAX_KEY_FILE_BYTES)?;
    let encoded = safe_io::read_bounded(input, safe_io::MAX_INPUT_BYTES)?;
    let plaintext = file_crypto::decrypt_file(&encoded, &secret_key, &sender_public_key)?;
    let output_path = output.map(Path::to_path_buf).unwrap_or_else(|| append_suffix(input, "unlocked"));
    key_store::write_key(&output_path, &plaintext, true)?;
    println!("Verified sender and decrypted {} to {}", input.display(), output_path.display());
    Ok(())
}

fn verify_update(manifest_path: &Path, signature_path: &Path, trusted_key_path: &Path) -> Result<(), Box<dyn Error>> {
    let manifest = safe_io::read_bounded(manifest_path, safe_io::MAX_UPDATE_MANIFEST_BYTES)?;
    let signature = safe_io::read_bounded(signature_path, update::MLDSA65_SIGNATURE_LEN)?;
    let trusted_key = safe_io::read_bounded(trusted_key_path, safe_io::MAX_KEY_FILE_BYTES)?;
    update::verify_signed_manifest(&manifest, &signature, &trusted_key)?;
    println!("Update manifest signature verified. No update was installed.");
    Ok(())
}

fn validate_signing_pair(public_bytes: &[u8], secret_bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let public = mldsa65::PublicKey::from_bytes(public_bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 public key"))?;
    let secret = mldsa65::SecretKey::from_bytes(secret_bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 secret key"))?;
    const MESSAGE: &[u8] = b"QSA sender-key correspondence check v1";
    let signature = mldsa65::detached_sign(MESSAGE, &secret);
    mldsa65::verify_detached_signature(&signature, MESSAGE, &public).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sender signing key does not match sender public key"))?;
    Ok(())
}

fn validate_key_pairs(kem_public_bytes: &[u8], kem_secret_bytes: &[u8], sign_public_bytes: &[u8], sign_secret_bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let kem_public = mlkem1024::PublicKey::from_bytes(kem_public_bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key"))?;
    let kem_secret = mlkem1024::SecretKey::from_bytes(kem_secret_bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 secret key"))?;
    validate_signing_pair(sign_public_bytes, sign_secret_bytes)?;
    let (encapsulated_shared_secret, ciphertext) = mlkem1024::encapsulate(&kem_public);
    let decapsulated_shared_secret = mlkem1024::decapsulate(&ciphertext, &kem_secret);
    if pqcrypto_traits::kem::SharedSecret::as_bytes(&encapsulated_shared_secret) != pqcrypto_traits::kem::SharedSecret::as_bytes(&decapsulated_shared_secret) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-1024 public and secret keys do not correspond").into());
    }
    Ok(())
}

fn read_passphrase(prompt: &str, from_stdin: bool) -> Result<Zeroizing<String>, Box<dyn Error>> {
    if from_stdin {
        let mut value = String::new();
        io::stdin().lock().read_line(&mut value)?;
        while value.ends_with(['\n', '\r']) { value.pop(); }
        if value.is_empty() { return Err("passphrase read from stdin was empty".into()); }
        Ok(Zeroizing::new(value))
    } else { Ok(Zeroizing::new(rpassword::prompt_password(prompt)?)) }
}

fn prompt_existing_password(from_stdin: bool) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let password = read_passphrase("Key-storage passphrase: ", from_stdin)?;
    if password.as_bytes().len() < 12 { return Err("passphrase must be at least 12 bytes long".into()); }
    Ok(password)
}

fn prompt_new_password(from_stdin: bool) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let password = read_passphrase("Create a key-storage passphrase: ", from_stdin)?;
    if password.as_bytes().len() < 12 { return Err("passphrase must be at least 12 bytes long".into()); }
    let confirmation = read_passphrase("Confirm passphrase: ", from_stdin)?;
    if *password != *confirmation { return Err("passphrases do not match".into()); }
    Ok(password)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{suffix}"));
    path.parent().unwrap_or_else(|| Path::new(".")).join(name)
}

#[cfg(test)]
mod tests {
    use super::{validate_key_pairs, validate_signing_pair};
    use pqcrypto_mldsa::mldsa65;
    use pqcrypto_mlkem::mlkem1024;
    use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
    use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};

    #[test]
    fn matching_and_mismatched_key_pairs_are_checked() {
        let (kem_public, kem_secret) = mlkem1024::keypair();
        let (sign_public, sign_secret) = mldsa65::keypair();
        assert!(validate_key_pairs(KemPublicKey::as_bytes(&kem_public), KemSecretKey::as_bytes(&kem_secret), SignPublicKey::as_bytes(&sign_public), SignSecretKey::as_bytes(&sign_secret)).is_ok());
        let (other_kem_public, _) = mlkem1024::keypair();
        assert!(validate_key_pairs(KemPublicKey::as_bytes(&other_kem_public), KemSecretKey::as_bytes(&kem_secret), SignPublicKey::as_bytes(&sign_public), SignSecretKey::as_bytes(&sign_secret)).is_err());
        let (other_sign_public, _) = mldsa65::keypair();
        assert!(validate_signing_pair(SignPublicKey::as_bytes(&other_sign_public), SignSecretKey::as_bytes(&sign_secret)).is_err());
    }
}
