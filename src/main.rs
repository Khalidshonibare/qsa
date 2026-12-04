mod file_crypto;
mod key_store;

use clap::{Parser, Subcommand};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(name = "qsa", version, about = "QSA file-encryption prototype")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate ML-KEM-1024 and ML-DSA-65 key pairs
    Keygen {
        /// New directory for the generated keys (must not already exist)
        #[arg(long, default_value = "qsa-keys")]
        out_dir: PathBuf,
    },
    /// Decrypt and validate the keys in a key directory
    KeyCheck {
        /// Directory created by `qsa keygen`
        #[arg(long, default_value = "qsa-keys")]
        key_dir: PathBuf,
    },
    /// Encrypt a file for a recipient
    Lock {
        input: PathBuf,
        /// Recipient's raw ML-KEM-1024 public-key file
        #[arg(long)]
        recipient_public_key: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decrypt a QSA file with an encrypted ML-KEM-1024 secret-key file
    Unlock {
        input: PathBuf,
        /// Encrypted ML-KEM-1024 secret-key file (from `qsa keygen`)
        #[arg(long)]
        private_key: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Keygen { out_dir } => generate_keys(&out_dir),
        Commands::KeyCheck { key_dir } => check_keys(&key_dir),
        Commands::Lock { input, recipient_public_key, output } => {
            lock_file(&input, &recipient_public_key, output.as_deref())
        }
        Commands::Unlock { input, private_key, output } => {
            unlock_file(&input, &private_key, output.as_deref())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("qsa: {error}");
            ExitCode::FAILURE
        }
    }
}

fn generate_keys(out_dir: &Path) -> Result<(), Box<dyn Error>> {
    let password = prompt_new_password()?;
    fs::create_dir(out_dir)?;
    key_store::set_private_directory_permissions(out_dir)?;

    let (kem_public, kem_secret) = mlkem1024::keypair();
    let (sign_public, sign_secret) = mldsa65::keypair();
    let encrypted_kem_secret =
        key_store::encrypt_secret(KemSecretKey::as_bytes(&kem_secret), password.as_bytes())?;
    let encrypted_sign_secret =
        key_store::encrypt_secret(SignSecretKey::as_bytes(&sign_secret), password.as_bytes())?;

    key_store::write_key(&out_dir.join("mlkem1024-public.bin"), KemPublicKey::as_bytes(&kem_public), false)?;
    key_store::write_key(&out_dir.join("mlkem1024-secret.enc"), &encrypted_kem_secret, true)?;
    key_store::write_key(&out_dir.join("mldsa65-public.bin"), SignPublicKey::as_bytes(&sign_public), false)?;
    key_store::write_key(&out_dir.join("mldsa65-secret.enc"), &encrypted_sign_secret, true)?;

    println!("Generated ML-KEM-1024 and ML-DSA-65 key pairs in {}", out_dir.display());
    println!("Private keys are encrypted with your passphrase. Keep it safe; QSA cannot recover it.");
    Ok(())
}

fn check_keys(key_dir: &Path) -> Result<(), Box<dyn Error>> {
    let password = prompt_existing_password()?;
    let kem_secret = key_store::load_secret(&key_dir.join("mlkem1024-secret.enc"), password.as_bytes())?;
    let sign_secret = key_store::load_secret(&key_dir.join("mldsa65-secret.enc"), password.as_bytes())?;
    let kem_public = fs::read(key_dir.join("mlkem1024-public.bin"))?;
    let sign_public = fs::read(key_dir.join("mldsa65-public.bin"))?;
    validate_key_pairs(&kem_public, &kem_secret, &sign_public, &sign_secret)?;
    println!("Key files decrypted, parsed, and public/private pairs correspond.");
    Ok(())
}

fn lock_file(input: &Path, recipient_public_key: &Path, output: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let plaintext = fs::read(input)?;
    let public_key = fs::read(recipient_public_key)?;
    let encrypted = file_crypto::encrypt_file(&plaintext, &public_key)?;
    let output_path = output.map(Path::to_path_buf).unwrap_or_else(|| append_suffix(input, "qsa"));
    key_store::write_key(&output_path, &encrypted, false)?;
    println!("Encrypted {} to {}", input.display(), output_path.display());
    Ok(())
}

fn unlock_file(input: &Path, private_key: &Path, output: Option<&Path>) -> Result<(), Box<dyn Error>> {
    let password = prompt_existing_password()?;
    let secret_key = key_store::load_secret(private_key, password.as_bytes())?;
    let encoded = fs::read(input)?;
    let plaintext = file_crypto::decrypt_file(&encoded, &secret_key)?;
    let output_path = output.map(Path::to_path_buf).unwrap_or_else(|| append_suffix(input, "unlocked"));
    key_store::write_key(&output_path, &plaintext, true)?;
    println!("Decrypted {} to {}", input.display(), output_path.display());
    Ok(())
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{suffix}"));
    path.parent().unwrap_or_else(|| Path::new(".")).join(name)
}

fn validate_key_pairs(
    kem_public_bytes: &[u8],
    kem_secret_bytes: &[u8],
    sign_public_bytes: &[u8],
    sign_secret_bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let kem_public = mlkem1024::PublicKey::from_bytes(kem_public_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key"))?;
    let kem_secret = mlkem1024::SecretKey::from_bytes(kem_secret_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 secret key"))?;
    let sign_public = mldsa65::PublicKey::from_bytes(sign_public_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 public key"))?;
    let sign_secret = mldsa65::SecretKey::from_bytes(sign_secret_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 secret key"))?;

    let (encapsulated_shared_secret, ciphertext) = mlkem1024::encapsulate(&kem_public);
    let decapsulated_shared_secret = mlkem1024::decapsulate(&ciphertext, &kem_secret);
    if pqcrypto_traits::kem::SharedSecret::as_bytes(&encapsulated_shared_secret)
        != pqcrypto_traits::kem::SharedSecret::as_bytes(&decapsulated_shared_secret)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-1024 public and secret keys do not correspond").into());
    }

    const VALIDATION_MESSAGE: &[u8] = b"QSA key-pair validation v1";
    let signature = mldsa65::detached_sign(VALIDATION_MESSAGE, &sign_secret);
    mldsa65::verify_detached_signature(&signature, VALIDATION_MESSAGE, &sign_public)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-DSA-65 public and secret keys do not correspond"))?;
    Ok(())
}

fn prompt_existing_password() -> Result<Zeroizing<String>, Box<dyn Error>> {
    let password = Zeroizing::new(rpassword::prompt_password("Key-storage passphrase: ")?);
    if password.as_bytes().len() < 12 {
        return Err("passphrase must be at least 12 bytes long".into());
    }
    Ok(password)
}

fn prompt_new_password() -> Result<Zeroizing<String>, Box<dyn Error>> {
    let password = Zeroizing::new(rpassword::prompt_password("Create a key-storage passphrase: ")?);
    if password.as_bytes().len() < 12 {
        return Err("passphrase must be at least 12 bytes long".into());
    }
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
    if *password != *confirmation {
        return Err("passphrases do not match".into());
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::{file_crypto, key_store, validate_key_pairs};
    use pqcrypto_mldsa::mldsa65;
    use pqcrypto_mlkem::mlkem1024;
    use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
    use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};

    #[test]
    fn matching_generated_key_pairs_validate_after_loading() {
        let password = b"valid-test-passphrase";
        let (kem_public, kem_secret) = mlkem1024::keypair();
        let (sign_public, sign_secret) = mldsa65::keypair();
        let encrypted_kem = key_store::encrypt_secret(KemSecretKey::as_bytes(&kem_secret), password).unwrap();
        let encrypted_sign = key_store::encrypt_secret(SignSecretKey::as_bytes(&sign_secret), password).unwrap();
        let loaded_kem = key_store::decrypt_secret(&encrypted_kem, password).unwrap();
        let loaded_sign = key_store::decrypt_secret(&encrypted_sign, password).unwrap();
        assert!(validate_key_pairs(KemPublicKey::as_bytes(&kem_public), &loaded_kem, SignPublicKey::as_bytes(&sign_public), &loaded_sign).is_ok());
    }

    #[test]
    fn rejects_mismatched_public_and_secret_keys() {
        let (kem_public_a, kem_secret_a) = mlkem1024::keypair();
        let (kem_public_b, _) = mlkem1024::keypair();
        let (sign_public_a, sign_secret_a) = mldsa65::keypair();
        let (sign_public_b, _) = mldsa65::keypair();
        assert!(validate_key_pairs(KemPublicKey::as_bytes(&kem_public_b), KemSecretKey::as_bytes(&kem_secret_a), SignPublicKey::as_bytes(&sign_public_a), SignSecretKey::as_bytes(&sign_secret_a)).is_err());
        assert!(validate_key_pairs(KemPublicKey::as_bytes(&kem_public_a), KemSecretKey::as_bytes(&kem_secret_a), SignPublicKey::as_bytes(&sign_public_b), SignSecretKey::as_bytes(&sign_secret_a)).is_err());
    }

    #[test]
    fn qsa_file_round_trip_and_integrity_checks() {
        use pqcrypto_traits::kem::{PublicKey, SecretKey};
        let (public_key, secret_key) = mlkem1024::keypair();
        let plaintext = b"round-trip test payload";
        let encoded = file_crypto::encrypt_file(plaintext, PublicKey::as_bytes(&public_key)).unwrap();
        assert_eq!(&*file_crypto::decrypt_file(&encoded, SecretKey::as_bytes(&secret_key)).unwrap(), plaintext);
        let mut modified = encoded.clone();
        let last = modified.len() - 1;
        modified[last] ^= 0x80;
        assert!(file_crypto::decrypt_file(&modified, SecretKey::as_bytes(&secret_key)).is_err());
        let (_, other_secret) = mlkem1024::keypair();
        assert!(file_crypto::decrypt_file(&encoded, SecretKey::as_bytes(&other_secret)).is_err());
        assert!(file_crypto::decrypt_file(b"not a QSA file", SecretKey::as_bytes(&secret_key)).is_err());
    }
}
