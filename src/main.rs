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

    /// Encrypt a file for a recipient (not implemented yet)
    Lock {
        input: PathBuf,
        #[arg(long)]
        recipient_public_key: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Decrypt a QSA file (not implemented yet)
    Unlock {
        input: PathBuf,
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
        Commands::Lock { .. } => Err("The 'lock' command is not implemented yet.".into()),
        Commands::Unlock { .. } => Err("The 'unlock' command is not implemented yet.".into()),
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
        key_store::encrypt_secret(kem::SecretKey::as_bytes(&kem_secret), password.as_bytes())?;
    let encrypted_sign_secret =
        key_store::encrypt_secret(sign::SecretKey::as_bytes(&sign_secret), password.as_bytes())?;

    key_store::write_key(
        &out_dir.join("mlkem1024-public.bin"),
        kem::PublicKey::as_bytes(&kem_public),
        false,
    )?;
    key_store::write_key(
        &out_dir.join("mlkem1024-secret.enc"),
        &encrypted_kem_secret,
        true,
    )?;
    key_store::write_key(
        &out_dir.join("mldsa65-public.bin"),
        sign::PublicKey::as_bytes(&sign_public),
        false,
    )?;
    key_store::write_key(
        &out_dir.join("mldsa65-secret.enc"),
        &encrypted_sign_secret,
        true,
    )?;

    println!("Generated ML-KEM-1024 and ML-DSA-65 key pairs in {}", out_dir.display());
    println!("Private keys are encrypted with your passphrase. Keep it safe; QSA cannot recover it.");
    Ok(())
}

fn check_keys(key_dir: &Path) -> Result<(), Box<dyn Error>> {
    let password = Zeroizing::new(rpassword::prompt_password("Key-storage passphrase: ")?);
    if password.as_bytes().len() < 12 {
        return Err("passphrase must be at least 12 bytes long".into());
    }

    let kem_secret = key_store::load_secret(&key_dir.join("mlkem1024-secret.enc"), password.as_bytes())?;
    let sign_secret = key_store::load_secret(&key_dir.join("mldsa65-secret.enc"), password.as_bytes())?;
    let kem_public = fs::read(key_dir.join("mlkem1024-public.bin"))?;
    let sign_public = fs::read(key_dir.join("mldsa65-public.bin"))?;

    mlkem1024::PublicKey::from_bytes(&kem_public)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 public key"))?;
    mlkem1024::SecretKey::from_bytes(&kem_secret)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-1024 secret key"))?;
    mldsa65::PublicKey::from_bytes(&sign_public)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 public key"))?;
    mldsa65::SecretKey::from_bytes(&sign_secret)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-DSA-65 secret key"))?;

    println!("Key files decrypted and have valid ML-KEM-1024 / ML-DSA-65 encodings.");
    Ok(())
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
    use super::key_store;
    use pqcrypto_mldsa::mldsa65;
    use pqcrypto_mlkem::mlkem1024;
    use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
    use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn generated_key_material_can_be_loaded_and_parsed() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("qsa-key-validation-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let password = b"valid-test-passphrase";
        let (kem_public, kem_secret) = mlkem1024::keypair();
        let (sign_public, sign_secret) = mldsa65::keypair();
        fs::write(dir.join("mlkem1024-public.bin"), KemPublicKey::as_bytes(&kem_public)).unwrap();
        fs::write(dir.join("mldsa65-public.bin"), SignPublicKey::as_bytes(&sign_public)).unwrap();
        let encrypted_kem = key_store::encrypt_secret(KemSecretKey::as_bytes(&kem_secret), password).unwrap();
        let encrypted_sign = key_store::encrypt_secret(SignSecretKey::as_bytes(&sign_secret), password).unwrap();
        fs::write(dir.join("mlkem1024-secret.enc"), encrypted_kem).unwrap();
        fs::write(dir.join("mldsa65-secret.enc"), encrypted_sign).unwrap();

        let loaded_kem = key_store::load_secret(&dir.join("mlkem1024-secret.enc"), password).unwrap();
        let loaded_sign = key_store::load_secret(&dir.join("mldsa65-secret.enc"), password).unwrap();
        mlkem1024::SecretKey::from_bytes(&loaded_kem).unwrap();
        mldsa65::SecretKey::from_bytes(&loaded_sign).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
