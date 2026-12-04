mod key_store;

use clap::{Parser, Subcommand};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::{kem, sign};
use std::error::Error;
use std::fs;
use std::io::{self, Write};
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

    // Create a new directory only. Existing output is never overwritten.
    fs::create_dir(out_dir)?;
    key_store::set_private_directory_permissions(out_dir)?;

    let (kem_public, kem_secret) = mlkem1024::keypair();
    let (sign_public, sign_secret) = mldsa65::keypair();
    let encrypted_kem_secret = key_store::encrypt_secret(kem::SecretKey::as_bytes(&kem_secret), &password)?;
    let encrypted_sign_secret = key_store::encrypt_secret(sign::SecretKey::as_bytes(&sign_secret), &password)?;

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

fn prompt_new_password() -> Result<Zeroizing<String>, Box<dyn Error>> {
    let password = Zeroizing::new(rpassword::prompt_password("Create a key-storage passphrase: ")?);
    if password.as_bytes().len() < 12 {
        return Err("passphrase must be at least 12 bytes long".into());
    }

    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
    if *password != *confirmation {
        return Err("passphrases do not match".into());
    }
    io::stdout().flush()?;
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::prompt_new_password;

    #[test]
    fn password_prompt_is_not_run_in_automated_tests() {
        // Password prompting is intentionally covered through key_store's
        // deterministic encryption/decryption tests instead of terminal input.
        let _prompt_function = prompt_new_password;
    }
}
