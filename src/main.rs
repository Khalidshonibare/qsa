use clap::{Parser, Subcommand};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::{kem, sign};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "qsa",
    version,
    about = "QSA file-encryption prototype"
)]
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
    // Generate the key material before creating output files. The directory must
    // be new so this command never overwrites existing data.
    let (kem_public, kem_secret) = mlkem1024::keypair();
    let (sign_public, sign_secret) = mldsa65::keypair();

    fs::create_dir(out_dir)?;
    set_private_directory_permissions(out_dir)?;

    write_key(
        &out_dir.join("mlkem1024-public.bin"),
        kem::PublicKey::as_bytes(&kem_public),
        false,
    )?;
    write_key(
        &out_dir.join("mlkem1024-secret.bin"),
        kem::SecretKey::as_bytes(&kem_secret),
        true,
    )?;
    write_key(
        &out_dir.join("mldsa65-public.bin"),
        sign::PublicKey::as_bytes(&sign_public),
        false,
    )?;
    write_key(
        &out_dir.join("mldsa65-secret.bin"),
        sign::SecretKey::as_bytes(&sign_secret),
        true,
    )?;

    println!("Generated ML-KEM-1024 and ML-DSA-65 keys in {}", out_dir.display());
    println!("Keep the *-secret.bin files private; they are not password-encrypted.");
    Ok(())
}

fn write_key(path: &Path, contents: &[u8], private: bool) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    configure_file_permissions(&mut options, private);

    let mut file: File = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(unix)]
fn set_private_directory_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_directory_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn configure_file_permissions(options: &mut OpenOptions, private: bool) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(if private { 0o600 } else { 0o644 });
}

#[cfg(not(unix))]
fn configure_file_permissions(_options: &mut OpenOptions, _private: bool) {}

#[cfg(test)]
mod tests {
    use super::generate_keys;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("qsa-keygen-test-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn creates_both_key_pairs_and_refuses_to_overwrite() {
        let dir = temp_path();
        generate_keys(&dir).expect("key generation should succeed");

        for name in [
            "mlkem1024-public.bin",
            "mlkem1024-secret.bin",
            "mldsa65-public.bin",
            "mldsa65-secret.bin",
        ] {
            let metadata = fs::metadata(dir.join(name)).expect("key file should exist");
            assert!(metadata.len() > 0, "{name} should not be empty");
        }

        assert!(generate_keys(&dir).is_err(), "existing output must not be overwritten");
        fs::remove_dir_all(dir).expect("test directory should be removable");
    }

    #[cfg(unix)]
    #[test]
    fn protects_private_key_files_with_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_path();
        generate_keys(&dir).expect("key generation should succeed");
        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let secret_mode = fs::metadata(dir.join("mlkem1024-secret.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(secret_mode, 0o600);
        fs::remove_dir_all(dir).expect("test directory should be removable");
    }
}
