use clap::{Parser, Subcommand};
use std::path::PathBuf;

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
    /// Generate recipient keys (not implemented yet)
    Keygen {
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

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { .. } => not_implemented("keygen"),
        Commands::Lock { .. } => not_implemented("lock"),
        Commands::Unlock { .. } => not_implemented("unlock"),
    }
}

fn not_implemented(command: &str) {
    eprintln!(
        "The '{command}' command is not implemented yet. \
         No keys or files were created or changed."
    );
    std::process::exit(2);
}




