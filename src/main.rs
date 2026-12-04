use clap::{Parser, Subcommand};
use zeroize::Zeroize;

#[derive(Parser, Debug)]
#[command(name = "qsa", version = "0.1.0", about = "Quantum State Algorithm Suite")]
struct Cli {
    #[arg(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    Keygen,
}

fn main() {
    let args = Cli::parse();
    
    match args.command {
        Commands::Keygen => {
            println!("Initializing QSA Post-Quantum Key Generation...");

            // 1. Test Hardware Randomness & Blake3 Key Fusion
            let mut secret_entropy = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret_entropy);
            let _hash = blake3::hash(&secret_entropy);

            // 2. Test Post-Quantum ML-KEM & ML-DSA
            let (_kem_pk, _kem_sk) = pqcrypto_mlkem::mlkem768::keygen();
            let (_dsa_pk, _dsa_sk) = pqcrypto_mldsa::mldsa65::keygen();

            // 3. Secure Memory Zeroization
            secret_entropy.zeroize();
            println!("QSA Keys generated and memory wiped successfully!");
        }
    }
}



