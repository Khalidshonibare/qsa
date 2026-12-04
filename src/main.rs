#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(dead_code)]

use clap::{Parser, Subcommand};
use zeroize::Zeroize;
use chacha20poly1305::{ChaCha20Poly1305, Key};
use chacha20poly1305::aead::KeyInit;
use argon2::{Argon2, PasswordHasher};

#[derive(Parser, Debug)]
#[command(name = "qsa", version = "0.1.0", about = "Quantum State Algorithm Suite")]
struct Cli {
    #[command(subcommand)]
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

            let mut secret_entropy = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut secret_entropy);
            let _hash = blake3::hash(&secret_entropy);

            let (_kem_pk, _kem_sk) = pqcrypto_mlkem::mlkem768::keygen();
            let (_dsa_pk, _dsa_sk) = pqcrypto_mldsa::mldsa65::keygen();

            let key = Key::from_slice(&[0u8; 32]);
            let _cipher = ChaCha20Poly1305::new(key);
            let _serialized = bincode::serialize(&String::from("QSA")).unwrap();
            let _argon = Argon2::default();

            secret_entropy.zeroize();
            println!("QSA Build successful!");
        }
    }
}




