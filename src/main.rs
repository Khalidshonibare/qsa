use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use pqcrypto_mlkem::mlkem1024::*;
use pqcrypto_traits::kem::{Ciphertext, SharedSecret};
use rand::Rng;
use zeroize::Zeroize;

/// Hardware abstraction trait for Layer 1 (Quantum Physics).
/// Implement this trait to connect real QKD/QRNG hardware later.
pub trait QuantumChannel {
    fn establish_quantum_key(&self, simulate_eve_attack: bool) -> Result<[u8; 32], &'static str>;
}

/// BB84 Quantum Photon Simulator (Software-First Mode)
pub struct Bb84Simulator;

impl QuantumChannel for Bb84Simulator {
    fn establish_quantum_key(&self, simulate_eve_attack: bool) -> Result<[u8; 32], &'static str> {
        let mut rng = rand::thread_rng();
        let photon_count = 256;
        let mut sifted_bits = Vec::new();
        let mut error_count = 0;

        for _ in 0..photon_count {
            let alice_bit: u8 = rng.gen_range(0..=1);
            let alice_basis: u8 = rng.gen_range(0..=1);
            let bob_basis: u8 = rng.gen_range(0..=1);

            let transmitted_bit = if simulate_eve_attack && rng.gen_bool(0.5) {
                rng.gen_range(0..=1)
            } else {
                alice_bit
            };

            if alice_basis == bob_basis {
                if transmitted_bit != alice_bit {
                    error_count += 1;
                }
                sifted_bits.push(transmitted_bit);
            }
        }

        let qber = error_count as f64 / sifted_bits.len().max(1) as f64;
        if qber > 0.11 {
            return Err("SECURITY ALERT: Quantum state disturbance detected! Eavesdropper blocked.");
        }

        let mut hasher = Hasher::new();
        hasher.update(&sifted_bits);
        Ok(*hasher.finalize().as_bytes())
    }
}

#[derive(Zeroize)]
#[zeroize(drop)]
struct QsaMasterKey([u8; 32]);

fn derive_hybrid_key(quantum_key: &[u8; 32], pq_shared_secret: &[u8]) -> QsaMasterKey {
    let mut hasher = Hasher::new();
    hasher.update(b"QSA-V0.1-HYBRID-KDF");
    hasher.update(quantum_key);
    hasher.update(pq_shared_secret);
    QsaMasterKey(*hasher.finalize().as_bytes())
}

pub fn qsa_encrypt(
    channel: &dyn QuantumChannel,
    recipient_pk: &PublicKey,
    plaintext: &[u8],
    simulate_attack: bool,
) -> Result<(Vec<u8>, Ciphertext, [u8; 12]), &'static str> {
    let mut quantum_key = channel.establish_quantum_key(simulate_attack)?;
    let (pq_secret, pq_ciphertext) = encapsulate(recipient_pk);

    let master_key = derive_hybrid_key(&quantum_key, pq_secret.as_bytes());
    quantum_key.zeroize();

    let cipher = ChaCha20Poly1305::new((&master_key.0).into());
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let encrypted_data = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "Encryption failure")?;

    Ok((encrypted_data, pq_ciphertext, nonce_bytes))
}

fn main() {
    println!("=== Initializing QSA v0.1 Hybrid Engine ===");

    let (pk, _sk) = keypair();
    let quantum_channel = Bb84Simulator;
    let secret_message = b"Top Secret: QSA dual-layer quantum + post-quantum payload.";

    println!("\n[Test 1] Running clean QSA transmission...");
    match qsa_encrypt(&quantum_channel, &pk, secret_message, false) {
        Ok((ciphertext, _, _)) => {
            println!("SUCCESS: Payload locked ({} bytes encrypted).", ciphertext.len());
        }
        Err(e) => println!("FAILED: {}", e),
    }

    println!("\n[Test 2] Simulating hacker intercepting photons mid-transit...");
    match qsa_encrypt(&quantum_channel, &pk, secret_message, true) {
        Ok(_) => println!("WARNING: Attack went undetected."),
        Err(e) => println!("BLOCKED: {}", e),
    }
}
