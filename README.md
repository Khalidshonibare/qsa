# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**A Dual-Layer, Quantum-Resistant Replacement for RSA Built in Rust**

**Originator & Lead Architect:** Khalid Shonibare  
**License:** Apache 2.0 (Open-Source)  
**Status:** v0.1 Architecture & Prototype  

---

## Overview
Legacy **RSA** encryption relies on factoring large prime numbers—making it slow at scale and completely vulnerable to quantum computers running Shor’s algorithm. 

**QSA** solves this using a **Defense-in-Depth Dual-Layer Architecture**:
1. **Layer 1 — Quantum Physics (`QuantumChannel`):** Uses BB84 photon polarization and the **No-Cloning Theorem** to detect eavesdroppers in transit (aborting automatically if Quantum Bit Error Rate exceeds 11%), featuring a hardware-agnostic Rust `trait` for physical QKD/QRNG integration alongside a built-in simulator.
2. **Layer 2 — Post-Quantum Lattice Math (`ML-KEM-1024` + `ML-DSA`):** Combines NIST-standard lattice cryptography with `BLAKE3` key derivation, `ChaCha20-Poly1305` authenticated encryption, and `zeroize` RAM wiping.

---

## Roadmap
- [x] **v0.1 Core Engine:** Hybrid key derivation (`ML-KEM-1024` + BB84 simulator) & RAM wiping
- [ ] **v0.2 CLI & File Vault:** Cross-platform `clap` CLI (`qsa keygen`, `qsa lock`, `qsa unlock`) & `.qsa` binary format
- [ ] **v0.3 Benchmarks & Security Challenge:** Public speed benchmarks vs. RSA-4096 & open "Break QSA" audit
- [ ] **v1.0 Autonomous Node SDK:** Lightweight FFI bindings for real-time robotics and swarm telemetry

---

## Contributing
We are actively looking for **Rust systems engineers** and **cryptography researchers** (in Lagos and globally) to collaborate on v0.2. Read `WHITEPAPER.md` and open an Issue or Pull Request to join the core team.
