# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**A cryptographic prototype in Rust; not an audited security product.**

## Overview

QSA currently generates post-quantum ML-KEM-1024 and ML-DSA-65 key pairs. The planned BB84/quantum-channel component is not implemented, and the `lock` and `unlock` commands are placeholders.

## Generate keys

```text
qsa keygen [--out-dir qsa-keys]
```

The command asks for a passphrase without echoing it and asks you to confirm it. Use a unique, strong passphrase of at least 12 bytes. QSA does not provide password recovery. A newly created directory contains:

- `mlkem1024-public.bin` and `mldsa65-public.bin` (public keys)
- `mlkem1024-secret.enc` and `mldsa65-secret.enc` (encrypted secret keys)

Secret-key files use a versioned QSAK container with Argon2id key derivation and ChaCha20-Poly1305 authenticated encryption. Each file has an independent random salt and nonce. On Unix-like systems, QSA requests mode `0700` for the key directory and `0600` for encrypted secret files. The encrypted files still need secure backups. Do not share or commit your passphrase or secret files.

This change encrypts the stored private key files at rest; it does not yet add a command to unlock/import the key container. That loader is needed before implementing `lock` and `unlock`. The prototype has not had an independent security audit and must not be used to protect important data.

## Roadmap

- [x] CLI scaffold and ML-KEM-1024 / ML-DSA-65 key generation
- [x] Passphrase-encrypted secret-key storage prototype
- [ ] Key-container loading and validation
- [ ] Design, implement, and independently review the `.qsa` file format and encryption workflow
- [ ] Hardware QKD integration (future work; not currently implemented)

## Contributing

We welcome Rust systems engineers and cryptography researchers to review the code and open issues or pull requests.
