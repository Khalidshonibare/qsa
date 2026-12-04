# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**A cryptographic prototype in Rust; not an audited security product.**

## Overview

QSA currently generates post-quantum ML-KEM-1024 and ML-DSA-65 key pairs. The planned BB84/quantum-channel component is not implemented, and `lock`/`unlock` remain placeholders.

## Generate keys

```text
qsa keygen [--out-dir qsa-keys]
```

The command asks for a passphrase without echoing it and asks you to confirm it. Use a unique, strong passphrase of at least 12 bytes. QSA does not provide password recovery. A newly created directory contains `mlkem1024-public.bin`, `mlkem1024-secret.enc`, `mldsa65-public.bin`, and `mldsa65-secret.enc`.

Secret-key containers use a versioned QSAK format with Argon2id and ChaCha20-Poly1305. The encrypted files need secure backups; do not share or commit them or your passphrase. On Unix-like systems QSA requests mode `0700` for the key directory and `0600` for encrypted secret files.

## Validate/load keys

```text
qsa key-check [--key-dir qsa-keys]
```

`key-check` asks for the passphrase without echo, decrypts both secret-key containers into zeroizing memory, parses public and secret key encodings, then confirms the ML-KEM pair by encapsulating/decapsulating a fresh shared secret and the ML-DSA pair by signing/verifying a validation message. Decrypted private key material is not written to disk.

The prototype has not had an independent security audit and must not be used to protect important data. Public/private correspondence checks are functional consistency checks, not a substitute for cryptographic review.

## Roadmap

- [x] CLI scaffold and ML-KEM-1024 / ML-DSA-65 key generation
- [x] Passphrase-encrypted secret-key storage
- [x] Encrypted key loading, encoding validation, and pair correspondence checks
- [ ] Design, implement, and independently review the `.qsa` file workflow
- [ ] Hardware QKD integration (future work; not currently implemented)
