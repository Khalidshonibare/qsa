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

`key-check` asks for the passphrase without echo, decrypts both secret-key containers into zeroizing memory, and checks that public and secret material parses as ML-KEM-1024 and ML-DSA-65 keys. It does not prove that the public and secret keys form matching pairs. The decrypted key bytes are not written to disk.

The prototype has not had an independent security audit and must not be used to protect important data.

## Roadmap

- [x] CLI scaffold and ML-KEM-1024 / ML-DSA-65 key generation
- [x] Passphrase-encrypted secret-key storage
- [x] Encrypted key loading and encoding validation
- [ ] Verify public/private key correspondence and implement the `.qsa` file workflow
- [ ] Hardware QKD integration (future work; not currently implemented)
