# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**A cryptographic prototype in Rust; not an audited security product. Do not use it to protect important data.**

## Generate and validate keys

```text
qsa keygen [--out-dir qsa-keys]
qsa key-check [--key-dir qsa-keys]
```

Key generation creates ML-KEM-1024 and ML-DSA-65 key pairs. Secret-key files are encrypted with a passphrase using Argon2id and ChaCha20-Poly1305. `key-check` decrypts and parses the key material and verifies public/private correspondence. Use a unique, strong passphrase of at least 12 bytes. QSA cannot recover it. On Unix-like systems QSA requests mode `0700` for the key directory and `0600` for encrypted secret files.

## Encrypt and decrypt files

```text
qsa lock INPUT --recipient-public-key qsa-keys/mlkem1024-public.bin [--output OUTPUT]
qsa unlock INPUT.qsa --private-key qsa-keys/mlkem1024-secret.enc [--output OUTPUT]
```

`lock` uses ML-KEM-1024 to derive a shared secret and ChaCha20-Poly1305 to encrypt and authenticate the file. `unlock` prompts for the storage passphrase, decrypts the recipient's encrypted ML-KEM secret key, and authenticates the container before writing plaintext. Outputs are created exclusively, so an existing output is never overwritten; decrypted output requests mode `0600` on Unix. By default, `lock` appends `.qsa` to the input name and `unlock` appends `.unlocked` to the encrypted file name.

QSAF v1 is a prototype format and has not been independently reviewed. It provides recipient confidentiality and tamper detection, but no sender authentication; anyone with the recipient's public key can create a valid encrypted file. The ML-DSA key is not currently used by `lock`/`unlock`. The planned BB84/quantum-channel component is not implemented.
