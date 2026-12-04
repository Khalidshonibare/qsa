# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**QSA is an experimental cryptographic prototype, not an audited security product. Do not use it to protect important data. Arrange an independent cryptographic review before any production use; this repository change is not an audit.**

## Key management

```text
qsa keygen [--out-dir qsa-keys]
qsa key-check [--key-dir qsa-keys]
```

Key generation creates ML-KEM-1024 and ML-DSA-65 key pairs. Secret-key files are encrypted with Argon2id v=19 (`m=19456 KiB, t=2, p=1`, 32-byte output) and ChaCha20-Poly1305. These pinned settings define QSAK v1 derivation; salt and nonce are randomly generated per container. Use a unique, strong passphrase. QSA cannot recover it. On Unix-like systems QSA requests mode `0700` for the key directory and `0600` for encrypted secret files.

For automation, commands that need a passphrase accept `--passphrase-stdin` and read one line from stdin. Prefer a protected pipe; never put passphrases in command-line arguments, logs, or environment variables. Interactive prompts remain hidden by default.

## Signed file workflow (QSAF v2)

```text
qsa lock INPUT \
  --recipient-public-key recipient/mlkem1024-public.bin \
  --signing-key sender/mldsa65-secret.enc \
  --sender-public-key sender/mldsa65-public.bin

qsa unlock INPUT.qsa \
  --private-key recipient/mlkem1024-secret.enc \
  --sender-public-key trusted-sender/mldsa65-public.bin
```

`lock` prompts for the sender key-store passphrase, verifies the signing public/secret pair, encapsulates to the recipient's ML-KEM-1024 key, encrypts with ChaCha20-Poly1305, and signs the complete container with ML-DSA-65. `unlock` prompts for the recipient passphrase, verifies the signature against the explicitly supplied trusted sender key before decapsulation and decryption, then writes plaintext to an exclusively created file (mode `0600` requested on Unix). Existing outputs are never overwritten. The default output names append `.qsa` or `.unlocked`.

QSAF v2 encoding is fixed: 4-byte `QSAF` magic, version byte `2`, 1568-byte ML-KEM-1024 ciphertext, 12-byte AEAD nonce, AEAD ciphertext and 16-byte tag, then a 3309-byte ML-DSA-65 detached signature. Signature input is the domain string `QSAF v2 sender signature\0` followed by every preceding encoded byte. The full fixed header is AEAD associated data. Unknown versions, including unsigned QSAF v1, are rejected; there is no silent downgrade. Sender public keys are not embedded or trusted automatically: distribute/authenticate them out of band. Signature verification proves possession of the supplied signing key, not the real-world identity of its holder.

## Experimental BLAKE3 key-fusion primitive

`src/key_fusion.rs` provides `fuse_keys(layer1_secret, layer2_secret)`, which uses BLAKE3 context-keyed derivation (`qsa key fusion v1`) and length-delimited, labeled inputs to produce a 32-byte zeroizing output. It rejects empty inputs and binds their order and boundaries. Callers are responsible for supplying secret material with appropriate entropy.

**This primitive is not currently used by QSAF or the CLI.** The quantum/L1 key source is not implemented, so integrating fusion into file encryption would require inventing a missing source or pretending one exists. The existing QSAF path continues to use the ML-KEM shared secret directly with ChaCha20-Poly1305. The fusion helper is an experimental building block, not a claim of quantum security or a reviewed key-combining construction.

The format is not independently reviewed. QSAF v2 offers recipient confidentiality, tamper detection, and sender-key authentication only when the trusted public key is obtained securely. It does not provide streaming, metadata hiding, or proof of human identity. The planned BB84/quantum-channel component is not implemented.
