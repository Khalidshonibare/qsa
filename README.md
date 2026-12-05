# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**QSA is an experimental cryptographic prototype, not an audited security product. Do not use it to protect important data. Arrange an independent cryptographic review before any production use; the project does not implement a quantum communication channel or a quantum-derived key source.**

## Key management

```text
qsa keygen [--out-dir qsa-keys]
qsa key-check [--key-dir qsa-keys]
```

Key generation creates ML-KEM-1024 and ML-DSA-65 key pairs. Secret-key files are encrypted with Argon2id v=19 (`m=19456 KiB, t=2, p=1`, 32-byte output) and ChaCha20-Poly1305. Key directories are created with owner-only permissions on Unix; encrypted private-key files use mode `0600`. QSA rejects secret-key containers that are symlinks, non-regular files, or group/other-accessible on Unix. Other operating systems may require additional platform-specific ACL review.

For automation, commands that need a passphrase accept `--passphrase-stdin` and read one line from stdin. Prefer a protected pipe; never put passphrases in command-line arguments, logs, or environment variables. Passphrases must be at least 12 bytes. The encrypted key container uses pinned KDF settings for reproducibility; these settings are not independently reviewed.

## Signed file workflow (QSAF v2)

```text
qsa lock INPUT --recipient-public-key recipient/mlkem1024-public.bin \
  --signing-key sender/mldsa65-secret.enc --sender-public-key sender/mldsa65-public.bin
qsa unlock INPUT.qsa --private-key recipient/mlkem1024-secret.enc \
  --sender-public-key trusted-sender/mldsa65-public.bin
```

`lock` verifies the signing public/secret pair, encapsulates to the recipient's ML-KEM-1024 key, encrypts with ChaCha20-Poly1305, and signs the complete container with ML-DSA-65. `unlock` verifies the sender signature before decapsulation and authenticated decryption. QSA does not manage sender trust; obtain trusted public keys through an authenticated channel.

QSA accepts regular, non-symlink input files up to 64 MiB for lock/unlock. Files exceeding the bound are rejected before processing; outputs are created exclusively and are not overwritten. The bound exists because this prototype currently processes data in memory. Private decrypted outputs use restrictive permissions on Unix.

## Signed update-manifest verification

```text
qsa update-verify MANIFEST --signature MANIFEST.sig --trusted-public-key release-key.bin
```

The command verifies an ML-DSA-65 detached signature over the exact manifest bytes with the domain prefix `QSA signed update manifest v1\0`. The trusted public key must be provisioned independently and authenticated. Manifests are limited to 1 MiB. This is a verification primitive only: QSA does not download, install, or execute updates, parse the manifest, enforce version monotonicity, or manage/update trusted signing keys. Do not treat successful signature verification as a complete update-security system.

## Experimental BLAKE3 key-fusion primitive

`src/key_fusion.rs` provides `fuse_keys(layer1_secret, layer2_secret)`, which uses BLAKE3 context-keyed derivation (`qsa key fusion v1`) and length-delimited, labeled inputs to produce a 32-byte zeroizing result. It is not currently used by QSAF or the CLI; no quantum/L1 key source is implemented.

QSAF v2 provides recipient confidentiality, tamper detection, and sender-key authentication only when the trusted public key is obtained securely. It does not provide forward secrecy, metadata confidentiality, key revocation, or a full update mechanism. The format and implementation have not been independently reviewed.

“Created by Khalidshonibare 
