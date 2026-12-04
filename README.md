# QSA: Quantum-State & Algorithmic Hybrid Cryptography

**A Dual-Layer, Quantum-Resistant Replacement for RSA Built in Rust**

**Originator & Lead Architect:** Khalid Shonibare  
**License:** Apache 2.0 (Open-Source)  
**Status:** v0.1 Architecture & Prototype  

---

## Overview
Legacy **RSA** encryption relies on factoring large prime numbers—making it slow at scale and completely vulnerable to quantum computers running Shor’s algorithm.

**QSA** proposes a **Defense-in-Depth Dual-Layer Architecture** combining post-quantum lattice cryptography with a planned quantum-channel integration. The quantum-channel / BB84 component is a roadmap concept, not implemented or provided by this CLI. The implemented prototype key generation creates ML-KEM-1024 and ML-DSA-65 key pairs.

---

## Key generation (prototype)

The `keygen` command writes four raw binary key files into a **new** output directory:

```text
qsa keygen [--out-dir qsa-keys]
```

Files created:

- `mlkem1024-public.bin` and `mlkem1024-secret.bin`
- `mldsa65-public.bin` and `mldsa65-secret.bin`

The secret key files are **not password-encrypted**. On Unix-like systems, QSA requests directory permissions `0700` and secret-file permissions `0600`; still, store and back up the directory securely. Do not upload or commit secret keys. This command refuses to use an output directory that already exists.

The `lock` and `unlock` commands are not implemented. This prototype has not had an independent security audit and should not be relied on to protect important data.

---

## Roadmap
- [x] CLI scaffold and initial key-generation implementation
- [ ] Password-protected key storage and key import/export format
- [ ] Design, implement, and independently review the `.qsa` file format and encryption workflow
- [ ] Hardware QKD integration (future work; not currently implemented)

---

## Contributing
We welcome Rust systems engineers and cryptography researchers to review the code and open issues or pull requests.
