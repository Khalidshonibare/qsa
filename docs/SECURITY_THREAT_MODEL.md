# Security overview and threat model

## Project status

QSA is an experimental Rust prototype. The current implementation provides bounded file reads, encrypted local key containers, ML-KEM/ML-DSA operations, and authenticated file encryption/signature verification as described in the source and CLI. It has **not** received an independent cryptographic or implementation audit. Passing CI is not evidence that these protocols are secure or production-ready.

The repository description mentions BB84/quantum-state tamper detection. The current software does not implement a quantum channel or BB84 protocol; do not describe the prototype as providing quantum-state or quantum-network protection.

## Assets

- Confidentiality and integrity of plaintext files and private key material.
- Authenticity of signed files and update-manifest metadata.
- Availability and integrity of the CLI when given untrusted files.
- Integrity of release binaries and the source used to build them.

## Trust boundaries and assumptions

- The operator supplies authentic recipient keys and explicitly trusted sender/update-signing public keys out of band.
- The operating system, Rust toolchain, dependencies, and build/release environment are trusted. A compromised host can expose plaintext, passphrases, or decrypted keys.
- File inputs and encrypted containers may be attacker-controlled and must be treated as untrusted.
- The program processes bounded inputs in memory; limits reduce resource exhaustion but do not prevent all denial-of-service conditions.
- Update verification checks a signed manifest only. It does not fetch, install, roll back, or execute updates.

## In-scope threats and current mitigations

| Threat | Current mitigation / limitation |
| --- | --- |
| Oversized input exhausting memory | `safe_io::read_bounded` checks metadata and caps reads; test exact-limit and over-limit behavior. |
| Symlink or special-file input | Bounded reader rejects symlinks and non-regular files (platform semantics should still be independently reviewed for races). |
| Private key file exposure | Key-store code checks regular-file status and restrictive Unix permissions, and creates private files/directories with restrictive modes; this does not defend against a compromised account or every filesystem/ACL configuration. |
| Tampered encrypted key container | AEAD authentication rejects altered ciphertext; covered by unit tests. |
| Forged/tampered file or update metadata | Signatures are verified against caller-supplied trusted keys; trust establishment, rotation, and revocation are not provided. |
| Malformed cryptographic inputs | Parsers and size limits reject malformed inputs, but fuzzing and comprehensive adversarial review remain necessary. |

## Out of scope / not guaranteed

- Independent cryptographic validation, formal verification, or production fitness.
- Protection from malware, root/administrator access, compromised build dependencies, side channels, physical attacks, or a compromised endpoint.
- Secure key distribution, certificate infrastructure, key rotation/revocation, transparency, or rollback prevention for updates.
- Quantum networking, BB84, or guarantees that an implementation is "quantum-proof" beyond the properties of the selected standardized primitives.
- Compatibility, durability, or safe recovery guarantees for data produced by this prototype.

## Before any production use

Obtain independent review by qualified cryptography and Rust security reviewers; establish trusted-key provisioning/rotation/revocation and release signing; add fuzzing and platform-specific filesystem tests; assess dependency and supply-chain risks; and document a migration/recovery plan. Do not rely on a green workflow as a security audit.
