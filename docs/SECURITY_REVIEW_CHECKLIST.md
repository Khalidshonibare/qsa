# Security review checklist

This checklist is a work tracker, not evidence that an audit has taken place. Mark a box only when the item has been completed and reviewed; record links to evidence or findings in the PR/release notes.

## Implemented checks to keep covered by CI

- [ ] Bounded input reader accepts a file exactly at the limit and rejects an over-limit file.
- [ ] Bounded input reader rejects directories and, where supported, symlinks.
- [ ] Key-container round-trip succeeds; incorrect passphrase and authenticated-data/ciphertext tampering fail.
- [ ] Signed-manifest verification accepts a valid signature and rejects changed metadata and an untrusted signer.
- [ ] CLI integration tests cover successful and failing lock/unlock flows.
- [ ] CI runs formatting, tests, and dependency/security checks on supported toolchains/platforms.

## Code and cryptographic review

- [ ] Independent cryptographic review of protocol composition, domains, nonce use, formats, and key lifecycle.
- [ ] Independent Rust memory-safety, error-path, side-channel, and filesystem-race review.
- [ ] Fuzz parsers, encrypted containers, file formats, and command-line input handling; add regression tests for findings.
- [ ] Confirm size limits and allocation behavior across all input paths and platforms.
- [ ] Confirm secret lifetime/zeroization behavior without claiming zeroization can erase copies made elsewhere.
- [ ] Verify cryptographic library versions, algorithm parameters, and interoperability against authoritative standards/vectors.

## Key and update operations

- [ ] Specify secure out-of-band provisioning and authenticity checks for recipient, sender, and update-signing public keys.
- [ ] Define key rotation, revocation, compromise response, backup, and recovery procedures.
- [ ] Add update freshness/rollback policy and a transparency/audit trail if updates are introduced. Current command verifies metadata only; it does not install updates.
- [ ] Test malformed, empty, oversized, replayed, and wrong-key manifests.

## Build and release supply chain

- [ ] Pin or otherwise review GitHub Actions and third-party action dependencies; use least-privilege workflow permissions.
- [ ] Run dependency vulnerability/licensing review and document accepted exceptions.
- [ ] Produce reproducible, provenance-backed builds and verify release artifacts independently.
- [ ] Establish release signing and publish checksums through a trusted channel.

## Release gate

- [ ] Independent review findings are resolved or explicitly accepted by maintainers.
- [ ] CI is green for the exact release commit, including the full test suite.
- [ ] User-facing documentation accurately describes implemented behavior and limitations; no BB84/quantum-channel claims unless actually implemented and reviewed.
- [ ] Maintainer explicitly approves release readiness.
