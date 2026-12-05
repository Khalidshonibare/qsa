# QSA Audit Checklist

Use this checklist for an independent review of a frozen commit. Marking an item complete requires evidence, test names, or a cited code section.

## Protocol and Cryptography

- [ ] All cryptographic primitives and parameter choices are documented.
- [ ] Every security-relevant byte field is included in authentication or binding.
- [ ] KEM shared-secret handling is implementation-correct and domain-separated.
- [ ] ML-DSA verification failures are terminal and do not expose plaintext.
- [ ] Signatures cover the actual container context and intended metadata.
- [ ] AEAD nonce generation cannot reuse a nonce for the same recipient key context.
- [ ] Public-key and secret-key types and lengths are checked before use.
- [ ] Key-pair correspondence checks are complete and not bypassable.
- [ ] Argon2id parameters, salt size, and iteration/memory cost are reviewed.
- [ ] Passphrase confirmation does not weaken or leak stored secrets.
- [ ] Cryptographic key and shared-secret lifetimes are considered.

## Format and Parsing

- [ ] Magic bytes and format versions are exact and tested.
- [ ] Length fields use bounded arithmetic and checked conversions.
- [ ] No parser branch accepts trailing or ambiguous data unexpectedly.
- [ ] Unsupported algorithms and versions fail without fallback.
- [ ] Public and secret key encodings have canonical validation.
- [ ] Metadata is limited to defined maximum lengths.
- [ ] There is a replay, rollback, or downgrade assessment.
- [ ] Random malformed inputs do not panic or exhaust memory.
- [ ] Test vectors are available for independent implementations.

## Key Storage

- [ ] Private-key files are mode-restricted on supported platforms.
- [ ] Private directory creation is not vulnerable to symlinks or preexisting files.
- [ ] Key overwrite behavior is intentional and explicit.
- [ ] Passphrase reads from stdin and terminal behave safely.
- [ ] Plaintext key material is not written accidentally.
- [ ] Key deletion behavior and residual copies are documented.

## File and CLI Behavior

- [ ] Output overwrite policy is documented and enforced.
- [ ] Partial writes cannot appear to be valid completed containers.
- [ ] File permissions are appropriate for plaintext and encrypted output.
- [ ] Paths and symlinks are handled without unintended reads or writes.
- [ ] Large files are bounded or streamed safely.
- [ ] Errors do not leak key material or passphrases.
- [ ] Lock and unlock require and verify the documented inputs.

## Engineering and Supply Chain

- [ ] The dependency lock is committed and reproducible.
- [ ] CI validates tests, format checks, and builds.
- [ ] Dependencies are pinned or reviewed for update risk.
- [ ] Release artifacts include source commit and hashes.
- [ ] Release build instructions are reproducible where practical.
- [ ] A security reporting channel exists.
- [ ] Findings are publicly tracked after disclosure when appropriate.

## Claims Before Public Release

- [ ] Threat model matches the implementation.
- [ ] Format document matches parser and writer code.
- [ ] Known limitations are published.
- [ ] No unreviewed quantum or fusion claim is presented as established fact.
- [ ] Independent findings are fixed or explicitly accepted and documented.
- [ ] A frozen commit and test bundle are identified for external testing.
