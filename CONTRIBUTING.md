# Contributing to QSA

Thank you for helping test and improve QSA.

QSA is experimental software and has not undergone an independent security audit. Use it with disposable test data. Do not use it to protect important or sensitive information yet.

## Ways to contribute

- Report bugs and reproducibility problems
- Suggest improvements or features
- Improve documentation
- Add tests or fix failing tests
- Review the security threat model and implementation
- Submit cryptographic and security analysis findings

## Before starting

For substantial changes, open an issue describing the problem, proposed solution, and compatibility considerations. This helps avoid duplicated or conflicting work.

Do not include private keys, passwords, sensitive documents, or real personal data in issues or pull requests.

## Development setup

Requirements:

- Rust and Cargo
- Git

Install Rust from https://rustup.rs/ if it is not already available.

Clone the repository:

```sh
git clone https://github.com/Khalidshonibare/qsa.git
cd qsa
cargo test
cargo build
```

Run the project locally using the commands documented in [README.md](README.md).

## Making a change

1. Fork the repository.
2. Create a focused branch:

   ```sh
   git checkout -b fix/short-description
   ```

3. Make your changes.
4. Add or update tests for the behavior you changed.
5. Run formatting and tests:

   ```sh
   cargo fmt --check
   cargo test
   cargo clippy --all-targets --all-features
   ```

6. Review your diff and remove unrelated changes.
7. Push the branch to your fork and open a pull request into `main`.

## Reporting bugs

Please include:

- Operating system and architecture
- QSA version or commit SHA
- Steps to reproduce
- Expected behavior
- Actual behavior
- Relevant logs or screenshots
- Whether the issue involves encrypted data, key handling, or the command-line interface

Before reporting, check whether an issue already exists.

## Pull requests

A good pull request should:

- Explain why the change is needed
- Keep changes focused and reviewable
- Include tests for bug fixes and new behavior
- Update documentation when interfaces or behavior change
- Avoid unrelated formatting or refactoring
- Preserve existing security boundaries and threat assumptions

For cryptographic or security-sensitive changes, include the rationale, assumptions, compatibility impact, and test strategy. These changes receive additional review.

## Security vulnerabilities

Do not publish an unpatched security vulnerability in a public issue. Instead, open a private security report through the repository's Security policy or contact the repository maintainer.

## Code of conduct

Be respectful and constructive. Critique ideas and code, not people. Keep discussions focused on technical evidence, reproducibility, and safe contribution practices.

## License

By contributing, you agree that your contribution may be distributed under the same license as this project.
