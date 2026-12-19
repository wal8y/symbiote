# Contributing to Symbiote

Thanks for your interest in improving Symbiote. Bug reports, fixes, and new
features are all welcome.

## Getting started

1. Fork the repository and create a branch from `main`.
2. Install a stable Rust toolchain.
3. Build and run the test suite:

   ```bash
   cargo build --manifest-path rust/Cargo.toml -p symbioted
   cargo test --manifest-path rust/Cargo.toml --workspace
   ```

See the [README](README.md#development) for running Symbiote from the working
tree with `SYMBIOTE_WEB_DIR=public`.

## Making changes

- Put security decisions (inspection, blocking, scanning, permissions) in the
  Rust code under `rust/`. The dashboard in `public/` should read and display
  them, not re-implement them.
- Every operator action should be available in the console, the HTTP API, and
  MCP, behind the same capability check.
- Add or update tests for behaviour you change. `cargo test --workspace` must
  pass and `cargo build` must not add warnings.
- Keep `/api/v1/events` backwards compatible: add fields, but do not rename or
  remove existing ones.
- Run `cargo clippy` on Rust changes.

## Pull requests

- Keep each pull request focused on one change and describe what it does and
  why.
- Update the README when you change configuration, endpoints, MCP tools, or
  capabilities.
- Do not commit secrets, `.env` files, `data/` contents, or database files.

## Reporting bugs

Open an issue with the Symbiote version, how you run it, the steps to
reproduce, and what you expected. For security issues, follow
[SECURITY.md](SECURITY.md) instead.
