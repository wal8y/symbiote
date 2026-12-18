# Contributing to Symbiote

Thanks for your interest in improving Symbiote. Bug reports, fixes, and new
features are all welcome.

## Getting started

1. Fork the repository and create a branch from `main`.
2. Install the toolchains: Rust (stable) and Node.js 20 or newer.
3. Install dependencies and run the test suites:

   ```bash
   npm ci
   npm test
   ```

See the [README](README.md#quick-start) for running the core and the web
console locally.

## Making changes

- Put security decisions (inspection, blocking, scanning, permissions) in the
  Rust core under `rust/`. The web console should read and display them, not
  re-implement them.
- Every operator action should be available in the console, the HTTP API, and
  MCP, behind the same capability check.
- Add or update tests for behaviour you change. `cargo test` and
  `node --test` must pass.
- Keep `/api/v1/events` backwards compatible: add fields, but do not rename or
  remove existing ones.
- Run `cargo fmt` and `cargo clippy` on Rust changes.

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
