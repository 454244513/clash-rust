# Contributing

Contributions are welcome within the Phase 1 scope. Please keep changes small,
tested, and consistent with the documented behavior.

## Local setup

1. Install Rust stable with `rustup`, including `rustfmt` and `clippy`. The
   repository's `rust-toolchain.toml` selects the stable channel and those
   components.
2. Install Cargo and Git.
3. From the repository root, verify the baseline:

   ```sh
   cargo check --workspace
   cargo test --workspace --all-targets --locked
   ```

Commit changes to `Cargo.lock` if dependencies change so `--locked` builds and
tests remain reproducible.

## Formatting, linting, and tests

Run these before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --locked
cargo build --workspace --release --locked
cargo run -p clash-rust -- check -f configs/example.yaml
```

Tests must only use loopback addresses (`127.0.0.0/8` or `::1`), local echo
services, and local simulated proxies. Do not add tests that access external
networks, real proxies, or real credentials.

## Pull request checklist

- [ ] The change stays within the documented Phase 1 scope, or the scope
      discussion happens before implementation.
- [ ] Configuration, rule, protocol, and error-mapping changes include unit
      and/or loopback end-to-end tests.
- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
      passes.
- [ ] `cargo test --workspace --all-targets --locked` passes.
- [ ] `cargo build --workspace --release --locked` passes.
- [ ] No payload, complete HTTP request headers, authentication headers, SOCKS
      method lists, or proxy credentials are logged at any level.
- [ ] Documentation, error tables, and the example configuration still match
      the implemented behavior.
- [ ] No temporary logs, credentials, or generated `target/` files are staged.

## Style and design notes

- Keep pure configuration, rule, and routing logic in `clash-rust-core`;
  network and async behavior belongs in `clash-rust`.
- Preserve bounded reads, timeouts, and the 16 KiB header cap.
- Do not drop bytes that arrive after request or response headers; tunnel data
  must survive parsing.
- Keep the listeners on `127.0.0.1`. Do not add public binding or
  authentication-less exposure paths.
- Update the [architecture document](docs/architecture.md) and both
  [English](README.md) and [Chinese](README.zh-CN.md) READMEs when observable
  behavior changes.

## License

By contributing, you agree that your contributions are licensed under
`MIT OR Apache-2.0`, matching the repository's dual licenses in
[LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
