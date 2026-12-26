# Contributing

`reproof` stays strictly zero-dependency (Rust standard library only, no entries in `[dependencies]`, no `unsafe`).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release && ./target/release/reproof test
```
