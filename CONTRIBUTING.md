# Contributing

`reproof` uses the Rust standard library exclusively (empty `[dependencies]`, zero `unsafe` blocks).

## Layout

- `src/format/` — ELF, Mach-O/Universal Fat, PE/Authenticode DER, and Go BuildInfo parsers
- `src/diff.rs` — Hardening, identity, dependency, entropy, and section-delta diff engine
- `src/policy.rs` — `.reproof.toml` parser and `max_glibc` / rule suppression enforcement
- `src/json.rs` — Zero-dependency baseline lockfile serializer and parser
- `src/output.rs` — Table, JSON, SARIF 2.1.0, and standalone HTML renderers
- `src/synth.rs` — Deterministic minimal ELF/Mach-O/PE builders for offline tests

## Local checks

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release && ./target/release/reproof test
```

Open issues labeled `good first issue` or `help wanted` list self-contained parser and rule tasks.
