# Security Policy

Report parser crashes, out-of-bounds bugs, or false-negative bypasses privately through GitHub Security Advisories for this repository.

## Guarantees

- `reproof` parses untrusted binaries purely in safe Rust (zero `unsafe` blocks, zero external crates).
- All header offsets, counts, and string lengths are bounds-checked and capped against maliciously crafted files.
