# Security Policy

## Reporting a vulnerability

Report parser crashes, out-of-bounds bugs, or supply-chain diff bypasses privately via GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/reproof/security/advisories/new>

## Scope

In scope:
- Panics, integer overflows, or excessive allocations when parsing malformed ELF, Mach-O/Fat, PE, DER, or Go BuildInfo inputs
- False-negative bypasses in hardening regression rules (`PIE`, `NX`, `RELRO`, `CFI`, `Team ID`, `Authenticode`, `GLIBC`)
- Baseline JSON or `.reproof.toml` policy parsing bugs

## Response

I aim to triage private reports within 72 hours. `reproof` parses untrusted binaries in safe Rust only (no `unsafe`, no external crates).
