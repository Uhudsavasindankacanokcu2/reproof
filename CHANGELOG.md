# Changelog

## v1.0.0 - 2026-12-26

Initial production release.

- Zero-dependency pure-Rust binary parser supporting ELF32/ELF64 (LE/BE), Mach-O 32/64 + Universal Fat, and PE32/PE32+ (`425 KB` release binary on macOS arm64).
- FIPS 180-4 SHA-256 implementation verified against NIST test vectors.
- Per-section Shannon entropy, ASCII + UTF-16LE IOC string extraction (URLs, IPv4, suspicious shell/credential literals).
- Deterministic hardening inspection (PIE/ASLR, NX/DEP, RELRO, Stack Canary, FORTIFY, Code Signature, Hardened Runtime `CS_RUNTIME`, Control Flow Guard, High-Entropy VA, RWX sections).
- Supply-chain diff engine (`reproof diff`) with CI gating (`--fail-on low|medium|high|critical`) and `table`, `json`, `sarif` (2.1.0), and self-contained `html` reports.
- Offline synthetic regression suite (`reproof test`) verifying ELF64, Mach-O 64, and PE32+ in under 1 ms.
