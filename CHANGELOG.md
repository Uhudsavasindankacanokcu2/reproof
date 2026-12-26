# Changelog

## [1.3.0] - 2026-12-26

- **Go BuildInfo & toolchain extraction (`src/format/gobuild.rs`):** parses `\xff Go buildinf:` Go 1.18+ inline metadata (and `rustc` version markers) straight from compiled binaries without external tools.
- **Toolchain & module diff rules:** adds `toolchain/compiler-downgraded`, `deps/go-module-added`, and `deps/go-module-changed` so release diffs surface silent compiler downgrades or dependency swaps inside Go binaries.
- **Real self-binary CI test:** adds `inspect_own_compiled_binary()` parsing `std::env::current_exe()` on Linux ELF64, macOS Mach-O 64, and Windows PE32+ runners.

## [1.2.0] - 2026-12-26

- **Mach-O deep metadata & stripped imports:** parses `LC_UUID`, `LC_BUILD_VERSION` (minOS/SDK), and `LC_DYLD_CHAINED_FIXUPS` imports on modern stripped macOS arm64 binaries.
- **ELF GLIBC ceiling enforcement:** parses `.gnu.version_r` (`max_glibc`), flags `deps/glibc-bump`, and enforces `max_glibc` ceilings via `.reproof.toml` (`policy/glibc-exceeded`).
- **PE Authenticode signer CN swap:** pure-Rust bounded DER/ASN.1 walker extracts publisher CN (`pe_signer`) and flags `hardening/pe-signer-changed` (CRITICAL).
- **Section deltas & policy file:** adds `.reproof.toml` (`--policy`), section-by-section deltas in table/JSON/HTML, malformed-binary fuzz resilience tests, reusable GitHub Action (`action.yml`), and Node 24 CI workflows.

## v1.1.0 - 2026-12-26

- **Mach-O deep code-sign & Fat asymmetry:** extracts `CodeDirectory` `signing_id`, `team_id`, `CS_ADHOC`, and embedded XML entitlements (`CSSLOT_ENTITLEMENTS`); parses `FAT_MAGIC_64` and compares hardening across all Universal slices (`--slice <arch>`).
- **ELF supply-chain signals:** parses `PT_INTERP`, `.note.gnu.build-id`, `.note.gnu.property` (Intel CET IBT/SHSTK & AArch64 BTI/PAC CFI), `SHT_INIT_ARRAY` constructor count, and `STT_GNU_IFUNC` resolver count (XZ Utils class).
- **PE deep inspection:** parses Export Directory, Delay-Load Import Directory, CodeView `RSDS` PDB paths, trailing overlay byte count (excluding trailing Authenticode certs), and packer section signatures (`UPX`, `VMProtect`, `Themida`, `ASPack`, `Petite`, `MPRESS`).
- **Baseline lockfiles & directory scanning:** zero-dependency JSON parser/serializer powering `reproof baseline`, `reproof verify`, `reproof scan <dir>`, and policy flags (`--ignore-rule`, `--ignore-url`).
- **New diff rules:** `hardening/cfi-removed`, `hardening/team-id-changed`, `hardening/signing-id-changed`, `hardening/adhoc-downgrade`, `hardening/fat-slice-asymmetry`, `entitlements/dangerous-added`, `deps/interp-changed`, `elf/new-ifunc`, `elf/init-array-grew`, `sections/packer-detected`, `pe/overlay-added`, `pe/pdb-changed`.

## v1.0.0 - 2026-12-26

Initial production release.

- Zero-dependency pure-Rust binary parser supporting ELF32/ELF64 (LE/BE), Mach-O 32/64 + Universal Fat, and PE32/PE32+ (`425 KB` release binary on macOS arm64).
- FIPS 180-4 SHA-256 implementation verified against NIST test vectors.
- Per-section Shannon entropy, ASCII + UTF-16LE IOC string extraction (URLs, IPv4, suspicious shell/credential literals).
- Deterministic hardening inspection (PIE/ASLR, NX/DEP, RELRO, Stack Canary, FORTIFY, Code Signature, Hardened Runtime `CS_RUNTIME`, Control Flow Guard, High-Entropy VA, RWX sections).
- Supply-chain diff engine (`reproof diff`) with CI gating (`--fail-on low|medium|high|critical`) and `table`, `json`, `sarif` (2.1.0), and self-contained `html` reports.
- Offline synthetic regression suite (`reproof test`) verifying ELF64, Mach-O 64, and PE32+ in under 1 ms.
