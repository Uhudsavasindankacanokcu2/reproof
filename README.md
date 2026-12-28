<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="reproof" src="assets/logo-light.svg" width="460">
</picture>

Pure-Rust (`std` only, zero crates, zero `unsafe`) inspector, supply-chain diff engine, and reproducibility checker for ELF32/64, Mach-O (including Universal Fat), and PE32/PE32+ executables.

[![CI](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/reproof?style=flat)](https://github.com/Uhudsavasindankacanokcu2/reproof/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/reproof/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/reproof/releases)
[![Rust](https://img.shields.io/badge/rust-std%20only-orange?logo=rust)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/reproof/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim reproof inspect and repro output on compiled arm64 binaries" width="880">
</p>

## What it catches

Before shipping a release binary or bumping a prebuilt dependency, `reproof` compares what actually landed in the executable bytes:

- **ELF32 / ELF64 (LE/BE):** sections with per-section SHA-256 and Shannon entropy, `DT_NEEDED`, `PT_INTERP`, `RPATH`/`RUNPATH`, `.gnu.version_r` (`max_glibc`), `.note.gnu.build-id`, `.note.gnu.property` (Intel CET IBT/SHSTK, AArch64 BTI/PAC), `SHT_INIT_ARRAY`, `SHT_PREINIT_ARRAY` / `DT_PREINIT_ARRAY` (`hardening/preinit-array-added`), `STT_GNU_IFUNC`, PIE, NX, RELRO, stack canary, FORTIFY, RWX mappings, and packer sections.
- **Mach-O 32 / 64 + Universal Fat:** segments/sections, dylibs, `LC_RPATH`, `LC_UUID`, `LC_BUILD_VERSION`, imports from both `LC_SYMTAB` and `LC_DYLD_CHAINED_FIXUPS` (for stripped arm64 binaries), `CodeDirectory` `signing_id` / `team_id` / `CS_RUNTIME` / `CS_ADHOC`, embedded entitlements, and cross-slice Fat hardening asymmetry (`--slice <arch>`).
- **PE32 / PE32+:** sections, imports, delay-load imports, exports, COFF `TimeDateStamp` (`pe_timestamp`), CodeView `RSDS` PDB path, trailing overlay size, packer signatures (`UPX`, `VMProtect`, `Themida`, `ASPack`, `Petite`, `MPRESS`), bounded DER/ASN.1 Authenticode signer CN (`pe_signer`), ASLR, HighEntropyVA, NX/DEP, CFG, and RWX sections.
- **Toolchain, DWARF & Go BuildInfo:** extracts `\xff Go buildinf:` (Go 1.18+ inline format), `rustc` version markers, and DWARF v2–v5 `.debug_info` / `__DWARF.__debug_info` `DW_AT_producer` strings directly from compiled binaries to flag `toolchain/compiler-downgraded`, `deps/go-module-added`, and `deps/go-module-changed`.
- **Binary CycloneDX 1.5 or SPDX 2.3 SBOM (`reproof sbom`):** emits CycloneDX 1.5 JSON directly from a compiled ELF, Mach-O/Fat, or PE executable with SHA-256 hash, hardening properties, embedded `pkg:golang/...` PURLs, and linked shared libraries/dylibs/DLLs. Use `--format spdx` for SPDX 2.3 JSON.

<p align="center">
  <img src="assets/console.svg" alt="reproof hardening matrix and live section entropy chart" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/reproof
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/reproof/main/scripts/install.sh | sh
```

```sh
cargo install --git https://github.com/Uhudsavasindankacanokcu2/reproof
```

## Usage

```sh
# Inspect a single binary (including Go BuildInfo and per-section SHA-256)
reproof inspect ./app

# Diff two releases and fail CI on high/critical regressions
reproof diff --fail-on high ./app-v1 ./app-v2

# Verify bit-for-bit reproducibility and pinpoint diverging metadata/sections
reproof repro ./build-a/app ./build-b/app
reproof repro --format json ./build-a/app ./build-b/app

# Generate a CycloneDX 1.5 binary SBOM directly from a compiled executable
reproof sbom --out app.cdx.json ./app
reproof sbom --format spdx --out app.spdx.json ./app

# Save a baseline lockfile and verify future builds against .reproof.toml
reproof baseline --out app.baseline.json ./app-v1
reproof verify --policy .reproof.toml ./app.baseline.json ./app-v2

# Render SARIF 2.1.0 or standalone HTML
reproof diff --format sarif --out report.sarif ./app-v1 ./app-v2
reproof diff --format html --out report.html ./app-v1 ./app-v2

# Scan a directory or run the offline synthetic regression suite
reproof scan /usr/local/bin
reproof test
```

## Policy file (`.reproof.toml`)

```toml
fail_on = "high"
max_glibc = "2.35"
ignore_rules = ["pe/pdb-changed"]
ignore_urls = ["https://docs.example.com"]
```

## GitHub Action

```yaml
- uses: Uhudsavasindankacanokcu2/reproof@v1.6.0
  with:
    mode: diff
    old: dist/app-prev
    new: dist/app-new
    format: sarif
    out: reproof.sarif
    fail-on: high
```

## Where reproof fits

`checksec` is great for inspecting a single ELF binary interactively, and `diffoscope` is unmatched when you need a full recursive archive dump with external dissectors. `reproof` targets the CI release-gate case: a sub-600 KB binary you can drop into Linux, macOS, or Windows runners without installing Python, `objdump`, or `codesign`, to check hardening drift, signer swaps, GLIBC ceilings, Go BuildInfo changes, and reproducibility in under a millisecond.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
