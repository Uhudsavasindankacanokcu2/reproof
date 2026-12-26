# Changelog

## 1.6.0 - 2026-12-26

- Added Mach-O `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid != 0`, including Fat slice asymmetry detection) and `LC_LINKER_OPTION` parsing in `src/format/macho.rs`.
- Added ELF `.gnu_debuglink` (filename + CRC32) parsing in `src/format/elf.rs` and PE `IMAGE_DEBUG_TYPE_REPRO` (`type == 16`) deterministic build marker detection in `src/format/pe.rs`.
- Added explicit `permissions: contents: read` in `.github/workflows/ci.yml`.

## 1.5.0 - 2026-12-26

- Added bounded pure-Rust DWARF v2–v5 Compilation Unit `DW_AT_producer` extractor (`src/format/dwarf.rs`) for ELF `.debug_info` and Mach-O `__DWARF.__debug_info` sections (`DW_FORM_string`, `DW_FORM_strp`, `DW_FORM_line_strp`).
- Added `reproof sbom [--out path] [--slice arch] <binary>` emitting CycloneDX 1.5 JSON SBOMs directly from compiled binaries (SHA-256, hardening properties, embedded `pkg:golang/...` PURLs, and dynamic libraries/dylibs/DLLs).

## 1.4.0 - 2026-12-26

- Added `reproof repro [--format table|json] <build-a> <build-b>` to check bit-for-bit reproducibility and pinpoint diverging `.note.gnu.build-id`, Mach-O `LC_UUID`, PE COFF `TimeDateStamp`, PDB path, compiler version, signature, and section SHA-256 digests.
- Added PE COFF `TimeDateStamp` parsing (`pe_timestamp`).
- Added ELF `SHT_PREINIT_ARRAY` / `DT_PREINIT_ARRAY` tracking and `hardening/preinit-array-added` (CRITICAL) diff rule.
- Moved `ruby -c Formula/reproof.rb` into a dedicated Linux CI job so `windows-latest` no longer reports a skipped step, and added `workflow_dispatch`.

## 1.3.0 - 2026-12-26

- Added `src/format/gobuild.rs` to extract Go 1.18+ `\xff Go buildinf:` metadata and `rustc` version markers directly from compiled binaries.
- Added `toolchain/compiler-downgraded`, `deps/go-module-added`, and `deps/go-module-changed` diff rules.
- Added `inspect_own_compiled_binary()` to exercise the parser against `std::env::current_exe()` on Linux ELF64, macOS Mach-O 64, and Windows PE32+.

## 1.2.0 - 2026-12-26

- Added Mach-O `LC_UUID`, `LC_BUILD_VERSION` (minOS/SDK), and `LC_DYLD_CHAINED_FIXUPS` import extraction for stripped arm64 binaries.
- Added ELF `.gnu.version_r` (`max_glibc`), `deps/glibc-bump`, and `.reproof.toml` `max_glibc` ceiling checks (`policy/glibc-exceeded`).
- Added bounded pure-Rust DER/ASN.1 Authenticode signer CN extraction (`pe_signer`) and `hardening/pe-signer-changed`.
- Added `.reproof.toml` (`--policy`), per-section deltas, malformed-binary mutation tests, and GitHub Action (`action.yml`).

## 1.1.0 - 2026-12-26

- Added Mach-O `CodeDirectory` `signing_id`, `team_id`, `CS_ADHOC`, embedded XML entitlements, and Universal Fat (`FAT_MAGIC_64`) cross-slice hardening checks (`--slice <arch>`).
- Added ELF `PT_INTERP`, `.note.gnu.build-id`, `.note.gnu.property` (CET/BTI/PAC CFI), `SHT_INIT_ARRAY`, and `STT_GNU_IFUNC` parsing.
- Added PE export table, delay-load imports, CodeView `RSDS` PDB paths, trailing overlay measurement, and packer section signatures (`UPX`, `VMProtect`, `Themida`, `ASPack`, `Petite`, `MPRESS`).
- Added `reproof baseline`, `reproof verify`, `reproof scan <dir>`, and `--ignore-rule` / `--ignore-url` policy flags.

## 1.0.0 - 2026-12-26

Initial release.

- Pure-Rust stdlib parsers for ELF32/64, Mach-O 32/64 + Universal Fat, and PE32/PE32+.
- FIPS 180-4 SHA-256, per-section Shannon entropy, and ASCII/UTF-16LE URL/IP extraction.
- Hardening inspection, `reproof diff` CI gating, `table`/`json`/`sarif` (2.1.0)/`html` outputs, and synthetic `reproof test`.
