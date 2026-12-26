# reproof

Zero-dependency binary supply-chain diff and hardening verifier for ELF, Mach-O (including Universal Fat), and PE binaries. Pure Rust stdlib (`425 KB` stripped release binary, zero crates, zero `unsafe`).

[![CI](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/reproof)](https://github.com/Uhudsavasindankacanokcu2/reproof/releases)
[![Rust](https://img.shields.io/badge/rust-std%20only-orange?logo=rust)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="reproof diff flagging RELRO downgrade, new dlopen, high-entropy section, and embedded URL" width="840">
</p>

## Why

Before upgrading a binary dependency or shipping a release artifact, you want to know deterministically what changed inside the executable itself: did a hardening flag silently disappear, did a suspicious `dlopen`/`socket`/`CreateRemoteThread` import appear, did a section entropy spike (packing/encryption), or did a new URL/IP get embedded?

`reproof` compares `old` vs `new` natively across Linux, macOS, and Windows in under a millisecond with zero runtime dependencies.

## Features

- **Native binary parsers (zero crates, zero `unsafe`):**
  - **ELF32 / ELF64** (LE/BE): sections, dynamic libraries (`DT_NEEDED`), `RPATH`/`RUNPATH`, imports/exports, `PIE`, `NX`, `RELRO` (none/partial/full), stack canary, `FORTIFY_SOURCE`, RWX mappings.
  - **Mach-O 32 / 64 + Universal Fat**: segments/sections, dylibs, `LC_RPATH`, imports/exports, `PIE`, `NX`, stack canary, `LC_CODE_SIGNATURE`, and `CS_RUNTIME` Hardened Runtime flag inspection.
  - **PE32 / PE32+**: sections, imports/DLLs, `ASLR`, `HighEntropyVA`, `NX/DEP`, `ControlFlowGuard`, Authenticode signature presence, RWX sections.
- **Supply-chain diff engine:** flags hardening regressions, dangerous new imports (`dlopen`, `dlsym`, `execve`, `system`, `popen`, `ptrace`, `mprotect`, `socket`, `connect`, `VirtualAlloc`, `CreateRemoteThread`, `WriteProcessMemory`, `URLDownloadToFile`), suspicious `RPATH` entries, section entropy spikes (`>= +0.8` or new section `>= 7.2`), and newly embedded URLs/IPs/shell literals (ASCII + UTF-16LE).
- **CI-ready outputs:** `table`, `json`, `sarif` (2.1.0 for GitHub Code Scanning), and self-contained dark-mode `html`. Gate builds with `--fail-on low|medium|high|critical`.

## Install

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/reproof/main/scripts/install.sh | sh
```

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/reproof/reproof
```

**Cargo (from source):**

```sh
cargo install --git https://github.com/Uhudsavasindankacanokcu2/reproof
```

## Quick start

```sh
reproof inspect ./app
reproof diff --fail-on high ./app-v1 ./app-v2
reproof diff --format sarif --out report.sarif ./app-v1 ./app-v2
reproof diff --format html --out report.html ./app-v1 ./app-v2
reproof test
```

```text
ok  elf64: caught RELRO downgrade, new dlopen, high-entropy section, embedded URL
ok  macho64: caught removed code signature and hardened runtime flag
ok  pe32+: caught new RWX section (CRITICAL)
ok  elapsed: 0.256ms
```

## License

[MIT](LICENSE)
