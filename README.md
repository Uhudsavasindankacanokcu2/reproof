# reproof

Zero-dependency binary supply-chain diff and hardening verifier for ELF, Mach-O (including Universal Fat), and PE binaries. Pure Rust stdlib (`587 KB` stripped release binary, zero crates, zero `unsafe`).

[![GitHub Stars](https://img.shields.io/github/stars/Uhudsavasindankacanokcu2/reproof?style=flat&logo=github)](https://github.com/Uhudsavasindankacanokcu2/reproof/stargazers)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/reproof/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/reproof/releases)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/reproof?style=flat)](https://github.com/Uhudsavasindankacanokcu2/reproof/releases)
[![CI](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/reproof/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-std%20only-orange?logo=rust)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="reproof diff flagging signer swap, Team ID change, GLIBC bump, RELRO downgrade, dlopen, and embedded URL" width="840">
</p>

## Why

Before upgrading a binary dependency or shipping a release artifact, you want to know deterministically what changed inside the executable itself: did a hardening flag silently disappear, did the Apple Team ID or PE Authenticode signer change, did the minimum `GLIBC` version jump, did a suspicious `dlopen`/`CreateRemoteThread` import appear, did a section entropy spike, or did a new URL/IP get embedded?

`reproof` compares `old` vs `new` natively across Linux, macOS, and Windows in under a millisecond with zero runtime dependencies.

## Features

- **Native binary parsers (zero crates, zero `unsafe`):**
  - **ELF32 / ELF64** (LE/BE): sections, `DT_NEEDED`, `PT_INTERP`, `RPATH`/`RUNPATH`, imports/exports, `.gnu.version_r` (`max_glibc` regression check), `.note.gnu.build-id`, `.note.gnu.property` (Intel CET IBT/SHSTK & AArch64 BTI/PAC CFI), `SHT_INIT_ARRAY`, `STT_GNU_IFUNC`, `PIE`, `NX`, `RELRO`, stack canary, `FORTIFY_SOURCE`, RWX mappings, packer signatures.
  - **Mach-O 32 / 64 + Universal Fat (32/64)**: segments/sections, dylibs, `LC_RPATH`, `LC_UUID`, `LC_BUILD_VERSION` (minOS/SDK), `LC_SYMTAB` + `LC_DYLD_CHAINED_FIXUPS` imports (works on stripped modern macOS arm64 binaries), `PIE`, `NX`, stack canary, `LC_CODE_SIGNATURE`, `CS_RUNTIME`, `CS_ADHOC`, `signing_id`, `team_id`, embedded entitlements (`CSSLOT_ENTITLEMENTS`), cross-slice Universal Fat asymmetry (`--slice <arch>`).
  - **PE32 / PE32+**: sections, imports, delay-load imports, exports, DLLs, CodeView `RSDS` PDB path, trailing overlay bytes, packer signatures (`UPX`, `VMProtect`, `Themida`, `ASPack`, `Petite`, `MPRESS`), Authenticode DER/ASN.1 signer CN (`pe_signer`), `ASLR`, `HighEntropyVA`, `NX/DEP`, `ControlFlowGuard`, RWX sections.
  - **Go BuildInfo & compiler detection:** reads `\xff Go buildinf:` (Go 1.18+ inline header) and `rustc` version markers directly from compiled executables to detect `toolchain/compiler-downgraded`, `deps/go-module-added`, and `deps/go-module-changed` without running external tools.
- **Supply-chain diff engine:** flags hardening/CFI regressions, Apple Team ID & signing ID changes, PE Authenticode signer swaps, dangerous macOS entitlements, Fat slice asymmetry, `GLIBC` bumps, `minOS` changes, `PT_INTERP` swaps, new `STT_GNU_IFUNC` resolvers, `.init_array` growth, packer signatures, PE overlay growth, dangerous new imports, suspicious `RPATH` entries, section-by-section deltas & entropy spikes, and newly embedded URLs/IPs/shell literals (ASCII + UTF-16LE).
- **Baselines, TOML policies & CI:** save lockfiles with `reproof baseline`, verify builds with `reproof verify`, enforce ceilings via `.reproof.toml` (`fail_on`, `max_glibc`, `ignore_rules`, `ignore_urls`), audit directories with `reproof scan <dir>`, and emit `table`, `json`, `sarif` (2.1.0), or self-contained `html`.

## How it compares

| Capability | `reproof` | `checksec` | `diffoscope` | `binwalk` |
| --- | :---: | :---: | :---: | :---: |
| Single static binary (zero runtime deps) | yes (587 KB) | shell/python | python + 20 tools | rust/c |
| ELF + Mach-O/Fat + PE in one tool | yes | ELF only | partial | firmware |
| Diff two releases (`old` vs `new`) | yes | no | yes (huge output) | no |
| Mach-O `LC_DYLD_CHAINED_FIXUPS` + Team ID | yes | no | external | no |
| PE Authenticode signer CN swap | yes | no | external | no |
| `.gnu.version_r` GLIBC ceiling policy | yes | no | no | no |
| SARIF 2.1.0 + GitHub Action gate | yes | no | no | no |

## Install

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/tap/reproof
```

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/reproof/main/scripts/install.sh | sh
```

**Cargo (from source):**

```sh
cargo install --git https://github.com/Uhudsavasindankacanokcu2/reproof
```

## GitHub Action

Drop `reproof` into any release workflow to catch regressions and upload SARIF:

```yaml
- uses: Uhudsavasindankacanokcu2/reproof@v1.2.0
  with:
    mode: diff
    old: dist/app-prev
    new: dist/app-new
    format: sarif
    out: reproof.sarif
    fail-on: high
```

## Policy file (`.reproof.toml`)

Auto-discovered in the current directory or passed with `--policy <path>`:

```toml
fail_on = "high"
max_glibc = "2.35"
ignore_rules = ["pe/pdb-changed"]
ignore_urls = ["https://docs.example.com"]
```

## Quick start

```sh
reproof inspect ./app
reproof diff --fail-on high ./app-v1 ./app-v2
reproof baseline --out app.baseline.json ./app-v1
reproof verify --policy .reproof.toml ./app.baseline.json ./app-v2
reproof scan /usr/local/bin
reproof diff --format sarif --out report.sarif ./app-v1 ./app-v2
reproof diff --format html --out report.html ./app-v1 ./app-v2
reproof test
```

```text
ok  elf64: RELRO, dlopen, entropy, URL, IFUNC, CET, and GLIBC bump checks passed
ok  macho64: Team ID, entitlements, UUID, minOS, chained fixups, Fat asymmetry passed
ok  pe32+: RWX, UPX packer, overlay growth, and Authenticode signer swap passed
ok  baseline: JSON lockfile roundtrip and TOML policy ceiling verified
ok  elapsed: 0.337ms
```

Measured on Apple M2 (`darwin/arm64`, stripped release binary `587 KB`): full end-to-end ELF64 + Mach-O/Fat + PE32+ + baseline/policy self-test finishes in `0.34 ms`, and inspecting itself parses `14` sections and `78` chained-fixup imports in one pass.

## Common use cases

- **Catch unintended GLIBC version bumps before shipping Linux binaries:** enforce `max_glibc = "2.35"` in `.reproof.toml` so builds stay compatible with Ubuntu 22.04 / Debian 12 instead of breaking users at runtime.
- **Audit stripped macOS arm64 binaries for signing & import drift:** recover imports directly from `LC_DYLD_CHAINED_FIXUPS`, detect Apple Team ID or `signing_id` changes, and catch Universal Fat slice hardening asymmetries.
- **Detect Windows PE re-signing & packer regressions in CI:** flag Authenticode signer CN swaps (`hardening/pe-signer-changed`), new RWX sections, UPX/VMProtect/Themida signatures, and trailing overlay growth, uploading results via SARIF 2.1.0 to GitHub Code Scanning.

## Related zero-dependency security tools

Install any tool via `brew tap Uhudsavasindankacanokcu2/tap`:

| Tool | Purpose | Stack |
| --- | --- | --- |
| [unleak](https://github.com/Uhudsavasindankacanokcu2/unleak) | Local secret, PII, and stdio/HTTP MCP firewall for AI coding agents | Go (stdlib) |
| [unphone](https://github.com/Uhudsavasindankacanokcu2/unphone) | CLI egress monitor, telemetry snitch, and encrypted DoH/DoT DNS sinkhole | Go (stdlib) |
| [reproof](https://github.com/Uhudsavasindankacanokcu2/reproof) | Binary supply-chain diff & hardening verifier for ELF, Mach-O/Fat, PE | Rust (stdlib) |
| [airghost](https://github.com/Uhudsavasindankacanokcu2/airghost) | Zero-root LAN, Tuya IoT, UPnP IGD, and hidden camera scanner | Go (stdlib) |

## Star History

<a href="https://star-history.com/#Uhudsavasindankacanokcu2/reproof&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/reproof&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/reproof&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/reproof&type=Date" />
 </picture>
</a>

## License

[MIT](LICENSE)
