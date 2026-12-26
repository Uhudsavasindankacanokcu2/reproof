pub mod dwarf;
pub mod elf;
pub mod gobuild;
pub mod macho;
pub mod pe;

use std::collections::{BTreeMap, BTreeSet};

use crate::entropy::{self, ExtractedStrings};
use crate::sha256;

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
    pub entropy: f64,
    pub sha256: String,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Hardening {
    pub pie: Option<bool>,
    pub nx: Option<bool>,
    pub relro: Option<String>, // "none", "partial", "full"
    pub stack_canary: Option<bool>,
    pub fortify: Option<bool>,
    pub cfi: Option<bool>, // Intel CET (IBT/SHSTK) or AArch64 BTI/PAC
    pub code_signed: Option<bool>,
    pub adhoc_signed: Option<bool>,
    pub hardened_runtime: Option<bool>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub pe_signer: Option<String>,
    pub entitlements: BTreeSet<String>,
    pub cfg: Option<bool>,
    pub high_entropy_va: Option<bool>,
    pub rwx_sections: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BinaryReport {
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub size: u64,
    pub sha256: String,
    pub slices: Vec<String>,
    pub fat_asymmetry: Vec<String>,
    pub interp: Option<String>,
    pub build_id: Option<String>,
    pub uuid: Option<String>,
    pub min_os: Option<String>,
    pub symbol_versions: BTreeSet<String>,
    pub max_glibc: Option<String>,
    pub compiler: Option<String>,
    pub dwarf_producer: Option<String>,
    pub debuglink: Option<String>,
    pub pe_repro: Option<bool>,
    pub macho_encrypted: Option<bool>,
    pub linker_options: BTreeSet<String>,
    pub go_deps: BTreeMap<String, String>,
    pub init_array_count: usize,
    pub preinit_array_count: usize,
    pub ifunc_count: usize,
    pub pe_timestamp: Option<u32>,
    pub overlay_bytes: u64,
    pub packers: BTreeSet<String>,
    pub pdb_path: Option<String>,
    pub sections: Vec<SectionInfo>,
    pub imports: BTreeSet<String>,
    pub exports: BTreeSet<String>,
    pub libraries: BTreeSet<String>,
    pub rpaths: BTreeSet<String>,
    pub hardening: Hardening,
    pub strings: ExtractedStrings,
}

pub fn parse(data: &[u8]) -> Result<BinaryReport, String> {
    parse_with_slice(data, None)
}

pub fn parse_with_slice(data: &[u8], wanted_slice: Option<&str>) -> Result<BinaryReport, String> {
    if data.len() < 16 {
        return Err("file too small to be a supported binary".to_string());
    }
    let file_hash = sha256::hex(data);
    let strings = entropy::extract_iocs(data);

    let mut report = if &data[..4] == b"\x7fELF" {
        elf::parse(data)?
    } else if macho::is_macho_or_fat(data) {
        macho::parse_with_slice(data, wanted_slice)?
    } else if &data[..2] == b"MZ" {
        pe::parse(data)?
    } else {
        return Err(
            "unsupported binary format (expected ELF, Mach-O, Universal Fat, or PE)".to_string(),
        );
    };

    let (compiler, go_deps) = gobuild::extract_toolchain_and_go_deps(data, &report.sections);
    report.compiler = compiler.or_else(|| report.dwarf_producer.clone());
    report.go_deps = go_deps;
    report.size = data.len() as u64;
    report.sha256 = file_hash;
    report.strings = strings;
    Ok(report)
}

pub fn is_supported_magic(header: &[u8]) -> bool {
    if header.len() < 4 {
        return false;
    }
    &header[..4] == b"\x7fELF" || macho::is_macho_or_fat(header) || &header[..2] == b"MZ"
}

pub(crate) fn detect_packer_name(section_name: &str) -> Option<&'static str> {
    let lower = section_name.to_ascii_lowercase();
    let trimmed = lower.trim_start_matches('.');
    if trimmed == "upx0" || trimmed == "upx1" || trimmed == "upx2" || trimmed == "upx" {
        Some("UPX")
    } else if trimmed == "vmp0" || trimmed == "vmp1" || trimmed == "vmp2" {
        Some("VMProtect")
    } else if trimmed == "themida" || trimmed == "winlice" {
        Some("Themida")
    } else if trimmed == "aspack" {
        Some("ASPack")
    } else if trimmed == "petite" {
        Some("Petite")
    } else if trimmed == "mpress" || trimmed == "mpress1" || trimmed == "mpress2" {
        Some("MPRESS")
    } else {
        None
    }
}

pub(crate) fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    let arr = [s[0], s[1]];
    Some(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

pub(crate) fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    let arr = [s[0], s[1], s[2], s[3]];
    Some(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

pub(crate) fn read_u64(data: &[u8], off: usize, le: bool) -> Option<u64> {
    let s = data.get(off..off + 8)?;
    let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
    Some(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

pub(crate) fn read_cstr(data: &[u8], off: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let slice = &data[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let limit = end.min(512);
    String::from_utf8(slice[..limit].to_vec()).ok()
}

pub(crate) fn section_slice(data: &[u8], off: u64, size: u64) -> &[u8] {
    let start = off as usize;
    let end = start.saturating_add(size as usize);
    if start >= data.len() {
        return &[];
    }
    &data[start..end.min(data.len())]
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
