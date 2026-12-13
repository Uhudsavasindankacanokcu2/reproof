pub mod elf;
pub mod macho;
pub mod pe;

use std::collections::BTreeSet;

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
    pub code_signed: Option<bool>,
    pub hardened_runtime: Option<bool>,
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
    pub sections: Vec<SectionInfo>,
    pub imports: BTreeSet<String>,
    pub exports: BTreeSet<String>,
    pub libraries: BTreeSet<String>,
    pub rpaths: BTreeSet<String>,
    pub hardening: Hardening,
    pub strings: ExtractedStrings,
}

pub fn parse(data: &[u8]) -> Result<BinaryReport, String> {
    if data.len() < 16 {
        return Err("file too small to be a supported binary".to_string());
    }
    let file_hash = sha256::hex(data);
    let strings = entropy::extract_iocs(data);

    let mut report = if &data[..4] == b"\x7fELF" {
        elf::parse(data)?
    } else if macho::is_macho_or_fat(data) {
        macho::parse(data)?
    } else if &data[..2] == b"MZ" {
        pe::parse(data)?
    } else {
        return Err(
            "unsupported binary format (expected ELF, Mach-O, Universal Fat, or PE)".to_string(),
        );
    };

    report.size = data.len() as u64;
    report.sha256 = file_hash;
    report.strings = strings;
    Ok(report)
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
