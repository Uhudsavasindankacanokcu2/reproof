use std::collections::BTreeSet;

use crate::entropy;
use crate::sha256;

use super::{read_cstr, read_u32, read_u64, section_slice, BinaryReport, Hardening, SectionInfo};

const MH_MAGIC: u32 = 0xfeed_face;
const MH_CIGAM: u32 = 0xcefa_edfe;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_RPATH: u32 = 0x8000_001c;

const MH_PIE: u32 = 0x0020_0000;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CS_RUNTIME: u32 = 0x0001_0000;

pub fn is_macho_or_fat(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let ml = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    matches!(
        m,
        FAT_MAGIC | FAT_CIGAM | MH_MAGIC | MH_CIGAM | MH_MAGIC_64 | MH_CIGAM_64
    ) || matches!(ml, MH_MAGIC | MH_MAGIC_64)
}

pub fn parse(data: &[u8]) -> Result<BinaryReport, String> {
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic_be == FAT_MAGIC {
        let nfat = read_u32(data, 4, false).unwrap_or(0) as usize;
        if nfat == 0 {
            return Err("empty Mach-O fat binary".to_string());
        }
        // Pick arm64 slice if present, otherwise first slice.
        let mut chosen = (0usize, 0usize);
        for i in 0..nfat.min(16) {
            let off = 8 + i * 20;
            let cputype = read_u32(data, off, false).unwrap_or(0);
            let slice_off = read_u32(data, off + 8, false).unwrap_or(0) as usize;
            let slice_sz = read_u32(data, off + 12, false).unwrap_or(0) as usize;
            if i == 0 || cputype == 0x0100_000c {
                chosen = (slice_off, slice_sz);
                if cputype == 0x0100_000c {
                    break;
                }
            }
        }
        let end = chosen.0.saturating_add(chosen.1).min(data.len());
        if chosen.0 >= end {
            return Err("invalid Mach-O fat slice offset".to_string());
        }
        let mut r = parse_thin(&data[chosen.0..end])?;
        r.format = format!("FAT/{}", r.format);
        return Ok(r);
    }
    parse_thin(data)
}

fn parse_thin(data: &[u8]) -> Result<BinaryReport, String> {
    let m_le = read_u32(data, 0, true).ok_or("truncated Mach-O header")?;
    let (bits, le) = match m_le {
        MH_MAGIC_64 => (64u8, true),
        MH_CIGAM_64 => (64u8, false),
        MH_MAGIC => (32u8, true),
        MH_CIGAM => (32u8, false),
        _ => return Err("unrecognized Mach-O magic".to_string()),
    };
    let hdr_size = if bits == 64 { 32 } else { 28 };
    let cputype = read_u32(data, 4, le).ok_or("truncated cputype")?;
    let ncmds = read_u32(data, 16, le).ok_or("truncated ncmds")? as usize;
    let flags = read_u32(data, 24, le).ok_or("truncated flags")?;

    let arch = match cputype {
        0x0100_000c => "arm64",
        0x0100_0007 => "x86_64",
        0x0000_000c => "arm",
        0x0000_0007 => "x86",
        _ => "unknown",
    }
    .to_string();

    let mut sections = Vec::new();
    let mut libraries = BTreeSet::new();
    let mut rpaths = BTreeSet::new();
    let mut imports = BTreeSet::new();
    let mut exports = BTreeSet::new();
    let mut rwx_sections = Vec::new();
    let mut code_signed = false;
    let mut hardened_runtime = false;
    let mut has_canary = false;

    let mut off = hdr_size;
    for _ in 0..ncmds.min(1024) {
        let Some(cmd) = read_u32(data, off, le) else {
            break;
        };
        let Some(cmdsize) = read_u32(data, off + 4, le) else {
            break;
        };
        let cmdsz = cmdsize as usize;
        if cmdsz < 8 || off + cmdsz > data.len() {
            break;
        }
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsz >= 72 {
                    let segname = fixed_cstr(data, off + 8, 16);
                    let initprot = read_u32(data, off + 60, le).unwrap_or(0);
                    let nsects = read_u32(data, off + 64, le).unwrap_or(0) as usize;
                    let writable = (initprot & 0x2) != 0;
                    let executable = (initprot & 0x4) != 0;
                    if writable && executable && segname != "__PAGEZERO" {
                        rwx_sections.push(segname.clone());
                    }
                    let mut soff = off + 72;
                    for _ in 0..nsects.min(256) {
                        if soff + 80 > off + cmdsz {
                            break;
                        }
                        let sectname = fixed_cstr(data, soff, 16);
                        let size = read_u64(data, soff + 40, le).unwrap_or(0);
                        let fileoff = read_u32(data, soff + 48, le).unwrap_or(0) as u64;
                        if size > 0 && segname != "__PAGEZERO" && fileoff > 0 {
                            let body = section_slice(data, fileoff, size);
                            sections.push(SectionInfo {
                                name: format!("{segname}.{sectname}"),
                                size,
                                entropy: entropy::shannon(body),
                                sha256: sha256::hex(body),
                                writable,
                                executable,
                            });
                        }
                        soff += 80;
                    }
                }
            }
            LC_SEGMENT => {
                if cmdsz >= 56 {
                    let segname = fixed_cstr(data, off + 8, 16);
                    let initprot = read_u32(data, off + 44, le).unwrap_or(0);
                    let nsects = read_u32(data, off + 48, le).unwrap_or(0) as usize;
                    let writable = (initprot & 0x2) != 0;
                    let executable = (initprot & 0x4) != 0;
                    if writable && executable && segname != "__PAGEZERO" {
                        rwx_sections.push(segname.clone());
                    }
                    let mut soff = off + 56;
                    for _ in 0..nsects.min(256) {
                        if soff + 68 > off + cmdsz {
                            break;
                        }
                        let sectname = fixed_cstr(data, soff, 16);
                        let size = read_u32(data, soff + 36, le).unwrap_or(0) as u64;
                        let fileoff = read_u32(data, soff + 40, le).unwrap_or(0) as u64;
                        if size > 0 && fileoff > 0 {
                            let body = section_slice(data, fileoff, size);
                            sections.push(SectionInfo {
                                name: format!("{segname}.{sectname}"),
                                size,
                                entropy: entropy::shannon(body),
                                sha256: sha256::hex(body),
                                writable,
                                executable,
                            });
                        }
                        soff += 68;
                    }
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB => {
                let name_off = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                if let Some(lib) = read_cstr(data, off + name_off) {
                    if !lib.is_empty() {
                        libraries.insert(lib);
                    }
                }
            }
            LC_RPATH => {
                let path_off = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                if let Some(rp) = read_cstr(data, off + path_off) {
                    if !rp.is_empty() {
                        rpaths.insert(rp);
                    }
                }
            }
            LC_SYMTAB => {
                if cmdsz >= 24 {
                    let symoff = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                    let nsyms = read_u32(data, off + 12, le).unwrap_or(0) as usize;
                    let stroff = read_u32(data, off + 16, le).unwrap_or(0) as usize;
                    let strsize = read_u32(data, off + 20, le).unwrap_or(0) as usize;
                    let strtab = section_slice(data, stroff as u64, strsize as u64);
                    let nlist_sz = if bits == 64 { 16 } else { 12 };
                    for i in 0..nsyms.min(4096) {
                        let so = symoff + i * nlist_sz;
                        if so + nlist_sz > data.len() {
                            break;
                        }
                        let strx = read_u32(data, so, le).unwrap_or(0) as usize;
                        let n_type = data[so + 4];
                        let n_sect = data[so + 5];
                        if strx == 0 || n_type & 0xe0 != 0 {
                            continue;
                        }
                        if let Some(raw_sym) = read_cstr(strtab, strx) {
                            let sym = raw_sym.strip_prefix('_').unwrap_or(&raw_sym).to_string();
                            if sym.contains("stack_chk_fail") {
                                has_canary = true;
                            }
                            if n_sect == 0 && (n_type & 0x01) != 0 {
                                imports.insert(sym);
                            } else if n_sect != 0 && (n_type & 0x01) != 0 {
                                exports.insert(sym);
                            }
                        }
                    }
                }
            }
            LC_CODE_SIGNATURE if cmdsz >= 16 => {
                let dataoff = read_u32(data, off + 8, le).unwrap_or(0) as u64;
                let datasize = read_u32(data, off + 12, le).unwrap_or(0) as u64;
                if datasize > 0 {
                    code_signed = true;
                    let sig = section_slice(data, dataoff, datasize);
                    hardened_runtime = detect_hardened_runtime(sig);
                }
            }
            _ => {}
        }
        off += cmdsz;
    }

    let nx = (flags & MH_ALLOW_STACK_EXECUTION == 0)
        && (flags & MH_NO_HEAP_EXECUTION != 0 || bits == 64);

    Ok(BinaryReport {
        format: if bits == 64 { "Mach-O 64" } else { "Mach-O 32" }.to_string(),
        arch,
        bits,
        endian: if le { "little" } else { "big" }.to_string(),
        size: 0,
        sha256: String::new(),
        sections,
        imports,
        exports,
        libraries,
        rpaths,
        hardening: Hardening {
            pie: Some(flags & MH_PIE != 0),
            nx: Some(nx),
            stack_canary: Some(has_canary),
            code_signed: Some(code_signed),
            hardened_runtime: Some(hardened_runtime),
            rwx_sections,
            ..Default::default()
        },
        strings: Default::default(),
    })
}

fn detect_hardened_runtime(sig: &[u8]) -> bool {
    // CodeSignature SuperBlob is always big-endian.
    if sig.len() < 12 || read_u32(sig, 0, false) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return false;
    }
    let count = read_u32(sig, 8, false).unwrap_or(0) as usize;
    for i in 0..count.min(32) {
        let off = 12 + i * 8;
        let blob_off = match read_u32(sig, off + 4, false) {
            Some(v) => v as usize,
            None => continue,
        };
        if blob_off + 16 <= sig.len()
            && read_u32(sig, blob_off, false) == Some(CSMAGIC_CODEDIRECTORY)
        {
            let cd_flags = read_u32(sig, blob_off + 12, false).unwrap_or(0);
            if cd_flags & CS_RUNTIME != 0 {
                return true;
            }
        }
    }
    false
}

fn fixed_cstr(data: &[u8], off: usize, len: usize) -> String {
    let slice = data.get(off..off + len).unwrap_or(&[]);
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).to_string()
}
