use std::collections::BTreeSet;

use crate::entropy;
use crate::sha256;

use super::{
    read_cstr, read_u16, read_u32, read_u64, section_slice, BinaryReport, Hardening, SectionInfo,
};

const PT_DYNAMIC: u32 = 2;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const SHT_SYMTAB: u32 = 2;
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;

const SHF_WRITE: u64 = 0x1;
const SHF_EXECINSTR: u64 = 0x4;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;

const ET_DYN: u16 = 3;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_RPATH: u64 = 15;
const DT_BIND_NOW: u64 = 24;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS: u64 = 30;
const DF_BIND_NOW: u64 = 0x8;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_NOW: u64 = 0x1;

pub fn parse(data: &[u8]) -> Result<BinaryReport, String> {
    let class = data[4];
    let bits = match class {
        1 => 32u8,
        2 => 64u8,
        _ => return Err("unsupported ELF class".to_string()),
    };
    let le = match data[5] {
        1 => true,
        2 => false,
        _ => return Err("unsupported ELF endianness".to_string()),
    };
    let e_type = read_u16(data, 16, le).ok_or("truncated ELF type")?;
    let e_machine = read_u16(data, 18, le).ok_or("truncated ELF machine")?;
    let arch = match e_machine {
        3 => "x86",
        40 => "arm",
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv",
        _ => "unknown",
    }
    .to_string();

    let (e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = if bits == 64 {
        (
            read_u64(data, 32, le).ok_or("truncated ELF64 phoff")?,
            read_u64(data, 40, le).ok_or("truncated ELF64 shoff")?,
            read_u16(data, 54, le).ok_or("truncated ELF64 phentsize")? as usize,
            read_u16(data, 56, le).ok_or("truncated ELF64 phnum")? as usize,
            read_u16(data, 58, le).ok_or("truncated ELF64 shentsize")? as usize,
            read_u16(data, 60, le).ok_or("truncated ELF64 shnum")? as usize,
            read_u16(data, 62, le).ok_or("truncated ELF64 shstrndx")? as usize,
        )
    } else {
        (
            read_u32(data, 28, le).ok_or("truncated ELF32 phoff")? as u64,
            read_u32(data, 32, le).ok_or("truncated ELF32 shoff")? as u64,
            read_u16(data, 42, le).ok_or("truncated ELF32 phentsize")? as usize,
            read_u16(data, 44, le).ok_or("truncated ELF32 phnum")? as usize,
            read_u16(data, 46, le).ok_or("truncated ELF32 shentsize")? as usize,
            read_u16(data, 48, le).ok_or("truncated ELF32 shnum")? as usize,
            read_u16(data, 50, le).ok_or("truncated ELF32 shstrndx")? as usize,
        )
    };

    let mut has_relro = false;
    let mut stack_exec = false;
    let mut rwx_sections = Vec::new();
    let mut dyn_ph: Option<(u64, u64)> = None;

    for i in 0..e_phnum.min(256) {
        let off = (e_phoff as usize).saturating_add(i.saturating_mul(e_phentsize));
        let Some(p_type) = read_u32(data, off, le) else {
            break;
        };
        let (p_flags, p_offset, p_filesz) = if bits == 64 {
            (
                read_u32(data, off + 4, le).unwrap_or(0),
                read_u64(data, off + 8, le).unwrap_or(0),
                read_u64(data, off + 32, le).unwrap_or(0),
            )
        } else {
            (
                read_u32(data, off + 24, le).unwrap_or(0),
                read_u32(data, off + 4, le).unwrap_or(0) as u64,
                read_u32(data, off + 16, le).unwrap_or(0) as u64,
            )
        };
        match p_type {
            PT_GNU_RELRO => has_relro = true,
            PT_GNU_STACK => {
                if p_flags & PF_X != 0 {
                    stack_exec = true;
                }
            }
            PT_DYNAMIC => dyn_ph = Some((p_offset, p_filesz)),
            _ => {}
        }
        if (p_flags & PF_W != 0) && (p_flags & PF_X != 0) {
            rwx_sections.push(format!("PHDR[{i}]"));
        }
    }

    // Parse section headers.
    struct RawSec {
        name_off: u32,
        sh_type: u32,
        flags: u64,
        offset: u64,
        size: u64,
        link: u32,
        entsize: u64,
    }
    let mut raw_secs = Vec::new();
    for i in 0..e_shnum.min(512) {
        let off = (e_shoff as usize).saturating_add(i.saturating_mul(e_shentsize));
        if off + e_shentsize > data.len() || e_shentsize < 40 {
            break;
        }
        let sec = if bits == 64 {
            RawSec {
                name_off: read_u32(data, off, le).unwrap_or(0),
                sh_type: read_u32(data, off + 4, le).unwrap_or(0),
                flags: read_u64(data, off + 8, le).unwrap_or(0),
                offset: read_u64(data, off + 24, le).unwrap_or(0),
                size: read_u64(data, off + 32, le).unwrap_or(0),
                link: read_u32(data, off + 40, le).unwrap_or(0),
                entsize: read_u64(data, off + 56, le).unwrap_or(0),
            }
        } else {
            RawSec {
                name_off: read_u32(data, off, le).unwrap_or(0),
                sh_type: read_u32(data, off + 4, le).unwrap_or(0),
                flags: read_u32(data, off + 8, le).unwrap_or(0) as u64,
                offset: read_u32(data, off + 16, le).unwrap_or(0) as u64,
                size: read_u32(data, off + 20, le).unwrap_or(0) as u64,
                link: read_u32(data, off + 24, le).unwrap_or(0),
                entsize: read_u32(data, off + 36, le).unwrap_or(0) as u64,
            }
        };
        raw_secs.push(sec);
    }

    let shstrtab = raw_secs
        .get(e_shstrndx)
        .map(|s| section_slice(data, s.offset, s.size))
        .unwrap_or(&[]);

    let mut sections = Vec::new();
    let mut imports = BTreeSet::new();
    let mut exports = BTreeSet::new();
    let mut libraries = BTreeSet::new();
    let mut rpaths = BTreeSet::new();
    let mut bind_now = false;
    let mut has_canary = false;
    let mut has_fortify = false;

    for s in &raw_secs {
        let name = read_cstr(shstrtab, s.name_off as usize).unwrap_or_default();
        if !name.is_empty() && s.size > 0 {
            let body = section_slice(data, s.offset, s.size);
            let writable = (s.flags & SHF_WRITE) != 0;
            let executable = (s.flags & SHF_EXECINSTR) != 0;
            if writable && executable {
                rwx_sections.push(name.clone());
            }
            sections.push(SectionInfo {
                name: name.clone(),
                size: s.size,
                entropy: entropy::shannon(body),
                sha256: sha256::hex(body),
                writable,
                executable,
            });
        }

        if s.sh_type == SHT_DYNSYM || s.sh_type == SHT_SYMTAB {
            let strtab = raw_secs
                .get(s.link as usize)
                .map(|st| section_slice(data, st.offset, st.size))
                .unwrap_or(&[]);
            let entsz = if s.entsize > 0 {
                s.entsize as usize
            } else if bits == 64 {
                24
            } else {
                16
            };
            let table = section_slice(data, s.offset, s.size);
            let mut pos = 0usize;
            while pos + entsz <= table.len() && imports.len() + exports.len() < 4000 {
                let (st_name, st_shndx) = if bits == 64 {
                    (
                        read_u32(table, pos, le).unwrap_or(0),
                        read_u16(table, pos + 6, le).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(table, pos, le).unwrap_or(0),
                        read_u16(table, pos + 14, le).unwrap_or(0),
                    )
                };
                if st_name > 0 {
                    if let Some(sym) = read_cstr(strtab, st_name as usize) {
                        if !sym.is_empty() {
                            if sym.contains("__stack_chk_fail") {
                                has_canary = true;
                            }
                            if sym.ends_with("_chk") {
                                has_fortify = true;
                            }
                            if st_shndx == 0 {
                                imports.insert(sym);
                            } else if s.sh_type == SHT_DYNSYM {
                                exports.insert(sym);
                            }
                        }
                    }
                }
                pos += entsz;
            }
        }

        if s.sh_type == SHT_DYNAMIC {
            let dynstr = raw_secs
                .get(s.link as usize)
                .map(|st| section_slice(data, st.offset, st.size))
                .unwrap_or(&[]);
            parse_dynamic(
                section_slice(data, s.offset, s.size),
                dynstr,
                bits,
                le,
                &mut libraries,
                &mut rpaths,
                &mut bind_now,
            );
        }
    }

    // Fallback: parse dynamic section from PT_DYNAMIC if section headers were stripped.
    if libraries.is_empty() {
        if let Some((dyn_off, dyn_sz)) = dyn_ph {
            let dyn_slice = section_slice(data, dyn_off, dyn_sz);
            let mut dummy_str: &[u8] = &[];
            for s in &raw_secs {
                if read_cstr(shstrtab, s.name_off as usize).as_deref() == Some(".dynstr") {
                    dummy_str = section_slice(data, s.offset, s.size);
                    break;
                }
            }
            if !dummy_str.is_empty() {
                parse_dynamic(
                    dyn_slice,
                    dummy_str,
                    bits,
                    le,
                    &mut libraries,
                    &mut rpaths,
                    &mut bind_now,
                );
            }
        }
    }

    let relro = if has_relro && bind_now {
        "full"
    } else if has_relro {
        "partial"
    } else {
        "none"
    };

    Ok(BinaryReport {
        format: if bits == 64 { "ELF64" } else { "ELF32" }.to_string(),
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
            pie: Some(e_type == ET_DYN),
            nx: Some(!stack_exec),
            relro: Some(relro.to_string()),
            stack_canary: Some(has_canary),
            fortify: Some(has_fortify),
            rwx_sections,
            ..Default::default()
        },
        strings: Default::default(),
    })
}

fn parse_dynamic(
    dyn_data: &[u8],
    dynstr: &[u8],
    bits: u8,
    le: bool,
    libraries: &mut BTreeSet<String>,
    rpaths: &mut BTreeSet<String>,
    bind_now: &mut bool,
) {
    let step = if bits == 64 { 16 } else { 8 };
    let mut pos = 0usize;
    while pos + step <= dyn_data.len() {
        let (tag, val) = if bits == 64 {
            (
                read_u64(dyn_data, pos, le).unwrap_or(0),
                read_u64(dyn_data, pos + 8, le).unwrap_or(0),
            )
        } else {
            (
                read_u32(dyn_data, pos, le).unwrap_or(0) as u64,
                read_u32(dyn_data, pos + 4, le).unwrap_or(0) as u64,
            )
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_NEEDED => {
                if let Some(lib) = read_cstr(dynstr, val as usize) {
                    if !lib.is_empty() {
                        libraries.insert(lib);
                    }
                }
            }
            DT_RPATH | DT_RUNPATH => {
                if let Some(rp) = read_cstr(dynstr, val as usize) {
                    if !rp.is_empty() {
                        rpaths.insert(rp);
                    }
                }
            }
            DT_BIND_NOW => *bind_now = true,
            DT_FLAGS => {
                if val & DF_BIND_NOW != 0 {
                    *bind_now = true;
                }
            }
            DT_FLAGS_1 if val & DF_1_NOW != 0 => {
                *bind_now = true;
            }
            _ => {}
        }
        pos += step;
    }
}
