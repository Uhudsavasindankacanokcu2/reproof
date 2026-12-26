use std::collections::BTreeSet;

use crate::entropy;
use crate::sha256;

use super::{
    detect_packer_name, hex_lower, read_cstr, read_u16, read_u32, read_u64, section_slice,
    BinaryReport, Hardening, SectionInfo,
};

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const SHT_SYMTAB: u32 = 2;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOTE: u32 = 7;
const SHT_DYNSYM: u32 = 11;
const SHT_INIT_ARRAY: u32 = 14;
const SHT_PREINIT_ARRAY: u32 = 16;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;

const STT_GNU_IFUNC: u8 = 10;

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
const DT_PREINIT_ARRAY: u64 = 32;
const DT_PREINIT_ARRAYSZ: u64 = 33;
const DF_BIND_NOW: u64 = 0x8;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_NOW: u64 = 0x1;

const NT_GNU_BUILD_ID: u32 = 3;
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;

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
    let mut interp: Option<String> = None;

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
            PT_INTERP => {
                let s = section_slice(data, p_offset, p_filesz);
                if let Some(ip) = read_cstr(s, 0) {
                    if !ip.is_empty() {
                        interp = Some(ip);
                    }
                }
            }
            _ => {}
        }
        if (p_flags & PF_W != 0) && (p_flags & PF_X != 0) {
            rwx_sections.push(format!("PHDR[{i}]"));
        }
    }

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
    let mut packers = BTreeSet::new();
    let mut bind_now = false;
    let mut has_canary = false;
    let mut has_fortify = false;
    let mut build_id: Option<String> = None;
    let mut cfi: Option<bool> = None;
    let mut init_array_count: usize = 0;
    let mut preinit_array_count: usize = 0;
    let mut ifunc_count: usize = 0;
    let mut symbol_versions = BTreeSet::new();
    let mut dbg_info: &[u8] = &[];
    let mut dbg_abbrev: &[u8] = &[];
    let mut dbg_str: &[u8] = &[];
    let mut dbg_line_str: &[u8] = &[];
    let mut debuglink: Option<String> = None;

    for s in &raw_secs {
        let name = read_cstr(shstrtab, s.name_off as usize).unwrap_or_default();
        if !name.is_empty() {
            if let Some(p) = detect_packer_name(&name) {
                packers.insert(p.to_string());
            }
            if s.size > 0 {
                let body = section_slice(data, s.offset, s.size);
                match name.as_str() {
                    ".debug_info" => dbg_info = body,
                    ".debug_abbrev" => dbg_abbrev = body,
                    ".debug_str" => dbg_str = body,
                    ".debug_line_str" => dbg_line_str = body,
                    ".gnu_debuglink" => debuglink = parse_gnu_debuglink(body, le),
                    _ => {}
                }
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
        }

        if s.sh_type == SHT_INIT_ARRAY && s.size > 0 {
            let entry_sz = (bits / 8) as u64;
            if let Some(count) = s.size.checked_div(entry_sz) {
                init_array_count = init_array_count.saturating_add(count as usize);
            }
        }

        if s.sh_type == SHT_PREINIT_ARRAY && s.size > 0 {
            let entry_sz = (bits / 8) as u64;
            if let Some(count) = s.size.checked_div(entry_sz) {
                preinit_array_count = preinit_array_count.saturating_add(count as usize);
            }
        }

        if s.sh_type == SHT_NOTE && s.size >= 12 {
            let note_data = section_slice(data, s.offset, s.size);
            parse_notes(note_data, bits, le, &mut build_id, &mut cfi);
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
                let (st_name, st_info, st_shndx) = if bits == 64 {
                    (
                        read_u32(table, pos, le).unwrap_or(0),
                        table.get(pos + 4).copied().unwrap_or(0),
                        read_u16(table, pos + 6, le).unwrap_or(0),
                    )
                } else {
                    (
                        read_u32(table, pos, le).unwrap_or(0),
                        table.get(pos + 12).copied().unwrap_or(0),
                        read_u16(table, pos + 14, le).unwrap_or(0),
                    )
                };
                if (st_info & 0x0f) == STT_GNU_IFUNC {
                    ifunc_count = ifunc_count.saturating_add(1);
                }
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

        if s.sh_type == SHT_GNU_VERNEED && s.size >= 16 {
            let dynstr = raw_secs
                .get(s.link as usize)
                .map(|st| section_slice(data, st.offset, st.size))
                .unwrap_or(&[]);
            parse_verneed(
                section_slice(data, s.offset, s.size),
                dynstr,
                le,
                &mut symbol_versions,
            );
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
                &mut preinit_array_count,
            );
        }
    }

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
                    &mut preinit_array_count,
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

    let max_glibc = symbol_versions
        .iter()
        .filter(|v| v.starts_with("GLIBC_"))
        .max_by(|a, b| compare_glibc_version(a, b))
        .cloned();

    let dwarf_producer = if !dbg_info.is_empty() && !dbg_abbrev.is_empty() {
        super::dwarf::extract_producer(dbg_info, dbg_abbrev, dbg_str, dbg_line_str, le)
    } else {
        None
    };

    Ok(BinaryReport {
        format: if bits == 64 { "ELF64" } else { "ELF32" }.to_string(),
        arch,
        bits,
        endian: if le { "little" } else { "big" }.to_string(),
        size: 0,
        sha256: String::new(),
        slices: Vec::new(),
        fat_asymmetry: Vec::new(),
        interp,
        build_id,
        uuid: None,
        min_os: None,
        symbol_versions,
        max_glibc,
        compiler: None,
        dwarf_producer,
        debuglink,
        pe_repro: None,
        macho_encrypted: None,
        linker_options: BTreeSet::new(),
        go_deps: std::collections::BTreeMap::new(),
        init_array_count,
        preinit_array_count,
        ifunc_count,
        pe_timestamp: None,
        overlay_bytes: 0,
        packers,
        pdb_path: None,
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
            cfi,
            rwx_sections,
            ..Default::default()
        },
        strings: Default::default(),
    })
}

fn parse_gnu_debuglink(body: &[u8], le: bool) -> Option<String> {
    let fname = read_cstr(body, 0)?;
    if fname.is_empty() {
        return None;
    }
    let aligned = (fname.len() + 1 + 3) & !3;
    if let Some(crc) = read_u32(body, aligned, le) {
        Some(format!("{fname} (crc32=0x{crc:08x})"))
    } else {
        Some(fname)
    }
}

fn parse_notes(
    data: &[u8],
    bits: u8,
    le: bool,
    build_id: &mut Option<String>,
    cfi: &mut Option<bool>,
) {
    let mut pos = 0usize;
    let align = if bits == 64 { 8usize } else { 4usize };
    while pos + 12 <= data.len() {
        let namesz = read_u32(data, pos, le).unwrap_or(0) as usize;
        let descsz = read_u32(data, pos + 4, le).unwrap_or(0) as usize;
        let ntype = read_u32(data, pos + 8, le).unwrap_or(0);
        pos += 12;

        let name_end = pos.saturating_add(namesz);
        if name_end > data.len() {
            break;
        }
        let name = read_cstr(&data[pos..name_end], 0).unwrap_or_default();
        let name_padded = (namesz + 3) & !3;
        pos = pos.saturating_add(name_padded);

        let desc_end = pos.saturating_add(descsz);
        if desc_end > data.len() {
            break;
        }
        let desc = &data[pos..desc_end];
        let desc_padded = (descsz + 3) & !3;
        pos = pos.saturating_add(desc_padded);

        if name != "GNU" {
            continue;
        }
        match ntype {
            NT_GNU_BUILD_ID if !desc.is_empty() && build_id.is_none() => {
                *build_id = Some(hex_lower(desc));
            }
            NT_GNU_PROPERTY_TYPE_0 => {
                let mut p = 0usize;
                while p + 8 <= desc.len() {
                    let pr_type = read_u32(desc, p, le).unwrap_or(0);
                    let pr_datasz = read_u32(desc, p + 4, le).unwrap_or(0) as usize;
                    p += 8;
                    if p.saturating_add(pr_datasz) > desc.len() {
                        break;
                    }
                    if pr_datasz >= 4
                        && (pr_type == GNU_PROPERTY_X86_FEATURE_1_AND
                            || pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND)
                    {
                        let flags = read_u32(desc, p, le).unwrap_or(0);
                        // IBT(0x1)|SHSTK(0x2) on x86_64, BTI(0x1)|PAC(0x2) on AArch64.
                        let enabled = (flags & 0x3) != 0;
                        *cfi = Some(cfi.unwrap_or(false) || enabled);
                    }
                    let step = (pr_datasz + align - 1) & !(align - 1);
                    p = p.saturating_add(step);
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_dynamic(
    dyn_data: &[u8],
    dynstr: &[u8],
    bits: u8,
    le: bool,
    libraries: &mut BTreeSet<String>,
    rpaths: &mut BTreeSet<String>,
    bind_now: &mut bool,
    preinit_array_count: &mut usize,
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
            DT_PREINIT_ARRAY if val != 0 && *preinit_array_count == 0 => {
                *preinit_array_count = 1;
            }
            DT_PREINIT_ARRAYSZ if val > 0 => {
                let entry_sz = (bits / 8) as u64;
                if let Some(count) = val.checked_div(entry_sz) {
                    if (count as usize) > *preinit_array_count {
                        *preinit_array_count = count as usize;
                    }
                }
            }
            _ => {}
        }
        pos += step;
    }
}

fn parse_verneed(verneed: &[u8], dynstr: &[u8], le: bool, out: &mut BTreeSet<String>) {
    let mut vn_off = 0usize;
    for _ in 0..256 {
        if vn_off.saturating_add(16) > verneed.len() {
            break;
        }
        let vn_cnt = read_u16(verneed, vn_off + 2, le).unwrap_or(0) as usize;
        let vn_aux = read_u32(verneed, vn_off + 8, le).unwrap_or(0) as usize;
        let vn_next = read_u32(verneed, vn_off + 12, le).unwrap_or(0) as usize;
        if vn_aux > 0 {
            let mut aux_off = vn_off.saturating_add(vn_aux);
            for _ in 0..vn_cnt.min(512) {
                if aux_off.saturating_add(16) > verneed.len() {
                    break;
                }
                let vna_name = read_u32(verneed, aux_off + 8, le).unwrap_or(0) as usize;
                let vna_next = read_u32(verneed, aux_off + 12, le).unwrap_or(0) as usize;
                if let Some(name) = read_cstr(dynstr, vna_name) {
                    if !name.is_empty() {
                        out.insert(name);
                    }
                }
                if vna_next == 0 {
                    break;
                }
                let Some(next) = aux_off.checked_add(vna_next) else {
                    break;
                };
                if next <= aux_off {
                    break;
                }
                aux_off = next;
            }
        }
        if vn_next == 0 {
            break;
        }
        let Some(next) = vn_off.checked_add(vn_next) else {
            break;
        };
        if next <= vn_off {
            break;
        }
        vn_off = next;
    }
}

pub fn parse_glibc_tuple(s: &str) -> (u32, u32, u32) {
    let trimmed = s.strip_prefix("GLIBC_").unwrap_or(s);
    let mut parts = trimmed.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

pub fn compare_glibc_version(a: &str, b: &str) -> std::cmp::Ordering {
    parse_glibc_tuple(a).cmp(&parse_glibc_tuple(b))
}
