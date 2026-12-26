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
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_LINKER_OPTION: u32 = 0x2d;
const LC_RPATH: u32 = 0x8000_001c;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const MH_PIE: u32 = 0x0020_0000;
const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_RUNTIME: u32 = 0x0001_0000;

pub fn is_macho_or_fat(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let ml = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    matches!(
        m,
        FAT_MAGIC
            | FAT_CIGAM
            | FAT_MAGIC_64
            | FAT_CIGAM_64
            | MH_MAGIC
            | MH_CIGAM
            | MH_MAGIC_64
            | MH_CIGAM_64
    ) || matches!(ml, MH_MAGIC | MH_MAGIC_64)
}

pub fn parse_with_slice(data: &[u8], wanted_slice: Option<&str>) -> Result<BinaryReport, String> {
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let is_fat32 = magic_be == FAT_MAGIC || magic_be == FAT_CIGAM;
    let is_fat64 = magic_be == FAT_MAGIC_64 || magic_be == FAT_CIGAM_64;
    if is_fat32 || is_fat64 {
        let fat_le = magic_be == FAT_CIGAM || magic_be == FAT_CIGAM_64;
        let nfat = read_u32(data, 4, fat_le).unwrap_or(0) as usize;
        if nfat == 0 {
            return Err("empty Mach-O fat binary".to_string());
        }
        let mut parsed_slices: Vec<BinaryReport> = Vec::new();
        for i in 0..nfat.min(16) {
            let (slice_off, slice_sz) = if is_fat64 {
                let off = 8 + i * 32;
                let so = read_u64(data, off + 8, fat_le).unwrap_or(0) as usize;
                let ss = read_u64(data, off + 16, fat_le).unwrap_or(0) as usize;
                (so, ss)
            } else {
                let off = 8 + i * 20;
                let so = read_u32(data, off + 8, fat_le).unwrap_or(0) as usize;
                let ss = read_u32(data, off + 12, fat_le).unwrap_or(0) as usize;
                (so, ss)
            };
            let end = slice_off.saturating_add(slice_sz).min(data.len());
            if slice_off >= end {
                continue;
            }
            if let Ok(r) = parse_thin(&data[slice_off..end]) {
                parsed_slices.push(r);
            }
        }
        if parsed_slices.is_empty() {
            return Err("no valid slices found in Mach-O fat binary".to_string());
        }

        let slice_names: Vec<String> = parsed_slices.iter().map(|s| s.arch.clone()).collect();
        let asymmetry = detect_fat_asymmetry(&parsed_slices);

        let chosen_idx = if let Some(want) = wanted_slice {
            parsed_slices
                .iter()
                .position(|s| s.arch.eq_ignore_ascii_case(want))
                .ok_or_else(|| {
                    format!(
                        "slice {want:?} not found (available: {})",
                        slice_names.join(", ")
                    )
                })?
        } else {
            parsed_slices
                .iter()
                .position(|s| s.arch == "arm64")
                .unwrap_or(0)
        };

        let mut report = parsed_slices.swap_remove(chosen_idx);
        report.format = format!("FAT/{}", report.format);
        report.slices = slice_names;
        report.fat_asymmetry = asymmetry;
        return Ok(report);
    }
    parse_thin(data)
}

fn detect_fat_asymmetry(slices: &[BinaryReport]) -> Vec<String> {
    if slices.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let check_bool =
        |label: &str, f: &dyn Fn(&BinaryReport) -> Option<bool>, out: &mut Vec<String>| {
            let vals: Vec<String> = slices
                .iter()
                .map(|s| {
                    format!(
                        "{}={}",
                        s.arch,
                        match f(s) {
                            Some(true) => "yes",
                            Some(false) => "no",
                            None => "n/a",
                        }
                    )
                })
                .collect();
            let distinct: BTreeSet<Option<bool>> = slices.iter().map(f).collect();
            if distinct.len() > 1 {
                out.push(format!("{label} mismatch ({})", vals.join(", ")));
            }
        };
    check_bool("code_signed", &|s| s.hardening.code_signed, &mut out);
    check_bool(
        "hardened_runtime",
        &|s| s.hardening.hardened_runtime,
        &mut out,
    );
    check_bool("adhoc_signed", &|s| s.hardening.adhoc_signed, &mut out);
    check_bool("pie", &|s| s.hardening.pie, &mut out);
    check_bool("nx", &|s| s.hardening.nx, &mut out);
    check_bool("macho_encrypted", &|s| s.macho_encrypted, &mut out);

    let rwx_diff: BTreeSet<bool> = slices
        .iter()
        .map(|s| !s.hardening.rwx_sections.is_empty())
        .collect();
    if rwx_diff.len() > 1 {
        let vals: Vec<String> = slices
            .iter()
            .map(|s| {
                format!(
                    "{}={}",
                    s.arch,
                    if s.hardening.rwx_sections.is_empty() {
                        "clean"
                    } else {
                        "RWX"
                    }
                )
            })
            .collect();
        out.push(format!("rwx_sections mismatch ({})", vals.join(", ")));
    }
    out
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
    let mut adhoc_signed = false;
    let mut hardened_runtime = false;
    let mut signing_id: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut entitlements = BTreeSet::new();
    let mut has_canary = false;
    let mut uuid: Option<String> = None;
    let mut min_os: Option<String> = None;
    let mut macho_encrypted: Option<bool> = None;
    let mut linker_options = BTreeSet::new();

    let mut dbg_info: &[u8] = &[];
    let mut dbg_abbrev: &[u8] = &[];
    let mut dbg_str: &[u8] = &[];
    let mut dbg_line_str: &[u8] = &[];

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
                            if segname == "__DWARF" {
                                match sectname.as_str() {
                                    "__debug_info" => dbg_info = body,
                                    "__debug_abbrev" => dbg_abbrev = body,
                                    "__debug_str" => dbg_str = body,
                                    "__debug_line_str" => dbg_line_str = body,
                                    _ => {}
                                }
                            }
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
            LC_UUID if cmdsz >= 24 => {
                if let Some(u) = data.get(off + 8..off + 24) {
                    uuid = Some(format_uuid(u));
                }
            }
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 if cmdsz >= 20 => {
                let cryptid = read_u32(data, off + 16, le).unwrap_or(0);
                macho_encrypted = Some(cryptid != 0);
            }
            LC_LINKER_OPTION if cmdsz >= 12 => {
                let count = read_u32(data, off + 8, le).unwrap_or(0) as usize;
                let mut p = off + 12;
                let end = off + cmdsz;
                for _ in 0..count.min(32) {
                    if p >= end {
                        break;
                    }
                    if let Some(opt) = read_cstr(&data[..end], p) {
                        let step = opt.len() + 1;
                        if !opt.is_empty() {
                            linker_options.insert(opt);
                        }
                        p = p.saturating_add(step);
                    } else {
                        break;
                    }
                }
            }
            LC_BUILD_VERSION if cmdsz >= 24 => {
                let platform = read_u32(data, off + 8, le).unwrap_or(0);
                let minos = read_u32(data, off + 12, le).unwrap_or(0);
                let sdk = read_u32(data, off + 16, le).unwrap_or(0);
                let pname = match platform {
                    1 => "macOS",
                    2 => "iOS",
                    3 => "tvOS",
                    4 => "watchOS",
                    6 => "MacCatalyst",
                    7 => "iOSSim",
                    8 => "tvOSSim",
                    9 => "watchOSSim",
                    11 => "visionOS",
                    _ => "unknown",
                };
                min_os = Some(format!(
                    "{pname} {} (sdk {})",
                    format_packed_version(minos),
                    format_packed_version(sdk)
                ));
            }
            LC_DYLD_CHAINED_FIXUPS if cmdsz >= 16 => {
                let dataoff = read_u32(data, off + 8, le).unwrap_or(0) as u64;
                let datasize = read_u32(data, off + 12, le).unwrap_or(0) as u64;
                let blob = section_slice(data, dataoff, datasize);
                parse_chained_fixups(blob, &mut imports, &mut has_canary);
            }
            LC_CODE_SIGNATURE if cmdsz >= 16 => {
                let dataoff = read_u32(data, off + 8, le).unwrap_or(0) as u64;
                let datasize = read_u32(data, off + 12, le).unwrap_or(0) as u64;
                if datasize > 0 {
                    code_signed = true;
                    let sig = section_slice(data, dataoff, datasize);
                    parse_codesig(
                        sig,
                        &mut hardened_runtime,
                        &mut adhoc_signed,
                        &mut signing_id,
                        &mut team_id,
                        &mut entitlements,
                    );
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
        slices: Vec::new(),
        fat_asymmetry: Vec::new(),
        interp: None,
        build_id: None,
        uuid,
        min_os,
        symbol_versions: BTreeSet::new(),
        max_glibc: None,
        compiler: None,
        dwarf_producer: if !dbg_info.is_empty() && !dbg_abbrev.is_empty() {
            super::dwarf::extract_producer(dbg_info, dbg_abbrev, dbg_str, dbg_line_str, le)
        } else {
            None
        },
        debuglink: None,
        pe_repro: None,
        macho_encrypted,
        linker_options,
        go_deps: std::collections::BTreeMap::new(),
        init_array_count: 0,
        preinit_array_count: 0,
        ifunc_count: 0,
        pe_timestamp: None,
        overlay_bytes: 0,
        packers: BTreeSet::new(),
        pdb_path: None,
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
            adhoc_signed: Some(adhoc_signed),
            hardened_runtime: Some(hardened_runtime),
            signing_id,
            team_id,
            entitlements,
            rwx_sections,
            ..Default::default()
        },
        strings: Default::default(),
    })
}

fn parse_codesig(
    sig: &[u8],
    hardened_runtime: &mut bool,
    adhoc_signed: &mut bool,
    signing_id: &mut Option<String>,
    team_id: &mut Option<String>,
    entitlements: &mut BTreeSet<String>,
) {
    // CodeSignature SuperBlob is always big-endian.
    if sig.len() < 12 || read_u32(sig, 0, false) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return;
    }
    let count = read_u32(sig, 8, false).unwrap_or(0) as usize;
    for i in 0..count.min(32) {
        let off = 12 + i * 8;
        let Some(blob_off_u32) = read_u32(sig, off + 4, false) else {
            continue;
        };
        let blob_off = blob_off_u32 as usize;
        if blob_off + 8 > sig.len() {
            continue;
        }
        let Some(magic) = read_u32(sig, blob_off, false) else {
            continue;
        };
        let blob_len = read_u32(sig, blob_off + 4, false).unwrap_or(0) as usize;
        let blob_end = blob_off.saturating_add(blob_len).min(sig.len());
        let blob = &sig[blob_off..blob_end];

        match magic {
            CSMAGIC_CODEDIRECTORY if blob.len() >= 24 => {
                let version = read_u32(blob, 8, false).unwrap_or(0);
                let cd_flags = read_u32(blob, 12, false).unwrap_or(0);
                if cd_flags & CS_RUNTIME != 0 {
                    *hardened_runtime = true;
                }
                if cd_flags & CS_ADHOC != 0 {
                    *adhoc_signed = true;
                }
                let ident_off = read_u32(blob, 20, false).unwrap_or(0) as usize;
                if ident_off > 0 && signing_id.is_none() {
                    if let Some(id) = read_cstr(blob, ident_off) {
                        if !id.is_empty() {
                            *signing_id = Some(id);
                        }
                    }
                }
                if version >= 0x20200 && blob.len() >= 52 && team_id.is_none() {
                    let team_off = read_u32(blob, 48, false).unwrap_or(0) as usize;
                    if team_off > 0 {
                        if let Some(tid) = read_cstr(blob, team_off) {
                            if !tid.is_empty() {
                                *team_id = Some(tid);
                            }
                        }
                    }
                }
            }
            CSMAGIC_EMBEDDED_ENTITLEMENTS if blob.len() > 8 => {
                if let Ok(xml) = std::str::from_utf8(&blob[8..]) {
                    parse_entitlement_keys(xml, entitlements);
                }
            }
            _ => {}
        }
    }
}

fn parse_entitlement_keys(xml: &str, out: &mut BTreeSet<String>) {
    let mut rest = xml;
    while let Some(s) = rest.find("<key>") {
        let after_open = &rest[s + 5..];
        let Some(e) = after_open.find("</key>") else {
            break;
        };
        let key = after_open[..e].trim();
        let after_key = after_open[e + 6..].trim_start();
        if !key.is_empty()
            && !after_key.starts_with("<false/>")
            && !after_key.starts_with("<false />")
        {
            out.insert(key.to_string());
        }
        rest = &after_open[e + 6..];
    }
}

fn fixed_cstr(data: &[u8], off: usize, len: usize) -> String {
    let slice = data.get(off..off + len).unwrap_or(&[]);
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).to_string()
}

fn format_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn format_packed_version(v: u32) -> String {
    let major = (v >> 16) & 0xffff;
    let minor = (v >> 8) & 0xff;
    let patch = v & 0xff;
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    }
}

fn parse_chained_fixups(blob: &[u8], imports: &mut BTreeSet<String>, has_canary: &mut bool) {
    // dyld_chained_fixups_header is 28 bytes, little-endian.
    if blob.len() < 28 {
        return;
    }
    let imports_offset = read_u32(blob, 8, true).unwrap_or(0) as usize;
    let symbols_offset = read_u32(blob, 12, true).unwrap_or(0) as usize;
    let imports_count = read_u32(blob, 16, true).unwrap_or(0) as usize;
    let imports_format = read_u32(blob, 20, true).unwrap_or(0);
    if symbols_offset >= blob.len() || imports_offset >= blob.len() {
        return;
    }
    let syms = &blob[symbols_offset..];
    let entry_size = match imports_format {
        1 => 4usize,
        2 => 8usize,
        3 => 16usize,
        _ => return,
    };
    for i in 0..imports_count.min(4096) {
        let Some(pos) = imports_offset.checked_add(i.saturating_mul(entry_size)) else {
            break;
        };
        if pos.saturating_add(entry_size) > blob.len() {
            break;
        }
        let name_off = match imports_format {
            1 => (read_u32(blob, pos, true).unwrap_or(0) >> 9) as usize,
            2 | 3 => (read_u64(blob, pos, true).unwrap_or(0) >> 32) as usize,
            _ => continue,
        };
        if let Some(raw_sym) = read_cstr(syms, name_off) {
            if raw_sym.is_empty() {
                continue;
            }
            let sym = raw_sym.strip_prefix('_').unwrap_or(&raw_sym).to_string();
            if sym.contains("stack_chk_fail") {
                *has_canary = true;
            }
            imports.insert(sym);
        }
    }
}
