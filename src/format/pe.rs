use std::collections::BTreeSet;

use crate::entropy;
use crate::sha256;

use super::{
    detect_packer_name, read_cstr, read_u16, read_u32, section_slice, BinaryReport, Hardening,
    SectionInfo,
};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

pub fn parse(data: &[u8]) -> Result<BinaryReport, String> {
    if data.len() < 0x40 {
        return Err("truncated DOS header".to_string());
    }
    let pe_off = read_u32(data, 0x3c, true).ok_or("missing PE offset")? as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("invalid PE signature".to_string());
    }

    let coff = pe_off + 4;
    let machine = read_u16(data, coff, true).ok_or("truncated COFF machine")?;
    let num_sections = read_u16(data, coff + 2, true).ok_or("truncated section count")? as usize;
    let pe_timestamp = read_u32(data, coff + 4, true);
    let opt_size =
        read_u16(data, coff + 16, true).ok_or("truncated optional header size")? as usize;

    let arch = match machine {
        0x014c => "x86",
        0x8664 => "x86_64",
        0xaa64 => "arm64",
        0x01c0 => "arm",
        _ => "unknown",
    }
    .to_string();

    let opt = coff + 20;
    let opt_magic = read_u16(data, opt, true).ok_or("truncated PE optional magic")?;
    let (bits, dll_chars, data_dir_off) = match opt_magic {
        0x10b => (32u8, read_u16(data, opt + 70, true).unwrap_or(0), opt + 96),
        0x20b => (64u8, read_u16(data, opt + 70, true).unwrap_or(0), opt + 112),
        _ => return Err("unsupported PE optional header magic".to_string()),
    };

    let exp_rva = read_u32(data, data_dir_off, true).unwrap_or(0);
    let exp_sz = read_u32(data, data_dir_off + 4, true).unwrap_or(0);
    let imp_rva = read_u32(data, data_dir_off + 8, true).unwrap_or(0);
    let imp_sz = read_u32(data, data_dir_off + 12, true).unwrap_or(0);
    // DataDirectory[4] is Security (file offset, not RVA).
    let cert_off = read_u32(data, data_dir_off + 4 * 8, true).unwrap_or(0) as u64;
    let cert_sz = read_u32(data, data_dir_off + 4 * 8 + 4, true).unwrap_or(0) as u64;
    // DataDirectory[6] is Debug Directory.
    let dbg_rva = read_u32(data, data_dir_off + 6 * 8, true).unwrap_or(0);
    let dbg_sz = read_u32(data, data_dir_off + 6 * 8 + 4, true).unwrap_or(0);
    // DataDirectory[13] is Delay-Load Import Directory.
    let delay_rva = read_u32(data, data_dir_off + 13 * 8, true).unwrap_or(0);
    let delay_sz = read_u32(data, data_dir_off + 13 * 8 + 4, true).unwrap_or(0);

    let sec_off = opt + opt_size;
    let mut sections = Vec::new();
    let mut rwx_sections = Vec::new();
    let mut packers = BTreeSet::new();
    let mut sec_maps: Vec<(u32, u32, u32)> = Vec::new();
    let mut max_sec_end = (sec_off + num_sections.min(128) * 40) as u64;

    for i in 0..num_sections.min(128) {
        let off = sec_off + i * 40;
        if off + 40 > data.len() {
            break;
        }
        let name_bytes = &data[off..off + 8];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();
        if let Some(p) = detect_packer_name(&name) {
            packers.insert(p.to_string());
        }
        let vsize = read_u32(data, off + 8, true).unwrap_or(0);
        let vaddr = read_u32(data, off + 12, true).unwrap_or(0);
        let raw_size = read_u32(data, off + 16, true).unwrap_or(0);
        let raw_ptr = read_u32(data, off + 20, true).unwrap_or(0);
        let chars = read_u32(data, off + 36, true).unwrap_or(0);
        let writable = (chars & IMAGE_SCN_MEM_WRITE) != 0;
        let executable = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
        if writable && executable {
            rwx_sections.push(name.clone());
        }
        if raw_size > 0 {
            let end = (raw_ptr as u64).saturating_add(raw_size as u64);
            if end > max_sec_end {
                max_sec_end = end;
            }
        }
        sec_maps.push((vaddr, vsize.max(raw_size), raw_ptr));
        let body = section_slice(data, raw_ptr as u64, raw_size as u64);
        sections.push(SectionInfo {
            name,
            size: raw_size as u64,
            entropy: entropy::shannon(body),
            sha256: sha256::hex(body),
            writable,
            executable,
        });
    }

    let rva_to_off = |rva: u32| -> Option<usize> {
        for &(va, vsz, rp) in &sec_maps {
            if rva >= va && rva < va.saturating_add(vsz) {
                return Some((rp as usize).saturating_add((rva - va) as usize));
            }
        }
        None
    };

    let mut libraries = BTreeSet::new();
    let mut imports = BTreeSet::new();
    if imp_rva > 0 && imp_sz >= 20 {
        if let Some(mut off) = rva_to_off(imp_rva) {
            for _ in 0..256 {
                let ilt_rva = read_u32(data, off, true).unwrap_or(0);
                let name_rva = read_u32(data, off + 12, true).unwrap_or(0);
                let iat_rva = read_u32(data, off + 16, true).unwrap_or(0);
                if name_rva == 0 && ilt_rva == 0 {
                    break;
                }
                if let Some(noff) = rva_to_off(name_rva) {
                    if let Some(dll) = read_cstr(data, noff) {
                        if !dll.is_empty() {
                            libraries.insert(dll);
                        }
                    }
                }
                let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
                parse_thunk_table(data, thunk_rva, bits, &rva_to_off, &mut imports);
                off += 20;
            }
        }
    }

    // Delay-load imports (IMAGE_DELAYLOAD_DESCRIPTOR: 32 bytes).
    if delay_rva > 0 && delay_sz >= 32 {
        if let Some(mut off) = rva_to_off(delay_rva) {
            for _ in 0..128 {
                let dll_rva = read_u32(data, off + 4, true).unwrap_or(0);
                let int_rva = read_u32(data, off + 16, true).unwrap_or(0);
                if dll_rva == 0 {
                    break;
                }
                if let Some(noff) = rva_to_off(dll_rva) {
                    if let Some(dll) = read_cstr(data, noff) {
                        if !dll.is_empty() {
                            libraries.insert(dll);
                        }
                    }
                }
                if int_rva > 0 {
                    parse_thunk_table(data, int_rva, bits, &rva_to_off, &mut imports);
                }
                off += 32;
            }
        }
    }

    // Exports (IMAGE_EXPORT_DIRECTORY).
    let mut exports = BTreeSet::new();
    if exp_rva > 0 && exp_sz >= 40 {
        if let Some(eoff) = rva_to_off(exp_rva) {
            let num_names = read_u32(data, eoff + 24, true).unwrap_or(0) as usize;
            let names_rva = read_u32(data, eoff + 32, true).unwrap_or(0);
            if let Some(noff) = rva_to_off(names_rva) {
                for i in 0..num_names.min(2048) {
                    let Some(sym_rva) = read_u32(data, noff + i * 4, true) else {
                        break;
                    };
                    if let Some(soff) = rva_to_off(sym_rva) {
                        if let Some(name) = read_cstr(data, soff) {
                            if !name.is_empty() {
                                exports.insert(name);
                            }
                        }
                    }
                }
            }
        }
    }

    // Debug directory CodeView RSDS PDB path + IMAGE_DEBUG_TYPE_REPRO (type 16).
    let mut pdb_path: Option<String> = None;
    let mut pe_repro: Option<bool> = None;
    if dbg_rva > 0 && dbg_sz >= 28 {
        if let Some(doff) = rva_to_off(dbg_rva) {
            pe_repro = Some(false);
            let count = (dbg_sz as usize / 28).min(16);
            for i in 0..count {
                let entry = doff + i * 28;
                let dtype = read_u32(data, entry + 12, true).unwrap_or(0);
                let sz_data = read_u32(data, entry + 16, true).unwrap_or(0) as usize;
                let ptr_raw = read_u32(data, entry + 24, true).unwrap_or(0) as usize;
                if dtype == 16 {
                    pe_repro = Some(true);
                } else if dtype == 2
                    && pdb_path.is_none()
                    && sz_data >= 25
                    && ptr_raw + 25 <= data.len()
                    && data.get(ptr_raw..ptr_raw + 4) == Some(b"RSDS")
                {
                    if let Some(p) = read_cstr(data, ptr_raw + 24) {
                        if !p.is_empty() {
                            pdb_path = Some(p);
                        }
                    }
                }
            }
        }
    }

    // Trailing overlay bytes (excluding trailing Authenticode certificate table).
    let file_len = data.len() as u64;
    let mut overlay_bytes = file_len.saturating_sub(max_sec_end);
    let mut pe_signer: Option<String> = None;
    if cert_off >= max_sec_end && cert_sz > 0 && cert_off.saturating_add(cert_sz) <= file_len {
        overlay_bytes = overlay_bytes.saturating_sub(cert_sz);
    }
    if cert_off > 0 && cert_sz >= 8 && cert_off.saturating_add(8) <= file_len {
        let end = cert_off.saturating_add(cert_sz).min(file_len) as usize;
        let start = (cert_off as usize).saturating_add(8);
        if start < end {
            pe_signer = extract_authenticode_signer(&data[start..end]);
        }
    }

    Ok(BinaryReport {
        format: if bits == 64 { "PE32+" } else { "PE32" }.to_string(),
        arch,
        bits,
        endian: "little".to_string(),
        size: 0,
        sha256: String::new(),
        slices: Vec::new(),
        fat_asymmetry: Vec::new(),
        interp: None,
        build_id: None,
        uuid: None,
        min_os: None,
        symbol_versions: BTreeSet::new(),
        max_glibc: None,
        compiler: None,
        dwarf_producer: None,
        debuglink: None,
        pe_repro,
        macho_encrypted: None,
        linker_options: BTreeSet::new(),
        go_deps: std::collections::BTreeMap::new(),
        init_array_count: 0,
        preinit_array_count: 0,
        ifunc_count: 0,
        pe_timestamp,
        overlay_bytes,
        packers,
        pdb_path,
        sections,
        imports,
        exports,
        libraries,
        rpaths: BTreeSet::new(),
        hardening: Hardening {
            pie: Some((dll_chars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0),
            nx: Some((dll_chars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0),
            cfg: Some((dll_chars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0),
            high_entropy_va: Some((dll_chars & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0),
            code_signed: Some(cert_off > 0 && cert_sz > 0),
            pe_signer,
            rwx_sections,
            ..Default::default()
        },
        strings: Default::default(),
    })
}

fn parse_thunk_table(
    data: &[u8],
    thunk_rva: u32,
    bits: u8,
    rva_to_off: &dyn Fn(u32) -> Option<usize>,
    imports: &mut BTreeSet<String>,
) {
    let Some(mut toff) = rva_to_off(thunk_rva) else {
        return;
    };
    let step = if bits == 64 { 8 } else { 4 };
    for _ in 0..512 {
        let entry = if bits == 64 {
            let lo = read_u32(data, toff, true).unwrap_or(0) as u64;
            let hi = read_u32(data, toff + 4, true).unwrap_or(0) as u64;
            lo | (hi << 32)
        } else {
            read_u32(data, toff, true).unwrap_or(0) as u64
        };
        if entry == 0 {
            break;
        }
        let is_ord = if bits == 64 {
            (entry & (1u64 << 63)) != 0
        } else {
            (entry & (1u64 << 31)) != 0
        };
        if !is_ord {
            let hint_rva = (entry & 0x7fff_ffff) as u32;
            if let Some(hoff) = rva_to_off(hint_rva) {
                if let Some(fn_name) = read_cstr(data, hoff + 2) {
                    if !fn_name.is_empty() {
                        imports.insert(fn_name);
                    }
                }
            }
        }
        toff += step;
    }
}

fn read_der_tlv(data: &[u8], off: usize) -> Option<(u8, usize, usize, usize)> {
    let &tag = data.get(off)?;
    let &len_b = data.get(off + 1)?;
    let (len, hdr_len) = if len_b & 0x80 == 0 {
        (len_b as usize, 2usize)
    } else {
        let num_bytes = (len_b & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let slice = data.get(off + 2..off + 2 + num_bytes)?;
        let mut v = 0usize;
        for &b in slice {
            v = v.checked_shl(8)?.checked_add(b as usize)?;
        }
        (v, 2 + num_bytes)
    };
    let val_start = off.checked_add(hdr_len)?;
    let val_end = val_start.checked_add(len)?;
    if val_end > data.len() {
        return None;
    }
    Some((tag, val_start, val_end, val_end))
}

fn walk_der_names(
    data: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    budget: &mut usize,
    cns: &mut Vec<String>,
    orgs: &mut Vec<String>,
) {
    if depth > 14 || *budget == 0 {
        return;
    }
    let mut pos = start;
    while pos < end && *budget > 0 {
        *budget -= 1;
        let Some((tag, vstart, vend, next)) = read_der_tlv(&data[..end], pos) else {
            break;
        };
        if tag == 0x30 {
            // Check for AttributeTypeAndValue: SEQUENCE { OID, String }
            if let Some((t1, o1s, o1e, after_oid)) = read_der_tlv(&data[..vend], vstart) {
                if t1 == 0x06 {
                    let oid = &data[o1s..o1e];
                    let is_cn = oid == [0x55, 0x04, 0x03];
                    let is_org = oid == [0x55, 0x04, 0x0a];
                    if is_cn || is_org {
                        if let Some((t2, s2s, s2e, _)) = read_der_tlv(&data[..vend], after_oid) {
                            if matches!(t2, 0x0c | 0x13 | 0x14 | 0x16) {
                                if let Ok(s) = std::str::from_utf8(&data[s2s..s2e]) {
                                    let trimmed = s.trim();
                                    if !trimmed.is_empty() && trimmed.len() <= 128 {
                                        if is_cn {
                                            cns.push(trimmed.to_string());
                                        } else {
                                            orgs.push(trimmed.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        pos = next;
                        continue;
                    }
                }
            }
            walk_der_names(data, vstart, vend, depth + 1, budget, cns, orgs);
        } else if tag == 0x31 || (tag & 0xc0 == 0x80 && tag & 0x20 != 0) {
            // SET or constructed context-specific wrapper ([0], [1], ...).
            walk_der_names(data, vstart, vend, depth + 1, budget, cns, orgs);
        }
        pos = next;
    }
}

pub(crate) fn extract_authenticode_signer(pkcs7: &[u8]) -> Option<String> {
    let mut cns = Vec::new();
    let mut orgs = Vec::new();
    let mut budget = 4096usize;
    let limit = pkcs7.len().min(256 * 1024);
    walk_der_names(
        &pkcs7[..limit],
        0,
        limit,
        0,
        &mut budget,
        &mut cns,
        &mut orgs,
    );

    let is_infra = |s: &str| {
        let low = s.to_ascii_lowercase();
        low.contains("root")
            || low.contains("authority")
            || low.contains("timestamp")
            || low.contains("tsa")
            || low.contains("signing ca")
            || low.contains("intermediate")
            || low.ends_with(" ca")
    };
    if let Some(leaf) = cns.iter().find(|s| !is_infra(s)) {
        return Some(leaf.clone());
    }
    if let Some(first) = cns.first() {
        return Some(first.clone());
    }
    orgs.into_iter().next()
}
