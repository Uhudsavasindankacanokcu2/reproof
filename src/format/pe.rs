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

    // Debug directory CodeView RSDS PDB path.
    let mut pdb_path: Option<String> = None;
    if dbg_rva > 0 && dbg_sz >= 28 {
        if let Some(doff) = rva_to_off(dbg_rva) {
            let count = (dbg_sz as usize / 28).min(16);
            for i in 0..count {
                let entry = doff + i * 28;
                let dtype = read_u32(data, entry + 12, true).unwrap_or(0);
                let sz_data = read_u32(data, entry + 16, true).unwrap_or(0) as usize;
                let ptr_raw = read_u32(data, entry + 24, true).unwrap_or(0) as usize;
                if dtype == 2
                    && sz_data >= 25
                    && ptr_raw + 25 <= data.len()
                    && data.get(ptr_raw..ptr_raw + 4) == Some(b"RSDS")
                {
                    if let Some(p) = read_cstr(data, ptr_raw + 24) {
                        if !p.is_empty() {
                            pdb_path = Some(p);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Trailing overlay bytes (excluding trailing Authenticode certificate table).
    let file_len = data.len() as u64;
    let mut overlay_bytes = file_len.saturating_sub(max_sec_end);
    if cert_off >= max_sec_end && cert_sz > 0 && cert_off.saturating_add(cert_sz) <= file_len {
        overlay_bytes = overlay_bytes.saturating_sub(cert_sz);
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
        init_array_count: 0,
        ifunc_count: 0,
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
