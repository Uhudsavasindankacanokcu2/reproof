use super::{read_cstr, read_u16, read_u32, read_u64};

const DW_AT_PRODUCER: u64 = 0x25;

const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_BLOCK2: u64 = 0x03;
const DW_FORM_BLOCK4: u64 = 0x04;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA4: u64 = 0x06;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_STRING: u64 = 0x08;
const DW_FORM_BLOCK: u64 = 0x09;
const DW_FORM_BLOCK1: u64 = 0x0a;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_SDATA: u64 = 0x0d;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF_ADDR: u64 = 0x10;
const DW_FORM_REF1: u64 = 0x11;
const DW_FORM_REF2: u64 = 0x12;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_REF8: u64 = 0x14;
const DW_FORM_REF_UDATA: u64 = 0x15;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;
const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_STRX: u64 = 0x1a;
const DW_FORM_ADDRX: u64 = 0x1b;
const DW_FORM_REF_SUP4: u64 = 0x1c;
const DW_FORM_STRP_SUP: u64 = 0x1d;
const DW_FORM_DATA16: u64 = 0x1e;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_FORM_REF_SIG8: u64 = 0x20;
const DW_FORM_IMPLICIT_CONST: u64 = 0x21;
const DW_FORM_LOCLISTX: u64 = 0x22;
const DW_FORM_RNGLISTX: u64 = 0x23;
const DW_FORM_REF_SUP8: u64 = 0x24;
const DW_FORM_STRX1: u64 = 0x25;
const DW_FORM_STRX2: u64 = 0x26;
const DW_FORM_STRX3: u64 = 0x27;
const DW_FORM_STRX4: u64 = 0x28;
const DW_FORM_ADDRX1: u64 = 0x29;
const DW_FORM_ADDRX2: u64 = 0x2a;
const DW_FORM_ADDRX3: u64 = 0x2b;
const DW_FORM_ADDRX4: u64 = 0x2c;

/// Parses the first DWARF v2-v5 Compilation Unit root DIE to extract `DW_AT_producer`.
/// Strictly bounds-checked and panic-free on arbitrary malformed inputs.
pub fn extract_producer(
    debug_info: &[u8],
    debug_abbrev: &[u8],
    debug_str: &[u8],
    debug_line_str: &[u8],
    le: bool,
) -> Option<String> {
    if debug_info.len() < 11 || debug_abbrev.is_empty() {
        return None;
    }

    let first_len = read_u32(debug_info, 0, le)?;
    let (dwarf64, mut pos, unit_end) = if first_len == 0xffff_ffff {
        let len64 = read_u64(debug_info, 4, le)? as usize;
        (
            true,
            12usize,
            12usize.saturating_add(len64).min(debug_info.len()),
        )
    } else {
        let len32 = first_len as usize;
        (
            false,
            4usize,
            4usize.saturating_add(len32).min(debug_info.len()),
        )
    };
    let off_sz = if dwarf64 { 8usize } else { 4usize };
    if pos + 2 > unit_end {
        return None;
    }
    let version = read_u16(debug_info, pos, le)?;
    pos += 2;
    if !(2..=5).contains(&version) {
        return None;
    }

    let (abbrev_off, addr_sz) = if version == 5 {
        // DWARF v5 CU header: unit_type (u8), addr_size (u8), debug_abbrev_offset (4/8)
        let _unit_type = *debug_info.get(pos)?;
        let asz = *debug_info.get(pos + 1)? as usize;
        pos += 2;
        let aoff = if dwarf64 {
            read_u64(debug_info, pos, le)? as usize
        } else {
            read_u32(debug_info, pos, le)? as usize
        };
        pos += off_sz;
        (aoff, asz)
    } else {
        // DWARF v2-v4 CU header: debug_abbrev_offset (4/8), addr_size (u8)
        let aoff = if dwarf64 {
            read_u64(debug_info, pos, le)? as usize
        } else {
            read_u32(debug_info, pos, le)? as usize
        };
        pos += off_sz;
        let asz = *debug_info.get(pos)? as usize;
        pos += 1;
        (aoff, asz)
    };

    if pos >= unit_end || abbrev_off >= debug_abbrev.len() || (addr_sz != 4 && addr_sz != 8) {
        return None;
    }

    let (abbrev_code, next_pos) = read_uleb128(debug_info, pos)?;
    pos = next_pos;
    if abbrev_code == 0 {
        return None;
    }

    let attrs = find_abbrev_attrs(debug_abbrev, abbrev_off, abbrev_code)?;
    for (attr, form) in attrs {
        if pos > unit_end {
            break;
        }
        if attr == DW_AT_PRODUCER {
            match form {
                DW_FORM_STRING => {
                    let s = read_cstr(debug_info, pos)?;
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.chars().take(180).collect());
                    }
                    return None;
                }
                DW_FORM_STRP => {
                    let str_off = if dwarf64 {
                        read_u64(debug_info, pos, le)? as usize
                    } else {
                        read_u32(debug_info, pos, le)? as usize
                    };
                    let s = read_cstr(debug_str, str_off)?;
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.chars().take(180).collect());
                    }
                    return None;
                }
                DW_FORM_LINE_STRP => {
                    let str_off = if dwarf64 {
                        read_u64(debug_info, pos, le)? as usize
                    } else {
                        read_u32(debug_info, pos, le)? as usize
                    };
                    let s = read_cstr(debug_line_str, str_off)?;
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.chars().take(180).collect());
                    }
                    return None;
                }
                _ => {}
            }
        }
        pos = skip_form(debug_info, pos, unit_end, form, addr_sz, off_sz, le)?;
    }

    None
}

fn find_abbrev_attrs(abbrev: &[u8], start: usize, target_code: u64) -> Option<Vec<(u64, u64)>> {
    let mut pos = start;
    for _ in 0..256 {
        if pos >= abbrev.len() {
            break;
        }
        let (code, p1) = read_uleb128(abbrev, pos)?;
        pos = p1;
        if code == 0 {
            break;
        }
        let (_tag, p2) = read_uleb128(abbrev, pos)?;
        pos = p2;
        if pos >= abbrev.len() {
            break;
        }
        pos += 1; // has_children byte

        let mut attrs = Vec::new();
        for _ in 0..64 {
            let (attr, p3) = read_uleb128(abbrev, pos)?;
            let (form, p4) = read_uleb128(abbrev, p3)?;
            pos = p4;
            if attr == 0 && form == 0 {
                break;
            }
            if form == DW_FORM_IMPLICIT_CONST {
                let (_, p5) = read_sleb128(abbrev, pos)?;
                pos = p5;
            }
            if code == target_code {
                attrs.push((attr, form));
            }
        }
        if code == target_code {
            return Some(attrs);
        }
    }
    None
}

fn skip_form(
    data: &[u8],
    pos: usize,
    limit: usize,
    form: u64,
    addr_sz: usize,
    off_sz: usize,
    le: bool,
) -> Option<usize> {
    let next = match form {
        DW_FORM_ADDR => pos.checked_add(addr_sz)?,
        DW_FORM_DATA1 | DW_FORM_FLAG | DW_FORM_REF1 | DW_FORM_STRX1 | DW_FORM_ADDRX1 => {
            pos.checked_add(1)?
        }
        DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 | DW_FORM_ADDRX2 => pos.checked_add(2)?,
        DW_FORM_STRX3 | DW_FORM_ADDRX3 => pos.checked_add(3)?,
        DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4 | DW_FORM_ADDRX4 => {
            pos.checked_add(4)?
        }
        DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => pos.checked_add(8)?,
        DW_FORM_DATA16 => pos.checked_add(16)?,
        DW_FORM_FLAG_PRESENT | DW_FORM_IMPLICIT_CONST => pos,
        DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_SEC_OFFSET | DW_FORM_REF_ADDR
        | DW_FORM_STRP_SUP => pos.checked_add(off_sz)?,
        DW_FORM_UDATA | DW_FORM_REF_UDATA | DW_FORM_STRX | DW_FORM_ADDRX | DW_FORM_LOCLISTX
        | DW_FORM_RNGLISTX => {
            let (_, p) = read_uleb128(data, pos)?;
            p
        }
        DW_FORM_SDATA => {
            let (_, p) = read_sleb128(data, pos)?;
            p
        }
        DW_FORM_STRING => {
            let slice = data.get(pos..limit)?;
            let nul = slice.iter().position(|&b| b == 0)?;
            pos.checked_add(nul + 1)?
        }
        DW_FORM_BLOCK1 => {
            let len = *data.get(pos)? as usize;
            pos.checked_add(1)?.checked_add(len)?
        }
        DW_FORM_BLOCK2 => {
            let len = read_u16(data, pos, le)? as usize;
            pos.checked_add(2)?.checked_add(len)?
        }
        DW_FORM_BLOCK4 => {
            let len = read_u32(data, pos, le)? as usize;
            pos.checked_add(4)?.checked_add(len)?
        }
        DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
            let (len, p) = read_uleb128(data, pos)?;
            p.checked_add(len as usize)?
        }
        _ => return None,
    };
    if next <= limit {
        Some(next)
    } else {
        None
    }
}

fn read_uleb128(data: &[u8], off: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut pos = off;
    for _ in 0..10 {
        let &b = data.get(pos)?;
        pos += 1;
        val |= ((b & 0x7f) as u64).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

fn read_sleb128(data: &[u8], off: usize) -> Option<(i64, usize)> {
    let mut val = 0i64;
    let mut shift = 0u32;
    let mut pos = off;
    for _ in 0..10 {
        let &b = data.get(pos)?;
        pos += 1;
        val |= ((b & 0x7f) as i64) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                val |= !0i64 << shift;
            }
            return Some((val, pos));
        }
    }
    None
}
