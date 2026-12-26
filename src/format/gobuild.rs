use std::collections::BTreeMap;

use super::SectionInfo;

const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

/// Extracts the Go compiler version and embedded module dependency table from a
/// compiled Go binary's buildinfo section (or falls back to a bounded binary scan
/// for Go/Rust toolchain strings).
pub fn extract_toolchain_and_go_deps(
    data: &[u8],
    sections: &[SectionInfo],
) -> (Option<String>, BTreeMap<String, String>) {
    let mut compiler: Option<String> = None;
    let mut go_deps: BTreeMap<String, String> = BTreeMap::new();

    if let Some((ver, deps)) = scan_go_buildinfo(data) {
        compiler = Some(ver);
        go_deps = deps;
    }

    if compiler.is_none() {
        // Fallback: check section names for Rust or Go version literals.
        if let Some(rv) = find_rustc_version(data) {
            compiler = Some(rv);
        } else if sections.iter().any(|s| s.name.contains("go.buildinfo")) {
            compiler = find_go_version_string(data);
        }
    }

    (compiler, go_deps)
}

fn scan_go_buildinfo(data: &[u8]) -> Option<(String, BTreeMap<String, String>)> {
    let limit = data.len().min(32 * 1024 * 1024);
    let hay = &data[..limit];
    let mut pos = 0usize;
    while pos + 32 <= hay.len() {
        let Some(rel) = find_subslice(&hay[pos..], GO_BUILDINFO_MAGIC) else {
            break;
        };
        let off = pos + rel;
        if off + 32 > hay.len() {
            break;
        }
        let flags = hay[off + 15];
        // Go 1.18+ inline string format (flag 0x02).
        if (flags & 0x02) != 0 {
            let mut cur = off + 32;
            if let Some((ver_bytes, next)) = read_uvarint_string(hay, cur) {
                cur = next;
                if let Ok(ver_str) = std::str::from_utf8(ver_bytes) {
                    if ver_str.starts_with("go") && ver_str.len() <= 64 {
                        let mut deps = BTreeMap::new();
                        if let Some((mod_bytes, _)) = read_uvarint_string(hay, cur) {
                            if let Ok(mod_str) = std::str::from_utf8(mod_bytes) {
                                parse_modinfo(mod_str, &mut deps);
                            }
                        }
                        return Some((ver_str.to_string(), deps));
                    }
                }
            }
        }
        pos = off + GO_BUILDINFO_MAGIC.len();
    }
    None
}

fn parse_modinfo(raw: &str, deps: &mut BTreeMap<String, String>) {
    // Strip Go's 16-byte sentinel framing if present.
    for line in raw.lines() {
        let mut parts = line.split('\t');
        let Some(kind) = parts.next() else {
            continue;
        };
        if kind != "mod" && kind != "dep" {
            continue;
        }
        let (Some(path), Some(ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        if !path.is_empty() && !ver.is_empty() && deps.len() < 1024 {
            deps.insert(path.to_string(), ver.to_string());
        }
    }
}

fn read_uvarint_string(data: &[u8], off: usize) -> Option<(&[u8], usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut cur = off;
    loop {
        let &b = data.get(cur)?;
        cur += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 63 {
            return None;
        }
    }
    let len = val as usize;
    if len > 2 * 1024 * 1024 {
        return None;
    }
    let end = cur.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((&data[cur..end], end))
}

fn find_rustc_version(data: &[u8]) -> Option<String> {
    let limit = data.len().min(16 * 1024 * 1024);
    let hay = &data[..limit];
    let needle = b"rustc version ";
    if let Some(idx) = find_subslice(hay, needle) {
        let rest = &hay[idx + needle.len()..];
        let end = rest
            .iter()
            .position(|&b| b == 0 || b == b'\n' || b == b' ')
            .unwrap_or(rest.len())
            .min(32);
        if let Ok(v) = std::str::from_utf8(&rest[..end]) {
            if !v.is_empty() {
                return Some(format!("rustc-{v}"));
            }
        }
    }
    None
}

fn find_go_version_string(data: &[u8]) -> Option<String> {
    let limit = data.len().min(16 * 1024 * 1024);
    let hay = &data[..limit];
    let needle = b"go1.";
    let mut pos = 0usize;
    while pos + 6 < hay.len() {
        let Some(rel) = find_subslice(&hay[pos..], needle) else {
            break;
        };
        let off = pos + rel;
        let rest = &hay[off..];
        let end = rest
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            .count()
            .min(24);
        if end >= 5 {
            if let Ok(s) = std::str::from_utf8(&rest[..end]) {
                return Some(s.to_string());
            }
        }
        pos = off + needle.len();
    }
    None
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn compare_compiler_version(old: &str, new: &str) -> std::cmp::Ordering {
    extract_ver_tuple(old).cmp(&extract_ver_tuple(new))
}

fn extract_ver_tuple(s: &str) -> (u32, u32, u32) {
    let digits_start = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    let tail = &s[digits_start..];
    let mut parts = tail
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}
