use std::collections::BTreeSet;

/// Computes Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = (c as f64) / total;
        ent -= p * p.log2();
    }
    ent
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedStrings {
    pub urls: BTreeSet<String>,
    pub ips: BTreeSet<String>,
    pub suspicious: BTreeSet<String>,
}

const SUSPICIOUS_TOKENS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/etc/passwd",
    "/etc/shadow",
    ".ssh/id_",
    "authorized_keys",
    "aws/credentials",
    "curl ",
    "wget ",
    "powershell",
    "cmd.exe",
    "ld_preload",
    "dyld_insert_libraries",
];

pub fn extract_iocs(data: &[u8]) -> ExtractedStrings {
    let mut out = ExtractedStrings::default();
    let max_len = 160;
    let mut buf = Vec::with_capacity(64);

    // Printable ASCII scan
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            if buf.len() < max_len {
                buf.push(b);
            }
        } else {
            if buf.len() >= 6 {
                if let Ok(s) = std::str::from_utf8(&buf) {
                    classify_string(s, &mut out);
                }
            }
            buf.clear();
        }
    }
    if buf.len() >= 6 {
        if let Ok(s) = std::str::from_utf8(&buf) {
            classify_string(s, &mut out);
        }
    }

    // Minimal UTF-16LE scan (Windows binaries)
    let mut u16buf = Vec::with_capacity(64);
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            if u16buf.len() < max_len {
                u16buf.push(lo);
            }
            i += 2;
        } else {
            if u16buf.len() >= 7 {
                if let Ok(s) = std::str::from_utf8(&u16buf) {
                    classify_string(s, &mut out);
                }
            }
            u16buf.clear();
            i += if hi == 0 { 2 } else { 1 };
        }
    }
    if u16buf.len() >= 7 {
        if let Ok(s) = std::str::from_utf8(&u16buf) {
            classify_string(s, &mut out);
        }
    }

    out
}

fn classify_string(s: &str, out: &mut ExtractedStrings) {
    let lower = s.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        let mut rest = s;
        while let Some(pos) = rest.to_ascii_lowercase().find(scheme) {
            let candidate = &rest[pos..];
            let end = candidate
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | ';')
                })
                .unwrap_or(candidate.len());
            let url = &candidate[..end];
            if url.len() >= scheme.len() + 4 && url.contains('.') && out.urls.len() < 200 {
                out.urls.insert(url.to_string());
            }
            rest = &candidate[end.max(1)..];
        }
    }

    for tok in SUSPICIOUS_TOKENS {
        if lower.contains(tok) && out.suspicious.len() < 200 {
            out.suspicious.insert(s.trim().to_string());
            break;
        }
    }

    if out.ips.len() < 200 {
        for part in s.split(|c: char| !c.is_ascii_digit() && c != '.') {
            if is_valid_ipv4(part) {
                out.ips.insert(part.to_string());
            }
        }
    }
}

fn is_valid_ipv4(s: &str) -> bool {
    let mut octets = 0;
    for part in s.split('.') {
        if part.is_empty() || part.len() > 3 {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        let Ok(v) = part.parse::<u16>() else {
            return false;
        };
        if v > 255 {
            return false;
        }
        octets += 1;
    }
    octets == 4 && s != "0.0.0.0" && s != "127.0.0.1" && s != "255.255.255.255"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon(b""), 0.0);
        assert!(shannon(&[0x41; 1024]) < 0.01);
        let ramp: Vec<u8> = (0u8..=255).collect();
        assert!((shannon(&ramp) - 8.0).abs() < 0.001);
    }

    #[test]
    fn ioc_extraction_ascii_and_utf16() {
        let mut data = b"connect https://evil.tld/drop and 198.51.100.42 via /bin/sh\0".to_vec();
        for ch in "http://c2.example/x".bytes() {
            data.push(ch);
            data.push(0);
        }
        let res = extract_iocs(&data);
        assert!(res.urls.contains("https://evil.tld/drop"));
        assert!(res.urls.contains("http://c2.example/x"));
        assert!(res.ips.contains("198.51.100.42"));
        assert!(!res.suspicious.is_empty());
    }
}
