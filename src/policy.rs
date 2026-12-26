use std::fs;
use std::path::Path;

use crate::diff::Severity;

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub fail_on: Option<Severity>,
    pub max_glibc: Option<String>,
    pub ignore_rules: Vec<String>,
    pub ignore_urls: Vec<String>,
}

impl Policy {
    pub fn discover() -> Option<Self> {
        let p = Path::new(".reproof.toml");
        if !p.is_file() {
            return None;
        }
        Self::load(p).ok()
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw =
            fs::read_to_string(path).map_err(|e| format!("read policy {}: {e}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut pol = Policy::default();
        for (idx, orig_line) in raw.lines().enumerate() {
            let line = strip_comment(orig_line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!("policy line {}: expected key = value", idx + 1));
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "fail_on" => {
                    let s = parse_string(val).ok_or_else(|| {
                        format!("policy line {}: fail_on must be a string", idx + 1)
                    })?;
                    let sev = Severity::parse_gate(&s)
                        .ok_or_else(|| format!("policy line {}: invalid fail_on {s:?}", idx + 1))?;
                    pol.fail_on = Some(sev);
                }
                "max_glibc" => {
                    let s = parse_string(val).ok_or_else(|| {
                        format!("policy line {}: max_glibc must be a string", idx + 1)
                    })?;
                    pol.max_glibc = Some(s);
                }
                "ignore_rules" => {
                    pol.ignore_rules = parse_string_array(val).ok_or_else(|| {
                        format!(
                            "policy line {}: ignore_rules must be an array of strings",
                            idx + 1
                        )
                    })?;
                }
                "ignore_urls" => {
                    pol.ignore_urls = parse_string_array(val).ok_or_else(|| {
                        format!(
                            "policy line {}: ignore_urls must be an array of strings",
                            idx + 1
                        )
                    })?;
                }
                _ => {}
            }
        }
        Ok(pol)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut quote = '"';
    for (i, ch) in line.char_indices() {
        if (ch == '"' || ch == '\'') && (!in_quotes || ch == quote) {
            in_quotes = !in_quotes;
            quote = ch;
        } else if ch == '#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn parse_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        return Some(s[1..s.len() - 1].to_string());
    }
    None
}

fn parse_string_array(raw: &str) -> Option<Vec<String>> {
    let s = raw.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return None;
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        out.push(parse_string(part)?);
    }
    Some(out)
}
