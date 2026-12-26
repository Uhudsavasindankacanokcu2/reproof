use std::collections::{BTreeMap, BTreeSet};

use crate::entropy::ExtractedStrings;
use crate::format::{BinaryReport, Hardening, SectionInfo};
use crate::output::json_escape;

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

impl JVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            JVal::Num(n) => Some(*n),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        self.as_f64().map(|v| v.max(0.0) as u64)
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_obj(&self) -> Option<&BTreeMap<String, JVal>> {
        match self {
            JVal::Obj(o) => Some(o),
            _ => None,
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            i: 0,
        }
    }

    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn parse_val(&mut self) -> Result<JVal, String> {
        self.ws();
        let &ch = self.b.get(self.i).ok_or("unexpected EOF in JSON")?;
        match ch {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JVal::Str),
            b't' => self.expect_lit(b"true", JVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => Err(format!("unexpected JSON char {:?}", ch as char)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JVal) -> Result<JVal, String> {
        if self.b.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            Ok(val)
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_obj(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut map = BTreeMap::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(JVal::Obj(map));
        }
        loop {
            self.ws();
            let key = self.parse_str()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err("expected ':' in JSON object".to_string());
            }
            self.i += 1;
            let val = self.parse_val()?;
            map.insert(key, val);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(JVal::Obj(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_arr(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut arr = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(JVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_val()?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(JVal::Arr(arr));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err("expected '\"'".to_string());
        }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let ch = self.b[self.i];
            self.i += 1;
            match ch {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.b.get(self.i).ok_or("truncated escape")?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'u' => {
                            let hex = self
                                .b
                                .get(self.i..self.i + 4)
                                .ok_or("truncated unicode escape")?;
                            let hs = std::str::from_utf8(hex).map_err(|_| "bad unicode escape")?;
                            let cp =
                                u32::from_str_radix(hs, 16).map_err(|_| "invalid unicode hex")?;
                            self.i += 4;
                            if let Some(c) = char::from_u32(cp) {
                                out.push(c);
                            }
                        }
                        _ => return Err("unsupported JSON escape".to_string()),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    let start = self.i - 1;
                    while self.i < self.b.len() && self.b[self.i] >= 0x80 {
                        self.i += 1;
                    }
                    let s = std::str::from_utf8(&self.b[start..self.i])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_num(&mut self) -> Result<JVal, String> {
        let start = self.i;
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "bad number")?;
        let n = s.parse::<f64>().map_err(|_| "invalid JSON number")?;
        Ok(JVal::Num(n))
    }
}

fn fmt_opt_str(v: &Option<String>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_string(),
    }
}

fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

fn fmt_str_iter<'a>(it: impl Iterator<Item = &'a String>) -> String {
    let items: Vec<String> = it.map(|s| json_escape(s)).collect();
    format!("[{}]", items.join(","))
}

pub fn to_baseline_json(r: &BinaryReport) -> String {
    let sections: Vec<String> = r
        .sections
        .iter()
        .map(|s| {
            format!(
                "{{\"name\":{},\"size\":{},\"entropy\":{:.6},\"sha256\":{},\"writable\":{},\"executable\":{}}}",
                json_escape(&s.name),
                s.size,
                s.entropy,
                json_escape(&s.sha256),
                s.writable,
                s.executable
            )
        })
        .collect();

    let go_deps_json: Vec<String> = r
        .go_deps
        .iter()
        .map(|(k, v)| format!("{}:{}", json_escape(k), json_escape(v)))
        .collect();

    format!(
        "{{\"schema\":\"reproof-baseline/v1\",\"format\":{},\"arch\":{},\"bits\":{},\"endian\":{},\"size\":{},\"sha256\":{},\"slices\":{},\"fat_asymmetry\":{},\"interp\":{},\"build_id\":{},\"uuid\":{},\"min_os\":{},\"symbol_versions\":{},\"max_glibc\":{},\"compiler\":{},\"dwarf_producer\":{},\"debuglink\":{},\"pe_repro\":{},\"macho_encrypted\":{},\"linker_options\":{},\"go_deps\":{{{}}},\"init_array_count\":{},\"preinit_array_count\":{},\"ifunc_count\":{},\"pe_timestamp\":{},\"overlay_bytes\":{},\"packers\":{},\"pdb_path\":{},\"hardening\":{{\"pie\":{},\"nx\":{},\"relro\":{},\"stack_canary\":{},\"fortify\":{},\"cfi\":{},\"code_signed\":{},\"adhoc_signed\":{},\"hardened_runtime\":{},\"signing_id\":{},\"team_id\":{},\"pe_signer\":{},\"entitlements\":{},\"cfg\":{},\"high_entropy_va\":{},\"rwx_sections\":{}}},\"libraries\":{},\"rpaths\":{},\"imports\":{},\"exports\":{},\"sections\":[{}],\"strings\":{{\"urls\":{},\"ips\":{},\"suspicious\":{}}}}}\n",
        json_escape(&r.format),
        json_escape(&r.arch),
        r.bits,
        json_escape(&r.endian),
        r.size,
        json_escape(&r.sha256),
        fmt_str_iter(r.slices.iter()),
        fmt_str_iter(r.fat_asymmetry.iter()),
        fmt_opt_str(&r.interp),
        fmt_opt_str(&r.build_id),
        fmt_opt_str(&r.uuid),
        fmt_opt_str(&r.min_os),
        fmt_str_iter(r.symbol_versions.iter()),
        fmt_opt_str(&r.max_glibc),
        fmt_opt_str(&r.compiler),
        fmt_opt_str(&r.dwarf_producer),
        fmt_opt_str(&r.debuglink),
        fmt_opt_bool(r.pe_repro),
        fmt_opt_bool(r.macho_encrypted),
        fmt_str_iter(r.linker_options.iter()),
        go_deps_json.join(","),
        r.init_array_count,
        r.preinit_array_count,
        r.ifunc_count,
        match r.pe_timestamp {
            Some(ts) => ts.to_string(),
            None => "null".to_string(),
        },
        r.overlay_bytes,
        fmt_str_iter(r.packers.iter()),
        fmt_opt_str(&r.pdb_path),
        fmt_opt_bool(r.hardening.pie),
        fmt_opt_bool(r.hardening.nx),
        fmt_opt_str(&r.hardening.relro),
        fmt_opt_bool(r.hardening.stack_canary),
        fmt_opt_bool(r.hardening.fortify),
        fmt_opt_bool(r.hardening.cfi),
        fmt_opt_bool(r.hardening.code_signed),
        fmt_opt_bool(r.hardening.adhoc_signed),
        fmt_opt_bool(r.hardening.hardened_runtime),
        fmt_opt_str(&r.hardening.signing_id),
        fmt_opt_str(&r.hardening.team_id),
        fmt_opt_str(&r.hardening.pe_signer),
        fmt_str_iter(r.hardening.entitlements.iter()),
        fmt_opt_bool(r.hardening.cfg),
        fmt_opt_bool(r.hardening.high_entropy_va),
        fmt_str_iter(r.hardening.rwx_sections.iter()),
        fmt_str_iter(r.libraries.iter()),
        fmt_str_iter(r.rpaths.iter()),
        fmt_str_iter(r.imports.iter()),
        fmt_str_iter(r.exports.iter()),
        sections.join(","),
        fmt_str_iter(r.strings.urls.iter()),
        fmt_str_iter(r.strings.ips.iter()),
        fmt_str_iter(r.strings.suspicious.iter()),
    )
}

fn get_set(obj: &BTreeMap<String, JVal>, key: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = obj.get(key).and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_string());
            }
        }
    }
    set
}

fn get_vec(obj: &BTreeMap<String, JVal>, key: &str) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(arr) = obj.get(key).and_then(|x| x.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                v.push(s.to_string());
            }
        }
    }
    v
}

fn get_opt_str(obj: &BTreeMap<String, JVal>, key: &str) -> Option<String> {
    obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

#[cfg(test)]
pub(crate) fn is_json_object(raw: &str) -> bool {
    let mut parser = Parser::new(raw);
    let is_object = matches!(parser.parse_val(), Ok(JVal::Obj(_)));
    parser.ws();
    is_object && parser.i == raw.len()
}

pub fn from_baseline_json(raw: &str) -> Result<BinaryReport, String> {
    let mut p = Parser::new(raw);
    let val = p.parse_val()?;
    let root = val.as_obj().ok_or("baseline JSON must be an object")?;

    let h_obj = root
        .get("hardening")
        .and_then(|v| v.as_obj())
        .ok_or("baseline JSON missing hardening object")?;

    let hardening = Hardening {
        pie: h_obj.get("pie").and_then(|v| v.as_bool()),
        nx: h_obj.get("nx").and_then(|v| v.as_bool()),
        relro: get_opt_str(h_obj, "relro"),
        stack_canary: h_obj.get("stack_canary").and_then(|v| v.as_bool()),
        fortify: h_obj.get("fortify").and_then(|v| v.as_bool()),
        cfi: h_obj.get("cfi").and_then(|v| v.as_bool()),
        code_signed: h_obj.get("code_signed").and_then(|v| v.as_bool()),
        adhoc_signed: h_obj.get("adhoc_signed").and_then(|v| v.as_bool()),
        hardened_runtime: h_obj.get("hardened_runtime").and_then(|v| v.as_bool()),
        signing_id: get_opt_str(h_obj, "signing_id"),
        team_id: get_opt_str(h_obj, "team_id"),
        pe_signer: get_opt_str(h_obj, "pe_signer"),
        entitlements: get_set(h_obj, "entitlements"),
        cfg: h_obj.get("cfg").and_then(|v| v.as_bool()),
        high_entropy_va: h_obj.get("high_entropy_va").and_then(|v| v.as_bool()),
        rwx_sections: get_vec(h_obj, "rwx_sections"),
    };

    let mut sections = Vec::new();
    if let Some(arr) = root.get("sections").and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(so) = item.as_obj() {
                sections.push(SectionInfo {
                    name: get_opt_str(so, "name").unwrap_or_default(),
                    size: so.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                    entropy: so.get("entropy").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    sha256: get_opt_str(so, "sha256").unwrap_or_default(),
                    writable: so
                        .get("writable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    executable: so
                        .get("executable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }
    }

    let strings = if let Some(st) = root.get("strings").and_then(|v| v.as_obj()) {
        ExtractedStrings {
            urls: get_set(st, "urls"),
            ips: get_set(st, "ips"),
            suspicious: get_set(st, "suspicious"),
        }
    } else {
        ExtractedStrings::default()
    };

    Ok(BinaryReport {
        format: get_opt_str(root, "format").unwrap_or_default(),
        arch: get_opt_str(root, "arch").unwrap_or_default(),
        bits: root.get("bits").and_then(|v| v.as_u64()).unwrap_or(64) as u8,
        endian: get_opt_str(root, "endian").unwrap_or_else(|| "little".to_string()),
        size: root.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
        sha256: get_opt_str(root, "sha256").unwrap_or_default(),
        slices: get_vec(root, "slices"),
        fat_asymmetry: get_vec(root, "fat_asymmetry"),
        interp: get_opt_str(root, "interp"),
        build_id: get_opt_str(root, "build_id"),
        uuid: get_opt_str(root, "uuid"),
        min_os: get_opt_str(root, "min_os"),
        symbol_versions: get_set(root, "symbol_versions"),
        max_glibc: get_opt_str(root, "max_glibc"),
        compiler: get_opt_str(root, "compiler"),
        dwarf_producer: get_opt_str(root, "dwarf_producer"),
        debuglink: get_opt_str(root, "debuglink"),
        pe_repro: root.get("pe_repro").and_then(|v| v.as_bool()),
        macho_encrypted: root.get("macho_encrypted").and_then(|v| v.as_bool()),
        linker_options: get_set(root, "linker_options"),
        go_deps: {
            let mut m = BTreeMap::new();
            if let Some(obj) = root.get("go_deps").and_then(|v| v.as_obj()) {
                for (k, v) in obj {
                    if let Some(vs) = v.as_str() {
                        m.insert(k.clone(), vs.to_string());
                    }
                }
            }
            m
        },
        init_array_count: root
            .get("init_array_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize,
        preinit_array_count: root
            .get("preinit_array_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize,
        ifunc_count: root
            .get("ifunc_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize,
        pe_timestamp: root
            .get("pe_timestamp")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32),
        overlay_bytes: root
            .get("overlay_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        packers: get_set(root, "packers"),
        pdb_path: get_opt_str(root, "pdb_path"),
        sections,
        imports: get_set(root, "imports"),
        exports: get_set(root, "exports"),
        libraries: get_set(root, "libraries"),
        rpaths: get_set(root, "rpaths"),
        hardening,
        strings,
    })
}
