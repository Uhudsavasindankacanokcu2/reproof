use crate::diff::{DiffReport, Severity};
use crate::format::BinaryReport;

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "NO",
        None => "n/a",
    }
}

pub fn render_cyclonedx_sbom(path: &str, version: &str, r: &BinaryReport) -> String {
    let app_name = std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path);

    let mut props: Vec<(String, String)> = vec![
        ("reproof:format".to_string(), r.format.clone()),
        ("reproof:arch".to_string(), r.arch.clone()),
        ("reproof:bits".to_string(), r.bits.to_string()),
        ("reproof:size".to_string(), r.size.to_string()),
    ];
    if let Some(c) = &r.compiler {
        props.push(("reproof:compiler".to_string(), c.clone()));
    }
    if let Some(dp) = &r.dwarf_producer {
        props.push(("reproof:dwarf_producer".to_string(), dp.clone()));
    }
    if let Some(g) = &r.max_glibc {
        props.push(("reproof:max_glibc".to_string(), g.clone()));
    }
    if let Some(v) = r.hardening.pie {
        props.push(("reproof:pie".to_string(), v.to_string()));
    }
    if let Some(v) = r.hardening.nx {
        props.push(("reproof:nx".to_string(), v.to_string()));
    }
    if let Some(relro) = &r.hardening.relro {
        props.push(("reproof:relro".to_string(), relro.clone()));
    }
    if let Some(v) = r.hardening.code_signed {
        props.push(("reproof:code_signed".to_string(), v.to_string()));
    }
    if let Some(tid) = &r.hardening.team_id {
        props.push(("reproof:team_id".to_string(), tid.clone()));
    }
    if let Some(ps) = &r.hardening.pe_signer {
        props.push(("reproof:pe_signer".to_string(), ps.clone()));
    }

    let props_json: Vec<String> = props
        .iter()
        .map(|(k, v)| {
            format!(
                "{{\"name\":{},\"value\":{}}}",
                json_escape(k),
                json_escape(v)
            )
        })
        .collect();

    let mut components: Vec<String> = Vec::new();
    for (mod_path, ver) in &r.go_deps {
        let purl = format!("pkg:golang/{mod_path}@{ver}");
        components.push(format!(
            "    {{\"type\":\"library\",\"name\":{},\"version\":{},\"purl\":{},\"properties\":[{{\"name\":\"reproof:source\",\"value\":\"go-buildinfo\"}}]}}",
            json_escape(mod_path),
            json_escape(ver),
            json_escape(&purl),
        ));
    }
    for lib in &r.libraries {
        components.push(format!(
            "    {{\"type\":\"library\",\"name\":{},\"scope\":\"required\",\"properties\":[{{\"name\":\"reproof:source\",\"value\":\"dynamic-link\"}}]}}",
            json_escape(lib),
        ));
    }

    format!(
        "{{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.5\",\n  \"version\": 1,\n  \"metadata\": {{\n    \"tools\": [\n      {{\"vendor\": \"reproof\", \"name\": \"reproof\", \"version\": {}}}\n    ],\n    \"component\": {{\n      \"type\": \"application\",\n      \"name\": {},\n      \"hashes\": [{{\"alg\": \"SHA-256\", \"content\": {}}}],\n      \"properties\": [{}]\n    }}\n  }},\n  \"components\": [\n{}\n  ]\n}}\n",
        json_escape(version),
        json_escape(app_name),
        json_escape(&r.sha256),
        props_json.join(","),
        components.join(",\n"),
    )
}

pub fn render_spdx_sbom(path: &str, version: &str, report: &BinaryReport) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path);
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let created = spdx_timestamp(elapsed.as_secs());
    let namespace = format!(
        "https://spdx.org/spdxdocs/reproof-{}-{}-{}",
        report.sha256,
        std::process::id(),
        elapsed.as_nanos()
    );

    let mut packages = vec![format!(
        r#"{{"SPDXID":"SPDXRef-Binary","name":{},"downloadLocation":"NOASSERTION","filesAnalyzed":false,"checksums":[{{"algorithm":"SHA256","checksumValue":{}}}]}}"#,
        json_escape(name),
        json_escape(&report.sha256)
    )];
    let mut relationships = Vec::new();
    let mut dependency = |name: &str, module_version: Option<&str>| {
        let id = format!("SPDXRef-Dependency-{}", packages.len());
        let identifier = json_escape(&id);
        let module_fields = module_version.map_or_else(String::new, |module_version| {
            let module_path = name.split('/').map(purl_component).collect::<Vec<_>>().join("/");
            let module_purl_version = purl_component(module_version);
            let purl = format!("pkg:golang/{module_path}@{module_purl_version}");
            format!(
                r#","versionInfo":{},"externalRefs":[{{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":{}}}]"#,
                json_escape(module_version),
                json_escape(&purl)
            )
        });
        packages.push(format!(
            r#"{{"SPDXID":{identifier},"name":{},"downloadLocation":"NOASSERTION","filesAnalyzed":false{module_fields}}}"#,
            json_escape(name)
        ));
        relationships.push(format!(
            r#"{{"spdxElementId":"SPDXRef-Binary","relationshipType":"DEPENDS_ON","relatedSpdxElement":{identifier}}}"#
        ));
    };
    for (name, version) in &report.go_deps {
        dependency(name, Some(version));
    }
    for name in &report.libraries {
        dependency(name, None);
    }

    format!(
        concat!(
            "{{\n",
            r#"  "spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","#,
            "\n",
            r#"  "name":{},"documentNamespace":{},"#,
            "\n",
            r#"  "creationInfo":{{"created":{},"creators":[{}]}},"#,
            "\n",
            r#"  "documentDescribes":["SPDXRef-Binary"],"packages":[{}],"relationships":[{}]"#,
            "\n",
            "}}\n"
        ),
        json_escape(name),
        json_escape(&namespace),
        json_escape(&created),
        json_escape(&format!("Tool: reproof-{version}")),
        packages.join(","),
        relationships.join(",")
    )
}

fn purl_component(value: &str) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(encoded, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    encoded
}

fn spdx_timestamp(seconds: u64) -> String {
    let mut days = seconds / 86_400;
    let mut year = 1970_u64;
    // A 400-year Gregorian cycle has 146,097 days.
    year += 400 * (days / 146_097);
    days %= 146_097;
    loop {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let year_days = if leap { 366 } else { 365 };
        if days < year_days {
            let month_days = [
                31,
                if leap { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ];
            for (month, count) in month_days.into_iter().enumerate() {
                if days < count {
                    return format!(
                        "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                        month + 1,
                        days + 1,
                        seconds / 3600 % 24,
                        seconds / 60 % 60,
                        seconds % 60
                    );
                }
                days -= count;
            }
            unreachable!("day falls within the year");
        }
        days -= year_days;
        year += 1;
    }
}

pub fn render_inspect_table(path: &str, r: &BinaryReport) -> String {
    let mut s = String::new();
    s.push_str(&format!("file:     {path}\n"));
    s.push_str(&format!(
        "format:   {} ({}, {}-bit, {})\n",
        r.format, r.arch, r.bits, r.endian
    ));
    if !r.slices.is_empty() {
        s.push_str(&format!("slices:   {}\n", r.slices.join(", ")));
    }
    s.push_str(&format!("size:     {} bytes\n", r.size));
    s.push_str(&format!("sha256:   {}\n", r.sha256));
    if let Some(bid) = &r.build_id {
        s.push_str(&format!("build-id: {bid}\n"));
    }
    if let Some(uuid) = &r.uuid {
        s.push_str(&format!("uuid:     {uuid}\n"));
    }
    if let Some(minos) = &r.min_os {
        s.push_str(&format!("min-os:   {minos}\n"));
    }
    if let Some(glibc) = &r.max_glibc {
        s.push_str(&format!("glibc:    {glibc}\n"));
    }
    if let Some(comp) = &r.compiler {
        s.push_str(&format!("compiler: {comp}\n"));
    }
    if let Some(dp) = &r.dwarf_producer {
        if r.compiler.as_deref() != Some(dp.as_str()) {
            s.push_str(&format!("dwarf:    {dp}\n"));
        }
    }
    if !r.go_deps.is_empty() {
        s.push_str(&format!("go-deps:  {} module(s)\n", r.go_deps.len()));
    }
    if let Some(ip) = &r.interp {
        s.push_str(&format!("interp:   {ip}\n"));
    }
    s.push_str(&format!(
        "harden:   pie={} nx={} canary={} relro={} cfi={} signed={} adhoc={} runtime={} cfg={}\n",
        fmt_opt_bool(r.hardening.pie),
        fmt_opt_bool(r.hardening.nx),
        fmt_opt_bool(r.hardening.stack_canary),
        r.hardening.relro.as_deref().unwrap_or("n/a"),
        fmt_opt_bool(r.hardening.cfi),
        fmt_opt_bool(r.hardening.code_signed),
        fmt_opt_bool(r.hardening.adhoc_signed),
        fmt_opt_bool(r.hardening.hardened_runtime),
        fmt_opt_bool(r.hardening.cfg),
    ));
    if r.hardening.signing_id.is_some() || r.hardening.team_id.is_some() {
        s.push_str(&format!(
            "identity: signing_id={} team_id={}\n",
            r.hardening.signing_id.as_deref().unwrap_or("-"),
            r.hardening.team_id.as_deref().unwrap_or("-"),
        ));
    }
    if let Some(ps) = &r.hardening.pe_signer {
        s.push_str(&format!("signer:   {ps}\n"));
    }
    if !r.hardening.entitlements.is_empty() {
        let ents: Vec<&str> = r
            .hardening
            .entitlements
            .iter()
            .map(|x| x.as_str())
            .collect();
        s.push_str(&format!("entitle:  {}\n", ents.join(", ")));
    }
    if !r.hardening.rwx_sections.is_empty() {
        s.push_str(&format!(
            "rwx:      {}\n",
            r.hardening.rwx_sections.join(", ")
        ));
    }
    if !r.fat_asymmetry.is_empty() {
        s.push_str(&format!("asym:     {}\n", r.fat_asymmetry.join("; ")));
    }
    if !r.packers.is_empty() {
        let ps: Vec<&str> = r.packers.iter().map(|x| x.as_str()).collect();
        s.push_str(&format!("packer:   {}\n", ps.join(", ")));
    }
    if r.overlay_bytes > 0 {
        s.push_str(&format!("overlay:  {} bytes\n", r.overlay_bytes));
    }
    if let Some(pdb) = &r.pdb_path {
        s.push_str(&format!("pdb:      {pdb}\n"));
    }
    if let Some(dl) = &r.debuglink {
        s.push_str(&format!("debuglnk: {dl}\n"));
    }
    if let Some(repro) = r.pe_repro {
        s.push_str(&format!("pe-repro: {}\n", if repro { "yes" } else { "no" }));
    }
    if let Some(enc) = r.macho_encrypted {
        s.push_str(&format!(
            "cryptid:  {}\n",
            if enc { "ENCRYPTED" } else { "decrypted" }
        ));
    }
    if !r.linker_options.is_empty() {
        let opts: Vec<&str> = r.linker_options.iter().map(|x| x.as_str()).collect();
        s.push_str(&format!("linkopts: {}\n", opts.join(" ")));
    }
    s.push_str(&format!(
        "counts:   {} sections, {} libs, {} imports, {} exports, {} ifunc, {} init_array, {} urls\n",
        r.sections.len(),
        r.libraries.len(),
        r.imports.len(),
        r.exports.len(),
        r.ifunc_count,
        r.init_array_count,
        r.strings.urls.len()
    ));
    if !r.sections.is_empty() {
        s.push_str("\nSECTION                    SIZE  ENTROPY  FLAGS  SHA256\n");
        for sec in r.sections.iter().take(24) {
            let flags = format!(
                "{}{}",
                if sec.writable { "W" } else { "-" },
                if sec.executable { "X" } else { "-" }
            );
            s.push_str(&format!(
                "{:<24} {:>7}  {:>7.2}  {:<5}  {}\n",
                &sec.name[..sec.name.len().min(24)],
                sec.size,
                sec.entropy,
                flags,
                &sec.sha256[..sec.sha256.len().min(16)]
            ));
        }
    }
    s
}

pub fn render_inspect_json(path: &str, r: &BinaryReport) -> String {
    let libs: Vec<String> = r.libraries.iter().map(|x| json_escape(x)).collect();
    let ents: Vec<String> = r
        .hardening
        .entitlements
        .iter()
        .map(|x| json_escape(x))
        .collect();
    let packers: Vec<String> = r.packers.iter().map(|x| json_escape(x)).collect();
    let asym: Vec<String> = r.fat_asymmetry.iter().map(|x| json_escape(x)).collect();
    format!(
        "{{\"path\":{},\"format\":{},\"arch\":{},\"bits\":{},\"endian\":{},\"size\":{},\"sha256\":{},\"uuid\":{},\"min_os\":{},\"max_glibc\":{},\"compiler\":{},\"go_deps_count\":{},\"pe_signer\":{},\"ifunc_count\":{},\"init_array_count\":{},\"overlay_bytes\":{},\"packers\":[{}],\"fat_asymmetry\":[{}],\"team_id\":{},\"signing_id\":{},\"entitlements\":[{}],\"sections\":{},\"imports\":{},\"exports\":{},\"libraries\":[{}]}}\n",
        json_escape(path),
        json_escape(&r.format),
        json_escape(&r.arch),
        r.bits,
        json_escape(&r.endian),
        r.size,
        json_escape(&r.sha256),
        r.uuid
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.min_os
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.max_glibc
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.compiler
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.go_deps.len(),
        r.hardening
            .pe_signer
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.ifunc_count,
        r.init_array_count,
        r.overlay_bytes,
        packers.join(","),
        asym.join(","),
        r.hardening
            .team_id
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        r.hardening
            .signing_id
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".to_string()),
        ents.join(","),
        r.sections.len(),
        r.imports.len(),
        r.exports.len(),
        libs.join(",")
    )
}

pub struct ScanEntry {
    pub path: String,
    pub format: String,
    pub arch: String,
    pub risk: Severity,
    pub flags: Vec<String>,
}

pub fn render_scan_table(entries: &[ScanEntry]) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "reproof scan  ({} binaries inspected)\n",
        entries.len()
    ));
    s.push_str(&format!(
        "{:<8} {:<12} {:<8} {:<36} {}\n",
        "RISK", "FORMAT", "ARCH", "PATH", "FLAGS"
    ));
    for e in entries {
        let p = if e.path.len() > 36 {
            format!("...{}", &e.path[e.path.len() - 33..])
        } else {
            e.path.clone()
        };
        let fl = if e.flags.is_empty() {
            "-".to_string()
        } else {
            e.flags.join(", ")
        };
        s.push_str(&format!(
            "{:<8} {:<12} {:<8} {:<36} {}\n",
            e.risk.as_str(),
            e.format,
            e.arch,
            p,
            fl
        ));
    }
    s
}

pub fn render_scan_json(entries: &[ScanEntry]) -> String {
    let rows: Vec<String> = entries
        .iter()
        .map(|e| {
            let fl: Vec<String> = e.flags.iter().map(|f| json_escape(f)).collect();
            format!(
                "{{\"path\":{},\"format\":{},\"arch\":{},\"risk\":{},\"flags\":[{}]}}",
                json_escape(&e.path),
                json_escape(&e.format),
                json_escape(&e.arch),
                json_escape(e.risk.as_str()),
                fl.join(",")
            )
        })
        .collect();
    format!(
        "{{\"count\":{},\"entries\":[{}]}}\n",
        entries.len(),
        rows.join(",")
    )
}

pub fn render_diff_table(d: &DiffReport) -> String {
    let mut s = String::new();
    s.push_str(&format!("reproof diff  [{}]\n", d.max_severity.as_str()));
    s.push_str(&format!(
        "  old: {} ({} bytes, {})\n",
        d.old_path,
        d.old_size,
        &d.old_sha256[..d.old_sha256.len().min(16)]
    ));
    s.push_str(&format!(
        "  new: {} ({} bytes, {})\n",
        d.new_path,
        d.new_size,
        &d.new_sha256[..d.new_sha256.len().min(16)]
    ));
    s.push_str(&format!("  fmt: {} / {}\n\n", d.format, d.arch));

    if d.findings.is_empty() {
        s.push_str("no supply-chain or hardening regressions detected.\n");
        return s;
    }

    for f in &d.findings {
        s.push_str(&format!(
            "  [{:<8}] {:<32} {}\n",
            f.severity.as_str(),
            f.rule_id,
            f.message
        ));
    }
    if !d.section_deltas.is_empty() {
        s.push_str("\nsection deltas:\n");
        for sd in d.section_deltas.iter().take(10) {
            s.push_str(&format!(
                "  {:<9} {:<24} {} -> {} B (entropy {:.2} -> {:.2})\n",
                sd.status,
                &sd.name[..sd.name.len().min(24)],
                sd.old_size,
                sd.new_size,
                sd.old_entropy,
                sd.new_entropy
            ));
        }
    }
    s.push_str(&format!(
        "\nsummary: {} finding(s), {} section delta(s), +{} / -{} libs, +{} / -{} imports, +{} urls, +{} ips\n",
        d.findings.len(),
        d.section_deltas.len(),
        d.added_libraries.len(),
        d.removed_libraries.len(),
        d.added_imports.len(),
        d.removed_imports.len(),
        d.added_urls.len(),
        d.added_ips.len()
    ));
    s
}

pub fn render_diff_json(d: &DiffReport) -> String {
    let findings: Vec<String> = d
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"rule_id\":{},\"severity\":{},\"message\":{},\"detail\":{}}}",
                json_escape(&f.rule_id),
                json_escape(f.severity.as_str()),
                json_escape(&f.message),
                json_escape(&f.detail)
            )
        })
        .collect();
    let deltas: Vec<String> = d
        .section_deltas
        .iter()
        .map(|sd| {
            format!(
                "{{\"name\":{},\"status\":{},\"old_size\":{},\"new_size\":{},\"old_entropy\":{:.4},\"new_entropy\":{:.4}}}",
                json_escape(&sd.name),
                json_escape(&sd.status),
                sd.old_size,
                sd.new_size,
                sd.old_entropy,
                sd.new_entropy
            )
        })
        .collect();
    format!(
        "{{\"old_path\":{},\"new_path\":{},\"old_sha256\":{},\"new_sha256\":{},\"format\":{},\"arch\":{},\"risk\":{},\"findings\":[{}],\"section_deltas\":[{}]}}\n",
        json_escape(&d.old_path),
        json_escape(&d.new_path),
        json_escape(&d.old_sha256),
        json_escape(&d.new_sha256),
        json_escape(&d.format),
        json_escape(&d.arch),
        json_escape(d.max_severity.as_str()),
        findings.join(","),
        deltas.join(",")
    )
}

pub fn render_diff_sarif(d: &DiffReport) -> String {
    let results: Vec<String> = d
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}}}}}]}}",
                json_escape(&f.rule_id),
                json_escape(f.severity.sarif_level()),
                json_escape(&format!("{}: {}", f.message, f.detail)),
                json_escape(&d.new_path)
            )
        })
        .collect();
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"reproof\",\"version\":\"1.3.0\"}}}},\"results\":[{}]}}]\n}}\n",
        results.join(",")
    )
}

pub fn render_diff_html(d: &DiffReport) -> String {
    let badge_color = match d.max_severity {
        Severity::Critical | Severity::High => "#f85149",
        Severity::Medium => "#d29922",
        Severity::Low => "#58a6ff",
        Severity::Pass => "#3fb950",
    };
    let mut rows = String::new();
    for f in &d.findings {
        let color = match f.severity {
            Severity::Critical | Severity::High => "#f85149",
            Severity::Medium => "#d29922",
            Severity::Low => "#58a6ff",
            Severity::Pass => "#3fb950",
        };
        rows.push_str(&format!(
            "<tr><td><span style=\"color:{color};font-weight:700\">{}</span></td><td>{}</td><td>{}</td><td style=\"color:#8b949e\">{}</td></tr>\n",
            html_escape(f.severity.as_str()),
            html_escape(&f.rule_id),
            html_escape(&f.message),
            html_escape(&f.detail)
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"4\" style=\"color:#3fb950\">no regressions detected</td></tr>",
        );
    }
    let mut delta_html = String::new();
    if !d.section_deltas.is_empty() {
        delta_html.push_str("<h2 style=\"margin-top:24px;font-size:15px\">Section Deltas</h2><table><thead><tr><th>Status</th><th>Section</th><th>Size (bytes)</th><th>Entropy</th></tr></thead><tbody>");
        for sd in &d.section_deltas {
            delta_html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{} &rarr; {}</td><td>{:.2} &rarr; {:.2}</td></tr>\n",
                html_escape(&sd.status),
                html_escape(&sd.name),
                sd.old_size,
                sd.new_size,
                sd.old_entropy,
                sd.new_entropy
            ));
        }
        delta_html.push_str("</tbody></table>");
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>reproof diff</title><style>body{{background:#0d1117;color:#e6edf3;font-family:ui-monospace,Menlo,monospace;margin:24px;font-size:13px}}table{{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d}}th,td{{padding:9px 12px;border-bottom:1px solid #21262d;text-align:left}}th{{color:#8b949e;font-size:11px;text-transform:uppercase}}</style></head><body><h1>reproof diff <span style=\"color:{badge_color}\">[{}]</span></h1><p style=\"color:#8b949e\">old: {} ({}) &rarr; new: {} ({})</p><table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>{delta_html}</body></html>\n",
        html_escape(d.max_severity.as_str()),
        html_escape(&d.old_path),
        html_escape(&d.old_sha256[..d.old_sha256.len().min(16)]),
        html_escape(&d.new_path),
        html_escape(&d.new_sha256[..d.new_sha256.len().min(16)]),
    )
}
