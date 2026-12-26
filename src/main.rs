mod diff;
mod entropy;
mod format;
mod json;
mod output;
mod policy;
mod sha256;
mod synth;

use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

use diff::Severity;
use output::ScanEntry;

const VERSION: &str = "1.6.0";

const USAGE: &str = "\
reproof - binary supply-chain diff, hardening, SBOM, and reproducibility verifier

Usage:
  reproof inspect [--format table|json] [--slice arch] <binary>
  reproof diff [flags] <old-binary> <new-binary>
  reproof repro [--format table|json] [--slice arch] <build-a> <build-b>
  reproof sbom [--format cyclonedx|spdx] [--out path] [--slice arch] <binary>
  reproof baseline [--slice arch] [--out path] <binary>
  reproof verify [flags] <baseline.json> <binary>
  reproof scan [--format table|json] [--fail-on sev] <dir>
  reproof test
  reproof version

Diff / verify flags:
  --format table|json|sarif|html   output format (default: table)
  --out <path>                     write output to file instead of stdout
  --fail-on low|medium|high|crit   exit 1 if max risk >= threshold
  --policy <path>                  TOML policy file (auto-loads .reproof.toml)
  --slice <arch>                   select Universal Mach-O slice (e.g. arm64, x86_64)
  --ignore-rule <rule-id>          suppress specific rule ID (repeatable)
  --ignore-url <substring>         suppress strings/new-url matching substring (repeatable)
";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print!("{USAGE}");
        return;
    }

    let code = match args[0].as_str() {
        "inspect" => cmd_inspect(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "repro" => cmd_repro(&args[1..]),
        "sbom" => cmd_sbom(&args[1..]),
        "baseline" => cmd_baseline(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "test" => cmd_test(),
        "version" | "-v" | "--version" => {
            println!("reproof v{VERSION}");
            0
        }
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            0
        }
        other => {
            eprintln!("reproof: unknown command {other:?}\n\n{USAGE}");
            2
        }
    };
    if code != 0 {
        process::exit(code);
    }
}

fn cmd_sbom(args: &[String]) -> i32 {
    let mut output_format = "cyclonedx";
    let mut out_path: Option<String> = None;
    let mut slice: Option<String> = None;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                match args.get(i + 1).map(String::as_str) {
                    Some(value @ ("cyclonedx" | "spdx")) => output_format = value,
                    _ => {
                        eprintln!("reproof: --format requires cyclonedx or spdx");
                        return 2;
                    }
                }
                i += 2;
            }
            "--out" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --out requires a path");
                    return 2;
                };
                out_path = Some(v.clone());
                i += 2;
            }
            "--slice" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --slice requires an arch");
                    return 2;
                };
                slice = Some(v.clone());
                i += 2;
            }
            p => {
                path = Some(p.to_string());
                i += 1;
            }
        }
    }
    let Some(p) = path else {
        eprintln!("reproof: usage: reproof sbom [--format cyclonedx|spdx] [--out path] [--slice arch] <binary>");
        return 2;
    };
    let data = match fs::read(&p) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {p}: {e}");
            return 1;
        }
    };
    let rep = match format::parse_with_slice(&data, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {p}: {e}");
            return 1;
        }
    };
    let bom = if output_format == "spdx" {
        output::render_spdx_sbom(&p, VERSION, &rep)
    } else {
        output::render_cyclonedx_sbom(&p, VERSION, &rep)
    };
    if let Some(op) = out_path {
        if let Err(e) = fs::write(&op, bom) {
            eprintln!("reproof: write {op}: {e}");
            return 1;
        }
    } else {
        print!("{bom}");
    }
    0
}

fn cmd_repro(args: &[String]) -> i32 {
    let mut fmt = "table".to_string();
    let mut slice: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --format requires a value");
                    return 2;
                };
                fmt = v.to_ascii_lowercase();
                i += 2;
            }
            "--slice" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --slice requires an arch");
                    return 2;
                };
                slice = Some(v.clone());
                i += 2;
            }
            p => {
                paths.push(p.to_string());
                i += 1;
            }
        }
    }
    if paths.len() != 2 {
        eprintln!(
            "reproof: usage: reproof repro [--format table|json] [--slice arch] <build-a> <build-b>"
        );
        return 2;
    }
    let data_a = match fs::read(&paths[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {}: {e}", paths[0]);
            return 1;
        }
    };
    let data_b = match fs::read(&paths[1]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {}: {e}", paths[1]);
            return 1;
        }
    };
    let rep_a = match format::parse_with_slice(&data_a, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {}: {e}", paths[0]);
            return 1;
        }
    };
    let rep_b = match format::parse_with_slice(&data_b, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {}: {e}", paths[1]);
            return 1;
        }
    };

    let (reproducible, reasons) = evaluate_reproducibility(&rep_a, &rep_b);
    let verdict = if reproducible {
        "VERIFIED_REPRODUCIBLE"
    } else {
        "NON_REPRODUCIBLE"
    };

    if fmt == "json" {
        let reasons_json: Vec<String> = reasons
            .iter()
            .map(|(k, d)| {
                format!(
                    "{{\"kind\":{},\"detail\":{}}}",
                    output::json_escape(k),
                    output::json_escape(d)
                )
            })
            .collect();
        println!(
            "{{\"verdict\":{},\"reproducible\":{},\"format\":{},\"arch\":{},\"a_sha256\":{},\"b_sha256\":{},\"a_size\":{},\"b_size\":{},\"differences\":[{}]}}",
            output::json_escape(verdict),
            reproducible,
            output::json_escape(&rep_b.format),
            output::json_escape(&rep_b.arch),
            output::json_escape(&rep_a.sha256),
            output::json_escape(&rep_b.sha256),
            rep_a.size,
            rep_b.size,
            reasons_json.join(",")
        );
    } else {
        println!("reproof repro  [{verdict}]");
        println!(
            "  a: {} ({} bytes, {})",
            paths[0],
            rep_a.size,
            &rep_a.sha256[..16.min(rep_a.sha256.len())]
        );
        println!(
            "  b: {} ({} bytes, {})",
            paths[1],
            rep_b.size,
            &rep_b.sha256[..16.min(rep_b.sha256.len())]
        );
        println!("  fmt: {} / {}", rep_b.format, rep_b.arch);
        if reproducible {
            println!("  bit-for-bit identical");
        } else {
            for (k, d) in &reasons {
                println!("  diff [{k}] {d}");
            }
        }
    }

    if reproducible {
        0
    } else {
        1
    }
}

fn evaluate_reproducibility(
    a: &format::BinaryReport,
    b: &format::BinaryReport,
) -> (bool, Vec<(String, String)>) {
    if a.sha256 == b.sha256 {
        return (true, Vec::new());
    }
    let mut diffs = Vec::new();
    if a.size != b.size {
        diffs.push((
            "size".to_string(),
            format!("{} -> {} bytes", a.size, b.size),
        ));
    }
    if a.build_id != b.build_id {
        diffs.push((
            "elf/build-id".to_string(),
            format!(
                "{} -> {}",
                a.build_id.as_deref().unwrap_or("none"),
                b.build_id.as_deref().unwrap_or("none")
            ),
        ));
    }
    if a.uuid != b.uuid {
        diffs.push((
            "macho/uuid".to_string(),
            format!(
                "{} -> {}",
                a.uuid.as_deref().unwrap_or("none"),
                b.uuid.as_deref().unwrap_or("none")
            ),
        ));
    }
    if a.pe_timestamp != b.pe_timestamp {
        let fmt_ts = |t: Option<u32>| match t {
            Some(v) => format!("0x{v:08x}"),
            None => "none".to_string(),
        };
        diffs.push((
            "pe/timestamp".to_string(),
            format!("{} -> {}", fmt_ts(a.pe_timestamp), fmt_ts(b.pe_timestamp)),
        ));
    }
    if a.pdb_path != b.pdb_path {
        diffs.push((
            "pe/pdb-path".to_string(),
            format!(
                "{} -> {}",
                a.pdb_path.as_deref().unwrap_or("none"),
                b.pdb_path.as_deref().unwrap_or("none")
            ),
        ));
    }
    if a.compiler != b.compiler {
        diffs.push((
            "compiler".to_string(),
            format!(
                "{} -> {}",
                a.compiler.as_deref().unwrap_or("unknown"),
                b.compiler.as_deref().unwrap_or("unknown")
            ),
        ));
    }
    if a.hardening.code_signed != b.hardening.code_signed
        || a.hardening.team_id != b.hardening.team_id
        || a.hardening.pe_signer != b.hardening.pe_signer
    {
        diffs.push((
            "signature".to_string(),
            format!(
                "signed {:?}->{:?}, team {:?}->{:?}, pe_signer {:?}->{:?}",
                a.hardening.code_signed,
                b.hardening.code_signed,
                a.hardening.team_id,
                b.hardening.team_id,
                a.hardening.pe_signer,
                b.hardening.pe_signer
            ),
        ));
    }
    let a_secs: std::collections::BTreeMap<&str, &format::SectionInfo> =
        a.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    let b_secs: std::collections::BTreeMap<&str, &format::SectionInfo> =
        b.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    for (name, sa) in &a_secs {
        match b_secs.get(name) {
            Some(sb) if sa.sha256 != sb.sha256 || sa.size != sb.size => {
                diffs.push((
                    "section".to_string(),
                    format!(
                        "{name}: size {} -> {}, sha256 {} -> {}",
                        sa.size,
                        sb.size,
                        &sa.sha256[..12.min(sa.sha256.len())],
                        &sb.sha256[..12.min(sb.sha256.len())]
                    ),
                ));
            }
            None => diffs.push(("section".to_string(), format!("{name}: removed"))),
            _ => {}
        }
    }
    for name in b_secs.keys() {
        if !a_secs.contains_key(name) {
            diffs.push(("section".to_string(), format!("{name}: added")));
        }
    }
    if diffs.is_empty() {
        diffs.push((
            "bytes".to_string(),
            "header, padding, or metadata bytes differ outside mapped sections".to_string(),
        ));
    }
    (false, diffs)
}

fn cmd_inspect(args: &[String]) -> i32 {
    let mut fmt = "table".to_string();
    let mut slice: Option<String> = None;
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --format requires a value");
                    return 2;
                };
                fmt = v.to_ascii_lowercase();
                i += 2;
            }
            "--slice" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --slice requires an arch");
                    return 2;
                };
                slice = Some(v.clone());
                i += 2;
            }
            p => {
                path = Some(p.to_string());
                i += 1;
            }
        }
    }
    let Some(p) = path else {
        eprintln!("reproof: usage: reproof inspect [--format table|json] [--slice arch] <binary>");
        return 2;
    };
    let data = match fs::read(&p) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {p}: {e}");
            return 1;
        }
    };
    let rep = match format::parse_with_slice(&data, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {p}: {e}");
            return 1;
        }
    };
    match fmt.as_str() {
        "json" => print!("{}", output::render_inspect_json(&p, &rep)),
        _ => print!("{}", output::render_inspect_table(&p, &rep)),
    }
    0
}

fn cmd_baseline(args: &[String]) -> i32 {
    let mut slice: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--slice" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --slice requires an arch");
                    return 2;
                };
                slice = Some(v.clone());
                i += 2;
            }
            "--out" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --out requires a path");
                    return 2;
                };
                out_path = Some(v.clone());
                i += 2;
            }
            p => {
                path = Some(p.to_string());
                i += 1;
            }
        }
    }
    let Some(p) = path else {
        eprintln!("reproof: usage: reproof baseline [--slice arch] [--out path] <binary>");
        return 2;
    };
    let data = match fs::read(&p) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {p}: {e}");
            return 1;
        }
    };
    let rep = match format::parse_with_slice(&data, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {p}: {e}");
            return 1;
        }
    };
    let rendered = json::to_baseline_json(&rep);
    if let Some(op) = out_path {
        if let Err(e) = fs::write(&op, rendered.as_bytes()) {
            eprintln!("reproof: write {op}: {e}");
            return 1;
        }
    } else {
        print!("{rendered}");
    }
    0
}

fn cmd_diff(args: &[String]) -> i32 {
    run_compare(args, false)
}

fn cmd_verify(args: &[String]) -> i32 {
    run_compare(args, true)
}

fn run_compare(args: &[String], baseline_mode: bool) -> i32 {
    let mut fmt = "table".to_string();
    let mut out_path: Option<String> = None;
    let mut gate: Option<Severity> = None;
    let mut slice: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut ignore_rules: Vec<String> = Vec::new();
    let mut ignore_urls: Vec<String> = Vec::new();
    let mut positionals = Vec::new();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --format requires a value");
                    return 2;
                };
                fmt = v.to_ascii_lowercase();
                i += 2;
            }
            "--out" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --out requires a path");
                    return 2;
                };
                out_path = Some(v.clone());
                i += 2;
            }
            "--fail-on" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --fail-on requires a severity");
                    return 2;
                };
                let Some(sev) = Severity::parse_gate(v) else {
                    eprintln!("reproof: invalid --fail-on value {v:?}");
                    return 2;
                };
                gate = Some(sev);
                i += 2;
            }
            "--policy" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --policy requires a path");
                    return 2;
                };
                policy_path = Some(v.clone());
                i += 2;
            }
            "--slice" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --slice requires an arch");
                    return 2;
                };
                slice = Some(v.clone());
                i += 2;
            }
            "--ignore-rule" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --ignore-rule requires a rule id");
                    return 2;
                };
                ignore_rules.push(v.clone());
                i += 2;
            }
            "--ignore-url" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --ignore-url requires a substring");
                    return 2;
                };
                ignore_urls.push(v.clone());
                i += 2;
            }
            p => {
                positionals.push(p.to_string());
                i += 1;
            }
        }
    }

    if positionals.len() != 2 {
        if baseline_mode {
            eprintln!("reproof: usage: reproof verify [flags] <baseline.json> <binary>");
        } else {
            eprintln!("reproof: usage: reproof diff [flags] <old-binary> <new-binary>");
        }
        return 2;
    }

    let old_rep = if baseline_mode {
        let raw = match fs::read_to_string(&positionals[0]) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("reproof: read {}: {e}", positionals[0]);
                return 1;
            }
        };
        match json::from_baseline_json(&raw) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("reproof: parse baseline {}: {e}", positionals[0]);
                return 1;
            }
        }
    } else {
        let old_data = match fs::read(&positionals[0]) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("reproof: read {}: {e}", positionals[0]);
                return 1;
            }
        };
        match format::parse_with_slice(&old_data, slice.as_deref()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("reproof: {}: {e}", positionals[0]);
                return 1;
            }
        }
    };

    let new_data = match fs::read(&positionals[1]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {}: {e}", positionals[1]);
            return 1;
        }
    };
    let new_rep = match format::parse_with_slice(&new_data, slice.as_deref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {}: {e}", positionals[1]);
            return 1;
        }
    };

    let pol = if let Some(pp) = &policy_path {
        match policy::Policy::load(Path::new(pp)) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("reproof: {e}");
                return 1;
            }
        }
    } else {
        policy::Policy::discover().unwrap_or_default()
    };
    if gate.is_none() {
        gate = pol.fail_on;
    }
    let mut merged_rules = pol.ignore_rules;
    merged_rules.extend(ignore_rules);
    let mut merged_urls = pol.ignore_urls;
    merged_urls.extend(ignore_urls);

    let mut d = diff::compare(&positionals[0], &positionals[1], &old_rep, &new_rep);
    diff::apply_policy(
        &mut d,
        &merged_rules,
        &merged_urls,
        pol.max_glibc.as_deref(),
        new_rep.max_glibc.as_deref(),
    );

    let rendered = match fmt.as_str() {
        "json" => output::render_diff_json(&d),
        "sarif" => output::render_diff_sarif(&d),
        "html" => output::render_diff_html(&d),
        "table" => output::render_diff_table(&d),
        other => {
            eprintln!("reproof: unsupported format {other:?}");
            return 2;
        }
    };

    if let Some(op) = out_path {
        if let Err(e) = fs::write(&op, rendered.as_bytes()) {
            eprintln!("reproof: write {op}: {e}");
            return 1;
        }
    } else {
        print!("{rendered}");
    }

    if let Some(threshold) = gate {
        if d.max_severity >= threshold {
            return 1;
        }
    }
    0
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut fmt = "table".to_string();
    let mut gate: Option<Severity> = None;
    let mut dir = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --format requires a value");
                    return 2;
                };
                fmt = v.to_ascii_lowercase();
                i += 2;
            }
            "--fail-on" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("reproof: --fail-on requires a severity");
                    return 2;
                };
                let Some(sev) = Severity::parse_gate(v) else {
                    eprintln!("reproof: invalid --fail-on value {v:?}");
                    return 2;
                };
                gate = Some(sev);
                i += 2;
            }
            p => {
                dir = Some(p.to_string());
                i += 1;
            }
        }
    }

    let Some(root) = dir else {
        eprintln!("reproof: usage: reproof scan [--format table|json] [--fail-on sev] <dir>");
        return 2;
    };

    let mut entries = Vec::new();
    walk_dir(Path::new(&root), 0, &mut entries);
    entries.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.path.cmp(&b.path)));

    match fmt.as_str() {
        "json" => print!("{}", output::render_scan_json(&entries)),
        _ => print!("{}", output::render_scan_table(&entries)),
    }

    if let Some(threshold) = gate {
        if entries.iter().any(|e| e.risk >= threshold) {
            return 1;
        }
    }
    0
}

fn walk_dir(dir: &Path, depth: usize, out: &mut Vec<ScanEntry>) {
    if depth > 8 || out.len() >= 500 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir(&path, depth + 1, out);
            continue;
        }
        if !meta.is_file() || meta.len() < 16 || meta.len() > 256 * 1024 * 1024 {
            continue;
        }
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        if !format::is_supported_magic(&data) {
            continue;
        }
        let Ok(rep) = format::parse(&data) else {
            continue;
        };
        let (risk, flags) = summarize_binary_risk(&rep);
        out.push(ScanEntry {
            path: path.to_string_lossy().to_string(),
            format: rep.format,
            arch: rep.arch,
            risk,
            flags,
        });
    }
}

fn summarize_binary_risk(rep: &format::BinaryReport) -> (Severity, Vec<String>) {
    let mut risk = Severity::Pass;
    let mut flags = Vec::new();
    let bump = |cur: &mut Severity, next: Severity| {
        if next > *cur {
            *cur = next;
        }
    };
    if !rep.hardening.rwx_sections.is_empty() {
        flags.push(format!("rwx({})", rep.hardening.rwx_sections.join(",")));
        bump(&mut risk, Severity::Critical);
    }
    if !rep.packers.is_empty() {
        let ps: Vec<&str> = rep.packers.iter().map(|s| s.as_str()).collect();
        flags.push(format!("packer({})", ps.join(",")));
        bump(&mut risk, Severity::Critical);
    }
    if !rep.fat_asymmetry.is_empty() {
        flags.push("fat-asymmetry".to_string());
        bump(&mut risk, Severity::Critical);
    }
    if rep.hardening.nx == Some(false) {
        flags.push("no-nx".to_string());
        bump(&mut risk, Severity::High);
    }
    if rep.hardening.pie == Some(false) {
        flags.push("no-pie".to_string());
        bump(&mut risk, Severity::Medium);
    }
    if rep.hardening.code_signed == Some(false) {
        flags.push("unsigned".to_string());
        bump(&mut risk, Severity::Medium);
    }
    if rep.hardening.relro.as_deref() == Some("none") {
        flags.push("no-relro".to_string());
        bump(&mut risk, Severity::Medium);
    }
    if rep.ifunc_count > 0 {
        flags.push(format!("ifunc({})", rep.ifunc_count));
        bump(&mut risk, Severity::Low);
    }
    if rep.overlay_bytes >= 1024 {
        flags.push(format!("overlay({}B)", rep.overlay_bytes));
        bump(&mut risk, Severity::Low);
    }
    (risk, flags)
}

fn cmd_test() -> i32 {
    let start = Instant::now();

    // 1. ELF64 supply-chain regression test (RELRO, dlopen, entropy, URL, IFUNC, CET).
    let elf_v1 =
        format::parse(&synth::build_elf64_full(true, None, false, false, true)).expect("elf v1");
    let elf_v2 = format::parse(&synth::build_elf64_full(
        false,
        Some("dlopen"),
        true,
        true,
        false,
    ))
    .expect("elf v2");
    let d_elf = diff::compare("v1.elf", "v2.elf", &elf_v1, &elf_v2);
    let has_rule = |d: &diff::DiffReport, id: &str| d.findings.iter().any(|f| f.rule_id == id);
    if !(has_rule(&d_elf, "hardening/relro-downgraded")
        && has_rule(&d_elf, "imports/new-dlopen")
        && has_rule(&d_elf, "sections/new-high-entropy")
        && has_rule(&d_elf, "strings/new-url")
        && has_rule(&d_elf, "elf/new-ifunc")
        && has_rule(&d_elf, "hardening/cfi-removed"))
    {
        eprintln!("reproof: elf64 regression self-test failed");
        return 1;
    }

    // 2. Mach-O 64 code-sign, Team ID, entitlements, and Universal Fat asymmetry.
    let mac_v1 = format::parse(&synth::build_macho64_identity(
        true,
        "TEAMAAAA11",
        "com.example.app",
        None,
    ))
    .expect("macho v1");
    let mac_v2 = format::parse(&synth::build_macho64_identity(
        true,
        "TEAMBBBB99",
        "com.example.evil",
        Some("com.apple.security.cs.disable-library-validation"),
    ))
    .expect("macho v2");
    let d_mac = diff::compare("v1.macho", "v2.macho", &mac_v1, &mac_v2);
    if !(has_rule(&d_mac, "hardening/team-id-changed")
        && has_rule(&d_mac, "hardening/signing-id-changed")
        && has_rule(&d_mac, "entitlements/dangerous-added"))
    {
        eprintln!("reproof: macho64 identity/entitlement self-test failed");
        return 1;
    }
    let fat = format::parse(&synth::build_fat_asymmetric()).expect("fat");
    if fat.fat_asymmetry.is_empty() {
        eprintln!("reproof: universal fat asymmetry self-test failed");
        return 1;
    }

    // 3. PE32+ RWX + UPX packer + trailing overlay.
    let pe_v1 = format::parse(&synth::build_pe64_full(false, false, 0)).expect("pe v1");
    let pe_v2 = format::parse(&synth::build_pe64_full(true, true, 2048)).expect("pe v2");
    let d_pe = diff::compare("v1.exe", "v2.exe", &pe_v1, &pe_v2);
    if !(has_rule(&d_pe, "hardening/new-rwx-section")
        && has_rule(&d_pe, "sections/packer-detected")
        && has_rule(&d_pe, "pe/overlay-added"))
    {
        eprintln!("reproof: pe32+ regression self-test failed");
        return 1;
    }

    // 4. Baseline JSON lockfile roundtrip + policy suppression.
    let blob = json::to_baseline_json(&elf_v1);
    let restored = json::from_baseline_json(&blob).expect("baseline json roundtrip");
    let mut d_base = diff::compare("baseline.json", "v2.elf", &restored, &elf_v2);
    if d_base.findings.len() != d_elf.findings.len() {
        eprintln!("reproof: baseline roundtrip mismatch");
        return 1;
    }
    diff::apply_policy(
        &mut d_base,
        &["imports/new-dlopen".to_string()],
        &["attacker.tld".to_string()],
        None,
        None,
    );
    if has_rule(&d_base, "imports/new-dlopen") || has_rule(&d_base, "strings/new-url") {
        eprintln!("reproof: policy suppression failed");
        return 1;
    }

    // 5. v1.2 checks: GLIBC bump, Mach-O chained fixups/UUID/build version, PE Authenticode signer, policy ceiling.
    let g1 = format::parse(&synth::build_elf64_glibc("GLIBC_2.31")).expect("glibc v1");
    let g2 = format::parse(&synth::build_elf64_glibc("GLIBC_2.38")).expect("glibc v2");
    let mut dg = diff::compare("g1", "g2", &g1, &g2);
    if !has_rule(&dg, "deps/glibc-bump") {
        eprintln!("reproof: glibc bump detection failed");
        return 1;
    }
    diff::apply_policy(&mut dg, &[], &[], Some("2.35"), g2.max_glibc.as_deref());
    if !has_rule(&dg, "policy/glibc-exceeded") {
        eprintln!("reproof: policy max_glibc check failed");
        return 1;
    }

    let cf = format::parse(&synth::build_macho64_chained(0x000e_0000, "dlopen")).expect("chained");
    if cf.uuid.is_none() || cf.min_os.is_none() || !cf.imports.contains("dlopen") {
        eprintln!("reproof: macho chained fixups/uuid/minos failed");
        return 1;
    }

    let ps1 = format::parse(&synth::build_pe64_signed("Acme Corp")).expect("pe signed 1");
    let ps2 = format::parse(&synth::build_pe64_signed("Untrusted Signer")).expect("pe signed 2");
    let dps = diff::compare("ps1", "ps2", &ps1, &ps2);
    if !has_rule(&dps, "hardening/pe-signer-changed") {
        eprintln!("reproof: pe authenticode signer swap detection failed");
        return 1;
    }

    println!("ok  elf64: RELRO, dlopen, entropy, URL, IFUNC, CET, and GLIBC bump checks passed");
    println!(
        "ok  macho64: Team ID, entitlements, UUID, minOS, chained fixups, Fat asymmetry passed"
    );
    println!("ok  pe32+: RWX, UPX packer, overlay growth, and Authenticode signer swap passed");
    println!("ok  baseline: JSON lockfile roundtrip and TOML policy ceiling verified");
    println!(
        "ok  elapsed: {:.3}ms",
        start.elapsed().as_secs_f64() * 1000.0
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_diff_detects_supply_chain_backdoor() {
        let v1 = format::parse(&synth::build_elf64_full(true, None, false, false, true)).unwrap();
        let v2 = format::parse(&synth::build_elf64_full(
            false,
            Some("dlopen"),
            true,
            true,
            false,
        ))
        .unwrap();
        let d = diff::compare("v1", "v2", &v1, &v2);
        assert_eq!(d.max_severity, Severity::High);
        assert!(d.findings.iter().any(|f| f.rule_id == "elf/new-ifunc"));
        assert!(d
            .findings
            .iter()
            .any(|f| f.rule_id == "hardening/cfi-removed"));
        let sarif = output::render_diff_sarif(&d);
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("\"version\":\"1.3.0\""));
        let html = output::render_diff_html(&d);
        assert!(html.contains("<!doctype html>"));
    }

    #[test]
    fn macho_identity_entitlements_and_fat_asymmetry() {
        let m1 = format::parse(&synth::build_macho64_identity(
            true,
            "TEAMAAAA11",
            "com.example.app",
            None,
        ))
        .unwrap();
        let m2 = format::parse(&synth::build_macho64_identity(
            true,
            "TEAMBBBB99",
            "com.example.evil",
            Some("com.apple.security.cs.disable-library-validation"),
        ))
        .unwrap();
        assert_eq!(m1.hardening.team_id.as_deref(), Some("TEAMAAAA11"));
        assert_eq!(m2.hardening.team_id.as_deref(), Some("TEAMBBBB99"));
        let dm = diff::compare("m1", "m2", &m1, &m2);
        assert_eq!(dm.max_severity, Severity::Critical);
        assert!(dm
            .findings
            .iter()
            .any(|f| f.rule_id == "entitlements/dangerous-added"));

        let fat = format::parse(&synth::build_fat_asymmetric()).unwrap();
        assert_eq!(fat.slices.len(), 2);
        assert!(!fat.fat_asymmetry.is_empty());

        let x86 = format::parse_with_slice(&synth::build_fat_asymmetric(), Some("x86_64")).unwrap();
        assert_eq!(x86.arch, "x86_64");
        assert_eq!(x86.hardening.code_signed, Some(false));
    }

    #[test]
    fn pe_packer_overlay_and_baseline_roundtrip() {
        let p1 = format::parse(&synth::build_pe64_full(false, false, 0)).unwrap();
        let p2 = format::parse(&synth::build_pe64_full(true, true, 2048)).unwrap();
        assert_eq!(p2.overlay_bytes, 2048);
        assert!(p2.packers.contains("UPX"));
        let dp = diff::compare("p1", "p2", &p1, &p2);
        assert_eq!(dp.max_severity, Severity::Critical);
        assert!(dp
            .findings
            .iter()
            .any(|f| f.rule_id == "sections/packer-detected"));
        assert!(dp.findings.iter().any(|f| f.rule_id == "pe/overlay-added"));

        let saved = json::to_baseline_json(&p1);
        let loaded = json::from_baseline_json(&saved).unwrap();
        let dp2 = diff::compare("base", "p2", &loaded, &p2);
        assert_eq!(dp.findings.len(), dp2.findings.len());
    }

    #[test]
    fn v12_glibc_chained_fixups_pe_signer_and_policy() {
        let g1 = format::parse(&synth::build_elf64_glibc("GLIBC_2.31")).unwrap();
        let g2 = format::parse(&synth::build_elf64_glibc("GLIBC_2.38")).unwrap();
        assert_eq!(g1.max_glibc.as_deref(), Some("GLIBC_2.31"));
        assert_eq!(g2.max_glibc.as_deref(), Some("GLIBC_2.38"));
        let mut dg = diff::compare("g1", "g2", &g1, &g2);
        assert!(dg.findings.iter().any(|f| f.rule_id == "deps/glibc-bump"));
        let pol = policy::Policy::parse(
            "fail_on = \"high\"\nmax_glibc = \"2.35\"\nignore_rules = [\"pe/pdb-changed\"]\n",
        )
        .unwrap();
        assert_eq!(pol.fail_on, Some(Severity::High));
        diff::apply_policy(
            &mut dg,
            &pol.ignore_rules,
            &pol.ignore_urls,
            pol.max_glibc.as_deref(),
            g2.max_glibc.as_deref(),
        );
        assert!(dg
            .findings
            .iter()
            .any(|f| f.rule_id == "policy/glibc-exceeded"));

        let cf = format::parse(&synth::build_macho64_chained(0x000e_0000, "dlopen")).unwrap();
        assert_eq!(
            cf.uuid.as_deref(),
            Some("11223344-5566-7788-99aa-bbccddeeff00")
        );
        assert_eq!(cf.min_os.as_deref(), Some("macOS 14.0 (sdk 15.0)"));
        assert!(cf.imports.contains("dlopen"));

        let ps1 = format::parse(&synth::build_pe64_signed("Acme Corp")).unwrap();
        let ps2 = format::parse(&synth::build_pe64_signed("Untrusted Signer")).unwrap();
        assert_eq!(ps1.hardening.pe_signer.as_deref(), Some("Acme Corp"));
        assert_eq!(ps2.hardening.pe_signer.as_deref(), Some("Untrusted Signer"));
        let dps = diff::compare("ps1", "ps2", &ps1, &ps2);
        assert!(dps
            .findings
            .iter()
            .any(|f| f.rule_id == "hardening/pe-signer-changed"));
    }

    #[test]
    fn fuzz_malformed_binaries_never_panic() {
        let seeds: Vec<Vec<u8>> = vec![
            synth::build_elf64_full(true, Some("dlopen"), true, true, true),
            synth::build_elf64_glibc("GLIBC_2.38"),
            synth::build_macho64_chained(0x000e_0000, "dlopen"),
            synth::build_fat_asymmetric(),
            synth::build_pe64_signed("Acme Corp"),
        ];
        // Truncated prefixes.
        for seed in &seeds {
            for len in [0usize, 1, 4, 15, 16, 32, 64, seed.len() / 2] {
                let _ = format::parse(&seed[..len.min(seed.len())]);
            }
        }
        // Deterministic xorshift mutations (500 rounds).
        let mut state: u64 = 0xdead_beef_cafe_babe;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..500 {
            let mut buf = seeds[i % seeds.len()].clone();
            let flips = (next() % 8) + 1;
            for _ in 0..flips {
                let idx = (next() as usize) % buf.len();
                buf[idx] ^= (next() & 0xff) as u8;
            }
            let _ = format::parse(&buf);
        }
        // Direct DER edge cases.
        let _ = format::pe::extract_authenticode_signer(&[]);
        let _ = format::pe::extract_authenticode_signer(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn inspect_own_compiled_binary() {
        let exe = std::env::current_exe().expect("current_exe");
        let data = fs::read(&exe).expect("read own binary");
        let rep = format::parse(&data).expect("parse own binary");
        assert!(!rep.sections.is_empty());
        assert!(!rep.arch.is_empty());
        assert!(rep.hardening.nx == Some(true));
    }

    #[test]
    fn go_buildinfo_and_compiler_downgrade() {
        let mut fake_go = vec![0u8; 32];
        fake_go[0..14].copy_from_slice(b"\xff Go buildinf:");
        fake_go[14] = 8; // 64-bit
        fake_go[15] = 0x02; // inline string format
        let ver = b"go1.24.2";
        fake_go.push(ver.len() as u8);
        fake_go.extend_from_slice(ver);
        let modinfo = b"mod\texample.com/app\tv1.0.0\t\ndep\texample.com/lib\tv0.2.0\t\n";
        fake_go.push(modinfo.len() as u8);
        fake_go.extend_from_slice(modinfo);

        let (c, deps) = format::gobuild::extract_toolchain_and_go_deps(&fake_go, &[]);
        assert_eq!(c.as_deref(), Some("go1.24.2"));
        assert_eq!(
            deps.get("example.com/lib").map(|s| s.as_str()),
            Some("v0.2.0")
        );
        assert_eq!(
            format::gobuild::compare_compiler_version("go1.23.0", "go1.24.2"),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn repro_verdict_and_preinit_array() {
        let mut a = format::parse(&synth::build_elf64_full(true, None, true, true, true)).unwrap();
        let (ok, diffs) = evaluate_reproducibility(&a, &a);
        assert!(ok && diffs.is_empty());

        let mut b = a.clone();
        b.sha256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        b.build_id = Some("deadbeef".to_string());
        b.pe_timestamp = Some(0x676d_0001);
        b.preinit_array_count = 1;
        a.preinit_array_count = 0;

        let (ok2, diffs2) = evaluate_reproducibility(&a, &b);
        assert!(!ok2);
        assert!(diffs2.iter().any(|(k, _)| k == "elf/build-id"));
        assert!(diffs2.iter().any(|(k, _)| k == "pe/timestamp"));

        let rep = diff::compare("a", "b", &a, &b);
        assert_eq!(rep.max_severity, Severity::Critical);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "hardening/preinit-array-added"));
    }

    #[test]
    fn sbom_spdx_includes_binary_checksum_and_dependencies() {
        let mut report =
            format::parse(&synth::build_elf64_full(true, None, true, true, true)).unwrap();
        report
            .go_deps
            .insert("example.com/module".into(), "v2.0.0+incompatible".into());
        report.libraries.insert("libexample.so".into());
        let document = output::render_spdx_sbom("dist/app", VERSION, &report);
        assert!(json::is_json_object(&document));
        assert!(document.contains(r#""spdxVersion":"SPDX-2.3""#));
        assert!(document.contains(r#""SPDXID":"SPDXRef-Binary","name":"app""#));
        assert!(document.contains(&format!(
            r#""algorithm":"SHA256","checksumValue":"{}""#,
            report.sha256
        )));
        assert!(document.contains(
            r#""referenceType":"purl","referenceLocator":"pkg:golang/example.com/module@v2.0.0%2Bincompatible""#
        ));
        assert!(document.contains(r#""versionInfo":"v2.0.0+incompatible""#));
        assert!(document.contains(r#""name":"libexample.so""#));
        assert!(document.contains(r#""relationshipType":"DEPENDS_ON""#));
        assert!(document.contains(r#""documentDescribes":["SPDXRef-Binary"]"#));
    }

    #[test]
    fn sbom_cli_preserves_cyclonedx_and_rejects_invalid_formats() {
        let directory = std::env::temp_dir().join(format!("reproof-sbom-test-{}", process::id()));
        fs::create_dir_all(&directory).unwrap();
        let binary = directory.join("app");
        let bom = directory.join("app.json");
        fs::write(
            &binary,
            synth::build_elf64_full(true, None, true, true, true),
        )
        .unwrap();
        let args = |option: &[&str]| {
            option
                .iter()
                .map(|arg| arg.to_string())
                .chain([
                    "--out".to_string(),
                    bom.display().to_string(),
                    binary.display().to_string(),
                ])
                .collect::<Vec<_>>()
        };
        assert_eq!(cmd_sbom(&args(&[])), 0);
        let default = fs::read_to_string(&bom).unwrap();
        assert!(default.contains(r#""bomFormat": "CycloneDX""#));
        assert_eq!(cmd_sbom(&args(&["--format", "cyclonedx"])), 0);
        assert_eq!(fs::read_to_string(&bom).unwrap(), default);
        assert_eq!(cmd_sbom(&args(&["--format", "spdx"])), 0);
        assert!(fs::read_to_string(&bom).unwrap().contains("SPDX-2.3"));
        fs::remove_file(&bom).unwrap();
        assert_eq!(cmd_sbom(&args(&["--format", "unknown"])), 2);
        assert_eq!(cmd_sbom(&["--format".into()]), 2);
        assert!(!bom.exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn dwarf_v4_v5_producer_and_cyclonedx_sbom() {
        // Synthetic DWARF v4 CU with DW_AT_producer (DW_FORM_strp)
        let dbg_str = b"\0GNU C17 13.2.0 -O2 -fstack-protector-strong\0";
        // Abbrev 1: DW_TAG_compile_unit (0x11), has_children=0, attr=DW_AT_producer(0x25) form=DW_FORM_strp(0x0e), 0, 0
        let dbg_abbrev = [1u8, 0x11, 0x00, 0x25, 0x0e, 0x00, 0x00, 0x00];
        let mut dbg_info_v4 = Vec::new();
        dbg_info_v4.extend_from_slice(&12u32.to_le_bytes()); // unit_length
        dbg_info_v4.extend_from_slice(&4u16.to_le_bytes()); // version 4
        dbg_info_v4.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset
        dbg_info_v4.push(8); // addr_size
        dbg_info_v4.push(1); // abbrev code 1
        dbg_info_v4.extend_from_slice(&1u32.to_le_bytes()); // strp offset 1
        let prod4 = format::dwarf::extract_producer(&dbg_info_v4, &dbg_abbrev, dbg_str, &[], true);
        assert_eq!(
            prod4.as_deref(),
            Some("GNU C17 13.2.0 -O2 -fstack-protector-strong")
        );

        // Synthetic DWARF v5 CU with DW_AT_producer (DW_FORM_line_strp = 0x1f)
        let dbg_line_str = b"\0clang version 18.1.8\0";
        let dbg_abbrev_v5 = [1u8, 0x11, 0x00, 0x25, 0x1f, 0x00, 0x00, 0x00];
        let mut dbg_info_v5 = Vec::new();
        dbg_info_v5.extend_from_slice(&13u32.to_le_bytes()); // unit_length
        dbg_info_v5.extend_from_slice(&5u16.to_le_bytes()); // version 5
        dbg_info_v5.push(0x01); // DW_UT_compile
        dbg_info_v5.push(8); // addr_size
        dbg_info_v5.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset
        dbg_info_v5.push(1); // abbrev code 1
        dbg_info_v5.extend_from_slice(&1u32.to_le_bytes()); // line_strp offset 1
        let prod5 =
            format::dwarf::extract_producer(&dbg_info_v5, &dbg_abbrev_v5, &[], dbg_line_str, true);
        assert_eq!(prod5.as_deref(), Some("clang version 18.1.8"));

        // Malformed DWARF never panics.
        for bad in [&[][..], &[0xff, 0xff, 0xff, 0xff], &[10, 0, 0, 0, 5, 0]] {
            let _ = format::dwarf::extract_producer(bad, bad, bad, bad, true);
        }

        // CycloneDX 1.5 SBOM emission & validity check.
        let mut rep =
            format::parse(&synth::build_elf64_full(true, None, true, true, true)).unwrap();
        rep.go_deps
            .insert("golang.org/x/crypto".to_string(), "v0.31.0".to_string());
        rep.libraries.insert("libc.so.6".to_string());
        let bom = output::render_cyclonedx_sbom("dist/app", VERSION, &rep);
        assert!(bom.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(bom.contains("\"specVersion\": \"1.5\""));
        assert!(bom.contains("pkg:golang/golang.org/x/crypto@v0.31.0"));
        assert!(bom.contains("libc.so.6"));
    }

    #[test]
    fn v16_macho_encryption_linker_opts_elf_debuglink_and_pe_repro() {
        // 1. Synthetic Mach-O 64 with LC_ENCRYPTION_INFO_64 (cryptid=1) + LC_LINKER_OPTION.
        let mut mo = Vec::new();
        mo.extend_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        mo.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        mo.extend_from_slice(&0u32.to_le_bytes());
        mo.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        mo.extend_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        let enc_sz = 24u32;
        let opt_payload = b"-framework\0Security\0\0\0\0\0"; // 24 bytes
        let opt_sz = 12u32 + opt_payload.len() as u32;
        mo.extend_from_slice(&(enc_sz + opt_sz).to_le_bytes());
        mo.extend_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
        mo.extend_from_slice(&0u32.to_le_bytes()); // reserved
                                                   // LC_ENCRYPTION_INFO_64 (0x2c)
        mo.extend_from_slice(&0x2cu32.to_le_bytes());
        mo.extend_from_slice(&enc_sz.to_le_bytes());
        mo.extend_from_slice(&0x1000u32.to_le_bytes()); // cryptoff
        mo.extend_from_slice(&0x2000u32.to_le_bytes()); // cryptsize
        mo.extend_from_slice(&1u32.to_le_bytes()); // cryptid = 1
        mo.extend_from_slice(&0u32.to_le_bytes()); // pad
                                                   // LC_LINKER_OPTION (0x2d)
        mo.extend_from_slice(&0x2du32.to_le_bytes());
        mo.extend_from_slice(&opt_sz.to_le_bytes());
        mo.extend_from_slice(&2u32.to_le_bytes()); // count = 2
        mo.extend_from_slice(opt_payload);
        let rep_mo = format::parse(&mo).unwrap();
        assert_eq!(rep_mo.macho_encrypted, Some(true));
        assert!(rep_mo.linker_options.contains("-framework"));
        assert!(rep_mo.linker_options.contains("Security"));

        // 2. Synthetic ELF64 with .gnu_debuglink ("app.debug\0" padded to 12 + crc32 0xdeadbeef).
        let mut elf = vec![0u8; 512];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        let shoff: u64 = 256;
        elf[40..48].copy_from_slice(&shoff.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        elf[60..62].copy_from_slice(&3u16.to_le_bytes()); // shnum = 3 (null, .shstrtab, .gnu_debuglink)
        elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // shstrndx = 1
                                                          // .shstrtab at offset 128
        let shstr = b"\0.shstrtab\0.gnu_debuglink\0";
        elf[128..128 + shstr.len()].copy_from_slice(shstr);
        // .gnu_debuglink at offset 192
        let mut dl = Vec::new();
        dl.extend_from_slice(b"app.debug\0\0\0"); // 12 bytes (4-byte aligned)
        dl.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        elf[192..192 + dl.len()].copy_from_slice(&dl);
        // Section header 1: .shstrtab
        let sh1 = 256 + 64;
        elf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf[sh1 + 24..sh1 + 32].copy_from_slice(&128u64.to_le_bytes());
        elf[sh1 + 32..sh1 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());
        // Section header 2: .gnu_debuglink
        let sh2 = 256 + 128;
        elf[sh2..sh2 + 4].copy_from_slice(&11u32.to_le_bytes());
        elf[sh2 + 4..sh2 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf[sh2 + 24..sh2 + 32].copy_from_slice(&192u64.to_le_bytes());
        elf[sh2 + 32..sh2 + 40].copy_from_slice(&(dl.len() as u64).to_le_bytes());
        let rep_elf = format::parse(&elf).unwrap();
        assert_eq!(
            rep_elf.debuglink.as_deref(),
            Some("app.debug (crc32=0xdeadbeef)")
        );

        // 3. Synthetic PE32+ with IMAGE_DEBUG_TYPE_REPRO (type 16) in Debug Directory.
        let mut pe = synth::build_pe64_full(false, false, 0);
        // Append a 28-byte IMAGE_DEBUG_DIRECTORY entry at end of .text/section raw data.
        // Locate PE header & optional header DataDirectory[6] (Debug).
        let pe_off = u32::from_le_bytes(pe[60..64].try_into().unwrap()) as usize;
        let opt_off = pe_off + 24;
        // PE32+ DataDirectory starts at opt_off + 112; entry 6 is at + 112 + 48 = +160.
        let dbg_off = pe.len();
        let sec_tbl =
            opt_off + u16::from_le_bytes(pe[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
        let sec_va = u32::from_le_bytes(pe[sec_tbl + 12..sec_tbl + 16].try_into().unwrap());
        let sec_raw_ptr = u32::from_le_bytes(pe[sec_tbl + 20..sec_tbl + 24].try_into().unwrap());
        let new_raw_sz = (dbg_off - sec_raw_ptr as usize + 28) as u32;
        pe[sec_tbl + 8..sec_tbl + 12].copy_from_slice(&new_raw_sz.to_le_bytes());
        pe[sec_tbl + 16..sec_tbl + 20].copy_from_slice(&new_raw_sz.to_le_bytes());
        let dbg_rva = sec_va + (dbg_off as u32 - sec_raw_ptr);
        pe[opt_off + 160..opt_off + 164].copy_from_slice(&dbg_rva.to_le_bytes());
        pe[opt_off + 164..opt_off + 168].copy_from_slice(&28u32.to_le_bytes());
        let mut dbg_entry = [0u8; 28];
        dbg_entry[12..16].copy_from_slice(&16u32.to_le_bytes()); // IMAGE_DEBUG_TYPE_REPRO
        pe.extend_from_slice(&dbg_entry);
        let rep_pe = format::parse(&pe).unwrap();
        assert_eq!(rep_pe.pe_repro, Some(true));
    }
}
