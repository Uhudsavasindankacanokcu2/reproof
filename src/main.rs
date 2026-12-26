mod diff;
mod entropy;
mod format;
mod json;
mod output;
mod sha256;
mod synth;

use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

use diff::Severity;
use output::ScanEntry;

const VERSION: &str = "1.1.0";

const USAGE: &str = "\
reproof - zero-dependency binary supply-chain diff and hardening verifier

Usage:
  reproof inspect [--format table|json] [--slice arch] <binary>
  reproof diff [flags] <old-binary> <new-binary>
  reproof baseline [--slice arch] [--out path] <binary>
  reproof verify [flags] <baseline.json> <binary>
  reproof scan [--format table|json] [--fail-on sev] <dir>
  reproof test
  reproof version

Diff / verify flags:
  --format table|json|sarif|html   output format (default: table)
  --out <path>                     write output to file instead of stdout
  --fail-on low|medium|high|crit   exit 1 if max risk >= threshold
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

    let mut d = diff::compare(&positionals[0], &positionals[1], &old_rep, &new_rep);
    diff::apply_policy(&mut d, &ignore_rules, &ignore_urls);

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
    );
    if has_rule(&d_base, "imports/new-dlopen") || has_rule(&d_base, "strings/new-url") {
        eprintln!("reproof: policy suppression failed");
        return 1;
    }

    println!("ok  elf64: RELRO, dlopen, entropy, URL, IFUNC, and CET regression checks passed");
    println!("ok  macho64: Team ID, signing ID, entitlements, and Fat asymmetry checks passed");
    println!("ok  pe32+: RWX, UPX packer signature, and overlay growth checks passed");
    println!("ok  baseline: JSON lockfile roundtrip and policy suppression verified");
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
        assert!(sarif.contains("\"version\":\"1.1.0\""));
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
}
