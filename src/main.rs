mod diff;
mod entropy;
mod format;
mod output;
mod sha256;
mod synth;

use std::env;
use std::fs;
use std::process;
use std::time::Instant;

use diff::Severity;

const VERSION: &str = "1.0.0";

const USAGE: &str = "\
reproof - zero-dependency binary supply-chain diff and hardening verifier

Usage:
  reproof inspect [--format table|json] <binary>
  reproof diff [flags] <old-binary> <new-binary>
  reproof test
  reproof version

Diff flags:
  --format table|json|sarif|html   output format (default: table)
  --out <path>                     write output to file instead of stdout
  --fail-on low|medium|high|crit   exit 1 if max risk >= threshold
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
    let mut path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                if let Some(v) = args.get(i + 1) {
                    fmt = v.clone();
                    i += 2;
                } else {
                    eprintln!("reproof: --format requires a value");
                    return 2;
                }
            }
            p => {
                path = Some(p.to_string());
                i += 1;
            }
        }
    }
    let Some(p) = path else {
        eprintln!("reproof: usage: reproof inspect [--format table|json] <binary>");
        return 2;
    };
    let data = match fs::read(&p) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {p}: {e}");
            return 1;
        }
    };
    let rep = match format::parse(&data) {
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

fn cmd_diff(args: &[String]) -> i32 {
    let mut fmt = "table".to_string();
    let mut out_path: Option<String> = None;
    let mut gate: Option<Severity> = None;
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
            p => {
                positionals.push(p.to_string());
                i += 1;
            }
        }
    }

    if positionals.len() != 2 {
        eprintln!("reproof: usage: reproof diff [flags] <old-binary> <new-binary>");
        return 2;
    }

    let old_data = match fs::read(&positionals[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {}: {e}", positionals[0]);
            return 1;
        }
    };
    let new_data = match fs::read(&positionals[1]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("reproof: read {}: {e}", positionals[1]);
            return 1;
        }
    };
    let old_rep = match format::parse(&old_data) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {}: {e}", positionals[0]);
            return 1;
        }
    };
    let new_rep = match format::parse(&new_data) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("reproof: {}: {e}", positionals[1]);
            return 1;
        }
    };

    let d = diff::compare(&positionals[0], &positionals[1], &old_rep, &new_rep);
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

fn cmd_test() -> i32 {
    let start = Instant::now();

    // 1. ELF64 supply-chain regression test.
    let elf_v1 = format::parse(&synth::build_elf64(true, None, false)).expect("elf v1");
    let elf_v2 = format::parse(&synth::build_elf64(false, Some("dlopen"), true)).expect("elf v2");
    let d_elf = diff::compare("v1.elf", "v2.elf", &elf_v1, &elf_v2);
    let has_relro = d_elf
        .findings
        .iter()
        .any(|f| f.rule_id == "hardening/relro-downgraded");
    let has_dlopen = d_elf
        .findings
        .iter()
        .any(|f| f.rule_id == "imports/new-dlopen");
    let has_ent = d_elf
        .findings
        .iter()
        .any(|f| f.rule_id == "sections/new-high-entropy");
    let has_url = d_elf
        .findings
        .iter()
        .any(|f| f.rule_id == "strings/new-url");
    if !(has_relro && has_dlopen && has_ent && has_url) {
        eprintln!("reproof: elf64 regression self-test failed");
        return 1;
    }

    // 2. Mach-O 64 code-sign + hardened runtime regression test.
    let mac_v1 = format::parse(&synth::build_macho64(true)).expect("macho v1");
    let mac_v2 = format::parse(&synth::build_macho64(false)).expect("macho v2");
    let d_mac = diff::compare("v1.macho", "v2.macho", &mac_v1, &mac_v2);
    let has_cs = d_mac
        .findings
        .iter()
        .any(|f| f.rule_id == "hardening/codesign-removed");
    let has_rt = d_mac
        .findings
        .iter()
        .any(|f| f.rule_id == "hardening/runtime-removed");
    if !(has_cs && has_rt) {
        eprintln!("reproof: macho64 regression self-test failed");
        return 1;
    }

    // 3. PE32+ RWX section regression test.
    let pe_v1 = format::parse(&synth::build_pe64(false)).expect("pe v1");
    let pe_v2 = format::parse(&synth::build_pe64(true)).expect("pe v2");
    let d_pe = diff::compare("v1.exe", "v2.exe", &pe_v1, &pe_v2);
    let has_rwx = d_pe
        .findings
        .iter()
        .any(|f| f.rule_id == "hardening/new-rwx-section");
    if !has_rwx || d_pe.max_severity != Severity::Critical {
        eprintln!("reproof: pe32+ regression self-test failed");
        return 1;
    }

    println!("ok  elf64: caught RELRO downgrade, new dlopen, high-entropy section, embedded URL");
    println!("ok  macho64: caught removed code signature and hardened runtime flag");
    println!("ok  pe32+: caught new RWX section (CRITICAL)");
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
        let v1 = format::parse(&synth::build_elf64(true, None, false)).unwrap();
        let v2 = format::parse(&synth::build_elf64(false, Some("dlopen"), true)).unwrap();
        let d = diff::compare("v1", "v2", &v1, &v2);
        assert_eq!(d.max_severity, Severity::High);
        let sarif = output::render_diff_sarif(&d);
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("imports/new-dlopen"));
        let html = output::render_diff_html(&d);
        assert!(html.contains("<!doctype html>"));
    }

    #[test]
    fn macho_and_pe_regressions() {
        let m1 = format::parse(&synth::build_macho64(true)).unwrap();
        let m2 = format::parse(&synth::build_macho64(false)).unwrap();
        assert_eq!(m1.hardening.hardened_runtime, Some(true));
        assert_eq!(m2.hardening.code_signed, Some(false));
        let dm = diff::compare("m1", "m2", &m1, &m2);
        assert!(dm
            .findings
            .iter()
            .any(|f| f.rule_id == "hardening/codesign-removed"));

        let p1 = format::parse(&synth::build_pe64(false)).unwrap();
        let p2 = format::parse(&synth::build_pe64(true)).unwrap();
        assert_eq!(p1.hardening.cfg, Some(true));
        let dp = diff::compare("p1", "p2", &p1, &p2);
        assert_eq!(dp.max_severity, Severity::Critical);
    }
}
