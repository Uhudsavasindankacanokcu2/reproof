use std::collections::BTreeMap;

use crate::format::BinaryReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Pass = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Pass => "PASS",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Pass => "note",
        }
    }

    pub fn parse_gate(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub old_path: String,
    pub new_path: String,
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_size: u64,
    pub new_size: u64,
    pub format: String,
    pub arch: String,
    pub max_severity: Severity,
    pub findings: Vec<Finding>,
    pub added_libraries: Vec<String>,
    pub removed_libraries: Vec<String>,
    pub added_imports: Vec<String>,
    pub removed_imports: Vec<String>,
    pub added_urls: Vec<String>,
    pub added_ips: Vec<String>,
}

const DANGEROUS_IMPORTS: &[(&str, Severity, &str)] = &[
    ("dlopen", Severity::High, "dynamic code loading"),
    ("dlsym", Severity::High, "dynamic symbol resolution"),
    ("execve", Severity::High, "process execution"),
    ("system", Severity::High, "shell command execution"),
    ("popen", Severity::High, "piped shell execution"),
    ("fork", Severity::Medium, "process spawning"),
    ("ptrace", Severity::Critical, "process tracing/injection"),
    ("mprotect", Severity::High, "memory permission change"),
    ("socket", Severity::Medium, "network socket creation"),
    ("connect", Severity::Medium, "outbound network connect"),
    ("VirtualAlloc", Severity::High, "dynamic memory allocation"),
    ("VirtualProtect", Severity::High, "memory protection change"),
    (
        "CreateRemoteThread",
        Severity::Critical,
        "remote thread injection",
    ),
    (
        "WriteProcessMemory",
        Severity::Critical,
        "cross-process memory write",
    ),
    ("WinExec", Severity::High, "command execution"),
    ("ShellExecuteA", Severity::High, "shell execution"),
    ("ShellExecuteW", Severity::High, "shell execution"),
    (
        "URLDownloadToFileA",
        Severity::Critical,
        "remote binary download",
    ),
    (
        "URLDownloadToFileW",
        Severity::Critical,
        "remote binary download",
    ),
];

pub fn compare(
    old_path: &str,
    new_path: &str,
    old: &BinaryReport,
    new: &BinaryReport,
) -> DiffReport {
    let mut findings = Vec::new();

    // 1. Hardening regressions.
    check_bool_drop(
        &mut findings,
        "hardening/pie-removed",
        Severity::High,
        "PIE/ASLR disabled",
        old.hardening.pie,
        new.hardening.pie,
    );
    check_bool_drop(
        &mut findings,
        "hardening/nx-removed",
        Severity::Critical,
        "NX/DEP disabled",
        old.hardening.nx,
        new.hardening.nx,
    );
    check_bool_drop(
        &mut findings,
        "hardening/canary-removed",
        Severity::High,
        "Stack canary removed",
        old.hardening.stack_canary,
        new.hardening.stack_canary,
    );
    check_bool_drop(
        &mut findings,
        "hardening/fortify-removed",
        Severity::Medium,
        "FORTIFY_SOURCE symbols removed",
        old.hardening.fortify,
        new.hardening.fortify,
    );
    check_bool_drop(
        &mut findings,
        "hardening/codesign-removed",
        Severity::High,
        "Code signature removed",
        old.hardening.code_signed,
        new.hardening.code_signed,
    );
    check_bool_drop(
        &mut findings,
        "hardening/runtime-removed",
        Severity::High,
        "Hardened Runtime flag removed",
        old.hardening.hardened_runtime,
        new.hardening.hardened_runtime,
    );
    check_bool_drop(
        &mut findings,
        "hardening/cfg-removed",
        Severity::High,
        "Control Flow Guard disabled",
        old.hardening.cfg,
        new.hardening.cfg,
    );
    check_bool_drop(
        &mut findings,
        "hardening/high-entropy-va-removed",
        Severity::Medium,
        "High-Entropy ASLR (HEVA) disabled",
        old.hardening.high_entropy_va,
        new.hardening.high_entropy_va,
    );

    if let (Some(o_rel), Some(n_rel)) = (&old.hardening.relro, &new.hardening.relro) {
        let rank = |s: &str| match s {
            "full" => 2,
            "partial" => 1,
            _ => 0,
        };
        if rank(n_rel) < rank(o_rel) {
            findings.push(Finding {
                rule_id: "hardening/relro-downgraded".to_string(),
                severity: Severity::High,
                message: format!("RELRO downgraded from {o_rel} to {n_rel}"),
                detail: "GOT overwrite protection weakened".to_string(),
            });
        }
    }

    for rwx in &new.hardening.rwx_sections {
        if !old.hardening.rwx_sections.contains(rwx) {
            findings.push(Finding {
                rule_id: "hardening/new-rwx-section".to_string(),
                severity: Severity::Critical,
                message: format!("New writable+executable (RWX) section/segment: {rwx}"),
                detail: "RWX mappings bypass W^X memory protection".to_string(),
            });
        }
    }

    // 2. Libraries & suspicious RPATH drift.
    let added_libraries: Vec<String> = new.libraries.difference(&old.libraries).cloned().collect();
    let removed_libraries: Vec<String> =
        old.libraries.difference(&new.libraries).cloned().collect();
    for lib in &added_libraries {
        findings.push(Finding {
            rule_id: "deps/library-added".to_string(),
            severity: Severity::Low,
            message: format!("New shared library dependency: {lib}"),
            detail: "verify dependency origin in build manifest".to_string(),
        });
    }
    for rp in new.rpaths.difference(&old.rpaths) {
        let bad = rp == "." || rp.starts_with("./") || rp.starts_with("/tmp") || rp.contains(":.");
        findings.push(Finding {
            rule_id: if bad {
                "deps/suspicious-rpath"
            } else {
                "deps/rpath-added"
            }
            .to_string(),
            severity: if bad { Severity::High } else { Severity::Low },
            message: format!("New RPATH/RUNPATH entry: {rp}"),
            detail: if bad {
                "relative or /tmp runtime search path enables library hijacking"
            } else {
                "runtime search path changed"
            }
            .to_string(),
        });
    }

    // 3. Dangerous newly introduced imports.
    let added_imports: Vec<String> = new.imports.difference(&old.imports).cloned().collect();
    let removed_imports: Vec<String> = old.imports.difference(&new.imports).cloned().collect();
    for imp in &added_imports {
        for &(name, sev, why) in DANGEROUS_IMPORTS {
            if imp == name || imp.starts_with(&format!("{name}@")) {
                findings.push(Finding {
                    rule_id: format!("imports/new-{}", name.to_ascii_lowercase()),
                    severity: sev,
                    message: format!("New sensitive import: {imp}"),
                    detail: why.to_string(),
                });
                break;
            }
        }
    }

    // 4. Section entropy spikes & new high-entropy sections.
    let old_secs: BTreeMap<&str, _> = old.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    for nsec in &new.sections {
        match old_secs.get(nsec.name.as_str()) {
            None => {
                if nsec.entropy >= 7.2 && nsec.size >= 128 {
                    findings.push(Finding {
                        rule_id: "sections/new-high-entropy".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "New high-entropy section {} ({} bytes, entropy {:.2})",
                            nsec.name, nsec.size, nsec.entropy
                        ),
                        detail:
                            "high entropy often indicates packed, encrypted, or embedded payload"
                                .to_string(),
                    });
                } else {
                    findings.push(Finding {
                        rule_id: "sections/added".to_string(),
                        severity: Severity::Low,
                        message: format!(
                            "New section {} ({} bytes, entropy {:.2})",
                            nsec.name, nsec.size, nsec.entropy
                        ),
                        detail: format!("sha256: {}", &nsec.sha256[..16]),
                    });
                }
            }
            Some(osec) => {
                let delta = nsec.entropy - osec.entropy;
                if delta >= 0.8 && nsec.size >= 128 {
                    findings.push(Finding {
                        rule_id: "sections/entropy-spike".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Section {} entropy spiked {:.2} -> {:.2} (+{delta:.2})",
                            nsec.name, osec.entropy, nsec.entropy
                        ),
                        detail: format!("size {} -> {} bytes", osec.size, nsec.size),
                    });
                }
            }
        }
    }

    // 5. Embedded IOC string deltas.
    let added_urls: Vec<String> = new
        .strings
        .urls
        .difference(&old.strings.urls)
        .cloned()
        .collect();
    let added_ips: Vec<String> = new
        .strings
        .ips
        .difference(&old.strings.ips)
        .cloned()
        .collect();
    for u in &added_urls {
        findings.push(Finding {
            rule_id: "strings/new-url".to_string(),
            severity: Severity::Medium,
            message: format!("New embedded URL: {u}"),
            detail: "URL did not appear in baseline binary".to_string(),
        });
    }
    for ip in &added_ips {
        findings.push(Finding {
            rule_id: "strings/new-ip".to_string(),
            severity: Severity::Medium,
            message: format!("New embedded IPv4 address: {ip}"),
            detail: "IP literal did not appear in baseline binary".to_string(),
        });
    }
    for sus in new.strings.suspicious.difference(&old.strings.suspicious) {
        findings.push(Finding {
            rule_id: "strings/suspicious-literal".to_string(),
            severity: Severity::High,
            message: format!("New suspicious string literal: {sus}"),
            detail: "matches shell/credential/loader pattern".to_string(),
        });
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let max_severity = findings
        .first()
        .map(|f| f.severity)
        .unwrap_or(Severity::Pass);

    DiffReport {
        old_path: old_path.to_string(),
        new_path: new_path.to_string(),
        old_sha256: old.sha256.clone(),
        new_sha256: new.sha256.clone(),
        old_size: old.size,
        new_size: new.size,
        format: new.format.clone(),
        arch: new.arch.clone(),
        max_severity,
        findings,
        added_libraries,
        removed_libraries,
        added_imports,
        removed_imports,
        added_urls,
        added_ips,
    }
}

fn check_bool_drop(
    findings: &mut Vec<Finding>,
    rule_id: &str,
    severity: Severity,
    label: &str,
    old_val: Option<bool>,
    new_val: Option<bool>,
) {
    if old_val == Some(true) && new_val == Some(false) {
        findings.push(Finding {
            rule_id: rule_id.to_string(),
            severity,
            message: label.to_string(),
            detail: "enabled in baseline, missing in new binary".to_string(),
        });
    }
}
