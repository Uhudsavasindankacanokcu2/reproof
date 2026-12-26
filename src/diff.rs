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
pub struct SectionDelta {
    pub name: String,
    pub status: String, // "added", "removed", "modified"
    pub old_size: u64,
    pub new_size: u64,
    pub old_entropy: f64,
    pub new_entropy: f64,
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
    pub section_deltas: Vec<SectionDelta>,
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

const DANGEROUS_ENTITLEMENTS: &[&str] = &[
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.debugger",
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
        "hardening/cfi-removed",
        Severity::Medium,
        "CFI (CET IBT/SHSTK or ARM64 BTI/PAC) removed",
        old.hardening.cfi,
        new.hardening.cfi,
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

    if old.hardening.adhoc_signed == Some(false) && new.hardening.adhoc_signed == Some(true) {
        findings.push(Finding {
            rule_id: "hardening/adhoc-downgrade".to_string(),
            severity: Severity::High,
            message: "Signature downgraded from developer identity to ad-hoc".to_string(),
            detail: "ad-hoc signatures do not verify publisher provenance".to_string(),
        });
    }

    if let (Some(ot), Some(nt)) = (&old.hardening.team_id, &new.hardening.team_id) {
        if ot != nt {
            findings.push(Finding {
                rule_id: "hardening/team-id-changed".to_string(),
                severity: Severity::Critical,
                message: format!("Apple Team ID changed: {ot} -> {nt}"),
                detail: "signing identity mismatch indicates possible tampering or re-signing"
                    .to_string(),
            });
        }
    }

    if let (Some(osid), Some(nsid)) = (&old.hardening.signing_id, &new.hardening.signing_id) {
        if osid != nsid {
            findings.push(Finding {
                rule_id: "hardening/signing-id-changed".to_string(),
                severity: Severity::High,
                message: format!("Signing identifier changed: {osid} -> {nsid}"),
                detail: "CodeDirectory identifier differs from baseline".to_string(),
            });
        }
    }

    if let (Some(ops), Some(nps)) = (&old.hardening.pe_signer, &new.hardening.pe_signer) {
        if ops != nps {
            findings.push(Finding {
                rule_id: "hardening/pe-signer-changed".to_string(),
                severity: Severity::Critical,
                message: format!("PE Authenticode signer changed: {ops} -> {nps}"),
                detail: "certificate subject mismatch indicates re-signing or publisher swap"
                    .to_string(),
            });
        }
    }

    if let (Some(og), Some(ng)) = (&old.max_glibc, &new.max_glibc) {
        if crate::format::elf::compare_glibc_version(ng, og) == std::cmp::Ordering::Greater {
            findings.push(Finding {
                rule_id: "deps/glibc-bump".to_string(),
                severity: Severity::High,
                message: format!("Minimum required GLIBC version bumped: {og} -> {ng}"),
                detail: "binary will fail to run on older Linux distributions".to_string(),
            });
        }
    }

    if let (Some(omo), Some(nmo)) = (&old.min_os, &new.min_os) {
        if omo != nmo {
            findings.push(Finding {
                rule_id: "macho/minos-bumped".to_string(),
                severity: Severity::Low,
                message: format!("Mach-O deployment target changed: {omo} -> {nmo}"),
                detail: "LC_BUILD_VERSION minos/sdk differs from baseline".to_string(),
            });
        }
    }

    if let (Some(oc), Some(nc)) = (&old.compiler, &new.compiler) {
        if oc != nc
            && crate::format::gobuild::compare_compiler_version(nc, oc) == std::cmp::Ordering::Less
        {
            findings.push(Finding {
                rule_id: "toolchain/compiler-downgraded".to_string(),
                severity: Severity::Medium,
                message: format!("Compiler version downgraded: {oc} -> {nc}"),
                detail: "downgrading Go/rustc toolchain may reintroduce fixed runtime bugs"
                    .to_string(),
            });
        }
    }

    for (mod_name, new_ver) in &new.go_deps {
        match old.go_deps.get(mod_name) {
            None => {
                if !old.go_deps.is_empty() {
                    findings.push(Finding {
                        rule_id: "deps/go-module-added".to_string(),
                        severity: Severity::Low,
                        message: format!("New embedded Go module: {mod_name}@{new_ver}"),
                        detail: "extracted from Go buildinfo section".to_string(),
                    });
                }
            }
            Some(old_ver) if old_ver != new_ver => {
                findings.push(Finding {
                    rule_id: "deps/go-module-changed".to_string(),
                    severity: Severity::Low,
                    message: format!(
                        "Embedded Go module changed: {mod_name} {old_ver} -> {new_ver}"
                    ),
                    detail: "extracted from Go buildinfo section".to_string(),
                });
            }
            _ => {}
        }
    }

    for asym in &new.fat_asymmetry {
        if !old.fat_asymmetry.contains(asym) {
            findings.push(Finding {
                rule_id: "hardening/fat-slice-asymmetry".to_string(),
                severity: Severity::Critical,
                message: format!("Universal Fat slice hardening asymmetry: {asym}"),
                detail: "one architecture slice has weaker protections than another".to_string(),
            });
        }
    }

    for ent in new
        .hardening
        .entitlements
        .difference(&old.hardening.entitlements)
    {
        let dangerous = DANGEROUS_ENTITLEMENTS.iter().any(|d| ent == d);
        findings.push(Finding {
            rule_id: if dangerous {
                "entitlements/dangerous-added"
            } else {
                "entitlements/added"
            }
            .to_string(),
            severity: if dangerous {
                Severity::Critical
            } else {
                Severity::Medium
            },
            message: format!("New Mach-O entitlement: {ent}"),
            detail: if dangerous {
                "weakens macOS library validation, memory safety, or debugging isolation"
            } else {
                "entitlement did not appear in baseline binary"
            }
            .to_string(),
        });
    }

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

    // 2. Dynamic loader, IFUNC, init_array, packer, overlay, PDB deltas.
    if let (Some(oi), Some(ni)) = (&old.interp, &new.interp) {
        if oi != ni {
            findings.push(Finding {
                rule_id: "deps/interp-changed".to_string(),
                severity: Severity::High,
                message: format!("ELF dynamic loader changed: {oi} -> {ni}"),
                detail: "unexpected PT_INTERP swap can redirect process startup".to_string(),
            });
        }
    }

    if new.ifunc_count > old.ifunc_count {
        findings.push(Finding {
            rule_id: "elf/new-ifunc".to_string(),
            severity: Severity::High,
            message: format!(
                "GNU IFUNC symbol count increased: {} -> {}",
                old.ifunc_count, new.ifunc_count
            ),
            detail: "IFUNC resolvers execute during dynamic linking before main()".to_string(),
        });
    }

    if new.preinit_array_count > old.preinit_array_count {
        findings.push(Finding {
            rule_id: "hardening/preinit-array-added".to_string(),
            severity: Severity::Critical,
            message: format!(
                "ELF .preinit_array count increased: {} -> {}",
                old.preinit_array_count, new.preinit_array_count
            ),
            detail: "DT_PREINIT_ARRAY / SHT_PREINIT_ARRAY runs before shared-library constructors"
                .to_string(),
        });
    }

    if new.init_array_count > old.init_array_count {
        findings.push(Finding {
            rule_id: "elf/init-array-grew".to_string(),
            severity: Severity::Medium,
            message: format!(
                "ELF .init_array constructor count grew: {} -> {}",
                old.init_array_count, new.init_array_count
            ),
            detail: "new pre-main constructor function registered".to_string(),
        });
    }

    for packer in new.packers.difference(&old.packers) {
        findings.push(Finding {
            rule_id: "sections/packer-detected".to_string(),
            severity: Severity::Critical,
            message: format!("Known packer section signature detected: {packer}"),
            detail: "packed binaries conceal code and often trigger supply-chain review"
                .to_string(),
        });
    }

    if new.overlay_bytes >= 1024 && new.overlay_bytes > old.overlay_bytes.saturating_add(512) {
        findings.push(Finding {
            rule_id: "pe/overlay-added".to_string(),
            severity: Severity::High,
            message: format!(
                "PE trailing overlay grew: {} -> {} bytes",
                old.overlay_bytes, new.overlay_bytes
            ),
            detail: "unmapped bytes appended after final section outside certificate table"
                .to_string(),
        });
    }

    if let Some(np) = &new.pdb_path {
        if old.pdb_path.as_deref() != Some(np.as_str()) {
            findings.push(Finding {
                rule_id: "pe/pdb-changed".to_string(),
                severity: Severity::Low,
                message: format!("PE CodeView PDB path changed: {np}"),
                detail: "build environment debug path differs from baseline".to_string(),
            });
        }
    }

    // 3. Libraries & suspicious RPATH drift.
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

    // 4. Dangerous newly introduced imports.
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

    // 5. Section entropy spikes, new high-entropy sections & full section deltas.
    let old_secs: BTreeMap<&str, _> = old.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    let new_secs: BTreeMap<&str, _> = new.sections.iter().map(|s| (s.name.as_str(), s)).collect();
    let mut section_deltas = Vec::new();
    for nsec in &new.sections {
        match old_secs.get(nsec.name.as_str()) {
            None => {
                section_deltas.push(SectionDelta {
                    name: nsec.name.clone(),
                    status: "added".to_string(),
                    old_size: 0,
                    new_size: nsec.size,
                    old_entropy: 0.0,
                    new_entropy: nsec.entropy,
                });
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
                        detail: format!("sha256: {}", &nsec.sha256[..nsec.sha256.len().min(16)]),
                    });
                }
            }
            Some(osec) => {
                let delta = nsec.entropy - osec.entropy;
                if osec.sha256 != nsec.sha256 || osec.size != nsec.size || delta.abs() >= 0.01 {
                    section_deltas.push(SectionDelta {
                        name: nsec.name.clone(),
                        status: "modified".to_string(),
                        old_size: osec.size,
                        new_size: nsec.size,
                        old_entropy: osec.entropy,
                        new_entropy: nsec.entropy,
                    });
                }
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
    for osec in &old.sections {
        if !new_secs.contains_key(osec.name.as_str()) {
            section_deltas.push(SectionDelta {
                name: osec.name.clone(),
                status: "removed".to_string(),
                old_size: osec.size,
                new_size: 0,
                old_entropy: osec.entropy,
                new_entropy: 0.0,
            });
        }
    }

    // 6. Embedded IOC string deltas.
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
        section_deltas,
        added_libraries,
        removed_libraries,
        added_imports,
        removed_imports,
        added_urls,
        added_ips,
    }
}

pub fn apply_policy(
    report: &mut DiffReport,
    ignore_rules: &[String],
    ignore_urls: &[String],
    max_glibc_limit: Option<&str>,
    new_max_glibc: Option<&str>,
) {
    if let (Some(limit), Some(actual)) = (max_glibc_limit, new_max_glibc) {
        if crate::format::elf::compare_glibc_version(actual, limit) == std::cmp::Ordering::Greater {
            report.findings.push(Finding {
                rule_id: "policy/glibc-exceeded".to_string(),
                severity: Severity::High,
                message: format!("GLIBC requirement {actual} exceeds policy max_glibc ({limit})"),
                detail: "policy ceiling violated in .reproof.toml".to_string(),
            });
        }
    }
    if !ignore_rules.is_empty() || !ignore_urls.is_empty() {
        report.findings.retain(|f| {
            if ignore_rules.iter().any(|r| r == &f.rule_id) {
                return false;
            }
            if f.rule_id == "strings/new-url"
                && ignore_urls.iter().any(|sub| f.message.contains(sub))
            {
                return false;
            }
            true
        });
    }
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    report.max_severity = report
        .findings
        .first()
        .map(|f| f.severity)
        .unwrap_or(Severity::Pass);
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
