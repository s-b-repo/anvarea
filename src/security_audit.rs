use crate::engine::AuditEngine;
use crate::lang::discover_files;
use crate::model::{Category, ScanConfig, Severity, TriggeredRule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPostureFinding {
    pub id: String,
    pub cwe: String,
    pub owasp: String,
    pub severity: Severity,
    pub area: String,
    pub title: String,
    pub remediation: String,
    pub file: String,
    pub line: Option<usize>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CweBreakdownEntry {
    pub cwe: String,
    pub owasp: String,
    pub title: String,
    pub severity: Severity,
    pub rule_count: usize,
    pub total_matches: usize,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditReport {
    pub target: String,
    pub score: u8,
    pub grade: String,
    pub risk_level: String,
    pub elapsed_ms: u128,
    pub scanned_files: usize,
    pub peak_rss_mb: Option<usize>,
    pub severity_summary: BTreeMap<String, usize>,
    pub owasp_breakdown: BTreeMap<String, usize>,
    pub cwe_breakdown: Vec<CweBreakdownEntry>,
    pub posture_findings: Vec<SecurityPostureFinding>,
    pub code_findings: Vec<TriggeredRule>,
    pub security_suppressions: Vec<TriggeredRule>,
    pub recommendations: Vec<String>,
}

struct CweMeta {
    cwe: &'static str,
    owasp: &'static str,
    title: &'static str,
    remediation: &'static str,
}

fn map_rule_to_cwe(rule: &TriggeredRule) -> CweMeta {
    let msg = rule.message.to_ascii_lowercase();
    let id = rule.id.as_str();

    if msg.contains("xss") || msg.contains("innerhtml") || msg.contains("outerhtml") || msg.contains("v-html") || msg.contains("dangerouslysetinnerhtml") || msg.contains("{@html") || msg.contains("javascript:") {
        return CweMeta {
            cwe: "CWE-79",
            owasp: "A03:2021-Injection",
            title: "Cross-Site Scripting (XSS)",
            remediation: "Render untrusted content via textContent or framework escaping; sanitize any unavoidable HTML with DOMPurify.",
        };
    }
    if msg.contains("sql") || msg.contains("select ") || msg.contains("delete from") {
        return CweMeta {
            cwe: "CWE-89",
            owasp: "A03:2021-Injection",
            title: "SQL Injection",
            remediation: "Use parameterized queries or typed query builders instead of interpolating strings into SQL statements.",
        };
    }
    if msg.contains("command injection") || msg.contains("shell: true") || msg.contains("shell=true") || msg.contains("os.execute") || msg.contains("curl") {
        return CweMeta {
            cwe: "CWE-78",
            owasp: "A03:2021-Injection",
            title: "OS Command Injection",
            remediation: "Pass command arguments as explicit arrays without invoking a shell (shell: false / execFile).",
        };
    }
    if msg.contains("eval") || msg.contains("function constructor") || msg.contains("code injection") {
        return CweMeta {
            cwe: "CWE-94",
            owasp: "A03:2021-Injection",
            title: "Code Injection",
            remediation: "Eliminate eval() and new Function(); replace with safe parsers, allow-listed dispatch tables, or sandboxed VMs.",
        };
    }
    if msg.contains("deserialization") || msg.contains("pickle") || msg.contains("yaml.load") || msg.contains("binaryformatter") || msg.contains("objectinputstream") || msg.contains("unserialize") || msg.contains("marshal.load") {
        return CweMeta {
            cwe: "CWE-502",
            owasp: "A08:2021-Software and Data Integrity Failures",
            title: "Insecure Deserialization",
            remediation: "Use safe data-only formats (JSON, YAML SafeLoader, serde) and never deserialize untrusted binary object graphs.",
        };
    }
    if msg.contains("tls") || msg.contains("certificate") || msg.contains("verify=false") || msg.contains("rejectunauthorized") || msg.contains("insecureskipverify") || msg.contains("app transport security") {
        return CweMeta {
            cwe: "CWE-295",
            owasp: "A07:2021-Identification and Authentication Failures",
            title: "Improper Certificate Validation",
            remediation: "Enable strict TLS certificate verification and pin or trust only validated CA bundles.",
        };
    }
    if msg.contains("key") || msg.contains("token") || msg.contains("password") || msg.contains("secret") || msg.contains("jwt") || msg.contains("credential") || msg.contains("bearer") {
        return CweMeta {
            cwe: "CWE-798",
            owasp: "A07:2021-Identification and Authentication Failures",
            title: "Hardcoded Credentials / Secrets",
            remediation: "Rotate exposed credentials immediately and load secrets from environment variables or a secret manager.",
        };
    }
    if msg.contains("md5") || msg.contains("sha1") || msg.contains("sha-1") || msg.contains("rc4") || msg.contains("ecb") || msg.contains("weak") {
        return CweMeta {
            cwe: "CWE-327",
            owasp: "A02:2021-Cryptographic Failures",
            title: "Weak Cryptographic Algorithm",
            remediation: "Migrate to SHA-256/SHA-3, Argon2id/bcrypt for passwords, and AEAD ciphers (AES-GCM / ChaCha20-Poly1305).",
        };
    }
    if msg.contains("plaintext http") || msg.contains("http://") || msg.contains("ws://") {
        return CweMeta {
            cwe: "CWE-319",
            owasp: "A02:2021-Cryptographic Failures",
            title: "Cleartext Transmission of Sensitive Data",
            remediation: "Enforce HTTPS and WSS for all non-local network connections.",
        };
    }
    if msg.contains("cors") || msg.contains("postmessage") || msg.contains("origin") {
        return CweMeta {
            cwe: "CWE-942",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Permissive Cross-Origin Policy",
            remediation: "Replace wildcard '*' origins with an explicit allow-list of trusted origins.",
        };
    }
    if msg.contains("__proto__") || msg.contains("prototype pollution") {
        return CweMeta {
            cwe: "CWE-1321",
            owasp: "A03:2021-Injection",
            title: "Prototype Pollution",
            remediation: "Use Object.create(null) or Map for dynamic keys and reject '__proto__', 'constructor', and 'prototype'.",
        };
    }
    if msg.contains("electron") || msg.contains("sandbox") || msg.contains("nodeintegration") || msg.contains("contextisolation") || msg.contains("websecurity") {
        return CweMeta {
            cwe: "CWE-269",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Weakened Renderer Isolation / Sandbox",
            remediation: "Enable contextIsolation: true, sandbox: true, webSecurity: true, and nodeIntegration: false on all Electron BrowserWindows.",
        };
    }
    if msg.contains("chmod") || msg.contains("root") || msg.contains("0.0.0.0") || msg.contains("privilege") {
        return CweMeta {
            cwe: "CWE-732",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Overly Permissive Permissions / Privileges",
            remediation: "Apply least privilege: drop root in containers, avoid 777 permissions, and restrict network bindings.",
        };
    }
    if msg.contains("buffer") || msg.contains("strcpy") || msg.contains("delegatecall") || msg.contains("selfdestruct") {
        return CweMeta {
            cwe: "CWE-119",
            owasp: "A04:2021-Insecure Design",
            title: "Memory / Low-Level Execution Safety Hazard",
            remediation: "Use bounds-checked APIs and eliminate unsafe low-level execution primitives.",
        };
    }
    if id.starts_with("SUP-") {
        return CweMeta {
            cwe: "CWE-693",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Security Check Suppression",
            remediation: "Audit every security-scanner or unsafe-code suppression and remove unnecessary bypasses.",
        };
    }

    CweMeta {
        cwe: "CWE-200",
        owasp: "A05:2021-Security Misconfiguration",
        title: "General Security Misconfiguration / Exposure",
        remediation: "Review the flagged pattern and enforce secure defaults.",
    }
}

pub fn run_security_audit(
    engine: &AuditEngine,
    root: &Path,
    config: &ScanConfig,
) -> SecurityAuditReport {
    let start = Instant::now();
    let full_report = engine.scan_directory(root, config);
    let files = discover_files(root, config.use_git_ls_files, &config.exclude_patterns);

    let posture_findings = run_posture_checks(root, &files);

    let code_findings: Vec<TriggeredRule> = full_report
        .triggered_rules
        .iter()
        .filter(|r| r.category == Category::SecuritySecrets)
        .cloned()
        .collect();

    let security_suppressions: Vec<TriggeredRule> = full_report
        .triggered_rules
        .iter()
        .filter(|r| r.category == Category::SuppressionsAllows && is_security_suppression(r))
        .cloned()
        .collect();

    let mut severity_summary: BTreeMap<String, usize> = BTreeMap::new();
    for s in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        severity_summary.insert(s.as_str().to_string(), 0);
    }

    let mut owasp_breakdown: BTreeMap<String, usize> = BTreeMap::new();
    let mut cwe_map: BTreeMap<&'static str, CweBreakdownEntry> = BTreeMap::new();

    for pf in &posture_findings {
        *severity_summary
            .entry(pf.severity.as_str().to_string())
            .or_insert(0) += 1;
        *owasp_breakdown.entry(pf.owasp.clone()).or_insert(0) += 1;
    }

    for rule in code_findings.iter().chain(security_suppressions.iter()) {
        *severity_summary
            .entry(rule.severity.as_str().to_string())
            .or_insert(0) += rule.count;
        let meta = map_rule_to_cwe(rule);
        *owasp_breakdown.entry(meta.owasp.to_string()).or_insert(0) += rule.count;
        let entry = cwe_map.entry(meta.cwe).or_insert_with(|| CweBreakdownEntry {
            cwe: meta.cwe.to_string(),
            owasp: meta.owasp.to_string(),
            title: meta.title.to_string(),
            severity: rule.severity,
            rule_count: 0,
            total_matches: 0,
            remediation: meta.remediation.to_string(),
        });
        if rule.severity < entry.severity {
            entry.severity = rule.severity;
        }
        entry.rule_count += 1;
        entry.total_matches += rule.count;
    }

    // Merge posture CWEs into cwe_breakdown as well.
    let mut cwe_breakdown: Vec<CweBreakdownEntry> = cwe_map.into_values().collect();
    for pf in &posture_findings {
        if let Some(existing) = cwe_breakdown.iter_mut().find(|c| c.cwe == pf.cwe) {
            existing.rule_count += 1;
            existing.total_matches += 1;
            if pf.severity < existing.severity {
                existing.severity = pf.severity;
            }
        } else {
            cwe_breakdown.push(CweBreakdownEntry {
                cwe: pf.cwe.clone(),
                owasp: pf.owasp.clone(),
                title: pf.title.clone(),
                severity: pf.severity,
                rule_count: 1,
                total_matches: 1,
                remediation: pf.remediation.clone(),
            });
        }
    }
    cwe_breakdown.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.total_matches.cmp(&a.total_matches))
    });

    let (score, grade, risk_level) = compute_security_score(&posture_findings, &code_findings, &security_suppressions);
    let recommendations = build_recommendations(&posture_findings, &cwe_breakdown, &security_suppressions);

    SecurityAuditReport {
        target: root.display().to_string(),
        score,
        grade,
        risk_level,
        elapsed_ms: start.elapsed().as_millis(),
        scanned_files: full_report.meta.scanned_files,
        peak_rss_mb: full_report.meta.peak_rss_mb,
        severity_summary,
        owasp_breakdown,
        cwe_breakdown,
        posture_findings,
        code_findings,
        security_suppressions,
        recommendations,
    }
}

fn is_security_suppression(r: &TriggeredRule) -> bool {
    let m = r.message.to_ascii_lowercase();
    m.contains("nosec")
        || m.contains("nosemgrep")
        || m.contains("nosonar")
        || m.contains("codeql")
        || m.contains("unsafe")
        || m.contains("security")
        || m.contains("checkov")
        || m.contains("tfsec")
        || m.contains("trivy")
        || m.contains("slither")
        || m.contains("sensitive 'auth'")
        || m.contains("sensitive 'token'")
        || m.contains("sensitive 'secret'")
        || m.contains("sensitive 'crypto'")
        || m.contains("sensitive 'sql'")
        || m.contains("sensitive 'eval'")
}

fn compute_security_score(
    posture: &[SecurityPostureFinding],
    code: &[TriggeredRule],
    suppressions: &[TriggeredRule],
) -> (u8, String, String) {
    // Logarithmic diminishing deduction per distinct rule/posture finding so large repos
    // are graded realistically while Critical posture flaws still impact the score sharply.
    let mut penalty: f64 = 0.0;
    for pf in posture {
        penalty += match pf.severity {
            Severity::Critical => 16.0,
            Severity::High => 8.0,
            Severity::Medium => 4.0,
            Severity::Low => 1.5,
            Severity::Info => 0.5,
        };
    }
    for r in code {
        let weight = match r.severity {
            Severity::Critical => 12.0,
            Severity::High => 5.5,
            Severity::Medium => 2.5,
            Severity::Low => 1.0,
            Severity::Info => 0.25,
        };
        let scale = 1.0 + (r.count as f64).ln_1p() * 0.35;
        penalty += (weight * scale).min(weight * 2.5);
    }
    for s in suppressions {
        penalty += 2.0 + (s.count as f64).ln_1p() * 0.5;
    }

    let score = (100.0 - penalty).clamp(0.0, 100.0).round() as u8;
    let (grade, risk) = match score {
        95..=100 => ("A+", "Low"),
        85..=94 => ("A", "Low"),
        75..=84 => ("B", "Moderate"),
        60..=74 => ("C", "Elevated"),
        40..=59 => ("D", "High"),
        _ => ("F", "Critical"),
    };
    (score, grade.to_string(), risk.to_string())
}

fn build_recommendations(
    posture: &[SecurityPostureFinding],
    cwes: &[CweBreakdownEntry],
    suppressions: &[TriggeredRule],
) -> Vec<String> {
    let mut recs = Vec::new();
    for pf in posture.iter().filter(|p| p.severity <= Severity::High) {
        let entry = format!("[{}] {}: {}", pf.cwe, pf.title, pf.remediation);
        if !recs.contains(&entry) {
            recs.push(entry);
        }
        if recs.len() >= 5 {
            break;
        }
    }
    for cwe in cwes.iter().take(6) {
        let entry = format!(
            "[{}] {} ({} matches): {}",
            cwe.cwe, cwe.title, cwe.total_matches, cwe.remediation
        );
        if !recs.contains(&entry) {
            recs.push(entry);
        }
    }
    if !suppressions.is_empty() {
        recs.push(format!(
            "[CWE-693] Review {} security-related suppression rule(s) to ensure real vulnerabilities are not masked.",
            suppressions.len()
        ));
    }
    if recs.is_empty() {
        recs.push("No high-risk security findings detected. Keep dependencies pinned and run Anvarea SARIF checks in CI.".to_string());
    }
    recs
}

fn run_posture_checks(root: &Path, files: &[String]) -> Vec<SecurityPostureFinding> {
    let mut findings = Vec::new();
    let has_security_md = files.iter().any(|f| {
        let l = f.to_ascii_lowercase();
        l == "security.md" || l == ".github/security.md" || l == "docs/security.md"
    });
    if !has_security_md && !files.is_empty() {
        findings.push(SecurityPostureFinding {
            id: "POSTURE-010".to_string(),
            cwe: "CWE-693".to_string(),
            owasp: "A05:2021-Security Misconfiguration".to_string(),
            severity: Severity::Low,
            area: "governance".to_string(),
            title: "Missing SECURITY.md vulnerability disclosure policy".to_string(),
            remediation: "Add a SECURITY.md file describing supported versions and private vulnerability reporting channels.".to_string(),
            file: "SECURITY.md".to_string(),
            line: None,
            evidence: "No SECURITY.md found at repository root or .github/".to_string(),
        });
    }

    for rel in files {
        let lower = rel.to_ascii_lowercase();
        let base = Path::new(&lower)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        // 1. Committed secret / private-key files
        let is_env_secret = (base == ".env"
            || base.starts_with(".env.prod")
            || base.starts_with(".env.local"))
            && !base.contains("example")
            && !base.contains("sample")
            && !base.contains("template");
        let is_key_file = base.ends_with(".pem")
            || base.ends_with(".key")
            || base.ends_with(".p12")
            || base.ends_with(".pfx")
            || base == "id_rsa"
            || base == "id_ed25519"
            || base == "credentials.json";

        if is_env_secret || is_key_file {
            let abs = root.join(rel);
            let populated_secret = if is_env_secret {
                fs::read_to_string(&abs)
                    .map(|body| env_has_non_empty_secret(&body))
                    .unwrap_or(true)
            } else {
                true
            };
            let (sev, title) = if populated_secret {
                (
                    Severity::Critical,
                    "Sensitive secret or key file tracked in repository",
                )
            } else {
                (
                    Severity::Medium,
                    "Tracked .env template file (rename to .env.example to prevent accidental secret commits)",
                )
            };
            findings.push(SecurityPostureFinding {
                id: "POSTURE-001".to_string(),
                cwe: "CWE-798".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: sev,
                area: "secrets-exposure".to_string(),
                title: title.to_string(),
                remediation: "Remove secret/key files from git, add to .gitignore, and rotate any exposed credentials.".to_string(),
                file: rel.clone(),
                line: None,
                evidence: format!("Tracked sensitive file: {rel}"),
            });
            continue;
        }

        // Only read structured security-relevant config/manifest/CI files for posture inspection
        let is_workflow = lower.starts_with(".github/workflows/")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"));
        let is_dockerfile = base == "dockerfile" || base.starts_with("dockerfile.");
        let is_compose = base.starts_with("docker-compose")
            && (base.ends_with(".yml") || base.ends_with(".yaml"));
        let is_android_manifest = base == "androidmanifest.xml";
        let is_info_plist = base == "info.plist";
        let is_pkg_json = base == "package.json";
        let is_requirements = base == "requirements.txt";
        let is_cargo_toml = base == "cargo.toml";

        if !(is_workflow
            || is_dockerfile
            || is_compose
            || is_android_manifest
            || is_info_plist
            || is_pkg_json
            || is_requirements
            || is_cargo_toml)
        {
            continue;
        }

        let abs = root.join(rel);
        let Ok(content) = fs::read_to_string(&abs) else {
            continue;
        };

        if is_workflow {
            inspect_github_workflow(rel, &content, &mut findings);
        } else if is_dockerfile {
            inspect_dockerfile(rel, &content, &mut findings);
        } else if is_compose {
            inspect_docker_compose(rel, &content, &mut findings);
        } else if is_android_manifest {
            inspect_android_manifest(rel, &content, &mut findings);
        } else if is_info_plist {
            inspect_info_plist(rel, &content, &mut findings);
        } else if is_pkg_json {
            inspect_package_json(rel, &content, &mut findings);
        } else if is_requirements {
            inspect_requirements_txt(rel, &content, &mut findings);
        } else if is_cargo_toml {
            inspect_cargo_toml(rel, &content, &mut findings);
        }
    }

    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
    findings
}

fn inspect_github_workflow(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let has_pr_target = content.contains("pull_request_target");
    let mut run_block_indent: Option<usize> = None;
    for (idx, line) in content.lines().enumerate() {
        let indent = line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut in_run_line = false;
        if let Some(base_indent) = run_block_indent {
            if indent > base_indent {
                in_run_line = true;
            } else {
                run_block_indent = None;
            }
        }
        if !in_run_line {
            let key_part = trimmed.strip_prefix("- ").unwrap_or(trimmed);
            if let Some(rest) = key_part.strip_prefix("run:") {
                let rhs = rest.trim();
                let key_indent = indent + usize::from(trimmed.starts_with("- ")) * 2;
                if matches!(rhs, "|" | ">" | "|-" | ">-" | "|+" | ">+") || rhs.is_empty() {
                    run_block_indent = Some(key_indent);
                } else {
                    in_run_line = true;
                }
            }
        }
        if has_pr_target && lower.contains("github.event.pull_request.head.") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-002".to_string(),
                cwe: "CWE-94".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Critical,
                area: "ci-cd".to_string(),
                title: "GitHub Actions pull_request_target checks out untrusted PR head".to_string(),
                remediation: "Avoid checking out PR head code in pull_request_target workflows or isolate into unprivileged workflow_run.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if in_run_line
            && lower.contains("${{")
            && (lower.contains("github.event.issue.title")
                || lower.contains("github.event.issue.body")
                || lower.contains("github.event.pull_request.title")
                || lower.contains("github.event.pull_request.body")
                || lower.contains("github.event.comment.body"))
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-002B".to_string(),
                cwe: "CWE-78".to_string(),
                owasp: "A03:2021-Injection".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "Untrusted GitHub event expression may enable workflow script injection".to_string(),
                remediation: "Pass untrusted event fields through an intermediate `env:` variable instead of direct `${{ ... }}` interpolation in `run:`.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("permissions:") && lower.contains("write-all") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-004".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A01:2021-Broken Access Control".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "GitHub Actions workflow requests `permissions: write-all`".to_string(),
                remediation: "Scope GITHUB_TOKEN permissions explicitly to least privilege (e.g. `contents: read`).".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
        if (lower.starts_with("uses:") || lower.starts_with("- uses:"))
            && (lower.ends_with("@main") || lower.ends_with("@master"))
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-003".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "supply-chain".to_string(),
                title: "GitHub Action pinned to mutable branch (@main/@master)".to_string(),
                remediation: "Pin third-party GitHub Actions to an immutable full commit SHA.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
    }
}

fn inspect_dockerfile(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let mut has_non_root_user = false;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("USER ") && !upper.contains("USER ROOT") && !upper.contains("USER 0") {
            has_non_root_user = true;
        }
        if upper.starts_with("FROM ") && upper.contains(":LATEST") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-005A".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "container".to_string(),
                title: "Dockerfile uses mutable :latest base image tag".to_string(),
                remediation: "Pin base images to a specific version tag or immutable SHA256 digest.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
        if upper.starts_with("ADD HTTP://") || upper.starts_with("ADD HTTPS://") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-005B".to_string(),
                cwe: "CWE-494".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::High,
                area: "container".to_string(),
                title: "Dockerfile uses remote ADD URL without checksum verification".to_string(),
                remediation: "Download artifacts via curl/wget over HTTPS and verify SHA256 checksums before use.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
    }
    if !has_non_root_user {
        out.push(SecurityPostureFinding {
            id: "POSTURE-005".to_string(),
            cwe: "CWE-250".to_string(),
            owasp: "A05:2021-Security Misconfiguration".to_string(),
            severity: Severity::Medium,
            area: "container".to_string(),
            title: "Dockerfile does not drop privileges to a non-root USER".to_string(),
            remediation: "Create a dedicated non-root user and add `USER <nonroot>` before ENTRYPOINT/CMD.".to_string(),
            file: rel.to_string(),
            line: None,
            evidence: format!("No non-root USER directive in {rel}"),
        });
    }
}

fn inspect_docker_compose(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("privileged: true") || lower.contains("/var/run/docker.sock") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-009".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::Critical,
                area: "container".to_string(),
                title: "Docker Compose grants host-equivalent container privileges".to_string(),
                remediation: "Avoid privileged: true and docker.sock mounts; grant only minimal Linux capabilities.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
    }
}

fn inspect_android_manifest(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("usesCleartextTraffic=\"true\"") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-007A".to_string(),
                cwe: "CWE-319".to_string(),
                owasp: "A02:2021-Cryptographic Failures".to_string(),
                severity: Severity::High,
                area: "mobile-manifest".to_string(),
                title: "AndroidManifest enables cleartext HTTP traffic".to_string(),
                remediation: "Set android:usesCleartextTraffic=\"false\" and use network_security_config for localhost dev only.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
        if trimmed.contains("android:debuggable=\"true\"") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-007B".to_string(),
                cwe: "CWE-489".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::Critical,
                area: "mobile-manifest".to_string(),
                title: "AndroidManifest hardcodes android:debuggable=\"true\"".to_string(),
                remediation: "Remove android:debuggable from manifest so release builds are never debuggable.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
    }
}

fn inspect_info_plist(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("NSAllowsArbitraryLoads") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-008".to_string(),
                cwe: "CWE-295".to_string(),
                owasp: "A02:2021-Cryptographic Failures".to_string(),
                severity: Severity::High,
                area: "mobile-manifest".to_string(),
                title: "iOS/macOS Info.plist relaxes App Transport Security (NSAllowsArbitraryLoads)".to_string(),
                remediation: "Remove NSAllowsArbitraryLoads or scope exceptions strictly to local networking.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
        }
    }
}

fn inspect_package_json(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("\"http://") && !trimmed.contains("localhost") && !trimmed.contains("127.0.0.1") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006".to_string(),
                cwe: "CWE-494".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "supply-chain".to_string(),
                title: "package.json references plaintext http:// URL".to_string(),
                remediation: "Switch package/registry URLs to HTTPS.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
    }
}

fn env_has_non_empty_secret(content: &str) -> bool {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            let is_secret_key = kl.contains("secret")
                || kl.contains("token")
                || kl.contains("key")
                || kl.contains("password")
                || kl.contains("dsn")
                || kl.contains("auth");
            let looks_placeholder = val.is_empty()
                || val.starts_with('<')
                || val.contains("your_")
                || val.contains("changeme")
                || val.contains("example")
                || val.contains("placeholder")
                || val == "xxx";
            if is_secret_key && !looks_placeholder && val.len() >= 8 {
                return true;
            }
        }
    }
    false
}

fn inspect_requirements_txt(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
            continue;
        }
        if t.contains("http://") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006B".to_string(),
                cwe: "CWE-494".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::High,
                area: "supply-chain".to_string(),
                title: "requirements.txt downloads dependency over plaintext http://".to_string(),
                remediation: "Switch dependency source URL to HTTPS with hash pinning.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        } else if !t.contains("==") && !t.contains('@') {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006C".to_string(),
                cwe: "CWE-1104".to_string(),
                owasp: "A06:2021-Vulnerable and Outdated Components".to_string(),
                severity: Severity::Low,
                area: "supply-chain".to_string(),
                title: "Unpinned Python dependency in requirements.txt".to_string(),
                remediation: "Pin exact versions (pkg==x.y.z) or use a lockfile for reproducible builds.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_cargo_toml(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        if t.contains("git = \"http://") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006D".to_string(),
                cwe: "CWE-494".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::High,
                area: "supply-chain".to_string(),
                title: "Cargo.toml git dependency uses plaintext http://".to_string(),
                remediation: "Use HTTPS and pin an explicit `rev = \"<commit-sha>\"`.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        } else if t.ends_with("= \"*\"") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006E".to_string(),
                cwe: "CWE-1104".to_string(),
                owasp: "A06:2021-Vulnerable and Outdated Components".to_string(),
                severity: Severity::Medium,
                area: "supply-chain".to_string(),
                title: "Cargo.toml uses wildcard '*' dependency version".to_string(),
                remediation: "Specify an explicit SemVer range instead of '*'.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        }
    }
}

pub fn format_security_audit_sarif(
    report: &SecurityAuditReport,
) -> Result<String, serde_json::Error> {
    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();
    let mut seen_rule_ids = rustc_hash::FxHashSet::default();

    for pf in &report.posture_findings {
        if seen_rule_ids.insert(pf.id.clone()) {
            rules_json.push(serde_json::json!({
                "id": pf.id,
                "shortDescription": { "text": pf.title },
                "help": { "text": pf.remediation },
                "defaultConfiguration": { "level": pf.severity.sarif_level() },
                "properties": { "cwe": pf.cwe, "owasp": pf.owasp, "area": pf.area }
            }));
        }
        results_json.push(serde_json::json!({
            "ruleId": pf.id,
            "level": pf.severity.sarif_level(),
            "message": { "text": format!("[{}] {} — {}", pf.cwe, pf.title, pf.evidence) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": pf.file },
                    "region": { "startLine": pf.line.unwrap_or(1) }
                }
            }]
        }));
    }

    for r in report
        .code_findings
        .iter()
        .chain(report.security_suppressions.iter())
    {
        let meta = map_rule_to_cwe(r);
        if seen_rule_ids.insert(r.id.clone()) {
            rules_json.push(serde_json::json!({
                "id": r.id,
                "shortDescription": { "text": r.message },
                "help": { "text": meta.remediation },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": { "cwe": meta.cwe, "owasp": meta.owasp, "language": r.lang_group.as_str() }
            }));
        }
        for s in &r.samples {
            results_json.push(serde_json::json!({
                "ruleId": r.id,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("[{}] {} ({})", meta.cwe, r.message, s.snippet) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": s.file },
                        "region": { "startLine": s.line }
                    }
                }]
            }));
        }
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "anvarea-security-audit",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/s-b-repo/anvarea",
                    "rules": rules_json
                }
            },
            "results": results_json
        }]
    });
    serde_json::to_string_pretty(&sarif)
}

pub fn format_security_audit_pretty(report: &SecurityAuditReport, color: bool) -> String {
    let mut out = String::new();
    let heading = |s: &str| {
        if color {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    };
    let grade_badge = if color {
        let code = match report.score {
            85..=100 => "1;32",
            60..=84 => "1;33",
            _ => "1;31",
        };
        format!("\x1b[{code}m{} ({}/100 — {} Risk)\x1b[0m", report.grade, report.score, report.risk_level)
    } else {
        format!("{} ({}/100 — {} Risk)", report.grade, report.score, report.risk_level)
    };

    out.push_str(&format!("\n{}\n", heading("Anvarea Security Audit Report")));
    out.push_str(&format!(
        "  Target:    {}\n  Score:     {}\n  Scanned:   {} files in {}ms | Peak RSS: {} MB\n  Findings:  {} posture checks | {} security code rules | {} security suppressions\n",
        report.target,
        grade_badge,
        report.scanned_files,
        report.elapsed_ms,
        report.peak_rss_mb.map(|m| m.to_string()).unwrap_or_else(|| "n/a".to_string()),
        report.posture_findings.len(),
        report.code_findings.len(),
        report.security_suppressions.len()
    ));

    out.push_str(&format!("\n{}\n", heading("Severity Summary")));
    for s in ["critical", "high", "medium", "low", "info"] {
        let count = report.severity_summary.get(s).copied().unwrap_or(0);
        out.push_str(&format!("  [{:<8}] {}\n", s.to_ascii_uppercase(), count));
    }

    if !report.owasp_breakdown.is_empty() {
        out.push_str(&format!("\n{}\n", heading("OWASP Top 10 (2021) Mapping")));
        for (owasp, count) in &report.owasp_breakdown {
            out.push_str(&format!("  - {:<52} {}\n", owasp, count));
        }
    }

    if !report.posture_findings.is_empty() {
        out.push_str(&format!("\n{}\n", heading("Repository Security Posture Findings")));
        for pf in report.posture_findings.iter().take(20) {
            let loc = pf
                .line
                .map(|l| format!("{}:{}", pf.file, l))
                .unwrap_or_else(|| pf.file.clone());
            out.push_str(&format!(
                "  [{:<8}] {} ({}) — {} ({})\n",
                pf.severity.as_str().to_ascii_uppercase(),
                pf.id,
                pf.cwe,
                pf.title,
                loc
            ));
        }
    }

    if !report.cwe_breakdown.is_empty() {
        out.push_str(&format!("\n{}\n", heading("Top CWE Categories")));
        for cwe in report.cwe_breakdown.iter().take(12) {
            out.push_str(&format!(
                "  [{:<8}] {:<9} {:<38} ({} matches)\n",
                cwe.severity.as_str().to_ascii_uppercase(),
                cwe.cwe,
                cwe.title,
                cwe.total_matches
            ));
        }
    }

    out.push_str(&format!("\n{}\n", heading("Prioritized Remediation")));
    for (i, rec) in report.recommendations.iter().enumerate() {
        out.push_str(&format!("  {}. {rec}\n", i + 1));
    }

    out
}

pub fn format_security_audit_markdown(report: &SecurityAuditReport) -> String {
    let mut out = String::new();
    out.push_str("# Anvarea Security Audit Report\n\n");
    out.push_str(&format!(
        "- **Target**: `{}`\n- **Security Score**: **{} / 100** (Grade **{}**, {} Risk)\n- **Files Scanned**: {} ({} ms)\n- **Posture Findings**: {} | **Security Code Rules**: {} | **Security Suppressions**: {}\n\n",
        report.target,
        report.score,
        report.grade,
        report.risk_level,
        report.scanned_files,
        report.elapsed_ms,
        report.posture_findings.len(),
        report.code_findings.len(),
        report.security_suppressions.len()
    ));

    out.push_str("## OWASP Top 10 (2021) Breakdown\n\n");
    out.push_str("| OWASP Category | Findings |\n| --- | ---: |\n");
    for (k, v) in &report.owasp_breakdown {
        out.push_str(&format!("| {k} | {v} |\n"));
    }

    out.push_str("\n## CWE Breakdown\n\n");
    out.push_str("| Severity | CWE | Title | Matches | Remediation |\n| --- | --- | --- | ---: | --- |\n");
    for c in &report.cwe_breakdown {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} |\n",
            c.severity.as_str(),
            c.cwe,
            c.title,
            c.total_matches,
            c.remediation.replace('|', "\\|")
        ));
    }

    if !report.posture_findings.is_empty() {
        out.push_str("\n## Repository Security Posture Findings\n\n");
        out.push_str("| Severity | ID | CWE | Area | File | Finding |\n| --- | --- | --- | --- | --- | --- |\n");
        for pf in &report.posture_findings {
            let loc = pf
                .line
                .map(|l| format!("`{}:{}`", pf.file, l))
                .unwrap_or_else(|| format!("`{}`", pf.file));
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} | {} |\n",
                pf.severity.as_str(),
                pf.id,
                pf.cwe,
                pf.area,
                loc,
                pf.title.replace('|', "\\|")
            ));
        }
    }

    out.push_str("\n## Prioritized Recommendations\n\n");
    for rec in &report.recommendations {
        out.push_str(&format!("- {rec}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TierFilter;
    use crate::rules::{build_rules, BuildOptions};

    #[test]
    fn workflow_and_docker_posture_checks_detect_real_risks() {
        let mut out = Vec::new();
        inspect_github_workflow(
            ".github/workflows/ci.yml",
            "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@main\n      - run: echo ${{ github.event.pull_request.title }}\n",
            &mut out,
        );
        assert!(out.iter().any(|f| f.id == "POSTURE-004"));
        assert!(out.iter().any(|f| f.id == "POSTURE-003"));
        assert!(out.iter().any(|f| f.id == "POSTURE-002B"));

        let mut safe_wf_out = Vec::new();
        inspect_github_workflow(
            ".github/workflows/vouch.yml",
            "jobs:\n  vouch:\n    if: github.event.comment.body == '/vouch'\n    steps:\n      - run: echo ok\n",
            &mut safe_wf_out,
        );
        assert!(!safe_wf_out.iter().any(|f| f.id == "POSTURE-002B"));

        let mut multiline_wf_out = Vec::new();
        inspect_github_workflow(
            ".github/workflows/comment.yml",
            "jobs:\n  c:\n    steps:\n      - name: echo\n        run: |\n          echo \"${{ github.event.comment.body }}\"\n",
            &mut multiline_wf_out,
        );
        assert!(multiline_wf_out.iter().any(|f| f.id == "POSTURE-002B"));

        let mut compose_out = Vec::new();
        inspect_docker_compose(
            "docker-compose.yml",
            "services:\n  app:\n    # previously mounted /var/run/docker.sock\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            &mut compose_out,
        );
        assert_eq!(compose_out.len(), 1);
        assert_eq!(compose_out[0].line, Some(5));

        let mut df_out = Vec::new();
        inspect_dockerfile("Dockerfile", "FROM node:latest\nADD http://example.com/a.tgz /\n", &mut df_out);
        assert!(df_out.iter().any(|f| f.id == "POSTURE-005A"));
        assert!(df_out.iter().any(|f| f.id == "POSTURE-005B"));
        assert!(df_out.iter().any(|f| f.id == "POSTURE-005"));

        // Verify security audit runs cleanly on a directory using core rules.
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let report = run_security_audit(&engine, Path::new(env!("CARGO_MANIFEST_DIR")), &ScanConfig::default());
        assert!(report.scanned_files > 0);
        assert!(report.score <= 100);
    }
}
