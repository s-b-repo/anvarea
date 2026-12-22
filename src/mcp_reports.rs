use crate::anti_re::{collect_telemetry, embed_watermark, extract_watermark, now_epoch_s, verify_watermark};
use crate::crypto::sha256_hex;
use crate::enterprise::client::ClientConfig;
use crate::model::{Category, LangGroup, ScanReport, Severity, TriggeredRule};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::{CweBreakdownEntry, SecurityAuditReport, SecurityPostureFinding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceFramework {
    Soc2,
    Iso27001,
    PciDss,
    Hipaa,
    Nist,
    Executive,
}

impl ComplianceFramework {
    pub const ALL: [ComplianceFramework; 6] = [
        ComplianceFramework::Soc2,
        ComplianceFramework::Iso27001,
        ComplianceFramework::PciDss,
        ComplianceFramework::Hipaa,
        ComplianceFramework::Nist,
        ComplianceFramework::Executive,
    ];

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "soc2" | "soc-2" | "soc_2" | "soc2-type2" | "soc2-type-ii" => Some(Self::Soc2),
            "iso27001" | "iso-27001" | "iso_27001" | "iso" => Some(Self::Iso27001),
            "pci-dss" | "pcidss" | "pci_dss" | "pci" => Some(Self::PciDss),
            "hipaa" => Some(Self::Hipaa),
            "nist" | "nist-800-53" | "nist_800_53" | "nist-ssdf" | "ssdf" => Some(Self::Nist),
            "executive" | "exec" | "scorecard" | "board" => Some(Self::Executive),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Soc2 => "soc2",
            Self::Iso27001 => "iso27001",
            Self::PciDss => "pci-dss",
            Self::Hipaa => "hipaa",
            Self::Nist => "nist",
            Self::Executive => "executive",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Soc2 => "SOC 2 Type II",
            Self::Iso27001 => "ISO/IEC 27001:2022",
            Self::PciDss => "PCI-DSS v4.0",
            Self::Hipaa => "HIPAA Security Rule",
            Self::Nist => "NIST SSDF / 800-53",
            Self::Executive => "Executive Risk Scorecard",
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Self::Soc2 => "AICPA Trust Services Criteria mapping across CC6.1, CC6.6, CC6.7, CC7.1, CC7.2, and CC8.1.",
            Self::Iso27001 => "ISO/IEC 27001:2022 Annex A secure development, cryptography, configuration, and transfer controls.",
            Self::PciDss => "PCI-DSS v4.0 requirements covering stored data protection, TLS, secure SDLC, web defense, and testing.",
            Self::Hipaa => "HIPAA Security Rule technical safeguards (§164.312) for access, encryption, audit, integrity, and transmission.",
            Self::Nist => "NIST SSDF and SP 800-53 Rev. 5 security controls spanning SA-11, SI-2, SC-12, SC-13, AC-3, and AU-6.",
            Self::Executive => "Board-ready 0-100 risk scorecard with A+-F grading, SLA remediation windows, and prioritized summary.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Markdown,
    Html,
    Json,
    Sarif,
    Csv,
}

impl ReportFormat {
    pub const ALL: [ReportFormat; 5] = [
        ReportFormat::Markdown,
        ReportFormat::Html,
        ReportFormat::Json,
        ReportFormat::Sarif,
        ReportFormat::Csv,
    ];

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Some(Self::Markdown),
            "html" | "htm" => Some(Self::Html),
            "json" => Some(Self::Json),
            "sarif" => Some(Self::Sarif),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Html => "html",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Csv => "csv",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Csv => "csv",
        }
    }

    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Markdown => "text/markdown",
            Self::Html => "text/html",
            Self::Json => "application/json",
            Self::Sarif => "application/sarif+json",
            Self::Csv => "text/csv",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportOptions {
    pub framework: ComplianceFramework,
    pub format: ReportFormat,
    pub organization: Option<String>,
    pub watermark_id: Option<String>,
    pub receipt_id: Option<String>,
    pub include_remediation: bool,
    pub max_findings: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            framework: ComplianceFramework::Executive,
            format: ReportFormat::Markdown,
            organization: None,
            watermark_id: None,
            receipt_id: None,
            include_remediation: true,
            max_findings: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedReport {
    pub report_id: String,
    pub framework: String,
    pub format: String,
    pub content: String,
    pub sha256_seal: String,
    pub watermark_id: Option<String>,
    pub score: u8,
    pub grade: String,
    pub findings_count: usize,
    pub controls_total: usize,
    pub controls_passing: usize,
    pub controls_warning: usize,
    pub controls_failing: usize,
    pub generated_at_epoch_s: u64,
}

#[derive(Debug, Clone, Copy)]
struct ControlSpec {
    id: &'static str,
    domain: &'static str,
    title: &'static str,
    description: &'static str,
    cwes: &'static [&'static str],
    owasp_prefixes: &'static [&'static str],
    posture_areas: &'static [&'static str],
    match_suppressions: bool,
    remediation: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlEvaluation {
    control_id: String,
    domain: String,
    title: String,
    description: String,
    status: String,
    finding_count: usize,
    critical_high_count: usize,
    matched_cwes: Vec<String>,
    matched_posture_ids: Vec<String>,
    sla_window: String,
    remediation: String,
}

fn framework_controls(fw: ComplianceFramework) -> &'static [ControlSpec] {
    match fw {
        ComplianceFramework::Soc2 => &SOC2_CONTROLS,
        ComplianceFramework::Iso27001 => &ISO27001_CONTROLS,
        ComplianceFramework::PciDss => &PCIDSS_CONTROLS,
        ComplianceFramework::Hipaa => &HIPAA_CONTROLS,
        ComplianceFramework::Nist => &NIST_CONTROLS,
        ComplianceFramework::Executive => &EXECUTIVE_CONTROLS,
    }
}

const SOC2_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "CC6.1",
        domain: "Logical & Physical Access",
        title: "Logical Access Security & Credential Protection",
        description: "Restrict logical access using strong credentials, least privilege, and secret isolation.",
        cwes: &["CWE-798", "CWE-269", "CWE-732", "CWE-250"],
        owasp_prefixes: &["A01:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Rotate exposed secrets, enforce least privilege, and remove hardcoded credentials from source control.",
    },
    ControlSpec {
        id: "CC6.6",
        domain: "Logical & Physical Access",
        title: "System Boundary & Injection Defense",
        description: "Protect logical boundaries against untrusted input injection, XSS, and permissive cross-origin access.",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-1321", "CWE-942"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Use parameterized queries, strict output encoding, allow-listed origins, and eliminate dynamic eval/shell sinks.",
    },
    ControlSpec {
        id: "CC6.7",
        domain: "Logical & Physical Access",
        title: "Data Transmission & Cryptographic Protection",
        description: "Restrict and encrypt transmission and protection of confidential data using strong cryptography.",
        cwes: &["CWE-327", "CWE-319", "CWE-295"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Enforce TLS with strict certificate validation and migrate weak hashes/ciphers to SHA-256/AEAD.",
    },
    ControlSpec {
        id: "CC7.1",
        domain: "System Operations",
        title: "Vulnerability Detection & Configuration Monitoring",
        description: "Detect configuration drift, unpinned dependencies, debug flags, and governance gaps.",
        cwes: &["CWE-489", "CWE-1104", "CWE-200", "CWE-693"],
        owasp_prefixes: &["A05:2021", "A06:2021"],
        posture_areas: &["governance", "mobile-manifest"],
        match_suppressions: false,
        remediation: "Maintain SECURITY.md, disable debug flags in release manifests, and pin dependency versions.",
    },
    ControlSpec {
        id: "CC7.2",
        domain: "System Operations",
        title: "Anomaly & Security Suppression Oversight",
        description: "Monitor CI/CD security events, unsafe deserialization sinks, and bypassed scanner suppressions.",
        cwes: &["CWE-693", "CWE-502"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd"],
        match_suppressions: true,
        remediation: "Audit every security suppression (#nosec, NOSONAR, unsafe) and harden CI/CD workflow permissions.",
    },
    ControlSpec {
        id: "CC8.1",
        domain: "Change Management",
        title: "Authorized Changes & Supply Chain Integrity",
        description: "Verify build pipelines, container images, dependencies, and integrity-critical code changes.",
        cwes: &["CWE-829", "CWE-494", "CWE-119", "CWE-502"],
        owasp_prefixes: &["A04:2021", "A08:2021"],
        posture_areas: &["supply-chain", "container"],
        match_suppressions: false,
        remediation: "Pin GitHub Actions and base images to immutable SHA digests, run containers non-root, and use safe parsers.",
    },
];

const ISO27001_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "A.8.25",
        domain: "Technological Controls",
        title: "Secure Development Life Cycle",
        description: "Establish and apply security rules across development, CI/CD, and review gates.",
        cwes: &["CWE-693", "CWE-489", "CWE-1104"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd", "governance"],
        match_suppressions: true,
        remediation: "Enforce automated SAST gates in CI, remove unjustified suppressions, and publish SECURITY.md.",
    },
    ControlSpec {
        id: "A.8.28",
        domain: "Technological Controls",
        title: "Secure Coding",
        description: "Apply secure coding principles to eliminate injection, deserialization, and memory safety flaws.",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-119", "CWE-1321", "CWE-502"],
        owasp_prefixes: &["A03:2021", "A04:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Replace unsafe execution, eval, SQL interpolation, and deserialization calls with safe typed APIs.",
    },
    ControlSpec {
        id: "A.8.24",
        domain: "Technological Controls",
        title: "Use of Cryptography",
        description: "Use strong cryptographic algorithms and protect cryptographic keys and credentials.",
        cwes: &["CWE-327", "CWE-295", "CWE-798"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Eliminate MD5/SHA-1/RC4/ECB, enforce certificate validation, and store keys in a vault/KMS.",
    },
    ControlSpec {
        id: "A.8.9",
        domain: "Technological Controls",
        title: "Configuration Management",
        description: "Document, harden, and monitor secure configurations across containers, hosts, and apps.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942", "CWE-200"],
        owasp_prefixes: &["A05:2021"],
        posture_areas: &["container", "mobile-manifest"],
        match_suppressions: false,
        remediation: "Drop root privileges, restrict CORS/sandbox settings, and remove privileged container mounts.",
    },
    ControlSpec {
        id: "A.8.26",
        domain: "Technological Controls",
        title: "Application Security Requirements",
        description: "Ensure third-party components, packages, and build inputs satisfy integrity requirements.",
        cwes: &["CWE-829", "CWE-494", "CWE-1104"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain"],
        match_suppressions: false,
        remediation: "Use HTTPS with pinned checksums/versions and avoid mutable @main/@latest build references.",
    },
    ControlSpec {
        id: "A.5.14",
        domain: "Organizational Controls",
        title: "Information Transfer",
        description: "Protect information during transfer using authenticated, encrypted channels without secret leakage.",
        cwes: &["CWE-319", "CWE-295", "CWE-798"],
        owasp_prefixes: &["A02:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Replace plaintext HTTP/WS endpoints with HTTPS/WSS and prevent credential commits.",
    },
];

const PCIDSS_CONTROLS: [ControlSpec; 7] = [
    ControlSpec {
        id: "Req 3.5",
        domain: "Protect Stored Account Data",
        title: "Protect Account Data & Cryptographic Keys",
        description: "Render stored sensitive credentials and keys unreadable with strong cryptography.",
        cwes: &["CWE-798", "CWE-327"],
        owasp_prefixes: &["A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Remove embedded credentials/keys from repositories and apply strong modern encryption.",
    },
    ControlSpec {
        id: "Req 4.2",
        domain: "Strong Cryptography in Transit",
        title: "Encrypt Transmission Over Open/Public Networks",
        description: "Protect sensitive transmissions with strong TLS, strict cert checks, and modern ciphers.",
        cwes: &["CWE-319", "CWE-295", "CWE-327"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Disable cleartext HTTP/WS, re-enable TLS verification, and retire legacy algorithms.",
    },
    ControlSpec {
        id: "Req 6.2",
        domain: "Secure Systems and Software",
        title: "Bespoke and Custom Software Developed Securely",
        description: "Prevent common coding vulnerabilities (SQLi, XSS, command/code injection, unsafe deserialization).",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-1321", "CWE-119"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Remediate injection, unsafe deserialization, and memory safety flaws before release.",
    },
    ControlSpec {
        id: "Req 6.3",
        domain: "Secure Systems and Software",
        title: "Security Vulnerabilities Identified and Addressed",
        description: "Track and pin software components and eliminate unverified remote downloads.",
        cwes: &["CWE-1104", "CWE-829", "CWE-494", "CWE-489"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain"],
        match_suppressions: false,
        remediation: "Pin dependencies to immutable versions/hashes and disable debuggable production builds.",
    },
    ControlSpec {
        id: "Req 6.4",
        domain: "Secure Systems and Software",
        title: "Public-Facing Web Applications Protected",
        description: "Guard browser and API surfaces against XSS, permissive CORS, and weakened isolation.",
        cwes: &["CWE-79", "CWE-942", "CWE-269", "CWE-200"],
        owasp_prefixes: &["A05:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Enforce strict CSP, renderer sandboxing, output escaping, and explicit CORS allow-lists.",
    },
    ControlSpec {
        id: "Req 8.2",
        domain: "Identify Users and Authenticate",
        title: "User Identification & Authentication Management",
        description: "Ensure strict authentication, non-hardcoded tokens, and least-privilege access.",
        cwes: &["CWE-798", "CWE-250", "CWE-732", "CWE-295"],
        owasp_prefixes: &["A01:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Rotate hardcoded auth tokens and restrict privileged permissions in code and CI.",
    },
    ControlSpec {
        id: "Req 11.3",
        domain: "Test Security Regularly",
        title: "External & Internal Vulnerabilities Regularly Identified",
        description: "Verify automated scanning coverage is intact without suppressed security rules or CI weaknesses.",
        cwes: &["CWE-693"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd", "container", "governance"],
        match_suppressions: true,
        remediation: "Remove security-rule suppressions, harden Docker/CI configs, and maintain continuous scanning.",
    },
];

const HIPAA_CONTROLS: [ControlSpec; 5] = [
    ControlSpec {
        id: "§164.312(a)(1)",
        domain: "Technical Safeguards",
        title: "Access Control",
        description: "Implement technical policies restricting ePHI access strictly to authorized principals.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-798"],
        owasp_prefixes: &["A01:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Eliminate hardcoded credentials and enforce least-privilege runtime and CI permissions.",
    },
    ControlSpec {
        id: "§164.312(a)(2)(iv)",
        domain: "Technical Safeguards",
        title: "Encryption and Decryption",
        description: "Apply robust encryption mechanisms to protect electronic protected health information.",
        cwes: &["CWE-327", "CWE-798"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Replace deprecated cryptographic algorithms with FIPS-aligned AEAD/SHA-256 primitives.",
    },
    ControlSpec {
        id: "§164.312(b)",
        domain: "Technical Safeguards",
        title: "Audit Controls",
        description: "Maintain reliable security review, disclosure, and un-suppressed audit mechanisms.",
        cwes: &["CWE-693", "CWE-489"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd", "governance"],
        match_suppressions: true,
        remediation: "Audit security suppressions, remove debug flags, and enforce CI policy checks.",
    },
    ControlSpec {
        id: "§164.312(c)(1)",
        domain: "Technical Safeguards",
        title: "Integrity Controls",
        description: "Protect code, dependencies, and data from improper alteration or injection.",
        cwes: &["CWE-502", "CWE-829", "CWE-494", "CWE-1104", "CWE-78", "CWE-89", "CWE-94", "CWE-79", "CWE-119", "CWE-1321"],
        owasp_prefixes: &["A03:2021", "A08:2021"],
        posture_areas: &["supply-chain", "container"],
        match_suppressions: false,
        remediation: "Fix injection and deserialization sinks, pin build artifacts, and enforce container hardening.",
    },
    ControlSpec {
        id: "§164.312(e)(1)",
        domain: "Technical Safeguards",
        title: "Transmission Security",
        description: "Guard against unauthorized access to data transmitted over electronic networks.",
        cwes: &["CWE-319", "CWE-295", "CWE-942", "CWE-200"],
        owasp_prefixes: &["A02:2021", "A05:2021"],
        posture_areas: &["mobile-manifest"],
        match_suppressions: false,
        remediation: "Mandate HTTPS/WSS with strict TLS verification and disallow cleartext traffic.",
    },
];

const NIST_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "SA-11",
        domain: "System & Services Acquisition",
        title: "Developer Testing and Evaluation",
        description: "Require static analysis, injection testing, and review of suppressed security warnings.",
        cwes: &["CWE-693", "CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-1321"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        match_suppressions: true,
        remediation: "Resolve injection findings and eliminate unjustified static-analysis suppressions.",
    },
    ControlSpec {
        id: "SI-2",
        domain: "System & Information Integrity",
        title: "Flaw Remediation",
        description: "Identify, prioritize, and remediate software, dependency, and integrity flaws promptly.",
        cwes: &["CWE-1104", "CWE-489", "CWE-829", "CWE-494", "CWE-502", "CWE-119"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain"],
        match_suppressions: false,
        remediation: "Pin dependencies to immutable digests, fix deserialization flaws, and disable debug builds.",
    },
    ControlSpec {
        id: "SC-12",
        domain: "System & Communications Protection",
        title: "Cryptographic Key Establishment and Management",
        description: "Establish and manage cryptographic keys and credentials securely outside source control.",
        cwes: &["CWE-798", "CWE-295"],
        owasp_prefixes: &["A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Rotate leaked keys, untrack .env/key files, and enforce strict certificate validation.",
    },
    ControlSpec {
        id: "SC-13",
        domain: "System & Communications Protection",
        title: "Cryptographic Protection",
        description: "Use validated modern cryptography for confidentiality and transport integrity.",
        cwes: &["CWE-327", "CWE-319"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Replace weak hashes/ciphers and eliminate plaintext HTTP/WS transport.",
    },
    ControlSpec {
        id: "AC-3",
        domain: "Access Control",
        title: "Access Enforcement",
        description: "Enforce approved authorizations, least-privilege containers, and sandbox isolation.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942"],
        owasp_prefixes: &["A01:2021", "A05:2021"],
        posture_areas: &["container"],
        match_suppressions: false,
        remediation: "Run containers as non-root, narrow CORS/sandbox policies, and drop excessive permissions.",
    },
    ControlSpec {
        id: "AU-6",
        domain: "Audit & Accountability",
        title: "Audit Record Review, Analysis, and Reporting",
        description: "Review CI/CD workflows, security disclosure policy, and information exposure findings.",
        cwes: &["CWE-693", "CWE-200"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd", "governance"],
        match_suppressions: false,
        remediation: "Harden workflow permissions, publish SECURITY.md, and triage exposure warnings.",
    },
];

const EXECUTIVE_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "EXEC-01",
        domain: "Executive Scorecard",
        title: "Secrets & Credential Hygiene",
        description: "Tracks hardcoded secrets, tracked private keys, and exposed environment files.",
        cwes: &["CWE-798"],
        owasp_prefixes: &["A07:2021"],
        posture_areas: &["secrets-exposure"],
        match_suppressions: false,
        remediation: "Rotate exposed credentials immediately (SLA: 24h) and migrate to secret management.",
    },
    ControlSpec {
        id: "EXEC-02",
        domain: "Executive Scorecard",
        title: "Injection & Input Validation",
        description: "Tracks XSS, SQLi, OS command injection, code injection, and prototype pollution.",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-1321", "CWE-502"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Remediate critical injection sinks (SLA: 72h) using parameterized and encoded APIs.",
    },
    ControlSpec {
        id: "EXEC-03",
        domain: "Executive Scorecard",
        title: "Cryptography & Transport Security",
        description: "Tracks weak algorithms, cleartext transport, and disabled TLS verification.",
        cwes: &["CWE-327", "CWE-319", "CWE-295"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &["mobile-manifest"],
        match_suppressions: false,
        remediation: "Enforce HTTPS/WSS, restore TLS validation, and upgrade weak algorithms (SLA: 7d).",
    },
    ControlSpec {
        id: "EXEC-04",
        domain: "Executive Scorecard",
        title: "CI/CD, Container & Supply Chain",
        description: "Tracks unpinned actions/packages, root containers, and workflow script injection.",
        cwes: &["CWE-829", "CWE-494", "CWE-1104", "CWE-119"],
        owasp_prefixes: &["A04:2021", "A06:2021", "A08:2021"],
        posture_areas: &["ci-cd", "container", "supply-chain"],
        match_suppressions: false,
        remediation: "Pin SHAs/digests, drop root privileges, and restrict CI token scopes (SLA: 7d).",
    },
    ControlSpec {
        id: "EXEC-05",
        domain: "Executive Scorecard",
        title: "Access Control & Isolation",
        description: "Tracks overly permissive privileges, CORS wildcards, and weakened sandboxes.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942", "CWE-200"],
        owasp_prefixes: &["A01:2021", "A05:2021"],
        posture_areas: &[],
        match_suppressions: false,
        remediation: "Enforce least privilege, renderer isolation, and strict origin allow-lists (SLA: 14d).",
    },
    ControlSpec {
        id: "EXEC-06",
        domain: "Executive Scorecard",
        title: "Governance & Suppression Discipline",
        description: "Tracks security-scanner suppressions, debug flags, and disclosure readiness.",
        cwes: &["CWE-693", "CWE-489"],
        owasp_prefixes: &[],
        posture_areas: &["governance"],
        match_suppressions: true,
        remediation: "Review all security suppressions and maintain SECURITY.md disclosure policy (SLA: 30d).",
    },
];

// Keep internal marker unused-free by not defining unnecessary types.
#[allow(dead_code)]
fn sla_for_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "24 hours (P0)",
        Severity::High => "72 hours - 7 days (P1)",
        Severity::Medium => "30 days (P2)",
        Severity::Low => "90 days (P3)",
        Severity::Info => "Backlog (P4)",
    }
}

fn evaluate_controls(
    fw: ComplianceFramework,
    audit: &SecurityAuditReport,
) -> Vec<ControlEvaluation> {
    let specs = framework_controls(fw);
    let mut results = Vec::with_capacity(specs.len());

    for spec in specs {
        let mut finding_count = 0usize;
        let mut crit_high_count = 0usize;
        let mut highest_sev: Option<Severity> = None;
        let mut matched_cwes = BTreeSet::new();
        let mut matched_posture_ids = BTreeSet::new();

        for pf in &audit.posture_findings {
            let matches = spec.cwes.iter().any(|c| *c == pf.cwe)
                || spec
                    .owasp_prefixes
                    .iter()
                    .any(|p| pf.owasp.starts_with(p))
                || spec.posture_areas.iter().any(|a| *a == pf.area);
            if matches {
                finding_count += 1;
                if pf.severity <= Severity::High {
                    crit_high_count += 1;
                }
                highest_sev = Some(match highest_sev {
                    Some(prev) => prev.min(pf.severity),
                    None => pf.severity,
                });
                matched_cwes.insert(pf.cwe.clone());
                matched_posture_ids.insert(pf.id.clone());
            }
        }

        // Count CWE breakdown entries not already solely represented by posture findings.
        for cwe in &audit.cwe_breakdown {
            let matches = spec.cwes.iter().any(|c| *c == cwe.cwe)
                || spec
                    .owasp_prefixes
                    .iter()
                    .any(|p| cwe.owasp.starts_with(p));
            if matches {
                // Only add matches not already counted by posture_findings for this CWE
                let posture_for_cwe = audit
                    .posture_findings
                    .iter()
                    .filter(|pf| pf.cwe == cwe.cwe)
                    .count();
                let extra = cwe.total_matches.saturating_sub(posture_for_cwe);
                if extra > 0 {
                    finding_count += extra;
                    if cwe.severity <= Severity::High {
                        crit_high_count += extra;
                    }
                    highest_sev = Some(match highest_sev {
                        Some(prev) => prev.min(cwe.severity),
                        None => cwe.severity,
                    });
                    matched_cwes.insert(cwe.cwe.clone());
                } else if posture_for_cwe == 0 {
                    matched_cwes.insert(cwe.cwe.clone());
                }
            }
        }

        if spec.match_suppressions && !audit.security_suppressions.is_empty() {
            let sup_total: usize = audit.security_suppressions.iter().map(|s| s.count).sum();
            let already_cwe693 = matched_cwes.contains("CWE-693");
            if !already_cwe693 {
                finding_count += sup_total;
                let sup_sev = audit
                    .security_suppressions
                    .iter()
                    .map(|s| s.severity)
                    .min()
                    .unwrap_or(Severity::Medium);
                if sup_sev <= Severity::High {
                    crit_high_count += sup_total;
                }
                highest_sev = Some(match highest_sev {
                    Some(prev) => prev.min(sup_sev),
                    None => sup_sev,
                });
                matched_cwes.insert("CWE-693".to_string());
            }
        }

        let status = if crit_high_count > 0 {
            "fail"
        } else if finding_count > 0 {
            "warning"
        } else {
            "pass"
        };

        let sla_window = match highest_sev {
            Some(s) => sla_for_severity(s),
            None => "Compliant (No Action)",
        };

        results.push(ControlEvaluation {
            control_id: spec.id.to_string(),
            domain: spec.domain.to_string(),
            title: spec.title.to_string(),
            description: spec.description.to_string(),
            status: status.to_string(),
            finding_count,
            critical_high_count: crit_high_count,
            matched_cwes: matched_cwes.into_iter().collect(),
            matched_posture_ids: matched_posture_ids.into_iter().collect(),
            sla_window: sla_window.to_string(),
            remediation: spec.remediation.to_string(),
        });
    }

    results
}

fn infer_rule_cwe_owasp(rule: &TriggeredRule) -> (&'static str, &'static str) {
    let msg = rule.message.to_ascii_lowercase();
    let id = rule.id.as_str();

    if msg.contains("xss") || msg.contains("innerhtml") || msg.contains("outerhtml") || msg.contains("v-html") || msg.contains("dangerouslysetinnerhtml") || msg.contains("{@html") || msg.contains("javascript:") {
        ("CWE-79", "A03:2021-Injection")
    } else if msg.contains("sql") || msg.contains("select ") || msg.contains("delete from") {
        ("CWE-89", "A03:2021-Injection")
    } else if msg.contains("command injection") || msg.contains("shell: true") || msg.contains("shell=true") || msg.contains("os.execute") {
        ("CWE-78", "A03:2021-Injection")
    } else if msg.contains("eval") || msg.contains("function constructor") || msg.contains("code injection") {
        ("CWE-94", "A03:2021-Injection")
    } else if msg.contains("deserialization") || msg.contains("pickle") || msg.contains("yaml.load") || msg.contains("binaryformatter") || msg.contains("objectinputstream") || msg.contains("unserialize") || msg.contains("marshal.load") {
        ("CWE-502", "A08:2021-Software and Data Integrity Failures")
    } else if msg.contains("tls") || msg.contains("certificate") || msg.contains("verify=false") || msg.contains("rejectunauthorized") || msg.contains("insecureskipverify") || msg.contains("app transport security") {
        ("CWE-295", "A07:2021-Identification and Authentication Failures")
    } else if msg.contains("key") || msg.contains("token") || msg.contains("password") || msg.contains("secret") || msg.contains("jwt") || msg.contains("credential") || msg.contains("bearer") {
        ("CWE-798", "A07:2021-Identification and Authentication Failures")
    } else if msg.contains("md5") || msg.contains("sha1") || msg.contains("sha-1") || msg.contains("rc4") || msg.contains("ecb") || msg.contains("weak") {
        ("CWE-327", "A02:2021-Cryptographic Failures")
    } else if msg.contains("plaintext http") || msg.contains("http://") || msg.contains("ws://") {
        ("CWE-319", "A02:2021-Cryptographic Failures")
    } else if msg.contains("cors") || msg.contains("postmessage") || msg.contains("origin") {
        ("CWE-942", "A05:2021-Security Misconfiguration")
    } else if msg.contains("__proto__") || msg.contains("prototype pollution") {
        ("CWE-1321", "A03:2021-Injection")
    } else if msg.contains("electron") || msg.contains("sandbox") || msg.contains("nodeintegration") || msg.contains("contextisolation") || msg.contains("websecurity") {
        ("CWE-269", "A05:2021-Security Misconfiguration")
    } else if msg.contains("chmod") || msg.contains("root") || msg.contains("0.0.0.0") || msg.contains("privilege") {
        ("CWE-732", "A05:2021-Security Misconfiguration")
    } else if msg.contains("buffer") || msg.contains("strcpy") || msg.contains("delegatecall") || msg.contains("selfdestruct") {
        ("CWE-119", "A04:2021-Insecure Design")
    } else if id.starts_with("SUP-") {
        ("CWE-693", "A05:2021-Security Misconfiguration")
    } else {
        ("CWE-200", "A05:2021-Security Misconfiguration")
    }
}

fn control_ids_for_cwe(fw: ComplianceFramework, cwe: &str, owasp: &str, area: Option<&str>) -> Vec<String> {
    let mut ids = Vec::new();
    for spec in framework_controls(fw) {
        let hit = spec.cwes.iter().any(|c| *c == cwe)
            || spec.owasp_prefixes.iter().any(|p| owasp.starts_with(p))
            || area.is_some_and(|a| spec.posture_areas.iter().any(|pa| *pa == a))
            || (spec.match_suppressions && cwe == "CWE-693");
        if hit {
            ids.push(spec.id.to_string());
        }
    }
    ids
}

pub fn compliance_frameworks_catalog() -> Value {
    let frameworks: Vec<Value> = ComplianceFramework::ALL
        .iter()
        .map(|fw| {
            let controls: Vec<Value> = framework_controls(*fw)
                .iter()
                .map(|c| {
                    json!({
                        "id": c.id,
                        "domain": c.domain,
                        "title": c.title,
                        "description": c.description,
                        "mapped_cwes": c.cwes,
                        "mapped_owasp_prefixes": c.owasp_prefixes,
                        "mapped_posture_areas": c.posture_areas,
                        "tracks_suppressions": c.match_suppressions
                    })
                })
                .collect();
            json!({
                "id": fw.as_str(),
                "display_name": fw.display_name(),
                "summary": fw.summary(),
                "control_count": controls.len(),
                "controls": controls
            })
        })
        .collect();

    let formats: Vec<Value> = ReportFormat::ALL
        .iter()
        .map(|f| {
            json!({
                "id": f.as_str(),
                "extension": f.extension(),
                "mime_type": f.mime_type()
            })
        })
        .collect();

    json!({
        "frameworks": frameworks,
        "formats": formats,
        "sla_windows": {
            "critical": sla_for_severity(Severity::Critical),
            "high": sla_for_severity(Severity::High),
            "medium": sla_for_severity(Severity::Medium),
            "low": sla_for_severity(Severity::Low),
            "info": sla_for_severity(Severity::Info)
        }
    })
}

fn make_report_id(prefix: &str, target: &str, ts: u64) -> String {
    let digest = sha256_hex(format!("{prefix}:{target}:{ts}").as_bytes());
    format!("{prefix}-{ts}-{}", &digest[..12])
}

fn count_total_findings(audit: &SecurityAuditReport) -> usize {
    audit.posture_findings.len() + audit.code_findings.len() + audit.security_suppressions.len()
}

pub fn generate_compliance_report(
    audit: &SecurityAuditReport,
    opts: &ReportOptions,
) -> GeneratedReport {
    let generated_at = now_epoch_s();
    let report_id = make_report_id(
        &format!("rep-{}", opts.framework.as_str()),
        &audit.target,
        generated_at,
    );
    let controls = evaluate_controls(opts.framework, audit);
    let controls_total = controls.len();
    let controls_passing = controls.iter().filter(|c| c.status == "pass").count();
    let controls_warning = controls.iter().filter(|c| c.status == "warning").count();
    let controls_failing = controls.iter().filter(|c| c.status == "fail").count();

    let watermark_opt = opts
        .watermark_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let max_findings = if opts.max_findings == 0 {
        100
    } else {
        opts.max_findings.min(1000)
    };

    let canonical = match opts.format {
        ReportFormat::Markdown => {
            render_compliance_markdown(audit, &controls, opts, &report_id, generated_at, max_findings)
        }
        ReportFormat::Html => {
            render_compliance_html(audit, &controls, opts, &report_id, generated_at, max_findings)
        }
        ReportFormat::Json => {
            render_compliance_json(audit, &controls, opts, &report_id, generated_at, max_findings)
        }
        ReportFormat::Sarif => {
            render_compliance_sarif(audit, &controls, opts, &report_id, generated_at, max_findings)
        }
        ReportFormat::Csv => {
            render_compliance_csv(audit, &controls, opts, &report_id, generated_at, max_findings)
        }
    };

    let final_content = match watermark_opt.as_deref() {
        Some(wm) => embed_watermark(&canonical, wm, opts.format.as_str()),
        None => canonical,
    };

    // Seal the final delivered content so verify_report_integrity and external sha256sum match byte-for-byte.
    let sha256_seal = sha256_hex(final_content.as_bytes());

    GeneratedReport {
        report_id,
        framework: opts.framework.as_str().to_string(),
        format: opts.format.as_str().to_string(),
        content: final_content,
        sha256_seal,
        watermark_id: watermark_opt,
        score: audit.score,
        grade: audit.grade.clone(),
        findings_count: count_total_findings(audit),
        controls_total,
        controls_passing,
        controls_warning,
        controls_failing,
        generated_at_epoch_s: generated_at,
    }
}

fn render_compliance_markdown(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let org = opts.organization.as_deref().unwrap_or("Unspecified Organization");
    let mut out = String::new();
    out.push_str(&format!(
        "# Anvarea {} Compliance Report\n\n",
        opts.framework.display_name()
    ));
    out.push_str(&format!(
        "- **Report ID**: `{report_id}`\n\
         - **Organization**: {org}\n\
         - **Target**: `{target}`\n\
         - **Generated At (Unix Epoch)**: `{generated_at}`\n\
         - **Security Score**: **{score} / 100** (Grade **{grade}**, {risk} Risk)\n\
         - **Scanned Files**: {files} ({ms} ms)\n",
        target = audit.target.replace('`', "'"),
        score = audit.score,
        grade = audit.grade,
        risk = audit.risk_level,
        files = audit.scanned_files,
        ms = audit.elapsed_ms,
    ));
    if let Some(ref rid) = opts.receipt_id {
        out.push_str(&format!("- **Receipt ID**: `{}`\n", rid.replace('`', "'")));
    }
    if let Some(ref wm) = opts.watermark_id {
        if !wm.trim().is_empty() {
            out.push_str(&format!("- **Watermark ID**: `{}`\n", wm.replace('`', "'")));
        }
    }

    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();
    out.push_str(&format!(
        "- **Controls Summary**: {passing} passing | {warning} warning | {failing} failing (of {} total)\n\n",
        controls.len()
    ));

    out.push_str("## Executive Summary\n\n");
    out.push_str(&format!("{}\n\n", opts.framework.summary()));
    out.push_str("| Severity | Count | Target Remediation SLA |\n| --- | ---: | --- |\n");
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let count = audit
            .severity_summary
            .get(sev.as_str())
            .copied()
            .unwrap_or(0);
        out.push_str(&format!(
            "| `{}` | {} | {} |\n",
            sev.as_str().to_ascii_uppercase(),
            count,
            sla_for_severity(sev)
        ));
    }

    out.push_str(&format!(
        "\n## {} Control Mapping\n\n",
        opts.framework.display_name()
    ));
    out.push_str("| Control | Domain | Status | Findings | CWEs | SLA Window | Title |\n| --- | --- | --- | ---: | --- | --- | --- |\n");
    for c in controls {
        let cwes = if c.matched_cwes.is_empty() {
            "-".to_string()
        } else {
            c.matched_cwes.join(", ")
        };
        out.push_str(&format!(
            "| `{}` | {} | `{}` | {} | {} | {} | {} |\n",
            escape_md_cell(&c.control_id),
            escape_md_cell(&c.domain),
            c.status.to_ascii_uppercase(),
            c.finding_count,
            escape_md_cell(&cwes),
            escape_md_cell(&c.sla_window),
            escape_md_cell(&c.title)
        ));
    }

    if !audit.owasp_breakdown.is_empty() {
        out.push_str("\n## OWASP Top 10 (2021) Breakdown\n\n");
        out.push_str("| Category | Matches |\n| --- | ---: |\n");
        for (cat, count) in &audit.owasp_breakdown {
            out.push_str(&format!("| {} | {} |\n", escape_md_cell(cat), count));
        }
    }

    if !audit.posture_findings.is_empty() {
        out.push_str("\n## Repository Security Posture Findings\n\n");
        out.push_str("| Severity | ID | CWE | Area | Location | Title |\n| --- | --- | --- | --- | --- | --- |\n");
        for pf in audit.posture_findings.iter().take(max_findings) {
            let loc = pf
                .line
                .map(|l| format!("{}:{}", pf.file, l))
                .unwrap_or_else(|| pf.file.clone());
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | `{}` | {} | {} |\n",
                pf.severity.as_str().to_ascii_uppercase(),
                escape_md_cell(&pf.id),
                escape_md_cell(&pf.cwe),
                escape_md_cell(&pf.area),
                escape_md_cell(&loc),
                escape_md_cell(&pf.title)
            ));
        }
    }

    if !audit.cwe_breakdown.is_empty() {
        out.push_str("\n## CWE Breakdown\n\n");
        out.push_str("| Severity | CWE | Title | Matches | SLA |\n| --- | --- | --- | ---: | --- |\n");
        for cwe in audit.cwe_breakdown.iter().take(max_findings) {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} | {} |\n",
                cwe.severity.as_str().to_ascii_uppercase(),
                escape_md_cell(&cwe.cwe),
                escape_md_cell(&cwe.title),
                cwe.total_matches,
                sla_for_severity(cwe.severity)
            ));
        }
    }

    if opts.include_remediation {
        out.push_str("\n## Prioritized Remediation Plan\n\n");
        for (idx, rec) in audit.recommendations.iter().enumerate() {
            out.push_str(&format!("{}. {}\n", idx + 1, rec.replace('\n', " ")));
        }
        let non_passing: Vec<&ControlEvaluation> =
            controls.iter().filter(|c| c.status != "pass").collect();
        if !non_passing.is_empty() {
            out.push_str("\n### Control-Level Actions\n\n");
            for c in non_passing {
                out.push_str(&format!(
                    "- **{}** (`{}`, {}): {}\n",
                    c.control_id,
                    c.status.to_ascii_uppercase(),
                    c.sla_window,
                    c.remediation
                ));
            }
        }
    }

    out
}

fn render_compliance_json(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let posture: Vec<&SecurityPostureFinding> =
        audit.posture_findings.iter().take(max_findings).collect();
    let code_findings: Vec<&TriggeredRule> =
        audit.code_findings.iter().take(max_findings).collect();
    let suppressions: Vec<&TriggeredRule> = audit
        .security_suppressions
        .iter()
        .take(max_findings)
        .collect();
    let cwes: Vec<&CweBreakdownEntry> = audit.cwe_breakdown.iter().take(max_findings).collect();

    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();

    let doc = json!({
        "schema": "anvarea.compliance-report/v1",
        "report_id": report_id,
        "generated_at_epoch_s": generated_at,
        "framework": {
            "id": opts.framework.as_str(),
            "display_name": opts.framework.display_name(),
            "summary": opts.framework.summary()
        },
        "organization": opts.organization,
        "receipt_id": opts.receipt_id,
        "watermark_id": opts.watermark_id,
        "target": audit.target,
        "summary": {
            "score": audit.score,
            "grade": audit.grade,
            "risk_level": audit.risk_level,
            "scanned_files": audit.scanned_files,
            "elapsed_ms": audit.elapsed_ms,
            "severity_summary": audit.severity_summary,
            "controls_total": controls.len(),
            "controls_passing": passing,
            "controls_warning": warning,
            "controls_failing": failing,
            "sla_windows": {
                "critical": sla_for_severity(Severity::Critical),
                "high": sla_for_severity(Severity::High),
                "medium": sla_for_severity(Severity::Medium),
                "low": sla_for_severity(Severity::Low),
                "info": sla_for_severity(Severity::Info)
            }
        },
        "controls": controls,
        "owasp_breakdown": audit.owasp_breakdown,
        "cwe_breakdown": cwes,
        "posture_findings": posture,
        "code_findings": code_findings,
        "security_suppressions": suppressions,
        "recommendations": if opts.include_remediation {
            audit.recommendations.clone()
        } else {
            Vec::new()
        }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

fn render_compliance_sarif(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut emitted = 0usize;

    for pf in &audit.posture_findings {
        if emitted >= max_findings {
            break;
        }
        let mapped_controls =
            control_ids_for_cwe(opts.framework, &pf.cwe, &pf.owasp, Some(&pf.area));
        let mut tags = vec![
            opts.framework.as_str().to_string(),
            pf.cwe.clone(),
            pf.area.clone(),
        ];
        tags.extend(mapped_controls.clone());

        if seen_ids.insert(pf.id.clone()) {
            rules_json.push(json!({
                "id": pf.id,
                "shortDescription": { "text": pf.title },
                "help": { "text": pf.remediation },
                "defaultConfiguration": { "level": pf.severity.sarif_level() },
                "properties": {
                    "cwe": pf.cwe,
                    "owasp": pf.owasp,
                    "area": pf.area,
                    "severity": pf.severity.as_str(),
                    "complianceFramework": opts.framework.as_str(),
                    "controls": mapped_controls,
                    "tags": tags
                }
            }));
        }

        results_json.push(json!({
            "ruleId": pf.id,
            "level": pf.severity.sarif_level(),
            "message": { "text": format!("[{}] {} — {}", pf.cwe, pf.title, pf.evidence) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": pf.file },
                    "region": { "startLine": pf.line.unwrap_or(1) }
                }
            }],
            "properties": {
                "cwe": pf.cwe,
                "owasp": pf.owasp,
                "controls": mapped_controls,
                "slaWindow": sla_for_severity(pf.severity)
            }
        }));
        emitted += 1;
    }

    for r in audit
        .code_findings
        .iter()
        .chain(audit.security_suppressions.iter())
    {
        if emitted >= max_findings {
            break;
        }
        let (inferred_cwe, inferred_owasp) = infer_rule_cwe_owasp(r);
        let mapped_controls =
            control_ids_for_cwe(opts.framework, inferred_cwe, inferred_owasp, None);
        let mut tags = vec![
            opts.framework.as_str().to_string(),
            inferred_cwe.to_string(),
            r.category.as_str().to_string(),
            r.lang_group.as_str().to_string(),
        ];
        tags.extend(mapped_controls.clone());

        if seen_ids.insert(r.id.clone()) {
            rules_json.push(json!({
                "id": r.id,
                "shortDescription": { "text": r.message },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "cwe": inferred_cwe,
                    "owasp": inferred_owasp,
                    "category": r.category.as_str(),
                    "language": r.lang_group.as_str(),
                    "severity": r.severity.as_str(),
                    "complianceFramework": opts.framework.as_str(),
                    "controls": mapped_controls,
                    "tags": tags
                }
            }));
        }

        for sample in &r.samples {
            if emitted >= max_findings {
                break;
            }
            results_json.push(json!({
                "ruleId": r.id,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("{} ({})", r.message, sample.snippet) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sample.file },
                        "region": { "startLine": sample.line }
                    }
                }],
                "properties": {
                    "controls": mapped_controls,
                    "slaWindow": sla_for_severity(r.severity)
                }
            }));
            emitted += 1;
        }
    }

    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "anvarea-compliance",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/s-b-repo/anvarea",
                    "rules": rules_json
                }
            },
            "properties": {
                "reportId": report_id,
                "generatedAtEpochS": generated_at,
                "organization": opts.organization,
                "framework": opts.framework.as_str(),
                "frameworkDisplayName": opts.framework.display_name(),
                "score": audit.score,
                "grade": audit.grade,
                "riskLevel": audit.risk_level,
                "receiptId": opts.receipt_id,
                "watermarkId": opts.watermark_id,
                "controlsSummary": {
                    "total": controls.len(),
                    "passing": passing,
                    "warning": warning,
                    "failing": failing
                }
            },
            "results": results_json
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

fn render_compliance_csv(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    report_id: &str,
    _generated_at: u64,
    max_findings: usize,
) -> String {
    let mut out = String::new();
    out.push_str("record_type,report_id,framework,severity,id,cwe_or_domain,controls_or_status,location,sla_window,title,detail\n");

    for c in controls {
        push_csv_row(
            &mut out,
            &[
                "control",
                report_id,
                opts.framework.as_str(),
                "info",
                &c.control_id,
                &c.domain,
                &c.status,
                "-",
                &c.sla_window,
                &c.title,
                &format!("{} findings ({})", c.finding_count, c.matched_cwes.join("; ")),
            ],
        );
    }

    let mut emitted = 0usize;
    for pf in &audit.posture_findings {
        if emitted >= max_findings {
            break;
        }
        let loc = pf
            .line
            .map(|l| format!("{}:{}", pf.file, l))
            .unwrap_or_else(|| pf.file.clone());
        let ctrls =
            control_ids_for_cwe(opts.framework, &pf.cwe, &pf.owasp, Some(&pf.area)).join("; ");
        push_csv_row(
            &mut out,
            &[
                "posture_finding",
                report_id,
                opts.framework.as_str(),
                pf.severity.as_str(),
                &pf.id,
                &pf.cwe,
                &ctrls,
                &loc,
                sla_for_severity(pf.severity),
                &pf.title,
                &pf.evidence,
            ],
        );
        emitted += 1;
    }

    for r in audit
        .code_findings
        .iter()
        .chain(audit.security_suppressions.iter())
    {
        if emitted >= max_findings {
            break;
        }
        let loc = r
            .samples
            .first()
            .map(|s| format!("{}:{}", s.file, s.line))
            .unwrap_or_else(|| "-".to_string());
        let snippet = r
            .samples
            .first()
            .map(|s| s.snippet.as_str())
            .unwrap_or("");
        push_csv_row(
            &mut out,
            &[
                "code_finding",
                report_id,
                opts.framework.as_str(),
                r.severity.as_str(),
                &r.id,
                r.category.as_str(),
                r.lang_group.as_str(),
                &loc,
                sla_for_severity(r.severity),
                &r.message,
                snippet,
            ],
        );
        emitted += 1;
    }

    out
}

fn render_compliance_html(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let org = opts.organization.as_deref().unwrap_or("Unspecified Organization");
    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();
    let total = controls.len().max(1);
    let pass_pct = (passing * 100) / total;
    let warn_pct = (warning * 100) / total;
    let fail_pct = 100usize.saturating_sub(pass_pct + warn_pct);

    let score_color = match audit.score {
        85..=100 => "#22c55e",
        60..=84 => "#f59e0b",
        _ => "#ef4444",
    };

    let mut html = String::with_capacity(16 * 1024);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">\n");
    html.push_str(&format!(
        "<title>Anvarea {} Report — {}</title>\n",
        escape_html(opts.framework.display_name()),
        escape_html(org)
    ));
    html.push_str(HTML_STYLES);
    html.push_str("</head>\n<body>\n<div class=\"wrap\">\n");

    html.push_str("<header class=\"hero\">\n<div>\n");
    html.push_str(&format!(
        "<div class=\"eyebrow\">ANVAREA ENTERPRISE &bull; {}</div>\n",
        escape_html(opts.framework.display_name())
    ));
    html.push_str(&format!("<h1>{}</h1>\n", escape_html(org)));
    html.push_str(&format!(
        "<p class=\"subtitle\">Target: <code>{}</code></p>\n",
        escape_html(&audit.target)
    ));
    html.push_str("<div class=\"meta-row\">\n");
    html.push_str(&format!(
        "<span class=\"pill\">Report: {}</span>\n",
        escape_html(report_id)
    ));
    html.push_str(&format!(
        "<span class=\"pill\">Epoch: {generated_at}</span>\n"
    ));
    if let Some(ref rid) = opts.receipt_id {
        html.push_str(&format!(
            "<span class=\"pill pill-blue\">Receipt: {}</span>\n",
            escape_html(rid)
        ));
    }
    if let Some(ref wm) = opts.watermark_id {
        if !wm.trim().is_empty() {
            html.push_str(&format!(
                "<span class=\"pill pill-purple\">Watermark: {}</span>\n",
                escape_html(wm)
            ));
        }
    }
    html.push_str("</div>\n</div>\n");
    html.push_str(&format!(
        "<div class=\"score-box\" style=\"border-color:{score_color}\">\n\
         <div class=\"score-num\" style=\"color:{score_color}\">{}</div>\n\
         <div class=\"score-sub\">Grade <strong>{}</strong> &bull; {} Risk</div>\n\
         </div>\n</header>\n",
        audit.score,
        escape_html(&audit.grade),
        escape_html(&audit.risk_level)
    ));

    // KPI grid
    html.push_str("<section class=\"grid\">\n");
    html.push_str(&format!(
        "<div class=\"card\"><div class=\"kpi-label\">Controls Status</div>\
         <div class=\"kpi-val\">{} / {} Pass</div>\
         <div class=\"bar\"><span class=\"b-pass\" style=\"width:{pass_pct}%\"></span>\
         <span class=\"b-warn\" style=\"width:{warn_pct}%\"></span>\
         <span class=\"b-fail\" style=\"width:{fail_pct}%\"></span></div>\
         <div class=\"kpi-meta\">{passing} pass &bull; {warning} warn &bull; {failing} fail</div></div>\n",
        passing, controls.len()
    ));
    html.push_str(&format!(
        "<div class=\"card\"><div class=\"kpi-label\">Scan Coverage</div>\
         <div class=\"kpi-val\">{} Files</div>\
         <div class=\"kpi-meta\">Completed in {} ms &bull; {} posture &bull; {} code rules &bull; {} suppressions</div></div>\n",
        audit.scanned_files,
        audit.elapsed_ms,
        audit.posture_findings.len(),
        audit.code_findings.len(),
        audit.security_suppressions.len()
    ));
    let crit = audit.severity_summary.get("critical").copied().unwrap_or(0);
    let high = audit.severity_summary.get("high").copied().unwrap_or(0);
    let med = audit.severity_summary.get("medium").copied().unwrap_or(0);
    let low = audit.severity_summary.get("low").copied().unwrap_or(0);
    let info = audit.severity_summary.get("info").copied().unwrap_or(0);
    html.push_str(&format!(
        "<div class=\"card\"><div class=\"kpi-label\">Severity Distribution</div>\
         <div class=\"sev-row\">\
         <span class=\"badge sev-critical\">CRIT {crit}</span>\
         <span class=\"badge sev-high\">HIGH {high}</span>\
         <span class=\"badge sev-medium\">MED {med}</span>\
         <span class=\"badge sev-low\">LOW {low}</span>\
         <span class=\"badge sev-info\">INFO {info}</span></div>\
         <div class=\"kpi-meta\">P0 SLA: 24h &bull; P1 SLA: 72h–7d &bull; P2 SLA: 30d</div></div>\n"
    ));
    html.push_str("</section>\n");

    // Compliance Controls table
    html.push_str(&format!(
        "<section class=\"panel\"><h2>{} Control Mapping</h2>\n\
         <p class=\"muted\">{}</p>\n\
         <div class=\"table-wrap\"><table><thead><tr>\
         <th>Control</th><th>Domain</th><th>Status</th><th>Findings</th><th>CWEs</th><th>SLA</th><th>Title &amp; Remediation</th>\
         </tr></thead><tbody>\n",
        escape_html(opts.framework.display_name()),
        escape_html(opts.framework.summary())
    ));
    for c in controls {
        let status_cls = match c.status.as_str() {
            "pass" => "st-pass",
            "warning" => "st-warn",
            _ => "st-fail",
        };
        let cwes = if c.matched_cwes.is_empty() {
            "—".to_string()
        } else {
            c.matched_cwes.join(", ")
        };
        html.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td><span class=\"badge {status_cls}\">{}</span></td>\
             <td class=\"num\">{}</td><td><code>{}</code></td><td>{}</td>\
             <td><strong>{}</strong><div class=\"sub\">{}</div></td></tr>\n",
            escape_html(&c.control_id),
            escape_html(&c.domain),
            escape_html(&c.status.to_ascii_uppercase()),
            c.finding_count,
            escape_html(&cwes),
            escape_html(&c.sla_window),
            escape_html(&c.title),
            escape_html(&c.remediation)
        ));
    }
    html.push_str("</tbody></table></div></section>\n");

    // OWASP Top 10 bars
    if !audit.owasp_breakdown.is_empty() {
        let max_val = audit.owasp_breakdown.values().copied().max().unwrap_or(1).max(1);
        html.push_str("<section class=\"panel\"><h2>OWASP Top 10 (2021) Breakdown</h2>\n");
        for (cat, count) in &audit.owasp_breakdown {
            let pct = ((*count as f64) / (max_val as f64) * 100.0).round() as usize;
            html.push_str(&format!(
                "<div class=\"bar-row\"><div class=\"bar-label\">{}</div>\
                 <div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:{pct}%\"></div></div>\
                 <div class=\"bar-num\">{count}</div></div>\n",
                escape_html(cat)
            ));
        }
        html.push_str("</section>\n");
    }

    // Posture findings
    if !audit.posture_findings.is_empty() {
        html.push_str("<section class=\"panel\"><h2>Repository Security Posture Findings</h2>\n");
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>ID</th><th>CWE</th><th>Area</th><th>Location</th><th>Finding</th>\
            </tr></thead><tbody>\n");
        for pf in audit.posture_findings.iter().take(max_findings) {
            let loc = pf
                .line
                .map(|l| format!("{}:{}", pf.file, l))
                .unwrap_or_else(|| pf.file.clone());
            html.push_str(&format!(
                "<tr><td><span class=\"badge sev-{}\">{}</span></td>\
                 <td><code>{}</code></td><td><code>{}</code></td><td>{}</td>\
                 <td><code>{}</code></td><td><strong>{}</strong><div class=\"sub\">{}</div></td></tr>\n",
                escape_html(pf.severity.as_str()),
                escape_html(&pf.severity.as_str().to_ascii_uppercase()),
                escape_html(&pf.id),
                escape_html(&pf.cwe),
                escape_html(&pf.area),
                escape_html(&loc),
                escape_html(&pf.title),
                escape_html(&pf.evidence)
            ));
        }
        html.push_str("</tbody></table></div></section>\n");
    }

    // Code findings
    if !audit.code_findings.is_empty() {
        html.push_str("<section class=\"panel\"><h2>Security Code Findings</h2>\n");
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>Rule</th><th>Lang</th><th>Hits</th><th>Message &amp; Sample</th>\
            </tr></thead><tbody>\n");
        for r in audit.code_findings.iter().take(max_findings) {
            let sample_html = r
                .samples
                .first()
                .map(|s| {
                    format!(
                        "<div class=\"sub\"><code>{}:{}</code> — {}</div>",
                        escape_html(&s.file),
                        s.line,
                        escape_html(&s.snippet)
                    )
                })
                .unwrap_or_default();
            html.push_str(&format!(
                "<tr><td><span class=\"badge sev-{}\">{}</span></td>\
                 <td><code>{}</code></td><td>{}</td><td class=\"num\">{}</td>\
                 <td><strong>{}</strong>{sample_html}</td></tr>\n",
                escape_html(r.severity.as_str()),
                escape_html(&r.severity.as_str().to_ascii_uppercase()),
                escape_html(&r.id),
                escape_html(r.lang_group.as_str()),
                r.count,
                escape_html(&r.message)
            ));
        }
        html.push_str("</tbody></table></div></section>\n");
    }

    // Security suppressions
    if !audit.security_suppressions.is_empty() {
        html.push_str("<section class=\"panel\"><h2>Security Suppressions</h2>\n");
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>Rule</th><th>Hits</th><th>Message</th>\
            </tr></thead><tbody>\n");
        for r in audit.security_suppressions.iter().take(max_findings) {
            html.push_str(&format!(
                "<tr><td><span class=\"badge sev-{}\">{}</span></td>\
                 <td><code>{}</code></td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                escape_html(r.severity.as_str()),
                escape_html(&r.severity.as_str().to_ascii_uppercase()),
                escape_html(&r.id),
                r.count,
                escape_html(&r.message)
            ));
        }
        html.push_str("</tbody></table></div></section>\n");
    }

    if opts.include_remediation {
        html.push_str("<section class=\"panel\"><h2>Prioritized Remediation Checklist</h2><ol class=\"recs\">\n");
        for rec in &audit.recommendations {
            html.push_str(&format!("<li>{}</li>\n", escape_html(rec)));
        }
        html.push_str("</ol></section>\n");
    }

    html.push_str(&format!(
        "<footer>Generated by <strong>Anvarea v{}</strong> &bull; Report ID <code>{}</code> &bull; Strict offline CSP enabled (no external scripts or assets)</footer>\n",
        escape_html(env!("CARGO_PKG_VERSION")),
        escape_html(report_id)
    ));
    html.push_str("</div>\n</body>\n</html>\n");
    html
}

const HTML_STYLES: &str = r#"<style>
:root{--bg:#0b0f17;--surface:#131a27;--surface2:#192234;--border:#243044;--text:#e6edf7;--muted:#94a3b8;--accent:#38bdf8;--pass:#22c55e;--warn:#f59e0b;--fail:#ef4444;--purple:#a78bfa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif}
.wrap{max-width:1200px;margin:0 auto;padding:28px 24px 48px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;background:#0f172a;padding:2px 6px;border-radius:4px;border:1px solid var(--border);color:#cbd5e1;word-break:break-word}
.hero{display:flex;justify-content:space-between;align-items:center;gap:24px;flex-wrap:wrap;background:linear-gradient(135deg,#111827,#172033);border:1px solid var(--border);border-radius:14px;padding:24px 28px;margin-bottom:20px}
.eyebrow{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);font-weight:700;margin-bottom:6px}
h1{margin:0 0 6px;font-size:26px;font-weight:700}h2{margin:0 0 12px;font-size:18px;font-weight:650}
.subtitle{margin:0 0 12px;color:var(--muted)}.muted{color:var(--muted);margin:0 0 14px;font-size:13px}
.meta-row{display:flex;gap:8px;flex-wrap:wrap}
.pill{font-size:11px;padding:4px 10px;border-radius:999px;background:#0f172a;border:1px solid var(--border);color:#cbd5e1}
.pill-blue{border-color:#0284c7;color:#7dd3fc}.pill-purple{border-color:#7c3aed;color:#ddd6fe}
.score-box{min-width:170px;text-align:center;background:#0b1120;border:2px solid var(--pass);border-radius:14px;padding:16px 20px}
.score-num{font-size:44px;font-weight:800;line-height:1}.score-sub{margin-top:6px;color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin-bottom:20px}
.card,.panel{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:18px 20px;margin-bottom:18px}
.grid .card{margin-bottom:0}.kpi-label{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:8px}
.kpi-val{font-size:24px;font-weight:700;margin-bottom:10px}.kpi-meta{font-size:12px;color:var(--muted);margin-top:8px}
.bar{display:flex;height:8px;border-radius:999px;overflow:hidden;background:#0f172a}
.b-pass{background:var(--pass)}.b-warn{background:var(--warn)}.b-fail{background:var(--fail)}
.sev-row{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0 4px}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.04em}
.sev-critical{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.45)}
.sev-high{background:rgba(249,115,22,.2);color:#fdba74;border:1px solid rgba(249,115,22,.45)}
.sev-medium{background:rgba(245,158,11,.2);color:#fcd34d;border:1px solid rgba(245,158,11,.45)}
.sev-low{background:rgba(56,189,248,.16);color:#7dd3fc;border:1px solid rgba(56,189,248,.4)}
.sev-info{background:rgba(148,163,184,.16);color:#cbd5e1;border:1px solid rgba(148,163,184,.35)}
.st-pass{background:rgba(34,197,94,.18);color:#86efac;border:1px solid rgba(34,197,94,.45)}
.st-warn{background:rgba(245,158,11,.18);color:#fde68a;border:1px solid rgba(245,158,11,.45)}
.st-fail{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.45)}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:10px 12px;border-bottom:1px solid var(--border);color:var(--muted);font-weight:600;white-space:nowrap}
td{padding:10px 12px;border-bottom:1px solid #1e293b;vertical-align:top}.num{text-align:right;font-variant-numeric:tabular-nums}
.sub{font-size:12px;color:var(--muted);margin-top:4px;word-break:break-word}
.bar-row{display:grid;grid-template-columns:260px 1fr 48px;gap:12px;align-items:center;margin:8px 0}
.bar-label{font-size:12px;color:#cbd5e1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:10px;background:#0f172a;border-radius:999px;overflow:hidden}.bar-fill{height:100%;background:linear-gradient(90deg,#0ea5e9,#38bdf8)}
.bar-num{text-align:right;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.recs{margin:0;padding-left:20px}.recs li{margin-bottom:8px}
footer{text-align:center;color:var(--muted);font-size:12px;margin-top:26px;padding-top:16px;border-top:1px solid var(--border)}
@media(max-width:720px){.bar-row{grid-template-columns:1fr 40px}.bar-track{display:none}}
</style>
"#;

#[derive(Debug, Clone, Serialize)]
struct DiffEntry {
    rule_id: String,
    change: &'static str,
    severity: Severity,
    category: String,
    lang_group: String,
    baseline_count: usize,
    current_count: usize,
    delta: isize,
    message: String,
}

pub fn generate_diff_report(
    baseline: &ScanReport,
    current: &ScanReport,
    format: ReportFormat,
    watermark_id: Option<&str>,
) -> GeneratedReport {
    let generated_at = now_epoch_s();
    let report_id = make_report_id(
        "diff",
        &format!("{}->{}", baseline.meta.target, current.meta.target),
        generated_at,
    );

    let base_map: BTreeMap<&str, &TriggeredRule> = baseline
        .triggered_rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let curr_map: BTreeMap<&str, &TriggeredRule> = current
        .triggered_rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();

    let mut entries = Vec::new();
    let mut new_count = 0usize;
    let mut resolved_count = 0usize;
    let mut increased_count = 0usize;
    let mut decreased_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut new_crit_high = 0usize;
    let mut penalty: f64 = 0.0;

    for (id, curr) in &curr_map {
        match base_map.get(id) {
            None => {
                new_count += 1;
                if curr.severity <= Severity::High {
                    new_crit_high += 1;
                }
                penalty += match curr.severity {
                    Severity::Critical => 15.0,
                    Severity::High => 8.0,
                    Severity::Medium => 3.5,
                    Severity::Low => 1.0,
                    Severity::Info => 0.25,
                };
                entries.push(DiffEntry {
                    rule_id: curr.id.clone(),
                    change: "new",
                    severity: curr.severity,
                    category: curr.category.as_str().to_string(),
                    lang_group: curr.lang_group.as_str().to_string(),
                    baseline_count: 0,
                    current_count: curr.count,
                    delta: curr.count as isize,
                    message: curr.message.clone(),
                });
            }
            Some(base) => {
                let delta = curr.count as isize - base.count as isize;
                if delta > 0 {
                    increased_count += 1;
                    penalty += match curr.severity {
                        Severity::Critical => 8.0,
                        Severity::High => 4.0,
                        Severity::Medium => 2.0,
                        Severity::Low => 0.5,
                        Severity::Info => 0.1,
                    };
                    entries.push(DiffEntry {
                        rule_id: curr.id.clone(),
                        change: "increased",
                        severity: curr.severity,
                        category: curr.category.as_str().to_string(),
                        lang_group: curr.lang_group.as_str().to_string(),
                        baseline_count: base.count,
                        current_count: curr.count,
                        delta,
                        message: curr.message.clone(),
                    });
                } else if delta < 0 {
                    decreased_count += 1;
                    entries.push(DiffEntry {
                        rule_id: curr.id.clone(),
                        change: "decreased",
                        severity: curr.severity,
                        category: curr.category.as_str().to_string(),
                        lang_group: curr.lang_group.as_str().to_string(),
                        baseline_count: base.count,
                        current_count: curr.count,
                        delta,
                        message: curr.message.clone(),
                    });
                } else {
                    unchanged_count += 1;
                }
            }
        }
    }

    for (id, base) in &base_map {
        if !curr_map.contains_key(id) {
            resolved_count += 1;
            entries.push(DiffEntry {
                rule_id: base.id.clone(),
                change: "resolved",
                severity: base.severity,
                category: base.category.as_str().to_string(),
                lang_group: base.lang_group.as_str().to_string(),
                baseline_count: base.count,
                current_count: 0,
                delta: -(base.count as isize),
                message: base.message.clone(),
            });
        }
    }

    entries.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| b.delta.cmp(&a.delta)));

    let score = (100.0 - penalty).clamp(0.0, 100.0).round() as u8;
    let grade = match score {
        95..=100 => "A+",
        85..=94 => "A",
        75..=84 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
    .to_string();

    let wm_opt = watermark_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let canonical = match format {
        ReportFormat::Markdown => {
            let mut out = String::new();
            out.push_str("# Anvarea Scan Diff Report\n\n");
            out.push_str(&format!(
                "- **Report ID**: `{report_id}`\n\
                 - **Baseline**: `{}` ({} total matches)\n\
                 - **Current**: `{}` ({} total matches)\n\
                 - **Delta Score**: **{score} / 100** (Grade **{grade}**)\n\
                 - **Summary**: +{new_count} new | ↑{increased_count} increased | ↓{decreased_count} decreased | -{resolved_count} resolved | {unchanged_count} unchanged\n\n",
                baseline.meta.target.replace('`', "'"),
                baseline.total_matches,
                current.meta.target.replace('`', "'"),
                current.total_matches
            ));
            out.push_str("| Change | Severity | Rule | Base | Current | Delta | Message |\n| --- | --- | --- | ---: | ---: | ---: | --- |\n");
            for e in &entries {
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` | {} | {} | {:+} | {} |\n",
                    e.change.to_ascii_uppercase(),
                    e.severity.as_str().to_ascii_uppercase(),
                    escape_md_cell(&e.rule_id),
                    e.baseline_count,
                    e.current_count,
                    e.delta,
                    escape_md_cell(&e.message)
                ));
            }
            out
        }
        ReportFormat::Json => {
            let doc = json!({
                "schema": "anvarea.diff-report/v1",
                "report_id": report_id,
                "generated_at_epoch_s": generated_at,
                "baseline_target": baseline.meta.target,
                "current_target": current.meta.target,
                "baseline_matches": baseline.total_matches,
                "current_matches": current.total_matches,
                "score": score,
                "grade": grade,
                "summary": {
                    "new_rules": new_count,
                    "resolved_rules": resolved_count,
                    "increased_rules": increased_count,
                    "decreased_rules": decreased_count,
                    "unchanged_rules": unchanged_count,
                    "new_critical_high": new_crit_high
                },
                "watermark_id": wm_opt,
                "changes": entries
            });
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        }
        ReportFormat::Sarif => {
            let results: Vec<Value> = entries
                .iter()
                .filter(|e| e.change == "new" || e.change == "increased")
                .map(|e| {
                    json!({
                        "ruleId": e.rule_id,
                        "level": e.severity.sarif_level(),
                        "message": { "text": format!("[{}] {} (delta: {:+})", e.change, e.message, e.delta) },
                        "properties": {
                            "change": e.change,
                            "baselineCount": e.baseline_count,
                            "currentCount": e.current_count,
                            "delta": e.delta
                        }
                    })
                })
                .collect();
            let doc = json!({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "anvarea-diff", "version": env!("CARGO_PKG_VERSION"), "rules": [] } },
                    "properties": {
                        "reportId": report_id,
                        "baseline": baseline.meta.target,
                        "current": current.meta.target,
                        "score": score,
                        "grade": grade,
                        "watermarkId": wm_opt
                    },
                    "results": results
                }]
            });
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        }
        ReportFormat::Csv => {
            let mut out = String::from(
                "change,severity,rule_id,category,lang_group,baseline_count,current_count,delta,message\n",
            );
            for e in &entries {
                push_csv_row(
                    &mut out,
                    &[
                        e.change,
                        e.severity.as_str(),
                        &e.rule_id,
                        &e.category,
                        &e.lang_group,
                        &e.baseline_count.to_string(),
                        &e.current_count.to_string(),
                        &e.delta.to_string(),
                        &e.message,
                    ],
                );
            }
            out
        }
        ReportFormat::Html => {
            let mut html = String::new();
            html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
            html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">\n");
            html.push_str(&format!("<title>Anvarea Diff Report — {}</title>\n", escape_html(&report_id)));
            html.push_str(HTML_STYLES);
            html.push_str("</head>\n<body><div class=\"wrap\">\n<header class=\"hero\"><div>");
            html.push_str("<div class=\"eyebrow\">ANVAREA SCAN DIFF</div>");
            html.push_str(&format!(
                "<h1>{} &rarr; {}</h1>",
                escape_html(&baseline.meta.target),
                escape_html(&current.meta.target)
            ));
            html.push_str(&format!(
                "<div class=\"meta-row\"><span class=\"pill\">Report: {}</span><span class=\"pill\">+{} new</span><span class=\"pill\">-{} resolved</span><span class=\"pill\">&uarr;{} increased</span></div>",
                escape_html(&report_id), new_count, resolved_count, increased_count
            ));
            html.push_str(&format!(
                "</div><div class=\"score-box\"><div class=\"score-num\">{score}</div><div class=\"score-sub\">Grade <strong>{}</strong></div></div></header>\n",
                escape_html(&grade)
            ));
            html.push_str("<section class=\"panel\"><h2>Changes</h2><div class=\"table-wrap\"><table><thead><tr><th>Change</th><th>Severity</th><th>Rule</th><th>Base</th><th>Current</th><th>Delta</th><th>Message</th></tr></thead><tbody>\n");
            for e in &entries {
                html.push_str(&format!(
                    "<tr><td><code>{}</code></td><td><span class=\"badge sev-{}\">{}</span></td><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:+}</td><td>{}</td></tr>\n",
                    escape_html(&e.change.to_ascii_uppercase()),
                    escape_html(e.severity.as_str()),
                    escape_html(&e.severity.as_str().to_ascii_uppercase()),
                    escape_html(&e.rule_id),
                    e.baseline_count,
                    e.current_count,
                    e.delta,
                    escape_html(&e.message)
                ));
            }
            html.push_str("</tbody></table></div></section></div></body></html>\n");
            html
        }
    };

    let final_content = match wm_opt.as_deref() {
        Some(wm) => embed_watermark(&canonical, wm, format.as_str()),
        None => canonical,
    };
    let sha256_seal = sha256_hex(final_content.as_bytes());

    GeneratedReport {
        report_id,
        framework: "diff".to_string(),
        format: format.as_str().to_string(),
        content: final_content,
        sha256_seal,
        watermark_id: wm_opt,
        score,
        grade,
        findings_count: entries.len(),
        controls_total: new_count + resolved_count + increased_count + decreased_count + unchanged_count,
        controls_passing: resolved_count + decreased_count + unchanged_count,
        controls_warning: increased_count,
        controls_failing: new_crit_high,
        generated_at_epoch_s: generated_at,
    }
}

pub fn verify_report_integrity(
    content: &str,
    expected_sha256: Option<&str>,
    expected_watermark: Option<&str>,
) -> Value {
    let actual_sha256 = sha256_hex(content.as_bytes());
    let sha256_match = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|exp| ct_eq_hex_lower(&actual_sha256, exp));

    let extracted_wm = extract_watermark(content);
    let watermark_match = expected_watermark
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|exp| verify_watermark(content, exp));

    let integrity_ok = sha256_match != Some(false) && watermark_match != Some(false);

    json!({
        "integrity_ok": integrity_ok,
        "actual_sha256": actual_sha256,
        "expected_sha256": expected_sha256.map(str::trim).filter(|s| !s.is_empty()),
        "sha256_match": sha256_match,
        "extracted_watermark": extracted_wm,
        "expected_watermark": expected_watermark.map(str::trim).filter(|s| !s.is_empty()),
        "watermark_present": extracted_wm.is_some(),
        "watermark_match": watermark_match,
        "content_bytes": content.len(),
        "checked_at_epoch_s": now_epoch_s()
    })
}

pub fn build_support_bundle(
    enterprise_cfg_path: Option<&Path>,
    server_url: Option<&str>,
    extra_notes: Option<&str>,
) -> Value {
    let ts = now_epoch_s();
    let telemetry = collect_telemetry(false);
    let core_built = build_rules(&BuildOptions {
        category: None,
        tier: crate::model::TierFilter::Core,
        custom_rules_path: None,
    });

    let mut diagnostic_checks = Vec::new();
    diagnostic_checks.push(json!({
        "name": "binary_sha256",
        "status": if telemetry.binary_sha256.len() == 64 { "ok" } else { "warn" },
        "detail": if telemetry.binary_sha256.len() == 64 {
            "Executable SHA-256 measured cleanly"
        } else {
            "Could not compute full 64-hex binary SHA-256"
        }
    }));
    diagnostic_checks.push(json!({
        "name": "anti_re_telemetry",
        "status": if telemetry.integrity_ok { "ok" } else { "warn" },
        "detail": format!(
            "debugger_detected={}, preload_detected={}, timing_anomaly={}, findings={}",
            telemetry.debugger_detected,
            telemetry.preload_detected,
            telemetry.timing_anomaly,
            telemetry.findings.len()
        )
    }));
    diagnostic_checks.push(json!({
        "name": "rule_engine_core_load",
        "status": if core_built.rules.len() >= Category::ALL.len() * crate::model::CORE_PER_CATEGORY { "ok" } else { "warn" },
        "detail": format!("Loaded {} core rules across {} categories", core_built.rules.len(), Category::ALL.len())
    }));

    let mut effective_server_url = server_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let enterprise_config_json = match enterprise_cfg_path {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                Ok(val) => {
                    if effective_server_url.is_none() {
                        effective_server_url = val
                            .get("server_url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                    let mut sanitized = sanitize_json_secrets(&val);
                    if let Some(obj) = sanitized.as_object_mut() {
                        obj.insert("configured".to_string(), json!(true));
                        obj.insert(
                            "config_path".to_string(),
                            json!(path.display().to_string()),
                        );
                    }
                    // Also validate typed ClientConfig compatibility
                    let typed_ok = ClientConfig::load(path).is_ok();
                    diagnostic_checks.push(json!({
                        "name": "enterprise_config",
                        "status": if typed_ok { "ok" } else { "warn" },
                        "detail": if typed_ok {
                            "Enterprise config loaded and secrets redacted"
                        } else {
                            "Config JSON parsed but missing ClientConfig fields; secrets redacted"
                        }
                    }));
                    sanitized
                }
                Err(_) => {
                    diagnostic_checks.push(json!({
                        "name": "enterprise_config",
                        "status": "error",
                        "detail": "Enterprise config file exists but is not valid JSON"
                    }));
                    json!({
                        "configured": false,
                        "config_path": path.display().to_string(),
                        "error": "invalid_json"
                    })
                }
            },
            Err(e) => {
                diagnostic_checks.push(json!({
                    "name": "enterprise_config",
                    "status": "warn",
                    "detail": format!("Enterprise config unreadable: {e}")
                }));
                json!({
                    "configured": false,
                    "config_path": path.display().to_string(),
                    "error": e.to_string()
                })
            }
        },
        None => {
            diagnostic_checks.push(json!({
                "name": "enterprise_config",
                "status": "info",
                "detail": "No enterprise config path provided"
            }));
            json!({ "configured": false })
        }
    };

    let reachability = match effective_server_url.as_deref() {
        Some(url) => {
            let safe_url = sanitize_url(url);
            let probe = probe_server_health(url);
            diagnostic_checks.push(json!({
                "name": "server_reachability",
                "status": if probe["reachable"].as_bool() == Some(true) { "ok" } else { "warn" },
                "detail": format!("{} -> {}", safe_url, probe["status"].as_str().unwrap_or("unreachable"))
            }));
            let mut p = probe;
            if let Some(obj) = p.as_object_mut() {
                obj.insert("server_url".to_string(), json!(safe_url));
            }
            p
        }
        None => json!({ "checked": false, "reachable": false }),
    };

    let sanitized_notes = extra_notes.map(redact_freeform_secrets);
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let categories: Vec<&str> = Category::ALL.iter().map(|c| c.as_str()).collect();
    let bundle_id = make_report_id("sup", env!("CARGO_PKG_VERSION"), ts);

    let mut bundle = json!({
        "schema": "anvarea.support-bundle/v1",
        "bundle_id": bundle_id,
        "generated_at_epoch_s": ts,
        "package": {
            "name": "anvarea",
            "version": env!("CARGO_PKG_VERSION"),
            "edition": "2021"
        },
        "platform": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "family": std::env::consts::FAMILY,
            "cpu_count": cpu_count
        },
        "rules": {
            "categories": categories,
            "category_count": Category::ALL.len(),
            "language_groups": LangGroup::ALL_GROUPS.len(),
            "core_rules_loaded": core_built.rules.len(),
            "core_per_category": crate::model::CORE_PER_CATEGORY,
            "target_per_category": crate::model::TARGET_PER_CATEGORY,
            "target_total_rules": crate::model::TARGET_PER_CATEGORY * Category::ALL.len()
        },
        "telemetry": telemetry,
        "enterprise_config": enterprise_config_json,
        "server_reachability": reachability,
        "diagnostic_checks": diagnostic_checks,
        "notes": sanitized_notes,
        "redaction_notice": "All API keys, admin keys, tokens, passwords, private seeds, and URL credentials are strictly redacted."
    });

    let serialized = serde_json::to_string(&bundle).unwrap_or_default();
    let bundle_sha256 = sha256_hex(serialized.as_bytes());
    if let Some(obj) = bundle.as_object_mut() {
        obj.insert("bundle_sha256".to_string(), json!(bundle_sha256));
    }
    bundle
}

pub fn format_support_bundle_markdown(bundle: &Value) -> String {
    let mut out = String::new();
    let id = bundle["bundle_id"].as_str().unwrap_or("unknown");
    let ver = bundle["package"]["version"].as_str().unwrap_or("unknown");
    let ts = bundle["generated_at_epoch_s"].as_u64().unwrap_or(0);
    let sha = bundle["bundle_sha256"].as_str().unwrap_or("n/a");

    out.push_str("# Anvarea Enterprise Support Bundle\n\n");
    out.push_str(&format!(
        "- **Bundle ID**: `{id}`\n\
         - **Version**: `anvarea v{ver}`\n\
         - **Generated At (Epoch)**: `{ts}`\n\
         - **Bundle SHA-256**: `{sha}`\n\
         - **Platform**: `{os}/{arch}` ({cpus} CPUs)\n\
         - **Rules**: {core} core loaded / {total} target across {cats} categories & {langs} language groups\n\n",
        os = bundle["platform"]["os"].as_str().unwrap_or("?"),
        arch = bundle["platform"]["arch"].as_str().unwrap_or("?"),
        cpus = bundle["platform"]["cpu_count"].as_u64().unwrap_or(0),
        core = bundle["rules"]["core_rules_loaded"].as_u64().unwrap_or(0),
        total = bundle["rules"]["target_total_rules"].as_u64().unwrap_or(0),
        cats = bundle["rules"]["category_count"].as_u64().unwrap_or(0),
        langs = bundle["rules"]["language_groups"].as_u64().unwrap_or(0),
    ));

    out.push_str("> **Privacy & Security**: All API keys, admin keys, tokens, passwords, private seeds, and URL credentials are strictly redacted.\n\n");

    out.push_str("## Anti-RE & Integrity Telemetry\n\n");
    let tel = &bundle["telemetry"];
    out.push_str(&format!(
        "- **Integrity OK**: `{}`\n\
         - **Binary SHA-256**: `{}`\n\
         - **Rule Merkle Root**: `{}`\n\
         - **Debugger Detected**: `{}` (TracerPid: `{}`)\n\
         - **Preload Hook Detected**: `{}`\n\
         - **Timing Anomaly**: `{}`\n\n",
        tel["integrity_ok"].as_bool().unwrap_or(false),
        tel["binary_sha256"].as_str().unwrap_or("n/a"),
        tel["rule_merkle_root"].as_str().unwrap_or("n/a"),
        tel["debugger_detected"].as_bool().unwrap_or(false),
        tel["tracer_pid"].as_u64().unwrap_or(0),
        tel["preload_detected"].as_bool().unwrap_or(false),
        tel["timing_anomaly"].as_bool().unwrap_or(false),
    ));

    out.push_str("## Diagnostic Checks\n\n");
    out.push_str("| Check | Status | Detail |\n| --- | --- | --- |\n");
    if let Some(checks) = bundle["diagnostic_checks"].as_array() {
        for c in checks {
            out.push_str(&format!(
                "| `{}` | `{}` | {} |\n",
                escape_md_cell(c["name"].as_str().unwrap_or("-")),
                escape_md_cell(&c["status"].as_str().unwrap_or("-").to_ascii_uppercase()),
                escape_md_cell(c["detail"].as_str().unwrap_or("-")),
            ));
        }
    }

    out.push_str("\n## Sanitized Enterprise Configuration\n\n```json\n");
    out.push_str(
        &serde_json::to_string_pretty(&bundle["enterprise_config"])
            .unwrap_or_else(|_| "{}".to_string()),
    );
    out.push_str("\n```\n");

    out.push_str("\n## Server Reachability\n\n```json\n");
    out.push_str(
        &serde_json::to_string_pretty(&bundle["server_reachability"])
            .unwrap_or_else(|_| "{}".to_string()),
    );
    out.push_str("\n```\n");

    if let Some(notes) = bundle["notes"].as_str() {
        out.push_str(&format!("\n## Operator Notes (Redacted)\n\n{notes}\n"));
    }

    out
}

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn csv_cell(s: &str) -> String {
    let first_non_ws = s.chars().find(|c| !c.is_ascii_whitespace() || *c == '\t' || *c == '\r');
    let starts_dangerous = matches!(
        s.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) || matches!(first_non_ws, Some('=' | '+' | '-' | '@' | '\t' | '\r'));

    let neutralized = if starts_dangerous {
        format!("'{s}")
    } else {
        s.to_string()
    };

    if neutralized.contains(',')
        || neutralized.contains('"')
        || neutralized.contains('\n')
        || neutralized.contains('\r')
        || starts_dangerous
    {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

fn push_csv_row(out: &mut String, fields: &[&str]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&csv_cell(field));
    }
    out.push('\n');
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|")
        .replace('\r', " ")
        .replace('\n', " ")
}

fn ct_eq_hex_lower(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    std::hint::black_box(diff) == 0
}

fn is_secret_key_name(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    if k == "server_public_key_hex" || k == "public_key_hex" || k == "public_key" || k == "pubkey"
    {
        return false;
    }
    k.contains("api_key")
        || k.contains("apikey")
        || k.contains("admin_key")
        || k.contains("adminkey")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("private_key")
        || k.contains("privatekey")
        || k == "seed"
        || k.ends_with("_seed")
        || k.contains("seed_hex")
        || k.contains("authorization")
        || k.contains("credential")
        || k.contains("bearer")
}

pub fn sanitize_json_secrets(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_secret_key_name(k) {
                    out.insert(k.clone(), json!("[REDACTED]"));
                } else if k.eq_ignore_ascii_case("server_url") || k.eq_ignore_ascii_case("url") {
                    if let Some(s) = v.as_str() {
                        out.insert(k.clone(), json!(sanitize_url(s)));
                    } else {
                        out.insert(k.clone(), sanitize_json_secrets(v));
                    }
                } else {
                    out.insert(k.clone(), sanitize_json_secrets(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_json_secrets).collect()),
        Value::String(s) => json!(redact_freeform_secrets(s)),
        other => other.clone(),
    }
}

fn sanitize_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some((sc, r)) = trimmed.split_once("://") {
        (format!("{sc}://"), r)
    } else {
        (String::new(), trimmed)
    };
    let without_query = rest.split('?').next().unwrap_or(rest);
    let without_frag = without_query.split('#').next().unwrap_or(without_query);
    if let Some((_userinfo, host_and_path)) = without_frag.split_once('@') {
        format!("{scheme}[REDACTED]@{host_and_path}")
    } else {
        format!("{scheme}{without_frag}")
    }
}

fn redact_freeform_secrets(s: &str) -> String {
    let mut out = Vec::new();
    for token in s.split_whitespace() {
        let lower = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .to_ascii_lowercase();
        let redacted = if lower.starts_with("anv_")
            || lower.starts_with("adm_")
            || lower.starts_with("sk-")
            || lower.starts_with("sk_")
            || lower.starts_with("ghp_")
            || lower.starts_with("akia")
            || lower.starts_with("eyj")
        {
            "[REDACTED]".to_string()
        } else if let Some((k, _v)) = token.split_once('=') {
            if is_secret_key_name(k.trim_matches(|c: char| !c.is_alphanumeric() && c != '_')) {
                format!("{k}=[REDACTED]")
            } else {
                token.to_string()
            }
        } else {
            token.to_string()
        };
        out.push(redacted);
    }
    let joined = out.join(" ");
    // Handle "Bearer <token>" sequences
    let mut final_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    for tok in joined.split_whitespace() {
        if redact_next {
            final_tokens.push("[REDACTED]".to_string());
            redact_next = false;
        } else if tok.eq_ignore_ascii_case("bearer") {
            final_tokens.push(tok.to_string());
            redact_next = true;
        } else {
            final_tokens.push(tok.to_string());
        }
    }
    final_tokens.join(" ")
}

fn probe_server_health(raw_url: &str) -> Value {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return json!({
            "checked": false,
            "reachable": false,
            "status": "https_probe_skipped_no_tls_client",
            "note": "Use anvarea enterprise status or EnterpriseClient for HTTPS endpoints"
        });
    } else {
        return json!({
            "checked": false,
            "reachable": false,
            "status": "invalid_scheme"
        });
    };

    let authority = rest.split('/').next().unwrap_or(rest);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let addr_str = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return json!({ "checked": true, "reachable": false, "status": "dns_failed" });
    };
    let Some(sock) = addrs.next() else {
        return json!({ "checked": true, "reachable": false, "status": "no_address" });
    };
    let timeout = Duration::from_secs(2);
    let mut stream = match TcpStream::connect_timeout(&sock, timeout) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "checked": true,
                "reachable": false,
                "status": "connect_failed",
                "error": e.to_string()
            });
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET /health HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nUser-Agent: anvarea-support-bundle\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return json!({ "checked": true, "reachable": false, "status": "write_failed" });
    }
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).unwrap_or(0);
    if n == 0 {
        return json!({ "checked": true, "reachable": false, "status": "empty_response" });
    }
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp.lines().next().unwrap_or("").to_string();
    let reachable = status_line.contains(" 200 ");
    json!({
        "checked": true,
        "reachable": reachable,
        "status": status_line
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MatchSample, ScanMeta, Tier};
    use std::collections::BTreeMap;

    fn sample_audit() -> SecurityAuditReport {
        let mut severity_summary = BTreeMap::new();
        severity_summary.insert("critical".to_string(), 1);
        severity_summary.insert("high".to_string(), 2);
        severity_summary.insert("medium".to_string(), 1);
        severity_summary.insert("low".to_string(), 1);
        severity_summary.insert("info".to_string(), 0);

        let mut owasp_breakdown = BTreeMap::new();
        owasp_breakdown.insert("A03:2021-Injection".to_string(), 2);
        owasp_breakdown.insert("A07:2021-Identification and Authentication Failures".to_string(), 1);
        owasp_breakdown.insert("A02:2021-Cryptographic Failures".to_string(), 1);

        SecurityAuditReport {
            target: "/repo/<script>alert(1)</script>".to_string(),
            score: 54,
            grade: "D".to_string(),
            risk_level: "High".to_string(),
            elapsed_ms: 42,
            scanned_files: 12,
            peak_rss_mb: Some(18),
            severity_summary,
            owasp_breakdown,
            cwe_breakdown: vec![
                CweBreakdownEntry {
                    cwe: "CWE-78".to_string(),
                    owasp: "A03:2021-Injection".to_string(),
                    title: "OS Command Injection".to_string(),
                    severity: Severity::High,
                    rule_count: 1,
                    total_matches: 2,
                    remediation: "Use execFile without shell.".to_string(),
                },
                CweBreakdownEntry {
                    cwe: "CWE-798".to_string(),
                    owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                    title: "Hardcoded Credentials / Secrets".to_string(),
                    severity: Severity::Critical,
                    rule_count: 1,
                    total_matches: 1,
                    remediation: "Rotate secret immediately.".to_string(),
                },
                CweBreakdownEntry {
                    cwe: "CWE-327".to_string(),
                    owasp: "A02:2021-Cryptographic Failures".to_string(),
                    title: "Weak Cryptographic Algorithm".to_string(),
                    severity: Severity::Medium,
                    rule_count: 1,
                    total_matches: 1,
                    remediation: "Switch to SHA-256.".to_string(),
                },
            ],
            posture_findings: vec![SecurityPostureFinding {
                id: "POSTURE-001".to_string(),
                cwe: "CWE-798".to_string(),
                owasp: "A07:2021-Identification and Authentication Failures".to_string(),
                severity: Severity::Critical,
                area: "secrets-exposure".to_string(),
                title: "=CMD|'/C calc'!A0 <img src=x onerror=alert(1)>".to_string(),
                remediation: "Remove .env and rotate key.".to_string(),
                file: "+evil.env".to_string(),
                line: Some(1),
                evidence: "@SUM(1+1) <script>evil()</script>".to_string(),
            }],
            code_findings: vec![TriggeredRule {
                id: "SEC-CORE-001".to_string(),
                category: Category::SecuritySecrets,
                tier: Tier::Core,
                severity: Severity::High,
                lang_group: LangGroup::Python,
                pattern: "shell=True".to_string(),
                case_insensitive: false,
                message: "-dangerous <b>msg</b>".to_string(),
                count: 2,
                samples: vec![MatchSample {
                    file: "app.py".to_string(),
                    line: 10,
                    snippet: "subprocess.run(x, shell=True) <svg onload=alert(2)>".to_string(),
                }],
            }],
            security_suppressions: vec![TriggeredRule {
                id: "SUP-CORE-010".to_string(),
                category: Category::SuppressionsAllows,
                tier: Tier::Core,
                severity: Severity::Low,
                lang_group: LangGroup::Python,
                pattern: "nosec".to_string(),
                case_insensitive: true,
                message: "Security scanner suppression (# nosec)".to_string(),
                count: 1,
                samples: vec![MatchSample {
                    file: "app.py".to_string(),
                    line: 11,
                    snippet: "# nosec".to_string(),
                }],
            }],
            recommendations: vec![
                "Rotate secrets immediately <script>x</script>".to_string(),
                "Disable shell=True".to_string(),
            ],
        }
    }

    #[test]
    fn all_frameworks_and_formats_generate_valid_sealed_reports() {
        let audit = sample_audit();
        for fw in ComplianceFramework::ALL {
            assert_eq!(ComplianceFramework::from_str(fw.as_str()), Some(fw));
            for fmt in ReportFormat::ALL {
                assert_eq!(ReportFormat::from_str(fmt.as_str()), Some(fmt));
                let opts = ReportOptions {
                    framework: fw,
                    format: fmt,
                    organization: Some("Acme <Corp>".to_string()),
                    watermark_id: Some("wm-acme-001".to_string()),
                    receipt_id: Some("rcpt-99".to_string()),
                    include_remediation: true,
                    max_findings: 50,
                };
                let rep = generate_compliance_report(&audit, &opts);
                assert_eq!(rep.framework, fw.as_str());
                assert_eq!(rep.format, fmt.as_str());
                assert_eq!(rep.watermark_id.as_deref(), Some("wm-acme-001"));
                assert_eq!(rep.sha256_seal.len(), 64);
                assert!(rep.controls_total >= 5);
                assert_eq!(
                    rep.controls_total,
                    rep.controls_passing + rep.controls_warning + rep.controls_failing
                );
                assert!(rep.controls_failing > 0);

                // JSON and SARIF must remain strictly valid JSON even with watermark embedded.
                if matches!(fmt, ReportFormat::Json | ReportFormat::Sarif) {
                    let parsed: Value =
                        serde_json::from_str(&rep.content).expect("valid JSON/SARIF output");
                    if fmt == ReportFormat::Sarif {
                        assert_eq!(parsed["version"], "2.1.0");
                        assert!(parsed["runs"][0]["results"].is_array());
                    }
                }

                // Seal + watermark verification must pass cleanly.
                let verify = verify_report_integrity(
                    &rep.content,
                    Some(&rep.sha256_seal),
                    Some("wm-acme-001"),
                );
                assert_eq!(verify["integrity_ok"], true, "fw={fw:?} fmt={fmt:?}");
                assert_eq!(verify["sha256_match"], true, "fw={fw:?} fmt={fmt:?}");
                assert_eq!(verify["watermark_match"], true, "fw={fw:?} fmt={fmt:?}");

                // Mutated content must fail seal check.
                let tampered = format!("{} ", rep.content);
                let bad = verify_report_integrity(
                    &tampered,
                    Some(&rep.sha256_seal),
                    Some("wm-acme-001"),
                );
                assert_eq!(bad["integrity_ok"], false);
                assert_eq!(bad["sha256_match"], false);
            }
        }
    }

    #[test]
    fn html_report_escapes_all_xss_payloads() {
        let audit = sample_audit();
        let rep = generate_compliance_report(
            &audit,
            &ReportOptions {
                framework: ComplianceFramework::Executive,
                format: ReportFormat::Html,
                organization: Some("<script>alert('org')</script>".to_string()),
                watermark_id: Some("wm-<bad>".to_string()),
                receipt_id: Some("rcpt-\"quoted\"".to_string()),
                include_remediation: true,
                max_findings: 20,
            },
        );
        assert!(rep.content.contains("Content-Security-Policy"));
        assert!(!rep.content.contains("<script>alert"));
        assert!(!rep.content.contains("<img src=x onerror="));
        assert!(!rep.content.contains("<svg onload="));
        assert!(!rep.content.contains("<b>msg</b>"));
        assert!(rep.content.contains("&lt;script&gt;alert(&#39;org&#39;)&lt;/script&gt;"));
        assert!(rep.content.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(rep.content.contains("&lt;svg onload=alert(2)&gt;"));
    }

    #[test]
    fn csv_report_neutralizes_formula_injection() {
        let audit = sample_audit();
        let rep = generate_compliance_report(
            &audit,
            &ReportOptions {
                framework: ComplianceFramework::Soc2,
                format: ReportFormat::Csv,
                organization: Some("Acme".to_string()),
                watermark_id: None,
                receipt_id: None,
                include_remediation: true,
                max_findings: 20,
            },
        );
        assert!(rep.content.contains("\"'=CMD|"));
        assert!(rep.content.contains("\"'+evil.env:1\""));
        assert!(rep.content.contains("\"'@SUM(1+1)"));
        assert!(rep.content.contains("\"'-dangerous"));
        assert_eq!(csv_cell("  =1+1"), "\"'  =1+1\"");
        assert_eq!(csv_cell("safe_value"), "safe_value");
    }

    #[test]
    fn diff_report_computes_regressions_and_resolutions() {
        let mk = |target: &str, rules: Vec<TriggeredRule>| ScanReport {
            meta: ScanMeta {
                target: target.to_string(),
                total_rules: 100,
                scanned_files: 5,
                skipped_large_files: 0,
                candidate_rule_checks: 10,
                regex_executions: 5,
                elapsed_ms: 3,
                peak_rss_mb: Some(12),
            },
            category_stats: BTreeMap::new(),
            severity_counts: BTreeMap::new(),
            lang_file_counts: BTreeMap::new(),
            lang_match_counts: BTreeMap::new(),
            triggered_rules_count: rules.len(),
            total_matches: rules.iter().map(|r| r.count).sum(),
            triggered_rules: rules,
        };
        let rule = |id: &str, sev: Severity, count: usize| TriggeredRule {
            id: id.to_string(),
            category: Category::SecuritySecrets,
            tier: Tier::Core,
            severity: sev,
            lang_group: LangGroup::Rust,
            pattern: "p".to_string(),
            case_insensitive: false,
            message: format!("msg {id}"),
            count,
            samples: Vec::new(),
        };
        let base = mk("base", vec![rule("R1", Severity::High, 2), rule("R2", Severity::Low, 1)]);
        let curr = mk("curr", vec![rule("R1", Severity::High, 4), rule("R3", Severity::Critical, 1)]);

        let diff = generate_diff_report(&base, &curr, ReportFormat::Json, Some("wm-diff"));
        let v: Value = serde_json::from_str(&diff.content).expect("diff json");
        assert_eq!(v["summary"]["new_rules"], 1);
        assert_eq!(v["summary"]["resolved_rules"], 1);
        assert_eq!(v["summary"]["increased_rules"], 1);
        assert!(diff.score < 100);
        let check = verify_report_integrity(&diff.content, Some(&diff.sha256_seal), Some("wm-diff"));
        assert_eq!(check["integrity_ok"], true);
    }

    #[test]
    fn support_bundle_strictly_redacts_secrets() {
        let dir = std::env::temp_dir().join(format!("anvarea-sb-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("enterprise.json");
        let secret_key = "anv_live_super_secret_token_value_12345";
        let admin_secret = "adm_very_secret_98765";
        let cfg = json!({
            "server_url": "http://user:hunter2@127.0.0.1:9?api_key=leakme",
            "server_public_key_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "api_key": secret_key,
            "admin_key": admin_secret,
            "nested": { "password": "topsecretpassword", "seed_hex": "deadbeef", "note": "used adm_note_leak_999" },
            "license_id": "lic-123",
            "tenant_id": "ten-456",
            "strict_anti_re": false
        });
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let bundle = build_support_bundle(
            Some(&cfg_path),
            None,
            Some("Authorization: Bearer super_bearer_secret and token=abc12345 and anv_key_xyz and adm_freeform_leak_555"),
        );
        let raw = serde_json::to_string(&bundle).unwrap();
        let md = format_support_bundle_markdown(&bundle);

        let _ = std::fs::remove_dir_all(&dir);

        for secret in [
            secret_key,
            admin_secret,
            "hunter2",
            "leakme",
            "topsecretpassword",
            "deadbeef",
            "super_bearer_secret",
            "abc12345",
            "anv_key_xyz",
            "adm_note_leak_999",
            "adm_freeform_leak_555",
        ] {
            assert!(!raw.contains(secret), "bundle leaked secret: {secret}");
            assert!(!md.contains(secret), "markdown bundle leaked secret: {secret}");
        }
        assert!(raw.contains("[REDACTED]"));
        assert!(raw.contains("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"));
        assert!(md.contains("# Anvarea Enterprise Support Bundle"));
        assert!(bundle["bundle_sha256"].as_str().map(str::len) == Some(64));
    }
}
