use crate::anti_re::{
    collect_telemetry, embed_watermark, extract_watermark, now_epoch_s, verify_watermark,
};
use crate::crypto::{ct_eq, ed25519_verify, hex_decode, hex_encode, sha256_hex, Ed25519Keypair};
use crate::enterprise::client::ClientConfig;
use crate::model::{Category, LangGroup, ScanReport, Severity, TriggeredRule};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::{CweBreakdownEntry, SecurityAuditReport, SecurityPostureFinding};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceFramework {
    Soc2,
    Iso27001,
    PciDss,
    Hipaa,
    Nist,
    Gdpr,
    Dora,
    EuCra,
    FedRamp,
    OwaspAsvs,
    Executive,
}

impl ComplianceFramework {
    pub const ALL: [ComplianceFramework; 11] = [
        ComplianceFramework::Soc2,
        ComplianceFramework::Iso27001,
        ComplianceFramework::PciDss,
        ComplianceFramework::Hipaa,
        ComplianceFramework::Nist,
        ComplianceFramework::Gdpr,
        ComplianceFramework::Dora,
        ComplianceFramework::EuCra,
        ComplianceFramework::FedRamp,
        ComplianceFramework::OwaspAsvs,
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
            "gdpr" | "eu-gdpr" | "eu_gdpr" => Some(Self::Gdpr),
            "dora" | "eu-dora" | "eu_dora" => Some(Self::Dora),
            "eu-cra" | "eucra" | "eu_cra" | "cra" => Some(Self::EuCra),
            "fedramp" | "fed-ramp" | "fed_ramp" => Some(Self::FedRamp),
            "owasp-asvs" | "owasp_asvs" | "asvs" => Some(Self::OwaspAsvs),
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
            Self::Gdpr => "gdpr",
            Self::Dora => "dora",
            Self::EuCra => "eu-cra",
            Self::FedRamp => "fedramp",
            Self::OwaspAsvs => "owasp-asvs",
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
            Self::Gdpr => "EU GDPR",
            Self::Dora => "EU DORA",
            Self::EuCra => "EU Cyber Resilience Act",
            Self::FedRamp => "FedRAMP Rev. 5",
            Self::OwaspAsvs => "OWASP ASVS v4.0/5.0",
            Self::Executive => "Executive Risk Scorecard",
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Self::Soc2 => "AICPA Trust Services Criteria mapping across CC6.1, CC6.6, CC6.7, CC7.1, CC7.2, and CC8.1.",
            Self::Iso27001 => "ISO/IEC 27001:2022 Annex A secure development, cryptography, configuration, and transfer controls.",
            Self::PciDss => "PCI-DSS v4.0 requirements covering stored data protection, TLS, secure SDLC, web defense, and testing.",
            Self::Hipaa => "HIPAA Security Rule technical safeguards (§164.312) for access, encryption, audit, integrity, and transmission.",
            Self::Nist => "NIST SSDF (SP 800-218 PO/PS/PW/RV tasks) and SP 800-53 Rev. 5 controls spanning SA-11, SI-2, SC-12, SC-13, AC-3, and AU-6.",
            Self::Gdpr => "EU GDPR Articles 25, 32, and 33 mapping covering data protection by design, encryption, access, testing, and breach readiness.",
            Self::Dora => "EU Digital Operational Resilience Act (DORA) mapping across ICT risk, protection, anomaly detection, resilience testing, and third-party risk.",
            Self::EuCra => "EU Cyber Resilience Act (CRA) Annex I mapping for secure-by-default design, vulnerability handling, cryptography, integrity, and SBOM readiness.",
            Self::FedRamp => "FedRAMP Rev. 5 Moderate/High baseline overlay covering AC-3/AC-6, CM-6/CM-7, RA-5/SI-2, SA-11, SC-8/SC-12/SC-13, and SI-10.",
            Self::OwaspAsvs => "OWASP Application Security Verification Standard mapping across V1/V4 access, V2/V3 auth, V5 validation, V6 crypto, V9 TLS, and V10/V14 build integrity.",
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportAttestation {
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub repo_uri: Option<String>,
    #[serde(default)]
    pub auditor: Option<String>,
    #[serde(default)]
    pub scope_note: Option<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default)]
    pub custom_rules_sha256: Option<String>,
    #[serde(default)]
    pub binary_sha256: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub not_applicable_controls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedReport {
    pub report_id: String,
    pub framework: String,
    pub format: String,
    pub content: String,
    pub sha256_seal: String,
    pub watermark_id: Option<String>,
    #[serde(default)]
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub signer_pubkey_hex: Option<String>,
    #[serde(default)]
    pub attestation: Option<ReportAttestation>,
    pub score: u8,
    pub grade: String,
    pub findings_count: usize,
    pub controls_total: usize,
    pub controls_passing: usize,
    pub controls_warning: usize,
    pub controls_failing: usize,
    #[serde(default)]
    pub controls_not_applicable: usize,
    #[serde(default)]
    pub controls_not_tested: usize,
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
    ssdf_tasks: &'static [&'static str],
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
    #[serde(default)]
    ssdf_tasks: Vec<String>,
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
        ComplianceFramework::Gdpr => &GDPR_CONTROLS,
        ComplianceFramework::Dora => &DORA_CONTROLS,
        ComplianceFramework::EuCra => &EU_CRA_CONTROLS,
        ComplianceFramework::FedRamp => &FEDRAMP_CONTROLS,
        ComplianceFramework::OwaspAsvs => &OWASP_ASVS_CONTROLS,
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
        ssdf_tasks: &["PO.1", "PS.1"],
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
        ssdf_tasks: &["PW.5", "PW.8"],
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
        ssdf_tasks: &["PW.1", "PW.6"],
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
        ssdf_tasks: &["PO.3", "RV.1"],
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
        ssdf_tasks: &["PW.7", "RV.2"],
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
        ssdf_tasks: &["PS.3", "PW.4"],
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
        ssdf_tasks: &["PO.3", "PW.7"],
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
        ssdf_tasks: &["PW.5", "PW.8"],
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
        ssdf_tasks: &["PS.1", "PW.1"],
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
        ssdf_tasks: &["PW.9"],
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
        ssdf_tasks: &["PW.4", "PS.3"],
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
        ssdf_tasks: &["PS.1", "PW.6"],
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
        ssdf_tasks: &["PS.1", "PW.1"],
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
        ssdf_tasks: &["PW.6"],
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
        ssdf_tasks: &["PW.5", "PW.8"],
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
        ssdf_tasks: &["PW.4", "RV.1"],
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
        ssdf_tasks: &["PW.5", "PW.9"],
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
        ssdf_tasks: &["PS.1", "PO.1"],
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
        ssdf_tasks: &["PW.7", "RV.1"],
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
        ssdf_tasks: &["PO.1", "PS.1"],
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
        ssdf_tasks: &["PW.1", "PS.1"],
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
        ssdf_tasks: &["PO.3", "RV.1"],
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
        ssdf_tasks: &["PS.3", "PW.4", "PW.5"],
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
        ssdf_tasks: &["PW.6", "PW.9"],
        match_suppressions: false,
        remediation: "Mandate HTTPS/WSS with strict TLS verification and disallow cleartext traffic.",
    },
];

const NIST_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "SA-11",
        domain: "System & Services Acquisition",
        title: "Developer Testing and Evaluation (SSDF PW.7 / PW.8)",
        description: "Require static analysis, injection testing, and review of suppressed security warnings.",
        cwes: &["CWE-693", "CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-1321"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.7.1", "PW.7.2", "PW.8.1", "PW.8.2"],
        match_suppressions: true,
        remediation: "Resolve injection findings and eliminate unjustified static-analysis suppressions.",
    },
    ControlSpec {
        id: "SI-2",
        domain: "System & Information Integrity",
        title: "Flaw Remediation (SSDF PW.4 / RV.1 / RV.2)",
        description: "Identify, prioritize, and remediate software, dependency, and integrity flaws promptly.",
        cwes: &["CWE-1104", "CWE-489", "CWE-829", "CWE-494", "CWE-502", "CWE-119"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain"],
        ssdf_tasks: &["PW.4.1", "PW.4.4", "RV.1.2", "RV.2.1"],
        match_suppressions: false,
        remediation: "Pin dependencies to immutable digests, fix deserialization flaws, and disable debug builds.",
    },
    ControlSpec {
        id: "SC-12",
        domain: "System & Communications Protection",
        title: "Cryptographic Key Management (SSDF PS.1)",
        description: "Establish and manage cryptographic keys and credentials securely outside source control.",
        cwes: &["CWE-798", "CWE-295"],
        owasp_prefixes: &["A07:2021"],
        posture_areas: &["secrets-exposure"],
        ssdf_tasks: &["PS.1.1", "PO.5.2"],
        match_suppressions: false,
        remediation: "Rotate leaked keys, untrack .env/key files, and enforce strict certificate validation.",
    },
    ControlSpec {
        id: "SC-13",
        domain: "System & Communications Protection",
        title: "Cryptographic Protection (SSDF PW.1 / PW.6)",
        description: "Use validated modern cryptography for confidentiality and transport integrity.",
        cwes: &["CWE-327", "CWE-319"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.1.1", "PW.6.1", "PW.6.2"],
        match_suppressions: false,
        remediation: "Replace weak hashes/ciphers and eliminate plaintext HTTP/WS transport.",
    },
    ControlSpec {
        id: "AC-3",
        domain: "Access Control",
        title: "Access Enforcement (SSDF PW.9)",
        description: "Enforce approved authorizations, least-privilege containers, and sandbox isolation.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942"],
        owasp_prefixes: &["A01:2021", "A05:2021"],
        posture_areas: &["container"],
        ssdf_tasks: &["PW.9.1", "PW.9.2"],
        match_suppressions: false,
        remediation: "Run containers as non-root, narrow CORS/sandbox policies, and drop excessive permissions.",
    },
    ControlSpec {
        id: "AU-6",
        domain: "Audit & Accountability",
        title: "Audit Record Review & Reporting (SSDF PO.3 / PS.3)",
        description: "Review CI/CD workflows, security disclosure policy, and information exposure findings.",
        cwes: &["CWE-693", "CWE-200"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd", "governance"],
        ssdf_tasks: &["PO.3.2", "PS.3.1", "RV.3.1"],
        match_suppressions: false,
        remediation: "Harden workflow permissions, publish SECURITY.md, and triage exposure warnings.",
    },
];

const GDPR_CONTROLS: [ControlSpec; 5] = [
    ControlSpec {
        id: "Art. 25",
        domain: "Data Protection by Design & Default",
        title: "Privacy & Security by Design and Default",
        description: "Embed default-secure isolation, least privilege, and hardened configurations into software design.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942", "CWE-489"],
        owasp_prefixes: &["A01:2021", "A05:2021"],
        posture_areas: &["container", "mobile-manifest"],
        ssdf_tasks: &["PW.1", "PW.9"],
        match_suppressions: false,
        remediation: "Eliminate debug flags, tighten CORS/sandbox defaults, and enforce least-privilege runtime settings.",
    },
    ControlSpec {
        id: "Art. 32(1)(a)",
        domain: "Security of Processing",
        title: "Encryption & Pseudonymisation of Personal Data",
        description: "Apply modern encryption at rest and in transit with strict TLS certificate validation.",
        cwes: &["CWE-327", "CWE-319", "CWE-295"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.1", "PW.6"],
        match_suppressions: false,
        remediation: "Retire MD5/SHA-1/RC4/ECB, mandate HTTPS/WSS, and restore certificate validation.",
    },
    ControlSpec {
        id: "Art. 32(1)(b)",
        domain: "Security of Processing",
        title: "Ongoing Confidentiality, Integrity & Resilience",
        description: "Protect credentials, prevent data exposure, and eliminate injection or deserialization flaws.",
        cwes: &["CWE-798", "CWE-200", "CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-1321"],
        owasp_prefixes: &["A03:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        ssdf_tasks: &["PS.1", "PW.5"],
        match_suppressions: false,
        remediation: "Rotate exposed secrets, mask sensitive fields, and remediate injection/deserialization sinks.",
    },
    ControlSpec {
        id: "Art. 32(1)(d)",
        domain: "Security of Processing",
        title: "Regular Testing & Evaluation of Effectiveness",
        description: "Maintain effective automated security testing without bypassed rules or unverified components.",
        cwes: &["CWE-693", "CWE-1104", "CWE-829", "CWE-494"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["ci-cd", "supply-chain"],
        ssdf_tasks: &["PW.4", "PW.7", "PW.8"],
        match_suppressions: true,
        remediation: "Remove unjustified security suppressions, pin dependencies, and enforce CI security gates.",
    },
    ControlSpec {
        id: "Art. 33",
        domain: "Incident & Breach Readiness",
        title: "Security Disclosure & Breach Notification Readiness",
        description: "Maintain vulnerability disclosure channels and audit evidence supporting 72-hour breach assessment.",
        cwes: &["CWE-693", "CWE-200"],
        owasp_prefixes: &[],
        posture_areas: &["governance"],
        ssdf_tasks: &["PO.3", "RV.1"],
        match_suppressions: false,
        remediation: "Publish SECURITY.md disclosure policy and retain sealed audit reports with timestamps.",
    },
];

const DORA_CONTROLS: [ControlSpec; 5] = [
    ControlSpec {
        id: "Art. 6",
        domain: "ICT Risk Management",
        title: "ICT Risk Management Framework & Governance",
        description: "Maintain documented security policies, configuration baselines, and governance visibility.",
        cwes: &["CWE-489", "CWE-200"],
        owasp_prefixes: &["A05:2021"],
        posture_areas: &["governance", "mobile-manifest"],
        ssdf_tasks: &["PO.1", "PO.3"],
        match_suppressions: false,
        remediation: "Maintain SECURITY.md, disable debug settings, and document ICT control baselines.",
    },
    ControlSpec {
        id: "Art. 9",
        domain: "Protection & Prevention",
        title: "Cryptographic, Access & Boundary Protection",
        description: "Protect ICT assets with strong cryptography, strict access controls, and injection defenses.",
        cwes: &["CWE-798", "CWE-327", "CWE-319", "CWE-295", "CWE-250", "CWE-732", "CWE-269", "CWE-79", "CWE-89", "CWE-78", "CWE-94"],
        owasp_prefixes: &["A01:2021", "A02:2021", "A03:2021", "A07:2021"],
        posture_areas: &["secrets-exposure", "container"],
        ssdf_tasks: &["PS.1", "PW.5", "PW.6"],
        match_suppressions: false,
        remediation: "Rotate exposed credentials, harden TLS/crypto, drop root privileges, and eliminate injection sinks.",
    },
    ControlSpec {
        id: "Art. 10",
        domain: "Detection",
        title: "Anomaly Detection & Control Bypass Oversight",
        description: "Detect disabled security checks, unsafe deserialization, and CI/CD tampering signals.",
        cwes: &["CWE-693", "CWE-502"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd"],
        ssdf_tasks: &["PW.7", "RV.2"],
        match_suppressions: true,
        remediation: "Audit every security suppression and restrict CI/CD workflow permissions and script inputs.",
    },
    ControlSpec {
        id: "Art. 24-25",
        domain: "Resilience Testing",
        title: "Digital Operational Resilience Testing",
        description: "Continuously execute SAST/vulnerability assessments and remediate memory/logic flaws.",
        cwes: &["CWE-119", "CWE-1321", "CWE-693"],
        owasp_prefixes: &["A04:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.8", "RV.1"],
        match_suppressions: true,
        remediation: "Run automated scans on every release and track P0/P1 findings within SLA windows.",
    },
    ControlSpec {
        id: "Art. 28",
        domain: "ICT Third-Party Risk",
        title: "Third-Party & Software Supply Chain Risk",
        description: "Pin third-party libraries, actions, and container images to immutable digests.",
        cwes: &["CWE-829", "CWE-494", "CWE-1104"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain", "container"],
        ssdf_tasks: &["PW.4", "PS.3"],
        match_suppressions: false,
        remediation: "Eliminate mutable tags and plaintext registry URLs; verify artifact checksums/SHAs.",
    },
];

const EU_CRA_CONTROLS: [ControlSpec; 5] = [
    ControlSpec {
        id: "Annex I §1(1)",
        domain: "Essential Cybersecurity Requirements",
        title: "Secure-by-Default Design & Minimal Attack Surface",
        description: "Deliver products with secure default configurations and no debug or over-privileged modes.",
        cwes: &["CWE-489", "CWE-250", "CWE-732", "CWE-269", "CWE-942"],
        owasp_prefixes: &["A05:2021"],
        posture_areas: &["container", "mobile-manifest"],
        ssdf_tasks: &["PW.1", "PW.9"],
        match_suppressions: false,
        remediation: "Ship with least-privilege defaults, strict origin policies, and debug flags disabled.",
    },
    ControlSpec {
        id: "Annex I §1(2)(a)",
        domain: "Essential Cybersecurity Requirements",
        title: "No Known Exploitable Vulnerabilities or Embedded Secrets",
        description: "Eliminate hardcoded credentials, injection sinks, and unsafe deserialization before release.",
        cwes: &["CWE-798", "CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-1321", "CWE-119"],
        owasp_prefixes: &["A03:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        ssdf_tasks: &["PS.1", "PW.5", "PW.8"],
        match_suppressions: false,
        remediation: "Remove embedded credentials and remediate critical/high exploitable code weaknesses.",
    },
    ControlSpec {
        id: "Annex I §1(2)(c)",
        domain: "Essential Cybersecurity Requirements",
        title: "Confidentiality via State-of-the-Art Cryptography",
        description: "Protect stored and transmitted data using strong algorithms and verified TLS.",
        cwes: &["CWE-327", "CWE-319", "CWE-295", "CWE-200"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.1", "PW.6"],
        match_suppressions: false,
        remediation: "Replace weak crypto primitives and enforce strict certificate validation on all endpoints.",
    },
    ControlSpec {
        id: "Annex I §1(2)(e)",
        domain: "Essential Cybersecurity Requirements",
        title: "Data, Code & Supply-Chain Integrity Protection",
        description: "Protect builds, containers, and dependencies against unauthorized modification.",
        cwes: &["CWE-829", "CWE-494", "CWE-502"],
        owasp_prefixes: &["A08:2021"],
        posture_areas: &["supply-chain", "ci-cd"],
        ssdf_tasks: &["PS.2", "PS.3", "PW.4"],
        match_suppressions: false,
        remediation: "Pin dependencies/actions to SHA digests and verify build artifact integrity.",
    },
    ControlSpec {
        id: "Annex I §2(1)",
        domain: "Vulnerability Handling Requirements",
        title: "SBOM Readiness, Testing & Coordinated Disclosure",
        description: "Pin components for SBOM accuracy, maintain SECURITY.md, and audit scanner suppressions.",
        cwes: &["CWE-1104", "CWE-693"],
        owasp_prefixes: &["A06:2021"],
        posture_areas: &["governance", "supply-chain"],
        ssdf_tasks: &["PO.3", "PS.3", "RV.1"],
        match_suppressions: true,
        remediation: "Publish SECURITY.md, pin all package versions for SBOM traceability, and review suppressions.",
    },
];

const FEDRAMP_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "AC-3 / AC-6",
        domain: "Access Control (Moderate/High)",
        title: "Access Enforcement & Least Privilege",
        description: "Enforce least privilege across runtime identities, containers, CI tokens, and sandboxes.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942"],
        owasp_prefixes: &["A01:2021"],
        posture_areas: &["container", "ci-cd"],
        ssdf_tasks: &["PO.1", "PW.9"],
        match_suppressions: false,
        remediation: "Drop root/privileged modes, narrow GITHUB_TOKEN permissions, and restrict CORS origins.",
    },
    ControlSpec {
        id: "CM-6 / CM-7",
        domain: "Configuration Management",
        title: "Hardened Baseline & Least Functionality",
        description: "Eliminate debug modes, unnecessary privileges, and insecure manifest defaults.",
        cwes: &["CWE-489", "CWE-200"],
        owasp_prefixes: &["A05:2021"],
        posture_areas: &["mobile-manifest", "container", "governance"],
        ssdf_tasks: &["PW.9", "PO.3"],
        match_suppressions: false,
        remediation: "Disable debuggable builds, harden container/mobile manifests, and publish SECURITY.md.",
    },
    ControlSpec {
        id: "RA-5 / SI-2",
        domain: "Risk Assessment & System Integrity",
        title: "Vulnerability Monitoring & Flaw Remediation",
        description: "Continuously detect and remediate vulnerable dependencies, supply-chain gaps, and flaws.",
        cwes: &["CWE-1104", "CWE-829", "CWE-494", "CWE-119"],
        owasp_prefixes: &["A06:2021", "A08:2021"],
        posture_areas: &["supply-chain"],
        ssdf_tasks: &["PW.4", "RV.1", "RV.2"],
        match_suppressions: false,
        remediation: "Pin immutable component versions/digests and remediate flaws within FedRAMP SLA windows.",
    },
    ControlSpec {
        id: "SA-11",
        domain: "System & Services Acquisition",
        title: "Developer Security Testing & Suppression Review",
        description: "Perform static analysis and justify or remove every suppressed security finding.",
        cwes: &["CWE-693"],
        owasp_prefixes: &[],
        posture_areas: &["ci-cd"],
        ssdf_tasks: &["PW.7", "PW.8"],
        match_suppressions: true,
        remediation: "Remove unjustified security suppressions and enforce blocking SAST checks in CI.",
    },
    ControlSpec {
        id: "SC-8 / SC-12 / SC-13",
        domain: "System & Communications Protection",
        title: "Transmission Confidentiality, Key Mgmt & FIPS Crypto",
        description: "Protect keys outside source control, require verified TLS, and use modern strong cryptography.",
        cwes: &["CWE-798", "CWE-327", "CWE-319", "CWE-295"],
        owasp_prefixes: &["A02:2021", "A07:2021"],
        posture_areas: &["secrets-exposure"],
        ssdf_tasks: &["PS.1", "PW.1", "PW.6"],
        match_suppressions: false,
        remediation: "Rotate exposed keys, enforce TLS 1.2+/1.3 with strict verification, and migrate off weak ciphers.",
    },
    ControlSpec {
        id: "SI-10",
        domain: "System & Information Integrity",
        title: "Information Input Validation",
        description: "Validate untrusted input against SQLi, XSS, command/code injection, and unsafe deserialization.",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-1321"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.5"],
        match_suppressions: false,
        remediation: "Use parameterized APIs, strict output encoding, and safe typed parsers.",
    },
];

const OWASP_ASVS_CONTROLS: [ControlSpec; 6] = [
    ControlSpec {
        id: "V1 / V4",
        domain: "Architecture & Access Control",
        title: "Least Privilege, Sandboxing & CORS Isolation",
        description: "Verify secure architecture, minimal privileges, container isolation, and explicit origin checks.",
        cwes: &["CWE-250", "CWE-732", "CWE-269", "CWE-942"],
        owasp_prefixes: &["A01:2021", "A04:2021"],
        posture_areas: &["container"],
        ssdf_tasks: &["PW.1", "PW.9"],
        match_suppressions: false,
        remediation: "Enforce least privilege, sandbox isolation, non-root containers, and strict CORS allow-lists.",
    },
    ControlSpec {
        id: "V2 / V3",
        domain: "Authentication & Session Management",
        title: "Credential Protection & Secret Hygiene",
        description: "Ensure no hardcoded passwords, API keys, tokens, or private keys exist in source control.",
        cwes: &["CWE-798"],
        owasp_prefixes: &["A07:2021"],
        posture_areas: &["secrets-exposure"],
        ssdf_tasks: &["PS.1"],
        match_suppressions: false,
        remediation: "Rotate exposed secrets and load credentials strictly from secret managers/environment.",
    },
    ControlSpec {
        id: "V5",
        domain: "Validation, Sanitization & Encoding",
        title: "Injection, XSS, Deserialization & Prototype Safety",
        description: "Prevent untrusted input from reaching SQL, shell, eval, DOM, or unsafe deserialization sinks.",
        cwes: &["CWE-79", "CWE-89", "CWE-78", "CWE-94", "CWE-502", "CWE-1321", "CWE-119"],
        owasp_prefixes: &["A03:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.5"],
        match_suppressions: false,
        remediation: "Encode output contextually, parameterize queries, and avoid eval/shell/unsafe deserialization.",
    },
    ControlSpec {
        id: "V6",
        domain: "Stored Cryptography",
        title: "Approved Cryptographic Algorithms",
        description: "Use modern AEAD ciphers and SHA-256+ digests; eliminate MD5, SHA-1, RC4, and ECB mode.",
        cwes: &["CWE-327"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &[],
        ssdf_tasks: &["PW.1"],
        match_suppressions: false,
        remediation: "Upgrade weak hash/cipher primitives to modern authenticated cryptography.",
    },
    ControlSpec {
        id: "V9",
        domain: "Communication",
        title: "TLS Transport & Certificate Validation",
        description: "Protect all external communications with HTTPS/WSS and strict certificate verification.",
        cwes: &["CWE-319", "CWE-295"],
        owasp_prefixes: &["A02:2021"],
        posture_areas: &["mobile-manifest"],
        ssdf_tasks: &["PW.6"],
        match_suppressions: false,
        remediation: "Remove cleartext traffic allowances and never disable TLS certificate validation.",
    },
    ControlSpec {
        id: "V10 / V14",
        domain: "Malicious Code, Build & Configuration",
        title: "Build Integrity, Dependencies & Suppressions",
        description: "Prevent tampered builds, unpinned dependencies, debug flags, and bypassed SAST rules.",
        cwes: &["CWE-829", "CWE-494", "CWE-1104", "CWE-489", "CWE-693", "CWE-200"],
        owasp_prefixes: &["A05:2021", "A06:2021", "A08:2021"],
        posture_areas: &["ci-cd", "supply-chain", "governance"],
        ssdf_tasks: &["PW.4", "PW.7", "RV.1"],
        match_suppressions: true,
        remediation: "Pin builds/dependencies, disable debug flags, maintain SECURITY.md, and audit suppressions.",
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
        ssdf_tasks: &["PS.1"],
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
        ssdf_tasks: &["PW.5"],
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
        ssdf_tasks: &["PW.1", "PW.6"],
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
        ssdf_tasks: &["PS.3", "PW.4"],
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
        ssdf_tasks: &["PW.9"],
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
        ssdf_tasks: &["PO.3", "PW.7"],
        match_suppressions: true,
        remediation: "Review all security suppressions and maintain SECURITY.md disclosure policy (SLA: 30d).",
    },
];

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
    attestation: Option<&ReportAttestation>,
) -> Vec<ControlEvaluation> {
    let specs = framework_controls(fw);
    let mut results = Vec::with_capacity(specs.len());
    let na_set: BTreeSet<String> = attestation
        .map(|a| {
            a.not_applicable_controls
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    for spec in specs {
        let ssdf_tasks: Vec<String> = spec.ssdf_tasks.iter().map(|s| (*s).to_string()).collect();
        if na_set.contains(&spec.id.to_ascii_lowercase()) {
            results.push(ControlEvaluation {
                control_id: spec.id.to_string(),
                domain: spec.domain.to_string(),
                title: spec.title.to_string(),
                description: spec.description.to_string(),
                status: "not_applicable".to_string(),
                finding_count: 0,
                critical_high_count: 0,
                matched_cwes: Vec::new(),
                matched_posture_ids: Vec::new(),
                ssdf_tasks,
                sla_window: "Not Applicable".to_string(),
                remediation: spec.remediation.to_string(),
            });
            continue;
        }

        if audit.scanned_files == 0
            && audit.posture_findings.is_empty()
            && audit.code_findings.is_empty()
            && audit.security_suppressions.is_empty()
        {
            results.push(ControlEvaluation {
                control_id: spec.id.to_string(),
                domain: spec.domain.to_string(),
                title: spec.title.to_string(),
                description: spec.description.to_string(),
                status: "not_tested".to_string(),
                finding_count: 0,
                critical_high_count: 0,
                matched_cwes: Vec::new(),
                matched_posture_ids: Vec::new(),
                ssdf_tasks,
                sla_window: "Not Tested (0 files scanned)".to_string(),
                remediation: spec.remediation.to_string(),
            });
            continue;
        }

        let mut finding_count = 0usize;
        let mut crit_high_count = 0usize;
        let mut highest_sev: Option<Severity> = None;
        let mut matched_cwes = BTreeSet::new();
        let mut matched_posture_ids = BTreeSet::new();
        let mut posture_count_by_cwe: BTreeMap<&str, usize> = BTreeMap::new();

        for pf in &audit.posture_findings {
            let matches = spec.cwes.iter().any(|c| *c == pf.cwe)
                || spec.owasp_prefixes.iter().any(|p| pf.owasp.starts_with(p))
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
                *posture_count_by_cwe.entry(pf.cwe.as_str()).or_insert(0) += 1;
            }
        }

        // Count CWE breakdown entries excluding posture findings already tallied for that CWE.
        let mut cwe693_extra_counted = 0usize;
        for cwe in &audit.cwe_breakdown {
            let matches = spec.cwes.iter().any(|c| *c == cwe.cwe)
                || spec.owasp_prefixes.iter().any(|p| cwe.owasp.starts_with(p));
            if matches {
                let counted_posture = posture_count_by_cwe
                    .get(cwe.cwe.as_str())
                    .copied()
                    .unwrap_or(0);
                let extra = cwe.total_matches.saturating_sub(counted_posture);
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
                    if cwe.cwe == "CWE-693" {
                        cwe693_extra_counted = cwe693_extra_counted.saturating_add(extra);
                    }
                }
            }
        }

        // Always fold in security suppressions not already represented in CWE-693 extras.
        if spec.match_suppressions && !audit.security_suppressions.is_empty() {
            let sup_total: usize = audit.security_suppressions.iter().map(|s| s.count).sum();
            let remaining_sup = sup_total.saturating_sub(cwe693_extra_counted);
            if remaining_sup > 0 {
                finding_count += remaining_sup;
                let sup_sev = audit
                    .security_suppressions
                    .iter()
                    .map(|s| s.severity)
                    .min()
                    .unwrap_or(Severity::Medium);
                if sup_sev <= Severity::High {
                    crit_high_count += remaining_sup;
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
            ssdf_tasks,
            sla_window: sla_window.to_string(),
            remediation: spec.remediation.to_string(),
        });
    }

    results
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !hb[abs - 1].is_ascii_alphanumeric();
        let after = abs + nb.len();
        let after_ok = after == hb.len() || !hb[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

// Note for Wave 2: `crate::security_audit::map_rule_to_cwe` is currently private;
// once promoted to `pub(crate)`, replace this tightened fallback with a direct call.
fn infer_rule_cwe_owasp(rule: &TriggeredRule) -> (&'static str, &'static str) {
    let msg = rule.message.to_ascii_lowercase();
    let id = rule.id.as_str();

    if contains_word(&msg, "xss")
        || msg.contains("innerhtml")
        || msg.contains("outerhtml")
        || msg.contains("v-html")
        || msg.contains("dangerouslysetinnerhtml")
        || msg.contains("{@html")
        || msg.contains("javascript:")
    {
        ("CWE-79", "A03:2021-Injection")
    } else if contains_word(&msg, "sqli")
        || msg.contains("sql injection")
        || msg.contains("select ")
        || msg.contains("delete from")
    {
        ("CWE-89", "A03:2021-Injection")
    } else if msg.contains("command injection")
        || msg.contains("shell: true")
        || msg.contains("shell=true")
        || msg.contains("os.execute")
    {
        ("CWE-78", "A03:2021-Injection")
    } else if contains_word(&msg, "eval")
        || msg.contains("function constructor")
        || msg.contains("code injection")
    {
        ("CWE-94", "A03:2021-Injection")
    } else if msg.contains("deserialization")
        || contains_word(&msg, "pickle")
        || msg.contains("yaml.load")
        || msg.contains("binaryformatter")
        || msg.contains("objectinputstream")
        || msg.contains("unserialize")
        || msg.contains("marshal.load")
    {
        ("CWE-502", "A08:2021-Software and Data Integrity Failures")
    } else if contains_word(&msg, "tls")
        || msg.contains("certificate")
        || msg.contains("verify=false")
        || msg.contains("rejectunauthorized")
        || msg.contains("insecureskipverify")
        || msg.contains("app transport security")
    {
        (
            "CWE-295",
            "A07:2021-Identification and Authentication Failures",
        )
    } else if msg.contains("hardcoded key")
        || msg.contains("private key")
        || msg.contains("api key")
        || msg.contains("secret key")
        || msg.contains("signing key")
        || msg.contains("access key")
        || msg.contains("hardcoded token")
        || msg.contains("hardcoded secret")
        || msg.contains("hardcoded password")
        || msg.contains("hardcoded credential")
        || contains_word(&msg, "password")
        || contains_word(&msg, "credential")
        || contains_word(&msg, "jwt")
        || msg.contains("bearer token")
        || msg.contains("api_key")
    {
        (
            "CWE-798",
            "A07:2021-Identification and Authentication Failures",
        )
    } else if contains_word(&msg, "md5")
        || contains_word(&msg, "sha1")
        || msg.contains("sha-1")
        || contains_word(&msg, "rc4")
        || contains_word(&msg, "ecb")
        || msg.contains("weak hash")
        || msg.contains("weak cipher")
        || msg.contains("weak crypto")
        || msg.contains("weak algorithm")
    {
        ("CWE-327", "A02:2021-Cryptographic Failures")
    } else if msg.contains("plaintext http")
        || msg.contains("cleartext")
        || msg.contains("http://")
        || msg.contains("ws://")
    {
        ("CWE-319", "A02:2021-Cryptographic Failures")
    } else if contains_word(&msg, "cors")
        || msg.contains("access-control-allow-origin")
        || msg.contains("wildcard origin")
        || msg.contains("postmessage")
    {
        ("CWE-942", "A05:2021-Security Misconfiguration")
    } else if msg.contains("__proto__") || msg.contains("prototype pollution") {
        ("CWE-1321", "A03:2021-Injection")
    } else if contains_word(&msg, "electron")
        || msg.contains("nodeintegration")
        || msg.contains("contextisolation")
        || msg.contains("websecurity")
        || msg.contains("disable sandbox")
        || msg.contains("sandbox: false")
    {
        ("CWE-269", "A05:2021-Security Misconfiguration")
    } else if contains_word(&msg, "chmod")
        || msg.contains("0.0.0.0")
        || msg.contains("run as root")
        || msg.contains("user root")
        || msg.contains("privileged")
        || msg.contains("least privilege")
    {
        ("CWE-732", "A05:2021-Security Misconfiguration")
    } else if msg.contains("buffer overflow")
        || contains_word(&msg, "strcpy")
        || contains_word(&msg, "delegatecall")
        || contains_word(&msg, "selfdestruct")
    {
        ("CWE-119", "A04:2021-Insecure Design")
    } else if id.starts_with("SUP-") {
        ("CWE-693", "A05:2021-Security Misconfiguration")
    } else {
        ("CWE-200", "A05:2021-Security Misconfiguration")
    }
}

fn control_ids_for_cwe(
    fw: ComplianceFramework,
    cwe: &str,
    owasp: &str,
    area: Option<&str>,
) -> Vec<String> {
    let mut ids = Vec::new();
    for spec in framework_controls(fw) {
        let hit = spec.cwes.contains(&cwe)
            || spec.owasp_prefixes.iter().any(|p| owasp.starts_with(p))
            || area.is_some_and(|a| spec.posture_areas.contains(&a))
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
                        "ssdf_tasks": c.ssdf_tasks,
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

pub fn report_signing_bytes(
    content: &str,
    sha256_seal: &str,
    watermark_id: Option<&str>,
    report_id: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + report_id.len() + sha256_seal.len() + content.len());
    buf.extend_from_slice(b"anvarea-report-sig-v1\0");
    let wm = watermark_id.unwrap_or("");
    let content_hash = sha256_hex(content.as_bytes());
    for field in [report_id, sha256_seal, wm, content_hash.as_str()] {
        buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
        buf.extend_from_slice(field.as_bytes());
    }
    buf
}

pub fn sign_report_with_keypair(report: &mut GeneratedReport, keypair: &Ed25519Keypair) {
    let msg = report_signing_bytes(
        &report.content,
        &report.sha256_seal,
        report.watermark_id.as_deref(),
        &report.report_id,
    );
    let sig = keypair.sign(&msg);
    report.signature_hex = Some(hex_encode(&sig));
    report.signer_pubkey_hex = Some(keypair.public_hex());
}

pub fn verify_report_signature(
    content: &str,
    sha256_seal: &str,
    watermark_id: Option<&str>,
    report_id: &str,
    signature_hex: &str,
    signer_pubkey_hex: &str,
) -> Result<bool, String> {
    let pk_bytes = hex_decode(signer_pubkey_hex.trim())
        .map_err(|e| format!("invalid signer public key hex: {e}"))?;
    let pk: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "signer public key must be exactly 32 bytes (64 hex chars)".to_string())?;
    let sig_bytes = hex_decode(signature_hex.trim())
        .map_err(|e| format!("invalid report signature hex: {e}"))?;
    let sig: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "report signature must be exactly 64 bytes (128 hex chars)".to_string())?;
    let actual_seal = sha256_hex(content.as_bytes());
    if !ct_eq_hex_lower(&actual_seal, sha256_seal.trim()) {
        return Ok(false);
    }
    let msg = report_signing_bytes(content, &actual_seal, watermark_id, report_id);
    Ok(ed25519_verify(&pk, &msg, &sig))
}

pub fn generate_compliance_report(
    audit: &SecurityAuditReport,
    opts: &ReportOptions,
) -> GeneratedReport {
    generate_compliance_report_with_attestation(audit, opts, None)
}

pub fn generate_compliance_report_with_attestation(
    audit: &SecurityAuditReport,
    opts: &ReportOptions,
    attestation: Option<&ReportAttestation>,
) -> GeneratedReport {
    let generated_at = now_epoch_s();
    let report_id = make_report_id(
        &format!("rep-{}", opts.framework.as_str()),
        &audit.target,
        generated_at,
    );
    let controls = evaluate_controls(opts.framework, audit, attestation);
    let controls_total = controls.len();
    let controls_passing = controls.iter().filter(|c| c.status == "pass").count();
    let controls_warning = controls.iter().filter(|c| c.status == "warning").count();
    let controls_failing = controls.iter().filter(|c| c.status == "fail").count();
    let controls_not_applicable = controls
        .iter()
        .filter(|c| c.status == "not_applicable")
        .count();
    let controls_not_tested = controls.iter().filter(|c| c.status == "not_tested").count();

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
        ReportFormat::Markdown => render_compliance_markdown(
            audit,
            &controls,
            opts,
            attestation,
            &report_id,
            generated_at,
            max_findings,
        ),
        ReportFormat::Html => render_compliance_html(
            audit,
            &controls,
            opts,
            attestation,
            &report_id,
            generated_at,
            max_findings,
        ),
        ReportFormat::Json => render_compliance_json(
            audit,
            &controls,
            opts,
            attestation,
            &report_id,
            generated_at,
            max_findings,
        ),
        ReportFormat::Sarif => render_compliance_sarif(
            audit,
            &controls,
            opts,
            attestation,
            &report_id,
            generated_at,
            max_findings,
        ),
        ReportFormat::Csv => render_compliance_csv(
            audit,
            &controls,
            opts,
            &report_id,
            generated_at,
            max_findings,
        ),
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
        signature_hex: None,
        signer_pubkey_hex: None,
        attestation: attestation.cloned(),
        score: audit.score,
        grade: audit.grade.clone(),
        findings_count: count_total_findings(audit),
        controls_total,
        controls_passing,
        controls_warning,
        controls_failing,
        controls_not_applicable,
        controls_not_tested,
        generated_at_epoch_s: generated_at,
    }
}

fn render_compliance_markdown(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    attestation: Option<&ReportAttestation>,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let org = escape_md_inline(
        opts.organization
            .as_deref()
            .unwrap_or("Unspecified Organization"),
    );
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
        target = escape_md_inline(&audit.target),
        score = audit.score,
        grade = escape_md_inline(&audit.grade),
        risk = escape_md_inline(&audit.risk_level),
        files = audit.scanned_files,
        ms = audit.elapsed_ms,
    ));
    if let Some(ref rid) = opts.receipt_id {
        out.push_str(&format!("- **Receipt ID**: `{}`\n", escape_md_inline(rid)));
    }
    if let Some(ref wm) = opts.watermark_id {
        if !wm.trim().is_empty() {
            out.push_str(&format!("- **Watermark ID**: `{}`\n", escape_md_inline(wm)));
        }
    }
    if let Some(att) = attestation {
        if let Some(ref c) = att.commit_sha {
            out.push_str(&format!("- **Commit SHA**: `{}`\n", escape_md_inline(c)));
        }
        if let Some(ref b) = att.branch {
            out.push_str(&format!("- **Branch**: `{}`\n", escape_md_inline(b)));
        }
        if let Some(ref a) = att.auditor {
            out.push_str(&format!("- **Auditor**: {}\n", escape_md_inline(a)));
        }
        if let Some(ref s) = att.scope_note {
            out.push_str(&format!("- **Scope**: {}\n", escape_md_inline(s)));
        }
    }

    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();
    let na = controls
        .iter()
        .filter(|c| c.status == "not_applicable")
        .count();
    let nt = controls.iter().filter(|c| c.status == "not_tested").count();
    out.push_str(&format!(
        "- **Controls Summary**: {passing} passing | {warning} warning | {failing} failing | {na} n/a | {nt} not tested (of {} total)\n\n",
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
        out.push_str(
            "| Severity | CWE | Title | Matches | SLA |\n| --- | --- | --- | ---: | --- |\n",
        );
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
            out.push_str(&format!("{}. {}\n", idx + 1, escape_md_inline(rec)));
        }
        let non_passing: Vec<&ControlEvaluation> = controls
            .iter()
            .filter(|c| c.status == "fail" || c.status == "warning")
            .collect();
        if !non_passing.is_empty() {
            out.push_str("\n### Control-Level Actions\n\n");
            for c in non_passing {
                out.push_str(&format!(
                    "- **{}** (`{}`, {}): {}\n",
                    escape_md_inline(&c.control_id),
                    c.status.to_ascii_uppercase(),
                    escape_md_inline(&c.sla_window),
                    escape_md_inline(&c.remediation)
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
    attestation: Option<&ReportAttestation>,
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
    let not_applicable = controls
        .iter()
        .filter(|c| c.status == "not_applicable")
        .count();
    let not_tested = controls.iter().filter(|c| c.status == "not_tested").count();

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
        "attestation": attestation,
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
            "controls_not_applicable": not_applicable,
            "controls_not_tested": not_tested,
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

fn severity_security_score(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

fn cwe_help_uri(cwe: &str) -> Option<String> {
    let digits = cwe.strip_prefix("CWE-")?;
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        Some(format!(
            "https://cwe.mitre.org/data/definitions/{digits}.html"
        ))
    } else {
        None
    }
}

pub fn normalize_sarif_uri(path: &str) -> String {
    let slash = path.replace('\\', "/");
    let stripped = slash.strip_prefix("./").unwrap_or(&slash);
    let (prefix, body) = if stripped.len() >= 3
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
        && stripped.as_bytes()[2] == b'/'
    {
        let drive = stripped[..2].to_ascii_uppercase();
        (format!("file:///{drive}"), &stripped[2..])
    } else {
        (String::new(), stripped)
    };
    let mut encoded = String::with_capacity(prefix.len() + body.len() + 8);
    encoded.push_str(&prefix);
    for b in body.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~');
        if safe {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    encoded
}

fn is_absolute_sarif_uri(uri: &str) -> bool {
    uri.starts_with("file:///") || uri.starts_with('/')
}

fn epoch_to_iso8601_utc(epoch_s: u64) -> String {
    let days = (epoch_s / 86_400) as i64;
    let sod = epoch_s % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    // Howard Hinnant civil_from_days algorithm (pure integer math, no external crates).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn render_compliance_sarif(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    attestation: Option<&ReportAttestation>,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let mut rules_json = Vec::new();
    let mut results_json = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_cwes = BTreeSet::new();
    let mut emitted = 0usize;

    for pf in &audit.posture_findings {
        if emitted >= max_findings {
            break;
        }
        seen_cwes.insert(pf.cwe.clone());
        let mapped_controls =
            control_ids_for_cwe(opts.framework, &pf.cwe, &pf.owasp, Some(&pf.area));
        let mut tags = vec![
            opts.framework.as_str().to_string(),
            pf.cwe.clone(),
            pf.area.clone(),
        ];
        tags.extend(mapped_controls.clone());

        if seen_ids.insert(pf.id.clone()) {
            let mut rule_obj = json!({
                "id": pf.id,
                "shortDescription": { "text": pf.title },
                "help": { "text": pf.remediation },
                "defaultConfiguration": { "level": pf.severity.sarif_level() },
                "properties": {
                    "cwe": pf.cwe,
                    "owasp": pf.owasp,
                    "area": pf.area,
                    "severity": pf.severity.as_str(),
                    "security-severity": severity_security_score(pf.severity),
                    "complianceFramework": opts.framework.as_str(),
                    "controls": mapped_controls,
                    "tags": tags
                }
            });
            if let Some(uri) = cwe_help_uri(&pf.cwe) {
                if let Some(obj) = rule_obj.as_object_mut() {
                    obj.insert("helpUri".to_string(), json!(uri));
                }
            }
            rules_json.push(rule_obj);
        }

        let norm_uri = normalize_sarif_uri(&pf.file);
        let mut artifact_loc = json!({ "uri": norm_uri });
        if !is_absolute_sarif_uri(&norm_uri) {
            if let Some(obj) = artifact_loc.as_object_mut() {
                obj.insert("uriBaseId".to_string(), json!("%SRCROOT%"));
            }
        }
        let line_no = pf.line.unwrap_or(1);
        let fp_hash =
            sha256_hex(format!("{}:{}:{}:{}", pf.id, pf.file, line_no, pf.evidence).as_bytes());
        results_json.push(json!({
            "ruleId": pf.id,
            "level": pf.severity.sarif_level(),
            "message": { "text": format!("[{}] {} — {}", pf.cwe, pf.title, pf.evidence) },
            "partialFingerprints": {
                "primaryLocationLineHash": &fp_hash[..16]
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": artifact_loc,
                    "region": {
                        "startLine": line_no,
                        "snippet": { "text": pf.evidence }
                    }
                }
            }],
            "properties": {
                "cwe": pf.cwe,
                "owasp": pf.owasp,
                "controls": mapped_controls,
                "slaWindow": sla_for_severity(pf.severity),
                "security-severity": severity_security_score(pf.severity)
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
        seen_cwes.insert(inferred_cwe.to_string());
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
            let help_text = format!(
                "Remediate {} ({}, {}). Reference: {}",
                r.id,
                inferred_cwe,
                inferred_owasp,
                sla_for_severity(r.severity)
            );
            let mut rule_obj = json!({
                "id": r.id,
                "shortDescription": { "text": r.message },
                "help": { "text": help_text },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "cwe": inferred_cwe,
                    "owasp": inferred_owasp,
                    "category": r.category.as_str(),
                    "language": r.lang_group.as_str(),
                    "severity": r.severity.as_str(),
                    "security-severity": severity_security_score(r.severity),
                    "complianceFramework": opts.framework.as_str(),
                    "controls": mapped_controls,
                    "tags": tags
                }
            });
            if let Some(uri) = cwe_help_uri(inferred_cwe) {
                if let Some(obj) = rule_obj.as_object_mut() {
                    obj.insert("helpUri".to_string(), json!(uri));
                }
            }
            rules_json.push(rule_obj);
        }

        for sample in &r.samples {
            if emitted >= max_findings {
                break;
            }
            let norm_uri = normalize_sarif_uri(&sample.file);
            let mut artifact_loc = json!({ "uri": norm_uri });
            if !is_absolute_sarif_uri(&norm_uri) {
                if let Some(obj) = artifact_loc.as_object_mut() {
                    obj.insert("uriBaseId".to_string(), json!("%SRCROOT%"));
                }
            }
            let fp_hash = sha256_hex(
                format!(
                    "{}:{}:{}:{}",
                    r.id, sample.file, sample.line, sample.snippet
                )
                .as_bytes(),
            );
            results_json.push(json!({
                "ruleId": r.id,
                "level": r.severity.sarif_level(),
                "message": { "text": format!("{} ({})", r.message, sample.snippet) },
                "partialFingerprints": {
                    "primaryLocationLineHash": &fp_hash[..16]
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": artifact_loc,
                        "region": {
                            "startLine": sample.line,
                            "snippet": { "text": sample.snippet }
                        }
                    }
                }],
                "properties": {
                    "cwe": inferred_cwe,
                    "owasp": inferred_owasp,
                    "controls": mapped_controls,
                    "slaWindow": sla_for_severity(r.severity),
                    "security-severity": severity_security_score(r.severity)
                }
            }));
            emitted += 1;
        }
    }

    let cwe_taxa: Vec<Value> = seen_cwes
        .iter()
        .map(|c| {
            let mut t = json!({ "id": c });
            if let Some(uri) = cwe_help_uri(c) {
                if let Some(obj) = t.as_object_mut() {
                    obj.insert("helpUri".to_string(), json!(uri));
                }
            }
            t
        })
        .collect();
    let fw_taxa: Vec<Value> = controls
        .iter()
        .map(|c| {
            json!({
                "id": c.control_id,
                "shortDescription": { "text": c.title },
                "properties": {
                    "status": c.status,
                    "domain": c.domain,
                    "ssdfTasks": c.ssdf_tasks
                }
            })
        })
        .collect();

    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();
    let not_applicable = controls
        .iter()
        .filter(|c| c.status == "not_applicable")
        .count();
    let not_tested = controls.iter().filter(|c| c.status == "not_tested").count();

    let mut run_obj = json!({
        "tool": {
            "driver": {
                "name": "anvarea-compliance",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/s-b-repo/anvarea",
                "rules": rules_json
            }
        },
        "originalUriBaseIds": {
            "%SRCROOT%": { "description": { "text": "Scanned repository root" } }
        },
        "invocations": [{
            "executionSuccessful": true,
            "endTimeUtc": epoch_to_iso8601_utc(generated_at)
        }],
        "taxonomies": [
            {
                "name": "CWE",
                "informationUri": "https://cwe.mitre.org/",
                "taxa": cwe_taxa
            },
            {
                "name": opts.framework.display_name(),
                "version": opts.framework.as_str(),
                "taxa": fw_taxa
            }
        ],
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
            "attestation": attestation,
            "controlsSummary": {
                "total": controls.len(),
                "passing": passing,
                "warning": warning,
                "failing": failing,
                "notApplicable": not_applicable,
                "notTested": not_tested
            }
        },
        "results": results_json
    });

    if let Some(att) = attestation {
        if att.repo_uri.is_some() || att.commit_sha.is_some() || att.branch.is_some() {
            let mut vcp = serde_json::Map::new();
            vcp.insert(
                "repositoryUri".to_string(),
                json!(att.repo_uri.as_deref().unwrap_or("")),
            );
            if let Some(ref sha) = att.commit_sha {
                vcp.insert("revisionId".to_string(), json!(sha));
            }
            if let Some(ref br) = att.branch {
                vcp.insert("branch".to_string(), json!(br));
            }
            if let Some(obj) = run_obj.as_object_mut() {
                obj.insert(
                    "versionControlProvenance".to_string(),
                    Value::Array(vec![Value::Object(vcp)]),
                );
            }
        }
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj]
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
        let ctrl_sev = match c.status.as_str() {
            "fail" => "high",
            "warning" => "medium",
            _ => "info",
        };
        push_csv_row(
            &mut out,
            &[
                "control",
                report_id,
                opts.framework.as_str(),
                ctrl_sev,
                &c.control_id,
                &c.domain,
                &c.status,
                "-",
                &c.sla_window,
                &c.title,
                &format!(
                    "{} findings ({})",
                    c.finding_count,
                    c.matched_cwes.join("; ")
                ),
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
        let (inferred_cwe, inferred_owasp) = infer_rule_cwe_owasp(r);
        let ctrls =
            control_ids_for_cwe(opts.framework, inferred_cwe, inferred_owasp, None).join("; ");
        if r.samples.is_empty() {
            let detail = format!("{} | {}", r.category.as_str(), r.lang_group.as_str());
            push_csv_row(
                &mut out,
                &[
                    "code_finding",
                    report_id,
                    opts.framework.as_str(),
                    r.severity.as_str(),
                    &r.id,
                    inferred_cwe,
                    &ctrls,
                    "-",
                    sla_for_severity(r.severity),
                    &r.message,
                    &detail,
                ],
            );
            emitted += 1;
        } else {
            for sample in &r.samples {
                if emitted >= max_findings {
                    break;
                }
                let loc = format!("{}:{}", sample.file, sample.line);
                let detail = format!(
                    "{} | {} | {}",
                    r.category.as_str(),
                    r.lang_group.as_str(),
                    sample.snippet
                );
                push_csv_row(
                    &mut out,
                    &[
                        "code_finding",
                        report_id,
                        opts.framework.as_str(),
                        r.severity.as_str(),
                        &r.id,
                        inferred_cwe,
                        &ctrls,
                        &loc,
                        sla_for_severity(r.severity),
                        &r.message,
                        &detail,
                    ],
                );
                emitted += 1;
            }
        }
    }

    out
}

fn render_compliance_html(
    audit: &SecurityAuditReport,
    controls: &[ControlEvaluation],
    opts: &ReportOptions,
    attestation: Option<&ReportAttestation>,
    report_id: &str,
    generated_at: u64,
    max_findings: usize,
) -> String {
    let org = opts
        .organization
        .as_deref()
        .unwrap_or("Unspecified Organization");
    let passing = controls.iter().filter(|c| c.status == "pass").count();
    let warning = controls.iter().filter(|c| c.status == "warning").count();
    let failing = controls.iter().filter(|c| c.status == "fail").count();
    let not_applicable = controls
        .iter()
        .filter(|c| c.status == "not_applicable")
        .count();
    let not_tested = controls.iter().filter(|c| c.status == "not_tested").count();
    let denom = (passing + warning + failing).max(1);
    let mut pass_pct = (passing * 100) / denom;
    let mut warn_pct = (warning * 100) / denom;
    let mut fail_pct = if failing > 0 {
        100usize.saturating_sub(pass_pct + warn_pct).max(1)
    } else {
        0
    };
    let rem = 100usize.saturating_sub(pass_pct + warn_pct + fail_pct);
    if rem > 0 {
        if passing > 0 {
            pass_pct = pass_pct.saturating_add(rem);
        } else if warning > 0 {
            warn_pct = warn_pct.saturating_add(rem);
        } else if failing > 0 {
            fail_pct = fail_pct.saturating_add(rem);
        }
    }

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
        "<span class=\"pill\">UTC: {}</span>\n",
        escape_html(&epoch_to_iso8601_utc(generated_at))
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
    if let Some(att) = attestation {
        if let Some(ref sha) = att.commit_sha {
            html.push_str(&format!(
                "<span class=\"pill\">Commit: {}</span>\n",
                escape_html(sha)
            ));
        }
        if let Some(ref br) = att.branch {
            html.push_str(&format!(
                "<span class=\"pill\">Branch: {}</span>\n",
                escape_html(br)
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
         <div class=\"kpi-meta\">{passing} pass &bull; {warning} warn &bull; {failing} fail &bull; {not_applicable} n/a &bull; {not_tested} not tested</div></div>\n",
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
            "not_applicable" | "not_tested" => "st-na",
            _ => "st-fail",
        };
        let cwes = if c.matched_cwes.is_empty() {
            "—".to_string()
        } else {
            c.matched_cwes.join(", ")
        };
        let ssdf_html = if c.ssdf_tasks.is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"sub\">SSDF: <code>{}</code></div>",
                escape_html(&c.ssdf_tasks.join(", "))
            )
        };
        html.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td><span class=\"badge {status_cls}\">{}</span></td>\
             <td class=\"num\">{}</td><td><code>{}</code></td><td>{}</td>\
             <td><strong>{}</strong><div class=\"sub\">{}</div>{ssdf_html}</td></tr>\n",
            escape_html(&c.control_id),
            escape_html(&c.domain),
            escape_html(&c.status.to_ascii_uppercase().replace('_', " ")),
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
        let max_val = audit
            .owasp_breakdown
            .values()
            .copied()
            .max()
            .unwrap_or(1)
            .max(1);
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
        html.push_str(
            "<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>ID</th><th>CWE</th><th>Area</th><th>Location</th><th>Finding</th>\
            </tr></thead><tbody>\n",
        );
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
        html.push_str(
            "<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>Rule</th><th>Lang</th><th>Hits</th><th>Message &amp; Sample</th>\
            </tr></thead><tbody>\n",
        );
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
        html.push_str(
            "<div class=\"table-wrap\"><table><thead><tr>\
            <th>Severity</th><th>Rule</th><th>Hits</th><th>Message</th>\
            </tr></thead><tbody>\n",
        );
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
.st-na{background:rgba(148,163,184,.16);color:#cbd5e1;border:1px solid rgba(148,163,184,.38)}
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
@media print{
  :root{--bg:#fff;--surface:#fff;--surface2:#f8fafc;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--accent:#0369a1;--pass:#15803d;--warn:#b45309;--fail:#b91c1c;--purple:#6d28d9}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body{background:#fff;color:#0f172a;font-size:11px;line-height:1.4}
  .wrap{max-width:none;padding:0}
  .hero{background:#f8fafc;border:1px solid #cbd5e1;box-shadow:none;page-break-inside:avoid;break-inside:avoid}
  .score-box{background:#fff}
  .card,.panel,tr{break-inside:avoid;page-break-inside:avoid}
  .panel{border:1px solid #cbd5e1;background:#fff}
  code,.pill,.bar-track{background:#f1f5f9;color:#0f172a;border-color:#cbd5e1}
  td{border-bottom:1px solid #e2e8f0}
  th{border-bottom:2px solid #94a3b8;color:#334155}
  thead{display:table-header-group}
  .bar-label,.sub{color:#334155}
  .sev-critical{background:#fee2e2;color:#991b1b;border-color:#fca5a5}
  .sev-high{background:#ffedd5;color:#9a3412;border-color:#fdba74}
  .sev-medium{background:#fef3c7;color:#92400e;border-color:#fcd34d}
  .sev-low{background:#e0f2fe;color:#075985;border-color:#7dd3fc}
  .sev-info,.st-na{background:#f1f5f9;color:#334155;border-color:#cbd5e1}
  .st-pass{background:#dcfce7;color:#166534;border-color:#86efac}
  .st-warn{background:#fef3c7;color:#92400e;border-color:#fcd34d}
  .st-fail{background:#fee2e2;color:#991b1b;border-color:#fca5a5}
}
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
    let mut penalty_x100: u64 = 0;

    for (id, curr) in &curr_map {
        match base_map.get(id) {
            None => {
                new_count += 1;
                if curr.severity <= Severity::High {
                    new_crit_high += 1;
                }
                penalty_x100 = penalty_x100.saturating_add(match curr.severity {
                    Severity::Critical => 1500,
                    Severity::High => 800,
                    Severity::Medium => 350,
                    Severity::Low => 100,
                    Severity::Info => 25,
                });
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
                    penalty_x100 = penalty_x100.saturating_add(match curr.severity {
                        Severity::Critical => 800,
                        Severity::High => 400,
                        Severity::Medium => 200,
                        Severity::Low => 50,
                        Severity::Info => 10,
                    });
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

    entries.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| b.delta.cmp(&a.delta))
    });

    let rounded_penalty = penalty_x100.saturating_add(50) / 100;
    let score = 100u8.saturating_sub(rounded_penalty.min(100) as u8);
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
            html.push_str(
                "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n",
            );
            html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">\n");
            html.push_str(&format!(
                "<title>Anvarea Diff Report — {}</title>\n",
                escape_html(&report_id)
            ));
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
        signature_hex: None,
        signer_pubkey_hex: None,
        attestation: None,
        score,
        grade,
        findings_count: entries.len(),
        controls_total: new_count
            + resolved_count
            + increased_count
            + decreased_count
            + unchanged_count,
        controls_passing: resolved_count + decreased_count + unchanged_count,
        controls_warning: increased_count,
        controls_failing: new_crit_high,
        controls_not_applicable: 0,
        controls_not_tested: 0,
        generated_at_epoch_s: generated_at,
    }
}

pub fn verify_report_integrity(
    content: &str,
    expected_sha256: Option<&str>,
    expected_watermark: Option<&str>,
) -> Value {
    verify_report_integrity_with_signature(
        content,
        expected_sha256,
        expected_watermark,
        None,
        None,
        None,
    )
}

pub fn verify_report_integrity_with_signature(
    content: &str,
    expected_sha256: Option<&str>,
    expected_watermark: Option<&str>,
    report_id: Option<&str>,
    signature_hex: Option<&str>,
    signer_pubkey_hex: Option<&str>,
) -> Value {
    let actual_sha256 = sha256_hex(content.as_bytes());
    let exp_sha = expected_sha256.map(str::trim).filter(|s| !s.is_empty());
    let exp_wm = expected_watermark.map(str::trim).filter(|s| !s.is_empty());
    let sha256_match = exp_sha.map(|exp| ct_eq_hex_lower(&actual_sha256, exp));

    let extracted_wm = extract_watermark(content);
    let watermark_match = exp_wm.map(|exp| verify_watermark(content, exp));

    let sig_hex = signature_hex.map(str::trim).filter(|s| !s.is_empty());
    let pk_hex = signer_pubkey_hex.map(str::trim).filter(|s| !s.is_empty());
    let (signature_match, signature_error) = match (sig_hex, pk_hex) {
        (Some(sig), Some(pk)) => {
            let rid = report_id.map(str::trim).unwrap_or("");
            let seal = exp_sha.unwrap_or(actual_sha256.as_str());
            match verify_report_signature(
                content,
                seal,
                exp_wm.or(extracted_wm.as_deref()),
                rid,
                sig,
                pk,
            ) {
                Ok(valid) => (Some(valid), Value::Null),
                Err(err) => (Some(false), json!(err)),
            }
        }
        (Some(_), None) => (
            Some(false),
            json!("signer_pubkey_hex is required when signature_hex is provided"),
        ),
        (None, Some(_)) => (None, Value::Null),
        (None, None) => (None, Value::Null),
    };

    let any_checked =
        sha256_match.is_some() || watermark_match.is_some() || signature_match.is_some();
    let any_failed = sha256_match == Some(false)
        || watermark_match == Some(false)
        || signature_match == Some(false);
    let integrity_ok = any_checked && !any_failed;
    let verification_status = if !any_checked {
        "unverified"
    } else if any_failed {
        "failed"
    } else {
        "verified"
    };

    json!({
        "integrity_ok": integrity_ok,
        "verification_status": verification_status,
        "actual_sha256": actual_sha256,
        "expected_sha256": exp_sha,
        "sha256_match": sha256_match,
        "extracted_watermark": extracted_wm,
        "expected_watermark": exp_wm,
        "watermark_present": extracted_wm.is_some(),
        "watermark_match": watermark_match,
        "signature_match": signature_match,
        "signature_error": signature_error,
        "content_bytes": content.len(),
        "checked_at_epoch_s": now_epoch_s()
    })
}

#[derive(Debug, Clone, Default)]
pub struct SupportBundleOptions {
    pub allow_private_probe: bool,
    pub allowed_probe_url: Option<String>,
    pub redact_paths: bool,
    pub mask_evidence: bool,
    pub validate_all_rules: bool,
}

pub fn build_support_bundle(
    enterprise_cfg_path: Option<&Path>,
    server_url: Option<&str>,
    extra_notes: Option<&str>,
) -> Value {
    build_support_bundle_with_options(
        enterprise_cfg_path,
        server_url,
        extra_notes,
        &SupportBundleOptions::default(),
    )
}

fn redact_path_display(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    match norm.rsplit_once('/') {
        Some((_dir, name)) if !name.is_empty() => format!("<redacted>/{name}"),
        _ => "<redacted>".to_string(),
    }
}

pub fn build_support_bundle_with_options(
    enterprise_cfg_path: Option<&Path>,
    server_url: Option<&str>,
    extra_notes: Option<&str>,
    opts: &SupportBundleOptions,
) -> Value {
    let ts = now_epoch_s();
    let mut telemetry = collect_telemetry(false);
    if opts.redact_paths && !telemetry.binary_path.is_empty() {
        telemetry.binary_path = redact_path_display(&telemetry.binary_path);
    }
    let tier = if opts.validate_all_rules {
        crate::model::TierFilter::All
    } else {
        crate::model::TierFilter::Core
    };
    let built_rules = build_rules(&BuildOptions {
        category: None,
        tier,
        custom_rules_path: None,
    });
    let target_total = crate::model::TARGET_PER_CATEGORY * Category::ALL.len();
    let core_total_expected = Category::ALL.len() * crate::model::CORE_PER_CATEGORY;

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
        "name": if opts.validate_all_rules { "rule_engine_all_load" } else { "rule_engine_core_load" },
        "status": if opts.validate_all_rules {
            if built_rules.rules.len() >= target_total { "ok" } else { "warn" }
        } else if built_rules.rules.len() >= core_total_expected { "ok" } else { "warn" },
        "detail": if opts.validate_all_rules {
            format!("Loaded {} / {} total rules across {} categories", built_rules.rules.len(), target_total, Category::ALL.len())
        } else {
            format!("Loaded {} core rules across {} categories", built_rules.rules.len(), Category::ALL.len())
        }
    }));

    let mut effective_server_url = server_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut cfg_allowed_url: Option<String> = opts.allowed_probe_url.clone();

    let enterprise_config_json = match enterprise_cfg_path {
        Some(path) => {
            let shown_path = if opts.redact_paths {
                redact_path_display(&path.display().to_string())
            } else {
                path.display().to_string()
            };
            match std::fs::read_to_string(path) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(val) => {
                        if let Some(cfg_url) = val
                            .get("server_url")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if cfg_allowed_url.is_none() {
                                cfg_allowed_url = Some(cfg_url.to_string());
                            }
                            if effective_server_url.is_none() {
                                effective_server_url = Some(cfg_url.to_string());
                            }
                        }
                        let mut sanitized = sanitize_json_secrets(&val);
                        if let Some(obj) = sanitized.as_object_mut() {
                            obj.insert("configured".to_string(), json!(true));
                            obj.insert("config_path".to_string(), json!(shown_path));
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
                            "config_path": shown_path,
                            "error": "invalid_json"
                        })
                    }
                },
                Err(e) => {
                    let detail = if opts.redact_paths {
                        "Enterprise config unreadable".to_string()
                    } else {
                        format!("Enterprise config unreadable: {e}")
                    };
                    diagnostic_checks.push(json!({
                        "name": "enterprise_config",
                        "status": "warn",
                        "detail": detail
                    }));
                    json!({
                        "configured": false,
                        "config_path": shown_path,
                        "error": e.kind().to_string()
                    })
                }
            }
        }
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
            let probe = probe_server_health_with_policy(
                url,
                opts.allow_private_probe,
                cfg_allowed_url.as_deref(),
            );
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

    let core_loaded = if opts.validate_all_rules {
        built_rules
            .rules
            .iter()
            .filter(|r| r.tier == crate::model::Tier::Core)
            .count()
    } else {
        built_rules.rules.len()
    };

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
            "core_rules_loaded": core_loaded,
            "total_rules_loaded": built_rules.rules.len(),
            "validated_all_rules": opts.validate_all_rules,
            "core_per_category": crate::model::CORE_PER_CATEGORY,
            "target_per_category": crate::model::TARGET_PER_CATEGORY,
            "target_total_rules": target_total
        },
        "telemetry": telemetry,
        "enterprise_config": enterprise_config_json,
        "server_reachability": reachability,
        "diagnostic_checks": diagnostic_checks,
        "notes": sanitized_notes,
        "mask_evidence_enabled": opts.mask_evidence,
        "paths_redacted": opts.redact_paths,
        "redaction_notice": "All API keys, admin keys, tokens, passwords, private seeds, PEM keys, and URL credentials are strictly redacted."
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
        out.push_str(&format!(
            "\n## Operator Notes (Redacted)\n\n```\n{}\n```\n",
            notes.replace("```", "'''")
        ));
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

fn is_csv_formula_trigger(c: char) -> bool {
    matches!(c, '=' | '+' | '-' | '@' | '|')
}

fn is_csv_skip_ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{FEFF}' | '\x0b' | '\x0c')
}

fn csv_needs_neutralization(s: &str) -> bool {
    if matches!(
        s.chars().next(),
        Some('=' | '+' | '-' | '@' | '|' | '\t' | '\r' | '\n')
    ) {
        return true;
    }
    if let Some(first_non_ws) = s.chars().find(|&c| !is_csv_skip_ws(c)) {
        if is_csv_formula_trigger(first_non_ws) {
            return true;
        }
    }
    // Check embedded line breaks so multi-line cells cannot smuggle formula starts on line 2+.
    for segment in s.split(['\n', '\r']).skip(1) {
        if let Some(first_non_ws) = segment.chars().find(|&c| !is_csv_skip_ws(c)) {
            if is_csv_formula_trigger(first_non_ws) {
                return true;
            }
        }
    }
    false
}

pub fn csv_cell(s: &str) -> String {
    let starts_dangerous = csv_needs_neutralization(s);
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
    s.replace(['\r', '\n'], " ")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('`', "&#96;")
        .replace('|', "\\|")
}

fn escape_md_inline(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('`', "&#96;")
}

pub fn mask_secret_evidence(s: &str) -> String {
    redact_freeform_secrets(s)
}

fn ct_eq_hex_lower(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let la: Vec<u8> = ab.iter().map(|b| b.to_ascii_lowercase()).collect();
    let lb: Vec<u8> = bb.iter().map(|b| b.to_ascii_lowercase()).collect();
    ct_eq(&la, &lb)
}

fn is_secret_key_name(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('-', "_");
    if matches!(
        k.as_str(),
        "server_public_key_hex" | "public_key_hex" | "public_key" | "pubkey" | "signer_pubkey_hex"
    ) {
        return false;
    }
    k.contains("api_key")
        || k.contains("apikey")
        || k.contains("admin_key")
        || k.contains("adminkey")
        || k.contains("private_key")
        || k.contains("privatekey")
        || k.contains("signing_key")
        || k.contains("encryption_key")
        || k.contains("session_key")
        || k.contains("master_key")
        || k.contains("license_key")
        || k.contains("access_key")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("passphrase")
        || k == "seed"
        || k.ends_with("_seed")
        || k.contains("seed_hex")
        || k.contains("authorization")
        || k.contains("auth_header")
        || k.contains("credential")
        || k.contains("bearer")
        || k == "jwt"
        || k.ends_with("_jwt")
        || k.contains("cookie")
        || k == "hmac"
        || k.ends_with("_hmac")
        || k.contains("hmac_key")
        || k.contains("private_cert")
        || k.contains("client_cert")
        || k == "pem"
        || k.ends_with("_pem")
        || k == "dsn"
        || k.ends_with("_dsn")
        || k == "key_hex"
        || k.ends_with("_key_hex")
}

fn is_url_key_name(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('-', "_");
    matches!(
        k.as_str(),
        "server_url"
            | "url"
            | "endpoint"
            | "base_url"
            | "webhook_url"
            | "database_url"
            | "dsn"
            | "callback_url"
            | "redirect_url"
            | "proxy_url"
            | "api_url"
    )
}

fn looks_like_sensitive_url(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    let has_scheme = [
        "http://",
        "https://",
        "postgres://",
        "postgresql://",
        "mysql://",
        "redis://",
        "mongodb://",
        "amqp://",
    ]
    .iter()
    .any(|p| lower.starts_with(p));
    has_scheme && (s.contains('@') || s.contains('?'))
}

pub fn sanitize_json_secrets(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_url_key_name(k) {
                    if let Some(s) = v.as_str() {
                        out.insert(k.clone(), json!(sanitize_url(s)));
                    } else {
                        out.insert(k.clone(), sanitize_json_secrets(v));
                    }
                } else if is_secret_key_name(k) {
                    out.insert(k.clone(), json!("[REDACTED]"));
                } else {
                    out.insert(k.clone(), sanitize_json_secrets(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_json_secrets).collect()),
        Value::String(s) => {
            if looks_like_sensitive_url(s) {
                json!(sanitize_url(s))
            } else {
                json!(redact_freeform_secrets(s))
            }
        }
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

fn is_secret_token_prefix(lower: &str) -> bool {
    [
        "anv_",
        "adm_",
        "sk-",
        "sk_",
        "sk-ant-",
        "pk_live_",
        "rk_live_",
        "pk_test_",
        "rk_test_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "aiza",
        "glpat-",
        "akia",
        "asia",
        "eyj",
        "npm_",
        "hf_",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
}

fn is_hex64(tok: &str) -> bool {
    let trimmed = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn redact_line_secrets(line: &str) -> String {
    let trimmed_line = line.trim();
    let mut result_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    let mut prev_label_secret = false;

    for token in line.split(' ') {
        if token.is_empty() {
            result_tokens.push(String::new());
            continue;
        }
        if redact_next {
            let next_cleaned = token
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            if next_cleaned == "bearer" || next_cleaned == "basic" {
                result_tokens.push(token.to_string());
                redact_next = true;
            } else {
                result_tokens.push("[REDACTED]".to_string());
                redact_next = false;
            }
            prev_label_secret = false;
            continue;
        }

        let cleaned = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .to_ascii_lowercase();

        let unquoted = token.trim_matches(|c: char| c == '"' || c == '\'' || c == ',');
        if looks_like_sensitive_url(unquoted) {
            result_tokens.push(sanitize_url(unquoted));
            prev_label_secret = false;
            continue;
        }

        if let Some((scheme, val)) = token.split_once(':') {
            let sl = scheme
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            if sl == "bearer" || sl == "basic" {
                if val.is_empty() {
                    result_tokens.push(token.to_string());
                    redact_next = true;
                } else {
                    result_tokens.push(format!("{scheme}:[REDACTED]"));
                }
                prev_label_secret = false;
                continue;
            }
            if is_secret_key_name(&sl) {
                if val.is_empty() {
                    result_tokens.push(token.to_string());
                    redact_next = true;
                    prev_label_secret = true;
                } else {
                    result_tokens.push(format!("{scheme}:[REDACTED]"));
                    prev_label_secret = false;
                }
                continue;
            }
        }

        if cleaned == "bearer" || cleaned == "basic" {
            result_tokens.push(token.to_string());
            redact_next = true;
            prev_label_secret = false;
            continue;
        }

        if is_secret_token_prefix(&cleaned) || (prev_label_secret && is_hex64(token)) {
            result_tokens.push("[REDACTED]".to_string());
            prev_label_secret = false;
            continue;
        }

        if let Some((k, v)) = token.split_once('=') {
            let kn = k.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
            if is_secret_key_name(kn) {
                result_tokens.push(format!("{k}=[REDACTED]"));
                prev_label_secret = false;
                continue;
            }
            let vl = v
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            if is_secret_token_prefix(&vl) {
                result_tokens.push(format!("{k}=[REDACTED]"));
                prev_label_secret = false;
                continue;
            }
        }

        let is_secret_ctx = matches!(
            cleaned.as_str(),
            "seed" | "priv" | "private" | "secret" | "signing"
        ) || is_secret_key_name(&cleaned);
        prev_label_secret = is_secret_ctx || (prev_label_secret && trimmed_line.contains(':'));
        result_tokens.push(token.to_string());
    }

    result_tokens.join(" ")
}

fn redact_freeform_secrets(s: &str) -> String {
    let mut in_pem = false;
    let mut out_lines = Vec::new();
    for raw_line in s.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let upper = line.to_ascii_uppercase();
        if upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----") {
            in_pem = true;
            out_lines.push("[REDACTED_PEM_PRIVATE_KEY]".to_string());
            if upper.contains("-----END ") && upper.contains("PRIVATE KEY-----") {
                in_pem = false;
            }
            continue;
        }
        if in_pem {
            if upper.contains("-----END ") && upper.contains("PRIVATE KEY-----") {
                in_pem = false;
            }
            continue;
        }
        out_lines.push(redact_line_secrets(line));
    }
    out_lines.join("\n")
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        h.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "169.254.169.254"
            | "169.254.170.2"
            | "fd00:ec2::254"
    )
}

fn is_metadata_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_link_local()
                || v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_metadata_or_unspecified_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_unspecified()
                || (seg0 & 0xffc0) == 0xfe80
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

struct ParsedProbeUrl {
    is_https: bool,
    connect_host: String,
    port: u16,
    host_header: String,
}

fn parse_probe_url(raw_url: &str) -> Result<ParsedProbeUrl, &'static str> {
    let trimmed = raw_url.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid_url_control_chars");
    }
    let (is_https, default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else {
        return Err("invalid_scheme");
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority.split('?').next().unwrap_or(authority);
    let authority = authority.split('#').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err("missing_host");
    }
    if authority.contains('@') {
        return Err("userinfo_not_allowed");
    }

    let (connect_host, port, host_header) = if let Some(after) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after.split_once(']') else {
            return Err("invalid_ipv6_host");
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err("invalid_ipv6_host");
        }
        if tail.is_empty() {
            (ipv6.to_string(), default_port, format!("[{ipv6}]"))
        } else if let Some(p_str) = tail.strip_prefix(':') {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid_port");
            }
            let port: u16 = p_str.parse().map_err(|_| "invalid_port")?;
            (ipv6.to_string(), port, format!("[{ipv6}]:{port}"))
        } else {
            return Err("invalid_authority");
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err("invalid_host");
        }
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid_port");
        }
        let port: u16 = p_str.parse().map_err(|_| "invalid_port")?;
        (h.to_string(), port, format!("{h}:{port}"))
    } else {
        (authority.to_string(), default_port, authority.to_string())
    };

    Ok(ParsedProbeUrl {
        is_https,
        connect_host,
        port,
        host_header,
    })
}

fn urls_match_origin(a: &ParsedProbeUrl, b_raw: &str) -> bool {
    let Ok(b) = parse_probe_url(b_raw) else {
        return false;
    };
    a.is_https == b.is_https
        && a.port == b.port
        && a.connect_host.eq_ignore_ascii_case(&b.connect_host)
}

fn find_safe_curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            let candidate = PathBuf::from(sys_root).join("System32").join("curl.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        for p in [
            "/usr/bin/curl",
            "/bin/curl",
            "/usr/local/bin/curl",
            "/opt/homebrew/bin/curl",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        None
    }
}

fn escape_curl_config_value(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_curl_resolve_entry(parsed: &ParsedProbeUrl, pinned_ip: IpAddr) -> Option<String> {
    if parsed.connect_host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let addr = match pinned_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    Some(format!("{}:{}:{addr}", parsed.connect_host, parsed.port))
}

fn probe_https_via_curl(parsed: &ParsedProbeUrl, pinned_ip: IpAddr) -> Value {
    let Some(curl_bin) = find_safe_curl() else {
        return json!({
            "checked": false,
            "reachable": false,
            "status": "https_probe_unavailable",
            "note": "System curl not found; HTTPS probe skipped"
        });
    };
    let target_url = format!("https://{}/health", parsed.host_header);
    let dev_null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let resolve_line = match build_curl_resolve_entry(parsed, pinned_ip) {
        Some(entry) => format!("resolve = \"{}\"\n", escape_curl_config_value(&entry)),
        None => String::new(),
    };
    let cfg = format!(
        "url = \"{}\"\n{resolve_line}proto = \"=https\"\nmax-redirs = 0\nconnect-timeout = 2\nmax-time = 3\nsilent\noutput = \"{dev_null}\"\nwrite-out = \"%{{http_code}}\"\n",
        escape_curl_config_value(&target_url)
    );
    let mut child = match Command::new(curl_bin)
        .args(["--config", "-", "--tlsv1.2", "--globoff"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "checked": false,
                "reachable": false,
                "status": "https_probe_spawn_failed",
                "error": e.kind().to_string()
            });
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(cfg.as_bytes()) {
            let _ = child.wait();
            return json!({
                "checked": false,
                "reachable": false,
                "status": "https_probe_write_failed",
                "error": e.kind().to_string()
            });
        }
    }
    match child.wait_with_output() {
        Ok(out) => {
            let code_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let reachable = out.status.success() && code_str == "200";
            json!({
                "checked": true,
                "reachable": reachable,
                "status": if code_str.is_empty() { "curl_failed".to_string() } else { format!("HTTP {code_str}") }
            })
        }
        Err(e) => json!({
            "checked": true,
            "reachable": false,
            "status": "https_probe_failed",
            "error": e.kind().to_string()
        }),
    }
}

fn validate_resolved_ips(
    addrs: &[SocketAddr],
    allow_private_probe: bool,
    matches_allowed: bool,
) -> Result<SocketAddr, &'static str> {
    let Some(&first) = addrs.first() else {
        return Err("no_address");
    };
    for sock in addrs {
        let ip = sock.ip();
        if is_metadata_or_unspecified_ip(ip) {
            return Err("ssrf_blocked_metadata_ip");
        }
        if is_private_or_loopback_ip(ip) && !allow_private_probe && !matches_allowed {
            return Err("ssrf_blocked_private_ip");
        }
    }
    Ok(first)
}

fn resolve_and_validate_probe_addr(
    parsed: &ParsedProbeUrl,
    allow_private_probe: bool,
    allowed_probe_url: Option<&str>,
) -> Result<SocketAddr, &'static str> {
    if is_cloud_metadata_host(&parsed.connect_host) {
        return Err("ssrf_blocked_metadata_host");
    }
    let matches_allowed = allowed_probe_url.is_some_and(|u| urls_match_origin(parsed, u));
    let addrs: Vec<SocketAddr> = (parsed.connect_host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|_| "dns_failed")?
        .collect();
    validate_resolved_ips(&addrs, allow_private_probe, matches_allowed)
}

#[allow(dead_code)]
fn probe_server_health(raw_url: &str) -> Value {
    probe_server_health_with_policy(raw_url, false, None)
}

pub fn probe_server_health_with_policy(
    raw_url: &str,
    allow_private_probe: bool,
    allowed_probe_url: Option<&str>,
) -> Value {
    let parsed = match parse_probe_url(raw_url) {
        Ok(p) => p,
        Err(code) => {
            return json!({
                "checked": false,
                "reachable": false,
                "status": code
            });
        }
    };

    let sock =
        match resolve_and_validate_probe_addr(&parsed, allow_private_probe, allowed_probe_url) {
            Ok(s) => s,
            Err(code) => {
                return json!({
                    "checked": code == "dns_failed" || code == "no_address",
                    "reachable": false,
                    "status": code
                });
            }
        };

    if parsed.is_https {
        return probe_https_via_curl(&parsed, sock.ip());
    }

    let timeout = Duration::from_secs(2);
    let mut stream = match TcpStream::connect_timeout(&sock, timeout) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "checked": true,
                "reachable": false,
                "status": "connect_failed",
                "error": e.kind().to_string()
            });
        }
    };
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return json!({
            "checked": true,
            "reachable": false,
            "status": "timeout_setup_failed"
        });
    }

    let req = format!(
        "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: anvarea-support-bundle\r\n\r\n",
        parsed.host_header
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
        owasp_breakdown.insert(
            "A07:2021-Identification and Authentication Failures".to_string(),
            1,
        );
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
                let bad =
                    verify_report_integrity(&tampered, Some(&rep.sha256_seal), Some("wm-acme-001"));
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
        assert!(rep
            .content
            .contains("&lt;script&gt;alert(&#39;org&#39;)&lt;/script&gt;"));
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
                ..Default::default()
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
        let base = mk(
            "base",
            vec![rule("R1", Severity::High, 2), rule("R2", Severity::Low, 1)],
        );
        let curr = mk(
            "curr",
            vec![
                rule("R1", Severity::High, 4),
                rule("R3", Severity::Critical, 1),
            ],
        );

        let diff = generate_diff_report(&base, &curr, ReportFormat::Json, Some("wm-diff"));
        let v: Value = serde_json::from_str(&diff.content).expect("diff json");
        assert_eq!(v["summary"]["new_rules"], 1);
        assert_eq!(v["summary"]["resolved_rules"], 1);
        assert_eq!(v["summary"]["increased_rules"], 1);
        assert!(diff.score < 100);
        let check =
            verify_report_integrity(&diff.content, Some(&diff.sha256_seal), Some("wm-diff"));
        assert_eq!(check["integrity_ok"], true);
    }

    #[test]
    fn support_bundle_strictly_redacts_secrets() {
        let dir = std::env::temp_dir().join(format!("anvarea-sb-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("enterprise.json");
        let secret_key = ["anv_", "live_super_secret_token_value_12345"].concat();
        let admin_secret = ["adm_", "very_secret_98765"].concat();
        let cfg_pw = ["pass", "word"].concat();
        let cfg_url = ["http://user:", "hun", "ter2@127.0.0.1:9?api_key=leakme"].concat();
        let hook_url = [
            "https://hookuser:",
            "hookpass",
            "@example.com/hook?tok=whleak",
        ]
        .concat();
        let nested_note = ["used adm_", "note_leak_999"].concat();
        let fake_pem = [
            "-----BEGIN ",
            "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END ",
            "PRIVATE KEY-----",
        ]
        .concat();
        let fake_gh = ["gho_", "abcDEF1234567890"].concat();
        let fake_hex_seed = "ab".repeat(32);
        let cfg = json!({
            "server_url": cfg_url,
            "webhook_url": hook_url,
            "server_public_key_hex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "api_key": secret_key,
            "x-api-key": "hyphen-secret-val",
            "admin_key": admin_secret,
            "signing-key": "sigkey-val-xyz",
            "nested": {
                cfg_pw: "topsecretvalue",
                "seed_hex": "deadbeef",
                "note": nested_note
            },
            "license_id": "lic-123",
            "tenant_id": "ten-456",
            "strict_anti_re": false
        });
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let notes = format!(
            "Authorization: Bearer super_bearer_secret\nBasic dXNlcjpwYXNz\ntoken=abc12345\napi-key: colonsecret\nseed: {fake_hex_seed}\n{fake_gh}\n{fake_pem}\nanv_{}\nadm_{}",
            "key_xyz", "freeform_leak_555"
        );
        let bundle = build_support_bundle(Some(&cfg_path), None, Some(&notes));
        let raw = serde_json::to_string(&bundle).unwrap();
        let md = format_support_bundle_markdown(&bundle);

        let _ = std::fs::remove_dir_all(&dir);

        for secret in [
            secret_key.as_str(),
            admin_secret.as_str(),
            "ter2",
            "leakme",
            "hookpass",
            "whleak",
            "hyphen-secret-val",
            "sigkey-val-xyz",
            "topsecretvalue",
            "deadbeef",
            "super_bearer_secret",
            "dXNlcjpwYXNz",
            "abc12345",
            "colonsecret",
            fake_hex_seed.as_str(),
            fake_gh.as_str(),
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
            "key_xyz",
            "note_leak_999",
            "freeform_leak_555",
        ] {
            assert!(!raw.contains(secret), "bundle leaked secret: {secret}");
            assert!(
                !md.contains(secret),
                "markdown bundle leaked secret: {secret}"
            );
        }
        assert!(raw.contains("[REDACTED]"));
        assert!(raw.contains("[REDACTED_PEM_PRIVATE_KEY]"));
        assert!(raw.contains("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"));
        assert!(bundle["notes"].as_str().is_some_and(|n| n.contains('\n')));
        assert!(md.contains("# Anvarea Enterprise Support Bundle"));
        assert!(bundle["bundle_sha256"].as_str().map(str::len) == Some(64));
    }

    #[test]
    fn empty_verify_returns_false_and_ed25519_report_signing_roundtrips() {
        let audit = sample_audit();
        let opts = ReportOptions {
            framework: ComplianceFramework::Gdpr,
            format: ReportFormat::Html,
            organization: Some("Acme EU".to_string()),
            watermark_id: Some("wm-eu-1".to_string()),
            receipt_id: Some("rcpt-eu-1".to_string()),
            include_remediation: true,
            max_findings: 50,
        };
        let attestation = ReportAttestation {
            commit_sha: Some("deadbeef1234".to_string()),
            branch: Some("main".to_string()),
            repo_uri: Some("https://example.com/acme/app".to_string()),
            auditor: Some("SecOps".to_string()),
            not_applicable_controls: vec!["Art. 33".to_string()],
            ..Default::default()
        };
        let mut rep =
            generate_compliance_report_with_attestation(&audit, &opts, Some(&attestation));
        assert!(rep.content.contains("@media print"));
        assert_eq!(rep.controls_not_applicable, 1);

        // Unverified when no expected seal/watermark/signature supplied.
        let empty = verify_report_integrity(&rep.content, None, None);
        assert_eq!(empty["integrity_ok"], false);
        assert_eq!(empty["verification_status"], "unverified");

        // Ed25519 report signing + verification + tamper rejection.
        let kp = crate::crypto::ed25519_keypair_from_seed(&[0x33u8; 32]);
        sign_report_with_keypair(&mut rep, &kp);
        let ok = verify_report_integrity_with_signature(
            &rep.content,
            Some(&rep.sha256_seal),
            rep.watermark_id.as_deref(),
            Some(&rep.report_id),
            rep.signature_hex.as_deref(),
            rep.signer_pubkey_hex.as_deref(),
        );
        assert_eq!(ok["integrity_ok"], true);
        assert_eq!(ok["verification_status"], "verified");
        assert_eq!(ok["signature_match"], true);

        let tampered = format!("{}\n", rep.content);
        let bad = verify_report_integrity_with_signature(
            &tampered,
            Some(&rep.sha256_seal),
            rep.watermark_id.as_deref(),
            Some(&rep.report_id),
            rep.signature_hex.as_deref(),
            rep.signer_pubkey_hex.as_deref(),
        );
        assert_eq!(bad["integrity_ok"], false);
        assert_eq!(bad["verification_status"], "failed");
        assert_eq!(bad["signature_match"], false);
    }

    #[test]
    fn csv_edge_cases_and_sarif_uri_normalization_and_ssrf_guards() {
        // Vertical tab, Unicode BOM, pipe, multiline formula injection.
        assert!(csv_cell("\x0b=1+1").starts_with("\"'"));
        assert!(csv_cell("\u{FEFF}=CMD").starts_with("\"'"));
        assert!(csv_cell("\u{00A0}+1").starts_with("\"'"));
        assert!(csv_cell("|calc").starts_with("\"'"));
        assert!(csv_cell("safe\n=CMD|'/C calc'!A0").starts_with("\"'"));
        assert!(csv_cell("safe\r  @SUM(1)").starts_with("\"'"));
        assert_eq!(csv_cell("plain_ok"), "plain_ok");

        // Windows SARIF URIs & percent encoding.
        assert_eq!(
            normalize_sarif_uri("src\\dir name\\app #1.rs"),
            "src/dir%20name/app%20%231.rs"
        );
        assert_eq!(
            normalize_sarif_uri("C:\\Users\\dev\\repo\\main.rs"),
            "file:///C:/Users/dev/repo/main.rs"
        );
        assert_eq!(normalize_sarif_uri("./src/lib.rs"), "src/lib.rs");

        // SSRF & CRLF header injection guards.
        let crlf = probe_server_health_with_policy("http://example.com\r\nX-Inject: 1", true, None);
        assert_eq!(crlf["reachable"], false);
        assert_eq!(crlf["status"], "invalid_url_control_chars");

        let meta =
            probe_server_health_with_policy("http://169.254.169.254/latest/meta-data", true, None);
        assert_eq!(meta["reachable"], false);
        assert_eq!(meta["status"], "ssrf_blocked_metadata_host");

        let loop_blocked = probe_server_health_with_policy("http://127.0.0.1:8890", false, None);
        assert_eq!(loop_blocked["reachable"], false);
        assert_eq!(loop_blocked["status"], "ssrf_blocked_private_ip");

        let ipv6_no_port = parse_probe_url("http://[::1]");
        assert!(ipv6_no_port.is_ok());
        assert_eq!(ipv6_no_port.as_ref().map(|p| p.port), Ok(80));
        let userinfo = parse_probe_url("http://u:p@example.com");
        assert_eq!(userinfo.err(), Some("userinfo_not_allowed"));

        // Multi-IP SSRF validation: ANY metadata/private IP in answer list must reject.
        let pub_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let meta_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443);
        let priv_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443);
        assert_eq!(
            validate_resolved_ips(&[pub_ip, meta_ip], true, true),
            Err("ssrf_blocked_metadata_ip")
        );
        assert_eq!(
            validate_resolved_ips(&[pub_ip, priv_ip], false, false),
            Err("ssrf_blocked_private_ip")
        );
        assert_eq!(validate_resolved_ips(&[pub_ip], false, false), Ok(pub_ip));
        assert_eq!(validate_resolved_ips(&[], false, false), Err("no_address"));

        // Curl resolve pinning (IPv4, bracketed IPv6, and literal IP skip).
        let dom = parse_probe_url("https://api.example.com:8443/health").expect("parse dom");
        assert_eq!(
            build_curl_resolve_entry(&dom, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Some("api.example.com:8443:93.184.216.34".to_string())
        );
        assert_eq!(
            build_curl_resolve_entry(
                &dom,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
            ),
            Some("api.example.com:8443:[2001:db8::1]".to_string())
        );
        let lit = parse_probe_url("https://[::1]:8443/health").expect("parse lit");
        assert_eq!(
            build_curl_resolve_entry(&lit, IpAddr::V6(Ipv6Addr::LOCALHOST)),
            None
        );

        // New frameworks & SARIF compliance fields.
        assert_eq!(ComplianceFramework::ALL.len(), 11);
        for fw in ["gdpr", "dora", "eu-cra", "fedramp", "owasp-asvs"] {
            assert!(ComplianceFramework::from_str(fw).is_some(), "missing {fw}");
        }
        let audit = sample_audit();
        let sarif_rep = generate_compliance_report_with_attestation(
            &audit,
            &ReportOptions {
                framework: ComplianceFramework::Nist,
                format: ReportFormat::Sarif,
                organization: Some("Acme".to_string()),
                watermark_id: None,
                receipt_id: None,
                include_remediation: true,
                max_findings: 50,
            },
            Some(&ReportAttestation {
                commit_sha: Some("abc123".to_string()),
                branch: Some("main".to_string()),
                repo_uri: Some("https://example.com/org/repo".to_string()),
                ..Default::default()
            }),
        );
        let sarif: Value = serde_json::from_str(&sarif_rep.content).expect("valid sarif");
        assert!(sarif["runs"][0]["taxonomies"].is_array());
        assert!(sarif["runs"][0]["invocations"][0]["executionSuccessful"] == true);
        assert!(sarif["runs"][0]["versionControlProvenance"].is_array());
        assert!(
            sarif["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"]
                .is_string()
        );
        assert!(
            sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"]
                .is_string()
        );

        // Security suppressions are never hidden by CWE-693.
        let mut sup_audit = sample_audit();
        sup_audit.posture_findings.push(SecurityPostureFinding {
            id: "POSTURE-SUP".to_string(),
            cwe: "CWE-693".to_string(),
            owasp: "A05:2021-Security Misconfiguration".to_string(),
            severity: Severity::Medium,
            area: "ci-cd".to_string(),
            title: "CI protection gap".to_string(),
            remediation: "Fix CI".to_string(),
            file: ".github/workflows/ci.yml".to_string(),
            line: Some(1),
            evidence: "permissions: write-all".to_string(),
        });
        let ctrls = evaluate_controls(ComplianceFramework::Soc2, &sup_audit, None);
        let cc72 = ctrls
            .iter()
            .find(|c| c.control_id == "CC7.2")
            .expect("CC7.2");
        assert!(
            cc72.finding_count >= 2,
            "expected posture + suppression counted, got {}",
            cc72.finding_count
        );
    }
}
