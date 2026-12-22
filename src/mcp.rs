use crate::anti_re::collect_telemetry;
use crate::engine::{filter_scan_report, AuditEngine};
use crate::enterprise::client::{verify_scan_receipt, ClientConfig, EnterpriseClient, SignedScanReceipt};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, pricing_catalog, PlanTier, ScanOperation,
};
use crate::mcp_reports::{
    build_support_bundle, compliance_frameworks_catalog, format_support_bundle_markdown,
    generate_compliance_report, sanitize_json_secrets, verify_report_integrity,
    ComplianceFramework, ReportFormat, ReportOptions,
};
use crate::model::{Category, LangGroup, ScanConfig, Severity, Tier, TierFilter};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::run_security_audit;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    Newline,
    ContentLength,
}

pub struct McpServer {
    engine: AuditEngine,
}

impl McpServer {
    pub fn new(engine: AuditEngine) -> Self {
        Self { engine }
    }

    pub fn from_defaults() -> Self {
        let built = build_rules(&BuildOptions::default());
        Self::new(AuditEngine::new(built.rules))
    }

    pub fn run_stdio(&self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut out = stdout.lock();
        self.serve_io(&mut reader, &mut out)
    }

    /// Reads JSON-RPC messages supporting both newline-delimited JSON and LSP-style `Content-Length:` framing.
    pub fn serve_io<R: BufRead, W: Write>(&self, reader: &mut R, out: &mut W) -> io::Result<()> {
        loop {
            let mut line = String::new();
            let bytes_read = reader.read_line(&mut line)?;
            if bytes_read == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let (raw_json, framing) = if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                let mut content_len: usize = trimmed["content-length:".len()..]
                    .trim()
                    .parse()
                    .unwrap_or(0);
                // Consume remaining headers until empty separator line.
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr)? == 0 || hdr == "\r\n" || hdr == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(content_len);
                        }
                    }
                }
                let capped = content_len.min(8 * 1024 * 1024);
                let mut buf = vec![0u8; capped];
                reader.read_exact(&mut buf)?;
                (
                    String::from_utf8_lossy(&buf).into_owned(),
                    FramingMode::ContentLength,
                )
            } else {
                (trimmed.to_string(), FramingMode::Newline)
            };

            let req = match serde_json::from_str::<Value>(&raw_json) {
                Ok(v) => v,
                Err(_) => {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "Parse error: invalid JSON" }
                    });
                    write_framed(out, &err, framing)?;
                    continue;
                }
            };

            if let Some(resp) = self.handle_request(&req) {
                write_framed(out, &resp, framing)?;
            }
        }
        Ok(())
    }

    pub fn handle_request(&self, req: &Value) -> Option<Value> {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        if id.is_none() && method.starts_with("notifications/") {
            return None;
        }
        let id_val = id.unwrap_or(Value::Null);

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "anvarea",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": Self::tool_definitions() })),
            "tools/call" => self.handle_tool_call(req.get("params").unwrap_or(&Value::Null)),
            "prompts/list" => Ok(json!({ "prompts": Self::prompt_definitions() })),
            "prompts/get" => Self::handle_prompt_get(req.get("params").unwrap_or(&Value::Null)),
            "resources/list" => Ok(json!({
                "resources": [
                    {
                        "uri": "anvarea://stats",
                        "name": "Anvarea Rule Statistics",
                        "description": "Rule distribution across all 8 categories, severities, and 44 language groups",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://categories",
                        "name": "Anvarea Audit Categories",
                        "description": "List of all 8 static & security audit categories",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://pricing",
                        "name": "Anvarea Enterprise Pricing Catalog",
                        "description": "Integer micro-USD pricing plans, included scans, discounts, and per-scan operation rates",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://compliance-frameworks",
                        "name": "Anvarea Compliance Frameworks",
                        "description": "Control mapping catalog for SOC 2 Type II, ISO/IEC 27001:2022, PCI-DSS v4.0, HIPAA, NIST SSDF/800-53, and Executive Risk Scorecard",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://enterprise/status",
                        "name": "Anvarea Enterprise & Integrity Status",
                        "description": "Live anti-RE telemetry and sanitized enterprise configuration/server status (secrets redacted)",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://support/guide",
                        "name": "Anvarea Enterprise Support Guide",
                        "description": "Operational guide covering all 14 MCP tools, 6 resources, 7 prompts, troubleshooting, and redacted support bundles",
                        "mimeType": "text/markdown"
                    }
                ]
            })),
            "resources/read" => {
                let uri = req
                    .get("params")
                    .and_then(|p| p.get("uri"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match uri {
                    "anvarea://stats" => Ok(json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": serde_json::to_string_pretty(&self.stats_json()).unwrap_or_default()
                        }]
                    })),
                    "anvarea://categories" => Ok(json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": serde_json::to_string_pretty(&Self::categories_json()).unwrap_or_default()
                        }]
                    })),
                    "anvarea://pricing" => Ok(json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": serde_json::to_string_pretty(&pricing_catalog()).unwrap_or_default()
                        }]
                    })),
                    "anvarea://compliance-frameworks" => Ok(json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": serde_json::to_string_pretty(&compliance_frameworks_catalog()).unwrap_or_default()
                        }]
                    })),
                    "anvarea://enterprise/status" => {
                        let cfg_path = default_enterprise_config_path();
                        let status = enterprise_status_payload(cfg_path.as_deref(), false, false);
                        Ok(json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": serde_json::to_string_pretty(&status).unwrap_or_default()
                            }]
                        }))
                    }
                    "anvarea://support/guide" => Ok(json!({
                        "contents": [{
                            "uri": uri,
                            "mimeType": "text/markdown",
                            "text": support_guide_markdown()
                        }]
                    })),
                    _ => Err((-32602, format!("Unknown resource URI: {uri}"))),
                }
            }
            _ => Err((-32601, format!("Method not found: {method}"))),
        };

        match result {
            Ok(val) => Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": val
            })),
            Err((code, msg)) => Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": code, "message": msg }
            })),
        }
    }

    fn prompt_definitions() -> Value {
        json!([
            {
                "name": "full-security-audit",
                "description": "Guide an AI agent through a complete OWASP Top 10 + CWE security audit and remediation plan using Anvarea.",
                "arguments": [
                    { "name": "path", "description": "Repository path to audit", "required": true }
                ]
            },
            {
                "name": "audit-suppressions",
                "description": "Audit every #[allow(...)], @ts-ignore, eslint-disable, # noqa, //nolint, and NOSONAR suppression in a codebase.",
                "arguments": [
                    { "name": "path", "description": "Repository path to scan", "required": true }
                ]
            },
            {
                "name": "pr-review-checklist",
                "description": "Run logic-bug, error-swallowing, concurrency, and speed checks on changed code.",
                "arguments": [
                    { "name": "path", "description": "Repository path to review", "required": true }
                ]
            },
            {
                "name": "executive_security_brief",
                "description": "Generate a board-ready executive risk scorecard summarizing score, grade, top risks, and SLA remediation windows.",
                "arguments": [
                    { "name": "path", "description": "Repository path to assess", "required": true },
                    { "name": "organization", "description": "Organization name for report header", "required": false }
                ]
            },
            {
                "name": "compliance_gap_remediation",
                "description": "Audit compliance control gaps (SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST) and produce a prioritized remediation plan.",
                "arguments": [
                    { "name": "path", "description": "Repository path to audit", "required": true },
                    { "name": "framework", "description": "Compliance framework: soc2, iso27001, pci-dss, hipaa, nist, executive", "required": false }
                ]
            },
            {
                "name": "enterprise_onboarding_checklist",
                "description": "Guide a team through Anvarea Enterprise onboarding: pricing estimation, integrity check, seat activation, and support readiness.",
                "arguments": [
                    { "name": "organization", "description": "Organization name", "required": false },
                    { "name": "plan", "description": "Target plan tier: pay_as_you_go, starter, growth, enterprise", "required": false }
                ]
            },
            {
                "name": "incident_triage_report",
                "description": "Triage active security findings, verify report integrity/watermarks, and assemble a redacted support bundle for incident response.",
                "arguments": [
                    { "name": "path", "description": "Repository path under investigation", "required": true },
                    { "name": "severity", "description": "Minimum severity threshold (default: high)", "required": false }
                ]
            }
        ])
    }

    fn handle_prompt_get(params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "Missing prompt name".to_string()))?;
        let args = params.get("arguments").unwrap_or(&Value::Null);
        let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
        let org = args
            .get("organization")
            .and_then(Value::as_str)
            .unwrap_or("your organization");
        let framework = args
            .get("framework")
            .and_then(Value::as_str)
            .unwrap_or("soc2");
        let plan = args.get("plan").and_then(Value::as_str).unwrap_or("growth");
        let severity = args
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("high");

        let text = match name {
            "full-security-audit" => format!(
                "Run Anvarea's `security_audit` tool on `{path}`. Summarize the security grade, Critical/High OWASP & CWE findings, repository posture issues (CI/CD, Docker, manifests, secrets), and security suppressions, then propose prioritized fixes."
            ),
            "audit-suppressions" => format!(
                "Run Anvarea's `scan_directory` tool on `{path}` with `category: \"suppressions-allows\"`. Review every #[allow(...)], @ts-ignore, eslint-disable, # noqa, //nolint, and NOSONAR hit and classify each as justified or needing removal."
            ),
            "pr-review-checklist" => format!(
                "Run Anvarea's `scan_directory` tool on `{path}` with `min_severity: \"high\"`. Focus on `logic-bugs-flaws`, `error-swallowing`, `concurrency-memory-safety`, and `performance-resources` and report actionable fixes with file:line citations."
            ),
            "executive_security_brief" => format!(
                "Call `generate_report` on `{path}` with `framework: \"executive\"`, `format: \"markdown\"`, and `organization: \"{org}\"`. Present the 0-100 risk score, letter grade, failing pillars, SLA remediation windows (P0 24h / P1 72h-7d / P2 30d), and top 5 leadership actions. Cite the SHA-256 report seal."
            ),
            "compliance_gap_remediation" => format!(
                "Call `compliance_audit` on `{path}` with `framework: \"{framework}\"`. Group every FAIL and WARN control with its mapped CWEs, posture findings, and SLA window, then propose concrete code/config remediations in priority order."
            ),
            "enterprise_onboarding_checklist" => format!(
                "Prepare an Anvarea Enterprise onboarding plan for {org} on the `{plan}` plan: (1) call `enterprise_status` to check binary integrity and anti-RE telemetry, (2) call `estimate_scan_cost` with `plan: \"{plan}\"` for typical repo scans, (3) outline server setup, tenant creation, seat activation, and binary SHA-256 allowlisting, and (4) call `support_bundle` (`format: \"markdown\"`) to confirm diagnostic readiness with secrets redacted."
            ),
            "incident_triage_report" => format!(
                "Run `security_audit` and `export_sarif_report` on `{path}` with `min_severity: \"{severity}\"`. Summarize immediate containment actions for secrets, CI/CD, and injection findings, verify any prior report via `verify_report`, and generate a redacted `support_bundle` for escalation."
            ),
            other => return Err((-32602, format!("Unknown prompt: {other}"))),
        };

        Ok(json!({
            "description": format!("Anvarea workflow prompt: {name}"),
            "messages": [{
                "role": "user",
                "content": { "type": "text", "text": text }
            }]
        }))
    }

    fn tool_definitions() -> Value {
        json!([
            {
                "name": "scan_directory",
                "description": "Scan a local repository or directory with Anvarea's 160,000 linear-time multi-language static audit rules (security, logic bugs, error swallowing, #[allow]/linter suppressions, performance, code quality, concurrency/memory safety, i18n/text).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to scan" },
                        "category": { "type": "string", "description": "Optional category filter: security-secrets, logic-bugs-flaws, error-swallowing, suppressions-allows, performance-resources, code-quality-maintainability, concurrency-memory-safety, i18n-text-patterns" },
                        "tier": { "type": "string", "enum": ["all", "core", "expanded"], "description": "Rule tier (default: all)" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "lang": { "type": "string", "description": "Optional language group filter (e.g. rust, ts, python, go)" },
                        "exclude": { "type": "array", "items": { "type": "string" }, "description": "Optional path patterns to exclude" },
                        "max_samples": { "type": "integer", "description": "Max sample file:line locations per rule (default: 5)" },
                        "top_rules": { "type": "integer", "description": "Max triggered rules returned in response (default: 40)" },
                        "no_git": { "type": "boolean", "description": "Walk filesystem directly instead of using git ls-files" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "scan_snippet",
                "description": "Audit an in-memory code snippet or file contents for logic bugs, error swallowing, #[allow]/linter suppressions, security flaws, concurrency issues, and performance traps.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "filename": { "type": "string", "description": "Virtual filename with extension for language detection (e.g. src/main.rs, app.ts, script.py)" },
                        "code": { "type": "string", "description": "Source code text to analyze" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "category": { "type": "string", "description": "Optional category filter" },
                        "tier": { "type": "string", "enum": ["all", "core", "expanded"] }
                    },
                    "required": ["filename", "code"]
                }
            },
            {
                "name": "security_audit",
                "description": "Run a full OWASP Top 10 + CWE security audit on a repository, combining 20,000 security/secret code rules, security-suppression detection, and structural posture checks (tracked secrets, GitHub Actions, Dockerfiles, mobile manifests, supply-chain) with a 0-100 score, A+-F grade, and prioritized remediation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "exclude": { "type": "array", "items": { "type": "string" } },
                        "no_git": { "type": "boolean", "description": "Walk filesystem directly instead of using git ls-files" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "explain_rule",
                "description": "Return the full regex pattern, category, language group, severity, and rationale for any Anvarea rule ID (e.g. SUP-CORE-001, SWL-CORE-006, LOG-CORE-020).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "rule_id": { "type": "string", "description": "Rule ID such as SUP-CORE-001" }
                    },
                    "required": ["rule_id"]
                }
            },
            {
                "name": "search_rules",
                "description": "Search Anvarea's 160,000 rules by keyword, category, language, or tier.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Substring to match against rule ID, pattern, or message" },
                        "category": { "type": "string" },
                        "lang": { "type": "string" },
                        "tier": { "type": "string", "enum": ["core", "expanded"] },
                        "limit": { "type": "integer", "description": "Max results (default: 25, max: 200)" }
                    }
                }
            },
            {
                "name": "get_stats",
                "description": "Return Anvarea framework metadata, rule counts by category and severity, and all 44 supported language groups.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "generate_report",
                "description": "Run a security audit and generate a sealed, optionally watermarked compliance or executive report in Markdown, HTML, JSON, SARIF 2.1.0, or CSV.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "executive"], "description": "Compliance framework (default: executive)" },
                        "format": { "type": "string", "enum": ["markdown", "html", "json", "sarif", "csv"], "description": "Report output format (default: markdown)" },
                        "organization": { "type": "string", "description": "Organization display name" },
                        "watermark_id": { "type": "string", "description": "Optional forensic watermark ID to embed" },
                        "receipt_id": { "type": "string", "description": "Optional signed enterprise receipt ID" },
                        "include_remediation": { "type": "boolean", "description": "Include prioritized remediation guidance (default: true)" },
                        "max_findings": { "type": "integer", "description": "Maximum findings included (default: 100)" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "exclude": { "type": "array", "items": { "type": "string" } },
                        "no_git": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "compliance_audit",
                "description": "Evaluate a repository against SOC 2 Type II, ISO 27001:2022, PCI-DSS v4.0, HIPAA, NIST SSDF/800-53, or Executive Risk Scorecard controls and return structured pass/warning/fail control status with SLA windows and SHA-256 seal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "executive"], "description": "Compliance framework (default: soc2)" },
                        "organization": { "type": "string" },
                        "watermark_id": { "type": "string" },
                        "receipt_id": { "type": "string" },
                        "max_findings": { "type": "integer", "description": "Maximum findings per section (default: 50)" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "exclude": { "type": "array", "items": { "type": "string" } },
                        "no_git": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "estimate_scan_cost",
                "description": "Calculate an exact integer micro-USD price quote for an Anvarea Enterprise scan or compliance report across plan tiers.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "operation": { "type": "string", "enum": ["snippet", "standard_scan", "security_audit", "compliance_report", "mcp_report"], "description": "Scan operation (default: security_audit)" },
                        "plan": { "type": "string", "enum": ["pay_as_you_go", "starter", "growth", "enterprise"], "description": "Billing plan tier (default: pay_as_you_go)" },
                        "file_count": { "type": "integer", "description": "Estimated file count (default: 100)" },
                        "loc_estimate": { "type": "integer", "description": "Estimated lines of code (default: 10000)" },
                        "category_count": { "type": "integer", "description": "Number of audit categories enabled (default: 8)" }
                    }
                }
            },
            {
                "name": "enterprise_status",
                "description": "Collect local anti-RE binary integrity telemetry and sanitized enterprise configuration/license/server status (API keys strictly redacted).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string", "description": "Optional path to enterprise client config JSON" },
                        "strict_anti_re": { "type": "boolean", "description": "Evaluate telemetry in strict mode (default: false)" },
                        "check_server": { "type": "boolean", "description": "Check live server /health and /v1/usage when configured (default: true)" }
                    }
                }
            },
            {
                "name": "verify_report",
                "description": "Verify a report's SHA-256 seal, extract/verify its forensic watermark, and optionally verify an Ed25519 SignedScanReceipt.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "content": { "type": "string", "description": "Full report content string to verify" },
                        "expected_sha256": { "type": "string", "description": "Expected 64-hex SHA-256 seal" },
                        "expected_watermark": { "type": "string", "description": "Expected forensic watermark ID" },
                        "receipt": { "type": "object", "description": "Optional SignedScanReceipt JSON object" },
                        "server_public_key_hex": { "type": "string", "description": "Pinned Ed25519 server public key (64 hex chars) for receipt verification" }
                    },
                    "required": ["content"]
                }
            },
            {
                "name": "support_bundle",
                "description": "Generate a diagnostic support bundle containing version, rule counts, platform, anti-RE telemetry, redacted config, server reachability, and diagnostic checks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string", "description": "Optional path to enterprise client config JSON" },
                        "server_url": { "type": "string", "description": "Optional enterprise server URL for /health check" },
                        "extra_notes": { "type": "string", "description": "Optional operator notes (secrets are redacted)" },
                        "format": { "type": "string", "enum": ["json", "markdown"], "description": "Output format (default: json)" }
                    }
                }
            },
            {
                "name": "export_sarif_report",
                "description": "Run a security audit and export compliance-enriched SARIF 2.1.0 with CWE/OWASP tags, control IDs, optional watermark, and SHA-256 seal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "executive"], "description": "Compliance framework tags (default: soc2)" },
                        "organization": { "type": "string" },
                        "watermark_id": { "type": "string" },
                        "receipt_id": { "type": "string" },
                        "max_findings": { "type": "integer", "description": "Maximum SARIF results (default: 200)" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "exclude": { "type": "array", "items": { "type": "string" } },
                        "no_git": { "type": "boolean" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "list_server_reports",
                "description": "List archived scan reports stored on the configured Anvarea Enterprise server. Returns connected: false gracefully when no enterprise config is active.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string", "description": "Optional path to enterprise client config JSON" },
                        "limit": { "type": "integer", "description": "Optional max number of reports to return" }
                    }
                }
            }
        ])
    }

    fn handle_tool_call(&self, params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "Missing tool name".to_string()))?;
        let args = params.get("arguments").unwrap_or(&Value::Null);

        let payload = match name {
            "get_stats" => self.stats_json(),
            "security_audit" => {
                let path = required_existing_path(args)?;
                let cfg = build_scan_config_from_args(args);
                let mut report = run_security_audit(&self.engine, &path, &cfg);
                report.code_findings.truncate(50);
                report.security_suppressions.truncate(30);
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            "generate_report" => {
                let path = required_existing_path(args)?;
                let framework = parse_framework_arg(args, ComplianceFramework::Executive)?;
                let format = parse_format_arg(args, ReportFormat::Markdown)?;
                let cfg = build_scan_config_from_args(args);
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format,
                    organization: args.get("organization").and_then(Value::as_str).map(str::to_string),
                    watermark_id: args.get("watermark_id").and_then(Value::as_str).map(str::to_string),
                    receipt_id: args.get("receipt_id").and_then(Value::as_str).map(str::to_string),
                    include_remediation: args
                        .get("include_remediation")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    max_findings: args
                        .get("max_findings")
                        .and_then(Value::as_u64)
                        .map(|n| (n as usize).clamp(1, 1000))
                        .unwrap_or(100),
                };
                let report = generate_compliance_report(&audit, &opts);
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            "compliance_audit" => {
                let path = required_existing_path(args)?;
                let framework = parse_framework_arg(args, ComplianceFramework::Soc2)?;
                let cfg = build_scan_config_from_args(args);
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format: ReportFormat::Json,
                    organization: args.get("organization").and_then(Value::as_str).map(str::to_string),
                    watermark_id: args.get("watermark_id").and_then(Value::as_str).map(str::to_string),
                    receipt_id: args.get("receipt_id").and_then(Value::as_str).map(str::to_string),
                    include_remediation: true,
                    max_findings: args
                        .get("max_findings")
                        .and_then(Value::as_u64)
                        .map(|n| (n as usize).clamp(1, 1000))
                        .unwrap_or(50),
                };
                let report = generate_compliance_report(&audit, &opts);
                let parsed_body = serde_json::from_str::<Value>(&report.content).unwrap_or(Value::Null);
                json!({
                    "report_id": report.report_id,
                    "framework": report.framework,
                    "sha256_seal": report.sha256_seal,
                    "watermark_id": report.watermark_id,
                    "score": report.score,
                    "grade": report.grade,
                    "findings_count": report.findings_count,
                    "controls_total": report.controls_total,
                    "controls_passing": report.controls_passing,
                    "controls_warning": report.controls_warning,
                    "controls_failing": report.controls_failing,
                    "generated_at_epoch_s": report.generated_at_epoch_s,
                    "report": parsed_body
                })
            }
            "estimate_scan_cost" => {
                let op_str = args
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("security_audit");
                let op = ScanOperation::from_str(op_str)
                    .ok_or((-32602, format!("Unknown scan operation: {op_str}")))?;
                let plan_str = args
                    .get("plan")
                    .and_then(Value::as_str)
                    .unwrap_or("pay_as_you_go");
                let plan = PlanTier::from_str(plan_str)
                    .ok_or((-32602, format!("Unknown plan tier: {plan_str}")))?;
                let file_count = args
                    .get("file_count")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize)
                    .unwrap_or(100);
                let loc_estimate = args
                    .get("loc_estimate")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize)
                    .unwrap_or(10_000);
                let category_count = args
                    .get("category_count")
                    .and_then(Value::as_u64)
                    .map(|v| (v as usize).clamp(1, Category::ALL.len()))
                    .unwrap_or(Category::ALL.len());

                let quote = estimate_scan_quote(plan, op, file_count, loc_estimate, category_count);
                let mut val = serde_json::to_value(&quote).unwrap_or(Value::Null);
                if let Some(total) = val
                    .get("total_micro_usd")
                    .or_else(|| val.get("final_micro_usd"))
                    .or_else(|| val.get("estimated_micro_usd"))
                    .and_then(Value::as_u64)
                {
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("formatted_total".to_string(), json!(format_micro_usd(total)));
                    }
                }
                val
            }
            "enterprise_status" => {
                let cfg_path = resolve_enterprise_config_path(args);
                let strict = args
                    .get("strict_anti_re")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let check_server = args
                    .get("check_server")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                enterprise_status_payload(cfg_path.as_deref(), strict, check_server)
            }
            "verify_report" => {
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: content".to_string()))?;
                let expected_sha = args.get("expected_sha256").and_then(Value::as_str);
                let expected_wm = args.get("expected_watermark").and_then(Value::as_str);
                let mut result = verify_report_integrity(content, expected_sha, expected_wm);

                if let (Some(receipt_val), Some(pk_hex)) = (
                    args.get("receipt"),
                    args.get("server_public_key_hex").and_then(Value::as_str),
                ) {
                    let receipt_check = match serde_json::from_value::<SignedScanReceipt>(receipt_val.clone()) {
                        Ok(receipt) => match verify_scan_receipt(&receipt, pk_hex) {
                            Ok(valid) => json!({ "valid": valid, "error": Value::Null }),
                            Err(e) => json!({ "valid": false, "error": e }),
                        },
                        Err(e) => json!({ "valid": false, "error": format!("Invalid receipt JSON: {e}") }),
                    };
                    if let Some(obj) = result.as_object_mut() {
                        let receipt_ok = receipt_check["valid"].as_bool() == Some(true);
                        let prev_ok = obj["integrity_ok"].as_bool().unwrap_or(false);
                        obj.insert("integrity_ok".to_string(), json!(prev_ok && receipt_ok));
                        obj.insert("receipt_verification".to_string(), receipt_check);
                    }
                }
                result
            }
            "support_bundle" => {
                let cfg_path = resolve_enterprise_config_path(args);
                let server_url = args.get("server_url").and_then(Value::as_str);
                let extra_notes = args.get("extra_notes").and_then(Value::as_str);
                let format = args
                    .get("format")
                    .and_then(Value::as_str)
                    .unwrap_or("json");
                let bundle = build_support_bundle(cfg_path.as_deref(), server_url, extra_notes);
                if format.eq_ignore_ascii_case("markdown") || format.eq_ignore_ascii_case("md") {
                    let md = format_support_bundle_markdown(&bundle);
                    return Ok(json!({
                        "content": [{ "type": "text", "text": md }]
                    }));
                }
                bundle
            }
            "export_sarif_report" => {
                let path = required_existing_path(args)?;
                let framework = parse_framework_arg(args, ComplianceFramework::Soc2)?;
                let cfg = build_scan_config_from_args(args);
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format: ReportFormat::Sarif,
                    organization: args.get("organization").and_then(Value::as_str).map(str::to_string),
                    watermark_id: args.get("watermark_id").and_then(Value::as_str).map(str::to_string),
                    receipt_id: args.get("receipt_id").and_then(Value::as_str).map(str::to_string),
                    include_remediation: true,
                    max_findings: args
                        .get("max_findings")
                        .and_then(Value::as_u64)
                        .map(|n| (n as usize).clamp(1, 1000))
                        .unwrap_or(200),
                };
                let report = generate_compliance_report(&audit, &opts);
                let sarif_json = serde_json::from_str::<Value>(&report.content).unwrap_or(Value::Null);
                json!({
                    "report_id": report.report_id,
                    "framework": report.framework,
                    "format": report.format,
                    "sha256_seal": report.sha256_seal,
                    "watermark_id": report.watermark_id,
                    "score": report.score,
                    "grade": report.grade,
                    "findings_count": report.findings_count,
                    "controls_total": report.controls_total,
                    "controls_passing": report.controls_passing,
                    "controls_warning": report.controls_warning,
                    "controls_failing": report.controls_failing,
                    "sarif": sarif_json
                })
            }
            "list_server_reports" => {
                let cfg_path = resolve_enterprise_config_path(args);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, 500));
                match cfg_path.as_deref() {
                    Some(p) if p.exists() => match ClientConfig::load(p) {
                        Ok(cfg) => match EnterpriseClient::new(cfg) {
                            Ok(client) => match client.list_reports() {
                                Ok(reports_val) => {
                                    let mut val = serde_json::to_value(reports_val).unwrap_or(Value::Null);
                                    if let Some(max) = limit {
                                        if let Some(arr) = val.as_array_mut() {
                                            arr.truncate(max);
                                        } else if let Some(arr) =
                                            val.get_mut("reports").and_then(Value::as_array_mut)
                                        {
                                            arr.truncate(max);
                                        }
                                    }
                                    json!({
                                        "connected": true,
                                        "data": val
                                    })
                                }
                                Err(e) => json!({
                                    "connected": false,
                                    "reports": [],
                                    "error": e
                                }),
                            },
                            Err(e) => json!({
                                "connected": false,
                                "reports": [],
                                "error": format!("Invalid enterprise client config: {e}")
                            }),
                        },
                        Err(e) => json!({
                            "connected": false,
                            "reports": [],
                            "error": format!("Failed to load enterprise config: {e}")
                        }),
                    },
                    _ => json!({
                        "connected": false,
                        "reports": [],
                        "message": "No enterprise config configured. Pass config_path or set ANVAREA_ENTERPRISE_CONFIG."
                    }),
                }
            }
            "explain_rule" => {
                let id = args
                    .get("rule_id")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: rule_id".to_string()))?;
                match self.engine.find_rule(id) {
                    Some(rule) => serde_json::to_value(rule).unwrap_or(Value::Null),
                    None => json!({ "error": format!("Rule not found: {id}") }),
                }
            }
            "search_rules" => {
                let q = args.get("query").and_then(Value::as_str).unwrap_or("");
                let cat = args
                    .get("category")
                    .and_then(Value::as_str)
                    .and_then(Category::parse);
                let lang = args
                    .get("lang")
                    .and_then(Value::as_str)
                    .and_then(LangGroup::parse);
                let tier = match args.get("tier").and_then(Value::as_str) {
                    Some("core") => Some(Tier::Core),
                    Some("expanded") => Some(Tier::Expanded),
                    _ => None,
                };
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|v| (v as usize).clamp(1, 200))
                    .unwrap_or(25);
                let matches = self.engine.search_rules(q, cat, lang, tier, limit);
                json!({ "count": matches.len(), "rules": matches })
            }
            "scan_snippet" => {
                let filename = args
                    .get("filename")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: filename".to_string()))?;
                let code = args
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: code".to_string()))?;
                let mut cfg = ScanConfig::default();
                if let Some(sev) = args
                    .get("min_severity")
                    .and_then(Value::as_str)
                    .and_then(Severity::parse)
                {
                    cfg.min_severity = sev;
                }
                let cat_filter = args
                    .get("category")
                    .and_then(Value::as_str)
                    .and_then(Category::parse);
                let tier_filter = args
                    .get("tier")
                    .and_then(Value::as_str)
                    .and_then(TierFilter::parse)
                    .unwrap_or(TierFilter::All);

                let mut hits = self.engine.scan_text(filename, code, &cfg);
                hits.retain(|h| {
                    cat_filter.is_none_or(|c| h.category == c)
                        && match tier_filter {
                            TierFilter::All => true,
                            TierFilter::Core => h.tier == Tier::Core,
                            TierFilter::Expanded => h.tier == Tier::Expanded,
                        }
                });
                let total_matches: usize = hits.iter().map(|h| h.count).sum();
                json!({
                    "filename": filename,
                    "triggered_rules": hits.len(),
                    "total_matches": total_matches,
                    "findings": hits
                })
            }
            "scan_directory" => {
                let path_str = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: path".to_string()))?;
                let path = PathBuf::from(path_str);
                if !path.exists() {
                    return Err((-32602, format!("Path does not exist: {path_str}")));
                }

                let mut cfg = ScanConfig::default();
                if let Some(sev) = args
                    .get("min_severity")
                    .and_then(Value::as_str)
                    .and_then(Severity::parse)
                {
                    cfg.min_severity = sev;
                }
                if let Some(lang) = args
                    .get("lang")
                    .and_then(Value::as_str)
                    .and_then(LangGroup::parse)
                {
                    cfg.lang_filter.push(lang);
                }
                if let Some(arr) = args.get("exclude").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            cfg.exclude_patterns.push(s.to_string());
                        }
                    }
                }
                if let Some(ms) = args.get("max_samples").and_then(Value::as_u64) {
                    cfg.max_samples_per_rule = (ms as usize).clamp(1, 50);
                }
                if let Some(ng) = args.get("no_git").and_then(Value::as_bool) {
                    cfg.use_git_ls_files = !ng;
                }
                let cat_filter = args
                    .get("category")
                    .and_then(Value::as_str)
                    .and_then(Category::parse);
                let tier_filter = args
                    .get("tier")
                    .and_then(Value::as_str)
                    .and_then(TierFilter::parse)
                    .unwrap_or(TierFilter::All);
                let top_rules = args
                    .get("top_rules")
                    .and_then(Value::as_u64)
                    .map(|v| (v as usize).clamp(1, 200))
                    .unwrap_or(40);

                let mut report = self.engine.scan_directory(&path, &cfg);
                filter_scan_report(&mut report, cat_filter, tier_filter);
                report.triggered_rules.truncate(top_rules);
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            other => return Err((-32602, format!("Unknown tool: {other}"))),
        };

        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        Ok(json!({
            "content": [{ "type": "text", "text": text }]
        }))
    }

    fn categories_json() -> Value {
        let items: Vec<Value> = Category::ALL
            .iter()
            .map(|c| {
                json!({
                    "id": c.as_str(),
                    "description": c.description()
                })
            })
            .collect();
        json!(items)
    }

    fn stats_json(&self) -> Value {
        let mut by_cat: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_lang: BTreeMap<&str, usize> = BTreeMap::new();
        for r in self.engine.rules() {
            *by_cat.entry(r.category.as_str()).or_insert(0) += 1;
            *by_sev.entry(r.severity.as_str()).or_insert(0) += 1;
            *by_lang.entry(r.lang_group.as_str()).or_insert(0) += 1;
        }
        json!({
            "name": "anvarea",
            "version": env!("CARGO_PKG_VERSION"),
            "total_rules": self.engine.rules().len(),
            "language_groups": by_lang.len(),
            "by_category": by_cat,
            "by_severity": by_sev,
            "by_language": by_lang
        })
    }
}

fn required_existing_path(args: &Value) -> Result<PathBuf, (i32, String)> {
    let path_str = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or((-32602, "Missing required argument: path".to_string()))?;
    let path = PathBuf::from(path_str);
    if !path.exists() {
        return Err((-32602, format!("Path does not exist: {path_str}")));
    }
    Ok(path)
}

fn build_scan_config_from_args(args: &Value) -> ScanConfig {
    let mut cfg = ScanConfig::default();
    if let Some(sev) = args
        .get("min_severity")
        .and_then(Value::as_str)
        .and_then(Severity::parse)
    {
        cfg.min_severity = sev;
    }
    if let Some(arr) = args.get("exclude").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                cfg.exclude_patterns.push(s.to_string());
            }
        }
    }
    if let Some(ng) = args.get("no_git").and_then(Value::as_bool) {
        cfg.use_git_ls_files = !ng;
    }
    cfg
}

fn parse_framework_arg(
    args: &Value,
    default_fw: ComplianceFramework,
) -> Result<ComplianceFramework, (i32, String)> {
    match args.get("framework").and_then(Value::as_str) {
        Some(s) => ComplianceFramework::from_str(s)
            .ok_or((-32602, format!("Unknown compliance framework: {s}"))),
        None => Ok(default_fw),
    }
}

fn parse_format_arg(args: &Value, default_fmt: ReportFormat) -> Result<ReportFormat, (i32, String)> {
    match args.get("format").and_then(Value::as_str) {
        Some(s) => ReportFormat::from_str(s).ok_or((-32602, format!("Unknown report format: {s}"))),
        None => Ok(default_fmt),
    }
}

fn default_enterprise_config_path() -> Option<PathBuf> {
    std::env::var_os("ANVAREA_ENTERPRISE_CONFIG")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn resolve_enterprise_config_path(args: &Value) -> Option<PathBuf> {
    args.get("config_path")
        .or_else(|| args.get("enterprise_config_path"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(default_enterprise_config_path)
}

fn enterprise_status_payload(
    cfg_path: Option<&Path>,
    strict_anti_re: bool,
    check_server: bool,
) -> Value {
    let telemetry = collect_telemetry(strict_anti_re);
    let mut configured = false;
    let mut connected = false;
    let mut sanitized_config = Value::Null;
    let mut server_health = Value::Null;
    let mut usage = Value::Null;
    let mut error = Value::Null;

    if let Some(path) = cfg_path {
        if path.exists() {
            match ClientConfig::load(path) {
                Ok(cfg) => {
                    configured = true;
                    let raw = serde_json::to_value(&cfg).unwrap_or(Value::Null);
                    sanitized_config = sanitize_json_secrets(&raw);
                    if check_server {
                        match EnterpriseClient::new(cfg) {
                            Ok(client) => match client.health() {
                                Ok(h) => {
                                    connected = true;
                                    server_health = serde_json::to_value(h).unwrap_or(Value::Null);
                                    if let Ok(u) = client.usage() {
                                        usage = serde_json::to_value(u).unwrap_or(Value::Null);
                                    }
                                }
                                Err(e) => {
                                    error = json!(e);
                                }
                            },
                            Err(e) => {
                                error = json!(format!("Invalid enterprise client config: {e}"));
                            }
                        }
                    }
                }
                Err(e) => {
                    error = json!(format!("Failed to load enterprise config: {e}"));
                }
            }
        } else {
            error = json!(format!("Config file not found: {}", path.display()));
        }
    }

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "configured": configured,
        "connected": connected,
        "telemetry": telemetry,
        "config": sanitized_config,
        "server_health": server_health,
        "usage": usage,
        "error": error
    })
}

fn support_guide_markdown() -> &'static str {
    "# Anvarea Enterprise MCP & Support Guide\n\n\
## Tools (14 total)\n\n\
### Core Static & Security Analysis (6)\n\
- `scan_directory` — Multi-language static audit across 160,000 rules.\n\
- `scan_snippet` — In-memory audit for a virtual filename and code snippet.\n\
- `security_audit` — Full OWASP Top 10 + CWE + repository posture audit.\n\
- `explain_rule` — Inspect pattern, severity, category, and rationale for a rule ID.\n\
- `search_rules` — Search rules by keyword, category, language, or tier.\n\
- `get_stats` — Rule distribution across categories, severities, and 44 language groups.\n\n\
### Enterprise Compliance, Pricing, Integrity & Support (8)\n\
- `generate_report` — Sealed compliance/executive reports in Markdown, HTML, JSON, SARIF 2.1.0, or CSV.\n\
- `compliance_audit` — Structured pass/warning/fail control evaluations (SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST, Executive).\n\
- `estimate_scan_cost` — Exact integer micro-USD quote calculator across all plan tiers.\n\
- `enterprise_status` — Local anti-RE telemetry + redacted enterprise configuration and server health.\n\
- `verify_report` — SHA-256 seal verification, forensic watermark extraction/check, and optional Ed25519 receipt verification.\n\
- `support_bundle` — Redacted diagnostic bundle (JSON or Markdown) for support escalations.\n\
- `export_sarif_report` — Compliance-enriched SARIF 2.1.0 export with CWE/OWASP tags and control IDs.\n\
- `list_server_reports` — List archived reports from a configured Anvarea Enterprise server.\n\n\
## Resources (6 total)\n\
- `anvarea://stats`\n\
- `anvarea://categories`\n\
- `anvarea://pricing`\n\
- `anvarea://compliance-frameworks`\n\
- `anvarea://enterprise/status`\n\
- `anvarea://support/guide`\n\n\
## Prompts (7 total)\n\
- `full-security-audit`, `audit-suppressions`, `pr-review-checklist`\n\
- `executive_security_brief`, `compliance_gap_remediation`, `enterprise_onboarding_checklist`, `incident_triage_report`\n\n\
## Troubleshooting & Security Notes\n\
- Set `ANVAREA_ENTERPRISE_CONFIG` to point MCP at your client config JSON, or pass `config_path` per tool call.\n\
- All API keys, admin keys, tokens, passwords, and private seeds are strictly redacted in `enterprise_status` and `support_bundle`.\n\
- Report seals are computed over the final delivered bytes (including any embedded watermark) so `verify_report` and `sha256sum` match.\n"
}

fn write_framed<W: Write>(out: &mut W, val: &Value, mode: FramingMode) -> io::Result<()> {
    let serialized = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    match mode {
        FramingMode::Newline => {
            writeln!(out, "{serialized}")?;
        }
        FramingMode::ContentLength => {
            write!(
                out,
                "Content-Length: {}\r\n\r\n{}",
                serialized.len(),
                serialized
            )?;
        }
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mcp_initialize_prompts_framing_and_tools() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let server = McpServer::new(AuditEngine::new(built.rules));

        let init = server
            .handle_request(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
            .expect("init response");
        assert_eq!(init["result"]["serverInfo"]["name"], "anvarea");
        assert!(init["result"]["capabilities"]["prompts"].is_object());

        let tools = server
            .handle_request(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .expect("tools response");
        assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(14));

        let resources = server
            .handle_request(&json!({"jsonrpc":"2.0","id":20,"method":"resources/list"}))
            .expect("resources response");
        assert_eq!(
            resources["result"]["resources"].as_array().map(Vec::len),
            Some(6)
        );

        let prompts = server
            .handle_request(&json!({"jsonrpc":"2.0","id":3,"method":"prompts/list"}))
            .expect("prompts response");
        assert_eq!(
            prompts["result"]["prompts"].as_array().map(Vec::len),
            Some(7)
        );

        let call = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scan_snippet",
                    "arguments": {
                        "filename": "demo.rs",
                        "code": "#[allow(warnings)]\nfn f() { let _ = std::fs::remove_file(\"x\"); }\n"
                    }
                }
            }))
            .expect("call response");
        let text = call["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(text.contains("SUP-CORE-002"));
        assert!(text.contains("SUP-CORE-003"));
        assert!(text.contains("SWL-CORE-006"));

        // Verify Content-Length LSP-style framing works end-to-end.
        let body = r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#;
        let framed_in = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let mut cursor = Cursor::new(framed_in.into_bytes());
        let mut out_buf = Vec::new();
        server
            .serve_io(&mut cursor, &mut out_buf)
            .expect("framed serve_io");
        let out_str = String::from_utf8_lossy(&out_buf);
        assert!(out_str.starts_with("Content-Length:"));
        assert!(out_str.contains("\"id\":9"));
    }

    #[test]
    fn mcp_enterprise_tools_resources_and_prompts() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let server = McpServer::new(AuditEngine::new(built.rules));

        // Create tiny temp repo for audit/report tools.
        let dir = std::env::temp_dir().join(format!("anvarea-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("app.py"),
            "import subprocess\nsubprocess.run(cmd, shell=True)\n",
        )
        .unwrap();
        let dir_str = dir.to_string_lossy().into_owned();

        // Check all 4 new resources.
        for uri in [
            "anvarea://pricing",
            "anvarea://compliance-frameworks",
            "anvarea://enterprise/status",
            "anvarea://support/guide",
        ] {
            let resp = server
                .handle_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "resources/read",
                    "params": { "uri": uri }
                }))
                .expect("resource read");
            assert!(
                resp["result"]["contents"][0]["text"]
                    .as_str()
                    .is_some_and(|t| !t.is_empty()),
                "resource empty: {uri}"
            );
        }

        // Check all 4 new prompts.
        for prompt_name in [
            "executive_security_brief",
            "compliance_gap_remediation",
            "enterprise_onboarding_checklist",
            "incident_triage_report",
        ] {
            let resp = server
                .handle_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "prompts/get",
                    "params": { "name": prompt_name, "arguments": { "path": dir_str, "organization": "Acme" } }
                }))
                .expect("prompt get");
            assert!(resp["result"]["messages"][0]["content"]["text"]
                .as_str()
                .is_some_and(|t| !t.is_empty()));
        }

        // 1. estimate_scan_cost
        let quote_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "estimate_scan_cost",
                    "arguments": { "operation": "security_audit", "plan": "growth", "file_count": 50, "loc_estimate": 5000, "category_count": 8 }
                }
            }))
            .expect("estimate_scan_cost");
        assert!(quote_resp.get("error").is_none());

        // 2. generate_report (HTML + watermark) and 3. verify_report
        let rep_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "tools/call",
                "params": {
                    "name": "generate_report",
                    "arguments": {
                        "path": dir_str,
                        "framework": "soc2",
                        "format": "html",
                        "organization": "Acme <Test>",
                        "watermark_id": "wm-mcp-1"
                    }
                }
            }))
            .expect("generate_report");
        let rep_json: Value = serde_json::from_str(
            rep_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("report json");
        assert_eq!(rep_json["framework"], "soc2");
        assert_eq!(rep_json["format"], "html");
        let html_content = rep_json["content"].as_str().unwrap_or("");
        assert!(!html_content.contains("Acme <Test>"));
        assert!(html_content.contains("Acme &lt;Test&gt;"));

        let ver_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 104,
                "method": "tools/call",
                "params": {
                    "name": "verify_report",
                    "arguments": {
                        "content": html_content,
                        "expected_sha256": rep_json["sha256_seal"],
                        "expected_watermark": "wm-mcp-1"
                    }
                }
            }))
            .expect("verify_report");
        let ver_json: Value = serde_json::from_str(
            ver_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("verify json");
        assert_eq!(ver_json["integrity_ok"], true);
        assert_eq!(ver_json["sha256_match"], true);
        assert_eq!(ver_json["watermark_match"], true);

        // 4. compliance_audit
        let comp_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 105,
                "method": "tools/call",
                "params": {
                    "name": "compliance_audit",
                    "arguments": { "path": dir_str, "framework": "pci-dss" }
                }
            }))
            .expect("compliance_audit");
        let comp_json: Value = serde_json::from_str(
            comp_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("compliance json");
        assert_eq!(comp_json["framework"], "pci-dss");
        assert_eq!(comp_json["controls_total"], 7);

        // 5. export_sarif_report
        let sarif_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 106,
                "method": "tools/call",
                "params": {
                    "name": "export_sarif_report",
                    "arguments": { "path": dir_str, "framework": "nist", "watermark_id": "wm-sarif" }
                }
            }))
            .expect("export_sarif_report");
        let sarif_wrap: Value = serde_json::from_str(
            sarif_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("sarif wrap");
        assert_eq!(sarif_wrap["sarif"]["version"], "2.1.0");

        // 6. enterprise_status
        let status_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 107,
                "method": "tools/call",
                "params": { "name": "enterprise_status", "arguments": { "check_server": false } }
            }))
            .expect("enterprise_status");
        let status_json: Value = serde_json::from_str(
            status_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("status json");
        assert!(status_json["telemetry"]["binary_sha256"].is_string());

        // 7. support_bundle (JSON + Markdown, secret redaction)
        let cfg_path = dir.join("ent.json");
        std::fs::write(
            &cfg_path,
            r#"{"server_url":"http://127.0.0.1:9","server_public_key_hex":"aa","api_key":"anv_secret_never_leak","license_id":"l1","tenant_id":"t1","strict_anti_re":false}"#,
        )
        .unwrap();
        let sb_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 108,
                "method": "tools/call",
                "params": {
                    "name": "support_bundle",
                    "arguments": { "config_path": cfg_path.to_string_lossy(), "format": "json" }
                }
            }))
            .expect("support_bundle json");
        let sb_text = sb_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("");
        assert!(!sb_text.contains("anv_secret_never_leak"));
        assert!(sb_text.contains("[REDACTED]"));

        let sb_md_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 109,
                "method": "tools/call",
                "params": {
                    "name": "support_bundle",
                    "arguments": { "format": "markdown" }
                }
            }))
            .expect("support_bundle md");
        assert!(sb_md_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("# Anvarea Enterprise Support Bundle"));

        // 8. list_server_reports (graceful disconnected response)
        let list_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 110,
                "method": "tools/call",
                "params": { "name": "list_server_reports", "arguments": {} }
            }))
            .expect("list_server_reports");
        let list_json: Value = serde_json::from_str(
            list_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("list json");
        assert_eq!(list_json["connected"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
