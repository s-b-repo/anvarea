use crate::anti_re::collect_telemetry;
use crate::crypto::{ed25519_keypair_from_seed, hex_decode};
use crate::engine::{filter_scan_report, AuditEngine};
use crate::enterprise::client::{
    verify_scan_receipt, ClientConfig, CurrencyChoice, EnterpriseClient, SignedScanReceipt,
};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, parse_usd_to_micro_usd, pricing_catalog, Currency,
    PlanTier, ScanOperation,
};
use crate::mcp_reports::{
    build_support_bundle_with_options, compliance_frameworks_catalog,
    format_support_bundle_markdown, generate_compliance_report_with_attestation,
    generate_diff_report, mask_secret_evidence, sanitize_json_secrets, sign_report_with_keypair,
    verify_report_integrity_with_signature, ComplianceFramework, ReportAttestation, ReportFormat,
    ReportOptions, SupportBundleOptions,
};
use crate::model::{Category, LangGroup, ScanConfig, ScanReport, Severity, Tier, TierFilter};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::run_security_audit;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_MCP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_MCP_DRAIN_BYTES: usize = 64 * 1024 * 1024;
const MAX_MCP_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_MCP_HEADERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    Newline,
    ContentLength,
}

#[derive(Debug, Clone, Default)]
pub struct McpServerOptions {
    pub allowed_roots: Vec<PathBuf>,
    pub allowed_config_paths: Vec<PathBuf>,
    pub allow_private_probe: bool,
    pub allowed_server_url: Option<String>,
}

pub struct McpServer {
    engine: AuditEngine,
    options: McpServerOptions,
}

impl McpServer {
    pub fn new(engine: AuditEngine) -> Self {
        Self::with_options(engine, McpServerOptions::default())
    }

    pub fn with_options(engine: AuditEngine, mut options: McpServerOptions) -> Self {
        if options.allowed_roots.is_empty() {
            if let Some(env_roots) = std::env::var_os("ANVAREA_MCP_ALLOW_ROOTS") {
                for root in std::env::split_paths(&env_roots) {
                    if !root.as_os_str().is_empty() {
                        options.allowed_roots.push(root);
                    }
                }
            }
        }
        Self { engine, options }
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
        while let Some(first_bytes) = read_bounded_bytes_line(reader, MAX_MCP_BODY_BYTES)? {
            let trimmed_bytes = trim_ascii_ws(&first_bytes);
            if trimmed_bytes.is_empty() {
                continue;
            }

            let is_header_start = !matches!(trimmed_bytes.first(), Some(b'{') | Some(b'['))
                && looks_like_header_line(trimmed_bytes);

            let (raw_json, framing) = if is_header_start {
                let mut content_length: Option<usize> = None;
                let mut header_err: Option<(i32, &'static str)> = None;
                let mut header_count = 0usize;

                let mut process_header = |line_bytes: &[u8]| {
                    header_count += 1;
                    if header_count > MAX_MCP_HEADERS {
                        header_err
                            .get_or_insert((-32600, "Invalid Request: too many framing headers"));
                        return;
                    }
                    let Ok(line_str) = std::str::from_utf8(line_bytes) else {
                        header_err.get_or_insert((-32700, "Parse error: invalid UTF-8 in header"));
                        return;
                    };
                    if let Some((k, v)) = line_str.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            if content_length.is_some() {
                                header_err.get_or_insert((
                                    -32600,
                                    "Invalid Request: duplicate Content-Length header",
                                ));
                                return;
                            }
                            let val = v.trim();
                            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                                header_err.get_or_insert((
                                    -32600,
                                    "Invalid Request: invalid Content-Length header",
                                ));
                                return;
                            }
                            match val.parse::<usize>() {
                                Ok(n) => content_length = Some(n),
                                Err(_) => {
                                    header_err.get_or_insert((
                                        -32600,
                                        "Invalid Request: Content-Length overflow",
                                    ));
                                }
                            }
                        }
                    } else {
                        header_err
                            .get_or_insert((-32600, "Invalid Request: malformed framing header"));
                    }
                };

                process_header(trimmed_bytes);
                let mut eof_mid_headers = false;
                loop {
                    let Some(hdr_bytes) =
                        read_bounded_bytes_line(reader, MAX_MCP_HEADER_LINE_BYTES)?
                    else {
                        eof_mid_headers = true;
                        break;
                    };
                    if hdr_bytes == b"\r\n" || hdr_bytes == b"\n" {
                        break;
                    }
                    process_header(trim_ascii_ws(&hdr_bytes));
                }

                if eof_mid_headers {
                    break;
                }
                if let Some((code, msg)) = header_err {
                    // Drain body if we parsed a bounded valid Content-Length to avoid stream desync.
                    if let Some(len) = content_length {
                        if len <= MAX_MCP_DRAIN_BYTES {
                            drain_exact(reader, len)?;
                        } else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Content-Length exceeds maximum drain limit",
                            ));
                        }
                    }
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": code, "message": msg }
                    });
                    write_framed(out, &err, FramingMode::ContentLength)?;
                    continue;
                }
                let Some(len) = content_length else {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "Invalid Request: missing Content-Length header" }
                    });
                    write_framed(out, &err, FramingMode::ContentLength)?;
                    continue;
                };
                if len > MAX_MCP_BODY_BYTES {
                    if len <= MAX_MCP_DRAIN_BYTES {
                        drain_exact(reader, len)?;
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "Invalid Request: message exceeds 8 MiB limit" }
                        });
                        write_framed(out, &err, FramingMode::ContentLength)?;
                        continue;
                    } else {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "Invalid Request: message exceeds maximum limit" }
                        });
                        write_framed(out, &err, FramingMode::ContentLength)?;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Content-Length exceeds maximum drain limit",
                        ));
                    }
                }
                let mut buf = vec![0u8; len];
                if len > 0 {
                    reader.read_exact(&mut buf)?;
                }
                match String::from_utf8(buf) {
                    Ok(s) => (s, FramingMode::ContentLength),
                    Err(_) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": "Parse error: invalid UTF-8 in message body" }
                        });
                        write_framed(out, &err, FramingMode::ContentLength)?;
                        continue;
                    }
                }
            } else {
                match String::from_utf8(trimmed_bytes.to_vec()) {
                    Ok(s) => (s, FramingMode::Newline),
                    Err(_) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": "Parse error: invalid UTF-8 in message" }
                        });
                        write_framed(out, &err, FramingMode::Newline)?;
                        continue;
                    }
                }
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

            match req {
                Value::Array(items) => {
                    if items.is_empty() {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                        });
                        write_framed(out, &err, framing)?;
                        continue;
                    }
                    let mut responses = Vec::new();
                    for item in items.iter().take(64) {
                        if let Some(resp) = self.handle_request(item) {
                            responses.push(resp);
                        }
                    }
                    if items.len() > 64 {
                        responses.push(json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32600, "message": "Invalid Request: batch exceeds 64 items" }
                        }));
                    }
                    if !responses.is_empty() {
                        write_framed(out, &Value::Array(responses), framing)?;
                    }
                }
                single => {
                    if let Some(resp) = self.handle_request(&single) {
                        write_framed(out, &resp, framing)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn handle_request(&self, req: &Value) -> Option<Value> {
        let Some(obj) = req.as_object() else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
            }));
        };
        if let Some(ver) = obj.get("jsonrpc") {
            if ver.as_str() != Some("2.0") {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": obj.get("id").cloned().unwrap_or(Value::Null),
                    "error": { "code": -32600, "message": "Invalid Request: jsonrpc version must be \"2.0\"" }
                }));
            }
        }
        let id = obj.get("id").cloned();
        let method = obj.get("method").and_then(Value::as_str);

        // Per JSON-RPC 2.0, any message without an `id` is a notification and receives no response.
        let id_val = id?;
        let Some(method) = method else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32600, "message": "Invalid Request: missing method" }
            }));
        };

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
                        "description": "Control mapping catalog for SOC 2 Type II, ISO/IEC 27001:2022, PCI-DSS v4.0, HIPAA, NIST SSDF/800-53, EU GDPR, EU DORA, EU CRA, FedRAMP Rev. 5, OWASP ASVS, and Executive Risk Scorecard",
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
                        "description": "Operational guide covering all 35 MCP tools, 6 resources, 7 prompts, troubleshooting, and redacted support bundles",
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
        let currency_codes: Vec<&str> = Currency::ALL.iter().map(|c| c.code()).collect();
        let mut tools = match json!([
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
                "description": "Run a security audit and generate a sealed, optionally watermarked and Ed25519-signed compliance or executive report in Markdown, HTML, JSON, SARIF 2.1.0, or CSV.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "gdpr", "dora", "eu-cra", "fedramp", "owasp-asvs", "executive"], "description": "Compliance framework (default: executive)" },
                        "format": { "type": "string", "enum": ["markdown", "html", "json", "sarif", "csv"], "description": "Report output format (default: markdown)" },
                        "organization": { "type": "string", "description": "Organization display name" },
                        "watermark_id": { "type": "string", "description": "Optional forensic watermark ID to embed" },
                        "receipt_id": { "type": "string", "description": "Optional signed enterprise receipt ID" },
                        "signing_key_path": { "type": "string", "description": "Optional allowed path to a 64-hex Ed25519 seed file for signing the report" },
                        "attestation": {
                            "type": "object",
                            "description": "Optional attestation metadata (commit_sha, branch, repo_uri, auditor, scope_note, exclusions, not_applicable_controls)"
                        },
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
                "description": "Evaluate a repository against SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST SSDF/800-53, EU GDPR, EU DORA, EU CRA, FedRAMP, OWASP ASVS, or Executive Risk Scorecard controls with SLA windows and SHA-256 seal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "gdpr", "dora", "eu-cra", "fedramp", "owasp-asvs", "executive"], "description": "Compliance framework (default: soc2)" },
                        "organization": { "type": "string" },
                        "watermark_id": { "type": "string" },
                        "receipt_id": { "type": "string" },
                        "attestation": { "type": "object" },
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
                "description": "Verify a report's SHA-256 seal, extract/verify its forensic watermark, optionally verify an Ed25519 report signature, and optionally verify an Ed25519 SignedScanReceipt.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "content": { "type": "string", "description": "Full report content string to verify" },
                        "expected_sha256": { "type": "string", "description": "Expected 64-hex SHA-256 seal" },
                        "expected_watermark": { "type": "string", "description": "Expected forensic watermark ID" },
                        "report_id": { "type": "string", "description": "Report ID (required for Ed25519 report signature verification)" },
                        "signature_hex": { "type": "string", "description": "Optional Ed25519 report signature (128 hex chars)" },
                        "receipt": { "type": "object", "description": "Optional SignedScanReceipt JSON object" },
                        "server_public_key_hex": { "type": "string", "description": "Pinned Ed25519 public key (64 hex chars) for report signature or receipt verification" }
                    },
                    "required": ["content"]
                }
            },
            {
                "name": "support_bundle",
                "description": "Generate a diagnostic support bundle containing version, rule counts, platform, anti-RE telemetry, redacted config, server reachability (SSRF-guarded), and diagnostic checks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string", "description": "Optional allowed path to enterprise client config JSON" },
                        "server_url": { "type": "string", "description": "Optional configured enterprise server URL for /health check" },
                        "extra_notes": { "type": "string", "description": "Optional operator notes (secrets are redacted)" },
                        "redact_paths": { "type": "boolean", "description": "Redact directory prefixes in binary/config paths (default: false)" },
                        "mask_evidence": { "type": "boolean", "description": "Record evidence masking flag (default: false)" },
                        "validate_all_rules": { "type": "boolean", "description": "Load and verify all 160,000 rules instead of core 400 (default: false)" },
                        "format": { "type": "string", "enum": ["json", "markdown"], "description": "Output format (default: json)" }
                    }
                }
            },
            {
                "name": "export_sarif_report",
                "description": "Run a security audit and export compliance-enriched SARIF 2.1.0 with CWE/OWASP tags, taxonomies, security-severity, partialFingerprints, control IDs, optional watermark, and SHA-256 seal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "framework": { "type": "string", "enum": ["soc2", "iso27001", "pci-dss", "hipaa", "nist", "gdpr", "dora", "eu-cra", "fedramp", "owasp-asvs", "executive"], "description": "Compliance framework tags (default: soc2)" },
                        "organization": { "type": "string" },
                        "watermark_id": { "type": "string" },
                        "receipt_id": { "type": "string" },
                        "attestation": { "type": "object" },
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
                        "config_path": { "type": "string", "description": "Optional allowed path to enterprise client config JSON" },
                        "limit": { "type": "integer", "description": "Optional max number of reports to return" }
                    }
                }
            },
            {
                "name": "scan_diff",
                "description": "Compare a baseline and current scan (either directory paths or pre-computed ScanReport JSON objects) and return a sealed regression/resolution diff report.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "baseline_path": { "type": "string", "description": "Baseline directory path to scan" },
                        "current_path": { "type": "string", "description": "Current directory path to scan" },
                        "baseline_report": { "type": "object", "description": "Pre-computed baseline ScanReport JSON" },
                        "current_report": { "type": "object", "description": "Pre-computed current ScanReport JSON" },
                        "format": { "type": "string", "enum": ["markdown", "html", "json", "sarif", "csv"], "description": "Output format (default: json)" },
                        "watermark_id": { "type": "string" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "exclude": { "type": "array", "items": { "type": "string" } },
                        "no_git": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "get_usage",
                "description": "Retrieve tenant credit balance, included scan counts, and active seat/license posture from the configured Anvarea Enterprise server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "get_invoice",
                "description": "Retrieve the current itemized billing invoice from the configured Anvarea Enterprise server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "get_server_report",
                "description": "Fetch an archived report and its signed receipt by report_id from the configured Anvarea Enterprise server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "report_id": { "type": "string", "description": "Archived report ID" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["report_id"]
                }
            },
            {
                "name": "verify_receipt_remote",
                "description": "Ask the configured Anvarea Enterprise server to verify a SignedScanReceipt signature and confirm server-side archival.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "receipt": { "type": "object", "description": "SignedScanReceipt JSON object" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["receipt"]
                }
            },
            {
                "name": "list_compliance_frameworks",
                "description": "Return the full compliance framework catalog (all 11 frameworks, control mappings, NIST SSDF task IDs, supported formats, and SLA windows).",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ]) {
            Value::Array(v) => v,
            _ => Vec::new(),
        };
        let extra = match json!([
            {
                "name": "create_payment_checkout",
                "description": "Create a prepaid wallet credit top-up checkout session on the configured Anvarea Enterprise server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "amount_usd": { "type": "string", "description": "Top-up amount in decimal major units (e.g. \"25.00\"), mutually exclusive with conflicting amount_micro_usd" },
                        "amount_micro_usd": { "type": "integer", "description": "Top-up amount in integer micro-units (1 USD = 1_000_000)" },
                        "currency": { "type": "string", "enum": currency_codes, "description": "Currency to charge (default: based on the local time zone when the server has a rate for it, else the tenant's currency). Amounts are always given in USD; other currencies need a server-side exchange rate." },
                        "success_url": { "type": "string", "description": "Optional http(s) redirect URL on payment success" },
                        "cancel_url": { "type": "string", "description": "Optional http(s) redirect URL on payment cancel" },
                        "idempotency_key": { "type": "string", "description": "Optional Idempotency-Key (<= 128 chars) to prevent duplicate checkouts" },
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "create_scan_checkout",
                "description": "Create a direct pay-per-scan checkout session bound to an operation and size cap (mints a single-use entitlement after settlement).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "operation": { "type": "string", "enum": ["snippet", "standard_scan", "security_audit", "compliance_report", "mcp_report"] },
                        "files": { "type": "integer", "description": "Max files covered by the checkout entitlement" },
                        "loc": { "type": "integer", "description": "Max LOC covered by the checkout entitlement" },
                        "categories": { "type": "integer", "description": "Category count (1..=8, default: 1)" },
                        "currency": { "type": "string", "enum": currency_codes },
                        "success_url": { "type": "string" },
                        "cancel_url": { "type": "string" },
                        "idempotency_key": { "type": "string" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["operation", "files", "loc"]
                }
            },
            {
                "name": "get_payment_history",
                "description": "List payment transactions (pending, settled, refunded, disputed, chargeback) for the configured tenant.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "description": "Max payments to return (1..=200, default: 50)" },
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_entitlements",
                "description": "List single-use direct pay-per-scan entitlements for the configured tenant.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_invoices",
                "description": "List sequential persisted invoices (INV-YYYY-NNNNNN) for the configured tenant.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_credit_notes",
                "description": "List sequential credit notes (CN-YYYY-NNNNNN) issued for refunds or chargebacks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "get_auto_recharge",
                "description": "Retrieve wallet auto-recharge configuration for the configured tenant.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "set_auto_recharge",
                "description": "Update wallet auto-recharge threshold, recharge amount, monthly cap, and payment method ID.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "enabled": { "type": "boolean" },
                        "threshold_micro_usd": { "type": "integer" },
                        "recharge_micro_usd": { "type": "integer" },
                        "max_monthly_micro_usd": { "type": "integer" },
                        "payment_method_id": { "type": "string" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["enabled", "threshold_micro_usd", "recharge_micro_usd", "max_monthly_micro_usd"]
                }
            },
            {
                "name": "request_refund",
                "description": "Request a full or partial refund for a settled tenant payment (creates a sequential credit note).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "payment_id": { "type": "string" },
                        "amount_micro_usd": { "type": "integer", "description": "Optional partial refund amount in micro-units (omit for full remaining refund)" },
                        "reason": { "type": "string" },
                        "idempotency_key": { "type": "string" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["payment_id"]
                }
            },
            {
                "name": "fetch_jwks",
                "description": "Fetch the configured enterprise server's RFC 8037 Ed25519 JWKS keyset (/.well-known/jwks.json) for key rotation verification.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_api_keys",
                "description": "List tenant API key metadata (prefixes, roles, scopes, expiry, revocation status — never plaintext keys).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "manage_api_key",
                "description": "Create or revoke a scoped tenant API key. Created plaintext keys are returned once with a warning and never logged.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["create", "revoke"] },
                        "role": { "type": "string", "enum": ["owner", "admin", "billing", "auditor", "scanner"] },
                        "scopes": { "type": "array", "items": { "type": "string" } },
                        "label": { "type": "string" },
                        "ttl_s": { "type": "integer", "description": "Optional key TTL in seconds (60..=315360000)" },
                        "key_id": { "type": "string", "description": "Required when action=revoke" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["action"]
                }
            },
            {
                "name": "list_seats",
                "description": "List bound device seats, active count, max seats, and license metadata for the configured tenant.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "config_path": { "type": "string" }
                    }
                }
            },
            {
                "name": "manage_seat",
                "description": "Revoke a bound device seat or upgrade the current device's bound binary SHA-256 to a newer allowlisted release.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["revoke", "upgrade"] },
                        "seat_id": { "type": "string", "description": "Required when action=revoke" },
                        "reason": { "type": "string", "description": "Optional reason when action=revoke" },
                        "new_binary_sha256": { "type": "string", "description": "64-hex allowlisted binary SHA-256 (required when action=upgrade)" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["action"]
                }
            },
            {
                "name": "cancel_scan",
                "description": "Cancel an uncompleted scan permit within the server's grace window and refund its escrow.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "permit_id": { "type": "string" },
                        "config_path": { "type": "string" }
                    },
                    "required": ["permit_id"]
                }
            }
        ]) {
            Value::Array(v) => v,
            _ => Vec::new(),
        };
        tools.extend(extra);
        Value::Array(tools)
    }

    fn handle_tool_call(&self, params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "Missing tool name".to_string()))?;
        let args = params.get("arguments").unwrap_or(&Value::Null);

        let payload = match name {
            "get_stats" => self.stats_json(),
            "list_compliance_frameworks" => compliance_frameworks_catalog(),
            "security_audit" => {
                let path = self.required_allowed_path(args, "path")?;
                let cfg = build_scan_config_from_args(args)?;
                let mut report = run_security_audit(&self.engine, &path, &cfg);
                report.code_findings.truncate(50);
                report.security_suppressions.truncate(30);
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            "generate_report" => {
                let path = self.required_allowed_path(args, "path")?;
                let framework = parse_framework_arg(args, ComplianceFramework::Executive)?;
                let format = parse_format_arg(args, ReportFormat::Markdown)?;
                let cfg = build_scan_config_from_args(args)?;
                let attestation = parse_attestation_arg(args)?;
                let max_findings = parse_bounded_usize(args, "max_findings", 100, 1, 1000)?;
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format,
                    organization: args
                        .get("organization")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    watermark_id: args
                        .get("watermark_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    receipt_id: args
                        .get("receipt_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    include_remediation: parse_optional_bool(args, "include_remediation", true)?,
                    max_findings,
                };
                let mut report = generate_compliance_report_with_attestation(
                    &audit,
                    &opts,
                    attestation.as_ref(),
                );
                if let Some(key_path_raw) = args.get("signing_key_path").and_then(Value::as_str) {
                    if !key_path_raw.trim().is_empty() {
                        let key_path = self.validate_config_path(Path::new(key_path_raw))?;
                        let kp = load_signing_keypair_from_file(&key_path)?;
                        sign_report_with_keypair(&mut report, &kp);
                    }
                }
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            "compliance_audit" => {
                let path = self.required_allowed_path(args, "path")?;
                let framework = parse_framework_arg(args, ComplianceFramework::Soc2)?;
                let cfg = build_scan_config_from_args(args)?;
                let attestation = parse_attestation_arg(args)?;
                let max_findings = parse_bounded_usize(args, "max_findings", 50, 1, 1000)?;
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format: ReportFormat::Json,
                    organization: args
                        .get("organization")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    watermark_id: args
                        .get("watermark_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    receipt_id: args
                        .get("receipt_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    include_remediation: true,
                    max_findings,
                };
                let report = generate_compliance_report_with_attestation(
                    &audit,
                    &opts,
                    attestation.as_ref(),
                );
                let parsed_body =
                    serde_json::from_str::<Value>(&report.content).unwrap_or(Value::Null);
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
                    "controls_not_applicable": report.controls_not_applicable,
                    "controls_not_tested": report.controls_not_tested,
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
                let file_count = parse_bounded_usize(args, "file_count", 100, 0, 10_000_000)?;
                let loc_estimate =
                    parse_bounded_usize(args, "loc_estimate", 10_000, 0, 1_000_000_000)?;
                let category_count = parse_bounded_usize(
                    args,
                    "category_count",
                    Category::ALL.len(),
                    1,
                    Category::ALL.len(),
                )?;

                let quote = estimate_scan_quote(plan, op, file_count, loc_estimate, category_count);
                let mut val = serde_json::to_value(&quote).unwrap_or(Value::Null);
                if let Some(total) = val
                    .get("total_micro_usd")
                    .or_else(|| val.get("final_micro_usd"))
                    .or_else(|| val.get("estimated_micro_usd"))
                    .and_then(Value::as_u64)
                {
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert(
                            "formatted_total".to_string(),
                            json!(format_micro_usd(total)),
                        );
                    }
                }
                val
            }
            "enterprise_status" => {
                let cfg_path = self.resolve_allowed_config_path(args)?;
                let strict = parse_optional_bool(args, "strict_anti_re", false)?;
                let check_server = parse_optional_bool(args, "check_server", true)?;
                enterprise_status_payload(cfg_path.as_deref(), strict, check_server)
            }
            "verify_report" => {
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: content".to_string()))?;
                let expected_sha = args.get("expected_sha256").and_then(Value::as_str);
                let expected_wm = args.get("expected_watermark").and_then(Value::as_str);
                let report_id = args.get("report_id").and_then(Value::as_str);
                let sig_hex = args.get("signature_hex").and_then(Value::as_str);
                let pk_hex = args.get("server_public_key_hex").and_then(Value::as_str);
                let mut result = verify_report_integrity_with_signature(
                    content,
                    expected_sha,
                    expected_wm,
                    report_id,
                    sig_hex,
                    pk_hex,
                );

                if let (Some(receipt_val), Some(pk_str)) = (args.get("receipt"), pk_hex) {
                    let receipt_check = match serde_json::from_value::<SignedScanReceipt>(
                        receipt_val.clone(),
                    ) {
                        Ok(receipt) => match verify_scan_receipt(&receipt, pk_str) {
                            Ok(valid) => json!({ "valid": valid, "error": Value::Null }),
                            Err(e) => {
                                json!({ "valid": false, "error": redact_error_msg(&e, None) })
                            }
                        },
                        Err(e) => {
                            json!({ "valid": false, "error": format!("Invalid receipt JSON: {e}") })
                        }
                    };
                    if let Some(obj) = result.as_object_mut() {
                        let receipt_ok = receipt_check["valid"].as_bool() == Some(true);
                        let prev_status =
                            obj["verification_status"].as_str().unwrap_or("unverified");
                        let prev_ok = obj["integrity_ok"].as_bool().unwrap_or(false);
                        let new_ok = if prev_status == "unverified" {
                            receipt_ok
                        } else {
                            prev_ok && receipt_ok
                        };
                        obj.insert("integrity_ok".to_string(), json!(new_ok));
                        obj.insert(
                            "verification_status".to_string(),
                            json!(if new_ok { "verified" } else { "failed" }),
                        );
                        obj.insert("receipt_verification".to_string(), receipt_check);
                    }
                }
                result
            }
            "support_bundle" => {
                let cfg_path = self.resolve_allowed_config_path(args)?;
                let requested_url = args
                    .get("server_url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let configured_url = self.options.allowed_server_url.clone().or_else(|| {
                    cfg_path
                        .as_deref()
                        .and_then(|p| ClientConfig::load(p).ok())
                        .map(|c| c.server_url)
                });
                let effective_url = if let Some(req_url) = requested_url {
                    let allowed_match = configured_url.as_deref().is_some_and(|u| {
                        u.trim()
                            .trim_end_matches('/')
                            .eq_ignore_ascii_case(req_url.trim_end_matches('/'))
                    });
                    if !allowed_match && !self.options.allow_private_probe {
                        return Err((
                            -32602,
                            "server_url does not match configured enterprise server (SSRF protection)".to_string(),
                        ));
                    }
                    Some(req_url)
                } else {
                    configured_url.as_deref()
                };
                let extra_notes = args.get("extra_notes").and_then(Value::as_str);
                let format = args.get("format").and_then(Value::as_str).unwrap_or("json");
                if !matches!(
                    format.to_ascii_lowercase().as_str(),
                    "json" | "markdown" | "md"
                ) {
                    return Err((-32602, format!("Unknown support_bundle format: {format}")));
                }
                let sb_opts = SupportBundleOptions {
                    allow_private_probe: self.options.allow_private_probe,
                    allowed_probe_url: configured_url.clone(),
                    redact_paths: parse_optional_bool(args, "redact_paths", false)?,
                    mask_evidence: parse_optional_bool(args, "mask_evidence", false)?,
                    validate_all_rules: parse_optional_bool(args, "validate_all_rules", false)?,
                };
                let bundle = build_support_bundle_with_options(
                    cfg_path.as_deref(),
                    effective_url,
                    extra_notes,
                    &sb_opts,
                );
                if format.eq_ignore_ascii_case("markdown") || format.eq_ignore_ascii_case("md") {
                    let md = format_support_bundle_markdown(&bundle);
                    return Ok(json!({
                        "content": [{ "type": "text", "text": md }]
                    }));
                }
                bundle
            }
            "export_sarif_report" => {
                let path = self.required_allowed_path(args, "path")?;
                let framework = parse_framework_arg(args, ComplianceFramework::Soc2)?;
                let cfg = build_scan_config_from_args(args)?;
                let attestation = parse_attestation_arg(args)?;
                let max_findings = parse_bounded_usize(args, "max_findings", 200, 1, 1000)?;
                let audit = run_security_audit(&self.engine, &path, &cfg);
                let opts = ReportOptions {
                    framework,
                    format: ReportFormat::Sarif,
                    organization: args
                        .get("organization")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    watermark_id: args
                        .get("watermark_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    receipt_id: args
                        .get("receipt_id")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    include_remediation: true,
                    max_findings,
                };
                let report = generate_compliance_report_with_attestation(
                    &audit,
                    &opts,
                    attestation.as_ref(),
                );
                let sarif_json =
                    serde_json::from_str::<Value>(&report.content).unwrap_or(Value::Null);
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
                    "controls_not_applicable": report.controls_not_applicable,
                    "controls_not_tested": report.controls_not_tested,
                    "sarif": sarif_json
                })
            }
            "list_server_reports" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                let limit = if args.get("limit").is_some() {
                    Some(parse_bounded_usize(args, "limit", 50, 1, 500)?)
                } else {
                    None
                };
                with_enterprise_client(cfg_path.as_deref(), "reports", |client| {
                    client.list_reports().map(|reports_val| {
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
                        val
                    })
                })
            }
            "get_usage" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "usage", |client| client.usage())
            }
            "get_invoice" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "invoice", |client| client.invoice())
            }
            "get_server_report" => {
                reject_server_url_override(args)?;
                let report_id = require_safe_id(args, "report_id")?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "report", |client| {
                    client.get_report(&report_id)
                })
            }
            "verify_receipt_remote" => {
                reject_server_url_override(args)?;
                let receipt_val = args
                    .get("receipt")
                    .ok_or((-32602, "Missing required argument: receipt".to_string()))?;
                let receipt: SignedScanReceipt = serde_json::from_value(receipt_val.clone())
                    .map_err(|e| (-32602, format!("Invalid receipt JSON: {e}")))?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "verification", |client| {
                    client.verify_receipt_remote(&receipt)
                })
            }
            "create_payment_checkout" => {
                reject_server_url_override(args)?;
                let currency = parse_currency_arg(args)?;
                let amount_micro = parse_checkout_amount_arg(args)?;
                let success_url = parse_optional_redirect_url(
                    args,
                    "success_url",
                    "https://anvarea.local/billing/success",
                )?;
                let cancel_url = parse_optional_redirect_url(
                    args,
                    "cancel_url",
                    "https://anvarea.local/billing/cancel",
                )?;
                let idem = parse_optional_idempotency_key(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "checkout", |client| {
                    client.create_wallet_checkout(
                        amount_micro,
                        currency,
                        &success_url,
                        &cancel_url,
                        idem.as_deref(),
                    )
                })
            }
            "create_scan_checkout" => {
                reject_server_url_override(args)?;
                let op_str = args
                    .get("operation")
                    .and_then(Value::as_str)
                    .ok_or((-32602, "Missing required argument: operation".to_string()))?;
                let op = ScanOperation::from_str(op_str)
                    .ok_or((-32602, format!("Unknown scan operation: {op_str}")))?;
                if args.get("files").is_none() || args.get("loc").is_none() {
                    return Err((
                        -32602,
                        "Arguments 'files' and 'loc' are required".to_string(),
                    ));
                }
                let max_files = parse_bounded_usize(args, "files", 0, 0, 10_000_000)?;
                let max_loc = parse_bounded_usize(args, "loc", 0, 0, 1_000_000_000)?;
                let categories =
                    parse_bounded_usize(args, "categories", 1, 1, Category::ALL.len())?;
                let currency = parse_currency_arg(args)?;
                let success_url = parse_optional_redirect_url(
                    args,
                    "success_url",
                    "https://anvarea.local/billing/success",
                )?;
                let cancel_url = parse_optional_redirect_url(
                    args,
                    "cancel_url",
                    "https://anvarea.local/billing/cancel",
                )?;
                let idem = parse_optional_idempotency_key(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "checkout", |client| {
                    client.create_scan_checkout(
                        op,
                        max_files,
                        max_loc,
                        categories,
                        currency,
                        &success_url,
                        &cancel_url,
                        idem.as_deref(),
                    )
                })
            }
            "get_payment_history" => {
                reject_server_url_override(args)?;
                let limit = parse_bounded_usize(args, "limit", 50, 1, 200)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "history", |client| {
                    client.payment_history().map(|mut val| {
                        if let Some(arr) = val.get_mut("payments").and_then(Value::as_array_mut) {
                            arr.truncate(limit);
                        }
                        if let Some(obj) = val.as_object_mut() {
                            if let Some(len) =
                                obj.get("payments").and_then(Value::as_array).map(Vec::len)
                            {
                                obj.insert("count".to_string(), json!(len));
                            }
                        }
                        val
                    })
                })
            }
            "list_entitlements" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "entitlements", |client| {
                    client.list_entitlements()
                })
            }
            "list_invoices" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "invoices", |client| {
                    client.list_invoices()
                })
            }
            "list_credit_notes" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "credit_notes", |client| {
                    client.list_credit_notes()
                })
            }
            "get_auto_recharge" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "auto_recharge", |client| {
                    client.get_auto_recharge()
                })
            }
            "set_auto_recharge" => {
                reject_server_url_override(args)?;
                let enabled = match args.get("enabled") {
                    Some(Value::Bool(b)) => *b,
                    _ => {
                        return Err((
                            -32602,
                            "Required boolean argument 'enabled' missing".to_string(),
                        ))
                    }
                };
                let threshold = parse_required_u64(args, "threshold_micro_usd", i64::MAX as u64)?;
                let recharge = parse_required_u64(args, "recharge_micro_usd", i64::MAX as u64)?;
                let max_monthly =
                    parse_required_u64(args, "max_monthly_micro_usd", i64::MAX as u64)?;
                let pm_id = args
                    .get("payment_method_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if enabled {
                    if recharge < Currency::Usd.min_topup_micro() {
                        return Err((
                            -32602,
                            format!(
                                "recharge_micro_usd must be >= {}",
                                Currency::Usd.min_topup_micro()
                            ),
                        ));
                    }
                    if max_monthly < recharge {
                        return Err((
                            -32602,
                            "max_monthly_micro_usd must be >= recharge_micro_usd".to_string(),
                        ));
                    }
                    if pm_id.is_none() {
                        return Err((
                            -32602,
                            "payment_method_id is required when auto-recharge is enabled"
                                .to_string(),
                        ));
                    }
                }
                let payload = json!({
                    "enabled": enabled,
                    "threshold_micro_usd": threshold,
                    "recharge_amount_micro_usd": recharge,
                    "max_monthly_micro_usd": max_monthly,
                    "payment_method_id": pm_id,
                });
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "auto_recharge", |client| {
                    client.set_auto_recharge(&payload)
                })
            }
            "request_refund" => {
                reject_server_url_override(args)?;
                let payment_id = require_safe_id(args, "payment_id")?;
                let amount_micro = if let Some(v) = args.get("amount_micro_usd") {
                    if v.is_null() {
                        None
                    } else {
                        let amt = v.as_u64().ok_or((
                            -32602,
                            "Argument 'amount_micro_usd' must be a positive integer".to_string(),
                        ))?;
                        if amt == 0 || amt > i64::MAX as u64 {
                            return Err((
                                -32602,
                                "Argument 'amount_micro_usd' must be in 1..=i64::MAX".to_string(),
                            ));
                        }
                        Some(amt)
                    }
                } else {
                    None
                };
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("requested_by_customer");
                if reason.len() > 512 {
                    return Err((-32602, "Argument 'reason' exceeds 512 bytes".to_string()));
                }
                let idem = parse_optional_idempotency_key(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "refund", |client| {
                    client.request_refund(&payment_id, amount_micro, reason, idem.as_deref())
                })
            }
            "fetch_jwks" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "jwks", |client| client.fetch_jwks())
            }
            "list_api_keys" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "api_keys", |client| {
                    client.list_api_keys()
                })
            }
            "manage_api_key" => {
                reject_server_url_override(args)?;
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .ok_or((-32602, "Missing required argument: action".to_string()))?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                match action.as_str() {
                    "create" => {
                        let role = args
                            .get("role")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .unwrap_or_else(|| "scanner".to_string());
                        if !matches!(
                            role.as_str(),
                            "owner" | "admin" | "billing" | "auditor" | "scanner"
                        ) {
                            return Err((-32602, format!("Unknown API key role: {role}")));
                        }
                        let mut scopes = Vec::new();
                        if let Some(sv) = args.get("scopes") {
                            if !sv.is_null() {
                                let Some(arr) = sv.as_array() else {
                                    return Err((
                                        -32602,
                                        "Argument 'scopes' must be an array of strings".to_string(),
                                    ));
                                };
                                for item in arr {
                                    let Some(s) = item.as_str() else {
                                        return Err((
                                            -32602,
                                            "Argument 'scopes' items must be strings".to_string(),
                                        ));
                                    };
                                    scopes.push(s.to_string());
                                }
                            }
                        }
                        let label = args
                            .get("label")
                            .and_then(Value::as_str)
                            .unwrap_or("mcp-key");
                        if label.len() > 128 {
                            return Err((-32602, "Argument 'label' exceeds 128 bytes".to_string()));
                        }
                        let ttl_s = if let Some(tv) = args.get("ttl_s") {
                            if tv.is_null() {
                                None
                            } else {
                                let t = tv.as_u64().ok_or((
                                    -32602,
                                    "Argument 'ttl_s' must be a non-negative integer".to_string(),
                                ))?;
                                if !(60..=315_360_000).contains(&t) {
                                    return Err((
                                        -32602,
                                        "Argument 'ttl_s' must be between 60 and 315360000"
                                            .to_string(),
                                    ));
                                }
                                Some(t)
                            }
                        } else {
                            None
                        };
                        with_enterprise_client(cfg_path.as_deref(), "api_key", |client| {
                            client.create_api_key(&role, &scopes, label, ttl_s).map(|mut v| {
                                if let Some(obj) = v.as_object_mut() {
                                    obj.insert(
                                        "warning".to_string(),
                                        json!("One-time secret: store api_key securely now; it will not be shown again and is never logged."),
                                    );
                                }
                                v
                            })
                        })
                    }
                    "revoke" => {
                        let key_id = require_safe_id(args, "key_id")?;
                        with_enterprise_client(cfg_path.as_deref(), "result", |client| {
                            client.revoke_api_key(&key_id)
                        })
                    }
                    other => {
                        return Err((
                            -32602,
                            format!("Unknown manage_api_key action: {other} (use create|revoke)"),
                        ));
                    }
                }
            }
            "list_seats" => {
                reject_server_url_override(args)?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "seats", |client| {
                    client.usage().map(|u| {
                        json!({
                            "active_seats": u.get("active_seats").cloned().unwrap_or(json!(0)),
                            "max_seats": u.get("max_seats").cloned().unwrap_or(json!(0)),
                            "seats": u.get("seats").cloned().unwrap_or(json!([])),
                            "licenses": u.get("licenses").cloned().unwrap_or(json!([])),
                        })
                    })
                })
            }
            "manage_seat" => {
                reject_server_url_override(args)?;
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .ok_or((-32602, "Missing required argument: action".to_string()))?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                match action.as_str() {
                    "revoke" => {
                        let seat_id = require_safe_id(args, "seat_id")?;
                        let reason = args
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if reason.is_some_and(|r| r.len() > 512) {
                            return Err((
                                -32602,
                                "Argument 'reason' exceeds 512 bytes".to_string(),
                            ));
                        }
                        with_enterprise_client(cfg_path.as_deref(), "seat", |client| {
                            client.revoke_own_seat(&seat_id, reason)
                        })
                    }
                    "upgrade" => {
                        let sha = args
                            .get("new_binary_sha256")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .ok_or((
                                -32602,
                                "Missing required argument: new_binary_sha256".to_string(),
                            ))?;
                        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err((
                                -32602,
                                "Argument 'new_binary_sha256' must be exactly 64 hex characters"
                                    .to_string(),
                            ));
                        }
                        let lower = sha.to_ascii_lowercase();
                        with_enterprise_client(cfg_path.as_deref(), "seat", |client| {
                            client.upgrade_seat_binary(&lower)
                        })
                    }
                    other => {
                        return Err((
                            -32602,
                            format!("Unknown manage_seat action: {other} (use revoke|upgrade)"),
                        ));
                    }
                }
            }
            "cancel_scan" => {
                reject_server_url_override(args)?;
                let permit_id = require_safe_id(args, "permit_id")?;
                let cfg_path = self.resolve_allowed_config_path(args)?;
                with_enterprise_client(cfg_path.as_deref(), "cancellation", |client| {
                    client.cancel_scan(&permit_id)
                })
            }
            "scan_diff" => {
                let format = parse_format_arg(args, ReportFormat::Json)?;
                let watermark_id = args.get("watermark_id").and_then(Value::as_str);
                let cfg = build_scan_config_from_args(args)?;
                let base_report = if let Some(rep_val) = args.get("baseline_report") {
                    serde_json::from_value::<ScanReport>(rep_val.clone())
                        .map_err(|e| (-32602, format!("Invalid baseline_report JSON: {e}")))?
                } else {
                    let bp = self.required_allowed_path(args, "baseline_path")?;
                    self.engine.scan_directory(&bp, &cfg)
                };
                let curr_report = if let Some(rep_val) = args.get("current_report") {
                    serde_json::from_value::<ScanReport>(rep_val.clone())
                        .map_err(|e| (-32602, format!("Invalid current_report JSON: {e}")))?
                } else {
                    let cp = self.required_allowed_path(args, "current_path")?;
                    self.engine.scan_directory(&cp, &cfg)
                };
                let diff = generate_diff_report(&base_report, &curr_report, format, watermark_id);
                serde_json::to_value(diff).unwrap_or(Value::Null)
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
                let cat = parse_optional_category(args)?;
                let lang = parse_optional_lang(args)?;
                let tier = parse_optional_tier(args)?;
                let limit = parse_bounded_usize(args, "limit", 25, 1, 200)?;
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
                if let Some(sev) = parse_optional_severity(args)? {
                    cfg.min_severity = sev;
                }
                let cat_filter = parse_optional_category(args)?;
                let tier_filter = parse_optional_tier_filter(args)?.unwrap_or(TierFilter::All);

                let mut hits = self.engine.scan_text(filename, code, &cfg);
                hits.retain(|h| {
                    cat_filter.map_or(true, |c| h.category == c)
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
                let path = self.required_allowed_path(args, "path")?;
                let mut cfg = build_scan_config_from_args(args)?;
                if let Some(lang) = parse_optional_lang(args)? {
                    cfg.lang_filter.push(lang);
                }
                cfg.max_samples_per_rule = parse_bounded_usize(args, "max_samples", 5, 1, 50)?;
                let cat_filter = parse_optional_category(args)?;
                let tier_filter = parse_optional_tier_filter(args)?.unwrap_or(TierFilter::All);
                let top_rules = parse_bounded_usize(args, "top_rules", 40, 1, 200)?;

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

fn read_bounded_bytes_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(buf));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MCP line exceeds maximum allowed length",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(buf));
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP line exceeds maximum allowed length",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn drain_exact<R: BufRead>(reader: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..want])?;
        remaining -= want;
    }
    Ok(())
}

fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn looks_like_header_line(bytes: &[u8]) -> bool {
    let Some(colon) = bytes.iter().position(|&b| b == b':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    bytes[..colon]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix("\\\\?\\UNC\\") {
        PathBuf::from(format!("\\\\{rest}"))
    } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonical_within_roots(candidate: &Path, roots: &[PathBuf]) -> bool {
    let Ok(canon_cand) = std::fs::canonicalize(candidate) else {
        return false;
    };
    let clean_cand = strip_windows_verbatim(&canon_cand);
    for root in roots {
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        let clean_root = strip_windows_verbatim(&canon_root);
        if clean_cand.starts_with(&clean_root) {
            return true;
        }
    }
    false
}

impl McpServer {
    fn effective_allowed_roots(&self) -> Vec<PathBuf> {
        if !self.options.allowed_roots.is_empty() {
            return self.options.allowed_roots.clone();
        }
        let mut roots = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd);
        }
        if let Some(cfg) = default_enterprise_config_path() {
            if let Some(parent) = cfg.parent() {
                if !parent.as_os_str().is_empty() {
                    roots.push(parent.to_path_buf());
                }
            }
        }
        roots
    }

    fn required_allowed_path(&self, args: &Value, key: &str) -> Result<PathBuf, (i32, String)> {
        let path_str = args
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or((-32602, format!("Missing required argument: {key}")))?;
        let raw = PathBuf::from(path_str);
        if !raw.exists() {
            return Err((-32602, format!("Path does not exist: {path_str}")));
        }
        let roots = self.effective_allowed_roots();
        if !roots.is_empty() && !canonical_within_roots(&raw, &roots) {
            return Err((
                -32602,
                format!("Path is outside allowed MCP workspace roots: {path_str}"),
            ));
        }
        Ok(raw)
    }

    fn validate_config_path(&self, raw: &Path) -> Result<PathBuf, (i32, String)> {
        let norm = normalize_lexical(raw);
        if !self.options.allowed_config_paths.is_empty() {
            let Ok(cand_canon) = std::fs::canonicalize(&norm) else {
                return Err((
                    -32602,
                    "Config path does not exist or is unreadable".to_string(),
                ));
            };
            let clean_cand = strip_windows_verbatim(&cand_canon);
            let ok = self.options.allowed_config_paths.iter().any(|p| {
                std::fs::canonicalize(p)
                    .map(|c| strip_windows_verbatim(&c) == clean_cand)
                    .unwrap_or(false)
            });
            if !ok {
                return Err((
                    -32602,
                    "config_path is not in the allowed configuration paths list".to_string(),
                ));
            }
            return Ok(clean_cand);
        }

        if let Some(default_cfg) = default_enterprise_config_path() {
            if let (Ok(c1), Ok(c2)) = (
                std::fs::canonicalize(&norm),
                std::fs::canonicalize(&default_cfg),
            ) {
                if strip_windows_verbatim(&c1) == strip_windows_verbatim(&c2) {
                    return Ok(norm);
                }
            }
        }
        let roots = self.effective_allowed_roots();
        if !norm.exists() {
            return Err((
                -32602,
                format!("Config path does not exist: {}", raw.display()),
            ));
        }
        if !roots.is_empty() && !canonical_within_roots(&norm, &roots) {
            return Err((
                -32602,
                "config_path is outside allowed MCP workspace roots".to_string(),
            ));
        }
        Ok(norm)
    }

    fn resolve_allowed_config_path(&self, args: &Value) -> Result<Option<PathBuf>, (i32, String)> {
        if let Some(raw_str) = args
            .get("config_path")
            .or_else(|| args.get("enterprise_config_path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return self.validate_config_path(Path::new(raw_str)).map(Some);
        }
        Ok(default_enterprise_config_path())
    }
}

fn load_signing_keypair_from_file(
    path: &Path,
) -> Result<crate::crypto::Ed25519Keypair, (i32, String)> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        (
            -32602,
            format!("Failed to read signing_key_path: {}", e.kind()),
        )
    })?;
    let mut raw_bytes = raw.into_bytes();
    let trimmed_res = std::str::from_utf8(&raw_bytes).map(|s| s.trim().to_string());
    raw_bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let mut trimmed =
        trimmed_res.map_err(|_| (-32602, "Invalid UTF-8 in signing_key_path".to_string()))?;
    let decode_res = hex_decode(&trimmed);
    let mut trimmed_bytes = std::mem::take(&mut trimmed).into_bytes();
    trimmed_bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let mut decoded = decode_res.map_err(|_| {
        (
            -32602,
            "Invalid Ed25519 seed hex in signing_key_path".to_string(),
        )
    })?;
    let mut seed = [0u8; 32];
    if decoded.len() != 32 {
        decoded.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err((
            -32602,
            "Ed25519 signing seed must be exactly 32 bytes (64 hex chars)".to_string(),
        ));
    }
    seed.copy_from_slice(&decoded);
    decoded.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    let kp = ed25519_keypair_from_seed(&seed);
    seed.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    Ok(kp)
}

fn parse_optional_bool(args: &Value, key: &str, default: bool) -> Result<bool, (i32, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err((-32602, format!("Argument '{key}' must be a boolean"))),
    }
}

fn parse_bounded_usize(
    args: &Value,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, (i32, String)> {
    let Some(val) = args.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    let Some(n) = val.as_u64() else {
        return Err((
            -32602,
            format!("Argument '{key}' must be a non-negative integer"),
        ));
    };
    let n_usize = usize::try_from(n).map_err(|_| {
        (
            -32602,
            format!("Argument '{key}' exceeds platform integer limit"),
        )
    })?;
    if n_usize < min || n_usize > max {
        return Err((
            -32602,
            format!("Argument '{key}' must be between {min} and {max}"),
        ));
    }
    Ok(n_usize)
}

fn parse_optional_severity(args: &Value) -> Result<Option<Severity>, (i32, String)> {
    match args.get("min_severity") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Severity::parse(s)
            .map(Some)
            .ok_or((-32602, format!("Unknown min_severity: {s}"))),
        Some(_) => Err((
            -32602,
            "Argument 'min_severity' must be a string".to_string(),
        )),
    }
}

fn parse_optional_category(args: &Value) -> Result<Option<Category>, (i32, String)> {
    match args.get("category") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => Category::parse(s)
            .map(Some)
            .ok_or((-32602, format!("Unknown category: {s}"))),
        Some(_) => Err((-32602, "Argument 'category' must be a string".to_string())),
    }
}

fn parse_optional_lang(args: &Value) -> Result<Option<LangGroup>, (i32, String)> {
    match args.get("lang") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => LangGroup::parse(s)
            .map(Some)
            .ok_or((-32602, format!("Unknown language group: {s}"))),
        Some(_) => Err((-32602, "Argument 'lang' must be a string".to_string())),
    }
}

fn parse_optional_tier_filter(args: &Value) -> Result<Option<TierFilter>, (i32, String)> {
    match args.get("tier") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => TierFilter::parse(s)
            .map(Some)
            .ok_or((-32602, format!("Unknown tier filter: {s}"))),
        Some(_) => Err((-32602, "Argument 'tier' must be a string".to_string())),
    }
}

fn parse_optional_tier(args: &Value) -> Result<Option<Tier>, (i32, String)> {
    match args.get("tier") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "core" => Ok(Some(Tier::Core)),
            "expanded" => Ok(Some(Tier::Expanded)),
            _ => Err((-32602, format!("Unknown tier: {s} (use core|expanded)"))),
        },
        Some(_) => Err((-32602, "Argument 'tier' must be a string".to_string())),
    }
}

fn parse_currency_arg(args: &Value) -> Result<CurrencyChoice, (i32, String)> {
    match args.get("currency") {
        None | Some(Value::Null) => Ok(CurrencyChoice::explicit_or_local(None)),
        Some(Value::String(s)) => Currency::from_str(s)
            .map(CurrencyChoice::Explicit)
            .ok_or((-32602, format!("Unsupported currency: {s}"))),
        Some(_) => Err((-32602, "Argument 'currency' must be a string".to_string())),
    }
}

fn parse_checkout_amount_arg(args: &Value) -> Result<u64, (i32, String)> {
    let from_usd = match args.get("amount_usd") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            parse_usd_to_micro_usd(s).map_err(|e| (-32602, format!("Invalid amount_usd: {e}")))?,
        ),
        Some(_) => {
            return Err((
                -32602,
                "Argument 'amount_usd' must be a decimal string (e.g. \"25.00\")".to_string(),
            ));
        }
    };
    let from_micro = match args.get("amount_micro_usd") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or((
            -32602,
            "Argument 'amount_micro_usd' must be a non-negative integer".to_string(),
        ))?),
    };
    let amount = match (from_usd, from_micro) {
        (Some(u), Some(m)) if u != m => {
            return Err((
                -32602,
                "Conflicting amount_usd and amount_micro_usd values".to_string(),
            ));
        }
        (Some(u), _) => u,
        (None, Some(m)) => m,
        (None, None) => {
            return Err((
                -32602,
                "Either amount_usd or amount_micro_usd is required".to_string(),
            ));
        }
    };
    let (min, max) = (
        Currency::Usd.min_topup_micro(),
        Currency::Usd.max_topup_micro(),
    );
    if amount < min || amount > max {
        return Err((
            -32602,
            format!("Top-up amount must be in {min}..={max} micro-USD"),
        ));
    }
    Ok(amount)
}

fn parse_required_u64(args: &Value, key: &str, max: u64) -> Result<u64, (i32, String)> {
    let Some(v) = args.get(key) else {
        return Err((-32602, format!("Missing required integer argument: {key}")));
    };
    let Some(n) = v.as_u64() else {
        return Err((
            -32602,
            format!("Argument '{key}' must be a non-negative integer"),
        ));
    };
    if n > max {
        return Err((
            -32602,
            format!("Argument '{key}' exceeds maximum allowed value"),
        ));
    }
    Ok(n)
}

fn parse_optional_redirect_url(
    args: &Value,
    key: &str,
    default_url: &str,
) -> Result<String, (i32, String)> {
    let raw = match args.get(key) {
        None | Some(Value::Null) => return Ok(default_url.to_string()),
        Some(Value::String(s)) if s.trim().is_empty() => return Ok(default_url.to_string()),
        Some(Value::String(s)) => s.trim(),
        Some(_) => return Err((-32602, format!("Argument '{key}' must be a string"))),
    };
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) || raw.contains('@') {
        return Err((-32602, format!("Invalid redirect URL in '{key}'")));
    }
    if !(raw.starts_with("https://") || raw.starts_with("http://")) {
        return Err((
            -32602,
            format!("Redirect URL '{key}' must use http:// or https://"),
        ));
    }
    Ok(raw.to_string())
}

fn parse_optional_idempotency_key(args: &Value) -> Result<Option<String>, (i32, String)> {
    match args.get("idempotency_key") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.len() > 128 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err((-32602, "Invalid idempotency_key".to_string()));
            }
            Ok(Some(trimmed.to_string()))
        }
        Some(_) => Err((
            -32602,
            "Argument 'idempotency_key' must be a string".to_string(),
        )),
    }
}

fn require_safe_id(args: &Value, key: &str) -> Result<String, (i32, String)> {
    let val = args
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((-32602, format!("Missing required argument: {key}")))?;
    if val.contains('/')
        || val.contains('\\')
        || val.contains("..")
        || val.contains('%')
        || val.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err((-32602, format!("Invalid identifier in '{key}'")));
    }
    Ok(val.to_string())
}

fn reject_server_url_override(args: &Value) -> Result<(), (i32, String)> {
    if let Some(v) = args.get("server_url") {
        if !v.is_null() {
            return Err((
                -32602,
                "server_url override is disallowed on enterprise tools; configure server_url via enterprise config file"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn parse_attestation_arg(args: &Value) -> Result<Option<ReportAttestation>, (i32, String)> {
    match args.get("attestation") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => serde_json::from_value::<ReportAttestation>(v.clone())
            .map(Some)
            .map_err(|e| (-32602, format!("Invalid attestation JSON: {e}"))),
    }
}

fn build_scan_config_from_args(args: &Value) -> Result<ScanConfig, (i32, String)> {
    let mut cfg = ScanConfig::default();
    if let Some(sev) = parse_optional_severity(args)? {
        cfg.min_severity = sev;
    }
    if let Some(arr_val) = args.get("exclude") {
        if !arr_val.is_null() {
            let Some(arr) = arr_val.as_array() else {
                return Err((
                    -32602,
                    "Argument 'exclude' must be an array of strings".to_string(),
                ));
            };
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err((
                        -32602,
                        "Argument 'exclude' items must be strings".to_string(),
                    ));
                };
                cfg.exclude_patterns.push(s.to_string());
            }
        }
    }
    if args.get("no_git").is_some() {
        cfg.use_git_ls_files = !parse_optional_bool(args, "no_git", false)?;
    }
    Ok(cfg)
}

fn parse_framework_arg(
    args: &Value,
    default_fw: ComplianceFramework,
) -> Result<ComplianceFramework, (i32, String)> {
    match args.get("framework") {
        None | Some(Value::Null) => Ok(default_fw),
        Some(Value::String(s)) => ComplianceFramework::from_str(s)
            .ok_or((-32602, format!("Unknown compliance framework: {s}"))),
        Some(_) => Err((-32602, "Argument 'framework' must be a string".to_string())),
    }
}

fn parse_format_arg(
    args: &Value,
    default_fmt: ReportFormat,
) -> Result<ReportFormat, (i32, String)> {
    match args.get("format") {
        None | Some(Value::Null) => Ok(default_fmt),
        Some(Value::String(s)) => {
            ReportFormat::from_str(s).ok_or((-32602, format!("Unknown report format: {s}")))
        }
        Some(_) => Err((-32602, "Argument 'format' must be a string".to_string())),
    }
}

fn default_enterprise_config_path() -> Option<PathBuf> {
    if let Some(env_path) = std::env::var_os("ANVAREA_ENTERPRISE_CONFIG") {
        if !env_path.is_empty() {
            return Some(PathBuf::from(env_path));
        }
    }
    let candidates = [
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("anvarea").join("enterprise.json")),
        std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|d| {
            PathBuf::from(d)
                .join(".config")
                .join("anvarea")
                .join("enterprise.json")
        }),
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("anvarea").join("enterprise.json")),
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("anvarea").join("enterprise.json")),
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(|d| {
                PathBuf::from(d)
                    .join(".config")
                    .join("anvarea")
                    .join("enterprise.json")
            }),
    ];
    candidates.into_iter().flatten().find(|cand| cand.exists())
}

fn redact_error_msg(msg: &str, secret: Option<&str>) -> String {
    let exact_redacted = match secret {
        Some(s) if !s.is_empty() => msg.replace(s, "[REDACTED]"),
        _ => msg.to_string(),
    };
    mask_secret_evidence(&exact_redacted)
}

fn with_enterprise_client<F>(cfg_path: Option<&Path>, data_key: &str, f: F) -> Value
where
    F: FnOnce(&EnterpriseClient) -> Result<Value, String>,
{
    match cfg_path {
        Some(p) if p.exists() => match ClientConfig::load(p) {
            Ok(cfg) => {
                let secret = cfg.api_key.clone();
                match EnterpriseClient::new(cfg) {
                    Ok(client) => match f(&client) {
                        Ok(val) => json!({
                            "connected": true,
                            data_key: val
                        }),
                        Err(e) => json!({
                            "connected": false,
                            "error": redact_error_msg(&e, Some(&secret))
                        }),
                    },
                    Err(e) => json!({
                        "connected": false,
                        "error": redact_error_msg(&format!("Invalid enterprise client config: {e}"), Some(&secret))
                    }),
                }
            }
            Err(e) => json!({
                "connected": false,
                "error": redact_error_msg(&format!("Failed to load enterprise config: {e}"), None)
            }),
        },
        _ => json!({
            "connected": false,
            "message": "No enterprise config configured. Pass config_path or set ANVAREA_ENTERPRISE_CONFIG."
        }),
    }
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
                    let secret = cfg.api_key.clone();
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
                                    error = json!(redact_error_msg(&e, Some(&secret)));
                                }
                            },
                            Err(e) => {
                                error = json!(redact_error_msg(
                                    &format!("Invalid enterprise client config: {e}"),
                                    Some(&secret)
                                ));
                            }
                        }
                    }
                }
                Err(e) => {
                    error = json!(redact_error_msg(
                        &format!("Failed to load enterprise config: {e}"),
                        None
                    ));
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
## Tools (35 total)\n\n\
### Core Static & Security Analysis (6)\n\
- `scan_directory` — Multi-language static audit across 160,000 rules.\n\
- `scan_snippet` — In-memory audit for a virtual filename and code snippet.\n\
- `security_audit` — Full OWASP Top 10 + CWE + repository posture audit.\n\
- `explain_rule` — Inspect pattern, severity, category, and rationale for a rule ID.\n\
- `search_rules` — Search rules by keyword, category, language, or tier.\n\
- `get_stats` — Rule distribution across categories, severities, and 44 language groups.\n\n\
### Enterprise Compliance, Payments, Governance, Integrity & Support (29)\n\
- `generate_report` — Sealed, optionally watermarked and Ed25519-signed compliance/executive reports in Markdown, HTML, JSON, SARIF 2.1.0, or CSV.\n\
- `compliance_audit` — Structured pass/warning/fail/not_applicable/not_tested control evaluations across 11 frameworks (SOC 2, ISO 27001, PCI-DSS, HIPAA, NIST SSDF/800-53, EU GDPR, EU DORA, EU CRA, FedRAMP, OWASP ASVS, Executive).\n\
- `list_compliance_frameworks` — Full framework catalog, control mappings, NIST SSDF task IDs, and SLA windows.\n\
- `scan_diff` — Sealed baseline-vs-current regression/resolution diff report.\n\
- `estimate_scan_cost` — Exact integer micro-USD quote calculator across all plan tiers.\n\
- `enterprise_status` — Local anti-RE telemetry + redacted enterprise configuration and server health.\n\
- `verify_report` — SHA-256 seal verification, forensic watermark check, optional Ed25519 report signature and receipt verification.\n\
- `support_bundle` — Redacted diagnostic bundle (JSON or Markdown) with SSRF-guarded health probing.\n\
- `export_sarif_report` — Compliance-enriched SARIF 2.1.0 export with taxonomies, security-severity, partialFingerprints, and normalized URIs.\n\
- `list_server_reports` — List archived reports from a configured Anvarea Enterprise server.\n\
- `get_server_report` — Fetch an archived report and signed receipt by report ID.\n\
- `get_usage` — Retrieve tenant credit balance, included scans, and active seats/licenses.\n\
- `get_invoice` — Retrieve the current itemized billing invoice.\n\
- `verify_receipt_remote` — Verify a SignedScanReceipt on the enterprise server.\n\
- `create_payment_checkout` — Create a prepaid wallet credit top-up checkout session (`Idempotency-Key`, multi-currency).\n\
- `create_scan_checkout` — Create a direct pay-per-scan checkout session (mints a single-use entitlement).\n\
- `get_payment_history` — List tenant payment records (pending/settled/refunded/disputed/chargeback).\n\
- `list_entitlements` — List single-use direct-checkout scan entitlements.\n\
- `list_invoices` — List sequential persisted invoices (`INV-YYYY-NNNNNN`).\n\
- `list_credit_notes` — List sequential credit notes (`CN-YYYY-NNNNNN`).\n\
- `get_auto_recharge` — Retrieve wallet auto-recharge configuration.\n\
- `set_auto_recharge` — Configure auto-recharge threshold, amount, monthly cap, and payment method.\n\
- `request_refund` — Request a full or partial refund with credit note issuance.\n\
- `fetch_jwks` — Fetch server RFC 8037 Ed25519 JWKS keyset (`/.well-known/jwks.json`).\n\
- `list_api_keys` — List tenant API key metadata (never plaintext keys).\n\
- `manage_api_key` — Create or revoke scoped tenant API keys (one-time secret warning).\n\
- `list_seats` — List bound device seats, active count, max seats, and licenses.\n\
- `manage_seat` — Revoke a seat or upgrade bound binary SHA-256 to a newer allowlisted build.\n\
- `cancel_scan` — Cancel an uncompleted scan permit within the grace window and refund escrow.\n\n\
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
- Set `ANVAREA_ENTERPRISE_CONFIG` (or use `~/.config/anvarea/enterprise.json` / `%APPDATA%\\anvarea\\enterprise.json`) and optional `ANVAREA_MCP_ALLOW_ROOTS` to constrain filesystem access.\n\
- All API keys, admin keys, tokens, passwords, private seeds, PEM keys, and URL credentials are strictly redacted in `enterprise_status`, `support_bundle`, and error strings.\n\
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
        assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(35));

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

        // Any id-less message is ignored per JSON-RPC 2.0.
        assert!(server
            .handle_request(&json!({"jsonrpc":"2.0","method":"custom/notify","params":{}}))
            .is_none());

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
    fn mcp_framing_hardening_and_validation() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let server = McpServer::new(AuditEngine::new(built.rules));

        // 1. Content-Type before Content-Length must still parse as Content-Length framing.
        let body = r#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#;
        let ct_first = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut out = Vec::new();
        server
            .serve_io(&mut Cursor::new(ct_first.into_bytes()), &mut out)
            .expect("ct first");
        let out_s = String::from_utf8_lossy(&out);
        assert!(out_s.starts_with("Content-Length:"));
        assert!(out_s.contains("\"id\":42"));

        // 2. Oversized Content-Length drains body and preserves framing for next request.
        let big_len = MAX_MCP_BODY_BYTES + 16;
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("Content-Length: {big_len}\r\n\r\n").as_bytes());
        stream.resize(stream.len() + big_len, b'a');
        stream.extend_from_slice(
            format!("Content-Length: {}\r\n\r\n{}", body.len(), body).as_bytes(),
        );
        let mut out2 = Vec::new();
        server
            .serve_io(&mut Cursor::new(stream), &mut out2)
            .expect("drain oversized");
        let out2_s = String::from_utf8_lossy(&out2);
        assert!(out2_s.contains("exceeds 8 MiB"));
        assert!(out2_s.contains("\"id\":42"));

        // 3. Duplicate Content-Length rejected cleanly.
        let dup = format!(
            "Content-Length: {}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body.len(),
            body
        );
        let mut out3 = Vec::new();
        server
            .serve_io(&mut Cursor::new(dup.into_bytes()), &mut out3)
            .expect("dup cl");
        assert!(String::from_utf8_lossy(&out3).contains("duplicate Content-Length"));

        // 4. Invalid UTF-8 in newline mode emits -32700 instead of aborting.
        let mut raw_utf8 = vec![0xff, 0xfe, b'\n'];
        raw_utf8.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        let mut out4 = Vec::new();
        server
            .serve_io(&mut Cursor::new(raw_utf8), &mut out4)
            .expect("invalid utf8 survives");
        let out4_s = String::from_utf8_lossy(&out4);
        assert!(out4_s.contains("-32700"));
        assert!(out4_s.contains("\"id\":7"));

        // 5. Enum & negative integer validation returns -32602.
        let bad_cat = server
            .handle_request(&json!({
                "jsonrpc":"2.0","id":10,"method":"tools/call",
                "params":{"name":"search_rules","arguments":{"category":"bogus"}}
            }))
            .expect("bad cat");
        assert_eq!(bad_cat["error"]["code"], -32602);

        let neg_int = server
            .handle_request(&json!({
                "jsonrpc":"2.0","id":11,"method":"tools/call",
                "params":{"name":"estimate_scan_cost","arguments":{"file_count":-5}}
            }))
            .expect("neg int");
        assert_eq!(neg_int["error"]["code"], -32602);

        // 6. JSON-RPC batch works.
        let batch_in = b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}]\n";
        let mut out5 = Vec::new();
        server
            .serve_io(&mut Cursor::new(&batch_in[..]), &mut out5)
            .expect("batch");
        let out5_s = String::from_utf8_lossy(&out5);
        assert!(out5_s.starts_with('['));
        assert!(out5_s.contains("\"id\":1"));
    }

    #[test]
    fn mcp_enterprise_tools_resources_and_prompts() {
        let dir = std::env::temp_dir().join(format!("anvarea-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("app.py"),
            "import subprocess\nsubprocess.run(cmd, shell=True)\n",
        )
        .unwrap();
        let dir_str = dir.to_string_lossy().into_owned();

        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let server = McpServer::with_options(
            AuditEngine::new(built.rules),
            McpServerOptions {
                allowed_roots: vec![dir.clone()],
                ..Default::default()
            },
        );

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

        // Outside allowed root rejected with -32602.
        let escape = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 1015,
                "method": "tools/call",
                "params": { "name": "scan_directory", "arguments": { "path": "." } }
            }))
            .expect("escape blocked");
        assert_eq!(escape["error"]["code"], -32602);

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

        // 2. generate_report (HTML + watermark + Ed25519 signature) and 3. verify_report
        let key_path = dir.join("report.seed");
        std::fs::write(&key_path, "44".repeat(32)).unwrap();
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
                        "watermark_id": "wm-mcp-1",
                        "signing_key_path": key_path.to_string_lossy()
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
                        "expected_watermark": "wm-mcp-1",
                        "report_id": rep_json["report_id"],
                        "signature_hex": rep_json["signature_hex"],
                        "server_public_key_hex": rep_json["signer_pubkey_hex"]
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
        assert_eq!(ver_json["signature_match"], true);

        // 4. compliance_audit (new framework EU CRA)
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

        // 7. support_bundle (JSON + Markdown, secret redaction + SSRF rejection)
        let cfg_path = dir.join("ent.json");
        let test_secret = ["anv_", "secret_never_leak"].concat();
        std::fs::write(
            &cfg_path,
            format!(
                r#"{{"server_url":"http://127.0.0.1:9","server_public_key_hex":"aa","api_key":"{test_secret}","license_id":"l1","tenant_id":"t1","strict_anti_re":false}}"#
            ),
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
        assert!(!sb_text.contains(&test_secret));
        assert!(sb_text.contains("[REDACTED]"));

        let ssrf_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 1085,
                "method": "tools/call",
                "params": {
                    "name": "support_bundle",
                    "arguments": { "server_url": "http://169.254.169.254/latest/meta-data" }
                }
            }))
            .expect("ssrf blocked");
        assert_eq!(ssrf_resp["error"]["code"], -32602);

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

        // 8. scan_diff & list_compliance_frameworks
        let diff_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 1095,
                "method": "tools/call",
                "params": { "name": "scan_diff", "arguments": { "baseline_path": dir_str, "current_path": dir_str, "format": "json" } }
            }))
            .expect("scan_diff");
        let diff_json: Value = serde_json::from_str(
            diff_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("diff json");
        assert_eq!(diff_json["framework"], "diff");
        assert_eq!(diff_json["score"], 100);

        let fw_resp = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 1096,
                "method": "tools/call",
                "params": { "name": "list_compliance_frameworks", "arguments": {} }
            }))
            .expect("list_compliance_frameworks");
        let fw_json: Value = serde_json::from_str(
            fw_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("{}"),
        )
        .expect("fw json");
        assert_eq!(fw_json["frameworks"].as_array().map(Vec::len), Some(11));

        // 9. list_server_reports / get_usage / get_invoice (graceful disconnected response)
        for (id, tool_name) in [
            (110, "list_server_reports"),
            (111, "get_usage"),
            (112, "get_invoice"),
        ] {
            let resp = server
                .handle_request(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": {} }
                }))
                .expect("disconnected enterprise tool");
            let val: Value = serde_json::from_str(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("{}"),
            )
            .expect("tool json");
            assert_eq!(val["connected"], false, "tool={tool_name}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_payment_and_governance_tools_validation_and_live_roundtrip() {
        use crate::crypto::{hmac_sha256, random_hex};
        use crate::enterprise::client::{admin_create_tenant, send_signed_webhook_raw};
        use crate::enterprise::payments::ProviderConfig;
        use crate::enterprise::server::{EnterpriseServerHandle, ServerConfig, ServerOptions};

        let dir = std::env::temp_dir().join(format!("anvarea-mcp-pay-{}", random_hex(6).unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        let wh_secret = "whsec_mcp_live_test_secret_1234";
        let mut srv = EnterpriseServerHandle::start_with_options(
            ServerConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                data_dir: dir.join("srv"),
                admin_key: None,
                strict_anti_re: false,
                require_binary_allowlist: false,
            },
            ServerOptions {
                payment_provider: Some(ProviderConfig::Mock),
                webhook_secret_override: Some(wh_secret.to_string()),
                ..Default::default()
            },
        )
        .unwrap();

        let tenant = admin_create_tenant(
            &srv.url(),
            srv.admin_key(),
            "McpPayOrg",
            PlanTier::PayAsYouGo,
            0,
            2,
        )
        .unwrap();
        let cfg_path = dir.join("ent.json");
        let cfg = ClientConfig {
            server_url: srv.url(),
            server_public_key_hex: srv.public_key_hex().to_string(),
            api_key: tenant["api_key"].as_str().unwrap().to_string(),
            license_id: tenant["license_id"].as_str().unwrap().to_string(),
            tenant_id: tenant["tenant_id"].as_str().unwrap().to_string(),
            strict_anti_re: false,
            clock_state_path: None,
        };
        cfg.save(&cfg_path).unwrap();
        let cfg_str = cfg_path.to_string_lossy().into_owned();

        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let server = McpServer::with_options(
            AuditEngine::new(built.rules),
            McpServerOptions {
                allowed_roots: vec![dir.clone()],
                allowed_config_paths: vec![cfg_path.clone()],
                ..Default::default()
            },
        );

        let call = |name: &str, args: Value| -> Value {
            let resp = server
                .handle_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .expect("tool resp");
            if let Some(err) = resp.get("error") {
                return json!({ "_rpc_error": err });
            }
            serde_json::from_str(
                resp["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("{}"),
            )
            .expect("tool json")
        };

        // Validation guards (-32602)
        assert_eq!(
            call(
                "create_payment_checkout",
                json!({ "amount_usd": "10", "server_url": "http://169.254.169.254" })
            )["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call(
                "create_payment_checkout",
                json!({ "amount_usd": "10", "amount_micro_usd": 5_000_000 })
            )["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call(
                "create_payment_checkout",
                json!({ "amount_usd": "1.00", "currency": "USD" })
            )["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call(
                "create_payment_checkout",
                json!({ "amount_usd": "10.00", "success_url": "javascript:alert(1)" })
            )["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call(
                "set_auto_recharge",
                json!({
                    "enabled": true, "threshold_micro_usd": 1_000_000,
                    "recharge_micro_usd": 5_000_000, "max_monthly_micro_usd": 10_000_000
                })
            )["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call("manage_api_key", json!({ "action": "bogus" }))["_rpc_error"]["code"],
            -32602
        );
        assert_eq!(
            call(
                "manage_seat",
                json!({ "action": "upgrade", "new_binary_sha256": "short" })
            )["_rpc_error"]["code"],
            -32602
        );

        // Live round-trip: checkout -> settle via webhook -> history -> refund -> invoices/credit_notes -> jwks -> api keys -> seats
        let co = call(
            "create_payment_checkout",
            json!({
                "amount_usd": "10.00",
                "currency": "USD",
                "idempotency_key": "mcp-idem-1",
                "config_path": cfg_str
            }),
        );
        assert_eq!(co["connected"], true);
        let pay_id = co["checkout"]["payment_id"].as_str().unwrap().to_string();
        let ext_id = co["checkout"]["external_id"].as_str().unwrap().to_string();

        let ts = crate::anti_re::now_epoch_s();
        let body = serde_json::to_vec(&json!({
            "id": "evt_mcp_1",
            "type": "checkout.session.completed",
            "livemode": false,
            "data": { "object": { "id": ext_id, "metadata": { "payment_id": pay_id } } }
        }))
        .unwrap();
        let mut signed = format!("{ts}.").into_bytes();
        signed.extend_from_slice(&body);
        let sig = format!(
            "t={ts},v1={}",
            crate::crypto::hex_encode(&hmac_sha256(wh_secret.as_bytes(), &signed))
        );
        let (wst, _) = send_signed_webhook_raw(&srv.url(), &sig, &body).unwrap();
        assert_eq!(wst, 200);

        assert_eq!(
            call(
                "get_payment_history",
                json!({ "limit": 10, "config_path": cfg_str })
            )["history"]["count"],
            1
        );
        assert_eq!(
            call("fetch_jwks", json!({ "config_path": cfg_str }))["connected"],
            true
        );
        assert_eq!(
            call("list_entitlements", json!({ "config_path": cfg_str }))["connected"],
            true
        );
        assert_eq!(
            call("list_invoices", json!({ "config_path": cfg_str }))["connected"],
            true
        );
        assert_eq!(
            call("get_auto_recharge", json!({ "config_path": cfg_str }))["connected"],
            true
        );
        assert_eq!(
            call("list_seats", json!({ "config_path": cfg_str }))["connected"],
            true
        );

        let ar = call(
            "set_auto_recharge",
            json!({
                "enabled": true, "threshold_micro_usd": 5_000_000,
                "recharge_micro_usd": 10_000_000, "max_monthly_micro_usd": 50_000_000,
                "payment_method_id": "pm_test_mcp", "config_path": cfg_str
            }),
        );
        assert_eq!(ar["auto_recharge"]["enabled"], true);

        let rf = call(
            "request_refund",
            json!({
                "payment_id": pay_id, "amount_micro_usd": 2_000_000,
                "reason": "requested_by_customer", "config_path": cfg_str
            }),
        );
        assert_eq!(rf["connected"], true);
        assert_eq!(
            call("list_credit_notes", json!({ "config_path": cfg_str }))["credit_notes"]["count"],
            1
        );

        let created_key = call(
            "manage_api_key",
            json!({
                "action": "create", "role": "scanner", "label": "ci", "config_path": cfg_str
            }),
        );
        assert!(created_key["api_key"]["warning"].is_string());
        let key_id = created_key["api_key"]["key_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            call("list_api_keys", json!({ "config_path": cfg_str }))["connected"],
            true
        );
        assert_eq!(
            call(
                "manage_api_key",
                json!({ "action": "revoke", "key_id": key_id, "config_path": cfg_str })
            )["connected"],
            true
        );

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
