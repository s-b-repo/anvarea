use crate::engine::{filter_scan_report, AuditEngine};
use crate::model::{Category, LangGroup, ScanConfig, Severity, Tier, TierFilter};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::run_security_audit;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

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
            }
        ])
    }

    fn handle_prompt_get(params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "Missing prompt name".to_string()))?;
        let path = params
            .get("arguments")
            .and_then(|a| a.get("path"))
            .and_then(Value::as_str)
            .unwrap_or(".");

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
                let mut report = run_security_audit(&self.engine, &path, &cfg);
                report.code_findings.truncate(50);
                report.security_suppressions.truncate(30);
                serde_json::to_value(report).unwrap_or(Value::Null)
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
        assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(6));

        let prompts = server
            .handle_request(&json!({"jsonrpc":"2.0","id":3,"method":"prompts/list"}))
            .expect("prompts response");
        assert_eq!(
            prompts["result"]["prompts"].as_array().map(Vec::len),
            Some(3)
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
}
