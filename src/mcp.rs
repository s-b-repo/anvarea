use crate::engine::AuditEngine;
use crate::model::{Category, LangGroup, ScanConfig, Severity, Tier, TierFilter};
use crate::rules::{build_rules, BuildOptions};
use crate::security_audit::run_security_audit;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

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
        let mut out = stdout.lock();

        for line_res in stdin.lock().lines() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error: invalid JSON" }
                });
                writeln!(out, "{err}")?;
                out.flush()?;
                continue;
            };

            if let Some(resp) = self.handle_request(&req) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_request(&self, req: &Value) -> Option<Value> {
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        // JSON-RPC notifications (no `id`) receive no response.
        if id.is_none() && method.starts_with("notifications/") {
            return None;
        }
        let id_val = id.unwrap_or(Value::Null);

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "anvarea",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": Self::tool_definitions() })),
            "tools/call" => self.handle_tool_call(req.get("params").unwrap_or(&Value::Null)),
            "resources/list" => Ok(json!({
                "resources": [
                    {
                        "uri": "anvarea://stats",
                        "name": "Anvarea Rule Statistics",
                        "description": "Rule distribution across all 6 categories, severities, and 44 language groups",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "anvarea://categories",
                        "name": "Anvarea Audit Categories",
                        "description": "List of all 6 static analysis categories and their coverage",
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
                        "max_samples": { "type": "integer", "description": "Max sample file:line locations per rule (default: 5)" },
                        "top_rules": { "type": "integer", "description": "Max triggered rules returned in response (default: 40)" },
                        "no_git": { "type": "boolean", "description": "Walk filesystem directly instead of using git ls-files" }
                    },
                    "required": ["path"]
                }
            },
            {
                "name": "scan_snippet",
                "description": "Audit an in-memory code snippet or file contents for logic bugs, error swallowing, #[allow]/linter suppressions, security flaws, and performance traps.",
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
                "name": "security_audit",
                "description": "Run a full OWASP Top 10 + CWE security audit on a repository, combining 20,000 security/secret code rules, security-suppression detection, and structural posture checks (tracked secrets, GitHub Actions, Dockerfiles, mobile manifests, supply-chain) with a 0-100 score, A-F grade, and prioritized remediation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory path to audit" },
                        "min_severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "no_git": { "type": "boolean", "description": "Walk filesystem directly instead of using git ls-files" }
                    },
                    "required": ["path"]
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
                if let Some(ng) = args.get("no_git").and_then(Value::as_bool) {
                    cfg.use_git_ls_files = !ng;
                }
                let mut report = run_security_audit(&self.engine, &path, &cfg);
                report.code_findings.truncate(50);
                report.security_suppressions.truncate(30);
                serde_json::to_value(report).unwrap_or(Value::Null)
            }
            "get_stats" => self.stats_json(),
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
                report.triggered_rules.retain(|h| {
                    cat_filter.is_none_or(|c| h.category == c)
                        && match tier_filter {
                            TierFilter::All => true,
                            TierFilter::Core => h.tier == Tier::Core,
                            TierFilter::Expanded => h.tier == Tier::Expanded,
                        }
                });
                report.triggered_rules_count = report.triggered_rules.len();
                report.total_matches = report.triggered_rules.iter().map(|h| h.count).sum();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_list_and_scan_snippet() {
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

        let tools = server
            .handle_request(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
            .expect("tools response");
        assert_eq!(tools["result"]["tools"].as_array().map(Vec::len), Some(6));

        let call = server
            .handle_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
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
    }
}
