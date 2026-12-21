use crate::engine::AuditEngine;
use crate::model::{Category, LangGroup, ScanConfig, ScanReport, Severity, Tier, TierFilter};
use crate::output::{format_markdown, format_sarif};
use crate::security_audit::{
    format_security_audit_markdown, run_security_audit, SecurityAuditReport,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;

const GUI_HTML: &str = include_str!("gui_assets.html");

pub struct GuiOptions {
    pub host: String,
    pub port: u16,
    pub default_path: PathBuf,
    pub open_browser: bool,
}

#[derive(Deserialize)]
struct ScanDirRequest {
    path: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    max_samples: Option<usize>,
    #[serde(default)]
    no_git: Option<bool>,
}

#[derive(Deserialize)]
struct ScanSnippetRequest {
    filename: String,
    code: String,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
}

pub fn serve_gui(engine: AuditEngine, opts: GuiOptions) -> io::Result<()> {
    let addr = format!("{}:{}", opts.host, opts.port);
    let listener = TcpListener::bind(&addr)?;
    let url = format!("http://{addr}");

    println!("Anvarea Modernized GUI running at {url}");
    println!("Default scan path: {}", opts.default_path.display());
    println!("Press Ctrl+C to stop.");

    if opts.open_browser {
        try_open_browser(&url);
    }

    let shared_engine = Arc::new(engine);
    let default_path = Arc::new(opts.default_path.display().to_string());

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else { continue };
        let eng = Arc::clone(&shared_engine);
        let def_path = Arc::clone(&default_path);
        thread::spawn(move || {
            let _ = handle_connection(stream, &eng, &def_path);
        });
    }
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", url]).spawn();
}

fn handle_connection(
    mut stream: TcpStream,
    engine: &AuditEngine,
    default_path: &str,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_response(&mut stream, 400, "text/plain", b"Bad Request");
    }
    let method = parts[0];
    let raw_target = parts[1];

    let mut content_length: usize = 0;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0).min(4 * 1024 * 1024);
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((raw_target, None));

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(&mut stream, 200, "text/html; charset=utf-8", GUI_HTML.as_bytes())
        }
        ("GET", "/api/health") => {
            let payload = json!({
                "ok": true,
                "name": "anvarea",
                "version": env!("CARGO_PKG_VERSION"),
                "total_rules": engine.rules().len()
            });
            write_json(&mut stream, 200, &payload)
        }
        ("GET", "/api/stats") => {
            let payload = build_stats_payload(engine, default_path);
            write_json(&mut stream, 200, &payload)
        }
        ("GET", "/api/rules") => {
            let params = parse_query(query.unwrap_or(""));
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let cat = params.get("category").and_then(|s| Category::parse(s));
            let lang = params.get("lang").and_then(|s| LangGroup::parse(s));
            let tier = match params.get("tier").map(String::as_str) {
                Some("core") => Some(Tier::Core),
                Some("expanded") => Some(Tier::Expanded),
                _ => None,
            };
            let limit = params
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|v| v.clamp(1, 200))
                .unwrap_or(60);
            let hits = engine.search_rules(q, cat, lang, tier, limit);
            write_json(&mut stream, 200, &json!({ "count": hits.len(), "rules": hits }))
        }
        ("GET", p) if p.starts_with("/api/rule/") => {
            let id = &p["/api/rule/".len()..];
            match engine.find_rule(id) {
                Some(rule) => write_json(&mut stream, 200, &json!(rule)),
                None => write_json(&mut stream, 404, &json!({ "error": format!("Rule not found: {id}") })),
            }
        }
        ("POST", "/api/scan") => {
            let Ok(req) = serde_json::from_slice::<ScanDirRequest>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = PathBuf::from(&req.path);
            if !target.exists() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Path does not exist: {}", req.path) }),
                );
            }
            let mut cfg = ScanConfig::default();
            if let Some(s) = req.min_severity.as_deref().and_then(Severity::parse) {
                cfg.min_severity = s;
            }
            if let Some(l) = req.lang.as_deref().and_then(LangGroup::parse) {
                cfg.lang_filter.push(l);
            }
            if let Some(ms) = req.max_samples {
                cfg.max_samples_per_rule = ms.clamp(1, 25);
            }
            if let Some(ng) = req.no_git {
                cfg.use_git_ls_files = !ng;
            }
            let cat_filter = req.category.as_deref().and_then(Category::parse);
            let tier_filter = req
                .tier
                .as_deref()
                .and_then(TierFilter::parse)
                .unwrap_or(TierFilter::All);

            let mut report = engine.scan_directory(&target, &cfg);
            filter_report(&mut report, cat_filter, tier_filter);
            write_json(&mut stream, 200, &json!(report))
        }
        ("POST", "/api/scan-snippet") => {
            let Ok(req) = serde_json::from_slice::<ScanSnippetRequest>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let mut cfg = ScanConfig::default();
            if let Some(s) = req.min_severity.as_deref().and_then(Severity::parse) {
                cfg.min_severity = s;
            }
            let cat_filter = req.category.as_deref().and_then(Category::parse);
            let tier_filter = req
                .tier
                .as_deref()
                .and_then(TierFilter::parse)
                .unwrap_or(TierFilter::All);
            let mut hits = engine.scan_text(&req.filename, &req.code, &cfg);
            hits.retain(|h| {
                cat_filter.is_none_or(|c| h.category == c)
                    && match tier_filter {
                        TierFilter::All => true,
                        TierFilter::Core => h.tier == Tier::Core,
                        TierFilter::Expanded => h.tier == Tier::Expanded,
                    }
            });
            let total_matches: usize = hits.iter().map(|h| h.count).sum();
            write_json(
                &mut stream,
                200,
                &json!({
                    "filename": req.filename,
                    "triggered_rules": hits.len(),
                    "total_matches": total_matches,
                    "findings": hits
                }),
            )
        }
        ("POST", "/api/security-audit") => {
            let Ok(req) = serde_json::from_slice::<ScanDirRequest>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = PathBuf::from(&req.path);
            if !target.exists() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Path does not exist: {}", req.path) }),
                );
            }
            let mut cfg = ScanConfig::default();
            if let Some(s) = req.min_severity.as_deref().and_then(Severity::parse) {
                cfg.min_severity = s;
            }
            if let Some(ng) = req.no_git {
                cfg.use_git_ls_files = !ng;
            }
            let report = run_security_audit(engine, &target, &cfg);
            write_json(&mut stream, 200, &json!(report))
        }
        ("POST", "/api/export/security-markdown") => {
            let Ok(report) = serde_json::from_slice::<SecurityAuditReport>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid security audit JSON" }));
            };
            let md = format_security_audit_markdown(&report);
            write_response(&mut stream, 200, "text/markdown; charset=utf-8", md.as_bytes())
        }
        ("POST", "/api/export/sarif") => {
            let Ok(report) = serde_json::from_slice::<ScanReport>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid report JSON" }));
            };
            match format_sarif(&report) {
                Ok(s) => write_response(&mut stream, 200, "application/sarif+json; charset=utf-8", s.as_bytes()),
                Err(e) => write_json(&mut stream, 500, &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/export/markdown") => {
            let Ok(report) = serde_json::from_slice::<ScanReport>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid report JSON" }));
            };
            let md = format_markdown(&report);
            write_response(&mut stream, 200, "text/markdown; charset=utf-8", md.as_bytes())
        }
        _ => write_json(&mut stream, 404, &json!({ "error": "Not found" })),
    }
}

fn filter_report(report: &mut ScanReport, cat_filter: Option<Category>, tier_filter: TierFilter) {
    if cat_filter.is_none() && tier_filter == TierFilter::All {
        return;
    }
    report.triggered_rules.retain(|r| {
        cat_filter.is_none_or(|c| r.category == c)
            && match tier_filter {
                TierFilter::All => true,
                TierFilter::Core => r.tier == Tier::Core,
                TierFilter::Expanded => r.tier == Tier::Expanded,
            }
    });
    report.triggered_rules_count = report.triggered_rules.len();
    report.total_matches = report.triggered_rules.iter().map(|r| r.count).sum();
    for v in report.severity_counts.values_mut() {
        *v = 0;
    }
    for r in &report.triggered_rules {
        *report
            .severity_counts
            .entry(r.severity.as_str().to_string())
            .or_insert(0) += r.count;
    }
}

fn build_stats_payload(engine: &AuditEngine, default_path: &str) -> Value {
    let mut by_cat: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_lang: BTreeMap<&str, usize> = BTreeMap::new();
    for r in engine.rules() {
        *by_cat.entry(r.category.as_str()).or_insert(0) += 1;
        *by_sev.entry(r.severity.as_str()).or_insert(0) += 1;
        *by_lang.entry(r.lang_group.as_str()).or_insert(0) += 1;
    }
    let categories: Vec<Value> = Category::ALL
        .iter()
        .map(|c| {
            json!({
                "id": c.as_str(),
                "description": c.description(),
                "count": by_cat.get(c.as_str()).copied().unwrap_or(0)
            })
        })
        .collect();
    json!({
        "name": "anvarea",
        "version": env!("CARGO_PKG_VERSION"),
        "default_path": default_path,
        "total_rules": engine.rules().len(),
        "language_groups": by_lang.len(),
        "categories": categories,
        "by_severity": by_sev,
        "by_language": by_lang
    })
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() && !v.is_empty() {
                map.insert(percent_decode(k), percent_decode(v));
            }
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json; charset=utf-8", &body)
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
