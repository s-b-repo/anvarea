use crate::engine::{filter_scan_report, AuditEngine};
use crate::model::{Category, LangGroup, ScanConfig, ScanReport, Severity, Tier, TierFilter};
use crate::output::{format_markdown, format_sarif};
use crate::security_audit::{
    format_security_audit_markdown, format_security_audit_sarif, run_security_audit,
    SecurityAuditReport,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const GUI_HTML: &str = include_str!("gui_assets.html");
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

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
    exclude: Option<Vec<String>>,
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

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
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
    let active = Arc::new(AtomicUsize::new(0));

    for stream_res in listener.incoming() {
        let Ok(mut stream) = stream_res else {
            continue;
        };
        if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNECTIONS {
            let _ = write_json(
                &mut stream,
                503,
                &json!({ "error": "Server busy, try again shortly" }),
            );
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let guard = ActiveGuard(Arc::clone(&active));
        let eng = Arc::clone(&shared_engine);
        let def_path = Arc::clone(&default_path);
        thread::spawn(move || {
            let _guard = guard;
            if let Err(err) = handle_connection(stream, &eng, &def_path) {
                if err.kind() != io::ErrorKind::BrokenPipe
                    && err.kind() != io::ErrorKind::ConnectionReset
                    && err.kind() != io::ErrorKind::WouldBlock
                    && err.kind() != io::ErrorKind::TimedOut
                {
                    eprintln!("anvarea gui connection error: {err}");
                }
            }
        });
    }
    Ok(())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "linux")]
    let _child = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _child = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _child = Command::new("cmd").args(["/C", "start", url]).spawn();
}

pub fn handle_connection(
    mut stream: TcpStream,
    engine: &AuditEngine,
    default_path: &str,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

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
                content_length = v.trim().parse().unwrap_or(0).min(8 * 1024 * 1024);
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
        ("HEAD", "/") | ("HEAD", "/index.html") => {
            write_response(&mut stream, 200, "text/html; charset=utf-8", b"")
        }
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
            let id = percent_decode(&p["/api/rule/".len()..]);
            match engine.find_rule(&id) {
                Some(rule) => write_json(&mut stream, 200, &json!(rule)),
                None => write_json(
                    &mut stream,
                    404,
                    &json!({ "error": format!("Rule not found: {id}") }),
                ),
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
            if let Some(ex) = req.exclude {
                cfg.exclude_patterns = ex;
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
            filter_scan_report(&mut report, cat_filter, tier_filter);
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
            if let Some(ex) = req.exclude {
                cfg.exclude_patterns = ex;
            }
            if let Some(ng) = req.no_git {
                cfg.use_git_ls_files = !ng;
            }
            let report = run_security_audit(engine, &target, &cfg);
            write_json(&mut stream, 200, &json!(report))
        }
        ("POST", "/api/export/security-markdown") => {
            let Ok(report) = serde_json::from_slice::<SecurityAuditReport>(&body) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Invalid security audit JSON" }),
                );
            };
            let md = format_security_audit_markdown(&report);
            write_response(&mut stream, 200, "text/markdown; charset=utf-8", md.as_bytes())
        }
        ("POST", "/api/export/security-sarif") => {
            let Ok(report) = serde_json::from_slice::<SecurityAuditReport>(&body) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Invalid security audit JSON" }),
                );
            };
            match format_security_audit_sarif(&report) {
                Ok(s) => write_response(
                    &mut stream,
                    200,
                    "application/sarif+json; charset=utf-8",
                    s.as_bytes(),
                ),
                Err(e) => write_json(&mut stream, 500, &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/export/sarif") => {
            let Ok(report) = serde_json::from_slice::<ScanReport>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid report JSON" }));
            };
            match format_sarif(&report) {
                Ok(s) => write_response(
                    &mut stream,
                    200,
                    "application/sarif+json; charset=utf-8",
                    s.as_bytes(),
                ),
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
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{build_rules, BuildOptions};

    fn http_roundtrip(listener: &TcpListener, engine: &Arc<AuditEngine>, raw_req: &str) -> String {
        let addr = listener.local_addr().expect("local_addr");
        let eng = Arc::clone(engine);
        let server_stream = {
            let mut client = TcpStream::connect(addr).expect("connect");
            let (srv, _) = listener.accept().expect("accept");
            client.write_all(raw_req.as_bytes()).expect("write req");
            client.flush().expect("flush");
            let handle = thread::spawn(move || handle_connection(srv, &eng, "."));
            let mut resp = String::new();
            client.read_to_string(&mut resp).expect("read resp");
            handle.join().expect("join").expect("handle_connection");
            resp
        };
        server_stream
    }

    #[test]
    fn gui_http_endpoints_serve_spa_stats_rules_and_snippet() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = Arc::new(AuditEngine::new(built.rules));
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            // Skip gracefully if restricted sandbox blocks loopback bind.
            return;
        };

        let index = http_roundtrip(&listener, &engine, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(index.starts_with("HTTP/1.1 200 OK"));
        assert!(index.contains("X-Frame-Options: DENY"));
        assert!(index.contains("Anvarea"));

        let health = http_roundtrip(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"ok\":true"));

        let rule_lookup = http_roundtrip(
            &listener,
            &engine,
            "GET /api/rule/SUP-CORE-001 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(rule_lookup.starts_with("HTTP/1.1 200 OK"));
        assert!(rule_lookup.contains("SUP-CORE-001"));

        let body = json!({
            "filename": "app.rs",
            "code": "#![allow(warnings)]\nfn f(){let _ = std::fs::write(\"a\",\"b\");}"
        })
        .to_string();
        let post = format!(
            "POST /api/scan-snippet HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let snip = http_roundtrip(&listener, &engine, &post);
        assert!(snip.starts_with("HTTP/1.1 200 OK"));
        assert!(snip.contains("SUP-CORE-001"));
    }
}
