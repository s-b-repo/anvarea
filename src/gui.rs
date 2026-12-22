use crate::anti_re::{collect_telemetry, extract_watermark, verify_watermark};
use crate::engine::{filter_scan_report, AuditEngine};
use crate::enterprise::client::{ClientConfig, EnterpriseClient};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, pricing_catalog, PlanTier, ScanOperation,
};
use crate::mcp_reports::{
    build_support_bundle, compliance_frameworks_catalog, format_support_bundle_markdown,
    generate_compliance_report, verify_report_integrity, ComplianceFramework, ReportFormat,
    ReportOptions,
};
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
const MAX_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

pub struct GuiOptions {
    pub host: String,
    pub port: u16,
    pub default_path: PathBuf,
    pub open_browser: bool,
    pub enterprise_server_url: Option<String>,
    pub enterprise_config_path: Option<PathBuf>,
}

#[derive(Clone, Default)]
struct GuiEnterpriseContext {
    server_url: Option<String>,
    config_path: Option<PathBuf>,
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

#[derive(Deserialize)]
struct QuoteRequest {
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default, alias = "file_count")]
    files: Option<usize>,
    #[serde(default, alias = "loc_estimate")]
    loc: Option<usize>,
    #[serde(default, alias = "category_count")]
    categories: Option<usize>,
}

#[derive(Deserialize)]
struct EnterpriseReportRequest {
    path: String,
    #[serde(default)]
    framework: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    organization: Option<String>,
    #[serde(default)]
    watermark_id: Option<String>,
    #[serde(default)]
    receipt_id: Option<String>,
    #[serde(default)]
    include_remediation: Option<bool>,
    #[serde(default)]
    max_findings: Option<usize>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    no_git: Option<bool>,
}

#[derive(Deserialize)]
struct VerifyReportRequest {
    content: String,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    expected_watermark: Option<String>,
}

#[derive(Deserialize, Default)]
struct SupportBundleRequest {
    #[serde(default, alias = "extra_notes")]
    notes: Option<String>,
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
    if let Some(ref srv) = opts.enterprise_server_url {
        println!("Enterprise server configured: {srv}");
    }
    if let Some(ref cfg_path) = opts.enterprise_config_path {
        println!("Enterprise config path: {}", cfg_path.display());
    }
    println!("Press Ctrl+C to stop.");

    if opts.open_browser {
        try_open_browser(&url);
    }

    let shared_engine = Arc::new(engine);
    let default_path = Arc::new(opts.default_path.display().to_string());
    let allowed_host = Arc::new(opts.host.clone());
    let ent_ctx = Arc::new(GuiEnterpriseContext {
        server_url: opts
            .enterprise_server_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        config_path: opts.enterprise_config_path,
    });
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
        let host_arc = Arc::clone(&allowed_host);
        let ent_arc = Arc::clone(&ent_ctx);
        thread::spawn(move || {
            let _guard = guard;
            if let Err(err) = handle_connection_inner(stream, &eng, &def_path, &host_arc, &ent_arc)
            {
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
    stream: TcpStream,
    engine: &AuditEngine,
    default_path: &str,
) -> io::Result<()> {
    let ent_ctx = GuiEnterpriseContext::default();
    handle_connection_inner(stream, engine, default_path, "127.0.0.1", &ent_ctx)
}

fn handle_connection_inner(
    mut stream: TcpStream,
    engine: &AuditEngine,
    default_path: &str,
    bind_host: &str,
    ent_ctx: &GuiEnterpriseContext,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(request_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
        return Ok(());
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_response(&mut stream, 400, "text/plain; charset=utf-8", b"Bad Request");
    }
    let method = parts[0];
    let raw_target = parts[1];

    let mut content_length: Option<usize> = None;
    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;

    let mut header_count = 0usize;
    loop {
        let Some(header) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
            break;
        };
        if header == "\r\n" || header == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return write_json(&mut stream, 400, &json!({ "error": "Too many headers" }));
        }
        if let Some((k, v)) = header.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                match val.parse::<usize>() {
                    Ok(n) if n <= MAX_BODY_BYTES => content_length = Some(n),
                    Ok(_) => {
                        return write_json(
                            &mut stream,
                            413,
                            &json!({ "error": "Request body exceeds 8 MiB limit" }),
                        );
                    }
                    Err(_) => {
                        return write_json(
                            &mut stream,
                            400,
                            &json!({ "error": "Invalid Content-Length header" }),
                        );
                    }
                }
            } else if k.eq_ignore_ascii_case("host") {
                host_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("origin") {
                origin_header = Some(val.to_string());
            } else if k.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(val.to_ascii_lowercase());
            }
        }
    }

    let (path, query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((raw_target, None));

    // DNS rebinding & CSRF protections
    if let Err(msg) = validate_request_security(
        bind_host,
        host_header.as_deref(),
        origin_header.as_deref(),
        sec_fetch_site.as_deref(),
        path,
    ) {
        return write_json(&mut stream, 403, &json!({ "error": msg }));
    }

    let body_len = content_length.unwrap_or(0);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body)?;
    }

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
        // ==================== ENTERPRISE ENDPOINTS ====================
        ("GET", "/api/enterprise/pricing") => {
            let catalog = pricing_catalog();
            write_json(&mut stream, 200, &json!(catalog))
        }
        ("GET", "/api/enterprise/frameworks") => {
            let frameworks = compliance_frameworks_catalog();
            write_json(&mut stream, 200, &frameworks)
        }
        ("POST", "/api/enterprise/quote") => {
            let Ok(req) = serde_json::from_slice::<QuoteRequest>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let plan_raw = req.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_raw) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Invalid plan tier: {plan_raw}") }),
                );
            };
            let op_raw = req.operation.as_deref().unwrap_or("standard_scan");
            let Some(op) = ScanOperation::from_str(op_raw) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Invalid scan operation: {op_raw}") }),
                );
            };
            let files = req.files.unwrap_or(0).min(1_000_000);
            let loc = req.loc.unwrap_or(0).min(100_000_000);
            let categories = req.categories.unwrap_or(8).clamp(1, 8);
            let quote = estimate_scan_quote(plan, op, files, loc, categories);
            let total_formatted = format_micro_usd(quote.total_micro_usd);
            let mut val = serde_json::to_value(&quote).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("total_formatted".to_string(), json!(total_formatted));
            }
            write_json(&mut stream, 200, &val)
        }
        ("GET", "/api/enterprise/status") => {
            let payload = build_enterprise_status(ent_ctx);
            write_json(&mut stream, 200, &payload)
        }
        ("POST", "/api/enterprise/report") => {
            let Ok(req) = serde_json::from_slice::<EnterpriseReportRequest>(&body) else {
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
            let fw_raw = req.framework.as_deref().unwrap_or("soc2");
            let Some(framework) = ComplianceFramework::from_str(fw_raw) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Invalid compliance framework: {fw_raw}") }),
                );
            };
            let fmt_raw = req.format.as_deref().unwrap_or("markdown");
            let Some(format) = ReportFormat::from_str(fmt_raw) else {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": format!("Invalid report format: {fmt_raw}") }),
                );
            };
            let mut scan_cfg = ScanConfig::default();
            if let Some(s) = req.min_severity.as_deref().and_then(Severity::parse) {
                scan_cfg.min_severity = s;
            }
            if let Some(ex) = req.exclude {
                scan_cfg.exclude_patterns = ex;
            }
            if let Some(ng) = req.no_git {
                scan_cfg.use_git_ls_files = !ng;
            }
            let audit = run_security_audit(engine, &target, &scan_cfg);
            let opts = ReportOptions {
                framework,
                format,
                organization: req.organization.filter(|s| !s.trim().is_empty()),
                watermark_id: req.watermark_id.filter(|s| !s.trim().is_empty()),
                receipt_id: req.receipt_id.filter(|s| !s.trim().is_empty()),
                include_remediation: req.include_remediation.unwrap_or(true),
                max_findings: req.max_findings.unwrap_or(50).clamp(1, 500),
            };
            let report = generate_compliance_report(&audit, &opts);
            let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("extension".to_string(), json!(format.extension()));
                obj.insert(
                    "mime".to_string(),
                    json!(format!("{}; charset=utf-8", format.mime_type())),
                );
            }
            write_json(&mut stream, 200, &val)
        }
        ("POST", "/api/enterprise/verify-report") => {
            let Ok(req) = serde_json::from_slice::<VerifyReportRequest>(&body) else {
                return write_json(&mut stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let expected_sha = req
                .expected_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expected_wm = req
                .expected_watermark
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut result = verify_report_integrity(&req.content, expected_sha, expected_wm);
            let extracted = extract_watermark(&req.content);
            let wm_exact_match = expected_wm.map(|wm| verify_watermark(&req.content, wm));
            if let Some(obj) = result.as_object_mut() {
                obj.entry("extracted_watermark")
                    .or_insert_with(|| json!(extracted));
                if let Some(matched) = wm_exact_match {
                    obj.entry("watermark_verified")
                        .or_insert_with(|| json!(matched));
                }
            }
            write_json(&mut stream, 200, &result)
        }
        ("POST", "/api/enterprise/support-bundle") => {
            let req = if body.is_empty() {
                SupportBundleRequest::default()
            } else {
                match serde_json::from_slice::<SupportBundleRequest>(&body) {
                    Ok(r) => r,
                    Err(_) => {
                        return write_json(
                            &mut stream,
                            400,
                            &json!({ "error": "Invalid JSON body" }),
                        );
                    }
                }
            };
            let resolved = resolve_enterprise_target(ent_ctx);
            let bundle = build_support_bundle(
                ent_ctx.config_path.as_deref(),
                resolved.server_url.as_deref(),
                req.notes.as_deref(),
            );
            let markdown = format_support_bundle_markdown(&bundle);
            write_json(
                &mut stream,
                200,
                &json!({
                    "bundle": bundle,
                    "markdown": markdown
                }),
            )
        }
        // Strictly zero-SSRF proxies: always target ONLY CLI-configured server URL.
        ("GET", "/api/enterprise/usage") => {
            let payload = proxy_enterprise_endpoint(ent_ctx, "usage");
            let status = if payload.get("proxy_error").and_then(Value::as_bool) == Some(true) {
                502
            } else {
                200
            };
            write_json(&mut stream, status, &payload)
        }
        ("GET", "/api/enterprise/reports") => {
            let payload = proxy_enterprise_endpoint(ent_ctx, "reports");
            let status = if payload.get("proxy_error").and_then(Value::as_bool) == Some(true) {
                502
            } else {
                200
            };
            write_json(&mut stream, status, &payload)
        }
        ("GET", "/api/enterprise/invoice") => {
            let payload = proxy_enterprise_endpoint(ent_ctx, "invoice");
            let status = if payload.get("proxy_error").and_then(Value::as_bool) == Some(true) {
                502
            } else {
                200
            };
            write_json(&mut stream, status, &payload)
        }
        _ => write_json(&mut stream, 404, &json!({ "error": "Not found" })),
    }
}

struct ResolvedEnterprise {
    server_url: Option<String>,
    config: Option<ClientConfig>,
    config_error: Option<String>,
}

fn is_valid_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn resolve_enterprise_target(ctx: &GuiEnterpriseContext) -> ResolvedEnterprise {
    let mut config = None;
    let mut config_error = None;
    if let Some(ref path) = ctx.config_path {
        match ClientConfig::load(path) {
            Ok(cfg) => config = Some(cfg),
            Err(err) => config_error = Some(err),
        }
    }
    let raw_url = ctx
        .server_url
        .clone()
        .or_else(|| config.as_ref().map(|c| c.server_url.clone()))
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty());

    let server_url = match raw_url {
        Some(u) if is_valid_http_url(&u) => Some(u),
        Some(_) => {
            if config_error.is_none() {
                config_error = Some("Configured enterprise server URL must use http:// or https://".to_string());
            }
            None
        }
        None => None,
    };

    ResolvedEnterprise {
        server_url,
        config,
        config_error,
    }
}

fn redact_secret(msg: &str, secret: Option<&str>) -> String {
    match secret {
        Some(s) if !s.is_empty() => msg.replace(s, "[REDACTED]"),
        _ => msg.to_string(),
    }
}

fn build_enterprise_status(ctx: &GuiEnterpriseContext) -> Value {
    let telemetry = collect_telemetry(false);
    let resolved = resolve_enterprise_target(ctx);
    let secret = resolved.config.as_ref().map(|c| c.api_key.as_str());
    let configured = resolved.server_url.is_some() || resolved.config.is_some();

    let mut connected = false;
    let mut server_health: Option<Value> = None;
    let mut error = resolved
        .config_error
        .as_deref()
        .map(|e| redact_secret(e, secret));

    if let Some(ref url) = resolved.server_url {
        let client_cfg = match resolved.config.clone() {
            Some(mut c) => {
                c.server_url = url.clone();
                c
            }
            None => ClientConfig {
                server_url: url.clone(),
                server_public_key_hex: String::new(),
                api_key: String::new(),
                license_id: String::new(),
                tenant_id: String::new(),
                strict_anti_re: false,
                clock_state_path: None,
            },
        };
        match EnterpriseClient::new(client_cfg) {
            Ok(client) => match client.health() {
                Ok(h) => {
                    connected = true;
                    server_health = Some(h);
                }
                Err(err) => {
                    if error.is_none() {
                        error = Some(redact_secret(&err, secret));
                    }
                }
            },
            Err(err) => {
                if error.is_none() {
                    error = Some(redact_secret(&err, secret));
                }
            }
        }
    }

    let api_key_configured = resolved
        .config
        .as_ref()
        .is_some_and(|c| !c.api_key.is_empty());

    json!({
        "telemetry": telemetry,
        "enterprise": {
            "configured": configured,
            "connected": connected,
            "server_url": resolved.server_url,
            "tenant_id": resolved.config.as_ref().map(|c| c.tenant_id.as_str()).filter(|s| !s.is_empty()),
            "license_id": resolved.config.as_ref().map(|c| c.license_id.as_str()).filter(|s| !s.is_empty()),
            "server_public_key_hex": resolved.config.as_ref().map(|c| c.server_public_key_hex.as_str()).filter(|s| !s.is_empty()),
            "strict_anti_re": resolved.config.as_ref().is_some_and(|c| c.strict_anti_re),
            "api_key_configured": api_key_configured,
            "api_key_redacted": if api_key_configured { json!("***redacted***") } else { Value::Null },
            "server_health": server_health,
            "error": error
        }
    })
}

fn proxy_enterprise_endpoint(ctx: &GuiEnterpriseContext, kind: &str) -> Value {
    let resolved = resolve_enterprise_target(ctx);
    let (Some(url), Some(mut cfg)) = (resolved.server_url, resolved.config) else {
        let message = if let Some(err) = resolved.config_error {
            err
        } else {
            "Enterprise server not configured (pass --enterprise-config)".to_string()
        };
        return match kind {
            "reports" => json!({ "connected": false, "reports": [], "message": message }),
            "invoice" => json!({ "connected": false, "invoice": null, "message": message }),
            _ => json!({ "connected": false, "usage": null, "message": message }),
        };
    };
    if cfg.api_key.trim().is_empty() {
        return json!({
            "connected": false,
            "message": "Enterprise config has no API key configured"
        });
    }
    let secret = cfg.api_key.clone();
    cfg.server_url = url;
    let client = match EnterpriseClient::new(cfg) {
        Ok(c) => c,
        Err(err) => {
            return json!({
                "connected": false,
                "proxy_error": true,
                "error": redact_secret(&err, Some(&secret))
            });
        }
    };

    let res = match kind {
        "usage" => client.usage(),
        "reports" => client.list_reports(),
        "invoice" => client.invoice(),
        _ => Err("Unknown enterprise proxy endpoint".to_string()),
    };

    match res {
        Ok(data) => match kind {
            "reports" => json!({ "connected": true, "reports": data }),
            "invoice" => json!({ "connected": true, "invoice": data }),
            _ => json!({ "connected": true, "usage": data }),
        },
        Err(err) => json!({
            "connected": false,
            "proxy_error": true,
            "error": redact_secret(&err, Some(&secret))
        }),
    }
}

fn read_bounded_line(reader: &mut BufReader<TcpStream>, max_len: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header line too long",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let len = available.len();
        if buf.len() + len > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header line too long",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

fn strip_host_port(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return rest.to_string();
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, _port)) = trimmed.rsplit_once(':') {
            return host.to_string();
        }
    }
    trimmed
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(strip_host_port(authority))
}

fn validate_request_security(
    bind_host: &str,
    host_header: Option<&str>,
    origin_header: Option<&str>,
    sec_fetch_site: Option<&str>,
    path: &str,
) -> Result<(), &'static str> {
    let bind_norm = strip_host_port(bind_host);
    let wildcard_bind = bind_norm == "0.0.0.0" || bind_norm == "::";

    let req_host = host_header.map(strip_host_port);
    if let Some(ref h) = req_host {
        if !wildcard_bind && !is_loopback_host(h) && h != &bind_norm {
            return Err("Forbidden Host header");
        }
    }

    if let Some(origin) = origin_header {
        let Some(origin_host) = extract_origin_host(origin) else {
            return Err("Forbidden Origin header");
        };
        let host_ok = match req_host {
            Some(ref h) => origin_host == *h,
            None => is_loopback_host(&origin_host) || origin_host == bind_norm,
        };
        if !host_ok {
            return Err("Cross-origin request blocked");
        }
    }

    if path.starts_with("/api/") {
        if let Some(site) = sec_fetch_site {
            if site == "cross-site" {
                return Err("Cross-site API request blocked");
            }
        }
    }

    Ok(())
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
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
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
    use std::fs;

    fn http_roundtrip_ctx(
        listener: &TcpListener,
        engine: &Arc<AuditEngine>,
        raw_req: &str,
        ctx: GuiEnterpriseContext,
    ) -> String {
        let addr = listener.local_addr().expect("local_addr");
        let eng = Arc::clone(engine);
        let mut client = TcpStream::connect(addr).expect("connect");
        let (srv, _) = listener.accept().expect("accept");
        client.write_all(raw_req.as_bytes()).expect("write req");
        client.flush().expect("flush");
        let handle =
            thread::spawn(move || handle_connection_inner(srv, &eng, ".", "127.0.0.1", &ctx));
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read resp");
        handle.join().expect("join").expect("handle_connection");
        resp
    }

    fn http_roundtrip(listener: &TcpListener, engine: &Arc<AuditEngine>, raw_req: &str) -> String {
        http_roundtrip_ctx(listener, engine, raw_req, GuiEnterpriseContext::default())
    }

    fn test_engine() -> Arc<AuditEngine> {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        Arc::new(AuditEngine::new(built.rules))
    }

    #[test]
    fn gui_http_endpoints_serve_spa_stats_rules_and_snippet() {
        let engine = test_engine();
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };

        let index = http_roundtrip(&listener, &engine, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(index.starts_with("HTTP/1.1 200 OK"));
        assert!(index.contains("X-Frame-Options: DENY"));
        assert!(index.contains("Anvarea"));
        assert!(index.contains("Enterprise &amp; Pricing"));
        assert!(index.contains("Anti-Piracy &amp; Integrity"));
        assert!(index.contains("Compliance, MCP &amp; Support"));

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

    #[test]
    fn gui_security_blocks_dns_rebinding_csrf_and_oversized_body() {
        let engine = test_engine();
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };

        let rebind = http_roundtrip(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: evil.attacker.example:8765\r\n\r\n",
        );
        assert!(rebind.starts_with("HTTP/1.1 403 Forbidden"));

        let csrf_origin = http_roundtrip(
            &listener,
            &engine,
            "POST /api/enterprise/quote HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nOrigin: https://evil.example\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_origin.starts_with("HTTP/1.1 403 Forbidden"));

        let csrf_fetch = http_roundtrip(
            &listener,
            &engine,
            "GET /api/enterprise/status HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        );
        assert!(csrf_fetch.starts_with("HTTP/1.1 403 Forbidden"));

        let big = http_roundtrip(
            &listener,
            &engine,
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: 99999999\r\n\r\n",
        );
        assert!(big.starts_with("HTTP/1.1 413 Payload Too Large"));
    }

    #[test]
    fn gui_enterprise_endpoints_pricing_quote_status_report_and_offline_proxies() {
        let engine = test_engine();
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };

        // Pricing
        let pricing = http_roundtrip(
            &listener,
            &engine,
            "GET /api/enterprise/pricing HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
        );
        assert!(pricing.starts_with("HTTP/1.1 200 OK"));
        assert!(pricing.contains("plans"));

        // Quote valid & invalid
        let qbody = json!({
            "plan": "growth",
            "operation": "security_audit",
            "files": 120,
            "loc": 15000,
            "categories": 8
        })
        .to_string();
        let qresp = http_roundtrip(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/quote HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                qbody.len(),
                qbody
            ),
        );
        assert!(qresp.starts_with("HTTP/1.1 200 OK"));
        assert!(qresp.contains("total_micro_usd"));
        assert!(qresp.contains("total_formatted"));

        let bad_q = json!({ "plan": "nonexistent" }).to_string();
        let bad_qresp = http_roundtrip(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/quote HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                bad_q.len(),
                bad_q
            ),
        );
        assert!(bad_qresp.starts_with("HTTP/1.1 400 Bad Request"));

        // Status never leaks plaintext API key from config file
        let tmp_cfg = std::env::temp_dir().join(format!(
            "anvarea-gui-test-cfg-{}.json",
            std::process::id()
        ));
        let fake_secret = "anv_live_super_secret_should_never_leak_98765";
        let cfg = ClientConfig {
            server_url: "http://127.0.0.1:1".to_string(),
            server_public_key_hex: "00".repeat(32),
            api_key: fake_secret.to_string(),
            license_id: "lic-test-1".to_string(),
            tenant_id: "ten-test-1".to_string(),
            strict_anti_re: false,
            clock_state_path: None,
        };
        let _ = cfg.save(&tmp_cfg);
        let ctx = GuiEnterpriseContext {
            server_url: None,
            config_path: Some(tmp_cfg.clone()),
        };
        let status = http_roundtrip_ctx(
            &listener,
            &engine,
            "GET /api/enterprise/status HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            ctx,
        );
        let _ = fs::remove_file(&tmp_cfg);
        assert!(status.starts_with("HTTP/1.1 200 OK"));
        assert!(status.contains("binary_sha256"));
        assert!(status.contains("rule_merkle_root"));
        assert!(status.contains("redacted"));
        assert!(!status.contains(fake_secret));

        // Offline graceful 200 proxies & SSRF query parameter ignored
        for route in [
            "/api/enterprise/usage?server_url=http://169.254.169.254/latest/meta-data",
            "/api/enterprise/reports?server_url=http://169.254.169.254/latest/meta-data",
            "/api/enterprise/invoice?server_url=http://169.254.169.254/latest/meta-data",
        ] {
            let r = http_roundtrip(
                &listener,
                &engine,
                &format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n"),
            );
            assert!(r.starts_with("HTTP/1.1 200 OK"));
            assert!(r.contains("\"connected\":false"));
        }

        // Support bundle
        let sb = http_roundtrip(
            &listener,
            &engine,
            "POST /api/enterprise/support-bundle HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(sb.starts_with("HTTP/1.1 200 OK"));
        assert!(sb.contains("\"bundle\""));
        assert!(sb.contains("\"markdown\""));

        // Report generation & verification roundtrip
        let tmp_repo =
            std::env::temp_dir().join(format!("anvarea-gui-test-repo-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_repo);
        let _ = fs::write(
            tmp_repo.join("app.py"),
            "import yaml\ndef f(x):\n    return yaml.load(x)\n",
        );
        let rbody = json!({
            "path": tmp_repo.display().to_string(),
            "framework": "soc2",
            "format": "markdown",
            "watermark_id": "wm-gui-test-01",
            "organization": "Acme Test"
        })
        .to_string();
        let rresp = http_roundtrip(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/report HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                rbody.len(),
                rbody
            ),
        );
        let _ = fs::remove_dir_all(&tmp_repo);
        assert!(rresp.starts_with("HTTP/1.1 200 OK"));
        let (_, json_str) = rresp.split_once("\r\n\r\n").expect("split http");
        let parsed: Value = serde_json::from_str(json_str).expect("parse report json");
        let content = parsed["content"].as_str().expect("content");
        let seal = parsed["sha256_seal"].as_str().expect("seal");

        let vbody = json!({
            "content": content,
            "expected_sha256": seal,
            "expected_watermark": "wm-gui-test-01"
        })
        .to_string();
        let vresp = http_roundtrip(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/verify-report HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                vbody.len(),
                vbody
            ),
        );
        assert!(vresp.starts_with("HTTP/1.1 200 OK"));
        assert!(vresp.contains("wm-gui-test-01"));
    }
}
