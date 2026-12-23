use crate::anti_re::{collect_telemetry, now_epoch_s};
use crate::crypto::{ct_eq, hex_encode, random_bytes, sha256_hex};
use crate::engine::{filter_scan_report, AuditEngine};
use crate::enterprise::client::{
    admin_add_allowlist, admin_backup, admin_create_tenant, admin_delete_tenant, admin_get_ledger,
    admin_list_alerts, admin_list_allowlist, admin_list_tenants, admin_remove_allowlist,
    admin_resume_tenant, admin_rotate_signing_key, admin_suspend_tenant,
    verify_scan_receipt_with_keys, ClientConfig, CurrencyChoice, EnterpriseClient, PinnedKey,
    ScanCompletionPayload, SignedScanReceipt,
};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, parse_usd_to_micro_usd, pricing_catalog, Currency,
    PlanTier, ScanOperation,
};
use crate::mcp_reports::{
    build_support_bundle_with_options, compliance_frameworks_catalog,
    format_support_bundle_markdown, generate_compliance_report_with_attestation,
    generate_diff_report, mask_secret_evidence, verify_report_integrity_with_signature,
    ComplianceFramework, ReportAttestation, ReportFormat, ReportOptions, SupportBundleOptions,
};
use crate::model::{Category, LangGroup, ScanConfig, ScanReport, Severity, Tier, TierFilter};
use crate::output::{format_markdown, format_sarif};
use crate::platform::{default_config_dir, open_browser_url};
use crate::security_audit::{
    format_security_audit_markdown, format_security_audit_sarif, run_security_audit,
    SecurityAuditReport,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const GUI_HTML: &str = include_str!("gui_assets.html");
const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const MAX_CONCURRENT_SCANS: usize = 4;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8192;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_READ_DEADLINE: Duration = Duration::from_secs(15);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub struct GuiOptions {
    pub host: String,
    pub port: u16,
    pub default_path: PathBuf,
    pub open_browser: bool,
    pub enterprise_server_url: Option<String>,
    pub enterprise_config_path: Option<PathBuf>,
}

pub struct GuiOptionsExtended {
    pub base: GuiOptions,
    pub auth_token: Option<String>,
    pub allow_roots: Vec<PathBuf>,
}

#[derive(Clone)]
struct GuiRuntime {
    bind_host: String,
    bind_port: u16,
    default_path: String,
    auth_token: Option<String>,
    allow_roots: Vec<PathBuf>,
    ent_ctx: GuiEnterpriseContext,
    active_scans: Arc<AtomicUsize>,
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
    #[serde(default)]
    attestation: Option<ReportAttestation>,
}

#[derive(Deserialize)]
struct VerifyReportRequest {
    content: String,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    expected_watermark: Option<String>,
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    signature_hex: Option<String>,
    #[serde(default)]
    signer_pubkey_hex: Option<String>,
    #[serde(default)]
    receipt: Option<Value>,
}

#[derive(Deserialize, Default)]
struct SupportBundleRequest {
    #[serde(default, alias = "extra_notes")]
    notes: Option<String>,
    #[serde(default)]
    redact_paths: Option<bool>,
    #[serde(default)]
    mask_evidence: Option<bool>,
    #[serde(default)]
    validate_all_rules: Option<bool>,
}

#[derive(Deserialize)]
struct DiffRequest {
    #[serde(default)]
    baseline_path: Option<String>,
    #[serde(default)]
    current_path: Option<String>,
    #[serde(default)]
    baseline_report: Option<ScanReport>,
    #[serde(default)]
    current_report: Option<ScanReport>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    watermark_id: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    no_git: Option<bool>,
}

#[derive(Deserialize)]
struct MeteredScanRequest {
    path: String,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    min_severity: Option<String>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    no_git: Option<bool>,
    #[serde(default)]
    report_format: Option<String>,
}

#[derive(Deserialize)]
struct ScanCancelRequest {
    permit_id: String,
}

/// Uses the browser's time zone rather than this host's, since the GUI may be opened remotely.
fn browser_currency_choice(
    currency: Option<String>,
    time_zone: Option<String>,
) -> Result<CurrencyChoice, String> {
    let given = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    match (given(currency), given(time_zone)) {
        (Some(code), _) => Currency::from_str(&code)
            .map(CurrencyChoice::Explicit)
            .ok_or_else(|| format!("Invalid currency: {code}")),
        (None, Some(tz)) => Ok(CurrencyChoice::FromTimeZone(tz)),
        (None, None) => Ok(CurrencyChoice::TenantDefault),
    }
}

#[derive(Deserialize)]
struct WalletCheckoutRequest {
    #[serde(default)]
    amount_micro_usd: Option<u64>,
    #[serde(default)]
    amount_usd: Option<String>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    time_zone: Option<String>,
    #[serde(default)]
    success_url: Option<String>,
    #[serde(default)]
    cancel_url: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Deserialize)]
struct ScanCheckoutRequest {
    operation: String,
    #[serde(default)]
    max_files: Option<usize>,
    #[serde(default)]
    max_loc: Option<usize>,
    #[serde(default)]
    category_count: Option<usize>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    time_zone: Option<String>,
    #[serde(default)]
    success_url: Option<String>,
    #[serde(default)]
    cancel_url: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Deserialize)]
struct RefundRequest {
    payment_id: String,
    #[serde(default)]
    amount_micro: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Deserialize)]
struct AutoRechargeTriggerRequest {
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Deserialize)]
struct CreateApiKeyRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    ttl_s: Option<u64>,
}

#[derive(Deserialize)]
struct SeatUpgradeRequest {
    binary_sha256: String,
}

#[derive(Deserialize, Default)]
struct ReasonRequest {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct AdminCreateTenantRequest {
    name: String,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    credits_micro_usd: Option<u64>,
    #[serde(default)]
    max_seats: Option<usize>,
}

#[derive(Deserialize)]
struct AdminAllowlistRequest {
    sha256: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize, Default)]
struct AdminBackupRequest {
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize, Default)]
struct AdminRotateKeysRequest {
    #[serde(default)]
    grace_s: Option<u64>,
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(counter: &Arc<AtomicUsize>, limit: usize) -> Option<ActiveGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveGuard(Arc::clone(counter))),
            Err(observed) => cur = observed,
        }
    }
}

fn format_bind_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.contains(':') {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

fn is_loopback_host(host: &str) -> bool {
    let norm = normalize_host_token(host);
    if norm == "localhost" || norm == "::1" || norm == "127.0.0.1" {
        return true;
    }
    norm.parse::<IpAddr>()
        .map(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback())
            }
        })
        .unwrap_or(false)
}

fn normalize_host_token(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((inner, _)) = rest.split_once(']') {
            s = inner.to_string();
        } else {
            s = rest.to_string();
        }
    }
    if s.ends_with('.') {
        s.pop();
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        if let IpAddr::V6(v6) = ip {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.to_string();
            }
        }
        return ip.to_string();
    }
    s
}

fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('@') || trimmed.contains('\\') {
        return None;
    }
    if let Some(after) = trimmed.strip_prefix('[') {
        let (ipv6, tail) = after.split_once(']')?;
        if ipv6.parse::<IpAddr>().is_err() {
            return None;
        }
        if tail.is_empty() {
            return Some((normalize_host_token(ipv6), None));
        }
        let port_str = tail.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        return Some((normalize_host_token(ipv6), Some(port)));
    }
    if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = p_str.parse().ok()?;
        return Some((normalize_host_token(h), Some(port)));
    }
    Some((normalize_host_token(trimmed), None))
}

fn parse_origin(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("null") || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        ("https".to_string(), trimmed.strip_prefix("https://")?)
    };
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('?') || authority.contains('#') {
        return None;
    }
    let (host, port) = parse_host_header(authority)?;
    Some((scheme, host, port))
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

fn env_allow_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(env_val) = std::env::var_os("ANVAREA_GUI_ALLOW_ROOTS") {
        for p in std::env::split_paths(&env_val) {
            if !p.as_os_str().is_empty() {
                roots.push(p);
            }
        }
    }
    roots
}

fn build_default_allow_roots(default_path: &Path, explicit: Vec<PathBuf>) -> Vec<PathBuf> {
    if !explicit.is_empty() {
        return explicit;
    }
    let from_env = env_allow_roots();
    if !from_env.is_empty() {
        return from_env;
    }
    let mut roots = vec![default_path.to_path_buf()];
    if let Ok(cwd) = std::env::current_dir() {
        if !roots.contains(&cwd) {
            roots.push(cwd);
        }
    }
    roots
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

fn validate_target_path(raw: &str, roots: &[PathBuf]) -> Result<PathBuf, (u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err((400, "Path must not be empty".to_string()));
    }
    let target = PathBuf::from(trimmed);
    if !target.exists() {
        return Err((400, format!("Path does not exist: {trimmed}")));
    }
    if !roots.is_empty() && !canonical_within_roots(&target, roots) {
        return Err((
            403,
            "Requested path is outside allowed GUI workspace roots".to_string(),
        ));
    }
    Ok(target)
}

fn validate_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 128 {
        return false;
    }
    let lower = seg.to_ascii_lowercase();
    if seg.contains('/')
        || seg.contains('\\')
        || seg.contains("..")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%2e")
        || seg.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    !Path::new(seg).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

pub fn serve_gui(engine: AuditEngine, opts: GuiOptions) -> io::Result<()> {
    let env_token = std::env::var("ANVAREA_GUI_AUTH_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    serve_gui_with_options(
        engine,
        GuiOptionsExtended {
            base: opts,
            auth_token: env_token,
            allow_roots: Vec::new(),
        },
    )
}

pub fn serve_gui_with_options(engine: AuditEngine, opts: GuiOptionsExtended) -> io::Result<()> {
    let addr = format_bind_addr(&opts.base.host, opts.base.port);
    let listener = TcpListener::bind(&addr)?;
    let bound_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(opts.base.port);
    let display_addr = format_bind_addr(&opts.base.host, bound_port);
    let url = format!("http://{display_addr}");

    let non_loopback = !is_loopback_host(&opts.base.host);
    let mut generated_token = false;
    let auth_token = match opts.auth_token.filter(|s| !s.trim().is_empty()) {
        Some(tok) => Some(tok),
        None if non_loopback => {
            let mut buf = [0u8; 32];
            random_bytes(&mut buf)
                .map_err(|e| io::Error::other(format!("failed to generate GUI auth token: {e}")))?;
            generated_token = true;
            Some(hex_encode(&buf))
        }
        None => None,
    };

    let allow_roots = build_default_allow_roots(&opts.base.default_path, opts.allow_roots);

    println!("Anvarea Modernized GUI running at {url}");
    println!("Default scan path: {}", opts.base.default_path.display());
    if non_loopback {
        eprintln!(
            "WARNING: GUI bound to non-loopback address {display_addr} over plaintext HTTP. Place behind a TLS reverse proxy."
        );
    }
    if generated_token {
        if let Some(ref tok) = auth_token {
            eprintln!("GUI Auth Token (auto-generated, required for /api/*): {tok}");
        }
    } else if auth_token.is_some() {
        println!("GUI Auth Token enforcement: enabled");
    }
    if let Some(ref srv) = opts.base.enterprise_server_url {
        println!("Enterprise server configured: {srv}");
    }
    if let Some(ref cfg_path) = opts.base.enterprise_config_path {
        println!("Enterprise config path: {}", cfg_path.display());
    }
    println!("Press Ctrl+C to stop.");

    if opts.base.open_browser {
        if let Err(err) = open_browser_url(&url) {
            eprintln!("anvarea gui: could not open browser automatically: {err}");
        }
    }

    let shared_engine = Arc::new(engine);
    let runtime = Arc::new(GuiRuntime {
        bind_host: opts.base.host.clone(),
        bind_port: bound_port,
        default_path: opts.base.default_path.display().to_string(),
        auth_token,
        allow_roots,
        ent_ctx: GuiEnterpriseContext {
            server_url: opts
                .base
                .enterprise_server_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            config_path: opts.base.enterprise_config_path,
        },
        active_scans: Arc::new(AtomicUsize::new(0)),
    });
    let active = Arc::new(AtomicUsize::new(0));

    for stream_res in listener.incoming() {
        let Ok(mut stream) = stream_res else {
            continue;
        };
        let Some(guard) = try_acquire_slot(&active, MAX_CONCURRENT_CONNECTIONS) else {
            let _ = write_json(
                &mut stream,
                503,
                &json!({ "error": "Server busy, try again shortly" }),
            );
            continue;
        };
        let eng = Arc::clone(&shared_engine);
        let rt = Arc::clone(&runtime);
        thread::spawn(move || {
            let _guard = guard;
            if let Err(err) = handle_connection_runtime(stream, &eng, &rt) {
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

pub fn handle_connection(
    stream: TcpStream,
    engine: &AuditEngine,
    default_path: &str,
) -> io::Result<()> {
    let def_pb = PathBuf::from(default_path);
    let rt = GuiRuntime {
        bind_host: "127.0.0.1".to_string(),
        bind_port: 8765,
        default_path: default_path.to_string(),
        auth_token: None,
        allow_roots: build_default_allow_roots(&def_pb, Vec::new()),
        ent_ctx: GuiEnterpriseContext::default(),
        active_scans: Arc::new(AtomicUsize::new(0)),
    };
    handle_connection_runtime(stream, engine, &rt)
}

fn remaining_timeout(deadline: Instant) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request deadline exceeded",
        ));
    }
    Ok(deadline.duration_since(now))
}

fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn generate_csp_nonce() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    random_bytes(&mut bytes).map_err(|e| io::Error::other(format!("CSP nonce RNG error: {e}")))?;
    Ok(hex_encode(&bytes))
}

fn check_auth_token(
    expected: Option<&str>,
    auth_header: Option<&str>,
    token_header: Option<&str>,
    cookie_header: Option<&str>,
) -> bool {
    let Some(exp) = expected else {
        return true;
    };
    if let Some(h) = auth_header {
        if let Some(tok) = h
            .strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
        {
            if ct_eq(tok.trim().as_bytes(), exp.as_bytes()) {
                return true;
            }
        }
    }
    if let Some(tok) = token_header {
        if ct_eq(tok.trim().as_bytes(), exp.as_bytes()) {
            return true;
        }
    }
    if let Some(cookie) = cookie_header {
        if let Some(tok) = extract_cookie_value(cookie, "anvarea_session") {
            if ct_eq(tok.as_bytes(), exp.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn parse_optional_enum<T, F>(val: Option<&str>, name: &str, parser: F) -> Result<Option<T>, String>
where
    F: FnOnce(&str) -> Option<T>,
{
    match val {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => parser(s.trim())
            .map(Some)
            .ok_or_else(|| format!("Invalid {name}: {}", s.trim())),
    }
}

fn build_scan_cfg_strict(
    min_severity: Option<&str>,
    lang: Option<&str>,
    exclude: Option<Vec<String>>,
    max_samples: Option<usize>,
    no_git: Option<bool>,
) -> Result<ScanConfig, String> {
    let mut cfg = ScanConfig::default();
    if let Some(sev) = parse_optional_enum(min_severity, "min_severity", Severity::parse)? {
        cfg.min_severity = sev;
    }
    if let Some(l) = parse_optional_enum(lang, "lang", LangGroup::parse)? {
        cfg.lang_filter.push(l);
    }
    if let Some(ex) = exclude {
        cfg.exclude_patterns = ex;
    }
    if let Some(ms) = max_samples {
        cfg.max_samples_per_rule = ms.clamp(1, 25);
    }
    if let Some(ng) = no_git {
        cfg.use_git_ls_files = !ng;
    }
    Ok(cfg)
}

fn parse_tier_strict(raw: Option<&str>) -> Result<TierFilter, String> {
    Ok(parse_optional_enum(raw, "tier", TierFilter::parse)?.unwrap_or(TierFilter::All))
}

fn parse_tier_rule_strict(raw: Option<&str>) -> Result<Option<Tier>, String> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "core" => Ok(Some(Tier::Core)),
            "expanded" => Ok(Some(Tier::Expanded)),
            other => Err(format!("Invalid tier: {other} (use core|expanded)")),
        },
    }
}

fn handle_connection_runtime(
    mut stream: TcpStream,
    engine: &AuditEngine,
    rt: &GuiRuntime,
) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let deadline = Instant::now() + REQUEST_READ_DEADLINE;
    stream.set_read_timeout(Some(REQUEST_READ_DEADLINE))?;
    stream.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let Some(request_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
        return Ok(());
    };
    if !request_line.ends_with("\r\n") {
        return write_response(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"Bad Request: CRLF required",
            None,
        );
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() != 3 {
        return write_response(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"Bad Request",
            None,
        );
    }
    let method = parts[0];
    let raw_target = parts[1];
    let version = parts[2];
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return write_response(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"Unsupported HTTP Version",
            None,
        );
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut origin_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut token_header: Option<String> = None;
    let mut cookie_header: Option<String> = None;
    let mut admin_key_header: Option<String> = None;

    let mut header_count = 0usize;
    loop {
        let rem = remaining_timeout(deadline)?;
        reader.get_ref().set_read_timeout(Some(rem))?;
        let Some(header) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)? else {
            break;
        };
        if header == "\r\n" {
            break;
        }
        if !header.ends_with("\r\n") {
            return write_json(
                &mut stream,
                400,
                &json!({ "error": "Invalid header line terminator (CRLF required)" }),
            );
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return write_json(&mut stream, 400, &json!({ "error": "Too many headers" }));
        }
        let Some((k, v)) = header.split_once(':') else {
            return write_json(
                &mut stream,
                400,
                &json!({ "error": "Malformed header line" }),
            );
        };
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return write_json(&mut stream, 400, &json!({ "error": "Invalid header name" }));
        }
        let val = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Content-Length header" }),
                );
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Invalid Content-Length header" }),
                );
            }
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
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Transfer-Encoding header" }),
                );
            }
            transfer_encoding = Some(val.to_ascii_lowercase());
        } else if k.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Host header" }),
                );
            }
            host_header = Some(val.to_string());
        } else if k.eq_ignore_ascii_case("origin") {
            if origin_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Origin header" }),
                );
            }
            origin_header = Some(val.to_string());
        } else if k.eq_ignore_ascii_case("sec-fetch-site") {
            if sec_fetch_site.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Sec-Fetch-Site header" }),
                );
            }
            sec_fetch_site = Some(val.to_ascii_lowercase());
        } else if k.eq_ignore_ascii_case("authorization") {
            if auth_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Authorization header" }),
                );
            }
            auth_header = Some(val.to_string());
        } else if k.eq_ignore_ascii_case("x-anvarea-token") {
            if token_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate X-Anvarea-Token header" }),
                );
            }
            token_header = Some(val.to_string());
        } else if k.eq_ignore_ascii_case("cookie") {
            if cookie_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate Cookie header" }),
                );
            }
            cookie_header = Some(val.to_string());
        } else if k.eq_ignore_ascii_case("x-admin-key") {
            if admin_key_header.is_some() {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Duplicate X-Admin-Key header" }),
                );
            }
            admin_key_header = Some(val.to_string());
        }
    }

    if transfer_encoding.is_some() && content_length.is_some() {
        return write_json(
            &mut stream,
            400,
            &json!({ "error": "Both Transfer-Encoding and Content-Length present" }),
        );
    }
    if transfer_encoding.is_some() {
        return write_json(
            &mut stream,
            501,
            &json!({ "error": "Transfer-Encoding is not supported" }),
        );
    }

    let (path, query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((raw_target, None));

    // Strict DNS rebinding & cross-port CSRF protections
    if let Err(msg) = validate_request_security(
        &rt.bind_host,
        rt.bind_port,
        method,
        host_header.as_deref(),
        origin_header.as_deref(),
        sec_fetch_site.as_deref(),
        path,
    ) {
        return write_json(&mut stream, 403, &json!({ "error": msg }));
    }

    let is_head = method == "HEAD";
    let route_method = if is_head { "GET" } else { method };

    // Auth token enforcement on /api/* when configured (always required on non-loopback binds).
    if path.starts_with("/api/")
        && !check_auth_token(
            rt.auth_token.as_deref(),
            auth_header.as_deref(),
            token_header.as_deref(),
            cookie_header.as_deref(),
        )
    {
        return write_json(
            &mut stream,
            401,
            &json!({ "error": "Unauthorized: valid GUI auth token required" }),
        );
    }

    let body_len = content_length.unwrap_or(0);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        let mut read_total = 0usize;
        while read_total < body_len {
            let rem = remaining_timeout(deadline)?;
            reader.get_ref().set_read_timeout(Some(rem))?;
            let n = reader.read(&mut body[read_total..])?;
            if n == 0 {
                return write_json(
                    &mut stream,
                    400,
                    &json!({ "error": "Incomplete request body" }),
                );
            }
            read_total += n;
        }
    }

    let set_session_cookie = if (route_method == "GET" && (path == "/" || path == "/index.html"))
        && rt.auth_token.is_some()
    {
        let qparams = parse_query(query.unwrap_or(""));
        if let (Some(tok), Some(exp)) = (qparams.get("token"), rt.auth_token.as_deref()) {
            ct_eq(tok.as_bytes(), exp.as_bytes()).then(|| exp.to_string())
        } else {
            None
        }
    } else {
        None
    };

    if route_method == "GET" && (path == "/" || path == "/index.html") {
        let nonce = generate_csp_nonce()?;
        let rendered = GUI_HTML.replace("{{CSP_NONCE}}", &nonce);
        let extra = set_session_cookie.as_deref().map(|tok| {
            format!("Set-Cookie: anvarea_session={tok}; HttpOnly; SameSite=Strict; Path=/\r\n")
        });
        let resp_body = if is_head { b"" } else { rendered.as_bytes() };
        return write_response_with_nonce(
            &mut stream,
            200,
            "text/html; charset=utf-8",
            resp_body,
            rendered.len(),
            Some(&nonce),
            extra.as_deref(),
        );
    }

    if is_head && path.starts_with("/api/") {
        return write_response(
            &mut stream,
            200,
            "application/json; charset=utf-8",
            b"",
            None,
        );
    }

    dispatch_api(
        &mut stream,
        engine,
        rt,
        route_method,
        path,
        query,
        &body,
        admin_key_header.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_api(
    stream: &mut TcpStream,
    engine: &AuditEngine,
    rt: &GuiRuntime,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    admin_key: Option<&str>,
) -> io::Result<()> {
    match (method, path) {
        ("GET", "/api/health") => {
            let payload = json!({
                "ok": true,
                "name": "anvarea",
                "version": env!("CARGO_PKG_VERSION"),
                "total_rules": engine.rules().len(),
                "auth_required": rt.auth_token.is_some()
            });
            write_json(stream, 200, &payload)
        }
        ("GET", "/api/stats") => {
            let payload = build_stats_payload(engine, &rt.default_path);
            write_json(stream, 200, &payload)
        }
        ("GET", "/api/rules") => {
            let params = parse_query(query.unwrap_or(""));
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let cat = match parse_optional_enum(
                params.get("category").map(String::as_str),
                "category",
                Category::parse,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let lang = match parse_optional_enum(
                params.get("lang").map(String::as_str),
                "lang",
                LangGroup::parse,
            ) {
                Ok(l) => l,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let tier = match parse_tier_rule_strict(params.get("tier").map(String::as_str)) {
                Ok(t) => t,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let limit = params
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .map(|v| v.clamp(1, 200))
                .unwrap_or(60);
            let hits = engine.search_rules(q, cat, lang, tier, limit);
            write_json(stream, 200, &json!({ "count": hits.len(), "rules": hits }))
        }
        ("GET", p) if p.starts_with("/api/rule/") => {
            let id = percent_decode(&p["/api/rule/".len()..]);
            match engine.find_rule(&id) {
                Some(rule) => write_json(stream, 200, &json!(rule)),
                None => write_json(
                    stream,
                    404,
                    &json!({ "error": format!("Rule not found: {id}") }),
                ),
            }
        }
        ("POST", "/api/scan") => {
            let Some(_scan_guard) = try_acquire_slot(&rt.active_scans, MAX_CONCURRENT_SCANS) else {
                return write_json(
                    stream,
                    503,
                    &json!({ "error": "Too many concurrent scans; retry shortly" }),
                );
            };
            let Ok(req) = serde_json::from_slice::<ScanDirRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = match validate_target_path(&req.path, &rt.allow_roots) {
                Ok(t) => t,
                Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
            };
            let cfg = match build_scan_cfg_strict(
                req.min_severity.as_deref(),
                req.lang.as_deref(),
                req.exclude,
                req.max_samples,
                req.no_git,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let cat_filter =
                match parse_optional_enum(req.category.as_deref(), "category", Category::parse) {
                    Ok(c) => c,
                    Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
                };
            let tier_filter = match parse_tier_strict(req.tier.as_deref()) {
                Ok(t) => t,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let mut report = engine.scan_directory(&target, &cfg);
            filter_scan_report(&mut report, cat_filter, tier_filter);
            write_json(stream, 200, &json!(report))
        }
        ("POST", "/api/scan-snippet") => {
            let Ok(req) = serde_json::from_slice::<ScanSnippetRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let cfg =
                match build_scan_cfg_strict(req.min_severity.as_deref(), None, None, None, None) {
                    Ok(c) => c,
                    Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
                };
            let cat_filter =
                match parse_optional_enum(req.category.as_deref(), "category", Category::parse) {
                    Ok(c) => c,
                    Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
                };
            let tier_filter = match parse_tier_strict(req.tier.as_deref()) {
                Ok(t) => t,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let mut hits = engine.scan_text(&req.filename, &req.code, &cfg);
            hits.retain(|h| {
                cat_filter.map_or(true, |c| h.category == c)
                    && match tier_filter {
                        TierFilter::All => true,
                        TierFilter::Core => h.tier == Tier::Core,
                        TierFilter::Expanded => h.tier == Tier::Expanded,
                    }
            });
            let total_matches: usize = hits.iter().map(|h| h.count).sum();
            write_json(
                stream,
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
            let Some(_scan_guard) = try_acquire_slot(&rt.active_scans, MAX_CONCURRENT_SCANS) else {
                return write_json(
                    stream,
                    503,
                    &json!({ "error": "Too many concurrent scans; retry shortly" }),
                );
            };
            let Ok(req) = serde_json::from_slice::<ScanDirRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = match validate_target_path(&req.path, &rt.allow_roots) {
                Ok(t) => t,
                Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
            };
            let cfg = match build_scan_cfg_strict(
                req.min_severity.as_deref(),
                req.lang.as_deref(),
                req.exclude,
                req.max_samples,
                req.no_git,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let report = run_security_audit(engine, &target, &cfg);
            write_json(stream, 200, &json!(report))
        }
        ("POST", "/api/export/security-markdown") => {
            let Ok(report) = serde_json::from_slice::<SecurityAuditReport>(body) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": "Invalid security audit JSON" }),
                );
            };
            let md = format_security_audit_markdown(&report);
            write_response(
                stream,
                200,
                "text/markdown; charset=utf-8",
                md.as_bytes(),
                None,
            )
        }
        ("POST", "/api/export/security-sarif") => {
            let Ok(report) = serde_json::from_slice::<SecurityAuditReport>(body) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": "Invalid security audit JSON" }),
                );
            };
            match format_security_audit_sarif(&report) {
                Ok(s) => write_response(
                    stream,
                    200,
                    "application/sarif+json; charset=utf-8",
                    s.as_bytes(),
                    None,
                ),
                Err(e) => write_json(stream, 500, &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/export/sarif") => {
            let Ok(report) = serde_json::from_slice::<ScanReport>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid report JSON" }));
            };
            match format_sarif(&report) {
                Ok(s) => write_response(
                    stream,
                    200,
                    "application/sarif+json; charset=utf-8",
                    s.as_bytes(),
                    None,
                ),
                Err(e) => write_json(stream, 500, &json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/export/markdown") => {
            let Ok(report) = serde_json::from_slice::<ScanReport>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid report JSON" }));
            };
            let md = format_markdown(&report);
            write_response(
                stream,
                200,
                "text/markdown; charset=utf-8",
                md.as_bytes(),
                None,
            )
        }
        // ==================== ENTERPRISE ENDPOINTS (ZERO SSRF) ====================
        ("GET", "/api/enterprise/pricing") => write_json(stream, 200, &json!(pricing_catalog())),
        ("GET", "/api/enterprise/frameworks") => {
            write_json(stream, 200, &compliance_frameworks_catalog())
        }
        ("POST", "/api/enterprise/quote") => {
            let Ok(req) = serde_json::from_slice::<QuoteRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let plan_raw = req.plan.as_deref().unwrap_or("pay_as_you_go");
            let Some(plan) = PlanTier::from_str(plan_raw) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid plan tier: {plan_raw}") }),
                );
            };
            let op_raw = req.operation.as_deref().unwrap_or("standard_scan");
            let Some(op) = ScanOperation::from_str(op_raw) else {
                return write_json(
                    stream,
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
            write_json(stream, 200, &val)
        }
        ("GET", "/api/enterprise/status") => {
            write_json(stream, 200, &build_enterprise_status(&rt.ent_ctx))
        }
        ("POST", "/api/enterprise/report") => {
            let Some(_scan_guard) = try_acquire_slot(&rt.active_scans, MAX_CONCURRENT_SCANS) else {
                return write_json(
                    stream,
                    503,
                    &json!({ "error": "Too many concurrent scans; retry shortly" }),
                );
            };
            let Ok(req) = serde_json::from_slice::<EnterpriseReportRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = match validate_target_path(&req.path, &rt.allow_roots) {
                Ok(t) => t,
                Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
            };
            let fw_raw = req.framework.as_deref().unwrap_or("soc2");
            let Some(framework) = ComplianceFramework::from_str(fw_raw) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid compliance framework: {fw_raw}") }),
                );
            };
            let fmt_raw = req.format.as_deref().unwrap_or("markdown");
            let Some(format) = ReportFormat::from_str(fmt_raw) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid report format: {fmt_raw}") }),
                );
            };
            let scan_cfg = match build_scan_cfg_strict(
                req.min_severity.as_deref(),
                None,
                req.exclude,
                None,
                req.no_git,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let audit = run_security_audit(engine, &target, &scan_cfg);
            let opts = ReportOptions {
                framework,
                format,
                organization: req.organization.filter(|s| !s.trim().is_empty()),
                watermark_id: req.watermark_id.filter(|s| !s.trim().is_empty()),
                receipt_id: req.receipt_id.filter(|s| !s.trim().is_empty()),
                include_remediation: req.include_remediation.unwrap_or(true),
                max_findings: req.max_findings.unwrap_or(50).clamp(1, 1000),
            };
            let report = generate_compliance_report_with_attestation(
                &audit,
                &opts,
                req.attestation.as_ref(),
            );
            let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("extension".to_string(), json!(format.extension()));
                obj.insert(
                    "mime".to_string(),
                    json!(format!("{}; charset=utf-8", format.mime_type())),
                );
            }
            write_json(stream, 200, &val)
        }
        ("POST", "/api/enterprise/diff") => {
            let Some(_scan_guard) = try_acquire_slot(&rt.active_scans, MAX_CONCURRENT_SCANS) else {
                return write_json(
                    stream,
                    503,
                    &json!({ "error": "Too many concurrent scans; retry shortly" }),
                );
            };
            let Ok(req) = serde_json::from_slice::<DiffRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let fmt_raw = req.format.as_deref().unwrap_or("json");
            let Some(format) = ReportFormat::from_str(fmt_raw) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid report format: {fmt_raw}") }),
                );
            };
            let cfg = match build_scan_cfg_strict(
                req.min_severity.as_deref(),
                None,
                req.exclude,
                None,
                req.no_git,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let base = if let Some(r) = req.baseline_report {
                r
            } else if let Some(ref bp) = req.baseline_path {
                match validate_target_path(bp, &rt.allow_roots) {
                    Ok(t) => engine.scan_directory(&t, &cfg),
                    Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
                }
            } else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": "Provide baseline_path or baseline_report" }),
                );
            };
            let curr = if let Some(r) = req.current_report {
                r
            } else if let Some(ref cp) = req.current_path {
                match validate_target_path(cp, &rt.allow_roots) {
                    Ok(t) => engine.scan_directory(&t, &cfg),
                    Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
                }
            } else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": "Provide current_path or current_report" }),
                );
            };
            let diff = generate_diff_report(&base, &curr, format, req.watermark_id.as_deref());
            write_json(stream, 200, &json!(diff))
        }
        ("POST", "/api/enterprise/verify-report") => {
            let Ok(req) = serde_json::from_slice::<VerifyReportRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let mut result = verify_report_integrity_with_signature(
                &req.content,
                req.expected_sha256.as_deref(),
                req.expected_watermark.as_deref(),
                req.report_id.as_deref(),
                req.signature_hex.as_deref(),
                req.signer_pubkey_hex.as_deref(),
            );
            if let Some(receipt_val) = req.receipt {
                let pk_opt = req
                    .signer_pubkey_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let receipt_check = match pk_opt {
                    None => {
                        json!({ "valid": false, "error": "signer_pubkey_hex required to verify receipt" })
                    }
                    Some(pk_hex) => {
                        match serde_json::from_value::<SignedScanReceipt>(receipt_val) {
                            Ok(receipt) => {
                                let keys = [PinnedKey {
                                    kid: receipt.key_id.clone(),
                                    public_key_hex: pk_hex.to_string(),
                                    not_after: None,
                                }];
                                match verify_scan_receipt_with_keys(&receipt, &keys, now_epoch_s())
                                {
                                    Ok(valid) => json!({ "valid": valid, "error": Value::Null }),
                                    Err(e) => {
                                        json!({ "valid": false, "error": redact_secret(&e, None) })
                                    }
                                }
                            }
                            Err(e) => {
                                json!({ "valid": false, "error": format!("Invalid receipt JSON: {e}") })
                            }
                        }
                    }
                };
                if let Some(obj) = result.as_object_mut() {
                    let rcpt_ok = receipt_check["valid"].as_bool() == Some(true);
                    let prev_status = obj["verification_status"].as_str().unwrap_or("unverified");
                    let prev_ok = obj["integrity_ok"].as_bool().unwrap_or(false);
                    let combined = if prev_status == "unverified" {
                        rcpt_ok
                    } else {
                        prev_ok && rcpt_ok
                    };
                    obj.insert("integrity_ok".to_string(), json!(combined));
                    obj.insert(
                        "verification_status".to_string(),
                        json!(if combined { "verified" } else { "failed" }),
                    );
                    obj.insert("receipt_verification".to_string(), receipt_check);
                }
            }
            write_json(stream, 200, &result)
        }
        ("POST", "/api/enterprise/support-bundle") => {
            let req = if body.is_empty() {
                SupportBundleRequest::default()
            } else {
                match serde_json::from_slice::<SupportBundleRequest>(body) {
                    Ok(r) => r,
                    Err(_) => {
                        return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
                    }
                }
            };
            let resolved = resolve_enterprise_target(&rt.ent_ctx);
            let sb_opts = SupportBundleOptions {
                allow_private_probe: false,
                allowed_probe_url: resolved.server_url.clone(),
                redact_paths: req.redact_paths.unwrap_or(false),
                mask_evidence: req.mask_evidence.unwrap_or(false),
                validate_all_rules: req.validate_all_rules.unwrap_or(false),
            };
            let bundle = build_support_bundle_with_options(
                resolved.config_path.as_deref(),
                resolved.server_url.as_deref(),
                req.notes.as_deref(),
                &sb_opts,
            );
            let markdown = format_support_bundle_markdown(&bundle);
            write_json(
                stream,
                200,
                &json!({ "bundle": bundle, "markdown": markdown }),
            )
        }
        ("POST", "/api/enterprise/metered-scan") => {
            let Some(_scan_guard) = try_acquire_slot(&rt.active_scans, MAX_CONCURRENT_SCANS) else {
                return write_json(
                    stream,
                    503,
                    &json!({ "error": "Too many concurrent scans; retry shortly" }),
                );
            };
            let Ok(req) = serde_json::from_slice::<MeteredScanRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let target = match validate_target_path(&req.path, &rt.allow_roots) {
                Ok(t) => t,
                Err((st, msg)) => return write_json(stream, st, &json!({ "error": msg })),
            };
            let op_raw = req.operation.as_deref().unwrap_or("standard_scan");
            let Some(op) = ScanOperation::from_str(op_raw) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid scan operation: {op_raw}") }),
                );
            };
            let cfg = match build_scan_cfg_strict(
                req.min_severity.as_deref(),
                None,
                req.exclude,
                None,
                req.no_git,
            ) {
                Ok(c) => c,
                Err(msg) => return write_json(stream, 400, &json!({ "error": msg })),
            };
            let payload = run_metered_scan(
                &rt.ent_ctx,
                engine,
                &target,
                op,
                &cfg,
                req.report_format.as_deref(),
            );
            let status = proxy_status(&payload);
            write_json(stream, status, &payload)
        }
        ("POST", "/api/enterprise/scan-cancel") => {
            let Ok(req) = serde_json::from_slice::<ScanCancelRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let p = proxy_with_client(&rt.ent_ctx, "cancelled", |c| c.cancel_scan(&req.permit_id));
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/jwks") => {
            let p = proxy_server_public(&rt.ent_ctx);
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/usage") => {
            let p = proxy_enterprise_endpoint(&rt.ent_ctx, "usage");
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/reports") => {
            let p = proxy_enterprise_endpoint(&rt.ent_ctx, "reports");
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", p_path) if p_path.starts_with("/api/enterprise/reports/") => {
            let id = percent_decode(&p_path["/api/enterprise/reports/".len()..]);
            if !validate_path_segment(&id) {
                return write_json(stream, 400, &json!({ "error": "Invalid report ID" }));
            }
            let p = proxy_with_client(&rt.ent_ctx, "report", |c| c.get_report(&id));
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/invoice") => {
            let p = proxy_enterprise_endpoint(&rt.ent_ctx, "invoice");
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/invoices") => {
            let p = proxy_with_client(&rt.ent_ctx, "invoices", |c| c.list_invoices());
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/credit-notes") => {
            let p = proxy_with_client(&rt.ent_ctx, "credit_notes", |c| c.list_credit_notes());
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/payments/checkout") => {
            let Ok(req) = serde_json::from_slice::<WalletCheckoutRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let amount = match (req.amount_micro_usd, req.amount_usd.as_deref()) {
                (Some(m), _) => m,
                (None, Some(s)) => match parse_usd_to_micro_usd(s) {
                    Ok(v) => v,
                    Err(e) => return write_json(stream, 400, &json!({ "error": e })),
                },
                (None, None) => {
                    return write_json(
                        stream,
                        400,
                        &json!({ "error": "Provide amount_micro_usd or amount_usd" }),
                    );
                }
            };
            let currency = match browser_currency_choice(req.currency, req.time_zone) {
                Ok(c) => c,
                Err(e) => return write_json(stream, 400, &json!({ "error": e })),
            };
            let succ = req
                .success_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:8765/?payment=ok");
            let cancel = req
                .cancel_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:8765/?payment=cancelled");
            let p = proxy_with_client(&rt.ent_ctx, "checkout", |c| {
                c.create_wallet_checkout(
                    amount,
                    currency,
                    succ,
                    cancel,
                    req.idempotency_key.as_deref(),
                )
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/payments/scan-checkout") => {
            let Ok(req) = serde_json::from_slice::<ScanCheckoutRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let Some(op) = ScanOperation::from_str(&req.operation) else {
                return write_json(
                    stream,
                    400,
                    &json!({ "error": format!("Invalid scan operation: {}", req.operation) }),
                );
            };
            let currency = match browser_currency_choice(req.currency, req.time_zone) {
                Ok(c) => c,
                Err(e) => return write_json(stream, 400, &json!({ "error": e })),
            };
            let succ = req
                .success_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:8765/?scan_checkout=ok");
            let cancel = req
                .cancel_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:8765/?scan_checkout=cancelled");
            let p = proxy_with_client(&rt.ent_ctx, "checkout", |c| {
                c.create_scan_checkout(
                    op,
                    req.max_files.unwrap_or(500).min(1_000_000),
                    req.max_loc.unwrap_or(50_000).min(100_000_000),
                    req.category_count.unwrap_or(8).clamp(1, 8),
                    currency,
                    succ,
                    cancel,
                    req.idempotency_key.as_deref(),
                )
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/payments/history") => {
            let p = proxy_with_client(&rt.ent_ctx, "payments", |c| c.payment_history());
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/payments/entitlements") => {
            let p = proxy_with_client(&rt.ent_ctx, "entitlements", |c| c.list_entitlements());
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/payments/auto-recharge") => {
            let p = proxy_with_client(&rt.ent_ctx, "auto_recharge", |c| c.get_auto_recharge());
            write_json(stream, proxy_status(&p), &p)
        }
        ("PUT", "/api/enterprise/payments/auto-recharge") => {
            let Ok(val) = serde_json::from_slice::<Value>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let p = proxy_with_client(&rt.ent_ctx, "auto_recharge", |c| c.set_auto_recharge(&val));
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/payments/auto-recharge/trigger") => {
            let req = if body.is_empty() {
                AutoRechargeTriggerRequest {
                    idempotency_key: None,
                }
            } else {
                match serde_json::from_slice::<AutoRechargeTriggerRequest>(body) {
                    Ok(r) => r,
                    Err(_) => {
                        return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }))
                    }
                }
            };
            let p = proxy_with_client(&rt.ent_ctx, "result", |c| {
                c.trigger_auto_recharge(req.idempotency_key.as_deref())
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/payments/refund") => {
            let Ok(req) = serde_json::from_slice::<RefundRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let p = proxy_with_client(&rt.ent_ctx, "refund", |c| {
                c.request_refund(
                    &req.payment_id,
                    req.amount_micro,
                    req.reason.as_deref().unwrap_or("requested via GUI"),
                    req.idempotency_key.as_deref(),
                )
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/api-keys") => {
            let p = proxy_with_client(&rt.ent_ctx, "api_keys", |c| c.list_api_keys());
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/api-keys") => {
            let Ok(req) = serde_json::from_slice::<CreateApiKeyRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let scopes = req.scopes.unwrap_or_default();
            let p = proxy_with_client(&rt.ent_ctx, "api_key", |c| {
                c.create_api_key(
                    req.role.as_deref().unwrap_or("scanner"),
                    &scopes,
                    req.label.as_deref().unwrap_or("gui-key"),
                    req.ttl_s,
                )
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("DELETE", p_path) if p_path.starts_with("/api/enterprise/api-keys/") => {
            let id = percent_decode(&p_path["/api/enterprise/api-keys/".len()..]);
            if !validate_path_segment(&id) {
                return write_json(stream, 400, &json!({ "error": "Invalid key ID" }));
            }
            let p = proxy_with_client(&rt.ent_ctx, "revoked", |c| c.revoke_api_key(&id));
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/seats") => {
            let p = proxy_with_client(&rt.ent_ctx, "usage", |c| c.usage());
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/seats/upgrade") => {
            let Ok(req) = serde_json::from_slice::<SeatUpgradeRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let p = proxy_with_client(&rt.ent_ctx, "seat", |c| {
                c.upgrade_seat_binary(&req.binary_sha256)
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", p_path)
            if p_path.starts_with("/api/enterprise/seats/") && p_path.ends_with("/revoke") =>
        {
            let middle = &p_path["/api/enterprise/seats/".len()..p_path.len() - "/revoke".len()];
            let seat_id = percent_decode(middle);
            if !validate_path_segment(&seat_id) {
                return write_json(stream, 400, &json!({ "error": "Invalid seat ID" }));
            }
            let req = if body.is_empty() {
                ReasonRequest::default()
            } else {
                serde_json::from_slice::<ReasonRequest>(body).unwrap_or_default()
            };
            let p = proxy_with_client(&rt.ent_ctx, "seat", |c| {
                c.revoke_own_seat(&seat_id, req.reason.as_deref())
            });
            write_json(stream, proxy_status(&p), &p)
        }
        // ==================== ADMIN PROXIES (PER-REQUEST X-Admin-Key, NEVER STORED) ====================
        ("GET", "/api/enterprise/admin/tenants") => {
            let p = proxy_admin(&rt.ent_ctx, admin_key, "tenants", admin_list_tenants);
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/admin/tenants") => {
            let Ok(req) = serde_json::from_slice::<AdminCreateTenantRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let Some(plan) = PlanTier::from_str(req.plan.as_deref().unwrap_or("pay_as_you_go"))
            else {
                return write_json(stream, 400, &json!({ "error": "Invalid plan tier" }));
            };
            let p = proxy_admin(&rt.ent_ctx, admin_key, "tenant", |url, key| {
                admin_create_tenant(
                    url,
                    key,
                    &req.name,
                    plan,
                    req.credits_micro_usd.unwrap_or(0),
                    req.max_seats.unwrap_or(1).max(1),
                )
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("DELETE", p_path) if p_path.starts_with("/api/enterprise/admin/tenants/") => {
            let tid = percent_decode(&p_path["/api/enterprise/admin/tenants/".len()..]);
            if !validate_path_segment(&tid) {
                return write_json(stream, 400, &json!({ "error": "Invalid tenant ID" }));
            }
            let p = proxy_admin(&rt.ent_ctx, admin_key, "result", |url, key| {
                admin_delete_tenant(url, key, &tid)
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", p_path)
            if p_path.starts_with("/api/enterprise/admin/tenants/")
                && p_path.ends_with("/suspend") =>
        {
            let middle =
                &p_path["/api/enterprise/admin/tenants/".len()..p_path.len() - "/suspend".len()];
            let tid = percent_decode(middle);
            if !validate_path_segment(&tid) {
                return write_json(stream, 400, &json!({ "error": "Invalid tenant ID" }));
            }
            let req = if body.is_empty() {
                ReasonRequest::default()
            } else {
                serde_json::from_slice::<ReasonRequest>(body).unwrap_or_default()
            };
            let p = proxy_admin(&rt.ent_ctx, admin_key, "result", |url, key| {
                admin_suspend_tenant(url, key, &tid, req.reason.as_deref())
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", p_path)
            if p_path.starts_with("/api/enterprise/admin/tenants/")
                && p_path.ends_with("/resume") =>
        {
            let middle =
                &p_path["/api/enterprise/admin/tenants/".len()..p_path.len() - "/resume".len()];
            let tid = percent_decode(middle);
            if !validate_path_segment(&tid) {
                return write_json(stream, 400, &json!({ "error": "Invalid tenant ID" }));
            }
            let p = proxy_admin(&rt.ent_ctx, admin_key, "result", |url, key| {
                admin_resume_tenant(url, key, &tid)
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/admin/allowlist") => {
            let p = proxy_admin(&rt.ent_ctx, admin_key, "allowlist", admin_list_allowlist);
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/admin/allowlist") => {
            let Ok(req) = serde_json::from_slice::<AdminAllowlistRequest>(body) else {
                return write_json(stream, 400, &json!({ "error": "Invalid JSON body" }));
            };
            let p = proxy_admin(&rt.ent_ctx, admin_key, "entry", |url, key| {
                admin_add_allowlist(url, key, &req.sha256, req.label.as_deref())
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("DELETE", p_path) if p_path.starts_with("/api/enterprise/admin/allowlist/") => {
            let sha = percent_decode(&p_path["/api/enterprise/admin/allowlist/".len()..]);
            if !validate_path_segment(&sha) {
                return write_json(stream, 400, &json!({ "error": "Invalid SHA-256" }));
            }
            let p = proxy_admin(&rt.ent_ctx, admin_key, "result", |url, key| {
                admin_remove_allowlist(url, key, &sha)
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/admin/alerts") => {
            let p = proxy_admin(&rt.ent_ctx, admin_key, "alerts", admin_list_alerts);
            write_json(stream, proxy_status(&p), &p)
        }
        ("GET", "/api/enterprise/admin/ledger") => {
            let p = proxy_admin(&rt.ent_ctx, admin_key, "ledger", admin_get_ledger);
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/admin/backup") => {
            let req = if body.is_empty() {
                AdminBackupRequest::default()
            } else {
                serde_json::from_slice::<AdminBackupRequest>(body).unwrap_or_default()
            };
            let p = proxy_admin(&rt.ent_ctx, admin_key, "backup", |url, key| {
                admin_backup(url, key, req.label.as_deref())
            });
            write_json(stream, proxy_status(&p), &p)
        }
        ("POST", "/api/enterprise/admin/keys/rotate") => {
            let req = if body.is_empty() {
                AdminRotateKeysRequest::default()
            } else {
                serde_json::from_slice::<AdminRotateKeysRequest>(body).unwrap_or_default()
            };
            let p = proxy_admin(&rt.ent_ctx, admin_key, "rotation", |url, key| {
                admin_rotate_signing_key(url, key, req.grace_s.unwrap_or(86_400))
            });
            write_json(stream, proxy_status(&p), &p)
        }
        _ => write_json(stream, 404, &json!({ "error": "Not found" })),
    }
}

fn proxy_status(payload: &Value) -> u16 {
    if let Some(code) = payload.get("http_status").and_then(Value::as_u64) {
        return code as u16;
    }
    if payload.get("proxy_error").and_then(Value::as_bool) == Some(true) {
        502
    } else {
        200
    }
}

struct ResolvedEnterprise {
    server_url: Option<String>,
    config_path: Option<PathBuf>,
    config: Option<ClientConfig>,
    config_error: Option<String>,
}

fn is_valid_http_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && !url.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn default_ent_cfg_path() -> Option<PathBuf> {
    if let Some(env_path) = std::env::var_os("ANVAREA_ENTERPRISE_CONFIG") {
        if !env_path.is_empty() {
            return Some(PathBuf::from(env_path));
        }
    }
    let cand = default_config_dir()?.join("enterprise.json");
    cand.exists().then_some(cand)
}

fn resolve_enterprise_target(ctx: &GuiEnterpriseContext) -> ResolvedEnterprise {
    let config_path = ctx.config_path.clone().or_else(default_ent_cfg_path);
    let mut config = None;
    let mut config_error = None;
    if let Some(ref path) = config_path {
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
                config_error = Some(
                    "Configured enterprise server URL must use http:// or https://".to_string(),
                );
            }
            None
        }
        None => None,
    };

    ResolvedEnterprise {
        server_url,
        config_path,
        config,
        config_error,
    }
}

fn redact_secret(msg: &str, secret: Option<&str>) -> String {
    let out = match secret {
        Some(s) if !s.is_empty() => msg.replace(s, "[REDACTED]"),
        _ => msg.to_string(),
    };
    mask_secret_evidence(&out)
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

fn proxy_server_public(ctx: &GuiEnterpriseContext) -> Value {
    let resolved = resolve_enterprise_target(ctx);
    let Some(url) = resolved.server_url else {
        return json!({
            "connected": false,
            "message": resolved.config_error.unwrap_or_else(|| "Enterprise server not configured".to_string())
        });
    };
    let cfg = resolved.config.unwrap_or(ClientConfig {
        server_url: url.clone(),
        server_public_key_hex: "00".repeat(32),
        api_key: String::new(),
        license_id: String::new(),
        tenant_id: String::new(),
        strict_anti_re: false,
        clock_state_path: None,
    });
    let mut cfg = cfg;
    cfg.server_url = url;
    if cfg.server_public_key_hex.is_empty() {
        cfg.server_public_key_hex = "00".repeat(32);
    }
    match EnterpriseClient::new(cfg) {
        Ok(client) => match client.fetch_jwks() {
            Ok(jwks) => json!({ "connected": true, "jwks": jwks }),
            Err(e) => {
                json!({ "connected": false, "proxy_error": true, "error": redact_secret(&e, None) })
            }
        },
        Err(e) => {
            json!({ "connected": false, "proxy_error": true, "error": redact_secret(&e, None) })
        }
    }
}

fn proxy_with_client<F>(ctx: &GuiEnterpriseContext, data_key: &str, f: F) -> Value
where
    F: FnOnce(&EnterpriseClient) -> Result<Value, String>,
{
    let resolved = resolve_enterprise_target(ctx);
    let (Some(url), Some(mut cfg)) = (resolved.server_url, resolved.config) else {
        let message = resolved.config_error.unwrap_or_else(|| {
            "Enterprise server not configured (pass --enterprise-config)".to_string()
        });
        return json!({ "connected": false, "message": message });
    };
    if cfg.api_key.trim().is_empty() {
        return json!({ "connected": false, "message": "Enterprise config has no API key configured" });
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
    match f(&client) {
        Ok(data) => json!({ "connected": true, data_key: data }),
        Err(err) => json!({
            "connected": false,
            "proxy_error": true,
            "error": redact_secret(&err, Some(&secret))
        }),
    }
}

fn proxy_admin<F>(
    ctx: &GuiEnterpriseContext,
    admin_key: Option<&str>,
    data_key: &str,
    f: F,
) -> Value
where
    F: FnOnce(&str, &str) -> Result<Value, String>,
{
    let Some(key) = admin_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return json!({
            "connected": false,
            "http_status": 401,
            "error": "Missing X-Admin-Key header"
        });
    };
    let resolved = resolve_enterprise_target(ctx);
    let Some(url) = resolved.server_url else {
        return json!({
            "connected": false,
            "message": resolved.config_error.unwrap_or_else(|| "Enterprise server not configured".to_string())
        });
    };
    match f(&url, key) {
        Ok(data) => json!({ "connected": true, data_key: data }),
        Err(err) => json!({
            "connected": false,
            "proxy_error": true,
            "error": redact_secret(&err, Some(key))
        }),
    }
}

fn proxy_enterprise_endpoint(ctx: &GuiEnterpriseContext, kind: &str) -> Value {
    let resolved = resolve_enterprise_target(ctx);
    let (Some(url), Some(mut cfg)) = (resolved.server_url, resolved.config) else {
        let message = resolved.config_error.unwrap_or_else(|| {
            "Enterprise server not configured (pass --enterprise-config)".to_string()
        });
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

fn estimate_target_files_and_loc(target: &Path, cfg: &ScanConfig) -> (usize, usize) {
    let rel_files = if target.is_file() {
        vec![target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string()]
    } else {
        crate::lang::discover_files(target, cfg.use_git_ls_files, &cfg.exclude_patterns)
    };
    let mut files = 0usize;
    let mut loc = 0usize;
    for rel in rel_files {
        let full = if target.is_file() {
            target.to_path_buf()
        } else {
            target.join(&rel)
        };
        let Ok(meta) = std::fs::metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() > cfg.max_file_bytes {
            continue;
        }
        let Ok(bytes) = std::fs::read(&full) else {
            continue;
        };
        if bytes.contains(&0)
            && !bytes.starts_with(&[0xff, 0xfe])
            && !bytes.starts_with(&[0xfe, 0xff])
        {
            continue;
        }
        files = files.saturating_add(1);
        let nl = bytes.iter().filter(|&&b| b == b'\n').count();
        let line_count = if bytes.is_empty() {
            0
        } else if bytes.last() == Some(&b'\n') {
            nl
        } else {
            nl.saturating_add(1)
        };
        loc = loc.saturating_add(line_count);
    }
    (files, loc)
}

fn run_metered_scan(
    ctx: &GuiEnterpriseContext,
    engine: &AuditEngine,
    target: &Path,
    op: ScanOperation,
    cfg: &ScanConfig,
    report_format: Option<&str>,
) -> Value {
    let resolved = resolve_enterprise_target(ctx);
    let (Some(url), Some(mut client_cfg)) = (resolved.server_url, resolved.config) else {
        return json!({
            "connected": false,
            "error": resolved.config_error.unwrap_or_else(|| "Enterprise config required for metered scan".to_string())
        });
    };
    let secret = client_cfg.api_key.clone();
    client_cfg.server_url = url;
    let client = match EnterpriseClient::new(client_cfg) {
        Ok(c) => c,
        Err(e) => {
            return json!({ "connected": false, "proxy_error": true, "error": redact_secret(&e, Some(&secret)) });
        }
    };
    let (est_files, est_loc) = estimate_target_files_and_loc(target, cfg);
    let session = match client.authorize_scan(op, est_files, est_loc, Category::ALL.len()) {
        Ok(s) => s,
        Err(e) => {
            return json!({ "connected": false, "proxy_error": true, "error": redact_secret(&e, Some(&secret)) });
        }
    };
    let report = engine.scan_directory(target, cfg);
    let report_json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
    let report_sha256 = sha256_hex(report_json.as_bytes());
    let critical_count = report.severity_counts.get("critical").copied().unwrap_or(0);
    let high_count = report.severity_counts.get("high").copied().unwrap_or(0);
    let excerpt: String = report_json.chars().take(1024).collect();
    let completion = ScanCompletionPayload {
        findings_count: report.total_matches,
        critical_count,
        high_count,
        actual_files: report.meta.scanned_files,
        actual_loc: est_loc,
        duration_ms: u64::try_from(report.meta.elapsed_ms).unwrap_or(u64::MAX),
        report_sha256,
        report_format: report_format.unwrap_or("json").to_string(),
        report_excerpt: excerpt,
    };
    match client.complete_scan(&session.permit.permit_id, &completion) {
        Ok(receipt) => json!({
            "connected": true,
            "watermark_id": session.watermark_id,
            "permit_id": session.permit.permit_id,
            "receipt": receipt,
            "report": report
        }),
        Err(e) => {
            if let Err(ce) = client.cancel_scan(&session.permit.permit_id) {
                eprintln!(
                    "anvarea gui: metered scan completion failed ({}) and cancel failed ({})",
                    redact_secret(&e, Some(&secret)),
                    redact_secret(&ce, Some(&secret))
                );
            }
            json!({ "connected": false, "proxy_error": true, "error": redact_secret(&e, Some(&secret)) })
        }
    }
}

fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    max_len: usize,
) -> io::Result<Option<String>> {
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

fn validate_request_security(
    bind_host: &str,
    bind_port: u16,
    method: &str,
    host_header: Option<&str>,
    origin_header: Option<&str>,
    sec_fetch_site: Option<&str>,
    path: &str,
) -> Result<(), &'static str> {
    let Some(raw_host) = host_header else {
        return Err("Missing Host header");
    };
    let Some((req_host, req_port)) = parse_host_header(raw_host) else {
        return Err("Invalid Host header");
    };
    let effective_req_port = req_port.unwrap_or(80);
    if bind_port != 0 && effective_req_port != bind_port {
        return Err("Forbidden Host port");
    }

    let bind_norm = normalize_host_token(bind_host);
    let wildcard_bind = bind_norm == "0.0.0.0" || bind_norm == "::";
    if wildcard_bind {
        // Reject arbitrary DNS hostnames on wildcard binds unless matching loopback or an IP literal.
        let host_allowed = is_loopback_host(&req_host) || req_host.parse::<IpAddr>().is_ok();
        if !host_allowed {
            return Err("Forbidden Host header");
        }
    } else if !is_loopback_host(&req_host) && req_host != bind_norm {
        return Err("Forbidden Host header");
    }

    if let Some(origin) = origin_header {
        let Some((origin_scheme, origin_host, origin_port)) = parse_origin(origin) else {
            return Err("Forbidden Origin header");
        };
        let eff_origin_port =
            origin_port.unwrap_or(if origin_scheme == "https" { 443 } else { 80 });
        if origin_scheme != "http"
            || origin_host != req_host
            || eff_origin_port != effective_req_port
        {
            return Err("Cross-origin request blocked");
        }
    }

    if path.starts_with("/api/") {
        if let Some(site) = sec_fetch_site {
            if site == "cross-site" {
                return Err("Cross-site API request blocked");
            }
            let is_mutating = matches!(method, "POST" | "PUT" | "DELETE" | "PATCH");
            if is_mutating && site == "same-site" {
                return Err("Cross-port same-site API mutation blocked");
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
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        None,
    )
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: Option<&str>,
) -> io::Result<()> {
    write_response_with_nonce(
        stream,
        status,
        content_type,
        body,
        body.len(),
        None,
        extra_headers,
    )
}

fn write_response_with_nonce(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    content_length: usize,
    csp_nonce: Option<&str>,
    extra_headers: Option<&str>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let csp = match csp_nonce {
        Some(n) => format!(
            "default-src 'self'; script-src 'nonce-{n}'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        ),
        None => "default-src 'none'; frame-ancestors 'none'; base-uri 'none'".to_string(),
    };
    let extra = extra_headers.unwrap_or("");
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {csp}\r\nCache-Control: no-store\r\n{extra}Connection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_keypair_from_seed;
    use crate::mcp_reports::sign_report_with_keypair;
    use crate::rules::{build_rules, BuildOptions};
    use std::fs;

    fn http_roundtrip_rt(
        listener: &TcpListener,
        engine: &Arc<AuditEngine>,
        raw_req: &str,
        rt: GuiRuntime,
    ) -> String {
        let addr = listener.local_addr().expect("local_addr");
        let eng = Arc::clone(engine);
        let mut client = TcpStream::connect(addr).expect("connect");
        let (srv, _) = listener.accept().expect("accept");
        client.write_all(raw_req.as_bytes()).expect("write req");
        client.flush().expect("flush");
        let handle = thread::spawn(move || handle_connection_runtime(srv, &eng, &rt));
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read resp");
        handle.join().expect("join").expect("handle_connection");
        resp
    }

    fn base_rt(bind_host: &str, bind_port: u16) -> GuiRuntime {
        GuiRuntime {
            bind_host: bind_host.to_string(),
            bind_port,
            default_path: ".".to_string(),
            auth_token: None,
            allow_roots: vec![PathBuf::from("."), std::env::temp_dir()],
            ent_ctx: GuiEnterpriseContext::default(),
            active_scans: Arc::new(AtomicUsize::new(0)),
        }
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
        let rt = base_rt("127.0.0.1", 8765);

        let index = http_roundtrip_rt(
            &listener,
            &engine,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            rt.clone(),
        );
        assert!(index.starts_with("HTTP/1.1 200 OK"));
        assert!(index.contains("X-Frame-Options: DENY"));
        assert!(index.contains("script-src 'nonce-"));
        assert!(!index.contains("script-src 'unsafe-inline'"));
        assert!(index.contains("Anvarea"));
        assert!(!index.contains("{{CSP_NONCE}}"));

        let health = http_roundtrip_rt(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            rt.clone(),
        );
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"ok\":true"));

        let head_api = http_roundtrip_rt(
            &listener,
            &engine,
            "HEAD /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            rt.clone(),
        );
        assert!(head_api.starts_with("HTTP/1.1 200 OK"));
        let (_, head_body) = head_api.split_once("\r\n\r\n").expect("split");
        assert!(head_body.is_empty());

        let body = json!({
            "filename": "app.rs",
            "code": "#![allow(warnings)]\nfn f(){let _ = std::fs::write(\"a\",\"b\");}"
        })
        .to_string();
        let post = format!(
            "POST /api/scan-snippet HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let snip = http_roundtrip_rt(&listener, &engine, &post, rt);
        assert!(snip.starts_with("HTTP/1.1 200 OK"));
        assert!(snip.contains("SUP-CORE-001"));
    }

    #[test]
    fn gui_security_hardening_auth_csrf_smuggling_roots_and_ipv6() {
        let engine = test_engine();
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let rt = base_rt("127.0.0.1", 8765);

        // Missing Host, wrong port, DNS rebinding, duplicate Host
        for req in [
            "GET /api/health HTTP/1.1\r\n\r\n",
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n",
            "GET /api/health HTTP/1.1\r\nHost: evil.attacker.example:8765\r\n\r\n",
            "POST /api/enterprise/quote HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nOrigin: http://127.0.0.1:3000\r\nContent-Length: 0\r\n\r\n",
            "POST /api/enterprise/quote HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nSec-Fetch-Site: same-site\r\nContent-Length: 0\r\n\r\n",
            "GET /api/enterprise/status HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        ] {
            let r = http_roundtrip_rt(&listener, &engine, req, rt.clone());
            assert!(r.starts_with("HTTP/1.1 403 Forbidden"), "expected 403 for {req}, got {r}");
        }

        // Duplicate Host, TE+CL, +N Content-Length, bare LF, duplicate auth headers
        for req in [
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nHost: 127.0.0.1:8765\r\n\r\n",
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
            "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: +5\r\n\r\n",
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\n\r\n",
            "GET /api/health HTTP/1.1\nHost: 127.0.0.1:8765\r\n\r\n",
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n",
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nX-Anvarea-Token: a\r\nX-Anvarea-Token: b\r\n\r\n",
        ] {
            let r = http_roundtrip_rt(&listener, &engine, req, rt.clone());
            assert!(r.starts_with("HTTP/1.1 400 Bad Request"), "expected 400 for {req}, got {r}");
        }

        // Real metered scan file/LOC estimation helper
        let est_dir = std::env::temp_dir().join(format!("anvarea-gui-est-{}", std::process::id()));
        let _ = fs::remove_dir_all(&est_dir);
        let _ = fs::create_dir_all(&est_dir);
        let _ = fs::write(est_dir.join("a.rs"), "fn a() {}\nfn b() {}\nfn c() {}\n");
        let _ = fs::write(est_dir.join("b.py"), "x = 1\ny = 2");
        let est_cfg = ScanConfig {
            use_git_ls_files: false,
            ..Default::default()
        };
        let (est_files, est_loc) = estimate_target_files_and_loc(&est_dir, &est_cfg);
        let _ = fs::remove_dir_all(&est_dir);
        assert_eq!(est_files, 2);
        assert_eq!(est_loc, 5);

        // Auth token enforced
        let mut auth_rt = base_rt("0.0.0.0", 8765);
        auth_rt.auth_token = Some("tok-secret-123".to_string());
        let unauth = http_roundtrip_rt(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            auth_rt.clone(),
        );
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));
        let authed = http_roundtrip_rt(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nAuthorization: Bearer tok-secret-123\r\n\r\n",
            auth_rt.clone(),
        );
        assert!(authed.starts_with("HTTP/1.1 200 OK"));
        let wild_rebind = http_roundtrip_rt(
            &listener,
            &engine,
            "GET /api/health HTTP/1.1\r\nHost: evil.example:8765\r\nAuthorization: Bearer tok-secret-123\r\n\r\n",
            auth_rt,
        );
        assert!(wild_rebind.starts_with("HTTP/1.1 403 Forbidden"));

        // Allow-root enforcement + invalid enum 400
        let tmp_repo =
            std::env::temp_dir().join(format!("anvarea-gui-root-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_repo);
        let mut restricted_rt = base_rt("127.0.0.1", 8765);
        restricted_rt.allow_roots = vec![tmp_repo.clone()];
        let escape_body = json!({ "path": "." }).to_string();
        let escape = http_roundtrip_rt(
            &listener,
            &engine,
            &format!(
                "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                escape_body.len(),
                escape_body
            ),
            restricted_rt.clone(),
        );
        assert!(escape.starts_with("HTTP/1.1 403 Forbidden"));

        let bad_enum =
            json!({ "path": tmp_repo.display().to_string(), "category": "typo-cat" }).to_string();
        let bad_resp = http_roundtrip_rt(
            &listener,
            &engine,
            &format!(
                "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                bad_enum.len(),
                bad_enum
            ),
            restricted_rt,
        );
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));
        let _ = fs::remove_dir_all(&tmp_repo);

        // IPv6 bind formatting & traversal check
        assert_eq!(format_bind_addr("::1", 8765), "[::1]:8765");
        assert_eq!(format_bind_addr("127.0.0.1", 8765), "127.0.0.1:8765");
        assert!(!validate_path_segment("../secret"));
        assert!(!validate_path_segment("a%2fb"));
        assert!(validate_path_segment("rpt_abc123"));
    }

    #[test]
    fn gui_enterprise_verify_ed25519_and_offline_proxies() {
        let engine = test_engine();
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let rt = base_rt("127.0.0.1", 8765);

        let tmp_repo = std::env::temp_dir().join(format!("anvarea-gui-ent-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_repo);
        let _ = fs::write(tmp_repo.join("app.py"), "import yaml\nyaml.load(x)\n");
        let rbody = json!({
            "path": tmp_repo.display().to_string(),
            "framework": "gdpr",
            "format": "html",
            "watermark_id": "wm-gui-2"
        })
        .to_string();
        let rresp = http_roundtrip_rt(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/report HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                rbody.len(),
                rbody
            ),
            rt.clone(),
        );
        let _ = fs::remove_dir_all(&tmp_repo);
        assert!(rresp.starts_with("HTTP/1.1 200 OK"));
        let (_, json_str) = rresp.split_once("\r\n\r\n").expect("split");
        let mut rep: crate::mcp_reports::GeneratedReport =
            serde_json::from_str(json_str).expect("parse report");
        let kp = ed25519_keypair_from_seed(&[0x55u8; 32]);
        sign_report_with_keypair(&mut rep, &kp);

        let vbody = json!({
            "content": rep.content,
            "expected_sha256": rep.sha256_seal,
            "expected_watermark": "wm-gui-2",
            "report_id": rep.report_id,
            "signature_hex": rep.signature_hex,
            "signer_pubkey_hex": rep.signer_pubkey_hex
        })
        .to_string();
        let vresp = http_roundtrip_rt(
            &listener,
            &engine,
            &format!(
                "POST /api/enterprise/verify-report HTTP/1.1\r\nHost: 127.0.0.1:8765\r\nContent-Length: {}\r\n\r\n{}",
                vbody.len(),
                vbody
            ),
            rt.clone(),
        );
        assert!(vresp.starts_with("HTTP/1.1 200 OK"));
        assert!(vresp.contains("\"integrity_ok\":true"));
        assert!(vresp.contains("\"signature_match\":true"));
        assert!(!vresp.contains("watermark_verified"));

        // SSRF query params ignored & admin endpoint requires X-Admin-Key
        for route in [
            "/api/enterprise/usage?server_url=http://169.254.169.254/latest/meta-data",
            "/api/enterprise/payments/history",
            "/api/enterprise/invoices",
            "/api/enterprise/jwks",
        ] {
            let r = http_roundtrip_rt(
                &listener,
                &engine,
                &format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n"),
                rt.clone(),
            );
            assert!(r.starts_with("HTTP/1.1 200 OK"), "route={route}");
            assert!(r.contains("\"connected\":false"));
        }
        let admin_unauth = http_roundtrip_rt(
            &listener,
            &engine,
            "GET /api/enterprise/admin/tenants HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n",
            rt,
        );
        assert!(admin_unauth.starts_with("HTTP/1.1 401 Unauthorized"));
    }
}
