use crate::anti_re::{now_epoch_s, AntiReTelemetry};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, parse_usd_to_micro_usd, pricing_catalog, PlanTier,
    ScanOperation, MICRO_USD_PER_USD,
};
use crate::enterprise::store::{
    AuthorizeScanInput, CompleteScanInput, EnterpriseStore, SignedScanReceipt, StoreError,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_REQUESTS: usize = 240;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub admin_key: Option<String>,
    pub strict_anti_re: bool,
    pub require_binary_allowlist: bool,
}

struct RateLimiter {
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
    window: Duration,
    max_requests: usize,
}

impl RateLimiter {
    fn new(window: Duration, max_requests: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            window,
            max_requests,
        }
    }

    fn allow(&self, key: &str) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let now = Instant::now();
        let entry = map.entry(key.to_string()).or_default();
        while let Some(front) = entry.front() {
            if now.duration_since(*front) > self.window {
                entry.pop_front();
            } else {
                break;
            }
        }
        if entry.len() >= self.max_requests {
            return false;
        }
        entry.push_back(now);
        true
    }
}

struct ServerContext {
    store: EnterpriseStore,
    limiter: RateLimiter,
    strict_anti_re: bool,
    require_binary_allowlist: bool,
}

struct ActiveGuard(Arc<AtomicUsize>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct EnterpriseServerHandle {
    addr: SocketAddr,
    public_key_hex: String,
    admin_key: String,
    stop_flag: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EnterpriseServerHandle {
    pub fn start(cfg: ServerConfig) -> Result<Self, String> {
        let listener = TcpListener::bind(&cfg.bind_addr)
            .map_err(|e| format!("failed to bind {}: {e}", cfg.bind_addr))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to get local addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;

        let store = EnterpriseStore::open(&cfg.data_dir, cfg.admin_key)?;
        let public_key_hex = store.public_key_hex().to_string();
        let admin_key = store.admin_key().to_string();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let ctx = Arc::new(ServerContext {
            store,
            limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_REQUESTS),
            strict_anti_re: cfg.strict_anti_re,
            require_binary_allowlist: cfg.require_binary_allowlist,
        });

        let thread = thread::spawn(move || {
            run_accept_loop(listener, ctx, stop_clone);
        });

        Ok(Self {
            addr,
            public_key_hex,
            admin_key,
            stop_flag,
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn admin_key(&self) -> &str {
        &self.admin_key
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EnterpriseServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Blocking server entry point suitable for `anvarea server`.
pub fn serve_enterprise(cfg: ServerConfig) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.bind_addr)
        .map_err(|e| format!("failed to bind {}: {e}", cfg.bind_addr))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to get local addr: {e}"))?;
    let store = EnterpriseStore::open(&cfg.data_dir, cfg.admin_key)?;
    let pub_hex = store.public_key_hex().to_string();
    let admin_generated = store.admin_key().to_string();

    println!("Anvarea Enterprise Server listening on http://{addr}");
    println!("Data directory: {}", cfg.data_dir.display());
    println!("Server Ed25519 public key: {pub_hex}");
    println!("Admin key: {admin_generated}");
    println!(
        "Policy: strict_anti_re={}, require_binary_allowlist={}",
        cfg.strict_anti_re, cfg.require_binary_allowlist
    );
    let _ = io::stdout().flush();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(ServerContext {
        store,
        limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_MAX_REQUESTS),
        strict_anti_re: cfg.strict_anti_re,
        require_binary_allowlist: cfg.require_binary_allowlist,
    });
    run_accept_loop(listener, ctx, stop_flag);
    Ok(())
}

fn run_accept_loop(listener: TcpListener, ctx: Arc<ServerContext>, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNECTIONS {
                    let _ = write_json(
                        &mut stream,
                        503,
                        &json!({ "error": "server busy", "code": "overloaded" }),
                    );
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let guard = ActiveGuard(Arc::clone(&active));
                let ctx_c = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _guard = guard;
                    let _ = handle_connection(stream, &ctx_c);
                });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_line_bounded<R: BufRead>(reader: &mut R, max_len: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header line exceeds limit",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header line exceeds limit",
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    let s = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in header"))?;
    Ok(Some(s))
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) =
            read_line_bounded(reader, 128).map_err(|_| (400u16, "malformed chunk header"))?
        else {
            return Err((400, "unexpected EOF in chunked body"));
        };
        let size_token = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_token, 16)
            .map_err(|_| (400u16, "invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain trailer lines up to empty line.
            for _ in 0..32 {
                match read_line_bounded(reader, MAX_HEADER_LINE_BYTES) {
                    Ok(Some(l)) if l == "\r\n" || l == "\n" => break,
                    Ok(Some(_)) => continue,
                    _ => break,
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err((413, "request body exceeds maximum allowed size"));
        }
        let mut chunk = vec![0u8; chunk_len];
        reader
            .read_exact(&mut chunk)
            .map_err(|_| (400u16, "truncated chunk body"))?;
        out.extend_from_slice(&chunk);
        let crlf = read_line_bounded(reader, 8).map_err(|_| (400u16, "missing chunk CRLF"))?;
        match crlf.as_deref() {
            Some("\r\n") | Some("\n") => {}
            _ => return Err((400, "invalid chunk terminator")),
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, (u16, &'static str)> {
    let cloned = stream.try_clone().map_err(|_| (500u16, "socket clone failed"))?;
    let mut reader = BufReader::new(cloned);
    let request_line = match read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(None),
        Err(_) => return Err((431, "request line too large or invalid")),
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err((400, "malformed HTTP request line"));
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let (path, query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or_else(|| (raw_target.to_string(), String::new()));

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    loop {
        let Some(line) = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES)
            .map_err(|_| (431u16, "header too large or invalid"))?
        else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err((431, "too many headers"));
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        read_chunked_body(&mut reader, MAX_BODY_BYTES)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        let cl: usize = cl_raw
            .parse()
            .map_err(|_| (400u16, "invalid content-length header"))?;
        if cl > MAX_BODY_BYTES {
            return Err((413, "request body exceeds 4 MB limit"));
        }
        let mut buf = vec![0u8; cl];
        if cl > 0 {
            reader
                .read_exact(&mut buf)
                .map_err(|_| (400u16, "incomplete request body"))?;
        }
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn handle_connection(mut stream: TcpStream, ctx: &ServerContext) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err((status, msg)) => {
            return write_json(
                &mut stream,
                status,
                &json!({ "error": msg, "code": "bad_request" }),
            );
        }
    };

    match route_request(&req, ctx) {
        HttpReply::Json(status, val) => write_json(&mut stream, status, &val),
        HttpReply::Text(status, content_type, body) => {
            write_raw(&mut stream, status, content_type, body.as_bytes())
        }
    }
}

enum HttpReply {
    Json(u16, Value),
    Text(u16, &'static str, String),
}

impl HttpReply {
    fn from_store_err(err: StoreError) -> Self {
        let mut payload = json!({
            "error": err.message,
            "code": err.code,
        });
        if let Some(details) = err.details {
            payload["details"] = details;
        }
        Self::Json(err.status, payload)
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self::Json(400, json!({ "error": msg.into(), "code": "invalid_request" }))
    }
}

fn extract_bearer_or_header(headers: &HashMap<String, String>, alt_header: &str) -> Option<String> {
    if let Some(auth) = headers.get("authorization") {
        let mut parts = auth.split_whitespace();
        if let (Some(scheme), Some(token)) = (parts.next(), parts.next()) {
            if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    headers
        .get(alt_header)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn require_admin(req: &HttpRequest, ctx: &ServerContext) -> Option<HttpReply> {
    let Some(token) = extract_bearer_or_header(&req.headers, "x-admin-key") else {
        return Some(HttpReply::Json(
            401,
            json!({ "error": "missing admin authorization", "code": "unauthorized" }),
        ));
    };
    if !ctx.store.verify_admin_key(&token) {
        return Some(HttpReply::Json(
            401,
            json!({ "error": "invalid admin key", "code": "unauthorized" }),
        ));
    }
    None
}

fn require_tenant(req: &HttpRequest, ctx: &ServerContext) -> Result<(String, String), HttpReply> {
    let Some(api_key) = extract_bearer_or_header(&req.headers, "x-api-key") else {
        return Err(HttpReply::Json(
            401,
            json!({ "error": "missing API key", "code": "unauthorized" }),
        ));
    };
    let tenant = ctx
        .store
        .authenticate_tenant(&api_key)
        .map_err(HttpReply::from_store_err)?;
    if !ctx.limiter.allow(&tenant.tenant_id) {
        ctx.store.record_rate_limit_alert(&tenant.tenant_id);
        return Err(HttpReply::Json(
            429,
            json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
        ));
    }
    Ok((tenant.tenant_id, api_key))
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, HttpReply> {
    if body.is_empty() {
        return Err(HttpReply::bad_request("request body is empty"));
    }
    serde_json::from_slice(body)
        .map_err(|e| HttpReply::bad_request(format!("malformed JSON body: {e}")))
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

fn parse_credits_value(micro: Option<u64>, usd_val: Option<&Value>) -> Result<Option<u64>, String> {
    if let Some(m) = micro {
        return Ok(Some(m));
    }
    match usd_val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                u.checked_mul(MICRO_USD_PER_USD)
                    .map(Some)
                    .ok_or_else(|| "credits_usd overflow".to_string())
            } else {
                // Convert textual representation of JSON number strictly without float arithmetic
                parse_usd_to_micro_usd(&n.to_string()).map(Some)
            }
        }
        Some(Value::String(s)) => parse_usd_to_micro_usd(s).map(Some),
        Some(_) => Err("credits_usd must be a number or decimal string".to_string()),
    }
}

#[derive(Deserialize)]
struct QuoteRequest {
    #[serde(default)]
    plan: Option<String>,
    operation: String,
    #[serde(default)]
    file_count: Option<usize>,
    #[serde(default)]
    files: Option<usize>,
    #[serde(default)]
    loc_estimate: Option<usize>,
    #[serde(default)]
    loc: Option<usize>,
    #[serde(default)]
    category_count: Option<usize>,
    #[serde(default)]
    categories: Option<usize>,
}

#[derive(Deserialize)]
struct CreateTenantRequest {
    name: String,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    credits_micro_usd: Option<u64>,
    #[serde(default)]
    credits_usd: Option<Value>,
    #[serde(default)]
    max_seats: Option<usize>,
    #[serde(default)]
    included_scans: Option<u64>,
    #[serde(default)]
    license_ttl_s: Option<u64>,
}

#[derive(Deserialize)]
struct AddCreditsRequest {
    tenant_id: String,
    #[serde(default)]
    amount_micro_usd: Option<u64>,
    #[serde(default)]
    credits_micro_usd: Option<u64>,
    #[serde(default)]
    credits_usd: Option<Value>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
struct RevokeLicenseRequest {
    license_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct AllowlistRequest {
    sha256: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
struct ActivateSeatRequest {
    license_id: String,
    device_fingerprint: String,
    binary_sha256: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
struct ChallengeRequest {
    license_id: String,
    device_fingerprint: String,
}

#[derive(Deserialize)]
struct TelemetryPayload {
    #[serde(default)]
    binary_sha256: String,
    #[serde(default)]
    binary_path: String,
    #[serde(default)]
    machine_fingerprint: String,
    #[serde(default)]
    tracer_pid: u32,
    #[serde(default)]
    debugger_detected: bool,
    #[serde(default)]
    preload_detected: bool,
    #[serde(default)]
    suspicious_env_vars: Vec<String>,
    #[serde(default)]
    timing_anomaly: bool,
    #[serde(default)]
    rule_merkle_root: String,
    #[serde(default)]
    integrity_ok: Option<bool>,
    #[serde(default)]
    findings: Vec<String>,
    #[serde(default)]
    strict_mode: bool,
    #[serde(default)]
    collected_at_epoch_s: u64,
}

impl TelemetryPayload {
    fn into_telemetry(self) -> AntiReTelemetry {
        let integrity_ok = self.integrity_ok.unwrap_or(false);
        AntiReTelemetry {
            binary_sha256: self.binary_sha256,
            binary_path: self.binary_path,
            machine_fingerprint: self.machine_fingerprint,
            tracer_pid: self.tracer_pid,
            debugger_detected: self.debugger_detected,
            preload_detected: self.preload_detected,
            suspicious_env_vars: self.suspicious_env_vars,
            timing_anomaly: self.timing_anomaly,
            rule_merkle_root: self.rule_merkle_root,
            integrity_ok,
            findings: self.findings,
            strict_mode: self.strict_mode,
            collected_at_epoch_s: if self.collected_at_epoch_s == 0 {
                now_epoch_s()
            } else {
                self.collected_at_epoch_s
            },
        }
    }
}

#[derive(Deserialize)]
struct AuthorizeScanRequest {
    license_id: String,
    device_fingerprint: String,
    binary_sha256: String,
    nonce: String,
    operation: String,
    #[serde(default)]
    estimated_files: usize,
    #[serde(default)]
    estimated_loc: usize,
    #[serde(default)]
    category_count: Option<usize>,
    telemetry: TelemetryPayload,
}

#[derive(Deserialize)]
struct CompleteScanRequest {
    permit_id: String,
    #[serde(default)]
    findings_count: usize,
    #[serde(default)]
    critical_count: usize,
    #[serde(default)]
    high_count: usize,
    #[serde(default)]
    actual_files: usize,
    #[serde(default)]
    actual_loc: usize,
    #[serde(default)]
    duration_ms: u64,
    report_sha256: String,
    #[serde(default)]
    report_format: String,
    #[serde(default)]
    report_excerpt: String,
}

fn route_request(req: &HttpRequest, ctx: &ServerContext) -> HttpReply {
    let method = req.method.as_str();
    let path = req.path.as_str();

    if method == "GET" && path == "/health" {
        return HttpReply::Json(200, ctx.store.health_summary());
    }
    if method == "GET" && path == "/v1/pricing" {
        return match serde_json::to_value(pricing_catalog()) {
            Ok(v) => HttpReply::Json(200, v),
            Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
        };
    }
    if method == "POST" && path == "/v1/quote" {
        let body: QuoteRequest = match parse_json_body(&req.body) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let plan = match body.plan.as_deref() {
            Some(p) => match PlanTier::from_str(p) {
                Some(t) => t,
                None => return HttpReply::bad_request(format!("unknown plan tier: {p}")),
            },
            None => PlanTier::PayAsYouGo,
        };
        let op = match ScanOperation::from_str(&body.operation) {
            Some(o) => o,
            None => return HttpReply::bad_request(format!("unknown scan operation: {}", body.operation)),
        };
        let files = body.file_count.or(body.files).unwrap_or(0);
        let loc = body.loc_estimate.or(body.loc).unwrap_or(0);
        let categories = body.category_count.or(body.categories).unwrap_or(1);
        let quote = estimate_scan_quote(plan, op, files, loc, categories);
        return match serde_json::to_value(quote) {
            Ok(v) => HttpReply::Json(200, v),
            Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
        };
    }
    if method == "GET" && path == "/v1/metrics" {
        return HttpReply::Text(
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            ctx.store.prometheus_metrics(),
        );
    }
    if method == "POST" && path == "/v1/verify-receipt" {
        let receipt: SignedScanReceipt = match parse_json_body(&req.body) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let (valid_sig, recorded) = ctx.store.verify_receipt_record(&receipt);
        return HttpReply::Json(
            200,
            json!({
                "valid_signature": valid_sig,
                "recorded_on_server": recorded,
                "receipt_id": receipt.receipt_id,
                "permit_id": receipt.permit_id,
                "server_public_key_hex": ctx.store.public_key_hex(),
            }),
        );
    }

    // ---- Admin endpoints ----
    if path.starts_with("/v1/admin/") {
        if let Some(unauth) = require_admin(req, ctx) {
            return unauth;
        }
        return match (method, path) {
            ("POST", "/v1/admin/tenants") => {
                let body: CreateTenantRequest = match parse_json_body(&req.body) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let plan = match body.plan.as_deref() {
                    Some(p) => match PlanTier::from_str(p) {
                        Some(t) => t,
                        None => return HttpReply::bad_request(format!("unknown plan tier: {p}")),
                    },
                    None => PlanTier::PayAsYouGo,
                };
                let credits = match parse_credits_value(body.credits_micro_usd, body.credits_usd.as_ref()) {
                    Ok(Some(c)) => c,
                    Ok(None) => 0,
                    Err(e) => return HttpReply::bad_request(e),
                };
                let max_seats = body.max_seats.unwrap_or(1);
                match ctx.store.create_tenant(
                    &body.name,
                    plan,
                    credits,
                    max_seats,
                    body.included_scans,
                    body.license_ttl_s,
                ) {
                    Ok(res) => HttpReply::Json(
                        201,
                        json!({
                            "tenant_id": res.tenant.tenant_id,
                            "name": res.tenant.name,
                            "plan": res.tenant.plan,
                            "api_key": res.api_key,
                            "api_key_prefix": res.tenant.api_key_prefix,
                            "credits_micro_usd": res.tenant.credits_micro_usd,
                            "credits_display": format_micro_usd(res.tenant.credits_micro_usd),
                            "included_scans_remaining": res.tenant.included_scans_remaining,
                            "max_seats": res.tenant.max_seats,
                            "license_id": res.license.license_id,
                            "license": res.license,
                            "server_public_key_hex": ctx.store.public_key_hex(),
                        }),
                    ),
                    Err(e) => HttpReply::from_store_err(e),
                }
            }
            ("POST", "/v1/admin/credits") => {
                let body: AddCreditsRequest = match parse_json_body(&req.body) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let micro_opt = body.amount_micro_usd.or(body.credits_micro_usd);
                let amount = match parse_credits_value(micro_opt, body.credits_usd.as_ref()) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        return HttpReply::bad_request("amount_micro_usd or credits_usd is required")
                    }
                    Err(e) => return HttpReply::bad_request(e),
                };
                match ctx
                    .store
                    .add_credits(&body.tenant_id, amount, body.description.as_deref())
                {
                    Ok(t) => HttpReply::Json(
                        200,
                        json!({
                            "tenant_id": t.tenant_id,
                            "credits_micro_usd": t.credits_micro_usd,
                            "credits_display": format_micro_usd(t.credits_micro_usd),
                            "reserved_micro_usd": t.reserved_micro_usd,
                        }),
                    ),
                    Err(e) => HttpReply::from_store_err(e),
                }
            }
            ("POST", "/v1/admin/licenses/revoke") => {
                let body: RevokeLicenseRequest = match parse_json_body(&req.body) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                match ctx
                    .store
                    .revoke_license(&body.license_id, body.reason.as_deref())
                {
                    Ok(lic) => HttpReply::Json(
                        200,
                        json!({
                            "license_id": lic.license_id,
                            "revoked": lic.revoked,
                            "revoked_at": lic.revoked_at,
                            "revoked_reason": lic.revoked_reason,
                        }),
                    ),
                    Err(e) => HttpReply::from_store_err(e),
                }
            }
            ("POST", "/v1/admin/allowlist") => {
                let body: AllowlistRequest = match parse_json_body(&req.body) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                match ctx.store.add_allowlist(&body.sha256, body.label.as_deref()) {
                    Ok(entry) => match serde_json::to_value(entry) {
                        Ok(v) => HttpReply::Json(200, v),
                        Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                    },
                    Err(e) => HttpReply::from_store_err(e),
                }
            }
            ("GET", "/v1/admin/ledger") => match ctx.store.ledger_snapshot() {
                Ok((integrity_ok, entry_count, broken_at, entries)) => HttpReply::Json(
                    200,
                    json!({
                        "integrity_ok": integrity_ok,
                        "entry_count": entry_count,
                        "broken_at": broken_at,
                        "entries": entries,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            },
            ("GET", "/v1/admin/alerts") => {
                let q = parse_query_map(&req.query);
                let limit = q.get("limit").and_then(|s| s.parse::<usize>().ok());
                match ctx.store.list_alerts(limit) {
                    Ok(alerts) => HttpReply::Json(
                        200,
                        json!({
                            "count": alerts.len(),
                            "alerts": alerts,
                        }),
                    ),
                    Err(e) => HttpReply::from_store_err(e),
                }
            }
            _ => HttpReply::Json(404, json!({ "error": "admin endpoint not found" })),
        };
    }

    // ---- Tenant-authenticated endpoints ----
    match (method, path) {
        ("POST", "/v1/license/activate") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: ActivateSeatRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match ctx.store.activate_seat(
                &tenant_id,
                &body.license_id,
                &body.device_fingerprint,
                &body.binary_sha256,
                body.label.as_deref().unwrap_or(""),
                ctx.require_binary_allowlist,
            ) {
                Ok((seat, lic, active_seats, max_seats)) => HttpReply::Json(
                    200,
                    json!({
                        "seat": seat,
                        "license": lic,
                        "active_seats": active_seats,
                        "max_seats": max_seats,
                        "server_public_key_hex": ctx.store.public_key_hex(),
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/auth/challenge") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: ChallengeRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match ctx
                .store
                .issue_challenge(&tenant_id, &body.license_id, &body.device_fingerprint)
            {
                Ok(ch) => match serde_json::to_value(ch) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/scan/authorize") => {
            let (tenant_id, api_key) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: AuthorizeScanRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(op) = ScanOperation::from_str(&body.operation) else {
                return HttpReply::bad_request(format!("unknown scan operation: {}", body.operation));
            };
            match ctx.store.authorize_scan(AuthorizeScanInput {
                tenant_id,
                api_key,
                license_id: body.license_id,
                device_fingerprint: body.device_fingerprint,
                binary_sha256: body.binary_sha256,
                nonce: body.nonce,
                operation: op,
                estimated_files: body.estimated_files,
                estimated_loc: body.estimated_loc,
                category_count: body.category_count.unwrap_or(1),
                telemetry: body.telemetry.into_telemetry(),
                require_binary_allowlist: ctx.require_binary_allowlist,
                strict_anti_re: ctx.strict_anti_re,
            }) {
                Ok(permit) => match serde_json::to_value(permit) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/scan/complete") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: CompleteScanRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match ctx.store.complete_scan(
                &tenant_id,
                CompleteScanInput {
                    permit_id: body.permit_id,
                    findings_count: body.findings_count,
                    critical_count: body.critical_count,
                    high_count: body.high_count,
                    actual_files: body.actual_files,
                    actual_loc: body.actual_loc,
                    duration_ms: body.duration_ms,
                    report_sha256: body.report_sha256,
                    report_format: body.report_format,
                    report_excerpt: body.report_excerpt,
                },
            ) {
                Ok(receipt) => match serde_json::to_value(receipt) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/usage") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.usage_for_tenant(&tenant_id) {
                Ok(val) => HttpReply::Json(200, val),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/invoice") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.invoice_for_tenant(&tenant_id) {
                Ok(inv) => match serde_json::to_value(inv) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/reports") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.list_reports_for_tenant(&tenant_id) {
                Ok(reports) => HttpReply::Json(
                    200,
                    json!({
                        "count": reports.len(),
                        "reports": reports,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", p) if p.starts_with("/v1/reports/") => {
            let (tenant_id, _) = match require_tenant(req, ctx) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let report_id = &p["/v1/reports/".len()..];
            if report_id.is_empty()
                || report_id.contains('/')
                || report_id.contains('\\')
                || report_id.contains("..")
            {
                return HttpReply::bad_request("invalid report id");
            }
            match ctx.store.get_report_for_tenant(&tenant_id, report_id) {
                Ok((report, receipt)) => HttpReply::Json(
                    200,
                    json!({
                        "report": report,
                        "receipt": receipt,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        _ => HttpReply::Json(404, json!({ "error": "endpoint not found", "code": "not_found" })),
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"error\":\"serialization failed\"}".to_vec());
    write_raw(stream, status, "application/json; charset=utf-8", &body)
}

fn write_raw(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> io::Result<()> {
    let reason = status_reason(status);
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
