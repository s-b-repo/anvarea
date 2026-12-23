use crate::anti_re::{now_epoch_s, AntiReTelemetry};
use crate::crypto::{random_hex, sha256_hex};
use crate::enterprise::payments::{
    compute_gateway_charge_units, verify_stripe_signature, AutoRechargeConfig, CheckoutRequest,
    PaymentMode, PaymentProvider, PaymentPurpose, PaymentRecord, PaymentStatus, ProviderConfig,
    RefundRequest, DEFAULT_WEBHOOK_TOLERANCE_S,
};
use crate::enterprise::pricing::{
    calculate_tax, estimate_scan_quote, format_micro_usd, parse_usd_to_micro_usd, pricing_catalog,
    BillingAddress, BillingDefaults, Currency, PlanTier, ScanOperation, TaxConfig,
    MICRO_USD_PER_USD,
};
use crate::enterprise::store::{
    AllowlistMeta, AuditContext, AuthPrincipal, AuthorizeScanInput, CompleteScanInput,
    EnterpriseStore, Role, SignedScanReceipt, StoreError,
};
use crate::enterprise::timezone::currency_for_time_zone;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_TOTAL_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_RATE_LIMIT_KEYS: usize = 10_000;
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_TENANT_MAX: usize = 240;
const RATE_LIMIT_PUBLIC_MAX: usize = 120;
const RATE_LIMIT_ADMIN_MAX: usize = 60;
const RATE_LIMIT_AUTH_FAIL_MAX: usize = 20;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub admin_key: Option<String>,
    pub strict_anti_re: bool,
    pub require_binary_allowlist: bool,
}

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub trusted_proxies: Vec<IpAddr>,
    pub public_metrics: bool,
    pub cors_allowed_origins: Vec<String>,
    pub enable_hsts: bool,
    pub payment_provider: Option<ProviderConfig>,
    pub webhook_secret_override: Option<String>,
    pub shutdown_signal: Option<Arc<AtomicBool>>,
    pub structured_logs: bool,
    /// New-tenant currency and tax, plus the FX rates that enable non-USD checkout.
    pub billing: BillingDefaults,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            public_metrics: false,
            cors_allowed_origins: Vec::new(),
            enable_hsts: false,
            payment_provider: Some(ProviderConfig::Mock),
            webhook_secret_override: None,
            shutdown_signal: None,
            structured_logs: false,
            billing: BillingDefaults::default(),
        }
    }
}

struct RateLimitStatus {
    allowed: bool,
    limit: usize,
    remaining: usize,
    retry_after_s: u64,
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

    fn check(&self, key: &str) -> RateLimitStatus {
        let Ok(mut map) = self.buckets.lock() else {
            // Fail closed when lock is poisoned.
            return RateLimitStatus {
                allowed: false,
                limit: self.max_requests,
                remaining: 0,
                retry_after_s: 5,
            };
        };
        let now = Instant::now();
        if map.len() > MAX_RATE_LIMIT_KEYS {
            map.retain(|_, q| {
                q.back()
                    .map(|t| now.duration_since(*t) <= self.window)
                    .unwrap_or(false)
            });
            if map.len() > MAX_RATE_LIMIT_KEYS {
                // Bounded cap under extreme cardinality flood.
                return RateLimitStatus {
                    allowed: false,
                    limit: self.max_requests,
                    remaining: 0,
                    retry_after_s: 10,
                };
            }
        }
        let entry = map.entry(key.to_string()).or_default();
        while let Some(front) = entry.front() {
            if now.duration_since(*front) > self.window {
                entry.pop_front();
            } else {
                break;
            }
        }
        if entry.len() >= self.max_requests {
            let retry_after = entry
                .front()
                .map(|t| {
                    self.window
                        .saturating_sub(now.duration_since(*t))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(10);
            return RateLimitStatus {
                allowed: false,
                limit: self.max_requests,
                remaining: 0,
                retry_after_s: retry_after,
            };
        }
        entry.push_back(now);
        RateLimitStatus {
            allowed: true,
            limit: self.max_requests,
            remaining: self.max_requests.saturating_sub(entry.len()),
            retry_after_s: 0,
        }
    }
}

struct ServerContext {
    store: EnterpriseStore,
    tenant_limiter: RateLimiter,
    public_limiter: RateLimiter,
    admin_limiter: RateLimiter,
    auth_fail_limiter: RateLimiter,
    strict_anti_re: bool,
    require_binary_allowlist: bool,
    trusted_proxies: Vec<IpAddr>,
    public_metrics: bool,
    cors_allowed_origins: Vec<String>,
    enable_hsts: bool,
    provider: Box<dyn PaymentProvider>,
    webhook_secret: Option<String>,
    structured_logs: bool,
    billing: BillingDefaults,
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
        Self::start_with_options(cfg, ServerOptions::default())
    }

    pub fn start_with_options(cfg: ServerConfig, opts: ServerOptions) -> Result<Self, String> {
        let listener = TcpListener::bind(&cfg.bind_addr)
            .map_err(|e| format!("failed to bind {}: {e}", cfg.bind_addr))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("failed to get local addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;

        opts.billing.validate()?;
        let mut store = EnterpriseStore::open(&cfg.data_dir, cfg.admin_key)?;
        store.set_new_tenant_billing(opts.billing.currency, opts.billing.tax.clone());
        let public_key_hex = store.public_key_hex();
        let admin_key = store.admin_key();
        let provider_cfg = opts.payment_provider.unwrap_or(ProviderConfig::Mock);
        let webhook_secret = opts
            .webhook_secret_override
            .or_else(|| provider_cfg.webhook_secret().map(str::to_string));
        let provider = provider_cfg.build()?;

        let stop_flag = opts
            .shutdown_signal
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let stop_clone = Arc::clone(&stop_flag);
        let ctx = Arc::new(ServerContext {
            store,
            tenant_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_TENANT_MAX),
            public_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_PUBLIC_MAX),
            admin_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_ADMIN_MAX),
            auth_fail_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_AUTH_FAIL_MAX),
            strict_anti_re: cfg.strict_anti_re,
            require_binary_allowlist: cfg.require_binary_allowlist,
            trusted_proxies: opts.trusted_proxies,
            public_metrics: opts.public_metrics,
            cors_allowed_origins: opts.cors_allowed_origins,
            enable_hsts: opts.enable_hsts,
            provider,
            webhook_secret,
            structured_logs: opts.structured_logs,
            billing: opts.billing,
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
    serve_enterprise_with_options(cfg, ServerOptions::default())
}

pub fn serve_enterprise_with_options(cfg: ServerConfig, opts: ServerOptions) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.bind_addr)
        .map_err(|e| format!("failed to bind {}: {e}", cfg.bind_addr))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to get local addr: {e}"))?;
    if !addr.ip().is_loopback() {
        eprintln!(
            "WARN: binding plain HTTP server on non-loopback address {addr}; terminate TLS at a reverse proxy!"
        );
    }
    opts.billing.validate()?;
    let mut store = EnterpriseStore::open(&cfg.data_dir, cfg.admin_key)?;
    store.set_new_tenant_billing(opts.billing.currency, opts.billing.tax.clone());
    let pub_hex = store.public_key_hex();
    let admin_generated = store.admin_key();
    let was_generated = store.admin_key_was_generated();
    let provider_cfg = opts.payment_provider.unwrap_or(ProviderConfig::Mock);
    let webhook_secret = opts
        .webhook_secret_override
        .or_else(|| provider_cfg.webhook_secret().map(str::to_string));
    let provider = provider_cfg.build()?;

    println!("Anvarea Enterprise Server listening on http://{addr}");
    println!("Data directory: {}", cfg.data_dir.display());
    println!("Server Ed25519 public key: {pub_hex}");
    println!(
        "Payment provider: {} (mode={})",
        provider.name(),
        provider.mode().as_str()
    );
    // Never log operator-supplied admin keys to stdout/journald.
    if was_generated {
        println!("Generated one-time admin key: {admin_generated}");
    }
    println!(
        "Policy: strict_anti_re={}, require_binary_allowlist={}, public_metrics={}",
        cfg.strict_anti_re, cfg.require_binary_allowlist, opts.public_metrics
    );
    if let Err(e) = io::stdout().flush() {
        eprintln!("WARN: stdout flush failed: {e}");
    }

    let stop_flag = opts
        .shutdown_signal
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    if stop_flag.load(Ordering::SeqCst) {
        return Ok(());
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;
    let ctx = Arc::new(ServerContext {
        store,
        tenant_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_TENANT_MAX),
        public_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_PUBLIC_MAX),
        admin_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_ADMIN_MAX),
        auth_fail_limiter: RateLimiter::new(RATE_LIMIT_WINDOW, RATE_LIMIT_AUTH_FAIL_MAX),
        strict_anti_re: cfg.strict_anti_re,
        require_binary_allowlist: cfg.require_binary_allowlist,
        trusted_proxies: opts.trusted_proxies,
        public_metrics: opts.public_metrics,
        cors_allowed_origins: opts.cors_allowed_origins,
        enable_hsts: opts.enable_hsts,
        provider,
        webhook_secret,
        structured_logs: opts.structured_logs,
        billing: opts.billing,
    });
    run_accept_loop(listener, ctx, stop_flag);
    Ok(())
}

fn try_acquire_conn_slot(active: &AtomicUsize) -> bool {
    let mut cur = active.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_CONCURRENT_CONNECTIONS {
            return false;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

fn run_accept_loop(listener: TcpListener, ctx: Arc<ServerContext>, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, peer_addr)) => {
                if !try_acquire_conn_slot(&active) {
                    let _ = write_response(
                        &mut stream,
                        503,
                        "application/json; charset=utf-8",
                        br#"{"error":"server busy","code":"overloaded"}"#,
                        &[],
                    );
                    continue;
                }
                let guard = ActiveGuard(Arc::clone(&active));
                let ctx_c = Arc::clone(&ctx);
                thread::spawn(move || {
                    let _guard = guard;
                    if let Err(e) = handle_connection(stream, peer_addr, &ctx_c) {
                        if ctx_c.structured_logs {
                            eprintln!(
                                "{}",
                                json!({ "event": "conn_error", "peer": peer_addr.to_string(), "error": e.to_string() })
                            );
                        }
                    }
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
    // Brief graceful drain for active worker threads.
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while active.load(Ordering::Relaxed) > 0 && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(15));
    }
    if let Err(e) = ctx.store.flush_volatile_now() {
        eprintln!(
            "WARN: volatile telemetry flush on shutdown failed: {}",
            e.message
        );
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    client_ip: String,
    request_id: String,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn set_remaining_read_timeout(
    stream: &TcpStream,
    deadline: Instant,
) -> Result<(), (u16, &'static str)> {
    let now = Instant::now();
    if now >= deadline {
        return Err((408, "request timeout"));
    }
    let rem = deadline.duration_since(now);
    stream
        .set_read_timeout(Some(rem))
        .map_err(|_| (500u16, "failed to configure socket timeout"))
}

fn read_line_strict<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<String>, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let available = reader.fill_buf().map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                (408u16, "request timeout")
            } else {
                (400u16, "socket read error")
            }
        })?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err((400, "unexpected EOF in HTTP header"));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                return Err((431, "header line exceeds limit"));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len().saturating_add(len) > max_len {
                return Err((431, "header line exceeds limit"));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    if !buf.ends_with(b"\r\n") {
        return Err((400, "HTTP line must terminate with CRLF"));
    }
    let core = &buf[..buf.len() - 2];
    if core.iter().any(|&b| b == b'\r' || b == 0) {
        return Err((400, "invalid control character in HTTP header"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| (400, "invalid UTF-8 in HTTP header"))
}

fn read_chunked_body(
    reader: &mut BufReader<&mut TcpStream>,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    loop {
        set_remaining_read_timeout(reader.get_ref(), deadline)?;
        let Some(size_line) = read_line_strict(reader, 128)? else {
            return Err((400, "unexpected EOF in chunked body"));
        };
        let size_token = size_line
            .trim_end_matches("\r\n")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_token.is_empty() || !size_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((400, "invalid chunk size"));
        }
        let chunk_len =
            usize::from_str_radix(size_token, 16).map_err(|_| (400u16, "invalid chunk size"))?;
        if chunk_len == 0 {
            let mut ended = false;
            for _ in 0..32 {
                set_remaining_read_timeout(reader.get_ref(), deadline)?;
                match read_line_strict(reader, MAX_HEADER_LINE_BYTES)? {
                    Some(l) if l == "\r\n" => {
                        ended = true;
                        break;
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
            if !ended {
                return Err((400, "malformed or oversized chunk trailer section"));
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err((413, "request body exceeds maximum allowed size"));
        }
        let mut chunk = vec![0u8; chunk_len];
        let mut offset = 0usize;
        while offset < chunk_len {
            set_remaining_read_timeout(reader.get_ref(), deadline)?;
            let step = (chunk_len - offset).min(64 * 1024);
            let n = reader
                .read(&mut chunk[offset..offset + step])
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock
                    {
                        (408u16, "request body timeout")
                    } else {
                        (400u16, "truncated chunk body")
                    }
                })?;
            if n == 0 {
                return Err((400, "truncated chunk body"));
            }
            offset += n;
        }
        out.extend_from_slice(&chunk);
        set_remaining_read_timeout(reader.get_ref(), deadline)?;
        match read_line_strict(reader, 8)?.as_deref() {
            Some("\r\n") => {}
            _ => return Err((400, "invalid chunk terminator")),
        }
    }
}

fn resolve_client_ip(
    peer_addr: SocketAddr,
    headers: &HashMap<String, String>,
    trusted: &[IpAddr],
) -> String {
    let peer_ip = peer_addr.ip();
    if trusted.contains(&peer_ip) {
        if let Some(xff) = headers.get("x-forwarded-for") {
            let hops: Vec<&str> = xff
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            for hop in hops.into_iter().rev() {
                if let Ok(ip) = hop.parse::<IpAddr>() {
                    if !trusted.contains(&ip) {
                        return ip.to_string();
                    }
                }
            }
        }
    }
    peer_ip.to_string()
}

fn read_http_request(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    trusted_proxies: &[IpAddr],
    deadline: Instant,
) -> Result<Option<HttpRequest>, (u16, &'static str)> {
    set_remaining_read_timeout(stream, deadline)?;
    let mut reader = BufReader::new(&mut *stream);
    let request_line = match read_line_strict(&mut reader, MAX_HEADER_LINE_BYTES)? {
        Some(line) => line,
        None => return Ok(None),
    };
    let req_core = request_line.trim_end_matches("\r\n");
    let parts: Vec<&str> = req_core.split(' ').collect();
    if parts.len() != 3 {
        return Err((400, "malformed HTTP request line"));
    }
    let method_raw = parts[0];
    let raw_target = parts[1];
    let version = parts[2];
    if method_raw.is_empty() || !method_raw.bytes().all(is_http_tchar) {
        return Err((400, "invalid HTTP method"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "unsupported HTTP version"));
    }
    if raw_target.is_empty() || !raw_target.starts_with('/') {
        return Err((400, "invalid request target"));
    }
    let method = method_raw.to_ascii_uppercase();
    let (path, query) = raw_target
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or_else(|| (raw_target.to_string(), String::new()));

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    let mut total_header_bytes = request_line.len();
    let mut seen_cl = false;
    let mut seen_te = false;
    loop {
        set_remaining_read_timeout(reader.get_ref(), deadline)?;
        let Some(line) = read_line_strict(&mut reader, MAX_HEADER_LINE_BYTES)? else {
            return Err((400, "unexpected EOF reading headers"));
        };
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_HEADER_TOTAL_BYTES {
            return Err((431, "total header size exceeds limit"));
        }
        if line == "\r\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err((431, "too many headers"));
        }
        let body_line = line.trim_end_matches("\r\n");
        let Some((k, v)) = body_line.split_once(':') else {
            return Err((400, "malformed header line"));
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err((400, "invalid header field name"));
        }
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err((400, "invalid control character in header value"));
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            if seen_cl {
                return Err((400, "duplicate Content-Length header"));
            }
            seen_cl = true;
        } else if key == "transfer-encoding" {
            if seen_te {
                return Err((400, "duplicate Transfer-Encoding header"));
            }
            seen_te = true;
        }
        headers.insert(key, val);
    }

    if seen_cl && seen_te {
        return Err((
            400,
            "ambiguous Content-Length and Transfer-Encoding headers",
        ));
    }

    let is_chunked = if let Some(te) = headers.get("transfer-encoding") {
        let tokens: Vec<String> = te
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if tokens != ["chunked"] {
            return Err((400, "unsupported Transfer-Encoding"));
        }
        true
    } else {
        false
    };

    let body = if is_chunked {
        read_chunked_body(&mut reader, MAX_BODY_BYTES, deadline)?
    } else if let Some(cl_raw) = headers.get("content-length") {
        if cl_raw.is_empty() || !cl_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "invalid content-length header"));
        }
        let cl: usize = cl_raw
            .parse()
            .map_err(|_| (400u16, "invalid content-length header"))?;
        if cl > MAX_BODY_BYTES {
            return Err((413, "request body exceeds 4 MB limit"));
        }
        let mut buf = vec![0u8; cl];
        let mut offset = 0usize;
        while offset < cl {
            set_remaining_read_timeout(reader.get_ref(), deadline)?;
            let step = (cl - offset).min(64 * 1024);
            let n = reader.read(&mut buf[offset..offset + step]).map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock {
                    (408u16, "request body timeout")
                } else {
                    (400u16, "incomplete request body")
                }
            })?;
            if n == 0 {
                return Err((400, "incomplete request body"));
            }
            offset += n;
        }
        buf
    } else {
        Vec::new()
    };

    let client_ip = resolve_client_ip(peer_addr, &headers, trusted_proxies);
    let request_id = format!(
        "req_{}",
        random_hex(6).unwrap_or_else(|_| "unknown".to_string())
    );
    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        client_ip,
        request_id,
    }))
}

fn handle_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    ctx: &ServerContext,
) -> io::Result<()> {
    // CRITICAL (Windows Winsock): accepted sockets inherit non-blocking mode from listener!
    stream.set_nonblocking(false)?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let started = Instant::now();

    let req = match read_http_request(&mut stream, peer_addr, &ctx.trusted_proxies, deadline) {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err((status, msg)) => {
            let body = serde_json::to_vec(&json!({ "error": msg, "code": "bad_request" }))
                .unwrap_or_default();
            return write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &body,
                &[],
            );
        }
    };

    let mut extra_headers: Vec<(String, String)> =
        vec![("X-Request-Id".to_string(), req.request_id.clone())];
    if ctx.enable_hsts {
        extra_headers.push((
            "Strict-Transport-Security".to_string(),
            "max-age=63072000; includeSubDomains".to_string(),
        ));
    }
    if let Some(origin) = req.headers.get("origin") {
        if ctx.cors_allowed_origins.iter().any(|o| o == origin) {
            extra_headers.push(("Access-Control-Allow-Origin".to_string(), origin.clone()));
            extra_headers.push(("Vary".to_string(), "Origin".to_string()));
            extra_headers.push((
                "Access-Control-Allow-Methods".to_string(),
                "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string(),
            ));
            extra_headers.push((
                "Access-Control-Allow-Headers".to_string(),
                "Authorization, Content-Type, Idempotency-Key, X-Api-Key, X-Admin-Key".to_string(),
            ));
        }
    }

    let reply = if req.method == "OPTIONS" {
        HttpReply::Text(204, "text/plain; charset=utf-8", String::new())
    } else {
        route_request(&req, ctx, &mut extra_headers)
    };

    let status_out = match &reply {
        HttpReply::Json(s, _) => *s,
        HttpReply::Text(s, _, _) => *s,
    };
    if ctx.structured_logs {
        eprintln!(
            "{}",
            json!({
                "request_id": req.request_id,
                "method": req.method,
                "path": req.path,
                "status": status_out,
                "client_ip": req.client_ip,
                "duration_ms": started.elapsed().as_millis() as u64,
            })
        );
    }

    match reply {
        HttpReply::Json(status, val) => {
            let body = serde_json::to_vec(&val)
                .unwrap_or_else(|_| br#"{"error":"serialization failed"}"#.to_vec());
            write_response(
                &mut stream,
                status,
                "application/json; charset=utf-8",
                &body,
                &extra_headers,
            )
        }
        HttpReply::Text(status, content_type, body) => write_response(
            &mut stream,
            status,
            content_type,
            body.as_bytes(),
            &extra_headers,
        ),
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
        Self::Json(
            400,
            json!({ "error": msg.into(), "code": "invalid_request" }),
        )
    }

    fn forbidden(msg: impl Into<String>) -> Self {
        Self::Json(403, json!({ "error": msg.into(), "code": "forbidden" }))
    }
}

fn push_rl_headers(rl: &RateLimitStatus, extra: &mut Vec<(String, String)>) {
    extra.push(("X-RateLimit-Limit".to_string(), rl.limit.to_string()));
    extra.push((
        "X-RateLimit-Remaining".to_string(),
        rl.remaining.to_string(),
    ));
    if !rl.allowed {
        extra.push(("Retry-After".to_string(), rl.retry_after_s.to_string()));
    }
}

fn extract_bearer_or_header(headers: &HashMap<String, String>, alt_header: &str) -> Option<String> {
    if let Some(auth) = headers.get("authorization") {
        let mut parts = auth.split_ascii_whitespace();
        if let (Some(scheme), Some(token)) = (parts.next(), parts.next()) {
            if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && parts.next().is_none()
            {
                return Some(token.to_string());
            }
        }
    }
    headers
        .get(alt_header)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn require_admin(
    req: &HttpRequest,
    ctx: &ServerContext,
    permission: &str,
    extra: &mut Vec<(String, String)>,
) -> Result<AuthPrincipal, HttpReply> {
    let rl = ctx.admin_limiter.check(&format!("adm:{}", req.client_ip));
    push_rl_headers(&rl, extra);
    if !rl.allowed {
        ctx.store.record_rate_limit_alert(&req.client_ip);
        return Err(HttpReply::Json(
            429,
            json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
        ));
    }
    let Some(token) = extract_bearer_or_header(&req.headers, "x-admin-key") else {
        return Err(HttpReply::Json(
            401,
            json!({ "error": "missing admin authorization", "code": "unauthorized" }),
        ));
    };
    let audit = AuditContext {
        actor_id: None,
        source_ip: Some(req.client_ip.clone()),
        request_id: Some(req.request_id.clone()),
    };
    match ctx.store.authenticate_admin(&token, &audit) {
        Ok(p) => {
            if !p.has_permission(permission) {
                return Err(HttpReply::forbidden(format!(
                    "role {} lacks permission {permission}",
                    p.role.as_str()
                )));
            }
            Ok(p)
        }
        Err(e) => {
            let frl = ctx
                .auth_fail_limiter
                .check(&format!("fail:{}", req.client_ip));
            if !frl.allowed {
                push_rl_headers(&frl, extra);
                return Err(HttpReply::Json(
                    429,
                    json!({ "error": "too many authentication failures", "code": "rate_limit_exceeded" }),
                ));
            }
            Err(HttpReply::from_store_err(e))
        }
    }
}

fn require_tenant(
    req: &HttpRequest,
    ctx: &ServerContext,
    permission: &str,
    extra: &mut Vec<(String, String)>,
) -> Result<(String, String, AuthPrincipal), HttpReply> {
    let Some(api_key) = extract_bearer_or_header(&req.headers, "x-api-key") else {
        return Err(HttpReply::Json(
            401,
            json!({ "error": "missing API key", "code": "unauthorized" }),
        ));
    };
    let audit = AuditContext {
        actor_id: None,
        source_ip: Some(req.client_ip.clone()),
        request_id: Some(req.request_id.clone()),
    };
    let (tenant, principal) = match ctx.store.authenticate_tenant_principal(&api_key, &audit) {
        Ok(t) => t,
        Err(e) => {
            let frl = ctx
                .auth_fail_limiter
                .check(&format!("fail:{}", req.client_ip));
            if !frl.allowed {
                push_rl_headers(&frl, extra);
                return Err(HttpReply::Json(
                    429,
                    json!({ "error": "too many authentication failures", "code": "rate_limit_exceeded" }),
                ));
            }
            return Err(HttpReply::from_store_err(e));
        }
    };
    let rl = ctx.tenant_limiter.check(&tenant.tenant_id);
    push_rl_headers(&rl, extra);
    if !rl.allowed {
        ctx.store.record_rate_limit_alert(&tenant.tenant_id);
        return Err(HttpReply::Json(
            429,
            json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
        ));
    }
    if !principal.has_permission(permission) {
        return Err(HttpReply::forbidden(format!(
            "key {} lacks permission {permission}",
            principal.key_id
        )));
    }
    Ok((tenant.tenant_id, api_key, principal))
}

fn check_idempotency(
    req: &HttpRequest,
    ctx: &ServerContext,
    scope: &str,
) -> Result<Option<(String, String, Option<HttpReply>)>, HttpReply> {
    let Some(raw_key) = req.headers.get("idempotency-key").map(|s| s.trim()) else {
        return Ok(None);
    };
    if raw_key.is_empty() || raw_key.len() > 128 {
        return Err(HttpReply::bad_request("invalid Idempotency-Key header"));
    }
    let req_hash = sha256_hex(&req.body);
    match ctx.store.get_idempotent_response(scope, raw_key, &req_hash) {
        Ok(Some((status, val))) => Ok(Some((
            raw_key.to_string(),
            req_hash,
            Some(HttpReply::Json(status, val)),
        ))),
        Ok(None) => Ok(Some((raw_key.to_string(), req_hash, None))),
        Err(e) => Err(HttpReply::from_store_err(e)),
    }
}

fn finish_idempotency(
    ctx: &ServerContext,
    scope: &str,
    idem: Option<(String, String, Option<HttpReply>)>,
    reply: HttpReply,
) -> HttpReply {
    if let (Some((key, hash, None)), HttpReply::Json(status, ref val)) = (idem, &reply) {
        if (200..500).contains(status) {
            if let Err(e) = ctx
                .store
                .save_idempotent_response(scope, &key, &hash, *status, val)
            {
                eprintln!(
                    "WARN: failed to persist idempotency response: {}",
                    e.message
                );
            }
        }
    }
    reply
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, HttpReply> {
    if body.is_empty() {
        return Err(HttpReply::bad_request("request body is empty"));
    }
    serde_json::from_slice(body)
        .map_err(|e| HttpReply::bad_request(format!("malformed JSON body: {e}")))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() {
                map.entry(percent_decode(k))
                    .or_insert_with(|| percent_decode(v));
            }
        }
    }
    map
}

fn validate_id_segment(seg: &str, name: &str) -> Result<(), HttpReply> {
    let decoded = percent_decode(seg);
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains("..")
        || decoded.contains('/')
        || decoded.contains('\\')
        || decoded.contains("..")
        || decoded.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(HttpReply::bad_request(format!("invalid {name}")));
    }
    Ok(())
}

fn parse_credits_value(micro: Option<u64>, usd_val: Option<&Value>) -> Result<Option<u64>, String> {
    let parsed_usd = match usd_val {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Some(
                    u.checked_mul(MICRO_USD_PER_USD)
                        .ok_or_else(|| "credits_usd overflow".to_string())?,
                )
            } else {
                Some(parse_usd_to_micro_usd(&n.to_string())?)
            }
        }
        Some(Value::String(s)) => Some(parse_usd_to_micro_usd(s)?),
        Some(_) => return Err("credits_usd must be a number or decimal string".to_string()),
    };
    match (micro, parsed_usd) {
        (Some(m), Some(u)) if m != u => {
            Err("conflicting credits_micro_usd and credits_usd values provided".to_string())
        }
        (Some(m), _) => Ok(Some(m)),
        (None, Some(u)) => Ok(Some(u)),
        (None, None) => Ok(None),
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
    delta_micro_usd: Option<i64>,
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
struct RenewLicenseRequest {
    license_id: String,
    extend_s: u64,
}

#[derive(Deserialize)]
struct AllowlistRequest {
    sha256: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    version: Option<String>,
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
struct UpgradeSeatRequest {
    license_id: String,
    device_fingerprint: String,
    new_binary_sha256: String,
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
    #[serde(default)]
    maps_anomalies: Vec<String>,
    #[serde(default)]
    suspicious_modules: Vec<String>,
    #[serde(default)]
    hardware_bp_detected: bool,
    #[serde(default)]
    software_bp_detected: bool,
    #[serde(default)]
    clock_drift_anomaly: bool,
    #[serde(default)]
    dumpable_hardened: bool,
    #[serde(default)]
    binary_path_source: String,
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
            maps_anomalies: self.maps_anomalies,
            suspicious_modules: self.suspicious_modules,
            hardware_bp_detected: self.hardware_bp_detected,
            software_bp_detected: self.software_bp_detected,
            clock_drift_anomaly: self.clock_drift_anomaly,
            dumpable_hardened: self.dumpable_hardened,
            binary_path_source: self.binary_path_source,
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
    #[serde(default)]
    entitlement_id: Option<String>,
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

#[derive(Deserialize)]
struct WalletCheckoutBody {
    amount_micro_usd: u64,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    time_zone: Option<String>,
    #[serde(default)]
    success_url: Option<String>,
    #[serde(default)]
    cancel_url: Option<String>,
}

#[derive(Deserialize)]
struct ScanCheckoutBody {
    operation: String,
    #[serde(default)]
    max_files: usize,
    #[serde(default)]
    max_loc: usize,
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
}

#[derive(Deserialize)]
struct RefundBody {
    payment_id: String,
    #[serde(default)]
    amount_micro: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct DisputeBody {
    payment_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    resolve_won: Option<bool>,
}

#[derive(Deserialize)]
struct CreateApiKeyBody {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    label: String,
    #[serde(default)]
    ttl_s: Option<u64>,
}

#[derive(Deserialize)]
struct UpdatePlanBody {
    plan: String,
    #[serde(default)]
    max_seats: Option<usize>,
    #[serde(default)]
    included_scans: Option<u64>,
}

#[derive(Deserialize)]
struct PatchTenantBillingBody {
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    tax_config: Option<TaxConfig>,
    #[serde(default)]
    billing_address: Option<BillingAddress>,
}

fn validate_redirect_url(raw: &str, name: &str) -> Result<(), HttpReply> {
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) || raw.contains('@') {
        return Err(HttpReply::bad_request(format!("invalid {name}")));
    }
    if !(raw.starts_with("https://") || raw.starts_with("http://")) {
        return Err(HttpReply::bad_request(format!(
            "{name} must use http:// or https://"
        )));
    }
    Ok(())
}

/// Picks the currency to charge: an explicit request, else the one used in the customer's time
/// zone, else the tenant's own. The time zone is only a hint, so it never causes an error and never
/// overrides a tenant whose currency an admin changed from the server default.
fn resolve_checkout_currency(
    billing: &BillingDefaults,
    requested: Option<&str>,
    time_zone: Option<&str>,
    tenant_currency: Currency,
) -> Result<Currency, String> {
    if let Some(code) = requested {
        return Currency::from_str(code).ok_or_else(|| {
            format!(
                "unsupported currency: {code} (use one of {})",
                Currency::code_list()
            )
        });
    }
    if tenant_currency != billing.currency {
        return Ok(tenant_currency);
    }
    Ok(time_zone
        .and_then(currency_for_time_zone)
        .filter(|c| billing.convert_from_usd(0, *c).is_ok())
        .unwrap_or(tenant_currency))
}

#[allow(clippy::too_many_arguments)]
fn build_payment_checkout(
    ctx: &ServerContext,
    tenant_id: &str,
    purpose: PaymentPurpose,
    currency: Currency,
    subtotal_micro_usd: u64,
    tax_cfg: &TaxConfig,
    email: Option<String>,
    description: &str,
    success_url: &str,
    cancel_url: &str,
    is_direct_card: bool,
    idempotency_key: &str,
    audit: &AuditContext,
) -> Result<PaymentRecord, StoreError> {
    let subtotal_micro = ctx
        .billing
        .convert_from_usd(subtotal_micro_usd, currency)
        .map_err(|e| StoreError::new(400, "currency_unavailable", e))?;
    let tax = calculate_tax(subtotal_micro, tax_cfg)
        .map_err(|e| StoreError::new(400, "invalid_tax_config", e))?;
    let charge_micro = if is_direct_card {
        let floor = ctx
            .billing
            .convert_from_usd(Currency::Usd.min_direct_charge_micro(), currency)
            .map_err(|e| StoreError::new(400, "currency_unavailable", e))?;
        tax.total_micro.max(floor)
    } else {
        tax.total_micro
    };
    let (minor_units, _rounded) =
        compute_gateway_charge_units(charge_micro, currency, is_direct_card)
            .map_err(|e| StoreError::new(400, "currency_error", e))?;
    let payment_id = format!(
        "pay_{}",
        random_hex(10).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
    );
    let resp = ctx
        .provider
        .create_checkout_session(
            &CheckoutRequest {
                payment_id: payment_id.clone(),
                tenant_id: tenant_id.to_string(),
                currency,
                amount_micro: tax.total_micro,
                gateway_minor_units: minor_units,
                description: description.to_string(),
                success_url: success_url.to_string(),
                cancel_url: cancel_url.to_string(),
                customer_email: email,
                payment_method_id: None,
            },
            idempotency_key,
        )
        .map_err(|e| StoreError::new(502, "payment_provider_error", e))?;
    let now = now_epoch_s();
    let total_micro = tax.total_micro;
    let rec = PaymentRecord {
        payment_id,
        tenant_id: tenant_id.to_string(),
        provider: ctx.provider.name().to_string(),
        mode: ctx.provider.mode(),
        livemode: resp.livemode,
        external_id: resp.external_id,
        checkout_url: resp.checkout_url,
        client_secret: resp.client_secret,
        purpose,
        currency,
        subtotal_micro,
        tax,
        total_micro,
        gateway_minor_units: minor_units,
        refunded_micro: 0,
        pending_refund_micro: 0,
        status: resp.initial_status,
        idempotency_key: Some(idempotency_key.to_string()),
        entitlement_id: None,
        invoice_number: None,
        failure_reason: None,
        created_at: now,
        updated_at: now,
        settled_at: if resp.initial_status == PaymentStatus::Settled {
            Some(now)
        } else {
            None
        },
    };
    ctx.store.record_payment(rec, audit)
}

fn route_request(
    req: &HttpRequest,
    ctx: &ServerContext,
    extra: &mut Vec<(String, String)>,
) -> HttpReply {
    let method = req.method.as_str();
    let path = req.path.as_str();

    // ---- Public endpoints ----
    if method == "GET" && path == "/health" {
        let summary = ctx.store.health_summary();
        let ok = summary.get("ok").and_then(Value::as_bool).unwrap_or(false);
        return HttpReply::Json(if ok { 200 } else { 503 }, summary);
    }
    if method == "GET" && path == "/.well-known/jwks.json" {
        return HttpReply::Json(200, ctx.store.jwks_json());
    }
    if method == "GET" && path == "/v1/pricing" {
        return match serde_json::to_value(pricing_catalog()) {
            Ok(v) => HttpReply::Json(200, v),
            Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
        };
    }
    if method == "POST" && path == "/v1/quote" {
        let rl = ctx.public_limiter.check(&format!("pub:{}", req.client_ip));
        push_rl_headers(&rl, extra);
        if !rl.allowed {
            return HttpReply::Json(
                429,
                json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
            );
        }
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
            None => {
                return HttpReply::bad_request(format!(
                    "unknown scan operation: {}",
                    body.operation
                ))
            }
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
        if !ctx.public_metrics {
            if let Err(r) = require_admin(req, ctx, "metrics:read", extra) {
                return r;
            }
        }
        return HttpReply::Text(
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            ctx.store.prometheus_metrics(),
        );
    }
    if method == "POST" && path == "/v1/verify-receipt" {
        let rl = ctx.public_limiter.check(&format!("pub:{}", req.client_ip));
        push_rl_headers(&rl, extra);
        if !rl.allowed {
            return HttpReply::Json(
                429,
                json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
            );
        }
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
                "active_kid": ctx.store.active_kid(),
            }),
        );
    }

    // ---- Stripe raw-body HMAC-SHA256 webhook ----
    if method == "POST" && path == "/v1/webhooks/stripe" {
        let rl = ctx.public_limiter.check(&format!("wh:{}", req.client_ip));
        push_rl_headers(&rl, extra);
        if !rl.allowed {
            ctx.store
                .record_rate_limit_alert(&format!("webhook:{}", req.client_ip));
            return HttpReply::Json(
                429,
                json!({ "error": "rate limit exceeded", "code": "rate_limit_exceeded" }),
            );
        }
        let Some(ref secret) = ctx.webhook_secret else {
            return HttpReply::Json(
                503,
                json!({ "error": "webhook secret not configured", "code": "webhook_disabled" }),
            );
        };
        let Some(sig_hdr) = req.headers.get("stripe-signature") else {
            return HttpReply::Json(
                400,
                json!({ "error": "missing Stripe-Signature header", "code": "missing_signature" }),
            );
        };
        if let Err(e) = verify_stripe_signature(
            &req.body,
            sig_hdr,
            secret,
            now_epoch_s(),
            DEFAULT_WEBHOOK_TOLERANCE_S,
        ) {
            return HttpReply::Json(400, json!({ "error": e, "code": "invalid_signature" }));
        }
        let evt: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => return HttpReply::bad_request(format!("malformed webhook JSON: {e}")),
        };
        let Some(event_id) = evt.get("id").and_then(Value::as_str) else {
            return HttpReply::bad_request("webhook missing event id");
        };
        let Some(event_type) = evt.get("type").and_then(Value::as_str) else {
            return HttpReply::bad_request("webhook missing event type");
        };
        let livemode = evt
            .get("livemode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let obj = evt.pointer("/data/object");
        let external_id = obj.and_then(|o| o.get("id")).and_then(Value::as_str);
        let payment_id_meta = obj
            .and_then(|o| o.pointer("/metadata/payment_id"))
            .and_then(Value::as_str);
        let failure_reason = obj
            .and_then(|o| o.pointer("/last_payment_error/message"))
            .and_then(Value::as_str)
            .or_else(|| obj.and_then(|o| o.get("status")).and_then(Value::as_str));
        let audit = AuditContext {
            actor_id: Some("webhook:stripe".to_string()),
            source_ip: Some(req.client_ip.clone()),
            request_id: Some(req.request_id.clone()),
        };
        return match ctx.store.process_stripe_webhook_event(
            event_id,
            event_type,
            livemode,
            ctx.provider.mode() == PaymentMode::Live,
            external_id,
            payment_id_meta,
            failure_reason,
            &audit,
        ) {
            Ok(v) => HttpReply::Json(200, v),
            Err(e) => HttpReply::from_store_err(e),
        };
    }

    // ---- Admin endpoints (RBAC enforced) ----
    if path.starts_with("/v1/admin/") {
        return route_admin(req, ctx, method, path, extra);
    }

    // ---- Tenant-authenticated endpoints ----
    match (method, path) {
        ("POST", "/v1/license/activate") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "seats:activate", extra) {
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
                        "active_kid": ctx.store.active_kid(),
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/seats/upgrade") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "seats:upgrade", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: UpgradeSeatRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.upgrade_seat_binary(
                &tenant_id,
                &body.license_id,
                &body.device_fingerprint,
                &body.new_binary_sha256,
                ctx.require_binary_allowlist,
                &audit,
            ) {
                Ok(seat) => HttpReply::Json(200, json!({ "seat": seat })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/seats/") && p.ends_with("/revoke") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "seats:activate", extra)
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let seat_id = &p["/v1/seats/".len()..p.len() - "/revoke".len()];
            if let Err(r) = validate_id_segment(seat_id, "seat_id") {
                return r;
            }
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let reason = body.get("reason").and_then(Value::as_str);
            let audit = AuditContext::from_principal(&principal);
            match ctx
                .store
                .revoke_seat(seat_id, Some(&tenant_id), reason, &audit)
            {
                Ok(seat) => HttpReply::Json(200, json!({ "seat": seat })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/auth/challenge") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "scan:execute", extra) {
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
            let (tenant_id, api_key, principal) =
                match require_tenant(req, ctx, "scan:execute", extra) {
                    Ok(t) => t,
                    Err(r) => return r,
                };
            let body: AuthorizeScanRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(op) = ScanOperation::from_str(&body.operation) else {
                return HttpReply::bad_request(format!(
                    "unknown scan operation: {}",
                    body.operation
                ));
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.authorize_scan_with_options(
                AuthorizeScanInput {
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
                },
                body.entitlement_id.as_deref(),
                &audit,
            ) {
                Ok(permit) => match serde_json::to_value(permit) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/scan/cancel") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "scan:execute", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: Value = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(permit_id) = body.get("permit_id").and_then(Value::as_str) else {
                return HttpReply::bad_request("permit_id is required");
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.cancel_scan(&tenant_id, permit_id, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/scan/complete") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "scan:execute", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: CompleteScanRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.complete_scan_with_audit(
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
                &audit,
            ) {
                Ok(receipt) => match serde_json::to_value(receipt) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/usage") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "usage:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.usage_for_tenant(&tenant_id) {
                Ok(val) => HttpReply::Json(200, val),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/invoice") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "invoice:read", extra) {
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
        ("GET", "/v1/invoices") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "invoice:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.list_invoices(&tenant_id) {
                Ok(items) => {
                    HttpReply::Json(200, json!({ "count": items.len(), "invoices": items }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/credit-notes") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "invoice:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.list_credit_notes(&tenant_id) {
                Ok(items) => {
                    HttpReply::Json(200, json!({ "count": items.len(), "credit_notes": items }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/reports") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "reports:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let q = parse_query_map(&req.query);
            let offset = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            let include_excerpt = q
                .get("include_excerpt")
                .map(|s| s == "true" || s == "1")
                .unwrap_or(false);
            match ctx
                .store
                .list_reports_paginated(&tenant_id, offset, limit, include_excerpt)
            {
                Ok((total, reports)) => HttpReply::Json(
                    200,
                    json!({
                        "total": total,
                        "count": reports.len(),
                        "offset": offset,
                        "reports": reports,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", p) if p.starts_with("/v1/reports/") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "reports:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let report_id = &p["/v1/reports/".len()..];
            if let Err(r) = validate_id_segment(report_id, "report id") {
                return r;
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
        // ---- Tenant payment routes ----
        ("POST", "/v1/payments/checkout") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "payments:write", extra)
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let scope = format!("checkout:{tenant_id}");
            let idem = match check_idempotency(req, ctx, &scope) {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
            let body: WalletCheckoutBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let topup_limits = Currency::Usd.min_topup_micro()..=Currency::Usd.max_topup_micro();
            if !topup_limits.contains(&body.amount_micro_usd) {
                return HttpReply::bad_request(format!(
                    "amount_micro_usd must be in {}..={}",
                    topup_limits.start(),
                    topup_limits.end()
                ));
            }
            let success_url = body
                .success_url
                .as_deref()
                .unwrap_or("https://anvarea.local/billing/success");
            let cancel_url = body
                .cancel_url
                .as_deref()
                .unwrap_or("https://anvarea.local/billing/cancel");
            if let Err(r) = validate_redirect_url(success_url, "success_url") {
                return r;
            }
            if let Err(r) = validate_redirect_url(cancel_url, "cancel_url") {
                return r;
            }
            let (tenant_tax, tenant_email, tenant_currency) =
                match ctx.store.tenant_billing_config(&tenant_id) {
                    Ok(cfg) => cfg,
                    Err(e) => return HttpReply::from_store_err(e),
                };
            let currency = match resolve_checkout_currency(
                &ctx.billing,
                body.currency.as_deref(),
                body.time_zone.as_deref(),
                tenant_currency,
            ) {
                Ok(c) => c,
                Err(e) => return HttpReply::bad_request(e),
            };
            let idem_key = idem
                .as_ref()
                .map(|(k, _, _)| k.clone())
                .unwrap_or_else(|| req.request_id.clone());
            let audit = AuditContext::from_principal(&principal);
            let reply = match build_payment_checkout(
                ctx,
                &tenant_id,
                PaymentPurpose::WalletTopUp {
                    credit_micro_usd: body.amount_micro_usd,
                },
                currency,
                body.amount_micro_usd,
                &tenant_tax,
                tenant_email,
                "Anvarea Wallet Credit Top-Up",
                success_url,
                cancel_url,
                false,
                &idem_key,
                &audit,
            ) {
                Ok(p) => match serde_json::to_value(p) {
                    Ok(v) => HttpReply::Json(201, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            };
            finish_idempotency(ctx, &scope, idem, reply)
        }
        ("POST", "/v1/payments/scan-checkout") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "payments:write", extra)
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let scope = format!("scan_checkout:{tenant_id}");
            let idem = match check_idempotency(req, ctx, &scope) {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
            let body: ScanCheckoutBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(op) = ScanOperation::from_str(&body.operation) else {
                return HttpReply::bad_request(format!("unknown operation: {}", body.operation));
            };
            let usage = match ctx.store.usage_for_tenant(&tenant_id) {
                Ok(u) => u,
                Err(e) => return HttpReply::from_store_err(e),
            };
            let plan = usage
                .get("plan")
                .and_then(Value::as_str)
                .and_then(PlanTier::from_str)
                .unwrap_or(PlanTier::PayAsYouGo);
            let success_url = body
                .success_url
                .as_deref()
                .unwrap_or("https://anvarea.local/billing/success");
            let cancel_url = body
                .cancel_url
                .as_deref()
                .unwrap_or("https://anvarea.local/billing/cancel");
            if let Err(r) = validate_redirect_url(success_url, "success_url") {
                return r;
            }
            if let Err(r) = validate_redirect_url(cancel_url, "cancel_url") {
                return r;
            }
            let (tenant_tax, tenant_email, tenant_currency) =
                match ctx.store.tenant_billing_config(&tenant_id) {
                    Ok(cfg) => cfg,
                    Err(e) => return HttpReply::from_store_err(e),
                };
            let currency = match resolve_checkout_currency(
                &ctx.billing,
                body.currency.as_deref(),
                body.time_zone.as_deref(),
                tenant_currency,
            ) {
                Ok(c) => c,
                Err(e) => return HttpReply::bad_request(e),
            };
            let cats = body.category_count.unwrap_or(1).max(1);
            let quote = estimate_scan_quote(plan, op, body.max_files, body.max_loc, cats);
            let idem_key = idem
                .as_ref()
                .map(|(k, _, _)| k.clone())
                .unwrap_or_else(|| req.request_id.clone());
            let audit = AuditContext::from_principal(&principal);
            let reply = match build_payment_checkout(
                ctx,
                &tenant_id,
                PaymentPurpose::DirectScanCheckout {
                    operation: op,
                    max_files: body.max_files,
                    max_loc: body.max_loc,
                    category_count: cats,
                    quote_micro_usd: quote.total_micro_usd,
                },
                currency,
                quote.total_micro_usd,
                &tenant_tax,
                tenant_email,
                &format!("Anvarea Direct Scan ({})", op.display_name()),
                success_url,
                cancel_url,
                true,
                &idem_key,
                &audit,
            ) {
                Ok(p) => match serde_json::to_value(p) {
                    Ok(v) => HttpReply::Json(201, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            };
            finish_idempotency(ctx, &scope, idem, reply)
        }
        ("GET", "/v1/payments/history") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "payments:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let q = parse_query_map(&req.query);
            let offset = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            match ctx.store.list_payments(&tenant_id, offset, limit) {
                Ok((total, payments)) => HttpReply::Json(
                    200,
                    json!({ "total": total, "count": payments.len(), "payments": payments }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/payments/entitlements") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "payments:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.list_entitlements(&tenant_id) {
                Ok(items) => {
                    HttpReply::Json(200, json!({ "count": items.len(), "entitlements": items }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/payments/auto-recharge") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "payments:read", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.get_auto_recharge(&tenant_id) {
                Ok(cfg) => match serde_json::to_value(cfg) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("PUT", "/v1/payments/auto-recharge") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "payments:write", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: AutoRechargeConfig = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            match ctx.store.set_auto_recharge(&tenant_id, body) {
                Ok(cfg) => match serde_json::to_value(cfg) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/payments/auto-recharge/trigger") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "payments:write", extra)
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let scope = format!("auto_recharge:{tenant_id}");
            let idem = match check_idempotency(req, ctx, &scope) {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
            let reply = match ctx.store.should_auto_recharge(&tenant_id) {
                Ok(None) => HttpReply::Json(200, json!({ "triggered": false })),
                Ok(Some((amount, pm_id))) => {
                    let payment_id = match random_hex(10) {
                        Ok(h) => format!("pay_{h}"),
                        Err(e) => return HttpReply::Json(500, json!({ "error": e.to_string() })),
                    };
                    let idem_key = idem
                        .as_ref()
                        .map(|(k, _, _)| k.clone())
                        .unwrap_or_else(|| req.request_id.clone());
                    let (tenant_tax, _, _) = match ctx.store.tenant_billing_config(&tenant_id) {
                        Ok(cfg) => cfg,
                        Err(e) => return HttpReply::from_store_err(e),
                    };
                    let tax = match calculate_tax(amount, &tenant_tax) {
                        Ok(t) => t,
                        Err(e) => return HttpReply::bad_request(e),
                    };
                    let total_micro = tax.total_micro;
                    let (minor, _) =
                        match compute_gateway_charge_units(total_micro, Currency::Usd, true) {
                            Ok(v) => v,
                            Err(e) => return HttpReply::bad_request(e),
                        };
                    let resp = match ctx.provider.create_payment_intent(
                        &CheckoutRequest {
                            payment_id: payment_id.clone(),
                            tenant_id: tenant_id.clone(),
                            currency: Currency::Usd,
                            amount_micro: total_micro,
                            gateway_minor_units: minor,
                            description: "Anvarea Auto-Recharge".to_string(),
                            success_url: String::new(),
                            cancel_url: String::new(),
                            customer_email: None,
                            payment_method_id: Some(pm_id),
                        },
                        &idem_key,
                    ) {
                        Ok(r) => r,
                        Err(e) => return HttpReply::Json(502, json!({ "error": e })),
                    };
                    let now = now_epoch_s();
                    let rec = PaymentRecord {
                        payment_id,
                        tenant_id: tenant_id.clone(),
                        provider: ctx.provider.name().to_string(),
                        mode: ctx.provider.mode(),
                        livemode: resp.livemode,
                        external_id: resp.external_id,
                        checkout_url: None,
                        client_secret: resp.client_secret,
                        purpose: PaymentPurpose::AutoRecharge {
                            credit_micro_usd: amount,
                        },
                        currency: Currency::Usd,
                        subtotal_micro: amount,
                        tax,
                        total_micro,
                        gateway_minor_units: minor,
                        refunded_micro: 0,
                        pending_refund_micro: 0,
                        status: resp.initial_status,
                        idempotency_key: Some(idem_key),
                        entitlement_id: None,
                        invoice_number: None,
                        failure_reason: None,
                        created_at: now,
                        updated_at: now,
                        settled_at: if resp.initial_status == PaymentStatus::Settled {
                            Some(now)
                        } else {
                            None
                        },
                    };
                    let audit = AuditContext::from_principal(&principal);
                    match ctx.store.record_payment(rec, &audit) {
                        Ok(p) => HttpReply::Json(201, json!({ "triggered": true, "payment": p })),
                        Err(e) => HttpReply::from_store_err(e),
                    }
                }
                Err(e) => HttpReply::from_store_err(e),
            };
            finish_idempotency(ctx, &scope, idem, reply)
        }
        ("POST", "/v1/payments/refund") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "payments:write", extra)
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let scope = format!("refund:{tenant_id}");
            let idem = match check_idempotency(req, ctx, &scope) {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
            let body: RefundBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            // Atomically reserve refund amount BEFORE calling external payment provider (fixes TOCTOU double-refund).
            let (payment, amount) = match ctx.store.reserve_refund(
                &body.payment_id,
                body.amount_micro,
                Some(&tenant_id),
                true,
            ) {
                Ok(v) => v,
                Err(e) => return HttpReply::from_store_err(e),
            };
            let minor = match payment.refund_gateway_units(amount) {
                Ok(v) => v,
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    return HttpReply::bad_request(e);
                }
            };
            let reason = body.reason.as_deref().unwrap_or("requested_by_customer");
            let idem_key = idem
                .as_ref()
                .map(|(k, _, _)| k.clone())
                .unwrap_or_else(|| req.request_id.clone());
            let ext_ref = match ctx.provider.create_refund(
                &RefundRequest {
                    payment_external_id: payment.external_id.clone(),
                    currency: payment.currency,
                    gateway_minor_units: minor,
                    reason: reason.to_string(),
                },
                &idem_key,
            ) {
                Ok(r) => r,
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    return HttpReply::Json(502, json!({ "error": e }));
                }
            };
            let audit = AuditContext::from_principal(&principal);
            let reply = match ctx.store.record_refund_with_reservation(
                &body.payment_id,
                amount,
                minor,
                &ext_ref.external_refund_id,
                reason,
                Some(&tenant_id),
                true,
                true,
                &audit,
            ) {
                Ok((refund, cn)) => {
                    HttpReply::Json(200, json!({ "refund": refund, "credit_note": cn }))
                }
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    HttpReply::from_store_err(e)
                }
            };
            finish_idempotency(ctx, &scope, idem, reply)
        }
        // ---- Tenant self-service API keys ----
        ("POST", "/v1/api-keys") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "keys:manage", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let body: CreateApiKeyBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let role = match body.role.as_deref() {
                Some(r) => match Role::from_str(r) {
                    Some(role) => role,
                    None => return HttpReply::bad_request(format!("unknown role: {r}")),
                },
                None => Role::Scanner,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.create_api_key_as_principal(
                &principal,
                Some(&tenant_id),
                role,
                body.scopes,
                &body.label,
                body.ttl_s,
                &audit,
            ) {
                Ok((rec, raw)) => HttpReply::Json(
                    201,
                    json!({
                        "key_id": rec.key_id,
                        "api_key": raw,
                        "prefix": rec.prefix,
                        "role": rec.role,
                        "scopes": rec.scopes,
                        "expires_at": rec.expires_at,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/api-keys") => {
            let (tenant_id, _, _) = match require_tenant(req, ctx, "keys:manage", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            match ctx.store.list_api_keys(Some(&tenant_id)) {
                Ok(keys) => HttpReply::Json(200, json!({ "count": keys.len(), "api_keys": keys })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/api-keys/") => {
            let (tenant_id, _, principal) = match require_tenant(req, ctx, "keys:manage", extra) {
                Ok(t) => t,
                Err(r) => return r,
            };
            let key_id = &p["/v1/api-keys/".len()..];
            if let Err(r) = validate_id_segment(key_id, "key_id") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.revoke_api_key(key_id, Some(&tenant_id), &audit) {
                Ok(()) => HttpReply::Json(200, json!({ "revoked": true, "key_id": key_id })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        _ => HttpReply::Json(
            404,
            json!({ "error": "endpoint not found", "code": "not_found" }),
        ),
    }
}

fn route_admin(
    req: &HttpRequest,
    ctx: &ServerContext,
    method: &str,
    path: &str,
    extra: &mut Vec<(String, String)>,
) -> HttpReply {
    match (method, path) {
        ("POST", "/v1/admin/tenants") => {
            let principal = match require_admin(req, ctx, "tenants:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let idem = match check_idempotency(req, ctx, "admin:create_tenant") {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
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
            let credits =
                match parse_credits_value(body.credits_micro_usd, body.credits_usd.as_ref()) {
                    Ok(Some(c)) => c,
                    Ok(None) => 0,
                    Err(e) => return HttpReply::bad_request(e),
                };
            let max_seats = body.max_seats.unwrap_or(1);
            let audit = AuditContext::from_principal(&principal);
            let reply = match ctx.store.create_tenant_with_audit(
                &body.name,
                plan,
                credits,
                max_seats,
                body.included_scans,
                body.license_ttl_s,
                &audit,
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
                        "active_kid": ctx.store.active_kid(),
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            };
            finish_idempotency(ctx, "admin:create_tenant", idem, reply)
        }
        ("GET", "/v1/admin/tenants") => {
            if let Err(r) = require_admin(req, ctx, "tenants:read", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            let offset = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            let active_filter = q.get("active").and_then(|s| match s.as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            });
            match ctx.store.list_tenants(offset, limit, active_filter) {
                Ok((total, tenants)) => HttpReply::Json(
                    200,
                    json!({ "total": total, "count": tenants.len(), "tenants": tenants }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", p) if p.starts_with("/v1/admin/tenants/") => {
            if let Err(r) = require_admin(req, ctx, "tenants:read", extra) {
                return r;
            }
            let tid = &p["/v1/admin/tenants/".len()..];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            match ctx.store.get_tenant_summary(tid) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("PATCH", p) if p.starts_with("/v1/admin/tenants/") => {
            if let Err(r) = require_admin(req, ctx, "tenants:write", extra) {
                return r;
            }
            let tid = &p["/v1/admin/tenants/".len()..];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let body: PatchTenantBillingBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let cur = match body.currency.as_deref() {
                Some(c) => match Currency::from_str(c) {
                    Some(v) => Some(v),
                    None => return HttpReply::bad_request(format!("unsupported currency: {c}")),
                },
                None => None,
            };
            match ctx.store.update_tenant_billing_profile(
                tid,
                cur,
                body.tax_config,
                body.billing_address,
            ) {
                Ok(t) => HttpReply::Json(
                    200,
                    json!({ "tenant_id": t.tenant_id, "currency": t.currency }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/tenants/") && p.ends_with("/suspend") => {
            let principal = match require_admin(req, ctx, "tenants:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let tid = &p["/v1/admin/tenants/".len()..p.len() - "/suspend".len()];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let reason = body.get("reason").and_then(Value::as_str);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.suspend_tenant(tid, reason, &audit) {
                Ok(t) => {
                    HttpReply::Json(200, json!({ "tenant_id": t.tenant_id, "active": t.active }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/tenants/") && p.ends_with("/resume") => {
            let principal = match require_admin(req, ctx, "tenants:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let tid = &p["/v1/admin/tenants/".len()..p.len() - "/resume".len()];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.resume_tenant(tid, &audit) {
                Ok(t) => {
                    HttpReply::Json(200, json!({ "tenant_id": t.tenant_id, "active": t.active }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/tenants/") && p.ends_with("/plan") => {
            let principal = match require_admin(req, ctx, "tenants:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let tid = &p["/v1/admin/tenants/".len()..p.len() - "/plan".len()];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let body: UpdatePlanBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(plan) = PlanTier::from_str(&body.plan) else {
                return HttpReply::bad_request(format!("unknown plan tier: {}", body.plan));
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.update_tenant_plan(
                tid,
                plan,
                body.max_seats,
                body.included_scans,
                &audit,
            ) {
                Ok(t) => HttpReply::Json(
                    200,
                    json!({
                        "tenant_id": t.tenant_id,
                        "plan": t.plan,
                        "max_seats": t.max_seats,
                        "included_scans_remaining": t.included_scans_remaining,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/tenants/") && p.ends_with("/billing-rollover") => {
            let principal = match require_admin(req, ctx, "billing:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let tid = &p["/v1/admin/tenants/".len()..p.len() - "/billing-rollover".len()];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.rollover_billing_period(tid, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/tenants/") => {
            let principal = match require_admin(req, ctx, "tenant:delete_hard", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let tid = &p["/v1/admin/tenants/".len()..];
            if let Err(r) = validate_id_segment(tid, "tenant_id") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.delete_tenant_gdpr(tid, &audit) {
                Ok(()) => HttpReply::Json(200, json!({ "deleted": true, "tenant_id": tid })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/credits") => {
            let principal = match require_admin(req, ctx, "credits:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let idem = match check_idempotency(req, ctx, "admin:credits") {
                Ok(Some((_, _, Some(hit)))) => return hit,
                Ok(v) => v,
                Err(r) => return r,
            };
            let body: AddCreditsRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let delta = if let Some(d) = body.delta_micro_usd {
                d
            } else {
                let micro_opt = body.amount_micro_usd.or(body.credits_micro_usd);
                let amount = match parse_credits_value(micro_opt, body.credits_usd.as_ref()) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        return HttpReply::bad_request(
                            "amount_micro_usd, delta_micro_usd, or credits_usd is required",
                        )
                    }
                    Err(e) => return HttpReply::bad_request(e),
                };
                match i64::try_from(amount) {
                    Ok(v) => v,
                    Err(_) => return HttpReply::bad_request("amount exceeds maximum i64 value"),
                }
            };
            let audit = AuditContext::from_principal(&principal);
            let reply = match ctx.store.adjust_credits(
                &body.tenant_id,
                delta,
                body.description.as_deref(),
                true,
                &audit,
            ) {
                Ok(t) => HttpReply::Json(
                    200,
                    json!({
                        "tenant_id": t.tenant_id,
                        "credits_micro_usd": t.credits_micro_usd,
                        "credits_display": format_micro_usd(t.credits_micro_usd),
                        "reserved_micro_usd": t.reserved_micro_usd,
                        "outstanding_overage_micro_usd": t.outstanding_overage_micro_usd,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            };
            finish_idempotency(ctx, "admin:credits", idem, reply)
        }
        ("POST", "/v1/admin/licenses/revoke") => {
            let principal = match require_admin(req, ctx, "licenses:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: RevokeLicenseRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.revoke_license_with_audit(
                &body.license_id,
                body.reason.as_deref(),
                &audit,
            ) {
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
        ("POST", "/v1/admin/licenses/renew") => {
            let principal = match require_admin(req, ctx, "licenses:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: RenewLicenseRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx
                .store
                .renew_license(&body.license_id, body.extend_s, &audit)
            {
                Ok(lic) => match serde_json::to_value(lic) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/seats") => {
            if let Err(r) = require_admin(req, ctx, "seats:read", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            match ctx.store.list_seats(q.get("tenant_id").map(String::as_str)) {
                Ok(seats) => HttpReply::Json(200, json!({ "count": seats.len(), "seats": seats })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/seats/") && p.ends_with("/revoke") => {
            let principal = match require_admin(req, ctx, "seats:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let seat_id = &p["/v1/admin/seats/".len()..p.len() - "/revoke".len()];
            if let Err(r) = validate_id_segment(seat_id, "seat_id") {
                return r;
            }
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let reason = body.get("reason").and_then(Value::as_str);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.revoke_seat(seat_id, None, reason, &audit) {
                Ok(seat) => HttpReply::Json(200, json!({ "seat": seat })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/allowlist") => {
            if let Err(r) = require_admin(req, ctx, "allowlist:read", extra) {
                return r;
            }
            match ctx.store.list_allowlist() {
                Ok(entries) => {
                    HttpReply::Json(200, json!({ "count": entries.len(), "entries": entries }))
                }
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/allowlist") => {
            let principal = match require_admin(req, ctx, "allowlist:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: AllowlistRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.add_allowlist_with_meta(
                &body.sha256,
                AllowlistMeta {
                    label: body.label,
                    expires_at: body.expires_at,
                    platform: body.platform,
                    arch: body.arch,
                    version: body.version,
                },
                &audit,
            ) {
                Ok(entry) => match serde_json::to_value(entry) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/allowlist/") => {
            let principal = match require_admin(req, ctx, "allowlist:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let sha = &p["/v1/admin/allowlist/".len()..];
            if let Err(r) = validate_id_segment(sha, "sha256") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.remove_allowlist(sha, &audit) {
                Ok(()) => HttpReply::Json(200, json!({ "removed": true, "sha256": sha })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/ledger") => {
            if let Err(r) = require_admin(req, ctx, "ledger:read", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            let offset = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500);
            match ctx.store.list_ledger_paginated(
                offset,
                limit,
                q.get("tenant_id").map(String::as_str),
            ) {
                Ok((integrity_ok, entry_count, broken_at, entries)) => HttpReply::Json(
                    200,
                    json!({
                        "integrity_ok": integrity_ok,
                        "entry_count": entry_count,
                        "offset": offset,
                        "broken_at": broken_at,
                        "entries": entries,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/audit-export") => {
            if let Err(r) = require_admin(req, ctx, "audit:read", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            let from_ts = q.get("from").and_then(|s| s.parse().ok());
            let to_ts = q.get("to").and_then(|s| s.parse().ok());
            match ctx.store.export_audit_ndjson(
                q.get("tenant_id").map(String::as_str),
                from_ts,
                to_ts,
            ) {
                Ok(ndjson) => HttpReply::Text(200, "application/x-ndjson; charset=utf-8", ndjson),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/alerts") => {
            if let Err(r) = require_admin(req, ctx, "alerts:read", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            let offset = q.get("offset").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500);
            match ctx.store.list_alerts_filtered(
                offset,
                limit,
                q.get("severity").map(String::as_str),
                q.get("category").map(String::as_str),
                q.get("tenant_id").map(String::as_str),
            ) {
                Ok((total, alerts)) => HttpReply::Json(
                    200,
                    json!({
                        "total": total,
                        "count": alerts.len(),
                        "alerts": alerts,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/keys/rotate") => {
            let principal = match require_admin(req, ctx, "keys:rotate_signing", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let grace_s = body
                .get("grace_s")
                .and_then(Value::as_u64)
                .unwrap_or(86_400);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.rotate_signing_key(grace_s, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/admin-key/rotate") => {
            let principal = match require_admin(req, ctx, "keys:rotate_admin", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let new_key = body
                .get("new_admin_key")
                .and_then(Value::as_str)
                .map(str::to_string);
            let grace_s = body.get("grace_s").and_then(Value::as_u64).unwrap_or(3600);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.rotate_admin_key(new_key, grace_s, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/api-keys") => {
            let principal = match require_admin(req, ctx, "keys:manage", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: CreateApiKeyBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let role = match body.role.as_deref() {
                Some(r) => match Role::from_str(r) {
                    Some(v) => v,
                    None => return HttpReply::bad_request(format!("unknown role: {r}")),
                },
                None => Role::Auditor,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.create_api_key(
                body.tenant_id.as_deref(),
                role,
                body.scopes,
                &body.label,
                body.ttl_s,
                &audit,
            ) {
                Ok((rec, raw)) => HttpReply::Json(
                    201,
                    json!({
                        "key_id": rec.key_id,
                        "api_key": raw,
                        "prefix": rec.prefix,
                        "tenant_id": rec.tenant_id,
                        "role": rec.role,
                        "scopes": rec.scopes,
                        "expires_at": rec.expires_at,
                    }),
                ),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("GET", "/v1/admin/api-keys") => {
            if let Err(r) = require_admin(req, ctx, "keys:manage", extra) {
                return r;
            }
            let q = parse_query_map(&req.query);
            match ctx
                .store
                .list_api_keys(q.get("tenant_id").map(String::as_str))
            {
                Ok(keys) => HttpReply::Json(200, json!({ "count": keys.len(), "api_keys": keys })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/api-keys/") => {
            let principal = match require_admin(req, ctx, "keys:manage", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let key_id = &p["/v1/admin/api-keys/".len()..];
            if let Err(r) = validate_id_segment(key_id, "key_id") {
                return r;
            }
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.revoke_api_key(key_id, None, &audit) {
                Ok(()) => HttpReply::Json(200, json!({ "revoked": true, "key_id": key_id })),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/payments/dispute") => {
            let principal = match require_admin(req, ctx, "payments:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: DisputeBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.record_dispute(
                &body.payment_id,
                body.reason.as_deref(),
                body.resolve_won,
                &audit,
            ) {
                Ok(p) => match serde_json::to_value(p) {
                    Ok(v) => HttpReply::Json(200, v),
                    Err(e) => HttpReply::Json(500, json!({ "error": e.to_string() })),
                },
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/payments/refund") => {
            let principal = match require_admin(req, ctx, "payments:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: RefundBody = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let (payment, amount) =
                match ctx
                    .store
                    .reserve_refund(&body.payment_id, body.amount_micro, None, false)
                {
                    Ok(v) => v,
                    Err(e) => return HttpReply::from_store_err(e),
                };
            let minor = match payment.refund_gateway_units(amount) {
                Ok(v) => v,
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    return HttpReply::bad_request(e);
                }
            };
            let reason = body.reason.as_deref().unwrap_or("admin_refund");
            let ext = match ctx.provider.create_refund(
                &RefundRequest {
                    payment_external_id: payment.external_id.clone(),
                    currency: payment.currency,
                    gateway_minor_units: minor,
                    reason: reason.to_string(),
                },
                &req.request_id,
            ) {
                Ok(r) => r,
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    return HttpReply::Json(502, json!({ "error": e }));
                }
            };
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.record_refund_with_reservation(
                &body.payment_id,
                amount,
                minor,
                &ext.external_refund_id,
                reason,
                None,
                true,
                false,
                &audit,
            ) {
                Ok((refund, cn)) => {
                    HttpReply::Json(200, json!({ "refund": refund, "credit_note": cn }))
                }
                Err(e) => {
                    if let Err(re) = ctx
                        .store
                        .release_refund_reservation(&body.payment_id, amount)
                    {
                        eprintln!("WARN: release_refund_reservation failed: {}", re.message);
                    }
                    HttpReply::from_store_err(e)
                }
            }
        }
        ("POST", "/v1/admin/backup") => {
            let principal = match require_admin(req, ctx, "backup:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: Value = serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
            let label = body.get("label").and_then(Value::as_str);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.backup_snapshot(label, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        ("POST", "/v1/admin/restore") => {
            let principal = match require_admin(req, ctx, "backup:write", extra) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let body: Value = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(r) => return r,
            };
            let Some(file_name) = body.get("file_name").and_then(Value::as_str) else {
                return HttpReply::bad_request("file_name is required");
            };
            let verify_only = body
                .get("verify_only")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let audit = AuditContext::from_principal(&principal);
            match ctx.store.restore_backup(file_name, verify_only, &audit) {
                Ok(v) => HttpReply::Json(200, v),
                Err(e) => HttpReply::from_store_err(e),
            }
        }
        _ => HttpReply::Json(404, json!({ "error": "admin endpoint not found" })),
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &[(String, String)],
) -> io::Result<()> {
    let reason = status_reason(status);
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nReferrer-Policy: no-referrer\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    header.push_str("Connection: close\r\n\r\n");
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}
