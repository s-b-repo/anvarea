use crate::anti_re::{
    collect_telemetry, derive_watermark_id, enforce_anti_re, now_epoch_s, AntiReTelemetry,
    ClockGuard,
};
use crate::crypto::{
    chacha20_poly1305_decrypt_secret, ed25519_verify, hex_decode, random_hex, SecretBytes,
};
use crate::enterprise::pricing::{Currency, PlanTier, PricingCatalog, ScanOperation, ScanQuote};
use crate::enterprise::store::{
    challenge_signing_bytes, derive_session_wrap_key, license_signing_bytes, permit_signing_bytes,
    receipt_signing_bytes, session_wrap_aad,
};
pub use crate::enterprise::store::{
    LicenseRecord, SignedChallenge, SignedScanPermit, SignedScanReceipt,
};
use crate::enterprise::timezone::local_time_zone;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CLOCK_SKEW_S: u64 = 300;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_url: String,
    pub server_public_key_hex: String,
    pub api_key: String,
    pub license_id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub strict_anti_re: bool,
    #[serde(default)]
    pub clock_state_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedKey {
    #[serde(default)]
    pub kid: Option<String>,
    pub public_key_hex: String,
    #[serde(default)]
    pub not_after: Option<u64>,
}

/// Extended client configuration supporting multi-key rotation, offline grace windows,
/// and custom TLS CA bundles while keeping `ClientConfig` wire- and struct-compatible.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendedClientConfig {
    #[serde(flatten)]
    pub base: ClientConfig,
    #[serde(default)]
    pub pinned_keys: Vec<PinnedKey>,
    #[serde(default)]
    pub offline_grace_s: u64,
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
}

impl ExtendedClientConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        if let Some(warn) = check_config_permissions(path) {
            eprintln!("WARN: {warn}");
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read client config {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid client config {}: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize extended client config: {e}"))?;
        write_secure_file_atomic(path, &encoded)
    }

    pub fn all_pinned_keys(&self) -> Vec<PinnedKey> {
        let mut keys = self.pinned_keys.clone();
        if !self.base.server_public_key_hex.trim().is_empty()
            && !keys.iter().any(|k| {
                k.public_key_hex
                    .eq_ignore_ascii_case(self.base.server_public_key_hex.trim())
            })
        {
            keys.push(PinnedKey {
                kid: None,
                public_key_hex: self.base.server_public_key_hex.clone(),
                not_after: None,
            });
        }
        keys
    }
}

/// Checks whether a sensitive client config file has overly permissive Unix permissions.
pub fn check_config_permissions(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Some(format!(
                    "config file {} has overly permissive mode {mode:04o}; expected 0600",
                    path.display()
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    None
}

fn write_secure_file_atomic(path: &Path, encoded: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to overwrite symlink {}", path.display()));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(parent)
                .map_err(|e| format!("failed to create config dir {}: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("failed to chmod 0700 {}: {e}", parent.display()))?;
            }
        }
    }
    let rand_suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("client.json");
    let parent_dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp_path = parent_dir.join(format!(".{file_name}.{rand_suffix}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp config file: {e}"))?;
    if let Err(e) = f.write_all(encoded).and_then(|_| f.sync_all()) {
        let rm_note = fs::remove_file(&tmp_path)
            .err()
            .map(|re| format!("; cleanup failed: {re}"))
            .unwrap_or_default();
        return Err(format!("failed to write temp config file: {e}{rm_note}"));
    }
    drop(f);
    #[cfg(unix)]
    {
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 temp config file: {e}"))?;
    }
    let mut last_err = None;
    for attempt in 0..5 {
        match fs::rename(&tmp_path, path) {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    thread::sleep(Duration::from_millis(15 * (attempt + 1)));
                }
            }
        }
    }
    if let Some(e) = last_err {
        let rm_note = fs::remove_file(&tmp_path)
            .err()
            .map(|re| format!("; cleanup failed: {re}"))
            .unwrap_or_default();
        return Err(format!(
            "failed to save client config atomically: {e}{rm_note}"
        ));
    }
    #[cfg(unix)]
    {
        if let Ok(dir_f) = fs::File::open(parent_dir) {
            dir_f
                .sync_all()
                .map_err(|e| format!("failed to fsync config dir: {e}"))?;
        }
    }
    Ok(())
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        if let Some(warn) = check_config_permissions(path) {
            eprintln!("WARN: {warn}");
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read client config {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid client config {}: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize client config: {e}"))?;
        write_secure_file_atomic(path, &encoded)
    }
}

pub struct VerifiedScanSession {
    pub permit: SignedScanPermit,
    pub session_key: Option<SecretBytes>,
    pub telemetry: AntiReTelemetry,
    pub watermark_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCompletionPayload {
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub actual_files: usize,
    pub actual_loc: usize,
    pub duration_ms: u64,
    pub report_sha256: String,
    pub report_format: String,
    pub report_excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UrlScheme {
    Http,
    Https,
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: UrlScheme,
    host_header: String,
    connect_host: String,
    port: u16,
    base_path: String,
}

fn has_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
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

fn parse_server_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if has_ctl_or_space(trimmed) {
        return Err("server_url contains invalid control characters or whitespace".to_string());
    }
    let (scheme, default_port, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (UrlScheme::Http, 80u16, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (UrlScheme::Https, 443u16, r)
    } else {
        return Err(format!(
            "unsupported server_url scheme (expected http:// or https://): {trimmed}"
        ));
    };

    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err("server_url missing host".to_string());
    }
    if authority.contains('@') {
        return Err("userinfo in server_url is not allowed".to_string());
    }
    if authority.contains('?') || authority.contains('#') {
        return Err("query/fragment in server_url authority is not allowed".to_string());
    }
    if path_part.contains('?') || path_part.contains('#') {
        return Err("server_url must not include query string or fragment".to_string());
    }

    let (connect_host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[')
    {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err("invalid IPv6 host in server_url".to_string());
        };
        if ipv6.is_empty() {
            return Err("empty IPv6 host in server_url".to_string());
        }
        if tail.is_empty() {
            (ipv6.to_string(), default_port, format!("[{ipv6}]"))
        } else if let Some(p_str) = tail.strip_prefix(':') {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port in server_url".to_string());
            }
            let port: u16 = p_str
                .parse()
                .map_err(|_| "invalid port in server_url".to_string())?;
            (ipv6.to_string(), port, format!("[{ipv6}]:{port}"))
        } else {
            return Err("invalid authority in server_url".to_string());
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err("empty host in server_url".to_string());
        }
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port in server_url".to_string());
        }
        let port: u16 = p_str
            .parse()
            .map_err(|_| "invalid port in server_url".to_string())?;
        (h.to_string(), port, format!("{h}:{port}"))
    } else {
        (authority.to_string(), default_port, authority.to_string())
    };

    let base_path = path_part.trim_end_matches('/').to_string();
    Ok(ParsedUrl {
        scheme,
        host_header,
        connect_host,
        port,
        base_path,
    })
}

fn find_system_curl() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let p = PathBuf::from(sysroot).join("System32").join("curl.exe");
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!(
            "system curl.exe not found at {} (required for native HTTPS transport)",
            p.display()
        ));
    }
    #[cfg(unix)]
    {
        for candidate in [
            "/usr/bin/curl",
            "/usr/local/bin/curl",
            "/opt/homebrew/bin/curl",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                return Ok(p);
            }
        }
        Err("system curl not found in /usr/bin, /usr/local/bin, or /opt/homebrew/bin".to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("HTTPS transport requires Unix or Windows system curl".to_string())
    }
}

pub(crate) fn escape_curl_config_value(val: &str) -> Result<String, String> {
    if val.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("curl config value contains forbidden control character".to_string());
    }
    let mut out = String::with_capacity(val.len() + 4);
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.0.exists() {
            if let Err(e) = fs::remove_file(&self.0) {
                eprintln!("WARN: failed to remove temp file {}: {e}", self.0.display());
            }
        }
    }
}

fn create_private_temp_file(prefix: &str, bytes: &[u8]) -> Result<TempFileGuard, String> {
    let suffix = random_hex(10).map_err(|e| format!("rng error: {e}"))?;
    let path = std::env::temp_dir().join(format!("{prefix}-{suffix}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&path)
        .map_err(|e| format!("failed to create private temp file: {e}"))?;
    if !bytes.is_empty() {
        f.write_all(bytes)
            .map_err(|e| format!("failed writing private temp file: {e}"))?;
    }
    f.flush()
        .map_err(|e| format!("failed flushing private temp file: {e}"))?;
    Ok(TempFileGuard(path))
}

fn parse_last_http_status(header_bytes: &[u8]) -> Result<u16, String> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut status: Option<u16> = None;
    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("HTTP/") {
            let mut parts = trimmed.split(' ');
            let _ver = parts.next();
            if let Some(code_str) = parts.next() {
                if code_str.len() == 3 && code_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(code) = code_str.parse::<u16>() {
                        status = Some(code);
                    }
                }
            }
        }
    }
    status.ok_or_else(|| "missing HTTP status line in HTTPS response".to_string())
}

fn https_request_via_curl(
    parsed: &ParsedUrl,
    method: &str,
    full_path: &str,
    headers: &[(&str, &str)],
    body_bytes: Option<&[u8]>,
    content_type: Option<&str>,
    ca_cert_path: Option<&Path>,
) -> Result<(u16, Vec<u8>), String> {
    let curl_path = find_system_curl()?;
    let full_url = format!("https://{}{}", parsed.host_header, full_path);
    if has_ctl_or_space(&full_url) {
        return Err("target HTTPS URL contains invalid characters".to_string());
    }

    let hdr_guard = create_private_temp_file("anvarea-hdr", &[])?;
    let body_guard = match body_bytes {
        Some(b) if !b.is_empty() => Some(create_private_temp_file("anvarea-body", b)?),
        _ => None,
    };

    // Pass URL, method, headers, and body reference strictly over stdin (--config -)
    // so credentials never appear in argv / `ps`.
    let mut cfg = String::new();
    cfg.push_str(&format!(
        "url = \"{}\"\n",
        escape_curl_config_value(&full_url)?
    ));
    cfg.push_str(&format!(
        "request = \"{}\"\n",
        escape_curl_config_value(method)?
    ));
    cfg.push_str(&format!(
        "header = \"User-Agent: anvarea-enterprise-client/{}\"\n",
        escape_curl_config_value(env!("CARGO_PKG_VERSION"))?
    ));
    cfg.push_str("header = \"Accept: application/json\"\n");
    if let Some(ct) = content_type {
        cfg.push_str(&format!(
            "header = \"Content-Type: {}\"\n",
            escape_curl_config_value(ct)?
        ));
    }
    for (k, v) in headers {
        if k.is_empty() || !k.bytes().all(is_http_tchar) || has_ctl_or_space(v) {
            // Allow spaces in header values (e.g. Bearer <tok>) while blocking CTLs.
            if k.is_empty()
                || !k.bytes().all(is_http_tchar)
                || v.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
            {
                return Err(format!("invalid HTTP header {k}"));
            }
        }
        cfg.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_config_value(k)?,
            escape_curl_config_value(v)?
        ));
    }
    cfg.push_str(&format!(
        "dump-header = \"{}\"\n",
        escape_curl_config_value(&hdr_guard.0.to_string_lossy())?
    ));
    if let Some(ca) = ca_cert_path {
        cfg.push_str(&format!(
            "cacert = \"{}\"\n",
            escape_curl_config_value(&ca.to_string_lossy())?
        ));
    }
    if let Some(ref bg) = body_guard {
        cfg.push_str(&format!(
            "data-binary = \"@{}\"\n",
            escape_curl_config_value(&bg.0.to_string_lossy())?
        ));
    }

    let mut child = Command::new(curl_path)
        .args([
            "--silent",
            "--show-error",
            "--globoff",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-redirs",
            "0",
            "--connect-timeout",
            "5",
            "--max-time",
            "30",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch system curl for HTTPS: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|e| format!("failed writing curl stdin config: {e}"))?;
    }
    let mut resp_body = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut resp_body)
            .map_err(|e| format!("failed reading HTTPS response: {e}"))?;
    }
    let mut stderr_buf = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        stderr
            .take(4096)
            .read_to_end(&mut stderr_buf)
            .map_err(|e| format!("failed reading curl stderr: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for curl: {e}"))?;
    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr_buf);
        return Err(format!(
            "HTTPS request failed ({status}): {}",
            err_text.trim()
        ));
    }
    if resp_body.len() > MAX_RESPONSE_BYTES {
        return Err("HTTPS response exceeds maximum allowed size".to_string());
    }
    let hdr_bytes = fs::read(&hdr_guard.0)
        .map_err(|e| format!("failed reading HTTPS response headers: {e}"))?;
    let http_status = parse_last_http_status(&hdr_bytes)?;
    Ok((http_status, resp_body))
}

fn read_line_limited<R: BufRead>(reader: &mut R, max_len: usize) -> Result<Option<String>, String> {
    let mut buf = Vec::with_capacity(128);
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| format!("HTTP read error: {e}"))?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_len {
                return Err("HTTP response header line exceeds limit".to_string());
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        } else {
            let len = avail.len();
            if buf.len() + len > max_len {
                return Err("HTTP response header line exceeds limit".to_string());
            }
            buf.extend_from_slice(avail);
            reader.consume(len);
        }
    }
    if buf.ends_with(b"\n") && !buf.ends_with(b"\r\n") {
        return Err("invalid bare LF in HTTP response header".to_string());
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "invalid UTF-8 in HTTP response header".to_string())
}

fn read_chunked_response<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line = read_line_limited(reader, 128)?
            .ok_or_else(|| "unexpected EOF reading chunk size".to_string())?;
        let token = line
            .trim_end_matches("\r\n")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid chunk size: {token}"));
        }
        let size =
            usize::from_str_radix(token, 16).map_err(|_| format!("invalid chunk size: {token}"))?;
        if size == 0 {
            let mut terminated = false;
            for _ in 0..32 {
                match read_line_limited(reader, 16 * 1024)? {
                    Some(l) if l == "\r\n" => {
                        terminated = true;
                        break;
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
            if !terminated {
                return Err("unterminated chunked trailer section".to_string());
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("failed to read chunk data: {e}"))?;
        out.extend_from_slice(&chunk);
        match read_line_limited(reader, 8)?.as_deref() {
            Some("\r\n") => {}
            _ => return Err("missing chunk CRLF terminator".to_string()),
        }
    }
}

pub(crate) fn http_request_with_headers(
    server_url: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body_bytes: Option<&[u8]>,
    content_type: Option<&str>,
    ca_cert_path: Option<&Path>,
) -> Result<(u16, Vec<u8>), String> {
    if method.is_empty() || !method.bytes().all(is_http_tchar) || has_ctl_or_space(path) {
        return Err("invalid HTTP method or path".to_string());
    }
    let parsed = parse_server_url(server_url)?;
    let full_path = if path.starts_with('/') {
        format!("{}{}", parsed.base_path, path)
    } else {
        format!("{}/{}", parsed.base_path, path)
    };
    if parsed.scheme == UrlScheme::Https {
        return https_request_via_curl(
            &parsed,
            method,
            &full_path,
            headers,
            body_bytes,
            content_type,
            ca_cert_path,
        );
    }

    let addrs: Vec<_> = (parsed.connect_host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| {
            format!(
                "failed to resolve {}:{} — {e}",
                parsed.connect_host, parsed.port
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "no addresses resolved for {}:{}",
            parsed.connect_host, parsed.port
        ));
    }

    let mut last_err = String::new();
    let mut stream_opt = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    let mut stream =
        stream_opt.ok_or_else(|| format!("failed to connect to {server_url}: {last_err}"))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let body = body_bytes.unwrap_or(&[]);
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: anvarea-enterprise-client/{}\r\nAccept: application/json\r\nConnection: close\r\n",
        parsed.host_header,
        env!("CARGO_PKG_VERSION"),
    );
    for (k, v) in headers {
        if k.is_empty()
            || !k.bytes().all(is_http_tchar)
            || v.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
        {
            return Err(format!("invalid HTTP header {k}"));
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body_bytes.is_some() {
        let ct = content_type.unwrap_or("application/json");
        req.push_str(&format!("Content-Type: {ct}\r\n"));
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|_| {
            if !body.is_empty() {
                stream.write_all(body)
            } else {
                Ok(())
            }
        })
        .and_then(|_| stream.flush())
        .map_err(|e| format!("HTTP request send failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_line_limited(&mut reader, 16 * 1024)?
        .ok_or_else(|| "empty HTTP response from server".to_string())?;
    let trimmed_status = status_line.trim_end_matches("\r\n");
    let mut status_parts = trimmed_status.split(' ');
    let version = status_parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("invalid HTTP version in response: {version}"));
    }
    let code_str = status_parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {trimmed_status}"))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid HTTP status code: {code_str}"));
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {code_str}"))?;

    let mut resp_headers = HashMap::new();
    let mut seen_cl = false;
    let mut seen_te = false;
    for _ in 0..128 {
        let Some(line) = read_line_limited(&mut reader, 16 * 1024)? else {
            break;
        };
        if line == "\r\n" {
            break;
        }
        let body_line = line.trim_end_matches("\r\n");
        let Some((k, v)) = body_line.split_once(':') else {
            return Err("malformed HTTP response header".to_string());
        };
        if k.is_empty() || !k.bytes().all(is_http_tchar) {
            return Err("invalid HTTP response header name".to_string());
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            if seen_cl {
                return Err("duplicate Content-Length header in response".to_string());
            }
            seen_cl = true;
        } else if key == "transfer-encoding" {
            if seen_te {
                return Err("duplicate Transfer-Encoding header in response".to_string());
            }
            seen_te = true;
        }
        resp_headers.insert(key, val);
    }
    if seen_cl && seen_te {
        return Err(
            "ambiguous response with both Content-Length and Transfer-Encoding".to_string(),
        );
    }

    let is_chunked = if let Some(te) = resp_headers.get("transfer-encoding") {
        let tokens: Vec<String> = te
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if tokens != ["chunked"] {
            return Err(format!("unsupported Transfer-Encoding: {te}"));
        }
        true
    } else {
        false
    };

    let resp_body = if is_chunked {
        read_chunked_response(&mut reader, MAX_RESPONSE_BYTES)?
    } else if let Some(cl_raw) = resp_headers.get("content-length") {
        if cl_raw.is_empty() || !cl_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid response content-length".to_string());
        }
        let cl: usize = cl_raw
            .parse()
            .map_err(|_| "invalid response content-length".to_string())?;
        if cl > MAX_RESPONSE_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        let mut buf = vec![0u8; cl];
        if cl > 0 {
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("incomplete HTTP response body: {e}"))?;
        }
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading HTTP response body: {e}"))?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        buf
    };

    Ok((status, resp_body))
}

pub(crate) fn http_request_raw(
    server_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    json_body: Option<&Value>,
) -> Result<(u16, Vec<u8>), String> {
    let mut hdrs: Vec<(&str, String)> = Vec::new();
    if let Some(tok) = bearer_token {
        if has_ctl_or_space(tok) {
            return Err("authorization token contains invalid characters".to_string());
        }
        hdrs.push(("Authorization", format!("Bearer {tok}")));
    }
    let hdr_refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let encoded = match json_body {
        Some(v) => Some(serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {e}"))?),
        None => None,
    };
    http_request_with_headers(
        server_url,
        method,
        path,
        &hdr_refs,
        encoded.as_deref(),
        if encoded.is_some() {
            Some("application/json")
        } else {
            None
        },
        None,
    )
}

fn format_http_error(status: u16, body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        let msg = v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("request failed");
        if let Some(code) = v.get("code").and_then(Value::as_str) {
            return format!("HTTP {status} ({code}): {msg}");
        }
        return format!("HTTP {status}: {msg}");
    }
    let text = String::from_utf8_lossy(body);
    let snippet: String = text.chars().take(200).collect();
    format!("HTTP {status}: {snippet}")
}

fn http_json(
    server_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    json_body: Option<&Value>,
) -> Result<Value, String> {
    let (status, body) = http_request_raw(server_url, method, path, bearer_token, json_body)?;
    if !(200..300).contains(&status) {
        return Err(format_http_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON response from {path}: {e}"))
}

fn http_json_ext(
    server_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    idempotency_key: Option<&str>,
    json_body: Option<&Value>,
    ca_cert_path: Option<&Path>,
) -> Result<Value, String> {
    let mut hdrs: Vec<(&str, String)> = Vec::new();
    if let Some(tok) = bearer_token {
        if has_ctl_or_space(tok) {
            return Err("authorization token contains invalid characters".to_string());
        }
        hdrs.push(("Authorization", format!("Bearer {tok}")));
    }
    if let Some(idem) = idempotency_key {
        if has_ctl_or_space(idem) {
            return Err("idempotency key contains invalid characters".to_string());
        }
        hdrs.push(("Idempotency-Key", idem.to_string()));
    }
    let hdr_refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let encoded = match json_body {
        Some(v) => Some(serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {e}"))?),
        None => None,
    };
    let (status, body) = http_request_with_headers(
        server_url,
        method,
        path,
        &hdr_refs,
        encoded.as_deref(),
        if encoded.is_some() {
            Some("application/json")
        } else {
            None
        },
        ca_cert_path,
    )?;
    if !(200..300).contains(&status) {
        return Err(format_http_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON response from {path}: {e}"))
}

fn parse_pubkey_hex(server_pubkey_hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(server_pubkey_hex.trim())
        .map_err(|e| format!("invalid server public key hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "server public key must be exactly 32 bytes (64 hex chars)".to_string())
}

fn parse_sig_hex(sig_hex: &str) -> Option<[u8; 64]> {
    let bytes = hex_decode(sig_hex.trim()).ok()?;
    bytes.try_into().ok()
}

/// Verifies a signature against any non-expired pinned key in a rotation keyset.
pub fn verify_with_keyset(
    msg: &[u8],
    sig_hex: &str,
    kid_hint: Option<&str>,
    keys: &[PinnedKey],
    now_s: u64,
) -> Result<bool, String> {
    let Some(sig) = parse_sig_hex(sig_hex) else {
        return Ok(false);
    };
    for k in keys {
        if let Some(exp) = k.not_after {
            if now_s > exp {
                continue;
            }
        }
        if let (Some(hint), Some(ref kid)) = (kid_hint, &k.kid) {
            if hint != kid {
                continue;
            }
        }
        let pk = parse_pubkey_hex(&k.public_key_hex)?;
        if ed25519_verify(&pk, msg, &sig) {
            return Ok(true);
        }
    }
    // Fallback if kid hint wasn't matched (e.g., primary key without kid label)
    if kid_hint.is_some() {
        for k in keys {
            if k.kid.is_some() {
                continue;
            }
            if let Some(exp) = k.not_after {
                if now_s > exp {
                    continue;
                }
            }
            let pk = parse_pubkey_hex(&k.public_key_hex)?;
            if ed25519_verify(&pk, msg, &sig) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Verifies an Ed25519-signed `SignedScanReceipt` offline against the pinned server public key.
pub fn verify_scan_receipt(
    receipt: &SignedScanReceipt,
    server_pubkey_hex: &str,
) -> Result<bool, String> {
    let pk = parse_pubkey_hex(server_pubkey_hex)?;
    let Some(sig) = parse_sig_hex(&receipt.server_sig_hex) else {
        return Ok(false);
    };
    Ok(ed25519_verify(&pk, &receipt_signing_bytes(receipt), &sig))
}

/// Verifies an Ed25519-signed `SignedScanReceipt` against a rotated keyset.
pub fn verify_scan_receipt_with_keys(
    receipt: &SignedScanReceipt,
    keys: &[PinnedKey],
    now_s: u64,
) -> Result<bool, String> {
    verify_with_keyset(
        &receipt_signing_bytes(receipt),
        &receipt.server_sig_hex,
        receipt.key_id.as_deref(),
        keys,
        now_s,
    )
}

/// Verifies an Ed25519-signed `LicenseRecord` offline against the pinned server public key,
/// including revocation and expiry checks.
pub fn verify_offline_license(
    license: &LicenseRecord,
    server_pubkey_hex: &str,
    now_s: u64,
) -> Result<bool, String> {
    verify_offline_license_with_grace(license, server_pubkey_hex, now_s, 0)
}

/// Verifies a `LicenseRecord` offline with an optional expiry grace window.
pub fn verify_offline_license_with_grace(
    license: &LicenseRecord,
    server_pubkey_hex: &str,
    now_s: u64,
    grace_s: u64,
) -> Result<bool, String> {
    let pk = parse_pubkey_hex(server_pubkey_hex)?;
    if license.revoked || now_s > license.expires_at.saturating_add(grace_s) {
        return Ok(false);
    }
    let Some(sig) = parse_sig_hex(&license.server_sig_hex) else {
        return Ok(false);
    };
    Ok(ed25519_verify(&pk, &license_signing_bytes(license), &sig))
}

/// How a checkout decides which currency to charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrencyChoice {
    Explicit(Currency),
    /// Let the server suggest one from an IANA time zone, falling back to the tenant's currency.
    FromTimeZone(String),
    TenantDefault,
}

impl CurrencyChoice {
    /// The explicit currency if given, otherwise one based on this machine's time zone.
    pub fn explicit_or_local(currency: Option<Currency>) -> Self {
        match currency {
            Some(c) => Self::Explicit(c),
            None => local_time_zone().map_or(Self::TenantDefault, Self::FromTimeZone),
        }
    }

    fn into_request_fields(self) -> (Option<&'static str>, Option<String>) {
        match self {
            Self::Explicit(c) => (Some(c.code()), None),
            Self::FromTimeZone(tz) => (None, Some(tz)),
            Self::TenantDefault => (None, None),
        }
    }
}

impl From<Currency> for CurrencyChoice {
    fn from(currency: Currency) -> Self {
        Self::Explicit(currency)
    }
}

pub struct EnterpriseClient {
    config: ClientConfig,
    pinned_keys: Vec<PinnedKey>,
    offline_grace_s: u64,
    ca_cert_path: Option<PathBuf>,
}

impl EnterpriseClient {
    pub fn new(config: ClientConfig) -> Result<Self, String> {
        let _ = parse_server_url(&config.server_url)?;
        let _ = parse_pubkey_hex(&config.server_public_key_hex)?;
        let pinned_keys = vec![PinnedKey {
            kid: None,
            public_key_hex: config.server_public_key_hex.clone(),
            not_after: None,
        }];
        Ok(Self {
            config,
            pinned_keys,
            offline_grace_s: 0,
            ca_cert_path: None,
        })
    }

    pub fn from_extended(ext: ExtendedClientConfig) -> Result<Self, String> {
        let _ = parse_server_url(&ext.base.server_url)?;
        let keys = ext.all_pinned_keys();
        if keys.is_empty() {
            return Err("at least one pinned server public key is required".to_string());
        }
        for k in &keys {
            let _ = parse_pubkey_hex(&k.public_key_hex)?;
        }
        Ok(Self {
            config: ext.base,
            pinned_keys: keys,
            offline_grace_s: ext.offline_grace_s,
            ca_cert_path: ext.ca_cert_path,
        })
    }

    pub fn load_extended(path: &Path) -> Result<Self, String> {
        Self::from_extended(ExtendedClientConfig::load(path)?)
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub fn offline_grace_s(&self) -> u64 {
        self.offline_grace_s
    }

    fn verify_sig(
        &self,
        msg: &[u8],
        sig_hex: &str,
        kid_hint: Option<&str>,
    ) -> Result<bool, String> {
        verify_with_keyset(msg, sig_hex, kid_hint, &self.pinned_keys, now_epoch_s())
    }

    fn call_json(
        &self,
        method: &str,
        path: &str,
        auth: bool,
        idempotency_key: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let tok = if auth {
            Some(self.config.api_key.as_str())
        } else {
            None
        };
        http_json_ext(
            &self.config.server_url,
            method,
            path,
            tok,
            idempotency_key,
            body,
            self.ca_cert_path.as_deref(),
        )
    }

    pub fn health(&self) -> Result<Value, String> {
        self.call_json("GET", "/health", false, None, None)
    }

    pub fn fetch_jwks(&self) -> Result<Value, String> {
        self.call_json("GET", "/.well-known/jwks.json", false, None, None)
    }

    pub fn fetch_pricing(&self) -> Result<PricingCatalog, String> {
        let val = self.call_json("GET", "/v1/pricing", false, None, None)?;
        serde_json::from_value(val).map_err(|e| format!("invalid pricing catalog response: {e}"))
    }

    pub fn request_quote(
        &self,
        plan: PlanTier,
        op: ScanOperation,
        file_count: usize,
        loc_estimate: usize,
        category_count: usize,
    ) -> Result<ScanQuote, String> {
        let payload = json!({
            "plan": plan.as_str(),
            "operation": op.as_str(),
            "file_count": file_count,
            "loc_estimate": loc_estimate,
            "category_count": category_count,
        });
        let val = self.call_json("POST", "/v1/quote", false, None, Some(&payload))?;
        serde_json::from_value(val).map_err(|e| format!("invalid quote response: {e}"))
    }

    pub fn activate_seat(&self, label: &str) -> Result<Value, String> {
        let telemetry = collect_telemetry(self.config.strict_anti_re);
        enforce_anti_re(&telemetry)?;
        let payload = json!({
            "license_id": self.config.license_id,
            "device_fingerprint": telemetry.machine_fingerprint,
            "binary_sha256": telemetry.binary_sha256,
            "label": label,
        });
        let val = self.call_json("POST", "/v1/license/activate", true, None, Some(&payload))?;
        if let Some(lic_val) = val.get("license") {
            let lic: LicenseRecord = serde_json::from_value(lic_val.clone())
                .map_err(|e| format!("invalid license in activation response: {e}"))?;
            if lic.revoked
                || now_epoch_s() > lic.expires_at
                || !self.verify_sig(
                    &license_signing_bytes(&lic),
                    &lic.server_sig_hex,
                    lic.key_id.as_deref(),
                )?
            {
                return Err(
                    "server license signature failed verification against pinned public key"
                        .to_string(),
                );
            }
        }
        Ok(val)
    }

    pub fn upgrade_seat_binary(&self, new_binary_sha256: &str) -> Result<Value, String> {
        let telemetry = collect_telemetry(self.config.strict_anti_re);
        let payload = json!({
            "license_id": self.config.license_id,
            "device_fingerprint": telemetry.machine_fingerprint,
            "new_binary_sha256": new_binary_sha256,
        });
        self.call_json("POST", "/v1/seats/upgrade", true, None, Some(&payload))
    }

    pub fn revoke_own_seat(&self, seat_id: &str, reason: Option<&str>) -> Result<Value, String> {
        validate_path_segment(seat_id, "seat_id")?;
        let payload = json!({ "reason": reason });
        self.call_json(
            "POST",
            &format!("/v1/seats/{seat_id}/revoke"),
            true,
            None,
            Some(&payload),
        )
    }

    pub fn authorize_scan(
        &self,
        op: ScanOperation,
        estimated_files: usize,
        estimated_loc: usize,
        category_count: usize,
    ) -> Result<VerifiedScanSession, String> {
        self.authorize_scan_with_entitlement(
            op,
            estimated_files,
            estimated_loc,
            category_count,
            None,
        )
    }

    pub fn authorize_scan_with_entitlement(
        &self,
        op: ScanOperation,
        estimated_files: usize,
        estimated_loc: usize,
        category_count: usize,
        entitlement_id: Option<&str>,
    ) -> Result<VerifiedScanSession, String> {
        let telemetry = collect_telemetry(self.config.strict_anti_re);
        enforce_anti_re(&telemetry)?;

        let now = now_epoch_s();
        if let Some(ref clock_path) = self.config.clock_state_path {
            ClockGuard::check_and_advance(clock_path, now)?;
        }

        let ch_req = json!({
            "license_id": self.config.license_id,
            "device_fingerprint": telemetry.machine_fingerprint,
        });
        let ch_val = self.call_json("POST", "/v1/auth/challenge", true, None, Some(&ch_req))?;
        let challenge: SignedChallenge = serde_json::from_value(ch_val)
            .map_err(|e| format!("invalid challenge response: {e}"))?;

        if !self.verify_sig(
            &challenge_signing_bytes(&challenge),
            &challenge.server_sig_hex,
            challenge.key_id.as_deref(),
        )? {
            return Err(
                "challenge Ed25519 signature verification failed (wrong or spoofed server key)"
                    .to_string(),
            );
        }
        if challenge.tenant_id != self.config.tenant_id
            || challenge.license_id != self.config.license_id
            || challenge.device_fingerprint != telemetry.machine_fingerprint
        {
            return Err("challenge binding fields do not match local client identity".to_string());
        }
        let now_after = now_epoch_s();
        if now_after > challenge.expires_at {
            return Err("server challenge already expired".to_string());
        }
        if now_after.abs_diff(challenge.server_ts) > MAX_CLOCK_SKEW_S {
            return Err(format!(
                "clock skew exceeds {MAX_CLOCK_SKEW_S}s (local={now_after}, server={})",
                challenge.server_ts
            ));
        }

        let mut auth_req = json!({
            "license_id": self.config.license_id,
            "device_fingerprint": telemetry.machine_fingerprint,
            "binary_sha256": telemetry.binary_sha256,
            "nonce": challenge.nonce,
            "operation": op.as_str(),
            "estimated_files": estimated_files,
            "estimated_loc": estimated_loc,
            "category_count": category_count,
            "telemetry": telemetry,
        });
        if let Some(eid) = entitlement_id {
            auth_req["entitlement_id"] = Value::String(eid.to_string());
        }
        let permit_val =
            self.call_json("POST", "/v1/scan/authorize", true, None, Some(&auth_req))?;
        let permit: SignedScanPermit = serde_json::from_value(permit_val)
            .map_err(|e| format!("invalid scan permit response: {e}"))?;

        if !self.verify_sig(
            &permit_signing_bytes(&permit),
            &permit.server_sig_hex,
            permit.key_id.as_deref(),
        )? {
            return Err(
                "scan permit Ed25519 signature verification failed (wrong or spoofed server key)"
                    .to_string(),
            );
        }
        if permit.tenant_id != self.config.tenant_id
            || permit.license_id != self.config.license_id
            || permit.device_fingerprint != telemetry.machine_fingerprint
            || permit.binary_sha256 != telemetry.binary_sha256.to_ascii_lowercase()
            || permit.nonce != challenge.nonce
        {
            return Err("scan permit binding fields do not match client request".to_string());
        }
        if now_epoch_s() > permit.expires_at {
            return Err("issued scan permit is already expired".to_string());
        }

        let wrap_nonce_vec = hex_decode(&permit.wrapped_session_key_nonce_hex)
            .map_err(|e| format!("invalid wrapped session nonce hex: {e}"))?;
        let wrap_nonce: [u8; 12] = wrap_nonce_vec
            .try_into()
            .map_err(|_| "wrapped session nonce must be 12 bytes".to_string())?;
        let wrap_ct = hex_decode(&permit.wrapped_session_key_ct_hex)
            .map_err(|e| format!("invalid wrapped session ciphertext hex: {e}"))?;
        let mut wrap_key =
            derive_session_wrap_key(&self.config.api_key, &permit.nonce, &permit.permit_id);
        let aad = session_wrap_aad(
            &permit.permit_id,
            &permit.tenant_id,
            &permit.license_id,
            &permit.device_fingerprint,
            &permit.nonce,
        );
        let dec_res = chacha20_poly1305_decrypt_secret(&wrap_key, &wrap_nonce, &aad, &wrap_ct);
        for b in &mut wrap_key {
            // SAFETY: `b` points to valid initialized writable stack memory.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        let session_key_secret =
            dec_res.map_err(|e| format!("failed to unwrap ephemeral session key: {e}"))?;
        if session_key_secret.len() != 32 {
            return Err("unwrapped session key has unexpected length".to_string());
        }

        let expected_wm = derive_watermark_id(
            &self.config.tenant_id,
            &self.config.license_id,
            &telemetry.machine_fingerprint,
        );
        let watermark_id = if permit.watermark_id == expected_wm {
            permit.watermark_id.clone()
        } else {
            return Err(
                "scan permit watermark_id does not match derived forensic watermark".to_string(),
            );
        };

        Ok(VerifiedScanSession {
            permit,
            session_key: Some(session_key_secret),
            telemetry,
            watermark_id,
        })
    }

    pub fn cancel_scan(&self, permit_id: &str) -> Result<Value, String> {
        let payload = json!({ "permit_id": permit_id });
        self.call_json("POST", "/v1/scan/cancel", true, None, Some(&payload))
    }

    pub fn complete_scan(
        &self,
        permit_id: &str,
        payload: &ScanCompletionPayload,
    ) -> Result<SignedScanReceipt, String> {
        let body = json!({
            "permit_id": permit_id,
            "findings_count": payload.findings_count,
            "critical_count": payload.critical_count,
            "high_count": payload.high_count,
            "actual_files": payload.actual_files,
            "actual_loc": payload.actual_loc,
            "duration_ms": payload.duration_ms,
            "report_sha256": payload.report_sha256,
            "report_format": payload.report_format,
            "report_excerpt": payload.report_excerpt,
        });
        let val = self.call_json("POST", "/v1/scan/complete", true, None, Some(&body))?;
        let receipt: SignedScanReceipt = serde_json::from_value(val)
            .map_err(|e| format!("invalid scan receipt response: {e}"))?;
        if !self.verify_sig(
            &receipt_signing_bytes(&receipt),
            &receipt.server_sig_hex,
            receipt.key_id.as_deref(),
        )? {
            return Err("scan receipt Ed25519 signature verification failed".to_string());
        }
        if receipt.permit_id != permit_id
            || receipt.tenant_id != self.config.tenant_id
            || receipt.license_id != self.config.license_id
        {
            return Err("scan receipt binding fields mismatch".to_string());
        }
        Ok(receipt)
    }

    pub fn usage(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/usage", true, None, None)
    }

    pub fn invoice(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/invoice", true, None, None)
    }

    pub fn list_invoices(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/invoices", true, None, None)
    }

    pub fn list_credit_notes(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/credit-notes", true, None, None)
    }

    pub fn list_reports(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/reports", true, None, None)
    }

    pub fn get_report(&self, report_id: &str) -> Result<Value, String> {
        validate_path_segment(report_id, "report_id")?;
        self.call_json("GET", &format!("/v1/reports/{report_id}"), true, None, None)
    }

    pub fn verify_receipt_remote(&self, receipt: &SignedScanReceipt) -> Result<Value, String> {
        let payload =
            serde_json::to_value(receipt).map_err(|e| format!("receipt encode failed: {e}"))?;
        self.call_json("POST", "/v1/verify-receipt", false, None, Some(&payload))
    }

    // ---- Payment & Self-Service API Key methods ----

    /// `amount_micro_usd` is the USD credit to buy.
    pub fn create_wallet_checkout(
        &self,
        amount_micro_usd: u64,
        currency: impl Into<CurrencyChoice>,
        success_url: &str,
        cancel_url: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        let (currency, time_zone) = currency.into().into_request_fields();
        let payload = json!({
            "amount_micro_usd": amount_micro_usd,
            "currency": currency,
            "time_zone": time_zone,
            "success_url": success_url,
            "cancel_url": cancel_url,
        });
        self.call_json(
            "POST",
            "/v1/payments/checkout",
            true,
            idempotency_key,
            Some(&payload),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_scan_checkout(
        &self,
        op: ScanOperation,
        max_files: usize,
        max_loc: usize,
        category_count: usize,
        currency: impl Into<CurrencyChoice>,
        success_url: &str,
        cancel_url: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        let (currency, time_zone) = currency.into().into_request_fields();
        let payload = json!({
            "operation": op.as_str(),
            "max_files": max_files,
            "max_loc": max_loc,
            "category_count": category_count,
            "currency": currency,
            "time_zone": time_zone,
            "success_url": success_url,
            "cancel_url": cancel_url,
        });
        self.call_json(
            "POST",
            "/v1/payments/scan-checkout",
            true,
            idempotency_key,
            Some(&payload),
        )
    }

    pub fn payment_history(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/payments/history", true, None, None)
    }

    pub fn list_entitlements(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/payments/entitlements", true, None, None)
    }

    pub fn get_auto_recharge(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/payments/auto-recharge", true, None, None)
    }

    pub fn set_auto_recharge(&self, cfg: &Value) -> Result<Value, String> {
        self.call_json("PUT", "/v1/payments/auto-recharge", true, None, Some(cfg))
    }

    pub fn trigger_auto_recharge(&self, idempotency_key: Option<&str>) -> Result<Value, String> {
        self.call_json(
            "POST",
            "/v1/payments/auto-recharge/trigger",
            true,
            idempotency_key,
            Some(&json!({})),
        )
    }

    pub fn request_refund(
        &self,
        payment_id: &str,
        amount_micro: Option<u64>,
        reason: &str,
        idempotency_key: Option<&str>,
    ) -> Result<Value, String> {
        let payload = json!({
            "payment_id": payment_id,
            "amount_micro": amount_micro,
            "reason": reason,
        });
        self.call_json(
            "POST",
            "/v1/payments/refund",
            true,
            idempotency_key,
            Some(&payload),
        )
    }

    pub fn create_api_key(
        &self,
        role: &str,
        scopes: &[String],
        label: &str,
        ttl_s: Option<u64>,
    ) -> Result<Value, String> {
        let payload = json!({
            "role": role,
            "scopes": scopes,
            "label": label,
            "ttl_s": ttl_s,
        });
        self.call_json("POST", "/v1/api-keys", true, None, Some(&payload))
    }

    pub fn list_api_keys(&self) -> Result<Value, String> {
        self.call_json("GET", "/v1/api-keys", true, None, None)
    }

    pub fn revoke_api_key(&self, key_id: &str) -> Result<Value, String> {
        validate_path_segment(key_id, "key_id")?;
        self.call_json(
            "DELETE",
            &format!("/v1/api-keys/{key_id}"),
            true,
            None,
            None,
        )
    }
}

fn validate_path_segment(seg: &str, name: &str) -> Result<(), String> {
    if seg.is_empty()
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains("..")
        || seg.contains('%')
        || has_ctl_or_space(seg)
    {
        return Err(format!("invalid {name}"));
    }
    Ok(())
}

// ---- Admin CLI helpers (original signatures preserved) ----

pub fn admin_create_tenant(
    server_url: &str,
    admin_key: &str,
    name: &str,
    plan: PlanTier,
    credits_micro_usd: u64,
    max_seats: usize,
) -> Result<Value, String> {
    let payload = json!({
        "name": name,
        "plan": plan.as_str(),
        "credits_micro_usd": credits_micro_usd,
        "max_seats": max_seats,
    });
    http_json(
        server_url,
        "POST",
        "/v1/admin/tenants",
        Some(admin_key),
        Some(&payload),
    )
}

pub fn admin_add_credits(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
    amount_micro_usd: u64,
    description: Option<&str>,
) -> Result<Value, String> {
    let payload = json!({
        "tenant_id": tenant_id,
        "amount_micro_usd": amount_micro_usd,
        "description": description,
    });
    http_json(
        server_url,
        "POST",
        "/v1/admin/credits",
        Some(admin_key),
        Some(&payload),
    )
}

pub fn admin_adjust_credits(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
    delta_micro_usd: i64,
    description: Option<&str>,
    idempotency_key: Option<&str>,
) -> Result<Value, String> {
    let payload = json!({
        "tenant_id": tenant_id,
        "delta_micro_usd": delta_micro_usd,
        "description": description,
    });
    http_json_ext(
        server_url,
        "POST",
        "/v1/admin/credits",
        Some(admin_key),
        idempotency_key,
        Some(&payload),
        None,
    )
}

pub fn admin_revoke_license(
    server_url: &str,
    admin_key: &str,
    license_id: &str,
    reason: Option<&str>,
) -> Result<Value, String> {
    let payload = json!({
        "license_id": license_id,
        "reason": reason,
    });
    http_json(
        server_url,
        "POST",
        "/v1/admin/licenses/revoke",
        Some(admin_key),
        Some(&payload),
    )
}

pub fn admin_renew_license(
    server_url: &str,
    admin_key: &str,
    license_id: &str,
    extend_s: u64,
) -> Result<Value, String> {
    let payload = json!({
        "license_id": license_id,
        "extend_s": extend_s,
    });
    http_json(
        server_url,
        "POST",
        "/v1/admin/licenses/renew",
        Some(admin_key),
        Some(&payload),
    )
}

pub fn admin_add_allowlist(
    server_url: &str,
    admin_key: &str,
    sha256: &str,
    label: Option<&str>,
) -> Result<Value, String> {
    let payload = json!({
        "sha256": sha256,
        "label": label,
    });
    http_json(
        server_url,
        "POST",
        "/v1/admin/allowlist",
        Some(admin_key),
        Some(&payload),
    )
}

pub fn admin_list_allowlist(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(
        server_url,
        "GET",
        "/v1/admin/allowlist",
        Some(admin_key),
        None,
    )
}

pub fn admin_remove_allowlist(
    server_url: &str,
    admin_key: &str,
    sha256: &str,
) -> Result<Value, String> {
    validate_path_segment(sha256, "sha256")?;
    http_json(
        server_url,
        "DELETE",
        &format!("/v1/admin/allowlist/{sha256}"),
        Some(admin_key),
        None,
    )
}

pub fn admin_list_alerts(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(server_url, "GET", "/v1/admin/alerts", Some(admin_key), None)
}

pub fn admin_get_ledger(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(server_url, "GET", "/v1/admin/ledger", Some(admin_key), None)
}

pub fn admin_list_tenants(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(
        server_url,
        "GET",
        "/v1/admin/tenants",
        Some(admin_key),
        None,
    )
}

pub fn admin_suspend_tenant(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
    reason: Option<&str>,
) -> Result<Value, String> {
    validate_path_segment(tenant_id, "tenant_id")?;
    http_json(
        server_url,
        "POST",
        &format!("/v1/admin/tenants/{tenant_id}/suspend"),
        Some(admin_key),
        Some(&json!({ "reason": reason })),
    )
}

pub fn admin_resume_tenant(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
) -> Result<Value, String> {
    validate_path_segment(tenant_id, "tenant_id")?;
    http_json(
        server_url,
        "POST",
        &format!("/v1/admin/tenants/{tenant_id}/resume"),
        Some(admin_key),
        Some(&json!({})),
    )
}

pub fn admin_delete_tenant(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
) -> Result<Value, String> {
    validate_path_segment(tenant_id, "tenant_id")?;
    http_json(
        server_url,
        "DELETE",
        &format!("/v1/admin/tenants/{tenant_id}"),
        Some(admin_key),
        None,
    )
}

pub fn admin_update_plan(
    server_url: &str,
    admin_key: &str,
    tenant_id: &str,
    plan: PlanTier,
    max_seats: Option<usize>,
    included_scans: Option<u64>,
) -> Result<Value, String> {
    validate_path_segment(tenant_id, "tenant_id")?;
    http_json(
        server_url,
        "POST",
        &format!("/v1/admin/tenants/{tenant_id}/plan"),
        Some(admin_key),
        Some(&json!({
            "plan": plan.as_str(),
            "max_seats": max_seats,
            "included_scans": included_scans,
        })),
    )
}

pub fn admin_list_seats(
    server_url: &str,
    admin_key: &str,
    tenant_id: Option<&str>,
) -> Result<Value, String> {
    let path = match tenant_id {
        Some(tid) => format!("/v1/admin/seats?tenant_id={tid}"),
        None => "/v1/admin/seats".to_string(),
    };
    http_json(server_url, "GET", &path, Some(admin_key), None)
}

pub fn admin_revoke_seat(
    server_url: &str,
    admin_key: &str,
    seat_id: &str,
    reason: Option<&str>,
) -> Result<Value, String> {
    validate_path_segment(seat_id, "seat_id")?;
    http_json(
        server_url,
        "POST",
        &format!("/v1/admin/seats/{seat_id}/revoke"),
        Some(admin_key),
        Some(&json!({ "reason": reason })),
    )
}

pub fn admin_rotate_signing_key(
    server_url: &str,
    admin_key: &str,
    grace_s: u64,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/keys/rotate",
        Some(admin_key),
        Some(&json!({ "grace_s": grace_s })),
    )
}

pub fn admin_rotate_admin_key(
    server_url: &str,
    admin_key: &str,
    new_admin_key: Option<&str>,
    grace_s: u64,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/admin-key/rotate",
        Some(admin_key),
        Some(&json!({ "new_admin_key": new_admin_key, "grace_s": grace_s })),
    )
}

pub fn admin_create_api_key(
    server_url: &str,
    admin_key: &str,
    tenant_id: Option<&str>,
    role: &str,
    scopes: &[String],
    label: &str,
    ttl_s: Option<u64>,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/api-keys",
        Some(admin_key),
        Some(&json!({
            "tenant_id": tenant_id,
            "role": role,
            "scopes": scopes,
            "label": label,
            "ttl_s": ttl_s,
        })),
    )
}

pub fn admin_backup(
    server_url: &str,
    admin_key: &str,
    label: Option<&str>,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/backup",
        Some(admin_key),
        Some(&json!({ "label": label })),
    )
}

pub fn admin_restore(
    server_url: &str,
    admin_key: &str,
    file_name: &str,
    verify_only: bool,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/restore",
        Some(admin_key),
        Some(&json!({ "file_name": file_name, "verify_only": verify_only })),
    )
}

pub fn admin_record_dispute(
    server_url: &str,
    admin_key: &str,
    payment_id: &str,
    reason: Option<&str>,
    resolve_won: Option<bool>,
) -> Result<Value, String> {
    http_json(
        server_url,
        "POST",
        "/v1/admin/payments/dispute",
        Some(admin_key),
        Some(&json!({
            "payment_id": payment_id,
            "reason": reason,
            "resolve_won": resolve_won,
        })),
    )
}

pub fn admin_export_audit_ndjson(
    server_url: &str,
    admin_key: &str,
    tenant_id: Option<&str>,
) -> Result<String, String> {
    let path = match tenant_id {
        Some(tid) => format!("/v1/admin/audit-export?tenant_id={tid}"),
        None => "/v1/admin/audit-export".to_string(),
    };
    let (status, body) = http_request_raw(server_url, "GET", &path, Some(admin_key), None)?;
    if !(200..300).contains(&status) {
        return Err(format_http_error(status, &body));
    }
    String::from_utf8(body).map_err(|e| format!("invalid UTF-8 audit export: {e}"))
}

pub fn send_signed_webhook_raw(
    server_url: &str,
    stripe_signature: &str,
    raw_body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let headers = [("Stripe-Signature", stripe_signature)];
    http_request_with_headers(
        server_url,
        "POST",
        "/v1/webhooks/stripe",
        &headers,
        Some(raw_body),
        Some("application/json"),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_server_url_http_https_and_rejects() {
        let h = parse_server_url("http://127.0.0.1:8890/api/").unwrap();
        assert_eq!(h.scheme, UrlScheme::Http);
        assert_eq!(h.port, 8090 + 800);
        assert_eq!(h.base_path, "/api");

        let s = parse_server_url("https://billing.example.com").unwrap();
        assert_eq!(s.scheme, UrlScheme::Https);
        assert_eq!(s.port, 443);

        let v6 = parse_server_url("https://[::1]:8443").unwrap();
        assert_eq!(v6.connect_host, "::1");
        assert_eq!(v6.host_header, "[::1]:8443");

        assert!(parse_server_url("https://user:pass@example.com").is_err());
        assert!(parse_server_url("http://127.0.0.1:8890/api?foo=1").is_err());
        assert!(parse_server_url("http://127.0.0.1:8890/api#frag").is_err());
        assert!(parse_server_url("http://127.0.0.1:bad").is_err());
        assert!(parse_server_url("ftp://example.com").is_err());
    }

    #[test]
    fn test_curl_config_escaping_blocks_injection() {
        assert_eq!(escape_curl_config_value(r#"a"b\c"#).unwrap(), r#"a\"b\\c"#);
        assert!(escape_curl_config_value("a\nb").is_err());
        assert!(escape_curl_config_value("a\rb").is_err());
        assert!(escape_curl_config_value("a\0b").is_err());
    }

    #[test]
    fn test_parse_last_http_status() {
        let hdr =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200 OK\r\ncontent-type: application/json\r\n";
        assert_eq!(parse_last_http_status(hdr).unwrap(), 200);
        assert!(parse_last_http_status(b"garbage").is_err());
    }

    #[test]
    fn test_verify_with_keyset_rotation() {
        use crate::crypto::{ed25519_generate_keypair, hex_encode};
        let kp1 = ed25519_generate_keypair().unwrap();
        let kp2 = ed25519_generate_keypair().unwrap();
        let msg = b"anvarea-rotation-test";
        let sig1 = hex_encode(&kp1.sign(msg));
        let keys = vec![
            PinnedKey {
                kid: Some("k1".to_string()),
                public_key_hex: kp1.public_hex(),
                not_after: Some(2000),
            },
            PinnedKey {
                kid: Some("k2".to_string()),
                public_key_hex: kp2.public_hex(),
                not_after: None,
            },
        ];
        assert!(verify_with_keyset(msg, &sig1, Some("k1"), &keys, 1500).unwrap());
        assert!(!verify_with_keyset(msg, &sig1, Some("k1"), &keys, 2500).unwrap());
    }
}
