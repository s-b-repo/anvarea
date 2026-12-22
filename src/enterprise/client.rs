use crate::anti_re::{
    collect_telemetry, derive_watermark_id, enforce_anti_re, now_epoch_s, AntiReTelemetry,
    ClockGuard,
};
use crate::crypto::{
    chacha20_poly1305_decrypt, ed25519_verify, hex_decode, random_hex, SecretBytes,
};
use crate::enterprise::pricing::{PlanTier, PricingCatalog, ScanOperation, ScanQuote};
pub use crate::enterprise::store::{
    LicenseRecord, SignedChallenge, SignedScanPermit, SignedScanReceipt,
};
use crate::enterprise::store::{
    challenge_signing_bytes, derive_session_wrap_key, license_signing_bytes, permit_signing_bytes,
    receipt_signing_bytes, session_wrap_aad,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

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

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read client config {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid client config {}: {e}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create config dir {}: {e}", parent.display()))?;
            }
        }
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize client config: {e}"))?;
        let rand_suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("client.json");
        let tmp_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!(".{file_name}.{rand_suffix}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp config file: {e}"))?;
        if let Err(e) = f.write_all(&encoded).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write temp config file: {e}"));
        }
        drop(f);
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to save client config atomically: {e}"));
        }
        Ok(())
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

#[derive(Debug, Clone)]
struct ParsedUrl {
    host_header: String,
    connect_host: String,
    port: u16,
    base_path: String,
}

fn has_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if has_ctl_or_space(trimmed) {
        return Err("server_url contains invalid control characters or whitespace".to_string());
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| {
            if trimmed.starts_with("https://") {
                "direct https:// is not supported without a TLS terminator; use http:// to localhost or TLS proxy".to_string()
            } else {
                format!("unsupported server_url scheme (expected http://): {trimmed}")
            }
        })?;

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
    let (connect_host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err("invalid IPv6 host in server_url".to_string());
        };
        if tail.is_empty() {
            (ipv6.to_string(), 80u16, format!("[{ipv6}]"))
        } else if let Some(p_str) = tail.strip_prefix(':') {
            let port: u16 = p_str.parse().map_err(|_| "invalid port in server_url".to_string())?;
            (ipv6.to_string(), port, format!("[{ipv6}]:{port}"))
        } else {
            return Err("invalid authority in server_url".to_string());
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err("empty host in server_url".to_string());
        }
        let port: u16 = p_str.parse().map_err(|_| "invalid port in server_url".to_string())?;
        (h.to_string(), port, format!("{h}:{port}"))
    } else {
        (authority.to_string(), 80u16, authority.to_string())
    };

    let base_path = path_part.trim_end_matches('/').to_string();
    Ok(ParsedUrl {
        host_header,
        connect_host,
        port,
        base_path,
    })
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
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "invalid UTF-8 in HTTP response header".to_string())
}

fn read_chunked_response<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line = read_line_limited(reader, 128)?
            .ok_or_else(|| "unexpected EOF reading chunk size".to_string())?;
        let token = line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(token, 16)
            .map_err(|_| format!("invalid chunk size: {token}"))?;
        if size == 0 {
            for _ in 0..32 {
                match read_line_limited(reader, 16 * 1024)? {
                    Some(l) if l == "\r\n" || l == "\n" => break,
                    Some(_) => continue,
                    None => break,
                }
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
            Some("\r\n") | Some("\n") => {}
            _ => return Err("missing chunk CRLF terminator".to_string()),
        }
    }
}

pub(crate) fn http_request_raw(
    server_url: &str,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    json_body: Option<&Value>,
) -> Result<(u16, Vec<u8>), String> {
    if has_ctl_or_space(method) || has_ctl_or_space(path) {
        return Err("invalid HTTP method or path".to_string());
    }
    if let Some(tok) = bearer_token {
        if has_ctl_or_space(tok) {
            return Err("authorization token contains invalid characters".to_string());
        }
    }
    let parsed = parse_http_url(server_url)?;
    let addrs: Vec<_> = (parsed.connect_host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {}:{} — {e}", parsed.connect_host, parsed.port))?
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
    let mut stream = stream_opt
        .ok_or_else(|| format!("failed to connect to {server_url}: {last_err}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let body_bytes = match json_body {
        Some(v) => serde_json::to_vec(v).map_err(|e| format!("JSON encode error: {e}"))?,
        None => Vec::new(),
    };
    let full_path = if path.starts_with('/') {
        format!("{}{}", parsed.base_path, path)
    } else {
        format!("{}/{}", parsed.base_path, path)
    };

    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: anvarea-enterprise-client/{}\r\nAccept: application/json\r\nConnection: close\r\n",
        parsed.host_header,
        env!("CARGO_PKG_VERSION"),
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if json_body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|_| {
            if !body_bytes.is_empty() {
                stream.write_all(&body_bytes)
            } else {
                Ok(())
            }
        })
        .and_then(|_| stream.flush())
        .map_err(|e| format!("HTTP request send failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_line_limited(&mut reader, 16 * 1024)?
        .ok_or_else(|| "empty HTTP response from server".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let _version = status_parts.next().unwrap_or("");
    let status: u16 = status_parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code: {}", status_line.trim()))?;

    let mut headers = HashMap::new();
    for _ in 0..128 {
        let Some(line) = read_line_limited(&mut reader, 16 * 1024)? else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let resp_body = if is_chunked {
        read_chunked_response(&mut reader, MAX_RESPONSE_BYTES)?
    } else if let Some(cl_raw) = headers.get("content-length") {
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
    serde_json::from_slice(&body)
        .map_err(|e| format!("invalid JSON response from {path}: {e}"))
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

/// Verifies an Ed25519-signed `LicenseRecord` offline against the pinned server public key,
/// including revocation and expiry checks.
pub fn verify_offline_license(
    license: &LicenseRecord,
    server_pubkey_hex: &str,
    now_s: u64,
) -> Result<bool, String> {
    let pk = parse_pubkey_hex(server_pubkey_hex)?;
    if license.revoked || now_s > license.expires_at {
        return Ok(false);
    }
    let Some(sig) = parse_sig_hex(&license.server_sig_hex) else {
        return Ok(false);
    };
    Ok(ed25519_verify(&pk, &license_signing_bytes(license), &sig))
}

pub struct EnterpriseClient {
    config: ClientConfig,
    server_public_key: [u8; 32],
}

impl EnterpriseClient {
    pub fn new(config: ClientConfig) -> Result<Self, String> {
        let _ = parse_http_url(&config.server_url)?;
        let server_public_key = parse_pubkey_hex(&config.server_public_key_hex)?;
        Ok(Self {
            config,
            server_public_key,
        })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub fn health(&self) -> Result<Value, String> {
        http_json(&self.config.server_url, "GET", "/health", None, None)
    }

    pub fn fetch_pricing(&self) -> Result<PricingCatalog, String> {
        let val = http_json(&self.config.server_url, "GET", "/v1/pricing", None, None)?;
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
        let val = http_json(
            &self.config.server_url,
            "POST",
            "/v1/quote",
            None,
            Some(&payload),
        )?;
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
        let val = http_json(
            &self.config.server_url,
            "POST",
            "/v1/license/activate",
            Some(&self.config.api_key),
            Some(&payload),
        )?;
        // Verify returned license signature against our pinned server public key.
        if let Some(lic_val) = val.get("license") {
            let lic: LicenseRecord = serde_json::from_value(lic_val.clone())
                .map_err(|e| format!("invalid license in activation response: {e}"))?;
            if !verify_offline_license(&lic, &self.config.server_public_key_hex, now_epoch_s())? {
                return Err(
                    "server license signature failed verification against pinned public key"
                        .to_string(),
                );
            }
        }
        Ok(val)
    }

    pub fn authorize_scan(
        &self,
        op: ScanOperation,
        estimated_files: usize,
        estimated_loc: usize,
        category_count: usize,
    ) -> Result<VerifiedScanSession, String> {
        let telemetry = collect_telemetry(self.config.strict_anti_re);
        enforce_anti_re(&telemetry)?;

        let now = now_epoch_s();
        if let Some(ref clock_path) = self.config.clock_state_path {
            ClockGuard::check_and_advance(clock_path, now)?;
        }

        // Step 1: Request signed single-use challenge from server
        let ch_req = json!({
            "license_id": self.config.license_id,
            "device_fingerprint": telemetry.machine_fingerprint,
        });
        let ch_val = http_json(
            &self.config.server_url,
            "POST",
            "/v1/auth/challenge",
            Some(&self.config.api_key),
            Some(&ch_req),
        )?;
        let challenge: SignedChallenge = serde_json::from_value(ch_val)
            .map_err(|e| format!("invalid challenge response: {e}"))?;

        let ch_sig = parse_sig_hex(&challenge.server_sig_hex)
            .ok_or_else(|| "challenge missing valid Ed25519 signature".to_string())?;
        if !ed25519_verify(
            &self.server_public_key,
            &challenge_signing_bytes(&challenge),
            &ch_sig,
        ) {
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

        // Step 2: Authorize scan with challenge nonce + live Anti-RE telemetry
        let auth_req = json!({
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
        let permit_val = http_json(
            &self.config.server_url,
            "POST",
            "/v1/scan/authorize",
            Some(&self.config.api_key),
            Some(&auth_req),
        )?;
        let permit: SignedScanPermit = serde_json::from_value(permit_val)
            .map_err(|e| format!("invalid scan permit response: {e}"))?;

        let permit_sig = parse_sig_hex(&permit.server_sig_hex)
            .ok_or_else(|| "scan permit missing valid Ed25519 signature".to_string())?;
        if !ed25519_verify(
            &self.server_public_key,
            &permit_signing_bytes(&permit),
            &permit_sig,
        ) {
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

        // Step 3: Unwrap HKDF + ChaCha20-Poly1305 ephemeral session key
        let wrap_nonce_vec = hex_decode(&permit.wrapped_session_key_nonce_hex)
            .map_err(|e| format!("invalid wrapped session nonce hex: {e}"))?;
        let wrap_nonce: [u8; 12] = wrap_nonce_vec
            .try_into()
            .map_err(|_| "wrapped session nonce must be 12 bytes".to_string())?;
        let wrap_ct = hex_decode(&permit.wrapped_session_key_ct_hex)
            .map_err(|e| format!("invalid wrapped session ciphertext hex: {e}"))?;
        let wrap_key =
            derive_session_wrap_key(&self.config.api_key, &permit.nonce, &permit.permit_id);
        let aad = session_wrap_aad(
            &permit.permit_id,
            &permit.tenant_id,
            &permit.license_id,
            &permit.device_fingerprint,
            &permit.nonce,
        );
        let session_key_bytes = chacha20_poly1305_decrypt(&wrap_key, &wrap_nonce, &aad, &wrap_ct)
            .map_err(|e| format!("failed to unwrap ephemeral session key: {e}"))?;
        if session_key_bytes.len() != 32 {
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
            return Err("scan permit watermark_id does not match derived forensic watermark".to_string());
        };

        Ok(VerifiedScanSession {
            permit,
            session_key: Some(SecretBytes::new(session_key_bytes)),
            telemetry,
            watermark_id,
        })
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
        let val = http_json(
            &self.config.server_url,
            "POST",
            "/v1/scan/complete",
            Some(&self.config.api_key),
            Some(&body),
        )?;
        let receipt: SignedScanReceipt = serde_json::from_value(val)
            .map_err(|e| format!("invalid scan receipt response: {e}"))?;
        if !verify_scan_receipt(&receipt, &self.config.server_public_key_hex)? {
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
        http_json(
            &self.config.server_url,
            "GET",
            "/v1/usage",
            Some(&self.config.api_key),
            None,
        )
    }

    pub fn invoice(&self) -> Result<Value, String> {
        http_json(
            &self.config.server_url,
            "GET",
            "/v1/invoice",
            Some(&self.config.api_key),
            None,
        )
    }

    pub fn list_reports(&self) -> Result<Value, String> {
        http_json(
            &self.config.server_url,
            "GET",
            "/v1/reports",
            Some(&self.config.api_key),
            None,
        )
    }

    pub fn get_report(&self, report_id: &str) -> Result<Value, String> {
        if report_id.is_empty()
            || report_id.contains('/')
            || report_id.contains('\\')
            || report_id.contains("..")
            || has_ctl_or_space(report_id)
        {
            return Err("invalid report_id".to_string());
        }
        http_json(
            &self.config.server_url,
            "GET",
            &format!("/v1/reports/{report_id}"),
            Some(&self.config.api_key),
            None,
        )
    }

    pub fn verify_receipt_remote(&self, receipt: &SignedScanReceipt) -> Result<Value, String> {
        let payload =
            serde_json::to_value(receipt).map_err(|e| format!("receipt encode failed: {e}"))?;
        http_json(
            &self.config.server_url,
            "POST",
            "/v1/verify-receipt",
            None,
            Some(&payload),
        )
    }
}

// ---- Admin CLI helpers ----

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

pub fn admin_list_alerts(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(server_url, "GET", "/v1/admin/alerts", Some(admin_key), None)
}

pub fn admin_get_ledger(server_url: &str, admin_key: &str) -> Result<Value, String> {
    http_json(server_url, "GET", "/v1/admin/ledger", Some(admin_key), None)
}
