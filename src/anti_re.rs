//! Software anti-reverse-engineering, binary integrity telemetry, encrypted
//! rule-pack protection, forensic report watermarking, and clock-rollback guard.

use crate::crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, ct_eq, hex_decode, hex_encode,
    hmac_sha256, random_bytes, sha256, sha256_hex, SecretBytes, Sha256,
};
use crate::model::{
    Category, LangGroup, Severity, CORE_PER_CATEGORY, EXPANDED_PER_CATEGORY, TARGET_PER_CATEGORY,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CLOCK_ROLLBACK_S: u64 = 300;
const HOOK_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "DYLD_INSERT_LIBRARIES",
];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Return the current Unix epoch timestamp in whole seconds.
pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Snapshot of local anti-reverse-engineering and runtime integrity signals.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AntiReTelemetry {
    pub binary_sha256: String,
    pub binary_path: String,
    pub machine_fingerprint: String,
    pub tracer_pid: u32,
    pub debugger_detected: bool,
    pub preload_detected: bool,
    pub suspicious_env_vars: Vec<String>,
    pub timing_anomaly: bool,
    pub rule_merkle_root: String,
    pub integrity_ok: bool,
    pub findings: Vec<String>,
    pub strict_mode: bool,
    pub collected_at_epoch_s: u64,
}

/// Compute SHA-256 hex digest of the currently executing binary by streaming it.
pub fn current_binary_sha256() -> String {
    let exe_path = std::env::current_exe()
        .ok()
        .filter(|p| p.exists())
        .or_else(|| {
            let proc_exe = Path::new("/proc/self/exe");
            proc_exe.exists().then(|| proc_exe.to_path_buf())
        });
    let Some(path) = exe_path else {
        return String::new();
    };
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hex_encode(&hasher.finalize())
}

fn read_tracer_pid() -> u32 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse::<u32>().unwrap_or(0);
        }
    }
    0
}

fn detect_suspicious_env_vars() -> Vec<String> {
    let mut found = Vec::new();
    for &name in HOOK_ENV_VARS {
        if let Ok(val) = std::env::var(name) {
            if !val.trim().is_empty() {
                found.push(name.to_string());
            }
        }
    }
    found
}

fn check_timing_jitter() -> bool {
    let start = Instant::now();
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
    for i in 0..1024u64 {
        acc = black_box(acc.rotate_left(7) ^ i.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    }
    let _ = black_box(acc);
    // Generous threshold avoids false positives on loaded CI/debug builds while
    // still flagging severe single-stepping or breakpoint pauses.
    start.elapsed().as_millis() > 500
}

fn read_trimmed_file(path: &str) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Compute a privacy-preserving SHA-256 device fingerprint bound to `domain`.
pub fn machine_fingerprint(domain: &str) -> String {
    let hostname = {
        let h = read_trimmed_file("/proc/sys/kernel/hostname");
        if !h.is_empty() {
            h
        } else {
            let h2 = read_trimmed_file("/etc/hostname");
            if !h2.is_empty() {
                h2
            } else {
                std::env::var("HOSTNAME").unwrap_or_default()
            }
        }
    };
    let machine_id = {
        let id = read_trimmed_file("/etc/machine-id");
        if !id.is_empty() {
            id
        } else {
            read_trimmed_file("/var/lib/dbus/machine-id")
        }
    };
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);

    let mut hasher = Sha256::new();
    for part in [
        domain,
        &hostname,
        &machine_id,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &cpus.to_string(),
    ] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hex_encode(&hasher.finalize())
}

fn merkle_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(data);
    h.finalize()
}

fn merkle_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Compute a deterministic SHA-256 Merkle root over canonical rule schema
/// constants, categories, severities, and supported language groups.
pub fn compute_rule_merkle_root() -> String {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    leaves.push(merkle_leaf(
        format!(
            "counts:{CORE_PER_CATEGORY}:{EXPANDED_PER_CATEGORY}:{TARGET_PER_CATEGORY}"
        )
        .as_bytes(),
    ));
    for cat in Category::ALL {
        leaves.push(merkle_leaf(
            format!("cat:{}:{}", cat.as_str(), cat.description()).as_bytes(),
        ));
    }
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        leaves.push(merkle_leaf(
            format!("sev:{}:{}", sev.as_str(), sev.sarif_level()).as_bytes(),
        ));
    }
    for lg in LangGroup::ALL_GROUPS {
        leaves.push(merkle_leaf(format!("lang:{}", lg.as_str()).as_bytes()));
    }

    if leaves.is_empty() {
        return hex_encode(&sha256(b"anvarea-empty-merkle"));
    }
    let mut level = leaves;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(merkle_parent(&pair[0], right));
        }
        level = next;
    }
    hex_encode(&level[0])
}

/// Collect runtime anti-reverse-engineering and binary integrity telemetry.
pub fn collect_telemetry(strict_mode: bool) -> AntiReTelemetry {
    let binary_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .or_else(|_| fs::read_link("/proc/self/exe").map(|p| p.display().to_string()))
        .unwrap_or_default();
    let binary_sha256 = current_binary_sha256();
    let machine_fp = machine_fingerprint("anvarea-device-v1");
    let tracer_pid = read_tracer_pid();
    let debugger_detected = tracer_pid != 0;
    let suspicious_env_vars = detect_suspicious_env_vars();
    let preload_detected = !suspicious_env_vars.is_empty();
    let timing_anomaly = check_timing_jitter();
    let rule_merkle_root = compute_rule_merkle_root();

    let mut findings = Vec::new();
    if binary_sha256.len() != 64 {
        findings.push("Unable to compute SHA-256 of running binary".to_string());
    }
    if debugger_detected {
        findings.push(format!("Debugger attached (TracerPid={tracer_pid})"));
    }
    if preload_detected {
        findings.push(format!(
            "Dynamic loader hook environment detected: {}",
            suspicious_env_vars.join(", ")
        ));
    }
    if timing_anomaly {
        findings.push("Timing-jitter anomaly detected during integrity probe".to_string());
    }
    if rule_merkle_root.len() != 64 {
        findings.push("Rule schema Merkle root computation failed".to_string());
    }

    let integrity_ok = binary_sha256.len() == 64
        && rule_merkle_root.len() == 64
        && !debugger_detected
        && !preload_detected
        && !timing_anomaly;

    AntiReTelemetry {
        binary_sha256,
        binary_path,
        machine_fingerprint: machine_fp,
        tracer_pid,
        debugger_detected,
        preload_detected,
        suspicious_env_vars,
        timing_anomaly,
        rule_merkle_root,
        integrity_ok,
        findings,
        strict_mode,
        collected_at_epoch_s: now_epoch_s(),
    }
}

/// Enforce anti-RE policy. Only blocks when `telemetry.strict_mode` is `true`
/// and a debugger, loader hook, timing anomaly, or integrity failure is present.
pub fn enforce_anti_re(telemetry: &AntiReTelemetry) -> Result<(), String> {
    if !telemetry.strict_mode {
        return Ok(());
    }
    if telemetry.debugger_detected
        || telemetry.preload_detected
        || telemetry.timing_anomaly
        || !telemetry.integrity_ok
    {
        let detail = if telemetry.findings.is_empty() {
            "runtime integrity check failed".to_string()
        } else {
            telemetry.findings.join("; ")
        };
        return Err(format!("Anti-RE strict enforcement failed: {detail}"));
    }
    Ok(())
}

/// Repeating-key XOR deobfuscation helper (symmetric with obfuscation).
pub fn deobfuscate_xor(encoded: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return encoded.to_vec();
    }
    encoded
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// Split `secret` into `num_shards` (>= 2) n-of-n XOR shares carrying an
/// 8-byte SHA-256 integrity checksum to avoid storing plaintext key blobs.
pub fn split_secret_shards(secret: &[u8], num_shards: usize) -> Result<Vec<Vec<u8>>, String> {
    if num_shards < 2 {
        return Err("num_shards must be at least 2".to_string());
    }
    let checksum = sha256(secret);
    let mut payload = Vec::with_capacity(secret.len() + 8);
    payload.extend_from_slice(secret);
    payload.extend_from_slice(&checksum[..8]);

    let mut shards = Vec::with_capacity(num_shards);
    let mut last = payload;
    for _ in 0..(num_shards - 1) {
        let mut share = vec![0u8; last.len()];
        random_bytes(&mut share).map_err(|e| format!("failed to generate shard entropy: {e}"))?;
        for (l, s) in last.iter_mut().zip(share.iter()) {
            *l ^= *s;
        }
        shards.push(share);
    }
    shards.push(last);
    Ok(shards)
}

/// Reassemble an n-of-n XOR-shared secret and verify its 8-byte SHA-256 checksum.
pub fn reassemble_secret_shards(shards: &[Vec<u8>]) -> Result<SecretBytes, String> {
    if shards.len() < 2 {
        return Err("at least 2 shards are required".to_string());
    }
    let expected_len = shards[0].len();
    if expected_len < 8 {
        return Err("shard payload shorter than integrity checksum".to_string());
    }
    let mut combined = vec![0u8; expected_len];
    for shard in shards {
        if shard.len() != expected_len {
            return Err("mismatched secret shard lengths".to_string());
        }
        for (acc, b) in combined.iter_mut().zip(shard.iter()) {
            *acc ^= *b;
        }
    }
    let split = expected_len - 8;
    let expected_chk = sha256(&combined[..split]);
    if !ct_eq(&combined[split..], &expected_chk[..8]) {
        return Err("secret shard integrity checksum mismatch".to_string());
    }
    combined.truncate(split);
    Ok(SecretBytes::new(combined))
}

// ============================================================================
// Forensic watermarking
// ============================================================================

/// Derive a deterministic, URL/markup-safe forensic watermark ID.
pub fn derive_watermark_id(tenant_id: &str, license_id: &str, device_fp: &str) -> String {
    let mut input = Vec::new();
    for part in [tenant_id, license_id, device_fp] {
        input.extend_from_slice(&(part.len() as u64).to_le_bytes());
        input.extend_from_slice(part.as_bytes());
    }
    let digest = hmac_sha256(b"anvarea-watermark-v1", &input);
    let hex = hex_encode(&digest);
    format!("anv-wm-{}", &hex[..24])
}

fn sanitize_comment_watermark(watermark_id: &str) -> String {
    let mut clean = String::with_capacity(watermark_id.len());
    for ch in watermark_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':' | '/') {
            clean.push(ch);
        }
    }
    while clean.contains("--") {
        clean = clean.replace("--", "-");
    }
    clean
}

/// Embed a traceable forensic watermark into `content` without breaking the
/// target format's syntax (`json`, `sarif`, `markdown`, `html`, `csv`, `text`).
pub fn embed_watermark(content: &str, watermark_id: &str, format: &str) -> String {
    let fmt = format.trim().to_ascii_lowercase();
    match fmt.as_str() {
        "json" => {
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(content) {
                match &mut val {
                    serde_json::Value::Object(map) => {
                        map.insert(
                            "watermark_id".to_string(),
                            serde_json::Value::String(watermark_id.to_string()),
                        );
                        return serde_json::to_string_pretty(&val)
                            .unwrap_or_else(|_| content.to_string());
                    }
                    other => {
                        let wrapped = serde_json::json!({
                            "watermark_id": watermark_id,
                            "data": other.clone(),
                        });
                        return serde_json::to_string_pretty(&wrapped)
                            .unwrap_or_else(|_| content.to_string());
                    }
                }
            }
            content.to_string()
        }
        "sarif" => {
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(content) {
                if let Some(root) = val.as_object_mut() {
                    let props = root
                        .entry("properties".to_string())
                        .or_insert_with(|| serde_json::json!({}));
                    if let Some(props_obj) = props.as_object_mut() {
                        props_obj.insert(
                            "anvarea_watermark_id".to_string(),
                            serde_json::Value::String(watermark_id.to_string()),
                        );
                    }
                    return serde_json::to_string_pretty(&val)
                        .unwrap_or_else(|_| content.to_string());
                }
            }
            content.to_string()
        }
        "markdown" | "md" => {
            let safe = sanitize_comment_watermark(watermark_id);
            format!("{}\n\n<!-- anvarea-watermark: {safe} -->\n", content.trim_end())
        }
        "html" | "htm" => {
            let safe = sanitize_comment_watermark(watermark_id);
            let marker = format!("<!-- anvarea-watermark: {safe} -->\n");
            let lower = content.to_ascii_lowercase();
            if let Some(idx) = lower.rfind("</body>") {
                let mut out = String::with_capacity(content.len() + marker.len());
                out.push_str(&content[..idx]);
                out.push_str(&marker);
                out.push_str(&content[idx..]);
                out
            } else {
                format!("{}\n{marker}", content.trim_end())
            }
        }
        "csv" => {
            let safe = sanitize_comment_watermark(watermark_id);
            format!("{}\n# anvarea-watermark: {safe}\n", content.trim_end())
        }
        _ => {
            let safe = sanitize_comment_watermark(watermark_id);
            format!("{}\n[anvarea-watermark: {safe}]\n", content.trim_end())
        }
    }
}

/// Extract an embedded forensic watermark ID from supported output formats.
pub fn extract_watermark(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(wm) = val.get("watermark_id").and_then(|v| v.as_str()) {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
            if let Some(wm) = val
                .get("properties")
                .and_then(|p| p.get("anvarea_watermark_id"))
                .and_then(|v| v.as_str())
            {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
            if let Some(wm) = val
                .get("runs")
                .and_then(|r| r.get(0))
                .and_then(|r0| r0.get("properties"))
                .and_then(|p| p.get("anvarea_watermark_id"))
                .and_then(|v| v.as_str())
            {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
        }
    }

    if let Some(start) = content.rfind("<!-- anvarea-watermark: ") {
        let rest = &content[start + "<!-- anvarea-watermark: ".len()..];
        if let Some(end) = rest.find(" -->") {
            let wm = rest[..end].trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    for line in content.lines().rev() {
        if let Some(rest) = line.strip_prefix("# anvarea-watermark: ") {
            let wm = rest.trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    if let Some(start) = content.rfind("[anvarea-watermark: ") {
        let rest = &content[start + "[anvarea-watermark: ".len()..];
        if let Some(end) = rest.find(']') {
            let wm = rest[..end].trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    None
}

/// Verify in constant time that `content` carries `expected_watermark_id`.
pub fn verify_watermark(content: &str, expected_watermark_id: &str) -> bool {
    if expected_watermark_id.is_empty() {
        return false;
    }
    match extract_watermark(content) {
        Some(found) => ct_eq(found.as_bytes(), expected_watermark_id.as_bytes()),
        None => false,
    }
}

// ============================================================================
// Encrypted rule packs (ChaCha20-Poly1305 AEAD + plaintext SHA-256)
// ============================================================================

/// Authenticated, encrypted NDJSON rule pack envelope.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedRulePack {
    pub version: u32,
    pub key_id: String,
    pub nonce_hex: String,
    pub aad_hex: String,
    pub ciphertext_hex: String,
    pub sha256_plaintext: String,
}

fn rule_pack_effective_aad(version: u32, key_id: &str, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + key_id.len() + aad.len());
    out.extend_from_slice(b"anvarea-rulepack\0");
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(key_id.len() as u64).to_le_bytes());
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

/// Encrypt and authenticate an NDJSON rule pack with ChaCha20-Poly1305.
pub fn seal_rule_pack(
    key: &[u8; 32],
    key_id: &str,
    aad: &[u8],
    plaintext_ndjson: &[u8],
) -> Result<EncryptedRulePack, String> {
    let version = 1u32;
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce).map_err(|e| format!("failed to generate rule pack nonce: {e}"))?;

    let aad_eff = rule_pack_effective_aad(version, key_id, aad);
    let ciphertext = chacha20_poly1305_encrypt(key, &nonce, &aad_eff, plaintext_ndjson);
    let sha256_plaintext = sha256_hex(plaintext_ndjson);

    Ok(EncryptedRulePack {
        version,
        key_id: key_id.to_string(),
        nonce_hex: hex_encode(&nonce),
        aad_hex: hex_encode(aad),
        ciphertext_hex: hex_encode(&ciphertext),
        sha256_plaintext,
    })
}

/// Decrypt and verify an encrypted rule pack, returning zeroizing `SecretBytes`.
pub fn open_rule_pack(key: &[u8; 32], pack: &EncryptedRulePack) -> Result<SecretBytes, String> {
    if pack.version != 1 {
        return Err(format!("unsupported encrypted rule pack version: {}", pack.version));
    }
    let nonce_vec =
        hex_decode(&pack.nonce_hex).map_err(|e| format!("invalid rule pack nonce hex: {e}"))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "rule pack nonce must be exactly 12 bytes".to_string())?;
    let aad = hex_decode(&pack.aad_hex).map_err(|e| format!("invalid rule pack AAD hex: {e}"))?;
    let ciphertext = hex_decode(&pack.ciphertext_hex)
        .map_err(|e| format!("invalid rule pack ciphertext hex: {e}"))?;

    let aad_eff = rule_pack_effective_aad(pack.version, &pack.key_id, &aad);
    let plaintext = chacha20_poly1305_decrypt(key, &nonce, &aad_eff, &ciphertext)
        .map_err(|e| format!("rule pack authentication/decryption failed: {e}"))?;

    let secret = SecretBytes::new(plaintext);
    let actual_sha = sha256_hex(secret.as_bytes());
    if !ct_eq(actual_sha.as_bytes(), pack.sha256_plaintext.as_bytes()) {
        return Err("rule pack plaintext SHA-256 verification failed".to_string());
    }
    Ok(secret)
}

// ============================================================================
// Monotonic clock-rollback guard
// ============================================================================

/// Persists a high-water Unix epoch timestamp atomically to detect clock rollback.
pub struct ClockGuard;

impl ClockGuard {
    /// Rejects timestamps more than 300 seconds behind the persisted high-water
    /// mark and atomically advances the state file otherwise.
    pub fn check_and_advance(state_path: &Path, now_epoch_s: u64) -> Result<(), String> {
        let high_water = if state_path.exists() {
            let raw = fs::read_to_string(state_path)
                .map_err(|e| format!("failed to read clock guard state: {e}"))?;
            raw.trim()
                .parse::<u64>()
                .map_err(|e| format!("corrupt clock guard state: {e}"))?
        } else {
            0
        };

        if high_water > 0 && now_epoch_s.saturating_add(MAX_CLOCK_ROLLBACK_S) < high_water {
            return Err(format!(
                "clock rollback detected: now={now_epoch_s}s, high_water={high_water}s, tolerance={MAX_CLOCK_ROLLBACK_S}s"
            ));
        }

        let new_high = high_water.max(now_epoch_s);
        let parent = state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create clock guard directory: {e}"))?;

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = state_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("clock_state");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), String> {
            let mut file = File::create(&tmp_path)
                .map_err(|e| format!("failed to create temp clock guard file: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            file.write_all(format!("{new_high}\n").as_bytes())
                .map_err(|e| format!("failed to write clock guard state: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync clock guard state: {e}"))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp_path, state_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to commit clock guard state: {e}"));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> std::path::PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "anvarea-anti-re-test-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn telemetry_collection_and_enforcement() {
        let t_relaxed = collect_telemetry(false);
        assert_eq!(t_relaxed.binary_sha256.len(), 64);
        assert_eq!(t_relaxed.machine_fingerprint.len(), 64);
        assert_eq!(t_relaxed.rule_merkle_root.len(), 64);
        assert!(t_relaxed.collected_at_epoch_s > 0);
        assert!(enforce_anti_re(&t_relaxed).is_ok());

        // Merkle root must be deterministic across calls.
        assert_eq!(compute_rule_merkle_root(), t_relaxed.rule_merkle_root);

        // Strict mode blocks debugger/preload/tamper signals, relaxed mode allows.
        let mut tampered = t_relaxed.clone();
        tampered.debugger_detected = true;
        tampered.findings.push("simulated debugger".to_string());
        tampered.integrity_ok = false;
        assert!(enforce_anti_re(&tampered).is_ok());

        tampered.strict_mode = true;
        assert!(enforce_anti_re(&tampered).is_err());

        // Same machine fingerprint for same domain, different across domains.
        let fp1 = machine_fingerprint("domain-a");
        let fp2 = machine_fingerprint("domain-a");
        let fp3 = machine_fingerprint("domain-b");
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }

    #[test]
    fn xor_deobfuscation_and_secret_shards() {
        let key = b"anvarea-mask";
        let secret = b"signing-seed-material-123456";
        let masked = deobfuscate_xor(secret, key);
        assert_ne!(masked.as_slice(), secret.as_slice());
        assert_eq!(deobfuscate_xor(&masked, key).as_slice(), secret.as_slice());
        assert_eq!(deobfuscate_xor(secret, &[]).as_slice(), secret.as_slice());

        let mut shards = split_secret_shards(secret, 3).unwrap();
        let recovered = reassemble_secret_shards(&shards).unwrap();
        assert_eq!(recovered.as_bytes(), secret.as_slice());

        // Mutating any shard must fail checksum verification.
        shards[1][0] ^= 0x55;
        assert!(reassemble_secret_shards(&shards).is_err());
        assert!(split_secret_shards(secret, 1).is_err());
    }

    #[test]
    fn watermark_roundtrips_all_formats() {
        let wm = derive_watermark_id("tenant-acme", "lic-001", "device-fp-abc");
        assert!(wm.starts_with("anv-wm-"));
        assert_eq!(wm, derive_watermark_id("tenant-acme", "lic-001", "device-fp-abc"));
        assert_ne!(wm, derive_watermark_id("tenant-other", "lic-001", "device-fp-abc"));

        // JSON
        let json_in = r#"{"score": 92, "findings": []}"#;
        let json_wm = embed_watermark(json_in, &wm, "json");
        let parsed: serde_json::Value = serde_json::from_str(&json_wm).unwrap();
        assert_eq!(parsed["watermark_id"].as_str(), Some(wm.as_str()));
        assert!(verify_watermark(&json_wm, &wm));
        assert!(!verify_watermark(&json_wm, "anv-wm-wrong"));

        // SARIF
        let sarif_in = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"anvarea"}},"results":[]}]}"#;
        let sarif_wm = embed_watermark(sarif_in, &wm, "sarif");
        let parsed_sarif: serde_json::Value = serde_json::from_str(&sarif_wm).unwrap();
        assert_eq!(parsed_sarif["version"].as_str(), Some("2.1.0"));
        assert!(verify_watermark(&sarif_wm, &wm));

        // Markdown
        let md_wm = embed_watermark("# Security Report\n\nAll good.", &wm, "markdown");
        assert!(verify_watermark(&md_wm, &wm));
        assert_eq!(extract_watermark(&md_wm).as_deref(), Some(wm.as_str()));

        // HTML (must insert before </body> and keep document valid)
        let html_in = "<!doctype html><html><body><h1>Report</h1></body></html>";
        let html_wm = embed_watermark(html_in, &wm, "html");
        assert!(html_wm.contains("</body>"));
        assert!(html_wm.find("anvarea-watermark").unwrap() < html_wm.find("</body>").unwrap());
        assert!(verify_watermark(&html_wm, &wm));

        // CSV
        let csv_wm = embed_watermark("id,severity\nSEC-1,high\n", &wm, "csv");
        assert!(verify_watermark(&csv_wm, &wm));

        // Text fallback
        let txt_wm = embed_watermark("plain text output", &wm, "text");
        assert!(verify_watermark(&txt_wm, &wm));
    }

    #[test]
    fn encrypted_rule_pack_seal_open_and_tamper_rejection() {
        let key = [0x42u8; 32];
        let aad = b"tenant=acme;tier=enterprise";
        let ndjson = b"{\"id\":\"R1\",\"pattern\":\"eval\\\\(\"}\n{\"id\":\"R2\",\"pattern\":\"exec\\\\(\"}\n";

        let pack = seal_rule_pack(&key, "key-2026-q4", aad, ndjson).unwrap();
        let opened = open_rule_pack(&key, &pack).unwrap();
        assert_eq!(opened.as_bytes(), ndjson.as_slice());

        // Wrong key
        let wrong_key = [0x43u8; 32];
        assert!(open_rule_pack(&wrong_key, &pack).is_err());

        // Tampered ciphertext
        let mut bad_ct = pack.clone();
        let mut ct_bytes = hex_decode(&bad_ct.ciphertext_hex).unwrap();
        ct_bytes[0] ^= 0x01;
        bad_ct.ciphertext_hex = hex_encode(&ct_bytes);
        assert!(open_rule_pack(&key, &bad_ct).is_err());

        // Tampered key_id (bound into effective AAD)
        let mut bad_kid = pack.clone();
        bad_kid.key_id = "key-swapped".to_string();
        assert!(open_rule_pack(&key, &bad_kid).is_err());

        // Tampered version
        let mut bad_ver = pack.clone();
        bad_ver.version = 2;
        assert!(open_rule_pack(&key, &bad_ver).is_err());

        // Tampered AAD
        let mut bad_aad = pack.clone();
        bad_aad.aad_hex = hex_encode(b"tenant=evil");
        assert!(open_rule_pack(&key, &bad_aad).is_err());

        // Tampered plaintext SHA-256
        let mut bad_sha = pack.clone();
        bad_sha.sha256_plaintext = "0".repeat(64);
        assert!(open_rule_pack(&key, &bad_sha).is_err());
    }

    #[test]
    fn clock_guard_advances_and_rejects_rollback() {
        let dir = temp_path("clock");
        let state = dir.join("state.ts");

        assert!(ClockGuard::check_and_advance(&state, 1_700_000_000).is_ok());
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_500).is_ok());
        // Within 300s tolerance is permitted and preserves high-water mark.
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_200).is_ok());
        // Rollback > 300s below high-water (1_700_000_500) must fail.
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_199).is_err());
        // Advancing again succeeds.
        assert!(ClockGuard::check_and_advance(&state, 1_700_001_000).is_ok());

        // Corrupt state file fails closed.
        fs::write(&state, "not-a-timestamp\n").unwrap();
        assert!(ClockGuard::check_and_advance(&state, 1_700_002_000).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
