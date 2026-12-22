use crate::anti_re::{compute_rule_merkle_root, derive_watermark_id, now_epoch_s, AntiReTelemetry};
use crate::crypto::{
    chacha20_poly1305_encrypt, ct_eq, ed25519_generate_keypair, ed25519_keypair_from_seed,
    ed25519_verify, hex_decode, hex_encode, hkdf_sha256, random_bytes, random_hex, sha256,
    sha256_hex, Ed25519Keypair,
};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_usd, PlanTier, ScanOperation, ScanQuote,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const CHALLENGE_TTL_S: u64 = 120;
pub const PERMIT_TTL_S: u64 = 300;
pub const DEFAULT_LICENSE_TTL_S: u64 = 365 * 24 * 3600;
pub const MAX_REPORT_EXCERPT_BYTES: usize = 16 * 1024;
const MAX_NONCE_HISTORY: usize = 10_000;
const MAX_ALERTS_HISTORY: usize = 5_000;
const STORE_SCHEMA_VERSION: u32 = 1;
const KEY_FILE_NAME: &str = "server_key.json";
const STATE_FILE_NAME: &str = "ledger_state.json";

/// Collision-free, domain-separated, length-prefixed canonical encoding for Ed25519 signatures.
pub fn canonical_bytes(domain: &str, fields: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&(fields.len() as u64).to_be_bytes());
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

pub fn license_signing_bytes(lic: &LicenseRecord) -> Vec<u8> {
    let max_seats = lic.max_seats.to_string();
    let issued_at = lic.issued_at.to_string();
    let expires_at = lic.expires_at.to_string();
    canonical_bytes(
        "anvarea-license-v1",
        &[
            &lic.license_id,
            &lic.tenant_id,
            lic.plan.as_str(),
            &max_seats,
            &issued_at,
            &expires_at,
            &lic.rule_merkle_root,
        ],
    )
}

pub fn challenge_signing_bytes(ch: &SignedChallenge) -> Vec<u8> {
    let server_ts = ch.server_ts.to_string();
    let expires_at = ch.expires_at.to_string();
    canonical_bytes(
        "anvarea-challenge-v1",
        &[
            &ch.nonce,
            &ch.tenant_id,
            &ch.license_id,
            &ch.device_fingerprint,
            &server_ts,
            &expires_at,
        ],
    )
}

pub fn permit_signing_bytes(permit: &SignedScanPermit) -> Vec<u8> {
    let quoted = permit.quoted_micro_usd.to_string();
    let used_inc = if permit.used_included_scan { "1" } else { "0" };
    let issued_at = permit.issued_at.to_string();
    let expires_at = permit.expires_at.to_string();
    canonical_bytes(
        "anvarea-permit-v1",
        &[
            &permit.permit_id,
            &permit.tenant_id,
            &permit.license_id,
            &permit.device_fingerprint,
            &permit.binary_sha256,
            &permit.operation,
            &quoted,
            used_inc,
            &permit.watermark_id,
            &permit.nonce,
            &issued_at,
            &expires_at,
            &permit.wrapped_session_key_nonce_hex,
            &permit.wrapped_session_key_ct_hex,
        ],
    )
}

pub fn receipt_signing_bytes(receipt: &SignedScanReceipt) -> Vec<u8> {
    let billed = receipt.billed_micro_usd.to_string();
    let used_inc = if receipt.used_included_scan { "1" } else { "0" };
    let findings = receipt.findings_count.to_string();
    let files = receipt.actual_files.to_string();
    let loc = receipt.actual_loc.to_string();
    let completed_at = receipt.completed_at.to_string();
    canonical_bytes(
        "anvarea-receipt-v1",
        &[
            &receipt.receipt_id,
            &receipt.permit_id,
            &receipt.tenant_id,
            &receipt.license_id,
            &receipt.operation,
            &billed,
            used_inc,
            &findings,
            &files,
            &loc,
            &receipt.report_sha256,
            &receipt.watermark_id,
            &completed_at,
        ],
    )
}

pub fn derive_session_wrap_key(api_key: &str, nonce: &str, permit_id: &str) -> [u8; 32] {
    let mut salt_input = Vec::with_capacity(nonce.len() + 1 + permit_id.len());
    salt_input.extend_from_slice(nonce.as_bytes());
    salt_input.push(0);
    salt_input.extend_from_slice(permit_id.as_bytes());
    let salt = sha256(&salt_input);
    let ikm = sha256(api_key.as_bytes());
    let mut out = [0u8; 32];
    hkdf_sha256(&salt, &ikm, b"anvarea-session-wrap-v1", &mut out);
    out
}

pub fn session_wrap_aad(
    permit_id: &str,
    tenant_id: &str,
    license_id: &str,
    device_fingerprint: &str,
    nonce: &str,
) -> Vec<u8> {
    canonical_bytes(
        "anvarea-session-aad-v1",
        &[permit_id, tenant_id, license_id, device_fingerprint, nonce],
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub name: String,
    pub plan: PlanTier,
    pub api_key_hash: String,
    pub api_key_prefix: String,
    pub credits_micro_usd: u64,
    pub reserved_micro_usd: u64,
    pub included_scans_remaining: u64,
    pub included_scans_reserved: u64,
    pub total_scans_completed: u64,
    pub total_spent_micro_usd: u64,
    pub max_seats: usize,
    pub active: bool,
    pub created_at: u64,
    pub billing_period_start: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseRecord {
    pub license_id: String,
    pub tenant_id: String,
    pub plan: PlanTier,
    pub max_seats: usize,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub revoked_reason: Option<String>,
    pub revoked_at: Option<u64>,
    pub rule_merkle_root: String,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSeat {
    pub seat_id: String,
    pub license_id: String,
    pub tenant_id: String,
    pub fingerprint: String,
    pub binary_sha256: String,
    pub label: String,
    pub bound_at: u64,
    pub last_seen_at: u64,
    pub revoked: bool,
    pub risk_score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedChallenge {
    pub nonce: String,
    pub tenant_id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub server_ts: u64,
    pub expires_at: u64,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRecord {
    pub nonce: String,
    pub tenant_id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub server_ts: u64,
    pub expires_at: u64,
    pub used: bool,
    pub used_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedScanPermit {
    pub permit_id: String,
    pub tenant_id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub binary_sha256: String,
    pub operation: String,
    pub quoted_micro_usd: u64,
    pub used_included_scan: bool,
    pub watermark_id: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub wrapped_session_key_nonce_hex: String,
    pub wrapped_session_key_ct_hex: String,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermitRecord {
    pub permit_id: String,
    pub tenant_id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub binary_sha256: String,
    pub operation: ScanOperation,
    pub estimated_files: usize,
    pub estimated_loc: usize,
    pub category_count: usize,
    pub quoted_micro_usd: u64,
    pub reserved_micro_usd: u64,
    pub used_included_scan: bool,
    pub watermark_id: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub consumed: bool,
    pub consumed_at: Option<u64>,
    pub receipt_id: Option<String>,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedScanReceipt {
    pub receipt_id: String,
    pub permit_id: String,
    pub tenant_id: String,
    pub license_id: String,
    pub operation: String,
    pub billed_micro_usd: u64,
    pub used_included_scan: bool,
    pub findings_count: usize,
    pub actual_files: usize,
    pub actual_loc: usize,
    pub report_sha256: String,
    pub watermark_id: String,
    pub completed_at: u64,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub entry_id: String,
    pub timestamp: u64,
    pub event_type: String,
    pub tenant_id: String,
    pub license_id: Option<String>,
    pub permit_id: Option<String>,
    pub receipt_id: Option<String>,
    pub operation: Option<String>,
    pub amount_micro_usd: i64,
    pub balance_after_micro_usd: u64,
    pub description: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub alert_id: String,
    pub timestamp: u64,
    pub severity: String,
    pub category: String,
    pub tenant_id: Option<String>,
    pub license_id: Option<String>,
    pub device_fingerprint: Option<String>,
    pub binary_sha256: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub sha256: String,
    pub label: String,
    pub added_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivedReport {
    pub report_id: String,
    pub tenant_id: String,
    pub license_id: String,
    pub permit_id: String,
    pub receipt_id: String,
    pub operation: String,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub actual_files: usize,
    pub actual_loc: usize,
    pub duration_ms: u64,
    pub report_sha256: String,
    pub report_format: String,
    pub report_excerpt: String,
    pub watermark_id: String,
    pub billed_micro_usd: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreMetrics {
    pub auth_challenges_total: u64,
    pub scan_authorizations_total: u64,
    pub scan_completions_total: u64,
    pub insufficient_credits_total: u64,
    pub security_alerts_total: u64,
    pub auth_failures_total: u64,
    pub rate_limit_hits_total: u64,
    pub credits_billed_micro_usd_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceLineItem {
    pub timestamp: u64,
    pub event_type: String,
    pub description: String,
    pub operation: Option<String>,
    pub amount_micro_usd: i64,
    pub amount_display: String,
    pub receipt_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantInvoice {
    pub invoice_id: String,
    pub tenant_id: String,
    pub tenant_name: String,
    pub plan: PlanTier,
    pub generated_at: u64,
    pub currency: String,
    pub monthly_base_micro_usd: u64,
    pub monthly_base_display: String,
    pub total_credits_granted_micro_usd: u64,
    pub total_credits_granted_display: String,
    pub total_scan_charges_micro_usd: u64,
    pub total_scan_charges_display: String,
    pub included_scans_used: u64,
    pub metered_scans_completed: u64,
    pub current_balance_micro_usd: u64,
    pub current_balance_display: String,
    pub ledger_integrity_ok: bool,
    pub line_items: Vec<InvoiceLineItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl StoreError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_string(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ServerKeyFile {
    schema_version: u32,
    seed_hex: String,
    public_key_hex: String,
    created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct LedgerState {
    schema_version: u32,
    admin_key_hash: String,
    tenants: BTreeMap<String, TenantRecord>,
    licenses: BTreeMap<String, LicenseRecord>,
    seats: Vec<DeviceSeat>,
    challenges: BTreeMap<String, ChallengeRecord>,
    permits: BTreeMap<String, PermitRecord>,
    ledger: Vec<LedgerEntry>,
    alerts: Vec<SecurityAlert>,
    allowlist: BTreeMap<String, AllowlistEntry>,
    reports: BTreeMap<String, ArchivedReport>,
    receipts: BTreeMap<String, SignedScanReceipt>,
    metrics: StoreMetrics,
}

impl LedgerState {
    fn empty(admin_key_hash: String) -> Self {
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            admin_key_hash,
            tenants: BTreeMap::new(),
            licenses: BTreeMap::new(),
            seats: Vec::new(),
            challenges: BTreeMap::new(),
            permits: BTreeMap::new(),
            ledger: Vec::new(),
            alerts: Vec::new(),
            allowlist: BTreeMap::new(),
            reports: BTreeMap::new(),
            receipts: BTreeMap::new(),
            metrics: StoreMetrics::default(),
        }
    }
}

pub struct CreateTenantResult {
    pub tenant: TenantRecord,
    pub license: LicenseRecord,
    pub api_key: String,
}

pub struct CompleteScanInput {
    pub permit_id: String,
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

pub struct AuthorizeScanInput {
    pub tenant_id: String,
    pub api_key: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub binary_sha256: String,
    pub nonce: String,
    pub operation: ScanOperation,
    pub estimated_files: usize,
    pub estimated_loc: usize,
    pub category_count: usize,
    pub telemetry: AntiReTelemetry,
    pub require_binary_allowlist: bool,
    pub strict_anti_re: bool,
}

pub struct EnterpriseStore {
    data_dir: PathBuf,
    state_path: PathBuf,
    keypair: Ed25519Keypair,
    public_key_hex: String,
    admin_key_plaintext: String,
    state: Mutex<LedgerState>,
}

pub fn compute_ledger_entry_hash(entry: &LedgerEntry) -> String {
    let seq = entry.seq.to_string();
    let ts = entry.timestamp.to_string();
    let amount = entry.amount_micro_usd.to_string();
    let bal = entry.balance_after_micro_usd.to_string();
    let bytes = canonical_bytes(
        "anvarea-ledger-v1",
        &[
            &seq,
            &entry.entry_id,
            &ts,
            &entry.event_type,
            &entry.tenant_id,
            entry.license_id.as_deref().unwrap_or(""),
            entry.permit_id.as_deref().unwrap_or(""),
            entry.receipt_id.as_deref().unwrap_or(""),
            entry.operation.as_deref().unwrap_or(""),
            &amount,
            &bal,
            &entry.description,
            &entry.prev_hash,
        ],
    );
    sha256_hex(&bytes)
}

/// Verifies the full hash-chained ledger integrity.
/// Returns `(integrity_ok, entry_count, broken_at)`.
pub fn verify_ledger_entries(entries: &[LedgerEntry]) -> (bool, usize, Option<String>) {
    let mut expected_prev = GENESIS_PREV_HASH;
    for (idx, entry) in entries.iter().enumerate() {
        if entry.seq != idx as u64 {
            return (
                false,
                entries.len(),
                Some(format!(
                    "seq {} (expected {idx}): {}",
                    entry.seq, entry.entry_id
                )),
            );
        }
        if !ct_eq(entry.prev_hash.as_bytes(), expected_prev.as_bytes()) {
            return (
                false,
                entries.len(),
                Some(format!("seq {idx} prev_hash mismatch: {}", entry.entry_id)),
            );
        }
        let recomputed = compute_ledger_entry_hash(entry);
        if !ct_eq(entry.entry_hash.as_bytes(), recomputed.as_bytes()) {
            return (
                false,
                entries.len(),
                Some(format!("seq {idx} entry_hash mismatch: {}", entry.entry_id)),
            );
        }
        expected_prev = &entry.entry_hash;
    }
    (true, entries.len(), None)
}

pub fn normalize_sha256_hex(s: &str) -> Result<String, String> {
    let lower = s.trim().to_ascii_lowercase();
    let bytes = hex_decode(&lower).map_err(|_| "invalid hex digest".to_string())?;
    if bytes.len() != 32 {
        return Err("SHA-256 digest must be exactly 64 hex characters".to_string());
    }
    Ok(lower)
}

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "invalid target path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("failed to create data dir: {e}"))?;
    let rand_suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(".{file_name}.{rand_suffix}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp file: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        let perms = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(&tmp_path, perms);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to atomically rename store file: {e}"));
    }
    Ok(())
}

fn load_or_create_keypair(key_path: &Path) -> Result<Ed25519Keypair, String> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)
            .map_err(|e| format!("failed to read server key file: {e}"))?;
        let parsed: ServerKeyFile = serde_json::from_str(&raw)
            .map_err(|e| format!("corrupt server key file: {e}"))?;
        let seed_vec =
            hex_decode(&parsed.seed_hex).map_err(|e| format!("invalid server key seed hex: {e}"))?;
        let seed: [u8; 32] = seed_vec
            .try_into()
            .map_err(|_| "server key seed must be 32 bytes".to_string())?;
        let kp = ed25519_keypair_from_seed(&seed);
        if !ct_eq(kp.public_hex().as_bytes(), parsed.public_key_hex.as_bytes()) {
            return Err("server key file public key mismatch".to_string());
        }
        return Ok(kp);
    }

    let kp = ed25519_generate_keypair().map_err(|e| format!("keygen failed: {e}"))?;
    let key_file = ServerKeyFile {
        schema_version: STORE_SCHEMA_VERSION,
        seed_hex: kp.seed_hex(),
        public_key_hex: kp.public_hex(),
        created_at: now_epoch_s(),
    };
    let encoded =
        serde_json::to_vec_pretty(&key_file).map_err(|e| format!("key serialize failed: {e}"))?;
    write_file_atomic_0600(key_path, &encoded)?;
    Ok(kp)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl EnterpriseStore {
    pub fn open(data_dir: &Path, supplied_admin_key: Option<String>) -> Result<Self, String> {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed to create store dir {}: {e}", data_dir.display()))?;

        #[cfg(unix)]
        {
            let _ = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700));
        }

        let admin_key_plaintext = match supplied_admin_key {
            Some(k) => {
                if k.trim().is_empty() {
                    return Err("admin_key must not be empty".to_string());
                }
                if k.len() < 12 {
                    return Err("admin_key must be at least 12 characters".to_string());
                }
                k
            }
            None => format!("adm_{}", random_hex(32).map_err(|e| format!("rng error: {e}"))?),
        };
        let admin_key_hash = sha256_hex(admin_key_plaintext.as_bytes());

        let key_path = data_dir.join(KEY_FILE_NAME);
        let keypair = load_or_create_keypair(&key_path)?;
        let public_key_hex = keypair.public_hex();

        let state_path = data_dir.join(STATE_FILE_NAME);
        let state = if state_path.exists() {
            let raw = fs::read_to_string(&state_path)
                .map_err(|e| format!("failed to read ledger state: {e}"))?;
            let mut loaded: LedgerState =
                serde_json::from_str(&raw).map_err(|e| format!("corrupt ledger state: {e}"))?;
            loaded.admin_key_hash = admin_key_hash;
            loaded
        } else {
            LedgerState::empty(admin_key_hash)
        };

        let store = Self {
            data_dir: data_dir.to_path_buf(),
            state_path,
            keypair,
            public_key_hex,
            admin_key_plaintext,
            state: Mutex::new(state),
        };
        store.persist_locked(
            &*store
                .state
                .lock()
                .map_err(|_| "store mutex poisoned".to_string())?,
        )?;
        Ok(store)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.keypair.public_key
    }

    pub fn admin_key(&self) -> &str {
        &self.admin_key_plaintext
    }

    fn persist_locked(&self, state: &LedgerState) -> Result<(), String> {
        let bytes =
            serde_json::to_vec_pretty(state).map_err(|e| format!("state serialize error: {e}"))?;
        write_file_atomic_0600(&self.state_path, &bytes)
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, LedgerState>, StoreError> {
        self.state
            .lock()
            .map_err(|_| StoreError::new(500, "internal_error", "store lock poisoned"))
    }

    #[allow(clippy::too_many_arguments)]
    fn push_alert_locked(
        state: &mut LedgerState,
        severity: &str,
        category: &str,
        tenant_id: Option<&str>,
        license_id: Option<&str>,
        device_fingerprint: Option<&str>,
        binary_sha256: Option<&str>,
        message: impl Into<String>,
    ) {
        let id_suffix = random_hex(6).unwrap_or_else(|_| "000000000000".to_string());
        let alert = SecurityAlert {
            alert_id: format!("alt_{id_suffix}"),
            timestamp: now_epoch_s(),
            severity: severity.to_string(),
            category: category.to_string(),
            tenant_id: tenant_id.map(str::to_string),
            license_id: license_id.map(str::to_string),
            device_fingerprint: device_fingerprint.map(str::to_string),
            binary_sha256: binary_sha256.map(str::to_string),
            message: message.into(),
        };
        state.alerts.push(alert);
        state.metrics.security_alerts_total = state.metrics.security_alerts_total.saturating_add(1);
        if state.alerts.len() > MAX_ALERTS_HISTORY {
            let drain_count = state.alerts.len() - MAX_ALERTS_HISTORY;
            state.alerts.drain(0..drain_count);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_ledger_locked(
        state: &mut LedgerState,
        event_type: &str,
        tenant_id: &str,
        license_id: Option<&str>,
        permit_id: Option<&str>,
        receipt_id: Option<&str>,
        operation: Option<&str>,
        amount_micro_usd: i64,
        balance_after_micro_usd: u64,
        description: impl Into<String>,
    ) {
        let seq = state.ledger.len() as u64;
        let prev_hash = state
            .ledger
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
        let id_suffix = random_hex(6).unwrap_or_else(|_| format!("{seq:012x}"));
        let mut entry = LedgerEntry {
            seq,
            entry_id: format!("led_{seq:06}_{id_suffix}"),
            timestamp: now_epoch_s(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            license_id: license_id.map(str::to_string),
            permit_id: permit_id.map(str::to_string),
            receipt_id: receipt_id.map(str::to_string),
            operation: operation.map(str::to_string),
            amount_micro_usd,
            balance_after_micro_usd,
            description: description.into(),
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_ledger_entry_hash(&entry);
        state.ledger.push(entry);
    }

    fn release_expired_permits_locked(state: &mut LedgerState, now: u64) {
        let expired_ids: Vec<String> = state
            .permits
            .iter()
            .filter(|(_, p)| !p.consumed && p.expires_at < now && (p.reserved_micro_usd > 0 || p.used_included_scan))
            .map(|(id, _)| id.clone())
            .collect();

        for id in expired_ids {
            let (tenant_id, license_id, op_str, reserved_micro, used_inc, bal_after) = {
                let Some(permit) = state.permits.get_mut(&id) else {
                    continue;
                };
                let reserved_micro = permit.reserved_micro_usd;
                let used_inc = permit.used_included_scan;
                permit.reserved_micro_usd = 0;
                permit.consumed = true;
                permit.consumed_at = Some(now);
                let bal = if let Some(tenant) = state.tenants.get_mut(&permit.tenant_id) {
                    if used_inc {
                        tenant.included_scans_reserved =
                            tenant.included_scans_reserved.saturating_sub(1);
                    } else {
                        tenant.reserved_micro_usd =
                            tenant.reserved_micro_usd.saturating_sub(reserved_micro);
                    }
                    tenant.credits_micro_usd
                } else {
                    0
                };
                (
                    permit.tenant_id.clone(),
                    permit.license_id.clone(),
                    permit.operation.as_str().to_string(),
                    reserved_micro,
                    used_inc,
                    bal,
                )
            };
            Self::append_ledger_locked(
                state,
                "permit_release",
                &tenant_id,
                Some(&license_id),
                Some(&id),
                None,
                Some(&op_str),
                0,
                bal_after,
                if used_inc {
                    "Released expired included-scan reservation".to_string()
                } else {
                    format!(
                        "Released expired credit reservation {}",
                        format_micro_usd(reserved_micro)
                    )
                },
            );
        }
    }

    fn prune_challenges_locked(state: &mut LedgerState, now: u64) {
        if state.challenges.len() <= MAX_NONCE_HISTORY {
            return;
        }
        let mut candidates: Vec<(u64, String)> = state
            .challenges
            .iter()
            .filter(|(_, c)| c.expires_at < now)
            .map(|(k, c)| (c.expires_at, k.clone()))
            .collect();
        candidates.sort_by_key(|(exp, _)| *exp);
        let to_remove = state.challenges.len().saturating_sub(MAX_NONCE_HISTORY);
        for (_, key) in candidates.into_iter().take(to_remove) {
            state.challenges.remove(&key);
        }
    }

    fn bump_seat_risk_locked(state: &mut LedgerState, license_id: &str, fp: &str, delta: u32) {
        if let Some(seat) = state
            .seats
            .iter_mut()
            .find(|s| s.license_id == license_id && s.fingerprint == fp)
        {
            seat.risk_score = seat.risk_score.saturating_add(delta);
        }
    }

    pub fn verify_admin_key(&self, presented: &str) -> bool {
        let presented_hash = sha256_hex(presented.as_bytes());
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let ok = ct_eq(state.admin_key_hash.as_bytes(), presented_hash.as_bytes());
        if !ok {
            state.metrics.auth_failures_total = state.metrics.auth_failures_total.saturating_add(1);
            Self::push_alert_locked(
                &mut state,
                "high",
                "auth_failure",
                None,
                None,
                None,
                None,
                "Invalid admin API key presented",
            );
            let _ = self.persist_locked(&state);
        }
        ok
    }

    pub fn authenticate_tenant(&self, api_key: &str) -> Result<TenantRecord, StoreError> {
        let key_hash = sha256_hex(api_key.as_bytes());
        let mut state = self.lock_state()?;
        let found = state
            .tenants
            .values()
            .find(|t| ct_eq(t.api_key_hash.as_bytes(), key_hash.as_bytes()))
            .cloned();
        match found {
            Some(tenant) if tenant.active => Ok(tenant),
            Some(tenant) => {
                state.metrics.auth_failures_total =
                    state.metrics.auth_failures_total.saturating_add(1);
                Self::push_alert_locked(
                    &mut state,
                    "medium",
                    "auth_failure",
                    Some(&tenant.tenant_id),
                    None,
                    None,
                    None,
                    "API key belongs to inactive tenant",
                );
                let _ = self.persist_locked(&state);
                Err(StoreError::new(403, "tenant_inactive", "tenant is inactive"))
            }
            None => {
                state.metrics.auth_failures_total =
                    state.metrics.auth_failures_total.saturating_add(1);
                Self::push_alert_locked(
                    &mut state,
                    "medium",
                    "auth_failure",
                    None,
                    None,
                    None,
                    None,
                    "Invalid tenant API key presented",
                );
                let _ = self.persist_locked(&state);
                Err(StoreError::new(401, "unauthorized", "invalid API key"))
            }
        }
    }

    pub fn record_rate_limit_alert(&self, tenant_id: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.metrics.rate_limit_hits_total =
                state.metrics.rate_limit_hits_total.saturating_add(1);
            Self::push_alert_locked(
                &mut state,
                "medium",
                "rate_limit_exceeded",
                Some(tenant_id),
                None,
                None,
                None,
                format!("Sliding-window rate limit exceeded for tenant {tenant_id}"),
            );
            let _ = self.persist_locked(&state);
        }
    }

    pub fn create_tenant(
        &self,
        name: &str,
        plan: PlanTier,
        credits_micro_usd: u64,
        max_seats: usize,
        included_scans_override: Option<u64>,
        license_ttl_s: Option<u64>,
    ) -> Result<CreateTenantResult, StoreError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(StoreError::new(400, "invalid_request", "tenant name must not be empty"));
        }
        if max_seats == 0 {
            return Err(StoreError::new(400, "invalid_request", "max_seats must be >= 1"));
        }
        let now = now_epoch_s();
        let ttl = license_ttl_s.unwrap_or(DEFAULT_LICENSE_TTL_S).max(60);
        let tenant_id = format!(
            "ten_{}",
            random_hex(8).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let license_id = format!(
            "lic_{}",
            random_hex(8).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let api_key = format!(
            "anv_{}",
            random_hex(32).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let api_key_hash = sha256_hex(api_key.as_bytes());
        let api_key_prefix = api_key.chars().take(12).collect::<String>();
        let included_scans = included_scans_override.unwrap_or_else(|| plan.included_scans());

        let tenant = TenantRecord {
            tenant_id: tenant_id.clone(),
            name: trimmed_name.to_string(),
            plan,
            api_key_hash,
            api_key_prefix,
            credits_micro_usd,
            reserved_micro_usd: 0,
            included_scans_remaining: included_scans,
            included_scans_reserved: 0,
            total_scans_completed: 0,
            total_spent_micro_usd: 0,
            max_seats,
            active: true,
            created_at: now,
            billing_period_start: now,
        };

        let mut license = LicenseRecord {
            license_id: license_id.clone(),
            tenant_id: tenant_id.clone(),
            plan,
            max_seats,
            issued_at: now,
            expires_at: now.saturating_add(ttl),
            revoked: false,
            revoked_reason: None,
            revoked_at: None,
            rule_merkle_root: compute_rule_merkle_root(),
            server_sig_hex: String::new(),
        };
        let sig = self.keypair.sign(&license_signing_bytes(&license));
        license.server_sig_hex = hex_encode(&sig);

        let mut state = self.lock_state()?;
        state.tenants.insert(tenant_id.clone(), tenant.clone());
        state.licenses.insert(license_id.clone(), license.clone());
        Self::append_ledger_locked(
            &mut state,
            "license_issued",
            &tenant_id,
            Some(&license_id),
            None,
            None,
            None,
            0,
            credits_micro_usd,
            format!(
                "Issued {} license ({max_seats} seats, {included_scans} included scans) for {trimmed_name}",
                plan.as_str()
            ),
        );
        if credits_micro_usd > 0 {
            let signed_amt = i64::try_from(credits_micro_usd).unwrap_or(i64::MAX);
            Self::append_ledger_locked(
                &mut state,
                "credit_grant",
                &tenant_id,
                Some(&license_id),
                None,
                None,
                None,
                signed_amt,
                credits_micro_usd,
                format!("Initial credit grant {}", format_micro_usd(credits_micro_usd)),
            );
        }
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;

        Ok(CreateTenantResult {
            tenant,
            license,
            api_key,
        })
    }

    pub fn add_credits(
        &self,
        tenant_id: &str,
        amount_micro_usd: u64,
        description: Option<&str>,
    ) -> Result<TenantRecord, StoreError> {
        if amount_micro_usd == 0 {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "amount_micro_usd must be > 0",
            ));
        }
        let mut state = self.lock_state()?;
        let (updated, new_bal) = {
            let tenant = state
                .tenants
                .get_mut(tenant_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
            tenant.credits_micro_usd = tenant
                .credits_micro_usd
                .checked_add(amount_micro_usd)
                .ok_or_else(|| StoreError::new(400, "overflow", "credit balance overflow"))?;
            (tenant.clone(), tenant.credits_micro_usd)
        };
        let signed_amt = i64::try_from(amount_micro_usd).unwrap_or(i64::MAX);
        Self::append_ledger_locked(
            &mut state,
            "credit_grant",
            tenant_id,
            None,
            None,
            None,
            None,
            signed_amt,
            new_bal,
            description
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("Credit top-up {}", format_micro_usd(amount_micro_usd))),
        );
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(updated)
    }

    pub fn revoke_license(
        &self,
        license_id: &str,
        reason: Option<&str>,
    ) -> Result<LicenseRecord, StoreError> {
        let now = now_epoch_s();
        let mut state = self.lock_state()?;
        let (tenant_id, bal, updated) = {
            let lic = state
                .licenses
                .get_mut(license_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "license not found"))?;
            lic.revoked = true;
            lic.revoked_at = Some(now);
            lic.revoked_reason = Some(
                reason
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("revoked by administrator")
                    .to_string(),
            );
            let tid = lic.tenant_id.clone();
            let cloned = lic.clone();
            let bal = state
                .tenants
                .get(&tid)
                .map(|t| t.credits_micro_usd)
                .unwrap_or(0);
            (tid, bal, cloned)
        };
        let desc = format!(
            "Revoked license {license_id}: {}",
            updated.revoked_reason.as_deref().unwrap_or("")
        );
        Self::append_ledger_locked(
            &mut state,
            "license_revoked",
            &tenant_id,
            Some(license_id),
            None,
            None,
            None,
            0,
            bal,
            desc.clone(),
        );
        Self::push_alert_locked(
            &mut state,
            "medium",
            "license_revoked",
            Some(&tenant_id),
            Some(license_id),
            None,
            None,
            desc,
        );
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(updated)
    }

    pub fn add_allowlist(&self, sha256_hex_str: &str, label: Option<&str>) -> Result<AllowlistEntry, StoreError> {
        let norm = normalize_sha256_hex(sha256_hex_str)
            .map_err(|e| StoreError::new(400, "invalid_sha256", e))?;
        let entry = AllowlistEntry {
            sha256: norm.clone(),
            label: label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("approved build")
                .to_string(),
            added_at: now_epoch_s(),
        };
        let mut state = self.lock_state()?;
        state.allowlist.insert(norm, entry.clone());
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(entry)
    }

    pub fn verify_license_signature_locked(&self, lic: &LicenseRecord) -> bool {
        let Ok(sig_bytes) = hex_decode(&lic.server_sig_hex) else {
            return false;
        };
        let Ok(sig) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        ed25519_verify(&self.keypair.public_key, &license_signing_bytes(lic), &sig)
    }

    pub fn activate_seat(
        &self,
        tenant_id: &str,
        license_id: &str,
        fingerprint: &str,
        binary_sha256: &str,
        label: &str,
        require_binary_allowlist: bool,
    ) -> Result<(DeviceSeat, LicenseRecord, usize, usize), StoreError> {
        let fp = fingerprint.trim();
        if fp.is_empty() {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "device_fingerprint must not be empty",
            ));
        }
        let bin_hash = normalize_sha256_hex(binary_sha256)
            .map_err(|e| StoreError::new(400, "invalid_binary_sha256", e))?;
        let now = now_epoch_s();

        let mut state = self.lock_state()?;
        let lic = match state.licenses.get(license_id).cloned() {
            Some(l) if l.tenant_id == tenant_id => l,
            _ => {
                Self::push_alert_locked(
                    &mut state,
                    "high",
                    "invalid_license",
                    Some(tenant_id),
                    Some(license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Attempted activation with unknown or mismatched license",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(403, "invalid_license", "license not found for tenant"));
            }
        };

        if !self.verify_license_signature_locked(&lic) {
            Self::push_alert_locked(
                &mut state,
                "critical",
                "license_signature_invalid",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                "License Ed25519 signature verification failed",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "invalid_license_sig", "license signature invalid"));
        }

        if lic.revoked {
            Self::push_alert_locked(
                &mut state,
                "high",
                "revoked_license",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                "Attempted seat activation on revoked license",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "license_revoked", "license has been revoked"));
        }

        if now > lic.expires_at {
            Self::push_alert_locked(
                &mut state,
                "medium",
                "expired_license",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                "Attempted seat activation on expired license",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "license_expired", "license has expired"));
        }

        if require_binary_allowlist && !state.allowlist.contains_key(&bin_hash) {
            Self::push_alert_locked(
                &mut state,
                "critical",
                "binary_tamper",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                format!("Seat activation rejected: binary SHA-256 {bin_hash} is not on allowlist"),
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(
                403,
                "binary_not_allowlisted",
                "binary SHA-256 is not in the approved build allowlist",
            ));
        }

        // Re-activation of same non-revoked seat refreshes last_seen_at.
        if let Some(idx) = state
            .seats
            .iter()
            .position(|s| s.license_id == license_id && s.fingerprint == fp)
        {
            if state.seats[idx].revoked {
                Self::push_alert_locked(
                    &mut state,
                    "high",
                    "seat_revoked",
                    Some(tenant_id),
                    Some(license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Attempted reactivation of revoked seat",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(403, "seat_revoked", "device seat has been revoked"));
            }
            if !ct_eq(state.seats[idx].binary_sha256.as_bytes(), bin_hash.as_bytes()) {
                state.seats[idx].risk_score = state.seats[idx].risk_score.saturating_add(50);
                Self::push_alert_locked(
                    &mut state,
                    "critical",
                    "binary_tamper",
                    Some(tenant_id),
                    Some(license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Existing seat presented a different binary SHA-256 on re-activation",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(
                    403,
                    "binary_mismatch",
                    "binary SHA-256 differs from previously bound seat binary",
                ));
            }
            state.seats[idx].last_seen_at = now;
            if !label.trim().is_empty() {
                state.seats[idx].label = label.trim().to_string();
            }
            let seat = state.seats[idx].clone();
            let active_count = state
                .seats
                .iter()
                .filter(|s| s.license_id == license_id && !s.revoked)
                .count();
            self.persist_locked(&state)
                .map_err(|e| StoreError::new(500, "persist_error", e))?;
            return Ok((seat, lic.clone(), active_count, lic.max_seats));
        }

        let active_count = state
            .seats
            .iter()
            .filter(|s| s.license_id == license_id && !s.revoked)
            .count();
        if active_count >= lic.max_seats {
            Self::push_alert_locked(
                &mut state,
                "high",
                "seat_limit_exceeded",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                format!(
                    "Seat cloning/overflow blocked: {active_count}/{} seats already active",
                    lic.max_seats
                ),
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(
                403,
                "seat_limit_exceeded",
                format!("maximum seats ({}) reached for license {license_id}", lic.max_seats),
            ));
        }

        let seat = DeviceSeat {
            seat_id: format!(
                "seat_{}",
                random_hex(6).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
            ),
            license_id: license_id.to_string(),
            tenant_id: tenant_id.to_string(),
            fingerprint: fp.to_string(),
            binary_sha256: bin_hash,
            label: if label.trim().is_empty() {
                "workstation".to_string()
            } else {
                label.trim().to_string()
            },
            bound_at: now,
            last_seen_at: now,
            revoked: false,
            risk_score: 0,
        };
        state.seats.push(seat.clone());
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok((seat, lic.clone(), active_count + 1, lic.max_seats))
    }

    pub fn issue_challenge(
        &self,
        tenant_id: &str,
        license_id: &str,
        device_fingerprint: &str,
    ) -> Result<SignedChallenge, StoreError> {
        let fp = device_fingerprint.trim();
        if fp.is_empty() {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "device_fingerprint must not be empty",
            ));
        }
        let now = now_epoch_s();
        let mut state = self.lock_state()?;
        let lic = state.licenses.get(license_id).cloned();
        match lic {
            Some(l) if l.tenant_id == tenant_id => {
                if l.revoked {
                    Self::push_alert_locked(
                        &mut state,
                        "high",
                        "revoked_license",
                        Some(tenant_id),
                        Some(license_id),
                        Some(fp),
                        None,
                        "Challenge requested for revoked license",
                    );
                    let _ = self.persist_locked(&state);
                    return Err(StoreError::new(403, "license_revoked", "license has been revoked"));
                }
                if now > l.expires_at {
                    return Err(StoreError::new(403, "license_expired", "license has expired"));
                }
            }
            _ => {
                return Err(StoreError::new(403, "invalid_license", "license not found for tenant"));
            }
        }

        let nonce = random_hex(24).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
        let expires_at = now.saturating_add(CHALLENGE_TTL_S);
        let mut ch = SignedChallenge {
            nonce: nonce.clone(),
            tenant_id: tenant_id.to_string(),
            license_id: license_id.to_string(),
            device_fingerprint: fp.to_string(),
            server_ts: now,
            expires_at,
            server_sig_hex: String::new(),
        };
        let sig = self.keypair.sign(&challenge_signing_bytes(&ch));
        ch.server_sig_hex = hex_encode(&sig);

        Self::prune_challenges_locked(&mut state, now);
        state.challenges.insert(
            nonce.clone(),
            ChallengeRecord {
                nonce,
                tenant_id: tenant_id.to_string(),
                license_id: license_id.to_string(),
                device_fingerprint: fp.to_string(),
                server_ts: now,
                expires_at,
                used: false,
                used_at: None,
            },
        );
        state.metrics.auth_challenges_total =
            state.metrics.auth_challenges_total.saturating_add(1);
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(ch)
    }

    pub fn authorize_scan(&self, input: AuthorizeScanInput) -> Result<SignedScanPermit, StoreError> {
        let fp = input.device_fingerprint.trim();
        if fp.is_empty() || input.nonce.trim().is_empty() {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "device_fingerprint and nonce are required",
            ));
        }
        let bin_hash = normalize_sha256_hex(&input.binary_sha256)
            .map_err(|e| StoreError::new(400, "invalid_binary_sha256", e))?;
        let now = now_epoch_s();

        let mut state = self.lock_state()?;
        Self::release_expired_permits_locked(&mut state, now);

        // 1. License validation
        let lic = match state.licenses.get(&input.license_id).cloned() {
            Some(l) if l.tenant_id == input.tenant_id => l,
            _ => {
                Self::push_alert_locked(
                    &mut state,
                    "high",
                    "invalid_license",
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Scan authorization attempted with unknown or mismatched license",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(403, "invalid_license", "license not found for tenant"));
            }
        };
        if !self.verify_license_signature_locked(&lic) {
            Self::push_alert_locked(
                &mut state,
                "critical",
                "license_signature_invalid",
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                "Stored license signature verification failed during authorization",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "invalid_license_sig", "license signature invalid"));
        }
        if lic.revoked {
            Self::push_alert_locked(
                &mut state,
                "high",
                "revoked_license",
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                "Scan authorization blocked for revoked license",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "license_revoked", "license has been revoked"));
        }
        if now > lic.expires_at {
            Self::push_alert_locked(
                &mut state,
                "medium",
                "expired_license",
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                "Scan authorization blocked for expired license",
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, "license_expired", "license has expired"));
        }

        // 2. Single-use challenge nonce validation & consumption
        let challenge_check = match state.challenges.get_mut(&input.nonce) {
            None => Err((403, "invalid_nonce", "challenge nonce not found", "high", "invalid_nonce")),
            Some(ch) if ch.used => {
                Err((403, "nonce_replay", "challenge nonce has already been used", "critical", "nonce_replay"))
            }
            Some(ch)
                if ch.tenant_id != input.tenant_id
                    || ch.license_id != input.license_id
                    || !ct_eq(ch.device_fingerprint.as_bytes(), fp.as_bytes()) =>
            {
                ch.used = true;
                ch.used_at = Some(now);
                Err((403, "nonce_mismatch", "challenge nonce binding mismatch", "critical", "nonce_mismatch"))
            }
            Some(ch) if now > ch.expires_at => {
                ch.used = true;
                ch.used_at = Some(now);
                Err((403, "nonce_expired", "challenge nonce expired", "medium", "nonce_expired"))
            }
            Some(ch) => {
                ch.used = true;
                ch.used_at = Some(now);
                Ok(())
            }
        };
        if let Err((status, code, msg, sev, cat)) = challenge_check {
            Self::bump_seat_risk_locked(&mut state, &input.license_id, fp, 30);
            Self::push_alert_locked(
                &mut state,
                sev,
                cat,
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                msg,
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(status, code, msg));
        }

        // 3. Device seat binding verification
        let seat_opt = state
            .seats
            .iter()
            .find(|s| s.license_id == input.license_id && s.fingerprint == fp)
            .cloned();
        let seat = match seat_opt {
            Some(s) if !s.revoked => s,
            Some(_) => {
                Self::push_alert_locked(
                    &mut state,
                    "high",
                    "seat_revoked",
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Scan authorization attempted from revoked device seat",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(403, "seat_revoked", "device seat has been revoked"));
            }
            None => {
                Self::push_alert_locked(
                    &mut state,
                    "high",
                    "device_not_bound",
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    "Scan authorization attempted from unbound device fingerprint",
                );
                let _ = self.persist_locked(&state);
                return Err(StoreError::new(
                    403,
                    "device_not_bound",
                    "device seat is not activated for this license",
                ));
            }
        };

        // 4. Binary SHA-256 allowlist & binding verification
        if input.require_binary_allowlist && !state.allowlist.contains_key(&bin_hash) {
            Self::bump_seat_risk_locked(&mut state, &input.license_id, fp, 60);
            Self::push_alert_locked(
                &mut state,
                "critical",
                "binary_tamper",
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                format!("Tampered or unapproved binary SHA-256 rejected: {bin_hash}"),
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(
                403,
                "binary_not_allowlisted",
                "binary SHA-256 is not on the approved allowlist",
            ));
        }
        if !ct_eq(seat.binary_sha256.as_bytes(), bin_hash.as_bytes()) {
            Self::bump_seat_risk_locked(&mut state, &input.license_id, fp, 60);
            Self::push_alert_locked(
                &mut state,
                "critical",
                "binary_tamper",
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                format!(
                    "Binary SHA-256 mismatch vs bound seat (bound={}, got={bin_hash})",
                    seat.binary_sha256
                ),
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(
                403,
                "binary_tamper",
                "binary SHA-256 does not match bound device seat",
            ));
        }

        // 5. Anti-RE telemetry verification
        let tel = &input.telemetry;
        let mut telemetry_flags: Vec<(&str, String)> = Vec::new();
        if tel.debugger_detected {
            telemetry_flags.push(("debugger_detected", "Debugger attached/detected in telemetry".to_string()));
        }
        if tel.preload_detected {
            telemetry_flags.push(("preload_detected", "Dynamic linker preload/injection hook detected".to_string()));
        }
        if tel.timing_anomaly {
            telemetry_flags.push(("timing_anomaly", "Anti-analysis timing anomaly detected".to_string()));
        }
        if !tel.integrity_ok {
            telemetry_flags.push(("integrity_failure", "Client reported failed integrity_ok check".to_string()));
        }
        if !tel.binary_sha256.is_empty()
            && !ct_eq(
                tel.binary_sha256.to_ascii_lowercase().as_bytes(),
                bin_hash.as_bytes(),
            )
        {
            telemetry_flags.push((
                "binary_tamper",
                "Telemetry binary_sha256 disagrees with request binary_sha256".to_string(),
            ));
        }
        if !tel.machine_fingerprint.is_empty()
            && !ct_eq(tel.machine_fingerprint.as_bytes(), fp.as_bytes())
        {
            telemetry_flags.push((
                "device_mismatch",
                "Telemetry machine_fingerprint disagrees with request device_fingerprint".to_string(),
            ));
        }
        if input.strict_anti_re {
            if tel.tracer_pid != 0 {
                telemetry_flags.push((
                    "debugger_detected",
                    format!("Strict anti-RE: non-zero TracerPid {}", tel.tracer_pid),
                ));
            }
            if !tel.suspicious_env_vars.is_empty() {
                telemetry_flags.push((
                    "preload_detected",
                    format!(
                        "Strict anti-RE: suspicious env vars {:?}",
                        tel.suspicious_env_vars
                    ),
                ));
            }
        }
        if !telemetry_flags.is_empty() {
            let primary_cat = telemetry_flags[0].0;
            let combined_msg = telemetry_flags
                .iter()
                .map(|(_, m)| m.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            Self::bump_seat_risk_locked(&mut state, &input.license_id, fp, 50);
            Self::push_alert_locked(
                &mut state,
                "critical",
                primary_cat,
                Some(&input.tenant_id),
                Some(&input.license_id),
                Some(fp),
                Some(&bin_hash),
                combined_msg.clone(),
            );
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(403, primary_cat, combined_msg));
        }

        // 6. Server-authoritative quote & atomic reservation
        let plan = state
            .tenants
            .get(&input.tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?
            .plan;
        let quote: ScanQuote = estimate_scan_quote(
            plan,
            input.operation,
            input.estimated_files,
            input.estimated_loc,
            input.category_count,
        );

        let used_included_scan;
        let reserved_micro_usd;
        {
            let tenant = state
                .tenants
                .get_mut(&input.tenant_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
            if tenant.included_scans_remaining > tenant.included_scans_reserved {
                tenant.included_scans_reserved = tenant.included_scans_reserved.saturating_add(1);
                used_included_scan = true;
                reserved_micro_usd = 0;
            } else {
                let available = tenant
                    .credits_micro_usd
                    .saturating_sub(tenant.reserved_micro_usd);
                if available < quote.total_micro_usd {
                    state.metrics.insufficient_credits_total =
                        state.metrics.insufficient_credits_total.saturating_add(1);
                    let required = quote.total_micro_usd;
                    let _ = self.persist_locked(&state);
                    return Err(StoreError::new(
                        402,
                        "insufficient_credits",
                        format!(
                            "insufficient prepaid credits: required {}, available {}",
                            format_micro_usd(required),
                            format_micro_usd(available)
                        ),
                    )
                    .with_details(serde_json::json!({
                        "required_micro_usd": required,
                        "available_micro_usd": available,
                        "required_display": format_micro_usd(required),
                        "available_display": format_micro_usd(available),
                    })));
                }
                tenant.reserved_micro_usd = tenant
                    .reserved_micro_usd
                    .saturating_add(quote.total_micro_usd);
                used_included_scan = false;
                reserved_micro_usd = quote.total_micro_usd;
            }
        }

        // Update seat last_seen_at
        if let Some(s) = state
            .seats
            .iter_mut()
            .find(|s| s.license_id == input.license_id && s.fingerprint == fp)
        {
            s.last_seen_at = now;
        }

        // 7. Build Ed25519-signed permit & HKDF-wrapped ephemeral session key
        let permit_id = format!(
            "prm_{}",
            random_hex(12).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let watermark_id = derive_watermark_id(&input.tenant_id, &input.license_id, fp);
        let expires_at = now.saturating_add(PERMIT_TTL_S);

        let mut session_key = [0u8; 32];
        let mut wrap_nonce = [0u8; 12];
        random_bytes(&mut session_key)
            .map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
        random_bytes(&mut wrap_nonce)
            .map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
        let wrap_key = derive_session_wrap_key(&input.api_key, &input.nonce, &permit_id);
        let aad = session_wrap_aad(
            &permit_id,
            &input.tenant_id,
            &input.license_id,
            fp,
            &input.nonce,
        );
        let wrapped_ct = chacha20_poly1305_encrypt(&wrap_key, &wrap_nonce, &aad, &session_key);
        // Volatile best-effort wipe of plaintext ephemeral key on server stack
        for b in &mut session_key {
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }

        let mut permit = SignedScanPermit {
            permit_id: permit_id.clone(),
            tenant_id: input.tenant_id.clone(),
            license_id: input.license_id.clone(),
            device_fingerprint: fp.to_string(),
            binary_sha256: bin_hash.clone(),
            operation: input.operation.as_str().to_string(),
            quoted_micro_usd: quote.total_micro_usd,
            used_included_scan,
            watermark_id: watermark_id.clone(),
            nonce: input.nonce.clone(),
            issued_at: now,
            expires_at,
            wrapped_session_key_nonce_hex: hex_encode(&wrap_nonce),
            wrapped_session_key_ct_hex: hex_encode(&wrapped_ct),
            server_sig_hex: String::new(),
        };
        let sig = self.keypair.sign(&permit_signing_bytes(&permit));
        permit.server_sig_hex = hex_encode(&sig);

        state.permits.insert(
            permit_id.clone(),
            PermitRecord {
                permit_id,
                tenant_id: input.tenant_id,
                license_id: input.license_id,
                device_fingerprint: fp.to_string(),
                binary_sha256: bin_hash,
                operation: input.operation,
                estimated_files: input.estimated_files,
                estimated_loc: input.estimated_loc,
                category_count: quote.category_count,
                quoted_micro_usd: quote.total_micro_usd,
                reserved_micro_usd,
                used_included_scan,
                watermark_id,
                nonce: input.nonce,
                issued_at: now,
                expires_at,
                consumed: false,
                consumed_at: None,
                receipt_id: None,
                server_sig_hex: permit.server_sig_hex.clone(),
            },
        );
        state.metrics.scan_authorizations_total =
            state.metrics.scan_authorizations_total.saturating_add(1);
        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(permit)
    }

    pub fn complete_scan(
        &self,
        tenant_id: &str,
        input: CompleteScanInput,
    ) -> Result<SignedScanReceipt, StoreError> {
        let now = now_epoch_s();
        let report_sha = normalize_sha256_hex(&input.report_sha256)
            .map_err(|e| StoreError::new(400, "invalid_report_sha256", e))?;

        let mut state = self.lock_state()?;
        let permit_snapshot = match state.permits.get(&input.permit_id) {
            Some(p) if p.tenant_id == tenant_id => p.clone(),
            _ => {
                return Err(StoreError::new(
                    404,
                    "permit_not_found",
                    "scan permit not found for tenant",
                ));
            }
        };

        if permit_snapshot.consumed {
            return Err(StoreError::new(
                409,
                "permit_consumed",
                "scan permit has already been consumed",
            ));
        }

        if now > permit_snapshot.expires_at {
            // Release reservation on expired permit
            if let Some(p) = state.permits.get_mut(&input.permit_id) {
                p.consumed = true;
                p.consumed_at = Some(now);
                p.reserved_micro_usd = 0;
            }
            if let Some(tenant) = state.tenants.get_mut(tenant_id) {
                if permit_snapshot.used_included_scan {
                    tenant.included_scans_reserved =
                        tenant.included_scans_reserved.saturating_sub(1);
                } else {
                    tenant.reserved_micro_usd = tenant
                        .reserved_micro_usd
                        .saturating_sub(permit_snapshot.reserved_micro_usd);
                }
            }
            let _ = self.persist_locked(&state);
            return Err(StoreError::new(
                403,
                "permit_expired",
                "scan permit has expired",
            ));
        }

        let plan = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?
            .plan;
        let final_quote = estimate_scan_quote(
            plan,
            permit_snapshot.operation,
            input.actual_files,
            input.actual_loc,
            permit_snapshot.category_count,
        );

        let billed_micro_usd: u64;
        let balance_after: u64;
        {
            let tenant = state
                .tenants
                .get_mut(tenant_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
            if permit_snapshot.used_included_scan {
                billed_micro_usd = 0;
                tenant.included_scans_reserved =
                    tenant.included_scans_reserved.saturating_sub(1);
                tenant.included_scans_remaining =
                    tenant.included_scans_remaining.saturating_sub(1);
            } else {
                // Reconcile capped cleanly at the authorized reservation.
                billed_micro_usd = final_quote
                    .total_micro_usd
                    .min(permit_snapshot.reserved_micro_usd);
                tenant.reserved_micro_usd = tenant
                    .reserved_micro_usd
                    .saturating_sub(permit_snapshot.reserved_micro_usd);
                tenant.credits_micro_usd = tenant
                    .credits_micro_usd
                    .saturating_sub(billed_micro_usd);
                tenant.total_spent_micro_usd = tenant
                    .total_spent_micro_usd
                    .saturating_add(billed_micro_usd);
            }
            tenant.total_scans_completed = tenant.total_scans_completed.saturating_add(1);
            balance_after = tenant.credits_micro_usd;
        }

        let receipt_id = format!(
            "rcp_{}",
            random_hex(12).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let report_id = format!(
            "rpt_{}",
            random_hex(10).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );

        let mut receipt = SignedScanReceipt {
            receipt_id: receipt_id.clone(),
            permit_id: permit_snapshot.permit_id.clone(),
            tenant_id: tenant_id.to_string(),
            license_id: permit_snapshot.license_id.clone(),
            operation: permit_snapshot.operation.as_str().to_string(),
            billed_micro_usd,
            used_included_scan: permit_snapshot.used_included_scan,
            findings_count: input.findings_count,
            actual_files: input.actual_files,
            actual_loc: input.actual_loc,
            report_sha256: report_sha.clone(),
            watermark_id: permit_snapshot.watermark_id.clone(),
            completed_at: now,
            server_sig_hex: String::new(),
        };
        let sig = self.keypair.sign(&receipt_signing_bytes(&receipt));
        receipt.server_sig_hex = hex_encode(&sig);

        if let Some(p) = state.permits.get_mut(&input.permit_id) {
            p.consumed = true;
            p.consumed_at = Some(now);
            p.reserved_micro_usd = 0;
            p.receipt_id = Some(receipt_id.clone());
        }

        let archived = ArchivedReport {
            report_id: report_id.clone(),
            tenant_id: tenant_id.to_string(),
            license_id: permit_snapshot.license_id.clone(),
            permit_id: permit_snapshot.permit_id.clone(),
            receipt_id: receipt_id.clone(),
            operation: permit_snapshot.operation.as_str().to_string(),
            findings_count: input.findings_count,
            critical_count: input.critical_count,
            high_count: input.high_count,
            actual_files: input.actual_files,
            actual_loc: input.actual_loc,
            duration_ms: input.duration_ms,
            report_sha256: report_sha,
            report_format: truncate_utf8(&input.report_format, 64),
            report_excerpt: truncate_utf8(&input.report_excerpt, MAX_REPORT_EXCERPT_BYTES),
            watermark_id: permit_snapshot.watermark_id.clone(),
            billed_micro_usd,
            created_at: now,
        };
        state.reports.insert(report_id, archived);
        state.receipts.insert(receipt_id.clone(), receipt.clone());

        let (event_type, signed_amount, desc) = if permit_snapshot.used_included_scan {
            (
                "scan_included",
                0i64,
                format!(
                    "Included {} scan ({} files, {} LOC, {} findings)",
                    permit_snapshot.operation.as_str(),
                    input.actual_files,
                    input.actual_loc,
                    input.findings_count
                ),
            )
        } else {
            let neg = -i64::try_from(billed_micro_usd).unwrap_or(i64::MAX);
            (
                "scan_charge",
                neg,
                format!(
                    "Metered {} scan ({} files, {} LOC, {} findings) billed {}",
                    permit_snapshot.operation.as_str(),
                    input.actual_files,
                    input.actual_loc,
                    input.findings_count,
                    format_micro_usd(billed_micro_usd)
                ),
            )
        };
        Self::append_ledger_locked(
            &mut state,
            event_type,
            tenant_id,
            Some(&permit_snapshot.license_id),
            Some(&permit_snapshot.permit_id),
            Some(&receipt_id),
            Some(permit_snapshot.operation.as_str()),
            signed_amount,
            balance_after,
            desc,
        );
        state.metrics.scan_completions_total =
            state.metrics.scan_completions_total.saturating_add(1);
        state.metrics.credits_billed_micro_usd_total = state
            .metrics
            .credits_billed_micro_usd_total
            .saturating_add(billed_micro_usd);

        self.persist_locked(&state)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        Ok(receipt)
    }

    pub fn verify_ledger_integrity(&self) -> (bool, usize, Option<String>) {
        let Ok(state) = self.state.lock() else {
            return (false, 0, Some("store mutex poisoned".to_string()));
        };
        verify_ledger_entries(&state.ledger)
    }

    pub fn ledger_snapshot(&self) -> Result<(bool, usize, Option<String>, Vec<LedgerEntry>), StoreError> {
        let state = self.lock_state()?;
        let (ok, count, broken_at) = verify_ledger_entries(&state.ledger);
        Ok((ok, count, broken_at, state.ledger.clone()))
    }

    pub fn list_alerts(&self, limit: Option<usize>) -> Result<Vec<SecurityAlert>, StoreError> {
        let state = self.lock_state()?;
        let alerts = match limit {
            Some(l) if l < state.alerts.len() => {
                state.alerts[state.alerts.len() - l..].to_vec()
            }
            _ => state.alerts.clone(),
        };
        Ok(alerts)
    }

    pub fn usage_for_tenant(&self, tenant_id: &str) -> Result<serde_json::Value, StoreError> {
        let now = now_epoch_s();
        let mut state = self.lock_state()?;
        Self::release_expired_permits_locked(&mut state, now);
        let tenant = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
        let available = tenant
            .credits_micro_usd
            .saturating_sub(tenant.reserved_micro_usd);
        let licenses: Vec<&LicenseRecord> = state
            .licenses
            .values()
            .filter(|l| l.tenant_id == tenant_id)
            .collect();
        let active_seats = state
            .seats
            .iter()
            .filter(|s| s.tenant_id == tenant_id && !s.revoked)
            .count();
        let seats: Vec<&DeviceSeat> = state
            .seats
            .iter()
            .filter(|s| s.tenant_id == tenant_id)
            .collect();

        Ok(serde_json::json!({
            "tenant_id": tenant.tenant_id,
            "name": tenant.name,
            "plan": tenant.plan,
            "credits_micro_usd": tenant.credits_micro_usd,
            "reserved_micro_usd": tenant.reserved_micro_usd,
            "available_micro_usd": available,
            "credits_display": format_micro_usd(tenant.credits_micro_usd),
            "available_display": format_micro_usd(available),
            "included_scans_remaining": tenant.included_scans_remaining,
            "included_scans_reserved": tenant.included_scans_reserved,
            "total_scans_completed": tenant.total_scans_completed,
            "total_spent_micro_usd": tenant.total_spent_micro_usd,
            "total_spent_display": format_micro_usd(tenant.total_spent_micro_usd),
            "max_seats": tenant.max_seats,
            "active_seats": active_seats,
            "licenses": licenses,
            "seats": seats,
        }))
    }

    pub fn invoice_for_tenant(&self, tenant_id: &str) -> Result<TenantInvoice, StoreError> {
        let state = self.lock_state()?;
        let tenant = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
        let (integrity_ok, _, _) = verify_ledger_entries(&state.ledger);

        let mut total_credits_granted: u64 = 0;
        let mut total_scan_charges: u64 = 0;
        let mut included_scans_used: u64 = 0;
        let mut metered_scans_completed: u64 = 0;
        let mut line_items = Vec::new();

        for entry in state.ledger.iter().filter(|e| e.tenant_id == tenant_id) {
            match entry.event_type.as_str() {
                "credit_grant" if entry.amount_micro_usd > 0 => {
                    total_credits_granted =
                        total_credits_granted.saturating_add(entry.amount_micro_usd as u64);
                }
                "scan_charge" => {
                    metered_scans_completed = metered_scans_completed.saturating_add(1);
                    if entry.amount_micro_usd < 0 {
                        total_scan_charges = total_scan_charges
                            .saturating_add(entry.amount_micro_usd.unsigned_abs());
                    }
                }
                "scan_included" => {
                    included_scans_used = included_scans_used.saturating_add(1);
                }
                _ => {}
            }
            line_items.push(InvoiceLineItem {
                timestamp: entry.timestamp,
                event_type: entry.event_type.clone(),
                description: entry.description.clone(),
                operation: entry.operation.clone(),
                amount_micro_usd: entry.amount_micro_usd,
                amount_display: crate::enterprise::pricing::format_signed_micro_usd(
                    entry.amount_micro_usd,
                ),
                receipt_id: entry.receipt_id.clone(),
            });
        }

        let inv_id_suffix = random_hex(6).unwrap_or_else(|_| "000000".to_string());
        let monthly_base = tenant.plan.monthly_base_micro_usd();
        Ok(TenantInvoice {
            invoice_id: format!("inv_{inv_id_suffix}"),
            tenant_id: tenant.tenant_id.clone(),
            tenant_name: tenant.name.clone(),
            plan: tenant.plan,
            generated_at: now_epoch_s(),
            currency: "USD".to_string(),
            monthly_base_micro_usd: monthly_base,
            monthly_base_display: format_micro_usd(monthly_base),
            total_credits_granted_micro_usd: total_credits_granted,
            total_credits_granted_display: format_micro_usd(total_credits_granted),
            total_scan_charges_micro_usd: total_scan_charges,
            total_scan_charges_display: format_micro_usd(total_scan_charges),
            included_scans_used,
            metered_scans_completed,
            current_balance_micro_usd: tenant.credits_micro_usd,
            current_balance_display: format_micro_usd(tenant.credits_micro_usd),
            ledger_integrity_ok: integrity_ok,
            line_items,
        })
    }

    pub fn list_reports_for_tenant(&self, tenant_id: &str) -> Result<Vec<ArchivedReport>, StoreError> {
        let state = self.lock_state()?;
        let mut reports: Vec<ArchivedReport> = state
            .reports
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect();
        reports.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(reports)
    }

    pub fn get_report_for_tenant(
        &self,
        tenant_id: &str,
        report_id: &str,
    ) -> Result<(ArchivedReport, Option<SignedScanReceipt>), StoreError> {
        let state = self.lock_state()?;
        let report = state
            .reports
            .get(report_id)
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .ok_or_else(|| StoreError::new(404, "not_found", "report not found"))?;
        let receipt = state.receipts.get(&report.receipt_id).cloned();
        Ok((report, receipt))
    }

    pub fn verify_receipt_record(&self, receipt: &SignedScanReceipt) -> (bool, bool) {
        let sig_ok = match hex_decode(&receipt.server_sig_hex) {
            Ok(bytes) => match <[u8; 64]>::try_from(bytes.as_slice()) {
                Ok(sig) => ed25519_verify(
                    &self.keypair.public_key,
                    &receipt_signing_bytes(receipt),
                    &sig,
                ),
                Err(_) => false,
            },
            Err(_) => false,
        };
        let recorded = self
            .state
            .lock()
            .ok()
            .and_then(|s| s.receipts.get(&receipt.receipt_id).cloned())
            .map(|stored| {
                ct_eq(
                    stored.server_sig_hex.as_bytes(),
                    receipt.server_sig_hex.as_bytes(),
                ) && stored.permit_id == receipt.permit_id
                    && stored.report_sha256 == receipt.report_sha256
            })
            .unwrap_or(false);
        (sig_ok, recorded)
    }

    pub fn prometheus_metrics(&self) -> String {
        let Ok(state) = self.state.lock() else {
            return "anvarea_up 0\n".to_string();
        };
        let (integrity_ok, ledger_count, _) = verify_ledger_entries(&state.ledger);
        let revoked_licenses = state.licenses.values().filter(|l| l.revoked).count();
        let active_seats = state.seats.iter().filter(|s| !s.revoked).count();
        let m = &state.metrics;
        format!(
            "# HELP anvarea_up Enterprise server availability.\n\
# TYPE anvarea_up gauge\n\
anvarea_up 1\n\
# HELP anvarea_tenants_total Total registered tenants.\n\
# TYPE anvarea_tenants_total gauge\n\
anvarea_tenants_total {}\n\
# HELP anvarea_licenses_total Total issued licenses.\n\
# TYPE anvarea_licenses_total gauge\n\
anvarea_licenses_total {}\n\
# HELP anvarea_licenses_revoked_total Total revoked licenses.\n\
# TYPE anvarea_licenses_revoked_total gauge\n\
anvarea_licenses_revoked_total {}\n\
# HELP anvarea_active_seats_total Total active bound device seats.\n\
# TYPE anvarea_active_seats_total gauge\n\
anvarea_active_seats_total {}\n\
# HELP anvarea_allowlist_entries_total Approved binary SHA-256 entries.\n\
# TYPE anvarea_allowlist_entries_total gauge\n\
anvarea_allowlist_entries_total {}\n\
# HELP anvarea_auth_challenges_total Total attestation challenges issued.\n\
# TYPE anvarea_auth_challenges_total counter\n\
anvarea_auth_challenges_total {}\n\
# HELP anvarea_scan_authorizations_total Total scan permits issued.\n\
# TYPE anvarea_scan_authorizations_total counter\n\
anvarea_scan_authorizations_total {}\n\
# HELP anvarea_scan_completions_total Total completed scans.\n\
# TYPE anvarea_scan_completions_total counter\n\
anvarea_scan_completions_total {}\n\
# HELP anvarea_insufficient_credits_total Total 402 insufficient credit rejections.\n\
# TYPE anvarea_insufficient_credits_total counter\n\
anvarea_insufficient_credits_total {}\n\
# HELP anvarea_security_alerts_total Total anti-piracy/security alerts recorded.\n\
# TYPE anvarea_security_alerts_total counter\n\
anvarea_security_alerts_total {}\n\
# HELP anvarea_auth_failures_total Total authentication failures.\n\
# TYPE anvarea_auth_failures_total counter\n\
anvarea_auth_failures_total {}\n\
# HELP anvarea_rate_limit_hits_total Total rate-limit rejections.\n\
# TYPE anvarea_rate_limit_hits_total counter\n\
anvarea_rate_limit_hits_total {}\n\
# HELP anvarea_ledger_entries_total Total hash-chained ledger entries.\n\
# TYPE anvarea_ledger_entries_total gauge\n\
anvarea_ledger_entries_total {}\n\
# HELP anvarea_ledger_integrity_ok Ledger hash-chain integrity status (1=ok, 0=tampered).\n\
# TYPE anvarea_ledger_integrity_ok gauge\n\
anvarea_ledger_integrity_ok {}\n\
# HELP anvarea_credits_billed_micro_usd_total Total billed micro-USD across completed scans.\n\
# TYPE anvarea_credits_billed_micro_usd_total counter\n\
anvarea_credits_billed_micro_usd_total {}\n",
            state.tenants.len(),
            state.licenses.len(),
            revoked_licenses,
            active_seats,
            state.allowlist.len(),
            m.auth_challenges_total,
            m.scan_authorizations_total,
            m.scan_completions_total,
            m.insufficient_credits_total,
            m.security_alerts_total,
            m.auth_failures_total,
            m.rate_limit_hits_total,
            ledger_count,
            if integrity_ok { 1 } else { 0 },
            m.credits_billed_micro_usd_total,
        )
    }

    pub fn health_summary(&self) -> serde_json::Value {
        let (ok, count, _) = self.verify_ledger_integrity();
        serde_json::json!({
            "ok": true,
            "service": "anvarea-enterprise",
            "version": env!("CARGO_PKG_VERSION"),
            "public_key_hex": self.public_key_hex,
            "ledger_integrity_ok": ok,
            "ledger_entry_count": count,
            "timestamp": now_epoch_s(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anvarea-store-test-{name}-{}",
            random_hex(6).unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_random_admin_key_and_hashed_api_keys() {
        let dir = temp_dir("keys");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        assert!(store.admin_key().starts_with("adm_"));
        assert!(store.admin_key().len() >= 68);
        assert!(store.verify_admin_key(store.admin_key()));
        assert!(!store.verify_admin_key("wrong-key"));

        let created = store
            .create_tenant("Acme", PlanTier::Growth, 50_000_000, 2, Some(0), None)
            .unwrap();
        assert!(created.api_key.starts_with("anv_"));

        // Ensure plaintext API key & admin key are never written to disk!
        let state_raw = fs::read_to_string(dir.join(STATE_FILE_NAME)).unwrap();
        assert!(!state_raw.contains(&created.api_key));
        assert!(!state_raw.contains(store.admin_key()));
        assert!(state_raw.contains(&sha256_hex(created.api_key.as_bytes())));

        #[cfg(unix)]
        {
            let mode = fs::metadata(dir.join(KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ledger_hash_chain_tamper_detection() {
        let dir = temp_dir("tamper");
        let store = EnterpriseStore::open(&dir, Some("super-secret-admin-key".to_string())).unwrap();
        let created = store
            .create_tenant("TamperCorp", PlanTier::PayAsYouGo, 10_000_000, 1, None, None)
            .unwrap();
        store
            .add_credits(&created.tenant.tenant_id, 5_000_000, Some("topup"))
            .unwrap();

        let (ok, count, broken) = store.verify_ledger_integrity();
        assert!(ok);
        assert_eq!(count, 3); // license_issued, initial credit_grant, topup
        assert!(broken.is_none());

        // Tamper with amount in memory and confirm verification fails
        {
            let mut state = store.state.lock().unwrap();
            state.ledger[1].amount_micro_usd += 1;
        }
        let (ok2, _, broken2) = store.verify_ledger_integrity();
        assert!(!ok2);
        assert!(broken2.unwrap().contains("seq 1"));

        // Restore entry hash without updating next entry's prev_hash -> chain break caught
        {
            let mut state = store.state.lock().unwrap();
            let recomputed = compute_ledger_entry_hash(&state.ledger[1]);
            state.ledger[1].entry_hash = recomputed;
        }
        let (ok3, _, broken3) = store.verify_ledger_integrity();
        assert!(!ok3);
        assert!(broken3.unwrap().contains("prev_hash mismatch"));

        let _ = fs::remove_dir_all(&dir);
    }
}
