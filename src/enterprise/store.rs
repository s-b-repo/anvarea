use crate::anti_re::{compute_rule_merkle_root, derive_watermark_id, now_epoch_s, AntiReTelemetry};
use crate::crypto::{
    chacha20_poly1305_encrypt, ct_eq, ed25519_generate_keypair, ed25519_keypair_from_seed,
    ed25519_verify, hex_decode, hex_encode, hkdf_sha256, random_bytes, random_hex, sha256,
    sha256_hex, Ed25519Keypair,
};
use crate::enterprise::payments::{
    epoch_year_utc, format_credit_note_number, format_sequential_invoice_number,
    AutoRechargeConfig, CreditNote, IdempotencyRecord, PaymentRecord, PaymentStatus, RefundRecord,
    ScanEntitlement, WebhookEventRecord,
};
use crate::enterprise::pricing::{
    estimate_scan_quote, format_micro_currency, format_micro_usd, format_signed_micro_usd,
    BillingAddress, Currency, PlanTier, ScanOperation, ScanQuote, TaxConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const CHALLENGE_TTL_S: u64 = 120;
pub const PERMIT_TTL_S: u64 = 300;
pub const PERMIT_CANCEL_GRACE_S: u64 = 60;
pub const DEFAULT_LICENSE_TTL_S: u64 = 365 * 24 * 3600;
pub const MAX_LICENSE_TTL_S: u64 = 10 * 365 * 24 * 3600;
pub const BILLING_PERIOD_S: u64 = 30 * 24 * 3600;
pub const MAX_REPORT_EXCERPT_BYTES: usize = 16 * 1024;
pub const MAX_TENANT_NAME_BYTES: usize = 128;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_SEATS_LIMIT: usize = 100_000;
pub const MAX_LIVE_CHALLENGES_PER_LICENSE: usize = 64;
const MAX_NONCE_HISTORY: usize = 10_000;
const MAX_ALERTS_HISTORY: usize = 5_000;
const MAX_VOLATILE_ALERTS: usize = 1_000;
const MAX_IDEMPOTENCY_RECORDS: usize = 10_000;
const MAX_WEBHOOK_EVENTS: usize = 20_000;
const IDEMPOTENCY_TTL_S: u64 = 24 * 3600;
const VOLATILE_FLUSH_INTERVAL_S: u64 = 30;
const STORE_SCHEMA_VERSION: u32 = 2;
const KEY_FILE_NAME: &str = "server_key.json";
const STATE_FILE_NAME: &str = "ledger_state.json";
const AUDIT_LOG_FILE_NAME: &str = "audit.ndjson";
const LOCK_FILE_NAME: &str = "store.lock";
const ENTITLEMENT_TTL_S: u64 = 24 * 3600;

fn default_schema_v1() -> u32 {
    1
}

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

pub fn allowlist_signing_bytes(entry: &AllowlistEntry) -> Vec<u8> {
    let added = entry.added_at.to_string();
    let expires = entry.expires_at.map(|v| v.to_string()).unwrap_or_default();
    canonical_bytes(
        "anvarea-allowlist-v1",
        &[
            &entry.sha256,
            &entry.label,
            &added,
            &expires,
            entry.platform.as_deref().unwrap_or(""),
            entry.arch.as_deref().unwrap_or(""),
            entry.version.as_deref().unwrap_or(""),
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

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` points to valid initialized writable memory owned by `buf`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    Billing,
    Auditor,
    #[default]
    Scanner,
}

impl Role {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "billing" => Some(Self::Billing),
            "auditor" => Some(Self::Auditor),
            "scanner" | "ci" => Some(Self::Scanner),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Billing => "billing",
            Self::Auditor => "auditor",
            Self::Scanner => "scanner",
        }
    }

    pub fn is_admin_plane(&self) -> bool {
        matches!(
            self,
            Self::Owner | Self::Admin | Self::Billing | Self::Auditor
        )
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Owner => 5,
            Self::Admin => 4,
            Self::Billing => 3,
            Self::Auditor => 2,
            Self::Scanner => 1,
        }
    }

    pub fn can_perform(&self, permission: &str) -> bool {
        match self {
            Self::Owner => true,
            Self::Admin => !matches!(permission, "keys:rotate_admin" | "tenant:delete_hard"),
            Self::Billing => matches!(
                permission,
                "billing:read"
                    | "billing:write"
                    | "credits:write"
                    | "payments:read"
                    | "payments:write"
                    | "tenants:read"
                    | "reports:read"
                    | "usage:read"
                    | "invoice:read"
            ),
            Self::Auditor => matches!(
                permission,
                "audit:read"
                    | "ledger:read"
                    | "alerts:read"
                    | "metrics:read"
                    | "tenants:read"
                    | "allowlist:read"
                    | "seats:read"
                    | "reports:read"
                    | "usage:read"
                    | "invoice:read"
                    | "billing:read"
                    | "payments:read"
            ),
            Self::Scanner => matches!(
                permission,
                "scan:execute" | "seats:activate" | "seats:upgrade" | "usage:read" | "reports:read"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPrincipal {
    pub actor_id: String,
    pub tenant_id: Option<String>,
    pub role: Role,
    pub scopes: Vec<String>,
    pub key_id: String,
    pub source_ip: Option<String>,
    pub request_id: Option<String>,
}

impl AuthPrincipal {
    pub fn has_permission(&self, permission: &str) -> bool {
        if !self.scopes.is_empty() {
            if self.scopes.iter().any(|s| s == "*" || s == permission) {
                return true;
            }
            if let Some((prefix, _)) = permission.split_once(':') {
                let wildcard = format!("{prefix}:*");
                if self.scopes.iter().any(|s| s == &wildcard) {
                    return true;
                }
            }
            return false;
        }
        self.role.can_perform(permission)
    }

    pub fn with_context(mut self, source_ip: Option<String>, request_id: Option<String>) -> Self {
        self.source_ip = source_ip;
        self.request_id = request_id;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditContext {
    pub actor_id: Option<String>,
    pub source_ip: Option<String>,
    pub request_id: Option<String>,
}

impl AuditContext {
    pub fn from_principal(p: &AuthPrincipal) -> Self {
        Self {
            actor_id: Some(p.actor_id.clone()),
            source_ip: p.source_ip.clone(),
            request_id: p.request_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub key_hash: String,
    pub prefix: String,
    pub tenant_id: Option<String>,
    pub role: Role,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub label: String,
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_at: Option<u64>,
    #[serde(default)]
    pub last_used_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminKeyRecord {
    pub key_id: String,
    pub key_hash: String,
    pub role: Role,
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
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
    #[serde(default)]
    pub outstanding_overage_micro_usd: u64,
    pub included_scans_remaining: u64,
    pub included_scans_reserved: u64,
    pub total_scans_completed: u64,
    pub total_spent_micro_usd: u64,
    pub max_seats: usize,
    pub active: bool,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub suspended_reason: Option<String>,
    #[serde(default)]
    pub currency: Currency,
    #[serde(default)]
    pub tax_config: TaxConfig,
    #[serde(default)]
    pub billing_address: BillingAddress,
    #[serde(default)]
    pub auto_recharge: AutoRechargeConfig,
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
    #[serde(default)]
    pub key_id: Option<String>,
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
    #[serde(default)]
    pub revoked_reason: Option<String>,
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
    #[serde(default)]
    pub key_id: Option<String>,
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
    #[serde(default)]
    pub key_id: Option<String>,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermitRecord {
    pub permit_id: String,
    pub tenant_id: String,
    pub license_id: String,
    pub device_fingerprint: String,
    pub binary_sha256: String,
    #[serde(default)]
    pub plan: Option<PlanTier>,
    pub operation: ScanOperation,
    pub estimated_files: usize,
    pub estimated_loc: usize,
    pub category_count: usize,
    pub quoted_micro_usd: u64,
    pub reserved_micro_usd: u64,
    #[serde(default)]
    pub escrowed_micro_usd: u64,
    pub used_included_scan: bool,
    #[serde(default)]
    pub entitlement_id: Option<String>,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub forfeited: bool,
    #[serde(default)]
    pub invalidated_by_revocation: bool,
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
    #[serde(default)]
    pub key_id: Option<String>,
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
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub hash_version: u32,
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
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub source_ip: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub sha256: String,
    pub label: String,
    pub added_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub added_by: Option<String>,
    #[serde(default)]
    pub entry_sig_hex: String,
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
    pub scan_cancellations_total: u64,
    pub permits_forfeited_total: u64,
    pub insufficient_credits_total: u64,
    pub security_alerts_total: u64,
    pub auth_failures_total: u64,
    pub rate_limit_hits_total: u64,
    pub credits_billed_micro_usd_total: u64,
    pub payments_settled_total: u64,
    pub payments_refunded_micro_usd_total: u64,
    pub payments_disputed_total: u64,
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
    pub tax_micro_usd: u64,
    pub total_credits_granted_micro_usd: u64,
    pub total_credits_granted_display: String,
    pub total_scan_charges_micro_usd: u64,
    pub total_scan_charges_display: String,
    pub outstanding_overage_micro_usd: u64,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyEntry {
    kid: String,
    seed_hex: String,
    public_key_hex: String,
    created_at: u64,
    #[serde(default)]
    retired_at: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default = "default_true")]
    active_for_signing: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerKeyFileV1 {
    schema_version: u32,
    seed_hex: String,
    public_key_hex: String,
    created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServerKeyFile {
    schema_version: u32,
    active_kid: String,
    keys: Vec<KeyEntry>,
}

struct Keyring {
    active_kid: String,
    entries: Vec<(KeyEntry, Ed25519Keypair)>,
}

impl Keyring {
    fn active(&self) -> Result<(&KeyEntry, &Ed25519Keypair), StoreError> {
        self.entries
            .iter()
            .find(|(e, _)| e.kid == self.active_kid && e.active_for_signing)
            .map(|(e, kp)| (e, kp))
            .ok_or_else(|| StoreError::new(500, "internal_error", "active signing key missing"))
    }

    fn verify_any(&self, msg: &[u8], sig_hex: &str, kid_hint: Option<&str>, now_s: u64) -> bool {
        let Ok(sig_bytes) = hex_decode(sig_hex.trim()) else {
            return false;
        };
        let Ok(sig) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        if let Some(hint) = kid_hint {
            if let Some((e, kp)) = self.entries.iter().find(|(e, _)| e.kid == hint) {
                if e.expires_at.map_or(true, |exp| now_s <= exp) {
                    return ed25519_verify(&kp.public_key, msg, &sig);
                }
                return false;
            }
        }
        for (e, kp) in &self.entries {
            if e.expires_at.map_or(true, |exp| now_s <= exp)
                && ed25519_verify(&kp.public_key, msg, &sig)
            {
                return true;
            }
        }
        false
    }

    fn to_file(&self) -> ServerKeyFile {
        ServerKeyFile {
            schema_version: STORE_SCHEMA_VERSION,
            active_kid: self.active_kid.clone(),
            keys: self.entries.iter().map(|(e, _)| e.clone()).collect(),
        }
    }

    fn jwks(&self, now_s: u64) -> Value {
        let active_pub = self
            .entries
            .iter()
            .find(|(e, _)| e.kid == self.active_kid)
            .map(|(e, _)| e.public_key_hex.clone())
            .unwrap_or_default();
        let keys: Vec<Value> = self
            .entries
            .iter()
            .filter(|(e, _)| e.expires_at.map_or(true, |exp| now_s <= exp))
            .map(|(e, kp)| {
                json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": e.kid,
                    "x": base64url_encode(&kp.public_key),
                    "public_key_hex": e.public_key_hex,
                    "status": if e.active_for_signing { "active" } else { "grace" },
                    "created_at": e.created_at,
                    "expires_at": e.expires_at,
                })
            })
            .collect();
        json!({
            "active_kid": self.active_kid,
            "public_key_hex": active_pub,
            "keys": keys,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerState {
    #[serde(default = "default_schema_v1")]
    schema_version: u32,
    admin_key_hash: String,
    #[serde(default)]
    admin_key_hashes: Vec<AdminKeyRecord>,
    #[serde(default)]
    api_keys: BTreeMap<String, ApiKeyRecord>,
    #[serde(default)]
    api_key_hash_index: HashMap<String, String>,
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
    #[serde(default)]
    payments: BTreeMap<String, PaymentRecord>,
    #[serde(default)]
    refunds: BTreeMap<String, RefundRecord>,
    #[serde(default)]
    credit_notes: BTreeMap<String, CreditNote>,
    #[serde(default)]
    entitlements: BTreeMap<String, ScanEntitlement>,
    #[serde(default)]
    webhook_events: BTreeMap<String, WebhookEventRecord>,
    #[serde(default)]
    idempotency: BTreeMap<String, IdempotencyRecord>,
    #[serde(default)]
    invoices: BTreeMap<String, TenantInvoice>,
    #[serde(default)]
    invoice_counter: u64,
    #[serde(default)]
    credit_note_counter: u64,
    metrics: StoreMetrics,
}

impl LedgerState {
    fn empty(admin_key_hash: String, now: u64) -> Self {
        let admin_rec = AdminKeyRecord {
            key_id: "adm_primary".to_string(),
            key_hash: admin_key_hash.clone(),
            role: Role::Owner,
            created_at: now,
            expires_at: None,
            revoked: false,
        };
        Self {
            schema_version: STORE_SCHEMA_VERSION,
            admin_key_hash,
            admin_key_hashes: vec![admin_rec],
            api_keys: BTreeMap::new(),
            api_key_hash_index: HashMap::new(),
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
            payments: BTreeMap::new(),
            refunds: BTreeMap::new(),
            credit_notes: BTreeMap::new(),
            entitlements: BTreeMap::new(),
            webhook_events: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            invoices: BTreeMap::new(),
            invoice_counter: 0,
            credit_note_counter: 0,
            metrics: StoreMetrics::default(),
        }
    }

    fn migrate_and_reindex(&mut self) -> Result<(), String> {
        if self.schema_version == 0 || self.schema_version > STORE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported ledger_state schema_version {} (supported: 1..={STORE_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.admin_key_hashes.is_empty() && !self.admin_key_hash.is_empty() {
            self.admin_key_hashes.push(AdminKeyRecord {
                key_id: "adm_primary".to_string(),
                key_hash: self.admin_key_hash.clone(),
                role: Role::Owner,
                created_at: now_epoch_s(),
                expires_at: None,
                revoked: false,
            });
        }
        self.api_key_hash_index.clear();
        for (id, rec) in &self.api_keys {
            self.api_key_hash_index
                .insert(rec.key_hash.clone(), id.clone());
        }
        for tenant in self.tenants.values() {
            if !tenant.api_key_hash.is_empty()
                && !self.api_key_hash_index.contains_key(&tenant.api_key_hash)
            {
                let key_id = format!("key_legacy_{}", tenant.tenant_id);
                let rec = ApiKeyRecord {
                    key_id: key_id.clone(),
                    key_hash: tenant.api_key_hash.clone(),
                    prefix: tenant.api_key_prefix.clone(),
                    tenant_id: Some(tenant.tenant_id.clone()),
                    role: Role::Owner,
                    scopes: Vec::new(),
                    label: "legacy primary key".to_string(),
                    created_at: tenant.created_at,
                    expires_at: None,
                    revoked: !tenant.active,
                    revoked_at: None,
                    last_used_at: None,
                };
                self.api_key_hash_index
                    .insert(tenant.api_key_hash.clone(), key_id.clone());
                self.api_keys.insert(key_id, rec);
            }
        }
        for entry in &mut self.ledger {
            if entry.hash_version == 0 {
                entry.hash_version = 1;
            }
        }
        self.schema_version = STORE_SCHEMA_VERSION;
        Ok(())
    }
}

#[derive(Default)]
struct VolatileTelemetry {
    auth_failures_total: u64,
    rate_limit_hits_total: u64,
    recent_alerts: VecDeque<SecurityAlert>,
    last_flush_s: u64,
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

pub struct AllowlistMeta {
    pub label: Option<String>,
    pub expires_at: Option<u64>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub version: Option<String>,
}

pub struct EnterpriseStore {
    data_dir: PathBuf,
    key_path: PathBuf,
    state_path: PathBuf,
    audit_log_path: PathBuf,
    _file_lock: FileLock,
    keyring: Mutex<Keyring>,
    admin_key_plaintext: Mutex<String>,
    admin_key_was_generated: bool,
    state: Mutex<LedgerState>,
    volatile: Mutex<VolatileTelemetry>,
    audit_seq_hint: AtomicU64,
    new_tenant_currency: Currency,
    new_tenant_tax: TaxConfig,
}

impl Drop for EnterpriseStore {
    fn drop(&mut self) {
        if let Ok(mut pt) = self.admin_key_plaintext.lock() {
            // SAFETY: zeroing UTF-8 backing bytes with 0x00 leaves valid UTF-8.
            let bytes = unsafe { pt.as_bytes_mut() };
            zeroize_bytes(bytes);
            pt.clear();
        }
    }
}

struct FileLock {
    file: File,
}

impl FileLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(lock_path)
            .map_err(|e| format!("failed to open store lock {}: {e}", lock_path.display()))?;
        #[cfg(unix)]
        {
            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;
            extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let fd = file.as_raw_fd();
            for attempt in 0..20 {
                // SAFETY: `fd` is owned and open for the duration of `file`.
                let rc = unsafe { flock(fd, LOCK_EX | LOCK_NB) };
                if rc == 0 {
                    return Ok(Self { file });
                }
                if attempt < 19 {
                    thread::sleep(Duration::from_millis(25));
                }
            }
            Err(format!(
                "another process holds the store lock {}",
                lock_path.display()
            ))
        }
        #[cfg(windows)]
        {
            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut std::ffi::c_void,
            }
            const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
            const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
            #[link(name = "kernel32")]
            extern "system" {
                fn LockFileEx(
                    h_file: *mut std::ffi::c_void,
                    dw_flags: u32,
                    dw_reserved: u32,
                    n_bytes_low: u32,
                    n_bytes_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }
            let handle = file.as_raw_handle() as *mut std::ffi::c_void;
            for attempt in 0..20 {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: std::ptr::null_mut(),
                };
                // SAFETY: `handle` is valid and `ov` lives for the call.
                let ok = unsafe {
                    LockFileEx(
                        handle,
                        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                        0,
                        1,
                        0,
                        &mut ov,
                    )
                };
                if ok != 0 {
                    return Ok(Self { file });
                }
                if attempt < 19 {
                    thread::sleep(Duration::from_millis(25));
                }
            }
            Err(format!(
                "another process holds the store lock {}",
                lock_path.display()
            ))
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self { file })
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            const LOCK_UN: i32 = 8;
            extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let fd = self.file.as_raw_fd();
            // SAFETY: `fd` is still open until `self.file` drops after this fn.
            let _rc = unsafe { flock(fd, LOCK_UN) };
        }
        #[cfg(windows)]
        {
            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut std::ffi::c_void,
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn UnlockFileEx(
                    h_file: *mut std::ffi::c_void,
                    dw_reserved: u32,
                    n_bytes_low: u32,
                    n_bytes_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }
            let handle = self.file.as_raw_handle() as *mut std::ffi::c_void;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            };
            // SAFETY: `handle` is still valid until `self.file` drops.
            let _ok = unsafe { UnlockFileEx(handle, 0, 1, 0, &mut ov) };
        }
    }
}

pub fn compute_ledger_entry_hash(entry: &LedgerEntry) -> String {
    let seq = entry.seq.to_string();
    let ts = entry.timestamp.to_string();
    let amount = entry.amount_micro_usd.to_string();
    let bal = entry.balance_after_micro_usd.to_string();
    let bytes = if entry.hash_version >= 2 {
        canonical_bytes(
            "anvarea-ledger-v2",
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
                entry.actor_id.as_deref().unwrap_or(""),
                entry.source_ip.as_deref().unwrap_or(""),
                entry.request_id.as_deref().unwrap_or(""),
                &entry.prev_hash,
            ],
        )
    } else {
        canonical_bytes(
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
        )
    };
    sha256_hex(&bytes)
}

/// Verifies the full hash-chained ledger integrity (v1 and v2 entries).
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

fn ensure_secure_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(dir)
            .map_err(|e| format!("failed to create dir {}: {e}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", dir.display()))?;
    }
    #[cfg(windows)]
    {
        restrict_windows_acl(dir)?;
    }
    Ok(())
}

#[cfg(windows)]
fn restrict_windows_acl(path: &Path) -> Result<(), String> {
    let user = std::env::var("USERNAME").unwrap_or_default();
    if user.is_empty() {
        return Ok(());
    }
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let icacls = PathBuf::from(sysroot).join("System32").join("icacls.exe");
    if !icacls.exists() {
        return Ok(());
    }
    let target = path.to_string_lossy().to_string();
    let user_grant = format!("{user}:F");
    let status = std::process::Command::new(icacls)
        .args([
            &target,
            "/inheritance:r",
            "/grant:r",
            &user_grant,
            "/grant:r",
            "SYSTEM:F",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("icacls failed for {}: {e}", path.display()))?;
    if !status.success() {
        return Err(format!(
            "icacls exited with {status} for {}",
            path.display()
        ));
    }
    Ok(())
}

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to overwrite symlink target {}",
                path.display()
            ));
        }
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        ensure_secure_dir(parent)?;
    }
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
        if let Err(rm_err) = fs::remove_file(&tmp_path) {
            return Err(format!(
                "failed to write temp file ({e}) and remove temp file ({rm_err})"
            ));
        }
        return Err(format!("failed to write temp file: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 temp file: {e}"))?;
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
            "failed to atomically rename store file: {e}{rm_note}"
        ));
    }

    #[cfg(unix)]
    {
        let dir_file =
            File::open(parent).map_err(|e| format!("failed to open parent dir for fsync: {e}"))?;
        dir_file
            .sync_all()
            .map_err(|e| format!("failed to fsync parent dir {}: {e}", parent.display()))?;
    }
    #[cfg(windows)]
    {
        restrict_windows_acl(path)?;
    }
    Ok(())
}

fn append_ndjson_line(path: &Path, value: &Value) -> Result<(), String> {
    let mut line = serde_json::to_vec(value).map_err(|e| format!("audit encode error: {e}"))?;
    line.push(b'\n');
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to open audit log {}: {e}", path.display()))?;
    f.write_all(&line)
        .and_then(|_| f.sync_data())
        .map_err(|e| format!("failed to append audit log: {e}"))?;
    Ok(())
}

fn make_key_entry(kp: &Ed25519Keypair, now: u64) -> KeyEntry {
    let pub_hex = kp.public_hex();
    let kid_suffix: String = pub_hex.chars().take(12).collect();
    KeyEntry {
        kid: format!("k_{kid_suffix}"),
        seed_hex: kp.seed_hex(),
        public_key_hex: pub_hex,
        created_at: now,
        retired_at: None,
        expires_at: None,
        active_for_signing: true,
    }
}

fn load_or_create_keyring(key_path: &Path) -> Result<Keyring, String> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)
            .map_err(|e| format!("failed to read server key file: {e}"))?;
        let val: Value =
            serde_json::from_str(&raw).map_err(|e| format!("corrupt server key file: {e}"))?;
        let ver = val
            .get("schema_version")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        let key_file: ServerKeyFile = match ver {
            1 => {
                let v1: ServerKeyFileV1 = serde_json::from_value(val)
                    .map_err(|e| format!("corrupt v1 server key file: {e}"))?;
                let kid_suffix: String = v1.public_key_hex.chars().take(12).collect();
                let entry = KeyEntry {
                    kid: format!("k_{kid_suffix}"),
                    seed_hex: v1.seed_hex,
                    public_key_hex: v1.public_key_hex,
                    created_at: v1.created_at,
                    retired_at: None,
                    expires_at: None,
                    active_for_signing: true,
                };
                ServerKeyFile {
                    schema_version: STORE_SCHEMA_VERSION,
                    active_kid: entry.kid.clone(),
                    keys: vec![entry],
                }
            }
            2 => serde_json::from_value(val)
                .map_err(|e| format!("corrupt v2 server key file: {e}"))?,
            other => {
                return Err(format!("unsupported server_key schema_version {other}"));
            }
        };
        if key_file.keys.is_empty() {
            return Err("server key file contains no keys".to_string());
        }
        let mut entries = Vec::with_capacity(key_file.keys.len());
        for entry in key_file.keys {
            let mut seed_vec = hex_decode(&entry.seed_hex)
                .map_err(|e| format!("invalid server key seed hex: {e}"))?;
            let seed: [u8; 32] = seed_vec
                .as_slice()
                .try_into()
                .map_err(|_| "server key seed must be 32 bytes".to_string())?;
            zeroize_bytes(&mut seed_vec);
            let kp = ed25519_keypair_from_seed(&seed);
            if !ct_eq(kp.public_hex().as_bytes(), entry.public_key_hex.as_bytes()) {
                return Err("server key file public key mismatch".to_string());
            }
            entries.push((entry, kp));
        }
        let kr = Keyring {
            active_kid: key_file.active_kid,
            entries,
        };
        if ver == 1 {
            let encoded = serde_json::to_vec_pretty(&kr.to_file())
                .map_err(|e| format!("key migrate serialize failed: {e}"))?;
            write_file_atomic_0600(key_path, &encoded)?;
        }
        return Ok(kr);
    }

    let kp = ed25519_generate_keypair().map_err(|e| format!("keygen failed: {e}"))?;
    let entry = make_key_entry(&kp, now_epoch_s());
    let kr = Keyring {
        active_kid: entry.kid.clone(),
        entries: vec![(entry, kp)],
    };
    let encoded = serde_json::to_vec_pretty(&kr.to_file())
        .map_err(|e| format!("key serialize failed: {e}"))?;
    write_file_atomic_0600(key_path, &encoded)?;
    Ok(kr)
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

fn gen_id(prefix: &str, num_bytes: usize) -> Result<String, StoreError> {
    let hex =
        random_hex(num_bytes).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
    Ok(format!("{prefix}_{hex}"))
}

fn checked_i64(amount: u64) -> Result<i64, StoreError> {
    i64::try_from(amount).map_err(|_| {
        StoreError::new(
            400,
            "amount_out_of_range",
            format!("amount exceeds maximum ledger value ({})", i64::MAX),
        )
    })
}

fn validate_text_len(field: &str, val: &str, max_bytes: usize) -> Result<(), StoreError> {
    if val.len() > max_bytes {
        return Err(StoreError::new(
            400,
            "invalid_request",
            format!("{field} exceeds maximum length of {max_bytes} bytes"),
        ));
    }
    Ok(())
}

fn validate_report_format(fmt: &str) -> Result<String, StoreError> {
    let norm = fmt.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Ok("markdown".to_string());
    }
    match norm.as_str() {
        "markdown" | "md" | "html" | "json" | "sarif" | "csv" | "text" | "txt" => Ok(norm),
        _ => Err(StoreError::new(
            400,
            "invalid_report_format",
            format!("unsupported report_format: {fmt}"),
        )),
    }
}

impl EnterpriseStore {
    pub fn open(data_dir: &Path, supplied_admin_key: Option<String>) -> Result<Self, String> {
        ensure_secure_dir(data_dir)?;
        let lock_path = data_dir.join(LOCK_FILE_NAME);
        let file_lock = FileLock::acquire(&lock_path)?;

        let key_path = data_dir.join(KEY_FILE_NAME);
        let keyring = load_or_create_keyring(&key_path)?;
        let state_path = data_dir.join(STATE_FILE_NAME);
        let audit_log_path = data_dir.join(AUDIT_LOG_FILE_NAME);
        let now = now_epoch_s();

        let (state, admin_plaintext, admin_was_generated, need_initial_persist) = if state_path
            .exists()
        {
            let raw = fs::read_to_string(&state_path)
                .map_err(|e| format!("failed to read ledger state: {e}"))?;
            let mut loaded: LedgerState =
                serde_json::from_str(&raw).map_err(|e| format!("corrupt ledger state: {e}"))?;
            let prev_ver = loaded.schema_version;
            loaded.migrate_and_reindex()?;

            // Preserve persisted admin key hashes across restarts.
            let admin_pt = match supplied_admin_key {
                Some(k) => {
                    if k.trim().is_empty() || k.len() < 12 {
                        return Err("admin_key must be at least 12 characters".to_string());
                    }
                    let presented_hash = sha256_hex(k.as_bytes());
                    let matches = loaded.admin_key_hashes.iter().any(|r| {
                        !r.revoked
                            && r.expires_at.map_or(true, |exp| now <= exp)
                            && ct_eq(r.key_hash.as_bytes(), presented_hash.as_bytes())
                    });
                    if !matches {
                        return Err(
                                "supplied admin_key does not match persisted admin key; use rotate_admin_key to rotate"
                                    .to_string(),
                            );
                    }
                    k
                }
                None => String::new(),
            };
            (loaded, admin_pt, false, prev_ver != STORE_SCHEMA_VERSION)
        } else {
            let (admin_pt, generated) = match supplied_admin_key {
                Some(k) => {
                    if k.trim().is_empty() {
                        return Err("admin_key must not be empty".to_string());
                    }
                    if k.len() < 12 {
                        return Err("admin_key must be at least 12 characters".to_string());
                    }
                    (k, false)
                }
                None => (
                    format!(
                        "adm_{}",
                        random_hex(32).map_err(|e| format!("rng error: {e}"))?
                    ),
                    true,
                ),
            };
            let admin_hash = sha256_hex(admin_pt.as_bytes());
            (
                LedgerState::empty(admin_hash, now),
                admin_pt,
                generated,
                true,
            )
        };

        let seq_hint = state.ledger.len() as u64;
        let store = Self {
            data_dir: data_dir.to_path_buf(),
            key_path,
            state_path,
            audit_log_path,
            _file_lock: file_lock,
            keyring: Mutex::new(keyring),
            admin_key_plaintext: Mutex::new(admin_plaintext),
            admin_key_was_generated: admin_was_generated,
            state: Mutex::new(state),
            volatile: Mutex::new(VolatileTelemetry::default()),
            audit_seq_hint: AtomicU64::new(seq_hint),
            new_tenant_currency: Currency::default(),
            new_tenant_tax: TaxConfig::default(),
        };
        if need_initial_persist {
            let guard = store
                .state
                .lock()
                .map_err(|_| "store mutex poisoned".to_string())?;
            store.persist_locked(&guard)?;
        }
        Ok(store)
    }

    /// Sets the billing currency and tax that tenants created from now on start with.
    pub fn set_new_tenant_billing(&mut self, currency: Currency, tax: TaxConfig) {
        self.new_tenant_currency = currency;
        self.new_tenant_tax = tax;
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn public_key_hex(&self) -> String {
        self.keyring
            .lock()
            .ok()
            .and_then(|kr| kr.active().ok().map(|(e, _)| e.public_key_hex.clone()))
            .unwrap_or_default()
    }

    pub fn active_kid(&self) -> String {
        self.keyring
            .lock()
            .ok()
            .map(|kr| kr.active_kid.clone())
            .unwrap_or_default()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.keyring
            .lock()
            .ok()
            .and_then(|kr| kr.active().ok().map(|(_, kp)| kp.public_key))
            .unwrap_or([0u8; 32])
    }

    pub fn admin_key(&self) -> String {
        self.admin_key_plaintext
            .lock()
            .ok()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn admin_key_was_generated(&self) -> bool {
        self.admin_key_was_generated
    }

    pub fn jwks_json(&self) -> Value {
        let now = now_epoch_s();
        self.keyring
            .lock()
            .ok()
            .map(|kr| kr.jwks(now))
            .unwrap_or_else(|| json!({ "keys": [] }))
    }

    fn sign_with_active(&self, msg: &[u8]) -> Result<(String, String), StoreError> {
        let kr = self
            .keyring
            .lock()
            .map_err(|_| StoreError::new(500, "internal_error", "keyring lock poisoned"))?;
        let (entry, kp) = kr.active()?;
        let sig = kp.sign(msg);
        Ok((entry.kid.clone(), hex_encode(&sig)))
    }

    fn verify_with_keyring(&self, msg: &[u8], sig_hex: &str, kid_hint: Option<&str>) -> bool {
        let now = now_epoch_s();
        self.keyring
            .lock()
            .ok()
            .map(|kr| kr.verify_any(msg, sig_hex, kid_hint, now))
            .unwrap_or(false)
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

    /// Transactional mutation: clones `LedgerState`, runs `f`, flushes volatile counters if due,
    /// writes state durably to disk FIRST, and swaps into memory ONLY after disk commit succeeds.
    fn mutate_and_persist<F, T>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut LedgerState) -> Result<T, StoreError>,
    {
        let mut state = self.lock_state()?;
        let prev_ledger_len = state.ledger.len();
        let mut candidate = state.clone();
        Self::absorb_volatile_if_due(&mut candidate, &self.volatile, false);
        let result = f(&mut candidate)?;
        self.persist_locked(&candidate)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        let new_entries: Vec<Value> = candidate.ledger[prev_ledger_len..]
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .collect();
        let new_len = candidate.ledger.len() as u64;
        *state = candidate;
        self.audit_seq_hint.store(new_len, Ordering::Relaxed);
        drop(state);
        for val in new_entries {
            if let Err(e) = append_ndjson_line(&self.audit_log_path, &val) {
                eprintln!("WARN: audit NDJSON mirror append failed: {e}");
            }
        }
        Ok(result)
    }

    fn absorb_volatile_if_due(
        state: &mut LedgerState,
        volatile: &Mutex<VolatileTelemetry>,
        force: bool,
    ) {
        let now = now_epoch_s();
        let Ok(mut vol) = volatile.lock() else {
            return;
        };
        if !force && now.saturating_sub(vol.last_flush_s) < VOLATILE_FLUSH_INTERVAL_S {
            return;
        }
        if vol.auth_failures_total == 0
            && vol.rate_limit_hits_total == 0
            && vol.recent_alerts.is_empty()
        {
            vol.last_flush_s = now;
            return;
        }
        state.metrics.auth_failures_total = state
            .metrics
            .auth_failures_total
            .saturating_add(vol.auth_failures_total);
        state.metrics.rate_limit_hits_total = state
            .metrics
            .rate_limit_hits_total
            .saturating_add(vol.rate_limit_hits_total);
        vol.auth_failures_total = 0;
        vol.rate_limit_hits_total = 0;
        while let Some(alert) = vol.recent_alerts.pop_front() {
            state.alerts.push(alert);
            state.metrics.security_alerts_total =
                state.metrics.security_alerts_total.saturating_add(1);
        }
        if state.alerts.len() > MAX_ALERTS_HISTORY {
            let drain_count = state.alerts.len() - MAX_ALERTS_HISTORY;
            state.alerts.drain(0..drain_count);
        }
        vol.last_flush_s = now;
    }

    #[allow(clippy::too_many_arguments)]
    fn push_volatile_alert(
        &self,
        is_auth_fail: bool,
        is_rate_limit: bool,
        severity: &str,
        category: &str,
        tenant_id: Option<&str>,
        license_id: Option<&str>,
        device_fingerprint: Option<&str>,
        binary_sha256: Option<&str>,
        audit: &AuditContext,
        message: impl Into<String>,
    ) {
        let alert_id = gen_id("alt", 6).unwrap_or_else(|_| "alt_volatile".to_string());
        let alert = SecurityAlert {
            alert_id,
            timestamp: now_epoch_s(),
            severity: severity.to_string(),
            category: category.to_string(),
            tenant_id: tenant_id.map(str::to_string),
            license_id: license_id.map(str::to_string),
            device_fingerprint: device_fingerprint.map(str::to_string),
            binary_sha256: binary_sha256.map(str::to_string),
            actor_id: audit.actor_id.clone(),
            source_ip: audit.source_ip.clone(),
            request_id: audit.request_id.clone(),
            message: message.into(),
        };
        if let Ok(mut vol) = self.volatile.lock() {
            if is_auth_fail {
                vol.auth_failures_total = vol.auth_failures_total.saturating_add(1);
            }
            if is_rate_limit {
                vol.rate_limit_hits_total = vol.rate_limit_hits_total.saturating_add(1);
            }
            vol.recent_alerts.push_back(alert);
            while vol.recent_alerts.len() > MAX_VOLATILE_ALERTS {
                vol.recent_alerts.pop_front();
            }
        }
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
        audit: &AuditContext,
        message: impl Into<String>,
    ) -> Result<(), StoreError> {
        let alert_id = gen_id("alt", 6)?;
        let alert = SecurityAlert {
            alert_id,
            timestamp: now_epoch_s(),
            severity: severity.to_string(),
            category: category.to_string(),
            tenant_id: tenant_id.map(str::to_string),
            license_id: license_id.map(str::to_string),
            device_fingerprint: device_fingerprint.map(str::to_string),
            binary_sha256: binary_sha256.map(str::to_string),
            actor_id: audit.actor_id.clone(),
            source_ip: audit.source_ip.clone(),
            request_id: audit.request_id.clone(),
            message: message.into(),
        };
        state.alerts.push(alert);
        state.metrics.security_alerts_total = state.metrics.security_alerts_total.saturating_add(1);
        if state.alerts.len() > MAX_ALERTS_HISTORY {
            let drain_count = state.alerts.len() - MAX_ALERTS_HISTORY;
            state.alerts.drain(0..drain_count);
        }
        Ok(())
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
        audit: &AuditContext,
        description: impl Into<String>,
    ) -> Result<(), StoreError> {
        let seq = state.ledger.len() as u64;
        let prev_hash = state
            .ledger
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());
        let id_suffix =
            random_hex(6).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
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
            actor_id: audit.actor_id.clone(),
            source_ip: audit.source_ip.clone(),
            request_id: audit.request_id.clone(),
            hash_version: 2,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_ledger_entry_hash(&entry);
        state.ledger.push(entry);
        Ok(())
    }

    /// Expires uncompleted permits by FORFEITING their escrowed credits or included scan.
    /// Abandoned permits NEVER auto-refund (eliminating the free-unlimited-scan bypass).
    fn release_expired_permits_locked(
        state: &mut LedgerState,
        now: u64,
    ) -> Result<bool, StoreError> {
        let expired_ids: Vec<String> = state
            .permits
            .iter()
            .filter(|(_, p)| !p.consumed && !p.cancelled && p.expires_at < now)
            .map(|(id, _)| id.clone())
            .collect();
        if expired_ids.is_empty() {
            return Ok(false);
        }
        let sys_audit = AuditContext {
            actor_id: Some("system:permit_reaper".to_string()),
            source_ip: None,
            request_id: None,
        };
        for id in expired_ids {
            let (tenant_id, license_id, op_str, escrowed, used_inc, ent_id, bal_after) = {
                let Some(permit) = state.permits.get_mut(&id) else {
                    continue;
                };
                let escrowed = permit.escrowed_micro_usd;
                let reserved = permit.reserved_micro_usd;
                let used_inc = permit.used_included_scan;
                let ent_id = permit.entitlement_id.clone();
                permit.consumed = true;
                permit.forfeited = true;
                permit.consumed_at = Some(now);
                permit.reserved_micro_usd = 0;
                permit.escrowed_micro_usd = 0;
                let bal = if let Some(tenant) = state.tenants.get_mut(&permit.tenant_id) {
                    // Legacy v1 reservation migration safety
                    if reserved > 0 && escrowed == 0 {
                        tenant.reserved_micro_usd =
                            tenant.reserved_micro_usd.saturating_sub(reserved);
                        tenant.credits_micro_usd =
                            tenant.credits_micro_usd.saturating_sub(reserved);
                        tenant.total_spent_micro_usd =
                            tenant.total_spent_micro_usd.saturating_add(reserved);
                    } else if escrowed > 0 {
                        tenant.total_spent_micro_usd =
                            tenant.total_spent_micro_usd.saturating_add(escrowed);
                    }
                    if used_inc && tenant.included_scans_reserved > 0 {
                        tenant.included_scans_reserved =
                            tenant.included_scans_reserved.saturating_sub(1);
                    }
                    tenant.credits_micro_usd
                } else {
                    0
                };
                if let Some(ref eid) = ent_id {
                    if let Some(ent) = state.entitlements.get_mut(eid) {
                        ent.used = true;
                    }
                }
                let forfeited_amt = if escrowed > 0 { escrowed } else { reserved };
                state.metrics.permits_forfeited_total =
                    state.metrics.permits_forfeited_total.saturating_add(1);
                state.metrics.credits_billed_micro_usd_total = state
                    .metrics
                    .credits_billed_micro_usd_total
                    .saturating_add(forfeited_amt);
                (
                    permit.tenant_id.clone(),
                    permit.license_id.clone(),
                    permit.operation.as_str().to_string(),
                    forfeited_amt,
                    used_inc,
                    ent_id,
                    bal,
                )
            };
            Self::append_ledger_locked(
                state,
                "permit_forfeited",
                &tenant_id,
                Some(&license_id),
                Some(&id),
                None,
                Some(&op_str),
                0,
                bal_after,
                &sys_audit,
                if ent_id.is_some() {
                    "Forfeited expired direct-checkout scan permit".to_string()
                } else if used_inc {
                    "Forfeited expired uncompleted included-scan permit".to_string()
                } else {
                    format!(
                        "Forfeited expired uncompleted scan permit escrow {}",
                        format_micro_usd(escrowed)
                    )
                },
            )?;
        }
        Ok(true)
    }

    fn prune_challenges_locked(state: &mut LedgerState, now: u64) {
        if state.challenges.len() <= MAX_NONCE_HISTORY {
            return;
        }
        let expired: Vec<String> = state
            .challenges
            .iter()
            .filter(|(_, c)| c.expires_at < now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            state.challenges.remove(&key);
        }
    }

    fn prune_idempotency_locked(state: &mut LedgerState, now: u64) {
        if state.idempotency.len() <= MAX_IDEMPOTENCY_RECORDS {
            return;
        }
        let expired: Vec<String> = state
            .idempotency
            .iter()
            .filter(|(_, r)| r.expires_at < now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            state.idempotency.remove(&k);
        }
    }

    fn prune_webhook_events_locked(state: &mut LedgerState) {
        if state.webhook_events.len() <= MAX_WEBHOOK_EVENTS {
            return;
        }
        let mut by_ts: Vec<(u64, String)> = state
            .webhook_events
            .iter()
            .map(|(k, v)| (v.processed_at, k.clone()))
            .collect();
        by_ts.sort_by_key(|(ts, _)| *ts);
        let remove_n = state
            .webhook_events
            .len()
            .saturating_sub(MAX_WEBHOOK_EVENTS);
        for (_, k) in by_ts.into_iter().take(remove_n) {
            state.webhook_events.remove(&k);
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

    pub fn get_idempotent_response(
        &self,
        scope: &str,
        key: &str,
        request_hash: &str,
    ) -> Result<Option<(u16, Value)>, StoreError> {
        let now = now_epoch_s();
        let state = self.lock_state()?;
        let lookup_key = format!("{scope}:{key}");
        if let Some(rec) = state.idempotency.get(&lookup_key) {
            if now <= rec.expires_at {
                if !ct_eq(rec.request_hash.as_bytes(), request_hash.as_bytes()) {
                    return Err(StoreError::new(
                        409,
                        "idempotency_conflict",
                        "Idempotency-Key already used with a different request payload",
                    ));
                }
                return Ok(Some((rec.status_code, rec.response_json.clone())));
            }
        }
        Ok(None)
    }

    pub fn save_idempotent_response(
        &self,
        scope: &str,
        key: &str,
        request_hash: &str,
        status_code: u16,
        response_json: &Value,
    ) -> Result<(), StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            Self::prune_idempotency_locked(state, now);
            let lookup_key = format!("{scope}:{key}");
            state.idempotency.insert(
                lookup_key,
                IdempotencyRecord {
                    key: key.to_string(),
                    scope: scope.to_string(),
                    request_hash: request_hash.to_string(),
                    status_code,
                    response_json: response_json.clone(),
                    created_at: now,
                    expires_at: now.saturating_add(IDEMPOTENCY_TTL_S),
                },
            );
            Ok(())
        })
    }

    pub fn authenticate_admin(
        &self,
        presented: &str,
        audit: &AuditContext,
    ) -> Result<AuthPrincipal, StoreError> {
        let presented_hash = sha256_hex(presented.as_bytes());
        let now = now_epoch_s();
        let state = self.lock_state()?;
        // Constant-time scan over admin keys (never early-exits)
        let mut matched: Option<(String, Role, Vec<String>)> = None;
        for rec in &state.admin_key_hashes {
            let eq = ct_eq(rec.key_hash.as_bytes(), presented_hash.as_bytes());
            if eq && !rec.revoked && rec.expires_at.map_or(true, |exp| now <= exp) {
                matched = Some((rec.key_id.clone(), rec.role, Vec::new()));
            }
        }
        if matched.is_none() {
            if let Some(key_id) = state.api_key_hash_index.get(&presented_hash) {
                if let Some(rec) = state.api_keys.get(key_id) {
                    if rec.tenant_id.is_none()
                        && rec.role.is_admin_plane()
                        && !rec.revoked
                        && rec.expires_at.map_or(true, |exp| now <= exp)
                        && ct_eq(rec.key_hash.as_bytes(), presented_hash.as_bytes())
                    {
                        matched = Some((rec.key_id.clone(), rec.role, rec.scopes.clone()));
                    }
                }
            }
        }
        drop(state);
        match matched {
            Some((key_id, role, scopes)) => Ok(AuthPrincipal {
                actor_id: format!("admin:{key_id}"),
                tenant_id: None,
                role,
                scopes,
                key_id,
                source_ip: audit.source_ip.clone(),
                request_id: audit.request_id.clone(),
            }),
            None => {
                self.push_volatile_alert(
                    true,
                    false,
                    "high",
                    "auth_failure",
                    None,
                    None,
                    None,
                    None,
                    audit,
                    "Invalid admin API key presented",
                );
                Err(StoreError::new(401, "unauthorized", "invalid admin key"))
            }
        }
    }

    pub fn verify_admin_key(&self, presented: &str) -> bool {
        self.authenticate_admin(presented, &AuditContext::default())
            .is_ok()
    }

    pub fn authenticate_tenant(&self, api_key: &str) -> Result<TenantRecord, StoreError> {
        let (tenant, _) = self.authenticate_tenant_principal(api_key, &AuditContext::default())?;
        Ok(tenant)
    }

    pub fn authenticate_tenant_principal(
        &self,
        api_key: &str,
        audit: &AuditContext,
    ) -> Result<(TenantRecord, AuthPrincipal), StoreError> {
        let key_hash = sha256_hex(api_key.as_bytes());
        let now = now_epoch_s();
        let state = self.lock_state()?;
        // O(1) index lookup + ct_eq verification
        let api_rec_opt = state
            .api_key_hash_index
            .get(&key_hash)
            .and_then(|id| state.api_keys.get(id))
            .filter(|rec| ct_eq(rec.key_hash.as_bytes(), key_hash.as_bytes()))
            .cloned();

        let (tenant_id, principal) = match api_rec_opt {
            Some(rec) => {
                if rec.revoked {
                    drop(state);
                    self.push_volatile_alert(
                        true,
                        false,
                        "medium",
                        "auth_failure",
                        rec.tenant_id.as_deref(),
                        None,
                        None,
                        None,
                        audit,
                        "Revoked API key presented",
                    );
                    return Err(StoreError::new(
                        401,
                        "api_key_revoked",
                        "API key has been revoked",
                    ));
                }
                if let Some(exp) = rec.expires_at {
                    if now > exp {
                        drop(state);
                        self.push_volatile_alert(
                            true,
                            false,
                            "medium",
                            "auth_failure",
                            rec.tenant_id.as_deref(),
                            None,
                            None,
                            None,
                            audit,
                            "Expired API key presented",
                        );
                        return Err(StoreError::new(
                            401,
                            "api_key_expired",
                            "API key has expired",
                        ));
                    }
                }
                let Some(tid) = rec.tenant_id.clone() else {
                    drop(state);
                    self.push_volatile_alert(
                        true,
                        false,
                        "medium",
                        "auth_failure",
                        None,
                        None,
                        None,
                        None,
                        audit,
                        "Admin-scoped key presented on tenant endpoint",
                    );
                    return Err(StoreError::new(
                        401,
                        "unauthorized",
                        "invalid tenant API key",
                    ));
                };
                let p = AuthPrincipal {
                    actor_id: format!("key:{}", rec.key_id),
                    tenant_id: Some(tid.clone()),
                    role: rec.role,
                    scopes: rec.scopes,
                    key_id: rec.key_id,
                    source_ip: audit.source_ip.clone(),
                    request_id: audit.request_id.clone(),
                };
                (tid, p)
            }
            None => {
                drop(state);
                self.push_volatile_alert(
                    true,
                    false,
                    "medium",
                    "auth_failure",
                    None,
                    None,
                    None,
                    None,
                    audit,
                    "Invalid tenant API key presented",
                );
                return Err(StoreError::new(401, "unauthorized", "invalid API key"));
            }
        };

        let Some(tenant) = state.tenants.get(&tenant_id).cloned() else {
            drop(state);
            return Err(StoreError::new(401, "unauthorized", "tenant not found"));
        };
        if tenant.deleted {
            drop(state);
            return Err(StoreError::new(
                403,
                "tenant_deleted",
                "tenant has been deleted",
            ));
        }
        if !tenant.active {
            drop(state);
            self.push_volatile_alert(
                true,
                false,
                "medium",
                "auth_failure",
                Some(&tenant.tenant_id),
                None,
                None,
                None,
                audit,
                "API key belongs to suspended/inactive tenant",
            );
            return Err(StoreError::new(
                403,
                "tenant_inactive",
                "tenant is inactive",
            ));
        }
        Ok((tenant, principal))
    }

    pub fn record_rate_limit_alert(&self, key: &str) {
        self.push_volatile_alert(
            false,
            true,
            "medium",
            "rate_limit_exceeded",
            None,
            None,
            None,
            None,
            &AuditContext::default(),
            format!("Sliding-window rate limit exceeded for {key}"),
        );
    }

    pub fn rotate_signing_key(
        &self,
        grace_s: u64,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        let now = now_epoch_s();
        let new_kp = ed25519_generate_keypair()
            .map_err(|e| StoreError::new(500, "keygen_error", e.to_string()))?;
        let new_entry = make_key_entry(&new_kp, now);
        let new_kid = new_entry.kid.clone();
        let new_pub = new_entry.public_key_hex.clone();
        let expires_old = now.saturating_add(grace_s.max(60));

        // Build candidate keyring & persist atomically BEFORE swapping.
        let mut kr = self
            .keyring
            .lock()
            .map_err(|_| StoreError::new(500, "internal_error", "keyring lock poisoned"))?;
        let mut next_entries: Vec<(KeyEntry, Ed25519Keypair)> = kr
            .entries
            .iter()
            .map(|(e, kp)| {
                let mut cloned = e.clone();
                if cloned.active_for_signing {
                    cloned.active_for_signing = false;
                    cloned.retired_at = Some(now);
                    cloned.expires_at = Some(expires_old);
                }
                let kp_copy = ed25519_keypair_from_seed(&kp.seed);
                (cloned, kp_copy)
            })
            .collect();
        next_entries.push((new_entry, new_kp));
        let next_kr = Keyring {
            active_kid: new_kid.clone(),
            entries: next_entries,
        };
        let encoded = serde_json::to_vec_pretty(&next_kr.to_file())
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        write_file_atomic_0600(&self.key_path, &encoded)
            .map_err(|e| StoreError::new(500, "persist_error", e))?;
        let old_kid = kr.active_kid.clone();
        *kr = next_kr;
        drop(kr);

        self.mutate_and_persist(|state| {
            Self::append_ledger_locked(
                state,
                "signing_key_rotated",
                "system",
                None,
                None,
                None,
                None,
                0,
                0,
                audit,
                format!("Rotated Ed25519 signing key {old_kid} -> {new_kid} (grace until {expires_old})"),
            )?;
            Self::push_alert_locked(
                state,
                "medium",
                "signing_key_rotated",
                None,
                None,
                None,
                None,
                audit,
                format!("Ed25519 signing key rotated to {new_kid}"),
            )
        })?;

        Ok(json!({
            "previous_kid": old_kid,
            "active_kid": new_kid,
            "public_key_hex": new_pub,
            "previous_key_grace_until": expires_old,
        }))
    }

    pub fn rotate_admin_key(
        &self,
        new_key_opt: Option<String>,
        grace_s: u64,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        let now = now_epoch_s();
        let new_plain = match new_key_opt {
            Some(k) => {
                if k.trim().is_empty() || k.len() < 12 {
                    return Err(StoreError::new(
                        400,
                        "invalid_request",
                        "new admin_key must be at least 12 characters",
                    ));
                }
                k
            }
            None => format!(
                "adm_{}",
                random_hex(32).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
            ),
        };
        let new_hash = sha256_hex(new_plain.as_bytes());
        let key_id = gen_id("adm", 6)?;
        let expires_old = now.saturating_add(grace_s);

        self.mutate_and_persist(|state| {
            for rec in &mut state.admin_key_hashes {
                if !rec.revoked && rec.expires_at.is_none() {
                    rec.expires_at = Some(expires_old);
                }
            }
            state.admin_key_hash = new_hash.clone();
            state.admin_key_hashes.push(AdminKeyRecord {
                key_id: key_id.clone(),
                key_hash: new_hash,
                role: Role::Owner,
                created_at: now,
                expires_at: None,
                revoked: false,
            });
            Self::append_ledger_locked(
                state,
                "admin_key_rotated",
                "system",
                None,
                None,
                None,
                None,
                0,
                0,
                audit,
                format!("Rotated admin key to {key_id} (grace until {expires_old})"),
            )
        })?;
        if let Ok(mut pt) = self.admin_key_plaintext.lock() {
            *pt = new_plain.clone();
        }
        Ok(json!({
            "key_id": key_id,
            "admin_key": new_plain,
            "previous_keys_expire_at": expires_old,
        }))
    }

    pub fn tenant_billing_config(
        &self,
        tenant_id: &str,
    ) -> Result<(TaxConfig, Option<String>, Currency), StoreError> {
        let state = self.lock_state()?;
        let t = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
        Ok((
            t.tax_config.clone(),
            t.billing_address.email.clone(),
            t.currency,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_api_key_as_principal(
        &self,
        caller: &AuthPrincipal,
        tenant_id: Option<&str>,
        role: Role,
        scopes: Vec<String>,
        label: &str,
        ttl_s: Option<u64>,
        audit: &AuditContext,
    ) -> Result<(ApiKeyRecord, String), StoreError> {
        if role.rank() > caller.role.rank() {
            return Err(StoreError::new(
                403,
                "privilege_escalation",
                format!(
                    "caller role {} cannot mint higher-privileged role {}",
                    caller.role.as_str(),
                    role.as_str()
                ),
            ));
        }
        if !caller.scopes.is_empty() {
            if scopes.is_empty() {
                return Err(StoreError::new(
                    403,
                    "scope_escalation",
                    "scoped caller must specify non-empty subset of scopes when minting a key",
                ));
            }
            for req_scope in &scopes {
                if !caller.has_permission(req_scope) {
                    return Err(StoreError::new(
                        403,
                        "scope_escalation",
                        format!("caller lacks scope '{req_scope}' required to delegate it"),
                    ));
                }
            }
        }
        self.create_api_key(tenant_id, role, scopes, label, ttl_s, audit)
    }

    pub fn create_api_key(
        &self,
        tenant_id: Option<&str>,
        role: Role,
        scopes: Vec<String>,
        label: &str,
        ttl_s: Option<u64>,
        audit: &AuditContext,
    ) -> Result<(ApiKeyRecord, String), StoreError> {
        validate_text_len("label", label, MAX_LABEL_BYTES)?;
        if tenant_id.is_none() && !role.is_admin_plane() {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "global API keys require an admin-plane role",
            ));
        }
        let now = now_epoch_s();
        let key_id = gen_id("key", 6)?;
        let raw_key = format!(
            "{}{}",
            if tenant_id.is_some() { "anv_" } else { "adm_" },
            random_hex(32).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let key_hash = sha256_hex(raw_key.as_bytes());
        let prefix: String = raw_key.chars().take(12).collect();
        let expires_at = ttl_s.map(|t| now.saturating_add(t.max(60)));
        let rec = ApiKeyRecord {
            key_id: key_id.clone(),
            key_hash: key_hash.clone(),
            prefix,
            tenant_id: tenant_id.map(str::to_string),
            role,
            scopes,
            label: if label.trim().is_empty() {
                "api-key".to_string()
            } else {
                label.trim().to_string()
            },
            created_at: now,
            expires_at,
            revoked: false,
            revoked_at: None,
            last_used_at: None,
        };
        let tid_owned = tenant_id.unwrap_or("system").to_string();
        let rec_ret = rec.clone();
        self.mutate_and_persist(|state| {
            if let Some(tid) = tenant_id {
                if !state.tenants.contains_key(tid) {
                    return Err(StoreError::new(404, "not_found", "tenant not found"));
                }
            }
            state.api_key_hash_index.insert(key_hash, key_id.clone());
            state.api_keys.insert(key_id.clone(), rec);
            Self::append_ledger_locked(
                state,
                "api_key_created",
                &tid_owned,
                None,
                None,
                None,
                None,
                0,
                state
                    .tenants
                    .get(&tid_owned)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0),
                audit,
                format!("Created API key {key_id} (role={})", role.as_str()),
            )
        })?;
        Ok((rec_ret, raw_key))
    }

    pub fn list_api_keys(&self, tenant_id: Option<&str>) -> Result<Vec<Value>, StoreError> {
        let state = self.lock_state()?;
        let out = state
            .api_keys
            .values()
            .filter(|k| match tenant_id {
                Some(tid) => k.tenant_id.as_deref() == Some(tid),
                None => true,
            })
            .map(|k| {
                json!({
                    "key_id": k.key_id,
                    "prefix": k.prefix,
                    "tenant_id": k.tenant_id,
                    "role": k.role,
                    "scopes": k.scopes,
                    "label": k.label,
                    "created_at": k.created_at,
                    "expires_at": k.expires_at,
                    "revoked": k.revoked,
                })
            })
            .collect();
        Ok(out)
    }

    pub fn revoke_api_key(
        &self,
        key_id: &str,
        expected_tenant_id: Option<&str>,
        audit: &AuditContext,
    ) -> Result<(), StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let rec = state
                .api_keys
                .get_mut(key_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "API key not found"))?;
            if let Some(tid) = expected_tenant_id {
                if rec.tenant_id.as_deref() != Some(tid) {
                    return Err(StoreError::new(
                        404,
                        "not_found",
                        "API key not found for tenant",
                    ));
                }
            }
            rec.revoked = true;
            rec.revoked_at = Some(now);
            let tid_log = rec
                .tenant_id
                .clone()
                .unwrap_or_else(|| "system".to_string());
            let bal = state
                .tenants
                .get(&tid_log)
                .map(|t| t.credits_micro_usd)
                .unwrap_or(0);
            Self::append_ledger_locked(
                state,
                "api_key_revoked",
                &tid_log,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!("Revoked API key {key_id}"),
            )
        })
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
        self.create_tenant_with_audit(
            name,
            plan,
            credits_micro_usd,
            max_seats,
            included_scans_override,
            license_ttl_s,
            &AuditContext::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_tenant_with_audit(
        &self,
        name: &str,
        plan: PlanTier,
        credits_micro_usd: u64,
        max_seats: usize,
        included_scans_override: Option<u64>,
        license_ttl_s: Option<u64>,
        audit: &AuditContext,
    ) -> Result<CreateTenantResult, StoreError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "tenant name must not be empty",
            ));
        }
        validate_text_len("tenant name", trimmed_name, MAX_TENANT_NAME_BYTES)?;
        if max_seats == 0 || max_seats > MAX_SEATS_LIMIT {
            return Err(StoreError::new(
                400,
                "invalid_request",
                format!("max_seats must be in 1..={MAX_SEATS_LIMIT}"),
            ));
        }
        let signed_initial = checked_i64(credits_micro_usd)?;
        let now = now_epoch_s();
        let ttl = license_ttl_s
            .unwrap_or(DEFAULT_LICENSE_TTL_S)
            .clamp(60, MAX_LICENSE_TTL_S);
        let tenant_id = gen_id("ten", 8)?;
        let license_id = gen_id("lic", 8)?;
        let key_id = gen_id("key", 6)?;
        let api_key = format!(
            "anv_{}",
            random_hex(32).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?
        );
        let api_key_hash = sha256_hex(api_key.as_bytes());
        let api_key_prefix: String = api_key.chars().take(12).collect();
        let included_scans = included_scans_override.unwrap_or_else(|| plan.included_scans());

        let tenant = TenantRecord {
            tenant_id: tenant_id.clone(),
            name: trimmed_name.to_string(),
            plan,
            api_key_hash: api_key_hash.clone(),
            api_key_prefix: api_key_prefix.clone(),
            credits_micro_usd,
            reserved_micro_usd: 0,
            outstanding_overage_micro_usd: 0,
            included_scans_remaining: included_scans,
            included_scans_reserved: 0,
            total_scans_completed: 0,
            total_spent_micro_usd: 0,
            max_seats,
            active: true,
            deleted: false,
            suspended_reason: None,
            currency: self.new_tenant_currency,
            tax_config: self.new_tenant_tax.clone(),
            billing_address: BillingAddress::default(),
            auto_recharge: AutoRechargeConfig::default(),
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
            key_id: None,
            server_sig_hex: String::new(),
        };
        let (kid, sig_hex) = self.sign_with_active(&license_signing_bytes(&license))?;
        license.key_id = Some(kid);
        license.server_sig_hex = sig_hex;

        let api_rec = ApiKeyRecord {
            key_id: key_id.clone(),
            key_hash: api_key_hash.clone(),
            prefix: api_key_prefix,
            tenant_id: Some(tenant_id.clone()),
            role: Role::Owner,
            scopes: Vec::new(),
            label: "primary".to_string(),
            created_at: now,
            expires_at: None,
            revoked: false,
            revoked_at: None,
            last_used_at: None,
        };

        self.mutate_and_persist(|state| {
            state.tenants.insert(tenant_id.clone(), tenant.clone());
            state.licenses.insert(license_id.clone(), license.clone());
            state.api_key_hash_index.insert(api_key_hash, key_id.clone());
            state.api_keys.insert(key_id, api_rec);
            Self::append_ledger_locked(
                state,
                "license_issued",
                &tenant_id,
                Some(&license_id),
                None,
                None,
                None,
                0,
                credits_micro_usd,
                audit,
                format!(
                    "Issued {} license ({max_seats} seats, {included_scans} included scans) for {trimmed_name}",
                    plan.as_str()
                ),
            )?;
            if credits_micro_usd > 0 {
                Self::append_ledger_locked(
                    state,
                    "credit_grant",
                    &tenant_id,
                    Some(&license_id),
                    None,
                    None,
                    None,
                    signed_initial,
                    credits_micro_usd,
                    audit,
                    format!("Initial credit grant {}", format_micro_usd(credits_micro_usd)),
                )?;
            }
            Ok(())
        })?;

        Ok(CreateTenantResult {
            tenant,
            license,
            api_key,
        })
    }

    pub fn list_tenants(
        &self,
        offset: usize,
        limit: usize,
        active_filter: Option<bool>,
    ) -> Result<(usize, Vec<Value>), StoreError> {
        let state = self.lock_state()?;
        let filtered: Vec<&TenantRecord> = state
            .tenants
            .values()
            .filter(|t| active_filter.map_or(true, |a| t.active == a))
            .collect();
        let total = filtered.len();
        let page_limit = limit.clamp(1, 500);
        let items = filtered
            .into_iter()
            .skip(offset)
            .take(page_limit)
            .map(|t| {
                json!({
                    "tenant_id": t.tenant_id,
                    "name": t.name,
                    "plan": t.plan,
                    "active": t.active,
                    "deleted": t.deleted,
                    "suspended_reason": t.suspended_reason,
                    "credits_micro_usd": t.credits_micro_usd,
                    "credits_display": format_micro_usd(t.credits_micro_usd),
                    "outstanding_overage_micro_usd": t.outstanding_overage_micro_usd,
                    "included_scans_remaining": t.included_scans_remaining,
                    "max_seats": t.max_seats,
                    "total_scans_completed": t.total_scans_completed,
                    "total_spent_micro_usd": t.total_spent_micro_usd,
                    "currency": t.currency,
                    "created_at": t.created_at,
                })
            })
            .collect();
        Ok((total, items))
    }

    pub fn get_tenant_summary(&self, tenant_id: &str) -> Result<Value, StoreError> {
        self.usage_for_tenant(tenant_id)
    }

    pub fn suspend_tenant(
        &self,
        tenant_id: &str,
        reason: Option<&str>,
        audit: &AuditContext,
    ) -> Result<TenantRecord, StoreError> {
        let reason_str = reason
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("suspended by administrator")
            .trim()
            .to_string();
        validate_text_len("reason", &reason_str, MAX_REASON_BYTES)?;
        self.mutate_and_persist(|state| {
            let (updated, bal) = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                t.active = false;
                t.suspended_reason = Some(reason_str.clone());
                (t.clone(), t.credits_micro_usd)
            };
            for p in state.permits.values_mut() {
                if p.tenant_id == tenant_id && !p.consumed {
                    p.invalidated_by_revocation = true;
                }
            }
            Self::append_ledger_locked(
                state,
                "tenant_suspended",
                tenant_id,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!("Suspended tenant: {reason_str}"),
            )?;
            Ok(updated)
        })
    }

    pub fn resume_tenant(
        &self,
        tenant_id: &str,
        audit: &AuditContext,
    ) -> Result<TenantRecord, StoreError> {
        self.mutate_and_persist(|state| {
            let (updated, bal) = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                if t.deleted {
                    return Err(StoreError::new(
                        409,
                        "tenant_deleted",
                        "cannot resume deleted tenant",
                    ));
                }
                t.active = true;
                t.suspended_reason = None;
                (t.clone(), t.credits_micro_usd)
            };
            Self::append_ledger_locked(
                state,
                "tenant_resumed",
                tenant_id,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                "Resumed tenant account",
            )?;
            Ok(updated)
        })
    }

    /// GDPR erasure: anonymizes PII (name, billing address, report excerpts, device labels)
    /// and revokes keys/licenses while keeping hash-chained financial ledger intact.
    pub fn delete_tenant_gdpr(
        &self,
        tenant_id: &str,
        audit: &AuditContext,
    ) -> Result<(), StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let bal = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                t.name = format!("[erased:{tenant_id}]");
                t.active = false;
                t.deleted = true;
                t.suspended_reason = Some("deleted (GDPR erasure)".to_string());
                t.billing_address = BillingAddress::default();
                t.auto_recharge = AutoRechargeConfig::default();
                t.credits_micro_usd
            };
            for k in state.api_keys.values_mut() {
                if k.tenant_id.as_deref() == Some(tenant_id) {
                    k.revoked = true;
                    k.revoked_at = Some(now);
                }
            }
            for lic in state.licenses.values_mut() {
                if lic.tenant_id == tenant_id {
                    lic.revoked = true;
                    lic.revoked_at = Some(now);
                    lic.revoked_reason = Some("tenant deleted".to_string());
                }
            }
            for seat in &mut state.seats {
                if seat.tenant_id == tenant_id {
                    seat.revoked = true;
                    seat.label = "[erased]".to_string();
                }
            }
            for rep in state.reports.values_mut() {
                if rep.tenant_id == tenant_id {
                    rep.report_excerpt.clear();
                }
            }
            for p in state.permits.values_mut() {
                if p.tenant_id == tenant_id && !p.consumed {
                    p.invalidated_by_revocation = true;
                }
            }
            Self::append_ledger_locked(
                state,
                "tenant_deleted",
                tenant_id,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                "Tenant erased (PII anonymized, keys/licenses revoked)",
            )
        })
    }

    pub fn update_tenant_plan(
        &self,
        tenant_id: &str,
        new_plan: PlanTier,
        max_seats: Option<usize>,
        included_scans_override: Option<u64>,
        audit: &AuditContext,
    ) -> Result<TenantRecord, StoreError> {
        if let Some(ms) = max_seats {
            if ms == 0 || ms > MAX_SEATS_LIMIT {
                return Err(StoreError::new(
                    400,
                    "invalid_request",
                    format!("max_seats must be in 1..={MAX_SEATS_LIMIT}"),
                ));
            }
        }
        self.mutate_and_persist(|state| {
            let (updated, old_plan, bal) = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let old = t.plan;
                t.plan = new_plan;
                if let Some(ms) = max_seats {
                    t.max_seats = ms;
                }
                if let Some(inc) = included_scans_override {
                    t.included_scans_remaining = inc;
                }
                (t.clone(), old, t.credits_micro_usd)
            };
            Self::append_ledger_locked(
                state,
                "plan_updated",
                tenant_id,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!(
                    "Updated plan {} -> {}",
                    old_plan.as_str(),
                    new_plan.as_str()
                ),
            )?;
            Ok(updated)
        })
    }

    pub fn update_tenant_billing_profile(
        &self,
        tenant_id: &str,
        currency: Option<Currency>,
        tax_config: Option<TaxConfig>,
        billing_address: Option<BillingAddress>,
    ) -> Result<TenantRecord, StoreError> {
        if let Some(ref addr) = billing_address {
            addr.validate()
                .map_err(|e| StoreError::new(400, "invalid_billing_address", e))?;
        }
        if let Some(ref tax) = tax_config {
            if tax.rate_bps > 10_000 {
                return Err(StoreError::new(
                    400,
                    "invalid_tax_config",
                    "tax rate_bps must be <= 10000",
                ));
            }
        }
        self.mutate_and_persist(|state| {
            let t = state
                .tenants
                .get_mut(tenant_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
            if let Some(c) = currency {
                t.currency = c;
            }
            if let Some(tc) = tax_config {
                t.tax_config = tc;
            }
            if let Some(ba) = billing_address {
                t.billing_address = ba;
            }
            Ok(t.clone())
        })
    }

    pub fn rollover_billing_period(
        &self,
        tenant_id: &str,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let (plan, base_fee, charged, bal, included_reset, period_start) = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let base_fee = t.plan.monthly_base_micro_usd();
                let charged = if base_fee > 0 {
                    let debit = base_fee.min(t.credits_micro_usd);
                    t.credits_micro_usd = t.credits_micro_usd.saturating_sub(debit);
                    let unpaid = base_fee.saturating_sub(debit);
                    t.outstanding_overage_micro_usd =
                        t.outstanding_overage_micro_usd.saturating_add(unpaid);
                    t.total_spent_micro_usd = t.total_spent_micro_usd.saturating_add(debit);
                    debit
                } else {
                    0
                };
                t.included_scans_remaining = t.plan.included_scans();
                t.included_scans_reserved = 0;
                t.billing_period_start = now;
                t.auto_recharge.monthly_charged_micro_usd = 0;
                t.auto_recharge.period_start = now;
                (
                    t.plan,
                    base_fee,
                    charged,
                    t.credits_micro_usd,
                    t.included_scans_remaining,
                    now,
                )
            };
            let neg = -checked_i64(charged)?;
            Self::append_ledger_locked(
                state,
                "subscription_renewal",
                tenant_id,
                None,
                None,
                None,
                None,
                neg,
                bal,
                audit,
                format!(
                    "Billing period rollover for {} (base={}, debited={}, included={})",
                    plan.as_str(),
                    format_micro_usd(base_fee),
                    format_micro_usd(charged),
                    included_reset
                ),
            )?;
            Ok(json!({
                "tenant_id": tenant_id,
                "plan": plan,
                "billing_period_start": period_start,
                "monthly_base_micro_usd": base_fee,
                "debited_micro_usd": charged,
                "included_scans_remaining": included_reset,
                "credits_micro_usd": bal,
            }))
        })
    }

    pub fn add_credits(
        &self,
        tenant_id: &str,
        amount_micro_usd: u64,
        description: Option<&str>,
    ) -> Result<TenantRecord, StoreError> {
        let signed = checked_i64(amount_micro_usd)?;
        if amount_micro_usd == 0 {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "amount_micro_usd must be > 0",
            ));
        }
        self.adjust_credits(
            tenant_id,
            signed,
            description,
            false,
            &AuditContext::default(),
        )
    }

    pub fn adjust_credits(
        &self,
        tenant_id: &str,
        delta_micro_usd: i64,
        description: Option<&str>,
        allow_overage_settlement: bool,
        audit: &AuditContext,
    ) -> Result<TenantRecord, StoreError> {
        if delta_micro_usd == 0 {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "delta_micro_usd must be non-zero",
            ));
        }
        if let Some(d) = description {
            validate_text_len("description", d, MAX_REASON_BYTES)?;
        }
        self.mutate_and_persist(|state| {
            let (updated, new_bal, settled_overage) = {
                let tenant = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let mut settled = 0u64;
                if delta_micro_usd > 0 {
                    let add_u64 = delta_micro_usd as u64;
                    let next_bal =
                        tenant
                            .credits_micro_usd
                            .checked_add(add_u64)
                            .ok_or_else(|| {
                                StoreError::new(400, "overflow", "credit balance overflow")
                            })?;
                    let _ = checked_i64(next_bal)?;
                    tenant.credits_micro_usd = next_bal;
                    if allow_overage_settlement && tenant.outstanding_overage_micro_usd > 0 {
                        settled = tenant
                            .outstanding_overage_micro_usd
                            .min(tenant.credits_micro_usd);
                        tenant.credits_micro_usd = tenant.credits_micro_usd.saturating_sub(settled);
                        tenant.outstanding_overage_micro_usd =
                            tenant.outstanding_overage_micro_usd.saturating_sub(settled);
                        tenant.total_spent_micro_usd =
                            tenant.total_spent_micro_usd.saturating_add(settled);
                    }
                } else {
                    let sub_u64 = delta_micro_usd.unsigned_abs();
                    if tenant.credits_micro_usd < sub_u64 {
                        return Err(StoreError::new(
                            400,
                            "insufficient_credits",
                            "negative adjustment exceeds current credit balance",
                        ));
                    }
                    tenant.credits_micro_usd = tenant.credits_micro_usd.saturating_sub(sub_u64);
                }
                (tenant.clone(), tenant.credits_micro_usd, settled)
            };
            let event_type = if delta_micro_usd > 0 {
                "credit_grant"
            } else {
                "credit_adjustment"
            };
            let desc = description
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if delta_micro_usd > 0 {
                        format!("Credit top-up {}", format_micro_usd(delta_micro_usd as u64))
                    } else {
                        format!(
                            "Credit adjustment {}",
                            format_signed_micro_usd(delta_micro_usd)
                        )
                    }
                });
            Self::append_ledger_locked(
                state,
                event_type,
                tenant_id,
                None,
                None,
                None,
                None,
                delta_micro_usd,
                new_bal.saturating_add(settled_overage),
                audit,
                desc,
            )?;
            if settled_overage > 0 {
                Self::append_ledger_locked(
                    state,
                    "overage_settled",
                    tenant_id,
                    None,
                    None,
                    None,
                    None,
                    -checked_i64(settled_overage)?,
                    new_bal,
                    audit,
                    format!(
                        "Settled outstanding scan overage {}",
                        format_micro_usd(settled_overage)
                    ),
                )?;
            }
            Ok(updated)
        })
    }

    pub fn revoke_license(
        &self,
        license_id: &str,
        reason: Option<&str>,
    ) -> Result<LicenseRecord, StoreError> {
        self.revoke_license_with_audit(license_id, reason, &AuditContext::default())
    }

    pub fn revoke_license_with_audit(
        &self,
        license_id: &str,
        reason: Option<&str>,
        audit: &AuditContext,
    ) -> Result<LicenseRecord, StoreError> {
        let now = now_epoch_s();
        if let Some(r) = reason {
            validate_text_len("reason", r, MAX_REASON_BYTES)?;
        }
        self.mutate_and_persist(|state| {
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
            // Invalidate all unconsumed permits issued under the revoked license.
            for p in state.permits.values_mut() {
                if p.license_id == license_id && !p.consumed {
                    p.invalidated_by_revocation = true;
                }
            }
            let desc = format!(
                "Revoked license {license_id}: {}",
                updated.revoked_reason.as_deref().unwrap_or("")
            );
            Self::append_ledger_locked(
                state,
                "license_revoked",
                &tenant_id,
                Some(license_id),
                None,
                None,
                None,
                0,
                bal,
                audit,
                desc.clone(),
            )?;
            Self::push_alert_locked(
                state,
                "medium",
                "license_revoked",
                Some(&tenant_id),
                Some(license_id),
                None,
                None,
                audit,
                desc,
            )?;
            Ok(updated)
        })
    }

    pub fn renew_license(
        &self,
        license_id: &str,
        extend_s: u64,
        audit: &AuditContext,
    ) -> Result<LicenseRecord, StoreError> {
        let now = now_epoch_s();
        let add_s = extend_s.clamp(60, MAX_LICENSE_TTL_S);
        let state_ro = self.lock_state()?;
        let mut lic = state_ro
            .licenses
            .get(license_id)
            .cloned()
            .ok_or_else(|| StoreError::new(404, "not_found", "license not found"))?;
        drop(state_ro);
        if lic.revoked {
            return Err(StoreError::new(
                409,
                "license_revoked",
                "cannot renew a revoked license",
            ));
        }
        let base = lic.expires_at.max(now);
        lic.expires_at = base.saturating_add(add_s);
        let (kid, sig_hex) = self.sign_with_active(&license_signing_bytes(&lic))?;
        lic.key_id = Some(kid);
        lic.server_sig_hex = sig_hex;
        let updated = lic.clone();
        self.mutate_and_persist(|state| {
            let tid = lic.tenant_id.clone();
            let bal = state
                .tenants
                .get(&tid)
                .map(|t| t.credits_micro_usd)
                .unwrap_or(0);
            state.licenses.insert(license_id.to_string(), lic);
            Self::append_ledger_locked(
                state,
                "license_renewed",
                &tid,
                Some(license_id),
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!("Renewed license {license_id} until {}", updated.expires_at),
            )?;
            Ok(updated)
        })
    }

    pub fn add_allowlist(
        &self,
        sha256_hex_str: &str,
        label: Option<&str>,
    ) -> Result<AllowlistEntry, StoreError> {
        self.add_allowlist_with_meta(
            sha256_hex_str,
            AllowlistMeta {
                label: label.map(str::to_string),
                expires_at: None,
                platform: None,
                arch: None,
                version: None,
            },
            &AuditContext::default(),
        )
    }

    pub fn add_allowlist_with_meta(
        &self,
        sha256_hex_str: &str,
        meta: AllowlistMeta,
        audit: &AuditContext,
    ) -> Result<AllowlistEntry, StoreError> {
        let norm = normalize_sha256_hex(sha256_hex_str)
            .map_err(|e| StoreError::new(400, "invalid_sha256", e))?;
        let label = meta
            .label
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "approved build".to_string());
        validate_text_len("label", &label, MAX_LABEL_BYTES)?;
        let mut entry = AllowlistEntry {
            sha256: norm.clone(),
            label,
            added_at: now_epoch_s(),
            expires_at: meta.expires_at,
            platform: meta.platform,
            arch: meta.arch,
            version: meta.version,
            added_by: audit.actor_id.clone(),
            entry_sig_hex: String::new(),
        };
        let (_, sig_hex) = self.sign_with_active(&allowlist_signing_bytes(&entry))?;
        entry.entry_sig_hex = sig_hex;
        let ret = entry.clone();
        self.mutate_and_persist(|state| {
            state.allowlist.insert(norm.clone(), entry);
            Self::append_ledger_locked(
                state,
                "allowlist_added",
                "system",
                None,
                None,
                None,
                None,
                0,
                0,
                audit,
                format!("Added allowlisted binary {norm} ({})", ret.label),
            )?;
            Self::push_alert_locked(
                state,
                "info",
                "allowlist_added",
                None,
                None,
                None,
                Some(&norm),
                audit,
                format!("Binary SHA-256 added to allowlist: {norm}"),
            )?;
            Ok(ret)
        })
    }

    pub fn list_allowlist(&self) -> Result<Vec<AllowlistEntry>, StoreError> {
        let state = self.lock_state()?;
        Ok(state.allowlist.values().cloned().collect())
    }

    pub fn remove_allowlist(
        &self,
        sha256_hex_str: &str,
        audit: &AuditContext,
    ) -> Result<(), StoreError> {
        let norm = normalize_sha256_hex(sha256_hex_str)
            .map_err(|e| StoreError::new(400, "invalid_sha256", e))?;
        self.mutate_and_persist(|state| {
            if state.allowlist.remove(&norm).is_none() {
                return Err(StoreError::new(
                    404,
                    "not_found",
                    "allowlist entry not found",
                ));
            }
            Self::append_ledger_locked(
                state,
                "allowlist_removed",
                "system",
                None,
                None,
                None,
                None,
                0,
                0,
                audit,
                format!("Removed binary SHA-256 {norm} from allowlist"),
            )?;
            Self::push_alert_locked(
                state,
                "medium",
                "allowlist_removed",
                None,
                None,
                None,
                Some(&norm),
                audit,
                format!("Binary SHA-256 removed from allowlist: {norm}"),
            )
        })
    }

    fn is_binary_allowlisted(state: &LedgerState, sha: &str, now: u64) -> bool {
        match state.allowlist.get(sha) {
            Some(entry) => entry.expires_at.map_or(true, |exp| now <= exp),
            None => false,
        }
    }

    pub fn verify_license_signature_locked(&self, lic: &LicenseRecord) -> bool {
        self.verify_with_keyring(
            &license_signing_bytes(lic),
            &lic.server_sig_hex,
            lic.key_id.as_deref(),
        )
    }

    pub fn list_seats(
        &self,
        tenant_id_filter: Option<&str>,
    ) -> Result<Vec<DeviceSeat>, StoreError> {
        let state = self.lock_state()?;
        Ok(state
            .seats
            .iter()
            .filter(|s| tenant_id_filter.map_or(true, |tid| s.tenant_id == tid))
            .cloned()
            .collect())
    }

    pub fn revoke_seat(
        &self,
        seat_id: &str,
        expected_tenant_id: Option<&str>,
        reason: Option<&str>,
        audit: &AuditContext,
    ) -> Result<DeviceSeat, StoreError> {
        if let Some(r) = reason {
            validate_text_len("reason", r, MAX_REASON_BYTES)?;
        }
        self.mutate_and_persist(|state| {
            let (updated, fp, lic_id, tid, bal) = {
                let seat = state
                    .seats
                    .iter_mut()
                    .find(|s| s.seat_id == seat_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "device seat not found"))?;
                if let Some(exp_tid) = expected_tenant_id {
                    if seat.tenant_id != exp_tid {
                        return Err(StoreError::new(404, "not_found", "device seat not found"));
                    }
                }
                seat.revoked = true;
                seat.revoked_reason = Some(
                    reason
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("revoked")
                        .to_string(),
                );
                let tid = seat.tenant_id.clone();
                let bal = state
                    .tenants
                    .get(&tid)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0);
                (
                    seat.clone(),
                    seat.fingerprint.clone(),
                    seat.license_id.clone(),
                    tid,
                    bal,
                )
            };
            for p in state.permits.values_mut() {
                if p.license_id == lic_id && p.device_fingerprint == fp && !p.consumed {
                    p.invalidated_by_revocation = true;
                }
            }
            Self::append_ledger_locked(
                state,
                "seat_revoked",
                &tid,
                Some(&lic_id),
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!("Revoked seat {seat_id}"),
            )?;
            Ok(updated)
        })
    }

    pub fn upgrade_seat_binary(
        &self,
        tenant_id: &str,
        license_id: &str,
        fingerprint: &str,
        new_binary_sha256: &str,
        require_allowlist: bool,
        audit: &AuditContext,
    ) -> Result<DeviceSeat, StoreError> {
        let bin_hash = normalize_sha256_hex(new_binary_sha256)
            .map_err(|e| StoreError::new(400, "invalid_binary_sha256", e))?;
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            if require_allowlist && !Self::is_binary_allowlisted(state, &bin_hash, now) {
                return Err(StoreError::new(
                    403,
                    "binary_not_allowlisted",
                    "new binary SHA-256 is not on the active allowlist",
                ));
            }
            let (updated, old_hash, bal) = {
                let seat = state
                    .seats
                    .iter_mut()
                    .find(|s| {
                        s.tenant_id == tenant_id
                            && s.license_id == license_id
                            && s.fingerprint == fingerprint.trim()
                    })
                    .ok_or_else(|| StoreError::new(404, "not_found", "device seat not found"))?;
                if seat.revoked {
                    return Err(StoreError::new(
                        403,
                        "seat_revoked",
                        "device seat has been revoked",
                    ));
                }
                let old = seat.binary_sha256.clone();
                seat.binary_sha256 = bin_hash.clone();
                seat.last_seen_at = now;
                let bal = state
                    .tenants
                    .get(tenant_id)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0);
                (seat.clone(), old, bal)
            };
            Self::append_ledger_locked(
                state,
                "seat_binary_upgraded",
                tenant_id,
                Some(license_id),
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!(
                    "Upgraded seat {} binary {} -> {bin_hash}",
                    updated.seat_id, old_hash
                ),
            )?;
            Ok(updated)
        })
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
        validate_text_len("device_fingerprint", fp, 256)?;
        validate_text_len("label", label, MAX_LABEL_BYTES)?;
        let bin_hash = normalize_sha256_hex(binary_sha256)
            .map_err(|e| StoreError::new(400, "invalid_binary_sha256", e))?;
        let now = now_epoch_s();
        let audit = AuditContext {
            actor_id: Some(format!("tenant:{tenant_id}")),
            source_ip: None,
            request_id: None,
        };

        // Fail-closed validation checks record alerts transactionally only when mutated
        let mut alert_to_persist: Option<(&str, &str, String, StoreError)> = None;
        let res = self.mutate_and_persist(|state| {
            let lic = match state.licenses.get(license_id).cloned() {
                Some(l) if l.tenant_id == tenant_id => l,
                _ => {
                    alert_to_persist = Some((
                        "high",
                        "invalid_license",
                        "Attempted activation with unknown or mismatched license".to_string(),
                        StoreError::new(403, "invalid_license", "license not found for tenant"),
                    ));
                    return Ok(None);
                }
            };
            if !self.verify_license_signature_locked(&lic) {
                alert_to_persist = Some((
                    "critical",
                    "license_signature_invalid",
                    "License Ed25519 signature verification failed".to_string(),
                    StoreError::new(403, "invalid_license_sig", "license signature invalid"),
                ));
                return Ok(None);
            }
            if lic.revoked {
                alert_to_persist = Some((
                    "high",
                    "revoked_license",
                    "Attempted seat activation on revoked license".to_string(),
                    StoreError::new(403, "license_revoked", "license has been revoked"),
                ));
                return Ok(None);
            }
            if now > lic.expires_at {
                alert_to_persist = Some((
                    "medium",
                    "expired_license",
                    "Attempted seat activation on expired license".to_string(),
                    StoreError::new(403, "license_expired", "license has expired"),
                ));
                return Ok(None);
            }
            if require_binary_allowlist && !Self::is_binary_allowlisted(state, &bin_hash, now) {
                alert_to_persist = Some((
                    "critical",
                    "binary_tamper",
                    format!("Seat activation rejected: binary SHA-256 {bin_hash} not allowlisted"),
                    StoreError::new(
                        403,
                        "binary_not_allowlisted",
                        "binary SHA-256 is not in the approved build allowlist",
                    ),
                ));
                return Ok(None);
            }

            if let Some(idx) = state
                .seats
                .iter()
                .position(|s| s.license_id == license_id && s.fingerprint == fp)
            {
                if state.seats[idx].revoked {
                    alert_to_persist = Some((
                        "high",
                        "seat_revoked",
                        "Attempted reactivation of revoked seat".to_string(),
                        StoreError::new(403, "seat_revoked", "device seat has been revoked"),
                    ));
                    return Ok(None);
                }
                if !ct_eq(state.seats[idx].binary_sha256.as_bytes(), bin_hash.as_bytes()) {
                    state.seats[idx].risk_score = state.seats[idx].risk_score.saturating_add(50);
                    alert_to_persist = Some((
                        "critical",
                        "binary_tamper",
                        "Existing seat presented a different binary SHA-256 on re-activation"
                            .to_string(),
                        StoreError::new(
                            403,
                            "binary_mismatch",
                            "binary SHA-256 differs from previously bound seat binary; use /v1/seats/upgrade for allowlisted updates",
                        ),
                    ));
                    return Ok(None);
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
                let max_seats = lic.max_seats;
                return Ok(Some((seat, lic, active_count, max_seats)));
            }

            let active_count = state
                .seats
                .iter()
                .filter(|s| s.license_id == license_id && !s.revoked)
                .count();
            if active_count >= lic.max_seats {
                alert_to_persist = Some((
                    "high",
                    "seat_limit_exceeded",
                    format!(
                        "Seat cloning/overflow blocked: {active_count}/{} seats already active",
                        lic.max_seats
                    ),
                    StoreError::new(
                        403,
                        "seat_limit_exceeded",
                        format!(
                            "maximum seats ({}) reached for license {license_id}",
                            lic.max_seats
                        ),
                    ),
                ));
                return Ok(None);
            }

            let seat = DeviceSeat {
                seat_id: gen_id("seat", 6)?,
                license_id: license_id.to_string(),
                tenant_id: tenant_id.to_string(),
                fingerprint: fp.to_string(),
                binary_sha256: bin_hash.clone(),
                label: if label.trim().is_empty() {
                    "workstation".to_string()
                } else {
                    label.trim().to_string()
                },
                bound_at: now,
                last_seen_at: now,
                revoked: false,
                revoked_reason: None,
                risk_score: 0,
            };
            state.seats.push(seat.clone());
            let max_seats = lic.max_seats;
            Ok(Some((seat, lic, active_count + 1, max_seats)))
        })?;

        if let Some((sev, cat, msg, err)) = alert_to_persist {
            self.push_volatile_alert(
                false,
                false,
                sev,
                cat,
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                Some(&bin_hash),
                &audit,
                msg,
            );
            return Err(err);
        }
        res.ok_or_else(|| StoreError::new(500, "internal_error", "seat activation failed"))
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
        let nonce = random_hex(24).map_err(|e| StoreError::new(500, "rng_error", e.to_string()))?;
        let expires_at = now.saturating_add(CHALLENGE_TTL_S);
        let mut ch = SignedChallenge {
            nonce: nonce.clone(),
            tenant_id: tenant_id.to_string(),
            license_id: license_id.to_string(),
            device_fingerprint: fp.to_string(),
            server_ts: now,
            expires_at,
            key_id: None,
            server_sig_hex: String::new(),
        };
        let (kid, sig_hex) = self.sign_with_active(&challenge_signing_bytes(&ch))?;
        ch.key_id = Some(kid);
        ch.server_sig_hex = sig_hex;

        let mut revoked_alert = false;
        let res = self.mutate_and_persist(|state| {
            match state.licenses.get(license_id) {
                Some(l) if l.tenant_id == tenant_id => {
                    if l.revoked {
                        revoked_alert = true;
                        return Ok(None);
                    }
                    if now > l.expires_at {
                        return Err(StoreError::new(
                            403,
                            "license_expired",
                            "license has expired",
                        ));
                    }
                }
                _ => {
                    return Err(StoreError::new(
                        403,
                        "invalid_license",
                        "license not found for tenant",
                    ));
                }
            }
            // Verify device seat is bound & active (prevents unbound live-nonce spam).
            let seat_ok = state.seats.iter().any(|s| {
                s.license_id == license_id
                    && s.tenant_id == tenant_id
                    && s.fingerprint == fp
                    && !s.revoked
            });
            if !seat_ok {
                return Err(StoreError::new(
                    403,
                    "device_not_bound",
                    "active device seat is required before requesting challenge",
                ));
            }
            Self::prune_challenges_locked(state, now);
            let live_global = state
                .challenges
                .values()
                .filter(|c| !c.used && c.expires_at >= now)
                .count();
            if live_global >= MAX_NONCE_HISTORY {
                return Err(StoreError::new(
                    429,
                    "challenge_capacity_exceeded",
                    "server challenge capacity reached; retry shortly",
                ));
            }
            let live_for_lic = state
                .challenges
                .values()
                .filter(|c| c.license_id == license_id && !c.used && c.expires_at >= now)
                .count();
            if live_for_lic >= MAX_LIVE_CHALLENGES_PER_LICENSE {
                return Err(StoreError::new(
                    429,
                    "too_many_challenges",
                    "too many active challenges for this license",
                ));
            }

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
            Ok(Some(ch))
        })?;
        if revoked_alert {
            self.push_volatile_alert(
                false,
                false,
                "high",
                "revoked_license",
                Some(tenant_id),
                Some(license_id),
                Some(fp),
                None,
                &AuditContext::default(),
                "Challenge requested for revoked license",
            );
            return Err(StoreError::new(
                403,
                "license_revoked",
                "license has been revoked",
            ));
        }
        res.ok_or_else(|| StoreError::new(500, "internal_error", "challenge issuance failed"))
    }

    pub fn authorize_scan(
        &self,
        input: AuthorizeScanInput,
    ) -> Result<SignedScanPermit, StoreError> {
        self.authorize_scan_with_options(input, None, &AuditContext::default())
    }

    pub fn authorize_scan_with_options(
        &self,
        input: AuthorizeScanInput,
        entitlement_id: Option<&str>,
        audit: &AuditContext,
    ) -> Result<SignedScanPermit, StoreError> {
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

        let mut alert_err: Option<(&str, &str, String, StoreError, bool)> = None;
        let out = self.mutate_and_persist(|state| {
            let _ = Self::release_expired_permits_locked(state, now)?;

            let lic = match state.licenses.get(&input.license_id).cloned() {
                Some(l) if l.tenant_id == input.tenant_id => l,
                _ => {
                    alert_err = Some((
                        "high",
                        "invalid_license",
                        "Scan authorization attempted with unknown or mismatched license"
                            .to_string(),
                        StoreError::new(403, "invalid_license", "license not found for tenant"),
                        false,
                    ));
                    return Ok(None);
                }
            };
            if !self.verify_license_signature_locked(&lic) {
                alert_err = Some((
                    "critical",
                    "license_signature_invalid",
                    "Stored license signature verification failed during authorization".to_string(),
                    StoreError::new(403, "invalid_license_sig", "license signature invalid"),
                    false,
                ));
                return Ok(None);
            }
            if lic.revoked {
                alert_err = Some((
                    "high",
                    "revoked_license",
                    "Scan authorization blocked for revoked license".to_string(),
                    StoreError::new(403, "license_revoked", "license has been revoked"),
                    false,
                ));
                return Ok(None);
            }
            if now > lic.expires_at {
                alert_err = Some((
                    "medium",
                    "expired_license",
                    "Scan authorization blocked for expired license".to_string(),
                    StoreError::new(403, "license_expired", "license has expired"),
                    false,
                ));
                return Ok(None);
            }

            // Single-use nonce validation & consumption (commit alert on replay/mismatch)
            let challenge_check = match state.challenges.get_mut(&input.nonce) {
                None => Err((
                    403,
                    "invalid_nonce",
                    "challenge nonce not found",
                    "high",
                    "invalid_nonce",
                )),
                Some(ch) if ch.used => Err((
                    403,
                    "nonce_replay",
                    "challenge nonce has already been used",
                    "critical",
                    "nonce_replay",
                )),
                Some(ch)
                    if ch.tenant_id != input.tenant_id
                        || ch.license_id != input.license_id
                        || !ct_eq(ch.device_fingerprint.as_bytes(), fp.as_bytes()) =>
                {
                    ch.used = true;
                    ch.used_at = Some(now);
                    Err((
                        403,
                        "nonce_mismatch",
                        "challenge nonce binding mismatch",
                        "critical",
                        "nonce_mismatch",
                    ))
                }
                Some(ch) if now > ch.expires_at => {
                    ch.used = true;
                    ch.used_at = Some(now);
                    Err((
                        403,
                        "nonce_expired",
                        "challenge nonce expired",
                        "medium",
                        "nonce_expired",
                    ))
                }
                Some(ch) => {
                    ch.used = true;
                    ch.used_at = Some(now);
                    Ok(())
                }
            };
            if let Err((status, code, msg, sev, cat)) = challenge_check {
                Self::bump_seat_risk_locked(state, &input.license_id, fp, 30);
                Self::push_alert_locked(
                    state,
                    sev,
                    cat,
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    audit,
                    msg,
                )?;
                alert_err = Some((
                    sev,
                    cat,
                    msg.to_string(),
                    StoreError::new(status, code, msg),
                    true,
                ));
                return Ok(None);
            }

            let seat = match state
                .seats
                .iter()
                .find(|s| s.license_id == input.license_id && s.fingerprint == fp)
                .cloned()
            {
                Some(s) if !s.revoked => s,
                Some(_) => {
                    alert_err = Some((
                        "high",
                        "seat_revoked",
                        "Scan authorization attempted from revoked device seat".to_string(),
                        StoreError::new(403, "seat_revoked", "device seat has been revoked"),
                        false,
                    ));
                    return Ok(None);
                }
                None => {
                    alert_err = Some((
                        "high",
                        "device_not_bound",
                        "Scan authorization attempted from unbound device fingerprint".to_string(),
                        StoreError::new(
                            403,
                            "device_not_bound",
                            "device seat is not activated for this license",
                        ),
                        false,
                    ));
                    return Ok(None);
                }
            };

            if input.require_binary_allowlist && !Self::is_binary_allowlisted(state, &bin_hash, now)
            {
                Self::bump_seat_risk_locked(state, &input.license_id, fp, 60);
                Self::push_alert_locked(
                    state,
                    "critical",
                    "binary_tamper",
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    audit,
                    format!("Tampered or unapproved binary SHA-256 rejected: {bin_hash}"),
                )?;
                alert_err = Some((
                    "critical",
                    "binary_tamper",
                    format!("Unapproved binary SHA-256: {bin_hash}"),
                    StoreError::new(
                        403,
                        "binary_not_allowlisted",
                        "binary SHA-256 is not on the approved allowlist",
                    ),
                    true,
                ));
                return Ok(None);
            }
            if !ct_eq(seat.binary_sha256.as_bytes(), bin_hash.as_bytes()) {
                Self::bump_seat_risk_locked(state, &input.license_id, fp, 60);
                Self::push_alert_locked(
                    state,
                    "critical",
                    "binary_tamper",
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    audit,
                    format!(
                        "Binary SHA-256 mismatch vs bound seat (bound={}, got={bin_hash})",
                        seat.binary_sha256
                    ),
                )?;
                alert_err = Some((
                    "critical",
                    "binary_tamper",
                    "Binary SHA-256 mismatch vs bound device seat".to_string(),
                    StoreError::new(
                        403,
                        "binary_tamper",
                        "binary SHA-256 does not match bound device seat",
                    ),
                    true,
                ));
                return Ok(None);
            }

            // Anti-RE telemetry verification (including rule_merkle_root!)
            let tel = &input.telemetry;
            let mut telemetry_flags: Vec<(&str, String)> = Vec::new();
            if tel.debugger_detected {
                telemetry_flags.push((
                    "debugger_detected",
                    "Debugger attached/detected in telemetry".to_string(),
                ));
            }
            if tel.preload_detected {
                telemetry_flags.push((
                    "preload_detected",
                    "Dynamic linker preload/injection hook detected".to_string(),
                ));
            }
            if tel.timing_anomaly {
                telemetry_flags.push((
                    "timing_anomaly",
                    "Anti-analysis timing anomaly detected".to_string(),
                ));
            }
            if tel.hardware_bp_detected {
                telemetry_flags.push((
                    "debugger_detected",
                    "Hardware breakpoint detected in telemetry".to_string(),
                ));
            }
            if tel.software_bp_detected {
                telemetry_flags.push((
                    "debugger_detected",
                    "Software breakpoint detected in telemetry".to_string(),
                ));
            }
            if tel.clock_drift_anomaly {
                telemetry_flags.push((
                    "clock_drift",
                    "Monotonic vs wall-clock drift anomaly detected".to_string(),
                ));
            }
            if !tel.maps_anomalies.is_empty() {
                telemetry_flags.push((
                    "preload_detected",
                    format!("Process memory map anomalies: {:?}", tel.maps_anomalies),
                ));
            }
            if !tel.suspicious_modules.is_empty() {
                telemetry_flags.push((
                    "preload_detected",
                    format!("Suspicious loaded modules: {:?}", tel.suspicious_modules),
                ));
            }
            if !tel.integrity_ok {
                telemetry_flags.push((
                    "integrity_failure",
                    "Client reported failed integrity_ok check".to_string(),
                ));
            }
            if (!tel.binary_sha256.is_empty() || input.strict_anti_re)
                && !ct_eq(
                    tel.binary_sha256.to_ascii_lowercase().as_bytes(),
                    bin_hash.as_bytes(),
                )
            {
                telemetry_flags.push((
                    "binary_tamper",
                    "Telemetry binary_sha256 missing or disagrees with request binary_sha256"
                        .to_string(),
                ));
            }
            if (!tel.machine_fingerprint.is_empty() || input.strict_anti_re)
                && !ct_eq(tel.machine_fingerprint.as_bytes(), fp.as_bytes())
            {
                telemetry_flags.push((
                    "device_mismatch",
                    "Telemetry machine_fingerprint missing or disagrees with request".to_string(),
                ));
            }
            if (!tel.rule_merkle_root.is_empty() || input.strict_anti_re)
                && !ct_eq(
                    tel.rule_merkle_root.to_ascii_lowercase().as_bytes(),
                    lic.rule_merkle_root.to_ascii_lowercase().as_bytes(),
                )
            {
                telemetry_flags.push((
                    "rule_tamper",
                    "Telemetry rule_merkle_root missing or disagrees with licensed root"
                        .to_string(),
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
                Self::bump_seat_risk_locked(state, &input.license_id, fp, 50);
                Self::push_alert_locked(
                    state,
                    "critical",
                    primary_cat,
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    audit,
                    combined_msg.clone(),
                )?;
                alert_err = Some((
                    "critical",
                    primary_cat,
                    combined_msg.clone(),
                    StoreError::new(403, primary_cat, combined_msg),
                    true,
                ));
                return Ok(None);
            }

            // Outstanding overage blocks new scans until settled.
            let (plan, outstanding) = {
                let t = state
                    .tenants
                    .get(&input.tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                (t.plan, t.outstanding_overage_micro_usd)
            };
            if outstanding > 0 {
                return Err(StoreError::new(
                    402,
                    "outstanding_balance",
                    format!(
                        "outstanding unpaid scan overage {} must be settled before new scans",
                        format_micro_usd(outstanding)
                    ),
                ));
            }

            let quote: ScanQuote = estimate_scan_quote(
                plan,
                input.operation,
                input.estimated_files,
                input.estimated_loc,
                input.category_count,
            );
            let permit_id = gen_id("prm", 12)?;

            let mut used_included_scan = false;
            let mut escrowed_micro_usd = 0u64;
            let mut used_entitlement_id: Option<String> = None;

            if let Some(eid) = entitlement_id {
                let ent = state.entitlements.get_mut(eid).ok_or_else(|| {
                    StoreError::new(404, "entitlement_not_found", "scan entitlement not found")
                })?;
                if ent.tenant_id != input.tenant_id {
                    return Err(StoreError::new(
                        403,
                        "entitlement_mismatch",
                        "entitlement belongs to a different tenant",
                    ));
                }
                if ent.used {
                    return Err(StoreError::new(
                        409,
                        "entitlement_used",
                        "scan entitlement has already been consumed",
                    ));
                }
                if now > ent.expires_at {
                    return Err(StoreError::new(
                        403,
                        "entitlement_expired",
                        "scan entitlement has expired",
                    ));
                }
                if ent.operation != input.operation
                    || input.estimated_files > ent.max_files
                    || input.estimated_loc > ent.max_loc
                    || quote.category_count > ent.max_categories
                {
                    return Err(StoreError::new(
                        403,
                        "entitlement_scope_exceeded",
                        "scan parameters exceed direct-checkout entitlement limits",
                    ));
                }
                ent.used = true;
                ent.permit_id = Some(permit_id.clone());
                used_entitlement_id = Some(eid.to_string());
            } else {
                let inc_eligible = plan.included_scan_allowed(
                    input.operation,
                    input.estimated_files,
                    input.estimated_loc,
                );
                let (bal_after, debit_escrow) = {
                    let tenant = state
                        .tenants
                        .get_mut(&input.tenant_id)
                        .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                    if inc_eligible && tenant.included_scans_remaining > 0 {
                        tenant.included_scans_remaining =
                            tenant.included_scans_remaining.saturating_sub(1);
                        used_included_scan = true;
                        (tenant.credits_micro_usd, 0u64)
                    } else {
                        let available = tenant
                            .credits_micro_usd
                            .saturating_sub(tenant.reserved_micro_usd);
                        if available < quote.total_micro_usd {
                            state.metrics.insufficient_credits_total =
                                state.metrics.insufficient_credits_total.saturating_add(1);
                            alert_err = Some((
                                "info",
                                "insufficient_credits",
                                format!(
                                    "insufficient credits: required {}, available {}",
                                    format_micro_usd(quote.total_micro_usd),
                                    format_micro_usd(available)
                                ),
                                StoreError::new(
                                    402,
                                    "insufficient_credits",
                                    format!(
                                        "insufficient prepaid credits: required {}, available {}",
                                        format_micro_usd(quote.total_micro_usd),
                                        format_micro_usd(available)
                                    ),
                                )
                                .with_details(json!({
                                    "required_micro_usd": quote.total_micro_usd,
                                    "available_micro_usd": available,
                                    "required_display": format_micro_usd(quote.total_micro_usd),
                                    "available_display": format_micro_usd(available),
                                })),
                                false,
                            ));
                            return Ok(None);
                        }
                        tenant.credits_micro_usd = tenant
                            .credits_micro_usd
                            .saturating_sub(quote.total_micro_usd);
                        escrowed_micro_usd = quote.total_micro_usd;
                        (tenant.credits_micro_usd, quote.total_micro_usd)
                    }
                };
                if debit_escrow > 0 {
                    Self::append_ledger_locked(
                        state,
                        "permit_escrow",
                        &input.tenant_id,
                        Some(&input.license_id),
                        Some(&permit_id),
                        None,
                        Some(input.operation.as_str()),
                        -checked_i64(debit_escrow)?,
                        bal_after,
                        audit,
                        format!(
                            "Escrowed {} for {} permit",
                            format_micro_usd(debit_escrow),
                            input.operation.as_str()
                        ),
                    )?;
                }
            }

            if let Some(s) = state
                .seats
                .iter_mut()
                .find(|s| s.license_id == input.license_id && s.fingerprint == fp)
            {
                s.last_seen_at = now;
            }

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
            zeroize_bytes(&mut session_key);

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
                key_id: None,
                server_sig_hex: String::new(),
            };
            let (kid, sig_hex) = self.sign_with_active(&permit_signing_bytes(&permit))?;
            permit.key_id = Some(kid);
            permit.server_sig_hex = sig_hex;

            state.permits.insert(
                permit_id.clone(),
                PermitRecord {
                    permit_id,
                    tenant_id: input.tenant_id.clone(),
                    license_id: input.license_id.clone(),
                    device_fingerprint: fp.to_string(),
                    binary_sha256: bin_hash.clone(),
                    plan: Some(plan),
                    operation: input.operation,
                    estimated_files: input.estimated_files,
                    estimated_loc: input.estimated_loc,
                    category_count: quote.category_count,
                    quoted_micro_usd: quote.total_micro_usd,
                    reserved_micro_usd: 0,
                    escrowed_micro_usd,
                    used_included_scan,
                    entitlement_id: used_entitlement_id,
                    cancelled: false,
                    forfeited: false,
                    invalidated_by_revocation: false,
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
            Ok(Some(permit))
        })?;

        if let Some((sev, cat, msg, err, persisted)) = alert_err {
            if !persisted {
                self.push_volatile_alert(
                    false,
                    false,
                    sev,
                    cat,
                    Some(&input.tenant_id),
                    Some(&input.license_id),
                    Some(fp),
                    Some(&bin_hash),
                    audit,
                    msg,
                );
            }
            return Err(err);
        }
        out.ok_or_else(|| StoreError::new(500, "internal_error", "permit generation failed"))
    }

    /// Cancels an uncompleted permit within the grace window and refunds its escrow.
    pub fn cancel_scan(
        &self,
        tenant_id: &str,
        permit_id: &str,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let permit_snap = match state.permits.get(permit_id) {
                Some(p) if p.tenant_id == tenant_id => p.clone(),
                _ => {
                    return Err(StoreError::new(
                        404,
                        "permit_not_found",
                        "scan permit not found for tenant",
                    ));
                }
            };
            if permit_snap.consumed || permit_snap.cancelled {
                return Err(StoreError::new(
                    409,
                    "permit_closed",
                    "scan permit has already been completed or cancelled",
                ));
            }
            if now > permit_snap.issued_at.saturating_add(PERMIT_CANCEL_GRACE_S)
                || now > permit_snap.expires_at
            {
                return Err(StoreError::new(
                    403,
                    "cancel_window_expired",
                    format!("scan cancellation window ({PERMIT_CANCEL_GRACE_S}s) has expired"),
                ));
            }
            if let Some(p) = state.permits.get_mut(permit_id) {
                p.cancelled = true;
                p.consumed = true;
                p.consumed_at = Some(now);
                p.escrowed_micro_usd = 0;
                p.reserved_micro_usd = 0;
            }
            let bal_after = {
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                if let Some(ref eid) = permit_snap.entitlement_id {
                    if let Some(ent) = state.entitlements.get_mut(eid) {
                        ent.used = false;
                        ent.permit_id = None;
                    }
                } else if permit_snap.used_included_scan {
                    t.included_scans_remaining = t.included_scans_remaining.saturating_add(1);
                } else {
                    t.credits_micro_usd = t
                        .credits_micro_usd
                        .saturating_add(permit_snap.escrowed_micro_usd);
                }
                t.credits_micro_usd
            };
            state.metrics.scan_cancellations_total =
                state.metrics.scan_cancellations_total.saturating_add(1);
            Self::append_ledger_locked(
                state,
                "permit_cancel_refund",
                tenant_id,
                Some(&permit_snap.license_id),
                Some(permit_id),
                None,
                Some(permit_snap.operation.as_str()),
                checked_i64(permit_snap.escrowed_micro_usd)?,
                bal_after,
                audit,
                format!("Cancelled permit {permit_id} within grace window"),
            )?;
            Ok(json!({
                "permit_id": permit_id,
                "cancelled": true,
                "refunded_micro_usd": permit_snap.escrowed_micro_usd,
                "credits_micro_usd": bal_after,
            }))
        })
    }

    pub fn complete_scan(
        &self,
        tenant_id: &str,
        input: CompleteScanInput,
    ) -> Result<SignedScanReceipt, StoreError> {
        self.complete_scan_with_audit(tenant_id, input, &AuditContext::default())
    }

    pub fn complete_scan_with_audit(
        &self,
        tenant_id: &str,
        input: CompleteScanInput,
        audit: &AuditContext,
    ) -> Result<SignedScanReceipt, StoreError> {
        let now = now_epoch_s();
        let report_sha = normalize_sha256_hex(&input.report_sha256)
            .map_err(|e| StoreError::new(400, "invalid_report_sha256", e))?;
        if input.critical_count.saturating_add(input.high_count) > input.findings_count {
            return Err(StoreError::new(
                400,
                "invalid_findings_counts",
                "critical_count + high_count cannot exceed findings_count",
            ));
        }
        let report_fmt = validate_report_format(&input.report_format)?;

        let mut early_err: Option<StoreError> = None;
        let out = self.mutate_and_persist(|state| {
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
            if permit_snapshot.invalidated_by_revocation {
                return Err(StoreError::new(
                    403,
                    "permit_revoked",
                    "permit was invalidated by revocation or suspension",
                ));
            }
            // Re-check license, tenant, and seat status on completion.
            match state.tenants.get(tenant_id) {
                Some(t) if t.active && !t.deleted => {}
                _ => {
                    return Err(StoreError::new(
                        403,
                        "tenant_inactive",
                        "tenant is inactive or deleted",
                    ));
                }
            }
            match state.licenses.get(&permit_snapshot.license_id) {
                Some(l) if !l.revoked && now <= l.expires_at => {}
                Some(l) if l.revoked => {
                    return Err(StoreError::new(
                        403,
                        "license_revoked",
                        "license has been revoked",
                    ));
                }
                Some(_) => {
                    return Err(StoreError::new(
                        403,
                        "license_expired",
                        "license has expired",
                    ));
                }
                None => {
                    return Err(StoreError::new(403, "invalid_license", "license not found"));
                }
            }
            let seat_active = state.seats.iter().any(|s| {
                s.license_id == permit_snapshot.license_id
                    && s.fingerprint == permit_snapshot.device_fingerprint
                    && !s.revoked
            });
            if !seat_active {
                return Err(StoreError::new(
                    403,
                    "seat_revoked",
                    "device seat has been revoked",
                ));
            }

            if now > permit_snapshot.expires_at {
                let _ = Self::release_expired_permits_locked(state, now)?;
                early_err = Some(StoreError::new(
                    403,
                    "permit_expired",
                    "scan permit has expired and escrow was forfeited",
                ));
                return Ok(None);
            }

            // Use the plan snapshotted at authorization time (no mid-flight pricing drift).
            let permit_plan = match permit_snapshot.plan {
                Some(p) => p,
                None => {
                    state
                        .tenants
                        .get(tenant_id)
                        .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?
                        .plan
                }
            };
            let final_quote = estimate_scan_quote(
                permit_plan,
                permit_snapshot.operation,
                input.actual_files,
                input.actual_loc,
                permit_snapshot.category_count,
            );

            let billed_micro_usd: u64;
            let balance_after: u64;
            let ledger_event: &str;
            let ledger_delta: i64;
            let mut ledger_desc: String;
            let mut overage_unpaid = 0u64;

            if let Some(ref eid) = permit_snapshot.entitlement_id {
                let ent = state.entitlements.get(eid).cloned();
                let (prepaid, over_cost) = match ent {
                    Some(e) => {
                        let extra =
                            if input.actual_files > e.max_files || input.actual_loc > e.max_loc {
                                final_quote
                                    .total_micro_usd
                                    .saturating_sub(e.prepaid_micro_usd)
                            } else {
                                0
                            };
                        (e.prepaid_micro_usd, extra)
                    }
                    None => (0, final_quote.total_micro_usd),
                };
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let debited = over_cost.min(t.credits_micro_usd);
                t.credits_micro_usd = t.credits_micro_usd.saturating_sub(debited);
                overage_unpaid = over_cost.saturating_sub(debited);
                t.outstanding_overage_micro_usd = t
                    .outstanding_overage_micro_usd
                    .saturating_add(overage_unpaid);
                t.total_spent_micro_usd = t
                    .total_spent_micro_usd
                    .saturating_add(prepaid.saturating_add(debited));
                t.total_scans_completed = t.total_scans_completed.saturating_add(1);
                billed_micro_usd = prepaid.saturating_add(over_cost);
                balance_after = t.credits_micro_usd;
                ledger_event = "scan_entitlement";
                ledger_delta = -checked_i64(debited)?;
                ledger_desc = format!(
                    "Direct-checkout {} scan ({} files, {} LOC, overage={})",
                    permit_snapshot.operation.as_str(),
                    input.actual_files,
                    input.actual_loc,
                    format_micro_usd(over_cost)
                );
            } else if permit_snapshot.used_included_scan {
                let over_cost = if permit_plan.included_scan_allowed(
                    permit_snapshot.operation,
                    input.actual_files,
                    input.actual_loc,
                ) {
                    0
                } else {
                    final_quote.total_micro_usd
                };
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                if permit_snapshot.plan.is_none()
                    && permit_snapshot.reserved_micro_usd == 0
                    && t.included_scans_reserved > 0
                {
                    t.included_scans_reserved = t.included_scans_reserved.saturating_sub(1);
                }
                let debited = over_cost.min(t.credits_micro_usd);
                t.credits_micro_usd = t.credits_micro_usd.saturating_sub(debited);
                overage_unpaid = over_cost.saturating_sub(debited);
                t.outstanding_overage_micro_usd = t
                    .outstanding_overage_micro_usd
                    .saturating_add(overage_unpaid);
                t.total_spent_micro_usd = t.total_spent_micro_usd.saturating_add(debited);
                t.total_scans_completed = t.total_scans_completed.saturating_add(1);
                billed_micro_usd = over_cost;
                balance_after = t.credits_micro_usd;
                ledger_event = "scan_included";
                ledger_delta = -checked_i64(debited)?;
                ledger_desc = if over_cost > 0 {
                    format!(
                        "Included {} scan exceeded cap; overage {}",
                        permit_snapshot.operation.as_str(),
                        format_micro_usd(over_cost)
                    )
                } else {
                    format!(
                        "Included {} scan ({} files, {} LOC, {} findings)",
                        permit_snapshot.operation.as_str(),
                        input.actual_files,
                        input.actual_loc,
                        input.findings_count
                    )
                };
            } else {
                // Reconcile against actual scan size — charge overages instead of silently capping!
                let escrowed = permit_snapshot.escrowed_micro_usd;
                let final_amt = final_quote.total_micro_usd;
                let t = state
                    .tenants
                    .get_mut(tenant_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                if final_amt <= escrowed {
                    let excess = escrowed.saturating_sub(final_amt);
                    t.credits_micro_usd = t.credits_micro_usd.saturating_add(excess);
                    t.total_spent_micro_usd = t.total_spent_micro_usd.saturating_add(final_amt);
                    ledger_delta = checked_i64(excess)?;
                    ledger_desc = format!(
                        "Settled {} scan billed {} (refunded unused escrow {})",
                        permit_snapshot.operation.as_str(),
                        format_micro_usd(final_amt),
                        format_micro_usd(excess)
                    );
                } else {
                    let overage = final_amt.saturating_sub(escrowed);
                    let debited = overage.min(t.credits_micro_usd);
                    t.credits_micro_usd = t.credits_micro_usd.saturating_sub(debited);
                    overage_unpaid = overage.saturating_sub(debited);
                    t.outstanding_overage_micro_usd = t
                        .outstanding_overage_micro_usd
                        .saturating_add(overage_unpaid);
                    t.total_spent_micro_usd = t
                        .total_spent_micro_usd
                        .saturating_add(escrowed.saturating_add(debited));
                    ledger_delta = -checked_i64(debited)?;
                    ledger_desc = format!(
                        "Settled {} scan billed {} (overage {}, unpaid {})",
                        permit_snapshot.operation.as_str(),
                        format_micro_usd(final_amt),
                        format_micro_usd(overage),
                        format_micro_usd(overage_unpaid)
                    );
                }
                billed_micro_usd = final_amt;
                t.total_scans_completed = t.total_scans_completed.saturating_add(1);
                balance_after = t.credits_micro_usd;
                ledger_event = "scan_settle";
            }

            if overage_unpaid > 0 {
                ledger_desc.push_str(" [OVERAGE_UNPAID]");
                Self::push_alert_locked(
                    state,
                    "high",
                    "billing_overage",
                    Some(tenant_id),
                    Some(&permit_snapshot.license_id),
                    Some(&permit_snapshot.device_fingerprint),
                    Some(&permit_snapshot.binary_sha256),
                    audit,
                    format!(
                        "Scan exceeded prepaid escrow; unpaid overage {}",
                        format_micro_usd(overage_unpaid)
                    ),
                )?;
            }

            let receipt_id = gen_id("rcp", 12)?;
            let report_id = gen_id("rpt", 10)?;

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
                key_id: None,
                server_sig_hex: String::new(),
            };
            let (kid, sig_hex) = self.sign_with_active(&receipt_signing_bytes(&receipt))?;
            receipt.key_id = Some(kid);
            receipt.server_sig_hex = sig_hex;

            if let Some(p) = state.permits.get_mut(&input.permit_id) {
                p.consumed = true;
                p.consumed_at = Some(now);
                p.escrowed_micro_usd = 0;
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
                report_format: report_fmt,
                report_excerpt: truncate_utf8(&input.report_excerpt, MAX_REPORT_EXCERPT_BYTES),
                watermark_id: permit_snapshot.watermark_id.clone(),
                billed_micro_usd,
                created_at: now,
            };
            state.reports.insert(report_id, archived);
            state.receipts.insert(receipt_id.clone(), receipt.clone());

            Self::append_ledger_locked(
                state,
                ledger_event,
                tenant_id,
                Some(&permit_snapshot.license_id),
                Some(&permit_snapshot.permit_id),
                Some(&receipt_id),
                Some(permit_snapshot.operation.as_str()),
                ledger_delta,
                balance_after,
                audit,
                ledger_desc,
            )?;
            state.metrics.scan_completions_total =
                state.metrics.scan_completions_total.saturating_add(1);
            state.metrics.credits_billed_micro_usd_total = state
                .metrics
                .credits_billed_micro_usd_total
                .saturating_add(billed_micro_usd);
            Ok(Some(receipt))
        })?;

        if let Some(err) = early_err {
            return Err(err);
        }
        out.ok_or_else(|| StoreError::new(500, "internal_error", "receipt generation failed"))
    }

    // ---- Payments, Entitlements, Refunds, Disputes, Auto-Recharge ----

    pub fn record_payment(
        &self,
        payment: PaymentRecord,
        audit: &AuditContext,
    ) -> Result<PaymentRecord, StoreError> {
        let should_settle = payment.status == PaymentStatus::Settled;
        let ret = payment.clone();
        self.mutate_and_persist(|state| {
            if !state.tenants.contains_key(&payment.tenant_id) {
                return Err(StoreError::new(404, "not_found", "tenant not found"));
            }
            let pid = payment.payment_id.clone();
            let tid = payment.tenant_id.clone();
            state.payments.insert(pid.clone(), payment);
            if should_settle {
                Self::settle_payment_locked(state, &pid, audit)?;
                if let Some(p) = state.payments.get(&pid) {
                    return Ok(p.clone());
                }
            } else {
                let bal = state
                    .tenants
                    .get(&tid)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0);
                Self::append_ledger_locked(
                    state,
                    "payment_pending",
                    &tid,
                    None,
                    None,
                    None,
                    None,
                    0,
                    bal,
                    audit,
                    format!("Created pending payment {pid}"),
                )?;
            }
            Ok(ret)
        })
    }

    fn settle_payment_locked(
        state: &mut LedgerState,
        payment_id: &str,
        audit: &AuditContext,
    ) -> Result<PaymentRecord, StoreError> {
        let now = now_epoch_s();
        let (tid, purpose, total_micro, currency, already_settled) = {
            let p = state
                .payments
                .get_mut(payment_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
            let was_settled = p.status == PaymentStatus::Settled && p.invoice_number.is_some();
            if p.status == PaymentStatus::Pending {
                p.transition(PaymentStatus::Settled, now, None)
                    .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
            }
            (
                p.tenant_id.clone(),
                p.purpose.clone(),
                p.total_micro,
                p.currency,
                was_settled,
            )
        };
        if already_settled {
            return state
                .payments
                .get(payment_id)
                .cloned()
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"));
        }

        state.invoice_counter = state.invoice_counter.saturating_add(1);
        let inv_num = format_sequential_invoice_number(epoch_year_utc(now), state.invoice_counter);
        let mut entitlement_id: Option<String> = None;

        match purpose {
            crate::enterprise::payments::PaymentPurpose::WalletTopUp { credit_micro_usd }
            | crate::enterprise::payments::PaymentPurpose::AutoRecharge { credit_micro_usd } => {
                let signed = checked_i64(credit_micro_usd)?;
                let (bal, settled_ov) = {
                    let t = state
                        .tenants
                        .get_mut(&tid)
                        .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                    let next_bal = t
                        .credits_micro_usd
                        .checked_add(credit_micro_usd)
                        .ok_or_else(|| {
                            StoreError::new(400, "overflow", "credit balance overflow")
                        })?;
                    let _ = checked_i64(next_bal)?;
                    t.credits_micro_usd = next_bal;
                    let settled_ov = t.outstanding_overage_micro_usd.min(t.credits_micro_usd);
                    t.credits_micro_usd = t.credits_micro_usd.saturating_sub(settled_ov);
                    t.outstanding_overage_micro_usd =
                        t.outstanding_overage_micro_usd.saturating_sub(settled_ov);
                    t.total_spent_micro_usd = t.total_spent_micro_usd.saturating_add(settled_ov);
                    if matches!(
                        state.payments.get(payment_id).map(|x| &x.purpose),
                        Some(crate::enterprise::payments::PaymentPurpose::AutoRecharge { .. })
                    ) {
                        t.auto_recharge.monthly_charged_micro_usd = t
                            .auto_recharge
                            .monthly_charged_micro_usd
                            .saturating_add(credit_micro_usd);
                    }
                    (t.credits_micro_usd, settled_ov)
                };
                Self::append_ledger_locked(
                    state,
                    "credit_grant",
                    &tid,
                    None,
                    None,
                    None,
                    None,
                    signed,
                    bal.saturating_add(settled_ov),
                    audit,
                    format!("Settled payment {payment_id} ({inv_num}, {currency})"),
                )?;
                if settled_ov > 0 {
                    Self::append_ledger_locked(
                        state,
                        "overage_settled",
                        &tid,
                        None,
                        None,
                        None,
                        None,
                        -checked_i64(settled_ov)?,
                        bal,
                        audit,
                        format!("Settled overage {}", format_micro_usd(settled_ov)),
                    )?;
                }
            }
            crate::enterprise::payments::PaymentPurpose::DirectScanCheckout {
                operation,
                max_files,
                max_loc,
                category_count,
                quote_micro_usd,
            } => {
                let eid = gen_id("ent", 10)?;
                let ent = ScanEntitlement {
                    entitlement_id: eid.clone(),
                    payment_id: payment_id.to_string(),
                    tenant_id: tid.clone(),
                    operation,
                    max_files,
                    max_loc,
                    max_categories: category_count.max(1),
                    prepaid_micro_usd: quote_micro_usd,
                    issued_at: now,
                    expires_at: now.saturating_add(ENTITLEMENT_TTL_S),
                    used: false,
                    permit_id: None,
                };
                state.entitlements.insert(eid.clone(), ent);
                entitlement_id = Some(eid.clone());
                let bal = state
                    .tenants
                    .get(&tid)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0);
                Self::append_ledger_locked(
                    state,
                    "direct_scan_settled",
                    &tid,
                    None,
                    None,
                    None,
                    Some(operation.as_str()),
                    0,
                    bal,
                    audit,
                    format!(
                        "Settled direct checkout {payment_id} ({inv_num}, total={}) -> entitlement {eid}",
                        format_micro_currency(total_micro, currency)
                    ),
                )?;
            }
            crate::enterprise::payments::PaymentPurpose::SubscriptionRenewal { plan, .. } => {
                let bal = {
                    let t = state
                        .tenants
                        .get_mut(&tid)
                        .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                    t.plan = plan;
                    t.included_scans_remaining = plan.included_scans();
                    t.billing_period_start = now;
                    t.credits_micro_usd
                };
                Self::append_ledger_locked(
                    state,
                    "subscription_renewal",
                    &tid,
                    None,
                    None,
                    None,
                    None,
                    0,
                    bal,
                    audit,
                    format!("Paid subscription renewal {} ({inv_num})", plan.as_str()),
                )?;
            }
        }

        state.metrics.payments_settled_total =
            state.metrics.payments_settled_total.saturating_add(1);
        let (updated, tenant_snap, tax_micro) = {
            let p = state
                .payments
                .get_mut(payment_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
            p.invoice_number = Some(inv_num.clone());
            if let Some(eid) = entitlement_id {
                p.entitlement_id = Some(eid);
            }
            let tax_m = p.tax.tax_micro;
            let p_clone = p.clone();
            let t_snap = state.tenants.get(&tid).cloned();
            (p_clone, t_snap, tax_m)
        };
        if let Some(t) = tenant_snap {
            let desc = match &updated.purpose {
                crate::enterprise::payments::PaymentPurpose::WalletTopUp { credit_micro_usd } => {
                    format!(
                        "Wallet credit top-up ({})",
                        format_micro_usd(*credit_micro_usd)
                    )
                }
                crate::enterprise::payments::PaymentPurpose::AutoRecharge { credit_micro_usd } => {
                    format!("Auto-recharge ({})", format_micro_usd(*credit_micro_usd))
                }
                crate::enterprise::payments::PaymentPurpose::DirectScanCheckout {
                    operation,
                    max_files,
                    max_loc,
                    ..
                } => format!(
                    "Direct scan checkout: {} (up to {} files / {} LOC)",
                    operation.as_str(),
                    max_files,
                    max_loc
                ),
                crate::enterprise::payments::PaymentPurpose::SubscriptionRenewal {
                    plan, ..
                } => {
                    format!("Subscription renewal: {}", plan.as_str())
                }
            };
            let inv = TenantInvoice {
                invoice_id: inv_num.clone(),
                tenant_id: t.tenant_id,
                tenant_name: t.name,
                plan: t.plan,
                generated_at: now,
                currency: currency.code().to_string(),
                monthly_base_micro_usd: t.plan.monthly_base_micro_usd(),
                monthly_base_display: format_micro_usd(t.plan.monthly_base_micro_usd()),
                tax_micro_usd: tax_micro,
                total_credits_granted_micro_usd: match updated.purpose {
                    crate::enterprise::payments::PaymentPurpose::WalletTopUp {
                        credit_micro_usd,
                    }
                    | crate::enterprise::payments::PaymentPurpose::AutoRecharge {
                        credit_micro_usd,
                    } => credit_micro_usd,
                    _ => 0,
                },
                total_credits_granted_display: format_micro_usd(match updated.purpose {
                    crate::enterprise::payments::PaymentPurpose::WalletTopUp {
                        credit_micro_usd,
                    }
                    | crate::enterprise::payments::PaymentPurpose::AutoRecharge {
                        credit_micro_usd,
                    } => credit_micro_usd,
                    _ => 0,
                }),
                total_scan_charges_micro_usd: match updated.purpose {
                    crate::enterprise::payments::PaymentPurpose::DirectScanCheckout {
                        quote_micro_usd,
                        ..
                    } => quote_micro_usd,
                    _ => 0,
                },
                total_scan_charges_display: format_micro_usd(match updated.purpose {
                    crate::enterprise::payments::PaymentPurpose::DirectScanCheckout {
                        quote_micro_usd,
                        ..
                    } => quote_micro_usd,
                    _ => 0,
                }),
                outstanding_overage_micro_usd: t.outstanding_overage_micro_usd,
                included_scans_used: 0,
                metered_scans_completed: 0,
                current_balance_micro_usd: t.credits_micro_usd,
                current_balance_display: format_micro_usd(t.credits_micro_usd),
                ledger_integrity_ok: verify_ledger_entries(&state.ledger).0,
                line_items: vec![InvoiceLineItem {
                    timestamp: now,
                    event_type: "payment_settled".to_string(),
                    description: desc,
                    operation: match &updated.purpose {
                        crate::enterprise::payments::PaymentPurpose::DirectScanCheckout {
                            operation,
                            ..
                        } => Some(operation.as_str().to_string()),
                        _ => None,
                    },
                    amount_micro_usd: checked_i64(total_micro)?,
                    amount_display: format_micro_currency(total_micro, currency),
                    receipt_id: None,
                }],
            };
            state.invoices.insert(inv_num, inv);
        }
        Ok(updated)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_stripe_webhook_event(
        &self,
        event_id: &str,
        event_type: &str,
        livemode: bool,
        expected_livemode: bool,
        external_id: Option<&str>,
        payment_id_meta: Option<&str>,
        failure_reason: Option<&str>,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        if livemode != expected_livemode {
            return Err(StoreError::new(
                400,
                "payment_mode_mismatch",
                "webhook livemode does not match configured payment mode",
            ));
        }
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            if let Some(prev) = state.webhook_events.get(event_id) {
                return Ok(json!({
                    "deduplicated": true,
                    "event_id": event_id,
                    "previous_outcome": prev.outcome,
                }));
            }

            let target_pid = payment_id_meta
                .and_then(|id| state.payments.get(id).map(|p| p.payment_id.clone()))
                .or_else(|| {
                    external_id.and_then(|ext| {
                        state
                            .payments
                            .values()
                            .find(|p| p.external_id == ext)
                            .map(|p| p.payment_id.clone())
                    })
                });

            let outcome = match (event_type, target_pid) {
                ("checkout.session.completed" | "payment_intent.succeeded", Some(pid)) => {
                    let p = Self::settle_payment_locked(state, &pid, audit)?;
                    format!(
                        "settled:{}:ent={}",
                        p.payment_id,
                        p.entitlement_id.unwrap_or_default()
                    )
                }
                ("payment_intent.payment_failed", Some(pid)) => {
                    if let Some(p) = state.payments.get_mut(&pid) {
                        p.transition(PaymentStatus::Failed, now, failure_reason)
                            .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
                    }
                    format!("failed:{pid}")
                }
                ("checkout.session.expired", Some(pid)) => {
                    if let Some(p) = state.payments.get_mut(&pid) {
                        p.transition(PaymentStatus::Expired, now, failure_reason)
                            .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
                    }
                    format!("expired:{pid}")
                }
                ("charge.dispute.created", Some(pid)) => {
                    Self::mark_payment_disputed_locked(state, &pid, failure_reason, audit)?;
                    format!("disputed:{pid}")
                }
                ("charge.dispute.closed", Some(pid)) => {
                    let won = failure_reason
                        .map(|r| r.eq_ignore_ascii_case("won"))
                        .unwrap_or(false);
                    Self::resolve_dispute_locked(state, &pid, won, audit)?;
                    format!("dispute_resolved:{pid}:won={won}")
                }
                _ => format!("ignored:{event_type}"),
            };

            Self::prune_webhook_events_locked(state);
            state.webhook_events.insert(
                event_id.to_string(),
                WebhookEventRecord {
                    event_id: event_id.to_string(),
                    provider: "stripe".to_string(),
                    event_type: event_type.to_string(),
                    livemode,
                    processed_at: now,
                    outcome: outcome.clone(),
                },
            );
            Ok(json!({
                "deduplicated": false,
                "event_id": event_id,
                "outcome": outcome,
            }))
        })
    }

    /// Atomically reserves an in-flight refund amount BEFORE calling the external payment provider,
    /// eliminating concurrent double-refund TOCTOU races and enforcing self-service refund policy.
    pub fn reserve_refund(
        &self,
        payment_id: &str,
        amount_micro_opt: Option<u64>,
        expected_tenant_id: Option<&str>,
        is_self_service: bool,
    ) -> Result<(PaymentRecord, u64), StoreError> {
        self.mutate_and_persist(|state| {
            let (tid, remaining, has_pending, ent_id, purpose, status, payment) = {
                let p = state
                    .payments
                    .get(payment_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
                if let Some(et) = expected_tenant_id {
                    if p.tenant_id != et {
                        return Err(StoreError::new(404, "not_found", "payment not found"));
                    }
                }
                let rem = p
                    .total_micro
                    .saturating_sub(p.refunded_micro)
                    .saturating_sub(p.pending_refund_micro);
                (
                    p.tenant_id.clone(),
                    rem,
                    p.pending_refund_micro > 0,
                    p.entitlement_id.clone(),
                    p.purpose.clone(),
                    p.status,
                    p.clone(),
                )
            };
            if !matches!(
                status,
                PaymentStatus::Settled
                    | PaymentStatus::PartiallyRefunded
                    | PaymentStatus::ChargebackWon
            ) {
                return Err(StoreError::new(
                    409,
                    "invalid_transition",
                    format!("payment status {} is not refundable", status.as_str()),
                ));
            }
            let amount = amount_micro_opt.unwrap_or(remaining);
            if amount == 0 {
                return Err(StoreError::new(
                    if has_pending { 409 } else { 400 },
                    if has_pending {
                        "refund_in_progress"
                    } else {
                        "invalid_request"
                    },
                    "no refundable balance available",
                ));
            }
            if amount > remaining {
                return Err(StoreError::new(
                    if has_pending { 409 } else { 400 },
                    if has_pending {
                        "refund_in_progress"
                    } else {
                        "refund_exceeds_payment"
                    },
                    "refund amount exceeds remaining refundable amount",
                ));
            }
            if matches!(
                purpose,
                crate::enterprise::payments::PaymentPurpose::DirectScanCheckout { .. }
            ) {
                if let Some(ref eid) = ent_id {
                    if state.entitlements.get(eid).is_some_and(|e| e.used) {
                        return Err(StoreError::new(
                            409,
                            "entitlement_already_used",
                            "direct-checkout scan entitlement has already been used and cannot be refunded",
                        ));
                    }
                }
            }
            if is_self_service
                && matches!(
                    purpose,
                    crate::enterprise::payments::PaymentPurpose::WalletTopUp { .. }
                        | crate::enterprise::payments::PaymentPurpose::AutoRecharge { .. }
                )
            {
                let bal = state
                    .tenants
                    .get(&tid)
                    .map(|t| t.credits_micro_usd)
                    .unwrap_or(0);
                if bal < payment.refund_value_micro_usd(amount) {
                    return Err(StoreError::new(
                        409,
                        "credits_already_spent",
                        "self-service refund exceeds unspent wallet credit balance; contact support",
                    ));
                }
            }
            let p = state
                .payments
                .get_mut(payment_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
            p.pending_refund_micro = p.pending_refund_micro.saturating_add(amount);
            Ok((p.clone(), amount))
        })
    }

    pub fn release_refund_reservation(
        &self,
        payment_id: &str,
        amount_micro: u64,
    ) -> Result<(), StoreError> {
        self.mutate_and_persist(|state| {
            if let Some(p) = state.payments.get_mut(payment_id) {
                p.pending_refund_micro = p.pending_refund_micro.saturating_sub(amount_micro);
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_refund(
        &self,
        payment_id: &str,
        amount_micro: u64,
        gateway_minor_units: u64,
        external_refund_id: &str,
        reason: &str,
        expected_tenant_id: Option<&str>,
        audit: &AuditContext,
    ) -> Result<(RefundRecord, CreditNote), StoreError> {
        self.record_refund_with_reservation(
            payment_id,
            amount_micro,
            gateway_minor_units,
            external_refund_id,
            reason,
            expected_tenant_id,
            false,
            false,
            audit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_refund_with_reservation(
        &self,
        payment_id: &str,
        amount_micro: u64,
        gateway_minor_units: u64,
        external_refund_id: &str,
        reason: &str,
        expected_tenant_id: Option<&str>,
        consume_reservation: bool,
        is_self_service: bool,
        audit: &AuditContext,
    ) -> Result<(RefundRecord, CreditNote), StoreError> {
        if amount_micro == 0 {
            return Err(StoreError::new(
                400,
                "invalid_request",
                "refund amount must be > 0",
            ));
        }
        validate_text_len("reason", reason, MAX_REASON_BYTES)?;
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let (tid, inv_num, currency, purpose, value_micro_usd) = {
                let p = state
                    .payments
                    .get_mut(payment_id)
                    .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
                if let Some(et) = expected_tenant_id {
                    if p.tenant_id != et {
                        return Err(StoreError::new(404, "not_found", "payment not found"));
                    }
                }
                // Must be computed before refunded_micro is advanced below.
                let value_micro_usd = p.refund_value_micro_usd(amount_micro);
                let already_reserved = if consume_reservation { amount_micro } else { 0 };
                let avail_remaining = p
                    .total_micro
                    .saturating_sub(p.refunded_micro)
                    .saturating_sub(p.pending_refund_micro.saturating_sub(already_reserved));
                if amount_micro > avail_remaining {
                    return Err(StoreError::new(
                        400,
                        "refund_exceeds_payment",
                        "refund amount exceeds remaining refundable amount",
                    ));
                }
                if matches!(
                    p.purpose,
                    crate::enterprise::payments::PaymentPurpose::DirectScanCheckout { .. }
                ) {
                    if let Some(ref eid) = p.entitlement_id {
                        if state.entitlements.get(eid).is_some_and(|e| e.used) {
                            return Err(StoreError::new(
                                409,
                                "entitlement_already_used",
                                "direct-checkout scan entitlement has already been used",
                            ));
                        }
                    }
                }
                if is_self_service
                    && matches!(
                        p.purpose,
                        crate::enterprise::payments::PaymentPurpose::WalletTopUp { .. }
                            | crate::enterprise::payments::PaymentPurpose::AutoRecharge { .. }
                    )
                {
                    let bal = state
                        .tenants
                        .get(&p.tenant_id)
                        .map(|t| t.credits_micro_usd)
                        .unwrap_or(0);
                    if bal < value_micro_usd {
                        return Err(StoreError::new(
                            409,
                            "credits_already_spent",
                            "self-service refund exceeds unspent wallet credit balance",
                        ));
                    }
                }
                let total_after = p.refunded_micro.saturating_add(amount_micro);
                let next_status = if total_after >= p.total_micro {
                    PaymentStatus::Refunded
                } else {
                    PaymentStatus::PartiallyRefunded
                };
                p.transition(next_status, now, Some(reason))
                    .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
                p.refunded_micro = total_after;
                if consume_reservation {
                    p.pending_refund_micro = p.pending_refund_micro.saturating_sub(amount_micro);
                }
                // Invalidate direct-checkout entitlement on BOTH full and partial refund!
                if matches!(
                    next_status,
                    PaymentStatus::Refunded | PaymentStatus::PartiallyRefunded
                ) {
                    if let Some(ref eid) = p.entitlement_id {
                        if let Some(ent) = state.entitlements.get_mut(eid) {
                            ent.used = true;
                        }
                    }
                }
                (
                    p.tenant_id.clone(),
                    p.invoice_number.clone(),
                    p.currency,
                    p.purpose.clone(),
                    value_micro_usd,
                )
            };

            state.credit_note_counter = state.credit_note_counter.saturating_add(1);
            let cn_num = format_credit_note_number(epoch_year_utc(now), state.credit_note_counter);
            let refund_id = gen_id("ref", 8)?;
            let refund = RefundRecord {
                refund_id: refund_id.clone(),
                payment_id: payment_id.to_string(),
                tenant_id: tid.clone(),
                external_refund_id: external_refund_id.to_string(),
                amount_micro,
                gateway_minor_units,
                currency,
                reason: reason.to_string(),
                credit_note_number: cn_num.clone(),
                created_at: now,
            };
            let cn = CreditNote {
                credit_note_number: cn_num.clone(),
                tenant_id: tid.clone(),
                payment_id: Some(payment_id.to_string()),
                invoice_number: inv_num,
                currency,
                amount_micro,
                reason: reason.to_string(),
                issued_at: now,
            };
            state.refunds.insert(refund_id, refund.clone());
            state.credit_notes.insert(cn_num.clone(), cn.clone());

            let (bal, shortfall) = {
                let t = state
                    .tenants
                    .get_mut(&tid)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let mut shortfall = 0u64;
                if matches!(
                    purpose,
                    crate::enterprise::payments::PaymentPurpose::WalletTopUp { .. }
                        | crate::enterprise::payments::PaymentPurpose::AutoRecharge { .. }
                ) {
                    let clawback = value_micro_usd.min(t.credits_micro_usd);
                    t.credits_micro_usd = t.credits_micro_usd.saturating_sub(clawback);
                    shortfall = value_micro_usd.saturating_sub(clawback);
                    if shortfall > 0 {
                        t.outstanding_overage_micro_usd =
                            t.outstanding_overage_micro_usd.saturating_add(shortfall);
                    }
                }
                (t.credits_micro_usd, shortfall)
            };
            state.metrics.payments_refunded_micro_usd_total = state
                .metrics
                .payments_refunded_micro_usd_total
                .saturating_add(value_micro_usd);
            let claw_note = if shortfall > 0 {
                format!(
                    " (unrecovered shortfall {} added to outstanding overage)",
                    format_micro_usd(shortfall)
                )
            } else {
                String::new()
            };
            Self::append_ledger_locked(
                state,
                "payment_refunded",
                &tid,
                None,
                None,
                None,
                None,
                -checked_i64(value_micro_usd.saturating_sub(shortfall))?,
                bal,
                audit,
                format!("Refunded payment {payment_id} ({cn_num}): {reason}{claw_note}"),
            )?;
            Ok((refund, cn))
        })
    }

    fn mark_payment_disputed_locked(
        state: &mut LedgerState,
        payment_id: &str,
        reason: Option<&str>,
        audit: &AuditContext,
    ) -> Result<(), StoreError> {
        let now = now_epoch_s();
        let tid = {
            let p = state
                .payments
                .get_mut(payment_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
            p.transition(PaymentStatus::Disputed, now, reason)
                .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
            p.tenant_id.clone()
        };
        state.metrics.payments_disputed_total =
            state.metrics.payments_disputed_total.saturating_add(1);
        let bal = state
            .tenants
            .get(&tid)
            .map(|t| t.credits_micro_usd)
            .unwrap_or(0);
        Self::append_ledger_locked(
            state,
            "payment_disputed",
            &tid,
            None,
            None,
            None,
            None,
            0,
            bal,
            audit,
            format!(
                "Payment {payment_id} disputed: {}",
                reason.unwrap_or("dispute")
            ),
        )?;
        Self::push_alert_locked(
            state,
            "high",
            "payment_disputed",
            Some(&tid),
            None,
            None,
            None,
            audit,
            format!("Payment dispute opened for {payment_id}"),
        )
    }

    fn resolve_dispute_locked(
        state: &mut LedgerState,
        payment_id: &str,
        won: bool,
        audit: &AuditContext,
    ) -> Result<(), StoreError> {
        let now = now_epoch_s();
        let (tid, total_micro, value_micro_usd, inv_num, currency) = {
            let p = state
                .payments
                .get_mut(payment_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
            let next = if won {
                PaymentStatus::ChargebackWon
            } else {
                PaymentStatus::ChargebackLost
            };
            p.transition(next, now, Some(if won { "won" } else { "lost" }))
                .map_err(|e| StoreError::new(409, "invalid_transition", e))?;
            let remaining = p.total_micro.saturating_sub(p.refunded_micro);
            (
                p.tenant_id.clone(),
                remaining,
                p.refund_value_micro_usd(remaining),
                p.invoice_number.clone(),
                p.currency,
            )
        };
        if !won {
            // Clawback credits & suspend tenant on lost chargeback!
            let (bal, clawed) = {
                let t = state
                    .tenants
                    .get_mut(&tid)
                    .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
                let clawed = value_micro_usd.min(t.credits_micro_usd);
                t.credits_micro_usd = t.credits_micro_usd.saturating_sub(clawed);
                let unpaid = value_micro_usd.saturating_sub(clawed);
                t.outstanding_overage_micro_usd =
                    t.outstanding_overage_micro_usd.saturating_add(unpaid);
                t.active = false;
                t.suspended_reason = Some(format!("chargeback lost on payment {payment_id}"));
                (t.credits_micro_usd, clawed)
            };
            state.credit_note_counter = state.credit_note_counter.saturating_add(1);
            let cn_num = format_credit_note_number(epoch_year_utc(now), state.credit_note_counter);
            state.credit_notes.insert(
                cn_num.clone(),
                CreditNote {
                    credit_note_number: cn_num,
                    tenant_id: tid.clone(),
                    payment_id: Some(payment_id.to_string()),
                    invoice_number: inv_num,
                    currency,
                    amount_micro: total_micro,
                    reason: "chargeback lost".to_string(),
                    issued_at: now,
                },
            );
            Self::append_ledger_locked(
                state,
                "chargeback_lost",
                &tid,
                None,
                None,
                None,
                None,
                -checked_i64(clawed)?,
                bal,
                audit,
                format!("Chargeback lost on {payment_id}; tenant suspended"),
            )?;
        } else {
            let bal = state
                .tenants
                .get(&tid)
                .map(|t| t.credits_micro_usd)
                .unwrap_or(0);
            Self::append_ledger_locked(
                state,
                "chargeback_won",
                &tid,
                None,
                None,
                None,
                None,
                0,
                bal,
                audit,
                format!("Chargeback won on {payment_id}"),
            )?;
        }
        Ok(())
    }

    pub fn record_dispute(
        &self,
        payment_id: &str,
        reason: Option<&str>,
        resolve_won: Option<bool>,
        audit: &AuditContext,
    ) -> Result<PaymentRecord, StoreError> {
        self.mutate_and_persist(|state| {
            match resolve_won {
                None => Self::mark_payment_disputed_locked(state, payment_id, reason, audit)?,
                Some(won) => Self::resolve_dispute_locked(state, payment_id, won, audit)?,
            }
            state
                .payments
                .get(payment_id)
                .cloned()
                .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))
        })
    }

    pub fn list_payments(
        &self,
        tenant_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<(usize, Vec<PaymentRecord>), StoreError> {
        let state = self.lock_state()?;
        let mut items: Vec<PaymentRecord> = state
            .payments
            .values()
            .filter(|p| p.tenant_id == tenant_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        let total = items.len();
        let page = items
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 200))
            .collect();
        Ok((total, page))
    }

    pub fn get_payment(
        &self,
        payment_id: &str,
        expected_tenant_id: Option<&str>,
    ) -> Result<PaymentRecord, StoreError> {
        let state = self.lock_state()?;
        let p = state
            .payments
            .get(payment_id)
            .cloned()
            .ok_or_else(|| StoreError::new(404, "not_found", "payment not found"))?;
        if let Some(tid) = expected_tenant_id {
            if p.tenant_id != tid {
                return Err(StoreError::new(404, "not_found", "payment not found"));
            }
        }
        Ok(p)
    }

    pub fn list_entitlements(&self, tenant_id: &str) -> Result<Vec<ScanEntitlement>, StoreError> {
        let state = self.lock_state()?;
        Ok(state
            .entitlements
            .values()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect())
    }

    pub fn list_credit_notes(&self, tenant_id: &str) -> Result<Vec<CreditNote>, StoreError> {
        let state = self.lock_state()?;
        Ok(state
            .credit_notes
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect())
    }

    pub fn get_auto_recharge(&self, tenant_id: &str) -> Result<AutoRechargeConfig, StoreError> {
        let state = self.lock_state()?;
        let t = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
        Ok(t.auto_recharge.clone())
    }

    pub fn set_auto_recharge(
        &self,
        tenant_id: &str,
        cfg: AutoRechargeConfig,
    ) -> Result<AutoRechargeConfig, StoreError> {
        cfg.validate()
            .map_err(|e| StoreError::new(400, "invalid_auto_recharge", e))?;
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let t = state
                .tenants
                .get_mut(tenant_id)
                .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
            let mut next = cfg;
            if next.period_start == 0 {
                next.period_start = now;
            }
            next.monthly_charged_micro_usd = t.auto_recharge.monthly_charged_micro_usd;
            t.auto_recharge = next.clone();
            Ok(next)
        })
    }

    pub fn should_auto_recharge(
        &self,
        tenant_id: &str,
    ) -> Result<Option<(u64, String)>, StoreError> {
        let state = self.lock_state()?;
        let t = state
            .tenants
            .get(tenant_id)
            .ok_or_else(|| StoreError::new(404, "not_found", "tenant not found"))?;
        let ar = &t.auto_recharge;
        if !ar.enabled || t.credits_micro_usd >= ar.threshold_micro_usd {
            return Ok(None);
        }
        let next_monthly = ar
            .monthly_charged_micro_usd
            .saturating_add(ar.recharge_amount_micro_usd);
        if next_monthly > ar.max_monthly_micro_usd {
            return Ok(None);
        }
        let Some(pm) = ar.payment_method_id.clone() else {
            return Ok(None);
        };
        Ok(Some((ar.recharge_amount_micro_usd, pm)))
    }

    // ---- Ledger, Alerts, Usage, Invoices, Reports, Backups ----

    pub fn verify_ledger_integrity(&self) -> (bool, usize, Option<String>) {
        let Ok(state) = self.state.lock() else {
            return (false, 0, Some("store mutex poisoned".to_string()));
        };
        verify_ledger_entries(&state.ledger)
    }

    pub fn ledger_snapshot(
        &self,
    ) -> Result<(bool, usize, Option<String>, Vec<LedgerEntry>), StoreError> {
        let state = self.lock_state()?;
        let (ok, count, broken_at) = verify_ledger_entries(&state.ledger);
        Ok((ok, count, broken_at, state.ledger.clone()))
    }

    pub fn list_ledger_paginated(
        &self,
        offset: usize,
        limit: usize,
        tenant_filter: Option<&str>,
    ) -> Result<(bool, usize, Option<String>, Vec<LedgerEntry>), StoreError> {
        let state = self.lock_state()?;
        let (ok, _, broken_at) = verify_ledger_entries(&state.ledger);
        let filtered: Vec<&LedgerEntry> = state
            .ledger
            .iter()
            .filter(|e| tenant_filter.map_or(true, |tid| e.tenant_id == tid))
            .collect();
        let total = filtered.len();
        let page = filtered
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 500))
            .cloned()
            .collect();
        Ok((ok, total, broken_at, page))
    }

    pub fn export_audit_ndjson(
        &self,
        tenant_filter: Option<&str>,
        from_ts: Option<u64>,
        to_ts: Option<u64>,
    ) -> Result<String, StoreError> {
        let state = self.lock_state()?;
        let mut out = String::new();
        for entry in state.ledger.iter().filter(|e| {
            tenant_filter.map_or(true, |t| e.tenant_id == t)
                && from_ts.map_or(true, |f| e.timestamp >= f)
                && to_ts.map_or(true, |t| e.timestamp <= t)
        }) {
            if let Ok(line) = serde_json::to_string(entry) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        Ok(out)
    }

    pub fn list_alerts(&self, limit: Option<usize>) -> Result<Vec<SecurityAlert>, StoreError> {
        let (_, alerts) = self.list_alerts_filtered(0, limit.unwrap_or(500), None, None, None)?;
        Ok(alerts)
    }

    pub fn list_alerts_filtered(
        &self,
        offset: usize,
        limit: usize,
        severity: Option<&str>,
        category: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<(usize, Vec<SecurityAlert>), StoreError> {
        let state = self.lock_state()?;
        let mut combined: Vec<SecurityAlert> = state.alerts.clone();
        if let Ok(vol) = self.volatile.lock() {
            combined.extend(vol.recent_alerts.iter().cloned());
        }
        let filtered: Vec<SecurityAlert> = combined
            .into_iter()
            .filter(|a| {
                severity.map_or(true, |s| a.severity.eq_ignore_ascii_case(s))
                    && category.map_or(true, |c| a.category.eq_ignore_ascii_case(c))
                    && tenant_id.map_or(true, |t| a.tenant_id.as_deref() == Some(t))
            })
            .collect();
        let total = filtered.len();
        let lim = limit.clamp(1, MAX_ALERTS_HISTORY);
        let start = if offset == 0 && total > lim {
            total - lim
        } else {
            offset.min(total)
        };
        let page = filtered.into_iter().skip(start).take(lim).collect();
        Ok((total, page))
    }

    pub fn usage_for_tenant(&self, tenant_id: &str) -> Result<serde_json::Value, StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let _ = Self::release_expired_permits_locked(state, now)?;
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

            Ok(json!({
                "tenant_id": tenant.tenant_id,
                "name": tenant.name,
                "plan": tenant.plan,
                "active": tenant.active,
                "credits_micro_usd": tenant.credits_micro_usd,
                "reserved_micro_usd": tenant.reserved_micro_usd,
                "outstanding_overage_micro_usd": tenant.outstanding_overage_micro_usd,
                "available_micro_usd": available,
                "credits_display": format_micro_usd(tenant.credits_micro_usd),
                "available_display": format_micro_usd(available),
                "included_scans_remaining": tenant.included_scans_remaining,
                "included_scans_reserved": tenant.included_scans_reserved,
                "total_scans_completed": tenant.total_scans_completed,
                "total_spent_micro_usd": tenant.total_spent_micro_usd,
                "total_spent_display": format_micro_usd(tenant.total_spent_micro_usd),
                "currency": tenant.currency,
                "max_seats": tenant.max_seats,
                "active_seats": active_seats,
                "licenses": licenses,
                "seats": seats,
            }))
        })
    }

    pub fn invoice_for_tenant(&self, tenant_id: &str) -> Result<TenantInvoice, StoreError> {
        let now = now_epoch_s();
        self.mutate_and_persist(|state| {
            let _ = Self::release_expired_permits_locked(state, now)?;
            let tenant = state
                .tenants
                .get(tenant_id)
                .cloned()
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
                    "permit_escrow" if entry.amount_micro_usd < 0 => {
                        total_scan_charges = total_scan_charges
                            .saturating_add(entry.amount_micro_usd.unsigned_abs());
                    }
                    "scan_settle" => {
                        metered_scans_completed = metered_scans_completed.saturating_add(1);
                        if entry.amount_micro_usd > 0 {
                            total_scan_charges =
                                total_scan_charges.saturating_sub(entry.amount_micro_usd as u64);
                        } else if entry.amount_micro_usd < 0 {
                            total_scan_charges = total_scan_charges
                                .saturating_add(entry.amount_micro_usd.unsigned_abs());
                        }
                    }
                    "permit_cancel_refund" if entry.amount_micro_usd > 0 => {
                        total_scan_charges =
                            total_scan_charges.saturating_sub(entry.amount_micro_usd as u64);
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
                    amount_display: format_signed_micro_usd(entry.amount_micro_usd),
                    receipt_id: entry.receipt_id.clone(),
                });
            }

            state.invoice_counter = state.invoice_counter.saturating_add(1);
            let invoice_id =
                format_sequential_invoice_number(epoch_year_utc(now), state.invoice_counter);
            let monthly_base = tenant.plan.monthly_base_micro_usd();
            let tax_micro =
                crate::enterprise::pricing::calculate_tax(total_scan_charges, &tenant.tax_config)
                    .map(|b| b.tax_micro)
                    .unwrap_or(0);

            let inv = TenantInvoice {
                invoice_id: invoice_id.clone(),
                tenant_id: tenant.tenant_id,
                tenant_name: tenant.name,
                plan: tenant.plan,
                generated_at: now,
                // Usage is metered in USD whatever currency the tenant pays top-ups in.
                currency: Currency::Usd.code().to_string(),
                monthly_base_micro_usd: monthly_base,
                monthly_base_display: format_micro_usd(monthly_base),
                tax_micro_usd: tax_micro,
                total_credits_granted_micro_usd: total_credits_granted,
                total_credits_granted_display: format_micro_usd(total_credits_granted),
                total_scan_charges_micro_usd: total_scan_charges,
                total_scan_charges_display: format_micro_usd(total_scan_charges),
                outstanding_overage_micro_usd: tenant.outstanding_overage_micro_usd,
                included_scans_used,
                metered_scans_completed,
                current_balance_micro_usd: tenant.credits_micro_usd,
                current_balance_display: format_micro_usd(tenant.credits_micro_usd),
                ledger_integrity_ok: integrity_ok,
                line_items,
            };
            state.invoices.insert(invoice_id, inv.clone());
            Ok(inv)
        })
    }

    pub fn list_invoices(&self, tenant_id: &str) -> Result<Vec<TenantInvoice>, StoreError> {
        let state = self.lock_state()?;
        let mut items: Vec<TenantInvoice> = state
            .invoices
            .values()
            .filter(|i| i.tenant_id == tenant_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.generated_at));
        Ok(items)
    }

    pub fn list_reports_for_tenant(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<ArchivedReport>, StoreError> {
        let state = self.lock_state()?;
        let mut reports: Vec<ArchivedReport> = state
            .reports
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect();
        reports.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(reports)
    }

    pub fn list_reports_paginated(
        &self,
        tenant_id: &str,
        offset: usize,
        limit: usize,
        include_excerpt: bool,
    ) -> Result<(usize, Vec<Value>), StoreError> {
        let state = self.lock_state()?;
        let mut reports: Vec<&ArchivedReport> = state
            .reports
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .collect();
        reports.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        let total = reports.len();
        let page = reports
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 200))
            .map(|r| {
                let mut v = json!({
                    "report_id": r.report_id,
                    "tenant_id": r.tenant_id,
                    "license_id": r.license_id,
                    "permit_id": r.permit_id,
                    "receipt_id": r.receipt_id,
                    "operation": r.operation,
                    "findings_count": r.findings_count,
                    "critical_count": r.critical_count,
                    "high_count": r.high_count,
                    "actual_files": r.actual_files,
                    "actual_loc": r.actual_loc,
                    "duration_ms": r.duration_ms,
                    "report_sha256": r.report_sha256,
                    "report_format": r.report_format,
                    "watermark_id": r.watermark_id,
                    "billed_micro_usd": r.billed_micro_usd,
                    "created_at": r.created_at,
                });
                if include_excerpt {
                    v["report_excerpt"] = Value::String(r.report_excerpt.clone());
                }
                v
            })
            .collect();
        Ok((total, page))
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
        let sig_ok = self.verify_with_keyring(
            &receipt_signing_bytes(receipt),
            &receipt.server_sig_hex,
            receipt.key_id.as_deref(),
        );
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

    /// Creates a consistent, SHA-256-verified backup bundle inside `self.data_dir/backups/<name>.json`.
    pub fn backup_snapshot(
        &self,
        label: Option<&str>,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        let backup_dir = self.data_dir.join("backups");
        ensure_secure_dir(&backup_dir).map_err(|e| StoreError::new(500, "backup_error", e))?;
        let now = now_epoch_s();
        let snap_id = gen_id("bkp", 6)?;
        let safe_label: String = label
            .unwrap_or("snapshot")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let fname = format!("{snap_id}-{safe_label}.json");
        let dest = backup_dir.join(&fname);

        let kr = self
            .keyring
            .lock()
            .map_err(|_| StoreError::new(500, "internal_error", "keyring lock poisoned"))?;
        let key_json = serde_json::to_value(kr.to_file())
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        drop(kr);

        let state = self.lock_state()?;
        let (integrity_ok, ledger_count, broken_at) = verify_ledger_entries(&state.ledger);
        if !integrity_ok {
            return Err(StoreError::new(
                409,
                "ledger_corrupt",
                format!("refusing backup of tampered ledger: {:?}", broken_at),
            ));
        }
        let state_raw = serde_json::to_string(&*state)
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        let key_raw = serde_json::to_string(&key_json)
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        let state_sha = sha256_hex(state_raw.as_bytes());
        let key_sha = sha256_hex(key_raw.as_bytes());
        let bundle = json!({
            "schema_version": STORE_SCHEMA_VERSION,
            "backup_id": snap_id,
            "created_at": now,
            "ledger_entry_count": ledger_count,
            "state_sha256": state_sha,
            "keyring_sha256": key_sha,
            "keyring_raw": key_raw,
            "state_raw": state_raw,
        });
        drop(state);
        let encoded = serde_json::to_vec_pretty(&bundle)
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        write_file_atomic_0600(&dest, &encoded)
            .map_err(|e| StoreError::new(500, "backup_error", e))?;

        self.mutate_and_persist(|s| {
            Self::append_ledger_locked(
                s,
                "backup_created",
                "system",
                None,
                None,
                None,
                None,
                0,
                0,
                audit,
                format!("Created backup snapshot {snap_id} ({ledger_count} ledger entries)"),
            )
        })?;

        Ok(json!({
            "backup_id": snap_id,
            "file_name": fname,
            "state_sha256": state_sha,
            "keyring_sha256": key_sha,
            "ledger_entry_count": ledger_count,
            "created_at": now,
        }))
    }

    /// Verifies (and optionally restores) a backup created by `backup_snapshot` inside `data_dir/backups`.
    pub fn restore_backup(
        &self,
        file_name: &str,
        verify_only: bool,
        audit: &AuditContext,
    ) -> Result<Value, StoreError> {
        if file_name.is_empty()
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains("..")
            || !file_name.ends_with(".json")
        {
            return Err(StoreError::new(
                400,
                "invalid_backup_name",
                "invalid backup file name",
            ));
        }
        let path = self.data_dir.join("backups").join(file_name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| StoreError::new(404, "not_found", format!("backup stat failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::new(
                400,
                "invalid_backup_name",
                "refusing to read symlink backup file",
            ));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| StoreError::new(404, "not_found", format!("backup read failed: {e}")))?;
        let bundle: Value = serde_json::from_str(&raw)
            .map_err(|e| StoreError::new(400, "corrupt_backup", e.to_string()))?;
        let state_raw = bundle
            .get("state_raw")
            .and_then(Value::as_str)
            .ok_or_else(|| StoreError::new(400, "corrupt_backup", "missing state_raw"))?;
        let key_raw = bundle
            .get("keyring_raw")
            .and_then(Value::as_str)
            .ok_or_else(|| StoreError::new(400, "corrupt_backup", "missing keyring_raw"))?;
        let exp_state_sha = bundle
            .get("state_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let exp_key_sha = bundle
            .get("keyring_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !ct_eq(
            sha256_hex(state_raw.as_bytes()).as_bytes(),
            exp_state_sha.as_bytes(),
        ) || !ct_eq(
            sha256_hex(key_raw.as_bytes()).as_bytes(),
            exp_key_sha.as_bytes(),
        ) {
            return Err(StoreError::new(
                400,
                "backup_checksum_mismatch",
                "backup SHA-256 verification failed",
            ));
        }
        let mut parsed_state: LedgerState = serde_json::from_str(state_raw)
            .map_err(|e| StoreError::new(400, "corrupt_backup", e.to_string()))?;
        parsed_state
            .migrate_and_reindex()
            .map_err(|e| StoreError::new(400, "corrupt_backup", e))?;
        let (ok, count, broken_at) = verify_ledger_entries(&parsed_state.ledger);
        if !ok {
            return Err(StoreError::new(
                400,
                "backup_ledger_invalid",
                format!("backup ledger integrity check failed: {:?}", broken_at),
            ));
        }
        if verify_only {
            return Ok(json!({
                "verified": true,
                "restored": false,
                "file_name": file_name,
                "ledger_entry_count": count,
            }));
        }

        let key_file: ServerKeyFile = serde_json::from_str(key_raw)
            .map_err(|e| StoreError::new(400, "corrupt_backup", e.to_string()))?;
        let mut entries = Vec::with_capacity(key_file.keys.len());
        for entry in &key_file.keys {
            let mut seed_vec = hex_decode(&entry.seed_hex)
                .map_err(|e| StoreError::new(400, "corrupt_backup", e.to_string()))?;
            let mut seed: [u8; 32] = seed_vec
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::new(400, "corrupt_backup", "seed must be 32 bytes"))?;
            zeroize_bytes(&mut seed_vec);
            let kp = ed25519_keypair_from_seed(&seed);
            zeroize_bytes(&mut seed);
            entries.push((entry.clone(), kp));
        }
        let encoded_kr = serde_json::to_vec_pretty(&key_file)
            .map_err(|e| StoreError::new(500, "serialize_error", e.to_string()))?;
        Self::append_ledger_locked(
            &mut parsed_state,
            "backup_restored",
            "system",
            None,
            None,
            None,
            None,
            0,
            0,
            audit,
            format!("Restored backup {file_name}"),
        )?;
        write_file_atomic_0600(&self.key_path, &encoded_kr)
            .map_err(|e| StoreError::new(500, "restore_error", e))?;
        self.persist_locked(&parsed_state)
            .map_err(|e| StoreError::new(500, "restore_error", e))?;

        let mut kr = self
            .keyring
            .lock()
            .map_err(|_| StoreError::new(500, "internal_error", "keyring lock poisoned"))?;
        *kr = Keyring {
            active_kid: key_file.active_kid,
            entries,
        };
        drop(kr);
        let mut st = self.lock_state()?;
        *st = parsed_state;
        Ok(json!({
            "verified": true,
            "restored": true,
            "file_name": file_name,
            "ledger_entry_count": count,
        }))
    }

    pub fn prometheus_metrics(&self) -> String {
        let Ok(state) = self.state.lock() else {
            return "anvarea_up 0\n".to_string();
        };
        let (vol_auth, vol_rl) = self
            .volatile
            .lock()
            .map(|v| (v.auth_failures_total, v.rate_limit_hits_total))
            .unwrap_or((0, 0));
        let (integrity_ok, ledger_count, _) = verify_ledger_entries(&state.ledger);
        let revoked_licenses = state.licenses.values().filter(|l| l.revoked).count();
        let active_seats = state.seats.iter().filter(|s| !s.revoked).count();
        let m = &state.metrics;
        format!(
            "# HELP anvarea_up Enterprise server availability.\n\
# TYPE anvarea_up gauge\n\
anvarea_up 1\n\
# HELP anvarea_tenants Registered tenants.\n\
# TYPE anvarea_tenants gauge\n\
anvarea_tenants {}\n\
# HELP anvarea_licenses Issued licenses.\n\
# TYPE anvarea_licenses gauge\n\
anvarea_licenses {}\n\
# HELP anvarea_licenses_revoked Revoked licenses.\n\
# TYPE anvarea_licenses_revoked gauge\n\
anvarea_licenses_revoked {}\n\
# HELP anvarea_active_seats Active bound device seats.\n\
# TYPE anvarea_active_seats gauge\n\
anvarea_active_seats {}\n\
# HELP anvarea_allowlist_entries Approved binary SHA-256 entries.\n\
# TYPE anvarea_allowlist_entries gauge\n\
anvarea_allowlist_entries {}\n\
# HELP anvarea_auth_challenges_total Total attestation challenges issued.\n\
# TYPE anvarea_auth_challenges_total counter\n\
anvarea_auth_challenges_total {}\n\
# HELP anvarea_scan_authorizations_total Total scan permits issued.\n\
# TYPE anvarea_scan_authorizations_total counter\n\
anvarea_scan_authorizations_total {}\n\
# HELP anvarea_scan_completions_total Total completed scans.\n\
# TYPE anvarea_scan_completions_total counter\n\
anvarea_scan_completions_total {}\n\
# HELP anvarea_scan_cancellations_total Total cancelled permits.\n\
# TYPE anvarea_scan_cancellations_total counter\n\
anvarea_scan_cancellations_total {}\n\
# HELP anvarea_permits_forfeited_total Total expired forfeited permits.\n\
# TYPE anvarea_permits_forfeited_total counter\n\
anvarea_permits_forfeited_total {}\n\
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
# HELP anvarea_payments_settled_total Total settled payments.\n\
# TYPE anvarea_payments_settled_total counter\n\
anvarea_payments_settled_total {}\n\
# HELP anvarea_payments_refunded_micro_usd_total Total refunded micro-USD.\n\
# TYPE anvarea_payments_refunded_micro_usd_total counter\n\
anvarea_payments_refunded_micro_usd_total {}\n\
# HELP anvarea_payments_disputed_total Total payment disputes.\n\
# TYPE anvarea_payments_disputed_total counter\n\
anvarea_payments_disputed_total {}\n\
# HELP anvarea_ledger_entries Hash-chained ledger entry count.\n\
# TYPE anvarea_ledger_entries gauge\n\
anvarea_ledger_entries {}\n\
# HELP anvarea_ledger_integrity_ok Ledger hash-chain integrity status (1=ok, 0=tampered).\n\
# TYPE anvarea_ledger_integrity_ok gauge\n\
anvarea_ledger_integrity_ok {}\n\
# HELP anvarea_credits_billed_micro_usd_total Total billed micro-USD across completed/forfeited scans.\n\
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
            m.scan_cancellations_total,
            m.permits_forfeited_total,
            m.insufficient_credits_total,
            m.security_alerts_total,
            m.auth_failures_total.saturating_add(vol_auth),
            m.rate_limit_hits_total.saturating_add(vol_rl),
            m.payments_settled_total,
            m.payments_refunded_micro_usd_total,
            m.payments_disputed_total,
            ledger_count,
            if integrity_ok { 1 } else { 0 },
            m.credits_billed_micro_usd_total,
        )
    }

    pub fn health_summary(&self) -> serde_json::Value {
        let (ok, count, broken_at) = self.verify_ledger_integrity();
        serde_json::json!({
            "ok": ok,
            "service": "anvarea-enterprise",
            "version": env!("CARGO_PKG_VERSION"),
            "active_kid": self.active_kid(),
            "public_key_hex": self.public_key_hex(),
            "ledger_integrity_ok": ok,
            "ledger_entry_count": count,
            "ledger_broken_at": broken_at,
            "timestamp": now_epoch_s(),
        })
    }

    pub fn flush_volatile_now(&self) -> Result<(), StoreError> {
        self.mutate_and_persist(|state| {
            Self::absorb_volatile_if_due(state, &self.volatile, true);
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn state_path_for_test(&self) -> &Path {
        &self.state_path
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
        assert!(store.admin_key_was_generated());
        assert!(store.admin_key().starts_with("adm_"));
        assert!(store.admin_key().len() >= 68);
        assert!(store.verify_admin_key(&store.admin_key()));
        assert!(!store.verify_admin_key("wrong-key"));

        let created = store
            .create_tenant("Acme", PlanTier::Growth, 50_000_000, 2, Some(0), None)
            .unwrap();
        assert!(created.api_key.starts_with("anv_"));

        let state_raw = fs::read_to_string(dir.join(STATE_FILE_NAME)).unwrap();
        assert!(!state_raw.contains(&created.api_key));
        assert!(!state_raw.contains(&store.admin_key()));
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

        drop(store);
        // Reopening with wrong admin key fails instead of overwriting
        assert!(EnterpriseStore::open(&dir, Some("different-admin-key-123".to_string())).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ledger_hash_chain_tamper_detection() {
        let dir = temp_dir("tamper");
        let store =
            EnterpriseStore::open(&dir, Some("super-secret-admin-key".to_string())).unwrap();
        let created = store
            .create_tenant(
                "TamperCorp",
                PlanTier::PayAsYouGo,
                10_000_000,
                1,
                None,
                None,
            )
            .unwrap();
        store
            .add_credits(&created.tenant.tenant_id, 5_000_000, Some("topup"))
            .unwrap();

        let (ok, count, broken) = store.verify_ledger_integrity();
        assert!(ok);
        assert_eq!(count, 3);
        assert!(broken.is_none());

        {
            let mut state = store.state.lock().unwrap();
            state.ledger[1].amount_micro_usd += 1;
        }
        let (ok2, _, broken2) = store.verify_ledger_integrity();
        assert!(!ok2);
        assert!(broken2.unwrap().contains("seq 1"));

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

    #[test]
    fn test_key_rotation_grace_window_and_jwks() {
        let dir = temp_dir("rotate");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        let created = store
            .create_tenant("RotOrg", PlanTier::PayAsYouGo, 1_000_000, 1, None, None)
            .unwrap();
        let old_kid = store.active_kid();
        let rot = store
            .rotate_signing_key(3600, &AuditContext::default())
            .unwrap();
        let new_kid = rot["active_kid"].as_str().unwrap();
        assert_ne!(old_kid, new_kid);
        // Old license still verifies during grace window!
        assert!(store.verify_license_signature_locked(&created.license));
        let jwks = store.jwks_json();
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_transactional_persist_failure_rollback() {
        let dir = temp_dir("rollback");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        let created = store
            .create_tenant("RbOrg", PlanTier::PayAsYouGo, 1_000_000, 1, None, None)
            .unwrap();
        // Replace state_path parent writeability or point state_path to a directory to force rename failure
        fs::remove_file(store.state_path_for_test()).unwrap();
        fs::create_dir_all(store.state_path_for_test()).unwrap();
        let err = store.add_credits(&created.tenant.tenant_id, 5_000_000, Some("should fail"));
        assert!(err.is_err());
        // In-memory balance MUST remain unchanged!
        let bal = store
            .state
            .lock()
            .unwrap()
            .tenants
            .get(&created.tenant.tenant_id)
            .unwrap()
            .credits_micro_usd;
        assert_eq!(bal, 1_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reject_amount_above_i64_max() {
        let dir = temp_dir("i64cap");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        let created = store
            .create_tenant("BigOrg", PlanTier::PayAsYouGo, 0, 1, None, None)
            .unwrap();
        let err = store.add_credits(&created.tenant.tenant_id, (i64::MAX as u64) + 1, None);
        assert!(err.is_err());
        assert_eq!(err.unwrap_err().status, 400);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_abandoned_permit_forfeited_and_overage_billed() {
        let dir = temp_dir("forfeit");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        let created = store
            .create_tenant("PayOrg", PlanTier::PayAsYouGo, 1_000_000, 1, None, None)
            .unwrap();
        let bin = "aa".repeat(32);
        store.add_allowlist(&bin, Some("v1")).unwrap();
        store
            .activate_seat(
                &created.tenant.tenant_id,
                &created.license.license_id,
                "fp1",
                &bin,
                "box",
                true,
            )
            .unwrap();
        let ch = store
            .issue_challenge(
                &created.tenant.tenant_id,
                &created.license.license_id,
                "fp1",
            )
            .unwrap();
        let permit = store
            .authorize_scan(AuthorizeScanInput {
                tenant_id: created.tenant.tenant_id.clone(),
                api_key: created.api_key.clone(),
                license_id: created.license.license_id.clone(),
                device_fingerprint: "fp1".to_string(),
                binary_sha256: bin.clone(),
                nonce: ch.nonce,
                operation: ScanOperation::StandardScan,
                estimated_files: 0,
                estimated_loc: 0,
                category_count: 1,
                telemetry: AntiReTelemetry {
                    integrity_ok: true,
                    ..Default::default()
                },
                require_binary_allowlist: true,
                strict_anti_re: false,
            })
            .unwrap();
        assert_eq!(permit.quoted_micro_usd, 25_000);
        // Complete with huge actuals -> overage charged instead of capped at $0.025!
        let receipt = store
            .complete_scan(
                &created.tenant.tenant_id,
                CompleteScanInput {
                    permit_id: permit.permit_id,
                    findings_count: 1,
                    critical_count: 0,
                    high_count: 0,
                    actual_files: 100,
                    actual_loc: 10_000,
                    duration_ms: 10,
                    report_sha256: "bb".repeat(32),
                    report_format: "markdown".to_string(),
                    report_excerpt: "ok".to_string(),
                },
            )
            .unwrap();
        // 25_000 + 100*1_500 + 10*5_000 = 225_000
        assert_eq!(receipt.billed_micro_usd, 225_000);
        let bal = store
            .state
            .lock()
            .unwrap()
            .tenants
            .get(&created.tenant.tenant_id)
            .unwrap()
            .credits_micro_usd;
        assert_eq!(bal, 775_000);

        // Second permit abandoned past expiry -> forfeited (NO refund!)
        let ch2 = store
            .issue_challenge(
                &created.tenant.tenant_id,
                &created.license.license_id,
                "fp1",
            )
            .unwrap();
        let p2 = store
            .authorize_scan(AuthorizeScanInput {
                tenant_id: created.tenant.tenant_id.clone(),
                api_key: created.api_key.clone(),
                license_id: created.license.license_id.clone(),
                device_fingerprint: "fp1".to_string(),
                binary_sha256: bin,
                nonce: ch2.nonce,
                operation: ScanOperation::StandardScan,
                estimated_files: 0,
                estimated_loc: 0,
                category_count: 1,
                telemetry: AntiReTelemetry {
                    integrity_ok: true,
                    ..Default::default()
                },
                require_binary_allowlist: true,
                strict_anti_re: false,
            })
            .unwrap();
        {
            let mut st = store.state.lock().unwrap();
            st.permits.get_mut(&p2.permit_id).unwrap().expires_at = 0;
        }
        let usage = store.usage_for_tenant(&created.tenant.tenant_id).unwrap();
        assert_eq!(usage["credits_micro_usd"].as_u64().unwrap(), 750_000);
        assert!(store.verify_ledger_integrity().0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_backup_and_restore_roundtrip() {
        let dir = temp_dir("backup");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        store
            .create_tenant("SnapOrg", PlanTier::Starter, 2_000_000, 2, None, None)
            .unwrap();
        let bkp = store
            .backup_snapshot(Some("pre-upgrade"), &AuditContext::default())
            .unwrap();
        let fname = bkp["file_name"].as_str().unwrap();
        let chk = store
            .restore_backup(fname, true, &AuditContext::default())
            .unwrap();
        assert_eq!(chk["verified"], true);
        let restored = store
            .restore_backup(fname, false, &AuditContext::default())
            .unwrap();
        assert_eq!(restored["restored"], true);
        assert!(store.verify_ledger_integrity().0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wave3_refund_policy_toctou_escalation_and_settled_invoice() {
        use crate::enterprise::payments::{PaymentMode, PaymentPurpose};
        use crate::enterprise::pricing::calculate_tax;

        let dir = temp_dir("wave3");
        let store = EnterpriseStore::open(&dir, None).unwrap();
        let created = store
            .create_tenant("SecOrg", PlanTier::PayAsYouGo, 0, 2, None, None)
            .unwrap();
        let tid = &created.tenant.tenant_id;
        let audit = AuditContext::default();

        // 1. Settled wallet top-up immediately creates persisted invoice in list_invoices()
        let tax = calculate_tax(10_000_000, &TaxConfig::default()).unwrap();
        let pay = PaymentRecord {
            payment_id: "pay_w3_wallet".to_string(),
            tenant_id: tid.clone(),
            provider: "mock".to_string(),
            mode: PaymentMode::Test,
            livemode: false,
            external_id: "cs_test_w3_1".to_string(),
            checkout_url: None,
            client_secret: None,
            purpose: PaymentPurpose::WalletTopUp {
                credit_micro_usd: 10_000_000,
            },
            currency: Currency::Usd,
            subtotal_micro: 10_000_000,
            tax,
            total_micro: 10_000_000,
            gateway_minor_units: 1000,
            refunded_micro: 0,
            pending_refund_micro: 0,
            status: PaymentStatus::Settled,
            idempotency_key: None,
            entitlement_id: None,
            invoice_number: None,
            failure_reason: None,
            created_at: now_epoch_s(),
            updated_at: now_epoch_s(),
            settled_at: Some(now_epoch_s()),
        };
        let settled = store.record_payment(pay, &audit).unwrap();
        assert!(settled
            .invoice_number
            .as_deref()
            .unwrap()
            .starts_with("INV-"));
        let invs = store.list_invoices(tid).unwrap();
        assert_eq!(invs.len(), 1);
        assert_eq!(invs[0].invoice_id, settled.invoice_number.unwrap());

        // 2. Concurrent double-refund TOCTOU blocked by reserve_refund
        let (_, r1) = store
            .reserve_refund("pay_w3_wallet", Some(6_000_000), Some(tid), true)
            .unwrap();
        assert_eq!(r1, 6_000_000);
        let r2_err = store
            .reserve_refund("pay_w3_wallet", Some(6_000_000), Some(tid), true)
            .unwrap_err();
        assert_eq!(r2_err.status, 409);
        store
            .release_refund_reservation("pay_w3_wallet", 6_000_000)
            .unwrap();

        // 3. Self-service refund rejected if credits already spent; admin refund records debt
        store
            .adjust_credits(tid, -8_000_000, Some("spent"), false, &audit)
            .unwrap();
        let ss_err = store
            .reserve_refund("pay_w3_wallet", Some(5_000_000), Some(tid), true)
            .unwrap_err();
        assert_eq!(ss_err.status, 409);
        assert_eq!(ss_err.code, "credits_already_spent");

        let (_, adm_amt) = store
            .reserve_refund("pay_w3_wallet", Some(5_000_000), None, false)
            .unwrap();
        store
            .record_refund_with_reservation(
                "pay_w3_wallet",
                adm_amt,
                500,
                "re_adm_1",
                "admin_refund",
                None,
                true,
                false,
                &audit,
            )
            .unwrap();
        let usage = store.usage_for_tenant(tid).unwrap();
        assert_eq!(usage["credits_micro_usd"].as_u64().unwrap(), 0);
        assert_eq!(
            usage["outstanding_overage_micro_usd"].as_u64().unwrap(),
            3_000_000
        );

        // 4. Direct scan checkout partial refund invalidates entitlement; used ent rejects refund
        let stax = calculate_tax(1_000_000, &TaxConfig::default()).unwrap();
        let spay = PaymentRecord {
            payment_id: "pay_w3_scan".to_string(),
            tenant_id: tid.clone(),
            provider: "mock".to_string(),
            mode: PaymentMode::Test,
            livemode: false,
            external_id: "cs_test_w3_2".to_string(),
            checkout_url: None,
            client_secret: None,
            purpose: PaymentPurpose::DirectScanCheckout {
                operation: ScanOperation::StandardScan,
                max_files: 10,
                max_loc: 1000,
                category_count: 1,
                quote_micro_usd: 1_000_000,
            },
            currency: Currency::Usd,
            subtotal_micro: 1_000_000,
            tax: stax,
            total_micro: 1_000_000,
            gateway_minor_units: 100,
            refunded_micro: 0,
            pending_refund_micro: 0,
            status: PaymentStatus::Settled,
            idempotency_key: None,
            entitlement_id: None,
            invoice_number: None,
            failure_reason: None,
            created_at: now_epoch_s(),
            updated_at: now_epoch_s(),
            settled_at: Some(now_epoch_s()),
        };
        let sp_settled = store.record_payment(spay, &audit).unwrap();
        let eid = sp_settled.entitlement_id.unwrap();
        let (_, partial) = store
            .reserve_refund("pay_w3_scan", Some(100_000), Some(tid), true)
            .unwrap();
        store
            .record_refund_with_reservation(
                "pay_w3_scan",
                partial,
                10,
                "re_part_1",
                "partial",
                Some(tid),
                true,
                true,
                &audit,
            )
            .unwrap();
        // Partial refund MUST mark entitlement used so subsequent refund returns 409!
        assert!(
            store
                .list_entitlements(tid)
                .unwrap()
                .iter()
                .find(|e| e.entitlement_id == eid)
                .unwrap()
                .used
        );
        let used_err = store
            .reserve_refund("pay_w3_scan", Some(100_000), Some(tid), true)
            .unwrap_err();
        assert_eq!(used_err.status, 409);

        // 5. Tenant API key role & scope escalation blocked
        let scoped_caller = AuthPrincipal {
            actor_id: "key:k_low".to_string(),
            tenant_id: Some(tid.clone()),
            role: Role::Auditor,
            scopes: vec!["keys:manage".to_string(), "reports:read".to_string()],
            key_id: "k_low".to_string(),
            source_ip: None,
            request_id: None,
        };
        assert_eq!(
            store
                .create_api_key_as_principal(
                    &scoped_caller,
                    Some(tid),
                    Role::Owner,
                    vec!["reports:read".to_string()],
                    "escalate-role",
                    None,
                    &audit,
                )
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            store
                .create_api_key_as_principal(
                    &scoped_caller,
                    Some(tid),
                    Role::Scanner,
                    vec![],
                    "escalate-empty-scopes",
                    None,
                    &audit,
                )
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            store
                .create_api_key_as_principal(
                    &scoped_caller,
                    Some(tid),
                    Role::Scanner,
                    vec!["billing:write".to_string()],
                    "escalate-scope",
                    None,
                    &audit,
                )
                .unwrap_err()
                .status,
            403
        );
        assert!(store
            .create_api_key_as_principal(
                &scoped_caller,
                Some(tid),
                Role::Scanner,
                vec!["reports:read".to_string()],
                "valid-subset",
                None,
                &audit,
            )
            .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
