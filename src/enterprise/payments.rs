use crate::crypto::{ct_eq, hex_decode, hmac_sha256, random_hex};
use crate::enterprise::client::http_request_with_headers;
use crate::enterprise::pricing::{
    micro_to_gateway_minor_units, Currency, PlanTier, RoundingMode, ScanOperation, TaxBreakdown,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

pub const DEFAULT_WEBHOOK_TOLERANCE_S: u64 = 300;
pub const STRIPE_API_BASE_URL: &str = "https://api.stripe.com";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentMode {
    #[default]
    Test,
    Live,
}

impl PaymentMode {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "test" | "sandbox" => Some(Self::Test),
            "live" | "prod" | "production" => Some(Self::Live),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Live => "live",
        }
    }

    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }
}

/// Validates Stripe API & webhook secret prefixes match the declared `PaymentMode`.
pub fn validate_stripe_keys(
    mode: PaymentMode,
    secret_key: &str,
    webhook_secret: &str,
) -> Result<(), String> {
    let sk = secret_key.trim();
    let wh = webhook_secret.trim();
    if sk.is_empty() {
        return Err("Stripe secret key must not be empty".to_string());
    }
    if sk.len() < 16 {
        return Err("Stripe secret key is too short".to_string());
    }
    let is_test_key = sk.starts_with("sk_test_") || sk.starts_with("rk_test_");
    let is_live_key = sk.starts_with("sk_live_") || sk.starts_with("rk_live_");
    match mode {
        PaymentMode::Test if !is_test_key => {
            return Err(
                "PaymentMode::Test requires a Stripe test key (sk_test_ / rk_test_)".to_string(),
            );
        }
        PaymentMode::Live if !is_live_key => {
            return Err(
                "PaymentMode::Live requires a Stripe live key (sk_live_ / rk_live_)".to_string(),
            );
        }
        _ => {}
    }
    if !wh.is_empty() && (!wh.starts_with("whsec_") || wh.len() < 16) {
        return Err("Stripe webhook secret must start with whsec_ and be >= 16 chars".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Pending,
    Settled,
    Failed,
    Expired,
    PartiallyRefunded,
    Refunded,
    Disputed,
    ChargebackWon,
    ChargebackLost,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Settled => "settled",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::PartiallyRefunded => "partially_refunded",
            Self::Refunded => "refunded",
            Self::Disputed => "disputed",
            Self::ChargebackWon => "chargeback_won",
            Self::ChargebackLost => "chargeback_lost",
        }
    }

    pub fn can_transition_to(self, next: PaymentStatus) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Settled)
                | (Self::Pending, Self::Failed)
                | (Self::Pending, Self::Expired)
                | (Self::Settled, Self::PartiallyRefunded)
                | (Self::Settled, Self::Refunded)
                | (Self::Settled, Self::Disputed)
                | (Self::PartiallyRefunded, Self::PartiallyRefunded)
                | (Self::PartiallyRefunded, Self::Refunded)
                | (Self::PartiallyRefunded, Self::Disputed)
                | (Self::Disputed, Self::ChargebackWon)
                | (Self::Disputed, Self::ChargebackLost)
                | (Self::ChargebackWon, Self::PartiallyRefunded)
                | (Self::ChargebackWon, Self::Refunded)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PaymentPurpose {
    WalletTopUp {
        credit_micro_usd: u64,
    },
    DirectScanCheckout {
        operation: ScanOperation,
        max_files: usize,
        max_loc: usize,
        category_count: usize,
        quote_micro_usd: u64,
    },
    AutoRecharge {
        credit_micro_usd: u64,
    },
    SubscriptionRenewal {
        plan: PlanTier,
        billing_period_start: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentRecord {
    pub payment_id: String,
    pub tenant_id: String,
    pub provider: String,
    pub mode: PaymentMode,
    pub livemode: bool,
    pub external_id: String,
    pub checkout_url: Option<String>,
    pub client_secret: Option<String>,
    pub purpose: PaymentPurpose,
    pub currency: Currency,
    pub subtotal_micro: u64,
    pub tax: TaxBreakdown,
    pub total_micro: u64,
    pub gateway_minor_units: u64,
    pub refunded_micro: u64,
    #[serde(default)]
    pub pending_refund_micro: u64,
    pub status: PaymentStatus,
    pub idempotency_key: Option<String>,
    pub entitlement_id: Option<String>,
    pub invoice_number: Option<String>,
    pub failure_reason: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub settled_at: Option<u64>,
}

fn mul_div_floor(a: u64, b: u64, denom: u64) -> u64 {
    if denom == 0 {
        return 0;
    }
    u64::try_from(a as u128 * b as u128 / denom as u128).unwrap_or(u64::MAX)
}

impl PaymentRecord {
    /// USD value of what was bought, excluding tax: the wallet credit granted or the scan quote.
    fn usd_value_micro(&self) -> u64 {
        match self.purpose {
            PaymentPurpose::WalletTopUp { credit_micro_usd }
            | PaymentPurpose::AutoRecharge { credit_micro_usd } => credit_micro_usd,
            PaymentPurpose::DirectScanCheckout {
                quote_micro_usd, ..
            } => quote_micro_usd,
            PaymentPurpose::SubscriptionRenewal { .. } => self.subtotal_micro,
        }
    }

    /// Micro-USD value to reverse when `amount_micro` (payment currency, tax included) is refunded
    /// on top of earlier refunds. Computed cumulatively, so partial refunds always add up to
    /// exactly the original value.
    pub fn refund_value_micro_usd(&self, amount_micro: u64) -> u64 {
        let value = self.usd_value_micro();
        let share =
            |refunded: u64| mul_div_floor(value, refunded.min(self.total_micro), self.total_micro);
        share(self.refunded_micro.saturating_add(amount_micro)) - share(self.refunded_micro)
    }

    /// Gateway minor units to return for `amount_micro`, which must already be reserved in
    /// `pending_refund_micro`. Scales what was actually charged (which may have been raised to the
    /// processor minimum), so refunds never exceed the charge and a full refund returns all of it.
    pub fn refund_gateway_units(&self, amount_micro: u64) -> Result<u64, String> {
        let prior = self
            .refunded_micro
            .saturating_add(self.pending_refund_micro.saturating_sub(amount_micro));
        let share = |refunded: u64| {
            mul_div_floor(
                self.gateway_minor_units,
                refunded.min(self.total_micro),
                self.total_micro,
            )
        };
        match share(prior.saturating_add(amount_micro)) - share(prior) {
            0 => {
                Err("refund amount is below the smallest unit of the payment currency".to_string())
            }
            units => Ok(units),
        }
    }

    pub fn transition(
        &mut self,
        next: PaymentStatus,
        now_s: u64,
        reason: Option<&str>,
    ) -> Result<(), String> {
        if !self.status.can_transition_to(next) {
            return Err(format!(
                "invalid payment state transition: {} -> {}",
                self.status.as_str(),
                next.as_str()
            ));
        }
        self.status = next;
        self.updated_at = now_s;
        if next == PaymentStatus::Settled && self.settled_at.is_none() {
            self.settled_at = Some(now_s);
        }
        if let Some(r) = reason.filter(|s| !s.trim().is_empty()) {
            self.failure_reason = Some(r.trim().to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefundRecord {
    pub refund_id: String,
    pub payment_id: String,
    pub tenant_id: String,
    pub external_refund_id: String,
    pub amount_micro: u64,
    pub gateway_minor_units: u64,
    pub currency: Currency,
    pub reason: String,
    pub credit_note_number: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreditNote {
    pub credit_note_number: String,
    pub tenant_id: String,
    pub payment_id: Option<String>,
    pub invoice_number: Option<String>,
    pub currency: Currency,
    pub amount_micro: u64,
    pub reason: String,
    pub issued_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoRechargeConfig {
    pub enabled: bool,
    pub threshold_micro_usd: u64,
    pub recharge_amount_micro_usd: u64,
    pub max_monthly_micro_usd: u64,
    #[serde(default)]
    pub monthly_charged_micro_usd: u64,
    #[serde(default)]
    pub period_start: u64,
    #[serde(default)]
    pub payment_method_id: Option<String>,
}

impl Default for AutoRechargeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold_micro_usd: 5_000_000,
            recharge_amount_micro_usd: 25_000_000,
            max_monthly_micro_usd: 500_000_000,
            monthly_charged_micro_usd: 0,
            period_start: 0,
            payment_method_id: None,
        }
    }
}

impl AutoRechargeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.enabled {
            if self.recharge_amount_micro_usd < Currency::Usd.min_topup_micro() {
                return Err(format!(
                    "recharge_amount_micro_usd must be >= {}",
                    Currency::Usd.min_topup_micro()
                ));
            }
            if self.max_monthly_micro_usd < self.recharge_amount_micro_usd {
                return Err(
                    "max_monthly_micro_usd must be >= recharge_amount_micro_usd".to_string()
                );
            }
            if self
                .payment_method_id
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err("enabled auto-recharge requires a payment_method_id".to_string());
            }
        }
        Ok(())
    }
}

/// Single-use entitlement minted when a direct pay-per-scan checkout settles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEntitlement {
    pub entitlement_id: String,
    pub payment_id: String,
    pub tenant_id: String,
    pub operation: ScanOperation,
    pub max_files: usize,
    pub max_loc: usize,
    pub max_categories: usize,
    pub prepaid_micro_usd: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub used: bool,
    pub permit_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEventRecord {
    pub event_id: String,
    pub provider: String,
    pub event_type: String,
    pub livemode: bool,
    pub processed_at: u64,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub key: String,
    pub scope: String,
    pub request_hash: String,
    pub status_code: u16,
    pub response_json: Value,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
pub struct CheckoutRequest {
    pub payment_id: String,
    pub tenant_id: String,
    pub currency: Currency,
    pub amount_micro: u64,
    pub gateway_minor_units: u64,
    pub description: String,
    pub success_url: String,
    pub cancel_url: String,
    pub customer_email: Option<String>,
    pub payment_method_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CheckoutResponse {
    pub external_id: String,
    pub checkout_url: Option<String>,
    pub client_secret: Option<String>,
    pub livemode: bool,
    pub initial_status: PaymentStatus,
}

#[derive(Debug, Clone)]
pub struct RefundRequest {
    pub payment_external_id: String,
    pub currency: Currency,
    pub gateway_minor_units: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RefundResponse {
    pub external_refund_id: String,
    pub livemode: bool,
}

#[derive(Debug, Clone)]
pub enum ProviderConfig {
    Mock,
    Stripe {
        mode: PaymentMode,
        secret_key: String,
        webhook_secret: String,
        api_base_url: String,
        ca_cert_path: Option<PathBuf>,
    },
}

impl ProviderConfig {
    pub fn mode(&self) -> PaymentMode {
        match self {
            Self::Mock => PaymentMode::Test,
            Self::Stripe { mode, .. } => *mode,
        }
    }

    pub fn webhook_secret(&self) -> Option<&str> {
        match self {
            Self::Mock => None,
            Self::Stripe { webhook_secret, .. } if !webhook_secret.trim().is_empty() => {
                Some(webhook_secret.as_str())
            }
            Self::Stripe { .. } => None,
        }
    }

    pub fn build(&self) -> Result<Box<dyn PaymentProvider>, String> {
        match self {
            Self::Mock => MockPaymentProvider::new(PaymentMode::Test)
                .map(|p| Box::new(p) as Box<dyn PaymentProvider>),
            Self::Stripe {
                mode,
                secret_key,
                webhook_secret,
                api_base_url,
                ca_cert_path,
            } => StripePaymentProvider::new(
                *mode,
                secret_key.clone(),
                webhook_secret.clone(),
                api_base_url.clone(),
                ca_cert_path.clone(),
            )
            .map(|p| Box::new(p) as Box<dyn PaymentProvider>),
        }
    }
}

pub trait PaymentProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn mode(&self) -> PaymentMode;
    fn create_checkout_session(
        &self,
        req: &CheckoutRequest,
        idempotency_key: &str,
    ) -> Result<CheckoutResponse, String>;
    fn create_payment_intent(
        &self,
        req: &CheckoutRequest,
        idempotency_key: &str,
    ) -> Result<CheckoutResponse, String>;
    fn create_refund(
        &self,
        req: &RefundRequest,
        idempotency_key: &str,
    ) -> Result<RefundResponse, String>;
}

/// Deterministic local/CI/demo sandbox provider. Explicitly refuses `PaymentMode::Live`.
pub struct MockPaymentProvider;

impl MockPaymentProvider {
    pub fn new(mode: PaymentMode) -> Result<Self, String> {
        if mode.is_live() {
            return Err(
                "MockPaymentProvider refuses PaymentMode::Live; configure StripePaymentProvider"
                    .to_string(),
            );
        }
        Ok(Self)
    }
}

impl PaymentProvider for MockPaymentProvider {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn mode(&self) -> PaymentMode {
        PaymentMode::Test
    }

    fn create_checkout_session(
        &self,
        req: &CheckoutRequest,
        _idempotency_key: &str,
    ) -> Result<CheckoutResponse, String> {
        let suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
        let external_id = format!("cs_test_mock_{suffix}");
        Ok(CheckoutResponse {
            checkout_url: Some(format!(
                "https://checkout.mock.anvarea.local/pay/{external_id}?payment_id={}",
                url_encode_component(&req.payment_id)
            )),
            client_secret: None,
            external_id,
            livemode: false,
            initial_status: PaymentStatus::Pending,
        })
    }

    fn create_payment_intent(
        &self,
        _req: &CheckoutRequest,
        _idempotency_key: &str,
    ) -> Result<CheckoutResponse, String> {
        let suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
        let external_id = format!("pi_test_mock_{suffix}");
        Ok(CheckoutResponse {
            checkout_url: None,
            client_secret: Some(format!("{external_id}_secret_mock")),
            external_id,
            livemode: false,
            initial_status: PaymentStatus::Settled,
        })
    }

    fn create_refund(
        &self,
        _req: &RefundRequest,
        _idempotency_key: &str,
    ) -> Result<RefundResponse, String> {
        let suffix = random_hex(8).map_err(|e| format!("rng error: {e}"))?;
        Ok(RefundResponse {
            external_refund_id: format!("re_test_mock_{suffix}"),
            livemode: false,
        })
    }
}

/// Real Stripe REST API provider (zero external crates; uses hardened HTTPS transport).
pub struct StripePaymentProvider {
    mode: PaymentMode,
    secret_key: String,
    api_base_url: String,
    ca_cert_path: Option<PathBuf>,
}

fn validate_stripe_api_base(mode: PaymentMode, base: &str) -> Result<(), String> {
    if base.is_empty()
        || base.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || base.contains('\\')
        || base.contains('?')
        || base.contains('#')
    {
        return Err("StripePaymentProvider api_base_url contains invalid characters".to_string());
    }
    let (is_https, rest) = if let Some(r) = base.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = base.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(
            "StripePaymentProvider api_base_url must use https:// or loopback http://".to_string(),
        );
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(
            "StripePaymentProvider api_base_url authority is invalid or contains userinfo"
                .to_string(),
        );
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err("StripePaymentProvider api_base_url has invalid IPv6 host".to_string());
        };
        if !tail.is_empty()
            && tail.strip_prefix(':').map_or(true, |p| {
                p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return Err("StripePaymentProvider api_base_url has invalid IPv6 port".to_string());
        }
        format!("[{ipv6}]")
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err("StripePaymentProvider api_base_url has invalid port".to_string());
        }
        h.to_string()
    } else {
        authority.to_string()
    };
    if mode.is_live() {
        if !is_https {
            return Err(
                "StripePaymentProvider live mode requires https:// api_base_url".to_string(),
            );
        }
    } else if !is_https {
        let hl = host.to_ascii_lowercase();
        if hl != "127.0.0.1" && hl != "localhost" && hl != "[::1]" {
            return Err(
                "StripePaymentProvider test mode only permits https:// or exact loopback http:// api_base_url"
                    .to_string(),
            );
        }
    }
    Ok(())
}

fn zeroize_string(s: &mut String) {
    // SAFETY: zeroing UTF-8 backing bytes with 0x00 keeps bytes valid UTF-8 (all NULs).
    let bytes = unsafe { s.as_bytes_mut() };
    for b in bytes {
        // SAFETY: `b` points to valid initialized writable memory owned by `s`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

impl Drop for StripePaymentProvider {
    fn drop(&mut self) {
        zeroize_string(&mut self.secret_key);
    }
}

impl StripePaymentProvider {
    pub fn new(
        mode: PaymentMode,
        secret_key: String,
        webhook_secret: String,
        api_base_url: String,
        ca_cert_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        validate_stripe_keys(mode, &secret_key, &webhook_secret)?;
        let base = api_base_url.trim().trim_end_matches('/').to_string();
        validate_stripe_api_base(mode, &base)?;
        Ok(Self {
            mode,
            secret_key,
            api_base_url: base,
            ca_cert_path,
        })
    }

    fn post_form(
        &self,
        path: &str,
        pairs: &[(&str, &str)],
        idempotency_key: &str,
    ) -> Result<Value, String> {
        if idempotency_key.trim().is_empty()
            || idempotency_key.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err("invalid Idempotency-Key for Stripe request".to_string());
        }
        let body = url_encode_form(pairs);
        let auth = format!("Bearer {}", self.secret_key);
        let headers = [
            ("Authorization", auth.as_str()),
            ("Idempotency-Key", idempotency_key),
        ];
        let (status, resp_bytes) = http_request_with_headers(
            &self.api_base_url,
            "POST",
            path,
            &headers,
            Some(body.as_bytes()),
            Some("application/x-www-form-urlencoded"),
            self.ca_cert_path.as_deref(),
        )?;
        let parsed: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid JSON from Stripe {path} (HTTP {status}): {e}"))?;
        if !(200..300).contains(&status) {
            let msg = parsed
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("stripe request failed");
            return Err(format!("Stripe HTTP {status}: {msg}"));
        }
        Ok(parsed)
    }
}

impl PaymentProvider for StripePaymentProvider {
    fn name(&self) -> &'static str {
        "stripe"
    }

    fn mode(&self) -> PaymentMode {
        self.mode
    }

    fn create_checkout_session(
        &self,
        req: &CheckoutRequest,
        idempotency_key: &str,
    ) -> Result<CheckoutResponse, String> {
        let minor = req.gateway_minor_units.to_string();
        let currency = req.currency.stripe_code();
        let mut pairs: Vec<(&str, &str)> = vec![
            ("mode", "payment"),
            ("success_url", req.success_url.as_str()),
            ("cancel_url", req.cancel_url.as_str()),
            ("client_reference_id", req.payment_id.as_str()),
            ("metadata[payment_id]", req.payment_id.as_str()),
            ("metadata[tenant_id]", req.tenant_id.as_str()),
            ("line_items[0][quantity]", "1"),
            ("line_items[0][price_data][currency]", currency),
            ("line_items[0][price_data][unit_amount]", minor.as_str()),
            (
                "line_items[0][price_data][product_data][name]",
                req.description.as_str(),
            ),
        ];
        if let Some(ref email) = req.customer_email {
            if !email.trim().is_empty() {
                pairs.push(("customer_email", email.as_str()));
            }
        }
        let resp = self.post_form("/v1/checkout/sessions", &pairs, idempotency_key)?;
        let livemode = resp
            .get("livemode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if livemode != self.mode.is_live() {
            return Err("Stripe livemode mismatch between config and API response".to_string());
        }
        let external_id = resp
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Stripe checkout session missing id".to_string())?
            .to_string();
        let checkout_url = resp.get("url").and_then(Value::as_str).map(str::to_string);
        Ok(CheckoutResponse {
            external_id,
            checkout_url,
            client_secret: None,
            livemode,
            initial_status: PaymentStatus::Pending,
        })
    }

    fn create_payment_intent(
        &self,
        req: &CheckoutRequest,
        idempotency_key: &str,
    ) -> Result<CheckoutResponse, String> {
        let minor = req.gateway_minor_units.to_string();
        let currency = req.currency.stripe_code();
        let mut pairs: Vec<(&str, &str)> = vec![
            ("amount", minor.as_str()),
            ("currency", currency),
            ("description", req.description.as_str()),
            ("metadata[payment_id]", req.payment_id.as_str()),
            ("metadata[tenant_id]", req.tenant_id.as_str()),
        ];
        if let Some(ref pm) = req.payment_method_id {
            if !pm.trim().is_empty() {
                pairs.push(("payment_method", pm.as_str()));
                pairs.push(("confirm", "true"));
                pairs.push(("off_session", "true"));
            }
        }
        let resp = self.post_form("/v1/payment_intents", &pairs, idempotency_key)?;
        let livemode = resp
            .get("livemode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if livemode != self.mode.is_live() {
            return Err("Stripe livemode mismatch between config and API response".to_string());
        }
        let external_id = resp
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Stripe PaymentIntent missing id".to_string())?
            .to_string();
        let client_secret = resp
            .get("client_secret")
            .and_then(Value::as_str)
            .map(str::to_string);
        let initial_status = match resp.get("status").and_then(Value::as_str) {
            Some("succeeded") => PaymentStatus::Settled,
            _ => PaymentStatus::Pending,
        };
        Ok(CheckoutResponse {
            external_id,
            checkout_url: None,
            client_secret,
            livemode,
            initial_status,
        })
    }

    fn create_refund(
        &self,
        req: &RefundRequest,
        idempotency_key: &str,
    ) -> Result<RefundResponse, String> {
        let minor = req.gateway_minor_units.to_string();
        let target_key = if req.payment_external_id.starts_with("ch_") {
            "charge"
        } else {
            "payment_intent"
        };
        let reason_mapped = match req.reason.as_str() {
            "duplicate" | "fraudulent" | "requested_by_customer" => req.reason.as_str(),
            _ => "requested_by_customer",
        };
        let pairs = [
            (target_key, req.payment_external_id.as_str()),
            ("amount", minor.as_str()),
            ("reason", reason_mapped),
        ];
        let resp = self.post_form("/v1/refunds", &pairs, idempotency_key)?;
        let livemode = resp
            .get("livemode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if livemode != self.mode.is_live() {
            return Err("Stripe livemode mismatch on refund response".to_string());
        }
        let external_refund_id = resp
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Stripe refund missing id".to_string())?
            .to_string();
        Ok(RefundResponse {
            external_refund_id,
            livemode,
        })
    }
}

/// Verifies a raw-body Stripe webhook signature (`Stripe-Signature: t=...,v1=...,v1=...`).
/// Computes HMAC-SHA256 over `"{t}.{raw_body}"` with constant-time comparison and replay window.
/// Must be called on exact raw HTTP request bytes prior to JSON parsing.
pub fn verify_stripe_signature(
    raw_body: &[u8],
    sig_header: &str,
    webhook_secret: &str,
    now_s: u64,
    tolerance_s: u64,
) -> Result<i64, String> {
    if webhook_secret.trim().is_empty() {
        return Err("webhook secret is not configured".to_string());
    }
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<[u8; 32]> = Vec::new();
    for item in sig_header.split(',') {
        let trimmed = item.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            match k.trim() {
                "t" => {
                    if timestamp.is_some() {
                        return Err("duplicate timestamp in Stripe-Signature".to_string());
                    }
                    let v_trim = v.trim();
                    if v_trim.is_empty() || !v_trim.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("invalid Stripe-Signature timestamp".to_string());
                    }
                    let ts = v_trim
                        .parse::<i64>()
                        .map_err(|_| "Stripe-Signature timestamp overflow".to_string())?;
                    timestamp = Some(ts);
                }
                "v1" => {
                    if let Ok(bytes) = hex_decode(v.trim()) {
                        if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            signatures.push(arr);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let ts = timestamp.ok_or_else(|| "missing timestamp in Stripe-Signature".to_string())?;
    if signatures.is_empty() {
        return Err("missing valid v1 signature in Stripe-Signature".to_string());
    }
    let now_i64 = i64::try_from(now_s).map_err(|_| "current timestamp overflow".to_string())?;
    let diff = now_i64.abs_diff(ts);
    if diff > tolerance_s {
        return Err(format!(
            "webhook timestamp outside tolerance ({diff}s > {tolerance_s}s)"
        ));
    }

    let ts_str = ts.to_string();
    let mut signed_payload = Vec::with_capacity(ts_str.len() + 1 + raw_body.len());
    signed_payload.extend_from_slice(ts_str.as_bytes());
    signed_payload.push(b'.');
    signed_payload.extend_from_slice(raw_body);
    let expected = hmac_sha256(webhook_secret.as_bytes(), &signed_payload);

    // Check all candidate v1 signatures without early return (supports rotation).
    let mut matched = false;
    for sig in &signatures {
        if ct_eq(&expected, sig) {
            matched = true;
        }
    }
    if !matched {
        return Err("Stripe webhook HMAC-SHA256 signature mismatch".to_string());
    }
    Ok(ts)
}

pub fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

pub fn url_encode_form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode_component(k), url_encode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn format_sequential_invoice_number(year: u32, seq: u64) -> String {
    format!("INV-{year:04}-{seq:06}")
}

pub fn format_credit_note_number(year: u32, seq: u64) -> String {
    format!("CN-{year:04}-{seq:06}")
}

/// Converts unix epoch seconds into UTC calendar year (Howard Hinnant algorithm, no floats/crates).
pub fn epoch_year_utc(epoch_s: u64) -> u32 {
    let days = (epoch_s / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    year.clamp(1970, 9999) as u32
}

/// Computes gateway minor units for a payment charge, clamping up to processor minimum when needed.
pub fn compute_gateway_charge_units(
    total_micro: u64,
    currency: Currency,
    is_direct_card: bool,
) -> Result<(u64, u64), String> {
    let effective = if is_direct_card {
        total_micro.max(currency.min_direct_charge_micro())
    } else {
        total_micro
    };
    micro_to_gateway_minor_units(effective, currency, RoundingMode::Ceil)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex_encode;

    fn sign_header(secret: &str, ts: u64, body: &[u8]) -> String {
        let mut payload = format!("{ts}.").into_bytes();
        payload.extend_from_slice(body);
        let mac = hmac_sha256(secret.as_bytes(), &payload);
        format!("t={ts},v1={}", hex_encode(&mac))
    }

    #[test]
    fn test_stripe_key_mode_guards() {
        assert!(validate_stripe_keys(
            PaymentMode::Test,
            "sk_test_1234567890abcdef",
            "whsec_1234567890abcdef"
        )
        .is_ok());
        assert!(validate_stripe_keys(
            PaymentMode::Live,
            "sk_live_1234567890abcdef",
            "whsec_1234567890abcdef"
        )
        .is_ok());
        assert!(validate_stripe_keys(
            PaymentMode::Live,
            "sk_test_1234567890abcdef",
            "whsec_1234567890abcdef"
        )
        .is_err());
        assert!(validate_stripe_keys(
            PaymentMode::Test,
            "sk_live_1234567890abcdef",
            "whsec_1234567890abcdef"
        )
        .is_err());
        assert!(validate_stripe_keys(
            PaymentMode::Test,
            "sk_test_1234567890abcdef",
            "bad_secret_prefix"
        )
        .is_err());
        assert!(MockPaymentProvider::new(PaymentMode::Live).is_err());
        assert!(MockPaymentProvider::new(PaymentMode::Test).is_ok());
    }

    #[test]
    fn test_payment_state_machine() {
        assert!(PaymentStatus::Pending.can_transition_to(PaymentStatus::Settled));
        assert!(PaymentStatus::Pending.can_transition_to(PaymentStatus::Failed));
        assert!(PaymentStatus::Settled.can_transition_to(PaymentStatus::PartiallyRefunded));
        assert!(PaymentStatus::Settled.can_transition_to(PaymentStatus::Refunded));
        assert!(PaymentStatus::Settled.can_transition_to(PaymentStatus::Disputed));
        assert!(PaymentStatus::Disputed.can_transition_to(PaymentStatus::ChargebackWon));
        assert!(PaymentStatus::Disputed.can_transition_to(PaymentStatus::ChargebackLost));
        assert!(!PaymentStatus::Failed.can_transition_to(PaymentStatus::Settled));
        assert!(!PaymentStatus::Refunded.can_transition_to(PaymentStatus::Disputed));
        assert!(!PaymentStatus::ChargebackLost.can_transition_to(PaymentStatus::Settled));
    }

    #[test]
    fn test_verify_stripe_signature_valid_rotation_tamper_expired() {
        let secret = "whsec_test_secret_1234567890";
        let body = br#"{"id":"evt_1","type":"checkout.session.completed","livemode":false}"#;
        let now = 1_760_000_000u64;
        let hdr = sign_header(secret, now - 30, body);
        assert!(verify_stripe_signature(body, &hdr, secret, now, 300).is_ok());

        // Rotation: bogus old v1 + valid new v1 passes (same timestamp t as hdr)
        let rotated = format!(
            "t={},v1={},v1={}",
            now - 30,
            "aa".repeat(32),
            hdr.split("v1=").nth(1).unwrap()
        );
        assert!(verify_stripe_signature(body, &rotated, secret, now, 300).is_ok());

        // Tampered raw body (extra whitespace changes HMAC!) fails
        let tampered = br#"{"id":"evt_1", "type":"checkout.session.completed","livemode":false}"#;
        assert!(verify_stripe_signature(tampered, &hdr, secret, now, 300).is_err());

        // Expired timestamp fails (replay window)
        let old_hdr = sign_header(secret, now - 301, body);
        assert!(verify_stripe_signature(body, &old_hdr, secret, now, 300).is_err());

        // Future timestamp outside tolerance fails
        let fut_hdr = sign_header(secret, now + 301, body);
        assert!(verify_stripe_signature(body, &fut_hdr, secret, now, 300).is_err());

        // Non-digit timestamp fails
        assert!(verify_stripe_signature(
            body,
            &format!("t=+{},v1={}", now, "00".repeat(32)),
            secret,
            now,
            300
        )
        .is_err());

        // Duplicate timestamp fails
        let dup_hdr = format!(
            "t={},t={},v1={}",
            now - 30,
            now - 10,
            hdr.split("v1=").nth(1).unwrap()
        );
        assert!(verify_stripe_signature(body, &dup_hdr, secret, now, 300).is_err());
    }

    #[test]
    fn test_stripe_api_base_url_prefix_bypass_rejected() {
        let sk = "sk_test_1234567890abcdef";
        let wh = "whsec_1234567890abcdef";
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://127.0.0.1:8080".into(),
            None
        )
        .is_ok());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://localhost:8080".into(),
            None
        )
        .is_ok());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://[::1]:8080".into(),
            None
        )
        .is_ok());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://localhost.evil.example".into(),
            None
        )
        .is_err());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://127.0.0.1.evil.example".into(),
            None
        )
        .is_err());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://127.0.0.1@evil.example".into(),
            None
        )
        .is_err());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://localhost:8080?x=1".into(),
            None
        )
        .is_err());
        assert!(StripePaymentProvider::new(
            PaymentMode::Test,
            sk.into(),
            wh.into(),
            "http://localhost\\evil".into(),
            None
        )
        .is_err());
    }

    #[test]
    fn test_form_encoding_and_invoice_numbers() {
        let enc = url_encode_form(&[("name", "Acme & Co"), ("metadata[id]", "pay_1+2=3")]);
        assert_eq!(enc, "name=Acme%20%26%20Co&metadata%5Bid%5D=pay_1%2B2%3D3");
        assert_eq!(
            format_sequential_invoice_number(2026, 42),
            "INV-2026-000042"
        );
        assert_eq!(format_credit_note_number(2026, 7), "CN-2026-000007");
        assert_eq!(epoch_year_utc(1_767_225_600), 2026);
    }

    #[test]
    fn test_direct_card_minimum_enforcement() {
        let (minor, rounded) = compute_gateway_charge_units(2_000, Currency::Usd, true).unwrap();
        assert_eq!(minor, 50);
        assert_eq!(rounded, 500_000);
    }
}
