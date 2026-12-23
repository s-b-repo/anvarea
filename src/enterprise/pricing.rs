use serde::{Deserialize, Serialize};
use std::fmt;

pub const MICRO_USD_PER_USD: u64 = 1_000_000;
const BPS_DENOM: u128 = 10_000;
const CATEGORY_SURCHARGE_MICRO_USD: u64 = 5_000;

macro_rules! currencies {
    ($($variant:ident $code:literal $stripe:literal $symbol:literal),+ $(,)?) => {
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "UPPERCASE")]
        pub enum Currency {
            #[default]
            $($variant),+
        }

        impl Currency {
            pub const ALL: &'static [Currency] = &[$(Currency::$variant),+];

            pub fn code(&self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }

            pub fn stripe_code(&self) -> &'static str {
                match self { $(Self::$variant => $stripe),+ }
            }

            pub fn symbol(&self) -> &'static str {
                match self { $(Self::$variant => $symbol),+ }
            }
        }
    };
}

currencies! {
    Usd "USD" "usd" "$",
    Eur "EUR" "eur" "€",
    Gbp "GBP" "gbp" "£",
    Cad "CAD" "cad" "CA$",
    Aud "AUD" "aud" "A$",
    Jpy "JPY" "jpy" "¥",
    Zar "ZAR" "zar" "R",
    Nzd "NZD" "nzd" "NZ$",
    Chf "CHF" "chf" "CHF ",
    Sek "SEK" "sek" "SEK ",
    Nok "NOK" "nok" "NOK ",
    Dkk "DKK" "dkk" "DKK ",
    Pln "PLN" "pln" "PLN ",
    Inr "INR" "inr" "₹",
    Sgd "SGD" "sgd" "S$",
    Hkd "HKD" "hkd" "HK$",
    Brl "BRL" "brl" "R$",
    Mxn "MXN" "mxn" "MX$",
    Krw "KRW" "krw" "₩",
}

impl Currency {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        let code = s.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.code().eq_ignore_ascii_case(code))
    }

    /// Comma-separated codes for help and error messages.
    pub fn code_list() -> String {
        let codes: Vec<&str> = Self::ALL.iter().map(|c| c.code()).collect();
        codes.join(", ")
    }

    pub fn minor_unit_decimals(&self) -> u32 {
        match self {
            Self::Jpy | Self::Krw => 0,
            _ => 2,
        }
    }

    /// Number of internal micro-units per 1 payment-gateway minor unit (e.g., 10_000 µUSD = 1 cent).
    pub fn micro_units_per_minor(&self) -> u64 {
        match self.minor_unit_decimals() {
            0 => 1_000_000,
            _ => 10_000,
        }
    }

    /// Minimum prepaid wallet top-up in internal micro-units of this currency.
    pub fn min_topup_micro(&self) -> u64 {
        match self {
            Self::Jpy => 500 * MICRO_USD_PER_USD,
            _ => 5 * MICRO_USD_PER_USD,
        }
    }

    /// Minimum direct card charge supported by payment processors (e.g., $0.50 USD / ¥50 JPY).
    /// Sub-cent/sub-minimum operations (such as $0.002 snippet scans) must use a prepaid wallet
    /// or round up to this minimum for direct checkout. Checkout also enforces the equivalent of
    /// $0.50 at the configured exchange rate, which is what governs weaker currencies.
    pub fn min_direct_charge_micro(&self) -> u64 {
        match self {
            Self::Jpy => 50 * MICRO_USD_PER_USD,
            _ => 500_000,
        }
    }

    /// Maximum single top-up allowed by policy to guard against input mistakes ($100,000 eqv.).
    pub fn max_topup_micro(&self) -> u64 {
        match self {
            Self::Jpy => 15_000_000 * MICRO_USD_PER_USD,
            _ => 100_000 * MICRO_USD_PER_USD,
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    HalfUp,
    #[default]
    Ceil,
    Floor,
}

/// Converts internal micro-units (1e-6 major unit) into payment-gateway minor units
/// (e.g. cents for USD, yen for JPY) with explicit integer rounding and no floats.
/// Returns `(minor_units, rounded_micro_units)`.
pub fn micro_to_gateway_minor_units(
    micro: u64,
    currency: Currency,
    mode: RoundingMode,
) -> Result<(u64, u64), String> {
    let unit = currency.micro_units_per_minor() as u128;
    let m = micro as u128;
    let quot = m / unit;
    let rem = m % unit;
    let minor_u128 = match mode {
        RoundingMode::Floor => quot,
        RoundingMode::Ceil => {
            if rem == 0 {
                quot
            } else {
                quot.checked_add(1)
                    .ok_or_else(|| "currency rounding overflow".to_string())?
            }
        }
        RoundingMode::HalfUp => {
            if rem.saturating_mul(2) >= unit {
                quot.checked_add(1)
                    .ok_or_else(|| "currency rounding overflow".to_string())?
            } else {
                quot
            }
        }
    };
    let rounded_micro_u128 = minor_u128
        .checked_mul(unit)
        .ok_or_else(|| "currency conversion overflow".to_string())?;
    let minor = u64::try_from(minor_u128).map_err(|_| "minor unit overflow".to_string())?;
    let rounded_micro =
        u64::try_from(rounded_micro_u128).map_err(|_| "rounded micro unit overflow".to_string())?;
    Ok((minor, rounded_micro))
}

pub fn gateway_minor_units_to_micro(minor: u64, currency: Currency) -> Result<u64, String> {
    minor
        .checked_mul(currency.micro_units_per_minor())
        .ok_or_else(|| "gateway minor unit conversion overflow".to_string())
}

/// Operator-configured billing defaults. All prices are defined in USD, so any other currency can
/// only be charged once the operator supplies an exchange rate for it.
#[derive(Debug, Clone, Default)]
pub struct BillingDefaults {
    /// Currency assigned to newly created tenants.
    pub currency: Currency,
    /// Tax settings assigned to newly created tenants.
    pub tax: TaxConfig,
    /// Units of each currency per 1 USD, in millionths (`EUR=0.92` is `920_000`).
    pub fx_rates: Vec<(Currency, u64)>,
}

impl BillingDefaults {
    pub fn validate(&self) -> Result<(), String> {
        for (currency, rate) in &self.fx_rates {
            if *currency == Currency::Usd {
                return Err("USD is the base currency and cannot have an FX rate".to_string());
            }
            if *rate == 0 {
                return Err(format!("FX rate for {currency} must be greater than 0"));
            }
        }
        if self.tax.rate_bps > 10_000 {
            return Err("tax rate_bps must be <= 10000 (100%)".to_string());
        }
        self.convert_from_usd(0, self.currency).map(|_| ())
    }

    /// Converts micro-USD to micro-units of `currency`, rounding up. Fails closed without a rate:
    /// treating amounts as 1:1 would sell $500 of credit for 500 yen.
    pub fn convert_from_usd(&self, micro_usd: u64, currency: Currency) -> Result<u64, String> {
        if currency == Currency::Usd {
            return Ok(micro_usd);
        }
        let rate = self
            .fx_rates
            .iter()
            .rev()
            .find(|(c, _)| *c == currency)
            .map(|(_, rate)| *rate)
            .ok_or_else(|| {
                format!(
                    "{currency} payments are not enabled: the server has no exchange rate (start it with --fx-rate {currency}=<rate per USD>)"
                )
            })?;
        let scaled = (micro_usd as u128 * rate as u128).div_ceil(MICRO_USD_PER_USD as u128);
        u64::try_from(scaled).map_err(|_| "currency conversion overflow".to_string())
    }
}

/// Parses `EUR=0.92` (units of the currency per 1 USD) without floating point.
pub fn parse_fx_rate(raw: &str) -> Result<(Currency, u64), String> {
    let (code, rate) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid FX rate '{raw}' (expected e.g. EUR=0.92)"))?;
    let currency =
        Currency::from_str(code).ok_or_else(|| format!("unsupported FX currency '{code}'"))?;
    let micro = parse_usd_to_micro_usd(rate)
        .map_err(|_| format!("invalid FX rate '{raw}' (expected e.g. EUR=0.92)"))?;
    if currency == Currency::Usd || micro == 0 {
        return Err(format!(
            "invalid FX rate '{raw}': needs a non-USD currency and a rate above 0"
        ));
    }
    Ok((currency, micro))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_tax_name")]
    pub tax_name: String,
    /// Tax rate in basis points (e.g., 825 = 8.25%, 2000 = 20.00%).
    #[serde(default)]
    pub rate_bps: u64,
    /// If true, `subtotal` already includes tax and tax is extracted.
    #[serde(default)]
    pub inclusive: bool,
    #[serde(default)]
    pub jurisdiction: String,
}

fn default_tax_name() -> String {
    "Tax".to_string()
}

impl Default for TaxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tax_name: default_tax_name(),
            rate_bps: 0,
            inclusive: false,
            jurisdiction: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxBreakdown {
    pub subtotal_micro: u64,
    pub tax_micro: u64,
    pub total_micro: u64,
    pub tax_rate_bps: u64,
    pub tax_name: String,
    pub inclusive: bool,
    pub jurisdiction: String,
}

/// Pure integer tax/VAT/GST calculation with zero floating-point arithmetic.
pub fn calculate_tax(amount_micro: u64, tax: &TaxConfig) -> Result<TaxBreakdown, String> {
    if tax.rate_bps > 10_000 {
        return Err("tax rate_bps must be <= 10000 (100%)".to_string());
    }
    if !tax.enabled || tax.rate_bps == 0 {
        return Ok(TaxBreakdown {
            subtotal_micro: amount_micro,
            tax_micro: 0,
            total_micro: amount_micro,
            tax_rate_bps: 0,
            tax_name: tax.tax_name.clone(),
            inclusive: tax.inclusive,
            jurisdiction: tax.jurisdiction.clone(),
        });
    }
    let amt = amount_micro as u128;
    let rate = tax.rate_bps as u128;
    if tax.inclusive {
        let denom = BPS_DENOM + rate;
        // Rounded half-up net subtotal = amt * 10000 / (10000 + rate)
        let num = amt
            .checked_mul(BPS_DENOM)
            .ok_or_else(|| "tax calculation overflow".to_string())?;
        let subtotal = (num + denom / 2) / denom;
        let tax_amt = amt.saturating_sub(subtotal);
        Ok(TaxBreakdown {
            subtotal_micro: u64::try_from(subtotal).map_err(|_| "subtotal overflow".to_string())?,
            tax_micro: u64::try_from(tax_amt).map_err(|_| "tax overflow".to_string())?,
            total_micro: amount_micro,
            tax_rate_bps: tax.rate_bps,
            tax_name: tax.tax_name.clone(),
            inclusive: true,
            jurisdiction: tax.jurisdiction.clone(),
        })
    } else {
        let num = amt
            .checked_mul(rate)
            .ok_or_else(|| "tax calculation overflow".to_string())?;
        let tax_amt = (num + BPS_DENOM / 2) / BPS_DENOM;
        let total = amt
            .checked_add(tax_amt)
            .ok_or_else(|| "tax total overflow".to_string())?;
        Ok(TaxBreakdown {
            subtotal_micro: amount_micro,
            tax_micro: u64::try_from(tax_amt).map_err(|_| "tax overflow".to_string())?,
            total_micro: u64::try_from(total).map_err(|_| "total overflow".to_string())?,
            tax_rate_bps: tax.rate_bps,
            tax_name: tax.tax_name.clone(),
            inclusive: false,
            jurisdiction: tax.jurisdiction.clone(),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BillingAddress {
    #[serde(default)]
    pub legal_name: String,
    #[serde(default)]
    pub line1: String,
    #[serde(default)]
    pub line2: Option<String>,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: String,
    /// ISO 3166-1 alpha-2 country code (e.g., "US", "DE", "GB").
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub tax_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

impl BillingAddress {
    pub fn validate(&self) -> Result<(), String> {
        if !self.country.is_empty()
            && (self.country.len() != 2 || !self.country.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return Err("billing country must be a 2-letter ISO 3166-1 code".to_string());
        }
        if self.legal_name.len() > 256
            || self.line1.len() > 256
            || self.city.len() > 128
            || self.postal_code.len() > 32
        {
            return Err("billing address field exceeds maximum length".to_string());
        }
        if let Some(ref tid) = self.tax_id {
            if tid.len() > 64 {
                return Err("tax_id exceeds maximum length".to_string());
            }
        }
        if let Some(ref email) = self.email {
            if email.len() > 254 || (!email.is_empty() && !email.contains('@')) {
                return Err("invalid billing email".to_string());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    PayAsYouGo,
    Starter,
    Growth,
    Enterprise,
}

impl PlanTier {
    pub const ALL: [PlanTier; 4] = [
        PlanTier::PayAsYouGo,
        PlanTier::Starter,
        PlanTier::Growth,
        PlanTier::Enterprise,
    ];

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "pay_as_you_go" | "payg" | "payasyougo" | "on_demand" => Some(Self::PayAsYouGo),
            "starter" | "basic" => Some(Self::Starter),
            "growth" | "pro" | "team" => Some(Self::Growth),
            "enterprise" | "ent" => Some(Self::Enterprise),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PayAsYouGo => "pay_as_you_go",
            Self::Starter => "starter",
            Self::Growth => "growth",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::PayAsYouGo => "Pay As You Go",
            Self::Starter => "Starter",
            Self::Growth => "Growth",
            Self::Enterprise => "Enterprise",
        }
    }

    pub fn monthly_base_micro_usd(&self) -> u64 {
        match self {
            Self::PayAsYouGo => 0,
            Self::Starter => 29 * MICRO_USD_PER_USD,
            Self::Growth => 149 * MICRO_USD_PER_USD,
            Self::Enterprise => 999 * MICRO_USD_PER_USD,
        }
    }

    pub fn included_scans(&self) -> u64 {
        match self {
            Self::PayAsYouGo => 0,
            Self::Starter => 100,
            Self::Growth => 750,
            Self::Enterprise => 10_000,
        }
    }

    /// Discount expressed in basis points (100 bps = 1%, 10_000 bps = 100%).
    pub fn discount_bps(&self) -> u64 {
        match self {
            Self::PayAsYouGo => 0,
            Self::Starter => 1_000,
            Self::Growth => 2_500,
            Self::Enterprise => 4_000,
        }
    }

    /// Whether a plan's included-scan allowance covers the given operation.
    /// Prevents lower-tier included scans from absorbing expensive ComplianceReports.
    pub fn included_scan_eligible(&self, op: ScanOperation) -> bool {
        match self {
            Self::PayAsYouGo => false,
            Self::Starter => matches!(
                op,
                ScanOperation::Snippet | ScanOperation::StandardScan | ScanOperation::McpReport
            ),
            Self::Growth => matches!(
                op,
                ScanOperation::Snippet
                    | ScanOperation::StandardScan
                    | ScanOperation::McpReport
                    | ScanOperation::SecurityAudit
            ),
            Self::Enterprise => true,
        }
    }

    /// Max file count covered by one included scan (larger scans are billed metered).
    pub fn included_scan_max_files(&self) -> usize {
        match self {
            Self::PayAsYouGo => 0,
            Self::Starter => 250,
            Self::Growth => 1_000,
            Self::Enterprise => 10_000,
        }
    }

    /// Max LOC covered by one included scan (larger scans are billed metered).
    pub fn included_scan_max_loc(&self) -> usize {
        match self {
            Self::PayAsYouGo => 0,
            Self::Starter => 50_000,
            Self::Growth => 250_000,
            Self::Enterprise => 2_500_000,
        }
    }

    pub fn included_scan_allowed(&self, op: ScanOperation, files: usize, loc: usize) -> bool {
        self.included_scan_eligible(op)
            && files <= self.included_scan_max_files()
            && loc <= self.included_scan_max_loc()
    }
}

impl fmt::Display for PlanTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanOperation {
    Snippet,
    StandardScan,
    SecurityAudit,
    ComplianceReport,
    McpReport,
}

impl ScanOperation {
    pub const ALL: [ScanOperation; 5] = [
        ScanOperation::Snippet,
        ScanOperation::StandardScan,
        ScanOperation::SecurityAudit,
        ScanOperation::ComplianceReport,
        ScanOperation::McpReport,
    ];

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "snippet" | "scan_snippet" => Some(Self::Snippet),
            "standard_scan" | "standard" | "scan" => Some(Self::StandardScan),
            "security_audit" | "audit" | "security" => Some(Self::SecurityAudit),
            "compliance_report" | "compliance" | "report" => Some(Self::ComplianceReport),
            "mcp_report" | "mcp" => Some(Self::McpReport),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Snippet => "snippet",
            Self::StandardScan => "standard_scan",
            Self::SecurityAudit => "security_audit",
            Self::ComplianceReport => "compliance_report",
            Self::McpReport => "mcp_report",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Snippet => "Snippet Scan",
            Self::StandardScan => "Standard Directory Scan",
            Self::SecurityAudit => "Security Audit",
            Self::ComplianceReport => "Compliance Report",
            Self::McpReport => "MCP Report",
        }
    }

    pub fn base_micro_usd(&self) -> u64 {
        match self {
            Self::Snippet => 2_000,
            Self::StandardScan => 25_000,
            Self::SecurityAudit => 100_000,
            Self::ComplianceReport => 250_000,
            Self::McpReport => 50_000,
        }
    }

    pub fn per_file_micro_usd(&self) -> u64 {
        match self {
            Self::Snippet => 500,
            Self::StandardScan => 1_500,
            Self::SecurityAudit => 3_000,
            Self::ComplianceReport => 4_000,
            Self::McpReport => 2_000,
        }
    }

    pub fn per_1k_loc_micro_usd(&self) -> u64 {
        match self {
            Self::Snippet => 1_000,
            Self::StandardScan => 5_000,
            Self::SecurityAudit => 10_000,
            Self::ComplianceReport => 12_000,
            Self::McpReport => 6_000,
        }
    }

    /// Operation multiplier in basis points (10_000 bps = 1.00x).
    pub fn multiplier_bps(&self) -> u64 {
        match self {
            Self::Snippet => 10_000,
            Self::StandardScan => 10_000,
            Self::SecurityAudit => 15_000,
            Self::ComplianceReport => 20_000,
            Self::McpReport => 12_500,
        }
    }
}

impl fmt::Display for ScanOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanSpec {
    pub id: String,
    pub display_name: String,
    pub monthly_base_micro_usd: u64,
    pub monthly_base_display: String,
    pub included_scans: u64,
    pub included_scan_ops: Vec<String>,
    pub included_scan_max_files: usize,
    pub included_scan_max_loc: usize,
    pub discount_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationSpec {
    pub id: String,
    pub display_name: String,
    pub base_micro_usd: u64,
    pub base_display: String,
    pub per_file_micro_usd: u64,
    pub per_1k_loc_micro_usd: u64,
    pub multiplier_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingCatalog {
    pub version: String,
    pub currency: String,
    pub supported_currencies: Vec<String>,
    pub micro_usd_per_usd: u64,
    pub min_topup_micro_usd: u64,
    pub min_direct_charge_micro_usd: u64,
    pub sub_cent_policy: String,
    pub category_surcharge_micro_usd: u64,
    pub plans: Vec<PlanSpec>,
    pub operations: Vec<OperationSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanQuote {
    pub plan: PlanTier,
    pub operation: ScanOperation,
    pub file_count: usize,
    pub loc_estimate: usize,
    pub loc_blocks_1k: usize,
    pub category_count: usize,
    pub base_micro_usd: u64,
    pub files_micro_usd: u64,
    pub loc_micro_usd: u64,
    pub category_surcharge_micro_usd: u64,
    pub raw_subtotal_micro_usd: u64,
    pub multiplier_bps: u64,
    pub multiplied_micro_usd: u64,
    pub discount_bps: u64,
    pub discount_micro_usd: u64,
    pub total_micro_usd: u64,
    pub total_display: String,
}

pub fn pricing_catalog() -> PricingCatalog {
    let plans = PlanTier::ALL
        .iter()
        .map(|p| PlanSpec {
            id: p.as_str().to_string(),
            display_name: p.display_name().to_string(),
            monthly_base_micro_usd: p.monthly_base_micro_usd(),
            monthly_base_display: format_micro_usd(p.monthly_base_micro_usd()),
            included_scans: p.included_scans(),
            included_scan_ops: ScanOperation::ALL
                .iter()
                .filter(|op| p.included_scan_eligible(**op))
                .map(|op| op.as_str().to_string())
                .collect(),
            included_scan_max_files: p.included_scan_max_files(),
            included_scan_max_loc: p.included_scan_max_loc(),
            discount_bps: p.discount_bps(),
        })
        .collect();

    let operations = ScanOperation::ALL
        .iter()
        .map(|op| OperationSpec {
            id: op.as_str().to_string(),
            display_name: op.display_name().to_string(),
            base_micro_usd: op.base_micro_usd(),
            base_display: format_micro_usd(op.base_micro_usd()),
            per_file_micro_usd: op.per_file_micro_usd(),
            per_1k_loc_micro_usd: op.per_1k_loc_micro_usd(),
            multiplier_bps: op.multiplier_bps(),
        })
        .collect();

    PricingCatalog {
        version: "2026-02".to_string(),
        currency: "USD".to_string(),
        supported_currencies: Currency::ALL.iter().map(|c| c.code().to_string()).collect(),
        micro_usd_per_usd: MICRO_USD_PER_USD,
        min_topup_micro_usd: Currency::Usd.min_topup_micro(),
        min_direct_charge_micro_usd: Currency::Usd.min_direct_charge_micro(),
        sub_cent_policy: "prepaid_wallet_or_ceil_to_processor_minimum".to_string(),
        category_surcharge_micro_usd: CATEGORY_SURCHARGE_MICRO_USD,
        plans,
        operations,
    }
}

/// Pure integer micro-USD quote calculation (zero floating-point arithmetic).
pub fn estimate_scan_quote(
    plan: PlanTier,
    op: ScanOperation,
    file_count: usize,
    loc_estimate: usize,
    category_count: usize,
) -> ScanQuote {
    let effective_categories = category_count.max(1);
    let loc_blocks_1k = if loc_estimate == 0 {
        0
    } else {
        (loc_estimate - 1) / 1_000 + 1
    };

    let base_micro = op.base_micro_usd() as u128;
    let files_micro = (file_count as u128).saturating_mul(op.per_file_micro_usd() as u128);
    let loc_micro = (loc_blocks_1k as u128).saturating_mul(op.per_1k_loc_micro_usd() as u128);
    let cat_surcharge =
        ((effective_categories - 1) as u128).saturating_mul(CATEGORY_SURCHARGE_MICRO_USD as u128);

    let raw_subtotal = base_micro
        .saturating_add(files_micro)
        .saturating_add(loc_micro)
        .saturating_add(cat_surcharge);

    let multiplier_bps = op.multiplier_bps() as u128;
    let multiplied = raw_subtotal.saturating_mul(multiplier_bps) / BPS_DENOM;

    let discount_bps = plan.discount_bps() as u128;
    let discount = multiplied.saturating_mul(discount_bps) / BPS_DENOM;
    let total = multiplied.saturating_sub(discount);

    let clamp_u64 = |v: u128| -> u64 { v.min(u64::MAX as u128) as u64 };
    let total_micro_usd = clamp_u64(total);

    ScanQuote {
        plan,
        operation: op,
        file_count,
        loc_estimate,
        loc_blocks_1k,
        category_count: effective_categories,
        base_micro_usd: clamp_u64(base_micro),
        files_micro_usd: clamp_u64(files_micro),
        loc_micro_usd: clamp_u64(loc_micro),
        category_surcharge_micro_usd: clamp_u64(cat_surcharge),
        raw_subtotal_micro_usd: clamp_u64(raw_subtotal),
        multiplier_bps: op.multiplier_bps(),
        multiplied_micro_usd: clamp_u64(multiplied),
        discount_bps: plan.discount_bps(),
        discount_micro_usd: clamp_u64(discount),
        total_micro_usd,
        total_display: format_micro_usd(total_micro_usd),
    }
}

/// Formats integer micro-USD strictly without floats (e.g. `1_250_000` -> `"$1.25"`, `50_000_000` -> `"$50.00"`, `1_255_001` -> `"$1.255001"`).
pub fn format_micro_usd(micro: u64) -> String {
    format_micro_currency(micro, Currency::Usd)
}

/// Formats integer micro-units in the specified currency strictly without floats.
pub fn format_micro_currency(micro: u64, currency: Currency) -> String {
    let sym = currency.symbol();
    let major = micro / MICRO_USD_PER_USD;
    let rem = micro % MICRO_USD_PER_USD;
    if currency.minor_unit_decimals() == 0 {
        if rem == 0 {
            format!("{sym}{major}")
        } else {
            format!("{sym}{major}.{rem:06}")
        }
    } else if rem == 0 {
        format!("{sym}{major}.00")
    } else if rem % 10_000 == 0 {
        format!("{sym}{major}.{:02}", rem / 10_000)
    } else if rem % 100 == 0 {
        format!("{sym}{major}.{:04}", rem / 100)
    } else {
        format!("{sym}{major}.{rem:06}")
    }
}

/// Formats signed integer micro-USD without floats.
pub fn format_signed_micro_usd(micro: i64) -> String {
    format_signed_micro_currency(micro, Currency::Usd)
}

/// Formats signed integer micro-units in the specified currency without floats.
pub fn format_signed_micro_currency(micro: i64, currency: Currency) -> String {
    if micro < 0 {
        format!("-{}", format_micro_currency(micro.unsigned_abs(), currency))
    } else {
        format_micro_currency(micro as u64, currency)
    }
}

/// Strictly parses a non-negative decimal USD string (e.g. `"50"`, `"12.5"`, `"0.002500"`)
/// into integer micro-USD without using floating-point arithmetic.
pub fn parse_usd_to_micro_usd(input: &str) -> Result<u64, String> {
    let trimmed = input.trim().trim_start_matches('$');
    if trimmed.is_empty() {
        return Err("empty USD amount".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("USD amount must be non-negative".to_string());
    }
    let mut parts = trimmed.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err("invalid USD amount: multiple decimal points".to_string());
    }
    if whole_str.is_empty() && frac_str.map_or(true, str::is_empty) {
        return Err("invalid USD amount".to_string());
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid USD amount: non-digit in integer part".to_string());
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| "USD amount overflow".to_string())?
    };

    let frac_micro: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid USD amount: non-digit in fractional part".to_string());
            }
            if f.len() > 6 {
                return Err("USD amount supports at most 6 decimal places".to_string());
            }
            let mut val: u64 = f
                .parse::<u64>()
                .map_err(|_| "USD fractional amount overflow".to_string())?;
            for _ in 0..(6 - f.len()) {
                val = val
                    .checked_mul(10)
                    .ok_or_else(|| "USD fractional amount overflow".to_string())?;
            }
            val
        }
    };

    whole
        .checked_mul(MICRO_USD_PER_USD)
        .and_then(|v| v.checked_add(frac_micro))
        .ok_or_else(|| "USD amount overflow".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plan_and_operation_parsing() {
        assert_eq!(
            PlanTier::from_str("pay_as_you_go"),
            Some(PlanTier::PayAsYouGo)
        );
        assert_eq!(PlanTier::from_str("PAYG"), Some(PlanTier::PayAsYouGo));
        assert_eq!(PlanTier::from_str("starter"), Some(PlanTier::Starter));
        assert_eq!(PlanTier::from_str("Growth"), Some(PlanTier::Growth));
        assert_eq!(PlanTier::from_str("enterprise"), Some(PlanTier::Enterprise));
        assert_eq!(PlanTier::from_str("invalid"), None);

        assert_eq!(
            ScanOperation::from_str("snippet"),
            Some(ScanOperation::Snippet)
        );
        assert_eq!(
            ScanOperation::from_str("standard-scan"),
            Some(ScanOperation::StandardScan)
        );
        assert_eq!(
            ScanOperation::from_str("security_audit"),
            Some(ScanOperation::SecurityAudit)
        );
        assert_eq!(
            ScanOperation::from_str("compliance_report"),
            Some(ScanOperation::ComplianceReport)
        );
        assert_eq!(
            ScanOperation::from_str("mcp_report"),
            Some(ScanOperation::McpReport)
        );
        assert_eq!(ScanOperation::from_str("unknown"), None);
    }

    #[test]
    fn fx_conversion_rounds_up_and_fails_closed() {
        assert_eq!(parse_fx_rate("eur=0.92").unwrap(), (Currency::Eur, 920_000));
        for bad in ["EUR", "EUR=0", "EUR=-1", "USD=1", "XYZ=2", "EUR=abc"] {
            assert!(parse_fx_rate(bad).is_err(), "{bad}");
        }
        let billing = BillingDefaults {
            fx_rates: vec![(Currency::Eur, 920_000)],
            ..Default::default()
        };
        assert_eq!(billing.convert_from_usd(5, Currency::Usd), Ok(5));
        assert_eq!(billing.convert_from_usd(1, Currency::Eur), Ok(1));
        assert_eq!(
            billing.convert_from_usd(10_000_000, Currency::Eur),
            Ok(9_200_000)
        );
        assert!(billing.convert_from_usd(1, Currency::Jpy).is_err());
        assert!(BillingDefaults {
            currency: Currency::Jpy,
            ..billing
        }
        .validate()
        .is_err());
    }

    #[test]
    fn test_exact_integer_quote_math() {
        let q = estimate_scan_quote(
            PlanTier::PayAsYouGo,
            ScanOperation::StandardScan,
            10,
            2_500,
            1,
        );
        assert_eq!(q.loc_blocks_1k, 3);
        assert_eq!(q.raw_subtotal_micro_usd, 55_000);
        assert_eq!(q.multiplied_micro_usd, 55_000);
        assert_eq!(q.discount_micro_usd, 0);
        assert_eq!(q.total_micro_usd, 55_000);
        assert_eq!(q.total_display, "$0.0550");

        let q2 = estimate_scan_quote(PlanTier::Growth, ScanOperation::SecurityAudit, 10, 1_000, 3);
        assert_eq!(q2.raw_subtotal_micro_usd, 150_000);
        assert_eq!(q2.multiplied_micro_usd, 225_000);
        assert_eq!(q2.discount_micro_usd, 56_250);
        assert_eq!(q2.total_micro_usd, 168_750);
        assert_eq!(q2.total_display, "$0.168750");

        let q3 = estimate_scan_quote(PlanTier::Enterprise, ScanOperation::Snippet, 0, 0, 0);
        assert_eq!(q3.loc_blocks_1k, 0);
        assert_eq!(q3.category_count, 1);
        assert_eq!(q3.total_micro_usd, 1_200);
    }

    #[test]
    fn test_quote_overflow_safety() {
        let q = estimate_scan_quote(
            PlanTier::PayAsYouGo,
            ScanOperation::ComplianceReport,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(q.total_micro_usd, u64::MAX);
    }

    #[test]
    fn test_format_and_parse_usd() {
        assert_eq!(format_micro_usd(0), "$0.00");
        assert_eq!(format_micro_usd(50_000_000), "$50.00");
        assert_eq!(format_micro_usd(1_250_000), "$1.25");
        assert_eq!(format_micro_usd(1_255_000), "$1.2550");
        assert_eq!(format_micro_usd(1_255_001), "$1.255001");
        assert_eq!(format_signed_micro_usd(-150_000), "-$0.15");
        assert_eq!(format_micro_currency(500_000_000, Currency::Jpy), "¥500");
        assert_eq!(format_micro_currency(12_340_000, Currency::Eur), "€12.34");

        assert_eq!(parse_usd_to_micro_usd("50").unwrap(), 50_000_000);
        assert_eq!(parse_usd_to_micro_usd("$12.5").unwrap(), 12_500_000);
        assert_eq!(parse_usd_to_micro_usd("0.002500").unwrap(), 2_500);
        assert!(parse_usd_to_micro_usd("-1.00").is_err());
        assert!(parse_usd_to_micro_usd("1.2345678").is_err());
        assert!(parse_usd_to_micro_usd("abc").is_err());
        assert!(parse_usd_to_micro_usd("").is_err());
    }

    #[test]
    fn test_currency_rounding_and_tax() {
        let (cents_ceil, rounded_ceil) =
            micro_to_gateway_minor_units(2_500, Currency::Usd, RoundingMode::Ceil).unwrap();
        assert_eq!(cents_ceil, 1);
        assert_eq!(rounded_ceil, 10_000);

        let (cents_floor, _) =
            micro_to_gateway_minor_units(19_999, Currency::Usd, RoundingMode::Floor).unwrap();
        assert_eq!(cents_floor, 1);

        let (cents_half, _) =
            micro_to_gateway_minor_units(15_000, Currency::Usd, RoundingMode::HalfUp).unwrap();
        assert_eq!(cents_half, 2);

        let (yen, _) =
            micro_to_gateway_minor_units(1_500_000, Currency::Jpy, RoundingMode::Ceil).unwrap();
        assert_eq!(yen, 2);
        assert_eq!(
            gateway_minor_units_to_micro(250, Currency::Usd).unwrap(),
            2_500_000
        );

        let tax = TaxConfig {
            enabled: true,
            tax_name: "VAT".to_string(),
            rate_bps: 2_000,
            inclusive: false,
            jurisdiction: "DE".to_string(),
        };
        let bd = calculate_tax(10_000_000, &tax).unwrap();
        assert_eq!(bd.subtotal_micro, 10_000_000);
        assert_eq!(bd.tax_micro, 2_000_000);
        assert_eq!(bd.total_micro, 12_000_000);

        let inc_tax = TaxConfig {
            enabled: true,
            tax_name: "VAT".to_string(),
            rate_bps: 2_000,
            inclusive: true,
            jurisdiction: "DE".to_string(),
        };
        let bd_inc = calculate_tax(12_000_000, &inc_tax).unwrap();
        assert_eq!(bd_inc.subtotal_micro, 10_000_000);
        assert_eq!(bd_inc.tax_micro, 2_000_000);
        assert_eq!(bd_inc.total_micro, 12_000_000);

        assert!(calculate_tax(
            1_000,
            &TaxConfig {
                rate_bps: 10_001,
                enabled: true,
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn test_included_scan_eligibility_caps() {
        assert!(!PlanTier::PayAsYouGo.included_scan_allowed(ScanOperation::Snippet, 1, 10));
        assert!(PlanTier::Starter.included_scan_allowed(ScanOperation::StandardScan, 100, 10_000));
        assert!(!PlanTier::Starter.included_scan_allowed(ScanOperation::ComplianceReport, 1, 10));
        assert!(!PlanTier::Starter.included_scan_allowed(ScanOperation::StandardScan, 300, 10_000));
        assert!(PlanTier::Growth.included_scan_allowed(ScanOperation::SecurityAudit, 500, 100_000));
        assert!(!PlanTier::Growth.included_scan_allowed(
            ScanOperation::ComplianceReport,
            10,
            1_000
        ));
        assert!(PlanTier::Enterprise.included_scan_allowed(
            ScanOperation::ComplianceReport,
            1000,
            500_000
        ));
    }

    #[test]
    fn test_billing_address_validation() {
        let ok = BillingAddress {
            country: "US".to_string(),
            email: Some("billing@acme.example".to_string()),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        let bad = BillingAddress {
            country: "USA".to_string(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_catalog_contains_all_tiers_and_ops() {
        let cat = pricing_catalog();
        assert_eq!(cat.currency, "USD");
        assert_eq!(cat.micro_usd_per_usd, 1_000_000);
        assert_eq!(cat.plans.len(), 4);
        assert_eq!(cat.operations.len(), 5);
        assert!(cat.supported_currencies.contains(&"EUR".to_string()));
    }
}
