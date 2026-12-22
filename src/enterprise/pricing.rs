use serde::{Deserialize, Serialize};
use std::fmt;

pub const MICRO_USD_PER_USD: u64 = 1_000_000;
const BPS_DENOM: u128 = 10_000;
const CATEGORY_SURCHARGE_MICRO_USD: u64 = 5_000;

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
    pub micro_usd_per_usd: u64,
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
        version: "2026-01".to_string(),
        currency: "USD".to_string(),
        micro_usd_per_usd: MICRO_USD_PER_USD,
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
    let cat_surcharge = ((effective_categories - 1) as u128)
        .saturating_mul(CATEGORY_SURCHARGE_MICRO_USD as u128);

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

/// Formats integer micro-USD strictly without floats (e.g. `1_250_000` -> `"$1.250000"`, `50_000_000` -> `"$50.00"`).
pub fn format_micro_usd(micro: u64) -> String {
    let dollars = micro / MICRO_USD_PER_USD;
    let rem = micro % MICRO_USD_PER_USD;
    if rem == 0 {
        format!("${dollars}.00")
    } else if rem % 10_000 == 0 {
        format!("${dollars}.{:02}", rem / 10_000)
    } else if rem % 100 == 0 {
        format!("${dollars}.{:04}", rem / 100)
    } else {
        format!("${dollars}.{rem:06}")
    }
}

/// Formats signed integer micro-USD without floats.
pub fn format_signed_micro_usd(micro: i64) -> String {
    if micro < 0 {
        format!("-{}", format_micro_usd(micro.unsigned_abs()))
    } else {
        format_micro_usd(micro as u64)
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
        assert_eq!(PlanTier::from_str("pay_as_you_go"), Some(PlanTier::PayAsYouGo));
        assert_eq!(PlanTier::from_str("PAYG"), Some(PlanTier::PayAsYouGo));
        assert_eq!(PlanTier::from_str("starter"), Some(PlanTier::Starter));
        assert_eq!(PlanTier::from_str("Growth"), Some(PlanTier::Growth));
        assert_eq!(PlanTier::from_str("enterprise"), Some(PlanTier::Enterprise));
        assert_eq!(PlanTier::from_str("invalid"), None);

        assert_eq!(ScanOperation::from_str("snippet"), Some(ScanOperation::Snippet));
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
        assert_eq!(ScanOperation::from_str("mcp_report"), Some(ScanOperation::McpReport));
        assert_eq!(ScanOperation::from_str("unknown"), None);
    }

    #[test]
    fn test_exact_integer_quote_math() {
        // StandardScan, PayAsYouGo, 10 files, 2500 LOC (3 blocks), 1 category:
        // base 25_000 + files 15_000 + loc 15_000 + cat 0 = 55_000, mult 1.0x, disc 0%
        let q = estimate_scan_quote(PlanTier::PayAsYouGo, ScanOperation::StandardScan, 10, 2_500, 1);
        assert_eq!(q.loc_blocks_1k, 3);
        assert_eq!(q.raw_subtotal_micro_usd, 55_000);
        assert_eq!(q.multiplied_micro_usd, 55_000);
        assert_eq!(q.discount_micro_usd, 0);
        assert_eq!(q.total_micro_usd, 55_000);
        assert_eq!(q.total_display, "$0.0550");

        // SecurityAudit, Growth (25% off), 10 files, 1000 LOC (1 block), 3 categories:
        // base 100_000 + files 30_000 + loc 10_000 + cat 10_000 = 150_000
        // mult 1.5x = 225_000
        // discount 25% = 56_250
        // total = 168_750
        let q2 = estimate_scan_quote(PlanTier::Growth, ScanOperation::SecurityAudit, 10, 1_000, 3);
        assert_eq!(q2.raw_subtotal_micro_usd, 150_000);
        assert_eq!(q2.multiplied_micro_usd, 225_000);
        assert_eq!(q2.discount_micro_usd, 56_250);
        assert_eq!(q2.total_micro_usd, 168_750);
        assert_eq!(q2.total_display, "$0.168750");

        // Zero LOC yields 0 blocks, 0 categories clamped to 1
        let q3 = estimate_scan_quote(PlanTier::Enterprise, ScanOperation::Snippet, 0, 0, 0);
        assert_eq!(q3.loc_blocks_1k, 0);
        assert_eq!(q3.category_count, 1);
        // base 2_000, 40% discount = 800, total = 1_200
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

        assert_eq!(parse_usd_to_micro_usd("50").unwrap(), 50_000_000);
        assert_eq!(parse_usd_to_micro_usd("$12.5").unwrap(), 12_500_000);
        assert_eq!(parse_usd_to_micro_usd("0.002500").unwrap(), 2_500);
        assert!(parse_usd_to_micro_usd("-1.00").is_err());
        assert!(parse_usd_to_micro_usd("1.2345678").is_err());
        assert!(parse_usd_to_micro_usd("abc").is_err());
        assert!(parse_usd_to_micro_usd("").is_err());
    }

    #[test]
    fn test_catalog_contains_all_tiers_and_ops() {
        let cat = pricing_catalog();
        assert_eq!(cat.currency, "USD");
        assert_eq!(cat.micro_usd_per_usd, 1_000_000);
        assert_eq!(cat.plans.len(), 4);
        assert_eq!(cat.operations.len(), 5);
    }
}
