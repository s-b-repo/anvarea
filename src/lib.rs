pub mod anti_re;
pub mod crypto;
pub mod engine;
pub mod enterprise;
pub mod gui;
pub mod lang;
pub mod mcp;
pub mod mcp_reports;
pub mod model;
pub mod output;
pub mod rules;
pub mod security_audit;

pub use anti_re::{
    collect_telemetry, compute_rule_merkle_root, current_binary_sha256, deobfuscate_xor,
    derive_watermark_id, embed_watermark, enforce_anti_re, extract_watermark, machine_fingerprint,
    now_epoch_s, open_rule_pack, reassemble_secret_shards, seal_rule_pack, split_secret_shards,
    verify_watermark, AntiReTelemetry, ClockGuard, EncryptedRulePack,
};
pub use crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, ct_eq, ed25519_generate_keypair,
    ed25519_keypair_from_seed, ed25519_verify, hex_decode, hex_encode, hkdf_sha256, hmac_sha256,
    random_bytes, random_hex, sha256, sha256_hex, CryptoError, Ed25519Keypair, SecretBytes,
};
pub use engine::{filter_scan_report, AuditEngine, ValidationSummary};
pub use enterprise::{
    admin_add_allowlist, admin_add_credits, admin_create_tenant, admin_get_ledger,
    admin_list_alerts, admin_revoke_license, estimate_scan_quote, format_micro_usd,
    format_signed_micro_usd, parse_usd_to_micro_usd, pricing_catalog, serve_enterprise,
    verify_ledger_entries, verify_offline_license, verify_scan_receipt, AllowlistEntry,
    ArchivedReport, ClientConfig, DeviceSeat, EnterpriseClient, EnterpriseServerHandle,
    EnterpriseStore, InvoiceLineItem, LedgerEntry, LicenseRecord, OperationSpec, PlanSpec,
    PlanTier, PricingCatalog, ScanCompletionPayload, ScanOperation, ScanQuote, SecurityAlert,
    ServerConfig, SignedChallenge, SignedScanPermit, SignedScanReceipt, StoreError, TenantInvoice,
    TenantRecord, VerifiedScanSession, MICRO_USD_PER_USD,
};
pub use gui::{serve_gui, GuiOptions};
pub use lang::{classify_file, compute_comment_flags, discover_files, is_comment_line};
pub use mcp::McpServer;
pub use mcp_reports::{
    build_support_bundle, compliance_frameworks_catalog, csv_cell, escape_html,
    format_support_bundle_markdown, generate_compliance_report, generate_diff_report,
    sanitize_json_secrets, verify_report_integrity, ComplianceFramework, GeneratedReport,
    ReportFormat, ReportOptions,
};
pub use model::{
    Category, CategoryStats, IndexKind, LangGroup, LineScope, MatchSample, Rule, ScanConfig,
    ScanMeta, ScanReport, Severity, Tier, TierFilter, TriggeredRule, CORE_PER_CATEGORY,
    EXPANDED_PER_CATEGORY, TARGET_PER_CATEGORY,
};
pub use output::{
    format_compact, format_markdown, format_pretty, format_sarif, should_use_color, to_sarif_value,
    OutputFormat,
};
pub use rules::{
    build_rules, build_rules_checked, export_rules_ndjson, load_custom_rules_ndjson, BuildOptions,
    BuiltRules, RulePack, RuleSpec,
};
pub use security_audit::{
    format_security_audit_markdown, format_security_audit_pretty, format_security_audit_sarif,
    run_security_audit, CweBreakdownEntry, SecurityAuditReport, SecurityPostureFinding,
};
