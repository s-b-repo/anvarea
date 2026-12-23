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
pub mod platform;
pub mod rules;
pub mod security_audit;
mod structure;

pub use anti_re::{
    collect_telemetry, compute_rule_merkle_root, compute_rule_merkle_root_from_rules,
    current_binary_sha256, current_binary_sha256_checked, deobfuscate_xor, deobfuscate_xor_secret,
    derive_watermark_id, derive_watermark_id_keyed, embed_watermark, embed_watermark_checked,
    enforce_anti_re, extract_watermark, harden_process_dumpable, machine_fingerprint, now_epoch_s,
    open_rule_pack, open_rule_pack_v2, reassemble_secret_shards, seal_rule_pack, seal_rule_pack_v2,
    sign_binary_manifest, split_secret_shards, split_secret_shards_secret, try_now_epoch_s,
    verify_binary_manifest, verify_watermark, AntiReTelemetry, BinaryManifest, ClockGuard,
    EncryptedRulePack,
};
pub use crypto::{
    chacha20_poly1305_decrypt, chacha20_poly1305_decrypt_secret, chacha20_poly1305_encrypt, ct_eq,
    ct_eq_hashed, ed25519_generate_keypair, ed25519_keypair_from_seed, ed25519_verify, hex_decode,
    hex_encode, hkdf_sha256, hmac_sha256, random_bytes, random_hex, random_secret, sha256,
    sha256_hex, try_chacha20_poly1305_encrypt, try_hkdf_sha256, CryptoError, Ed25519Keypair,
    SecretBytes,
};
pub use engine::{
    apply_baseline, build_baseline, cap_samples, filter_scan_report, sample_fingerprint,
    AuditEngine, BaselineEntry, BaselineFile, ValidationSummary,
};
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
pub use lang::{
    classify_file, classify_source, compute_comment_flags, discover_files, is_comment_line,
};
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
    apply_security_baseline, build_security_baseline, format_security_audit_markdown,
    format_security_audit_pretty, format_security_audit_sarif, run_security_audit,
    CweBreakdownEntry, SecurityAuditReport, SecurityPostureFinding,
};
