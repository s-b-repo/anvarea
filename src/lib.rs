pub mod engine;
pub mod gui;
pub mod lang;
pub mod mcp;
pub mod model;
pub mod output;
pub mod rules;
pub mod security_audit;

pub use engine::{filter_scan_report, AuditEngine, ValidationSummary};
pub use gui::{serve_gui, GuiOptions};
pub use lang::{classify_file, compute_comment_flags, discover_files, is_comment_line};
pub use mcp::McpServer;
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
