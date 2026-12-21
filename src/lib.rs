pub mod engine;
pub mod lang;
pub mod model;
pub mod rules;

pub use engine::{AuditEngine, ValidationSummary};
pub use lang::{classify_file, discover_files};
pub use model::{
    Category, CategoryStats, IndexKind, LangGroup, MatchSample, Rule, ScanConfig, ScanMeta,
    ScanReport, Severity, Tier, TierFilter, TriggeredRule, CORE_PER_CATEGORY,
    EXPANDED_PER_CATEGORY, TARGET_PER_CATEGORY,
};
pub use rules::{build_rules, export_rules_ndjson, BuildOptions, BuiltRules, RulePack};
