use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CORE_PER_CATEGORY: usize = 50;
pub const TARGET_PER_CATEGORY: usize = 20_000;
pub const EXPANDED_PER_CATEGORY: usize = TARGET_PER_CATEGORY - CORE_PER_CATEGORY;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    SecuritySecrets,
    LogicBugsFlaws,
    ErrorSwallowing,
    SuppressionsAllows,
    PerformanceResources,
    I18nTextPatterns,
}

impl Category {
    pub const ALL: [Category; 6] = [
        Category::SecuritySecrets,
        Category::LogicBugsFlaws,
        Category::ErrorSwallowing,
        Category::SuppressionsAllows,
        Category::PerformanceResources,
        Category::I18nTextPatterns,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::SecuritySecrets => "security-secrets",
            Category::LogicBugsFlaws => "logic-bugs-flaws",
            Category::ErrorSwallowing => "error-swallowing",
            Category::SuppressionsAllows => "suppressions-allows",
            Category::PerformanceResources => "performance-resources",
            Category::I18nTextPatterns => "i18n-text-patterns",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "security-secrets" | "security" => Some(Category::SecuritySecrets),
            "logic-bugs-flaws" | "logic" | "bugs" => Some(Category::LogicBugsFlaws),
            "error-swallowing" | "swallow" | "errors" => Some(Category::ErrorSwallowing),
            "suppressions-allows" | "suppressions" | "allows" | "allow" => {
                Some(Category::SuppressionsAllows)
            }
            "performance-resources" | "perf" | "performance" => {
                Some(Category::PerformanceResources)
            }
            "i18n-text-patterns" | "i18n" | "text" => Some(Category::I18nTextPatterns),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Core,
    Expanded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TierFilter {
    All,
    Core,
    Expanded,
}

impl TierFilter {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(TierFilter::All),
            "core" => Some(TierFilter::Core),
            "expanded" => Some(TierFilter::Expanded),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LangGroup {
    All,
    Rust,
    Ts,
    Js,
    Vue,
    Svelte,
    Astro,
    Python,
    Go,
    Java,
    Kotlin,
    Scala,
    C,
    Cpp,
    CSharp,
    FSharp,
    ObjC,
    Swift,
    Zig,
    Nim,
    Dart,
    Ruby,
    Php,
    Perl,
    Lua,
    Elixir,
    Erlang,
    Haskell,
    OCaml,
    Clojure,
    R,
    Julia,
    Solidity,
    GdScript,
    Shader,
    Sql,
    GraphQl,
    Shell,
    Iac,
    Style,
    Markup,
    Config,
    I18n,
    Docs,
}

impl LangGroup {
    pub const ALL_CODE: [LangGroup; 38] = [
        LangGroup::Rust,
        LangGroup::Ts,
        LangGroup::Js,
        LangGroup::Vue,
        LangGroup::Svelte,
        LangGroup::Astro,
        LangGroup::Python,
        LangGroup::Go,
        LangGroup::Java,
        LangGroup::Kotlin,
        LangGroup::Scala,
        LangGroup::C,
        LangGroup::Cpp,
        LangGroup::CSharp,
        LangGroup::FSharp,
        LangGroup::ObjC,
        LangGroup::Swift,
        LangGroup::Zig,
        LangGroup::Nim,
        LangGroup::Dart,
        LangGroup::Ruby,
        LangGroup::Php,
        LangGroup::Perl,
        LangGroup::Lua,
        LangGroup::Elixir,
        LangGroup::Erlang,
        LangGroup::Haskell,
        LangGroup::OCaml,
        LangGroup::Clojure,
        LangGroup::R,
        LangGroup::Julia,
        LangGroup::Solidity,
        LangGroup::GdScript,
        LangGroup::Shader,
        LangGroup::Sql,
        LangGroup::GraphQl,
        LangGroup::Shell,
        LangGroup::Iac,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LangGroup::All => "all",
            LangGroup::Rust => "rust",
            LangGroup::Ts => "ts",
            LangGroup::Js => "js",
            LangGroup::Vue => "vue",
            LangGroup::Svelte => "svelte",
            LangGroup::Astro => "astro",
            LangGroup::Python => "python",
            LangGroup::Go => "go",
            LangGroup::Java => "java",
            LangGroup::Kotlin => "kotlin",
            LangGroup::Scala => "scala",
            LangGroup::C => "c",
            LangGroup::Cpp => "cpp",
            LangGroup::CSharp => "csharp",
            LangGroup::FSharp => "fsharp",
            LangGroup::ObjC => "objc",
            LangGroup::Swift => "swift",
            LangGroup::Zig => "zig",
            LangGroup::Nim => "nim",
            LangGroup::Dart => "dart",
            LangGroup::Ruby => "ruby",
            LangGroup::Php => "php",
            LangGroup::Perl => "perl",
            LangGroup::Lua => "lua",
            LangGroup::Elixir => "elixir",
            LangGroup::Erlang => "erlang",
            LangGroup::Haskell => "haskell",
            LangGroup::OCaml => "ocaml",
            LangGroup::Clojure => "clojure",
            LangGroup::R => "r",
            LangGroup::Julia => "julia",
            LangGroup::Solidity => "solidity",
            LangGroup::GdScript => "gdscript",
            LangGroup::Shader => "shader",
            LangGroup::Sql => "sql",
            LangGroup::GraphQl => "graphql",
            LangGroup::Shell => "shell",
            LangGroup::Iac => "iac",
            LangGroup::Style => "style",
            LangGroup::Markup => "markup",
            LangGroup::Config => "config",
            LangGroup::I18n => "i18n",
            LangGroup::Docs => "docs",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexKind {
    Word,
    Substr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub category: Category,
    pub tier: Tier,
    pub severity: Severity,
    pub lang_group: LangGroup,
    pub index_kind: IndexKind,
    pub index_key: String,
    pub must_contain: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_substrings: Vec<String>,
    pub pattern: String,
    pub case_insensitive: bool,
    pub message: String,
}

impl Rule {
    pub fn full_regex_pattern(&self) -> String {
        if self.case_insensitive {
            format!("(?i){}", self.pattern)
        } else {
            self.pattern.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchSample {
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggeredRule {
    pub id: String,
    pub category: Category,
    pub tier: Tier,
    pub severity: Severity,
    pub lang_group: LangGroup,
    pub pattern: String,
    pub case_insensitive: bool,
    pub message: String,
    pub count: usize,
    pub samples: Vec<MatchSample>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CategoryStats {
    pub rules_total: usize,
    pub rules_triggered: usize,
    pub core_triggered: usize,
    pub expanded_triggered: usize,
    pub total_matches: usize,
    pub core_matches: usize,
    pub expanded_matches: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanMeta {
    pub total_rules: usize,
    pub scanned_files: usize,
    pub skipped_large_files: usize,
    pub candidate_rule_checks: usize,
    pub regex_executions: usize,
    pub elapsed_ms: u128,
    pub peak_rss_mb: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub meta: ScanMeta,
    pub category_stats: BTreeMap<String, CategoryStats>,
    pub lang_file_counts: BTreeMap<String, usize>,
    pub lang_match_counts: BTreeMap<String, usize>,
    pub triggered_rules_count: usize,
    pub total_matches: usize,
    pub triggered_rules: Vec<TriggeredRule>,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_file_bytes: u64,
    pub max_line_length: usize,
    pub max_samples_per_rule: usize,
    pub regex_cache_limit: usize,
    pub use_git_ls_files: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024,
            max_line_length: 2000,
            max_samples_per_rule: 5,
            regex_cache_limit: 4096,
            use_git_ls_files: true,
        }
    }
}
