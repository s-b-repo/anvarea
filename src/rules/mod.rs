pub mod concurrency;
pub mod logic;
pub mod perf;
pub mod quality;
pub mod security;
pub mod suppressions;
pub mod swallowing;
pub(crate) mod targeted;
pub mod text_i18n;

use crate::model::{
    Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier, TierFilter, CORE_PER_CATEGORY,
    EXPANDED_PER_CATEGORY,
};
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

pub trait RulePack {
    fn category(&self) -> Category;
    fn core_rules(&self) -> Vec<Rule>;
    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule>;
}

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub category: Option<Category>,
    pub tier: TierFilter,
    pub custom_rules_path: Option<std::path::PathBuf>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            category: None,
            tier: TierFilter::All,
            custom_rules_path: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CategoryBuildCount {
    pub core: usize,
    pub expanded: usize,
    pub total: usize,
}

pub struct BuiltRules {
    pub rules: Vec<Rule>,
    pub counts: BTreeMap<String, CategoryBuildCount>,
    pub custom_loaded: usize,
}

pub struct RuleSpec<'a> {
    pub id: String,
    pub category: Category,
    pub tier: Tier,
    pub severity: Severity,
    pub lang_group: LangGroup,
    pub index_kind: IndexKind,
    pub index_key: &'a str,
    pub must_contain: &'a str,
    pub exclude_substrings: &'a [&'a str],
    pub scope: LineScope,
    pub pattern: String,
    pub case_insensitive: bool,
    pub message: String,
}

impl<'a> RuleSpec<'a> {
    pub fn build(self) -> Rule {
        Rule {
            id: self.id,
            category: self.category,
            tier: self.tier,
            severity: self.severity,
            lang_group: self.lang_group,
            index_kind: self.index_kind,
            index_key: self.index_key.to_ascii_lowercase(),
            extra_index_keys: Vec::new(),
            must_contain: self.must_contain.to_ascii_lowercase(),
            exclude_substrings: self
                .exclude_substrings
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            scope: self.scope,
            pattern: self.pattern,
            case_insensitive: self.case_insensitive,
            message: self.message,
        }
    }
}

pub fn dedupe_key(rule: &Rule) -> String {
    format!(
        "{}\0{}\0{}",
        rule.lang_group.as_str(),
        rule.pattern,
        rule.case_insensitive
    )
}

pub fn push_unique(
    out: &mut Vec<Rule>,
    seen: &mut FxHashSet<String>,
    limit: usize,
    rule: Rule,
) -> bool {
    if out.len() >= limit {
        return false;
    }
    let key = dedupe_key(&rule);
    if !seen.insert(key) {
        return true;
    }
    out.push(rule);
    out.len() < limit
}

pub fn load_custom_rules_ndjson(path: &Path) -> io::Result<Vec<Rule>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut rules = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut rule: Rule = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Custom rule line {} invalid JSON: {e}", idx + 1),
            )
        })?;
        rule.index_key = rule.index_key.to_ascii_lowercase();
        for key in &mut rule.extra_index_keys {
            key.make_ascii_lowercase();
        }
        rule.must_contain = rule.must_contain.to_ascii_lowercase();
        rule.exclude_substrings = rule
            .exclude_substrings
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        rules.push(rule);
    }
    Ok(rules)
}

pub fn build_rules_checked(options: &BuildOptions) -> io::Result<BuiltRules> {
    let mut built = build_rules_builtin(options);
    if let Some(custom_path) = &options.custom_rules_path {
        let custom = load_custom_rules_ndjson(custom_path)?;
        built.custom_loaded = custom.len();
        built.rules.extend(custom);
    }
    Ok(built)
}

pub fn try_build_rules(options: &BuildOptions) -> io::Result<BuiltRules> {
    build_rules_checked(options)
}

pub fn build_rules(options: &BuildOptions) -> BuiltRules {
    match build_rules_checked(options) {
        Ok(b) => b,
        Err(err) => {
            if let Some(custom_path) = &options.custom_rules_path {
                eprintln!(
                    "warning: failed to load custom rules from '{}': {err}; falling back to built-in rules",
                    custom_path.display()
                );
            } else {
                eprintln!("warning: failed to build rules: {err}; falling back to built-in rules");
            }
            build_rules_builtin(options)
        }
    }
}

fn build_rules_builtin(options: &BuildOptions) -> BuiltRules {
    let packs: Vec<Box<dyn RulePack>> = vec![
        Box::new(security::SecurityRulePack),
        Box::new(logic::LogicBugsRulePack),
        Box::new(swallowing::ErrorSwallowingRulePack),
        Box::new(suppressions::SuppressionsRulePack),
        Box::new(perf::PerfRulePack),
        Box::new(quality::CodeQualityRulePack),
        Box::new(concurrency::ConcurrencyMemoryRulePack),
        Box::new(text_i18n::TextI18nRulePack),
    ];

    let mut rules = Vec::with_capacity(160_000);
    let mut counts = BTreeMap::new();

    for pack in packs {
        let cat = pack.category();
        if let Some(filter) = options.category {
            if filter != cat {
                continue;
            }
        }
        let core = pack.core_rules();
        assert_eq!(
            core.len(),
            CORE_PER_CATEGORY,
            "Category {} expected {} core rules, got {}",
            cat.as_str(),
            CORE_PER_CATEGORY,
            core.len()
        );

        let expanded = match options.tier {
            TierFilter::Core => Vec::new(),
            TierFilter::Expanded | TierFilter::All => {
                let mut exp = pack.expanded_rules(&core);
                if cat != Category::SecuritySecrets {
                    let targeted = targeted::targeted_rules(cat);
                    exp.truncate(EXPANDED_PER_CATEGORY - targeted.len());
                    exp.extend(targeted);
                }
                assert_eq!(
                    exp.len(),
                    EXPANDED_PER_CATEGORY,
                    "Category {} expected {} expanded rules, got {}",
                    cat.as_str(),
                    EXPANDED_PER_CATEGORY,
                    exp.len()
                );
                exp
            }
        };

        let mut c_count = CategoryBuildCount::default();
        match options.tier {
            TierFilter::Core => {
                c_count.core = core.len();
                c_count.total = core.len();
                rules.extend(core);
            }
            TierFilter::Expanded => {
                c_count.expanded = expanded.len();
                c_count.total = expanded.len();
                rules.extend(expanded);
            }
            TierFilter::All => {
                c_count.core = core.len();
                c_count.expanded = expanded.len();
                c_count.total = core.len() + expanded.len();
                rules.extend(core);
                rules.extend(expanded);
            }
        }
        counts.insert(cat.as_str().to_string(), c_count);
    }

    targeted::apply_extra_keys(&mut rules);

    BuiltRules {
        rules,
        counts,
        custom_loaded: 0,
    }
}

pub fn export_rules_ndjson(rules: &[Rule], out_path: &Path) -> io::Result<()> {
    let file = File::create(out_path)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    for rule in rules {
        serde_json::to_writer(&mut writer, rule).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()
}
