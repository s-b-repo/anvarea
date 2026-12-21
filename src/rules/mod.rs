pub mod logic;
pub mod perf;
pub mod security;
pub mod suppressions;
pub mod swallowing;
pub mod text_i18n;

use crate::model::{
    Category, IndexKind, LangGroup, Rule, Severity, Tier, TierFilter, CORE_PER_CATEGORY,
    EXPANDED_PER_CATEGORY,
};
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, Write};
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
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            category: None,
            tier: TierFilter::All,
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
}

#[allow(clippy::too_many_arguments)]
pub fn make_rule(
    id: String,
    category: Category,
    tier: Tier,
    severity: Severity,
    lang_group: LangGroup,
    index_kind: IndexKind,
    index_key: &str,
    must_contain: &str,
    exclude_substrings: &[&str],
    pattern: String,
    case_insensitive: bool,
    message: String,
) -> Rule {
    Rule {
        id,
        category,
        tier,
        severity,
        lang_group,
        index_kind,
        index_key: index_key.to_ascii_lowercase(),
        must_contain: must_contain.to_ascii_lowercase(),
        exclude_substrings: exclude_substrings
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        pattern,
        case_insensitive,
        message,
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

pub fn build_rules(options: &BuildOptions) -> BuiltRules {
    let packs: Vec<Box<dyn RulePack>> = vec![
        Box::new(security::SecurityRulePack),
        Box::new(logic::LogicBugsRulePack),
        Box::new(swallowing::ErrorSwallowingRulePack),
        Box::new(suppressions::SuppressionsRulePack),
        Box::new(perf::PerfRulePack),
        Box::new(text_i18n::TextI18nRulePack),
    ];

    let mut rules = Vec::with_capacity(120_000);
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
                let exp = pack.expanded_rules(&core);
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

    BuiltRules { rules, counts }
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
