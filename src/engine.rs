use crate::lang::{classify_file, discover_files};
use crate::model::{
    Category, CategoryStats, IndexKind, LangGroup, MatchSample, Rule, ScanConfig, ScanMeta,
    ScanReport, Tier, TriggeredRule,
};
use aho_corasick::AhoCorasick;
use memchr::memmem;
use regex::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

struct SubstrIndex {
    ac: AhoCorasick,
    buckets: Vec<Vec<usize>>,
}

struct RegexCache {
    limit: usize,
    map: FxHashMap<usize, Regex>,
}

impl RegexCache {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(64),
            map: FxHashMap::default(),
        }
    }

    fn get_or_compile(&mut self, rule_idx: usize, rule: &Rule) -> Option<&Regex> {
        if !self.map.contains_key(&rule_idx) {
            if self.map.len() >= self.limit {
                self.map.clear();
            }
            let pat = rule.full_regex_pattern();
            let compiled = Regex::new(&pat).ok()?;
            self.map.insert(rule_idx, compiled);
        }
        self.map.get(&rule_idx)
    }
}

#[derive(Debug, Clone)]
pub struct ValidationSummary {
    pub total: usize,
    pub invalid: usize,
    pub errors: Vec<String>,
    pub elapsed_ms: u128,
}

pub struct AuditEngine {
    rules: Vec<Rule>,
    word_index: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>>,
    substr_index: FxHashMap<LangGroup, SubstrIndex>,
}

impl AuditEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut word_index: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>> =
            FxHashMap::default();
        let mut substr_raw: FxHashMap<LangGroup, FxHashMap<String, Vec<usize>>> =
            FxHashMap::default();

        for (idx, rule) in rules.iter().enumerate() {
            match rule.index_kind {
                IndexKind::Word => {
                    word_index
                        .entry(rule.lang_group)
                        .or_default()
                        .entry(rule.index_key.clone())
                        .or_default()
                        .push(idx);
                }
                IndexKind::Substr => {
                    substr_raw
                        .entry(rule.lang_group)
                        .or_default()
                        .entry(rule.index_key.clone())
                        .or_default()
                        .push(idx);
                }
            }
        }

        let mut substr_index = FxHashMap::default();
        for (lg, map) in substr_raw {
            let mut patterns = Vec::with_capacity(map.len());
            let mut buckets = Vec::with_capacity(map.len());
            for (pat, bucket) in map {
                patterns.push(pat);
                buckets.push(bucket);
            }
            if let Ok(ac) = AhoCorasick::new(&patterns) {
                substr_index.insert(lg, SubstrIndex { ac, buckets });
            }
        }

        Self {
            rules,
            word_index,
            substr_index,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Compiles every pattern through Rust's linear-time regex engine without retaining
    /// compiled automata in memory so heap stays flat.
    pub fn validate_all(&self) -> ValidationSummary {
        let start = Instant::now();
        let mut invalid = 0usize;
        let mut errors = Vec::new();
        for rule in &self.rules {
            let pat = rule.full_regex_pattern();
            if let Err(err) = Regex::new(&pat) {
                invalid += 1;
                if errors.len() < 15 {
                    errors.push(format!("{}: {}", rule.id, err));
                }
            }
        }
        ValidationSummary {
            total: self.rules.len(),
            invalid,
            errors,
            elapsed_ms: start.elapsed().as_millis(),
        }
    }

    /// Scans a single in-memory text buffer as if it lived at `virtual_path`.
    pub fn scan_text(&self, virtual_path: &str, content: &str, config: &ScanConfig) -> Vec<TriggeredRule> {
        let mut cache = RegexCache::new(config.regex_cache_limit);
        let mut rule_hit_counts = vec![0usize; self.rules.len()];
        let mut rule_samples: FxHashMap<usize, Vec<MatchSample>> = FxHashMap::default();
        let mut candidate_rules = Vec::with_capacity(512);
        let mut seen_sub_pats = FxHashSet::default();
        let mut dummy_checks = 0usize;
        let mut dummy_execs = 0usize;

        self.scan_buffer(
            virtual_path,
            content,
            config,
            &mut cache,
            &mut candidate_rules,
            &mut seen_sub_pats,
            &mut rule_hit_counts,
            &mut rule_samples,
            &mut dummy_checks,
            &mut dummy_execs,
        );

        let mut triggered = Vec::new();
        for (idx, &count) in rule_hit_counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let rule = &self.rules[idx];
            triggered.push(TriggeredRule {
                id: rule.id.clone(),
                category: rule.category,
                tier: rule.tier,
                severity: rule.severity,
                lang_group: rule.lang_group,
                pattern: rule.pattern.clone(),
                case_insensitive: rule.case_insensitive,
                message: rule.message.clone(),
                count,
                samples: rule_samples.remove(&idx).unwrap_or_default(),
            });
        }
        triggered.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
        triggered
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_buffer(
        &self,
        rel_path: &str,
        content: &str,
        config: &ScanConfig,
        cache: &mut RegexCache,
        candidate_rules: &mut Vec<usize>,
        seen_sub_pats: &mut FxHashSet<usize>,
        rule_hit_counts: &mut [usize],
        rule_samples: &mut FxHashMap<usize, Vec<MatchSample>>,
        candidate_rule_checks: &mut usize,
        regex_executions: &mut usize,
    ) -> usize {
        let lang_groups = classify_file(rel_path);
        let lower_content = content.to_lowercase();
        let lower_bytes = lower_content.as_bytes();
        let word_tokens = extract_word_tokens(&lower_content);

        candidate_rules.clear();
        for &lg in &lang_groups {
            if let Some(word_map) = self.word_index.get(&lg) {
                for tok in &word_tokens {
                    if let Some(bucket) = word_map.get(*tok) {
                        candidate_rules.extend_from_slice(bucket);
                    }
                }
            }
            if let Some(sub_idx) = self.substr_index.get(&lg) {
                seen_sub_pats.clear();
                for m in sub_idx.ac.find_iter(lower_bytes) {
                    let pid = m.pattern().as_usize();
                    if seen_sub_pats.insert(pid) {
                        candidate_rules.extend_from_slice(&sub_idx.buckets[pid]);
                    }
                }
            }
        }

        if candidate_rules.is_empty() {
            return 0;
        }

        let mut lines: Option<Vec<&str>> = None;
        let mut lower_lines: Option<Vec<&str>> = None;
        let mut file_matches = 0usize;

        for &rule_idx in candidate_rules.iter() {
            let rule = &self.rules[rule_idx];
            *candidate_rule_checks += 1;

            if !rule.must_contain.is_empty()
                && memmem::find(lower_bytes, rule.must_contain.as_bytes()).is_none()
            {
                continue;
            }

            if lines.is_none() {
                lines = Some(content.lines().collect());
                lower_lines = Some(lower_content.lines().collect());
            }

            let Some(re) = cache.get_or_compile(rule_idx, rule) else {
                continue;
            };
            *regex_executions += 1;

            let file_lines = lines.as_ref().unwrap();
            let file_lower_lines = lower_lines.as_ref().unwrap();
            let line_count = file_lines.len().min(file_lower_lines.len());

            for line_idx in 0..line_count {
                let line = file_lines[line_idx];
                if line.is_empty() || line.len() > config.max_line_length {
                    continue;
                }
                let lower_line = file_lower_lines[line_idx].as_bytes();
                if !rule.must_contain.is_empty()
                    && memmem::find(lower_line, rule.must_contain.as_bytes()).is_none()
                {
                    continue;
                }
                if !rule.exclude_substrings.is_empty()
                    && rule
                        .exclude_substrings
                        .iter()
                        .any(|ex| memmem::find(lower_line, ex.as_bytes()).is_some())
                {
                    continue;
                }

                if re.is_match(line) {
                    rule_hit_counts[rule_idx] += 1;
                    file_matches += 1;
                    let samples = rule_samples.entry(rule_idx).or_default();
                    if samples.len() < config.max_samples_per_rule {
                        samples.push(MatchSample {
                            file: rel_path.to_string(),
                            line: line_idx + 1,
                            snippet: truncate_utf8(line.trim(), 140),
                        });
                    }
                }
            }
        }

        file_matches
    }

    pub fn scan_directory(&self, root: &Path, config: &ScanConfig) -> ScanReport {
        let start = Instant::now();
        let files = discover_files(root, config.use_git_ls_files);
        let mut cache = RegexCache::new(config.regex_cache_limit);

        let mut rule_hit_counts = vec![0usize; self.rules.len()];
        let mut rule_samples: FxHashMap<usize, Vec<MatchSample>> = FxHashMap::default();
        let mut lang_file_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut lang_match_counts: BTreeMap<String, usize> = BTreeMap::new();

        let mut scanned_files = 0usize;
        let mut skipped_large_files = 0usize;
        let mut candidate_rule_checks = 0usize;
        let mut regex_executions = 0usize;

        let mut candidate_rules: Vec<usize> = Vec::with_capacity(2048);
        let mut seen_sub_pats: FxHashSet<usize> = FxHashSet::default();

        for rel_path in &files {
            let abs_path = root.join(rel_path);
            let Ok(meta) = fs::metadata(&abs_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            if meta.len() > config.max_file_bytes {
                skipped_large_files += 1;
                continue;
            }

            let Ok(bytes) = fs::read(&abs_path) else {
                continue;
            };
            if memchr::memchr(0, &bytes).is_some() {
                continue;
            }
            let Ok(content) = String::from_utf8(bytes) else {
                continue;
            };

            scanned_files += 1;
            let primary_lang = classify_file(rel_path)[0].as_str().to_string();
            *lang_file_counts.entry(primary_lang.clone()).or_insert(0) += 1;

            let matches = self.scan_buffer(
                rel_path,
                &content,
                config,
                &mut cache,
                &mut candidate_rules,
                &mut seen_sub_pats,
                &mut rule_hit_counts,
                &mut rule_samples,
                &mut candidate_rule_checks,
                &mut regex_executions,
            );
            if matches > 0 {
                *lang_match_counts.entry(primary_lang).or_insert(0) += matches;
            }
        }

        let mut category_stats: BTreeMap<String, CategoryStats> = BTreeMap::new();
        for cat in Category::ALL {
            category_stats.insert(cat.as_str().to_string(), CategoryStats::default());
        }
        for rule in &self.rules {
            if let Some(st) = category_stats.get_mut(rule.category.as_str()) {
                st.rules_total += 1;
            }
        }

        let mut triggered_rules = Vec::new();
        let mut total_matches = 0usize;

        for (idx, &count) in rule_hit_counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let rule = &self.rules[idx];
            total_matches += count;
            if let Some(st) = category_stats.get_mut(rule.category.as_str()) {
                st.rules_triggered += 1;
                st.total_matches += count;
                match rule.tier {
                    Tier::Core => {
                        st.core_triggered += 1;
                        st.core_matches += count;
                    }
                    Tier::Expanded => {
                        st.expanded_triggered += 1;
                        st.expanded_matches += count;
                    }
                }
            }
            triggered_rules.push(TriggeredRule {
                id: rule.id.clone(),
                category: rule.category,
                tier: rule.tier,
                severity: rule.severity,
                lang_group: rule.lang_group,
                pattern: rule.pattern.clone(),
                case_insensitive: rule.case_insensitive,
                message: rule.message.clone(),
                count,
                samples: rule_samples.remove(&idx).unwrap_or_default(),
            });
        }

        triggered_rules.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));

        ScanReport {
            meta: ScanMeta {
                total_rules: self.rules.len(),
                scanned_files,
                skipped_large_files,
                candidate_rule_checks,
                regex_executions,
                elapsed_ms: start.elapsed().as_millis(),
                peak_rss_mb: read_peak_rss_mb(),
            },
            category_stats,
            lang_file_counts,
            lang_match_counts,
            triggered_rules_count: triggered_rules.len(),
            total_matches,
            triggered_rules,
        }
    }
}

fn extract_word_tokens(lower: &str) -> FxHashSet<&str> {
    let mut set = FxHashSet::default();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !is_word_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        if i > start {
            set.insert(&lower[start..i]);
        }
    }
    set
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

fn read_peak_rss_mb() -> Option<usize> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TierFilter, TARGET_PER_CATEGORY};
    use crate::rules::{build_rules, BuildOptions};

    #[test]
    fn builds_and_validates_120k_unique_patterns() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::All,
        });
        assert_eq!(built.rules.len(), TARGET_PER_CATEGORY * 6);
        assert_eq!(built.rules.len(), 120_000);

        let engine = AuditEngine::new(built.rules);
        let summary = engine.validate_all();
        assert_eq!(summary.total, 120_000);
        assert_eq!(
            summary.invalid, 0,
            "Invalid regexes found: {:?}",
            summary.errors
        );
    }

    #[test]
    fn detects_suppressions_swallowing_and_logic_bugs_across_languages() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        let rs_hits = engine.scan_text(
            "src/demo.rs",
            "#![allow(warnings)]\n#[allow(clippy::all)]\nfn f() { let _ = std::fs::write(\"a\", \"b\"); let x = Some(1).unwrap(); }\n",
            &cfg,
        );
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-001"));
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-003"));
        assert!(rs_hits.iter().any(|h| h.id == "SUP-CORE-004"));
        assert!(rs_hits.iter().any(|h| h.id == "SWL-CORE-006"));
        assert!(rs_hits.iter().any(|h| h.id == "LOG-CORE-020"));

        let py_hits = engine.scan_text(
            "app.py",
            "def f(items=[]): # noqa: B006\n    try:\n        pass\n    except:\n        pass\n",
            &cfg,
        );
        assert!(py_hits.iter().any(|h| h.id == "SUP-CORE-016"));
        assert!(py_hits.iter().any(|h| h.id == "SWL-CORE-012"));
        assert!(py_hits.iter().any(|h| h.id == "LOG-CORE-024"));

        let go_hits = engine.scan_text(
            "main.go",
            "//nolint:errcheck\n_ = file.Close()\n",
            &cfg,
        );
        assert!(go_hits.iter().any(|h| h.id == "SUP-CORE-022"));
        assert!(go_hits.iter().any(|h| h.id == "SWL-CORE-015"));

        let sh_hits = engine.scan_text(
            "run.sh",
            "# shellcheck disable=SC2086\nrm -rf $TMPDIR 2>/dev/null || true\n",
            &cfg,
        );
        assert!(sh_hits.iter().any(|h| h.id == "SUP-CORE-041"));
        assert!(sh_hits.iter().any(|h| h.id == "SWL-CORE-035"));
        assert!(sh_hits.iter().any(|h| h.id == "SWL-CORE-036"));
        assert!(sh_hits.iter().any(|h| h.id == "LOG-CORE-048"));
    }
}
