use crate::crypto::sha256_hex;
use crate::lang::{
    classify_source, compute_comment_flags_and_code, discover_files, match_rust_raw_string_start,
    normalize_rel_path, strip_trailing_comment, LexedLine,
};
use crate::model::{
    Category, CategoryStats, IndexKind, LangGroup, LineScope, MatchSample, Rule, ScanConfig,
    ScanMeta, ScanReport, Severity, Tier, TriggeredRule,
};
use crate::structure::{join_lines, line_contexts, Join, LineContext};
use aho_corasick::AhoCorasick;
use memchr::memmem;
use regex::bytes::{Regex, RegexBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

/// Upper bound for automatic worker selection; each worker holds its own regex cache and counters.
const MAX_AUTO_WORKERS: usize = 8;

fn worker_count(requested: usize, items: usize) -> usize {
    let wanted = if requested > 0 {
        requested
    } else {
        thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(MAX_AUTO_WORKERS)
    };
    wanted.clamp(1, items.max(1))
}

struct SubstrIndex {
    ac: AhoCorasick,
    buckets: Vec<Vec<usize>>,
}

struct LruNode {
    rule_idx: usize,
    regex: Regex,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Strictly bounded O(1) LRU cache for compiled linear-time regexes (zero `unsafe`).
struct RegexCache {
    limit: usize,
    map: FxHashMap<usize, usize>,
    nodes: Vec<LruNode>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl RegexCache {
    fn new(limit: usize) -> Self {
        let cap = limit.max(64);
        Self {
            limit: cap,
            map: FxHashMap::default(),
            nodes: Vec::with_capacity(cap.min(256)),
            free: Vec::new(),
            head: None,
            tail: None,
        }
    }

    fn compile_rule(rule: &Rule) -> Result<Regex, regex::Error> {
        RegexBuilder::new(&rule.pattern)
            .case_insensitive(rule.case_insensitive)
            .unicode(rule.needs_unicode())
            .dfa_size_limit(128 * 1024)
            .size_limit(2 * 1024 * 1024)
            .build()
    }

    fn detach(&mut self, slot: usize) {
        let prev = self.nodes[slot].prev;
        let next = self.nodes[slot].next;
        if let Some(p) = prev {
            self.nodes[p].next = next;
        } else if self.head == Some(slot) {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].prev = prev;
        } else if self.tail == Some(slot) {
            self.tail = prev;
        }
        self.nodes[slot].prev = None;
        self.nodes[slot].next = None;
    }

    fn push_front(&mut self, slot: usize) {
        self.nodes[slot].prev = None;
        self.nodes[slot].next = self.head;
        if let Some(h) = self.head {
            self.nodes[h].prev = Some(slot);
        } else {
            self.tail = Some(slot);
        }
        self.head = Some(slot);
    }

    fn get_or_compile(&mut self, rule_idx: usize, rule: &Rule) -> Option<&Regex> {
        if let Some(&slot) = self.map.get(&rule_idx) {
            if self.head != Some(slot) {
                self.detach(slot);
                self.push_front(slot);
            }
            return Some(&self.nodes[slot].regex);
        }

        let compiled = Self::compile_rule(rule).ok()?;
        let slot = if self.map.len() >= self.limit {
            if let Some(evict_slot) = self.tail {
                let evicted_key = self.nodes[evict_slot].rule_idx;
                self.detach(evict_slot);
                self.map.remove(&evicted_key);
                self.nodes[evict_slot].rule_idx = rule_idx;
                self.nodes[evict_slot].regex = compiled;
                evict_slot
            } else {
                let s = self.nodes.len();
                self.nodes.push(LruNode {
                    rule_idx,
                    regex: compiled,
                    prev: None,
                    next: None,
                });
                s
            }
        } else if let Some(reuse) = self.free.pop() {
            self.nodes[reuse].rule_idx = rule_idx;
            self.nodes[reuse].regex = compiled;
            reuse
        } else {
            let s = self.nodes.len();
            self.nodes.push(LruNode {
                rule_idx,
                regex: compiled,
                prev: None,
                next: None,
            });
            s
        };

        self.push_front(slot);
        self.map.insert(rule_idx, slot);
        Some(&self.nodes[slot].regex)
    }

    #[cfg(test)]
    fn contains(&self, rule_idx: usize) -> bool {
        self.map.contains_key(&rule_idx)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

struct PendingYamlLoad {
    rule_idx: usize,
    loader_name: String,
    sample: OrderedSample,
}

/// A sample tagged with its file's position in the sorted file list, so results merged from
/// several workers are identical to a sequential scan.
struct OrderedSample {
    file_idx: usize,
    sample: MatchSample,
}

#[derive(Default)]
struct InlineSuppression {
    all_non_security: bool,
    rule_ids: FxHashSet<String>,
}

impl InlineSuppression {
    fn suppresses(&self, rule_id: &str, category: Category) -> bool {
        if self.all_non_security && category != Category::SecuritySecrets {
            return true;
        }
        self.rule_ids.contains(&rule_id.to_ascii_uppercase())
    }
}

struct PreparedFileLines<'a> {
    raw_lines: Vec<&'a str>,
    /// Lower-cased raw lines without whitespace, for prefilter lookups.
    squeezed_lines: Vec<Cow<'a, str>>,
    comment_flags: Vec<bool>,
    code_lines: Vec<LexedLine<'a>>,
    inline_sups: FxHashMap<usize, InlineSuppression>,
}

struct Hit {
    rule_idx: usize,
    line_idx: usize,
    start: usize,
    end: usize,
    suppressed: bool,
    /// Loader class of a `yaml.load` call, judged once every file has been read.
    yaml_loader: Option<String>,
}

impl Hit {
    /// Whether the two matches share at least half of the shorter one.
    fn covers_most_of(&self, other: &Hit) -> bool {
        let shared = self.end.min(other.end) as i64 - self.start.max(other.start) as i64;
        let shorter = (self.end - self.start).min(other.end - other.start) as i64;
        shared > 0 && shared * 2 >= shorter
    }
}

/// Core rules from different categories that describe the same defect at the same place.
const SAME_ISSUE: &[(&str, &str)] = &[
    ("SEC-EXT-005", "CON-CORE-009"),
    ("SEC-CORE-031", "CON-CORE-010"),
    ("SEC-EXT-006", "CON-CORE-010"),
    ("SEC-EXT-007", "CON-CORE-010"),
    ("LOG-CORE-004", "CON-CORE-022"),
    ("LOG-CORE-019", "CON-CORE-027"),
    ("LOG-CORE-022", "CON-CORE-003"),
    ("LOG-CORE-023", "CON-CORE-007"),
    ("LOG-CORE-031", "CON-CORE-034"),
    ("LOG-CORE-032", "CON-CORE-037"),
    ("LOG-CORE-033", "CON-CORE-039"),
    ("PERF-CORE-010", "CON-CORE-024"),
    ("PERF-CORE-032", "CON-CORE-035"),
    ("PERF-CORE-037", "CON-CORE-042"),
    ("PERF-CORE-040", "QUA-CORE-047"),
];

struct ScanState {
    file_idx: usize,
    cache: RegexCache,
    candidate_rules: Vec<usize>,
    seen_sub_pats: FxHashSet<usize>,
    rule_hit_counts: Vec<usize>,
    rule_samples: FxHashMap<usize, Vec<OrderedSample>>,
    candidate_rule_checks: usize,
    regex_executions: usize,
    suppressed_inline_count: usize,
    safe_yaml_loaders: FxHashSet<String>,
    unsafe_yaml_loaders: FxHashSet<String>,
    pending_yaml_loads: Vec<PendingYamlLoad>,
}

impl ScanState {
    fn new(num_rules: usize, cache_limit: usize) -> Self {
        Self {
            file_idx: 0,
            cache: RegexCache::new(cache_limit),
            candidate_rules: Vec::with_capacity(2048),
            seen_sub_pats: FxHashSet::default(),
            rule_hit_counts: vec![0usize; num_rules],
            rule_samples: FxHashMap::default(),
            candidate_rule_checks: 0,
            regex_executions: 0,
            suppressed_inline_count: 0,
            safe_yaml_loaders: FxHashSet::default(),
            unsafe_yaml_loaders: FxHashSet::default(),
            pending_yaml_loads: Vec::new(),
        }
    }

    /// Folds another worker's results into this one. Call `finish_samples` once all are merged.
    fn merge(&mut self, other: ScanState) {
        for (mine, theirs) in self.rule_hit_counts.iter_mut().zip(other.rule_hit_counts) {
            *mine += theirs;
        }
        for (rule_idx, samples) in other.rule_samples {
            self.rule_samples
                .entry(rule_idx)
                .or_default()
                .extend(samples);
        }
        self.candidate_rule_checks += other.candidate_rule_checks;
        self.regex_executions += other.regex_executions;
        self.suppressed_inline_count += other.suppressed_inline_count;
        self.safe_yaml_loaders.extend(other.safe_yaml_loaders);
        self.unsafe_yaml_loaders.extend(other.unsafe_yaml_loaders);
        self.pending_yaml_loads.extend(other.pending_yaml_loads);
    }

    /// Resolves deferred YAML findings, then orders samples by file and line and applies the cap.
    /// Each worker visits files in increasing order and keeps its own first `max` samples, so the
    /// overall first `max` are always present here.
    fn finish_samples(&mut self, max_samples_per_rule: usize) -> usize {
        let added = self.finalize_pending_yaml_loads();
        for samples in self.rule_samples.values_mut() {
            samples.sort_by_key(|s| (s.file_idx, s.sample.line));
            samples.truncate(max_samples_per_rule);
        }
        added
    }

    fn finalize_pending_yaml_loads(&mut self) -> usize {
        let mut added = 0usize;
        for pending in self.pending_yaml_loads.drain(..) {
            let is_safe = self.safe_yaml_loaders.contains(&pending.loader_name)
                && !self.unsafe_yaml_loaders.contains(&pending.loader_name);
            if is_safe {
                continue;
            }
            self.rule_hit_counts[pending.rule_idx] += 1;
            added += 1;
            self.rule_samples
                .entry(pending.rule_idx)
                .or_default()
                .push(pending.sample);
        }
        added
    }
}

fn take_samples(
    samples: &mut FxHashMap<usize, Vec<OrderedSample>>,
    rule_idx: usize,
) -> Vec<MatchSample> {
    samples
        .remove(&rule_idx)
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.sample)
        .collect()
}

/// Per-thread accumulator for `scan_directory`.
struct ScanWorker {
    state: ScanState,
    lang_file_counts: BTreeMap<String, usize>,
    lang_match_counts: BTreeMap<String, usize>,
    scanned_files: usize,
    skipped_large_files: usize,
    skipped_binary_files: usize,
    skipped_non_utf8_files: usize,
}

impl ScanWorker {
    fn new(num_rules: usize, cache_limit: usize) -> Self {
        Self {
            state: ScanState::new(num_rules, cache_limit),
            lang_file_counts: BTreeMap::new(),
            lang_match_counts: BTreeMap::new(),
            scanned_files: 0,
            skipped_large_files: 0,
            skipped_binary_files: 0,
            skipped_non_utf8_files: 0,
        }
    }

    fn merge(&mut self, other: ScanWorker) {
        self.state.merge(other.state);
        for (lang, n) in other.lang_file_counts {
            *self.lang_file_counts.entry(lang).or_insert(0) += n;
        }
        for (lang, n) in other.lang_match_counts {
            *self.lang_match_counts.entry(lang).or_insert(0) += n;
        }
        self.scanned_files += other.scanned_files;
        self.skipped_large_files += other.skipped_large_files;
        self.skipped_binary_files += other.skipped_binary_files;
        self.skipped_non_utf8_files += other.skipped_non_utf8_files;
    }
}

fn join_worker<T>(handle: thread::ScopedJoinHandle<'_, T>) -> T {
    handle
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Removes whitespace, so `foo (` and `foo(` look the same to the literal prefilters.
fn squeeze(text: &str) -> Cow<'_, str> {
    if text.contains(char::is_whitespace) {
        Cow::Owned(text.split_whitespace().collect())
    } else {
        Cow::Borrowed(text)
    }
}

fn is_excluded(rule: &Rule, text: &str) -> bool {
    if rule.exclude_substrings.is_empty() {
        return false;
    }
    let lower = text.to_lowercase();
    rule.exclude_substrings
        .iter()
        .any(|ex| memmem::find(lower.as_bytes(), ex.as_bytes()).is_some())
}

/// Where a line must run for a rule to be meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requirement {
    Loop,
    Async,
}

impl Requirement {
    fn is_met(self, context: LineContext, before: &str) -> bool {
        match self {
            // The second case is a loop header and body written on one line.
            Requirement::Loop => {
                context.in_loop
                    || before
                        .split_once("for ")
                        .is_some_and(|(_, header)| header.contains('{'))
            }
            Requirement::Async => context.in_async || before.contains("async "),
        }
    }
}

fn context_requirement(rule_id: &str) -> Option<Requirement> {
    match rule_id {
        // defer / go func in a loop; Regex, regexp and time.After per iteration.
        "LOG-CORE-027" | "LOG-CORE-028" | "PERF-CORE-024" | "PERF-CORE-028" | "PERF-CORE-029" => {
            Some(Requirement::Loop)
        }
        // Blocking sleeps and block_on only stall an executor from async code.
        "PERF-CORE-023" | "PERF-CORE-026" | "CON-CORE-008" => Some(Requirement::Async),
        _ => None,
    }
}

/// Rules whose construct is usually written over several lines.
fn join_mode(rule_id: &str) -> Option<Join> {
    match rule_id {
        // Empty or trivially short handler blocks.
        "SWL-CORE-001" | "SWL-CORE-002" | "SWL-CORE-004" | "SWL-CORE-009" | "SWL-CORE-010"
        | "SWL-CORE-017" | "SWL-CORE-019" | "SWL-CORE-022" | "SWL-CORE-024" | "SWL-CORE-026"
        | "SWL-CORE-028" | "SWL-CORE-033" | "SWL-CORE-038" | "SWL-CORE-040" | "SWL-CORE-044"
        | "SWL-EXT-001" | "SWL-EXT-006" | "CON-EXT-002" => Some(Join::Braces(3)),
        "LOG-CORE-006" | "SWL-EXT-002" => Some(Join::Braces(20)),
        "SWL-CORE-011" | "SWL-CORE-014" | "SWL-EXT-003" => Some(Join::PythonBody),
        "SWL-EXT-004" | "LOG-CORE-044" => Some(Join::NextLine),
        "LOG-CORE-024" => Some(Join::Parens(30)),
        "LOG-CORE-041" | "LOG-CORE-042" => Some(Join::Statement(60)),
        _ => None,
    }
}

/// Panics and debug output are expected in tests.
fn skips_rust_tests(rule: &Rule) -> bool {
    rule.lang_group == LangGroup::Rust
        && matches!(
            rule.category,
            Category::LogicBugsFlaws
                | Category::ConcurrencyMemorySafety
                | Category::PerformanceResources
                | Category::CodeQualityMaintainability
                | Category::ErrorSwallowing
        )
        && ["unwrap", "expect", "sleep", "println!", "dbg!"]
            .iter()
            .any(|w| rule.pattern.contains(w))
}

fn is_rust_test_path(rel_path: &str) -> bool {
    normalize_rel_path(rel_path)
        .split('/')
        .rev()
        .skip(1)
        .any(|dir| matches!(dir, "tests" | "benches"))
}

/// Matches that are correct code even though the pattern fits. `span` is the match within `text`.
fn is_known_safe(
    rule: &Rule,
    rel_path: &str,
    code_lines: &[LexedLine<'_>],
    line_idx: usize,
    text: &str,
    span: std::ops::Range<usize>,
) -> bool {
    match rule.id.as_str() {
        // `x == null` deliberately covers undefined, and typeof always yields a string.
        "LOG-CORE-014" => {
            let Some(op) = text[span.clone()].find("==").map(|p| span.start + p) else {
                return false;
            };
            let (left, right) = (text[..op].trim_end(), text[op + 2..].trim_start());
            right.starts_with("null")
                || right.starts_with("undefined")
                || left.ends_with("null")
                || left
                    .rsplit_once("typeof ")
                    .is_some_and(|(_, e)| !e.contains(|c: char| c.is_whitespace() || c == '&'))
        }
        // A bare except that re-raises does not hide anything.
        "SWL-CORE-012" => {
            let indent = |l: &str| l.len() - l.trim_start().len();
            code_lines[line_idx + 1..]
                .iter()
                .map(|l| l.code.as_ref())
                .filter(|l| !l.trim().is_empty())
                .take_while(|l| indent(l) > indent(text))
                .any(|l| l.trim() == "raise")
        }
        // Declarations of the function, such as TypeScript typings, are not calls.
        "PERF-CORE-001" | "PERF-CORE-002" | "PERF-CORE-003" | "PERF-CORE-004" | "PERF-CORE-005"
        | "PERF-CORE-006" => text[..span.start].trim_end().ends_with("function"),
        "LOG-EXT-006" => text[..span.start].trim_end().ends_with("def"),
        // Implementing custom deserialization, as opposed to reading an object stream.
        "SEC-CORE-033" => text.contains("void readObject("),
        // Inert links.
        "SEC-CORE-046" => {
            let target = text[span.start..].split_once(':').map_or("", |(_, t)| t);
            target.starts_with("void(0") || target.starts_with(';')
        }
        // Lock() directly followed by a deferred unlock.
        "CON-CORE-018" => code_lines[line_idx + 1..]
            .iter()
            .find(|l| !l.code.trim().is_empty())
            .is_some_and(|l| l.code.contains("defer") && l.code.contains("nlock")),
        // Printing is the job of binaries and build scripts.
        "QUA-CORE-023" => {
            let path = normalize_rel_path(rel_path);
            matches!(path.rsplit('/').next(), Some("build.rs" | "main.rs"))
                || path
                    .split('/')
                    .any(|d| matches!(d, "bin" | "examples" | "tests" | "benches"))
        }
        // In C++ this compares std::string values.
        "LOG-EXT-035" => !rel_path.to_ascii_lowercase().ends_with(".c"),
        "CON-EXT-001" => {
            // Only `p = realloc(p, ..)` loses the original pointer.
            let matched = &text[span];
            let target = matched.split('=').next().unwrap_or_default().trim();
            let source = matched
                .rsplit('(')
                .next()
                .unwrap_or_default()
                .trim_end_matches(',')
                .trim();
            target != source
        }
        _ => rule.tier == Tier::Expanded && is_generated_misfire(rule, text, span),
    }
}

/// Generated rules pair a noun with a construct, so each family needs its construct confirmed.
/// Families are recognized by message, which the generator keeps identical within a family.
fn is_generated_misfire(rule: &Rule, text: &str, span: std::ops::Range<usize>) -> bool {
    let is = |family: &str| rule.message.contains(family);
    let (before, matched, after) = (&text[..span.start], &text[span.clone()], &text[span.end..]);
    let trimmed = text.trim_start();

    if is("mutable default ") {
        // A plain assignment is not a default argument.
        return !(has_token(&text[..span.end], "def") || has_token(&text[..span.end], "lambda"));
    }
    if is("pass handler discards error") {
        return trimmed.starts_with("class ") || trimmed.starts_with("def ");
    }
    if is("defer ignores returned error") {
        // Unlock, Done, cancel and similar calls return nothing.
        const FALLIBLE: &[&str] = &[
            "close", "flush", "sync", "commit", "rollback", "shutdown", "remove", "write",
        ];
        let call = matched.to_ascii_lowercase();
        let method = call.rsplit('.').next().unwrap_or_default();
        return !FALLIBLE.iter().any(|f| method.starts_with(f));
    }
    if is("returns false on error") || is("returns nil on error") {
        // `return nil, err` hands the error to the caller.
        return after.trim_start().starts_with(',');
    }
    if is("Hot-path allocation") {
        // `map = new Map()` names a variable rather than calling Array.map.
        let word = matched.split(|c: char| !is_word_byte(c as u8)).next();
        let is_method = matches!(word, Some("map" | "filter" | "forEach" | "reduce"));
        return is_method
            && !matched[word.map_or(0, str::len)..]
                .trim_start()
                .starts_with('(');
    }
    if is("debugger statement leftover") {
        return !(matched.ends_with("debugger") && after.trim_start().starts_with(';'));
    }
    if is("TODO marker") || is("HACK workaround") || is("TEMP code") || is("XXX warning") {
        let upto = &text[..span.end];
        return !["//", "#", "--", "/*", "* ", "<!--", "%", ";"]
            .iter()
            .any(|c| upto.contains(c));
    }
    if is("manual delete double-free") {
        return !matches!(
            rule.lang_group,
            LangGroup::C | LangGroup::Cpp | LangGroup::ObjC | LangGroup::Zig
        );
    }
    if is("blocking .Result deadlock") {
        return !matches!(rule.lang_group, LangGroup::CSharp | LangGroup::FSharp)
            || before.trim_start().starts_with("//");
    }
    false
}

fn has_token(text: &str, token: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == token)
}

/// Whether matches that begin inside a string literal should be discarded for this rule.
///
/// Limited to languages whose string syntax the lexer models without interpolation gaps, and to
/// rules about code structure. Secrets, URLs and text rules exist precisely to look inside strings.
fn ignores_string_literals(rule: &Rule, primary_lang: LangGroup) -> bool {
    let lexed_reliably = matches!(
        primary_lang,
        LangGroup::Rust
            | LangGroup::Ts
            | LangGroup::Js
            | LangGroup::Go
            | LangGroup::Java
            | LangGroup::C
            | LangGroup::Cpp
            | LangGroup::Python
            | LangGroup::CSharp
            | LangGroup::Kotlin
            | LangGroup::Scala
            | LangGroup::Swift
            | LangGroup::Dart
            | LangGroup::Php
            | LangGroup::Ruby
            | LangGroup::Lua
            | LangGroup::Zig
            | LangGroup::Solidity
            | LangGroup::ObjC
    );
    if !lexed_reliably {
        return false;
    }
    match rule.category {
        Category::SecuritySecrets | Category::I18nTextPatterns => false,
        Category::SuppressionsAllows => true,
        _ => rule.lang_group != LangGroup::All,
    }
}

#[derive(Debug, Clone)]
pub struct ValidationSummary {
    pub total: usize,
    pub invalid: usize,
    pub errors: Vec<String>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub file: String,
    pub snippet_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub entries: Vec<BaselineEntry>,
}

pub fn sample_fingerprint(snippet: &str) -> String {
    sha256_hex(snippet.trim().as_bytes())
}

impl BaselineEntry {
    pub fn new(rule_id: &str, file: &str, snippet: &str) -> Self {
        Self {
            rule_id: rule_id.to_ascii_uppercase(),
            file: normalize_rel_path(file),
            snippet_sha256: sample_fingerprint(snippet),
        }
    }
}

/// Fast membership lookup over a baseline's entries.
pub(crate) struct BaselineIndex(FxHashSet<(String, String, String)>);

impl BaselineIndex {
    pub fn new(baseline: &BaselineFile) -> Self {
        Self(
            baseline
                .entries
                .iter()
                .map(|e| {
                    (
                        e.rule_id.to_ascii_uppercase(),
                        normalize_rel_path(&e.file),
                        e.snippet_sha256.to_ascii_lowercase(),
                    )
                })
                .collect(),
        )
    }

    pub fn contains(&self, rule_id: &str, file: &str, snippet: &str) -> bool {
        let entry = BaselineEntry::new(rule_id, file, snippet);
        self.0
            .contains(&(entry.rule_id, entry.file, entry.snippet_sha256))
    }

    /// Drops known samples from `rules`, adjusts counts, and returns how many were removed.
    pub fn suppress(&self, rules: &mut Vec<TriggeredRule>) -> usize {
        let mut suppressed = 0usize;
        for rule in rules.iter_mut() {
            let before = rule.samples.len();
            let rule_id = &rule.id;
            rule.samples
                .retain(|s| !self.contains(rule_id, &s.file, &s.snippet));
            let removed = before - rule.samples.len();
            suppressed += removed;
            rule.count = rule.count.saturating_sub(removed);
        }
        rules.retain(|r| r.count > 0);
        suppressed
    }
}

pub(crate) fn baseline_entries(
    rules: &[TriggeredRule],
) -> impl Iterator<Item = BaselineEntry> + '_ {
    rules.iter().flat_map(|rule| {
        rule.samples
            .iter()
            .map(|s| BaselineEntry::new(&rule.id, &s.file, &s.snippet))
    })
}

/// Records every retained sample. Scan with `max_samples_per_rule: usize::MAX` first, otherwise
/// matches beyond the sample cap are missing from the baseline.
pub fn build_baseline(report: &ScanReport) -> BaselineFile {
    BaselineFile {
        version: 1,
        entries: baseline_entries(&report.triggered_rules).collect(),
    }
}

/// Trims samples for display after an uncapped scan; match counts are unaffected.
pub fn cap_samples(rules: &mut [TriggeredRule], max_samples_per_rule: usize) {
    for rule in rules {
        rule.samples.truncate(max_samples_per_rule);
    }
}

/// Removes findings matching `(rule_id, normalized_path, snippet_sha256)` in `baseline`
/// and keeps report summary counters synchronized. Returns the number of suppressed samples.
pub fn apply_baseline(report: &mut ScanReport, baseline: &BaselineFile) -> usize {
    if baseline.entries.is_empty() {
        return 0;
    }
    let suppressed = BaselineIndex::new(baseline).suppress(&mut report.triggered_rules);
    if suppressed > 0 {
        recompute_report_totals(report);
    }
    suppressed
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
            for key in std::iter::once(&rule.index_key).chain(&rule.extra_index_keys) {
                let (index, key) = match rule.index_kind {
                    IndexKind::Word => (&mut word_index, key.clone()),
                    // Matched against whitespace-free text, like `must_contain`.
                    IndexKind::Substr => (&mut substr_raw, squeeze(key).into_owned()),
                };
                index
                    .entry(rule.lang_group)
                    .or_default()
                    .entry(key)
                    .or_default()
                    .push(idx);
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

    pub fn find_rule(&self, id: &str) -> Option<&Rule> {
        let upper = id.to_ascii_uppercase();
        self.rules
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(&upper))
    }

    pub fn search_rules(
        &self,
        query: &str,
        category: Option<Category>,
        lang: Option<LangGroup>,
        tier: Option<Tier>,
        limit: usize,
    ) -> Vec<&Rule> {
        let q = query.to_ascii_lowercase();
        self.rules
            .iter()
            .filter(|r| category.map_or(true, |c| r.category == c))
            .filter(|r| lang.map_or(true, |l| r.lang_group == l))
            .filter(|r| tier.map_or(true, |t| r.tier == t))
            .filter(|r| {
                q.is_empty()
                    || r.id.to_ascii_lowercase().contains(&q)
                    || r.message.to_ascii_lowercase().contains(&q)
                    || r.pattern.to_ascii_lowercase().contains(&q)
                    || r.lang_group.as_str().contains(&q)
            })
            .take(limit)
            .collect()
    }

    /// Compiles every pattern through Rust's linear-time regex engine without retaining
    /// compiled automata in memory so heap stays flat.
    pub fn validate_all(&self) -> ValidationSummary {
        let start = Instant::now();
        let workers = worker_count(0, self.rules.len());
        let chunk_len = self.rules.len().div_ceil(workers).max(1);
        let mut failures: Vec<String> = thread::scope(|scope| {
            let handles: Vec<_> = self
                .rules
                .chunks(chunk_len)
                .map(|chunk| {
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .filter_map(|rule| {
                                RegexCache::compile_rule(rule)
                                    .err()
                                    .map(|err| format!("{}: {err}", rule.id))
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles.into_iter().flat_map(join_worker).collect()
        });
        let invalid = failures.len();
        failures.truncate(15);
        ValidationSummary {
            total: self.rules.len(),
            invalid,
            errors: failures,
            elapsed_ms: start.elapsed().as_millis(),
        }
    }

    /// Scans a single in-memory text buffer as if it lived at `virtual_path`.
    pub fn scan_text(
        &self,
        virtual_path: &str,
        content: &str,
        config: &ScanConfig,
    ) -> Vec<TriggeredRule> {
        let mut state = ScanState::new(self.rules.len(), config.regex_cache_limit);
        let _matches = self.scan_buffer(virtual_path, content, config, &mut state);
        state.finish_samples(config.max_samples_per_rule);

        let mut triggered = Vec::new();
        for (idx, &count) in state.rule_hit_counts.iter().enumerate() {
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
                samples: take_samples(&mut state.rule_samples, idx),
            });
        }
        triggered.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
        triggered
    }

    fn scan_buffer(
        &self,
        rel_path: &str,
        content: &str,
        config: &ScanConfig,
        state: &mut ScanState,
    ) -> usize {
        let lang_groups = classify_source(rel_path, content);
        let primary_lang = lang_groups.first().copied().unwrap_or(LangGroup::All);
        if !config.lang_filter.is_empty()
            && !lang_groups.iter().any(|lg| config.lang_filter.contains(lg))
        {
            return 0;
        }

        let lower_content = content.to_lowercase();
        let lower_bytes = lower_content.as_bytes();
        if primary_lang == LangGroup::Python && memmem::find(lower_bytes, b"loader").is_some() {
            record_python_yaml_loaders(
                content,
                &mut state.safe_yaml_loaders,
                &mut state.unsafe_yaml_loaders,
            );
        }
        let word_tokens = extract_word_tokens(&lower_content);
        let squeezed_content = squeeze(&lower_content);
        let squeezed_bytes = squeezed_content.as_bytes();

        state.candidate_rules.clear();
        for &lg in &lang_groups {
            if let Some(word_map) = self.word_index.get(&lg) {
                for tok in &word_tokens {
                    if let Some(bucket) = word_map.get(*tok) {
                        state.candidate_rules.extend_from_slice(bucket);
                    }
                }
            }
            if let Some(sub_idx) = self.substr_index.get(&lg) {
                state.seen_sub_pats.clear();
                for m in sub_idx.ac.find_overlapping_iter(squeezed_bytes) {
                    let pid = m.pattern().as_usize();
                    if state.seen_sub_pats.insert(pid) {
                        state
                            .candidate_rules
                            .extend_from_slice(&sub_idx.buckets[pid]);
                    }
                }
            }
        }

        if state.candidate_rules.is_empty() {
            return 0;
        }
        // A rule with several index keys can be collected more than once.
        state.candidate_rules.sort_unstable();
        state.candidate_rules.dedup();

        // Memoize file-level `must_contain` lookups so shared literals are scanned once per file.
        let mut must_contain_memo: FxHashMap<&str, bool> = FxHashMap::default();
        let mut file_lines_opt: Option<PreparedFileLines<'_>> = None;
        let mut rust_test_flags_opt: Option<Vec<bool>> = None;
        let mut contexts_opt: Option<Vec<LineContext>> = None;
        let mut hits: Vec<Hit> = Vec::new();

        for idx_pos in 0..state.candidate_rules.len() {
            let rule_idx = state.candidate_rules[idx_pos];
            let rule = &self.rules[rule_idx];
            if !rule.severity.meets_threshold(config.min_severity) {
                continue;
            }
            state.candidate_rule_checks += 1;

            let must_contain = squeeze(&rule.must_contain);
            if !must_contain.is_empty() {
                let found = *must_contain_memo
                    .entry(rule.must_contain.as_str())
                    .or_insert_with(|| {
                        memmem::find(squeezed_bytes, must_contain.as_bytes()).is_some()
                    });
                if !found {
                    continue;
                }
            }

            let prepared = file_lines_opt.get_or_insert_with(|| {
                let raw_lines: Vec<&str> = content.lines().collect();
                let (comment_flags, code_lines) =
                    compute_comment_flags_and_code(&raw_lines, primary_lang);
                let inline_sups = parse_inline_suppressions(&raw_lines);
                PreparedFileLines {
                    raw_lines,
                    squeezed_lines: lower_content.lines().map(squeeze).collect(),
                    comment_flags,
                    code_lines,
                    inline_sups,
                }
            });
            let file_lines = &prepared.raw_lines;
            let squeezed_lines = &prepared.squeezed_lines;
            let comment_flags = &prepared.comment_flags;
            let code_lines = &prepared.code_lines;
            let inline_sups = &prepared.inline_sups;

            let Some(re) = state.cache.get_or_compile(rule_idx, rule) else {
                continue;
            };
            state.regex_executions += 1;

            let rust_test_flags = if primary_lang == LangGroup::Rust && skips_rust_tests(rule) {
                Some(rust_test_flags_opt.get_or_insert_with(|| {
                    if is_rust_test_path(rel_path) {
                        vec![true; file_lines.len()]
                    } else {
                        compute_rust_test_flags(file_lines)
                    }
                }))
            } else {
                None
            };
            let requirement = context_requirement(&rule.id);
            let contexts = requirement.map(|_| {
                &*contexts_opt.get_or_insert_with(|| line_contexts(code_lines, primary_lang))
            });

            let ignore_literals = ignores_string_literals(rule, primary_lang);
            let join = join_mode(&rule.id);
            let line_count = file_lines.len().min(squeezed_lines.len());
            for line_idx in 0..line_count {
                if rule.scope == LineScope::CodeOnly && comment_flags[line_idx] {
                    continue;
                }
                if let Some(flags) = &rust_test_flags {
                    if flags[line_idx] {
                        continue;
                    }
                }
                let line = file_lines[line_idx];
                if line.is_empty() || line.len() > config.max_line_length {
                    continue;
                }
                let has_must = must_contain.is_empty()
                    || memmem::find(squeezed_lines[line_idx].as_bytes(), must_contain.as_bytes())
                        .is_some();
                if !has_must && join.is_none() {
                    continue;
                }
                let lexed = &code_lines[line_idx];
                let target_line = if rule.scope == LineScope::CodeOnly {
                    lexed.code.as_ref()
                } else {
                    line
                };
                if target_line.trim().is_empty() {
                    continue;
                }

                // Offsets into the raw line only line up when the code view is a prefix of it.
                let check_literals =
                    ignore_literals && target_line.starts_with(lexed.code.as_ref());
                let accepts = |text: &str, start: usize, end: usize| {
                    if check_literals && lexed.is_literal_at(start) {
                        return false;
                    }
                    if let (Some(requirement), Some(contexts)) = (requirement, contexts) {
                        if !requirement.is_met(contexts[line_idx], &text[..start]) {
                            return false;
                        }
                    }
                    !is_known_safe(rule, rel_path, code_lines, line_idx, text, start..end)
                };

                let mut found = None;
                if has_must && !is_excluded(rule, target_line) {
                    found = re
                        .find_iter(target_line.as_bytes())
                        .map(|m| (m.start(), m.end()))
                        .find(|&(start, end)| accepts(target_line, start, end));
                }
                if let (None, Some(join)) = (found, join) {
                    let starts_here = std::iter::once(&rule.index_key)
                        .chain(&rule.extra_index_keys)
                        .any(|k| squeezed_lines[line_idx].contains(squeeze(k).as_ref()));
                    let joined = if starts_here {
                        join_lines(code_lines, line_idx, join)
                    } else {
                        None
                    };
                    if let Some(joined) = joined.filter(|j| !is_excluded(rule, j)) {
                        let first_len = target_line.trim_end().len();
                        found = re
                            .find_iter(joined.as_bytes())
                            .map(|m| (m.start(), m.end()))
                            .find(|&(start, end)| {
                                start < first_len && end > first_len && accepts(&joined, start, end)
                            });
                    }
                }
                let Some((start, end)) = found else {
                    continue;
                };
                if rule.id == "PERF-CORE-027" && python_call_has_timeout(file_lines, line_idx) {
                    continue;
                }
                if rule.id == "LOG-CORE-026" && !is_python_tuple_assert(target_line) {
                    continue;
                }
                if matches!(rule.id.as_str(), "LOG-CORE-003" | "LOG-EXT-023")
                    && js_loop_only_uses_prev_index(file_lines, line_idx, target_line)
                {
                    continue;
                }
                hits.push(Hit {
                    rule_idx,
                    line_idx,
                    start,
                    end,
                    suppressed: inline_sups
                        .get(&line_idx)
                        .is_some_and(|s| s.suppresses(&rule.id, rule.category)),
                    yaml_loader: (rule.id == "SEC-CORE-026")
                        .then(|| extract_yaml_loader_name(target_line))
                        .flatten(),
                });
            }
        }

        let mut file_matches = 0usize;
        for hit in self.without_duplicates(hits) {
            if hit.suppressed {
                state.suppressed_inline_count += 1;
                continue;
            }
            let Some(prepared) = &file_lines_opt else {
                break;
            };
            let sample = OrderedSample {
                file_idx: state.file_idx,
                sample: MatchSample {
                    file: rel_path.to_string(),
                    line: hit.line_idx + 1,
                    snippet: truncate_utf8(prepared.raw_lines[hit.line_idx].trim(), 140),
                },
            };
            if let Some(loader_name) = hit.yaml_loader {
                state.pending_yaml_loads.push(PendingYamlLoad {
                    rule_idx: hit.rule_idx,
                    loader_name,
                    sample,
                });
                continue;
            }
            state.rule_hit_counts[hit.rule_idx] += 1;
            file_matches += 1;
            let samples = state.rule_samples.entry(hit.rule_idx).or_default();
            if samples.len() < config.max_samples_per_rule {
                samples.push(sample);
            }
        }

        file_matches
    }

    /// Drops findings that report the same problem as a better one on the same line: a generated
    /// rule covering the same text as another rule of its category, or the second of two core
    /// rules known to describe one issue. Security findings are always kept.
    fn without_duplicates(&self, mut hits: Vec<Hit>) -> Vec<Hit> {
        let rank = |h: &Hit| {
            let rule = &self.rules[h.rule_idx];
            (
                rule.severity,
                rule.category != Category::SecuritySecrets,
                rule.tier == Tier::Expanded,
                h.rule_idx,
            )
        };
        hits.sort_by_key(|h| (h.line_idx, rank(h)));
        let mut kept: Vec<Hit> = Vec::with_capacity(hits.len());
        let mut line_start = 0usize;
        for hit in hits {
            if kept.last().is_some_and(|k| k.line_idx != hit.line_idx) {
                line_start = kept.len();
            }
            let rule = &self.rules[hit.rule_idx];
            let duplicate = kept[line_start..].iter().any(|k| {
                let other = &self.rules[k.rule_idx];
                if SAME_ISSUE.iter().any(|&(a, b)| {
                    (a == other.id && b == rule.id) || (b == other.id && a == rule.id)
                }) {
                    return true;
                }
                rule.tier == Tier::Expanded
                    && rule.category == other.category
                    && rule.category != Category::SecuritySecrets
                    && rule.scope == other.scope
                    && k.covers_most_of(&hit)
            });
            if !duplicate {
                kept.push(hit);
            }
        }
        kept
    }

    fn scan_file(
        &self,
        rel_path: &str,
        abs_path: &Path,
        canonical_root: Option<&Path>,
        config: &ScanConfig,
        worker: &mut ScanWorker,
    ) {
        if let Some(canon_root) = canonical_root {
            if !is_path_within_canonical_root(canon_root, abs_path) {
                return;
            }
        }
        let Ok(meta) = fs::metadata(abs_path) else {
            return;
        };
        if !meta.is_file() || meta.len() == 0 {
            return;
        }
        if meta.len() > config.max_file_bytes {
            worker.skipped_large_files += 1;
            return;
        }
        let Ok(bytes) = fs::read(abs_path) else {
            return;
        };
        let content = match decode_source_bytes(&bytes) {
            Ok(text) => text,
            Err(SkipReason::Binary) => {
                worker.skipped_binary_files += 1;
                return;
            }
            Err(SkipReason::NonUtf8) => {
                worker.skipped_non_utf8_files += 1;
                return;
            }
        };

        let lang_groups = classify_source(rel_path, &content);
        if !config.lang_filter.is_empty()
            && !lang_groups.iter().any(|lg| config.lang_filter.contains(lg))
        {
            return;
        }

        worker.scanned_files += 1;
        let primary_lang = lang_groups
            .first()
            .copied()
            .unwrap_or(LangGroup::All)
            .as_str();
        *worker
            .lang_file_counts
            .entry(primary_lang.to_string())
            .or_insert(0) += 1;

        let matches = self.scan_buffer(rel_path, &content, config, &mut worker.state);
        if matches > 0 {
            *worker
                .lang_match_counts
                .entry(primary_lang.to_string())
                .or_insert(0) += matches;
        }
    }

    pub fn scan_directory(&self, root: &Path, config: &ScanConfig) -> ScanReport {
        let start = Instant::now();
        let is_single_file = root.is_file();
        let files: Vec<String> = if is_single_file {
            vec![root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.display().to_string())]
        } else {
            discover_files(root, config.use_git_ls_files, &config.exclude_patterns)
        };
        let canonical_root = if is_single_file {
            None
        } else {
            fs::canonicalize(root)
                .ok()
                .map(|p| normalize_canonical_path(&p))
        };

        let workers = worker_count(config.threads, files.len());
        // Split the cache budget so the total number of cached regexes stays bounded by the config.
        let cache_limit = config.regex_cache_limit.div_ceil(workers);
        let next_file = AtomicUsize::new(0);
        let run_worker = || {
            let mut worker = ScanWorker::new(self.rules.len(), cache_limit);
            loop {
                let idx = next_file.fetch_add(1, Ordering::Relaxed);
                let Some(rel_path) = files.get(idx) else {
                    return worker;
                };
                let abs_path = if is_single_file {
                    root.to_path_buf()
                } else {
                    root.join(rel_path)
                };
                worker.state.file_idx = idx;
                self.scan_file(
                    rel_path,
                    &abs_path,
                    canonical_root.as_deref(),
                    config,
                    &mut worker,
                );
            }
        };
        let merged = if workers == 1 {
            run_worker()
        } else {
            thread::scope(|scope| {
                let handles: Vec<_> = (0..workers).map(|_| scope.spawn(run_worker)).collect();
                let mut results = handles.into_iter().map(join_worker);
                let mut merged = results
                    .next()
                    .unwrap_or_else(|| ScanWorker::new(self.rules.len(), cache_limit));
                for worker in results {
                    merged.merge(worker);
                }
                merged
            })
        };
        let ScanWorker {
            mut state,
            lang_file_counts,
            mut lang_match_counts,
            scanned_files,
            skipped_large_files,
            skipped_binary_files,
            skipped_non_utf8_files,
        } = merged;

        let finalized_yaml = state.finish_samples(config.max_samples_per_rule);
        if finalized_yaml > 0 {
            *lang_match_counts.entry("python".to_string()).or_insert(0) += finalized_yaml;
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

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            severity_counts.insert(sev.as_str().to_string(), 0);
        }

        let mut triggered_rules = Vec::new();
        let mut total_matches = 0usize;

        for (idx, &count) in state.rule_hit_counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let rule = &self.rules[idx];
            total_matches += count;
            *severity_counts
                .entry(rule.severity.as_str().to_string())
                .or_insert(0) += count;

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
                samples: take_samples(&mut state.rule_samples, idx),
            });
        }

        triggered_rules.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.id.cmp(&b.id))
        });

        ScanReport {
            meta: ScanMeta {
                target: root.display().to_string(),
                total_rules: self.rules.len(),
                scanned_files,
                skipped_large_files,
                skipped_binary_files,
                skipped_non_utf8_files,
                suppressed_inline_count: state.suppressed_inline_count,
                candidate_rule_checks: state.candidate_rule_checks,
                regex_executions: state.regex_executions,
                elapsed_ms: start.elapsed().as_millis(),
                peak_rss_mb: read_peak_rss_mb(),
            },
            category_stats,
            severity_counts,
            lang_file_counts,
            lang_match_counts,
            triggered_rules_count: triggered_rules.len(),
            total_matches,
            triggered_rules,
        }
    }
}

fn recompute_report_totals(report: &mut ScanReport) {
    report.triggered_rules_count = report.triggered_rules.len();
    report.total_matches = report.triggered_rules.iter().map(|r| r.count).sum();

    for v in report.severity_counts.values_mut() {
        *v = 0;
    }
    for st in report.category_stats.values_mut() {
        st.rules_triggered = 0;
        st.core_triggered = 0;
        st.expanded_triggered = 0;
        st.total_matches = 0;
        st.core_matches = 0;
        st.expanded_matches = 0;
    }
    for r in &report.triggered_rules {
        *report
            .severity_counts
            .entry(r.severity.as_str().to_string())
            .or_insert(0) += r.count;
        if let Some(st) = report.category_stats.get_mut(r.category.as_str()) {
            st.rules_triggered += 1;
            st.total_matches += r.count;
            match r.tier {
                Tier::Core => {
                    st.core_triggered += 1;
                    st.core_matches += r.count;
                }
                Tier::Expanded => {
                    st.expanded_triggered += 1;
                    st.expanded_matches += r.count;
                }
            }
        }
    }
}

/// Applies post-scan category and tier filters while keeping all summary counters synchronized.
pub fn filter_scan_report(
    report: &mut ScanReport,
    cat_filter: Option<Category>,
    tier_filter: crate::model::TierFilter,
) {
    if cat_filter.is_none() && tier_filter == crate::model::TierFilter::All {
        return;
    }
    report.triggered_rules.retain(|r| {
        cat_filter.map_or(true, |c| r.category == c)
            && match tier_filter {
                crate::model::TierFilter::All => true,
                crate::model::TierFilter::Core => r.tier == Tier::Core,
                crate::model::TierFilter::Expanded => r.tier == Tier::Expanded,
            }
    });
    recompute_report_totals(report);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    Binary,
    NonUtf8,
}

fn decode_source_bytes(bytes: &[u8]) -> Result<String, SkipReason> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16_bytes(rest, false);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16_bytes(rest, true);
    }
    if memchr::memchr(0, bytes).is_some() {
        return Err(SkipReason::Binary);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(slice.to_vec()).map_err(|_| SkipReason::NonUtf8)
}

fn decode_utf16_bytes(bytes: &[u8], big_endian: bool) -> Result<String, SkipReason> {
    if bytes.len() % 2 != 0 {
        return Err(SkipReason::NonUtf8);
    }
    let iter = bytes.chunks_exact(2).map(|pair| {
        if big_endian {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_le_bytes([pair[0], pair[1]])
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        let c = ch.map_err(|_| SkipReason::NonUtf8)?;
        if c == '\0' {
            return Err(SkipReason::Binary);
        }
        out.push(c);
    }
    Ok(out)
}

fn strip_windows_verbatim_prefix(path_str: &str) -> String {
    if let Some(rest) = path_str.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path_str.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path_str.to_string()
    }
}

fn normalize_canonical_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let stripped = strip_windows_verbatim_prefix(&raw);
    PathBuf::from(stripped)
}

fn is_path_within_canonical_root(canon_root: &Path, candidate: &Path) -> bool {
    let Ok(canon_candidate) = fs::canonicalize(candidate) else {
        return false;
    };
    let norm_cand = normalize_canonical_path(&canon_candidate);
    if cfg!(windows) {
        let r = canon_root
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let c = norm_cand
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let r_trim = r.trim_end_matches('/');
        c == r_trim || c.starts_with(&format!("{r_trim}/"))
    } else {
        norm_cand.starts_with(canon_root)
    }
}

fn parse_inline_suppressions(lines: &[&str]) -> FxHashMap<usize, InlineSuppression> {
    let mut map: FxHashMap<usize, InlineSuppression> = FxHashMap::default();
    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("anvarea-ignore") {
            continue;
        }
        for (marker, target_idx) in [
            ("anvarea-ignore-next-line:", idx + 1),
            ("anvarea-ignore:", idx),
        ] {
            if let Some(pos) = lower.find(marker) {
                if target_idx >= lines.len() {
                    continue;
                }
                let raw_tail = &line[pos + marker.len()..];
                let cleaned = raw_tail
                    .split("*/")
                    .next()
                    .unwrap_or(raw_tail)
                    .split("-->")
                    .next()
                    .unwrap_or(raw_tail)
                    .split(" -- ")
                    .next()
                    .unwrap_or(raw_tail)
                    .split('#')
                    .next()
                    .unwrap_or(raw_tail)
                    .trim();
                let entry = map.entry(target_idx).or_default();
                for token in cleaned.split([',', ' ', '\t']) {
                    let id = token.trim();
                    if id.is_empty() {
                        continue;
                    }
                    if id.eq_ignore_ascii_case("all") {
                        entry.all_non_security = true;
                        break;
                    }
                    if id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        entry.rule_ids.insert(id.to_ascii_uppercase());
                    } else {
                        break;
                    }
                }
                // Do not let `anvarea-ignore-next-line:` also trigger `anvarea-ignore:`.
                if marker == "anvarea-ignore-next-line:" {
                    break;
                }
            }
        }
    }
    map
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

fn record_python_yaml_loaders(
    content: &str,
    safe: &mut FxHashSet<String>,
    unsafe_set: &mut FxHashSet<String>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("class ") else {
            continue;
        };
        let Some(open) = rest.find('(') else {
            continue;
        };
        let Some(close) = rest[open + 1..].find(')') else {
            continue;
        };
        let name = rest[..open].trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let bases = &rest[open + 1..open + 1 + close];
        let mut is_safe = false;
        let mut is_unsafe = false;
        for base in bases.split(',') {
            let short = base.trim().rsplit('.').next().unwrap_or("");
            if matches!(short, "SafeLoader" | "CSafeLoader") {
                is_safe = true;
            } else if matches!(
                short,
                "Loader" | "BaseLoader" | "FullLoader" | "UnsafeLoader"
            ) {
                is_unsafe = true;
            }
        }
        if is_safe && !is_unsafe {
            safe.insert(name.to_string());
        } else if is_unsafe {
            unsafe_set.insert(name.to_string());
        }
    }
}

fn extract_yaml_loader_name(code_line: &str) -> Option<String> {
    let idx = code_line.find("Loader=")?;
    let rest = code_line[idx + "Loader=".len()..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    let short = token.rsplit('.').next()?.trim();
    if short.is_empty() {
        None
    } else {
        Some(short.to_string())
    }
}

fn contains_timeout_kwarg(slice: &str) -> bool {
    let bytes = slice.as_bytes();
    let needle = b"timeout";
    let mut start = 0usize;
    while let Some(rel) = memmem::find(&bytes[start..], needle) {
        let pos = start + rel;
        let valid_before =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if valid_before {
            let mut j = pos + needle.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if bytes.get(j) == Some(&b'=') && bytes.get(j + 1) != Some(&b'=') {
                return true;
            }
        }
        start = pos + needle.len();
    }
    false
}

fn python_call_has_timeout(lines: &[&str], start_idx: usize) -> bool {
    let start_line = strip_trailing_comment(lines[start_idx], LangGroup::Python);
    let Some(req_pos) = start_line.find("requests.") else {
        return false;
    };
    let Some(rel_open) = start_line[req_pos..].find('(') else {
        return false;
    };
    let mut depth: i32 = 0;
    let mut started = false;
    let max_end = (start_idx + 12).min(lines.len());
    for (offset, raw) in lines[start_idx..max_end].iter().enumerate() {
        let code = strip_trailing_comment(raw, LangGroup::Python);
        let slice = if offset == 0 {
            &code[req_pos + rel_open..]
        } else {
            code
        };
        if contains_timeout_kwarg(slice) {
            return true;
        }
        for b in slice.bytes() {
            if b == b'(' {
                depth += 1;
                started = true;
            } else if b == b')' {
                depth -= 1;
                if started && depth <= 0 {
                    return false;
                }
            }
        }
    }
    false
}

fn is_python_tuple_assert(code_line: &str) -> bool {
    let trimmed = code_line.trim_start();
    let Some(rest) = trimmed.strip_prefix("assert") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(inside) = rest.strip_prefix('(') else {
        return false;
    };
    let mut depth: i32 = 1;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for b in inside.bytes() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            b',' if depth == 1 => return true,
            _ => {}
        }
    }
    false
}

fn js_loop_only_uses_prev_index(lines: &[&str], start_idx: usize, code_line: &str) -> bool {
    let Some(semi1) = code_line.find(';') else {
        return false;
    };
    let rest = &code_line[semi1 + 1..];
    let Some(le_pos) = rest.find("<=") else {
        return false;
    };
    let idx_var = rest[..le_pos].trim();
    let after_le = rest[le_pos + 2..].trim_start();
    let Some(len_pos) = after_le.find(".length") else {
        return false;
    };
    let arr_expr = after_le[..len_pos].trim();
    if idx_var.is_empty()
        || arr_expr.is_empty()
        || !idx_var.bytes().all(is_word_byte)
        || !arr_expr.bytes().all(|b| is_word_byte(b) || b == b'.')
    {
        return false;
    }
    let prev_compact = format!("{arr_expr}[{idx_var}-1]");
    let prev_spaced = format!("{arr_expr}[{idx_var} - 1]");
    let direct = format!("{arr_expr}[{idx_var}]");
    let max_end = (start_idx + 12).min(lines.len());
    let mut saw_prev = false;
    let mut brace_depth: i32 = 0;
    let mut entered = false;
    for (offset, raw) in lines[start_idx..max_end].iter().enumerate() {
        let code = strip_trailing_comment(raw, LangGroup::Js);
        if offset > 0 {
            if code.contains(&direct) {
                return false;
            }
            if code.contains(&prev_compact) || code.contains(&prev_spaced) {
                saw_prev = true;
            }
        }
        for b in code.bytes() {
            if b == b'{' {
                brace_depth += 1;
                entered = true;
            } else if b == b'}' {
                brace_depth -= 1;
                if entered && brace_depth <= 0 {
                    return saw_prev;
                }
            }
        }
    }
    saw_prev
}

fn is_rust_test_attr(trimmed: &str) -> bool {
    if trimmed.starts_with("#[cfg(test)]")
        || trimmed == "#[test]"
        || trimmed.starts_with("#[tokio::test")
        || trimmed.starts_with("#[async_std::test")
        || trimmed.starts_with("#[rstest")
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("#[cfg(all(") {
        if let Some(close) = rest.find("))") {
            let inner = &rest[..close];
            return inner.split(',').any(|part| part.trim() == "test");
        }
    }
    false
}

fn compute_rust_test_flags(lines: &[&str]) -> Vec<bool> {
    let mut flags = vec![false; lines.len()];
    let mut pending_test_attr = false;
    let mut in_test_depth: Option<i32> = None;
    let mut brace_depth: i32 = 0;
    let mut block_comment_depth: usize = 0;
    let mut raw_hashes: Option<usize> = None;
    let mut in_str = false;
    let mut escaped = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        let in_test_now = in_test_depth.is_some();

        if block_comment_depth == 0 && raw_hashes.is_none() && !in_str {
            if is_rust_test_attr(trimmed) {
                pending_test_attr = true;
                flags[idx] = true;
                continue;
            }
            if pending_test_attr
                && (trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//"))
            {
                flags[idx] = true;
                continue;
            }
        }

        let mut opens = 0i32;
        let mut closes = 0i32;
        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(hashes) = raw_hashes {
                if bytes[i] == b'"' && (0..hashes).all(|k| bytes.get(i + 1 + k) == Some(&b'#')) {
                    raw_hashes = None;
                    i += 1 + hashes;
                    continue;
                }
                i += 1;
                continue;
            }
            if block_comment_depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    block_comment_depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    block_comment_depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            let b = bytes[i];
            if in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_comment_depth = 1;
                i += 2;
                continue;
            }
            if let Some((hashes, after_quote)) = match_rust_raw_string_start(bytes, i) {
                raw_hashes = Some(hashes);
                i = after_quote;
                continue;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                    i += 4;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'\'') {
                    i += 3;
                    continue;
                }
            } else if b == b'{' {
                opens += 1;
            } else if b == b'}' {
                closes += 1;
            }
            i += 1;
        }

        if pending_test_attr {
            flags[idx] = true;
            if opens > 0 {
                in_test_depth = Some(brace_depth);
                pending_test_attr = false;
            } else if trimmed.ends_with(';') && raw_hashes.is_none() && block_comment_depth == 0 {
                pending_test_attr = false;
            }
        } else if in_test_now {
            flags[idx] = true;
        }

        brace_depth += opens - closes;
        if let Some(target_depth) = in_test_depth {
            if brace_depth <= target_depth {
                in_test_depth = None;
            }
        }
    }
    flags
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn read_peak_rss_mb() -> Option<usize> {
    crate::platform::read_peak_rss_mb().map(|mb| mb.max(0.0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::classify_file;
    use crate::lang::{parse_git_ls_files_z, parse_ignore_content};
    use crate::model::{TierFilter, TARGET_PER_CATEGORY};
    use crate::rules::{build_rules, BuildOptions};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "anvarea_engine_test_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn builds_and_validates_160k_unique_patterns() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::All,
            custom_rules_path: None,
        });
        assert_eq!(built.rules.len(), TARGET_PER_CATEGORY * 8);
        assert_eq!(built.rules.len(), 160_000);

        let engine = AuditEngine::new(built.rules);
        let summary = engine.validate_all();
        assert_eq!(summary.total, 160_000);
        assert_eq!(
            summary.invalid, 0,
            "Invalid regexes found: {:?}",
            summary.errors
        );
    }

    #[test]
    fn skips_comments_for_code_only_rules_and_keeps_suppressions() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        // Both single-line and multi-line block comments containing `as any` should NOT
        // trigger CodeOnly LOG-CORE-016, while `// eslint-disable-next-line` MUST trigger AllLines.
        let hits = engine.scan_text(
            "src/sample.ts",
            "/*\n avoid casting as any inside block comment\n*/\n// avoid casting as any here\n// eslint-disable-next-line\nconst x = 1;\n",
            &cfg,
        );
        assert!(!hits.iter().any(|h| h.id == "LOG-CORE-016"));
        assert!(hits.iter().any(|h| h.id == "SUP-CORE-012"));
    }

    #[test]
    fn detects_suppressions_swallowing_and_logic_bugs_across_languages() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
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

        let go_hits = engine.scan_text("main.go", "//nolint:errcheck\n_ = file.Close()\n", &cfg);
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

    #[test]
    fn suppresses_verified_false_positives_without_losing_real_bugs() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig::default();

        let py_yaml_safe = engine.scan_text(
            "safe_yaml.py",
            "import yaml\nclass _FrontmatterLoader(yaml.SafeLoader):\n    pass\ndata = yaml.load(raw, Loader=_FrontmatterLoader)\n",
            &cfg,
        );
        assert!(!py_yaml_safe.iter().any(|h| h.id == "SEC-CORE-026"));

        let py_yaml_unsafe = engine.scan_text(
            "unsafe_yaml.py",
            "import yaml\nclass _BadLoader(yaml.UnsafeLoader):\n    pass\ndata = yaml.load(raw, Loader=_BadLoader)\n",
            &cfg,
        );
        assert!(py_yaml_unsafe.iter().any(|h| h.id == "SEC-CORE-026"));

        let py_req_safe = engine.scan_text(
            "req_safe.py",
            "r = requests.get(\n    url,\n    timeout = 5,\n)\n",
            &cfg,
        );
        assert!(!py_req_safe.iter().any(|h| h.id == "PERF-CORE-027"));

        let py_req_bad = engine.scan_text(
            "req_bad.py",
            "r = requests.get(\n    url,\n    headers={},\n)\n",
            &cfg,
        );
        assert!(py_req_bad.iter().any(|h| h.id == "PERF-CORE-027"));

        let py_assert_ok = engine.scan_text(
            "check.py",
            "assert (p / name).read_text() == 'ok', name\n_LIMIT = 2000  # issue #1145: x is 'y'\n",
            &cfg,
        );
        assert!(!py_assert_ok.iter().any(|h| h.id == "LOG-CORE-026"));
        assert!(!py_assert_ok.iter().any(|h| h.id == "LOG-CORE-025"));

        let py_assert_bad = engine.scan_text(
            "bad_assert.py",
            "assert (a == b, 'msg')\nif x is 'y':\n    pass\n",
            &cfg,
        );
        assert!(py_assert_bad.iter().any(|h| h.id == "LOG-CORE-026"));
        assert!(py_assert_bad.iter().any(|h| h.id == "LOG-CORE-025"));

        let js_dp = engine.scan_text(
            "lev.ts",
            "for (let i = 1; i <= a.length; i++) {\n  const c = a[i - 1];\n}\n",
            &cfg,
        );
        assert!(!js_dp.iter().any(|h| h.id == "LOG-CORE-003"));

        let js_oob = engine.scan_text(
            "oob.ts",
            "for (let i = 0; i <= a.length; i++) {\n  const c = a[i];\n}\n",
            &cfg,
        );
        assert!(js_oob.iter().any(|h| h.id == "LOG-CORE-003"));

        let rs_test = engine.scan_text(
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() {\n        let _x = Some(1).unwrap();\n    }\n}\n",
            &cfg,
        );
        assert!(!rs_test.iter().any(|h| h.id == "LOG-CORE-020"));

        let rs_prod = engine.scan_text(
            "src/lib.rs",
            "pub fn f() -> i32 { Some(1).unwrap() }\n#[cfg(test)]\nmod tests { fn t() { Some(1).unwrap(); } }\n",
            &cfg,
        );
        assert_eq!(
            rs_prod
                .iter()
                .find(|h| h.id == "LOG-CORE-020")
                .map(|h| h.count),
            Some(1)
        );
    }

    #[test]
    fn bom_backslash_ignore_and_segment_matching() {
        let parsed = parse_ignore_content(
            "\u{FEFF}out\r\nbuild\\\r\nsrc\\gen\\\r\n# comment\r\n**/generated/**\r\n",
        );
        assert_eq!(parsed, vec!["out", "build/", "src/gen/", "**/generated/**"]);

        let dir = make_temp_dir("ignore_seg");
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::create_dir_all(dir.join("out")).expect("mkdir out");
        fs::create_dir_all(dir.join("foo/generated/sub")).expect("mkdir gen");
        fs::write(
            dir.join(".anvareaignore"),
            "\u{FEFF}out\r\nsrc\\gen\\\r\n**/generated/**\r\n",
        )
        .expect("write ignore");
        fs::write(dir.join("src/output.rs"), "fn a() {}\n").expect("write output.rs");
        fs::write(dir.join("src/rebuild.rs"), "fn b() {}\n").expect("write rebuild.rs");
        fs::write(dir.join("out/skip.rs"), "fn c() {}\n").expect("write skip.rs");
        fs::write(dir.join("foo/generated/sub/x.rs"), "fn d() {}\n").expect("write x.rs");

        let files = discover_files(&dir, false, &["build".to_string()]);
        assert!(files.contains(&"src/output.rs".to_string()));
        assert!(files.contains(&"src/rebuild.rs".to_string()));
        assert!(!files.contains(&"out/skip.rs".to_string()));
        assert!(!files.contains(&"foo/generated/sub/x.rs".to_string()));

        // Backslash path classification for Windows-formatted paths.
        let langs = classify_file(r"apps\web\src\locales\en.json");
        assert!(langs.contains(&LangGroup::I18n));
        assert!(classify_file("schema.prisma").contains(&LangGroup::Config));
        assert!(classify_file("svc.proto").contains(&LangGroup::Config));
        assert!(classify_file("nb.ipynb").contains(&LangGroup::Python));
        assert!(classify_file("terraform.tfstate").contains(&LangGroup::Iac));
        assert!(classify_file("view.jinja2").contains(&LangGroup::Markup));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_git_ls_files_z_with_spaces_and_unicode() {
        let raw = b"src/main.rs\0docs/my file.md\0i18n/caf\xc3\xa9.json\0vendor/dep.js\0";
        let entries = parse_git_ls_files_z(raw);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[1], "docs/my file.md");
        assert_eq!(entries[2], "i18n/café.json");
    }

    #[test]
    fn scans_single_file_and_decodes_utf16_and_counts_skips() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let cfg = ScanConfig {
            use_git_ls_files: false,
            ..Default::default()
        };

        let dir = make_temp_dir("single_utf16");
        let rs_file = dir.join("one.rs");
        fs::write(&rs_file, "pub fn f() -> i32 { Some(1).unwrap() }\n").expect("write one.rs");

        // Single-file scan must scan 1 file (not 0).
        let single_rep = engine.scan_directory(&rs_file, &cfg);
        assert_eq!(single_rep.meta.scanned_files, 1);
        assert!(single_rep
            .triggered_rules
            .iter()
            .any(|r| r.id == "LOG-CORE-020"));

        // UTF-16LE file with BOM should decode cleanly and match rules.
        let src = "pub fn g() -> i32 { Some(2).unwrap() }\r\n";
        let mut utf16_le = vec![0xFFu8, 0xFE];
        for cu in src.encode_utf16() {
            utf16_le.extend_from_slice(&cu.to_le_bytes());
        }
        fs::write(dir.join("win_le.rs"), &utf16_le).expect("write utf16le");

        // UTF-16BE file with BOM should decode cleanly.
        let mut utf16_be = vec![0xFEu8, 0xFF];
        for cu in src.encode_utf16() {
            utf16_be.extend_from_slice(&cu.to_be_bytes());
        }
        fs::write(dir.join("win_be.rs"), &utf16_be).expect("write utf16be");

        // Binary and invalid UTF-8 files must be counted.
        fs::write(dir.join("blob.dat"), b"abc\x00def").expect("write binary");
        fs::write(dir.join("bad.rs"), [0xFFu8, 0x80, 0x81]).expect("write bad utf8");

        let dir_rep = engine.scan_directory(&dir, &cfg);
        assert_eq!(dir_rep.meta.scanned_files, 3);
        assert_eq!(dir_rep.meta.skipped_binary_files, 1);
        assert_eq!(dir_rep.meta.skipped_non_utf8_files, 1);
        assert_eq!(
            dir_rep
                .triggered_rules
                .iter()
                .find(|r| r.id == "LOG-CORE-020")
                .map(|r| r.count),
            Some(3)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escaping_root() {
        let root = make_temp_dir("sym_root");
        let outside = make_temp_dir("sym_out");
        let secret_file = outside.join("secret.rs");
        fs::write(&secret_file, "fn leak() { Some(1).unwrap(); }\n").expect("write secret");
        fs::write(root.join("ok.rs"), "fn ok() {}\n").expect("write ok");
        let link_path = root.join("escape.rs");
        std::os::unix::fs::symlink(&secret_file, &link_path).expect("create symlink");

        let canon_root = normalize_canonical_path(&fs::canonicalize(&root).expect("canon root"));
        assert!(!is_path_within_canonical_root(&canon_root, &link_path));
        assert!(is_path_within_canonical_root(
            &canon_root,
            &root.join("ok.rs")
        ));

        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\repo\src\main.rs"),
            r"C:\repo\src\main.rs"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\file.rs"),
            r"\\server\share\file.rs"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn inline_suppressions_and_baseline_filtering() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let engine = AuditEngine::new(built.rules);
        let dir = make_temp_dir("sup_base");
        let code = "\
// anvarea-ignore-next-line: LOG-CORE-020
pub fn a() -> i32 { Some(1).unwrap() }
pub fn b() -> i32 { Some(2).unwrap() } // anvarea-ignore: LOG-CORE-020
pub fn c() -> i32 { Some(3).unwrap() }
// anvarea-ignore: all
let bad = reqwest::Client::builder().danger_accept_invalid_certs(true);
";
        fs::write(dir.join("main.rs"), code).expect("write main.rs");

        let cfg = ScanConfig {
            use_git_ls_files: false,
            ..Default::default()
        };
        let mut rep = engine.scan_directory(&dir, &cfg);
        assert_eq!(
            rep.triggered_rules
                .iter()
                .find(|r| r.id == "LOG-CORE-020")
                .map(|r| r.count),
            Some(1)
        );
        // `anvarea-ignore: all` must NOT suppress SecuritySecrets!
        assert!(rep.triggered_rules.iter().any(|r| r.id == "SEC-CORE-030"));
        assert!(rep.meta.suppressed_inline_count >= 2);

        // Baseline removes matched findings and synchronizes counters.
        let baseline = build_baseline(&rep);
        let removed = apply_baseline(&mut rep, &baseline);
        assert!(removed >= 2);
        assert_eq!(rep.total_matches, 0);
        assert_eq!(rep.triggered_rules_count, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    fn core_engine() -> AuditEngine {
        AuditEngine::new(
            build_rules(&BuildOptions {
                category: None,
                tier: TierFilter::Core,
                custom_rules_path: None,
            })
            .rules,
        )
    }

    fn hits(engine: &AuditEngine, path: &str, code: &str, rule_id: &str) -> usize {
        engine
            .scan_text(path, code, &ScanConfig::default())
            .iter()
            .find(|r| r.id == rule_id)
            .map_or(0, |r| r.count)
    }

    #[test]
    fn code_rules_ignore_string_literals_but_secret_rules_do_not() {
        let engine = core_engine();
        let unwrap = "LOG-CORE-020";
        assert_eq!(hits(&engine, "a.rs", "let s = \"x.unwrap()\";", unwrap), 0);
        assert_eq!(
            hits(&engine, "a.rs", "let s = \"q\"; x.unwrap();", unwrap),
            1
        );
        assert_eq!(
            hits(&engine, "a.rs", "f(\"x.unwrap()\", y.unwrap());", unwrap),
            1
        );
        // Rust strings may span lines; code after the closing quote is still code.
        let multi = "let s = \"one\n x.unwrap()\n\"; y.unwrap();";
        assert_eq!(hits(&engine, "a.rs", multi, unwrap), 1);
        let raw = "let s = r#\"\n x.unwrap()\n\"#;\ny.unwrap();";
        assert_eq!(hits(&engine, "a.rs", raw, unwrap), 1);
        // A quote inside a JS regex literal must not hide the rest of the line.
        let js = "if (/[\"]/.test(v)) eval(v);";
        assert_eq!(hits(&engine, "a.js", js, "SEC-CORE-001"), 1);
        let key = "const k = \"AKIAZ7Q2MN4KXWVB3TPL\";";
        assert_eq!(hits(&engine, "a.js", key, "SEC-CORE-017"), 1);
    }

    #[test]
    fn parallel_scan_matches_sequential_scan() {
        let dir = make_temp_dir("parallel");
        for i in 0..40 {
            let body = format!("pub fn f{i}() {{ Some({i}).unwrap(); let _ = g(); }}\n").repeat(3);
            fs::write(dir.join(format!("f{i:02}.rs")), body).unwrap();
            fs::write(
                dir.join(format!("p{i:02}.py")),
                "import yaml\nyaml.load(x, Loader=Custom)\n",
            )
            .unwrap();
        }
        let engine = core_engine();
        let scan = |threads| {
            let mut report = engine.scan_directory(
                &dir,
                &ScanConfig {
                    threads,
                    ..Default::default()
                },
            );
            report.meta.elapsed_ms = 0;
            report.meta.peak_rss_mb = None;
            serde_json::to_value(report).unwrap()
        };
        let sequential = scan(1);
        assert!(sequential["total_matches"].as_u64().unwrap() >= 160);
        assert_eq!(sequential, scan(8));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baseline_covers_matches_beyond_the_sample_cap() {
        let dir = make_temp_dir("baseline_cap");
        let body: String = (0..12)
            .map(|i| format!("pub fn f{i}() -> i32 {{ Some({i}).unwrap() }}\n"))
            .collect();
        fs::write(dir.join("many.rs"), &body).unwrap();
        let engine = core_engine();
        let uncapped = ScanConfig {
            max_samples_per_rule: usize::MAX,
            ..Default::default()
        };
        let baseline = build_baseline(&engine.scan_directory(&dir, &uncapped));

        let mut same = engine.scan_directory(&dir, &uncapped);
        apply_baseline(&mut same, &baseline);
        assert_eq!(same.total_matches, 0);

        fs::write(dir.join("new.rs"), "fn n() { q.unwrap(); }\n").unwrap();
        let mut changed = engine.scan_directory(&dir, &uncapped);
        apply_baseline(&mut changed, &baseline);
        assert_eq!(changed.total_matches, 1);
        assert_eq!(changed.triggered_rules[0].samples[0].file, "new.rs");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_discovery_includes_untracked_but_not_ignored_files() {
        let dir = make_temp_dir("untracked");
        let git_ok = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            fs::write(dir.join(".gitignore"), "ignored.js\n").unwrap();
            fs::write(dir.join("ignored.js"), "x\n").unwrap();
            fs::write(dir.join("fresh.js"), "x\n").unwrap();
            assert_eq!(discover_files(&dir, true, &[]), [".gitignore", "fresh.js"]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lru_regex_cache_evicts_least_recently_used() {
        let built = build_rules(&BuildOptions {
            category: None,
            tier: TierFilter::Core,
            custom_rules_path: None,
        });
        let mut cache = RegexCache::new(64);
        for (idx, rule) in built.rules.iter().enumerate().take(64) {
            assert!(cache.get_or_compile(idx, rule).is_some());
        }
        assert_eq!(cache.len(), 64);
        // Touch rule 0 so rule 1 becomes LRU.
        assert!(cache.get_or_compile(0, &built.rules[0]).is_some());
        // Insert rule 64 -> must evict rule 1, keeping rule 0!
        assert!(cache.get_or_compile(64, &built.rules[64]).is_some());
        assert_eq!(cache.len(), 64);
        assert!(cache.contains(0));
        assert!(!cache.contains(1));
        assert!(cache.contains(64));
    }

    #[test]
    fn comment_stripping_handles_inline_raw_strings_docstrings_and_templates() {
        // Inline /* ... */ comment stripped while trailing code kept.
        let (flags, stripped) = compute_comment_flags_and_code(
            &[
                "const x = /* as any */ 1;",
                "/* only comment */",
                "const s = `a ${x /* as any */} b`;",
            ],
            LangGroup::Ts,
        );
        assert!(!flags[0]);
        assert!(!stripped[0].code.contains("as any"));
        assert!(flags[1]);
        assert!(!flags[2]);
        assert!(!stripped[2].code.contains("as any"));

        // Rust raw string containing braces inside #[cfg(all(test, ...))] does not desync test flags.
        let rs_lines = [
            "#[cfg(all(test, unix))]",
            "mod tests {",
            "    fn t() {",
            "        let s = r#\" } } // not comment \"#;",
            "        let _x = Some(1).unwrap();",
            "    }",
            "}",
            "pub fn prod() -> i32 { Some(2).unwrap() }",
        ];
        let tflags = compute_rust_test_flags(&rs_lines);
        assert!(tflags[4]);
        assert!(!tflags[7]);

        // Python triple-quoted docstring marked as comment while assigned string is preserved.
        let py_flags = compute_comment_flags_and_code(
            &[
                "\"\"\"",
                "eval('docs')",
                "\"\"\"",
                "sql = \"\"\"",
                "DELETE FROM users;",
                "\"\"\"",
            ],
            LangGroup::Python,
        )
        .0;
        assert!(py_flags[1]);
        assert!(!py_flags[4]);

        // Rust nested block comments with braces inside #[cfg(test)].
        let nested_rs = [
            "#[cfg(test)]",
            "mod t {",
            "    /* outer /* inner } } */ still comment */",
            "    fn a() { Some(1).unwrap(); }",
            "}",
            "fn b() { Some(2).unwrap(); }",
        ];
        let nflags = compute_rust_test_flags(&nested_rs);
        assert!(nflags[3]);
        assert!(!nflags[5]);
    }
}
