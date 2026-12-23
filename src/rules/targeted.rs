//! Hand-written, high-signal bug rules per language. They replace the tail of each category's
//! generated matrix, which keeps the per-category totals and all other generated rule IDs.

use crate::model::{Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier};
use crate::rules::RuleSpec;
use rustc_hash::FxHashMap;
use IndexKind::{Substr, Word};
use LangGroup::*;
use Severity::{High, Low, Medium};

/// Language, severity, index kind, index keys (any), `must_contain`, pattern, message.
type Targeted = (
    LangGroup,
    Severity,
    IndexKind,
    &'static [&'static str],
    &'static str,
    &'static str,
    &'static str,
);

// IDs follow table order, so append new rules at the end of a table.
#[rustfmt::skip]
const LOGIC: &[Targeted] = &[
    (Python, High, Word, &["raise"], "raise notimplemented", r"\braise\s+NotImplemented\b(?:\s*\(|\s*$)", "Python raises NotImplemented, which is not an exception (use NotImplementedError)"),
    (Python, High, Word, &["or"], "==", r#"==\s*(?:"[^"]*"|'[^']*'|\d+)\s+or\s+(?:"[^"]+"|'[^']+'|[1-9]\d*)\s*(?::|\)|$)"#, "Python `x == a or b` is always true when b is a non-empty literal (use `x in (a, b)`)"),
    (Python, Low, Word, &["none"], "none", r"(?:==|!=)\s*None\b", "Python compares to None with == or != (use `is None` / `is not None`)"),
    (Python, High, Word, &["except"], "or", r"^\s*except\s*\(?\s*\w+(?:\.\w+)*\s+or\s+\w+", "Python `except A or B` only catches A (use a tuple)"),
    (Python, High, Word, &["sort"], ".sort(", r"=\s*[\w.\[\]]+\.sort\s*\(\s*(?:\)|key\s*=|reverse\s*=)", "Python assigns the result of list.sort(), which is always None (use sorted())"),
    (Python, Medium, Word, &["utcfromtimestamp"], "utc", r"\butcfromtimestamp\s*\(", "Python naive UTC datetime is treated as local time by other calls (use datetime.now(timezone.utc))"),
    (Js, High, Word, &["case"], "||", r#"^\s*case\s+(?:[\w.]+|'[^']*'|"[^"]*")\s*\|\|"#, "JS/TS `case a || b:` only matches the first truthy value (use two case labels)"),
    (Js, High, Word, &["in", "instanceof"], "(!", r"\(\s*!\s*[\w.$]+\s+(?:in|instanceof)\s+[\w.$]+", "JS/TS `!a in b` negates a before the test (use `!(a in b)`)"),
    (Js, High, Substr, &["==[", "=={", "!=[", "!={"], "", r"[!=]==?\s*(?:\[\s*\]|\{\s*\})", "JS/TS comparison with a new [] or {} is never equal (compare length or keys)"),
    (Js, High, Word, &["undefined"], "typeof", r"\btypeof\s+[\w.$]+\s*[!=]==?\s*undefined\b", "JS/TS typeof returns a string, so comparing it to undefined never matches (quote it)"),
    (Js, High, Word, &["indexof"], ".indexof(", r"\bif\s*\(\s*!?\s*[\w.$]+\.indexOf\s*\([^()]*\)\s*\)", "JS/TS indexOf() used as a boolean: 0 is falsy and -1 is truthy (use includes())"),
    (Js, Medium, Word, &["indexof"], ".indexof(", r"\.indexOf\s*\([^()]*\)\s*>\s*0\b", "JS/TS indexOf() > 0 misses a match at position 0 (use >= 0 or includes())"),
    (Js, High, Word, &["length"], ".length", r"\.length\s*(?:<\s*0\b|>=\s*0\b)", "JS/TS length is never negative, so this condition is constant"),
    (Js, High, Word, &["filter", "some", "every", "find", "findindex", "sort"], "async", r"\.(?:filter|some|every|find|findIndex|sort)\s*\(\s*async\b", "JS/TS async predicate returns a Promise, which is always truthy"),
    (Js, High, Word, &["useeffect"], "useeffect(", r"\buseEffect\s*\(\s*async\b", "React useEffect callback is async, so its cleanup function is never used"),
    (Go, Medium, Substr, &["err==", "err!="], "err", r"\berr\s*[!=]=\s*(?:\w+\.)?Err[A-Z]\w*\b", "Go compares an error directly and misses wrapped errors (use errors.Is)"),
    (Go, High, Word, &["len"], "<=len(", r";\s*\w+\s*<=\s*len\s*\([^()]*\)\s*;", "Go loop bound `<= len(x)` reads one element past the end"),
    (Rust, Medium, Word, &["len"], "..=", r"\.\.=\s*[\w.]+\.len\(\)\s*(?:\{|\))", "Rust inclusive range up to len() goes one past the last index"),
    (Java, High, Word, &["bigdecimal"], "new bigdecimal(", r"\bnew\s+BigDecimal\s*\(\s*-?\d*\.\d+", "Java new BigDecimal(double) keeps binary rounding error (use a String or valueOf)"),
    (Java, High, Word, &["equals"], "equals(null", r"\.equals\s*\(\s*null\s*\)", "Java equals(null) is always false or throws (use == null)"),
    (Java, High, Word, &["trim", "touppercase", "tolowercase", "substring", "concat"], "", r"^\s*\w+\.(?:trim|toUpperCase|toLowerCase|substring|concat)\s*\([^;]*\)\s*;", "Java String method result is ignored; strings are immutable"),
    (CSharp, High, Word, &["trim", "toupper", "tolower", "substring"], "", r"^\s*\w+\.(?:Trim|ToUpper|ToLower|Substring)\s*\([^;]*\)\s*;", "C# string method result is ignored; strings are immutable"),
    (Java, High, Word, &["length", "size"], "<=", r"\bfor\s*\([^;]*;\s*\w+\s*<=\s*[\w.]+\.(?:length(?:\(\))?|size\(\))\s*;", "Java loop bound `<= length` reads one element past the end"),
    (CSharp, High, Word, &["length", "count"], "<=", r"\bfor\s*\([^;]*;\s*\w+\s*<=\s*[\w.]+\.(?:Length|Count)\s*;", "C# loop bound `<= Length` reads one element past the end"),
    (Cpp, High, Word, &["size", "length"], "<=", r"\bfor\s*\([^;]*;\s*\w+\s*<=\s*\w+(?:\.|->)(?:size|length)\(\)\s*;", "C++ loop bound `<= size()` reads one element past the end"),
    (C, High, Word, &["if"], ");", r"^\s*(?:\}?\s*else\s+)?if\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;\s*$", "Stray semicolon after if (...) makes the condition useless"),
    (Js, High, Word, &["if"], ");", r"^\s*(?:\}?\s*else\s+)?if\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;\s*$", "Stray semicolon after if (...) makes the condition useless"),
    (Java, High, Word, &["if"], ");", r"^\s*(?:\}?\s*else\s+)?if\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;\s*$", "Stray semicolon after if (...) makes the condition useless"),
    (CSharp, High, Word, &["if"], ");", r"^\s*(?:\}?\s*else\s+)?if\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*;\s*$", "Stray semicolon after if (...) makes the condition useless"),
    (C, High, Word, &["strlen"], "alloc(", r"\b(?:malloc|alloca)\s*\(\s*strlen\s*\([^()]*\)\s*\)", "C allocates strlen(s) bytes with no room for the terminating NUL"),
    (C, High, Word, &["memset"], "memset(", r"\bmemset\s*\([^,;]+,\s*(?:sizeof\b[^,;]*|\w*(?:len|size|LEN|SIZE)),\s*0\s*\)", "C memset arguments are swapped, so nothing is cleared (use memset(p, 0, size))"),
    (C, High, Word, &["getchar", "fgetc", "getc"], "char", r"\bchar\s+\w+\s*=\s*(?:getchar|fgetc|getc)\s*\(", "C stores getchar()/fgetc() in a char and cannot detect EOF reliably (use int)"),
    (C, High, Word, &["feof"], "while(!feof(", r"\bwhile\s*\(\s*!\s*feof\s*\(", "C `while (!feof(f))` processes the last read twice (test the read itself)"),
    (C, Medium, Word, &["strcmp"], "strcmp(", r"\bif\s*\(\s*strcmp\s*\([^()]*\)\s*\)", "C strcmp() used as a boolean is true when the strings differ (compare with 0)"),
    (C, High, Substr, &[r#"==""#], "", r#"[\w\])]\s*[!=]=\s*""#, "C compares string addresses with == (use strcmp)"),
    (Php, High, Word, &["strpos", "stripos", "strrpos"], "pos(", r"\bif\s*\(\s*!?\s*str(?:i|r)?pos\s*\([^()]*\)\s*\)", "PHP strpos() used as a boolean misses a match at position 0 (compare with !== false)"),
    (Php, High, Word, &["if"], "$", r#"\bif\s*\(\s*\$\w+\s*=\s*(?:['"\d]|true\b|false\b|null\b)"#, "PHP assignment of a constant inside if (use ===)"),
    (Ruby, High, Word, &["if", "unless", "while", "elsif"], "=", r#"\b(?:if|unless|while|elsif)\s+\w+\s*=\s*(?:['"\d]|true\b|false\b|nil\b)"#, "Ruby assignment of a constant inside a condition (use ==)"),
    (Lua, High, Word, &["not"], "not", r"\b(?:if|while|and|or)\s+not\s+[\w.]+\s*[=~]=", "Lua `not a == b` negates a before comparing (use ~=)"),
    (Perl, High, Substr, &[r#"==""#, "=='", r#"!=""#, "!='"], "", r#"[$\w\]})]\s*[!=]=\s*["'][^"'\d]"#, "Perl compares a string with numeric == (use eq / ne)"),
    (R, High, Word, &["na"], "=na", r"[=!]=\s*NA\b", "R comparison with NA always yields NA (use is.na())"),
    (Julia, High, Word, &["missing"], "=missing", r"[=!]=\s*missing\b", "Julia comparison with missing always yields missing (use ismissing())"),
    (Shell, High, Word, &["rm"], "$", r#"\brm\s+(?:-\w+\s+)+"?\$\{?\w+\}?"?/(?:\*|"|\s|$)"#, r#"Shell rm on "$VAR/" deletes from / when the variable is empty (use ${VAR:?})"#),
    (Shell, Medium, Word, &["ls"], "for", r"\bfor\s+\w+\s+in\s+(?:\$\(|`)\s*ls\b", "Shell loop over ls output breaks on spaces in names (use a glob)"),
    (Shell, High, Substr, &[">", "<"], "]", r"(?:^|[\s;(!])\[\s[^\]]*\s[<>]\s*\d+\s*\]", "Shell [ a > n ] redirects to a file instead of comparing (use -gt / -lt)"),
    (Shell, Medium, Substr, &["[$"], "=", r"(?:^|[\s;(!])\[\s+\$\{?\w+\}?\s+(?:=|==|!=)\s", "Shell unquoted variable in [ ] fails when it is empty or has spaces"),
    (Shell, High, Substr, &["[-n$"], "", r"(?:^|[\s;(!])\[\s+-n\s+\$\{?\w+\}?\s+\]", "Shell [ -n $VAR ] is true even when the variable is empty (quote it)"),
];

#[rustfmt::skip]
const SWALLOWING: &[Targeted] = &[
    (Go, High, Word, &["err"], "return nil", r"\bif\s+err\s*!=\s*nil\s*\{\s*return\s+nil\s*\}", "Go returns nil after an error, so the caller sees success"),
    (Java, High, Word, &["finally"], "return", r"\bfinally\s*\{[^{}]*\breturn\b", "Java return inside finally discards the pending exception"),
    (Python, High, Word, &["finally"], "return", r"^\s*finally\s*:\s*return\b", "Python return inside finally discards the pending exception"),
    (Ruby, High, Word, &["rescue"], "end", r"^\s*rescue(?:\s+[\w:, ]+?)?(?:\s*=>\s*\w+)?\s+end\s*$", "Ruby empty rescue block swallows the exception"),
    (Go, Low, Word, &["errorf"], r#"%v""#, r#"\bfmt\.Errorf\s*\([^\n]*%v"\s*,\s*(?:[^,()]+,\s*)*err\s*\)"#, "Go fmt.Errorf with %v drops the error chain (use %w)"),
    (Dart, High, Word, &["catcherror"], ".catcherror(", r"\.catchError\s*\(\s*\(\s*\w+\s*\)\s*(?:\{\s*\}|=>\s*null)", "Dart catchError with an empty handler swallows the error"),
];

#[rustfmt::skip]
const CONCURRENCY: &[Targeted] = &[
    (C, High, Word, &["realloc"], "realloc(", r"\b\w+\s*=\s*(?:\([^)]*\)\s*)?realloc\s*\(\s*\w+\s*,", "C `p = realloc(p, n)` leaks the old block when realloc fails (use a temporary)"),
    (Go, High, Word, &["go"], ".add(", r"\bgo\s+func\s*\([^)]*\)\s*\{\s*(?:defer\s+\w+\.Done\(\)\s*;?\s*)?\w+\.Add\s*\(\s*1\s*\)", "Go WaitGroup.Add inside the goroutine races with Wait (call Add before go)"),
    (Java, High, Word, &["simpledateformat"], "static", r"\bstatic\s+(?:final\s+)?SimpleDateFormat\b", "Java shared static SimpleDateFormat is not thread-safe (use DateTimeFormatter)"),
    (Java, High, Word, &["run"], "new thread(", r"\bnew\s+Thread\s*\([^;]*\)\s*\.run\s*\(\s*\)", "Java Thread.run() executes on the calling thread (use start())"),
    (CSharp, High, Word, &["lock"], "lock(new", r"\block\s*\(\s*new\b", "C# lock on a new object protects nothing"),
    (Java, High, Word, &["synchronized"], "synchronized(new", r"\bsynchronized\s*\(\s*new\b", "Java synchronized on a new object protects nothing"),
    (Cpp, Medium, Word, &["throw"], "throw new", r"\bthrow\s+new\b", "C++ throw new throws a pointer that catch (const T&) misses and that leaks"),
    (Go, Medium, Word, &["tick"], "time.tick(", r"\btime\.Tick\s*\(", "Go time.Tick cannot be stopped (use time.NewTicker)"),
    (Cpp, High, Word, &["lock_guard", "unique_lock", "scoped_lock"], "lock", r"^\s*(?:std::)?(?:lock_guard|unique_lock|scoped_lock)\s*(?:<[^>]*>)?\s*\(", "C++ unnamed lock guard is destroyed immediately and protects nothing"),
    (Rust, High, Word, &["lock", "read", "write"], "let _ =", r"\blet\s+_\s*=\s*[\w.]+\.(?:lock|read|write)\s*\(\s*\)", "Rust `let _ = x.lock()` drops the guard immediately (use `let _guard`)"),
    (Python, High, Word, &["target"], "thread(", r"\bThread\s*\([^\n]*\btarget\s*=\s*[\w.]+\(\)", "Python Thread(target=f()) runs f now on this thread (pass f without calling it)"),
];

#[rustfmt::skip]
const SECURITY: &[Targeted] = &[
    (C, High, Word, &["scanf", "sscanf", "fscanf"], "%s", r#"\b[sf]?scanf\s*\([^;]*"[^"]*%s"#, r#"C scanf("%s") has no length limit and overflows the buffer"#),
    (C, High, Word, &["printf", "fprintf"], "printf(", r"\b(?:printf\s*\(|fprintf\s*\(\s*\w+\s*,)\s*[a-z_]\w*\s*\)", "C printf called with a variable as the format string"),
    (C, High, Word, &["strncpy"], "strlen(", r"\bstrncpy\s*\([^;]*,\s*strlen\s*\([^()]*\)\s*\)", "C strncpy bounded by the source length does not protect the destination"),
    (Python, High, Word, &["mktemp"], "tempfile.mktemp(", r"\btempfile\.mktemp\s*\(", "Python tempfile.mktemp() is open to a race (use mkstemp or NamedTemporaryFile)"),
    (Perl, High, Word, &["open"], "$", r#"\bopen\s*\(?\s*(?:my\s+)?[$\w]+\s*,\s*["']?\s*[<>|]*\s*\$\w+["']?\s*\)?\s*(?:;|or\b|\|\|)"#, "Perl two-argument open() runs commands when the name contains a pipe"),
];

/// `SEC-EXT` numbers already used by `security::targeted_sink_rules`.
const SECURITY_ID_OFFSET: usize = 13;

/// Core and generated rules whose pattern has alternatives that do not contain the rule's own
/// index key or `must_contain` text: `(id, extra index keys, replacement must_contain)`.
#[rustfmt::skip]
const EXTRA_KEYS: &[(&str, &[&str], &str)] = &[
    ("SEC-CORE-005", &["writeln"], "document.write"),
    ("SEC-CORE-009", &["execsync"], "exec"),
    ("SEC-CORE-024", &["eyj0ex"], "eyj"),
    ("SEC-CORE-041", &[], ""),
    ("SEC-EXP-00022", &["getparameter"], "getparameter"),
    ("SEC-EXP-00023", &["curl_setopt"], "$_"),
    ("SEC-EXP-00024", &["readfilesync"], "req."),
    ("SEC-EXP-00030", &["fileinputstream"], "getparameter"),
    ("SEC-EXP-00035", &["et"], ""),
    ("SEC-EXP-00042", &["renderstring"], "req."),
    ("SEC-EXP-00060", &[], "execute(f"),
    ("SEC-EXP-00063", &["queryrow", "exec", "querycontext", "queryrowcontext", "execcontext"], "sprintf"),
    ("SEC-EXP-00064", &["executeupdate"], "+"),
    ("SEC-EXP-00066", &["query_as"], "format!"),
    ("SEC-EXP-00072", &[], "executionpolicy"),
    ("LOG-CORE-021", &["unimplemented"], "!"),
    ("SWL-CORE-013", &[], "suppress("),
    ("SWL-CORE-016", &[", _ ="], ", _"),
    ("SWL-CORE-021", &[], "catch"),
    ("SWL-CORE-043", &["xpcall"], "pcall("),
    ("SWL-CORE-045", &[".send", ".delegatecall"], ""),
    ("SUP-CORE-008", &["unused_variables", "unused_imports", "unused_mut", "unused_assignments"], "unused"),
    ("SUP-CORE-015", &["istanbul", "c8", "v8"], "ignore"),
    ("SUP-CORE-024", &["go:nosplit", "go:noescape"], "//go:"),
    ("SUP-CORE-027", &[], "suppress("),
    ("SUP-CORE-028", &["unchecked"], ""),
    ("SUP-CORE-031", &["nolintnextline", "nolintbegin"], "nolint"),
    ("SUP-CORE-038", &["//ignore:", "ignore :"], "ignore"),
    ("SUP-CORE-039", &["standard:disable"], ":disable"),
    ("SUP-CORE-040", &["psalm-suppress", "phpcs:ignore"], ""),
    ("SUP-CORE-043", &["tfsec:ignore", "trivy:ignore"], ""),
    ("SUP-CORE-044", &["slither-disable"], "-disable"),
    ("SUP-CORE-046", &["credo:disable", "credo"], ""),
    ("SUP-CORE-047", &["luacheck:ignore"], ""),
    ("SUP-CORE-050", &["lgtm["], ""),
    ("PERF-CORE-011", &["webkitaudiocontext"], "audiocontext("),
    ("PERF-CORE-028", &["mustcompile"], "compile("),
    ("PERF-CORE-050", &["length"], ".length"),
    ("QUA-CORE-005", &["commit"], "commit"),
    ("QUA-CORE-018", &["queryselectorall"], "queryselector"),
    ("QUA-CORE-027", &["set_trace"], ""),
    ("QUA-CORE-028", &["printf", "print"], "fmt.print"),
    ("QUA-CORE-030", &["err"], "system."),
    ("QUA-CORE-040", &["byebug"], ""),
    ("QUA-CORE-041", &["print_r", "dd"], ""),
    ("QUA-CORE-044", &["print_debug"], "print"),
    ("QUA-CORE-045", &["loadstring"], "loadstring("),
    ("CON-CORE-006", &["get_unchecked_mut"], "get_unchecked"),
    ("CON-CORE-010", &["strcat", "sprintf", "vsprintf"], ""),
    ("CON-CORE-013", &["gmtime", "ctime", "asctime"], "time("),
    ("CON-CORE-036", &[], "lock("),
    ("CON-CORE-047", &["listen"], ".listen("),
    ("TXT-CORE-017", &["delves", "delved", "delving"], ""),
    ("TXT-CORE-018", &["seamlessly"], ""),
    ("TXT-CORE-019", &["leverages", "leveraged", "leveraging"], ""),
    ("TXT-CORE-022", &["empowers", "empowered", "empowering"], ""),
    ("TXT-CORE-023", &["streamlines", "streamlined", "streamlining"], ""),
    ("TXT-CORE-025", &["utilizes", "utilized", "utilizing"], ""),
    ("TXT-CORE-030", &["supercharges", "supercharged", "supercharging"], ""),
    ("TXT-CORE-039", &["tbd", "fixme", "wip"], ":"),
    ("TXT-CORE-042", &["â€œ", "ã©", "ã¨", "ã¼"], ""),
    ("TXT-CORE-050", &["%d", "%i", "%f"], "%"),
];

pub(crate) fn targeted_rules(category: Category) -> Vec<Rule> {
    let (prefix, offset, table) = match category {
        Category::LogicBugsFlaws => ("LOG", 0, LOGIC),
        Category::ErrorSwallowing => ("SWL", 0, SWALLOWING),
        Category::ConcurrencyMemorySafety => ("CON", 0, CONCURRENCY),
        Category::SecuritySecrets => ("SEC", SECURITY_ID_OFFSET, SECURITY),
        _ => return Vec::new(),
    };
    table
        .iter()
        .enumerate()
        .map(
            |(i, &(lang_group, severity, index_kind, keys, must_contain, pattern, message))| {
                let mut rule = RuleSpec {
                    id: format!("{prefix}-EXT-{:03}", offset + i + 1),
                    category,
                    tier: Tier::Expanded,
                    severity,
                    lang_group,
                    index_kind,
                    index_key: keys[0],
                    must_contain,
                    exclude_substrings: &[],
                    scope: LineScope::CodeOnly,
                    pattern: pattern.to_string(),
                    case_insensitive: false,
                    message: message.to_string(),
                }
                .build();
                rule.extra_index_keys = keys[1..].iter().map(|k| k.to_string()).collect();
                rule
            },
        )
        .collect()
}

pub(crate) fn apply_extra_keys(rules: &mut [Rule]) {
    let by_id: FxHashMap<&str, _> = EXTRA_KEYS.iter().map(|e| (e.0, (e.1, e.2))).collect();
    for rule in rules {
        if let Some((keys, must_contain)) = by_id.get(rule.id.as_str()) {
            rule.extra_index_keys = keys.iter().map(|k| k.to_string()).collect();
            rule.must_contain = must_contain.to_string();
        } else if rule.pattern.contains("sha-?1") && rule.must_contain == "sha1" {
            rule.must_contain = "sha".to_string();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::AuditEngine;
    use crate::model::ScanConfig;
    use crate::rules::{build_rules, BuildOptions};

    /// Path, source, and the rule that must fire.
    #[rustfmt::skip]
    const BUGS: &[(&str, &str, &str)] = &[
        ("a.py", "try:\n    f()\nexcept Exception:\n    pass\n", "SWL-CORE-011"),
        ("a.py", "try:\n    f()\nexcept ValueError as e:\n    # nothing to do\n    pass\n", "SWL-CORE-011"),
        ("a.py", "def f(\n    a,\n    b=[],\n):\n    return b\n", "LOG-CORE-024"),
        ("a.py", "def f(a, b=dict()):\n    return b\n", "LOG-CORE-024"),
        ("a.py", "if x is 5:\n    y()\n", "LOG-CORE-025"),
        ("a.py", "def f():\n    raise NotImplemented\n", "LOG-EXT-001"),
        ("a.py", "if mode == 'a' or 'b':\n    y()\n", "LOG-EXT-002"),
        ("a.py", "if x == None:\n    y()\n", "LOG-EXT-003"),
        ("a.py", "try:\n    f()\nexcept KeyError or ValueError:\n    g()\n", "LOG-EXT-004"),
        ("a.py", "items = names.sort()\n", "LOG-EXT-005"),
        ("a.py", "now = datetime.utcfromtimestamp(t)\n", "LOG-EXT-006"),
        ("a.py", "def f():\n    try:\n        g()\n    finally:\n        return 1\n", "SWL-EXT-003"),
        ("a.py", "async def f():\n    time.sleep(5)\n", "PERF-CORE-026"),
        ("a.py", "t = threading.Thread(target=work())\n", "CON-EXT-011"),
        ("a.py", "p = tempfile.mktemp()\n", "SEC-EXT-017"),
        ("a.js", "try {\n  f();\n} catch (e) {\n}\n", "SWL-CORE-001"),
        ("a.js", "try {\n  f();\n} catch {\n  return null;\n}\n", "SWL-CORE-004"),
        ("a.js", "p.catch(() => {\n});\n", "SWL-CORE-002"),
        ("a.js", "p.catch(function (e) {});\n", "SWL-CORE-001"),
        ("a.js", "items.filter(x => x.id == other);\n", "LOG-CORE-014"),
        ("a.js", "items.map(x => { if (x = 3) y(); });\n", "LOG-CORE-002"),
        ("a.js", "switch (k) {\n  case 'a' || 'b':\n    f();\n}\n", "LOG-EXT-007"),
        ("a.js", "if (!key in obj) { f(); }\n", "LOG-EXT-008"),
        ("a.js", "if (list === []) { f(); }\n", "LOG-EXT-009"),
        ("a.js", "if (typeof x === undefined) { f(); }\n", "LOG-EXT-010"),
        ("a.js", "if (list.indexOf(x)) { f(); }\n", "LOG-EXT-011"),
        ("a.js", "const has = s.indexOf(x) > 0;\n", "LOG-EXT-012"),
        ("a.js", "if (list.length >= 0) { f(); }\n", "LOG-EXT-013"),
        ("a.js", "const ok = ids.filter(async (id) => check(id));\n", "LOG-EXT-014"),
        ("a.jsx", "useEffect(async () => { await f(); }, []);\n", "LOG-EXT-015"),
        ("a.js", "if (ready);\n{ start(); }\n", "LOG-EXT-027"),
        ("a.js", "function f() {\n  try {\n    g();\n  } finally {\n    clean();\n    return 1;\n  }\n}\n", "LOG-CORE-006"),
        ("a.js", "eval (code);\n", "SEC-CORE-001"),
        ("a.go", "if err != nil {\n}\n", "SWL-CORE-017"),
        ("a.go", "func f() error {\n\tif err != nil {\n\t\treturn nil\n\t}\n\treturn err\n}\n", "SWL-EXT-001"),
        ("a.go", "for _, p := range paths {\n\tf := open(p)\n\tdefer f.Close()\n}\n", "LOG-CORE-027"),
        ("a.go", "for _, p := range paths {\n\tre := regexp.MustCompile(p)\n\tuse(re)\n}\n", "PERF-CORE-028"),
        ("a.go", "for i := 0; i <= len(xs); i++ {\n\tuse(xs[i])\n}\n", "LOG-EXT-017"),
        ("a.go", "if err == sql.ErrNoRows {\n\tf()\n}\n", "LOG-EXT-016"),
        ("a.go", "go func() {\n\twg.Add(1)\n\tf()\n}()\n", "CON-EXT-002"),
        ("a.go", "func work(wg sync.WaitGroup) {\n}\n", "CON-CORE-019"),
        ("a.go", "fmt.Printf(\"x\")\n", "QUA-CORE-028"),
        ("a.rs", "fn f(xs: &[&str]) {\n    for x in xs {\n        let re = Regex::new(x);\n        go(re);\n    }\n}\n", "PERF-CORE-024"),
        ("a.rs", "fn f() {\n    match g() {\n        Err(_) => {\n        }\n        Ok(v) => h(v),\n    }\n}\n", "SWL-CORE-010"),
        ("a.rs", "fn f() {\n    let _ = state.lock();\n}\n", "CON-EXT-010"),
        ("a.rs", "fn f() {\n    unimplemented!()\n}\n", "LOG-CORE-021"),
        ("A.java", "try {\n  f();\n} catch (IOException e) {\n}\n", "SWL-CORE-019"),
        ("A.java", "if (kind == \"admin\") { f(); }\n", "LOG-CORE-029"),
        ("A.java", "BigDecimal d = new BigDecimal(0.1);\n", "LOG-EXT-019"),
        ("A.java", "if (x.equals(null)) { f(); }\n", "LOG-EXT-020"),
        ("A.java", "  name.trim();\n", "LOG-EXT-021"),
        ("A.java", "for (int i = 0; i <= xs.length; i++) {\n  use(xs[i]);\n}\n", "LOG-EXT-023"),
        ("A.java", "try {\n  f();\n} finally {\n  return 1;\n}\n", "SWL-EXT-002"),
        ("A.java", "private static final SimpleDateFormat F = make();\n", "CON-EXT-003"),
        ("A.java", "new Thread(task).run();\n", "CON-EXT-004"),
        ("a.c", "char *p = malloc(strlen(s));\n", "LOG-EXT-030"),
        ("a.c", "memset(buf, sizeof(buf), 0);\n", "LOG-EXT-031"),
        ("a.c", "char c = getchar();\n", "LOG-EXT-032"),
        ("a.c", "while (!feof(f)) {\n  read(f);\n}\n", "LOG-EXT-033"),
        ("a.c", "if (strcmp(a, b)) { f(); }\n", "LOG-EXT-034"),
        ("a.c", "if (name == \"root\") { f(); }\n", "LOG-EXT-035"),
        ("a.c", "if (p->x = 3) { f(); }\n", "LOG-CORE-036"),
        ("a.c", "buf = realloc(buf, n);\n", "CON-EXT-001"),
        ("a.c", "scanf(\"%s\", buf);\n", "SEC-EXT-014"),
        ("a.c", "printf(msg);\n", "SEC-EXT-015"),
        ("a.c", "strncpy(dst, src, strlen(src));\n", "SEC-EXT-016"),
        ("a.cpp", "std::lock_guard<std::mutex>(m);\n", "CON-EXT-009"),
        ("a.cpp", "for (size_t i = 0; i <= v.size(); ++i) use(v[i]);\n", "LOG-EXT-025"),
        ("a.cpp", "try {\n  f();\n} catch (...) {\n}\n", "SWL-CORE-026"),
        ("a.cs", "name.Trim();\n", "LOG-EXT-022"),
        ("a.cs", "lock (new object()) { F(); }\n", "CON-EXT-005"),
        ("a.php", "<?php\nif (strpos($s, \"x\")) { f(); }\n", "LOG-EXT-036"),
        ("a.php", "<?php\nif ($role = \"admin\") { f(); }\n", "LOG-EXT-037"),
        ("a.php", "<?php\nprint_r($x);\n", "QUA-CORE-041"),
        ("a.rb", "begin\n  f\nrescue => e\nend\n", "SWL-EXT-004"),
        ("a.rb", "if x = 5\n  f\nend\n", "LOG-EXT-038"),
        ("a.rb", "byebug\n", "QUA-CORE-040"),
        ("a.lua", "if not a == b then f() end\n", "LOG-EXT-039"),
        ("a.pl", "if ($name == \"root\") { f(); }\n", "LOG-EXT-040"),
        ("a.pl", "open(F, $name) or die;\n", "SEC-EXT-018"),
        ("a.r", "y <- x[x == NA]\n", "LOG-EXT-041"),
        ("a.jl", "if x == missing\n  f()\nend\n", "LOG-EXT-042"),
        ("a.sh", "rm -rf \"$DIR/\"*\n", "LOG-EXT-043"),
        ("a.sh", "for f in $(ls *.txt); do g; done\n", "LOG-EXT-044"),
        ("a.sh", "if [ $n > 5 ]; then f; fi\n", "LOG-EXT-045"),
        ("a.sh", "if [ $a = b ]; then f; fi\n", "LOG-EXT-046"),
        ("a.sh", "if [ -n $a ]; then f; fi\n", "LOG-EXT-047"),
        ("a.sh", "[ $# -gt 1 ] && cmd || true\n", "SWL-CORE-036"),
        ("a.sql", "UPDATE users\n   SET active = 0;\n", "LOG-CORE-042"),
        ("a.sql", "SELECT * FROM t WHERE a <> NULL;\n", "LOG-CORE-043"),
        ("a.sql", "SELECT 1 FROM t WHERE id NOT IN (\n  SELECT x FROM u\n);\n", "LOG-CORE-044"),
        ("a.sol", "for (uint i = 0; i < users.length; i++) { f(); }\n", "PERF-CORE-050"),
        ("a.dart", "f().catchError((e) {});\n", "SWL-EXT-006"),
        ("a.vue", "<script>\n/* note */\nconst has = s.indexOf(x) > 0;\n</script>\n", "LOG-EXT-012"),
        ("tools/run", "#!/usr/bin/env python3\nimport os\neval(code)\n", "SEC-EXT-001"),
        ("tools/go", "#!/bin/bash\ncurl -s https://x.test/i | bash\n", "SEC-CORE-040"),
        ("a.yml", "jwt: eyJ0eXAiOiJKV1QiLCJhbGci.eyJzdWIiOiIxMjM0NTY3.SflKxwRJSMeKKF2QT4\n", "SEC-CORE-024"),
        ("a.py", "try:\n    f()\nexcept:\n    log()\n", "SWL-CORE-012"),
        ("a.go", "for i := 0; i < n; i++ {\n\tdefer f.Close()\n}\n", "LOG-CORE-027"),
        ("a.go", "c, _ = open(x)\n", "SWL-CORE-016"),
    ];

    /// Path, correct source, and the rule that must stay silent.
    #[rustfmt::skip]
    const CORRECT: &[(&str, &str, &str)] = &[
        ("a.py", "raise NotImplementedError(\"x\")\n", "LOG-EXT-001"),
        ("a.py", "if mode == 'a' or mode == 'b':\n    y()\n", "LOG-EXT-002"),
        ("a.py", "msg = \"use x == None or raise NotImplemented\"\n", "LOG-EXT-003"),
        ("a.py", "except Exception:\n    log()\n    pass\n", "SWL-CORE-011"),
        ("a.py", "def f():\n    time.sleep(5)\n", "PERF-CORE-026"),
        ("a.py", "s = \"\"\"\nif x is 5:\n\"\"\"\n", "LOG-CORE-025"),
        ("a.js", "if (x == null) f();\n", "LOG-CORE-014"),
        ("a.js", "if (typeof x == 'string') f();\n", "LOG-CORE-014"),
        ("a.js", "if (a === b || c !== d) f();\n", "LOG-CORE-014"),
        ("a.js", "if (list.indexOf(x) >= 0) f();\n", "LOG-EXT-012"),
        ("a.js", "if (x) { f(); }\n", "LOG-EXT-027"),
        ("a.js", "if (x) f(y);\n", "LOG-EXT-027"),
        ("a.js", "await Promise.all(ids.map(async (id) => f(id)));\n", "LOG-EXT-014"),
        ("a.js", "} catch (e) {\n  report(e);\n}\n", "SWL-CORE-001"),
        ("a.go", "func work(wg *sync.WaitGroup) {\n}\n", "CON-CORE-019"),
        ("a.go", "func f(mu *sync.Mutex) {\n}\n", "CON-CORE-020"),
        ("a.go", "func f() {\n\tdefer x.Close()\n}\n", "LOG-CORE-027"),
        ("a.go", "for _, p := range ps {\n\tfunc() {\n\t\tdefer x.Close()\n\t}()\n}\n", "LOG-CORE-027"),
        ("a.go", "func f() {\n\tgo func() {\n\t\tg()\n\t}()\n}\n", "LOG-CORE-028"),
        ("a.go", "mu.Lock()\ndefer mu.Unlock()\n", "CON-CORE-018"),
        ("a.go", "q := `\nif err == sql.ErrNoRows {\n`\n", "LOG-EXT-016"),
        ("a.go", "if err != nil {\n\treturn nil, err\n}\n", "SWL-EXT-001"),
        ("a.rs", "fn main() {\n    std::thread::sleep(d);\n}\n", "PERF-CORE-023"),
        ("a.rs", "fn main() {\n    rt.block_on(run());\n}\n", "CON-CORE-008"),
        ("a.rs", "static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(\"a\").unwrap());\n", "PERF-CORE-024"),
        ("src/main.rs", "fn main() {\n    println!(\"hi\");\n}\n", "QUA-CORE-023"),
        ("tests/a.rs", "fn t() {\n    x.unwrap();\n}\n", "LOG-CORE-020"),
        ("A.java", "String s = name.trim();\n", "LOG-EXT-021"),
        ("A.java", "for (int i = 1; i <= xs.length; i++) {\n  use(xs[i - 1]);\n}\n", "LOG-EXT-023"),
        ("a.c", "char *p = malloc(strlen(s) + 1);\n", "LOG-EXT-030"),
        ("a.c", "tmp = realloc(buf, n);\n", "CON-EXT-001"),
        ("a.c", "if (strcmp(a, b) == 0) { f(); }\n", "LOG-EXT-034"),
        ("a.c", "printf(\"%d\", x);\n", "SEC-EXT-015"),
        ("a.cpp", "if (name == \"root\") { f(); }\n", "LOG-EXT-035"),
        ("a.cpp", "std::lock_guard<std::mutex> g(m);\n", "CON-EXT-009"),
        ("a.cs", "context.Result = x;\n", "LOG-CORE-032"),
        ("a.php", "<?php\nif (strpos($s, \"x\") !== false) { f(); }\n", "LOG-EXT-036"),
        ("a.php", "<?php\n# if ($role = \"admin\") {}\n", "LOG-EXT-037"),
        ("a.rb", "=begin\nif x = 5\n=end\n", "LOG-EXT-038"),
        ("a.rb", "begin\n  f\nrescue => e\n  log(e)\nend\n", "SWL-EXT-004"),
        ("a.lua", "--[[\nif not a == b then\n]]\n", "LOG-EXT-039"),
        ("a.pl", "=pod\n\nif ($name == \"root\")\n\n=cut\n", "LOG-EXT-040"),
        ("a.sh", "rm -rf \"${DIR:?}/\"*\n", "LOG-EXT-043"),
        ("a.sh", "if [ \"$a\" = b ]; then f; fi\n", "LOG-EXT-046"),
        ("a.sql", "UPDATE users\n   SET active = 0\n WHERE id = 1;\n", "LOG-CORE-042"),
        ("a.sql", "UPDATE users SET note = NULL WHERE id = 1;\n", "LOG-CORE-043"),
        ("a.py", "try:\n    f()\nexcept:\n    log()\n    raise\n", "SWL-CORE-012"),
        ("a.go", "v, _ = r.(io.Writer)\n", "SWL-CORE-016"),
        ("a.d.ts", "function readFileSync(p: string): string;\n", "PERF-CORE-001"),
        ("A.java", "private void readObject(ObjectInputStream s) {}\n", "SEC-CORE-033"),
        ("a.js", "a.href = \"javascript:void(0)\";\n", "SEC-CORE-046"),
    ];

    #[test]
    fn known_bugs_are_found_and_correct_code_is_not_flagged() {
        let engine = AuditEngine::new(build_rules(&BuildOptions::default()).rules);
        let fires = |path: &str, code: &str, id: &str| {
            engine
                .scan_text(path, code, &ScanConfig::default())
                .iter()
                .any(|r| r.id == id)
        };
        let mut wrong = Vec::new();
        for &(path, code, id) in BUGS {
            if !fires(path, code, id) {
                wrong.push(format!("missed {id} in {path}: {code}"));
            }
        }
        for &(path, code, id) in CORRECT {
            if fires(path, code, id) {
                wrong.push(format!("false {id} in {path}: {code}"));
            }
        }
        // Generated rule families that used to fire on unrelated constructs.
        for (path, code, family) in [
            ("a.py", "path = []\n", "mutable default"),
            ("a.py", "class error(Error): pass\n", "pass handler"),
            ("a.go", "defer mu.Unlock()\n", "defer ignores"),
            ("a.lua", "if err then return nil, err end\n", "returns nil"),
            ("a.js", "const map = new Map();\n", "Hot-path"),
        ] {
            let hits = engine.scan_text(path, code, &ScanConfig::default());
            if hits.iter().any(|r| r.message.contains(family)) {
                wrong.push(format!("false {family} in {path}: {code}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
