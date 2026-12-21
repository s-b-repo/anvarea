use crate::model::{Category, IndexKind, LangGroup, Rule, Severity, Tier, EXPANDED_PER_CATEGORY};
use crate::rules::{dedupe_key, make_rule, push_unique, RulePack};
use rustc_hash::FxHashSet;

pub struct LogicBugsRulePack;

impl RulePack for LogicBugsRulePack {
    fn category(&self) -> Category {
        Category::LogicBugsFlaws
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::LogicBugsFlaws;
        let r = |n: usize,
                 sev: Severity,
                 lg: LangGroup,
                 ik: IndexKind,
                 key: &str,
                 mc: &str,
                 ex: &[&str],
                 pat: &str,
                 ci: bool,
                 msg: &str| {
            make_rule(
                format!("LOG-CORE-{n:03}"),
                c,
                Tier::Core,
                sev,
                lg,
                ik,
                key,
                mc,
                ex,
                pat.to_string(),
                ci,
                msg.to_string(),
            )
        };

        vec![
            r(1, Severity::High, LangGroup::All, IndexKind::Word, "nan", "nan", &[], r"(?:===?|!==?)\s*NaN\b|\bNaN\s*(?:===?|!==?)", false, "Direct equality with NaN is always false (use isNaN/is_nan)"),
            r(2, Severity::High, LangGroup::Js, IndexKind::Word, "if", "if (", &["==", "!=", "<=", ">=", "=>"], r"\bif\s*\(\s*[a-zA-Z_$][\w$]*\s*=\s*[^=]", false, "Accidental assignment (=) inside if() condition"),
            r(3, Severity::High, LangGroup::Js, IndexKind::Word, "for", "<=", &[], r"\bfor\s*\([^;]*;\s*[a-zA-Z_$]\w*\s*<=\s*[a-zA-Z0-9_$.]+\.length\b", false, "Off-by-one loop bound (<= .length) reads past end of array"),
            r(4, Severity::High, LangGroup::Js, IndexKind::Word, "foreach", ".foreach(", &[], r"\.forEach\s*\(\s*async\b", false, "Async callback inside Array.forEach is not awaited"),
            r(5, Severity::High, LangGroup::Js, IndexKind::Word, "promise", "new promise(", &[], r"\bnew\s+Promise\s*\(\s*async\b", false, "Async executor in new Promise() hides rejected errors"),
            r(6, Severity::High, LangGroup::Js, IndexKind::Word, "finally", "finally", &[], r"\bfinally\s*\{[^}]*\breturn\b", false, "return inside finally block overrides exceptions and prior returns"),
            r(7, Severity::Medium, LangGroup::Js, IndexKind::Word, "parseint", "parseint(", &[], r"\bparseInt\s*\([^,)]+\)", false, "parseInt() without explicit radix risks octal/hex misparsing"),
            r(8, Severity::Medium, LangGroup::Js, IndexKind::Word, "sort", ".sort()", &[], r"\.sort\s*\(\s*\)", false, "Array.sort() without comparator sorts numbers lexicographically"),
            r(9, Severity::High, LangGroup::Js, IndexKind::Word, "delete", "delete ", &[], r"\bdelete\s+[a-zA-Z_$][\w$]*\s*\[\s*[0-9i]\s*\]", false, "delete arr[i] leaves sparse undefined holes instead of shrinking array"),
            r(10, Severity::Medium, LangGroup::Js, IndexKind::Word, "isnan", "isnan(", &["number.isnan"], r"(?:^|[^.\w])\bisNaN\s*\(", false, "Global isNaN() coerces strings/booleans (use Number.isNaN)"),
            r(11, Severity::Medium, LangGroup::Js, IndexKind::Word, "isfinite", "isfinite(", &["number.isfinite"], r"(?:^|[^.\w])\bisFinite\s*\(", false, "Global isFinite() coerces non-numbers (use Number.isFinite)"),
            r(12, Severity::Medium, LangGroup::Js, IndexKind::Word, "instanceof", "instanceof array", &[], r"\binstanceof\s+Array\b", false, "instanceof Array fails across realms/iframes (use Array.isArray)"),
            r(13, Severity::High, LangGroup::Js, IndexKind::Word, "typeof", "typeof ", &[], r#"\btypeof\s+\w+\s*===?\s*['"](?:array|null|undefiend|strng|numbr|bolean)['"]"#, false, "Impossible/misspelled typeof comparison"),
            r(14, Severity::High, LangGroup::Js, IndexKind::Substr, "==", "==", &["===", "!==", "<=", ">=", "=>"], r"[^=!<>]==[^=]", false, "Loose equality (==) triggers coercive comparison bugs"),
            r(15, Severity::High, LangGroup::Ts, IndexKind::Substr, "!.", "!.", &[], r"[a-zA-Z0-9_)]!\.", false, "TypeScript non-null assertion (!.) bypasses null/undefined check"),
            r(16, Severity::High, LangGroup::Ts, IndexKind::Word, "any", "as any", &[], r"\bas\s+any\b", false, "TypeScript 'as any' disables compile-time logic & contract checks"),
            r(17, Severity::High, LangGroup::Ts, IndexKind::Word, "unknown", "as unknown as", &[], r"\bas\s+unknown\s+as\b", false, "TypeScript double cast 'as unknown as' masks incompatible types"),
            r(18, Severity::High, LangGroup::Vue, IndexKind::Word, "for", "v-for", &[], r"v-for\s*=[^>]*\bv-if\s*=|\bv-if\s*=[^>]*\bv-for\s*=", false, "Vue v-for and v-if on same element causes precedence bugs"),
            r(19, Severity::High, LangGroup::Vue, IndexKind::Word, "watcheffect", "watcheffect(", &[], r"\bwatchEffect\s*\(\s*async\b", false, "Async watchEffect stops tracking reactive dependencies after first await"),
            r(20, Severity::High, LangGroup::Rust, IndexKind::Word, "unwrap", ".unwrap()", &[], r"\.unwrap\s*\(\s*\)", false, "Rust .unwrap() panics in production on None/Err"),
            r(21, Severity::High, LangGroup::Rust, IndexKind::Word, "todo", "todo!(", &[], r"\b(?:todo|unimplemented)!\s*\(", false, "Rust todo!()/unimplemented!() panics at runtime"),
            r(22, Severity::Critical, LangGroup::Rust, IndexKind::Word, "transmute", "transmute", &[], r"\bmem::transmute\b", false, "Rust mem::transmute risks undefined behavior on layout/validity mismatch"),
            r(23, Severity::High, LangGroup::Rust, IndexKind::Word, "forget", "mem::forget", &[], r"\bmem::forget\s*\(", false, "Rust mem::forget skips Drop destructors and leaks resources/guards"),
            r(24, Severity::High, LangGroup::Python, IndexKind::Word, "def", "def ", &[], r"\bdef\s+\w+\s*\([^)]*=\s*(?:\[\s*\]|\{\s*\})", false, "Python mutable default argument ([] or {}) shared across all calls"),
            r(25, Severity::High, LangGroup::Python, IndexKind::Word, "is", " is ", &["is none", "is not none", "is true", "is false"], r#"\bis\s+(?:['"][^'"]+['"]|[0-9]{2,})"#, false, "Python 'is' compares object identity instead of value equality (use ==)"),
            r(26, Severity::High, LangGroup::Python, IndexKind::Word, "assert", "assert (", &[], r"^\s*assert\s*\([^,]+,", false, "Python `assert (cond, msg)` asserts a non-empty tuple — always True!"),
            r(27, Severity::High, LangGroup::Go, IndexKind::Word, "defer", "defer ", &[], r"\bfor\b[^\n]*\{[^\n]*\bdefer\s+", false, "Go defer inside loop accumulates until function returns (resource exhaustion)"),
            r(28, Severity::High, LangGroup::Go, IndexKind::Word, "go", "go func(", &[], r"\bgo\s+func\s*\(\s*\)\s*\{", false, "Go goroutine closure capturing loop variable risks data race"),
            r(29, Severity::High, LangGroup::Java, IndexKind::Word, "equals", "==", &[], r#"\b(?:String|name|id|key|status|type)\w*\s*==\s*""#, false, "Java == compares String object references instead of .equals()"),
            r(30, Severity::High, LangGroup::Kotlin, IndexKind::Substr, "!!", "!!", &[], r"[a-zA-Z0-9_)]!!", false, "Kotlin non-null assertion (!!) throws NullPointerException on null"),
            r(31, Severity::High, LangGroup::Kotlin, IndexKind::Word, "globalscope", "globalscope", &[], r"\bGlobalScope\.(?:launch|async)\b", false, "Kotlin GlobalScope leaks coroutines beyond structured concurrency"),
            r(32, Severity::High, LangGroup::CSharp, IndexKind::Word, "result", ".result", &[], r"\.Result\b", false, "C# blocking Task.Result risks deadlocks on UI/synchronization context"),
            r(33, Severity::High, LangGroup::CSharp, IndexKind::Word, "void", "async void", &[], r"\basync\s+void\b", false, "C# async void cannot be awaited and crashes process on unhandled error"),
            r(34, Severity::High, LangGroup::CSharp, IndexKind::Word, "throw", "throw ", &[], r"\bthrow\s+(?:ex|e|err|exception)\s*;", false, "C# `throw ex;` destroys original stack trace (use bare `throw;`)"),
            r(35, Severity::High, LangGroup::C, IndexKind::Word, "sizeof", "sizeof(", &[], r"\bsizeof\s*\(\s*[a-zA-Z_]\w*\s*\)\s*/\s*sizeof", false, "C sizeof(ptr)/sizeof(*ptr) miscomputes length on decayed pointers"),
            r(36, Severity::High, LangGroup::C, IndexKind::Word, "if", "if (", &["==", "!=", "<=", ">="], r"\bif\s*\(\s*[a-zA-Z_]\w*\s*=\s*[^=]", false, "C/C++ accidental assignment inside if() condition"),
            r(37, Severity::High, LangGroup::Cpp, IndexKind::Word, "reinterpret_cast", "reinterpret_cast", &[], r"\breinterpret_cast\s*<", false, "C++ reinterpret_cast risks strict-aliasing UB"),
            r(38, Severity::High, LangGroup::Swift, IndexKind::Substr, "try!", "try!", &[], r"\btry!\s+", false, "Swift force try! crashes process on thrown error"),
            r(39, Severity::High, LangGroup::Swift, IndexKind::Substr, "as!", "as!", &[], r"\bas!\s+", false, "Swift force cast as! crashes on type mismatch"),
            r(40, Severity::High, LangGroup::Swift, IndexKind::Word, "fatalerror", "fatalerror(", &[], r"\bfatalError\s*\(", false, "Swift fatalError() unconditionally terminates app"),
            r(41, Severity::Critical, LangGroup::Sql, IndexKind::Word, "delete", "delete from", &["where"], r#"^\s*DELETE\s+FROM\s+[a-zA-Z0-9_."]+\s*;"#, true, "SQL DELETE FROM without WHERE deletes entire table"),
            r(42, Severity::Critical, LangGroup::Sql, IndexKind::Word, "update", "update ", &["where"], r#"^\s*UPDATE\s+[a-zA-Z0-9_."]+\s+SET\s+[^;]+;"#, true, "SQL UPDATE without WHERE mutates entire table"),
            r(43, Severity::High, LangGroup::Sql, IndexKind::Word, "null", "= null", &[], r"(?:!=|<>|=)\s*NULL\b", true, "SQL = NULL / != NULL is always UNKNOWN (use IS NULL / IS NOT NULL)"),
            r(44, Severity::High, LangGroup::Sql, IndexKind::Word, "in", "not in", &[], r"\bNOT\s+IN\s*\(\s*SELECT\b", true, "SQL NOT IN (SELECT ...) returns empty set if subquery yields any NULL"),
            r(45, Severity::High, LangGroup::Php, IndexKind::Substr, "==", "==", &["===", "!==", "<=", ">=", "=>"], r"\$[a-zA-Z_]\w*\s*==\s*", false, "PHP loose == comparison causes type-juggling logic flaws (use ===)"),
            r(46, Severity::High, LangGroup::Solidity, IndexKind::Word, "origin", "tx.origin", &[], r"\btx\.origin\b", false, "Solidity tx.origin authentication is vulnerable to phishing/proxy flaws"),
            r(47, Severity::High, LangGroup::GdScript, IndexKind::Word, "get_node", "get_node(", &["get_node_or_null"], r"\bget_node\s*\(", false, "Godot get_node() crashes on missing node path (prefer get_node_or_null)"),
            r(48, Severity::High, LangGroup::Shell, IndexKind::Word, "rm", "rm -rf", &[], r"\brm\s+-rf\s+\$[a-zA-Z_{]", false, "Shell rm -rf with unquoted variable expansion risks catastrophic deletion"),
            r(49, Severity::High, LangGroup::All, IndexKind::Word, "debugger", "debugger", &[], r"^\s*debugger\s*;?\s*$", false, "Leftover debugger breakpoint in source"),
            r(50, Severity::High, LangGroup::All, IndexKind::Word, "if", "if (", &[], r"\bif\s*\(\s*(?:true|false)\s*\)\s*\{", false, "Constant boolean condition if(true)/if(false) indicates dead or broken logic"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::LogicBugsFlaws;
        let mut out = Vec::with_capacity(EXPANDED_PER_CATEGORY);
        let mut seen: FxHashSet<String> = core.iter().map(dedupe_key).collect();
        let mut seq: usize = 1;

        let mut add = |sev: Severity,
                       lg: LangGroup,
                       ik: IndexKind,
                       key: &str,
                       mc: &str,
                       ex: &[&str],
                       pat: String,
                       ci: bool,
                       msg: String|
         -> bool {
            let id = format!("LOG-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                make_rule(id, c, Tier::Expanded, sev, lg, ik, key, mc, ex, pat, ci, msg),
            )
        };

        // Matrix 1: Universal logic flaws across ALL 38 code languages x common domain identifiers
        let vars = [
            "index", "idx", "count", "len", "length", "size", "offset", "limit", "cursor", "page",
            "total", "amount", "balance", "price", "rate", "ratio", "score", "weight", "timeout",
            "delay", "retry", "attempt", "status", "code", "state", "flag", "mode", "level",
            "port", "host", "path", "file", "data", "body", "payload", "result", "value", "item",
            "entry", "node", "user", "token", "session", "cache", "queue", "buffer", "chunk",
            "frame", "delta", "time", "timestamp", "date", "lock", "mutex", "handle", "stream",
        ];

        // Dual-literal: index_key = var, must_contain = flaw's distinctive second token!
        let universal_flaws: &[(&str, &[&str], &str, &str)] = &[
            ("=== nan", &[], r"\b{V}\w*\s*(?:===?|!==?)\s*NaN\b", "direct NaN equality is always false"),
            ("== null", &["==="], r"\b{V}\w*\s*==\s*null\b", "loose == null comparison"),
            ("!= null", &["!=="], r"\b{V}\w*\s*!=\s*null\b", "loose != null comparison"),
            ("== undefined", &["==="], r"\b{V}\w*\s*==\s*undefined\b", "loose == undefined comparison"),
            ("[-1]", &[], r"\b{V}\w*\[\s*-1\s*\]", "negative index [-1] boundary flaw"),
            (".unwrap()", &[], r"\b{V}\w*[^\n]{0,30}\.unwrap\s*\(\s*\)", "unchecked .unwrap() panic risk"),
            (".expect(", &[], r"\b{V}\w*[^\n]{0,30}\.expect\s*\(", "unchecked .expect() panic risk"),
            ("as any", &[], r"\b{V}\w*[^\n]{0,30}\bas\s+any\b", "unsafe as any cast"),
            ("as unknown as", &[], r"\b{V}\w*[^\n]{0,30}\bas\s+unknown\s+as\b", "unsafe double cast"),
            ("!.", &[], r"\b{V}\w*!\.", "non-null assertion (!.)"),
            ("!!", &[], r"\b{V}\w*!!", "force non-null assertion (!!)"),
            ("try!", &[], r"\btry!\s+[^\n]{0,25}\b{V}\w*", "force try! crash"),
            ("as!", &[], r"\b{V}\w*\s+as!\s+", "force cast as! crash"),
            (".result", &[], r"\b{V}\w*\.Result\b", "blocking .Result deadlock"),
            (".wait(", &[], r"\b{V}\w*\.Wait\s*\(", "blocking .Wait() deadlock"),
            ("parseint(", &[], r"\bparseInt\s*\(\s*{V}\w*\s*\)", "radix-less parseInt()"),
            (".sort()", &[], r"\b{V}\w*\.sort\s*\(\s*\)", "comparator-less .sort()"),
            ("new date(", &[], r"\b{V}\w*[^\n]{0,25}new\s+Date\s*\(", "raw new Date() timezone/parsing flaw"),
            ("== 0.1", &[], r"\b{V}\w*\s*===?\s*0\.(?:1|2|3|6|7)\b", "exact floating-point equality flaw"),
            ("<= ", &[], r"<\s*=\s*{V}\w*\.length\b", "off-by-one <= .length bound"),
            ("todo!", &[], r"\b{V}\w*[^\n]{0,30}todo!\s*\(", "unfinished todo!() panic"),
            ("panic(", &[], r"\b{V}\w*[^\n]{0,30}\bpanic\s*\(", "runtime panic()"),
            ("fatalerror(", &[], r"\b{V}\w*[^\n]{0,30}fatalError\s*\(", "unconditional fatalError()"),
            ("process.exit(", &[], r"\b{V}\w*[^\n]{0,30}process\.exit\s*\(", "abrupt process.exit()"),
            ("system.exit(", &[], r"\b{V}\w*[^\n]{0,30}System\.exit\s*\(", "abrupt System.exit()"),
            ("os.exit(", &[], r"\b{V}\w*[^\n]{0,30}os\.Exit\s*\(", "abrupt os.Exit()"),
            ("debugger", &[], r"\b{V}\w*[^\n]{0,30}\bdebugger\b", "leftover debugger"),
            ("goto ", &[], r"\b{V}\w*[^\n]{0,30}\bgoto\s+", "spaghetti goto control flow"),
            ("unsafe ", &[], r"\bunsafe\b[^\n]{0,35}\b{V}\w*", "unsafe block logic audit"),
            ("transmute", &[], r"\btransmute\b[^\n]{0,35}\b{V}\w*", "unsafe memory transmute"),
        ];

        // Primary major languages first so every language gets rich coverage
        let primary_langs = [
            LangGroup::Rust, LangGroup::Ts, LangGroup::Js, LangGroup::Vue, LangGroup::Python,
            LangGroup::Go, LangGroup::Java, LangGroup::Kotlin, LangGroup::CSharp, LangGroup::C,
            LangGroup::Cpp, LangGroup::Swift, LangGroup::Zig, LangGroup::Dart, LangGroup::Ruby,
            LangGroup::Php, LangGroup::Scala, LangGroup::Solidity, LangGroup::GdScript,
            LangGroup::Sql, LangGroup::Shell, LangGroup::Lua, LangGroup::Elixir, LangGroup::Haskell,
            LangGroup::OCaml, LangGroup::Clojure, LangGroup::FSharp, LangGroup::ObjC,
            LangGroup::Svelte, LangGroup::Astro, LangGroup::Nim, LangGroup::Perl, LangGroup::Erlang,
            LangGroup::R, LangGroup::Julia, LangGroup::Shader, LangGroup::GraphQl, LangGroup::Iac,
        ];

        // Language-specific logic flaw matrices first (high precision)
        let specific_flaws: Vec<(LangGroup, &[&str], &[(&str, &str, &str)])> = vec![
            (
                LangGroup::Rust,
                &["Option", "Result", "Vec", "HashMap", "BTreeMap", "String", "Slice", "Arc", "Mutex", "RwLock", "RefCell", "Cell", "Channel", "Sender", "Receiver", "Future", "Stream", "File", "Path", "Socket", "TcpStream", "Buffer", "Box", "Pin", "AtomicUsize", "Duration", "Instant", "SystemTime", "OsStr", "CString"],
                &[
                    (".unwrap()", r"\b{T}\b[^\n]{0,45}\.unwrap\s*\(\s*\)", "panicking .unwrap()"),
                    (".expect(", r"\b{T}\b[^\n]{0,45}\.expect\s*\(", "panicking .expect()"),
                    ("transmute", r"\b{T}\b[^\n]{0,45}transmute", "unsafe transmute"),
                    ("unwrap_unchecked", r"\b{T}\b[^\n]{0,45}unwrap_unchecked\s*\(", "UB risk unwrap_unchecked()"),
                    ("get_unchecked", r"\b{T}\b[^\n]{0,45}get_unchecked(?:_mut)?\s*\(", "UB risk get_unchecked()"),
                    ("from_raw", r"\b{T}\b[^\n]{0,45}from_raw\s*\(", "raw pointer ownership hazard"),
                    ("as usize", r"\b{T}\b[^\n]{0,45}\bas\s+(?:u8|u16|u32|i8|i16|i32|usize|isize)\b", "lossy numeric `as` cast"),
                    ("mem::forget", r"\b{T}\b[^\n]{0,45}mem::forget\s*\(", "mem::forget leaks Drop"),
                    ("zeroed()", r"\b{T}\b[^\n]{0,45}mem::zeroed\s*\(", "mem::zeroed UB on non-zeroable type"),
                    ("uninitialized", r"\b{T}\b[^\n]{0,45}mem::uninitialized\s*\(", "deprecated UB mem::uninitialized"),
                    ("todo!", r"\b{T}\b[^\n]{0,45}todo!\s*\(", "unfinished todo!()"),
                    ("unreachable!", r"\b{T}\b[^\n]{0,45}unreachable!\s*\(", "panicking unreachable!()"),
                ],
            ),
            (
                LangGroup::Python,
                &["dict", "list", "set", "tuple", "str", "int", "float", "bytes", "open", "path", "json", "yaml", "pickle", "asyncio", "threading", "multiprocessing", "subprocess", "socket", "http", "requests", "sqlite3", "cursor", "session", "datetime", "time", "re", "os", "sys", "shutil", "tempfile"],
                &[
                    ("=[]", r"\b{T}\b[^\n]{0,45}=\s*\[\s*\]", "mutable default list"),
                    ("={}", r"\b{T}\b[^\n]{0,45}=\s*\{\s*\}", "mutable default dict"),
                    ("== none", r"\b{T}\b[^\n]{0,45}==\s*None\b", "use 'is None' instead of == None"),
                    ("!= none", r"\b{T}\b[^\n]{0,45}!=\s*None\b", "use 'is not None' instead of != None"),
                    ("== true", r"\b{T}\b[^\n]{0,45}==\s*True\b", "redundant == True comparison"),
                    ("== false", r"\b{T}\b[^\n]{0,45}==\s*False\b", "redundant == False comparison"),
                    ("type(", r"\btype\s*\([^\n]{0,25}{T}[^\n]{0,15}\)\s*==", "type(x) == breaks subclasses (use isinstance)"),
                    ("datetime.now()", r"\b{T}\b[^\n]{0,45}datetime\.now\s*\(\s*\)", "naive datetime.now() without timezone"),
                    ("utcnow()", r"\b{T}\b[^\n]{0,45}utcnow\s*\(\s*\)", "deprecated naive utcnow()"),
                    ("eval(", r"\b{T}\b[^\n]{0,45}\beval\s*\(", "unsafe eval()"),
                ],
            ),
            (
                LangGroup::Go,
                &["ctx", "context", "err", "req", "resp", "body", "rows", "tx", "db", "conn", "file", "mu", "mutex", "wg", "ch", "chan", "slice", "map", "wg", "timer", "ticker", "cancel", "buf", "reader", "writer", "client", "server", "http", "json", "time"],
                &[
                    ("go func(", r"\b{T}\b[^\n]{0,45}go\s+func\s*\(", "goroutine closure capture/leak audit"),
                    ("defer ", r"\bfor\b[^\n]{0,30}\b{T}\b[^\n]{0,30}defer\s+", "defer inside loop"),
                    ("panic(", r"\b{T}\b[^\n]{0,45}\bpanic\s*\(", "unrecovered panic()"),
                    ("unsafe.pointer", r"\b{T}\b[^\n]{0,45}unsafe\.Pointer\b", "unsafe.Pointer arithmetic"),
                    ("time.after(", r"\b{T}\b[^\n]{0,45}time\.After\s*\(", "time.After() inside loop leaks timer"),
                    ("background()", r"\b{T}\b[^\n]{0,45}context\.Background\s*\(\s*\)", "context.Background() drops caller cancellation"),
                    ("todo()", r"\b{T}\b[^\n]{0,45}context\.TODO\s*\(\s*\)", "unfinished context.TODO()"),
                    ("== nil", r"\b{T}\b[^\n]{0,45}==\s*nil\b[^\n]{0,20}\.{T}", "possible nil dereference"),
                ],
            ),
            (
                LangGroup::Cpp,
                &["ptr", "buf", "buffer", "str", "vec", "vector", "map", "mutex", "lock", "thread", "shared_ptr", "unique_ptr", "raw", "array", "span", "string_view", "optional", "variant", "file", "stream"],
                &[
                    ("reinterpret_cast", r"\b{T}\b[^\n]{0,45}reinterpret_cast<", "strict-aliasing UB reinterpret_cast"),
                    ("const_cast", r"\b{T}\b[^\n]{0,45}const_cast<", "const_cast mutation UB hazard"),
                    ("new ", r"\b{T}\b[^\n]{0,45}\bnew\s+[A-Z]", "raw owning new (prefer make_unique/make_shared)"),
                    ("delete ", r"\b{T}\b[^\n]{0,45}\bdelete\s+", "manual delete (double-free/leak hazard)"),
                    ("memcpy(", r"\b{T}\b[^\n]{0,45}\bmemcpy\s*\(", "unchecked memcpy buffer bounds"),
                    ("strcpy(", r"\b{T}\b[^\n]{0,45}\bstrcpy\s*\(", "unbounded strcpy buffer overflow"),
                    ("sprintf(", r"\b{T}\b[^\n]{0,45}\bsprintf\s*\(", "unbounded sprintf buffer overflow"),
                    ("gets(", r"\b{T}\b[^\n]{0,45}\bgets\s*\(", "removed/unsafe gets()"),
                    ("rand()", r"\b{T}\b[^\n]{0,45}\brand\s*\(\s*\)", "weak rand() PRNG"),
                    ("goto ", r"\b{T}\b[^\n]{0,45}\bgoto\s+", "goto control-flow flaw"),
                ],
            ),
        ];

        for (lg, nouns, flaws) in specific_flaws {
            for noun in nouns {
                let tok = noun.to_ascii_lowercase();
                for (mc, tmpl, desc) in flaws {
                    let pat = tmpl.replace("{T}", noun);
                    let msg = format!("[{}] {noun}: {desc}", lg.as_str());
                    if !add(Severity::High, lg, IndexKind::Word, &tok, mc, &[], pat, false, msg) {
                        return out;
                    }
                }
            }
        }

        // Cross-language logic flaw matrix across ALL 38 languages until exact 19,950
        for lg in primary_langs {
            for var in vars {
                let tok = var.to_ascii_lowercase();
                for (mc, ex, tmpl, desc) in universal_flaws {
                    let pat = tmpl.replace("{V}", var);
                    let msg = format!("[{}] {var}: {desc}", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, &tok, mc, ex, pat, false, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
