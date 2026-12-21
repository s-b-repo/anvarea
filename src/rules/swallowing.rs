use crate::model::{Category, IndexKind, LangGroup, Rule, Severity, Tier, EXPANDED_PER_CATEGORY};
use crate::rules::{dedupe_key, make_rule, push_unique, RulePack};
use rustc_hash::FxHashSet;

pub struct ErrorSwallowingRulePack;

impl RulePack for ErrorSwallowingRulePack {
    fn category(&self) -> Category {
        Category::ErrorSwallowing
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::ErrorSwallowing;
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
                format!("SWL-CORE-{n:03}"),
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
            r(1, Severity::High, LangGroup::Js, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}", false, "JS/TS empty catch {} block silently swallows exceptions"),
            r(2, Severity::High, LangGroup::Js, IndexKind::Word, "catch", ".catch(", &[], r"\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}\s*\)", false, "Promise .catch(() => {}) silently discards rejections"),
            r(3, Severity::High, LangGroup::Js, IndexKind::Word, "catch", ".catch(", &[], r"\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*(?:undefined|null|false)\s*\)", false, "Promise .catch() silently turns failure into falsy value"),
            r(4, Severity::Medium, LangGroup::Js, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*return\s*(?:null|undefined|false)?\s*;?\s*\}", false, "Catch block returns null/undefined/false without logging or propagating"),
            r(5, Severity::Medium, LangGroup::Js, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*//[^\n]*\}", false, "Comment-only catch block swallows exceptions"),
            r(6, Severity::High, LangGroup::Rust, IndexKind::Substr, "let _ =", "let _ =", &[], r"\blet\s+_\s*=\s*[^;\n]+\(", false, "Rust `let _ = expr(...)` explicitly discards Result/must_use error"),
            r(7, Severity::High, LangGroup::Rust, IndexKind::Substr, ".ok();", ".ok();", &[], r"\.ok\s*\(\s*\)\s*;", false, "Rust `.ok();` converts Result error to Option and discards it"),
            r(8, Severity::Medium, LangGroup::Rust, IndexKind::Word, "unwrap_or_default", "unwrap_or_default(", &[], r"\.unwrap_or_default\s*\(\s*\)", false, "Rust .unwrap_or_default() silently hides Err/None with default value"),
            r(9, Severity::Medium, LangGroup::Rust, IndexKind::Word, "unwrap_or_else", "unwrap_or_else(", &[], r"\.unwrap_or_else\s*\(\s*\|\s*_?\s*\|\s*\{\s*\}\s*\)", false, "Rust .unwrap_or_else(|_| {}) silently swallows error"),
            r(10, Severity::High, LangGroup::Rust, IndexKind::Word, "err", "err(_)", &[], r"\bErr\s*\(\s*_\s*\)\s*=>\s*(?:\{\s*\}|\(\s*\)|continue|return)", false, "Rust match arm `Err(_) => {}` swallows error details"),
            r(11, Severity::High, LangGroup::Python, IndexKind::Word, "except", "except", &[], r"^\s*except(?:\s+[A-Za-z0-9_.,\s()]+)?\s*:\s*pass\b", false, "Python `except: pass` silently swallows exceptions"),
            r(12, Severity::Critical, LangGroup::Python, IndexKind::Word, "except", "except:", &[], r"^\s*except\s*:", false, "Python bare `except:` catches SystemExit/KeyboardInterrupt and hides bugs"),
            r(13, Severity::High, LangGroup::Python, IndexKind::Word, "suppress", "contextlib.suppress", &[], r"\bsuppress\s*\(\s*(?:Exception|BaseException)\s*\)", false, "Python contextlib.suppress(Exception) silently drops all errors"),
            r(14, Severity::Medium, LangGroup::Python, IndexKind::Word, "except", "except", &[], r"^\s*except\s+Exception(?:\s+as\s+\w+)?\s*:\s*(?:return\s+None|continue|\.\.\.)", false, "Python broad except Exception silently falls back"),
            r(15, Severity::High, LangGroup::Go, IndexKind::Substr, "_ =", "_ =", &[], r"\b_\s*=\s*[a-zA-Z0-9_.]+\s*\(", false, "Go `_ = fn()` explicitly discards returned error"),
            r(16, Severity::High, LangGroup::Go, IndexKind::Substr, ", _ :=", ", _ :=", &[], r",\s*_\s*:?=\s*[a-zA-Z0-9_.]+\s*\(", false, "Go `, _ := fn()` discards second return value (commonly error)"),
            r(17, Severity::High, LangGroup::Go, IndexKind::Word, "err", "err != nil", &[], r"if\s+err\s*!=\s*nil\s*\{\s*\}", false, "Go empty `if err != nil {}` block swallows error"),
            r(18, Severity::Medium, LangGroup::Go, IndexKind::Word, "recover", "recover()", &[], r"\brecover\s*\(\s*\)\s*$", false, "Go recover() discards panic value without logging or handling"),
            r(19, Severity::High, LangGroup::Java, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\([^)]+\)\s*\{\s*\}", false, "Java empty catch block silently swallows exceptions"),
            r(20, Severity::Medium, LangGroup::Java, IndexKind::Word, "printstacktrace", ".printstacktrace(", &[], r"\.printStackTrace\s*\(\s*\)", false, "Java e.printStackTrace() writes to stderr and swallows error"),
            r(21, Severity::High, LangGroup::Java, IndexKind::Word, "catch", "throwable", &[], r"\bcatch\s*\(\s*(?:Throwable|Error)\s+\w+\s*\)", false, "Java catching Throwable/Error swallows JVM fatal errors"),
            r(22, Severity::High, LangGroup::Kotlin, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\([^)]+\)\s*\{\s*\}", false, "Kotlin empty catch block swallows exceptions"),
            r(23, Severity::High, LangGroup::Kotlin, IndexKind::Word, "runCatching", "runcatching", &[], r"\brunCatching\s*\{[^}]*\}\.getOrNull\s*\(\)", false, "Kotlin runCatching{}.getOrNull() swallows CancellationException and errors"),
            r(24, Severity::High, LangGroup::CSharp, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}", false, "C# empty catch block swallows exceptions"),
            r(25, Severity::High, LangGroup::CSharp, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\(\s*Exception\s*\)\s*\{", false, "C# catch(Exception) without variable drops exception diagnostics"),
            r(26, Severity::High, LangGroup::Cpp, IndexKind::Substr, "catch (...)", "catch", &[], r"\bcatch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}", false, "C++ empty catch(...) swallows all exceptions"),
            r(27, Severity::Medium, LangGroup::C, IndexKind::Substr, "(void)", "(void)", &[], r"\(\s*void\s*\)\s*[a-zA-Z_]\w*\s*\(", false, "C (void)fn() cast explicitly discards function error return code"),
            r(28, Severity::High, LangGroup::Swift, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\{\s*\}", false, "Swift empty catch {} swallows thrown errors"),
            r(29, Severity::Medium, LangGroup::Swift, IndexKind::Substr, "try?", "try?", &[], r"\btry\?\s+[a-zA-Z_]", false, "Swift try? silently converts thrown error to nil"),
            r(30, Severity::High, LangGroup::Ruby, IndexKind::Word, "rescue", "rescue", &[], r"\brescue\s+nil\b", false, "Ruby inline `rescue nil` swallows StandardError silently"),
            r(31, Severity::High, LangGroup::Ruby, IndexKind::Word, "rescue", "rescue", &[], r"\brescue\s+Exception\b", false, "Ruby `rescue Exception` catches SignalException/SystemExit"),
            r(32, Severity::High, LangGroup::Php, IndexKind::Word, "error_reporting", "error_reporting(", &[], r"\berror_reporting\s*\(\s*0\s*\)", false, "PHP error_reporting(0) silences all runtime errors"),
            r(33, Severity::High, LangGroup::Php, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\([^)]+\)\s*\{\s*\}", false, "PHP empty catch block swallows exceptions"),
            r(34, Severity::Medium, LangGroup::Php, IndexKind::Substr, "@$", "@", &[], r"@[a-zA-Z_][a-zA-Z0-9_]*\s*\(", false, "PHP @ error-control operator suppresses function errors"),
            r(35, Severity::High, LangGroup::Shell, IndexKind::Substr, "2>/dev/null", "2>/dev/null", &[], r"2>\s*/dev/null", false, "Shell redirects stderr to /dev/null hiding failures"),
            r(36, Severity::High, LangGroup::Shell, IndexKind::Substr, "|| true", "|| true", &[], r"\|\|\s*(?:true|:)\b", false, "Shell `|| true` / `|| :` masks non-zero command exit code"),
            r(37, Severity::High, LangGroup::Shell, IndexKind::Substr, "set +e", "set +e", &[], r"\bset\s+\+e\b", false, "Shell `set +e` disables errexit error propagation"),
            r(38, Severity::High, LangGroup::Zig, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\{\s*\}", false, "Zig `catch {}` silently swallows error union"),
            r(39, Severity::High, LangGroup::Zig, IndexKind::Word, "catch", "catch unreachable", &[], r"\bcatch\s+unreachable\b", false, "Zig `catch unreachable` triggers UB/panic on error"),
            r(40, Severity::High, LangGroup::Dart, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*\([^)]*\)\s*\{\s*\}", false, "Dart empty catch block swallows exceptions"),
            r(41, Severity::High, LangGroup::Scala, IndexKind::Word, "case", "case _", &[], r"\bcase\s+_\s*:\s*Throwable\s*=>\s*(?:\(\s*\)|\{\s*\})", false, "Scala catch-all Throwable arm swallows fatal JVM errors"),
            r(42, Severity::High, LangGroup::Elixir, IndexKind::Word, "rescue", "rescue", &[], r"\brescue\s*_\s*->\s*(?:nil|:ok)\b", false, "Elixir `rescue _ -> nil/:ok` swallows exception"),
            r(43, Severity::High, LangGroup::Lua, IndexKind::Word, "pcall", "pcall(", &[], r"^\s*(?:pcall|xpcall)\s*\(", false, "Lua pcall/xpcall called without capturing status return value"),
            r(44, Severity::High, LangGroup::Solidity, IndexKind::Word, "catch", "catch", &[], r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}", false, "Solidity empty catch block silently ignores external call revert"),
            r(45, Severity::High, LangGroup::Solidity, IndexKind::Substr, ".call{", ".call", &[], r"^\s*[a-zA-Z0-9_.]+\.(?:call|send|delegatecall)\b", false, "Solidity low-level call/send without checking boolean return"),
            r(46, Severity::Medium, LangGroup::Sql, IndexKind::Word, "nothing", "do nothing", &[], r"\bON\s+CONFLICT\b[^\n;]*\bDO\s+NOTHING\b", true, "SQL ON CONFLICT DO NOTHING silently drops conflicting writes"),
            r(47, Severity::High, LangGroup::Perl, IndexKind::Word, "eval", "eval", &[], r"\beval\s*\{[^}]*\}\s*;", false, "Perl eval{} block without checking $@ swallows errors"),
            r(48, Severity::High, LangGroup::Haskell, IndexKind::Word, "catch", "catch", &[], r"\bcatch\b[^\n]*\\_\s*->\s*return\s*\(\s*\)", false, "Haskell catch handler ignores exception and returns ()"),
            r(49, Severity::High, LangGroup::OCaml, IndexKind::Word, "with", "with _ ->", &[], r"\bwith\s+_\s*->\s*(?:\(\s*\)|None)\b", false, "OCaml `with _ -> ()/None` swallows all exceptions including Sys.Break"),
            r(50, Severity::High, LangGroup::Clojure, IndexKind::Word, "catch", "catch", &[], r"\(\s*catch\s+(?:Exception|Throwable)\s+_\s+(?:nil|\(\))\s*\)", false, "Clojure (catch Exception _ nil) silently swallows exception"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::ErrorSwallowing;
        let mut out = Vec::with_capacity(EXPANDED_PER_CATEGORY);
        let mut seen: FxHashSet<String> = core.iter().map(dedupe_key).collect();
        let mut seq: usize = 1;

        let mut add = |sev: Severity,
                       lg: LangGroup,
                       ik: IndexKind,
                       key: &str,
                       mc: &str,
                       pat: String,
                       ci: bool,
                       msg: String|
         -> bool {
            let id = format!("SWL-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                make_rule(id, c, Tier::Expanded, sev, lg, ik, key, mc, &[], pat, ci, msg),
            )
        };

        // Matrix 1: Fallible operations x language-specific error-swallowing idioms across ALL languages
        let fallible_ops = [
            "read", "write", "open", "close", "flush", "sync", "remove", "unlink", "rename",
            "mkdir", "rmdir", "stat", "chmod", "chown", "copy", "connect", "bind", "listen",
            "accept", "send", "recv", "fetch", "request", "post", "put", "patch", "delete",
            "query", "exec", "execute", "commit", "rollback", "begin", "migrate", "parse",
            "decode", "encode", "serialize", "deserialize", "marshal", "unmarshal", "compress",
            "decompress", "encrypt", "decrypt", "sign", "verify", "hash", "auth", "login",
            "logout", "refresh", "validate", "save", "load", "store", "insert", "update",
            "publish", "subscribe", "emit", "dispatch", "invoke", "spawn", "kill", "wait",
            "lock", "unlock", "acquire", "release", "init", "start", "stop", "shutdown",
            "dispose", "destroy", "cleanup", "reset", "upload", "download", "stream", "transfer",
            "withdraw", "deposit", "approve", "mint", "burn", "settle", "charge", "refund",
        ];

        // Per-language error-swallowing templates: (lang, must_contain_2, pattern_fn, label)
        let lang_swallow_templates: Vec<(LangGroup, &[(&str, &str, &str)])> = vec![
            (
                LangGroup::Rust,
                &[
                    ("let _ =", r"\blet\s+_\s*=\s*[^\n;]{0,40}\b{OP}\w*\s*\(", "let _ = discards Result"),
                    (".ok();", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.ok\s*\(\s*\)\s*;", ".ok(); discards Result"),
                    ("unwrap_or_default", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.unwrap_or_default\s*\(", ".unwrap_or_default() hides error"),
                    ("unwrap_or(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.unwrap_or\s*\(", ".unwrap_or() hides error"),
                    ("unwrap_or_else", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.unwrap_or_else\s*\(\s*\|\s*_\s*\|", ".unwrap_or_else(|_|) ignores Err"),
                    ("map_err", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.map_err\s*\(\s*\|\s*_\s*\|", ".map_err(|_|) drops original error"),
                    ("err(_)", r"\b{OP}\w*\b[^\n]{0,50}Err\s*\(\s*_\s*\)\s*=>", "Err(_) match drops error"),
                    ("if let ok", r"\bif\s+let\s+Ok\s*\([^)]*\)\s*=\s*[^\n]{0,30}\b{OP}\w*", "if let Ok(...) silently ignores Err"),
                ],
            ),
            (
                LangGroup::Ts,
                &[
                    (".catch(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}", ".catch(() => {}) swallows rejection"),
                    (".catch(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*(?:null|undefined|false)", ".catch(() => falsy) masks failure"),
                    ("catch", r"\btry\s*\{[^\n]{0,40}\b{OP}\w*\([^\n]{0,40}\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*\}", "try/catch {} swallows error"),
                    ("catch", r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*return\s*(?:null|undefined|false)?\s*;?\s*\}[^\n]{0,20}{OP}", "catch returns fallback"),
                    ("void ", r"\bvoid\s+[a-zA-Z0-9_.]*{OP}\w*\s*\(", "void fire-and-forget drops rejection"),
                    ("console.log", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*console\.log\s*\)", ".catch(console.log) drops failure"),
                ],
            ),
            (
                LangGroup::Js,
                &[
                    (".catch(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}", ".catch(() => {}) swallows rejection"),
                    (".catch(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*(?:null|undefined|false)", ".catch(() => falsy) masks failure"),
                    ("catch", r"\btry\s*\{[^\n]{0,40}\b{OP}\w*\([^\n]{0,40}\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*\}", "try/catch {} swallows error"),
                    ("void ", r"\bvoid\s+[a-zA-Z0-9_.]*{OP}\w*\s*\(", "void fire-and-forget drops rejection"),
                ],
            ),
            (
                LangGroup::Vue,
                &[
                    (".catch(", r"\b{OP}\w*\s*\([^\n]{0,50}\)\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}", "Vue .catch(() => {}) swallows rejection"),
                    ("catch", r"\btry\s*\{[^\n]{0,40}\b{OP}\w*\([^\n]{0,40}\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*\}", "Vue empty try/catch swallows error"),
                    ("void ", r"\bvoid\s+[a-zA-Z0-9_.]*{OP}\w*\s*\(", "Vue void fire-and-forget drops rejection"),
                ],
            ),
            (
                LangGroup::Python,
                &[
                    ("except", r"\b{OP}\w*\b[^\n]{0,40}except[^\n]{0,30}:\s*pass\b", "except: pass swallows error"),
                    ("suppress(", r"\bsuppress\s*\([^)]+\)[^\n]{0,40}\b{OP}\w*", "contextlib.suppress hides error"),
                    ("except:", r"except\s*:[^\n]{0,40}\b{OP}\w*", "bare except swallows error"),
                    ("return none", r"\b{OP}\w*\b[^\n]{0,40}return\s+None\b", "silently returns None on error"),
                    ("continue", r"\b{OP}\w*\b[^\n]{0,40}except[^\n]{0,20}:\s*continue\b", "except: continue skips failure"),
                ],
            ),
            (
                LangGroup::Go,
                &[
                    ("_ =", r"\b_\s*=\s*[^\n]{0,30}\b{OP}\w*\s*\(", "_ = discards error"),
                    (", _ :=", r",\s*_\s*:?=\s*[^\n]{0,30}\b{OP}\w*\s*\(", ", _ := discards error"),
                    ("err != nil", r"\b{OP}\w*\b[^\n]{0,40}if\s+err\s*!=\s*nil\s*\{\s*\}", "empty if err != nil {} swallows error"),
                    ("defer ", r"\bdefer\s+[a-zA-Z0-9_.]*{OP}\w*\s*\(", "defer ignores returned error"),
                    ("recover()", r"\b{OP}\w*\b[^\n]{0,40}recover\s*\(\s*\)", "recover() silently absorbs panic"),
                ],
            ),
            (
                LangGroup::Java,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\([^)]+\)\s*\{\s*\}", "empty catch swallows exception"),
                    ("printstacktrace", r"\b{OP}\w*\b[^\n]{0,40}printStackTrace\s*\(\s*\)", "printStackTrace swallows exception"),
                    ("exceptionally", r"\b{OP}\w*\b[^\n]{0,40}\.exceptionally\s*\([^)]*->\s*null\s*\)", "CompletableFuture.exceptionally(null) hides failure"),
                    ("return null", r"\bcatch\b[^\n]{0,30}\{[^\n]{0,20}return\s+null[^\n]{0,20}{OP}", "catch returns null"),
                ],
            ),
            (
                LangGroup::Kotlin,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\([^)]+\)\s*\{\s*\}", "empty catch swallows exception"),
                    ("getornull", r"\b{OP}\w*\b[^\n]{0,40}\.getOrNull\s*\(\s*\)", "getOrNull() drops failure cause"),
                    ("runcatching", r"\brunCatching\s*\{[^\n]{0,40}\b{OP}\w*", "runCatching may swallow CancellationException"),
                    ("ignore", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\(\s*_\s*:", "catch (_: ...) ignores exception"),
                ],
            ),
            (
                LangGroup::CSharp,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*(?:\([^)]*\))?\s*\{\s*\}", "empty catch swallows exception"),
                    ("_ =", r"\b_\s*=\s*[^\n]{0,30}\b{OP}\w*\s*\(", "discard _ = drops Task/error"),
                    ("continuewith", r"\b{OP}\w*\b[^\n]{0,40}\.ContinueWith\s*\(", "ContinueWith without fault check"),
                    ("catch (exception)", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\(\s*Exception\s*\)", "catch(Exception) discards exception object"),
                ],
            ),
            (
                LangGroup::Cpp,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}", "empty catch(...) swallows exception"),
                    ("(void)", r"\(\s*void\s*\)\s*[a-zA-Z0-9_.:]*{OP}\w*\s*\(", "(void) cast discards return error"),
                    ("noexcept", r"\b{OP}\w*\b[^\n]{0,40}noexcept\b", "noexcept swallows/terminates on throw"),
                ],
            ),
            (
                LangGroup::C,
                &[
                    ("(void)", r"\(\s*void\s*\)\s*[a-zA-Z0-9_]*{OP}\w*\s*\(", "(void) cast discards return code"),
                    ("errno", r"\b{OP}\w*\b[^\n]{0,40}errno\s*=\s*0", "resetting errno may mask prior error"),
                ],
            ),
            (
                LangGroup::Swift,
                &[
                    ("try?", r"\btry\?\s+[^\n]{0,30}\b{OP}\w*", "try? discards Swift error"),
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\{\s*\}", "empty catch swallows Swift error"),
                    ("_ =", r"\b_\s*=\s*try\?\s+[^\n]{0,20}\b{OP}\w*", "_ = try? drops result and error"),
                ],
            ),
            (
                LangGroup::Ruby,
                &[
                    ("rescue nil", r"\b{OP}\w*\b[^\n]{0,40}\brescue\s+nil\b", "rescue nil swallows error"),
                    ("rescue false", r"\b{OP}\w*\b[^\n]{0,40}\brescue\s+false\b", "rescue false masks error"),
                    ("rescue exception", r"\b{OP}\w*\b[^\n]{0,40}\brescue\s+Exception\b", "broad rescue Exception"),
                ],
            ),
            (
                LangGroup::Php,
                &[
                    ("@", r"@[a-zA-Z0-9_]*{OP}\w*\s*\(", "@ operator suppresses PHP error"),
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\([^)]+\)\s*\{\s*\}", "empty catch swallows PHP exception"),
                    ("error_reporting(0)", r"\b{OP}\w*\b[^\n]{0,40}error_reporting\s*\(\s*0\s*\)", "error_reporting(0) silences failure"),
                ],
            ),
            (
                LangGroup::Shell,
                &[
                    ("2>/dev/null", r"\b{OP}\w*\b[^\n]{0,40}2>\s*/dev/null", "2>/dev/null hides stderr"),
                    ("|| true", r"\b{OP}\w*\b[^\n]{0,40}\|\|\s*true\b", "|| true masks non-zero exit"),
                    ("|| :", r"\b{OP}\w*\b[^\n]{0,40}\|\|\s*:", "|| : masks non-zero exit"),
                    ("&>/dev/null", r"\b{OP}\w*\b[^\n]{0,40}&>\s*/dev/null", "&>/dev/null hides all output"),
                ],
            ),
            (
                LangGroup::Zig,
                &[
                    ("catch {}", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\{\s*\}", "Zig catch {} swallows error"),
                    ("catch unreachable", r"\b{OP}\w*\b[^\n]{0,40}catch\s+unreachable\b", "Zig catch unreachable"),
                    ("catch return", r"\b{OP}\w*\b[^\n]{0,40}catch\s+return\s*;", "Zig catch return drops error"),
                ],
            ),
            (
                LangGroup::Dart,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*\([^)]*\)\s*\{\s*\}", "Dart empty catch swallows error"),
                    ("catcherror", r"\b{OP}\w*\b[^\n]{0,40}\.catchError\s*\(\s*\([^)]*\)\s*=>\s*null", "Dart catchError(=> null) swallows Future error"),
                    ("unawaited", r"\bunawaited\s*\([^\n]{0,30}\b{OP}\w*", "Dart unawaited() drops unhandled Future error"),
                ],
            ),
            (
                LangGroup::Solidity,
                &[
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*(?:\([^)]*\))?\s*\{\s*\}", "Solidity empty catch ignores revert"),
                    ("unchecked", r"\bunchecked\s*\{[^\n]{0,40}\b{OP}\w*", "Solidity unchecked{} disables overflow revert"),
                ],
            ),
            (
                LangGroup::Lua,
                &[
                    ("pcall", r"^\s*pcall\s*\([^\n]{0,40}\b{OP}\w*", "Lua pcall discards ok/err"),
                    ("xpcall", r"^\s*xpcall\s*\([^\n]{0,40}\b{OP}\w*", "Lua xpcall discards ok/err"),
                ],
            ),
            (
                LangGroup::Elixir,
                &[
                    ("rescue", r"\b{OP}\w*\b[^\n]{0,40}rescue\s*_\s*->", "Elixir rescue _ swallows error"),
                    ("catch", r"\b{OP}\w*\b[^\n]{0,40}catch\s*_\s*->", "Elixir catch _ swallows throw/exit"),
                ],
            ),
            (
                LangGroup::Scala,
                &[
                    ("try(", r"\bTry\s*\([^\n]{0,40}\b{OP}\w*[^\n]{0,30}\)\.toOption", "Scala Try(...).toOption drops exception"),
                    ("recover", r"\b{OP}\w*\b[^\n]{0,40}\.recover\s*\{\s*case\s*_\s*=>", "Scala wildcard .recover swallows error"),
                ],
            ),
        ];

        for (lg, templates) in lang_swallow_templates {
            for op in fallible_ops {
                let tok = op.to_ascii_lowercase();
                for (mc, tmpl, desc) in templates {
                    let pat = tmpl.replace("{OP}", op);
                    let msg = format!("[{}] {op}(): {desc}", lg.as_str());
                    if !add(Severity::High, lg, IndexKind::Word, &tok, mc, pat, true, msg) {
                        return out;
                    }
                }
            }
        }

        // Matrix 2: Generic error-swallowing across ALL remaining code languages x error nouns
        let err_nouns = [
            "err", "error", "exc", "exception", "fault", "failure", "panic", "reject", "rejection",
            "status", "errno", "rc", "res", "result", "outcome", "cause", "reason", "throwable",
            "warning", "alert", "timeout", "abort", "cancel", "disconnect", "close", "eof",
            "ioError", "netError", "dbError", "authError", "parseError", "decodeError",
            "encodeError", "fileError", "httpError", "rpcError", "ipcError", "sqlError",
            "tlsError", "sslError", "cryptoError", "jsonError", "yamlError", "xmlError",
        ];
        let generic_swallow_shapes: &[(&str, &str, &str)] = &[
            ("catch", r"catch\s*\([^\n]{0,20}\b{N}\b[^\n]{0,10}\)\s*\{\s*\}", "empty catch block"),
            ("ignore", r"\b{N}\b[^\n]{0,30}\bignore\b", "explicitly ignores error"),
            ("swallow", r"\b{N}\b[^\n]{0,30}\bswallow\b", "explicitly swallows error"),
            ("silent", r"\b{N}\b[^\n]{0,30}\bsilent(?:ly)?\b", "silently suppresses error"),
            ("noop", r"\b{N}\b[^\n]{0,30}\bnoop\b", "no-op error handler"),
            ("pass", r"\b{N}\b[^\n]{0,30}:\s*pass\b", "pass handler discards error"),
            ("return null", r"\b{N}\b[^\n]{0,30}return\s+null\b", "returns null on error"),
            ("return nil", r"\b{N}\b[^\n]{0,30}return\s+nil\b", "returns nil on error"),
            ("return none", r"\b{N}\b[^\n]{0,30}return\s+None\b", "returns None on error"),
            ("return false", r"\b{N}\b[^\n]{0,30}return\s+false\b", "returns false on error"),
            ("return undefined", r"\b{N}\b[^\n]{0,30}return\s+undefined\b", "returns undefined on error"),
            ("let _ =", r"\blet\s+_\s*=[^\n]{0,20}\b{N}\b", "discards error binding"),
            ("_ =", r"\b_\s*=[^\n]{0,20}\b{N}\b", "discards error assignment"),
            ("2>/dev/null", r"\b{N}\b[^\n]{0,30}2>/dev/null", "redirects error to /dev/null"),
            ("|| true", r"\b{N}\b[^\n]{0,30}\|\|\s*true\b", "masks error with || true"),
        ];

        for lg in LangGroup::ALL_CODE {
            for noun in err_nouns {
                let tok = noun.to_ascii_lowercase();
                for (mc, tmpl, desc) in generic_swallow_shapes {
                    let pat = tmpl.replace("{N}", noun);
                    let msg = format!("[{}] {noun}: {desc}", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, &tok, mc, pat, true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
