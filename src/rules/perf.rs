use crate::model::{
    Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier, EXPANDED_PER_CATEGORY,
};
use crate::rules::{dedupe_key, push_unique, RulePack, RuleSpec};
use rustc_hash::FxHashSet;

pub struct PerfRulePack;

impl RulePack for PerfRulePack {
    fn category(&self) -> Category {
        Category::PerformanceResources
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::PerformanceResources;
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
            RuleSpec {
                id: format!("PERF-CORE-{n:03}"),
                category: c,
                tier: Tier::Core,
                severity: sev,
                lang_group: lg,
                index_kind: ik,
                index_key: key,
                must_contain: mc,
                exclude_substrings: ex,
                scope: LineScope::CodeOnly,
                pattern: pat.to_string(),
                case_insensitive: ci,
                message: msg.to_string(),
            }
            .build()
        };

        vec![
            r(1, Severity::High, LangGroup::Js, IndexKind::Word, "readfilesync", "readfilesync(", &[], r"\breadFileSync\s*\(", false, "Node synchronous readFileSync() blocks event loop"),
            r(2, Severity::High, LangGroup::Js, IndexKind::Word, "writefilesync", "writefilesync(", &[], r"\bwriteFileSync\s*\(", false, "Node synchronous writeFileSync() blocks event loop"),
            r(3, Severity::Medium, LangGroup::Js, IndexKind::Word, "existssync", "existssync(", &[], r"\bexistsSync\s*\(", false, "Node synchronous existsSync() blocks event loop"),
            r(4, Severity::Medium, LangGroup::Js, IndexKind::Word, "readdirsync", "readdirsync(", &[], r"\breaddirSync\s*\(", false, "Node synchronous readdirSync() blocks event loop"),
            r(5, Severity::High, LangGroup::Js, IndexKind::Word, "execsync", "execsync(", &[], r"\bexecSync\s*\(", false, "Node synchronous execSync() blocks event loop"),
            r(6, Severity::High, LangGroup::Js, IndexKind::Word, "spawnsync", "spawnsync(", &[], r"\bspawnSync\s*\(", false, "Node synchronous spawnSync() blocks event loop"),
            r(7, Severity::Medium, LangGroup::Js, IndexKind::Word, "stringify", "json.parse(json.stringify(", &[], r"JSON\.parse\s*\(\s*JSON\.stringify\s*\(", false, "JSON.parse(JSON.stringify()) slow deep clone (use structuredClone)"),
            r(8, Severity::Medium, LangGroup::Js, IndexKind::Word, "setinterval", "setinterval(", &[], r"\bsetInterval\s*\(", false, "setInterval() leaks unless paired with clearInterval()"),
            r(9, Severity::Medium, LangGroup::Js, IndexKind::Word, "requestanimationframe", "requestanimationframe(", &[], r"\brequestAnimationFrame\s*\(", false, "requestAnimationFrame() requires cancelAnimationFrame() cleanup"),
            r(10, Severity::High, LangGroup::Js, IndexKind::Word, "createobjecturl", "createobjecturl(", &[], r"\bURL\.createObjectURL\s*\(", false, "URL.createObjectURL() leaks blob memory until URL.revokeObjectURL()"),
            r(11, Severity::Medium, LangGroup::Js, IndexKind::Word, "audiocontext", "audiocontext(", &[], r"\bnew\s+(?:window\.)?(?:AudioContext|webkitAudioContext)\s*\(", false, "AudioContext holds OS audio hardware until .close()"),
            r(12, Severity::Medium, LangGroup::Js, IndexKind::Word, "mutationobserver", "new mutationobserver(", &[], r"\bnew\s+MutationObserver\s*\(", false, "MutationObserver leaks until .disconnect()"),
            r(13, Severity::Medium, LangGroup::Js, IndexKind::Word, "resizeobserver", "new resizeobserver(", &[], r"\bnew\s+ResizeObserver\s*\(", false, "ResizeObserver leaks until .disconnect()"),
            r(14, Severity::Medium, LangGroup::Js, IndexKind::Word, "buffergeometry", "buffergeometry(", &[], r"\bnew\s+(?:THREE\.)?BufferGeometry\s*\(", false, "Three.js BufferGeometry allocates GPU VRAM — verify .dispose()"),
            r(15, Severity::Medium, LangGroup::Js, IndexKind::Word, "shadermaterial", "shadermaterial(", &[], r"\bnew\s+(?:THREE\.)?ShaderMaterial\s*\(", false, "Three.js ShaderMaterial allocates GPU shader — verify .dispose()"),
            r(16, Severity::Medium, LangGroup::Js, IndexKind::Word, "webglrendertarget", "webglrendertarget(", &[], r"\bnew\s+(?:THREE\.)?WebGLRenderTarget\s*\(", false, "Three.js WebGLRenderTarget allocates VRAM — verify .dispose()"),
            r(17, Severity::High, LangGroup::Js, IndexKind::Word, "reduce", ".reduce(", &[], r"\.reduce\s*\([^\n]*=>\s*\(?\s*\{\s*\.\.\.", false, "Object spread inside Array.reduce() causes O(n^2) copying"),
            r(18, Severity::High, LangGroup::Js, IndexKind::Word, "reduce", ".reduce(", &[], r"\.reduce\s*\([^\n]*=>\s*\[\s*\.\.\.", false, "Array spread inside Array.reduce() causes O(n^2) copying"),
            r(19, Severity::Medium, LangGroup::Js, IndexKind::Word, "filter", ".map(", &[], r"\.filter\s*\([^)]+\)\s*\.map\s*\(", false, "Chained .filter().map() allocates extra intermediate array"),
            r(20, Severity::Medium, LangGroup::Js, IndexKind::Word, "getboundingclientrect", "getboundingclientrect(", &[], r"\.getBoundingClientRect\s*\(\s*\)", false, "getBoundingClientRect() forces synchronous DOM layout reflow"),
            r(21, Severity::Medium, LangGroup::Vue, IndexKind::Word, "deep", "deep:", &[], r"\bdeep\s*:\s*true\b", false, "Vue deep: true watcher traverses full reactive object graph"),
            r(22, Severity::Medium, LangGroup::Vue, IndexKind::Word, "transition", "transition-all", &[], r"\btransition-all\b", false, "CSS transition-all animates layout properties (specify explicit properties)"),
            r(23, Severity::High, LangGroup::Rust, IndexKind::Word, "sleep", "thread::sleep", &[], r"\bthread::sleep\s*\(", false, "Rust std::thread::sleep blocks async executor thread (use tokio::time::sleep)"),
            r(24, Severity::Medium, LangGroup::Rust, IndexKind::Word, "regex", "regex::new(", &[], r"\bfor\b[^\n]*\{[^\n]*Regex::new\s*\(", false, "Rust Regex::new() inside loop recompiles DFA every iteration"),
            r(25, Severity::High, LangGroup::Rust, IndexKind::Word, "clone", ".clone()", &[], r"\bfor\b[^\n]*\{[^\n]*\.clone\s*\(\s*\)", false, "Cloning inside hot Rust loop — verify borrowing alternative"),
            r(26, Severity::High, LangGroup::Python, IndexKind::Word, "sleep", "time.sleep(", &[], r"\btime\.sleep\s*\(", false, "Python blocking time.sleep() stalls async/WSGI worker"),
            r(27, Severity::High, LangGroup::Python, IndexKind::Word, "requests", "requests.", &["timeout="], r"\brequests\.(?:get|post|put|delete|head|patch)\s*\(", false, "Python requests call without timeout= can hang indefinitely"),
            r(28, Severity::High, LangGroup::Go, IndexKind::Word, "compile", "regexp.compile(", &[], r"\bfor\b[^\n]*\{[^\n]*regexp\.(?:Must)?Compile\s*\(", false, "Go regexp.Compile inside loop recompiles regex per iteration"),
            r(29, Severity::High, LangGroup::Go, IndexKind::Word, "after", "time.after(", &[], r"\bfor\b[^\n]*\{[^\n]*time\.After\s*\(", false, "Go time.After() inside loop leaks timer until expiry"),
            r(30, Severity::High, LangGroup::Java, IndexKind::Word, "sleep", "thread.sleep(", &[], r"\bThread\.sleep\s*\(", false, "Java Thread.sleep() blocks carrier/worker thread"),
            r(31, Severity::High, LangGroup::Java, IndexKind::Word, "gc", "system.gc(", &[], r"\bSystem\.gc\s*\(\s*\)", false, "Java manual System.gc() triggers stop-the-world pause"),
            r(32, Severity::High, LangGroup::Kotlin, IndexKind::Word, "runblocking", "runblocking", &[], r"\brunBlocking\s*\{", false, "Kotlin runBlocking blocks calling thread"),
            r(33, Severity::High, LangGroup::CSharp, IndexKind::Word, "httpclient", "new httpclient(", &[], r"\bnew\s+HttpClient\s*\(", false, "C# new HttpClient() per call causes socket exhaustion"),
            r(34, Severity::High, LangGroup::CSharp, IndexKind::Word, "sleep", "thread.sleep(", &[], r"\bThread\.Sleep\s*\(", false, "C# Thread.Sleep() blocks thread (use await Task.Delay)"),
            r(35, Severity::High, LangGroup::CSharp, IndexKind::Word, "collect", "gc.collect(", &[], r"\bGC\.Collect\s*\(", false, "C# manual GC.Collect() causes stop-the-world pauses"),
            r(36, Severity::Medium, LangGroup::CSharp, IndexKind::Word, "count", ".count() > 0", &[], r"\.Count\s*\(\s*\)\s*>\s*0", false, "C# LINQ .Count() > 0 enumerates entire sequence (use .Any())"),
            r(37, Severity::High, LangGroup::Swift, IndexKind::Word, "sync", "dispatchqueue.main.sync", &[], r"\bDispatchQueue\.main\.sync\b", false, "Swift DispatchQueue.main.sync risks main-thread deadlock"),
            r(38, Severity::High, LangGroup::Swift, IndexKind::Word, "contentsof", "data(contentsof:", &[], r"\bData\s*\(\s*contentsOf\s*:", false, "Swift synchronous Data(contentsOf:) blocks calling thread"),
            r(39, Severity::High, LangGroup::Cpp, IndexKind::Word, "endl", "std::endl", &[], r"\bstd::endl\b", false, "C++ std::endl forces stream flush every line (prefer '\\n')"),
            r(40, Severity::High, LangGroup::Sql, IndexKind::Word, "select", "select *", &[], r"\bSELECT\s+\*\s+FROM\b", true, "SQL SELECT * fetches unnecessary columns and prevents covering index"),
            r(41, Severity::High, LangGroup::Sql, IndexKind::Word, "like", "like '%", &[], r"\bLIKE\s+'%[^%']+", true, "SQL leading-wildcard LIKE prevents B-tree index usage"),
            r(42, Severity::High, LangGroup::Sql, IndexKind::Word, "random", "order by random", &[], r"\bORDER\s+BY\s+RANDOM\s*\(\)", true, "SQL ORDER BY RANDOM() forces full table sort"),
            r(43, Severity::Medium, LangGroup::Sql, IndexKind::Word, "cross", "cross join", &[], r"\bCROSS\s+JOIN\b", true, "SQL CROSS JOIN produces Cartesian product"),
            r(44, Severity::High, LangGroup::GdScript, IndexKind::Word, "load", "res://", &["preload("], r#"\bload\s*\(\s*['"]res://"#, false, "Godot runtime load('res://...') blocks frame (consider preload)"),
            r(45, Severity::Medium, LangGroup::GdScript, IndexKind::Word, "find_child", "find_child(", &[], r"\bfind_child\s*\(", false, "Godot find_child() recursively scans scene tree"),
            r(46, Severity::Medium, LangGroup::Shader, IndexKind::Word, "discard", "discard;", &[], r"\bdiscard\s*;", false, "Shader discard breaks GPU early-Z rejection"),
            r(47, Severity::Medium, LangGroup::Shell, IndexKind::Word, "cat", "| grep", &[], r"\bcat\s+[^|\n]+\|\s*grep\b", false, "Useless use of cat piped into grep"),
            r(48, Severity::Medium, LangGroup::Style, IndexKind::Word, "will", "will-change:", &[], r"\bwill-change\s*:", false, "CSS will-change promotes compositor layer memory"),
            r(49, Severity::Medium, LangGroup::Style, IndexKind::Substr, "* {", "* {", &[], r"^\s*\*\s*\{", false, "CSS universal selector (*) matches every DOM node"),
            r(50, Severity::High, LangGroup::Solidity, IndexKind::Word, "storage", "for", &[], r"\bfor\s*\([^)]*\.length\b", false, "Solidity unbounded loop over dynamic storage array risks out-of-gas DoS"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::PerformanceResources;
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
            let id = format!("PERF-EXP-{seq:05}");
            seq += 1;
            push_unique(
                &mut out,
                &mut seen,
                EXPANDED_PER_CATEGORY,
                RuleSpec {
                    id,
                    category: c,
                    tier: Tier::Expanded,
                    severity: sev,
                    lang_group: lg,
                    index_kind: ik,
                    index_key: key,
                    must_contain: mc,
                    exclude_substrings: &[],
                    scope: LineScope::CodeOnly,
                    pattern: pat,
                    case_insensitive: ci,
                    message: msg,
                }
                .build(),
            )
        };

        // Matrix 1: Render-loop / hot-path allocations
        let hot_contexts = [
            "requestAnimationFrame", "useRafFn", "onLoop", "onBeforeRender", "tick", "update",
            "render", "draw", "animate", "onFrame", "onTick", "onPointerMove", "onMouseMove",
            "onScroll", "onResize", "processAudio", "updateLipSync", "updatePhysics",
            "updateMotion", "updateCamera", "updateCanvas", "forEach", "map", "filter", "reduce",
            "while", "setInterval", "watchEffect", "_process", "_physics_process",
        ];
        let hot_allocs: &[(&str, &str, &str)] = &[
            ("new date(", r"new\s+Date\s*\(", "new Date()"),
            ("date.now()", r"Date\.now\s*\(\)", "Date.now()"),
            ("new regexp(", r"new\s+RegExp\s*\(", "new RegExp()"),
            ("new map(", r"new\s+Map\s*\(", "new Map()"),
            ("new set(", r"new\s+Set\s*\(", "new Set()"),
            ("new blob(", r"new\s+Blob\s*\(", "new Blob()"),
            ("new worker(", r"new\s+Worker\s*\(", "new Worker()"),
            ("new audiocontext(", r"new\s+AudioContext\s*\(", "new AudioContext()"),
            ("new websocket(", r"new\s+WebSocket\s*\(", "new WebSocket()"),
            ("new canvastexture(", r"new\s+CanvasTexture\s*\(", "new CanvasTexture()"),
            ("new buffergeometry(", r"new\s+BufferGeometry\s*\(", "new BufferGeometry()"),
            ("new shadermaterial(", r"new\s+ShaderMaterial\s*\(", "new ShaderMaterial()"),
            ("new vector3(", r"new\s+Vector3\s*\(", "new Vector3()"),
            ("new matrix4(", r"new\s+Matrix4\s*\(", "new Matrix4()"),
            ("json.parse(", r"JSON\.parse\s*\(", "JSON.parse()"),
            ("json.stringify(", r"JSON\.stringify\s*\(", "JSON.stringify()"),
            ("structuredclone(", r"structuredClone\s*\(", "structuredClone()"),
            ("getboundingclientrect(", r"getBoundingClientRect\s*\(", "getBoundingClientRect()"),
            ("getcomputedstyle(", r"getComputedStyle\s*\(", "getComputedStyle()"),
            ("queryselector(", r"querySelector\s*\(", "querySelector()"),
            ("createobjecturl(", r"createObjectURL\s*\(", "createObjectURL()"),
            ("readfilesync(", r"readFileSync\s*\(", "readFileSync()"),
            ("writefilesync(", r"writeFileSync\s*\(", "writeFileSync()"),
            ("execsync(", r"execSync\s*\(", "execSync()"),
            ("getimagedata(", r"getImageData\s*\(", "getImageData()"),
            ("todataurl(", r"\.toDataURL\s*\(", ".toDataURL()"),
        ];

        for ctx in hot_contexts {
            let tok = ctx.to_ascii_lowercase();
            for (mc, alloc_re, label) in hot_allocs {
                let pat = format!(r"\b{ctx}\b[^\n]{{0,70}}{alloc_re}");
                for lg in [LangGroup::Ts, LangGroup::Vue, LangGroup::Js, LangGroup::Svelte, LangGroup::Astro] {
                    let msg = format!("[{}] Hot-path allocation/stall ({label}) in {ctx}", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, &tok, mc, pat.clone(), false, msg) {
                        return out;
                    }
                }
            }
        }

        // Matrix 2: Cross-language blocking I/O, O(n^2) loops & resource leaks INTERLEAVED across ALL 40 languages!
        let perf_contexts = [
            "loop", "for", "while", "each", "map", "filter", "reduce", "handler", "request",
            "query", "fetch", "read", "write", "open", "connect", "send", "render", "update",
            "tick", "frame", "process", "worker", "stream", "parse", "encode", "decode", "hash",
            "compress", "sort", "search",
        ];
        let cross_perf_traps: &[(&str, &str, &str)] = &[
            ("sleep(", r"\bsleep\s*\(", "blocking sleep()"),
            ("thread.sleep", r"Thread\.[Ss]leep\s*\(", "blocking Thread.sleep()"),
            ("thread::sleep", r"thread::sleep\s*\(", "blocking thread::sleep()"),
            ("time.sleep", r"time\.sleep\s*\(", "blocking time.sleep()"),
            ("gc.collect", r"GC\.Collect\s*\(", "manual GC pause"),
            ("system.gc", r"System\.gc\s*\(", "manual System.gc() pause"),
            ("readfilesync", r"readFileSync\s*\(", "blocking readFileSync"),
            ("writefilesync", r"writeFileSync\s*\(", "blocking writeFileSync"),
            ("execsync", r"execSync\s*\(", "blocking execSync"),
            ("spawnsync", r"spawnSync\s*\(", "blocking spawnSync"),
            ("json.parse(json.stringify", r"JSON\.parse\s*\(\s*JSON\.stringify\s*\(", "slow JSON round-trip clone"),
            ("new regexp(", r"new\s+RegExp\s*\(", "uncached RegExp compile"),
            ("regex::new(", r"Regex::new\s*\(", "uncached Rust Regex::new"),
            ("regexp.compile(", r"regexp\.(?:Must)?Compile\s*\(", "uncached Go regexp.Compile"),
            ("re.compile(", r"re\.compile\s*\(", "uncached Python re.compile"),
            ("new httpclient(", r"new\s+HttpClient\s*\(", "HttpClient socket exhaustion"),
            ("select *", r"SELECT\s+\*", "SQL SELECT * over-fetch"),
            ("order by random", r"ORDER\s+BY\s+RANDOM\s*\(", "SQL ORDER BY RANDOM() full sort"),
            ("cross join", r"CROSS\s+JOIN", "SQL Cartesian CROSS JOIN"),
            ("runblocking", r"runBlocking\s*\{", "blocking runBlocking coroutine"),
            ("std::endl", r"std::endl\b", "flushing std::endl in loop"),
            ("createobjecturl", r"createObjectURL\s*\(", "unrevoked blob URL"),
            ("setinterval(", r"setInterval\s*\(", "uncancelled setInterval"),
            ("deep: true", r"deep\s*:\s*true\b", "expensive deep: true watch"),
            ("transition-all", r"\btransition-all\b", "layout-thrashing transition-all"),
        ];

        for ctx in perf_contexts {
            for (mc, trap_re, desc) in cross_perf_traps {
                let pat = format!(r"\b{ctx}\b[^\n]{{0,60}}{trap_re}");
                for lg in LangGroup::ALL_CODE {
                    let msg = format!("[{}] {ctx}: {desc}", lg.as_str());
                    if !add(Severity::Medium, lg, IndexKind::Word, ctx, mc, pat.clone(), true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
