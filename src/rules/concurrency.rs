use crate::model::{
    Category, IndexKind, LangGroup, LineScope, Rule, Severity, Tier, EXPANDED_PER_CATEGORY,
};
use crate::rules::{dedupe_key, push_unique, RulePack, RuleSpec};
use rustc_hash::FxHashSet;

pub struct ConcurrencyMemoryRulePack;

impl RulePack for ConcurrencyMemoryRulePack {
    fn category(&self) -> Category {
        Category::ConcurrencyMemorySafety
    }

    fn core_rules(&self) -> Vec<Rule> {
        let c = Category::ConcurrencyMemorySafety;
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
                id: format!("CON-CORE-{n:03}"),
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
            r(1, Severity::Critical, LangGroup::Rust, IndexKind::Word, "static", "static mut", &[], r"\bstatic\s+mut\b", false, "Rust `static mut` causes data-race UB under concurrent access"),
            r(2, Severity::Critical, LangGroup::Rust, IndexKind::Word, "send", "unsafe impl send", &[], r"\bunsafe\s+impl\b[^\n]*\b(?:Send|Sync)\b", false, "Rust manual `unsafe impl Send/Sync` requires strict soundness proof"),
            r(3, Severity::Critical, LangGroup::Rust, IndexKind::Word, "transmute", "transmute", &[], r"\b(?:mem::)?transmute\s*(?:::<|\()", false, "Rust transmute bypasses borrow checker and type layout invariants"),
            r(4, Severity::High, LangGroup::Rust, IndexKind::Word, "relaxed", "ordering::relaxed", &[], r"Ordering::Relaxed\b", false, "Rust Ordering::Relaxed provides no happens-before synchronization"),
            r(5, Severity::High, LangGroup::Rust, IndexKind::Word, "from_raw", "from_raw(", &[], r"\b(?:Box|Arc|Rc|Vec|String|CString)::from_raw\s*\(", false, "Rust ::from_raw() risks double-free or invalid pointer ownership"),
            r(6, Severity::High, LangGroup::Rust, IndexKind::Word, "get_unchecked", "get_unchecked", &[], r"\.get_unchecked(?:_mut)?\s*\(", false, "Rust get_unchecked() bypasses slice bounds check (memory UB risk)"),
            r(7, Severity::High, LangGroup::Rust, IndexKind::Word, "forget", "mem::forget(", &[], r"\bmem::forget\s*\(", false, "Rust mem::forget() leaks memory and skips lock/resource Drop guards"),
            r(8, Severity::High, LangGroup::Rust, IndexKind::Word, "block_on", "block_on(", &[], r"\.block_on\s*\(", false, "Calling block_on() inside an async runtime panics or deadlocks worker threads"),
            r(9, Severity::Critical, LangGroup::C, IndexKind::Word, "gets", "gets(", &[], r"\bgets\s*\(", false, "C gets() has no bounds checking and causes guaranteed buffer overflow"),
            r(10, Severity::Critical, LangGroup::C, IndexKind::Word, "strcpy", "strcpy(", &[], r"\b(?:strcpy|strcat|sprintf|vsprintf)\s*\(", false, "C unbounded string copy risks stack/heap buffer overflow"),
            r(11, Severity::High, LangGroup::C, IndexKind::Word, "alloca", "alloca(", &[], r"\balloca\s*\(", false, "C alloca() can silently overflow thread stack on large/untrusted size"),
            r(12, Severity::High, LangGroup::C, IndexKind::Word, "strtok", "strtok(", &[], r"\bstrtok\s*\(", false, "C strtok() uses static global state and is not thread-safe (use strtok_r)"),
            r(13, Severity::High, LangGroup::C, IndexKind::Word, "localtime", "localtime(", &[], r"\b(?:localtime|gmtime|ctime|asctime)\s*\(", false, "C non-reentrant time function returns static buffer (use *_r variant)"),
            r(14, Severity::High, LangGroup::Cpp, IndexKind::Word, "detach", ".detach()", &[], r"\.detach\s*\(\s*\)", false, "C++ std::thread::detach() risks use-after-free on captured stack variables"),
            r(15, Severity::High, LangGroup::Cpp, IndexKind::Word, "const_cast", "const_cast<", &[], r"\bconst_cast\s*<", false, "C++ const_cast risks UB if mutating originally const objects"),
            r(16, Severity::High, LangGroup::Cpp, IndexKind::Word, "memory_order_relaxed", "memory_order_relaxed", &[], r"\bmemory_order_relaxed\b", false, "C++ memory_order_relaxed provides no cross-thread visibility ordering"),
            r(17, Severity::High, LangGroup::Go, IndexKind::Word, "pointer", "unsafe.pointer", &[], r"\bunsafe\.Pointer\b", false, "Go unsafe.Pointer bypasses type safety and GC pointer tracking"),
            r(18, Severity::High, LangGroup::Go, IndexKind::Word, "lock", ".lock()", &[], r"\.Lock\s*\(\s*\)\s*$", false, "Go mutex .Lock() — verify immediate `defer mu.Unlock()` to avoid deadlock"),
            r(19, Severity::High, LangGroup::Go, IndexKind::Word, "waitgroup", "sync.waitgroup", &[], r"\bfunc\b[^\n]*sync\.WaitGroup\b", false, "Passing sync.WaitGroup by value copies mutex state (pass *sync.WaitGroup)"),
            r(20, Severity::High, LangGroup::Go, IndexKind::Word, "mutex", "sync.mutex", &[], r"\bfunc\b[^\n]*sync\.(?:RW)?Mutex\b", false, "Passing sync.Mutex by value copies lock state (pass pointer)"),
            r(21, Severity::High, LangGroup::Js, IndexKind::Word, "setinterval", "setinterval(", &[], r"\bsetInterval\s*\(\s*async\b", false, "Async setInterval callback overlaps executions if work exceeds interval"),
            r(22, Severity::High, LangGroup::Js, IndexKind::Word, "foreach", ".foreach(", &[], r"\.forEach\s*\(\s*async\b", false, "Unawaited async callbacks in Array.forEach run concurrently without backpressure"),
            r(23, Severity::Medium, LangGroup::Js, IndexKind::Word, "sharedarraybuffer", "sharedarraybuffer", &[], r"\bSharedArrayBuffer\b", false, "SharedArrayBuffer shared memory requires Atomics synchronization"),
            r(24, Severity::Medium, LangGroup::Js, IndexKind::Word, "createobjecturl", "createobjecturl(", &[], r"\bURL\.createObjectURL\s*\(", false, "Blob object URL leaks memory until URL.revokeObjectURL()"),
            r(25, Severity::Medium, LangGroup::Js, IndexKind::Word, "addeventlistener", "addeventlistener(", &[], r"\baddEventListener\s*\(", false, "Event listener leaks closure memory unless removed or bound to AbortSignal"),
            r(26, Severity::High, LangGroup::Vue, IndexKind::Word, "onmounted", "onmounted(", &[], r"\bonMounted\s*\(\s*async\b", false, "Async onMounted cannot await cleanup registration cleanly"),
            r(27, Severity::High, LangGroup::Vue, IndexKind::Word, "watcheffect", "watcheffect(", &[], r"\bwatchEffect\s*\(\s*async\b", false, "Async watchEffect drops dependency tracking across await points"),
            r(28, Severity::High, LangGroup::Python, IndexKind::Word, "daemon", "daemon=true", &[], r"\bdaemon\s*=\s*True\b", false, "Python daemon thread terminates abruptly on shutdown without cleanup"),
            r(29, Severity::High, LangGroup::Python, IndexKind::Word, "create_task", "create_task(", &[], r"^\s*asyncio\.create_task\s*\(", false, "Python fire-and-forget asyncio.create_task() may be garbage-collected mid-flight"),
            r(30, Severity::High, LangGroup::Python, IndexKind::Word, "ctypes", "ctypes.", &[], r"\bctypes\.(?:cast|memmove|memset|POINTER)\b", false, "Python ctypes raw memory operation can segfault interpreter"),
            r(31, Severity::High, LangGroup::Java, IndexKind::Word, "synchronized", "synchronized (", &[], r#"\bsynchronized\s*\(\s*(?:this|"|Boolean|Integer|Long)"#, false, "Java synchronizing on `this` or interned/boxed object risks deadlock"),
            r(32, Severity::High, LangGroup::Java, IndexKind::Word, "stop", ".stop()", &[], r"\bThread\b[^\n]*\.stop\s*\(\s*\)", false, "Java Thread.stop() leaves shared monitors in corrupted state"),
            r(33, Severity::High, LangGroup::Java, IndexKind::Word, "threadlocal", "threadlocal", &[], r"\bnew\s+ThreadLocal\s*<", false, "Java ThreadLocal leaks memory in thread pools unless .remove() is called"),
            r(34, Severity::High, LangGroup::Kotlin, IndexKind::Word, "globalscope", "globalscope", &[], r"\bGlobalScope\.(?:launch|async)\b", false, "Kotlin GlobalScope detaches coroutine from structured lifecycle"),
            r(35, Severity::High, LangGroup::Kotlin, IndexKind::Word, "runblocking", "runblocking", &[], r"\brunBlocking\s*\{", false, "Kotlin runBlocking blocks dispatcher thread and risks coroutine starvation"),
            r(36, Severity::High, LangGroup::CSharp, IndexKind::Word, "lock", "lock (this)", &[], r"\block\s*\(\s*(?:this|typeof\s*\()", false, "C# lock(this)/lock(typeof) exposes internal lock to external deadlocks"),
            r(37, Severity::High, LangGroup::CSharp, IndexKind::Word, "result", ".result", &[], r"\.Result\b", false, "C# sync-over-async .Result deadlocks SynchronizationContext"),
            r(38, Severity::High, LangGroup::CSharp, IndexKind::Word, "wait", ".wait(", &[], r"\.Wait\s*\(", false, "C# sync-over-async .Wait() deadlocks UI/ASP.NET threads"),
            r(39, Severity::High, LangGroup::CSharp, IndexKind::Word, "void", "async void", &[], r"\basync\s+void\b", false, "C# async void exceptions bypass caller try/catch and crash process"),
            r(40, Severity::High, LangGroup::CSharp, IndexKind::Word, "unsafe", "unsafe {", &[], r"\bunsafe\s*\{", false, "C# unsafe block bypasses managed memory bounds verification"),
            r(41, Severity::High, LangGroup::Swift, IndexKind::Word, "unowned", "[unowned self]", &[], r"\[\s*unowned\s+self\s*\]", false, "Swift [unowned self] crashes with EXC_BAD_ACCESS if self deallocates"),
            r(42, Severity::High, LangGroup::Swift, IndexKind::Word, "sync", "dispatchqueue.main.sync", &[], r"\bDispatchQueue\.main\.sync\b", false, "Swift DispatchQueue.main.sync deadlocks when called on main thread"),
            r(43, Severity::High, LangGroup::Swift, IndexKind::Word, "unsafebitcast", "unsafebitcast(", &[], r"\bunsafeBitCast\s*\(", false, "Swift unsafeBitCast bypasses type and memory layout safety"),
            r(44, Severity::High, LangGroup::Zig, IndexKind::Word, "ptrcast", "@ptrcast(", &[], r"@ptrCast\s*\(", false, "Zig @ptrCast bypasses pointer type safety — verify alignment"),
            r(45, Severity::High, LangGroup::Zig, IndexKind::Word, "aligncast", "@aligncast(", &[], r"@alignCast\s*\(", false, "Zig @alignCast triggers safety-checked UB on misaligned pointer"),
            r(46, Severity::High, LangGroup::Solidity, IndexKind::Word, "call", ".call{", &[], r"\.call\s*\{\s*value\s*:", false, "Solidity external .call{value:...} before state update risks reentrancy"),
            r(47, Severity::High, LangGroup::Dart, IndexKind::Word, "stream", ".listen(", &[], r"\.listen\s*\(", false, "Dart Stream.listen() leaks subscription unless cancelled in dispose()"),
            r(48, Severity::High, LangGroup::GdScript, IndexKind::Word, "free", ".free()", &[], r"\.free\s*\(\s*\)", false, "Godot immediate .free() risks dangling pointer crash (use queue_free())"),
            r(49, Severity::High, LangGroup::Ruby, IndexKind::Word, "thread", "thread.new", &[], r"\bThread\.new\b", false, "Ruby unmanaged Thread.new swallows exceptions unless abort_on_exception/join"),
            r(50, Severity::High, LangGroup::Sql, IndexKind::Word, "nolock", "nolock", &[], r"\bWITH\s*\(\s*NOLOCK\s*\)", true, "SQL WITH (NOLOCK) permits dirty/phantom reads and inconsistent state"),
        ]
    }

    fn expanded_rules(&self, core: &[Rule]) -> Vec<Rule> {
        let c = Category::ConcurrencyMemorySafety;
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
            let id = format!("CON-EXP-{seq:05}");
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

        // Interleaved concurrency, locking, async-lifecycle & memory-safety matrix across ALL 40 languages!
        let sync_subjects = [
            "mutex", "rwlock", "lock", "semaphore", "channel", "queue", "thread", "task", "worker",
            "future", "promise", "coroutine", "goroutine", "actor", "atomic", "buffer", "slice",
            "pointer", "ptr", "memory", "heap", "stack", "arena", "pool", "cache", "map", "table",
            "stream", "socket", "conn", "connection", "session", "client", "server", "handle",
            "descriptor", "file", "timer", "ticker", "observer", "listener", "subscription",
            "signal", "event", "context", "cancel", "abort", "token", "state", "store",
        ];

        let hazard_patterns: &[(&str, &str, &str)] = &[
            ("unsafe", r"\bunsafe\b", "unsafe memory/concurrency block"),
            ("transmute", r"\btransmute\b", "unchecked memory transmute"),
            ("static mut", r"\bstatic\s+mut\b", "unsynchronized static mut"),
            ("relaxed", r"\b(?:Ordering::Relaxed|memory_order_relaxed)\b", "relaxed atomic memory ordering"),
            (".unwrap()", r"\.unwrap\s*\(\s*\)", "poisoned lock / task .unwrap() panic"),
            (".detach()", r"\.detach\s*\(\s*\)", "detached thread lifetime hazard"),
            ("globalscope", r"\bGlobalScope\b", "unstructured GlobalScope coroutine"),
            ("runblocking", r"\brunBlocking\b", "blocking runBlocking deadlock risk"),
            ("block_on(", r"\bblock_on\s*\(", "blocking block_on inside async runtime"),
            (".result", r"\.Result\b", "blocking .Result deadlock"),
            (".wait(", r"\.Wait\s*\(", "blocking .Wait() deadlock"),
            ("async void", r"\basync\s+void\b", "unawaited async void"),
            ("lock(this)", r"\block\s*\(\s*this\s*\)", "lock(this) deadlock hazard"),
            ("unowned self", r"\bunowned\s+self\b", "dangling [unowned self] crash risk"),
            ("main.sync", r"main\.sync\b", "main-thread synchronous dispatch deadlock"),
            ("mem::forget", r"mem::forget\s*\(", "leaked Drop guard via mem::forget"),
            ("from_raw", r"from_raw\s*\(", "raw pointer ownership hazard"),
            ("get_unchecked", r"get_unchecked", "unchecked bounds memory UB"),
            ("memcpy(", r"\bmemcpy\s*\(", "raw memcpy bounds/overlap audit"),
            ("realloc(", r"\brealloc\s*\(", "raw realloc leak-on-NULL audit"),
            ("free(", r"\bfree\s*\(", "manual free double-free/UAF audit"),
            ("delete ", r"\bdelete\s+", "manual delete double-free/UAF audit"),
            ("setinterval(", r"\bsetInterval\s*\(", "overlapping/uncleaned setInterval"),
            ("createobjecturl", r"createObjectURL\s*\(", "leaked blob URL"),
            ("go func(", r"\bgo\s+func\s*\(", "unbounded/racy goroutine launch"),
            ("daemon=true", r"\bdaemon\s*=\s*True\b", "abruptly killed daemon thread"),
        ];

        for subj in sync_subjects {
            for (mc, haz_re, desc) in hazard_patterns {
                let pat = format!(r"\b{subj}\b[^\n]{{0,55}}{haz_re}|{haz_re}[^\n]{{0,55}}\b{subj}\b");
                for lg in LangGroup::ALL_CODE {
                    let msg = format!("[{}] {subj}: {desc}", lg.as_str());
                    if !add(Severity::High, lg, IndexKind::Word, subj, mc, pat.clone(), true, msg) {
                        return out;
                    }
                }
            }
        }

        out
    }
}
