//! Software anti-reverse-engineering, binary integrity telemetry, Ed25519-signed
//! binary manifests, encrypted rule-pack protection (v1/v2), forensic report
//! watermarking, compile-time string obfuscation, and authenticated
//! clock-rollback protection.
//!
//! **Threat model boundary:** Client-side anti-RE checks provide defense in
//! depth and tamper telemetry. A local root/administrator controlling the host
//! OS, kernel, or binary can always patch or bypass purely local checks; pair
//! strict telemetry with server-side authorization and, where required,
//! hardware attestation.

use crate::crypto::{
    chacha20_poly1305_decrypt, ct_eq, ct_eq_hashed, ed25519_verify, hex_decode, hex_encode,
    hmac_sha256, random_bytes, sha256, sha256_hex, try_chacha20_poly1305_encrypt, try_hkdf_sha256,
    zeroize_slice, Ed25519Keypair, SecretBytes, Sha256,
};
use crate::model::{
    Category, LangGroup, Rule, Severity, CORE_PER_CATEGORY, EXPANDED_PER_CATEGORY,
    TARGET_PER_CATEGORY,
};
use crate::platform::{self, FileLock};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CLOCK_ROLLBACK_S: u64 = 300;
const MAX_RULE_PACK_HEX_BYTES: usize = 128 * 1024 * 1024; // 64 MiB decoded payload cap
const MAX_RULE_PACK_AAD_BYTES: usize = 64 * 1024;
const TIMING_SAMPLES: usize = 5;
const TIMING_ITERS: u64 = 4096;
const TIMING_MIN_THRESHOLD_MS: u128 = 100;
const CLOCK_DRIFT_THRESHOLD_MS: i128 = 5_000;

const HOOK_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_PROFILE",
    "LD_DYNAMIC_WEAK",
    "LD_ORIGIN_PATH",
    "LD_TRACE_LOADED_OBJECTS",
    "DYLD_INSERT_LIBRARIES",
];

// ============================================================================
// Compile-time string / byte obfuscation (deters static `strings` scans)
// ============================================================================

/// Compute a deterministic 64-bit compile-time seed from source-location metadata.
pub const fn obf_seed(file: &str, line: u32, col: u32) -> u64 {
    let bytes = file.as_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h ^= (line as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h = h.rotate_left(17) ^ (col as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h
}

/// Position-dependent keystream byte derived via SplitMix64 mixing.
pub const fn obf_keystream_byte(idx: usize, seed: u64) -> u8 {
    let mut x = seed.wrapping_add((idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((x ^ (x >> 31)) & 0xff) as u8
}

/// Compile-time encoder for fixed byte arrays (paired with [`obf_decode`]).
pub const fn obf_encode<const N: usize>(plain: &[u8; N], seed: u64) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ obf_keystream_byte(i, seed);
        i += 1;
    }
    out
}

/// Decode a compile-time obfuscated byte array into zeroizing [`SecretBytes`].
pub fn obf_decode(encoded: &[u8], seed: u64) -> SecretBytes {
    let mut out = Vec::with_capacity(encoded.len());
    for (i, &b) in encoded.iter().enumerate() {
        out.push(black_box(b ^ obf_keystream_byte(i, seed)));
    }
    SecretBytes::new(out)
}

/// Decode a compile-time obfuscated UTF-8 byte array into a `String`, wiping the
/// intermediate buffer immediately.
pub fn obf_decode_string(encoded: &[u8], seed: u64) -> Result<String, String> {
    let secret = obf_decode(encoded, seed);
    String::from_utf8(secret.as_bytes().to_vec())
        .map_err(|e| format!("obfuscated string is not valid UTF-8: {e}"))
}

/// Obfuscate a byte-string literal at compile time into a position-dependent
/// XOR array and decode it at runtime into zeroizing [`SecretBytes`].
#[macro_export]
macro_rules! obf_bytes {
    ($lit:literal) => {{
        const _SEED: u64 = $crate::anti_re::obf_seed(file!(), line!(), column!());
        const _ENC: [u8; $lit.len()] = $crate::anti_re::obf_encode($lit, _SEED);
        $crate::anti_re::obf_decode(&_ENC, _SEED)
    }};
}

/// Obfuscate a UTF-8 byte-string literal at compile time and decode it at
/// runtime into a `Result<String, String>`.
#[macro_export]
macro_rules! obf_str {
    ($lit:literal) => {{
        const _SEED: u64 = $crate::anti_re::obf_seed(file!(), line!(), column!());
        const _ENC: [u8; $lit.len()] = $crate::anti_re::obf_encode($lit, _SEED);
        $crate::anti_re::obf_decode_string(&_ENC, _SEED)
    }};
}

// ============================================================================
// Clock & process hardening helpers
// ============================================================================

/// Return the current Unix epoch timestamp in whole seconds (0 only if clock
/// precedes the Unix epoch; prefer [`try_now_epoch_s`] for strict checks).
pub fn now_epoch_s() -> u64 {
    platform::now_epoch_s().unwrap_or(0)
}

/// Fallible current Unix epoch timestamp in whole seconds.
pub fn try_now_epoch_s() -> Result<u64, String> {
    platform::now_epoch_s()
}

/// Apply OS process hardening (`PR_SET_DUMPABLE=0` on Linux;
/// `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` on Windows).
pub fn harden_process_dumpable() -> Result<(), String> {
    platform::harden_process_startup()
}

/// Snapshot of local anti-reverse-engineering and runtime integrity signals.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AntiReTelemetry {
    pub binary_sha256: String,
    pub binary_path: String,
    pub machine_fingerprint: String,
    pub tracer_pid: u32,
    pub debugger_detected: bool,
    pub preload_detected: bool,
    pub suspicious_env_vars: Vec<String>,
    pub timing_anomaly: bool,
    pub rule_merkle_root: String,
    pub integrity_ok: bool,
    pub findings: Vec<String>,
    pub strict_mode: bool,
    pub collected_at_epoch_s: u64,
    #[serde(default)]
    pub maps_anomalies: Vec<String>,
    #[serde(default)]
    pub suspicious_modules: Vec<String>,
    #[serde(default)]
    pub hardware_bp_detected: bool,
    #[serde(default)]
    pub software_bp_detected: bool,
    #[serde(default)]
    pub clock_drift_anomaly: bool,
    #[serde(default)]
    pub dumpable_hardened: bool,
    #[serde(default)]
    pub binary_path_source: String,
}

fn resolve_binary_path_and_source() -> (Option<PathBuf>, String) {
    #[cfg(target_os = "linux")]
    {
        let proc_exe = Path::new("/proc/self/exe");
        if proc_exe.exists() {
            return (Some(proc_exe.to_path_buf()), "proc_self_exe".to_string());
        }
    }
    #[cfg(windows)]
    {
        if let Some(p) = windows_module_file_name() {
            return (Some(p), "GetModuleFileNameW".to_string());
        }
    }
    match std::env::current_exe() {
        Ok(p) => (Some(p), "current_exe".to_string()),
        Err(_) => (None, "unavailable".to_string()),
    }
}

/// Compute SHA-256 hex digest of the currently executing binary, returning an
/// explicit error message if unavailable.
pub fn current_binary_sha256_checked() -> Result<String, String> {
    let (path_opt, source) = resolve_binary_path_and_source();
    let Some(path) = path_opt else {
        return Err(format!(
            "unable to resolve running binary path (source={source})"
        ));
    };
    let mut file = File::open(&path).map_err(|e| {
        format!(
            "failed to open running binary {} ({source}): {e}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) => {
                zeroize_slice(&mut buf);
                return Err(format!("failed reading running binary ({source}): {e}"));
            }
        }
    }
    zeroize_slice(&mut buf);
    Ok(hex_encode(&hasher.finalize()))
}

/// Compute SHA-256 hex digest of the currently executing binary by streaming it.
pub fn current_binary_sha256() -> String {
    current_binary_sha256_checked().unwrap_or_default()
}

fn display_binary_path() -> (String, String) {
    #[cfg(windows)]
    {
        if let Some(p) = windows_module_file_name() {
            return (p.display().to_string(), "GetModuleFileNameW".to_string());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(p) = fs::read_link("/proc/self/exe") {
            return (p.display().to_string(), "proc_self_exe".to_string());
        }
    }
    match std::env::current_exe() {
        Ok(p) => (p.display().to_string(), "current_exe".to_string()),
        Err(_) => (String::new(), "unavailable".to_string()),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_tracer_pid_text(status: &str) -> Result<u32, String> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            let trimmed = rest.trim();
            return trimmed
                .parse::<u32>()
                .map_err(|e| format!("malformed TracerPid value '{trimmed}': {e}"));
        }
    }
    Err("TracerPid field missing from proc status".to_string())
}

#[cfg(target_os = "linux")]
fn read_tracer_pid_checked() -> Result<u32, String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("failed reading /proc/self/status: {e}"))?;
    let mut pid = parse_tracer_pid_text(&status)?;
    if pid != 0 {
        return Ok(pid);
    }
    // Check per-thread status in case only a worker thread is traced.
    let entries = fs::read_dir("/proc/self/task")
        .map_err(|e| format!("failed reading /proc/self/task: {e}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("error iterating /proc/self/task: {e}"))?;
        let t_status_path = entry.path().join("status");
        if let Ok(t_status) = fs::read_to_string(&t_status_path) {
            let t_pid = parse_tracer_pid_text(&t_status)?;
            if t_pid != 0 {
                pid = t_pid;
                break;
            }
        }
    }
    Ok(pid)
}

#[cfg(target_os = "linux")]
fn scan_proc_maps() -> Vec<String> {
    let Ok(maps) = fs::read_to_string("/proc/self/maps") else {
        return Vec::new();
    };
    scan_maps_text(&maps)
}

#[cfg(any(target_os = "linux", test))]
fn scan_maps_text(maps: &str) -> Vec<String> {
    let mut anomalies = Vec::new();
    let bad_tokens = [
        "frida-agent",
        "frida-gadget",
        "libgum",
        "libhook",
        "substrate",
        "cycript",
        "/memfd:",
    ];
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let _addr = parts.next();
        let Some(perms) = parts.next() else { continue };
        let _off = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let path = parts.collect::<Vec<_>>().join(" ");
        let lower = path.to_ascii_lowercase();

        if perms.contains('w') && perms.contains('x') {
            anomalies.push(format!(
                "rwx mapping detected: {perms} {}",
                if path.is_empty() {
                    "[anonymous]"
                } else {
                    &path
                }
            ));
            continue;
        }
        if bad_tokens.iter().any(|tok| lower.contains(tok)) {
            anomalies.push(format!("suspicious mapped object: {path}"));
            continue;
        }
        if lower.contains(".so") && (lower.contains("(deleted)") || lower.starts_with("/tmp/")) {
            anomalies.push(format!("unusual shared object mapping: {path}"));
        }
    }
    anomalies
}

#[cfg(windows)]
fn windows_module_file_name() -> Option<PathBuf> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleFileNameW(
            h_module: *mut core::ffi::c_void,
            lp_filename: *mut u16,
            n_size: u32,
        ) -> u32;
    }
    let mut cap = 260usize;
    while cap <= 32_768 {
        let mut buf = vec![0u16; cap];
        // SAFETY: `buf` provides `cap` writable UTF-16 code units.
        let len =
            unsafe { GetModuleFileNameW(core::ptr::null_mut(), buf.as_mut_ptr(), cap as u32) };
        if len == 0 {
            return None;
        }
        if (len as usize) < cap {
            use std::os::windows::ffi::OsStringExt;
            let os = std::ffi::OsString::from_wide(&buf[..len as usize]);
            return Some(PathBuf::from(os));
        }
        cap *= 2;
    }
    None
}

#[cfg(windows)]
fn windows_debugger_checks() -> (bool, Vec<String>) {
    let mut reasons = Vec::new();
    let mut detected = false;

    #[link(name = "kernel32")]
    extern "system" {
        fn IsDebuggerPresent() -> i32;
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn CheckRemoteDebuggerPresent(
            h_process: *mut core::ffi::c_void,
            pb_debugger_present: *mut i32,
        ) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut core::ffi::c_void,
            process_information_class: u32,
            process_information: *mut core::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    // SAFETY: Standard Win32/NT debugger query APIs with properly sized out-buffers.
    unsafe {
        if IsDebuggerPresent() != 0 {
            detected = true;
            reasons.push("IsDebuggerPresent returned true".to_string());
        }

        let proc_h = GetCurrentProcess();
        let mut remote: i32 = 0;
        if CheckRemoteDebuggerPresent(proc_h, &mut remote) != 0 && remote != 0 {
            detected = true;
            reasons.push("CheckRemoteDebuggerPresent returned true".to_string());
        }

        // ProcessDebugPort (7)
        let mut debug_port: usize = 0;
        let mut ret_len: u32 = 0;
        if NtQueryInformationProcess(
            proc_h,
            7,
            (&mut debug_port as *mut usize).cast(),
            core::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) >= 0
            && debug_port != 0
        {
            detected = true;
            reasons.push("NtQueryInformationProcess(ProcessDebugPort) non-zero".to_string());
        }

        // ProcessDebugObjectHandle (30)
        let mut debug_obj: *mut core::ffi::c_void = core::ptr::null_mut();
        let status = NtQueryInformationProcess(
            proc_h,
            30,
            (&mut debug_obj as *mut *mut core::ffi::c_void).cast(),
            core::mem::size_of::<*mut core::ffi::c_void>() as u32,
            &mut ret_len,
        );
        if status >= 0 && !debug_obj.is_null() {
            detected = true;
            reasons.push("NtQueryInformationProcess(ProcessDebugObjectHandle) present".to_string());
            let close_rc = CloseHandle(debug_obj);
            if close_rc == 0 {
                reasons.push("CloseHandle failed on debug object handle".to_string());
            }
        }

        // ProcessDebugFlags (31): 0 indicates a debugger is attached (NoDebugInherit cleared).
        let mut debug_flags: u32 = 1;
        if NtQueryInformationProcess(
            proc_h,
            31,
            (&mut debug_flags as *mut u32).cast(),
            core::mem::size_of::<u32>() as u32,
            &mut ret_len,
        ) >= 0
            && debug_flags == 0
        {
            detected = true;
            reasons.push("NtQueryInformationProcess(ProcessDebugFlags) == 0".to_string());
        }
    }

    (detected, reasons)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn windows_hardware_breakpoints_detected() -> bool {
    const CONTEXT_DEBUG_REGISTERS: u32 = 0x0010_0010;
    #[repr(C, align(16))]
    struct ContextX64 {
        p_home: [u64; 6],
        context_flags: u32,
        mx_csr: u32,
        segs: [u16; 6],
        eflags: u32,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        dr6: u64,
        dr7: u64,
        rest: [u8; 1112],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThread() -> *mut core::ffi::c_void;
        fn GetThreadContext(h_thread: *mut core::ffi::c_void, lp_context: *mut ContextX64) -> i32;
    }

    let mut ctx = ContextX64 {
        p_home: [0; 6],
        context_flags: CONTEXT_DEBUG_REGISTERS,
        mx_csr: 0,
        segs: [0; 6],
        eflags: 0,
        dr0: 0,
        dr1: 0,
        dr2: 0,
        dr3: 0,
        dr6: 0,
        dr7: 0,
        rest: [0; 1112],
    };
    // SAFETY: `ctx` matches Windows x64 `CONTEXT` (1232 bytes, 16-byte aligned).
    if unsafe { GetThreadContext(GetCurrentThread(), &mut ctx) } == 0 {
        return false;
    }
    ctx.dr0 != 0 || ctx.dr1 != 0 || ctx.dr2 != 0 || ctx.dr3 != 0
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn windows_hardware_breakpoints_detected() -> bool {
    false
}

#[cfg(windows)]
fn windows_scan_suspicious_modules() -> Vec<String> {
    const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;
    const INVALID_HANDLE: isize = -1;

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: *mut core::ffi::c_void,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut core::ffi::c_void;
        fn Module32FirstW(h_snapshot: *mut core::ffi::c_void, lpme: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(h_snapshot: *mut core::ffi::c_void, lpme: *mut ModuleEntry32W) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }

    let utf16_z = |buf: &[u16]| -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    };
    let bad_tokens = [
        "frida", "minhook", "detours", "easyhook", "vehdebug", "x64dbg", "scylla",
    ];
    let mut found = Vec::new();
    // SAFETY: Standard Toolhelp32 module enumeration on current process (pid = 0).
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
        if snap.is_null() || snap as isize == INVALID_HANDLE {
            return found;
        }
        let mut entry = ModuleEntry32W {
            dw_size: core::mem::size_of::<ModuleEntry32W>() as u32,
            th32_module_id: 0,
            th32_process_id: 0,
            glblcnt_usage: 0,
            proccnt_usage: 0,
            mod_base_addr: core::ptr::null_mut(),
            mod_base_size: 0,
            h_module: core::ptr::null_mut(),
            sz_module: [0; 256],
            sz_exe_path: [0; 260],
        };
        if Module32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = utf16_z(&entry.sz_module);
                let path = utf16_z(&entry.sz_exe_path);
                let lower = format!("{name} {path}").to_ascii_lowercase();
                if bad_tokens.iter().any(|t| lower.contains(t)) || lower.contains(r"\temp\") {
                    found.push(format!("{name} ({path})"));
                }
                if Module32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let close_rc = CloseHandle(snap);
        if close_rc == 0 {
            found.push("CloseHandle failed on module snapshot".to_string());
        }
    }
    found
}

#[cfg(all(
    not(debug_assertions),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn check_fn_prologue_breakpoint(fn_ptr: *const u8) -> bool {
    if fn_ptr.is_null() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: Reading first instruction bytes of a compiled function in our own image.
        unsafe {
            let b0 = *fn_ptr;
            if b0 == 0xCC || b0 == 0xF1 {
                return true;
            }
            // Account for Intel CET `endbr64` (F3 0F 1E FA) followed by INT3.
            let b1 = *fn_ptr.add(1);
            let b2 = *fn_ptr.add(2);
            let b3 = *fn_ptr.add(3);
            if b0 == 0xF3 && b1 == 0x0F && b2 == 0x1E && b3 == 0xFA {
                let b4 = *fn_ptr.add(4);
                return b4 == 0xCC || b4 == 0xF1;
            }
            false
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: Aligned 4-byte AArch64 instruction fetch from our own executable image.
        let word = unsafe { core::ptr::read_unaligned(fn_ptr.cast::<u32>()) };
        (word & 0xFFE0_001F) == 0xD420_0000
    }
}

fn check_software_breakpoints() -> bool {
    #[cfg(all(
        not(debug_assertions),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let targets: [*const u8; 3] = [
            enforce_anti_re as *const () as *const u8,
            ed25519_verify as *const () as *const u8,
            ct_eq as *const () as *const u8,
        ];
        return targets.into_iter().any(check_fn_prologue_breakpoint);
    }
    #[cfg(any(
        debug_assertions,
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    {
        false
    }
}

fn detect_suspicious_env_vars() -> Vec<String> {
    let mut found = Vec::new();
    for &name in HOOK_ENV_VARS {
        if let Some(val) = std::env::var_os(name) {
            if !val.to_string_lossy().trim().is_empty() {
                found.push(name.to_string());
            }
        }
    }
    found
}

/// Multi-sample minimum timing probe paired with monotonic-vs-wall-clock drift
/// check to reduce VM-stall false positives while catching single-stepping and
/// time-freeze hooks.
fn check_timing_and_clock_drift() -> (bool, bool) {
    let wall_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i128);
    let mono_start = Instant::now();

    let mut min_elapsed_ms = u128::MAX;
    for sample in 0..TIMING_SAMPLES {
        let start = Instant::now();
        let mut acc: u64 = 0x9e37_79b9_7f4a_7c15 ^ (sample as u64);
        for i in 0..TIMING_ITERS {
            acc = black_box(acc.rotate_left(7) ^ i.wrapping_mul(0xbf58_476d_1ce4_e5b9));
        }
        black_box(acc);
        let elapsed = start.elapsed().as_millis();
        if elapsed < min_elapsed_ms {
            min_elapsed_ms = elapsed;
        }
    }
    let mono_delta_ms = mono_start.elapsed().as_millis() as i128;
    let wall_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i128);
    let drift_anomaly = match (wall_before, wall_after) {
        (Ok(b), Ok(a)) => (a - b - mono_delta_ms).abs() > CLOCK_DRIFT_THRESHOLD_MS,
        _ => true,
    };

    (min_elapsed_ms > TIMING_MIN_THRESHOLD_MS, drift_anomaly)
}

/// Compute a privacy-preserving SHA-256 device fingerprint bound to `domain`
/// using OS-native machine identity sources (Linux `/etc/machine-id` + hostname;
/// Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` + hostname).
pub fn machine_fingerprint(domain: &str) -> String {
    let os_material = platform::machine_fingerprint_material();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let cpus_s = cpus.to_string();

    let mut hasher = Sha256::new();
    hasher.update(&(domain.len() as u64).to_le_bytes());
    hasher.update(domain.as_bytes());
    for part in &os_material {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    for part in [
        std::env::consts::OS,
        std::env::consts::ARCH,
        cpus_s.as_str(),
    ] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hex_encode(&hasher.finalize())
}

fn merkle_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(data);
    h.finalize()
}

fn merkle_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    h.finalize()
}

fn finalize_merkle_leaves(leaves: Vec<[u8; 32]>) -> String {
    let total_leaves = leaves.len() as u64;
    if leaves.is_empty() {
        return hex_encode(&sha256(b"anvarea-empty-merkle"));
    }
    let mut level = leaves;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                next.push(merkle_parent(&pair[0], &pair[1]));
            } else {
                // Promote lone node directly instead of duplicating to avoid CVE-2012-2459-style aliasing.
                next.push(pair[0]);
            }
        }
        level = next;
    }
    let mut root_hasher = Sha256::new();
    root_hasher.update(&[0x02]);
    root_hasher.update(&total_leaves.to_le_bytes());
    root_hasher.update(&level[0]);
    hex_encode(&root_hasher.finalize())
}

fn hash_lp(h: &mut Sha256, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

/// Compute a deterministic SHA-256 Merkle root over canonical rule schema
/// constants, categories, severities, and supported language groups.
///
/// For content integrity covering actual rule regexes, use
/// [`compute_rule_merkle_root_from_rules`].
pub fn compute_rule_merkle_root() -> String {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    leaves.push(merkle_leaf(
        format!("counts:{CORE_PER_CATEGORY}:{EXPANDED_PER_CATEGORY}:{TARGET_PER_CATEGORY}")
            .as_bytes(),
    ));
    for cat in Category::ALL {
        let mut h = Sha256::new();
        h.update(&[0x00]);
        hash_lp(&mut h, "cat");
        hash_lp(&mut h, cat.as_str());
        hash_lp(&mut h, cat.description());
        leaves.push(h.finalize());
    }
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let mut h = Sha256::new();
        h.update(&[0x00]);
        hash_lp(&mut h, "sev");
        hash_lp(&mut h, sev.as_str());
        hash_lp(&mut h, sev.sarif_level());
        leaves.push(h.finalize());
    }
    for lg in LangGroup::ALL_GROUPS {
        let mut h = Sha256::new();
        h.update(&[0x00]);
        hash_lp(&mut h, "lang");
        hash_lp(&mut h, lg.as_str());
        leaves.push(h.finalize());
    }
    finalize_merkle_leaves(leaves)
}

/// Compute a domain-separated SHA-256 Merkle root covering actual compiled rule
/// IDs, metadata, and regex patterns (canonicalized by rule ID order).
pub fn compute_rule_merkle_root_from_rules(rules: &[Rule]) -> String {
    let mut ordered: Vec<&Rule> = rules.iter().collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    let mut leaves = Vec::with_capacity(ordered.len());
    for r in ordered {
        let mut h = Sha256::new();
        h.update(&[0x00]);
        hash_lp(&mut h, &r.id);
        hash_lp(&mut h, r.category.as_str());
        hash_lp(&mut h, r.severity.as_str());
        hash_lp(&mut h, r.lang_group.as_str());
        hash_lp(&mut h, &r.index_key);
        hash_lp(&mut h, &r.must_contain);
        h.update(&(r.exclude_substrings.len() as u64).to_le_bytes());
        for ex in &r.exclude_substrings {
            hash_lp(&mut h, ex);
        }
        hash_lp(&mut h, &r.pattern);
        h.update(&[u8::from(r.case_insensitive)]);
        leaves.push(h.finalize());
    }
    finalize_merkle_leaves(leaves)
}

/// Collect runtime anti-reverse-engineering and binary integrity telemetry.
pub fn collect_telemetry(strict_mode: bool) -> AntiReTelemetry {
    let dumpable_hardened = if strict_mode {
        platform::harden_process_startup().is_ok()
    } else {
        false
    };

    let (binary_path, binary_path_source) = display_binary_path();
    let mut findings = Vec::new();
    let binary_sha256 = match current_binary_sha256_checked() {
        Ok(h) => h,
        Err(e) => {
            findings.push(format!("Unable to compute SHA-256 of running binary: {e}"));
            String::new()
        }
    };
    let machine_fp = machine_fingerprint("anvarea-device-v1");

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut tracer_pid: u32 = 0;
    let mut debugger_detected = false;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut maps_anomalies: Vec<String> = Vec::new();
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut suspicious_modules: Vec<String> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        match read_tracer_pid_checked() {
            Ok(pid) => {
                tracer_pid = pid;
                if pid != 0 {
                    debugger_detected = true;
                    findings.push(format!("Debugger attached (TracerPid={pid})"));
                }
            }
            Err(e) => {
                debugger_detected = true;
                findings.push(format!("Proc status integrity check failed: {e}"));
            }
        }
        maps_anomalies.extend(scan_proc_maps());
        if !maps_anomalies.is_empty() {
            findings.push(format!(
                "Suspicious memory mappings detected: {}",
                maps_anomalies.join(", ")
            ));
        }
    }

    #[cfg(windows)]
    {
        let (win_dbg, win_reasons) = windows_debugger_checks();
        if win_dbg {
            debugger_detected = true;
            findings.extend(win_reasons);
        }
        suspicious_modules.extend(windows_scan_suspicious_modules());
        if !suspicious_modules.is_empty() {
            findings.push(format!(
                "Suspicious loaded modules observed (telemetry-first): {}",
                suspicious_modules.join(", ")
            ));
        }
    }

    let hardware_bp_detected = windows_hardware_breakpoints_detected();
    if hardware_bp_detected {
        debugger_detected = true;
        findings.push("Hardware debug registers (Dr0-Dr3) are active".to_string());
    }

    let software_bp_detected = check_software_breakpoints();
    if software_bp_detected {
        debugger_detected = true;
        findings.push(
            "Software breakpoint instruction detected in critical function prologue".to_string(),
        );
    }

    let suspicious_env_vars = detect_suspicious_env_vars();
    let preload_detected = !suspicious_env_vars.is_empty();
    if preload_detected {
        findings.push(format!(
            "Dynamic loader hook environment detected: {}",
            suspicious_env_vars.join(", ")
        ));
    }

    let (timing_anomaly, clock_drift_anomaly) = check_timing_and_clock_drift();
    if timing_anomaly {
        findings.push("Timing-jitter anomaly detected during integrity probe".to_string());
    }
    if clock_drift_anomaly {
        findings.push("Monotonic vs wall-clock drift anomaly detected".to_string());
    }

    let rule_merkle_root = compute_rule_merkle_root();
    if rule_merkle_root.len() != 64 {
        findings.push("Rule schema Merkle root computation failed".to_string());
    }

    let integrity_ok = binary_sha256.len() == 64
        && rule_merkle_root.len() == 64
        && !debugger_detected
        && !preload_detected
        && !timing_anomaly
        && !clock_drift_anomaly
        && !hardware_bp_detected
        && !software_bp_detected
        && maps_anomalies.is_empty();

    AntiReTelemetry {
        binary_sha256,
        binary_path,
        machine_fingerprint: machine_fp,
        tracer_pid,
        debugger_detected,
        preload_detected,
        suspicious_env_vars,
        timing_anomaly,
        rule_merkle_root,
        integrity_ok,
        findings,
        strict_mode,
        collected_at_epoch_s: now_epoch_s(),
        maps_anomalies,
        suspicious_modules,
        hardware_bp_detected,
        software_bp_detected,
        clock_drift_anomaly,
        dumpable_hardened,
        binary_path_source,
    }
}

/// Enforce anti-RE policy. Only blocks when `telemetry.strict_mode` is `true`
/// and a debugger, loader hook, breakpoint, mapping anomaly, timing/drift
/// anomaly, or integrity failure is present.
pub fn enforce_anti_re(telemetry: &AntiReTelemetry) -> Result<(), String> {
    if !telemetry.strict_mode {
        return Ok(());
    }
    if telemetry.debugger_detected
        || telemetry.preload_detected
        || telemetry.timing_anomaly
        || telemetry.clock_drift_anomaly
        || telemetry.hardware_bp_detected
        || telemetry.software_bp_detected
        || !telemetry.maps_anomalies.is_empty()
        || !telemetry.integrity_ok
    {
        let detail = if telemetry.findings.is_empty() {
            "runtime integrity check failed".to_string()
        } else {
            telemetry.findings.join("; ")
        };
        return Err(format!("Anti-RE strict enforcement failed: {detail}"));
    }
    Ok(())
}

// ============================================================================
// Ed25519-signed binary manifest verification
// ============================================================================

/// Release binary integrity manifest signed offline with the vendor Ed25519 key.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BinaryManifest {
    pub version: String,
    pub binary_sha256: String,
    pub rule_merkle_root: String,
    pub os: String,
    pub arch: String,
    pub issued_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    pub signature_hex: String,
}

fn binary_manifest_signing_bytes(m: &BinaryManifest) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"anvarea-binmanifest-v1\0");
    for field in [
        m.version.as_str(),
        &m.binary_sha256.to_ascii_lowercase(),
        &m.rule_merkle_root.to_ascii_lowercase(),
        m.os.as_str(),
        m.arch.as_str(),
    ] {
        out.extend_from_slice(&(field.len() as u64).to_le_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&m.issued_at_epoch_s.to_le_bytes());
    out.extend_from_slice(&m.expires_at_epoch_s.to_le_bytes());
    out
}

/// Sign a [`BinaryManifest`] with an Ed25519 keypair.
pub fn sign_binary_manifest(kp: &Ed25519Keypair, mut manifest: BinaryManifest) -> BinaryManifest {
    manifest.binary_sha256 = manifest.binary_sha256.to_ascii_lowercase();
    manifest.rule_merkle_root = manifest.rule_merkle_root.to_ascii_lowercase();
    let msg = binary_manifest_signing_bytes(&manifest);
    manifest.signature_hex = hex_encode(&kp.sign(&msg));
    manifest
}

/// Verify a [`BinaryManifest`] signature, expiration window, OS/arch target,
/// binary SHA-256, and rule Merkle root against a pinned Ed25519 public key.
pub fn verify_binary_manifest(
    manifest: &BinaryManifest,
    pinned_pubkey: &[u8; 32],
    expected_binary_sha256: &str,
    expected_rule_merkle_root: &str,
    now_s: u64,
) -> Result<(), String> {
    let sig_vec = hex_decode(&manifest.signature_hex)
        .map_err(|e| format!("invalid manifest signature hex: {e}"))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "manifest signature must be exactly 64 bytes".to_string())?;
    let msg = binary_manifest_signing_bytes(manifest);
    if !ed25519_verify(pinned_pubkey, &msg, &sig) {
        return Err("binary manifest Ed25519 signature verification failed".to_string());
    }
    if now_s
        < manifest
            .issued_at_epoch_s
            .saturating_sub(MAX_CLOCK_ROLLBACK_S)
    {
        return Err("binary manifest is not yet valid".to_string());
    }
    if manifest.expires_at_epoch_s > 0 && now_s > manifest.expires_at_epoch_s {
        return Err("binary manifest has expired".to_string());
    }
    if manifest.os != std::env::consts::OS || manifest.arch != std::env::consts::ARCH {
        return Err(format!(
            "binary manifest target mismatch: manifest={}/{}, host={}/{}",
            manifest.os,
            manifest.arch,
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    }
    if !ct_eq(
        manifest.binary_sha256.to_ascii_lowercase().as_bytes(),
        expected_binary_sha256.to_ascii_lowercase().as_bytes(),
    ) {
        return Err("binary SHA-256 does not match signed manifest".to_string());
    }
    if !ct_eq(
        manifest.rule_merkle_root.to_ascii_lowercase().as_bytes(),
        expected_rule_merkle_root.to_ascii_lowercase().as_bytes(),
    ) {
        return Err("rule Merkle root does not match signed manifest".to_string());
    }
    Ok(())
}

// ============================================================================
// Legacy XOR helper & n-of-n secret sharding
// ============================================================================

/// Repeating-key XOR deobfuscation helper (symmetric with obfuscation).
/// Prefer compile-time [`obf_bytes!`] / [`obf_str!`] for static literals.
pub fn deobfuscate_xor(encoded: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return encoded.to_vec();
    }
    encoded
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// Repeating-key XOR deobfuscation returning automatically zeroized [`SecretBytes`].
pub fn deobfuscate_xor_secret(encoded: &[u8], key: &[u8]) -> SecretBytes {
    SecretBytes::new(deobfuscate_xor(encoded, key))
}

/// Split `secret` into `num_shards` (>= 2) n-of-n XOR shares carrying an
/// 8-byte SHA-256 integrity checksum. Zeroizes working buffers on error.
pub fn split_secret_shards(secret: &[u8], num_shards: usize) -> Result<Vec<Vec<u8>>, String> {
    if num_shards < 2 {
        return Err("num_shards must be at least 2".to_string());
    }
    let checksum = sha256(secret);
    let mut last = Vec::with_capacity(secret.len() + 8);
    last.extend_from_slice(secret);
    last.extend_from_slice(&checksum[..8]);

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(num_shards);
    for _ in 0..(num_shards - 1) {
        let mut share = vec![0u8; last.len()];
        if let Err(e) = random_bytes(&mut share) {
            zeroize_slice(&mut share);
            zeroize_slice(&mut last);
            for s in &mut shards {
                zeroize_slice(s);
            }
            return Err(format!("failed to generate shard entropy: {e}"));
        }
        for (l, s) in last.iter_mut().zip(share.iter()) {
            *l ^= *s;
        }
        shards.push(share);
    }
    shards.push(last);
    Ok(shards)
}

/// Split `secret` into zeroizing [`SecretBytes`] XOR shares.
pub fn split_secret_shards_secret(
    secret: &[u8],
    num_shards: usize,
) -> Result<Vec<SecretBytes>, String> {
    split_secret_shards(secret, num_shards).map(|v| v.into_iter().map(SecretBytes::new).collect())
}

/// Reassemble an n-of-n XOR-shared secret and verify its 8-byte SHA-256 checksum.
pub fn reassemble_secret_shards(shards: &[Vec<u8>]) -> Result<SecretBytes, String> {
    if shards.len() < 2 {
        return Err("at least 2 shards are required".to_string());
    }
    let expected_len = shards[0].len();
    if expected_len < 8 {
        return Err("shard payload shorter than integrity checksum".to_string());
    }
    let mut combined = vec![0u8; expected_len];
    for shard in shards {
        if shard.len() != expected_len {
            zeroize_slice(&mut combined);
            return Err("mismatched secret shard lengths".to_string());
        }
        for (acc, b) in combined.iter_mut().zip(shard.iter()) {
            *acc ^= *b;
        }
    }
    let split = expected_len - 8;
    let expected_chk = sha256(&combined[..split]);
    if !ct_eq(&combined[split..], &expected_chk[..8]) {
        zeroize_slice(&mut combined);
        return Err("secret shard integrity checksum mismatch".to_string());
    }
    combined.truncate(split);
    Ok(SecretBytes::new(combined))
}

// ============================================================================
// Forensic watermarking
// ============================================================================

fn watermark_input(tenant_id: &str, license_id: &str, device_fp: &str) -> Vec<u8> {
    let mut input = Vec::new();
    for part in [tenant_id, license_id, device_fp] {
        input.extend_from_slice(&(part.len() as u64).to_le_bytes());
        input.extend_from_slice(part.as_bytes());
    }
    input
}

/// Derive a deterministic correlation watermark ID (public domain key; for
/// non-repudiable attribution use [`derive_watermark_id_keyed`]).
pub fn derive_watermark_id(tenant_id: &str, license_id: &str, device_fp: &str) -> String {
    let input = watermark_input(tenant_id, license_id, device_fp);
    let digest = hmac_sha256(b"anvarea-watermark-v1", &input);
    let hex = hex_encode(&digest);
    format!("anv-wm-{}", &hex[..24])
}

/// Derive a tenant-attributable forensic watermark ID using a server-held secret key.
pub fn derive_watermark_id_keyed(
    secret_key: &[u8],
    tenant_id: &str,
    license_id: &str,
    device_fp: &str,
) -> Result<String, String> {
    if secret_key.is_empty() {
        return Err("watermark HMAC secret key must not be empty".to_string());
    }
    let input = watermark_input(tenant_id, license_id, device_fp);
    let digest = hmac_sha256(secret_key, &input);
    let hex = hex_encode(&digest);
    Ok(format!("anv-wm2-{}", &hex[..28]))
}

fn sanitize_comment_watermark(watermark_id: &str) -> String {
    let mut clean = String::with_capacity(watermark_id.len());
    for ch in watermark_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':' | '/') {
            clean.push(ch);
        }
    }
    while clean.contains("--") {
        clean = clean.replace("--", "-");
    }
    clean
}

/// Embed a traceable forensic watermark into `content`, returning an error on
/// invalid JSON/SARIF input or unsupported strict RFC 4180 CSV embedding.
pub fn embed_watermark_checked(
    content: &str,
    watermark_id: &str,
    format: &str,
) -> Result<String, String> {
    if watermark_id.trim().is_empty() {
        return Err("watermark_id must not be empty".to_string());
    }
    let fmt = format.trim().to_ascii_lowercase();
    match fmt.as_str() {
        "json" => {
            let mut val: serde_json::Value = serde_json::from_str(content)
                .map_err(|e| format!("cannot embed watermark into invalid JSON: {e}"))?;
            match &mut val {
                serde_json::Value::Object(map) => {
                    map.insert(
                        "watermark_id".to_string(),
                        serde_json::Value::String(watermark_id.to_string()),
                    );
                    serde_json::to_string_pretty(&val)
                        .map_err(|e| format!("failed to serialize watermarked JSON: {e}"))
                }
                other => {
                    let wrapped = serde_json::json!({
                        "watermark_id": watermark_id,
                        "data": other.clone(),
                    });
                    serde_json::to_string_pretty(&wrapped)
                        .map_err(|e| format!("failed to serialize wrapped JSON: {e}"))
                }
            }
        }
        "sarif" => {
            let mut val: serde_json::Value = serde_json::from_str(content)
                .map_err(|e| format!("cannot embed watermark into invalid SARIF: {e}"))?;
            let Some(root) = val.as_object_mut() else {
                return Err("SARIF document must be a JSON object".to_string());
            };
            let props = root
                .entry("properties".to_string())
                .or_insert_with(|| serde_json::json!({}));
            if let Some(props_obj) = props.as_object_mut() {
                props_obj.insert(
                    "anvarea_watermark_id".to_string(),
                    serde_json::Value::String(watermark_id.to_string()),
                );
            }
            serde_json::to_string_pretty(&val)
                .map_err(|e| format!("failed to serialize watermarked SARIF: {e}"))
        }
        "markdown" | "md" => {
            let safe = sanitize_comment_watermark(watermark_id);
            Ok(format!(
                "{}\n\n<!-- anvarea-watermark: {safe} -->\n",
                content.trim_end()
            ))
        }
        "html" | "htm" => {
            let safe = sanitize_comment_watermark(watermark_id);
            let marker = format!("<!-- anvarea-watermark: {safe} -->\n");
            let lower = content.to_ascii_lowercase();
            if let Some(idx) = lower.rfind("</body>") {
                let mut out = String::with_capacity(content.len() + marker.len());
                out.push_str(&content[..idx]);
                out.push_str(&marker);
                out.push_str(&content[idx..]);
                Ok(out)
            } else {
                Ok(format!("{}\n{marker}", content.trim_end()))
            }
        }
        "csv-rfc4180" => Err(
            "strict RFC 4180 CSV does not allow comment lines; record watermark in sidecar manifest"
                .to_string(),
        ),
        "csv" => {
            let safe = sanitize_comment_watermark(watermark_id);
            Ok(format!("{}\n# anvarea-watermark: {safe}\n", content.trim_end()))
        }
        _ => {
            let safe = sanitize_comment_watermark(watermark_id);
            Ok(format!(
                "{}\n[anvarea-watermark: {safe}]\n",
                content.trim_end()
            ))
        }
    }
}

/// Embed a traceable forensic watermark into `content` without breaking the
/// target format's syntax (`json`, `sarif`, `markdown`, `html`, `csv`, `text`).
pub fn embed_watermark(content: &str, watermark_id: &str, format: &str) -> String {
    embed_watermark_checked(content, watermark_id, format).unwrap_or_else(|_| content.to_string())
}

/// Extract an embedded forensic watermark ID from supported output formats.
pub fn extract_watermark(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(wm) = val.get("watermark_id").and_then(|v| v.as_str()) {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
            if let Some(wm) = val
                .get("properties")
                .and_then(|p| p.get("anvarea_watermark_id"))
                .and_then(|v| v.as_str())
            {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
            if let Some(wm) = val
                .get("runs")
                .and_then(|r| r.get(0))
                .and_then(|r0| r0.get("properties"))
                .and_then(|p| p.get("anvarea_watermark_id"))
                .and_then(|v| v.as_str())
            {
                if !wm.is_empty() {
                    return Some(wm.to_string());
                }
            }
        }
    }

    if let Some(start) = content.rfind("<!-- anvarea-watermark: ") {
        let rest = &content[start + "<!-- anvarea-watermark: ".len()..];
        if let Some(end) = rest.find(" -->") {
            let wm = rest[..end].trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    for line in content.lines().rev() {
        if let Some(rest) = line.strip_prefix("# anvarea-watermark: ") {
            let wm = rest.trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    if let Some(start) = content.rfind("[anvarea-watermark: ") {
        let rest = &content[start + "[anvarea-watermark: ".len()..];
        if let Some(end) = rest.find(']') {
            let wm = rest[..end].trim();
            if !wm.is_empty() {
                return Some(wm.to_string());
            }
        }
    }

    None
}

/// Verify in constant time that `content` carries `expected_watermark_id`.
pub fn verify_watermark(content: &str, expected_watermark_id: &str) -> bool {
    if expected_watermark_id.is_empty() {
        return false;
    }
    match extract_watermark(content) {
        Some(found) => ct_eq_hashed(found.as_bytes(), expected_watermark_id.as_bytes()),
        None => false,
    }
}

// ============================================================================
// Encrypted rule packs (v1 legacy + v2 HKDF per-pack key & optional Ed25519 sig)
// ============================================================================

/// Authenticated, encrypted NDJSON rule pack envelope.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedRulePack {
    pub version: u32,
    pub key_id: String,
    pub nonce_hex: String,
    pub aad_hex: String,
    pub ciphertext_hex: String,
    pub sha256_plaintext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
}

fn rule_pack_effective_aad(version: u32, key_id: &str, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + key_id.len() + aad.len());
    out.extend_from_slice(b"anvarea-rulepack\0");
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(key_id.len() as u64).to_le_bytes());
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

fn rule_pack_v2_aad(version: u32, key_id: &str, salt: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + key_id.len() + salt.len() + aad.len());
    out.extend_from_slice(b"anvarea-rulepack-v2\0");
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(key_id.len() as u64).to_le_bytes());
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&(salt.len() as u64).to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out
}

fn rule_pack_sig_bytes(
    pack: &EncryptedRulePack,
    salt: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        64 + pack.key_id.len() + salt.len() + nonce.len() + aad.len() + ct.len(),
    );
    out.extend_from_slice(b"anvarea-rulepack-sig-v2\0");
    out.extend_from_slice(&pack.version.to_le_bytes());
    out.extend_from_slice(&(pack.key_id.len() as u64).to_le_bytes());
    out.extend_from_slice(pack.key_id.as_bytes());
    out.extend_from_slice(&(salt.len() as u64).to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(&(nonce.len() as u64).to_le_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(aad);
    out.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    out.extend_from_slice(ct);
    out
}

fn decode_bounded_hex(s: &str, max_hex_len: usize, label: &str) -> Result<Vec<u8>, String> {
    if s.len() > max_hex_len {
        return Err(format!("rule pack {label} exceeds maximum permitted size"));
    }
    hex_decode(s).map_err(|e| format!("invalid rule pack {label} hex: {e}"))
}

/// Encrypt and authenticate an NDJSON rule pack (v1 format, retained for
/// backward compatibility; prefer [`seal_rule_pack_v2`]).
pub fn seal_rule_pack(
    key: &[u8; 32],
    key_id: &str,
    aad: &[u8],
    plaintext_ndjson: &[u8],
) -> Result<EncryptedRulePack, String> {
    let version = 1u32;
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce).map_err(|e| format!("failed to generate rule pack nonce: {e}"))?;

    let aad_eff = rule_pack_effective_aad(version, key_id, aad);
    let ciphertext = try_chacha20_poly1305_encrypt(key, &nonce, &aad_eff, plaintext_ndjson)
        .map_err(|e| format!("rule pack encryption failed: {e}"))?;
    let sha256_plaintext = sha256_hex(plaintext_ndjson);

    Ok(EncryptedRulePack {
        version,
        key_id: key_id.to_string(),
        nonce_hex: hex_encode(&nonce),
        aad_hex: hex_encode(aad),
        ciphertext_hex: hex_encode(&ciphertext),
        sha256_plaintext,
        salt_hex: None,
        signature_hex: None,
        signer_pubkey_hex: None,
    })
}

/// Encrypt and authenticate a rule pack using v2 envelope: random 32-byte salt,
/// HKDF-SHA256 per-pack subkey (mitigates 96-bit nonce collision and adds key
/// commitment), no leaked plaintext SHA-256 hash, and optional Ed25519 signature.
pub fn seal_rule_pack_v2(
    master_key: &[u8; 32],
    key_id: &str,
    aad: &[u8],
    plaintext_ndjson: &[u8],
    signer: Option<&Ed25519Keypair>,
) -> Result<EncryptedRulePack, String> {
    if aad.len() > MAX_RULE_PACK_AAD_BYTES {
        return Err("rule pack AAD exceeds maximum permitted size".to_string());
    }
    let version = 2u32;
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    random_bytes(&mut salt).map_err(|e| format!("failed to generate rule pack salt: {e}"))?;
    random_bytes(&mut nonce).map_err(|e| format!("failed to generate rule pack nonce: {e}"))?;

    let mut subkey = [0u8; 32];
    try_hkdf_sha256(&salt, master_key, b"anvarea-rulepack-v2\0", &mut subkey)
        .map_err(|e| format!("rule pack subkey derivation failed: {e}"))?;
    let aad_eff = rule_pack_v2_aad(version, key_id, &salt, aad);
    let ct_res = try_chacha20_poly1305_encrypt(&subkey, &nonce, &aad_eff, plaintext_ndjson);
    zeroize_slice(&mut subkey);
    let ciphertext = ct_res.map_err(|e| format!("rule pack v2 encryption failed: {e}"))?;

    let mut pack = EncryptedRulePack {
        version,
        key_id: key_id.to_string(),
        nonce_hex: hex_encode(&nonce),
        aad_hex: hex_encode(aad),
        ciphertext_hex: hex_encode(&ciphertext),
        sha256_plaintext: String::new(),
        salt_hex: Some(hex_encode(&salt)),
        signature_hex: None,
        signer_pubkey_hex: None,
    };

    if let Some(kp) = signer {
        let sig_bytes = rule_pack_sig_bytes(&pack, &salt, &nonce, aad, &ciphertext);
        pack.signature_hex = Some(hex_encode(&kp.sign(&sig_bytes)));
        pack.signer_pubkey_hex = Some(kp.public_hex());
    }
    Ok(pack)
}

/// Decrypt and verify an encrypted rule pack (supports v1 and v2).
///
/// For v2 packs requiring signature enforcement, prefer [`open_rule_pack_v2`].
pub fn open_rule_pack(key: &[u8; 32], pack: &EncryptedRulePack) -> Result<SecretBytes, String> {
    match pack.version {
        1 => {
            let nonce_vec = decode_bounded_hex(&pack.nonce_hex, 24, "nonce")?;
            let nonce: [u8; 12] = nonce_vec
                .try_into()
                .map_err(|_| "rule pack nonce must be exactly 12 bytes".to_string())?;
            let aad = decode_bounded_hex(&pack.aad_hex, MAX_RULE_PACK_AAD_BYTES * 2, "AAD")?;
            let ciphertext =
                decode_bounded_hex(&pack.ciphertext_hex, MAX_RULE_PACK_HEX_BYTES, "ciphertext")?;
            let aad_eff = rule_pack_effective_aad(pack.version, &pack.key_id, &aad);
            let plaintext = chacha20_poly1305_decrypt(key, &nonce, &aad_eff, &ciphertext)
                .map_err(|e| format!("rule pack authentication/decryption failed: {e}"))?;

            let secret = SecretBytes::new(plaintext);
            let actual_sha = sha256_hex(secret.as_bytes());
            if !ct_eq(
                actual_sha.as_bytes(),
                pack.sha256_plaintext.to_ascii_lowercase().as_bytes(),
            ) {
                return Err("rule pack plaintext SHA-256 verification failed".to_string());
            }
            Ok(secret)
        }
        2 => open_rule_pack_v2(key, pack, None),
        other => Err(format!("unsupported encrypted rule pack version: {other}")),
    }
}

/// Decrypt and verify a v2 rule pack, optionally requiring a valid Ed25519
/// signature from `expected_signer_pubkey`.
pub fn open_rule_pack_v2(
    master_key: &[u8; 32],
    pack: &EncryptedRulePack,
    expected_signer_pubkey: Option<&[u8; 32]>,
) -> Result<SecretBytes, String> {
    if pack.version != 2 {
        return Err(format!(
            "expected rule pack version 2, got {}",
            pack.version
        ));
    }
    let salt_hex = pack
        .salt_hex
        .as_deref()
        .ok_or_else(|| "rule pack v2 missing salt_hex".to_string())?;
    let salt_vec = decode_bounded_hex(salt_hex, 64, "salt")?;
    let salt: [u8; 32] = salt_vec
        .try_into()
        .map_err(|_| "rule pack v2 salt must be exactly 32 bytes".to_string())?;
    let nonce_vec = decode_bounded_hex(&pack.nonce_hex, 24, "nonce")?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "rule pack nonce must be exactly 12 bytes".to_string())?;
    let aad = decode_bounded_hex(&pack.aad_hex, MAX_RULE_PACK_AAD_BYTES * 2, "AAD")?;
    let ciphertext =
        decode_bounded_hex(&pack.ciphertext_hex, MAX_RULE_PACK_HEX_BYTES, "ciphertext")?;

    if let Some(expected_pk) = expected_signer_pubkey {
        let sig_hex = pack
            .signature_hex
            .as_deref()
            .ok_or_else(|| "rule pack v2 missing required Ed25519 signature".to_string())?;
        let sig_vec = decode_bounded_hex(sig_hex, 128, "signature")?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| "rule pack signature must be exactly 64 bytes".to_string())?;
        let sig_msg = rule_pack_sig_bytes(pack, &salt, &nonce, &aad, &ciphertext);
        if !ed25519_verify(expected_pk, &sig_msg, &sig) {
            return Err("rule pack v2 Ed25519 signature verification failed".to_string());
        }
    } else if let (Some(sig_hex), Some(pk_hex)) = (
        pack.signature_hex.as_deref(),
        pack.signer_pubkey_hex.as_deref(),
    ) {
        let pk_vec = decode_bounded_hex(pk_hex, 64, "signer_pubkey")?;
        let pk: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| "rule pack signer pubkey must be 32 bytes".to_string())?;
        let sig_vec = decode_bounded_hex(sig_hex, 128, "signature")?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| "rule pack signature must be 64 bytes".to_string())?;
        let sig_msg = rule_pack_sig_bytes(pack, &salt, &nonce, &aad, &ciphertext);
        if !ed25519_verify(&pk, &sig_msg, &sig) {
            return Err("rule pack v2 embedded signature verification failed".to_string());
        }
    }

    let mut subkey = [0u8; 32];
    try_hkdf_sha256(&salt, master_key, b"anvarea-rulepack-v2\0", &mut subkey)
        .map_err(|e| format!("rule pack subkey derivation failed: {e}"))?;
    let aad_eff = rule_pack_v2_aad(pack.version, &pack.key_id, &salt, &aad);
    let pt_res = chacha20_poly1305_decrypt(&subkey, &nonce, &aad_eff, &ciphertext);
    zeroize_slice(&mut subkey);
    let plaintext = pt_res.map_err(|e| format!("rule pack v2 decryption failed: {e}"))?;
    Ok(SecretBytes::new(plaintext))
}

// ============================================================================
// Monotonic clock-rollback guard (locked, atomic, optional HMAC authentication)
// ============================================================================

/// Persists a high-water Unix epoch timestamp atomically with advisory locking
/// and optional HMAC authentication to detect clock rollback and tampering.
pub struct ClockGuard;

impl ClockGuard {
    fn lock_path_for(state_path: &Path) -> PathBuf {
        let mut s = state_path.as_os_str().to_os_string();
        s.push(".lock");
        PathBuf::from(s)
    }

    fn compute_mac(auth_key: &[u8], high_water: u64) -> String {
        let mut msg = Vec::with_capacity(32);
        msg.extend_from_slice(b"anvarea-clockguard-v2\0");
        msg.extend_from_slice(&high_water.to_le_bytes());
        hex_encode(&hmac_sha256(auth_key, &msg))
    }

    fn read_state_no_toctou(state_path: &Path) -> Result<Option<String>, String> {
        match fs::read_to_string(state_path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("failed to read clock guard state: {e}")),
        }
    }

    /// Rejects timestamps more than 300 seconds behind the persisted high-water
    /// mark and atomically advances the state file under an exclusive file lock.
    pub fn check_and_advance(state_path: &Path, now_epoch_s: u64) -> Result<(), String> {
        let _lock = FileLock::acquire(&Self::lock_path_for(state_path))?;
        let high_water = match Self::read_state_no_toctou(state_path)? {
            None => 0,
            Some(raw) => raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("corrupt clock guard state: {e}"))?,
        };

        if high_water > 0 && now_epoch_s.saturating_add(MAX_CLOCK_ROLLBACK_S) < high_water {
            return Err(format!(
                "clock rollback detected: now={now_epoch_s}s, high_water={high_water}s, tolerance={MAX_CLOCK_ROLLBACK_S}s"
            ));
        }
        let new_high = high_water.max(now_epoch_s);
        platform::write_file_atomic_secure(state_path, format!("{new_high}\n").as_bytes())
    }

    /// Authenticated clock guard storing `v2:<high_water>:<hmac_sha256_hex>`.
    /// Setting `require_existing = true` rejects state deletion bypasses after
    /// initial enrollment.
    pub fn check_and_advance_authenticated(
        state_path: &Path,
        now_epoch_s: u64,
        auth_key: &[u8],
        require_existing: bool,
    ) -> Result<(), String> {
        if auth_key.is_empty() {
            return Err("clock guard auth_key must not be empty".to_string());
        }
        let _lock = FileLock::acquire(&Self::lock_path_for(state_path))?;
        let high_water = match Self::read_state_no_toctou(state_path)? {
            None => {
                if require_existing {
                    return Err(
                        "clock guard state missing (possible deletion/rollback)".to_string()
                    );
                }
                0
            }
            Some(raw) => {
                let trimmed = raw.trim();
                let mut parts = trimmed.splitn(3, ':');
                let ver = parts.next().unwrap_or("");
                let ts_str = parts.next().unwrap_or("");
                let mac_hex = parts.next().unwrap_or("");
                if ver != "v2" || mac_hex.len() != 64 {
                    return Err("corrupt or legacy unauthenticated clock guard state".to_string());
                }
                let ts = ts_str
                    .parse::<u64>()
                    .map_err(|e| format!("corrupt clock guard timestamp: {e}"))?;
                let expected = Self::compute_mac(auth_key, ts);
                if !ct_eq_hashed(mac_hex.to_ascii_lowercase().as_bytes(), expected.as_bytes()) {
                    return Err(
                        "clock guard state HMAC verification failed (possible tamper)".to_string(),
                    );
                }
                ts
            }
        };

        if high_water > 0 && now_epoch_s.saturating_add(MAX_CLOCK_ROLLBACK_S) < high_water {
            return Err(format!(
                "clock rollback detected: now={now_epoch_s}s, high_water={high_water}s, tolerance={MAX_CLOCK_ROLLBACK_S}s"
            ));
        }
        let new_high = high_water.max(now_epoch_s);
        let mac = Self::compute_mac(auth_key, new_high);
        let payload = format!("v2:{new_high}:{mac}\n");
        platform::write_file_atomic_secure(state_path, payload.as_bytes())
    }

    /// Cross-check a local wall clock against a server-signed Unix timestamp.
    pub fn check_against_server_ts(
        local_epoch_s: u64,
        server_epoch_s: u64,
        max_skew_s: u64,
    ) -> Result<(), String> {
        let diff = local_epoch_s.abs_diff(server_epoch_s);
        if diff > max_skew_s {
            return Err(format!(
                "local clock skew {diff}s exceeds maximum {max_skew_s}s vs server timestamp"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ed25519_generate_keypair;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_path(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "anvarea-anti-re-test-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn compile_time_obfuscation_macros_work() {
        let secret = obf_bytes!(b"anvarea-endpoint-token");
        assert_eq!(secret.as_bytes(), b"anvarea-endpoint-token");
        let s = obf_str!(b"https://license.example/v1").unwrap();
        assert_eq!(s, "https://license.example/v1");
    }

    #[test]
    fn telemetry_collection_and_enforcement() {
        let t_relaxed = collect_telemetry(false);
        assert_eq!(t_relaxed.binary_sha256.len(), 64);
        assert_eq!(t_relaxed.machine_fingerprint.len(), 64);
        assert_eq!(t_relaxed.rule_merkle_root.len(), 64);
        assert!(t_relaxed.collected_at_epoch_s > 0);
        assert!(enforce_anti_re(&t_relaxed).is_ok());

        // Merkle root must be deterministic across calls.
        assert_eq!(compute_rule_merkle_root(), t_relaxed.rule_merkle_root);

        // Strict mode blocks debugger/preload/tamper/breakpoint/maps signals.
        let mut tampered = t_relaxed.clone();
        tampered.debugger_detected = true;
        tampered.findings.push("simulated debugger".to_string());
        tampered.integrity_ok = false;
        assert!(enforce_anti_re(&tampered).is_ok());

        tampered.strict_mode = true;
        assert!(enforce_anti_re(&tampered).is_err());

        // Malformed TracerPid fails closed.
        assert!(parse_tracer_pid_text("Name:\tanvarea\nTracerPid:\tabc\n").is_err());
        assert_eq!(parse_tracer_pid_text("TracerPid:\t42\n").unwrap(), 42);

        // Maps scanner catches rwxp, frida, memfd, /tmp .so.
        let sample_maps = "7f00-7f01 rwxp 00000000 00:00 0\n7f02-7f03 r-xp 00000000 00:00 0 /tmp/evil.so\n7f04-7f05 r-xp 00000000 00:00 0 /memfd:payload\n";
        assert_eq!(scan_maps_text(sample_maps).len(), 3);

        // Same machine fingerprint for same domain, different across domains.
        assert_eq!(
            machine_fingerprint("domain-a"),
            machine_fingerprint("domain-a")
        );
        assert_ne!(
            machine_fingerprint("domain-a"),
            machine_fingerprint("domain-b")
        );
    }

    #[test]
    fn rule_merkle_root_from_rules_detects_pattern_tampering() {
        let mut r1 = vec![Rule {
            id: "SEC-1".to_string(),
            category: Category::SecuritySecrets,
            tier: crate::model::Tier::Core,
            severity: Severity::High,
            lang_group: LangGroup::Rust,
            index_kind: crate::model::IndexKind::Word,
            index_key: "eval".to_string(),
            extra_index_keys: Vec::new(),
            must_contain: "eval".to_string(),
            exclude_substrings: vec![],
            scope: crate::model::LineScope::CodeOnly,
            pattern: r"eval\(".to_string(),
            case_insensitive: false,
            message: "msg".to_string(),
        }];
        let root1 = compute_rule_merkle_root_from_rules(&r1);
        r1[0].pattern = r"exec\(".to_string();
        let root2 = compute_rule_merkle_root_from_rules(&r1);
        assert_ne!(root1, root2);
    }

    #[test]
    fn binary_manifest_sign_and_verify() {
        let kp = ed25519_generate_keypair().unwrap();
        let bin = sha256_hex(b"binary-bytes");
        let merkle = compute_rule_merkle_root();
        let manifest = sign_binary_manifest(
            &kp,
            BinaryManifest {
                version: "0.2.1".to_string(),
                binary_sha256: bin.clone(),
                rule_merkle_root: merkle.clone(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                issued_at_epoch_s: 1_700_000_000,
                expires_at_epoch_s: 1_800_000_000,
                signature_hex: String::new(),
            },
        );
        assert!(
            verify_binary_manifest(&manifest, &kp.public_key, &bin, &merkle, 1_750_000_000).is_ok()
        );
        assert!(
            verify_binary_manifest(&manifest, &kp.public_key, &bin, &merkle, 1_900_000_000)
                .is_err()
        );
        assert!(
            verify_binary_manifest(&manifest, &kp.public_key, "00", &merkle, 1_750_000_000)
                .is_err()
        );
    }

    #[test]
    fn xor_deobfuscation_and_secret_shards() {
        let key = b"anvarea-mask";
        let secret = b"signing-seed-material-123456";
        let masked = deobfuscate_xor(secret, key);
        assert_ne!(masked.as_slice(), secret.as_slice());
        assert_eq!(
            deobfuscate_xor_secret(&masked, key).as_bytes(),
            secret.as_slice()
        );
        assert_eq!(deobfuscate_xor(secret, &[]).as_slice(), secret.as_slice());

        let mut shards = split_secret_shards(secret, 3).unwrap();
        let recovered = reassemble_secret_shards(&shards).unwrap();
        assert_eq!(recovered.as_bytes(), secret.as_slice());

        let sec_shards = split_secret_shards_secret(secret, 2).unwrap();
        assert_eq!(sec_shards.len(), 2);

        shards[1][0] ^= 0x55;
        assert!(reassemble_secret_shards(&shards).is_err());
        assert!(split_secret_shards(secret, 1).is_err());
    }

    #[test]
    fn watermark_roundtrips_and_keyed_checked_variants() {
        let wm = derive_watermark_id("tenant-acme", "lic-001", "device-fp-abc");
        assert!(wm.starts_with("anv-wm-"));
        let keyed =
            derive_watermark_id_keyed(b"server-secret", "tenant-acme", "lic-001", "device-fp-abc")
                .unwrap();
        assert!(keyed.starts_with("anv-wm2-"));
        assert!(derive_watermark_id_keyed(b"", "t", "l", "d").is_err());

        // Checked JSON rejects invalid JSON loudly; RFC 4180 CSV rejects comment embedding.
        assert!(embed_watermark_checked("{invalid", &wm, "json").is_err());
        assert!(embed_watermark_checked("a,b\n1,2\n", &wm, "csv-rfc4180").is_err());

        // JSON, SARIF, Markdown, HTML, CSV, Text
        let json_wm = embed_watermark(r#"{"score": 92}"#, &wm, "json");
        assert!(verify_watermark(&json_wm, &wm));
        assert!(!verify_watermark(&json_wm, "anv-wm-wrong"));

        let sarif_in =
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"anvarea"}},"results":[]}]}"#;
        assert!(verify_watermark(
            &embed_watermark(sarif_in, &wm, "sarif"),
            &wm
        ));
        assert!(verify_watermark(
            &embed_watermark("# Report", &wm, "markdown"),
            &wm
        ));
        let html_wm = embed_watermark("<html><body><h1>R</h1></body></html>", &wm, "html");
        assert!(html_wm.find("anvarea-watermark").unwrap() < html_wm.find("</body>").unwrap());
        assert!(verify_watermark(&html_wm, &wm));
        assert!(verify_watermark(
            &embed_watermark("id,sev\n1,high\n", &wm, "csv"),
            &wm
        ));
        assert!(verify_watermark(
            &embed_watermark("plain", &wm, "text"),
            &wm
        ));
    }

    #[test]
    fn encrypted_rule_pack_v1_and_v2_signed_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let aad = b"tenant=acme;tier=enterprise";
        let ndjson = b"{\"id\":\"R1\",\"pattern\":\"eval\\\\(\"}\n";

        // v1 backward-compat
        let pack_v1 = seal_rule_pack(&key, "key-2026-q4", aad, ndjson).unwrap();
        assert_eq!(
            open_rule_pack(&key, &pack_v1).unwrap().as_bytes(),
            ndjson.as_slice()
        );

        // Uppercase SHA-256 hex accepted in v1
        let mut upper_sha = pack_v1.clone();
        upper_sha.sha256_plaintext = upper_sha.sha256_plaintext.to_ascii_uppercase();
        assert!(open_rule_pack(&key, &upper_sha).is_ok());

        // v2 with HKDF subkey + Ed25519 signature
        let kp = ed25519_generate_keypair().unwrap();
        let pack_v2 = seal_rule_pack_v2(&key, "key-v2", aad, ndjson, Some(&kp)).unwrap();
        assert!(pack_v2.sha256_plaintext.is_empty());
        assert_eq!(
            open_rule_pack_v2(&key, &pack_v2, Some(&kp.public_key))
                .unwrap()
                .as_bytes(),
            ndjson.as_slice()
        );
        let wrong_kp = ed25519_generate_keypair().unwrap();
        assert!(open_rule_pack_v2(&key, &pack_v2, Some(&wrong_kp.public_key)).is_err());

        let mut bad_ct = pack_v2.clone();
        let mut ct_bytes = hex_decode(&bad_ct.ciphertext_hex).unwrap();
        ct_bytes[0] ^= 0x01;
        bad_ct.ciphertext_hex = hex_encode(&ct_bytes);
        assert!(open_rule_pack_v2(&key, &bad_ct, Some(&kp.public_key)).is_err());
    }

    #[test]
    fn clock_guard_legacy_and_authenticated() {
        let dir = temp_path("clock");
        let state = dir.join("state.ts");

        assert!(ClockGuard::check_and_advance(&state, 1_700_000_000).is_ok());
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_500).is_ok());
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_200).is_ok());
        assert!(ClockGuard::check_and_advance(&state, 1_700_000_199).is_err());
        assert!(ClockGuard::check_and_advance(&state, 1_700_001_000).is_ok());

        // Corrupt state file fails closed.
        fs::write(&state, "not-a-timestamp\n").unwrap();
        assert!(ClockGuard::check_and_advance(&state, 1_700_002_000).is_err());

        // Authenticated mode rejects deletion (when required), edits, and rollback.
        let auth_state = dir.join("auth.ts");
        let auth_key = b"device-bound-clock-key-32bytes!!";
        assert!(ClockGuard::check_and_advance_authenticated(
            &auth_state,
            1_700_000_000,
            auth_key,
            true
        )
        .is_err());
        assert!(ClockGuard::check_and_advance_authenticated(
            &auth_state,
            1_700_000_000,
            auth_key,
            false
        )
        .is_ok());
        assert!(ClockGuard::check_and_advance_authenticated(
            &auth_state,
            1_700_000_500,
            auth_key,
            true
        )
        .is_ok());
        assert!(ClockGuard::check_and_advance_authenticated(
            &auth_state,
            1_700_000_199,
            auth_key,
            true
        )
        .is_err());
        // Tamper timestamp directly -> HMAC failure.
        let raw = fs::read_to_string(&auth_state).unwrap();
        fs::write(&auth_state, raw.replace("1700000500", "1700000000")).unwrap();
        assert!(ClockGuard::check_and_advance_authenticated(
            &auth_state,
            1_700_000_600,
            auth_key,
            true
        )
        .is_err());

        assert!(ClockGuard::check_against_server_ts(1000, 1050, 120).is_ok());
        assert!(ClockGuard::check_against_server_ts(1000, 1300, 120).is_err());

        assert!(fs::remove_dir_all(&dir).is_ok());
    }
}
