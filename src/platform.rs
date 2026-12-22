//! Pure-Rust cross-platform OS abstractions for cryptography, secure storage,
//! process hardening, runtime telemetry, and CLI integration.
//!
//! Uses only `std` and minimal OS system-library FFI (`extern "C"` /
//! `extern "system"`) with zero external crate dependencies.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Return current Unix epoch timestamp in seconds, failing closed if the system
/// clock precedes `1970-01-01T00:00:00Z`.
pub fn now_epoch_s() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock precedes Unix epoch: {e}"))
}

/// Fill `out` with OS CSPRNG bytes. Always fails closed on error.
pub fn random_bytes(out: &mut [u8]) -> Result<(), String> {
    if out.is_empty() {
        return Ok(());
    }
    os_random_bytes(out)
}

/// Return platform-specific device identity inputs for domain-separated hashing.
pub fn machine_fingerprint_material() -> Vec<String> {
    os_machine_fingerprint_material()
}

/// Apply best-effort process startup hardening (non-dumpable on Linux;
/// restricted DLL search path on Windows).
pub fn harden_process_startup() -> Result<(), String> {
    os_harden_process_startup()
}

/// Restrict directory permissions to the current owner (Unix `0o700`, Windows
/// protected owner+SYSTEM DACL).
pub fn harden_dir_permissions(dir: &Path) -> Result<(), String> {
    os_harden_permissions(dir, true)
}

/// Restrict file permissions to the current owner (Unix `0o600`, Windows
/// protected owner+SYSTEM DACL).
pub fn harden_file_permissions(path: &Path) -> Result<(), String> {
    os_harden_permissions(path, false)
}

/// Check whether a secret config file has overly permissive ACLs/mode and
/// return an actionable warning message if so.
pub fn check_config_permissions(path: &Path) -> Option<String> {
    os_check_config_permissions(path)
}

/// Sync the parent directory metadata to durable storage where supported.
pub fn sync_parent_dir(path: &Path) -> Result<(), String> {
    os_sync_parent_dir(path)
}

/// Enable ANSI/VT escape processing on Windows consoles; no-op returning `true`
/// on Unix.
pub fn enable_vt_color() -> bool {
    os_enable_vt_color()
}

/// Read peak resident set size (high-water mark) in MiB.
pub fn read_peak_rss_mb() -> Option<f64> {
    os_read_peak_rss_mb()
}

/// Resolve the OS-appropriate per-user configuration directory for Anvarea.
pub fn default_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(val) = std::env::var_os(key) {
                if !val.is_empty() {
                    return Some(PathBuf::from(val).join("anvarea"));
                }
            }
        }
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(|p| {
                PathBuf::from(p)
                    .join("AppData")
                    .join("Roaming")
                    .join("anvarea")
            })
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            let xdg_path = PathBuf::from(xdg);
            if xdg_path.is_absolute() {
                return Some(xdg_path.join("anvarea"));
            }
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config").join("anvarea"))
    }
}

/// Locate a trusted system `curl` executable without searching untrusted PATH
/// directories.
pub fn find_system_curl() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .unwrap_or_else(|| OsStr::new(r"C:\Windows").to_os_string());
        let candidate = PathBuf::from(root).join("System32").join("curl.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
        None
    }
    #[cfg(not(windows))]
    {
        for candidate in [
            "/usr/bin/curl",
            "/bin/curl",
            "/usr/local/bin/curl",
            "/opt/homebrew/bin/curl",
        ] {
            let path = Path::new(candidate);
            if path.is_file() {
                return Some(path.to_path_buf());
            }
        }
        None
    }
}

/// Open an `http://` or `https://` URL in the user's default browser without
/// invoking a shell interpreter.
pub fn open_browser_url(url: &str) -> Result<(), String> {
    validate_browser_url(url)?;
    os_open_browser_url(url)
}

fn validate_browser_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("only http:// and https:// URLs may be opened in a browser".to_string());
    }
    if url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'`'))
    {
        return Err("URL contains unsafe control, whitespace, or quote characters".to_string());
    }
    Ok(())
}

/// Cross-platform exclusive advisory file lock (`flock` on Unix, `LockFileEx`
/// on Windows). Released automatically on drop.
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Acquire an exclusive blocking lock on `lock_path`, creating its parent
    /// directory (hardened if newly created) and rejecting symlinks.
    pub fn acquire(lock_path: &Path) -> Result<Self, String> {
        let parent = normalized_parent(lock_path);
        ensure_dir_hardened_if_new(parent)?;
        reject_if_symlink(lock_path)?;

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(lock_path)
            .map_err(|e| format!("failed to open lock file {}: {e}", lock_path.display()))?;
        harden_file_permissions(lock_path)?;
        os_lock_exclusive(&file)?;
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        os_unlock(&self.file);
    }
}

fn normalized_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn ensure_dir_hardened_if_new(dir: &Path) -> Result<(), String> {
    if dir == Path::new(".") {
        return Ok(());
    }
    let existed = dir.exists();
    if !existed {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create directory {}: {e}", dir.display()))?;
        harden_dir_permissions(dir)?;
    }
    Ok(())
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to operate on symlink path: {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to inspect path metadata {}: {e}",
            path.display()
        )),
    }
}

fn temp_file_suffix() -> Result<String, String> {
    let mut rnd = [0u8; 8];
    random_bytes(&mut rnd)?;
    let mut hex = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in rnd {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(format!("{}.{seq}.{hex}", std::process::id()))
}

fn cleanup_temp_file(tmp_path: &Path, base_err: String) -> String {
    match fs::remove_file(tmp_path) {
        Ok(()) => base_err,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => base_err,
        Err(e) => format!(
            "{base_err}; also failed to remove temp file {}: {e}",
            tmp_path.display()
        ),
    }
}

fn rename_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        let delays_ms = [0u64, 10, 20, 40, 80, 160];
        let mut last_err = String::new();
        for (idx, delay) in delays_ms.iter().enumerate() {
            if *delay > 0 {
                std::thread::sleep(Duration::from_millis(*delay));
            }
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = format!(
                        "failed to rename {} -> {}: {e}",
                        src.display(),
                        dst.display()
                    );
                    if e.kind() == std::io::ErrorKind::PermissionDenied && idx + 1 < delays_ms.len()
                    {
                        continue;
                    }
                    break;
                }
            }
        }
        Err(last_err)
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst).map_err(|e| {
            format!(
                "failed to rename {} -> {}: {e}",
                src.display(),
                dst.display()
            )
        })
    }
}

/// Atomically write `bytes` to `path` with owner-only permissions, symlink
/// rejection, CSPRNG temp naming, `sync_all`, transient Windows rename retry,
/// and Unix parent-directory `fsync`.
pub fn write_file_atomic_secure(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = normalized_parent(path);
    ensure_dir_hardened_if_new(parent)?;
    reject_if_symlink(path)?;

    let file_name = path.file_name().and_then(OsStr::to_str).unwrap_or("state");
    let suffix = temp_file_suffix()?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix}"));

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file {}: {e}", tmp_path.display()))?;
        harden_file_permissions(&tmp_path)?;
        file.write_all(bytes)
            .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp file {}: {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        return Err(cleanup_temp_file(&tmp_path, err));
    }

    if let Err(err) = rename_with_retry(&tmp_path, path) {
        return Err(cleanup_temp_file(&tmp_path, err));
    }

    sync_parent_dir(parent)?;
    Ok(())
}

// ============================================================================
// Unix implementation
// ============================================================================

#[cfg(unix)]
fn read_trimmed_file(path: &str) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(unix)]
fn os_random_bytes(out: &mut [u8]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        const EINTR: i32 = 4;
        const ENOSYS: i32 = 38;
        extern "C" {
            fn getrandom(buf: *mut core::ffi::c_void, buflen: usize, flags: u32) -> isize;
        }
        let mut offset = 0usize;
        let mut use_urandom_fallback = false;
        while offset < out.len() {
            let chunk = &mut out[offset..];
            // SAFETY: `chunk` is a valid, exclusively borrowed writable slice of length `chunk.len()`.
            let rc = unsafe { getrandom(chunk.as_mut_ptr().cast(), chunk.len(), 0) };
            if rc > 0 {
                let got = rc as usize;
                if got > chunk.len() {
                    return Err("getrandom returned out-of-bounds byte count".to_string());
                }
                offset += got;
            } else if rc == 0 {
                return Err("getrandom returned 0 bytes unexpectedly".to_string());
            } else {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(EINTR) => continue,
                    Some(ENOSYS) => {
                        use_urandom_fallback = true;
                        break;
                    }
                    _ => return Err(format!("getrandom failed: {err}")),
                }
            }
        }
        if !use_urandom_fallback {
            return Ok(());
        }
    }

    use std::io::Read;
    let mut file =
        File::open("/dev/urandom").map_err(|e| format!("failed to open /dev/urandom: {e}"))?;
    file.read_exact(out)
        .map_err(|e| format!("failed to read /dev/urandom: {e}"))
}

#[cfg(unix)]
fn os_machine_fingerprint_material() -> Vec<String> {
    let hostname = {
        let h = read_trimmed_file("/proc/sys/kernel/hostname");
        if !h.is_empty() {
            h
        } else {
            let h2 = read_trimmed_file("/etc/hostname");
            if !h2.is_empty() {
                h2
            } else {
                std::env::var_os("HOSTNAME")
                    .map(|v| v.to_string_lossy().into_owned())
                    .unwrap_or_default()
            }
        }
    };
    let machine_id = {
        let id = read_trimmed_file("/etc/machine-id");
        if !id.is_empty() {
            id
        } else {
            read_trimmed_file("/var/lib/dbus/machine-id")
        }
    };
    vec![hostname, machine_id]
}

#[cfg(unix)]
fn os_harden_process_startup() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        const PR_SET_DUMPABLE: std::os::raw::c_int = 4;
        extern "C" {
            fn prctl(option: std::os::raw::c_int, ...) -> std::os::raw::c_int;
        }
        // SAFETY: `PR_SET_DUMPABLE` takes integer scalar arguments matching Linux `prctl(2)` ABI.
        let rc = unsafe { prctl(PR_SET_DUMPABLE, 0usize, 0usize, 0usize, 0usize) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("prctl(PR_SET_DUMPABLE, 0) failed: {err}"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn os_harden_permissions(path: &Path, is_dir: bool) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if is_dir { 0o700 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("failed to set mode {mode:o} on {}: {e}", path.display()))
}

#[cfg(unix)]
fn os_check_config_permissions(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path).ok()?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Some(format!(
            "config file {} has permissive mode {mode:04o}; recommend chmod 600",
            path.display()
        ));
    }
    None
}

#[cfg(unix)]
fn os_sync_parent_dir(dir: &Path) -> Result<(), String> {
    let f = File::open(dir).map_err(|e| {
        format!(
            "failed to open parent directory {} for sync: {e}",
            dir.display()
        )
    })?;
    f.sync_all()
        .map_err(|e| format!("failed to sync parent directory {}: {e}", dir.display()))
}

#[cfg(unix)]
fn os_lock_exclusive(file: &File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    const LOCK_EX: i32 = 2;
    const EINTR: i32 = 4;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is owned and kept open by `file` for the duration of the call.
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(format!("flock(LOCK_EX) failed: {err}"));
    }
}

#[cfg(unix)]
fn os_unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    const LOCK_UN: i32 = 8;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is owned by `file` and still open inside `Drop`.
    let rc = unsafe { flock(fd, LOCK_UN) };
    if rc != 0 {
        // File close immediately following `Drop` releases the flock descriptor.
        let _err = std::io::Error::last_os_error();
    }
}

#[cfg(unix)]
fn os_enable_vt_color() -> bool {
    true
}

#[cfg(unix)]
fn os_read_peak_rss_mb() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(num) = rest.split_whitespace().next() {
                        if let Ok(kb) = num.parse::<f64>() {
                            return Some(kb / 1024.0);
                        }
                    }
                }
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timeval {
        tv_sec: std::os::raw::c_long,
        #[cfg(target_os = "macos")]
        tv_usec: i32,
        #[cfg(not(target_os = "macos"))]
        tv_usec: std::os::raw::c_long,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        ru_maxrss: std::os::raw::c_long,
        ru_rest: [std::os::raw::c_long; 13],
    }

    const RUSAGE_SELF: std::os::raw::c_int = 0;
    extern "C" {
        fn getrusage(who: std::os::raw::c_int, usage: *mut Rusage) -> std::os::raw::c_int;
    }

    let mut usage = Rusage {
        ru_utime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_stime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_maxrss: 0,
        ru_rest: [0; 13],
    };
    // SAFETY: `usage` is fully initialized and properly sized for `struct rusage`.
    if unsafe { getrusage(RUSAGE_SELF, &mut usage) } != 0 || usage.ru_maxrss <= 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some((usage.ru_maxrss as f64) / (1024.0 * 1024.0))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Some((usage.ru_maxrss as f64) / 1024.0)
    }
}

#[cfg(unix)]
fn os_open_browser_url(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let launcher = "open";
    #[cfg(not(target_os = "macos"))]
    let launcher = "xdg-open";

    let mut child = std::process::Command::new(launcher)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {launcher}: {e}"))?;

    // Reap launcher asynchronously so it never becomes a zombie while keeping the caller responsive.
    if let Err(e) = std::thread::Builder::new()
        .name("anvarea-browser-reap".to_string())
        .spawn(move || {
            let _status = child.wait();
        })
    {
        return Err(format!("failed to spawn browser reaper thread: {e}"));
    }
    Ok(())
}

// ============================================================================
// Windows implementation
// ============================================================================

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
fn path_to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
fn os_random_bytes(out: &mut [u8]) -> Result<(), String> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    for chunk in out.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is valid writable memory of length `chunk.len() <= u32::MAX`.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn read_windows_machine_guid() -> String {
    const HKEY_LOCAL_MACHINE: usize = 0x8000_0002;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_WOW64_64KEY: u32 = 0x0000_0100;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: i32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: usize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut usize,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: usize,
            lp_value_name: *const u16,
            lp_reserved: *const u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: usize) -> i32;
    }

    let subkey = to_wide_null(r"SOFTWARE\Microsoft\Cryptography");
    let value_name = to_wide_null("MachineGuid");
    let mut hkey: usize = 0;
    // SAFETY: Valid null-terminated UTF-16 pointers and stack out-parameter.
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    } != ERROR_SUCCESS
    {
        return String::new();
    }

    let mut reg_type: u32 = 0;
    let mut buf = [0u16; 256];
    let mut byte_len: u32 = (buf.len() * 2) as u32;
    // SAFETY: `buf` provides `byte_len` writable bytes; `hkey` was opened above.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            core::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    // SAFETY: `hkey` is a valid opened registry handle closed exactly once here.
    let close_rc = unsafe { RegCloseKey(hkey) };
    if close_rc != ERROR_SUCCESS {
        // Non-fatal; proceed with query result.
    }
    if rc != ERROR_SUCCESS || reg_type != REG_SZ {
        return String::new();
    }
    let words = (byte_len as usize) / 2;
    let slice = &buf[..words.min(buf.len())];
    let trimmed = slice
        .iter()
        .position(|&c| c == 0)
        .map(|n| &slice[..n])
        .unwrap_or(slice);
    String::from_utf16_lossy(trimmed).trim().to_string()
}

#[cfg(windows)]
fn read_windows_hostname() -> String {
    const COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME: i32 = 5;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameExW(name_type: i32, lp_buffer: *mut u16, n_size: *mut u32) -> i32;
    }
    let mut buf = [0u16; 256];
    let mut size: u32 = buf.len() as u32;
    // SAFETY: `buf` has capacity `size` UTF-16 code units.
    if unsafe {
        GetComputerNameExW(
            COMPUTER_NAME_PHYSICAL_DNS_HOSTNAME,
            buf.as_mut_ptr(),
            &mut size,
        )
    } != 0
        && size > 0
    {
        return String::from_utf16_lossy(&buf[..(size as usize).min(buf.len())])
            .trim()
            .to_string();
    }
    std::env::var_os("COMPUTERNAME")
        .map(|v| v.to_string_lossy().trim().to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
fn os_machine_fingerprint_material() -> Vec<String> {
    vec![read_windows_hostname(), read_windows_machine_guid()]
}

#[cfg(windows)]
fn os_harden_process_startup() -> Result<(), String> {
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    }
    // SAFETY: Takes a scalar bitflag only.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("SetDefaultDllDirectories failed: {err}"));
    }
    Ok(())
}

#[cfg(windows)]
struct WinHandle(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHandle {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            // SAFETY: Handle is uniquely owned by `WinHandle`.
            let rc = unsafe { CloseHandle(self.0) };
            if rc == 0 {
                let _err = std::io::Error::last_os_error();
            }
        }
    }
}

#[cfg(windows)]
struct LocalAllocPtr(*mut core::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalAllocPtr {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        }
        if !self.0.is_null() {
            // SAFETY: Pointer was returned by a Win32 API requiring `LocalFree`.
            let _rem = unsafe { LocalFree(self.0) };
        }
    }
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String, String> {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut core::ffi::c_void,
            desired_access: u32,
            token_handle: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut core::ffi::c_void,
            token_information_class: u32,
            token_information: *mut core::ffi::c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut core::ffi::c_void, string_sid: *mut *mut u16) -> i32;
    }

    let mut raw_token: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: Pseudo-handle from `GetCurrentProcess` is valid for process lifetime.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
        return Err(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let token = WinHandle(raw_token);

    let mut needed: u32 = 0;
    // SAFETY: Null buffer queries the required length.
    let _first = unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            core::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 || needed > 64 * 1024 {
        return Err("GetTokenInformation returned invalid TokenUser length".to_string());
    }
    let words = (needed as usize).div_ceil(core::mem::size_of::<usize>());
    let mut buf = vec![0usize; words];
    // SAFETY: `buf` is aligned to `usize` (pointer-aligned) and at least `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(format!(
            "GetTokenInformation(TokenUser) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: Buffer starts with a valid initialized `TokenUser` struct.
    let user_sid = unsafe { (*(buf.as_ptr().cast::<TokenUser>())).user.sid };
    if user_sid.is_null() {
        return Err("TokenUser SID pointer was null".to_string());
    }
    let mut sid_str_raw: *mut u16 = core::ptr::null_mut();
    // SAFETY: `user_sid` points inside live `buf`.
    if unsafe { ConvertSidToStringSidW(user_sid, &mut sid_str_raw) } == 0 || sid_str_raw.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _guard = LocalAllocPtr(sid_str_raw.cast());
    let mut len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    unsafe {
        while *sid_str_raw.add(len) != 0 && len < 512 {
            len += 1;
        }
        Ok(String::from_utf16_lossy(core::slice::from_raw_parts(
            sid_str_raw,
            len,
        )))
    }
}

#[cfg(windows)]
fn os_harden_permissions(path: &Path, is_dir: bool) -> Result<(), String> {
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut core::ffi::c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut core::ffi::c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *mut u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut core::ffi::c_void,
            psid_group: *mut core::ffi::c_void,
            p_dacl: *mut core::ffi::c_void,
            p_sacl: *mut core::ffi::c_void,
        ) -> u32;
    }

    let user_sid = current_user_sid_string()?;
    let sddl = if is_dir {
        format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user_sid})")
    } else {
        format!("D:P(A;;FA;;;SY)(A;;FA;;;{user_sid})")
    };
    let sddl_w = to_wide_null(&sddl);
    let mut sd_raw: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: Null-terminated UTF-16 SDDL string and stack out-pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_raw,
            core::ptr::null_mut(),
        )
    } == 0
        || sd_raw.is_null()
    {
        return Err(format!(
            "failed to build owner-only DACL: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _sd_guard = LocalAllocPtr(sd_raw);

    let mut present: i32 = 0;
    let mut defaulted: i32 = 0;
    let mut dacl: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `sd_raw` is a valid security descriptor owned by `_sd_guard`.
    if unsafe { GetSecurityDescriptorDacl(sd_raw, &mut present, &mut dacl, &mut defaulted) } == 0
        || present == 0
    {
        return Err("failed to extract DACL from security descriptor".to_string());
    }

    let mut path_w = path_to_wide_null(path);
    // SAFETY: `path_w` is null-terminated mutable UTF-16; `dacl` lives inside `_sd_guard`.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            dacl,
            core::ptr::null_mut(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW failed on {} (Win32 error {rc})",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn sddl_has_broad_allow_ace(sddl: &str) -> bool {
    const BROAD_TRUSTEES: &[&str] = &["WD", "AU", "BU", "AN", "IU"];
    for segment in sddl.split('(').skip(1) {
        let Some(body) = segment.split(')').next() else {
            continue;
        };
        let mut fields = body.split(';');
        if fields.next() != Some("A") {
            // Ignore Deny (D;), Audit (AU;), Alarm (AL;), and non-Allow ACEs.
            continue;
        }
        if let Some(trustee) = fields.nth(4) {
            if BROAD_TRUSTEES.contains(&trustee) {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
fn os_check_config_permissions(path: &Path) -> Option<String> {
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SDDL_REVISION_1: u32 = 1;
    const ERROR_SUCCESS: u32 = 0;

    #[link(name = "advapi32")]
    extern "system" {
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut core::ffi::c_void,
            ppsid_group: *mut *mut core::ffi::c_void,
            pp_dacl: *mut *mut core::ffi::c_void,
            pp_sacl: *mut *mut core::ffi::c_void,
            pp_security_descriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut core::ffi::c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
    }

    if !path.exists() {
        return None;
    }
    let path_w = path_to_wide_null(path);
    let mut sd_raw: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: Null-terminated path and out-parameter freed with `LocalFree`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut sd_raw,
        )
    };
    if rc != ERROR_SUCCESS || sd_raw.is_null() {
        return None;
    }
    let _sd_guard = LocalAllocPtr(sd_raw);

    let mut sddl_raw: *mut u16 = core::ptr::null_mut();
    let mut sddl_len: u32 = 0;
    // SAFETY: `sd_raw` is valid and freed after `sddl_raw`.
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd_raw,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut sddl_raw,
            &mut sddl_len,
        )
    } == 0
        || sddl_raw.is_null()
    {
        return None;
    }
    let _sddl_guard = LocalAllocPtr(sddl_raw.cast());
    // SAFETY: `sddl_raw` holds `sddl_len` UTF-16 code units (possibly including NUL).
    let sddl = unsafe {
        let slice = core::slice::from_raw_parts(sddl_raw, (sddl_len as usize).min(8192));
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..end])
    };
    if sddl_has_broad_allow_ace(&sddl) {
        return Some(format!(
            "config file {} grants broad ACL access (Everyone/Users/Authenticated Users/Anonymous/Interactive); restrict DACL to owner and SYSTEM",
            path.display()
        ));
    }
    None
}

#[cfg(windows)]
fn os_sync_parent_dir(_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut core::ffi::c_void,
}

#[cfg(windows)]
fn os_lock_exclusive(file: &File) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: core::ptr::null_mut(),
    };
    // SAFETY: Valid open file handle and initialized `OVERLAPPED`.
    if unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1,
            0,
            &mut ov,
        )
    } == 0
    {
        return Err(format!(
            "LockFileEx failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn os_unlock(file: &File) {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn UnlockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }
    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: core::ptr::null_mut(),
    };
    // SAFETY: Valid open file handle and initialized `OVERLAPPED`.
    let rc = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut ov) };
    if rc == 0 {
        let _err = std::io::Error::last_os_error();
    }
}

#[cfg(windows)]
fn os_enable_vt_color() -> bool {
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(h_console_handle: *mut core::ffi::c_void, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: *mut core::ffi::c_void, dw_mode: u32) -> i32;
    }

    let enable_one = |kind: u32| -> bool {
        // SAFETY: Standard Win32 console-mode query/update on process std handles.
        unsafe {
            let handle = GetStdHandle(kind);
            if handle.is_null() || handle as isize == -1 {
                return false;
            }
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) == 0 {
                return false;
            }
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
        }
    };
    let out_ok = enable_one(STD_OUTPUT_HANDLE);
    let _err_ok = enable_one(STD_ERROR_HANDLE);
    out_ok
}

#[cfg(windows)]
fn os_read_peak_rss_mb() -> Option<f64> {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters = ProcessMemoryCounters {
        cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
        page_fault_count: 0,
        peak_working_set_size: 0,
        working_set_size: 0,
        quota_peak_paged_pool_usage: 0,
        quota_paged_pool_usage: 0,
        quota_peak_non_paged_pool_usage: 0,
        quota_non_paged_pool_usage: 0,
        pagefile_usage: 0,
        peak_pagefile_usage: 0,
    };
    // SAFETY: `counters` is initialized with `cb` equal to its exact struct size.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) } == 0
        || counters.peak_working_set_size == 0
    {
        return None;
    }
    Some((counters.peak_working_set_size as f64) / (1024.0 * 1024.0))
}

#[cfg(windows)]
fn os_open_browser_url(url: &str) -> Result<(), String> {
    const SW_SHOWNORMAL: i32 = 1;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }
    let op = to_wide_null("open");
    let target = to_wide_null(url);
    // SAFETY: Null-terminated UTF-16 strings; `ShellExecuteW` does not invoke a shell parser.
    let rc = unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if rc <= 32 {
        return Err(format!("ShellExecuteW failed with code {rc}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_and_clock_work() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        random_bytes(&mut a).expect("csprng a");
        random_bytes(&mut b).expect("csprng b");
        assert_ne!(a, b);
        assert!(now_epoch_s().expect("clock") > 1_700_000_000);
        let mat = machine_fingerprint_material();
        assert_eq!(mat.len(), 2);
    }

    #[test]
    fn browser_url_validation_blocks_injection() {
        assert!(validate_browser_url("http://127.0.0.1:8080/").is_ok());
        assert!(validate_browser_url("https://example.com/ok?a=1").is_ok());
        assert!(validate_browser_url("file:///etc/passwd").is_err());
        assert!(validate_browser_url("javascript:alert(1)").is_err());
        assert!(validate_browser_url("https://example.com/\"bad").is_err());
        assert!(validate_browser_url("https://example.com/\nX").is_err());
    }

    #[test]
    fn atomic_secure_write_and_lock() {
        let base = std::env::temp_dir().join(format!(
            "anvarea-platform-test-{}",
            temp_file_suffix().expect("suffix")
        ));
        let target = base.join("nested").join("secret.bin");
        let lock_path = base.join("nested").join("secret.lock");
        let _lock = FileLock::acquire(&lock_path).expect("acquire lock");
        write_file_atomic_secure(&target, b"hello-secure").expect("atomic write");
        assert_eq!(fs::read(&target).expect("read"), b"hello-secure");
        assert!(check_config_permissions(&target).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(check_config_permissions(&target).is_some());
        }
        assert!(fs::remove_dir_all(&base).is_ok());
    }

    #[test]
    fn sddl_broad_allow_ace_parser_distinguishes_allow_vs_deny() {
        assert!(!sddl_has_broad_allow_ace(
            "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-1000)"
        ));
        assert!(!sddl_has_broad_allow_ace(
            "D:P(D;;FA;;;WD)(A;;FA;;;SY)(A;;FA;;;S-1-5-21-1000)"
        ));
        assert!(sddl_has_broad_allow_ace("D:(A;;FR;;;WD)"));
        assert!(sddl_has_broad_allow_ace("D:(A;;FR;;;AU)"));
        assert!(sddl_has_broad_allow_ace("D:(A;;FR;;;BU)"));
        assert!(sddl_has_broad_allow_ace("D:(A;;FR;;;AN)"));
        assert!(sddl_has_broad_allow_ace("D:(A;;FR;;;IU)"));
    }
}
