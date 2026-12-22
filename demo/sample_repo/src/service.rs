#![allow(warnings)]

use std::fs;

#[allow(unsafe_code)]
pub fn read_ptr(ptr: *const u32) -> u32 {
    unsafe { *ptr }
}

pub fn audit_log(entry: &str) {
    let _ = fs::write("/tmp/audit.log", entry);
}

pub fn fetch_config(raw: Option<&str>) -> String {
    raw.unwrap().to_string()
}

pub fn connect_legacy(host: &str) -> String {
    // TODO: migrate away from plaintext HTTP
    format!("http://{host}/internal/status")
}
