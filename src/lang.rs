use crate::model::LangGroup;
use std::fs;
use std::path::Path;
use std::process::Command;
use walkdir::WalkDir;

const SKIP_EXTENSIONS: &[&str] = &[
    "avif", "bin", "bmp", "cer", "class", "dll", "dylib", "eot", "exe", "gif", "gz", "hdr", "icns",
    "ico", "jar", "jpeg", "jpg", "lock", "mov", "mp3", "mp4", "o", "obj", "ogg", "otf", "pdf",
    "png", "pyc", "riv", "so", "svgz", "tar", "ttf", "vrma", "wasm", "wav", "webm", "webp", "woff",
    "woff2", "zip",
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    ".turbo",
    ".cache",
    ".vite",
    "coverage",
    "out",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
];

const SKIP_FILES: &[&str] = &[
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "Cargo.lock",
    "poetry.lock",
    "Gemfile.lock",
    "composer.lock",
];

pub fn classify_file(rel_path: &str) -> Vec<LangGroup> {
    let lower = rel_path.to_ascii_lowercase();
    let path = Path::new(&lower);
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");

    if base == "dockerfile" || base.starts_with("dockerfile.") {
        return vec![LangGroup::Iac, LangGroup::All];
    }
    if base == "makefile" || base == "gnumakefile" || base.ends_with(".mk") {
        return vec![LangGroup::Shell, LangGroup::All];
    }
    if base == "gemfile" || base == "rakefile" {
        return vec![LangGroup::Ruby, LangGroup::All];
    }
    if base.starts_with(".env") || ext == "env" {
        return vec![LangGroup::Config, LangGroup::All];
    }
    if (lower.contains("/locales/") || lower.contains("/i18n/") || lower.starts_with("locales/"))
        && matches!(ext, "yaml" | "yml" | "json")
    {
        return vec![LangGroup::I18n, LangGroup::Config, LangGroup::All];
    }

    match ext {
        "rs" => vec![LangGroup::Rust, LangGroup::All],
        "ts" | "tsx" | "mts" | "cts" => vec![LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "js" | "jsx" | "mjs" | "cjs" => vec![LangGroup::Js, LangGroup::All],
        "vue" => vec![LangGroup::Vue, LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "svelte" => vec![LangGroup::Svelte, LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "astro" => vec![LangGroup::Astro, LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "py" | "pyi" => vec![LangGroup::Python, LangGroup::All],
        "go" => vec![LangGroup::Go, LangGroup::All],
        "java" => vec![LangGroup::Java, LangGroup::All],
        "kt" | "kts" | "gradle" => vec![LangGroup::Kotlin, LangGroup::All],
        "scala" | "sc" => vec![LangGroup::Scala, LangGroup::All],
        "c" | "h" => vec![LangGroup::C, LangGroup::All],
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => {
            vec![LangGroup::Cpp, LangGroup::C, LangGroup::All]
        }
        "cs" | "csproj" | "props" => vec![LangGroup::CSharp, LangGroup::All],
        "fs" | "fsi" | "fsx" => vec![LangGroup::FSharp, LangGroup::All],
        "m" | "mm" => vec![LangGroup::ObjC, LangGroup::C, LangGroup::All],
        "swift" => vec![LangGroup::Swift, LangGroup::All],
        "zig" => vec![LangGroup::Zig, LangGroup::All],
        "nim" => vec![LangGroup::Nim, LangGroup::All],
        "dart" => vec![LangGroup::Dart, LangGroup::All],
        "rb" | "rake" => vec![LangGroup::Ruby, LangGroup::All],
        "php" | "phtml" => vec![LangGroup::Php, LangGroup::All],
        "pl" | "pm" => vec![LangGroup::Perl, LangGroup::All],
        "lua" => vec![LangGroup::Lua, LangGroup::All],
        "ex" | "exs" => vec![LangGroup::Elixir, LangGroup::All],
        "erl" | "hrl" => vec![LangGroup::Erlang, LangGroup::All],
        "hs" | "lhs" => vec![LangGroup::Haskell, LangGroup::All],
        "ml" | "mli" => vec![LangGroup::OCaml, LangGroup::All],
        "clj" | "cljs" | "cljc" => vec![LangGroup::Clojure, LangGroup::All],
        "r" | "rmd" => vec![LangGroup::R, LangGroup::All],
        "jl" => vec![LangGroup::Julia, LangGroup::All],
        "sol" => vec![LangGroup::Solidity, LangGroup::All],
        "gd" | "tscn" | "godot" => vec![LangGroup::GdScript, LangGroup::All],
        "glsl" | "wgsl" | "hlsl" | "gdshader" | "gdshaderinc" | "vert" | "frag" | "comp" => {
            vec![LangGroup::Shader, LangGroup::All]
        }
        "sql" => vec![LangGroup::Sql, LangGroup::All],
        "graphql" | "gql" => vec![LangGroup::GraphQl, LangGroup::All],
        "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd" => {
            vec![LangGroup::Shell, LangGroup::All]
        }
        "nix" | "tf" | "tfvars" | "hcl" => vec![LangGroup::Iac, LangGroup::Config, LangGroup::All],
        "css" | "scss" | "sass" | "less" => vec![LangGroup::Style, LangGroup::All],
        "html" | "htm" | "svg" | "xml" | "plist" | "storyboard" => {
            vec![LangGroup::Markup, LangGroup::All]
        }
        "yaml" | "yml" | "json" | "toml" | "ini" | "properties" | "cfg" | "xcconfig" => {
            vec![LangGroup::Config, LangGroup::All]
        }
        "md" | "mdx" | "rst" | "txt" => vec![LangGroup::Docs, LangGroup::All],
        _ => vec![LangGroup::All],
    }
}

/// Computes per-line comment flags including multi-line block comments (`/* ... */`, `<!-- ... -->`, `{- ... -}`).
pub fn compute_comment_flags(lines: &[&str], primary_lang: LangGroup) -> Vec<bool> {
    let mut flags = Vec::with_capacity(lines.len());
    let mut in_block = false;
    let (block_open, block_close) = match primary_lang {
        LangGroup::Markup | LangGroup::Vue | LangGroup::Svelte | LangGroup::Astro => {
            (Some("<!--"), Some("-->"))
        }
        LangGroup::Haskell => (Some("{-"), Some("-}")),
        LangGroup::OCaml => (Some("(*"), Some("*)")),
        LangGroup::Python
        | LangGroup::Ruby
        | LangGroup::Shell
        | LangGroup::Perl
        | LangGroup::Elixir
        | LangGroup::R
        | LangGroup::Julia
        | LangGroup::Nim
        | LangGroup::GdScript
        | LangGroup::Iac
        | LangGroup::Config
        | LangGroup::I18n
        | LangGroup::Docs
        | LangGroup::Erlang
        | LangGroup::Clojure
        | LangGroup::Lua => (None, None),
        _ => (Some("/*"), Some("*/")),
    };

    for &line in lines {
        let trimmed = line.trim();
        if in_block {
            flags.push(true);
            if let Some(close) = block_close {
                if trimmed.contains(close) {
                    in_block = false;
                }
            }
            continue;
        }
        if let (Some(open), Some(close)) = (block_open, block_close) {
            if let Some(rest) = trimmed.strip_prefix(open) {
                flags.push(true);
                if !rest.contains(close) {
                    in_block = true;
                }
                continue;
            }
        }
        flags.push(is_comment_line(trimmed, primary_lang));
    }
    flags
}

/// Fast single-line comment detector used to prevent CodeOnly rules from firing on pure comments.
pub fn is_comment_line(trimmed: &str, primary_lang: LangGroup) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    match primary_lang {
        LangGroup::Python
        | LangGroup::Ruby
        | LangGroup::Shell
        | LangGroup::Perl
        | LangGroup::Elixir
        | LangGroup::R
        | LangGroup::Julia
        | LangGroup::Nim
        | LangGroup::GdScript
        | LangGroup::Iac
        | LangGroup::Config
        | LangGroup::I18n => trimmed.starts_with('#'),
        LangGroup::Sql | LangGroup::Lua | LangGroup::Haskell => trimmed.starts_with("--"),
        LangGroup::Erlang => trimmed.starts_with('%'),
        LangGroup::Clojure => trimmed.starts_with(';'),
        LangGroup::OCaml => trimmed.starts_with("(*"),
        LangGroup::Markup => trimmed.starts_with("<!--"),
        LangGroup::Docs => false,
        LangGroup::Rust => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("* ")
        }
        _ => {
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with("* ")
                || trimmed == "*"
                || trimmed.starts_with("<!--")
        }
    }
}

/// Strips a trailing single-line comment outside string literals for CodeOnly matching.
pub fn strip_trailing_comment(line: &str, primary_lang: LangGroup) -> &str {
    enum Style {
        Hash,
        SlashSlash,
        DashDash,
        Percent,
        Semicolon,
        None,
    }
    let style = match primary_lang {
        LangGroup::Python
        | LangGroup::Ruby
        | LangGroup::Shell
        | LangGroup::Perl
        | LangGroup::Elixir
        | LangGroup::R
        | LangGroup::Julia
        | LangGroup::Nim
        | LangGroup::GdScript
        | LangGroup::Iac
        | LangGroup::Config
        | LangGroup::I18n => Style::Hash,
        LangGroup::Sql | LangGroup::Lua | LangGroup::Haskell => Style::DashDash,
        LangGroup::Erlang => Style::Percent,
        LangGroup::Clojure => Style::Semicolon,
        LangGroup::Docs | LangGroup::Markup | LangGroup::OCaml | LangGroup::All => Style::None,
        _ => Style::SlashSlash,
    };
    if matches!(style, Style::None) {
        return line;
    }

    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q != b'`' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' && primary_lang == LangGroup::Rust {
            // Skip Rust char literals like '{' without misreading lifetimes like 'a.
            if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                i += 4;
                continue;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        match style {
            Style::Hash if b == b'#' => return &line[..i],
            Style::Percent if b == b'%' => return &line[..i],
            Style::Semicolon if b == b';' => return &line[..i],
            Style::DashDash if b == b'-' && bytes.get(i + 1) == Some(&b'-') => return &line[..i],
            Style::SlashSlash if b == b'/' && bytes.get(i + 1) == Some(&b'/') => {
                // Keep URL schemes such as http:// and file:// intact.
                if i > 0 && bytes[i - 1] == b':' {
                    i += 2;
                    continue;
                }
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn load_ignore_file(root: &Path) -> Vec<String> {
    let ignore_path = root.join(".anvareaignore");
    let Ok(content) = fs::read_to_string(ignore_path) else {
        return Vec::new();
    };
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.trim_end_matches('/').to_string())
        .collect()
}

fn is_excluded(rel_path: &str, excludes: &[String]) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let normalized = rel_path.replace('\\', "/");
    for pat in excludes {
        let p = pat.trim_matches('*').trim_matches('/');
        if p.is_empty() {
            continue;
        }
        if normalized == p
            || normalized.starts_with(&format!("{p}/"))
            || normalized.contains(&format!("/{p}/"))
            || normalized.ends_with(&format!("/{p}"))
            || normalized.contains(p)
        {
            return true;
        }
    }
    false
}

fn should_keep_path(rel_path: &str, excludes: &[String]) -> bool {
    if rel_path.is_empty() {
        return false;
    }
    if is_excluded(rel_path, excludes) {
        return false;
    }
    let path = Path::new(rel_path);
    if let Some(base) = path.file_name().and_then(|s| s.to_str()) {
        if SKIP_FILES.contains(&base) || base.ends_with(".min.js") || base.ends_with(".min.css") {
            return false;
        }
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        let lower_ext = ext.to_ascii_lowercase();
        if SKIP_EXTENSIONS.contains(&lower_ext.as_str()) {
            return false;
        }
    }
    true
}

pub fn discover_files(root: &Path, prefer_git: bool, extra_excludes: &[String]) -> Vec<String> {
    let mut excludes = load_ignore_file(root);
    excludes.extend(extra_excludes.iter().cloned());

    if prefer_git && root.join(".git").exists() {
        if let Ok(output) = Command::new("git")
            .args(["ls-files"])
            .current_dir(root)
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut files: Vec<String> = stdout
                    .lines()
                    .filter(|l| should_keep_path(l, &excludes))
                    .map(|l| l.to_string())
                    .collect();
                files.sort();
                return files;
            }
        }
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
        // Never skip the root directory itself (depth == 0), even if named e.g. "build" or "out".
        if e.depth() == 0 {
            return true;
        }
        if e.file_type().is_dir() {
            if let Some(name) = e.file_name().to_str() {
                if SKIP_DIRS.contains(&name) {
                    return false;
                }
            }
            if let Ok(rel) = e.path().strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if is_excluded(&rel_str, &excludes) {
                    return false;
                }
            }
        }
        true
    }) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if should_keep_path(&rel_str, &excludes) {
                files.push(rel_str);
            }
        }
    }
    files.sort();
    files
}
