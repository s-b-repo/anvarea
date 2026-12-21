use crate::model::LangGroup;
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
    "anvarea",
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
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => vec![LangGroup::Cpp, LangGroup::C, LangGroup::All],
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

fn should_keep_path(rel_path: &str) -> bool {
    if rel_path.is_empty() {
        return false;
    }
    if rel_path.starts_with("anvarea/") || rel_path == "anvarea" {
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

pub fn discover_files(root: &Path, prefer_git: bool) -> Vec<String> {
    if prefer_git {
        if let Ok(output) = Command::new("git")
            .args(["ls-files"])
            .current_dir(root)
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut files: Vec<String> = stdout
                    .lines()
                    .filter(|l| should_keep_path(l))
                    .map(|l| l.to_string())
                    .collect();
                files.sort();
                return files;
            }
        }
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.file_type().is_dir() {
            if let Some(name) = e.file_name().to_str() {
                return !SKIP_DIRS.contains(&name);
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
            if should_keep_path(&rel_str) {
                files.push(rel_str);
            }
        }
    }
    files.sort();
    files
}
