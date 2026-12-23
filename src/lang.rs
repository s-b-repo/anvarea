use crate::model::LangGroup;
use std::borrow::Cow;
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

pub fn normalize_rel_path(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    let stripped = replaced.strip_prefix("./").unwrap_or(&replaced);
    stripped.to_string()
}

pub fn classify_file(rel_path: &str) -> Vec<LangGroup> {
    let lower = normalize_rel_path(rel_path).to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let ext = match base.rsplit_once('.') {
        Some((stem, e)) if !stem.is_empty() => e,
        _ => "",
    };

    if matches!(base, "dockerfile" | "containerfile")
        || base.starts_with("dockerfile.")
        || ext == "dockerfile"
    {
        return vec![LangGroup::Iac, LangGroup::All];
    }
    if base == "cmakelists.txt" {
        return vec![LangGroup::Shell, LangGroup::Iac, LangGroup::All];
    }
    if base == "makefile" || base == "gnumakefile" || base.ends_with(".mk") {
        return vec![LangGroup::Shell, LangGroup::All];
    }
    if base == "jenkinsfile" {
        return vec![LangGroup::Kotlin, LangGroup::All];
    }
    if matches!(
        base,
        "gemfile" | "rakefile" | "vagrantfile" | "podfile" | "fastfile" | "guardfile"
    ) {
        return vec![LangGroup::Ruby, LangGroup::All];
    }
    if base.starts_with(".env") || ext == "env" {
        return vec![LangGroup::Config, LangGroup::All];
    }
    if (lower.contains("/locales/")
        || lower.contains("/i18n/")
        || lower.starts_with("locales/")
        || lower.starts_with("i18n/"))
        && matches!(ext, "yaml" | "yml" | "json")
    {
        return vec![LangGroup::I18n, LangGroup::Config, LangGroup::All];
    }

    match ext {
        "rs" => vec![LangGroup::Rust, LangGroup::All],
        "ts" | "tsx" | "mts" | "cts" => vec![LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "js" | "jsx" | "mjs" | "cjs" => vec![LangGroup::Js, LangGroup::All],
        "vue" => vec![LangGroup::Vue, LangGroup::Ts, LangGroup::Js, LangGroup::All],
        "svelte" => vec![
            LangGroup::Svelte,
            LangGroup::Ts,
            LangGroup::Js,
            LangGroup::All,
        ],
        "astro" => vec![
            LangGroup::Astro,
            LangGroup::Ts,
            LangGroup::Js,
            LangGroup::All,
        ],
        "py" | "pyi" | "pyw" | "pyx" | "pxd" => vec![LangGroup::Python, LangGroup::All],
        "ipynb" => vec![LangGroup::Config, LangGroup::Python, LangGroup::All],
        "go" => vec![LangGroup::Go, LangGroup::All],
        "java" => vec![LangGroup::Java, LangGroup::All],
        "kt" | "kts" | "gradle" | "groovy" => vec![LangGroup::Kotlin, LangGroup::All],
        "scala" | "sc" => vec![LangGroup::Scala, LangGroup::All],
        "c" | "h" => vec![LangGroup::C, LangGroup::All],
        "cpp" | "cc" | "cxx" | "c++" | "hpp" | "hh" | "hxx" | "h++" | "ipp" | "tpp" | "ino"
        | "cu" | "cuh" => {
            vec![LangGroup::Cpp, LangGroup::C, LangGroup::All]
        }
        "cs" | "csproj" | "props" | "vb" => vec![LangGroup::CSharp, LangGroup::All],
        "fs" | "fsi" | "fsx" => vec![LangGroup::FSharp, LangGroup::All],
        "m" | "mm" => vec![LangGroup::ObjC, LangGroup::C, LangGroup::All],
        "swift" => vec![LangGroup::Swift, LangGroup::All],
        "zig" => vec![LangGroup::Zig, LangGroup::All],
        "nim" => vec![LangGroup::Nim, LangGroup::All],
        "dart" => vec![LangGroup::Dart, LangGroup::All],
        "rb" | "rake" | "gemspec" | "ru" | "podspec" => vec![LangGroup::Ruby, LangGroup::All],
        "php" | "phtml" | "php5" | "php7" | "phpt" => vec![LangGroup::Php, LangGroup::All],
        "pl" | "pm" | "t" | "psgi" => vec![LangGroup::Perl, LangGroup::All],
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
        "sh" | "bash" | "zsh" | "ksh" | "bats" | "fish" | "ps1" | "psm1" | "psd1" | "bat"
        | "cmd" => {
            vec![LangGroup::Shell, LangGroup::All]
        }
        "cmake" => vec![LangGroup::Shell, LangGroup::Iac, LangGroup::All],
        "nix" | "tf" | "tfvars" | "hcl" | "tfstate" => {
            vec![LangGroup::Iac, LangGroup::Config, LangGroup::All]
        }
        "css" | "scss" | "sass" | "less" => vec![LangGroup::Style, LangGroup::All],
        "html" | "htm" | "svg" | "xml" | "plist" | "storyboard" | "jsp" | "erb" | "twig"
        | "jinja2" | "jinja" | "j2" | "hbs" | "ejs" | "xhtml" | "cshtml" | "razor" | "mustache" => {
            vec![LangGroup::Markup, LangGroup::All]
        }
        "yaml" | "yml" | "json" | "jsonc" | "json5" | "toml" | "ini" | "properties" | "cfg"
        | "xcconfig" | "proto" | "prisma" => vec![LangGroup::Config, LangGroup::All],
        "md" | "mdx" | "rst" | "txt" => vec![LangGroup::Docs, LangGroup::All],
        _ => vec![LangGroup::All],
    }
}

/// Like `classify_file`, but falls back to the `#!` line for scripts without a known extension.
pub fn classify_source(rel_path: &str, content: &str) -> Vec<LangGroup> {
    let by_path = classify_file(rel_path);
    if by_path != [LangGroup::All] {
        return by_path;
    }
    match shebang_language(content) {
        Some(lang) => vec![lang, LangGroup::All],
        None => by_path,
    }
}

fn shebang_language(content: &str) -> Option<LangGroup> {
    let line = content.strip_prefix("#!")?.lines().next()?;
    let mut words = line.split_whitespace();
    let mut program = words.next()?.rsplit('/').next()?;
    if program == "env" {
        program = words.find(|w| !w.starts_with('-') && !w.contains('='))?;
        program = program.rsplit('/').next()?;
    }
    match program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "python" | "pypy" => Some(LangGroup::Python),
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "ash" | "pwsh" => Some(LangGroup::Shell),
        "node" | "nodejs" | "bun" => Some(LangGroup::Js),
        "deno" | "ts-node" | "tsx" => Some(LangGroup::Ts),
        "ruby" => Some(LangGroup::Ruby),
        "perl" => Some(LangGroup::Perl),
        "php" => Some(LangGroup::Php),
        "lua" | "luajit" => Some(LangGroup::Lua),
        "Rscript" => Some(LangGroup::R),
        "elixir" => Some(LangGroup::Elixir),
        "escript" => Some(LangGroup::Erlang),
        "julia" => Some(LangGroup::Julia),
        _ => None,
    }
}

/// Block comment delimiters as `(open, close, nested)`.
fn block_delims(primary_lang: LangGroup) -> &'static [(&'static str, &'static str, bool)] {
    match primary_lang {
        LangGroup::Markup => &[("<!--", "-->", false)],
        LangGroup::Vue | LangGroup::Svelte | LangGroup::Astro => {
            &[("<!--", "-->", false), ("/*", "*/", false)]
        }
        LangGroup::Haskell => &[("{-", "-}", true)],
        LangGroup::OCaml | LangGroup::FSharp => &[("(*", "*)", true)],
        LangGroup::Rust => &[("/*", "*/", true)],
        LangGroup::Lua => &[("--[[", "]]", false)],
        LangGroup::Julia => &[("#=", "=#", true)],
        LangGroup::Nim => &[("#[", "]#", true)],
        // PowerShell.
        LangGroup::Shell => &[("<#", "#>", false)],
        LangGroup::Python
        | LangGroup::Ruby
        | LangGroup::Perl
        | LangGroup::Elixir
        | LangGroup::R
        | LangGroup::GdScript
        | LangGroup::Iac
        | LangGroup::Config
        | LangGroup::I18n
        | LangGroup::Docs
        | LangGroup::Erlang
        | LangGroup::Clojure => &[],
        _ => &[("/*", "*/", false)],
    }
}

/// In these languages `#` only starts a comment at a word boundary (`$#`, `${x#y}`, `a#b` do not).
fn hash_starts_comment(bytes: &[u8], i: usize, lang: LangGroup) -> bool {
    !matches!(
        lang,
        LangGroup::Shell
            | LangGroup::Perl
            | LangGroup::Php
            | LangGroup::Config
            | LangGroup::Iac
            | LangGroup::I18n
    ) || i == 0
        || matches!(
            bytes[i - 1],
            b' ' | b'\t' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}'
        )
}

/// End offset of the JS regex literal starting at `bytes[i]`, or `None` if the slash divides.
fn js_regex_end(bytes: &[u8], i: usize) -> Option<usize> {
    let end = bytes[..i]
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |p| p + 1);
    let before = &bytes[..end];
    let starts_expression = match before.last() {
        None => true,
        Some(b'>') => before.ends_with(b"=>"),
        Some(c) if b"(,=:[!&|?{};+*%~^".contains(c) => true,
        _ => before.ends_with(b"return") || before.ends_with(b"typeof"),
    };
    if !starts_expression {
        return None;
    }
    let mut in_class = false;
    let mut j = i + 1;
    while let Some(&c) = bytes.get(j) {
        match c {
            b'\\' => j += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return Some(j + 1),
            _ => {}
        }
        j += 1;
    }
    None
}

fn has_triple_quotes(lang: LangGroup, quote: u8) -> bool {
    match quote {
        b'"' => matches!(
            lang,
            LangGroup::Python
                | LangGroup::Kotlin
                | LangGroup::Java
                | LangGroup::Swift
                | LangGroup::Scala
                | LangGroup::CSharp
                | LangGroup::Dart
                | LangGroup::Julia
                | LangGroup::Elixir
        ),
        b'\'' => matches!(lang, LangGroup::Python | LangGroup::Dart),
        _ => false,
    }
}

/// Apostrophes that do not open a string: primes, quoted forms, transposes and digit separators.
fn is_plain_apostrophe(bytes: &[u8], i: usize, lang: LangGroup) -> bool {
    if bytes[i] != b'\'' {
        return false;
    }
    match lang {
        LangGroup::Haskell
        | LangGroup::OCaml
        | LangGroup::FSharp
        | LangGroup::Clojure
        | LangGroup::Julia
        | LangGroup::Nim => bytes.get(i + 2) != Some(&b'\'') && bytes.get(i + 1) != Some(&b'\\'),
        LangGroup::Cpp => {
            i > 0
                && bytes[i - 1].is_ascii_digit()
                && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

/// Whether Ruby `=begin`/`=end` or Perl POD documentation is open after `line`.
fn pod_state(line: &str, lang: LangGroup, open: bool) -> bool {
    let Some(directive) = line.strip_prefix('=') else {
        return open;
    };
    match lang {
        LangGroup::Ruby if open => !directive.starts_with("end"),
        LangGroup::Ruby => directive.starts_with("begin"),
        _ => {
            !directive.starts_with("cut")
                && (open || directive.starts_with(|c: char| c.is_ascii_alphabetic()))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineCommentStyle {
    Hash,
    HashOrSlashSlash,
    SlashSlash,
    DashDash,
    Percent,
    Semicolon,
    None,
}

fn line_comment_style(primary_lang: LangGroup) -> LineCommentStyle {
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
        | LangGroup::I18n => LineCommentStyle::Hash,
        LangGroup::Sql | LangGroup::Lua | LangGroup::Haskell => LineCommentStyle::DashDash,
        LangGroup::Php => LineCommentStyle::HashOrSlashSlash,
        LangGroup::Erlang => LineCommentStyle::Percent,
        LangGroup::Clojure => LineCommentStyle::Semicolon,
        LangGroup::Docs | LangGroup::Markup | LangGroup::OCaml | LangGroup::All => {
            LineCommentStyle::None
        }
        _ => LineCommentStyle::SlashSlash,
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct MultiLineLexState {
    block_depth: usize,
    raw_hashes: Option<usize>,
    py_triple_quote: Option<u8>,
    py_triple_is_docstring: bool,
    tpl_brace_stack: usize,
    in_tpl: bool,
    /// Index into `block_delims` of the comment style that is currently open.
    block_idx: usize,
    /// Quote of a string that may legally span lines (Rust `"..."`, Go raw strings).
    open_quote: Option<u8>,
    /// The current string is a C# verbatim string.
    verbatim: bool,
}

impl MultiLineLexState {
    fn inside_multiline_literal(&self) -> bool {
        self.raw_hashes.is_some()
            || self.in_tpl
            || (self.py_triple_quote.is_some() && !self.py_triple_is_docstring)
    }
}

/// Checks for Rust raw string literal start at `bytes[idx]`, returning `(raw_hashes, opening_quote_end_idx)`.
pub(crate) fn match_rust_raw_string_start(bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    let mut i = idx;
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
        return None;
    }
    match bytes.get(i).copied() {
        Some(b'r') => i += 1,
        Some(b'b') | Some(b'c') if bytes.get(i + 1) == Some(&b'r') => i += 2,
        _ => return None,
    }
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) == Some(&b'"') {
        Some((hashes, i + 1))
    } else {
        None
    }
}

fn match_rust_raw_string_end(bytes: &[u8], idx: usize, hashes: usize) -> Option<usize> {
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    for k in 0..hashes {
        if bytes.get(idx + 1 + k) != Some(&b'#') {
            return None;
        }
    }
    Some(idx + 1 + hashes)
}

fn is_js_template_lang(lang: LangGroup) -> bool {
    matches!(
        lang,
        LangGroup::Js | LangGroup::Ts | LangGroup::Vue | LangGroup::Svelte | LangGroup::Astro
    )
}

fn starts_with_bytes(bytes: &[u8], idx: usize, needle: &[u8]) -> bool {
    bytes.get(idx..idx + needle.len()) == Some(needle)
}

/// Scans a single line updating multi-line lexer state (block comments, Rust raw strings,
/// Python triple-quoted docstrings, and JS template literals with `${}` nesting).
/// Optionally writes the code-only bytes (stripping comments cleanly) into `out`, and marks which
/// of those bytes are string-literal contents (delimiters excluded) in `literal_mask`.
fn lex_line(
    line: &str,
    primary_lang: LangGroup,
    state: &mut MultiLineLexState,
    tpl_depths: &mut Vec<usize>,
    mut out: Option<&mut Vec<u8>>,
    literal_mask: &mut Vec<bool>,
) -> bool {
    let delims = block_delims(primary_lang);
    let lc_style = line_comment_style(primary_lang);
    let is_rust = primary_lang == LangGroup::Rust;
    let is_js_tpl = is_js_template_lang(primary_lang);

    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = state.open_quote;
    let mut escaped = false;
    let mut emitted_code = false;
    let mut was_literal = quote.is_some() || state.inside_multiline_literal();
    let mut quote_opened_at = 0usize;

    while i < bytes.len() {
        // Classify the bytes emitted by the previous iteration: they are literal contents only if
        // we were inside a literal both before and after them (so delimiters stay unmasked).
        let is_literal = quote.is_some() || state.inside_multiline_literal();
        if let Some(ref buf) = out {
            literal_mask.resize(buf.len(), was_literal && is_literal);
        }
        was_literal = is_literal;

        // 1. Inside Python triple-quoted string / docstring.
        if let Some(tq) = state.py_triple_quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                if !state.py_triple_is_docstring {
                    if let Some(ref mut buf) = out {
                        buf.push(bytes[i]);
                        buf.push(bytes[i + 1]);
                    }
                    if !bytes[i].is_ascii_whitespace() {
                        emitted_code = true;
                    }
                }
                i += 2;
                continue;
            }
            if bytes.get(i..i + 3) == Some(&[tq, tq, tq]) {
                if !state.py_triple_is_docstring {
                    if let Some(ref mut buf) = out {
                        buf.extend_from_slice(&[tq, tq, tq]);
                    }
                    emitted_code = true;
                }
                state.py_triple_quote = None;
                state.py_triple_is_docstring = false;
                i += 3;
                continue;
            }
            if !state.py_triple_is_docstring {
                if let Some(ref mut buf) = out {
                    buf.push(bytes[i]);
                }
                if !bytes[i].is_ascii_whitespace() {
                    emitted_code = true;
                }
            }
            i += 1;
            continue;
        }

        // 2. Inside Rust raw string literal.
        if let Some(hashes) = state.raw_hashes {
            if let Some(end_idx) = match_rust_raw_string_end(bytes, i, hashes) {
                if let Some(ref mut buf) = out {
                    buf.extend_from_slice(&bytes[i..end_idx]);
                }
                emitted_code = true;
                state.raw_hashes = None;
                i = end_idx;
                continue;
            }
            if let Some(ref mut buf) = out {
                buf.push(bytes[i]);
            }
            if !bytes[i].is_ascii_whitespace() {
                emitted_code = true;
            }
            i += 1;
            continue;
        }

        // 3. Inside block comment.
        if state.block_depth > 0 {
            if let Some(&(open, close, nested)) = delims.get(state.block_idx) {
                if nested && starts_with_bytes(bytes, i, open.as_bytes()) {
                    state.block_depth += 1;
                    i += open.len();
                    continue;
                }
                if starts_with_bytes(bytes, i, close.as_bytes()) {
                    state.block_depth -= 1;
                    if let Some(ref mut buf) = out {
                        buf.push(b' ');
                    }
                    i += close.len();
                    continue;
                }
            }
            i += 1;
            continue;
        }

        // 4. Inside JS/TS template literal (outside `${...}`).
        if state.in_tpl {
            let b = bytes[i];
            if b == b'\\' && i + 1 < bytes.len() {
                if let Some(ref mut buf) = out {
                    buf.push(b);
                    buf.push(bytes[i + 1]);
                }
                emitted_code = true;
                i += 2;
                continue;
            }
            if b == b'`' {
                if let Some(ref mut buf) = out {
                    buf.push(b);
                }
                emitted_code = true;
                state.in_tpl = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                if let Some(ref mut buf) = out {
                    buf.extend_from_slice(b"${");
                }
                emitted_code = true;
                state.in_tpl = false;
                tpl_depths.push(1);
                state.tpl_brace_stack = tpl_depths.len();
                i += 2;
                continue;
            }
            if let Some(ref mut buf) = out {
                buf.push(b);
            }
            if !b.is_ascii_whitespace() {
                emitted_code = true;
            }
            i += 1;
            continue;
        }

        // 5. Inside normal single-line string literal.
        let b = bytes[i];
        if let Some(q) = quote {
            if let Some(ref mut buf) = out {
                buf.push(b);
            }
            if !b.is_ascii_whitespace() {
                emitted_code = true;
            }
            if escaped {
                escaped = false;
            } else if b == b'\\' && q != b'`' && !state.verbatim {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }

        // 6. JS template literal brace tracking inside `${...}`.
        if is_js_tpl {
            if let Some(top) = tpl_depths.last_mut() {
                if b == b'{' {
                    *top += 1;
                } else if b == b'}' {
                    *top -= 1;
                    if *top == 0 {
                        tpl_depths.pop();
                        state.tpl_brace_stack = tpl_depths.len();
                        state.in_tpl = true;
                        if let Some(ref mut buf) = out {
                            buf.push(b);
                        }
                        emitted_code = true;
                        i += 1;
                        continue;
                    }
                }
            }
        }

        // 7. Block comment opening outside strings.
        if let Some(idx) = delims
            .iter()
            .position(|d| starts_with_bytes(bytes, i, d.0.as_bytes()))
        {
            state.block_depth = 1;
            state.block_idx = idx;
            i += delims[idx].0.len();
            continue;
        }

        // 8. Single-line comment opening outside strings.
        let is_lc = match lc_style {
            LineCommentStyle::Hash => b == b'#' && hash_starts_comment(bytes, i, primary_lang),
            LineCommentStyle::HashOrSlashSlash => {
                (b == b'#'
                    && bytes.get(i + 1) != Some(&b'[')
                    && hash_starts_comment(bytes, i, primary_lang))
                    || (b == b'/'
                        && bytes.get(i + 1) == Some(&b'/')
                        && !(i > 0 && bytes[i - 1] == b':'))
            }
            LineCommentStyle::Percent => b == b'%',
            LineCommentStyle::Semicolon => b == b';',
            LineCommentStyle::DashDash => b == b'-' && bytes.get(i + 1) == Some(&b'-'),
            LineCommentStyle::SlashSlash => {
                b == b'/' && bytes.get(i + 1) == Some(&b'/') && !(i > 0 && bytes[i - 1] == b':')
            }
            LineCommentStyle::None => false,
        };
        if is_lc {
            break;
        }

        // JS regex literals may hold quotes and backticks that do not open strings.
        if is_js_tpl && b == b'/' {
            if let Some(end) = js_regex_end(bytes, i) {
                if let Some(ref mut buf) = out {
                    let start = buf.len();
                    buf.extend_from_slice(&bytes[i..end]);
                    literal_mask.resize(start + 1, false);
                    literal_mask.resize(buf.len(), true);
                }
                emitted_code = true;
                i = end;
                continue;
            }
        }

        // C# verbatim strings: no backslash escapes, `""` is a quote, and they may span lines.
        let verbatim = primary_lang == LangGroup::CSharp
            && b == b'"'
            && ((i > 0 && bytes[i - 1] == b'@')
                || (i > 1 && bytes[i - 1] == b'$' && bytes[i - 2] == b'@'));

        // 9. Triple-quoted strings (treat standalone non-f-string Python blocks as docstrings).
        if !verbatim
            && has_triple_quotes(primary_lang, b)
            && bytes.get(i..i + 3) == Some(&[b, b, b])
        {
            let before = line[..i].trim();
            let prefix_lower = before
                .as_bytes()
                .last()
                .copied()
                .map(|c| c.to_ascii_lowercase());
            let is_fstring = prefix_lower == Some(b'f')
                && (before.len() == 1
                    || before
                        .as_bytes()
                        .get(before.len().saturating_sub(2))
                        .is_some_and(|c| !c.is_ascii_alphanumeric() && *c != b'_'));
            let is_standalone = !is_fstring
                && (before.is_empty()
                    || matches!(prefix_lower, Some(b'r') | Some(b'u') | Some(b'b'))
                        && before
                            .trim_end_matches(|c: char| {
                                matches!(c, 'r' | 'R' | 'u' | 'U' | 'b' | 'B')
                            })
                            .is_empty());
            state.py_triple_quote = Some(b);
            let is_docstring = match primary_lang {
                LangGroup::Python => is_standalone,
                LangGroup::Elixir => before.starts_with('@') && before.contains("doc"),
                _ => false,
            };
            state.py_triple_is_docstring = is_docstring;
            if !is_docstring {
                if let Some(ref mut buf) = out {
                    buf.extend_from_slice(&[b, b, b]);
                }
                emitted_code = true;
            }
            i += 3;
            continue;
        }

        // 10. Rust raw strings and char literals (avoid confusing lifetimes like `'a`).
        if is_rust {
            if let Some((hashes, start_after_quote)) = match_rust_raw_string_start(bytes, i) {
                if let Some(ref mut buf) = out {
                    buf.extend_from_slice(&bytes[i..start_after_quote]);
                }
                emitted_code = true;
                state.raw_hashes = Some(hashes);
                i = start_after_quote;
                continue;
            }
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\\') {
                    let end = if bytes.get(i + 2) == Some(&b'u') && bytes.get(i + 3) == Some(&b'{')
                    {
                        bytes[i + 4..]
                            .iter()
                            .position(|&c| c == b'}')
                            .map(|p| i + 4 + p + 2)
                    } else if bytes.get(i + 3) == Some(&b'\'') {
                        Some(i + 4)
                    } else if bytes.get(i + 2) == Some(&b'x') && bytes.get(i + 5) == Some(&b'\'') {
                        Some(i + 6)
                    } else {
                        None
                    };
                    if let Some(end_idx) = end.filter(|&e| e <= bytes.len()) {
                        if let Some(ref mut buf) = out {
                            buf.extend_from_slice(&bytes[i..end_idx]);
                        }
                        emitted_code = true;
                        i = end_idx;
                        continue;
                    }
                } else if bytes.get(i + 2) == Some(&b'\'') {
                    if let Some(ref mut buf) = out {
                        buf.extend_from_slice(&bytes[i..i + 3]);
                    }
                    emitted_code = true;
                    i += 3;
                    continue;
                }
                if let Some(ref mut buf) = out {
                    buf.push(b);
                }
                emitted_code = true;
                i += 1;
                continue;
            }
        }

        // 11. JS/TS template literal start.
        if is_js_tpl && b == b'`' {
            state.in_tpl = true;
            if let Some(ref mut buf) = out {
                buf.push(b);
            }
            emitted_code = true;
            i += 1;
            continue;
        }

        // 12. Regular quote string start.
        if matches!(b, b'\'' | b'"' | b'`') && !is_plain_apostrophe(bytes, i, primary_lang) {
            quote = Some(b);
            state.verbatim = verbatim;
            if let Some(ref mut buf) = out {
                quote_opened_at = buf.len();
                buf.push(b);
            }
            emitted_code = true;
            i += 1;
            continue;
        }

        if let Some(ref mut buf) = out {
            buf.push(b);
        }
        if !b.is_ascii_whitespace() {
            emitted_code = true;
        }
        i += 1;
    }

    let is_literal = quote.is_some() || state.inside_multiline_literal();
    if let Some(ref buf) = out {
        literal_mask.resize(buf.len(), was_literal && is_literal);
    }
    state.open_quote = quote.filter(|&q| {
        ((is_rust || state.verbatim) && q == b'"') || (primary_lang == LangGroup::Go && q == b'`')
    });
    if quote.is_some() && state.open_quote.is_none() {
        // An unterminated quote is usually not a string at all (e.g. a JS regex such as /["']/),
        // so treat the rest of the line as code rather than hiding real findings.
        for m in literal_mask.iter_mut().skip(quote_opened_at) {
            *m = false;
        }
    }

    !emitted_code
}

/// One source line with comments removed.
pub(crate) struct LexedLine<'a> {
    pub code: Cow<'a, str>,
    /// Sorted, non-overlapping byte ranges of `code` that are string-literal contents.
    literals: Vec<(usize, usize)>,
}

impl LexedLine<'_> {
    /// The code with string-literal contents blanked out, so only structural characters remain.
    pub fn without_literals(&self) -> Cow<'_, str> {
        if self.literals.is_empty() {
            return Cow::Borrowed(&self.code);
        }
        let mut bytes = self.code.as_bytes().to_vec();
        for &(start, end) in &self.literals {
            if let Some(range) = bytes.get_mut(start..end) {
                range.fill(b' ');
            }
        }
        Cow::Owned(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn is_literal_at(&self, offset: usize) -> bool {
        self.literals
            .iter()
            .any(|&(start, end)| (start..end).contains(&offset))
    }
}

fn mask_to_ranges(mask: &[bool]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, _) in mask.iter().enumerate().filter(|(_, &m)| m) {
        match ranges.last_mut() {
            Some(last) if last.1 == idx => last.1 = idx + 1,
            _ => ranges.push((idx, idx + 1)),
        }
    }
    ranges
}

/// Computes per-line comment flags and stripped code-only views in one state-aware pass.
pub(crate) fn compute_comment_flags_and_code<'a>(
    lines: &[&'a str],
    primary_lang: LangGroup,
) -> (Vec<bool>, Vec<LexedLine<'a>>) {
    let mut flags = Vec::with_capacity(lines.len());
    let mut stripped = Vec::with_capacity(lines.len());
    let mut state = MultiLineLexState::default();
    let mut tpl_depths = Vec::new();
    let mut in_pod = false;
    let mut buf = Vec::new();
    let mut mask = Vec::new();
    let blank = || LexedLine {
        code: Cow::Borrowed(""),
        literals: Vec::new(),
    };

    for (line_idx, &line) in lines.iter().enumerate() {
        if matches!(primary_lang, LangGroup::Ruby | LangGroup::Perl) {
            if matches!(line.trim_end(), "__END__" | "__DATA__") {
                // Everything after the marker is data or documentation.
                flags.resize(lines.len(), true);
                stripped.extend((line_idx..lines.len()).map(|_| blank()));
                break;
            }
            let was_in_pod = in_pod;
            in_pod = pod_state(line, primary_lang, in_pod);
            if was_in_pod || in_pod {
                flags.push(true);
                stripped.push(blank());
                continue;
            }
        }
        let trimmed = line.trim();
        let was_in_docstring = state.py_triple_quote.is_some() && state.py_triple_is_docstring;
        let was_in_block = state.block_depth > 0;
        let was_in_raw = state.raw_hashes.is_some();
        let was_in_tpl = state.in_tpl;

        if trimmed.is_empty() && !was_in_raw && !was_in_tpl {
            flags.push(true);
            stripped.push(blank());
            continue;
        }

        buf.clear();
        mask.clear();
        let no_code = lex_line(
            line,
            primary_lang,
            &mut state,
            &mut tpl_depths,
            Some(&mut buf),
            &mut mask,
        );
        let pure_comment = if primary_lang == LangGroup::Docs {
            false
        } else {
            no_code || (was_in_block && no_code) || (was_in_docstring && no_code)
        };
        flags.push(pure_comment);

        if pure_comment {
            stripped.push(blank());
            continue;
        }
        let code = if buf.as_slice() == line.as_bytes() {
            Cow::Borrowed(line)
        } else {
            Cow::Owned(String::from_utf8_lossy(&buf).into_owned())
        };
        stripped.push(LexedLine {
            code,
            literals: mask_to_ranges(&mask),
        });
    }

    (flags, stripped)
}

/// Computes per-line comment flags including multi-line block comments (`/* ... */`, `<!-- ... -->`, `{- ... -}`),
/// Rust nested comments/raw strings, Python docstrings, and JS template `${}` nesting.
pub fn compute_comment_flags(lines: &[&str], primary_lang: LangGroup) -> Vec<bool> {
    compute_comment_flags_and_code(lines, primary_lang).0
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
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with("* ")
                || trimmed == "*"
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

/// Strips a trailing single-line or trailing block comment outside string literals for CodeOnly matching.
/// Handles Rust raw strings (`r#"..."#`), char literals, and JS/TS template literal `${}` nesting.
pub fn strip_trailing_comment(line: &str, primary_lang: LangGroup) -> &str {
    let lc_style = line_comment_style(primary_lang);
    let block_delim = block_delims(primary_lang).first().copied();
    if matches!(lc_style, LineCommentStyle::None) && block_delim.is_none() {
        return line;
    }

    let is_rust = primary_lang == LangGroup::Rust;
    let is_js_tpl = is_js_template_lang(primary_lang);
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut raw_hashes: Option<usize> = None;
    let mut in_tpl = false;
    let mut tpl_depths: Vec<usize> = Vec::new();

    while i < bytes.len() {
        if let Some(hashes) = raw_hashes {
            if let Some(end_idx) = match_rust_raw_string_end(bytes, i, hashes) {
                raw_hashes = None;
                i = end_idx;
                continue;
            }
            i += 1;
            continue;
        }
        if in_tpl {
            let b = bytes[i];
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'`' {
                in_tpl = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                in_tpl = false;
                tpl_depths.push(1);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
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
        if is_js_tpl {
            if let Some(top) = tpl_depths.last_mut() {
                if b == b'{' {
                    *top += 1;
                } else if b == b'}' {
                    *top -= 1;
                    if *top == 0 {
                        tpl_depths.pop();
                        in_tpl = true;
                        i += 1;
                        continue;
                    }
                }
            }
        }
        if is_rust {
            if let Some((hashes, start_after)) = match_rust_raw_string_start(bytes, i) {
                raw_hashes = Some(hashes);
                i = start_after;
                continue;
            }
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') {
                    i += 4;
                    continue;
                }
                if bytes.get(i + 2) == Some(&b'\'') {
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
        }
        if is_js_tpl && b == b'`' {
            in_tpl = true;
            i += 1;
            continue;
        }
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if let Some((open, close, _)) = block_delim {
            if starts_with_bytes(bytes, i, open.as_bytes()) {
                // Return prefix only if block comment runs to EOL (no trailing code after close).
                if let Some(rel_close) = line[i + open.len()..].find(close) {
                    let after = &line[i + open.len() + rel_close + close.len()..];
                    if after.trim().is_empty() {
                        return &line[..i];
                    }
                    i += open.len() + rel_close + close.len();
                    continue;
                }
                return &line[..i];
            }
        }
        match lc_style {
            LineCommentStyle::Hash if b == b'#' => return &line[..i],
            LineCommentStyle::Percent if b == b'%' => return &line[..i],
            LineCommentStyle::Semicolon if b == b';' => return &line[..i],
            LineCommentStyle::DashDash if b == b'-' && bytes.get(i + 1) == Some(&b'-') => {
                return &line[..i]
            }
            LineCommentStyle::SlashSlash if b == b'/' && bytes.get(i + 1) == Some(&b'/') => {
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

#[derive(Debug, Clone)]
struct IgnorePattern {
    raw: String,
    anchored: bool,
    dir_only: bool,
    has_slash: bool,
    has_glob: bool,
}

impl IgnorePattern {
    fn parse(input: &str) -> Option<Self> {
        let stripped_bom = input.strip_prefix('\u{FEFF}').unwrap_or(input);
        let mut s = stripped_bom.trim().replace('\\', "/");
        if s.is_empty() || s.starts_with('#') {
            return None;
        }
        let anchored = s.starts_with('/');
        if anchored {
            s = s.trim_start_matches('/').to_string();
        }
        let dir_only = s.ends_with('/');
        if dir_only {
            s = s.trim_end_matches('/').to_string();
        }
        if s.is_empty() {
            return None;
        }
        let has_slash = s.contains('/');
        let has_glob = s.contains('*') || s.contains('?');
        Some(Self {
            raw: s,
            anchored,
            dir_only,
            has_slash,
            has_glob,
        })
    }

    fn matches(&self, normalized_path: &str, is_dir: bool) -> bool {
        let path = normalized_path.trim_matches('/');
        if path.is_empty() {
            return false;
        }

        if self.has_slash || self.anchored {
            if self.dir_only {
                return matches_dir_path(path, &self.raw, self.has_glob, is_dir);
            }
            if !self.has_glob {
                return path == self.raw || path.starts_with(&format!("{}/", self.raw));
            }
            if glob_match_path(&self.raw, path) {
                return true;
            }
            // Allow prefix match when pattern matches an ancestor directory (e.g. "**/generated").
            for (idx, b) in path.bytes().enumerate() {
                if b == b'/' && glob_match_path(&self.raw, &path[..idx]) {
                    return true;
                }
            }
            return false;
        }

        // Unanchored single-segment pattern: match against exact path segments (never bare substrings!).
        let mut segments = path.split('/').peekable();
        while let Some(seg) = segments.next() {
            let is_last = segments.peek().is_none();
            if self.dir_only && is_last && !is_dir {
                break;
            }
            let matched = if self.has_glob {
                glob_match_segment(&self.raw, seg)
            } else {
                seg == self.raw
            };
            if matched {
                return true;
            }
        }
        false
    }
}

fn matches_dir_path(path: &str, pat: &str, has_glob: bool, is_dir: bool) -> bool {
    let candidates: Vec<&str> = if is_dir {
        let mut v = Vec::new();
        for (idx, b) in path.bytes().enumerate() {
            if b == b'/' {
                v.push(&path[..idx]);
            }
        }
        v.push(path);
        v
    } else {
        let mut v = Vec::new();
        for (idx, b) in path.bytes().enumerate() {
            if b == b'/' {
                v.push(&path[..idx]);
            }
        }
        v
    };

    for cand in candidates {
        if has_glob {
            if glob_match_path(pat, cand) {
                return true;
            }
        } else if cand == pat {
            return true;
        }
    }
    false
}

/// Linear-time wildcard matcher for a single path segment (`*` and `?` never match `/`).
fn glob_match_segment(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Segment-aware glob matcher supporting `*`, `?`, and `**` across `/`.
fn glob_match_path(pat: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
    let t_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t_segs.len() {
        if pi < p_segs.len() && p_segs[pi] == "**" {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p_segs.len() && glob_match_segment(p_segs[pi], t_segs[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p_segs.len() && p_segs[pi] == "**" {
        pi += 1;
    }
    pi == p_segs.len()
}

pub(crate) fn parse_ignore_content(content: &str) -> Vec<String> {
    let stripped = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    stripped
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn load_ignore_file(root: &Path) -> Vec<String> {
    let ignore_path = root.join(".anvareaignore");
    let Ok(content) = fs::read_to_string(ignore_path) else {
        return Vec::new();
    };
    parse_ignore_content(&content)
}

fn compile_excludes(excludes: &[String]) -> Vec<IgnorePattern> {
    excludes
        .iter()
        .filter_map(|e| IgnorePattern::parse(e))
        .collect()
}

fn is_excluded_compiled(rel_path: &str, excludes: &[IgnorePattern], is_dir: bool) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let normalized = normalize_rel_path(rel_path);
    excludes.iter().any(|p| p.matches(&normalized, is_dir))
}

fn has_skipped_dir(rel_path: &str, is_dir: bool) -> bool {
    let normalized = normalize_rel_path(rel_path);
    let mut segs = normalized.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(seg) = segs.next() {
        let is_last = segs.peek().is_none();
        if is_last && !is_dir {
            break;
        }
        if SKIP_DIRS.contains(&seg) {
            return true;
        }
    }
    false
}

fn should_keep_path(rel_path: &str, excludes: &[IgnorePattern]) -> bool {
    if rel_path.is_empty() {
        return false;
    }
    let normalized = normalize_rel_path(rel_path);
    if has_skipped_dir(&normalized, false) {
        return false;
    }
    if is_excluded_compiled(&normalized, excludes, false) {
        return false;
    }
    let base = normalized.rsplit('/').next().unwrap_or(normalized.as_str());
    if SKIP_FILES.contains(&base) || base.ends_with(".min.js") || base.ends_with(".min.css") {
        return false;
    }
    if let Some((stem, ext)) = base.rsplit_once('.') {
        if !stem.is_empty() {
            let lower_ext = ext.to_ascii_lowercase();
            if SKIP_EXTENSIONS.contains(&lower_ext.as_str()) {
                return false;
            }
        }
    }
    true
}

/// Parses NUL-delimited output from `git ls-files -z`, normalizing path separators.
pub(crate) fn parse_git_ls_files_z(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| normalize_rel_path(&String::from_utf8_lossy(entry)))
        .collect()
}

pub fn discover_files(root: &Path, prefer_git: bool, extra_excludes: &[String]) -> Vec<String> {
    let mut raw_excludes = load_ignore_file(root);
    raw_excludes.extend(extra_excludes.iter().cloned());
    let excludes = compile_excludes(&raw_excludes);

    if prefer_git && root.join(".git").exists() {
        if let Ok(output) = Command::new("git")
            // Include untracked (but not ignored) files: brand-new files are where secrets leak.
            .args([
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ])
            .current_dir(root)
            .output()
        {
            if output.status.success() {
                let mut files: Vec<String> = parse_git_ls_files_z(&output.stdout)
                    .into_iter()
                    .filter(|p| should_keep_path(p, &excludes))
                    .collect();
                files.sort();
                files.dedup();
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
                let rel_str = normalize_rel_path(&rel.to_string_lossy());
                if is_excluded_compiled(&rel_str, &excludes, true) {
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
            let rel_str = normalize_rel_path(&rel.to_string_lossy());
            if should_keep_path(&rel_str, &excludes) {
                files.push(rel_str);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn language_specific_comments_and_strings_are_recognized() {
        let code = |lang: LangGroup, src: &str| -> Vec<String> {
            let lines: Vec<&str> = src.lines().collect();
            compute_comment_flags_and_code(&lines, lang)
                .1
                .iter()
                .map(|l| l.without_literals().trim().to_string())
                .collect()
        };
        assert_eq!(code(LangGroup::Shell, "[ $# -gt 1 ] # c"), ["[ $# -gt 1 ]"]);
        assert_eq!(code(LangGroup::Shell, "a=${b#x}; f"), ["a=${b#x}; f"]);
        assert_eq!(
            code(LangGroup::Php, "f(); # c\n#[Attr]"),
            ["f();", "#[Attr]"]
        );
        assert_eq!(
            code(LangGroup::Php, "see http://x.test/a"),
            ["see http://x.test/a"]
        );
        assert_eq!(code(LangGroup::Lua, "--[[ a\nb ]] f()"), ["", "f()"]);
        assert_eq!(
            code(LangGroup::Ruby, "=begin\nx\n=end\nf"),
            ["", "", "", "f"]
        );
        assert_eq!(
            code(LangGroup::Perl, "=pod\nx\n=cut\nf;\n__END__\ny"),
            ["", "", "", "f;", "", ""]
        );
        assert_eq!(code(LangGroup::Vue, "<!-- a -->b /* c */"), ["b"]);
        assert_eq!(code(LangGroup::Go, "x := `a\nb`; f()")[1], "`; f()");
        assert_eq!(code(LangGroup::Js, "x.replace(/[`/]/g, y);\nf()")[1], "f()");
        assert_eq!(
            code(LangGroup::Js, "a = b / c; d = 'e' / f"),
            ["a = b / c; d = ' ' / f"]
        );
        assert_eq!(
            code(LangGroup::CSharp, "a(@\"\"\"x\"\" \\\");\nf();")[1],
            "f();"
        );
        assert_eq!(code(LangGroup::Haskell, "f' x -- c"), ["f' x"]);
        assert_eq!(
            code(LangGroup::Cpp, "int x = 1'000; // c"),
            ["int x = 1'000;"]
        );
    }

    #[test]
    fn scripts_without_an_extension_use_the_shebang() {
        let lang = |src: &str| classify_source("bin/tool", src)[0];
        assert_eq!(lang("#!/usr/bin/env python3\n"), LangGroup::Python);
        assert_eq!(lang("#!/usr/bin/env -S node --x\n"), LangGroup::Js);
        assert_eq!(lang("#!/bin/bash -e\n"), LangGroup::Shell);
        assert_eq!(lang("plain text\n"), LangGroup::All);
        assert_eq!(classify_source("a.rb", "#!/bin/sh\n")[0], LangGroup::Ruby);
    }
}
