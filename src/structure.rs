//! Lightweight block structure for line-oriented rules: which lines run inside a loop or an async
//! function, and how a statement continues on the following lines.

use crate::lang::LexedLine;
use crate::model::LangGroup;

/// Per-line execution context. A nested function or closure starts a fresh context, because its
/// body does not run as part of the enclosing loop or async function.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LineContext {
    pub in_loop: bool,
    pub in_async: bool,
}

pub(crate) fn line_contexts(lines: &[LexedLine<'_>], lang: LangGroup) -> Vec<LineContext> {
    if lang == LangGroup::Python {
        python_contexts(lines)
    } else {
        brace_contexts(lines, lang)
    }
}

fn has_word(text: &str, word: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == word)
}

fn brace_contexts(lines: &[LexedLine<'_>], lang: LangGroup) -> Vec<LineContext> {
    /// Longest block header kept; anything longer is not a header we can classify.
    const MAX_HEADER: usize = 2000;

    let mut out = Vec::with_capacity(lines.len());
    let mut stack: Vec<(LineContext, i32)> = Vec::new();
    let mut current = LineContext::default();
    let mut header = String::new();
    let mut parens = 0i32;

    for line in lines {
        let code = line.without_literals();
        let mut recorded = false;
        for c in code.chars() {
            if !recorded && !c.is_whitespace() && !matches!(c, '}' | ')') {
                out.push(current);
                recorded = true;
            }
            match c {
                '{' => {
                    stack.push((current, parens));
                    current = block_context(&header, current, lang);
                    header.clear();
                    parens = 0;
                }
                '}' => {
                    (current, parens) = stack.pop().unwrap_or_default();
                    header.clear();
                }
                // Go writes `for a; b; c {` without parentheses.
                ';' if parens <= 0 && !header.trim_start().starts_with("for ") => {
                    header.clear();
                    parens = 0;
                }
                _ => {
                    match c {
                        '(' => parens += 1,
                        ')' => parens -= 1,
                        _ => {}
                    }
                    if header.len() < MAX_HEADER {
                        header.push(c);
                    }
                }
            }
        }
        if !recorded {
            out.push(current);
        }
        header.push(' ');
    }
    out
}

/// Context inside the block opened after `header`.
fn block_context(header: &str, outer: LineContext, lang: LangGroup) -> LineContext {
    const CONTROL: &[&str] = &[
        "if",
        "else",
        "switch",
        "catch",
        "for",
        "foreach",
        "while",
        "synchronized",
        "using",
        "lock",
        "with",
        "match",
        "select",
        "do",
        "try",
        "guard",
        "when",
        "unsafe",
        "loop",
    ];
    let header = header.trim();
    let is_rust = lang == LangGroup::Rust;
    let is_async = has_word(header, "async");

    let closure = header.ends_with('|')
        || header.ends_with("->")
        || (header.ends_with("=>") && !is_rust)
        || (is_rust && (header.ends_with("async") || header.ends_with("async move")));
    let named = ["fn", "func", "function", "fun"]
        .iter()
        .any(|w| has_word(header, w));
    let first_word = header
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .find(|w| !w.is_empty())
        .unwrap_or_default();
    let method = header.ends_with(')')
        && !matches!(lang, LangGroup::Rust | LangGroup::Go | LangGroup::Swift)
        && !CONTROL.contains(&first_word);
    if closure || named || method {
        return LineContext {
            in_loop: false,
            in_async: is_async,
        };
    }

    let is_loop = !has_word(header, "impl")
        && (["for", "foreach", "while"]
            .iter()
            .any(|w| has_word(header, w))
            || (is_rust && has_word(header, "loop")));
    LineContext {
        in_loop: outer.in_loop || is_loop,
        in_async: outer.in_async,
    }
}

fn python_contexts(lines: &[LexedLine<'_>]) -> Vec<LineContext> {
    let mut out = Vec::with_capacity(lines.len());
    // (indent of the header line, context of its body)
    let mut stack: Vec<(usize, LineContext)> = Vec::new();
    let mut parens = 0i32;
    for line in lines {
        let code = line.without_literals();
        let trimmed = code.trim_start();
        if trimmed.is_empty() || parens > 0 {
            out.push(stack.last().map(|s| s.1).unwrap_or_default());
        } else {
            let indent = code.len() - trimmed.len();
            while stack.last().is_some_and(|s| s.0 >= indent) {
                stack.pop();
            }
            let current = stack.last().map(|s| s.1).unwrap_or_default();
            out.push(current);
            let body = if trimmed.starts_with("async def ") {
                Some(LineContext {
                    in_loop: false,
                    in_async: true,
                })
            } else if trimmed.starts_with("def ") || trimmed.starts_with("class ") {
                Some(LineContext::default())
            } else if ["for ", "while ", "async for "]
                .iter()
                .any(|k| trimmed.starts_with(k))
            {
                Some(LineContext {
                    in_loop: true,
                    ..current
                })
            } else {
                None
            };
            if let Some(body) = body {
                stack.push((indent, body));
            }
        }
        for c in code.chars() {
            match c {
                '(' | '[' | '{' => parens += 1,
                ')' | ']' | '}' => parens = (parens - 1).max(0),
                _ => {}
            }
        }
    }
    out
}

/// How a rule's construct may continue past its first line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Join {
    /// Until the braces opened on the first line close, over at most this many code lines.
    Braces(usize),
    /// Until the parentheses opened on the first line close.
    Parens(usize),
    /// The first statement of a Python block.
    PythonBody,
    /// The next code line.
    NextLine,
    /// Until a semicolon.
    Statement(usize),
}

/// The construct starting at `start` joined onto one line, or `None` if it does not continue.
pub(crate) fn join_lines(lines: &[LexedLine<'_>], start: usize, join: Join) -> Option<String> {
    let first = lines[start].code.trim_end();
    let first_bare = lines[start].without_literals();
    let (max_lines, mut depth) = match join {
        Join::Braces(n) => (n, nesting(&first_bare, 0, '{', '}')),
        Join::Parens(n) => (n, nesting(&first_bare, 0, '(', ')')),
        Join::PythonBody => (1, i32::from(first_bare.trim_end().ends_with(':'))),
        Join::NextLine => (1, 1),
        Join::Statement(n) => (n, i32::from(!first_bare.contains(';'))),
    };
    if depth == 0 {
        return None;
    }
    let mut joined = first.to_string();
    for line in lines[start + 1..]
        .iter()
        .filter(|l| !l.code.trim().is_empty())
        .take(max_lines)
    {
        if join == Join::PythonBody && indent(&line.code) <= indent(first) {
            return None;
        }
        joined.push(' ');
        joined.push_str(line.code.trim());
        let bare = line.without_literals();
        depth = match join {
            Join::Braces(_) => nesting(&bare, depth, '{', '}'),
            Join::Parens(_) => nesting(&bare, depth, '(', ')'),
            Join::Statement(_) => i32::from(!bare.contains(';')),
            Join::PythonBody | Join::NextLine => 0,
        };
        if depth == 0 {
            break;
        }
    }
    (joined.len() > first.len()).then_some(joined)
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Nesting depth after `text`. Never negative, so the leading brace of `} catch {` is ignored.
fn nesting(text: &str, start: i32, open: char, close: char) -> i32 {
    text.chars().fold(start, |depth, c| {
        if c == open {
            depth + 1
        } else if c == close {
            (depth - 1).max(0)
        } else {
            depth
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::compute_comment_flags_and_code;

    fn contexts(code: &str, lang: LangGroup) -> Vec<LineContext> {
        let lines: Vec<&str> = code.lines().collect();
        line_contexts(&compute_comment_flags_and_code(&lines, lang).1, lang)
    }

    #[test]
    fn loops_and_async_functions_are_tracked_and_reset_by_closures() {
        let rust = "async fn a() {\n  for x in y {\n    one();\n    run(|| {\n      two();\n    });\n  }\n  three();\n}\nimpl A for B {\n  four();\n}";
        let c = contexts(rust, LangGroup::Rust);
        assert!(c[2].in_loop && c[2].in_async);
        assert!(!c[4].in_loop && !c[4].in_async);
        assert!(!c[7].in_loop && c[7].in_async);
        assert!(!c[10].in_loop);

        let go =
            "for i := 0; i < n; i++ {\n  s := \"}\"\n  one()\n  go func() {\n    two()\n  }()\n}";
        let c = contexts(go, LangGroup::Go);
        assert!(c[2].in_loop && !c[4].in_loop);

        let py = "async def a():\n    for x in y:\n        one()\n    two()\ndef b():\n    three()";
        let c = contexts(py, LangGroup::Python);
        assert!(c[2].in_loop && c[2].in_async);
        assert!(!c[3].in_loop && c[3].in_async);
        assert!(!c[5].in_async);
    }

    #[test]
    fn joins_blocks_across_lines_and_comments() {
        let join = |code: &str, lang, mode| {
            let lines: Vec<&str> = code.lines().collect();
            join_lines(&compute_comment_flags_and_code(&lines, lang).1, 0, mode)
        };
        assert_eq!(
            join(
                "} catch (e) {\n  // ignored\n}\nmore();",
                LangGroup::Js,
                Join::Braces(3)
            )
            .as_deref(),
            Some("} catch (e) { }")
        );
        assert_eq!(join("f({});\ng();", LangGroup::Js, Join::Braces(3)), None);
        assert_eq!(
            join(
                "except E:\n    pass\nx()",
                LangGroup::Python,
                Join::PythonBody
            )
            .as_deref(),
            Some("except E: pass")
        );
    }
}
