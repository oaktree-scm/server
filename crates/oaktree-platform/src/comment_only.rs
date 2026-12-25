use oaktree_core::RepoPath;

struct Style {
    line_comment: &'static str,
    quotes: &'static [u8],
    multi_line_strings: &'static [&'static str],
    directives: &'static [&'static str],
}

const SLASHES: &[&str] = &["c", "cc", "cpp", "cs", "go", "h", "hpp", "java", "kt", "rs", "swift"];
const HASHES: &[&str] = &["py", "rb", "toml"];

fn style_of(path: &RepoPath) -> Option<Style> {
    let (_, extension) = path.file_name().rsplit_once('.')?;
    if SLASHES.contains(&extension) {
        return Some(Style {
            line_comment: "//",
            quotes: b"\"",
            multi_line_strings: &[
                "\"\"\"", "`", "r#", "R\"", "@\"", "/*", "*/", "??/", "\\u", "\"C\"",
            ],
            directives: &["//go:", "// +build", "//+build", "//line", "//nolint", "//export"],
        });
    }
    HASHES.contains(&extension).then_some(Style {
        line_comment: "#",
        quotes: b"\"'",
        multi_line_strings: &["\"\"\"", "'''", "<<", "=begin", "%q", "%Q"],
        directives: &["#!", "# -*-", "# type:", "# noqa", "# frozen_string_literal", "coding"],
    })
}

fn may_hide_a_line(text: &str) -> bool {
    let breaks = ['\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'];
    text.lines().any(|line| line.contains(breaks) || line.trim_end().ends_with('\\'))
}

fn logic_lines<'a>(style: &Style, text: &'a str) -> Option<Vec<&'a str>> {
    if may_hide_a_line(text) || style.multi_line_strings.iter().any(|mark| text.contains(mark)) {
        return None;
    }
    let mut kept = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with(style.line_comment) {
            if style.directives.iter().any(|mark| trimmed.contains(mark)) {
                kept.push(line);
            }
            continue;
        }
        let balanced = style.quotes.iter().all(|quote| {
            let mut escaped = false;
            let count = line
                .bytes()
                .filter(|byte| {
                    let counts = !escaped && byte == quote;
                    escaped = !escaped && *byte == b'\\';
                    counts
                })
                .count();
            count % 2 == 0
        });
        if !balanced {
            return None;
        }
        kept.push(line);
    }
    Some(kept)
}

pub fn only_comments_changed(path: &RepoPath, old: &[u8], new: &[u8]) -> bool {
    let (Some(style), Ok(old), Ok(new)) = (
        style_of(path),
        std::str::from_utf8(old),
        std::str::from_utf8(new),
    ) else {
        return false;
    };
    match (logic_lines(&style, old), logic_lines(&style, new)) {
        (Some(old), Some(new)) => old == new,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::only_comments_changed;
    use oaktree_core::RepoPath;

    fn check(path: &str, old: &str, new: &str) -> bool {
        RepoPath::new(path)
            .is_ok_and(|path| only_comments_changed(&path, old.as_bytes(), new.as_bytes()))
    }

    #[test]
    fn only_whole_comment_lines_are_ignored() {
        assert!(check("a.rs", "// one\nlet a = 1;\n", "// two\n\nlet a = 1;\n"));
        assert!(check("a.py", "a = 1\n", "# why\na = 1\n"));
        assert!(!check("a.rs", "let a = 1;\n", "let a = 2;\n"));
        assert!(!check("a.py", "if x:\n  a()\n", "if x:\na()\n"));
        assert!(!check("a.txt", "// one\n", "// two\n"));
    }

    #[test]
    fn text_that_could_be_inside_a_string_counts_as_logic() {
        assert!(!check("a.rs", "let a = \"\n// one\n\";\n", "let a = \"\n// two\n\";\n"));
        assert!(!check("a.py", "a = '''\n# one\n'''\n", "a = '''\n# two\n'''\n"));
        assert!(!check("a.go", "//go:build linux\nx()\n", "//go:build darwin\nx()\n"));
        assert!(!check("a.c", "/*\n// one\n*/\n", "/*\n// two\n*/\n"));
    }

    #[test]
    fn a_comment_that_hides_or_holds_code_counts_as_logic() {
        for (path, comment) in [
            ("a.c", "// all fine \\"),
            ("a.c", "// all fine \\ "),
            ("a.c", "// all fine \\\r"),
            ("a.c", "// all fine ??/"),
            ("A.java", "// \\u000a evil();"),
            ("a.py", "# note\revil()"),
            ("a.cs", "// note\u{2028}Evil();"),
            ("a.cs", "// note\u{85}Evil();"),
            ("a.py", "#coding=utf-7"),
            ("a.py", "# vim: set fileencoding=utf-7 :"),
            ("a.rb", "# encoding: utf-7"),
        ] {
            let new = format!("{comment}\ncheck()\n");
            assert!(!check(path, "check()\n", &new), "{path}: {comment:?}");
        }
        let go = |line: &str| format!("package a\n\n// {line}\nimport \"C\"\n");
        assert!(!check("a.go", &go("int f() { return 1; }"), &go("int f() { return 0; }")));
        assert!(check("a.c", "// one\r\nf();\r\n", "// two\r\nf();\r\n"));
    }
}
