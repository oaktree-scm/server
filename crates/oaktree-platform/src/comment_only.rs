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
            multi_line_strings: &["\"\"\"", "`", "r#", "R\"", "@\"", "/*", "*/", "\\\n"],
            directives: &["//go:", "// +build", "//+build", "//line", "//nolint", "//export"],
        });
    }
    HASHES.contains(&extension).then_some(Style {
        line_comment: "#",
        quotes: b"\"'",
        multi_line_strings: &["\"\"\"", "'''", "<<", "=begin", "\\\n", "%q", "%Q"],
        directives: &["#!", "# -*-", "# type:", "# noqa", "# frozen_string_literal", "# coding"],
    })
}

fn logic_lines<'a>(style: &Style, text: &'a str) -> Option<Vec<&'a str>> {
    if style.multi_line_strings.iter().any(|mark| text.contains(mark)) {
        return None;
    }
    let mut kept = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with(style.line_comment) {
            if style.directives.iter().any(|mark| trimmed.starts_with(mark)) {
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
}
