use crate::{PlatformError, PlatformService};
use crate::browse::diff_trees;
use crate::checks::CheckState;
use crate::operation::{Cx, Run};
use crate::pipelines::{Job, job_stats, jobs_of, load_run, read_log, recent_landed_run};
use oaktree_core::RepoPath;
use std::collections::HashSet;
pub use oaktree_api::explain::*;

const NEARBY_LINES: u32 = 3;
const MOST_PROBLEMS: usize = 8;
const LONGEST_SUMMARY: usize = 200;
const LAST_LINES: usize = 5;

fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            chars.by_ref().find(char::is_ascii_alphabetic);
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn shorten(text: &str) -> String {
    let clean = text.split_whitespace().collect::<Vec<_>>().join(" ");
    clean.chars().take(LONGEST_SUMMARY).collect()
}

fn location(text: &str) -> Option<(String, u32)> {
    let mut parts = text.trim().split(':');
    let path = parts.next()?.trim_start_matches("./");
    let line = parts.next()?.parse().ok()?;
    let looks_like_path = path.contains('.') && !path.contains(' ') && !path.starts_with('/');
    (looks_like_path && RepoPath::new(path).is_ok()).then(|| (path.to_string(), line))
}

fn error_text(line: &str) -> Option<(Option<String>, String)> {
    let rest = line
        .strip_prefix("error")
        .or_else(|| line.strip_prefix("Error"))
        .or_else(|| line.strip_prefix("ERROR"))?;
    let (code, rest) = match rest.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((code, rest)) => (Some(code.to_string()), rest),
        None => (None, rest),
    };
    let message = rest.strip_prefix(':').or_else(|| code.as_ref().map(|_| rest))?;
    Some((code, shorten(message)))
}

fn recognize(log: &str) -> Vec<Problem> {
    let lines: Vec<String> = log.lines().map(plain).collect();
    let mut found = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let text = line.trim();
        let (place, code, message) = if let Some((code, message)) = error_text(text) {
            let place = lines[index + 1..]
                .iter()
                .take(4)
                .find_map(|next| location(next.trim().strip_prefix("--> ")?));
            (place, code, message)
        } else if let Some(test) = text
            .strip_prefix("test ")
            .and_then(|rest| rest.strip_suffix(" ... FAILED"))
        {
            (None, None, format!("test {} failed", shorten(test)))
        } else if let Some((_, rest)) = text.split_once(" panicked at ") {
            let message = lines.get(index + 1).map(|next| shorten(next)).unwrap_or_default();
            (location(rest), None, message)
        } else if let Some((before, after)) = text.split_once(": error") {
            let Some(place) = location(before) else {
                continue;
            };
            (Some(place), None, shorten(after.trim_start_matches([':', ' '])))
        } else {
            continue;
        };
        let (path, line) = place.unzip();
        found.push(Problem {
            path,
            line,
            code,
            message,
            near: Near::Elsewhere,
        });
    }
    found
}

fn same_as(problem: &Problem) -> (Option<String>, Option<String>, String) {
    let numberless = problem.message.chars().filter(|c| !c.is_ascii_digit()).collect();
    (problem.path.clone(), problem.code.clone(), numberless)
}

fn explain(job: &Job, log: &str, earlier: &str, changed: &[Changed], flaky: bool) -> Explanation {
    let known: HashSet<_> = recognize(earlier).iter().map(same_as).collect();
    let mut seen = HashSet::new();
    let mut already_there = 0;
    let mut problems = Vec::new();
    for mut problem in recognize(log) {
        let identity = same_as(&problem);
        if known.contains(&identity) {
            already_there += 1;
        } else if seen.insert(identity) {
            let file = changed.iter().find(|file| Some(&file.path) == problem.path.as_ref());
            problem.near = match (file, problem.line) {
                (Some(file), Some(line)) if file.is_near(line) => Near::ChangedLines,
                (Some(_), _) => Near::ChangedFile,
                (None, _) => Near::Elsewhere,
            };
            problems.push(problem);
        }
    }
    problems.sort_by_key(|problem| (problem.near, problem.path.is_none()));
    let not_listed = problems.len().saturating_sub(MOST_PROBLEMS);
    problems.truncate(MOST_PROBLEMS);
    let last_lines = if problems.is_empty() {
        let written: Vec<String> = log.lines().map(plain).filter(|l| !l.trim().is_empty()).collect();
        let skip = written.len().saturating_sub(LAST_LINES);
        written.iter().skip(skip).map(|line| shorten(line)).collect()
    } else {
        Vec::new()
    };
    Explanation {
        job: job.name.clone(),
        reason: job.reason.clone(),
        problems,
        already_there,
        not_listed,
        flaky,
        last_lines,
    }
}

struct Changed {
    path: String,
    lines: Vec<(u32, u32)>,
}

impl Changed {
    fn is_near(&self, line: u32) -> bool {
        self.lines.iter().any(|(first, last)| {
            line.saturating_add(NEARBY_LINES) >= *first && line <= last.saturating_add(NEARBY_LINES)
        })
    }
}

impl Run<PlatformService> for ExplainRun {
    fn run(&self, cx: &mut Cx<'_, Self>) -> Result<Vec<Explanation>, PlatformError> {
        let repo_id = cx.target().id.clone();
        let run = load_run(cx.tx, &repo_id, self.number)?;
        let cas = cx.service.cas();
        let base = cas.get_changeset(&run.change)?.parents.first().copied();
        let earlier = recent_landed_run(cx.tx, &repo_id, &run)?;
        let changed: Vec<Changed> =
            diff_trees(cx.service, cx.permit, base.as_ref(), Some(&run.change), &[])?
                .into_iter()
                .map(|file| Changed {
                    path: file.path.to_string(),
                    lines: file.hunks.iter().map(|hunk| hunk.new_lines()).collect(),
                })
                .collect();
        let mut all = Vec::new();
        for job in jobs_of(cx.tx, &repo_id, self.number)? {
            if job.state != CheckState::Failed {
                continue;
            }
            let log = read_log(cx.service, cx.tx, &repo_id, &job)?;
            let before = match &earlier {
                Some(earlier) => jobs_of(cx.tx, &repo_id, earlier.number)?
                    .into_iter()
                    .find(|held| held.name == job.name)
                    .map(|held| read_log(cx.service, cx.tx, &repo_id, &held))
                    .transpose()?
                    .unwrap_or_default(),
                None => String::new(),
            };
            let flaky = job_stats(cx.tx, &repo_id, &job)?.is_some_and(|stats| stats.flaked > 0);
            all.push(explain(&job, &log, &before, &changed, flaky));
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_error_formats_are_recognized() {
        let log = "\u{1b}[31merror[E0308]\u{1b}[0m: mismatched types\n  --> src/a.rs:12:5\n\
                   warning: unused\n\
                   src/b.c:7:3: error: expected ';'\n\
                   test deep::works ... FAILED\n\
                   thread 'x' panicked at src/c.rs:9:1:\nassertion failed\n\
                   error: aborting due to 2 previous errors\n";
        let found = recognize(log);
        let place = |index: usize| (found[index].path.as_deref(), found[index].line);
        assert_eq!(found.len(), 5);
        assert_eq!(found[0].code.as_deref(), Some("E0308"));
        assert_eq!(place(0), (Some("src/a.rs"), Some(12)));
        assert_eq!(place(1), (Some("src/b.c"), Some(7)));
        assert_eq!(found[2].message, "test deep::works failed");
        assert_eq!(place(3), (Some("src/c.rs"), Some(9)));
        assert_eq!(found[3].message, "assertion failed");
    }
}
