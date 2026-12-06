//! `xtask::comment_check` — reports incremental Rust comment policy and CMT scope against a PR diff.
//! Depends-on: crates=[proc-macro2, syn]; services=[fs(CMT allowlist), subprocess(git)]; env=[]; modules=[xtask::dep_map]
//! Called-by: [xtask::main]
//! Invariants: [compares committed blobs at the merge base and head; reports legacy comment debt only when added; CMT preserves Rust tokens and machine comment witnesses]
//! Spec: Baseline §57.1; §80.1; ADR-0051

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::ops::Range;
use std::process::Command;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::dep_map::{SourceComments, source_comments};

type Lines = Vec<Range<usize>>;

const USAGE: &str = "cargo xtask comment-check BASE_SHA HEAD_SHA [--cmt-files Bxx.files]";

fn git(args: &[&str]) -> Result<String, String> {
    // dep: subprocess(git) — read committed objects and zero-context diff hunks
    let output = Command::new("git")
        .args(args)
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| format!("git {} returned non-UTF-8 data", args[0]))
}

fn object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn allowlist(file: &str) -> Result<BTreeSet<String>, String> {
    // dep: fs(CMT allowlist) — read the explicit CMT batch write set
    let source =
        fs::read_to_string(file).map_err(|error| format!("read CMT allowlist: {error}"))?;
    let mut paths = BTreeSet::new();
    for path in source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if !path.ends_with(".rs")
            || path.contains('\\')
            || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            || !paths.insert(path.to_owned())
        {
            return Err(format!(
                "invalid or duplicate CMT path {path:?}; use the card's Bxx.files"
            ));
        }
    }
    if paths.is_empty() {
        return Err("empty CMT allowlist; use the card's Bxx.files".to_owned());
    }
    Ok(paths)
}

struct Change<'a> {
    path: &'a str,
    old_mode: &'a str,
    new_mode: &'a str,
    old: &'a str,
    new: &'a str,
}

fn changes(raw: &str) -> Result<Vec<Change<'_>>, String> {
    let mut fields = raw.split_terminator('\0');
    let mut result = Vec::new();
    while let Some(metadata) = fields.next() {
        let cols: Vec<_> = metadata.split_ascii_whitespace().collect();
        let [old_mode, new_mode, old, new, _status] = cols.as_slice() else {
            return Err("invalid git raw diff record".to_owned());
        };
        let path = fields.next().ok_or("path missing from git raw diff")?;
        result.push(Change {
            path,
            old_mode: old_mode
                .strip_prefix(':')
                .ok_or("mode missing from git raw diff")?,
            new_mode,
            old,
            new,
        });
    }
    Ok(result)
}

fn read_blob(mode: &str, oid: &str) -> Result<String, String> {
    if mode == "000000" {
        return Ok(String::new());
    }
    if !matches!(mode, "100644" | "100755") || !object_id(oid) {
        return Err("Rust path is not a regular Git blob".to_owned());
    }
    git(&["cat-file", "blob", oid])
}

fn hunk_range(field: &str) -> Option<Range<usize>> {
    let body = field.get(1..)?;
    let (start, count) = body.split_once(',').unwrap_or((body, "1"));
    let start: usize = start.parse().ok()?;
    let count: usize = count.parse().ok()?;
    Some(start..start.checked_add(count)?)
}

fn changed_lines(change: &Change<'_>, before: &str, after: &str) -> Result<(Lines, Lines), String> {
    if change.old_mode == "000000" || change.new_mode == "000000" {
        return Ok((
            std::iter::once(1..before.lines().count() + 1).collect(),
            std::iter::once(1..after.lines().count() + 1).collect(),
        ));
    }
    let diff = git(&[
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--text",
        "--unified=0",
        "--no-indent-heuristic",
        "--diff-algorithm=myers",
        change.old,
        change.new,
        "--",
    ])?;
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for header in diff.lines().filter_map(|line| line.strip_prefix("@@ ")) {
        let mut fields = header.split_ascii_whitespace();
        let old = fields
            .next()
            .and_then(hunk_range)
            .ok_or("invalid old Git hunk range")?;
        let new = fields
            .next()
            .and_then(hunk_range)
            .ok_or("invalid new Git hunk range")?;
        removed.push(old);
        added.push(new);
    }
    Ok((removed, added))
}

fn changed(line: usize, lines: &Lines) -> bool {
    lines.iter().any(|range| range.contains(&line))
}

fn lex(source: &str) -> Result<TokenStream, String> {
    source.parse::<TokenStream>().map_err(|error| {
        format!(
            "Rust tokenization failed at line {}; restore valid Rust: {error}",
            error.span().start().line
        )
    })
}

struct RustSource<'a> {
    text: &'a str,
    comments: SourceComments,
    masked: String,
    tokens: TokenStream,
}

impl<'a> RustSource<'a> {
    fn new(text: &'a str) -> Result<Self, String> {
        let tokens = lex(text)?;
        let comments = source_comments(text);
        let mut masked = text.as_bytes().to_vec();
        for (_, range) in &comments.ranges {
            for byte in &mut masked[range.clone()] {
                if !matches!(*byte, b'\r' | b'\n') {
                    *byte = b' ';
                }
            }
        }
        let masked = String::from_utf8(masked).map_err(|_| "invalid Rust comment byte range")?;
        Ok(Self {
            text,
            comments,
            masked,
            tokens,
        })
    }

    fn lines(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        self.comments.ranges.iter().flat_map(|(start, range)| {
            self.text[range.clone()]
                .lines()
                .enumerate()
                .map(move |(offset, line)| (start + offset, line))
        })
    }

    fn comment_only(&self) -> BTreeSet<usize> {
        let blank: BTreeSet<_> = self
            .masked
            .lines()
            .enumerate()
            .filter_map(|(i, text)| text.trim().is_empty().then_some(i + 1))
            .collect();
        self.lines()
            .map(|(line, _)| line)
            .filter(|line| blank.contains(line))
            .collect()
    }

    fn suppressions(&self) -> Vec<Suppression> {
        let mut result = Vec::new();
        collect_suppressions(self.tokens.clone(), &mut result);
        let reasons: BTreeSet<_> = self
            .lines()
            .filter_map(|(line, text)| {
                let reason = text.strip_prefix("//")?.trim();
                (!reason.starts_with(['!', '/']) && !reason.is_empty()).then_some(line)
            })
            .collect();
        let standalone = self.comment_only();
        for suppression in &mut result {
            suppression.reason |= reasons
                .range(suppression.first..=suppression.last)
                .next()
                .is_some()
                || suppression.first.checked_sub(1).is_some_and(|previous| {
                    reasons.contains(&previous) && standalone.contains(&previous)
                });
        }
        result
    }
}

fn body(line: &str) -> &str {
    line.trim_start_matches(['/', '!', '*', ' ', '\t'])
        .trim_end_matches("*/")
        .trim()
}

fn marker(line: &str) -> Option<&'static str> {
    let lower = body(line).to_ascii_lowercase();
    [
        "ponytail:",
        "workaround:",
        "shortcut:",
        "task brief",
        "observed directly",
        "任务卡",
    ]
    .into_iter()
    .find(|marker| {
        if marker.ends_with(':') {
            lower.starts_with(marker)
        } else {
            lower.match_indices(marker).any(|(start, matched)| {
                let end = start + matched.len();
                !lower[..start].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    && !lower[end..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
        }
    })
}

struct Suppression {
    first: usize,
    last: usize,
    name: String,
    reason: bool,
}

fn split_args(stream: TokenStream) -> Vec<Vec<TokenTree>> {
    let mut args = vec![Vec::new()];
    for token in stream {
        if matches!(&token, TokenTree::Punct(p) if p.as_char() == ',') {
            args.push(Vec::new());
        } else if let Some(arg) = args.last_mut() {
            arg.push(token);
        }
    }
    args
}

fn attribute(tokens: &[TokenTree], first: usize, last: usize, out: &mut Vec<Suppression>) {
    let [TokenTree::Ident(name), TokenTree::Group(args)] = tokens else {
        return;
    };
    let args = split_args(args.stream());
    if name == "cfg_attr" {
        for attr in args.iter().skip(1) {
            attribute(attr, first, last, out);
        }
    } else if name == "allow" || name == "expect" {
        let reason = args.iter().any(|arg| {
            matches!(arg.as_slice(), [TokenTree::Ident(key), TokenTree::Punct(eq), TokenTree::Literal(value)]
                if key == "reason" && eq.as_char() == '=' && syn::parse_str::<syn::LitStr>(&value.to_string()).is_ok_and(|text| !text.value().trim().is_empty()))
        });
        let lints = args
            .iter()
            .filter(|arg| {
                !arg.is_empty()
                    && !matches!(arg.first(), Some(TokenTree::Ident(key)) if key == "reason")
            })
            .map(|arg| arg.iter().cloned().collect::<TokenStream>().to_string())
            .collect::<Vec<_>>();
        out.push(Suppression {
            first,
            last,
            name: format!("{name}({})", lints.join(", ")),
            reason,
        });
    }
}

fn collect_suppressions(stream: TokenStream, out: &mut Vec<Suppression>) {
    let mut hash = None;
    for token in stream {
        match token {
            TokenTree::Punct(p) if p.as_char() == '#' => hash = Some(p.span().start().line),
            TokenTree::Punct(p) if p.as_char() == '!' => {}
            TokenTree::Group(group) => {
                if let Some(first) = hash
                    .take()
                    .filter(|_| group.delimiter() == Delimiter::Bracket)
                {
                    attribute(
                        &group.stream().into_iter().collect::<Vec<_>>(),
                        first,
                        group.span_close().end().line,
                        out,
                    );
                } else {
                    collect_suppressions(group.stream(), out);
                }
            }
            _ => hash = None,
        }
    }
}

fn lint(
    before: &RustSource<'_>,
    after: &RustSource<'_>,
    removed: &Lines,
    added: &Lines,
) -> Vec<String> {
    let mut old_markers = BTreeMap::new();
    for (_, text) in before
        .lines()
        .filter(|(line, text)| changed(*line, removed) && marker(text).is_some())
    {
        *old_markers.entry(body(text)).or_insert(0usize) += 1;
    }
    let mut issues = Vec::new();
    for (line, text) in after.lines().filter(|(line, _)| changed(*line, added)) {
        if let Some(marker) = marker(text) {
            let old = old_markers.entry(body(text)).or_default();
            if *old == 0 {
                issues.push(format!("line {line}: new process marker {marker:?}; record temporary work in review/p2 or state the referenced Why"));
            }
            *old = old.saturating_sub(1);
        }
    }
    lint_suppressions(before, after, removed, added, &mut issues);
    issues
}

fn lint_suppressions(
    before: &RustSource<'_>,
    after: &RustSource<'_>,
    removed: &Lines,
    added: &Lines,
    issues: &mut Vec<String>,
) {
    let affected = |item: &Suppression, lines: &Lines| {
        !item.reason && (item.first..=item.last).any(|line| changed(line, lines))
    };
    let mut old = BTreeMap::<String, usize>::new();
    for item in before
        .suppressions()
        .into_iter()
        .filter(|item| affected(item, removed))
    {
        *old.entry(item.name).or_default() += 1;
    }
    for item in after
        .suppressions()
        .into_iter()
        .filter(|item| affected(item, added))
    {
        let count = old.entry(item.name.clone()).or_default();
        if *count == 0 {
            issues.push(format!("line {}: {} has no reason; add a reason to the attribute or an adjacent explanation", item.first, item.name));
        }
        *count = count.saturating_sub(1);
    }
}

fn cmt(
    before: &RustSource<'_>,
    after: &RustSource<'_>,
    issues: &mut Vec<String>,
) -> Result<(), String> {
    if lex(&before.masked)?.to_string() != lex(&after.masked)?.to_string() {
        issues.push("Rust tokens changed; restore executable code and literal spelling or use an implementation card".to_owned());
    }
    for name in before
        .comments
        .protected
        .iter()
        .chain(&after.comments.protected)
        .map(|(name, _)| name)
        .collect::<BTreeSet<_>>()
    {
        let values = |source: &RustSource<'_>| {
            source
                .comments
                .protected
                .iter()
                .filter(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
                .collect::<Vec<_>>()
        };
        if values(before) != values(after) {
            issues.push(format!("protected {name} comment changed; restore the header or annotation and use cargo xtask dep-map --check"));
        }
    }
    for (old, new) in before.suppressions().iter().zip(after.suppressions()) {
        if old.reason && !new.reason && old.name == new.name {
            issues.push(format!(
                "line {}: rationale removed from {}; preserve the adjacent explanation",
                new.first, new.name
            ));
        }
    }
    Ok(())
}

fn why(text: &str) -> bool {
    let text = body(text);
    text.contains('§')
        || ["ADR-", "Issue #", "issue #", "tests::"]
            .iter()
            .any(|anchor| text.contains(anchor))
}

fn report_counts(
    path: &str,
    before: &RustSource<'_>,
    after: &RustSource<'_>,
    removed: &Lines,
    added: &Lines,
    is_cmt: bool,
) {
    let old = before.comment_only();
    let new = after.comment_only();
    let deleted = old.iter().filter(|line| changed(**line, removed)).count();
    let inserted = new.iter().filter(|line| changed(**line, added)).count();
    println!(
        "{path:?}: comment-only lines {}/{} -> {}/{}; deleted={deleted} added={inserted}",
        old.len(),
        before.text.lines().count(),
        new.len(),
        after.text.lines().count()
    );
    if !is_cmt {
        return;
    }
    let mut candidates = BTreeMap::<_, VecDeque<_>>::new();
    for (line, text) in before
        .lines()
        .filter(|(_, text)| !text.starts_with("//!") && why(text))
    {
        candidates.entry(body(text)).or_default().push_back(line);
    }
    for (line, text) in after.lines() {
        let text = body(text);
        if let Some(original) = candidates.get_mut(text).and_then(VecDeque::pop_front) {
            println!("  retained Why candidate at base:{original} -> head:{line}: {text:?}");
        }
    }
}

fn inspect(change: &Change<'_>, is_cmt: bool) -> Result<Vec<String>, String> {
    let (old, new) = (
        read_blob(change.old_mode, change.old)?,
        read_blob(change.new_mode, change.new)?,
    );
    let (removed, added) = changed_lines(change, &old, &new)?;
    let (before, after) = (RustSource::new(&old)?, RustSource::new(&new)?);
    let mut issues = lint(&before, &after, &removed, &added);
    if is_cmt {
        cmt(&before, &after, &mut issues)?;
    }
    report_counts(change.path, &before, &after, &removed, &added, is_cmt);
    Ok(issues)
}

fn check(base: &str, head: &str, files: Option<&str>) -> Result<i32, String> {
    if !object_id(base) || !object_id(head) {
        return Err(format!("expected full commit SHAs; use {USAGE}"));
    }
    let allowed = files.map(allowlist).transpose()?;
    let base = git(&["merge-base", base, head])?;
    let base = base.trim();
    let diff = git(&[
        "diff",
        "--raw",
        "-z",
        "--no-abbrev",
        "--no-renames",
        "--no-ext-diff",
        base,
        head,
        "--",
    ])?;
    println!("merge-base={base} head={head}");
    let mut failed = false;
    let mut applicable = allowed.is_some();
    for change in changes(&diff)? {
        let path = change.path;
        if let Some(paths) = &allowed {
            if !paths.contains(path) {
                println!(
                    "{path:?}: outside the CMT allowlist; use the card's Bxx.files and drop the unrelated change"
                );
                failed = true;
                continue;
            }
            if change.old_mode != change.new_mode || !matches!(change.old_mode, "100644" | "100755")
            {
                println!(
                    "{path:?}: CMT file added, removed, or changed mode; restore the original regular file"
                );
                failed = true;
                continue;
            }
        }
        if !path.ends_with(".rs") {
            continue;
        }
        applicable = true;
        let issues = inspect(&change, allowed.is_some()).unwrap_or_else(|error| vec![error]);
        failed |= !issues.is_empty();
        for issue in issues {
            println!("{path:?}: {issue}");
        }
    }
    if failed {
        println!("fail: comment-check");
        Ok(1)
    } else if applicable {
        println!("pass: comment-check");
        Ok(0)
    } else {
        println!("not_applicable: comment-check (no Rust paths changed)");
        Ok(0)
    }
}

pub fn run(args: &[String]) -> i32 {
    let result = match args {
        [base, head] => check(base, head, None),
        [base, head, flag, file] if flag == "--cmt-files" => check(base, head, Some(file)),
        _ => Err(format!("usage: {USAGE}")),
    };
    result.unwrap_or_else(|error| {
        println!("fail: comment-check ({error})");
        1
    })
}
