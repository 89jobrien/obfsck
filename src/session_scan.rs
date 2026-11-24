//! Scans Claude Code session transcripts for credential-shaped tokens and
//! redaction hits.
//!
//! Each `.jsonl` file under the scan root gets one line with distinct token
//! counts per provider and its total redaction hits. Totals follow. With
//! `--live`, each distinct token across all transcripts gets one read-only
//! identity request. Only file names, counts and HTTP status codes are printed.
//! Matched text and token text never reach stdout or stderr.

use crate::validate::{self, PROVIDERS};
use crate::{ObfuscationLevel, PatternSet};
use clap::Args;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Arguments accepted by the session-scan command.
#[derive(Debug, Args)]
pub struct SessionScanArgs {
    /// Directory to walk for `.jsonl` transcripts. Defaults to ~/.claude/projects.
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,

    /// Obfuscation level for the redaction-hit counts.
    #[arg(short, long, default_value = "paranoid")]
    level: String,

    /// Skip the redaction-hit pass and count only provider tokens. Much faster.
    #[arg(long)]
    tokens_only: bool,

    /// Send each distinct token to its provider's identity endpoint.
    #[arg(long)]
    live: bool,

    /// Per-request timeout in seconds for --live.
    #[arg(long, default_value_t = 20)]
    timeout: u64,
}

/// Run the session scan and return the process exit code.
///
/// Exits 1 when `--live` finds an accepted key (HTTP 200), so scripts can act
/// on a live credential. Exits 0 otherwise.
pub fn run_from_args(args: SessionScanArgs) -> miette::Result<i32> {
    let level = ObfuscationLevel::parse(&args.level)
        .ok_or_else(|| miette::miette!("unknown level '{}'", args.level))?;
    let root = args
        .dir
        .unwrap_or_else(|| PathBuf::from(shellexpand::tilde("~/.claude/projects").into_owned()));

    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();

    let patterns = PatternSet::bundled();
    let mut all_tokens: BTreeMap<&'static str, BTreeSet<String>> = PROVIDERS
        .iter()
        .map(|provider| (provider.name, BTreeSet::new()))
        .collect();
    let mut label_totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut scanned = 0usize;
    let mut unreadable = 0usize;
    let mut with_hits = 0usize;

    for file in &files {
        let name = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        let Ok(bytes) = fs::read(file) else {
            unreadable += 1;
            println!("unreadable: {name}");
            continue;
        };
        scanned += 1;
        let text = String::from_utf8_lossy(&bytes);

        let mut token_counts = Vec::new();
        for provider in PROVIDERS {
            let found = validate::tokens(&text, provider.prefix, provider.alnum_only);
            token_counts.push(format!("{}={}", provider.name, found.len()));
            all_tokens.entry(provider.name).or_default().extend(found);
        }

        let hits = if args.tokens_only {
            BTreeMap::new()
        } else {
            redaction_counts(&text, &patterns, level)
        };
        let hit_total: usize = hits.values().sum();
        if hit_total > 0 {
            with_hits += 1;
        }
        for (label, count) in hits {
            *label_totals.entry(label).or_insert(0) += count;
        }
        println!(
            "{name}: tokens {} redactions {hit_total}",
            token_counts.join(" ")
        );
    }

    println!("transcripts scanned: {scanned}");
    println!("transcripts unreadable: {unreadable}");
    println!("transcripts with redaction hits: {with_hits}");
    println!("redaction hits by label:");
    for (label, count) in &label_totals {
        println!("  {label:<35} {count}");
    }
    println!("distinct tokens across transcripts:");
    for (provider, tokens) in &all_tokens {
        println!("  {provider}: {}", tokens.len());
    }

    if !args.live {
        return Ok(0);
    }

    let client = validate::http_client(args.timeout)?;
    let mut live = 0usize;
    for (provider, tokens) in &all_tokens {
        let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
        for token in tokens {
            let status = validate::check(&client, provider, token);
            if status == "200" {
                live += 1;
            }
            *histogram.entry(status).or_insert(0) += 1;
        }
        let summary: Vec<String> = histogram
            .iter()
            .map(|(status, count)| format!("{status}={count}"))
            .collect();
        println!(
            "live {provider}: distinct={} statuses: {}",
            tokens.len(),
            summary.join(", ")
        );
    }

    Ok(i32::from(live > 0))
}

/// Collects every `.jsonl` file under `dir`, recursing into subdirectories.
fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "jsonl") {
            out.push(path);
        }
    }
}

/// Counts secret-pattern matches by label.
///
/// Patterns run in the same order as `obfsck redact --audit`, and each match is
/// replaced before the next pattern runs, so one span is never counted twice.
/// Inline `obfsck:ignore` markers are not honored: transcript text is written
/// by the model and anyone who can prompt it.
fn redaction_counts(
    text: &str,
    patterns: &PatternSet,
    level: ObfuscationLevel,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let mut text = text.to_string();
    for pattern in patterns.patterns() {
        if !pattern.applies_at(level, false) {
            continue;
        }
        let label = pattern.label();
        let placeholder = format!("[REDACTED-{label}]");
        let mut hits = 0usize;
        text = pattern
            .regex()
            .replace_all(&text, |_: &regex::Captures<'_>| {
                hits += 1;
                placeholder.clone()
            })
            .into_owned();
        if hits > 0 {
            *counts.entry(label.to_string()).or_insert(0) += hits;
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_has_no_redaction_hits() {
        let patterns = PatternSet::bundled();
        let counts = redaction_counts(
            "plain words with nothing secret in them",
            &patterns,
            ObfuscationLevel::Paranoid,
        );
        assert!(counts.is_empty());
    }
}
