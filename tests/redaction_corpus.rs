//! Labeled redaction corpus. Each line of `fixtures/redaction_corpus.jsonl`
//! is one case: a secret or PII value that must not survive at the levels
//! where it is expected to be redacted, or a clean line that must come back
//! unchanged. The test reports per-level recall and false-positive rate and
//! fails if either gets worse than the committed baseline.
//!
//! The baseline is `fixtures/redaction_corpus_baseline.json`. Change it only
//! when a pattern or engine change is meant to move these numbers.

use obfsck::yaml_config::SecretsConfig;
use obfsck::{ObfuscationLevel, obfuscate_text};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const CORPUS: &str = include_str!("fixtures/redaction_corpus.jsonl");
const BASELINE: &str = include_str!("fixtures/redaction_corpus_baseline.json");
const BUNDLED: &str = include_str!("../config/secrets.yaml");
const LEVELS: [&str; 3] = ["minimal", "standard", "paranoid"];
const EPS: f64 = 1e-9;

/// One case as written in the fixture: values may contain templates.
#[derive(Debug, Deserialize)]
struct RawItem {
    id: String,
    kind: String,
    level: String,
    group: String,
    text: String,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    vars: BTreeMap<String, String>,
}

/// One case with every template expanded.
#[derive(Debug)]
struct Item {
    id: String,
    kind: String,
    level: String,
    group: String,
    text: String,
    secret: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct Scores {
    recall: f64,
    false_positive_rate: f64,
}

// Fixture values are templates, so the repository never holds a literal
// credential. Secret scanners flag realistic-format fake keys too.
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const DIGITS: &[u8] = b"0123456789";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BECH32: &[u8] = b"QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";

/// xorshift64 seeded from the case id, so expansions are the same on every run.
struct Rng(u64);

impl Rng {
    fn seeded(id: &str) -> Self {
        // FNV-1a over the id.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in id.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        Rng(hash | 1)
    }

    fn pick(&mut self, alphabet: &[u8]) -> char {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        char::from(alphabet[(self.0 % alphabet.len() as u64) as usize])
    }
}

/// Expands `{kind:N}` generators and the PEM builtins. Other `{name}` tokens
/// are left for the caller to substitute.
fn fill(template: &str, rng: &mut Rng) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        let token = &after[..end];
        match generate(token, rng) {
            Some(value) => out.push_str(&value),
            None => {
                out.push('{');
                out.push_str(token);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn generate(token: &str, rng: &mut Rng) -> Option<String> {
    match token {
        // Built at run time so the source never holds a key header.
        "pem_begin" => return Some(format!("-----BEGIN {} KEY-----", "RSA PRIVATE")),
        "pem_end" => return Some(format!("-----END {} KEY-----", "RSA PRIVATE")),
        _ => {}
    }
    let (kind, len) = token.split_once(':')?;
    let len: usize = len.parse().ok()?;
    let alphabet = match kind {
        "alnum" => ALNUM,
        "upper" => UPPER,
        "hex" => HEX,
        "digits" => DIGITS,
        "b64" => B64,
        "bech32" => BECH32,
        _ => return None,
    };
    Some((0..len).map(|_| rng.pick(alphabet)).collect())
}

fn expand(raw: RawItem) -> Item {
    let mut rng = Rng::seeded(&raw.id);
    let mut text = raw.text;
    let mut secret = raw.secret;
    for (name, template) in &raw.vars {
        let value = fill(template, &mut rng);
        let token = format!("{{{name}}}");
        text = text.replace(&token, &value);
        secret = secret.replace(&token, &value);
    }
    Item {
        id: raw.id,
        kind: raw.kind,
        level: raw.level,
        group: raw.group,
        text: fill(&text, &mut rng),
        secret: fill(&secret, &mut rng),
    }
}

fn items() -> Vec<Item> {
    CORPUS
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let raw: RawItem = serde_json::from_str(line).expect("corpus line is valid JSON");
            expand(raw)
        })
        .collect()
}

fn level_of(name: &str) -> ObfuscationLevel {
    ObfuscationLevel::parse(name).expect("corpus uses a known level")
}

fn rank(level: ObfuscationLevel) -> u8 {
    match level {
        ObfuscationLevel::Minimal => 0,
        ObfuscationLevel::Standard => 1,
        ObfuscationLevel::Paranoid => 2,
    }
}

/// A secret or PII case is expected at every level at or above its own.
fn expected_at(item: &Item, level: ObfuscationLevel) -> bool {
    rank(level) >= rank(level_of(&item.level))
}

/// Returns the ids of cases that miss at `level`: secrets still present, or
/// clean lines that changed.
fn misses(items: &[Item], level: ObfuscationLevel) -> (Vec<&str>, Vec<&str>) {
    let (mut missed_secrets, mut flagged_clean) = (Vec::new(), Vec::new());
    for item in items {
        let out = obfuscate_text(&item.text, level).0;
        if item.kind == "clean" {
            if out != item.text {
                flagged_clean.push(item.id.as_str());
            }
        } else if expected_at(item, level) && out.contains(&item.secret) {
            missed_secrets.push(item.id.as_str());
        }
    }
    (missed_secrets, flagged_clean)
}

fn score(items: &[Item], level: ObfuscationLevel) -> Scores {
    let (mut expected, mut clean) = (0usize, 0usize);
    for item in items {
        if item.kind == "clean" {
            clean += 1;
        } else if expected_at(item, level) {
            expected += 1;
        }
    }
    let (missed, flagged) = misses(items, level);
    let caught = expected - missed.len();
    Scores {
        recall: if expected == 0 {
            1.0
        } else {
            caught as f64 / expected as f64
        },
        false_positive_rate: if clean == 0 {
            0.0
        } else {
            flagged.len() as f64 / clean as f64
        },
    }
}

fn baseline() -> BTreeMap<String, Scores> {
    serde_json::from_str(BASELINE).expect("baseline is valid JSON")
}

/// Enabled groups from the bundled config, with the labels each one emits.
fn enabled_group_labels() -> BTreeMap<String, BTreeSet<String>> {
    let config: SecretsConfig = serde_yaml::from_str(BUNDLED).expect("bundled config parses");
    config
        .groups
        .iter()
        .filter(|(_, group)| group.enabled)
        .map(|(name, group)| {
            let labels = group
                .patterns
                .iter()
                .map(|pattern| pattern.label.clone())
                .collect();
            (name.clone(), labels)
        })
        .collect()
}

#[test]
fn fixtures_are_well_formed() {
    for item in items() {
        assert!(
            LEVELS.contains(&item.level.as_str()),
            "{}: unknown level {}",
            item.id,
            item.level
        );
        match item.kind.as_str() {
            "secret" | "pii" => {
                assert!(!item.secret.is_empty(), "{}: no secret value", item.id);
                assert!(
                    item.text.contains(&item.secret),
                    "{}: secret is not in the text",
                    item.id
                );
            }
            "clean" => assert!(
                item.secret.is_empty(),
                "{}: clean case has a secret",
                item.id
            ),
            other => panic!("{}: unknown kind {other}", item.id),
        }
    }
}

#[test]
fn every_enabled_group_has_a_catching_case() {
    let all = items();
    for (group, labels) in enabled_group_labels() {
        let covered = all.iter().filter(|item| item.group == group).any(|item| {
            let out = obfuscate_text(&item.text, level_of(&item.level)).0;
            labels
                .iter()
                .any(|label| out.contains(&format!("[REDACTED-{label}]")))
        });
        assert!(covered, "no corpus case is caught by group `{group}`");
    }
}

#[test]
fn recall_and_false_positives_do_not_regress() {
    let all = items();
    let base = baseline();
    let mut report = String::from("level       recall  fp-rate   baseline(recall / fp-rate)\n");
    let mut failures = Vec::new();

    for name in LEVELS {
        let level = level_of(name);
        let got = score(&all, level);
        let want = base
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("baseline has no entry for {name}"));
        report.push_str(&format!(
            "{name:<10} {:>7.3} {:>8.3}   ({:.3} / {:.3})\n",
            got.recall, got.false_positive_rate, want.recall, want.false_positive_rate
        ));
        let (missed, flagged) = misses(&all, level);
        if !missed.is_empty() {
            report.push_str(&format!("  missed at {name}: {}\n", missed.join(", ")));
        }
        if !flagged.is_empty() {
            report.push_str(&format!(
                "  flagged clean at {name}: {}\n",
                flagged.join(", ")
            ));
        }
        if got.recall + EPS < want.recall {
            failures.push(format!(
                "{name}: recall {:.3} is below baseline {:.3}",
                got.recall, want.recall
            ));
        }
        if got.false_positive_rate > want.false_positive_rate + EPS {
            failures.push(format!(
                "{name}: false-positive rate {:.3} is above baseline {:.3}",
                got.false_positive_rate, want.false_positive_rate
            ));
        }
    }

    eprintln!("\n{report}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
