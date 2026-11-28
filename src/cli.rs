//! Routes canonical redaction and analysis commands and handles redaction I/O.

use crate::yaml_config::SecretsConfig;
use crate::{ObfuscationLevel, Obfuscator, PatternSet};
use clap::{Parser, Subcommand, ValueEnum};
use miette::{Context, IntoDiagnostic, Result};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;

pub(crate) static BUNDLED_CONFIG: &str = include_str!("../config/secrets.yaml");

/// Arguments accepted by the canonical `obfsck` executable.
#[derive(Debug, Parser)]
#[command(
    name = "obfsck",
    version,
    about = "Redact and analyze sensitive log data"
)]
pub struct ObfsckArgs {
    #[command(subcommand)]
    command: ObfsckCommand,
}

#[derive(Debug, Subcommand)]
enum ObfsckCommand {
    /// Redact secrets and PII from a file or stdin.
    Redact {
        #[command(flatten)]
        args: RedactArgs,
    },
    /// Fetch and analyze security alerts.
    Analyze {
        #[command(flatten)]
        args: crate::analyzer::CliArgs,
    },
    /// Scan a diff for secrets using obfsck and gitleaks.
    Scan {
        #[command(flatten)]
        args: crate::scan::ScanArgs,
    },
    // Claude Code hook entry point. Hidden so `--help` and site/cli.html stay unchanged.
    #[command(hide = true)]
    Hook {
        #[command(subcommand)]
        event: crate::hook::HookEvent,
    },
    // Live key check. Hidden so `--help` and site/cli.html stay unchanged.
    #[command(hide = true)]
    Validate {
        #[command(flatten)]
        args: crate::validate::ValidateArgs,
    },
    // Transcript scan. Hidden so `--help` and site/cli.html stay unchanged.
    #[command(hide = true)]
    SessionScan {
        #[command(flatten)]
        args: crate::session_scan::SessionScanArgs,
    },
}

/// Arguments accepted by the redaction command.
#[derive(Debug, Parser)]
#[command(
    name = "redact",
    version,
    about = "Redact secrets and PII from a file or stdin. Output goes to stdout unless -o is given."
)]
pub struct RedactArgs {
    /// Input file to redact. Reads from stdin if omitted.
    input: Option<PathBuf>,

    /// Write redacted output to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Obfuscation level: minimal, standard, paranoid
    #[arg(short, long, default_value = "minimal")]
    level: String,

    /// Redaction policy. Model-ingress uses only bundled patterns and ignores allowlists.
    #[arg(long, value_enum, default_value_t = RedactionPolicy::Default)]
    policy: RedactionPolicy,

    /// Path to secrets YAML config.
    /// Lookup order: explicit path → ~/.config/obfsck/secrets.yaml → bundled config.
    /// Its patterns are added to the bundled set; see --replace-patterns.
    #[arg(short, long)]
    config: Option<String>,

    /// Use only the patterns from --config (or the user config), dropping the bundled set.
    #[arg(long)]
    replace_patterns: bool,

    /// Print a per-pattern match report to stderr. Output is still written to stdout.
    #[arg(long)]
    audit: bool,

    /// Preset profile: default, pii, full, paranoid
    #[arg(long, default_value = "default")]
    profile: String,

    /// Enable or disable PII redaction (email, IP, names, SSN, etc.).
    /// Secrets (API keys, tokens) are always redacted regardless of this flag.
    /// Accepted values: on, off, true, false, yes, no, 1, 0.
    #[arg(long, default_value = "on")]
    pii: String,

    /// Values to never redact, even if they match a pattern. Repeatable.
    /// Also loaded from ~/.config/obfsck/allowlist (one entry per line).
    #[arg(long = "allowlist", value_name = "VALUE")]
    allowlist: Vec<String>,

    /// File containing allowlist entries, one per line.
    #[arg(long = "allowlist-file", value_name = "PATH")]
    allowlist_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RedactionPolicy {
    Default,
    ModelIngress,
}

fn apply_profile(config: &mut SecretsConfig, profile: &str, level: &mut ObfuscationLevel) {
    match profile {
        "pii" => {
            if let Some(g) = config.groups.get_mut("pii") {
                g.enabled = true;
            }
            // pii group has min_level: standard — bump if currently minimal
            if *level == ObfuscationLevel::Minimal {
                *level = ObfuscationLevel::Standard;
            }
        }
        "full" => {
            for g in config.groups.values_mut() {
                g.enabled = true;
            }
        }
        "paranoid" => {
            for g in config.groups.values_mut() {
                g.enabled = true;
            }
            *level = ObfuscationLevel::Paranoid;
        }
        _ => {} // "default": use config as-is
    }
}

/// Dispatch a canonical `obfsck` command and return its process exit code.
pub fn run_from_args(args: ObfsckArgs) -> Result<i32> {
    match args.command {
        ObfsckCommand::Redact { args } => {
            run_redact_from_args(args)?;
            Ok(0)
        }
        ObfsckCommand::Analyze { args } => {
            crate::logging::init(crate::ANALYZER_DEFAULT_FILTER);
            crate::analyzer::run_from_args(args).map_err(miette::Report::new)
        }
        ObfsckCommand::Scan { args } => crate::scan::run_scan_from_args(args),
        ObfsckCommand::Hook { event } => {
            crate::hook::run(event)?;
            Ok(0)
        }
        ObfsckCommand::Validate { args } => crate::validate::run_from_args(args),
        ObfsckCommand::SessionScan { args } => crate::session_scan::run_from_args(args),
    }
}

/// Run redaction using already-parsed command arguments.
pub fn run_redact_from_args(args: RedactArgs) -> Result<()> {
    // An unknown level must not fall back to a weaker one: the caller asked for
    // a specific amount of redaction, and silently giving less is a leak.
    let mut level = ObfuscationLevel::parse(&args.level).ok_or_else(|| {
        miette::miette!(
            "unknown level '{}': expected minimal, standard, or paranoid",
            args.level
        )
    })?;

    let model_ingress = args.policy == RedactionPolicy::ModelIngress;
    let yaml = if model_ingress {
        BUNDLED_CONFIG.to_string()
    } else {
        load_config(args.config.as_deref())?
    };
    let mut config = parse_secrets_config(&yaml)?;
    // A user config adds to the bundled patterns unless --replace-patterns is
    // given. Skip the merge when no user config was found, since load_config
    // then returned the bundled text itself.
    if !model_ingress && !args.replace_patterns && yaml != BUNDLED_CONFIG {
        config = merge_configs(parse_secrets_config(BUNDLED_CONFIG)?, config);
    }

    let pii_enabled = !matches!(
        args.pii.to_ascii_lowercase().as_str(),
        "off" | "false" | "no" | "0"
    );

    apply_profile(&mut config, &args.profile, &mut level);

    let pattern_set = PatternSet::from_config(&config);
    for diagnostic in pattern_set.diagnostics() {
        let definition = match diagnostic.group() {
            Some(group) => config.groups.get(group).and_then(|group| {
                group
                    .patterns
                    .iter()
                    .find(|pattern| pattern.name == diagnostic.name())
            }),
            None => config
                .custom
                .iter()
                .find(|pattern| pattern.name == diagnostic.name()),
        };
        if let Some(definition) = definition {
            const PATTERN_SNIPPET_LEN: usize = 60;
            let snippet: String = definition
                .pattern
                .chars()
                .take(PATTERN_SNIPPET_LEN)
                .collect();
            // Default mode reports and skips the invalid pattern. Model-ingress
            // fails closed: a pattern that cannot compile is a pattern that will
            // silently not redact, so refuse to run rather than pass text through.
            if model_ingress {
                return Err(miette::miette!(
                    "invalid active pattern '{}' ({}): {}",
                    definition.label,
                    snippet,
                    diagnostic.message()
                ));
            }
            eprintln!(
                "warning: skipping invalid pattern '{}' ({}): {}",
                definition.label,
                snippet,
                diagnostic.message()
            );
        } else {
            eprintln!("warning: skipping {diagnostic}");
        }
    }

    // Build allowlist: CLI flags + allowlist-file + ~/.config/obfsck/allowlist
    let mut allowlist = Vec::new();
    if !model_ingress {
        allowlist = args.allowlist;
        if let Some(path) = &args.allowlist_file {
            let content = std::fs::read_to_string(path)
                .into_diagnostic()
                .wrap_err_with(|| format!("cannot read allowlist-file '{}'", path.display()))?;
            allowlist.extend(
                content
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#')),
            );
        }
        let user_allowlist = shellexpand::tilde("~/.config/obfsck/allowlist").into_owned();
        if let Ok(content) = std::fs::read_to_string(&user_allowlist) {
            allowlist.extend(
                content
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#')),
            );
        }
    }

    // Obfuscator persists token mappings across lines — same user/IP/host gets
    // the same stable token throughout the entire input.
    let mut obfuscator = Obfuscator::new(level)
        .with_pii(pii_enabled)
        .with_pattern_set(pattern_set.clone())
        .with_allowlist(allowlist);

    let mut reader = open_reader(args.input.as_deref())?;
    let writer = open_writer(args.output.as_deref())?;
    let mut writer = BufWriter::new(writer);

    // Read the whole input before redacting. A secret pattern that spans lines
    // (a PEM key block, for example) can only match when its lines are seen
    // together, so a line-at-a-time pass would let such a secret through. The
    // cost is memory proportional to the input size.
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .into_diagnostic()
        .wrap_err("failed to read input")?;
    let text = decode_input(&bytes)?;

    // `obfuscate` handles `obfsck:ignore` markers itself, including the line
    // below a marker-only line, so the whole text can go through in one call.
    let redacted = obfuscator.obfuscate(text);
    for line in redacted.lines() {
        writeln!(writer, "{line}")
            .into_diagnostic()
            .wrap_err("failed to write output")?;
    }

    if args.audit {
        // Counts come from the redaction pass itself, so they match the output.
        let audit_counts = obfuscator.redaction_counts();
        let total: usize = audit_counts.values().sum();
        eprintln!(
            "Audit report: {} pattern type(s), {} total match(es)",
            audit_counts.len(),
            total
        );
        let mut sorted: Vec<_> = audit_counts.iter().collect();
        sorted.sort_by_key(|(label, _)| label.as_str());
        for (label, count) in sorted {
            eprintln!("  {:<35} {}", label, count);
        }
    }

    Ok(())
}

/// Checks that the input is UTF-8. On failure the error names the line where
/// the invalid bytes start, which the caller can use to locate the problem.
fn decode_input(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|err| {
        let valid_up_to = err.valid_up_to();
        let line = bytes[..valid_up_to].iter().filter(|&&b| b == b'\n').count() + 1;
        miette::miette!("failed to read input at line {line}: {err}")
    })
}

fn open_reader(path: Option<&std::path::Path>) -> Result<Box<dyn BufRead>> {
    match path {
        Some(p) => {
            let f = std::fs::File::open(p)
                .into_diagnostic()
                .wrap_err_with(|| format!("cannot read '{}'", p.display()))?;
            Ok(Box::new(BufReader::new(f)))
        }
        None => Ok(Box::new(BufReader::new(io::stdin()))),
    }
}

fn open_writer(path: Option<&std::path::Path>) -> Result<Box<dyn Write>> {
    match path {
        Some(p) => {
            let f = std::fs::File::create(p)
                .into_diagnostic()
                .wrap_err_with(|| format!("cannot create '{}'", p.display()))?;
            Ok(Box::new(f))
        }
        None => Ok(Box::new(io::stdout())),
    }
}

fn parse_secrets_config(yaml: &str) -> Result<SecretsConfig> {
    serde_yaml::from_str(yaml)
        .into_diagnostic()
        .wrap_err("failed to parse secrets config")
}

/// Layers `overlay` over `base`. An overlay pattern replaces any pattern with
/// the same name, wherever it sits in `base`. An overlay group keeps its own
/// `enabled` and `min_level`, so a user can turn a bundled group off.
fn merge_configs(mut base: SecretsConfig, overlay: SecretsConfig) -> SecretsConfig {
    for (group_name, group) in overlay.groups {
        for pattern in &group.patterns {
            remove_pattern(&mut base, &pattern.name);
        }
        match base.groups.get_mut(&group_name) {
            Some(existing) => {
                existing.enabled = group.enabled;
                existing.min_level = group.min_level;
                existing.patterns.extend(group.patterns);
            }
            None => {
                base.groups.insert(group_name, group);
            }
        }
    }
    for pattern in overlay.custom {
        remove_pattern(&mut base, &pattern.name);
        base.custom.push(pattern);
    }
    base
}

fn remove_pattern(config: &mut SecretsConfig, name: &str) {
    for group in config.groups.values_mut() {
        group.patterns.retain(|pattern| pattern.name != name);
    }
    config.custom.retain(|pattern| pattern.name != name);
}

fn load_config(explicit_path: Option<&str>) -> Result<String> {
    if let Some(path) = explicit_path {
        let expanded = shellexpand::tilde(path);
        return std::fs::read_to_string(expanded.as_ref())
            .into_diagnostic()
            .wrap_err_with(|| format!("cannot read config {path}"));
    }

    let user_config = shellexpand::tilde("~/.config/obfsck/secrets.yaml").into_owned();
    if let Ok(content) = std::fs::read_to_string(&user_config) {
        // Only use user config if it has meaningful content (not just an empty scaffold)
        let trimmed = content.trim();
        if !trimmed.is_empty() && trimmed != "groups: {}\ncustom: []" {
            return Ok(content);
        }
    }

    Ok(BUNDLED_CONFIG.to_string())
}
