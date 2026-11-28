# obfsck

Redacts secrets and PII from log lines and structured text.

## Install

```bash
cargo install --path .
```

## What it does

- Replaces secrets with labeled tokens (for example `[REDACTED-AWS-KEY]`)
- Obfuscates identifiers with stable mappings (same input => same token)
- Supports privacy levels based on how aggressive redaction should be

## Obfuscation levels

- `Minimal`: secret pattern redaction only
- `Standard`: adds IP, email, container ID, user, and PII obfuscation
- `Paranoid`: adds path, hostname, and high-entropy token redaction

Path obfuscation supports Unix, Windows drive paths, and UNC paths.
Sensitive system paths are preserved.

Preserved path segments include common roots like `home`, `usr`, `etc`,
`windows`, `users`, and `programdata`.

### What each level redacts

| Pattern category | minimal | standard | paranoid |
|-----------------|---------|----------|----------|
| Prefixed API keys & tokens (AWS, GitHub, Stripe, …) | yes | yes | yes |
| Generic `password = …` / `api_key = …` in source | — | — | — |
| IPs, emails, container IDs, usernames | — | yes | yes |
| PII (names, SSN, phone, credit card) | — | yes | yes |
| Paths, hostnames, high-entropy strings | — | — | yes |
| Paranoid-only PII (IBAN, passport, DL) | — | — | yes |

`standard` is the privacy-forward default for sharing logs externally.
`minimal` is safe for internal tooling where structural identifiers are useful.

Generic keyword-anchored patterns (`password = …`, `api_key = …`) live in the
`code_context` group, which is disabled by default because it false-positives
heavily on source code. Enable it in a custom config when scanning `.env`
files, config dumps, or log output rather than code.

## obfsck CLI

Redact secrets and PII from a file or stdin.

```bash
# Stdin -> stdout (default level: minimal — secrets only)
echo "key=sk-ant-api03-ABCDEF..." | obfsck redact

# File input
obfsck redact path/to/logfile.txt

# Write to output file
obfsck redact input.txt --output redacted.txt

# Increase level
obfsck redact input.txt --level standard   # + IPs, emails, usernames, PII
obfsck redact input.txt --level paranoid   # + paths, hostnames, high-entropy

# Audit mode — report findings to stderr while writing redacted output
obfsck redact input.txt --audit

# Custom secrets config (adds to the bundled pattern set)
obfsck redact input.txt --config ~/.config/obfsck/secrets.yaml

# Use only the custom config, dropping the bundled patterns
obfsck redact input.txt --config ~/.config/obfsck/secrets.yaml --replace-patterns
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--level <minimal\|standard\|paranoid>` | `minimal` | Obfuscation level |
| `--output <file>` / `-o` | stdout | Write redacted output to file |
| `--config <path>` / `-c` | automatic lookup | Path to secrets YAML config |
| `--audit` | off | Report per-pattern findings to stderr while writing redacted output |
| `--profile <default\|pii\|full\|paranoid>` | `default` | Apply a pattern-group preset; `pii` raises minimal to standard and `paranoid` forces paranoid level |
| `--pii <on\|off>` | `on` | Enable or suppress PII patterns at standard+ levels |
| `--allowlist <value>` | none | Preserve a value; repeatable |
| `--allowlist-file <path>` | none | Load preserved values from a file |

## `obfsck scan` (pre-commit)

Scans a unified diff for secrets using both obfsck patterns and gitleaks.

```bash
# Pipe a diff
git diff --staged | obfsck scan

# Or let scan capture the staged diff itself
obfsck scan --staged

# Skip gitleaks (obfsck patterns only)
obfsck scan --staged --no-gitleaks

# Require gitleaks instead of skipping it when unavailable
obfsck scan --staged --require-gitleaks

# Set obfuscation level
obfsck scan --staged --level standard
```

Exit codes: `0` clean, `1` findings reported, `2` scanner or git failure.

### Pre-commit hook

The repo ships `just scan-diff`, which pipes the staged diff through
`obfsck scan --no-gitleaks` and then runs `gitleaks protect --staged`. To wire
it into `.githooks/pre-commit` directly:

```bash
#!/bin/sh
git diff --staged | obfsck scan --level minimal
```

Or use `--staged` mode:

```bash
#!/bin/sh
obfsck scan --staged --level minimal
```

The allowlist at `~/.config/obfsck/allowlist` (one entry per line)
skips known false positives like test fixtures.

### `obfsck:ignore`

Test fixtures and examples often contain credential-shaped strings that are not
secrets. Mark the line and both `obfsck redact` and `obfsck scan` leave it alone:

```rust
let key = "AKIAIOSFODNN7EXAMPLE"; // obfsck:ignore
```

The marker is matched as a bare token anywhere in the line, so `#`, `//`, or no
comment sigil all work, and `obfsck: ignore` is equivalent. A word boundary is
required after `ignore` — `obfsck:ignored` is prose and does not suppress.

The whole line is exempt, which is what you want for a fixture: it matches
`gitleaks:allow` and `noqa` semantics. The marker travels with the code, so a
reviewer can see why the value is safe without checking a config file.

#### Marker above the target

A trailing marker has to share a line with the value, which is not always
possible — a bare token in a fixture file cannot carry a comment. A line holding
*only* the marker suppresses the line immediately below it:

```rust
#[obfsck:ignore]
AKIAIOSFODNN7EXAMPLE
```

Only a line with no other text beside the marker reaches down this way. A
trailing marker suppresses its own line and stops there, so marking one fixture
line cannot quietly exempt the line after it. Both forms work with `obfsck
redact` and `obfsck scan`.

Use the allowlist instead when a value should be skipped everywhere, rather than
only on one line.

## obfsck-mcp (MCP server)

JSON-RPC server exposing two tools for IDE and agent integration:

- `audit` — scan text for secret patterns, returns labeled findings
- `generate-filters` — suggest log filter patterns from secret examples

```bash
# Build and install
cargo build --release --bin obfsck-mcp
cp target/release/obfsck-mcp ~/.local/bin/

# The server reads JSON-RPC from stdin and writes to stdout
```

## Alert Analyzer

Fetches alerts from Loki or VictoriaLogs, obfuscates them, and sends
to an LLM for analysis. Behind the `analyzer` feature flag.

```bash
cargo run --bin obfsck -- analyze --last 1h --limit 5 --dry-run
```

The standalone `redact` and `analyzer` binaries are deprecated compatibility aliases.
New scripts should use `obfsck redact` and `obfsck analyze`.

Common options:

```text
-c, --config <path>            Configuration file path
-p, --priority <priority>      Filter by priority
-l, --last <duration>          Time range to query [default: 1h]
-n, --limit <n>                Maximum number of alerts [default: 5]
-d, --dry-run                  Skip LLM analysis, show obfuscated prompt
-s, --store                    Store the generated analysis
-v, --verbose                  Enable verbose output
-j, --json                     Emit JSON output
    --loki-url <url>            Override the Loki endpoint
    --victorialogs-url <url>    Override the VictoriaLogs endpoint
-b, --backend <backend>        Log backend (loki|vm|victorialogs)
```

## Custom config

The bundled `config/secrets.yaml` covers common secret patterns grouped
by category (`ai_apis`, `cloud`, `pii`, `paranoid`, etc.). Each group
supports:

```yaml
groups:
  my_group:
    enabled: true
    min_level: standard   # omit to apply at all levels
    patterns:
      - name: my_token
        pattern: '\bTOK_[A-Za-z0-9]{32}\b'
        label: MY-TOKEN
        paranoid_only: false  # true = only fires at paranoid
```

Lookup order: `--config` flag -> `~/.config/obfsck/secrets.yaml` ->
bundled config. The selected YAML supplies the CLI pattern pass; `Obfuscator`
currently applies compiled bundled definitions afterward as a separate pass.

## Public API

```rust
use obfsck::{obfuscate_text, ObfuscationLevel, Obfuscator};

// One-shot function
let (redacted, map) = obfuscate_text(text, ObfuscationLevel::Standard);

// Stateful obfuscator with allowlist
let mut obfuscator = Obfuscator::new(ObfuscationLevel::Standard)
    .with_allowlist(vec!["10.0.0.1".into()]);
let redacted = obfuscator.obfuscate(text);
```

Exports:

- `obfuscate_text(text, level) -> (String, ObfuscationMapExport)`
- `obfuscate_alert(output, fields, level) -> (Option<String>,
  Option<HashMap<String, String>>, ObfuscationMapExport)`
- `Obfuscator::new(level)` — stateful, supports `.with_allowlist()`
- `ObfuscationLevel::parse("minimal|standard|paranoid")`
- `PatternSet::bundled()` — compile bundled secret definitions
- `PatternSet::from_config(config)` — compile enabled runtime groups and custom patterns
- `PatternSet::{patterns, diagnostics, is_empty}` — inspect compiled patterns and errors
- `Pattern::{name, group, expression, label, min_level, regex, applies_at}` — inspect metadata and gating
- `PatternCompileError::{name, group, message}` — inspect invalid-pattern diagnostics

## Development

```bash
# check / build / test / lint / CI gate
just ci               # or: mise run ci

# individual steps
cargo check
cargo test
cargo clippy --all-targets -- -D warnings
cargo bench            # criterion benchmarks

# formatting
cargo fmt --all
```

## Example output

```text
Before: event_id=evt-001 user=alice src=10.1.1.5 dst=198.51.100.10
        email=alice@corp.example path=/var/lib/app/env.json

After:  event_id=evt-001 user=[USER-1] src=[IP-INTERNAL-1]
        dst=[IP-EXTERNAL-1] email=[EMAIL-1] path=/var/lib/app/[FILE].json
```
