# obfsck

Rust crate for obfuscating/redacting sensitive data in log text before LLM analysis.

## Commands

```bash
mise run check          # cargo check
mise run build          # cargo build
mise run test           # cargo test
mise run lint           # clippy -D warnings
mise run fix            # cargo clippy --fix
mise run ci             # lint + test + build
mise run format         # cargo fmt --all
mise run format-check   # fmt check only
cargo bench             # criterion benchmarks
```

## Architecture

- `src/lib.rs` — public API: redaction functions, `Obfuscator`, and pattern types
- `src/patterns/mod.rs` — `Pattern`, `PatternSet`, and pattern diagnostics
- `config/secrets.yaml` — authoritative bundled secret definitions compiled by `build.rs`
- `src/cli.rs` — canonical `obfsck redact` / `obfsck analyze` / `obfsck scan` routing
- `src/helpers.rs` — path/entropy utilities
- `src/analyzer/` — alert fetching + LLM analysis (behind `analyzer` feature)
- `src/api/` — axum REST server (behind `analyzer` feature)
- `src/clients/` — Loki / VictoriaLogs backends (behind `analyzer` feature)
- `src/schema.rs` — BAML schema for structured LLM output
- `src/scan.rs` — unified-diff secret scanner engine (`obfsck scan`)
- `src/bin/obfsck.rs` — canonical CLI entry point
- `src/bin/redact.rs` — deprecated redaction compatibility alias
- `src/bin/analyzer.rs` — deprecated analyzer compatibility alias
- `src/bin/scan.rs` — deprecated scan compatibility alias
- `src/bin/api.rs` — HTTP API server
- `src/bin/mcp.rs` — MCP JSON-RPC server (`obfsck-mcp`)

## Features

- `analyzer` (default) — enables all binaries and the axum server
- `legacy-user-scan` — alternate user scanning heuristic
- `path-policy-home-user-redact` — redact home-dir user segments
- `path-policy-non-allowlisted-redact` — redact all non-allowlisted path segments

**Gotcha:** `path-policy-home-user-redact` and `path-policy-non-allowlisted-redact` are
mutually exclusive — enabling both is a compile error.

## Environment Variables

Copy `.envrc.example` → `.envrc`. Key vars:

```text
RUST_LOG=obfsck=info,tower_http=debug   # log level
LOG_FORMAT=pretty|json                  # pretty for dev, json for prod sim
LOG_DIR=~/logs/obfsck                   # enable file logging
ANTHROPIC_API_KEY=...                   # required for analyzer LLM calls
LOKI_URL=http://localhost:3100          # log backend
VICTORIALOGS_URL=http://localhost:9428  # alternate backend
```

## Running Binaries

```bash
cargo run --bin obfsck -- redact --level standard < input.txt
obfsck redact input.txt                    # installed canonical binary
obfsck redact input.txt -o redacted.txt    # file → file
cat input.txt | obfsck redact              # stdin → stdout
cargo run --bin obfsck -- analyze --last 1h --limit 5 --dry-run
mise run logs           # API server with pretty logs
mise run baml:dry-run   # Analyzer without LLM calls (inspect prompt)
```

## Pattern Sources — Critical Dual-Location Gotcha

Secret patterns live in **one place**: `config/secrets.yaml`. `build.rs` generates Rust into
Cargo's `OUT_DIR` and `src/lib.rs` includes it at compile time — do not edit generated output.

`~/.config/obfsck/secrets.yaml` **replaces** the YAML selected for the CLI pattern pass, and
the compiled-in bundled definitions are not applied afterward. `Obfuscator::with_pattern_set`
documents this directly ("Replaces the bundled secret patterns"). A custom config that defines
fewer patterns therefore redacts fewer secrets — verified: with a minimal custom config,
`aws_key=AKIA…` passes through untouched.

## Documentation Gates

`site/` is published to GitHub Pages, so drift is user-visible. Two gates run in
CI (`site` job) and in `just ci`. The repo's `.githooks/pre-push` also runs them via
`just site-check`, but the global pre-push hook does not call repo hooks, so a push
does not run this check locally unless taskit's pre-push includes it:

- `just site-validate` — tag balance, JSON validity, internal links
  (`rust-script scripts/validate-site.rs`)
- `just site-cli-help` — `site/cli.html` must match the real `--help` output
  (`rust-script scripts/gen-cli-help.rs --check`)

After changing any flag, doc comment, or subcommand, run `just site-update` to
rewrite the captured help and re-validate. Do not hand-edit the help blocks in
`site/cli.html`; they are generated, and `--check` fails on the difference.

**Gotcha:** a doc comment on a clap `Parser`/`Args` struct becomes its `--help`
text. Keep internal rationale in `//` comments, not `///`, or it leaks into
user-facing help.

## Issue Tracking

Work items are tracked in `.ctx/HANDOFF.obfsck.obfsck.yaml` and
`.ctx/godmode/tasks.yaml`. Check dependency fields before starting chained work.

## Pre-commit Hook

The global pre-commit hook runs the repo's `.githooks/pre-commit` first (`cargo check --workspace`,
then `just scan-diff`). `just scan-diff` pipes the staged diff through `obfsck scan` and then
gitleaks. The global hook also runs its own obfsck and gitleaks scans on the staged diff, plus
`taskit check lint --affected` for Rust changes. Fallbacks extract added lines and use
`obfsck redact --level minimal`, then the deprecated `redact` binary.

**`obfsck scan` is canonical.** The standalone `scan` binary is a deprecated compatibility shim
that warns and forwards; do not add new invocations of it. There is no `obfsck-scan` binary — do
not reference that name.

### Suppressing False Positives on Test Fixtures

Credential-shaped test data trips the hook. Three mechanisms, in order of preference:

1. **Inline marker — preferred.** Append `obfsck:ignore` to the line:

   ```text
   let key = "AKIAIOSFODNN7EXAMPLE"; // obfsck:ignore
   ```

   The whole line is then exempt from redaction and from scan findings. The token is
   matched as a bare token anywhere in the line, so `#`, `//`, or no sigil all work.
   A word boundary is required after `ignore`, so `obfsck:ignored` does **not** count.
   Honored by both `obfsck redact` and `obfsck scan`.

   When the value cannot carry a comment, put the marker on the line above it:

   ```text
   #[obfsck:ignore]
   AKIAIOSFODNN7EXAMPLE
   ```

   Only a line with no other text beside the marker suppresses the line below;
   a trailing marker suppresses only its own line.

2. **Repo-local allowlist** — `.obfsck.toml` `[allowlist] patterns`. Loaded by
   `obfsck scan` only; the `redact` CLI does not read it.
3. **Global allowlist** — `~/.config/obfsck/allowlist`, one entry per line. Honored by both.

Prefer the inline marker over an allowlist entry: the justification travels with the code,
so a reviewer can see why the value is safe without cross-referencing a config file.

## Pattern Sources — Audit Pass

`SECRET_PATTERN_DEFS` (compiled from `config/secrets.yaml` via `build.rs`) is the authoritative
pattern set. Do NOT also iterate YAML config groups in the same audit pass — that double-counts
every hit.

## MCP Binary

The MCP server binary is `obfsck-mcp` (not `mcp`): `cargo build --bin obfsck-mcp`.
Install to PATH for `mcpipe --scan` auto-discovery (`PathBinaryScanner` in mcpipe).

## devloop / Standup Notes

- `devloop git analyze` requires an InsightProvider not yet wired in the CLI — returns error.
  Synthesize standups from `git log` directly.
- `op run --env-file=$HOME/.secrets` does not expand `$HOME` — use literal path
  `/Users/joe/.secrets`.

**sccache gotcha:** `cargo build` may report `(0 crates compiled)` even when it recompiled via cache hit — don't treat this as a no-op. Check `strings target/release/redact | grep <pattern>` to verify embedded content.

## Pattern Development Workflow

```bash
just audit-levels           # smoke-test all three levels against mixed_sample.txt
just probe-pii-minimal      # assert PII is NOT redacted at minimal
just probe-pii-standard     # assert PII IS redacted at standard
just probe-paranoid         # assert paranoid_only patterns fire only at paranoid
```

**`just` preferred over `mise run`** — has additional recipes (`audit-levels`, `probe-*`,
`test-golden`, `update-goldens`, `redact-stdin`). Run `just --list` to see all.

## Pattern Regex Gotchas

- `\w` does NOT match base64 `+` or `/` — use `[A-Za-z0-9+/_-]` for base64-encoded tokens
  (e.g. HashiCorp Vault `hvs.`/`hvb.` tokens).
- Context-anchored patterns (keyword + generic N-char payload) carry high FP risk — prefer
  prefix-anchored patterns. Mark context-only patterns `paranoid_only: true` or put them in
  the disabled `code_context` group.

## Scanning Claude Session Files

Session `.jsonl` files live at `~/.claude/projects/-Users-joe-dev-obfsck/*.jsonl`.
Scan them for leaked secrets: `obfsck redact --level paranoid --audit <file>`.
`[REDACTED-*]` placeholders in output mean the pre-commit hook already caught them — expected.
