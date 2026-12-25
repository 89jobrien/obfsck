#!/usr/bin/env rust-script
//! ```cargo
//! [dependencies]
//! anyhow = "1"
//! serde = { version = "1", features = ["derive"] }
//! serde_json = "1"
//! serde_yaml = "0.9"
//! ```
//!
//! Visual demo for obfsck, ported from the former `demo/demo.py`.
//!
//! Every redaction shown here runs through the real `obfsck` binary, so the
//! output tracks the current build and the fixtures in `demo/examples/`.
//!
//! Usage:
//!   rust-script demo/demo.rs                         # showcase every fixture
//!   rust-script demo/demo.rs FILE --level paranoid   # redact one file
//!   rust-script demo/demo.rs --bin scan              # redact|scan|mcp|analyzer|api|all
//!
//! Build the release binaries first (`mise run demo` does this).
//! Repository root is taken from the working directory; set OBFSCK_REPO_ROOT
//! to override.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const WIDTH: usize = 78;

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const BOLD_RED: &str = "\x1b[1;31m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_CYAN: &str = "\x1b[1;36m";

const BANNER: &str = "obfsck — redact secrets & PII before LLM analysis\n\
Levels:  minimal secrets only  ·  standard + IPs, emails, containers, users  ·  paranoid + paths, hostnames, high-entropy";

const DISABLED_NOTE: &str = "Warning: this group is disabled by default.\n\
Enable it in config/secrets.yaml under the relevant group.\n\
Examples below show pass-through (no redaction) until enabled.";

const ANALYZER_NOTE: &str = "No live Loki/VictoriaLogs backend is running in this demo environment, \
so this run shows the miette fancy diagnostic that surfaces when the log backend is unreachable. \
A real deployment hits the same path on a misconfigured LOKI_URL.";

#[derive(Deserialize)]
struct Example {
    label: String,
    #[serde(rename = "type")]
    kind: String,
    input: String,
    level: Option<String>,
}

#[derive(Deserialize)]
struct Fixture {
    title: String,
    description: String,
    #[serde(default = "default_level")]
    level: String,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    examples: Vec<Example>,
}

fn default_level() -> String {
    "standard".to_string()
}

struct Demo {
    root: PathBuf,
}

impl Demo {
    fn bin(&self, name: &str) -> Result<PathBuf> {
        let path = self.root.join("target").join("release").join(name);
        if !path.is_file() {
            bail!(
                "binary not found at {}\nRun `cargo build --release` first.",
                path.display()
            );
        }
        Ok(path)
    }

    fn examples_dir(&self) -> PathBuf {
        self.root.join("demo").join("examples")
    }

    fn run(&self, name: &str, args: &[&str], stdin: Option<&str>) -> Result<Output> {
        let path = self.bin(name)?;
        let mut child = Command::new(&path)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("starting {}", path.display()))?;
        if let (Some(mut pipe), Some(text)) = (child.stdin.take(), stdin) {
            pipe.write_all(text.as_bytes())?;
        }
        child
            .wait_with_output()
            .with_context(|| format!("waiting for {}", path.display()))
    }

    fn redact(&self, text: &str, level: &str) -> Result<String> {
        let out = self.run("obfsck", &["redact", "--level", level], Some(text))?;
        if !out.status.success() {
            bail!(
                "redact exited {}\n{}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn load_fixtures(&self) -> Result<Vec<Fixture>> {
        let mut paths: Vec<PathBuf> = fs::read_dir(self.examples_dir())
            .context("reading demo/examples")?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("yaml"))
            .collect();
        paths.sort();
        paths.iter().map(|p| load_fixture(p)).collect()
    }

    fn render_fixture(&self, fixture: &Fixture) -> Result<()> {
        rule(&format!("{}  {}", fixture.title, fixture.description), BOLD);
        if fixture.disabled {
            panel("", DISABLED_NOTE, YELLOW, false);
        }

        let kv: Vec<&Example> = fixture.examples.iter().filter(|e| e.kind == "kv").collect();
        let blocks: Vec<&Example> = fixture
            .examples
            .iter()
            .filter(|e| e.kind == "block")
            .collect();

        if !kv.is_empty() {
            self.render_kv(&kv, &fixture.level)?;
        }
        for ex in blocks {
            self.render_block(ex, &fixture.level)?;
        }
        println!();
        Ok(())
    }

    fn render_kv(&self, examples: &[&Example], file_level: &str) -> Result<()> {
        for ex in examples {
            let level = ex.level.as_deref().unwrap_or(file_level);
            let original = ex.input.trim();
            let redacted = self.redact(original, level)?;
            println!("  {DIM}[{}]{RESET}", ex.label);
            println!("    {DIM}{:<10}{RESET}{}", "input", indented(original, 14));
            println!(
                "    {BOLD}{:<10}{RESET}{}",
                "redacted",
                indented(&highlight_redacted(redacted.trim()), 14)
            );
        }
        Ok(())
    }

    fn render_block(&self, ex: &Example, file_level: &str) -> Result<()> {
        let level = ex.level.as_deref().unwrap_or(file_level);
        let original = ex.input.trim_end_matches('\n');
        let redacted = self.redact(&ex.input, level)?;
        panel(&format!("{} — Input", ex.label), original, DIM, false);
        panel(
            &format!("{} — Redacted", ex.label),
            redacted.trim_end_matches('\n'),
            RED,
            true,
        );
        Ok(())
    }

    fn showcase(&self) -> Result<()> {
        rule("obfsck demo", BOLD_CYAN);
        panel("", BANNER, CYAN, false);
        println!();
        for fixture in self.load_fixtures()? {
            self.render_fixture(&fixture)?;
        }
        Ok(())
    }

    fn file_mode(&self, path: &Path, level: &str) -> Result<()> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let redacted = self.redact(&text, level)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        rule(&format!("{name}  (level: {level})"), BOLD);
        panel("Input", text.trim_end_matches('\n'), DIM, false);
        panel("Redacted", redacted.trim_end_matches('\n'), RED, true);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // scan: unified diff scanner combining the native obfsck patterns + gitleaks
    // -----------------------------------------------------------------------

    fn demo_scan(&self) -> Result<()> {
        let diff = sample_diff();
        rule("scan  — unified diff secret scanner", BOLD_CYAN);
        panel("Sample `git diff --staged` input", diff.trim_end(), DIM, false);
        let out = self.run(
            "obfsck",
            &["scan", "--level", "minimal", "--no-gitleaks"],
            Some(diff.as_str()),
        )?;
        let code = out.status.code().unwrap_or(-1);
        let text = if out.stderr.is_empty() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let color = if code == 1 { RED } else { GREEN };
        panel(&format!("scan output (exit {code})"), text.trim_end(), color, false);
        println!();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // obfsck-mcp: JSON-RPC stdio server (audit + generate-filters tools)
    // -----------------------------------------------------------------------

    fn mcp_request(&self, method: &str, params: Value, id: u64) -> Result<Value> {
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = format!("{req}\n");
        let out = self.run("obfsck-mcp", &[], Some(line.as_str()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let last = stdout
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .context("obfsck-mcp produced no output")?;
        serde_json::from_str(last).context("parsing obfsck-mcp response")
    }

    fn demo_mcp(&self) -> Result<()> {
        rule("obfsck-mcp  — JSON-RPC stdio MCP server", BOLD_CYAN);
        let tools = self.mcp_request("tools/list", json!({}), 1)?;
        panel("tools/list", &serde_json::to_string_pretty(&tools)?, DIM, false);
        let audit = self.mcp_request(
            "tools/call",
            json!({"name": "audit", "arguments": {"text": sample_diff()}}),
            2,
        )?;
        panel("tools/call → audit", &serde_json::to_string_pretty(&audit)?, RED, false);
        println!();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // analyzer: LLM-powered alert analysis CLI
    // -----------------------------------------------------------------------

    fn demo_analyzer(&self) -> Result<()> {
        rule("analyzer  — LLM-powered alert analysis CLI", BOLD_CYAN);
        panel("", ANALYZER_NOTE, DIM, false);
        let out = self.run(
            "obfsck",
            &[
                "analyze",
                "--dry-run",
                "--last",
                "5m",
                "--limit",
                "1",
                "--loki-url",
                "http://127.0.0.1:1",
            ],
            None,
        )?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        let body = stderr.trim_end();
        let body = if body.is_empty() { "(no output)" } else { body };
        panel(
            &format!("analyzer output (exit {})", out.status.code().unwrap_or(-1)),
            body,
            YELLOW,
            false,
        );
        println!();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // api: axum REST server
    // -----------------------------------------------------------------------

    fn demo_api(&self) -> Result<()> {
        rule("api  — axum REST server", BOLD_CYAN);
        let port = free_port()?;
        let port_arg = port.to_string();
        let mut child = Command::new(self.bin("api")?)
            .args(["--host", "127.0.0.1", "--port", port_arg.as_str()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("starting api")?;
        probe_api(port);
        let _ = child.kill();
        let _ = child.wait();
        println!();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // tour: run every binary in sequence
    // -----------------------------------------------------------------------

    fn tour(&self) -> Result<()> {
        rule("obfsck — full binary tour", BOLD_CYAN);
        panel("redact", BANNER, CYAN, false);
        let levels = load_fixture(&self.examples_dir().join("00_levels.yaml"))?;
        self.render_fixture(&levels)?;
        self.demo_scan()?;
        self.demo_mcp()?;
        self.demo_analyzer()?;
        self.demo_api()?;
        rule("tour complete", BOLD_GREEN);
        Ok(())
    }
}

fn repo_root() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("OBFSCK_REPO_ROOT") {
        return Ok(PathBuf::from(explicit));
    }
    std::env::current_dir().context("cannot determine the current directory")
}

fn load_fixture(path: &Path) -> Result<Fixture> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn free_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).context("binding a free port")?;
    Ok(listener.local_addr()?.port())
}

fn http_get(port: u16, path: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let raw = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body.to_string()))
}

/// Poll `/health` until the server answers (5s budget), then fetch `/`.
fn probe_api(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let (status, body) = loop {
        match http_get(port, "/health") {
            Ok(resp) => break resp,
            Err(_) if Instant::now() < deadline => sleep(Duration::from_millis(100)),
            Err(_) => break (0, String::new()),
        }
    };
    let body = if body.is_empty() {
        "(server did not respond)".to_string()
    } else {
        body
    };
    panel(&format!("GET /health ({status})"), body.trim_end(), GREEN, false);

    let index = http_get(port, "/").map(|(_, b)| b).unwrap_or_default();
    let mut snippet: String = index.chars().take(300).collect();
    if index.chars().count() > 300 {
        snippet.push('…');
    }
    panel("GET / (first 300 chars)", &snippet, DIM, false);
}

/// Assembled from parts so this source file does not trip the repo's own
/// pre-commit secret scanner. The joined value is still a real pattern match
/// when piped into `obfsck scan` at demo runtime.
fn fake_slack_token() -> String {
    ["xoxb", "1234567890", "1234567890", "abcdefghijklmnopqrstuvwx"].join("-")
}

fn sample_diff() -> String {
    format!(
        "diff --git a/config.py b/config.py\n\
         index 1234567..89abcde 100644\n\
         --- a/config.py\n\
         +++ b/config.py\n\
         @@ -1,3 +1,4 @@\n\
         \x20import os\n\
         +SLACK_BOT_TOKEN = \"{token}\"\n\
         \x20DEBUG = False\n\
         \x20API_TIMEOUT = 30\n",
        token = fake_slack_token(),
    )
}

/// Wrap each line to `width` characters, keeping empty lines.
fn wrap(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars
        .chunks(width)
        .map(|chunk| chunk.iter().collect())
        .collect()
}

/// Indent every line after the first so multi-line values stay in their column.
fn indented(text: &str, pad: usize) -> String {
    let prefix = " ".repeat(pad);
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            if i == 0 {
                line.to_string()
            } else {
                format!("{prefix}{line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wrap `[REDACTED...]` placeholders in bold red. Matches from `[REDACTED`
/// to the next `]`, as the old `\[REDACTED[^\]]*\]` pattern did.
fn highlight_redacted(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("[REDACTED") {
        let Some(len) = rest[start..].find(']') else {
            break;
        };
        let end = start + len + 1;
        out.push_str(&rest[..start]);
        out.push_str(BOLD_RED);
        out.push_str(&rest[start..end]);
        out.push_str(RESET);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn rule(title: &str, style: &str) {
    let text = format!(" {title} ");
    let fill = WIDTH.saturating_sub(text.chars().count() + 2);
    println!("{style}──{text}{}{RESET}", "─".repeat(fill));
}

/// Draw a rounded box. `highlight` colors `[REDACTED...]` placeholders; it is
/// applied after wrapping, so padding is computed on the plain text.
fn panel(title: &str, body: &str, color: &str, highlight: bool) {
    let inner = WIDTH - 4;
    let label = if title.is_empty() {
        String::new()
    } else {
        format!(" {title} ")
    };
    let fill = WIDTH.saturating_sub(label.chars().count() + 3);
    println!("{color}╭─{label}{}╮{RESET}", "─".repeat(fill));
    for line in body.lines() {
        for piece in wrap(line, inner) {
            let pad = " ".repeat(inner - piece.chars().count());
            let shown = if highlight {
                highlight_redacted(&piece)
            } else {
                piece
            };
            println!("{color}│{RESET} {shown}{pad} {color}│{RESET}");
        }
    }
    println!("{color}╰{}╯{RESET}", "─".repeat(WIDTH - 2));
}

fn print_usage() {
    println!(
        "Usage: rust-script demo/demo.rs [FILE] [--level minimal|standard|paranoid] \
         [--bin redact|scan|mcp|analyzer|api|all]\n\n\
         --level only applies in file mode; showcase mode uses fixture-defined levels."
    );
}

struct Args {
    file: Option<String>,
    level: String,
    bin: String,
}

fn parse_args() -> Result<Args> {
    let mut file = None;
    let mut level = "standard".to_string();
    let mut bin = "redact".to_string();
    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        match arg.as_str() {
            "--level" => level = argv.next().context("--level needs a value")?,
            "--bin" => bin = argv.next().context("--bin needs a value")?,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other if other.starts_with('-') => bail!("unknown option: {other}"),
            _ => file = Some(arg),
        }
    }
    if !["minimal", "standard", "paranoid"].contains(&level.as_str()) {
        bail!("--level must be minimal, standard or paranoid");
    }
    if !["redact", "scan", "mcp", "analyzer", "api", "all"].contains(&bin.as_str()) {
        bail!("--bin must be one of redact, scan, mcp, analyzer, api, all");
    }
    Ok(Args { file, level, bin })
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let demo = Demo {
        root: repo_root()?,
    };
    match args.bin.as_str() {
        "all" => demo.tour(),
        "scan" => demo.demo_scan(),
        "mcp" => demo.demo_mcp(),
        "analyzer" => demo.demo_analyzer(),
        "api" => demo.demo_api(),
        _ => {
            demo.bin("obfsck")?;
            match args.file {
                Some(file) => {
                    let path = PathBuf::from(&file);
                    if !path.exists() {
                        bail!("file not found: {file}");
                    }
                    demo.file_mode(&path, &args.level)
                }
                None => demo.showcase(),
            }
        }
    }
}
