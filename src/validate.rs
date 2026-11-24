//! Live, read-only validation of credential-shaped tokens.
//!
//! Each distinct token gets one identity request to its own provider. Keys are
//! sent in headers over HTTPS and never placed on a command line. Only status
//! counts are printed, so token text never reaches stdout or stderr.

use clap::Args;
use miette::{Context, IntoDiagnostic, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

// Prefix and body rules per provider. Providers without a read-only identity
// endpoint are counted but never sent anywhere.
pub(crate) struct Provider {
    pub(crate) name: &'static str,
    pub(crate) prefix: &'static str,
    pub(crate) alnum_only: bool,
}

pub(crate) const PROVIDERS: &[Provider] = &[
    Provider {
        name: "github",
        prefix: "ghp_",
        alnum_only: true,
    },
    Provider {
        name: "anthropic",
        prefix: "sk-ant-",
        alnum_only: false,
    },
    Provider {
        name: "google",
        prefix: "AIza",
        alnum_only: false,
    },
    Provider {
        name: "tavily",
        prefix: "tvly-",
        alnum_only: false,
    },
    Provider {
        name: "aws-key-id",
        prefix: "AKIA",
        alnum_only: true,
    },
];

const NOT_CHECKABLE: &str = "not-checkable";
const TRANSPORT_ERROR: &str = "transport-error";

/// Arguments accepted by the validate command.
#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Input file to scan. Reads from stdin if omitted.
    input: Option<PathBuf>,

    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 20)]
    timeout: u64,
}

/// Collects distinct tokens that start with `prefix`.
pub(crate) fn tokens(text: &str, prefix: &str, alnum_only: bool) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        let end = after
            .find(|c: char| {
                let body_char =
                    c.is_ascii_alphanumeric() || (!alnum_only && (c == '_' || c == '-'));
                !body_char
            })
            .unwrap_or(after.len());
        if end > 0 {
            found.insert(format!("{prefix}{}", &after[..end]));
        }
        rest = after;
    }
    found
}

/// Sends one read-only identity request and returns only the HTTP status.
pub(crate) fn check(client: &reqwest::blocking::Client, provider: &str, token: &str) -> String {
    let request = match provider {
        "github" => client
            .get("https://api.github.com/user")
            .header("Authorization", format!("token {token}")),
        "anthropic" => client
            .get("https://api.anthropic.com/v1/models")
            .header("x-api-key", token)
            .header("anthropic-version", "2023-06-01"),
        "google" => client
            .get("https://generativelanguage.googleapis.com/v1beta/models")
            .header("x-goog-api-key", token),
        "tavily" => client
            .get("https://api.tavily.com/usage")
            .bearer_auth(token),
        _ => return NOT_CHECKABLE.to_string(),
    };
    match request.send() {
        Ok(response) => response.status().as_u16().to_string(),
        // The error text can carry the request URL, so only a fixed label is kept.
        Err(_) => TRANSPORT_ERROR.to_string(),
    }
}

/// Builds the HTTP client shared by every identity request.
pub(crate) fn http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent("obfsck-validate")
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .into_diagnostic()
        .wrap_err("cannot build HTTP client")
}

/// Run the validate command and return its process exit code.
///
/// Exits 1 when any key is accepted (HTTP 200), so scripts can act on a live
/// credential. Exits 0 otherwise.
pub fn run_from_args(args: ValidateArgs) -> Result<i32> {
    let text = match args.input.as_deref() {
        Some(path) => std::fs::read_to_string(path)
            .into_diagnostic()
            .wrap_err_with(|| format!("cannot read '{}'", path.display()))?,
        None => {
            let mut buffer = String::new();
            io::stdin()
                .read_to_string(&mut buffer)
                .into_diagnostic()
                .wrap_err("cannot read stdin")?;
            buffer
        }
    };

    let client = http_client(args.timeout)?;

    let mut live = 0usize;
    for provider in PROVIDERS {
        let found = tokens(&text, provider.prefix, provider.alnum_only);
        if found.is_empty() {
            continue;
        }
        let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
        for token in &found {
            let status = check(&client, provider.name, token);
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
            "{}: distinct={} statuses: {}",
            provider.name,
            found.len(),
            summary.join(", ")
        );
    }

    Ok(i32::from(live > 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_distinct_github_tokens_and_stops_at_non_alnum() {
        // obfsck:ignore
        let text = "a ghp_fake0000 b ghp_fake0000, ghp_other1 c";
        let found = tokens(text, "ghp_", true);
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn keeps_underscore_and_dash_in_body_when_not_alnum_only() {
        // obfsck:ignore
        let text = "x tvly-abc_def-ghi y";
        let found = tokens(text, "tvly-", false);
        assert_eq!(
            found.iter().next().map(String::as_str),
            Some("tvly-abc_def-ghi")
        );
    }

    #[test]
    fn empty_body_is_not_a_token() {
        assert!(tokens("prefix ghp_ and nothing", "ghp_", true).is_empty());
    }
}
