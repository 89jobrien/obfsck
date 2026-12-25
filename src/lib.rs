//! Obfuscator

#![deny(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "analyzer")]
pub const API_DEFAULT_FILTER: &str = "obfsck=info,tower_http=debug,warn";
#[cfg(feature = "analyzer")]
pub const ANALYZER_DEFAULT_FILTER: &str = "obfsck=info,warn";

#[cfg(feature = "analyzer")]
pub mod analyzer;
#[cfg(feature = "analyzer")]
pub mod api;
#[cfg(feature = "analyzer")]
pub mod cli;
#[cfg(feature = "analyzer")]
pub mod clients;
#[cfg(feature = "analyzer")]
mod hook;
#[cfg(feature = "analyzer")]
pub mod logging;
#[cfg(feature = "analyzer")]
pub mod mcp;
#[cfg(feature = "analyzer")]
pub mod scan;
#[cfg(feature = "analyzer")]
pub mod schema;
#[cfg(feature = "analyzer")]
mod session_scan;
#[cfg(feature = "analyzer")]
mod timeutil;
#[cfg(feature = "analyzer")]
mod validate;

pub mod adapters;
pub mod ports;

mod patterns;
pub use patterns::{Pattern, PatternCompileError, PatternSet};

mod helpers;
use helpers::{is_sensitive_path, obfuscate_path_value, shannon_entropy};
pub(crate) mod json_utils;
pub mod suppression;

use regex::Regex;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::OnceLock;

/// Allowlist that supports both exact string matches and glob patterns.
///
/// Entries containing `*` or `?` are treated as glob patterns (matched via
/// `glob_match::glob_match`). All other entries are exact substring matches.
#[derive(Debug, Default, Clone)]
pub struct Allowlist {
    exact: HashSet<String>,
    globs: Vec<String>,
}

impl Allowlist {
    // qual:allow(iosp) reason: "constructor — partitions entries by type; logic and construction are inseparable"
    /// Partitions entries into exact matches and glob patterns.
    pub fn new(entries: impl IntoIterator<Item = String>) -> Self {
        let mut exact = HashSet::new();
        let mut globs = Vec::new();
        for entry in entries {
            if entry.contains('*') || entry.contains('?') {
                globs.push(entry);
            } else {
                exact.insert(entry);
            }
        }
        Self { exact, globs }
    }

    /// Returns true if `value` is an exact match or matches any glob pattern.
    // qual:allow(iosp) reason: "pure boolean short-circuit — || combines two delegate calls, no mixed logic"
    pub fn contains(&self, value: &str) -> bool {
        self.exact.contains(value)
            || self
                .globs
                .iter()
                .any(|pat| glob_match::glob_match(pat, value))
    }

    /// Returns true if `text` contains any exact allowlist entry as a
    /// substring, or if the full `text` matches any glob pattern.
    pub fn matches_line(&self, text: &str) -> bool {
        if self.exact.iter().any(|entry| text.contains(entry.as_str())) {
            return true;
        }
        self.globs
            .iter()
            .any(|pat| glob_match::glob_match(pat, text))
    }

    // qual:allow(iosp) reason: "pure boolean conjunction — && combines two delegate calls, no mixed logic"
    /// Returns whether the allowlist contains no exact or glob entries.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.globs.is_empty()
    }

    /// Return exact entries as a Vec for passing to `Obfuscator::with_allowlist`.
    pub fn exact_entries(&self) -> Vec<String> {
        self.exact.iter().cloned().collect()
    }
}

#[cfg(all(
    feature = "path-policy-home-user-redact",
    feature = "path-policy-non-allowlisted-redact"
))]
compile_error!(
    "path-policy-home-user-redact and path-policy-non-allowlisted-redact are mutually exclusive"
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfuscationLevel {
    Minimal,
    Standard,
    Paranoid,
}

impl ObfuscationLevel {
    /// Parses a case-insensitive obfuscation level name.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "standard" => Some(Self::Standard),
            "paranoid" => Some(Self::Paranoid),
            _ => None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ObfuscationMap {
    pub ips: HashMap<String, String>,
    pub hostnames: HashMap<String, String>,
    pub users: HashMap<String, String>,
    pub containers: HashMap<String, String>,
    pub paths: HashMap<String, String>,
    pub emails: HashMap<String, String>,
    secrets: HashSet<String>,
}

impl ObfuscationMap {
    /// Returns an owned, public snapshot of the current token mappings.
    pub fn export(&self) -> ObfuscationMapExport {
        ObfuscationMapExport::from(self)
    }
}

impl From<&ObfuscationMap> for ObfuscationMapExport {
    fn from(m: &ObfuscationMap) -> Self {
        Self {
            ips: m.ips.clone(),
            hostnames: m.hostnames.clone(),
            users: m.users.clone(),
            containers: m.containers.clone(),
            paths: m.paths.clone(),
            emails: m.emails.clone(),
            secrets_count: m.secrets.len(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ObfuscationMapExport {
    pub ips: HashMap<String, String>,
    pub hostnames: HashMap<String, String>,
    pub users: HashMap<String, String>,
    pub containers: HashMap<String, String>,
    pub paths: HashMap<String, String>,
    pub emails: HashMap<String, String>,
    pub secrets_count: usize,
}

#[derive(Debug, Default, Clone)]
struct Counters {
    ip_internal: usize,
    ip_external: usize,
    host: usize,
    user: usize,
    container: usize,
    email: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenCategory {
    IpInternal,
    IpExternal,
    Host,
    User,
    Container,
    Email,
}

impl TokenCategory {
    fn label(self) -> &'static str {
        match self {
            Self::IpInternal => "IP-INTERNAL",
            Self::IpExternal => "IP-EXTERNAL",
            Self::Host => "HOST",
            Self::User => "USER",
            Self::Container => "CONTAINER",
            Self::Email => "EMAIL",
        }
    }
}

impl Counters {
    fn next(&mut self, cat: TokenCategory) -> usize {
        let c = match cat {
            TokenCategory::IpInternal => &mut self.ip_internal,
            TokenCategory::IpExternal => &mut self.ip_external,
            TokenCategory::Host => &mut self.host,
            TokenCategory::User => &mut self.user,
            TokenCategory::Container => &mut self.container,
            TokenCategory::Email => &mut self.email,
        };
        *c += 1;
        *c
    }
}

fn default_pattern_set() -> PatternSet {
    static PATTERNS: OnceLock<PatternSet> = OnceLock::new();
    PATTERNS.get_or_init(PatternSet::bundled).clone()
}

#[derive(Debug)]
pub struct Obfuscator {
    level: ObfuscationLevel,
    /// When false, structural PII (emails, IPs, users) is skipped even at
    /// standard/paranoid. Secrets are unaffected. Mirrors the `--pii off` CLI flag.
    pii: bool,
    /// Redact usernames at standard as well as paranoid. Paranoid always redacts them.
    redact_users: bool,
    /// Values in this set are never redacted even when they match a pattern.
    /// Supports exact strings and glob patterns (entries with `*` or `?`).
    allowlist: Allowlist,
    pattern_set: PatternSet,
    map: ObfuscationMap,
    counters: Counters,
}

impl Obfuscator {
    /// Creates an obfuscator with bundled patterns and PII redaction enabled.
    pub fn new(level: ObfuscationLevel) -> Self {
        Self {
            level,
            pii: true,
            redact_users: false,
            allowlist: Allowlist::default(),
            pattern_set: default_pattern_set(),
            map: ObfuscationMap::default(),
            counters: Counters::default(),
        }
    }

    /// Disable PII redaction (structural emails, IPs, users). Secrets are unaffected.
    pub fn with_pii(mut self, pii: bool) -> Self {
        self.pii = pii;
        self
    }

    /// Opt in to username redaction below paranoid. Paranoid redacts usernames regardless.
    pub fn with_redact_users(mut self, redact: bool) -> Self {
        self.redact_users = redact;
        self
    }

    /// Replaces the bundled secret patterns used by this obfuscator.
    pub fn with_pattern_set(mut self, pattern_set: PatternSet) -> Self {
        self.pattern_set = pattern_set;
        self
    }

    /// Values in this list will never be redacted even when they match a pattern.
    /// Entries containing `*` or `?` are treated as glob patterns.
    pub fn with_allowlist(mut self, entries: Vec<String>) -> Self {
        self.allowlist = Allowlist::new(entries);
        self
    }

    /// Returns the configured obfuscation level.
    pub fn level(&self) -> ObfuscationLevel {
        self.level
    }

    /// Returns an owned snapshot of mappings accumulated so far.
    pub fn mapping(&self) -> ObfuscationMapExport {
        self.map.export()
    }

    /// Redacts secrets and level-appropriate PII while preserving stable token mappings.
    ///
    /// Lines carrying an inline `obfsck:ignore` marker are passed through
    /// untouched, so credential-shaped fixtures can live in source without an
    /// allowlist entry. A line carrying only the marker also exempts the line
    /// below it. See [`suppression`] for the marker syntax.
    pub fn obfuscate(&mut self, text: &str) -> String {
        if text.is_empty() {
            return text.to_string();
        }

        // Only pay for line-wise processing when a marker is actually present.
        // Otherwise the whole text goes through as one string, which preserves
        // cross-line matching for the common case.
        if suppression::has_marker(text) {
            let mut out = String::with_capacity(text.len());
            let mut tracker = suppression::SuppressionTracker::default();
            // split_inclusive keeps each line's own terminator, so output is
            // byte-identical to the input outside the redacted segments.
            for line in text.split_inclusive('\n') {
                if tracker.is_suppressed(line) {
                    out.push_str(line);
                } else {
                    out.push_str(&self.obfuscate_line(line));
                }
            }
            return out;
        }

        self.obfuscate_line(text)
    }

    /// Redacts like [`Obfuscator::obfuscate`] but ignores `obfsck:ignore` markers.
    ///
    /// For text a model will read. Content that anyone can write to must not be
    /// able to exempt a secret by carrying a marker comment.
    pub fn obfuscate_unmarked(&mut self, text: &str) -> String {
        self.obfuscate_line(text)
    }

    /// Redact a single span of text, with no suppression-marker handling.
    fn obfuscate_line(&mut self, text: &str) -> String {
        if text.is_empty() {
            return text.to_string();
        }

        let mut s: Cow<'_, str> = Cow::Borrowed(text);

        s = Cow::Owned(self.obfuscate_secrets(s.as_ref()));
        if self.level == ObfuscationLevel::Minimal || !self.pii {
            return s.into_owned();
        }

        s = Cow::Owned(self.obfuscate_ips(s.as_ref()));
        s = Cow::Owned(self.obfuscate_emails(s.as_ref()));
        s = Cow::Owned(self.obfuscate_containers(s.as_ref()));

        if self.level == ObfuscationLevel::Paranoid {
            // Paths first so user_re can cleanly redact the username segment
            // without the path processor later stripping its trailing slash.
            s = Cow::Owned(self.obfuscate_paths(s.as_ref()));
            s = Cow::Owned(self.obfuscate_hostnames(s.as_ref()));
            s = Cow::Owned(self.obfuscate_high_entropy(s.as_ref()));
        }

        if self.level == ObfuscationLevel::Paranoid || self.redact_users {
            s = Cow::Owned(self.obfuscate_users(s.as_ref()));
        }

        // Second secrets pass at paranoid: structural passes (paths, hostnames)
        // can reshape text so that secret patterns that matched on the original
        // no longer match. Re-running secrets catches any that survived.
        if self.level == ObfuscationLevel::Paranoid {
            s = Cow::Owned(self.obfuscate_secrets(s.as_ref()));
        }

        s.into_owned()
    }

    // IPv6 private-range bitmasks
    const IPV6_ULA_MASK: u16 = 0xFE00;
    const IPV6_ULA_PREFIX: u16 = 0xFC00;
    const IPV6_LINK_LOCAL_MASK: u16 = 0xFFC0;
    const IPV6_LINK_LOCAL_PREFIX: u16 = 0xFE80;

    fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        let g0 = ip.segments()[0];
        // fc00::/7 — Unique Local Addresses (ULA): first 7 bits == 1111110
        if g0 & Self::IPV6_ULA_MASK == Self::IPV6_ULA_PREFIX {
            return true;
        }
        // fe80::/10 — Link-Local: first 10 bits == 1111111010
        if g0 & Self::IPV6_LINK_LOCAL_MASK == Self::IPV6_LINK_LOCAL_PREFIX {
            return true;
        }
        false
    }

    fn is_private_ipv4(ip: &str) -> bool {
        let mut parts = ip.split('.');
        let a = match parts.next().and_then(|p| p.parse::<u32>().ok()) {
            Some(v) => v,
            None => return false,
        };
        let b = match parts.next().and_then(|p| p.parse::<u32>().ok()) {
            Some(v) => v,
            None => return false,
        };
        let c = match parts.next().and_then(|p| p.parse::<u32>().ok()) {
            Some(v) => v,
            None => return false,
        };
        let d = match parts.next().and_then(|p| p.parse::<u32>().ok()) {
            Some(v) => v,
            None => return false,
        };
        if parts.next().is_some() {
            return false;
        }

        const OCTET_A_SHIFT: u32 = 24;
        const OCTET_B_SHIFT: u32 = 16;
        const OCTET_C_SHIFT: u32 = 8;
        let ip_int = (a << OCTET_A_SHIFT) + (b << OCTET_B_SHIFT) + (c << OCTET_C_SHIFT) + d;
        const PRIVATE_RANGES: &[(u32, u32)] = &[
            (0x0A000000, 0x0AFFFFFF),
            (0xAC100000, 0xAC1FFFFF),
            (0xC0A80000, 0xC0A8FFFF),
            (0x7F000000, 0x7FFFFFFF),
            (0xA9FE0000, 0xA9FEFFFF), // 169.254.0.0/16 link-local (RFC 3927)
        ];

        PRIVATE_RANGES
            .iter()
            .any(|(start, end)| *start <= ip_int && ip_int <= *end)
    }

    fn obfuscate_ips(&mut self, text: &str) -> String {
        let mut s: Cow<'_, str> = Cow::Borrowed(text);
        if ipv4_re().is_match(s.as_ref()) {
            let counters = &mut self.counters;
            let ips = &mut self.map.ips;
            let replaced = ipv4_re()
                .replace_all(s.as_ref(), |caps: &regex::Captures<'_>| {
                    let ip = &caps[0];
                    if self.allowlist.contains(ip) {
                        return ip.to_string();
                    }
                    let cat = if Self::is_private_ipv4(ip) {
                        TokenCategory::IpInternal
                    } else {
                        TokenCategory::IpExternal
                    };
                    get_or_create_token(counters, cat, ip, ips)
                })
                .into_owned();
            s = Cow::Owned(replaced);
        }

        if ipv6_candidate_re().is_match(s.as_ref()) {
            let counters = &mut self.counters;
            let ips = &mut self.map.ips;
            let replaced = ipv6_candidate_re()
                .replace_all(s.as_ref(), |caps: &regex::Captures<'_>| {
                    let ip = &caps[0];
                    let bounded = caps
                        .get(0)
                        .is_some_and(|m| is_word_bounded(s.as_ref(), m.start(), m.end()));
                    if !bounded {
                        return ip.to_string();
                    }
                    let Ok(parsed) = ip.parse::<Ipv6Addr>() else {
                        return ip.to_string();
                    };
                    if self.allowlist.contains(ip) {
                        return ip.to_string();
                    }
                    let cat = if Self::is_private_ipv6(&parsed) {
                        TokenCategory::IpInternal
                    } else {
                        TokenCategory::IpExternal
                    };
                    get_or_create_token(counters, cat, ip, ips)
                })
                .into_owned();
            s = Cow::Owned(replaced);
        }

        s.into_owned()
    }

    fn obfuscate_emails(&mut self, text: &str) -> String {
        if !email_re().is_match(text) {
            return text.to_string();
        }

        let counters = &mut self.counters;
        let emails = &mut self.map.emails;

        email_re()
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let email = &caps[0];
                if self.allowlist.contains(email) {
                    return email.to_string();
                }
                get_or_create_token(counters, TokenCategory::Email, email, emails)
            })
            .into_owned()
    }

    fn obfuscate_containers(&mut self, text: &str) -> String {
        // Single pass: UUID alternative takes priority over plain hex due to leftmost
        // alternation — a UUID is matched whole rather than as individual hex segments.
        let re = container_combined_re();
        if !re.is_match(text) {
            return text.to_string();
        }
        let counters = &mut self.counters;
        let containers = &mut self.map.containers;
        re.replace_all(text, |caps: &regex::Captures<'_>| {
            let id = &caps[0];
            if self.allowlist.contains(id) {
                return id.to_string();
            }
            get_or_create_token(counters, TokenCategory::Container, id, containers)
        })
        .into_owned()
    }

    fn is_system_user(user: &str) -> bool {
        matches!(
            user.to_ascii_lowercase().as_str(),
            "root"
                | "nobody"
                | "daemon"
                | "www-data"
                | "nginx"
                | "postgres"
                | "mysql"
                | "redis"
                | "vscode"
                | "git"
                | "dev"
                | "devloop"
        )
    }

    #[cfg(feature = "legacy-user-scan")]
    fn obfuscate_users(&mut self, text: &str) -> String {
        let mut s: Cow<'_, str> = Cow::Borrowed(text);

        for re in user_res() {
            if !re.is_match(s.as_ref()) {
                continue;
            }

            let counters = &mut self.counters;
            let users = &mut self.map.users;
            let replaced = re
                .replace_all(s.as_ref(), |caps: &regex::Captures<'_>| {
                    let prefix = caps.get(1).map_or("", |m| m.as_str());
                    let user = caps.get(2).map_or("", |m| m.as_str());
                    if self.allowlist.contains(user) {
                        return caps[0].to_string();
                    }
                    if Self::is_system_user(user) {
                        caps[0].to_string()
                    } else {
                        let token = get_or_create_token(counters, TokenCategory::User, user, users);
                        format!("{prefix}{token}")
                    }
                })
                .into_owned();
            s = Cow::Owned(replaced);
        }

        s.into_owned()
    }

    #[cfg(not(feature = "legacy-user-scan"))]
    fn obfuscate_users(&mut self, text: &str) -> String {
        if !user_re().is_match(text) {
            return text.to_string();
        }

        let counters = &mut self.counters;
        let users = &mut self.map.users;
        user_re()
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let user = caps.get(2).map_or("", |m| m.as_str());
                if self.allowlist.contains(user) {
                    return caps[0].to_string();
                }
                if Self::is_system_user(user) {
                    caps[0].to_string()
                } else {
                    let token = get_or_create_token(counters, TokenCategory::User, user, users);
                    format!("{prefix}{token}")
                }
            })
            .into_owned()
    }

    fn obfuscate_paths(&mut self, text: &str) -> String {
        if !path_re().is_match(text) {
            return text.to_string();
        }

        let paths = &mut self.map.paths;
        path_re()
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let path = &caps[0];
                let url = caps
                    .get(0)
                    .is_some_and(|m| in_url_token(text, m.start(), m.end()));
                // A match that runs straight into a `[TOKEN-N]` placeholder (`/Users/[USER-1]`)
                // was redacted on an earlier pass. Re-tokenizing the `/Users/` prefix would
                // strip its trailing separator.
                let placeholder = caps
                    .get(0)
                    .is_some_and(|m| text[m.end()..].starts_with('['));
                if self.allowlist.contains(path) || is_sensitive_path(path) || url || placeholder {
                    return path.to_string();
                }

                paths
                    .entry(path.to_string())
                    .or_insert_with(|| obfuscate_path_value(path))
                    .clone()
            })
            .into_owned()
    }

    fn obfuscate_hostnames(&mut self, text: &str) -> String {
        if !hostname_re().is_match(text) {
            return text.to_string();
        }

        let counters = &mut self.counters;
        let hostnames = &mut self.map.hostnames;

        hostname_re()
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let hostname = &caps[0];
                if self.allowlist.contains(hostname) {
                    return hostname.to_string();
                }
                let m = caps.get(0);
                let rest = m.map_or("", |m| &text[m.end()..]);
                let in_url = m.is_some_and(|m| in_url_token(text, m.start(), m.end()));
                // `f(x)` and `a.b_c` are code, `host/path` is a path or image ref,
                // and anything in a `scheme://` token is a URL. None is a bare host.
                let code_or_ref = rest.starts_with(['(', '_', '/']) || in_url;
                if !is_hostname_candidate(hostname) || code_or_ref {
                    return hostname.to_string();
                }
                match hostname.to_ascii_lowercase().as_str() {
                    "localhost" | "localhost.localdomain" => hostname.to_string(),
                    _ => get_or_create_token(counters, TokenCategory::Host, hostname, hostnames),
                }
            })
            .into_owned()
    }

    const HIGH_ENTROPY_MIN_LEN: usize = 20;
    const HIGH_ENTROPY_THRESHOLD: f64 = 4.5;
    const HIGH_ENTROPY_TRUNCATE_LEN: usize = 10;

    fn obfuscate_high_entropy(&mut self, text: &str) -> String {
        if !high_entropy_candidate_re().is_match(text) {
            return text.to_string();
        }

        high_entropy_candidate_re()
            .replace_all(text, |caps: &regex::Captures<'_>| {
                let s = &caps[0];
                // A candidate right after `/` is a path segment, not a secret.
                let path_segment = caps
                    .get(0)
                    .is_some_and(|m| text[..m.start()].ends_with('/'));
                // `KEY=/path/to/file` is a path value, not a secret. Only a bare
                // identifier on the left of `=/` counts, so `token=abc/...` still scans.
                let path_value = s.split_once("=/").is_some_and(|(key, _)| {
                    !key.is_empty()
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                });
                if !path_segment
                    && !path_value
                    && s.len() >= Self::HIGH_ENTROPY_MIN_LEN
                    && shannon_entropy(s) > Self::HIGH_ENTROPY_THRESHOLD
                {
                    // Check allowlist before redacting
                    if self.allowlist.contains(s) {
                        return s.to_string();
                    }
                    let mut truncated = s
                        .chars()
                        .take(Self::HIGH_ENTROPY_TRUNCATE_LEN)
                        .collect::<String>();
                    truncated.push_str("...");
                    self.map.secrets.insert(truncated);
                    "[REDACTED-HIGH-ENTROPY]".to_string()
                } else {
                    s.to_string()
                }
            })
            .into_owned()
    }

    const SECRET_TRUNCATE_LEN: usize = 20;

    fn obfuscate_secrets(&mut self, text: &str) -> String {
        let mut output: Cow<'_, str> = Cow::Borrowed(text);
        let allowlist = &self.allowlist;
        let secrets = &mut self.map.secrets;

        for pattern in self.pattern_set.patterns() {
            if !pattern.applies_at(self.level, self.pii)
                || !pattern.regex().is_match(output.as_ref())
            {
                continue;
            }

            let label = pattern.label();
            let replaced = pattern
                .regex()
                .replace_all(output.as_ref(), |captures: &regex::Captures<'_>| {
                    let matched = &captures[0];
                    if allowlist.contains(matched) {
                        return matched.to_string();
                    }
                    let mut truncated = matched
                        .chars()
                        .take(Self::SECRET_TRUNCATE_LEN)
                        .collect::<String>();
                    truncated.push_str("...");
                    secrets.insert(truncated);
                    format!("[REDACTED-{label}]")
                })
                .into_owned();
            output = Cow::Owned(replaced);
        }
        output.into_owned()
    }
}

/// True when the match is not glued to a larger word on either side, so
/// `d::e` inside `std::env` is not read as an IPv6 address.
fn is_word_bounded(text: &str, start: usize, end: usize) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let before = text[..start].chars().next_back();
    let after = text[end..].chars().next();
    !before.is_some_and(is_word) && !after.is_some_and(is_word)
}

/// True when the match sits in a whitespace-delimited token that contains
/// `://`, so it is part of a URL rather than free text.
fn in_url_token(text: &str, start: usize, end: usize) -> bool {
    let token_start = text[..start]
        .char_indices()
        .rev()
        .find(|(_, c)| c.is_whitespace())
        .map_or(0, |(i, c)| i + c.len_utf8());
    let token_end = text[end..]
        .char_indices()
        .find(|(_, c)| c.is_whitespace())
        .map_or(text.len(), |(i, _)| end + i);
    text[token_start..token_end].contains("://")
}

/// Extensions that look like a top-level domain. `lib.rs` and `db.env` are
/// files, not hosts.
const FILE_EXTENSIONS: &[&str] = &[
    "rs", "toml", "yaml", "yml", "json", "md", "env", "lock", "txt", "log", "py", "sh", "go", "js",
    "ts", "nu", "conf", "cfg", "ini", "pem", "lua", "c", "h", "cpp", "java", "rb", "html", "css",
    "xml",
];

/// A host needs an alphabetic top-level label that is not a file extension,
/// so version numbers such as `0.2.0` and `1.25` are not read as hosts.
fn is_hostname_candidate(hostname: &str) -> bool {
    let tld = hostname.rsplit('.').next().unwrap_or(hostname);
    let tld = tld.to_ascii_lowercase();
    tld.bytes().all(|b| b.is_ascii_alphabetic()) && !FILE_EXTENSIONS.contains(&tld.as_str())
}

fn get_or_create_token(
    counters: &mut Counters,
    category: TokenCategory,
    original: &str,
    mapping: &mut HashMap<String, String>,
) -> String {
    if let Some(existing) = mapping.get(original) {
        return existing.clone();
    }

    let n = counters.next(category);
    let token = format!("[{}-{}]", category.label(), n);
    mapping.insert(original.to_string(), token.clone());
    token
}

/// Redacts one text value and returns the redacted output with its token mappings.
pub fn obfuscate_text(text: &str, level: ObfuscationLevel) -> (String, ObfuscationMapExport) {
    let mut obfuscator = Obfuscator::new(level);
    let out = obfuscator.obfuscate(text);
    (out, obfuscator.mapping())
}

/// Redacts an alert message and all field values with one shared mapping.
pub fn obfuscate_alert(
    output: Option<&str>,
    output_fields: Option<&HashMap<String, String>>,
    level: ObfuscationLevel,
) -> (
    Option<String>,
    Option<HashMap<String, String>>,
    ObfuscationMapExport,
) {
    let mut obfuscator = Obfuscator::new(level);

    let out = output.map(|s| obfuscator.obfuscate(s));
    let fields = output_fields.map(|m| {
        m.iter()
            .map(|(k, v)| (k.clone(), obfuscator.obfuscate(v)))
            .collect::<HashMap<_, _>>()
    });

    (out, fields, obfuscator.mapping())
}

#[derive(Debug, Clone, Copy)]
pub struct SecretPatternDef {
    pub name: &'static str,
    pub group: Option<&'static str>,
    pub pattern: &'static str,
    pub label: &'static str,
    pub paranoid_only: bool,
    pub min_level: Option<ObfuscationLevel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretPatternError {
    pub name: &'static str,
    pub error: String,
}

mod secrets {
    use super::ObfuscationLevel;
    use super::SecretPatternDef;
    include!(concat!(env!("OUT_DIR"), "/secrets.rs"));
}
pub use secrets::SECRET_PATTERN_DEFS;

static SECRET_PATTERN_ERRORS: OnceLock<Vec<SecretPatternError>> = OnceLock::new();

/// Returns cached compilation errors for bundled secret patterns.
pub fn secret_pattern_errors() -> &'static [SecretPatternError] {
    SECRET_PATTERN_ERRORS.get_or_init(|| {
        default_pattern_set()
            .diagnostics()
            .iter()
            .filter_map(|diagnostic| {
                let definition = SECRET_PATTERN_DEFS
                    .iter()
                    .find(|definition| definition.name == diagnostic.name())?;
                Some(SecretPatternError {
                    name: definition.name,
                    error: diagnostic.message().to_string(),
                })
            })
            .collect()
    })
}

/// Helper to create a `OnceLock`-backed static regex.
macro_rules! static_regex {
    ($name:ident, $pattern:expr) => {
        fn $name() -> &'static Regex {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new($pattern).expect(concat!("static regex: ", stringify!($name)))
            })
        }
    };
}

static_regex!(
    ipv4_re,
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
);
static_regex!(ipv6_candidate_re, r"(?i)[0-9a-f]*:[0-9a-f:]+");
static_regex!(
    email_re,
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
);
// UUID alternative first — dashes prevent overlap with plain hex segments.
static_regex!(
    container_combined_re,
    r"\b(?:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|[a-f0-9]{12,64})\b"
);

#[cfg(feature = "legacy-user-scan")]
#[allow(clippy::unwrap_used)] // Static regexes — patterns are compile-time constants.
fn user_res() -> &'static [Regex] {
    static RES: OnceLock<Vec<Regex>> = OnceLock::new();
    RES.get_or_init(|| {
        vec![
            Regex::new(r"(?i)(user=)([A-Za-z0-9._-]+)").unwrap(),
            Regex::new(r"(?i)(uid=)(\d+)").unwrap(),
            Regex::new(r"(?i)(User )([A-Za-z0-9._-]+)").unwrap(),
            Regex::new(r"(?i)(by user )([A-Za-z0-9._-]+)").unwrap(),
        ]
    })
}

#[cfg(not(feature = "legacy-user-scan"))]
static_regex!(
    user_re,
    r"(?i)(user=|uid=|username=|--username\s+|by user |/users/|/home/)([A-Za-z0-9._-]*[A-Za-z0-9])"
);
static_regex!(
    path_re,
    r"(?i)(?:[a-z]:\\[^\s]+|[a-z]:/[^\s]+|\\\\[^\\\s]+\\[^\\\s]+(?:\\[^\\\s]+)*|/[\w./-]+)"
);
static_regex!(
    hostname_re,
    r"\b[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+\b"
);
static_regex!(high_entropy_candidate_re, r"\b[A-Za-z0-9+/=_-]{20,}\b");

pub mod yaml_config {
    use indexmap::IndexMap;
    use serde::Deserialize;

    #[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
    #[serde(rename_all = "lowercase")]
    pub enum MinLevel {
        Minimal,
        Standard,
        Paranoid,
    }

    #[derive(Debug, Deserialize)]
    pub struct SecretsConfig {
        pub groups: IndexMap<String, Group>,
        #[serde(default)]
        pub custom: Vec<PatternDef>,
    }

    #[derive(Debug, Deserialize)]
    pub struct Group {
        pub enabled: bool,
        #[serde(default)]
        pub min_level: Option<MinLevel>,
        pub patterns: Vec<PatternDef>,
    }

    impl Group {
        /// Returns true if this group should run at the given obfuscation level.
        pub fn applies_at(&self, level: super::ObfuscationLevel) -> bool {
            if !self.enabled {
                return false;
            }
            match self.min_level {
                None | Some(MinLevel::Minimal) => true,
                Some(MinLevel::Standard) => matches!(
                    level,
                    super::ObfuscationLevel::Standard | super::ObfuscationLevel::Paranoid
                ),
                Some(MinLevel::Paranoid) => level == super::ObfuscationLevel::Paranoid,
            }
        }
    }

    #[derive(Debug, Deserialize)]
    pub struct PatternDef {
        pub name: String,
        pub pattern: String,
        pub label: String,
        #[serde(default)]
        pub paranoid_only: bool,
    }
}
