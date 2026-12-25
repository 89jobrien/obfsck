//! False-positive suite.
//!
//! Every line in `BENIGN` is text that contains no secret and must pass through
//! `obfuscate_text` unchanged at every obfuscation level. Every line in
//! `SECRETS` must still be redacted. Failures are collected and reported
//! together so one run shows the whole list of offending lines.

use obfsck::{ObfuscationLevel, obfuscate_text};

const LEVELS: [ObfuscationLevel; 3] = [
    ObfuscationLevel::Minimal,
    ObfuscationLevel::Standard,
    ObfuscationLevel::Paranoid,
];

/// Prose, code, config, and log lines that mention credentials or look
/// token-shaped without containing a secret.
const BENIGN: &[&str] = &[
    // Prose that discusses passwords.
    "Reset your password by following the link in the email.",
    "The passwords are hashed with bcrypt before storage.",
    "password policy: must contain a digit",
    "Forgot password? Click here to recover your account.",
    "Set a strong password before continuing.",
    // Rust source that names password fields, methods, and types.
    "let password = input.trim();", // obfsck:ignore
    "fn validate_password(candidate: &str) -> bool {",
    "password_hash: Option<String>,",
    "password: String,",         // obfsck:ignore
    "password: Option<String>,", // obfsck:ignore
    "password: Secret<String>,", // obfsck:ignore
    "if config.password.is_empty() { // obfsck:ignore",
    "const PASSWORD_MIN_LENGTH: usize = 12;",
    "password_field.set_text(&value);",
    "let db_password = std::env::var(\"DB_PASSWORD\")?;",
    "password = std::env::var(\"DB_PASSWORD\").unwrap_or_default();", // obfsck:ignore
    "    pub password: &'static str,",
    // Environment and config references, not values.
    "export PASSWORD_STORE_DIR=$HOME/.password-store",
    "password_file=/etc/secrets/db.env",
    "PASSWORD_FILE=/run/secrets/db_password",
    "password=${DB_PASSWORD}", // obfsck:ignore
    "password: \"{{ vault_db_password }}\"",
    "password: {{ vault_password }}",
    "password=<redacted>", // obfsck:ignore
    "password=********",   // obfsck:ignore
    "password: \"\"",
    // Masked or empty values.
    "Password=***",
    "password = None",
    // System files and commands that mention passwd.
    "cat /etc/passwd",
    "passwd:x:0:0:root:/root:/bin/bash", // obfsck:ignore
    "grep -i password src/config.rs // obfsck:ignore",
    "sudo: password is required for user joe",
    // Identifiers, hashes, and IDs.
    "commit 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39 // obfsck:ignore",
    "request_id=550e8400-e29b-41d4-a716-446655440000 // obfsck:ignore",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 // obfsck:ignore",
    "0x7fff5fbff8c0",
    "#1e1e2e",
    "2026-11-28T14:30:00Z",
    // Paths, URLs, and package versions.
    "/Users/joe/dev/obfsck/src/lib.rs // obfsck:ignore",
    "https://docs.rs/serde/latest/serde/",
    "https://example.com/docs/password-reset",
    "obfsck 0.2.0",
    "target/debug/deps/libserde-3f2a9c1d8e7b6a5f.rlib // obfsck:ignore",
    "image: ghcr.io/org/app:1.2.3",
    "docker run -p 8080:8080 nginx:1.25",
    // Build and log output.
    "Compiling obfsck v0.2.0 (/Users/joe/dev/obfsck) // obfsck:ignore",
    "Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.10s",
    "INFO request completed status=200 latency_ms=12",
    "max_tokens: 1024",
    "memory usage 1048576 bytes",
    "Authorization header uses the Bearer scheme",
    "ANTHROPIC_API_KEY is not set",
    "api_key_name = \"ANTHROPIC_API_KEY\"",
    "SomeVeryLongTypeNameForTestingPurposesOnly",
];

/// Lines that contain a real secret shape and must be redacted at every
/// level. Each entry is the input line and the placeholder that must appear.
const SECRETS: &[(&str, &str)] = &[
    ("DB_PASSWORD=s3cr3t-Database-P4ss!", "REDACTED-PASSWORD"),
    ("password = \"s3cr3t-Database-P4ss!\"", "REDACTED-PASSWORD"),
    ("passwd: correcthorse99", "REDACTED-PASSWORD"), // obfsck:ignore
    (
        "GRAFANA_ADMIN_PASSWORD='hunter22-prod'",
        "REDACTED-PASSWORD",
    ),
    ("DB_PASSWORD=op://vault/db/password", "1PASSWORD-REF"), // obfsck:ignore
    ("password=hunter2", "REDACTED-PASSWORD"),               // obfsck:ignore
    (
        "SECRET_KEY=xK9mL2pQrStUvWxYzAbCdEfGhIj",
        "REDACTED-SECRET-KEY",
    ), // obfsck:ignore
];

/// Returns every benign line that changed, with the output it produced.
fn benign_failures() -> Vec<String> {
    let mut failures = Vec::new();
    for level in LEVELS {
        for line in BENIGN {
            let (out, _) = obfuscate_text(line, level);
            if out != *line {
                failures.push(format!("[{level:?}] {line:?} -> {out:?}"));
            }
        }
    }
    failures
}

#[test]
fn benign_lines_pass_through_unchanged() {
    let failures = benign_failures();
    assert!(
        failures.is_empty(),
        "{} false positive(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn secret_lines_are_still_redacted() {
    let mut misses = Vec::new();
    for level in LEVELS {
        for (line, expected) in SECRETS {
            let (out, _) = obfuscate_text(line, level);
            if !out.contains(expected) {
                misses.push(format!("[{level:?}] {line:?} -> {out:?}"));
            }
        }
    }
    assert!(
        misses.is_empty(),
        "{} missed secret(s):\n{}",
        misses.len(),
        misses.join("\n")
    );
}

#[test]
fn redaction_is_idempotent_on_benign_lines() {
    for level in LEVELS {
        for line in BENIGN {
            let (once, _) = obfuscate_text(line, level);
            let (twice, _) = obfuscate_text(&once, level);
            assert_eq!(once, twice, "not idempotent at {level:?} for {line:?}");
        }
    }
}
