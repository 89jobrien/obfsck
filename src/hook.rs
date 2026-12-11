//! Claude Code hook handlers that pass model input and output through obfsck.
//!
//! Everything the model reads goes through `redact_for_model`. Unlike the
//! CLI, this path ignores `obfsck:ignore` markers and allowlists. Tool output
//! comes from files and commands that anyone can write to, so a marker in
//! that content must not exempt the secret next to it.

use crate::cli::BUNDLED_CONFIG;
use crate::yaml_config::SecretsConfig;
use crate::{ObfuscationLevel, Obfuscator, PatternSet};
use clap::Subcommand;
use miette::{Context, IntoDiagnostic, Result, miette};
use serde_json::{Value, json};
use std::io::{self, Read, Write};

// Same redaction policy as `obfsck redact --policy model-ingress --level paranoid`.
// Fails closed: a pattern that does not compile is an error, not a pass-through.
pub fn redact_for_model(text: &str) -> Result<String> {
    let config: SecretsConfig = serde_yaml::from_str(BUNDLED_CONFIG)
        .into_diagnostic()
        .wrap_err("failed to parse bundled secrets config")?;
    let pattern_set = PatternSet::from_config(&config);
    if let Some(diagnostic) = pattern_set.diagnostics().iter().next() {
        return Err(miette!("invalid bundled pattern: {diagnostic}"));
    }

    let mut obfuscator = Obfuscator::new(ObfuscationLevel::Paranoid)
        .with_pii(true)
        .with_pattern_set(pattern_set);
    Ok(obfuscator.obfuscate_unmarked(text))
}

#[derive(Debug, Subcommand)]
pub enum HookEvent {
    // Replaces Bash output with its redacted form before the model sees it.
    PostToolUse,
    // Blocks a prompt that contains secret-like text. Prompts cannot be rewritten.
    UserPromptSubmit,
}

pub fn run(event: HookEvent) -> Result<()> {
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .into_diagnostic()
        .wrap_err("failed to read hook payload")?;
    let payload: Value = serde_json::from_str(&raw)
        .into_diagnostic()
        .wrap_err("failed to parse hook payload")?;

    let output = match event {
        HookEvent::PostToolUse => post_tool_use(&payload),
        HookEvent::UserPromptSubmit => user_prompt_submit(&payload),
    };
    if let Some(output) = output {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{output}").into_diagnostic()?;
    }
    Ok(())
}

const WITHHELD: &str = "[obfsck: output withheld, redaction failed]";

// Returns `None` for tools whose output shape is not handled here.
fn post_tool_use(payload: &Value) -> Option<Value> {
    if payload.get("tool_name").and_then(Value::as_str) != Some("Bash") {
        return None;
    }
    // A response that does not match the expected shape is withheld, never passed through.
    let response = redact_bash_response(payload.get("tool_response"))
        .unwrap_or_else(|| json!({"stdout": WITHHELD, "stderr": ""}));
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": response,
        }
    }))
}

fn redact_bash_response(response: Option<&Value>) -> Option<Value> {
    let mut response = response?.clone();
    let fields = response.as_object_mut()?;
    for name in ["stdout", "stderr"] {
        let text = fields.get(name)?.as_str()?;
        let redacted = redact_for_model(text).ok()?;
        fields.insert(name.to_owned(), Value::String(redacted));
    }
    Some(response)
}

fn user_prompt_submit(payload: &Value) -> Option<Value> {
    let prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("");
    let blocked = match redact_for_model(prompt) {
        Ok(redacted) => redacted != prompt,
        Err(_) => true,
    };
    blocked.then(|| {
        json!({
            "decision": "block",
            "reason": "obfsck: this prompt contains secret-like text and was not sent. Resend it with the value removed.",
        })
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn redacts_token_shaped_text() {
        let out = redact_for_model("key=tvly-EXAMPLE0123456789abcdef").expect("redacts");
        assert!(!out.contains("tvly-EXAMPLE0123456789abcdef"));
    }

    #[test]
    fn ignores_suppression_marker() {
        let out = redact_for_model("AKIAIOSFODNN7EXAMPLE // obfsck:ignore").expect("redacts");
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn keeps_line_structure() {
        let out = redact_for_model("one\ntwo\n").expect("redacts");
        assert_eq!(out, "one\ntwo\n");
    }

    #[test]
    fn bash_output_is_replaced_in_place() {
        let payload = json!({
            "tool_name": "Bash",
            "tool_response": {"stdout": "tvly-EXAMPLE0123456789abcdef", "stderr": "", "interrupted": false}
        });
        let out = post_tool_use(&payload).expect("output");
        let stdout = out["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
            .as_str()
            .expect("stdout");
        assert!(!stdout.contains("tvly-EXAMPLE"));
        assert_eq!(
            out["hookSpecificOutput"]["updatedToolOutput"]["interrupted"],
            false
        );
    }

    #[test]
    fn unexpected_bash_shape_is_withheld() {
        let payload = json!({"tool_name": "Bash", "tool_response": "raw text"});
        let out = post_tool_use(&payload).expect("output");
        assert_eq!(
            out["hookSpecificOutput"]["updatedToolOutput"]["stdout"],
            WITHHELD
        );
    }

    #[test]
    fn prompt_with_secret_is_blocked() {
        let out = user_prompt_submit(&json!({"prompt": "use tvly-EXAMPLE0123456789abcdef"}))
            .expect("blocked");
        assert_eq!(out["decision"], "block");
    }

    #[test]
    fn plain_prompt_is_allowed() {
        assert!(user_prompt_submit(&json!({"prompt": "list the files"})).is_none());
    }
}
