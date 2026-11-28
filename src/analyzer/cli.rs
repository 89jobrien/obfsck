use clap::Parser;
use serde_json::Value;
use tracing::{debug, error, info, warn};

use super::{AlertAnalyzer, Result, load_config};

const SEPARATOR: &str = "======================================================================";

/// Options accepted by the alert analysis command.
#[derive(Debug, Parser, Clone)]
#[command(name = "alert-analyzer", version)]
#[command(about = "Alert Analyzer - LLM-powered security alert analysis")]
pub struct CliArgs {
    /// Path to analyzer config YAML. Lookup order: explicit path →
    /// ~/.config/obfsck/analyzer.yaml → bundled config.
    #[arg(short = 'c', long = "config")]
    pub config: Option<String>,

    /// Only analyze alerts with this priority, e.g. high or critical.
    #[arg(short = 'p', long = "priority")]
    pub priority: Option<String>,

    /// How far back to fetch alerts, as a duration such as 1h or 24h.
    #[arg(short = 'l', long = "last", default_value = "1h")]
    pub last: String,

    /// Maximum number of alerts to fetch and analyze.
    #[arg(short = 'n', long = "limit", default_value_t = 5)]
    pub limit: usize,

    /// Build and print the LLM prompt without calling the API.
    #[arg(short = 'd', long = "dry-run", default_value_t = false)]
    pub dry_run: bool,

    /// Persist successful analyses to the result cache. Ignored with --dry-run.
    #[arg(short = 's', long = "store", default_value_t = false)]
    pub store: bool,

    /// Log the obfuscation token summary for each analyzed alert.
    #[arg(short = 'v', long = "verbose", default_value_t = false)]
    pub verbose: bool,

    /// Emit results as JSON instead of rendered text.
    #[arg(short = 'j', long = "json", default_value_t = false)]
    pub json: bool,

    /// Include the original-to-token mapping in --json output. The mapping holds
    /// original IPs, users, hosts and paths, so it is left out by default.
    #[arg(long = "show-mapping", default_value_t = false)]
    pub show_mapping: bool,

    /// Override the Loki URL. Implies the loki backend.
    #[arg(long = "loki-url")]
    pub loki_url: Option<String>,

    /// Override the VictoriaLogs URL. Implies the victorialogs backend.
    #[arg(long = "victorialogs-url")]
    pub victorialogs_url: Option<String>,

    /// Log backend to query: loki or victorialogs.
    #[arg(short = 'b', long = "backend")]
    pub backend: Option<String>,
}

/// Applies CLI overrides, analyzes matching alerts, and returns the process exit code.
pub fn run_from_args(args: CliArgs) -> Result<i32> {
    let mut config = load_config(args.config.as_deref())?;

    if let Some(backend) = args.backend {
        config.storage.backend = backend;
    }
    if let Some(url) = args.loki_url {
        config.loki.url = url;
        config.storage.backend = "loki".to_string();
    }
    if let Some(url) = args.victorialogs_url {
        config.victorialogs.url = url;
        config.storage.backend = "victorialogs".to_string();
    }

    if !config.analysis.enabled {
        warn!("Analysis is disabled in config. Set analysis.enabled=true to enable");
        return Ok(1);
    }

    let analyzer = AlertAnalyzer::from_config(&config)?;
    info!(duration = %args.last, "Fetching alerts");
    let alerts = analyzer.fetch_alerts(args.priority.as_deref(), &args.last, args.limit)?;

    if alerts.is_empty() {
        info!("No alerts found matching criteria");
        return Ok(0);
    }

    info!(count = alerts.len(), "Analyzing alerts");
    let results = analyzer.analyze_batch(&alerts, args.dry_run, args.store);

    if args.json {
        let results: Vec<Value> = results
            .into_iter()
            .map(|result| {
                if args.show_mapping {
                    result
                } else {
                    redact_mapping(result)
                }
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        for result in &results {
            print_analysis(result, args.verbose);
        }
    }

    Ok(0)
}

fn print_analysis(result: &Value, verbose: bool) {
    let analysis = result
        .get("analysis")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    if let Some(err) = analysis.get("error").and_then(Value::as_str) {
        error!(error = %err, "Analysis failed");
        if let Some(fallback) = analysis.get("fallback_mitre") {
            warn!(fallback = %fallback, "Using fallback MITRE tactics");
        }
        return;
    }

    println!("{SEPARATOR}");
    println!("SECURITY ALERT ANALYSIS");
    println!("{SEPARATOR}");

    println!(
        "attack vector: {}",
        analysis
            .get("attack_vector")
            .and_then(Value::as_str)
            .unwrap_or("N/A")
    );

    let mitre = analysis
        .get("mitre_attack")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    println!(
        "mitre tactic: {}",
        mitre.get("tactic").and_then(Value::as_str).unwrap_or("N/A")
    );
    println!(
        "mitre technique: {} - {}",
        mitre
            .get("technique_id")
            .and_then(Value::as_str)
            .unwrap_or("N/A"),
        mitre
            .get("technique_name")
            .and_then(Value::as_str)
            .unwrap_or("N/A")
    );

    let risk = analysis
        .get("risk")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    println!(
        "risk severity: {}",
        risk.get("severity")
            .and_then(Value::as_str)
            .unwrap_or("N/A")
    );
    println!(
        "risk confidence: {}",
        risk.get("confidence")
            .and_then(Value::as_str)
            .unwrap_or("N/A")
    );
    println!(
        "risk impact: {}",
        risk.get("impact").and_then(Value::as_str).unwrap_or("N/A")
    );

    let summary = analysis
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("N/A");
    println!("summary: {summary}");

    if verbose && let Some(mapping) = result.get("obfuscation_mapping").and_then(Value::as_object) {
        let ips = mapping
            .get("ips")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        let users = mapping
            .get("users")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        let emails = mapping
            .get("emails")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        let hostnames = mapping
            .get("hostnames")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        let containers = mapping
            .get("containers")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);

        debug!(
            ips,
            users, emails, hostnames, containers, "Obfuscation token summary"
        );
    }

    println!("{SEPARATOR}");
}

/// Replaces the original-to-token mapping in a result with an empty object,
/// keeping the key so the JSON shape does not change.
fn redact_mapping(mut result: Value) -> Value {
    if let Some(object) = result.as_object_mut()
        && object.contains_key("obfuscation_mapping")
    {
        object.insert("obfuscation_mapping".to_string(), serde_json::json!({}));
    }
    result
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod mapping_output_tests {
    use super::redact_mapping;
    use serde_json::json;

    #[test]
    fn json_output_drops_mapping_values() {
        let result = json!({
            "obfuscated_prompt": "src=[IP-1]",
            "obfuscation_mapping": {"ips": {"10.1.2.3": "[IP-1]"}}
        });
        let out = redact_mapping(result);
        assert_eq!(out["obfuscation_mapping"], json!({}));
        assert_eq!(out["obfuscated_prompt"], "src=[IP-1]");
    }

    #[test]
    fn results_without_mapping_are_unchanged() {
        let result = json!({"note": "Dry run"});
        assert_eq!(redact_mapping(result.clone()), result);
    }
}
