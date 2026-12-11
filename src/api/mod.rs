//! Serves alert analysis, health, history, and cached-result endpoints with Axum.

use crate::analyzer::{AlertAnalyzer, AnalyzerError, load_config};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use miette::Diagnostic;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use thiserror::Error;
use tower_http::cors::CorsLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use tracing::{error, instrument, warn};

mod render;

use render::{html_escape, render_analysis_html};

const DEFAULT_CACHE_TTL_SECS: i64 = 86_400;
const DEFAULT_HEALTH_TIMEOUT: f64 = 3.0;
const MIN_HEALTH_TIMEOUT: f64 = 0.5;
const MAX_HEALTH_TIMEOUT: f64 = 30.0;
const HISTORY_PAGE_LIMIT: usize = 100;
const TIMESTAMP_DISPLAY_LEN: usize = 19;
const API_HISTORY_DEFAULT_LIMIT: usize = 50;
const API_HISTORY_MAX_LIMIT: usize = 500;

#[derive(Debug, Error, Diagnostic)]
pub enum ApiError {
    #[error("analyzer error: {0}")]
    #[diagnostic(code(obfsck::api::analyzer))]
    Analyzer(#[from] AnalyzerError),
    #[error("io error: {0}")]
    #[diagnostic(code(obfsck::api::io))]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    #[diagnostic(code(obfsck::api::json))]
    Json(#[from] serde_json::Error),
    #[error("http error: {0}")]
    #[diagnostic(code(obfsck::api::http))]
    Http(#[from] reqwest::Error),
    #[error("join error: {0}")]
    #[diagnostic(code(obfsck::api::join))]
    Join(String),
    #[error("invalid cache key: {0}")]
    #[diagnostic(
        code(obfsck::api::invalid_cache_key),
        help("cache keys must be a plain hex/alphanumeric string, no path separators")
    )]
    InvalidCacheKey(String),
}

#[derive(Clone, Debug)]
pub struct AppState {
    analyzer: Arc<AlertAnalyzer>,
    backend_name: String,
    cache_dir: PathBuf,
    cache_ttl_secs: i64,
    http_client: reqwest::Client,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    cache_key: String,
    timestamp: String,
    rule: String,
    priority: String,
    hostname: String,
    analysis: Value,
    obfuscated_output: String,
    obfuscation_mapping: Value,
    dedup_count: u64,
    last_seen: String,
}

#[derive(Debug, Deserialize)]
pub struct AnalyzeRequest {
    alert: Option<String>,
    rule: Option<String>,
    priority: Option<String>,
    hostname: Option<String>,
    store: Option<bool>,
    /// Include the original-to-token mapping in the response. Off by default,
    /// because it holds the original IPs, users, hosts and paths.
    show_mapping: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct AnalyzeQuery {
    output: Option<String>,
    rule: Option<String>,
    priority: Option<String>,
    hostname: Option<String>,
    store: Option<String>,
    show_mapping: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HistoryQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct HealthAllQuery {
    timeout: Option<f64>,
}

#[derive(Debug, Serialize)]
struct HealthResp {
    status: String,
    service: String,
}

struct AnalysisPageView<'a> {
    error: Option<String>,
    analysis: &'a Value,
    original_output: &'a str,
    obfuscated_output: &'a str,
    obfuscation_mapping: &'a Value,
    show_mapping: bool,
    cached: bool,
    timestamp: &'a str,
}

/// Builds application state and serves the analysis API on the requested address.
pub async fn run_server(host: String, port: u16) -> Result<(), ApiError> {
    // TODO(roadmap-secure-api): Add auth, restrictive CORS, limits, and redacted-only cache modes.
    let config = load_config(None)?;
    let backend_name = config.storage.backend.to_ascii_lowercase();
    // Construct AlertAnalyzer in a blocking thread: reqwest::blocking::Client
    // creates its own Tokio runtime internally, and dropping it inside an async
    // Tokio context panics. spawn_blocking ensures construction and eventual
    // drop happen off the async runtime.
    let analyzer = Arc::new(
        tokio::task::spawn_blocking(move || AlertAnalyzer::from_config(&config))
            .await
            .map_err(|e| ApiError::Join(e.to_string()))?
            .map_err(ApiError::from)?,
    );
    let cache_dir = std::env::var("ANALYSIS_CACHE_DIR")
        .map(|dir| {
            let expanded = shellexpand::tilde(&dir);
            PathBuf::from(expanded.as_ref())
        })
        .unwrap_or_else(|_| {
            // Default to .cache/obfsck in current directory for development
            // Production should set ANALYSIS_CACHE_DIR explicitly
            PathBuf::from(".cache/obfsck")
        });
    fs::create_dir_all(&cache_dir)?;
    let cache_ttl_secs = std::env::var("ANALYSIS_CACHE_TTL")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_CACHE_TTL_SECS);

    let state = Arc::new(AppState {
        analyzer,
        backend_name,
        cache_dir,
        cache_ttl_secs,
        http_client: reqwest::Client::new(),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/api/health/all", get(health_all))
        .route("/api/analyze", post(analyze_api))
        .route("/analyze", get(analyze_page))
        .route("/history", get(history_page))
        .route("/history/{cache_key}", get(history_detail))
        .route("/api/history", get(api_history))
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(CorsLayer::permissive())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(format!("{host}:{port}"))
        .await
        .map_err(ApiError::Io)?;
    axum::serve(listener, app).await.map_err(ApiError::Io)
}

async fn health() -> Json<HealthResp> {
    Json(HealthResp {
        status: "healthy".to_string(),
        service: "alert-analysis-api".to_string(),
    })
}

async fn health_all(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HealthAllQuery>,
) -> impl IntoResponse {
    let timeout = query
        .timeout
        .unwrap_or(DEFAULT_HEALTH_TIMEOUT)
        .clamp(MIN_HEALTH_TIMEOUT, MAX_HEALTH_TIMEOUT);
    let stack = std::env::var("STACK")
        .ok()
        .unwrap_or_else(|| state.backend_name.clone());

    let mut checks: HashMap<&str, String> = HashMap::new();
    checks.insert(
        "falcosidekick",
        std::env::var("SIDEKICK_HEALTH_URL")
            .unwrap_or_else(|_| "http://sidekick:2801/healthz".to_string()),
    );
    checks.insert(
        "grafana",
        std::env::var("GRAFANA_HEALTH_URL")
            .unwrap_or_else(|_| "http://grafana:3000/api/health".to_string()),
    );

    if matches!(stack.as_str(), "vm" | "victorialogs") {
        checks.insert(
            "victorialogs",
            std::env::var("VICTORIALOGS_HEALTH_URL")
                .unwrap_or_else(|_| "http://victorialogs:9428/health".to_string()),
        );
        checks.insert(
            "victoriametrics",
            std::env::var("VICTORIAMETRICS_HEALTH_URL")
                .unwrap_or_else(|_| "http://victoriametrics:8428/health".to_string()),
        );
    } else {
        checks.insert(
            "loki",
            std::env::var("LOKI_HEALTH_URL")
                .unwrap_or_else(|_| "http://loki:3100/ready".to_string()),
        );
        checks.insert(
            "prometheus",
            std::env::var("PROMETHEUS_HEALTH_URL")
                .unwrap_or_else(|_| "http://prometheus:9090/-/ready".to_string()),
        );
    }

    let mut results = serde_json::Map::new();
    for (name, url) in checks {
        let item = match state
            .http_client
            .get(url)
            .timeout(std::time::Duration::from_secs_f64(timeout))
            .send()
            .await
        {
            Ok(resp) => {
                if resp.status().is_success() {
                    json!({"status": "healthy", "code": resp.status().as_u16()})
                } else {
                    json!({"status": "unhealthy", "code": resp.status().as_u16()})
                }
            }
            Err(err) if err.is_timeout() => json!({"status": "timeout"}),
            Err(err) if err.is_connect() => json!({"status": "unreachable"}),
            Err(err) => json!({"status": "error", "detail": err.to_string()}),
        };
        results.insert(name.to_string(), item);
    }
    results.insert("analysis".to_string(), json!({"status": "healthy"}));

    let statuses: Vec<String> = results
        .values()
        .filter_map(|v| v.get("status").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    let overall = if statuses.iter().all(|s| s == "healthy") {
        "healthy"
    } else if statuses.iter().any(|s| s == "healthy") {
        "degraded"
    } else {
        "unhealthy"
    };

    Json(json!({
        "status": overall,
        "stack": stack,
        "services": results,
        "checked_at": Utc::now().to_rfc3339(),
    }))
}

async fn analyze_api(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AnalyzeRequest>,
) -> impl IntoResponse {
    let show_mapping = payload.show_mapping.unwrap_or(false);
    let Some(alert_text) = payload.alert.clone().filter(|s| !s.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Missing alert data"})),
        )
            .into_response();
    };

    let alert = build_alert(
        alert_text,
        payload.rule.unwrap_or_else(|| "Unknown".to_string()),
        payload.priority.unwrap_or_else(|| "Unknown".to_string()),
        payload.hostname.unwrap_or_else(|| "Unknown".to_string()),
    );

    match analyze_alert_with_config(Arc::clone(&state.analyzer), alert.clone()).await {
        Ok(result) => {
            if payload.store.unwrap_or(false)
                && let Err(e) =
                    store_analysis_with_config(Arc::clone(&state.analyzer), result.clone()).await
            {
                warn!(error = %e, "Failed to store analysis to backend");
            }
            (
                StatusCode::OK,
                Json(json!({
                    "success": true,
                    "analysis": result.get("analysis").cloned().unwrap_or_else(|| json!({})),
                    "obfuscation_mapping": response_mapping(&result, show_mapping),
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
    }
}

// qual:allow(iosp) reason: "async web handler — I/O boundary orchestrating request parsing, analysis, and rendering"
async fn analyze_page(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AnalyzeQuery>,
) -> impl IntoResponse {
    let output = query.output.unwrap_or_default();
    let rule = query.rule.unwrap_or_else(|| "Unknown".to_string());
    let priority = query.priority.unwrap_or_else(|| "Unknown".to_string());
    let hostname = query.hostname.unwrap_or_else(|| "Unknown".to_string());
    let store = parse_boolish(query.store.as_deref(), true);
    let show_mapping = parse_boolish(query.show_mapping.as_deref(), false);

    if output.is_empty() {
        return Html(render_analysis_html(&AnalysisPageView {
            error: Some("No alert output provided. Use ?output=...".to_string()),
            analysis: &json!({}),
            original_output: "",
            obfuscated_output: "",
            obfuscation_mapping: &json!({}),
            show_mapping,
            cached: false,
            timestamp: &Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        }));
    }

    let cache_key = get_cache_key(&output, &rule);
    if let Ok(Some(cached)) = get_cached_analysis(&state, &cache_key) {
        return Html(render_analysis_html(&AnalysisPageView {
            error: None,
            analysis: &cached.analysis,
            original_output: &output,
            obfuscated_output: &cached.obfuscated_output,
            obfuscation_mapping: &cached.obfuscation_mapping,
            show_mapping,
            cached: true,
            timestamp: &cached.timestamp,
        }));
    }

    let alert = build_alert(
        output.clone(),
        rule.clone(),
        priority.clone(),
        hostname.clone(),
    );
    let result = match analyze_alert_with_config(Arc::clone(&state.analyzer), alert).await {
        Ok(r) => r,
        Err(err) => {
            return Html(render_analysis_html(&AnalysisPageView {
                error: Some(err.to_string()),
                analysis: &json!({}),
                original_output: &output,
                obfuscated_output: "",
                obfuscation_mapping: &json!({}),
                show_mapping,
                cached: false,
                timestamp: &Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            }));
        }
    };

    if store
        && result.pointer("/analysis/error").is_none()
        && let Err(e) =
            store_analysis_with_config(Arc::clone(&state.analyzer), result.clone()).await
    {
        warn!(error = %e, "Failed to store analysis to backend");
    }

    if let Err(e) = save_to_cache(
        &state.cache_dir,
        &cache_key,
        &result,
        &rule,
        &priority,
        &hostname,
    ) {
        warn!(error = %e, cache_key = %cache_key, "Failed to save to cache");
    }

    let analysis = result.get("analysis").cloned().unwrap_or_else(|| json!({}));
    let obfuscated_output = result
        .pointer("/obfuscated_alert/output")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mapping = result
        .get("obfuscation_mapping")
        .cloned()
        .unwrap_or_else(|| json!({}));

    Html(render_analysis_html(&AnalysisPageView {
        error: None,
        analysis: &analysis,
        original_output: &output,
        obfuscated_output: &obfuscated_output,
        obfuscation_mapping: &mapping,
        show_mapping,
        cached: false,
        timestamp: &Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
}

async fn history_page(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let analyses = list_cached_analyses(&state, HISTORY_PAGE_LIMIT).unwrap_or_default();
    let mut rows = String::new();

    for a in analyses {
        let key = html_escape(&a.cache_key);
        let timestamp = html_escape(
            &a.timestamp
                .chars()
                .take(TIMESTAMP_DISPLAY_LEN)
                .collect::<String>(),
        );
        let rule = html_escape(&a.rule);
        let priority = html_escape(&a.priority);
        let hostname = html_escape(&a.hostname);
        let severity = html_escape(&a.severity);
        let color = match a.severity.as_str() {
            "critical" => "#f2495c",
            "high" => "#ff9830",
            "medium" => "#fade2a",
            "low" => "#73bf69",
            _ => "#8e8e8e",
        };
        rows.push_str(&format!(
            "<tr onclick=\"window.location='/history/{key}'\" style=\"cursor:pointer;\"><td>{timestamp}</td><td>{rule}</td><td>{priority}</td><td style=\"color:{color};font-weight:bold;\">{severity}</td><td>{hostname}</td><td>{}</td></tr>",
            a.dedup_count
        ));
    }

    Html(format!(
        "<!DOCTYPE html><html><head><title>Analysis History</title><style>body{{font-family:-apple-system,sans-serif;background:#111217;color:#d8d9da;padding:40px;}}h1{{color:#ff9830;}}table{{width:100%;border-collapse:collapse;margin-top:20px;}}th,td{{padding:12px;text-align:left;border-bottom:1px solid #2c3235;}}th{{background:#1f2129;color:#73bf69;}}tr:hover{{background:#1f2129;}}a{{color:#3274d9;text-decoration:none;}}</style></head><body><div><a href='/'>← Back to API</a></div><h1>Analysis History</h1><p>{} cached analyses</p><table><tr><th>Timestamp</th><th>Rule</th><th>Priority</th><th>AI Severity</th><th>Hostname</th><th>Seen</th></tr>{rows}</table></body></html>",
        rows.matches("<tr ").count()
    ))
}

async fn history_detail(
    State(state): State<Arc<AppState>>,
    Path(cache_key): Path<String>,
) -> impl IntoResponse {
    match get_cached_analysis(&state, &cache_key) {
        Ok(Some(cached)) => Html(render_analysis_html(&AnalysisPageView {
            error: None,
            analysis: &cached.analysis,
            // Not stored: the original alert text is never written to the cache.
            original_output: "",
            obfuscated_output: &cached.obfuscated_output,
            obfuscation_mapping: &cached.obfuscation_mapping,
            show_mapping: false,
            cached: true,
            timestamp: &cached.timestamp,
        }))
        .into_response(),
        _ => (StatusCode::NOT_FOUND, "Analysis not found").into_response(),
    }
}

async fn api_history(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HistoryQuery>,
) -> impl IntoResponse {
    let limit = query
        .limit
        .unwrap_or(API_HISTORY_DEFAULT_LIMIT)
        .clamp(1, API_HISTORY_MAX_LIMIT);
    match list_cached_analyses(&state, limit) {
        Ok(items) => Json(items).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        )
            .into_response(),
    }
}

async fn index(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let cached_count = match fs::read_dir(&state.cache_dir) {
        Ok(iter) => iter.filter_map(Result::ok).count(),
        Err(_) => 0,
    };

    Html(format!(
        "<!DOCTYPE html><html><head><title>Analysis API</title><style>body{{font-family:-apple-system,sans-serif;background:#111217;color:#d8d9da;padding:40px;}}h1{{color:#ff9830;}}h2{{color:#73bf69;margin-top:24px;}}code{{background:#2a2d35;padding:2px 8px;border-radius:4px;}}pre{{background:#1f2129;padding:20px;border-radius:8px;overflow-x:auto;}}a{{color:#3274d9;}}.stat{{display:inline-block;background:#1f2129;padding:15px 25px;border-radius:8px;margin-right:15px;}}.stat-value{{font-size:2em;color:#73bf69;}}</style></head><body><h1>Alert Analysis API</h1><p>AI-powered security alert analysis with privacy protection.</p><div style='margin:30px 0;'><div class='stat'><div class='stat-value'>{cached_count}</div><div>Cached Analyses</div></div><a href='/history' style='background:#3274d9;color:white;padding:15px 25px;border-radius:8px;text-decoration:none;'>View History</a></div><h2>Endpoints</h2><h3>GET /analyze</h3><pre>GET /analyze?output=&lt;alert_text&gt;&amp;rule=&lt;rule_name&gt;&amp;priority=&lt;priority&gt;&amp;hostname=&lt;host&gt;</pre><h3>POST /api/analyze</h3><pre>{{\n  \"alert\": \"alert output text\",\n  \"rule\": \"rule name\",\n  \"priority\": \"Critical\",\n  \"hostname\": \"host\",\n  \"store\": true\n}}</pre><h3>GET /health</h3><p>Health check endpoint.</p><h3>GET /api/health/all</h3><p>Aggregate health check for all services.</p></body></html>"
    ))
}

fn build_alert(output: String, rule: String, priority: String, hostname: String) -> Value {
    json!({
        "output": output,
        "_labels": {
            "rule": rule,
            "priority": priority,
            "hostname": hostname,
            "source": "syscall"
        },
        "_timestamp": Utc::now().to_rfc3339(),
    })
}

/// A validated cache key: only ASCII alphanumerics, hyphens, and underscores.
/// Prevents path traversal via user-controlled URL segments.
#[derive(Debug, Clone)]
struct CacheKey(String);

impl CacheKey {
    fn new(s: &str) -> Result<Self, ApiError> {
        if s.is_empty()
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ApiError::InvalidCacheKey(s.to_string()));
        }
        Ok(Self(s.to_string()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

fn cache_file(cache_dir: &FsPath, key: &CacheKey) -> PathBuf {
    cache_dir.join(format!("{}.json", key.as_str()))
}

fn get_cached_analysis(state: &AppState, cache_key: &str) -> Result<Option<CacheEntry>, ApiError> {
    let key = CacheKey::new(cache_key)?;
    let path = cache_file(&state.cache_dir, &key);

    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let entry: CacheEntry = serde_json::from_str(&text)?;

    if let Ok(ts) = DateTime::parse_from_rfc3339(&entry.timestamp) {
        let age = Utc::now()
            .signed_duration_since(ts.with_timezone(&Utc))
            .num_seconds();
        if age > state.cache_ttl_secs {
            return Ok(None);
        }
    }

    // Do not write back on cache hits — avoids TOCTOU race when multiple
    // processes check the same alert simultaneously.  dedup_count and
    // last_seen are informational metadata; their absence on a read-only
    // hit does not affect cache correctness.
    Ok(Some(entry))
}

/// Returns the mapping for an API response. The mapping holds original values,
/// so it is included only when the caller asked for it.
fn response_mapping(result: &Value, include: bool) -> Value {
    if !include {
        return json!({});
    }
    result
        .get("obfuscation_mapping")
        .cloned()
        .unwrap_or_else(|| json!({}))
}

fn save_to_cache(
    cache_dir: &FsPath,
    cache_key: &str,
    result: &Value,
    rule: &str,
    priority: &str,
    hostname: &str,
) -> Result<(), ApiError> {
    let key = CacheKey::new(cache_key)?;
    let path = cache_file(cache_dir, &key);
    let entry = CacheEntry {
        cache_key: cache_key.to_string(),
        timestamp: Utc::now().to_rfc3339(),
        rule: rule.to_string(),
        priority: priority.to_string(),
        hostname: hostname.to_string(),
        analysis: result.get("analysis").cloned().unwrap_or_else(|| json!({})),
        obfuscated_output: result
            .pointer("/obfuscated_alert/output")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        // Not stored: the mapping holds original IPs, users, hosts and paths,
        // and a cache file outlives the request that made it.
        obfuscation_mapping: json!({}),
        dedup_count: 1,
        last_seen: Utc::now().to_rfc3339(),
    };

    fs::write(path, serde_json::to_string_pretty(&entry)?)?;
    Ok(())
}

#[derive(Debug, Serialize)]
struct HistoryItem {
    cache_key: String,
    timestamp: String,
    rule: String,
    priority: String,
    hostname: String,
    severity: String,
    dedup_count: u64,
    last_seen: String,
}

fn list_cached_analyses(state: &AppState, limit: usize) -> Result<Vec<HistoryItem>, ApiError> {
    let mut files: Vec<_> = fs::read_dir(&state.cache_dir)?
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();

    files.sort_by_key(|e| {
        e.metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    files.reverse();

    let mut out = Vec::new();
    for entry in files.into_iter().take(limit) {
        let text = match fs::read_to_string(entry.path()) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let parsed: CacheEntry = match serde_json::from_str(&text) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let severity = parsed
            .analysis
            .pointer("/risk/severity")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_ascii_lowercase();

        out.push(HistoryItem {
            cache_key: parsed.cache_key,
            timestamp: parsed.timestamp,
            rule: parsed.rule,
            priority: parsed.priority,
            hostname: parsed.hostname,
            severity,
            dedup_count: parsed.dedup_count,
            last_seen: parsed.last_seen,
        });
    }

    Ok(out)
}

/// Parses common truthy query values, using `default` only when the value is absent.
pub fn parse_boolish(value: Option<&str>, default: bool) -> bool {
    match value {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        None => default,
    }
}

/// Normalizes volatile timestamps, identifiers, container IDs, and IPs for cache deduplication.
pub fn normalize_output(output: &str) -> String {
    let mut normalized = output.split_whitespace().collect::<Vec<_>>().join(" ");

    normalized = re_iso_ts().replace_all(&normalized, "[TIME]").into_owned();
    normalized = re_unix_ts()
        .replace_all(&normalized, "[TIMESTAMP]")
        .into_owned();
    normalized = re_plain_dt()
        .replace_all(&normalized, "[TIME]")
        .into_owned();
    normalized = re_ids().replace_all(&normalized, "$1=[ID]").into_owned();
    normalized = re_container_id()
        .replace_all(&normalized, "$1=[CID]")
        .into_owned();
    normalized = re_ip_port().replace_all(&normalized, "[IP]").into_owned();

    normalized
}

/// Returns a stable 16-character cache key for normalized output and its rule.
pub fn get_cache_key(output: &str, rule: &str) -> String {
    let content = format!("{}:{}", normalize_output(output), rule);
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    let hex = format!("{digest:x}");
    hex.chars().take(16).collect()
}

#[instrument(skip(analyzer, alert), fields(has_alert = !alert.is_null()))]
async fn analyze_alert_with_config(
    analyzer: Arc<AlertAnalyzer>,
    alert: Value,
) -> Result<Value, ApiError> {
    tokio::task::spawn_blocking(move || {
        Ok::<Value, AnalyzerError>(analyzer.analyze_alert(&alert, false))
    })
    .await
    .map_err(|e| {
        error!(error = %e, "Blocking task join error");
        ApiError::Join(e.to_string())
    })?
    .map_err(ApiError::from)
}

async fn store_analysis_with_config(
    analyzer: Arc<AlertAnalyzer>,
    result: Value,
) -> Result<(), ApiError> {
    tokio::task::spawn_blocking(move || analyzer.store_analysis(&result))
        .await
        .map_err(|e| ApiError::Join(e.to_string()))?
        .map_err(ApiError::from)
}

fn re_iso_ts() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Safety: static regex literal — compile failure is a bug, not a runtime condition.
        #[allow(clippy::expect_used)]
        Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{4})?")
            .expect("iso ts regex")
    })
}

fn re_unix_ts() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Safety: static regex literal — compile failure is a bug, not a runtime condition.
    #[allow(clippy::expect_used)]
    RE.get_or_init(|| Regex::new(r"\b\d{10,13}(\.\d+)?\b").expect("unix ts regex"))
}

fn re_plain_dt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Safety: static regex literal — compile failure is a bug, not a runtime condition.
    #[allow(clippy::expect_used)]
    RE.get_or_init(|| Regex::new(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}").expect("plain dt regex"))
}

fn re_ids() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Safety: static regex literal — compile failure is a bug, not a runtime condition.
        #[allow(clippy::expect_used)]
        Regex::new(r"(user_uid|user_loginuid|pid|ppid|gid|tid|res)=\d+").expect("ids regex")
    })
}

fn re_container_id() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Safety: static regex literal — compile failure is a bug, not a runtime condition.
    #[allow(clippy::expect_used)]
    RE.get_or_init(|| Regex::new(r"(container_id)=[a-f0-9]{8,64}").expect("cid regex"))
}

fn re_ip_port() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Safety: static regex literal — compile failure is a bug, not a runtime condition.
    #[allow(clippy::expect_used)]
    RE.get_or_init(|| Regex::new(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?").expect("ip regex"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_rejects_path_traversal() {
        // A cache_key containing ".." must be rejected before reaching cache_file().
        // This test will fail until CacheKey validation is implemented.
        assert!(CacheKey::new("../../etc/passwd").is_err());
    }

    #[test]
    fn cache_key_rejects_slash() {
        assert!(CacheKey::new("foo/bar").is_err());
    }

    #[test]
    fn cache_key_accepts_hex_string() {
        assert!(
            CacheKey::new("a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2")
                .is_ok()
        );
    }

    #[test]
    fn cache_key_accepts_alphanumeric() {
        assert!(CacheKey::new("abc123").is_ok());
    }

    /// Compile-time proof that Arc<AlertAnalyzer> satisfies Send + 'static,
    /// which is required for spawn_blocking. If AlertAnalyzer ever gains a
    /// non-Send field this will fail at compile time.
    #[test]
    fn alert_analyzer_arc_is_send_static() {
        fn assert_send_static<T: Send + 'static>() {}
        assert_send_static::<Arc<AlertAnalyzer>>();
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod mapping_exposure_tests {
    use super::*;

    fn result_with_mapping() -> Value {
        json!({
            "analysis": {"summary": "example"},
            "obfuscated_alert": {"output": "src=[IP-1]"},
            "obfuscation_mapping": {
                "ips": {"10.1.2.3": "[IP-1]"},
                "users": {"alice": "[USER-1]"}
            }
        })
    }

    #[test]
    fn response_omits_mapping_by_default() {
        assert_eq!(response_mapping(&result_with_mapping(), false), json!({}));
    }

    #[test]
    fn response_includes_mapping_when_requested() {
        let body = response_mapping(&result_with_mapping(), true);
        assert_eq!(body["ips"]["10.1.2.3"], "[IP-1]");
    }

    #[test]
    fn cache_entry_never_stores_mapping() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = get_cache_key("src=10.1.2.3", "RuleA");
        save_to_cache(
            dir.path(),
            &key,
            &result_with_mapping(),
            "RuleA",
            "High",
            "host1",
        )
        .expect("save");
        let path = cache_file(dir.path(), &CacheKey::new(&key).expect("key"));
        let entry: Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
        assert_eq!(entry["obfuscation_mapping"], json!({}));
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod raw_alert_storage_tests {
    use super::*;
    use render::render_analysis_html;

    #[test]
    fn cache_file_never_contains_raw_alert_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let raw = "sshd session user=alice src=10.9.8.7 token=RAW-MARKER-VALUE";
        let obfuscated = "sshd session user=[USER-1] src=[IP-1] token=[REDACTED-GENERIC]";
        let key = get_cache_key(raw, "RuleA");
        save_to_cache(
            dir.path(),
            &key,
            &json!({
                "analysis": {"summary": "example"},
                "obfuscated_alert": {"output": obfuscated},
                "obfuscation_mapping": {}
            }),
            "RuleA",
            "High",
            "host1",
        )
        .expect("save");
        let path = cache_file(dir.path(), &CacheKey::new(&key).expect("key"));
        let text = std::fs::read_to_string(path).expect("read");
        for secret in ["alice", "10.9.8.7", "RAW-MARKER-VALUE"] {
            assert!(
                !text.contains(secret),
                "raw value {secret} was stored: {text}"
            );
        }
        assert!(
            text.contains("[USER-1]"),
            "obfuscated output should be stored"
        );
    }

    #[test]
    fn existing_entries_with_original_output_still_load() {
        // Entries written before this change still hold original_output. They
        // must keep loading, and the field is ignored.
        let old = json!({
            "cache_key": "abc",
            "timestamp": Utc::now().to_rfc3339(),
            "original_output": "user=alice src=10.9.8.7",
            "rule": "RuleA",
            "priority": "High",
            "hostname": "host1",
            "analysis": {},
            "obfuscated_output": "user=[USER-1]",
            "obfuscation_mapping": {},
            "dedup_count": 1,
            "last_seen": Utc::now().to_rfc3339()
        });
        let entry: CacheEntry = serde_json::from_value(old).expect("old entry parses");
        assert_eq!(entry.obfuscated_output, "user=[USER-1]");
    }

    #[test]
    fn history_view_omits_original_alert_section() {
        let html = render_analysis_html(&AnalysisPageView {
            error: None,
            analysis: &json!({}),
            original_output: "",
            obfuscated_output: "user=[USER-1] src=[IP-1]",
            obfuscation_mapping: &json!({}),
            show_mapping: false,
            cached: true,
            timestamp: "2026-11-28 10:00:00",
        });
        assert!(!html.contains("Original Alert"), "original section shown");
        assert!(
            html.contains("What Was Sent to AI"),
            "obfuscated section missing"
        );
        assert!(html.contains("user=[USER-1]"));
    }
}
