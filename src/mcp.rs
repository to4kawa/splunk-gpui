//! Minimal Splunk MCP client (streamable HTTP, JSON-RPC).
//!
//! Connection is configured explicitly: env vars
//! `SPLUNK_GPUI_MCP_URL` / `SPLUNK_GPUI_MCP_TOKEN` (Bearer) as the base,
//! with the settings UI overrides applied on top. When the endpoint is
//! behind Cloudflare Access, `SPLUNK_GPUI_CF_ACCESS_CLIENT_ID` /
//! `SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET` are sent as `CF-Access-Client-Id` /
//! `CF-Access-Client-Secret` headers on every request — but only when BOTH
//! are set; with exactly one set, neither header is sent (see
//! [`CF_ACCESS_PAIR_WARNING`]). initialize + notifications/initialized,
//! then tools/call.
//! Credentials never leave this module (never logged or returned).
//!
//! HTTP failures are classified into short, friendly messages (see
//! [`classify_http_failure`] / [`classify_transport_error`]) instead of
//! dumping the response body: redirects are not followed, so a Cloudflare
//! Access login redirect (302) is observable as an auth error.
//!
//! Generic extra request headers can be supplied via the
//! `SPLUNK_GPUI_MCP_EXTRA_HEADERS` env var or the settings drawer
//! ([`McpOverrides::extra_headers`]). Env format: if the trimmed value
//! starts with `{`, it is a JSON object of string values, e.g.
//! `{"X-Foo":"bar"}`; otherwise it is newline-separated `Name: value`
//! lines (split at the FIRST `:`; name and value are trimmed; blank
//! lines and lines starting with `#` are ignored), e.g.
//! `X-Foo: bar`. Header names must be RFC 7230 tokens and must not be
//! reserved names (Authorization, Content-Type, …); values must not
//! contain CR/LF/NUL or other control chars except tab, and must not
//! be empty. Extra header values are secrets: they are never logged,
//! persisted to settings.json, or included in error messages (see
//! [`redact_credentials`]).

use serde_json::{json, Map, Value};
use std::time::Duration;

const USER_AGENT: &str = "splunk-gpui/0.1.0";
const PROTOCOL_VERSION: &str = "2025-03-26";
const HTTP_TIMEOUT_SECS: u64 = 180;

/// Shown (settings drawer / status) when exactly one of the Cloudflare
/// Access client ID / secret is set. Neither header is sent in that case.
pub const CF_ACCESS_PAIR_WARNING: &str =
    "CF-Access-Client-Id と Secret は両方設定してください";

/// Tools the search flow depends on; checked via `tools/list` before the
/// first search and by the connection test.
pub const REQUIRED_TOOLS: [&str; 4] = [
    "splunk_run_query",
    "splunk_submit_query",
    "splunk_get_query_results",
    "splunk_cancel_query",
];

/// Extract tool names from a `tools/list` result
/// (`result["tools"][*]["name"]`). Malformed entries are ignored.
pub fn tool_names_from_list(result: &Value) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(tools) = result.get("tools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                names.push(name.to_string());
            }
        }
    }
    names
}

/// [`REQUIRED_TOOLS`] entries not present in `names`, in REQUIRED_TOOLS order.
pub fn missing_required_tools(names: &[String]) -> Vec<&'static str> {
    REQUIRED_TOOLS
        .iter()
        .copied()
        .filter(|required| !names.iter().any(|n| n == required))
        .collect()
}

/// Japanese warning listing the missing required tools, or `None` when
/// `missing` is empty.
pub fn missing_tools_warning(missing: &[&str]) -> Option<String> {
    if missing.is_empty() {
        None
    } else {
        Some(format!(
            "⚠ MCPサーバーに必要なツールがありません: {}（検索が失敗する可能性があります）",
            missing.join(", ")
        ))
    }
}

/// Server identity from the `initialize` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

/// Parse [`ServerInfo`] from an `initialize` result (`serverInfo.name`,
/// `serverInfo.version`, `protocolVersion`); missing/empty fields fall
/// back to `"?"`.
pub fn parse_server_info(result: &Value) -> ServerInfo {
    let field = |v: Option<&Value>| -> String {
        let s = v.and_then(Value::as_str).unwrap_or("").trim();
        if s.is_empty() {
            "?".to_string()
        } else {
            s.to_string()
        }
    };
    let server_info = result.get("serverInfo");
    ServerInfo {
        name: field(server_info.and_then(|si| si.get("name"))),
        version: field(server_info.and_then(|si| si.get("version"))),
        protocol_version: field(result.get("protocolVersion")),
    }
}

/// Cloudflare Access login redirect / HTML login page.
const CF_ACCESS_AUTH_REQUIRED: &str =
    "Cloudflare Access の認証が必要です（CF-Access-Client-Id / Secret を確認してください）";
/// 401/403 that carries Cloudflare Access signals.
const CF_ACCESS_DENIED: &str =
    "Cloudflare Access denied: Cloudflare Access の認証に失敗しました（CF-Access-Client-Id / Secret を確認してください）";
/// Plain 401/403 from the Splunk MCP server itself.
const SPLUNK_AUTH_FAILED: &str =
    "Splunk MCP の認証に失敗しました（トークンを確認してください）";

#[derive(Clone, Default)]
pub struct Config {
    pub url: String,
    /// Full Authorization header value (e.g. `Bearer <token>`), if any.
    pub authorization: Option<String>,
    /// Cloudflare Access client ID (`CF-Access-Client-Id` header), if any.
    /// Credential: never logged, persisted, or included in error messages.
    pub cf_access_client_id: Option<String>,
    /// Cloudflare Access client secret (`CF-Access-Client-Secret` header),
    /// if any. Credential: never logged, persisted, or included in errors.
    pub cf_access_client_secret: Option<String>,
    /// Generic extra request headers sent on every request. Values are
    /// secrets: never logged or included in error messages.
    pub extra_headers: Vec<(String, String)>,
}

/// Session-scoped MCP connection overrides (e.g. from the settings UI).
/// `None`/empty fields fall back to the environment variables.
#[derive(Clone, Default)]
pub struct McpOverrides {
    pub url: Option<String>,
    pub authorization: Option<String>,
    pub cf_access_client_id: Option<String>,
    pub cf_access_client_secret: Option<String>,
    /// Extra request headers (settings drawer). Merged per name
    /// (case-insensitive) on top of the env-var headers: a same-name
    /// override replaces the env entry, new names are appended.
    pub extra_headers: Vec<(String, String)>,
}

fn trimmed_nonempty(v: &str) -> Option<String> {
    let t = v.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn env_trimmed(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(|s| trimmed_nonempty(&s))
}

/// Header names that must not be supplied as generic extra headers
/// (compared case-insensitively). These are managed by dedicated
/// fields / sent by the client itself; the CF-Access pair keeps its
/// dedicated fields and pair rule unchanged.
const RESERVED_HEADER_NAMES: &[&str] = &[
    "Authorization",
    "Content-Type",
    "Accept",
    "Mcp-Session-Id",
    "User-Agent",
    "Host",
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "CF-Access-Client-Id",
    "CF-Access-Client-Secret",
];

fn is_reserved_header_name(name: &str) -> bool {
    RESERVED_HEADER_NAMES.iter().any(|r| r.eq_ignore_ascii_case(name))
}

fn is_header_token_char(b: u8) -> bool {
    // RFC 7230 `tchar`: "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." /
    // "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA
    matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        || b.is_ascii_alphanumeric()
}

/// Validate a generic extra header name. The name is trimmed first; it
/// must be non-empty, consist only of RFC 7230 token chars, and not be
/// a reserved name (case-insensitive). The error message is Japanese
/// and contains at most the header name, never a value.
pub fn validate_header_name(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("ヘッダー名が空です".to_string());
    }
    if is_reserved_header_name(name) {
        return Err(format!("ヘッダー名 {name} は予約されているため使用できません"));
    }
    if !name.bytes().all(is_header_token_char) {
        return Err(format!("ヘッダー名 {name} が不正です"));
    }
    Ok(())
}

/// Validate a generic extra header value for header `name`. Values
/// must be non-empty (after trimming) and contain no CR, LF, NUL or
/// other control chars except tab. The error message is Japanese and
/// contains the header name but NEVER the value.
pub fn validate_header_value(name: &str, value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("ヘッダー {name} の値が空です"));
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(format!("ヘッダー {name} の値が不正です"));
    }
    Ok(())
}

/// Validate a list of extra headers: trim names/values, validate each
/// name/value, and reject duplicate names (case-insensitive). Returns
/// the normalized (trimmed) list. Errors never contain values.
pub fn validate_extra_headers(
    headers: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name = name.trim().to_string();
        let value = value.trim().to_string();
        validate_header_name(&name)?;
        validate_header_value(&name, &value)?;
        if out.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            return Err(format!("ヘッダー名 {name} が重複しています"));
        }
        out.push((name, value));
    }
    Ok(out)
}

/// Parse generic extra headers from `SPLUNK_GPUI_MCP_EXTRA_HEADERS`
/// (or a settings-drawer-free string in the same format).
///
/// Format: if the trimmed value starts with `{`, it is a JSON object
/// of string values, e.g. `{"X-Foo":"bar"}`; otherwise it is
/// newline-separated `Name: value` lines (split at the FIRST `:`;
/// name and value trimmed; blank lines and lines starting with `#`
/// ignored). An empty/whitespace-only value yields no headers.
/// Errors are Japanese and never contain header values.
pub fn parse_extra_headers(s: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(trimmed)
            .map_err(|_| "追加ヘッダーのJSON形式が不正です".to_string())?;
        let Some(obj) = v.as_object() else {
            return Err("追加ヘッダーのJSON形式が不正です".to_string());
        };
        let mut raw: Vec<(String, String)> = Vec::with_capacity(obj.len());
        for (name, value) in obj {
            match value.as_str() {
                Some(v) => raw.push((name.clone(), v.to_string())),
                None => {
                    return Err(format!(
                        "ヘッダー {} の値が文字列ではありません",
                        name.trim()
                    ))
                }
            }
        }
        return validate_extra_headers(&raw);
    }
    let mut raw: Vec<(String, String)> = Vec::new();
    for line in s.lines() {
        let line_trimmed = line.trim();
        if line_trimmed.is_empty() || line_trimmed.starts_with('#') {
            continue;
        }
        let Some(colon) = line.find(':') else {
            // Do not echo the line: it might be a secret pasted by mistake.
            return Err("追加ヘッダーの形式が不正です（'名前: 値' 形式で指定してください）".to_string());
        };
        raw.push((
            line[..colon].trim().to_string(),
            line[colon + 1..].trim().to_string(),
        ));
    }
    validate_extra_headers(&raw)
}

/// Parse the env-var value for extra headers. Invalid input is dropped
/// (empty headers) and the error is returned alongside, never panics.
fn parse_env_extra_headers(raw: Option<&str>) -> (Vec<(String, String)>, Option<String>) {
    match raw {
        None => (Vec::new(), None),
        Some(s) if s.trim().is_empty() => (Vec::new(), None),
        Some(s) => match parse_extra_headers(s) {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e)),
        },
    }
}

fn env_extra_headers() -> (Vec<(String, String)>, Option<String>) {
    parse_env_extra_headers(std::env::var("SPLUNK_GPUI_MCP_EXTRA_HEADERS").ok().as_deref())
}

/// Error from parsing `SPLUNK_GPUI_MCP_EXTRA_HEADERS`, if any. The env
/// config drops invalid headers instead of panicking; the settings UI
/// can surface this message. The message never contains header values.
pub fn env_extra_headers_error() -> Option<String> {
    env_extra_headers().1
}

/// Base config from environment variables (`SPLUNK_GPUI_MCP_URL`,
/// `SPLUNK_GPUI_MCP_TOKEN`, `SPLUNK_GPUI_CF_ACCESS_CLIENT_ID`,
/// `SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET`,
/// `SPLUNK_GPUI_MCP_EXTRA_HEADERS`). A bare token is sent as
/// `Bearer <token>`. Invalid extra headers are dropped (see
/// [`env_extra_headers_error`]); this never panics.
pub fn env_config() -> Config {
    let url = std::env::var("SPLUNK_GPUI_MCP_URL").unwrap_or_default();
    let authorization = std::env::var("SPLUNK_GPUI_MCP_TOKEN").ok()
        .map(|t| normalize_authorization(&t))
        .filter(|s| !s.is_empty());
    Config {
        url,
        authorization,
        cf_access_client_id: env_trimmed("SPLUNK_GPUI_CF_ACCESS_CLIENT_ID"),
        cf_access_client_secret: env_trimmed("SPLUNK_GPUI_CF_ACCESS_CLIENT_SECRET"),
        extra_headers: env_extra_headers().0,
    }
}

fn trimmed_opt(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

/// True when exactly one of the Cloudflare Access client ID / secret is
/// set (non-empty after trimming). Whitespace-only counts as unset.
pub fn cf_access_pair_incomplete(id: Option<&str>, secret: Option<&str>) -> bool {
    trimmed_opt(id).is_some() != trimmed_opt(secret).is_some()
}

/// [`cf_access_pair_incomplete`] for an effective [`Config`].
pub fn cf_access_config_pair_incomplete(cfg: &Config) -> bool {
    cf_access_pair_incomplete(
        cfg.cf_access_client_id.as_deref(),
        cfg.cf_access_client_secret.as_deref(),
    )
}

/// [`cf_access_pair_incomplete`] for the effective config behind
/// `ov` (environment base + session overrides), without building a
/// client. Used by the settings UI to surface [`CF_ACCESS_PAIR_WARNING`].
pub fn cf_access_overrides_pair_incomplete(ov: &McpOverrides) -> bool {
    cf_access_config_pair_incomplete(&apply_overrides(env_config(), ov))
}

/// Cloudflare Access headers to send on every MCP request. Both headers
/// are included only when BOTH the client ID and the secret are set
/// (non-empty after trimming); with exactly one set, neither header is
/// sent (callers surface [`CF_ACCESS_PAIR_WARNING`] in that case). The
/// values are credentials: callers must not log them.
fn cf_access_headers(cfg: &Config) -> Vec<(&'static str, &str)> {
    let id = trimmed_opt(cfg.cf_access_client_id.as_deref());
    let secret = trimmed_opt(cfg.cf_access_client_secret.as_deref());
    match (id, secret) {
        (Some(id), Some(secret)) => vec![
            ("CF-Access-Client-Id", id),
            ("CF-Access-Client-Secret", secret),
        ],
        _ => Vec::new(),
    }
}

/// True when the URL is plain http:// to a non-loopback host. Such URLs
/// would send Bearer tokens / API keys unencrypted, so callers reject them
/// (http://localhost and 127.0.0.1 stay allowed for local dev servers).
pub fn plain_http_blocked(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    let rest = match lower.strip_prefix("http://") {
        Some(r) => r,
        None => return false,
    };
    let hostport = rest.split('/').next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    let host: &str = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    !matches!(host.to_ascii_lowercase().as_str(), "localhost" | "127.0.0.1" | "::1")
}

fn normalize_authorization(v: &str) -> String {
    let t = v.trim();
    if t.is_empty() || (t.len() > 7 && t[..7].eq_ignore_ascii_case("Bearer ")) {
        t.to_string()
    } else {
        format!("Bearer {t}")
    }
}

/// Apply session overrides on top of a base config. `None`/empty/whitespace
/// override fields keep the base (environment) value.
fn apply_overrides(mut cfg: Config, ov: &McpOverrides) -> Config {
    if let Some(u) = ov.url.as_deref().and_then(trimmed_nonempty) {
        cfg.url = u;
    }
    if let Some(a) = &ov.authorization {
        let v = normalize_authorization(a);
        if !v.is_empty() {
            cfg.authorization = Some(v);
        }
    }
    if let Some(id) = ov.cf_access_client_id.as_deref().and_then(trimmed_nonempty) {
        cfg.cf_access_client_id = Some(id);
    }
    if let Some(secret) = ov.cf_access_client_secret.as_deref().and_then(trimmed_nonempty) {
        cfg.cf_access_client_secret = Some(secret);
    }
    // Extra headers: merge per name (case-insensitive) — env headers are
    // the base, override headers replace same-name entries (in place)
    // and append new ones. Names/values are trimmed; empty entries are
    // skipped here because validation happens upstream (env parsing
    // and the settings drawer).
    for (name, value) in &ov.extra_headers {
        let name = name.trim().to_string();
        let value = value.trim().to_string();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        match cfg.extra_headers.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            Some(existing) => *existing = (name, value),
            None => cfg.extra_headers.push((name, value)),
        }
    }
    cfg
}

/// Effective MCP config: environment base with session overrides on top.
pub fn load_config_with(ov: &McpOverrides) -> Result<Config, String> {
    // Defence in depth: the settings drawer validates extra headers
    // before storing them, but a programmatic override must not reach
    // the HTTP layer with an invalid name/value either.
    if !ov.extra_headers.is_empty() {
        validate_extra_headers(&ov.extra_headers)?;
    }
    let cfg = apply_overrides(env_config(), ov);
    if cfg.url.is_empty() {
        return Err("MCP URL未設定（設定画面か環境変数 SPLUNK_GPUI_MCP_URL で指定してください）".into());
    }
    if plain_http_blocked(&cfg.url) {
        return Err("MCP URLはHTTPSを推奨します（平文HTTPはlocalhostのみ許可。トークンが暗号化されずに送られます）".into());
    }
    Ok(cfg)
}

pub(crate) fn build_agent() -> ureq::Agent {
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let config = ureq::Agent::config_builder()
        .tls_config(tls_config)
        // Do not turn HTTP statuses into ureq errors: the classifier in
        // `post_once` needs the raw status/headers/body to produce a
        // friendly message.
        .http_status_as_error(false)
        // Never follow redirects for MCP requests, so a 302 (e.g. a
        // Cloudflare Access login redirect) stays observable instead
        // of being silently followed to an HTML login page.
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(HTTP_TIMEOUT_SECS)))
        .build();
    ureq::Agent::new_with_config(config)
}

/// Inputs for [`classify_http_failure`]. A plain snapshot of the parts
/// of an HTTP response that classification needs, so the classifier is
/// a pure function testable without a live server. `body` is only ever
/// used for a short sanitized snippet (never dumped whole).
#[derive(Debug, Clone, Copy)]
pub struct HttpFailureInfo<'a> {
    pub status: u16,
    /// `Location` header value, if any. Never echoed into the message
    /// (it may carry login URLs / tokens).
    pub location: Option<&'a str>,
    pub content_type: Option<&'a str>,
    /// True when any response header name starts with `cf-access-`.
    pub has_cf_access_header: bool,
    pub server: Option<&'a str>,
    pub body: &'a str,
}

/// Collapse whitespace (including newlines) and truncate to `max_chars`.
fn single_line_truncate(s: &str, max_chars: usize) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max_chars).collect()
}

/// True when the response looks like an HTML page (by content type or
/// by a leading `<!doctype html` / `<html …>` in the body).
pub fn looks_like_html(content_type: Option<&str>, body: &str) -> bool {
    if let Some(ct) = content_type {
        if ct.to_ascii_lowercase().contains("text/html") {
            return true;
        }
    }
    let head: String = body.chars().take(1024).collect();
    let lower = head.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    trimmed.starts_with("<!doctype html")
        || trimmed.starts_with("<html")
        || (trimmed.starts_with('<') && lower.contains("<html"))
}

fn location_is_cf_access(location: &str) -> bool {
    let l = location.to_ascii_lowercase();
    l.contains("cloudflareaccess") || l.contains("cdn-cgi/access")
}

/// Short, single-line, tag-free snippet of a (non-HTML) error body.
/// HTML bodies yield no snippet at all, so raw markup is never shown.
fn sanitized_snippet(body: &str, content_type: Option<&str>) -> String {
    if looks_like_html(content_type, body) {
        return String::new();
    }
    let mut stripped = String::new();
    let mut in_tag = false;
    for ch in body.chars().take(4096) {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => stripped.push(ch),
            _ => {}
        }
    }
    single_line_truncate(&stripped, 80)
}

/// Classify an MCP HTTP failure into a short, friendly message.
///
/// Pure function: no I/O, no credentials involved. Rules, in order:
/// - 3xx redirect (redirects are not followed; in practice these are
///   Cloudflare Access login redirects, especially `Location`s
///   containing `cloudflareaccess` / `cdn-cgi/access`) or a 2xx HTML
///   login page -> Cloudflare Access auth required.
/// - 401/403 -> Splunk MCP auth failed, or Cloudflare Access denied
///   when the response carries cf-access headers / a Cloudflare
///   server hint / a Cloudflare Access location or body.
/// - anything else -> `MCP HTTP <status>` plus at most a short,
///   single-line, sanitized snippet (never raw HTML).
pub fn classify_http_failure(info: &HttpFailureInfo<'_>) -> String {
    let body_head: String = info.body.chars().take(8192).collect::<String>().to_ascii_lowercase();
    let server_cf = info
        .server
        .map(|s| s.to_ascii_lowercase().contains("cloudflare"))
        .unwrap_or(false);
    let cf_hint = info.has_cf_access_header
        || server_cf
        || info.location.map(location_is_cf_access).unwrap_or(false)
        || body_head.contains("cloudflareaccess")
        || body_head.contains("cdn-cgi/access")
        || body_head.contains("cloudflare");
    let html = looks_like_html(info.content_type, info.body);

    if (300..400).contains(&info.status) {
        return CF_ACCESS_AUTH_REQUIRED.to_string();
    }
    if html && (200..300).contains(&info.status) {
        return CF_ACCESS_AUTH_REQUIRED.to_string();
    }
    if info.status == 401 || info.status == 403 {
        return if cf_hint {
            CF_ACCESS_DENIED.to_string()
        } else {
            SPLUNK_AUTH_FAILED.to_string()
        };
    }
    let snippet = sanitized_snippet(info.body, info.content_type);
    if snippet.is_empty() {
        format!("MCP HTTP {}", info.status)
    } else {
        format!("MCP HTTP {}: {snippet}", info.status)
    }
}

/// Classify a transport-level failure (DNS, connect, TLS, timeout, …)
/// into a short connection-failure message with a short, single-line
/// reason. The reason comes from the HTTP client and never contains
/// request headers/credentials.
pub fn classify_transport_error(reason: &str) -> String {
    let short = single_line_truncate(reason, 120);
    if short.is_empty() {
        "MCPサーバーへの接続に失敗しました（ネットワークエラー）".to_string()
    } else {
        format!("MCPサーバーへの接続に失敗しました（{short}）")
    }
}

/// Defence in depth: scrub configured credential values out of an
/// error string (e.g. if a server ever echoed one back in an error
/// body snippet). Classification messages are static by construction,
/// so this normally changes nothing.
fn redact_credentials(msg: String, cfg: &Config) -> String {
    let mut secrets: Vec<String> = Vec::new();
    if let Some(auth) = cfg.authorization.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        secrets.push(auth.to_string());
        if let Some(prefix) = auth.get(..7) {
            if prefix.eq_ignore_ascii_case("bearer ") {
                if let Some(tok) = auth.get(7..).map(str::trim).filter(|t| !t.is_empty()) {
                    secrets.push(tok.to_string());
                }
            }
        }
    }
    for v in [
        cfg.cf_access_client_id.as_deref(),
        cfg.cf_access_client_secret.as_deref(),
    ] {
        if let Some(v) = v.map(str::trim).filter(|s| !s.is_empty()) {
            secrets.push(v.to_string());
        }
    }
    // Extra header values are secrets too: scrub them from any error
    // text (e.g. a server echoing a request header back in a body).
    for (_, value) in &cfg.extra_headers {
        if let Some(v) = trimmed_nonempty(value) {
            secrets.push(v);
        }
    }
    secrets.sort_by(|a, b| b.len().cmp(&a.len()));
    let mut out = msg;
    for s in secrets {
        out = out.replace(&s, "***");
    }
    out
}

pub struct Client {
    agent: ureq::Agent,
    cfg: Config,
    session_id: Option<String>,
    next_id: i64,
    initialized: bool,
    server_info: Option<ServerInfo>,
    tools_checked: bool,
}

impl Client {
    pub fn new() -> Result<Self, String> {
        Self::with_overrides(&McpOverrides::default())
    }

    pub fn with_overrides(ov: &McpOverrides) -> Result<Self, String> {
        Ok(Self::from_config(load_config_with(ov)?))
    }

    pub fn from_config(cfg: Config) -> Self {
        Self {
            agent: build_agent(),
            cfg,
            session_id: None,
            next_id: 1,
            initialized: false,
            server_info: None,
            tools_checked: false,
        }
    }

    fn post(&mut self, payload: &Value, allow_empty: bool) -> Result<Option<Value>, String> {
        // One retry, transient failures only (transport errors, empty
        // bodies, HTTP 429/5xx). Auth/client errors (401/403/4xx) fail
        // immediately instead of being resent.
        match self.post_once(payload, allow_empty) {
            Ok(v) => Ok(v),
            Err(e) if is_transient_error(&e) => self.post_once(payload, allow_empty),
            Err(e) => Err(e),
        }
    }

    fn post_once(&mut self, payload: &Value, allow_empty: bool) -> Result<Option<Value>, String> {
        let body = payload.to_string();
        let mut req = self.agent.post(&self.cfg.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("User-Agent", USER_AGENT);
        if let Some(auth) = &self.cfg.authorization {
            req = req.header("Authorization", auth.as_str());
        }
        // Cloudflare Access credentials go on every request (initialize,
        // notifications, tools/call, cancel) — this is the single funnel.
        // Both headers are sent only when both values are set (see
        // `cf_access_headers`); with exactly one set, neither is sent.
        for (name, value) in cf_access_headers(&self.cfg) {
            req = req.header(name, value);
        }
        // Generic extra headers go on every request too (after the
        // CF-Access headers, before Mcp-Session-Id). Their values are
        // secrets: never logged or echoed into errors.
        for (name, value) in &self.cfg.extra_headers {
            req = req.header(name.as_str(), value.as_str());
        }
        if let Some(sid) = &self.session_id {
            req = req.header("Mcp-Session-Id", sid.as_str());
        }
        let mut resp = req.send(body.as_str())
            .map_err(|e| redact_credentials(classify_transport_error(&e.to_string()), &self.cfg))?;
        if let Some(sid) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            self.session_id = Some(sid.to_string());
        }
        let status = resp.status().as_u16();
        // Snapshot the headers the classifier needs (owned, so the body
        // borrow below does not conflict). Header values / the Location
        // URL are never echoed into error messages.
        let location = resp.headers().get("location")
            .and_then(|v| v.to_str().ok()).map(str::to_string);
        let content_type = resp.headers().get("content-type")
            .and_then(|v| v.to_str().ok()).map(str::to_string);
        let server = resp.headers().get("server")
            .and_then(|v| v.to_str().ok()).map(str::to_string);
        let has_cf_access_header = resp.headers().keys()
            .any(|k| k.as_str().to_ascii_lowercase().starts_with("cf-access-"));
        let text = resp.body_mut().read_to_string()
            .map_err(|e| redact_credentials(
                format!("MCP応答の読み取り失敗 (HTTP {status}): {}", single_line_truncate(&e.to_string(), 120)),
                &self.cfg,
            ))?;
        if !(200..300).contains(&status) || looks_like_html(content_type.as_deref(), &text) {
            // Non-2xx, or a 2xx HTML page (e.g. a Cloudflare Access
            // login page served with 200): classify instead of dumping
            // the body (which is typically a full HTML page).
            let info = HttpFailureInfo {
                status,
                location: location.as_deref(),
                content_type: content_type.as_deref(),
                has_cf_access_header,
                server: server.as_deref(),
                body: &text,
            };
            return Err(redact_credentials(classify_http_failure(&info), &self.cfg));
        }
        if text.trim().is_empty() {
            return if allow_empty {
                Ok(None)
            } else {
                Err(format!("empty MCP response body (HTTP {status})"))
            };
        }
        parse_rpc_body(&text)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let msg = self.post(&payload, false)?.ok_or("empty MCP response")?;
        if let Some(err) = msg.get("error") {
            let code = err.get("code").cloned().unwrap_or(Value::Null);
            let message = err.get("message").and_then(Value::as_str).unwrap_or("unknown error");
            return Err(format!("MCP error {code}: {message}"));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    fn notify(&mut self, method: &str) -> Result<(), String> {
        let payload = json!({"jsonrpc": "2.0", "method": method});
        self.post(&payload, true)?;
        Ok(())
    }

    pub fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        let result = self.request("tools/call", json!({"name": name, "arguments": arguments}))?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            let text = extract_text(&result);
            return Err(format!("tool {name} failed: {}", truncate(&text, 200)));
        }
        Ok(extract_tool_value(&result))
    }

    /// List all tool names via `tools/list`, following `nextCursor`
    /// pagination (capped at 20 pages).
    pub fn list_tools(&mut self) -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let result = self.request("tools/list", params)?;
            names.extend(tool_names_from_list(&result));
            match result.get("nextCursor").and_then(Value::as_str) {
                Some(c) if !c.is_empty() => cursor = Some(c.to_string()),
                _ => break,
            }
        }
        Ok(names)
    }
}

fn is_transient_error(e: &str) -> bool {
    // Transport failures (`classify_transport_error`), truncated body
    // reads, empty bodies and HTTP 429/5xx are worth one retry.
    // Auth failures (the Cloudflare Access / Splunk MCP messages) and
    // other 4xx are not — they contain none of these markers.
    e.contains("接続に失敗しました")
        || e.contains("unreachable")
        || e.contains("応答の読み取り失敗")
        || e.contains("empty MCP response")
        || e.contains("HTTP 429")
        || e.contains("HTTP 5")
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn extract_text(result: &Value) -> String {
    let mut out = String::new();
    if let Some(content) = result.get("content").and_then(Value::as_array) {
        for item in content {
            if item.get("type").and_then(Value::as_str) == Some("text") {
                if let Some(t) = item.get("text").and_then(Value::as_str) {
                    out.push_str(t);
                }
            }
        }
    }
    out
}

fn extract_tool_value(result: &Value) -> Value {
    if let Some(sc) = result.get("structuredContent") {
        return sc.clone();
    }
    let text = extract_text(result);
    serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text))
}

/// Parse a JSON-RPC response body: plain JSON or SSE (`data:` lines, last wins).
fn parse_rpc_body(text: &str) -> Result<Option<Value>, String> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        return Ok(Some(v));
    }
    let mut last = None;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            if let Ok(v) = serde_json::from_str::<Value>(data.trim()) {
                last = Some(v);
            }
        }
    }
    Ok(last)
}

#[derive(Debug)]
pub struct Outcome {
    /// Parsed content of the events query: `{results: [...], total_rows, truncated, ...}`.
    pub events: Value,
    /// fieldsummary rows: `{field, count, distinct_count, values}`.
    pub fields: Vec<Value>,
    /// timechart counts (`| timechart span=5m count`).
    pub timeline: Vec<u32>,
    /// Non-fatal warning from the pre-search tools check (missing
    /// required tools); shown in the status line. `None` otherwise.
    pub warning: Option<String>,
}

/// Base search portion of an SPL: everything before the first top-level
/// `|` (outside quotes and `[...]` subsearches), normalized to start with
/// `search`. Returns an empty string for pipe-leading SPL (e.g.
/// `| inputlookup …`), which has no base search — callers must not fall
/// back to `search index=*` for those, or derived queries would scan
/// every index by accident.
pub fn base_search(spl: &str) -> String {
    let s = spl.trim();
    if s.is_empty() {
        return "search index=*".to_string();
    }
    if s.starts_with('|') {
        return String::new();
    }
    let mut depth: i32 = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut split_at = s.len();
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => depth += 1,
            ']' if !in_quotes => depth -= 1,
            '|' if !in_quotes && depth == 0 => {
                split_at = i;
                break;
            }
            _ => {}
        }
    }
    let base = s[..split_at].trim();
    if base.starts_with("search ") || base == "search" {
        base.to_string()
    } else if base.is_empty() {
        "search index=*".to_string()
    } else {
        format!("search {base}")
    }
}

/// Remove `earliest=` / `latest=` / `@earliest=` / `@latest=` tokens
/// (whitespace-separated; quoted values containing spaces are not handled).
fn strip_time_terms(s: &str) -> String {
    s.split_whitespace()
        .filter(|t| {
            !t.starts_with("earliest=")
                && !t.starts_with("latest=")
                && !t.starts_with("@earliest=")
                && !t.starts_with("@latest=")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn rows_of(v: &Value) -> Vec<Value> {
    v.get("results").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn count_as_u32(v: &Value) -> u32 {
    match v {
        Value::Number(n) => n.as_u64().unwrap_or(0).min(u32::MAX as u64) as u32,
        Value::String(s) => s.trim().parse::<u64>().map(|n| n.min(u32::MAX as u64) as u32).unwrap_or(0),
        _ => 0,
    }
}

const MAX_EVENTS: usize = 50_000;
const PAGE_ROWS: u64 = 2_000;

fn find_sid(v: &Value) -> Option<String> {
    match v {
        Value::Object(map) => {
            if let Some(s) = map.get("sid").and_then(Value::as_str) {
                return Some(s.to_string());
            }
            map.values().find_map(find_sid)
        }
        Value::Array(items) => items.iter().find_map(find_sid),
        _ => None,
    }
}

fn is_running(page: &Value) -> bool {
    if let Some(status) = page.get("status").and_then(Value::as_str) {
        let s = status.to_ascii_lowercase();
        if s.contains("done") || s.contains("complete") || s.contains("final") {
            return false;
        }
        if s.contains("run") {
            return true;
        }
    }
    let empty = page.get("results").and_then(Value::as_array).map(|a| a.is_empty()).unwrap_or(true);
    empty && page.get("total_rows").is_none() && page.get("approx_total").is_none()
}

/// Shared slot holding the sid of the currently running events job, so a
/// UI cancel can ask the server to stop it. Set on submit, cleared when
/// the fetch finishes (success, timeout, or error paths that own a sid).
pub type SidSlot = std::sync::Arc<std::sync::Mutex<Option<String>>>;

fn sid_slot_set(slot: &SidSlot, sid: &str) {
    if let Ok(mut g) = slot.lock() {
        *g = Some(sid.to_string());
    }
}

fn sid_slot_clear(slot: &SidSlot) {
    if let Ok(mut g) = slot.lock() {
        *g = None;
    }
}

/// Ask the server to cancel a job by sid (best-effort, fresh session).
pub fn cancel_query(ov: &McpOverrides, sid: &str) {
    let mut client = match Client::with_overrides(ov) {
        Ok(c) => c,
        Err(_) => return,
    };
    if ensure_initialized(&mut client).is_ok() {
        let _ = client.call_tool("splunk_cancel_query", json!({"sid": sid}));
    }
}

/// Fetch events via an async job (submit_query) and page through the
/// stored results. Submit-first avoids the synchronous run_query path,
/// which materializes up to the server row cap (50k) before applying
/// our row_limit, wasting server time and transfer on large results.
fn fetch_events(client: &mut Client, spl: &str, earliest: &str, latest: &str, sid_slot: &SidSlot) -> Result<Value, String> {
    let sub = client.call_tool("splunk_submit_query", json!({
        "query": spl,
        "earliest_time": earliest,
        "latest_time": latest,
        "adhoc_search_level": "fast",
    }))?;
    let sid = find_sid(&sub).ok_or("submit_query returned no sid")?;
    sid_slot_set(sid_slot, &sid);
    let mut rows: Vec<Value> = Vec::new();
    let mut offset: u64 = 0;
    let mut truncated_more: bool;
    let mut polls = 0;
    'pages: loop {
        let page = client.call_tool("splunk_get_query_results", json!({
            "sid": sid, "offset": offset, "row_limit": PAGE_ROWS,
        }))?;
        if is_running(&page) {
            polls += 1;
            if polls > 120 {
                let _ = client.call_tool("splunk_cancel_query", json!({"sid": sid}));
                sid_slot_clear(sid_slot);
                return Err("search timeout while paging results".into());
            }
            std::thread::sleep(Duration::from_secs(1));
            continue 'pages;
        }
        let page_rows = rows_of(&page);
        let page_truncated = page.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        rows.extend(page_rows);
        truncated_more = page_truncated;
        if !page_truncated || rows.len() >= MAX_EVENTS {
            break;
        }
        offset += PAGE_ROWS;
    }
    let _ = client.call_tool("splunk_cancel_query", json!({"sid": sid}));
    sid_slot_clear(sid_slot);
    rows.truncate(MAX_EVENTS);
    Ok(json!({
        "results": rows,
        "truncated": truncated_more,
        "total_rows": rows.len(),
    }))
}

/// Run the three queries (events / fields summary / timeline)
/// against Splunk MCP. Blocking; call from a background thread.
/// One-shot run with explicit MCP connection overrides (fresh session).
pub fn run_all_with_config(
    ov: &McpOverrides,
    spl: &str,
    earliest: &str,
    latest: &str,
    span: &str,
) -> Result<Outcome, String> {
    let client = Client::with_overrides(ov)?;
    let slot: SidSlot = Default::default();
    run_all_with(Some(client), spl, earliest, latest, span, &slot).1
}

/// Like `run_all`, but reuses a previously initialized session when given
/// one (saving the initialize handshake per run). The client is returned
/// only on success, so a failed run never poisons the next one.
pub fn run_all_with(
    client: Option<Client>,
    spl: &str,
    earliest: &str,
    latest: &str,
    span: &str,
    sid_slot: &SidSlot,
) -> (Option<Client>, Result<Outcome, String>) {
    let mut client = match client {
        Some(c) => c,
        None => match Client::new() {
            Ok(c) => c,
            Err(e) => return (None, Err(e)),
        },
    };
    match run_all_inner(&mut client, spl, earliest, latest, span, sid_slot) {
        Ok(o) => (Some(client), Ok(o)),
        Err(e) => (None, Err(e)),
    }
}

fn ensure_initialized(client: &mut Client) -> Result<(), String> {
    if !client.initialized {
        let result = client.request("initialize", json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "splunk-gpui", "version": "0.1.0"},
        }))?;
        client.server_info = Some(parse_server_info(&result));
        client.notify("notifications/initialized")?;
        client.initialized = true;
    }
    Ok(())
}

/// Result of [`test_connection`]: the server identity from `initialize`,
/// any missing required tools, and a `tools/list` failure (which does
/// not fail the whole test).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnTestReport {
    pub server: ServerInfo,
    pub missing_tools: Vec<&'static str>,
    pub tools_error: Option<String>,
}

impl ConnTestReport {
    /// One-line (plus optional warning/error line) Japanese summary:
    /// `接続OK: <name> <version> (protocol <protocolVersion>)`, then the
    /// missing-tool warning, or `tools/list 失敗: <err>` when set.
    pub fn summary(&self) -> String {
        let mut out = format!(
            "接続OK: {} {} (protocol {})",
            self.server.name, self.server.version, self.server.protocol_version
        );
        if let Some(err) = &self.tools_error {
            out.push_str(&format!("\ntools/list 失敗: {err}"));
        } else if let Some(warning) = missing_tools_warning(&self.missing_tools) {
            out.push_str(&format!("\n{warning}"));
        }
        out
    }
}

/// Test an MCP connection (blocking; call from a background thread):
/// `initialize` (+ `notifications/initialized`) on a fresh client, then
/// `tools/list`. Initialize/config errors propagate as the classified,
/// redacted friendly errors [`Client::post`] produces; a `tools/list`
/// failure is reported in [`ConnTestReport::tools_error`] instead.
pub fn test_connection(ov: &McpOverrides) -> Result<ConnTestReport, String> {
    let mut client = Client::with_overrides(ov)?;
    ensure_initialized(&mut client)?;
    let server = client.server_info.clone().unwrap_or(ServerInfo {
        name: "?".to_string(),
        version: "?".to_string(),
        protocol_version: "?".to_string(),
    });
    match client.list_tools() {
        Ok(names) => Ok(ConnTestReport {
            server,
            missing_tools: missing_required_tools(&names),
            tools_error: None,
        }),
        Err(e) => Ok(ConnTestReport {
            server,
            missing_tools: Vec::new(),
            tools_error: Some(e),
        }),
    }
}

fn run_all_inner(client: &mut Client, spl: &str, earliest: &str, latest: &str, span: &str, sid_slot: &SidSlot) -> Result<Outcome, String> {
    ensure_initialized(client)?;

    // Once per session (the client is reused across runs): check that the
    // server offers the required tools. A failure here never fails the
    // search; missing tools only surface as a warning. The parallel
    // fields/timeline clients below use fresh sessions and must not call
    // tools/list.
    let mut warning: Option<String> = None;
    if !client.tools_checked {
        client.tools_checked = true;
        if let Ok(names) = client.list_tools() {
            warning = missing_tools_warning(&missing_required_tools(&names));
        }
    }

    let args = |query: &str, row_limit: u64| {
        json!({
            "query": query,
            "earliest_time": earliest,
            "latest_time": latest,
            "adhoc_search_level": "fast",
            "row_limit": row_limit,
        })
    };

    // For the derived queries, drop any earliest=/latest= terms baked into
    // the user's SPL so the MCP time-window arguments bound the scan
    // (an all-time timechart/fieldsummary over a huge index is expensive).
    let base = strip_time_terms(&base_search(spl));
    let fields_query = format!("{base} | head 10000 | fieldsummary maxvals=10");
    let timeline_query = format!("{base} | timechart span={span} count");

    // Fields/timeline run on their own short-lived clients (same config)
    // in parallel with the events fetch (which reuses the caller's
    // session), so per-call overheads overlap instead of stacking.
    // A pipe-leading SPL has no base search: skip the derived queries
    // instead of scanning index=* by accident.
    let base_cfg = client.cfg.clone();
    let (events_res, fields_res, timeline_res) = if base.is_empty() {
        let events = fetch_events(client, spl, earliest, latest, sid_slot);
        (events, Ok(Value::Null), Ok(Value::Null))
    } else { std::thread::scope(|scope| {
        let cfg_f = base_cfg.clone();
        let h_fields = scope.spawn(move || -> Result<Value, String> {
            let mut c = Client::from_config(cfg_f);
            ensure_initialized(&mut c)?;
            c.call_tool("splunk_run_query", args(&fields_query, 10_000))
        });
        let cfg_t = base_cfg.clone();
        let h_timeline = scope.spawn(move || -> Result<Value, String> {
            let mut c = Client::from_config(cfg_t);
            ensure_initialized(&mut c)?;
            c.call_tool("splunk_run_query", args(&timeline_query, 2_000))
        });
        let events = fetch_events(client, spl, earliest, latest, sid_slot);
        let fields = h_fields.join().unwrap_or_else(|_| Err("fields query thread panicked".into()));
        let timeline = h_timeline.join().unwrap_or_else(|_| Err("timeline query thread panicked".into()));
        (events, fields, timeline)
    }) };
    let events = events_res?;
    // Derived queries are auxiliary: their failure must not discard a
    // successful events fetch.
    let fields = fields_res.unwrap_or_default();
    let timeline_resp = timeline_res.unwrap_or_default();
    let timeline = rows_of(&timeline_resp).iter()
        .map(|r| count_as_u32(&r["count"]))
        .collect();
    Ok(Outcome {
        events,
        fields: rows_of(&fields),
        timeline,
        warning,
    })
}

/// Helper for adapters: string field of a row object.
pub fn row_str<'a>(row: &'a Map<String, Value>, keys: &[&str]) -> &'a str {
    for k in keys {
        if let Some(s) = row.get(*k).and_then(Value::as_str) {
            return s;
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn find_sid_top_level_and_nested() {
        assert_eq!(find_sid(&json!({"sid": "123.45"})).as_deref(), Some("123.45"));
        assert_eq!(
            find_sid(&json!({"results": [{"sid": "9.9"}]})).as_deref(),
            Some("9.9")
        );
        assert_eq!(find_sid(&json!({"results": []})), None);
    }

    #[test]
    fn is_running_detection() {
        assert!(is_running(&json!({"status": "Running"})));
        assert!(is_running(&json!({"status": "running", "results": []})));
        assert!(!is_running(&json!({"results": [], "total_rows": 0})));
        assert!(!is_running(&json!({"results": [{"_raw": "x"}], "truncated": false, "total_rows": 1})));
        assert!(!is_running(&json!({"status": "Done", "results": []})));
        assert!(!is_running(&json!({"status": "finalized", "results": []})));
    }

    #[test]
    fn plain_http_blocked_cases() {
        assert!(plain_http_blocked("http://mcp.example.com/mcp"));
        assert!(plain_http_blocked("http://192.168.1.10:8765/mcp"));
        assert!(!plain_http_blocked("https://mcp.example.com/mcp"));
        assert!(!plain_http_blocked("http://localhost:8765/mcp"));
        assert!(!plain_http_blocked("http://127.0.0.1:8765/mcp"));
        assert!(!plain_http_blocked("http://[::1]:8765/mcp"));
    }

    #[test]
    fn transient_error_classification() {
        // New classified messages.
        assert!(is_transient_error(&classify_transport_error("timeout")));
        assert!(is_transient_error("empty MCP response body (HTTP 200)"));
        assert!(is_transient_error(&classify_http_failure(&info(502, None, None, false, None, "bad gateway"))));
        assert!(is_transient_error(&classify_http_failure(&info(429, None, None, false, None, "slow down"))));
        assert!(is_transient_error("MCP応答の読み取り失敗 (HTTP 200): reset"));
        // Legacy transport wording still counts.
        assert!(is_transient_error("MCP endpoint unreachable: timeout"));
        // Auth / redirect / other client errors must not be retried.
        assert!(!is_transient_error(CF_ACCESS_AUTH_REQUIRED));
        assert!(!is_transient_error(SPLUNK_AUTH_FAILED));
        assert!(!is_transient_error(CF_ACCESS_DENIED));
        assert!(!is_transient_error(&classify_http_failure(&info(401, None, None, false, None, "unauthorized"))));
        assert!(!is_transient_error(&classify_http_failure(&info(403, None, None, false, None, "forbidden"))));
        assert!(!is_transient_error(&classify_http_failure(&info(400, None, None, false, None, "bad request"))));
    }

    /// Test helper: build an `HttpFailureInfo` snapshot concisely.
    fn info<'a>(
        status: u16,
        location: Option<&'a str>,
        content_type: Option<&'a str>,
        has_cf_access_header: bool,
        server: Option<&'a str>,
        body: &'a str,
    ) -> HttpFailureInfo<'a> {
        HttpFailureInfo { status, location, content_type, has_cf_access_header, server, body }
    }

    #[test]
    fn base_search_shapes() {
        assert_eq!(base_search("index=main | stats count"), "search index=main");
        assert_eq!(base_search("search index=x | top 5 y"), "search index=x");
        assert_eq!(base_search("index=_internal"), "search index=_internal");
        assert_eq!(base_search(""), "search index=*");
        assert_eq!(base_search("  search index=y  "), "search index=y");
        // Pipe-leading SPL has no base search (must not become index=*).
        assert_eq!(base_search("| inputlookup users | head 5"), "");
        assert_eq!(base_search("| makeresults"), "");
        // Pipes inside quotes / subsearch brackets are not split points.
        assert_eq!(base_search("search index=\"a|b\" | head 1"), "search index=\"a|b\"");
        assert_eq!(
            base_search("index=x [search index=y | head 1] | stats count"),
            "search index=x [search index=y | head 1]"
        );
    }

    #[test]
    fn strip_time_terms_cases() {
        assert_eq!(strip_time_terms("search index=_internal earliest=0 latest=now"), "search index=_internal");
        assert_eq!(strip_time_terms("search index=x @earliest=0"), "search index=x");
        assert_eq!(strip_time_terms("search index=main sourcetype=\"access_combined\""), "search index=main sourcetype=\"access_combined\"");
        assert_eq!(strip_time_terms("search earliest=-1h"), "search");
    }

    #[test]
    fn parse_rpc_body_plain_and_sse() {
        let plain = parse_rpc_body(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).unwrap();
        assert_eq!(plain.unwrap()["result"]["ok"], json!(true));
        let sse = "event: message\ndata: {\"id\":1,\"result\":{\"v\":1}}\n\ndata: {\"id\":1,\"result\":{\"v\":2}}\n";
        let parsed = parse_rpc_body(sse).unwrap().unwrap();
        assert_eq!(parsed["result"]["v"], json!(2));
        assert_eq!(parse_rpc_body("  ").unwrap(), None);
    }

    #[test]
    fn extract_tool_value_text_and_structured() {
        let text_result = json!({
            "content": [{"type": "text", "text": "{\"results\":[{\"a\":1}],\"total_rows\":1}"}]
        });
        let v = extract_tool_value(&text_result);
        assert_eq!(v["total_rows"], json!(1));
        assert_eq!(v["results"][0]["a"], json!(1));

        let structured = json!({
            "structuredContent": {"sid": "1.2"},
            "content": [{"type": "text", "text": "ignored"}],
        });
        assert_eq!(extract_tool_value(&structured)["sid"], json!("1.2"));
    }

    #[test]
    fn normalize_authorization_cases() {
        assert_eq!(normalize_authorization("tok123"), "Bearer tok123");
        assert_eq!(normalize_authorization("Bearer tok123"), "Bearer tok123");
        assert_eq!(normalize_authorization("bearer tok123"), "bearer tok123");
        assert_eq!(normalize_authorization("  tok123  "), "Bearer tok123");
        assert_eq!(normalize_authorization(""), "");
    }

    #[test]
    fn cf_access_headers_cases() {
        let both = Config {
            url: "https://mcp.example.invalid/mcp".into(),
            authorization: Some("Bearer tok".into()),
            cf_access_client_id: Some("cf-id".into()),
            cf_access_client_secret: Some("cf-secret".into()),
            extra_headers: Vec::new(),
        };
        assert_eq!(
            cf_access_headers(&both),
            vec![
                ("CF-Access-Client-Id", "cf-id"),
                ("CF-Access-Client-Secret", "cf-secret"),
            ]
        );

        // Exactly one set: NEITHER header is sent.
        let only_id = Config { cf_access_client_secret: None, ..both.clone() };
        assert!(cf_access_headers(&only_id).is_empty());
        assert!(cf_access_config_pair_incomplete(&only_id));

        let only_secret = Config { cf_access_client_id: None, ..both.clone() };
        assert!(cf_access_headers(&only_secret).is_empty());
        assert!(cf_access_config_pair_incomplete(&only_secret));

        let neither = Config::default();
        assert!(cf_access_headers(&neither).is_empty());
        assert!(!cf_access_config_pair_incomplete(&neither));
        assert!(!cf_access_config_pair_incomplete(&both));

        // Whitespace-only values are treated as unset, so a padded ID
        // with a whitespace-only secret is "exactly one set" -> neither
        // header. When both are real, surrounding whitespace is trimmed.
        let padded = Config {
            cf_access_client_id: Some("  cf-id  ".into()),
            cf_access_client_secret: Some("   ".into()),
            ..Config::default()
        };
        assert!(cf_access_headers(&padded).is_empty());
        assert!(cf_access_config_pair_incomplete(&padded));

        let padded_both = Config {
            cf_access_client_id: Some("  cf-id  ".into()),
            cf_access_client_secret: Some("  cf-secret  ".into()),
            ..Config::default()
        };
        assert_eq!(
            cf_access_headers(&padded_both),
            vec![("CF-Access-Client-Id", "cf-id"), ("CF-Access-Client-Secret", "cf-secret")]
        );
        assert!(!cf_access_config_pair_incomplete(&padded_both));
    }

    #[test]
    fn cf_access_pair_incomplete_cases() {
        assert!(!cf_access_pair_incomplete(Some("id"), Some("secret")));
        assert!(cf_access_pair_incomplete(Some("id"), None));
        assert!(cf_access_pair_incomplete(None, Some("secret")));
        assert!(!cf_access_pair_incomplete(None, None));
        // Whitespace-only counts as unset on both sides.
        assert!(cf_access_pair_incomplete(Some("  id  "), Some("   ")));
        assert!(cf_access_pair_incomplete(Some(""), Some("secret")));
        assert!(!cf_access_pair_incomplete(Some("  "), None));
        assert_eq!(
            CF_ACCESS_PAIR_WARNING,
            "CF-Access-Client-Id と Secret は両方設定してください"
        );
    }

    #[test]
    fn apply_overrides_cf_access_cases() {
        let base = Config {
            url: "https://env.example.invalid/mcp".into(),
            authorization: Some("Bearer env-token".into()),
            cf_access_client_id: Some("env-id".into()),
            cf_access_client_secret: Some("env-secret".into()),
            extra_headers: Vec::new(),
        };

        // No overrides: environment base is kept untouched.
        let kept = apply_overrides(base.clone(), &McpOverrides::default());
        assert_eq!(kept.url, base.url);
        assert_eq!(kept.cf_access_client_id.as_deref(), Some("env-id"));
        assert_eq!(kept.cf_access_client_secret.as_deref(), Some("env-secret"));

        // Non-empty overrides replace the base values (and are trimmed).
        let replaced = apply_overrides(
            base.clone(),
            &McpOverrides {
                url: Some("  https://ui.example.invalid/mcp  ".into()),
                authorization: Some("ui-token".into()),
                cf_access_client_id: Some(" ui-id ".into()),
                cf_access_client_secret: Some("ui-secret".into()),
                extra_headers: Vec::new(),
            },
        );
        assert_eq!(replaced.url, "https://ui.example.invalid/mcp");
        assert_eq!(replaced.authorization.as_deref(), Some("Bearer ui-token"));
        assert_eq!(replaced.cf_access_client_id.as_deref(), Some("ui-id"));
        assert_eq!(replaced.cf_access_client_secret.as_deref(), Some("ui-secret"));

        // Empty/whitespace overrides do not clear the base values.
        let blank = apply_overrides(
            base.clone(),
            &McpOverrides {
                url: Some("  ".into()),
                authorization: Some("".into()),
                cf_access_client_id: Some("".into()),
                cf_access_client_secret: Some("  ".into()),
                extra_headers: Vec::new(),
            },
        );
        assert_eq!(blank.url, base.url);
        assert_eq!(blank.authorization.as_deref(), Some("Bearer env-token"));
        assert_eq!(blank.cf_access_client_id.as_deref(), Some("env-id"));
        assert_eq!(blank.cf_access_client_secret.as_deref(), Some("env-secret"));
    }

    #[test]
    fn load_config_with_error_omits_cf_credentials() {
        // Plain-HTTP rejection must not leak credentials into the message.
        let ov = McpOverrides {
            url: Some("http://mcp.example.invalid/mcp".into()),
            cf_access_client_id: Some("cf-id-marker".into()),
            cf_access_client_secret: Some("cf-secret-marker".into()),
            ..McpOverrides::default()
        };
        let err = match load_config_with(&ov) {
            Ok(_) => panic!("plain http URL must be rejected"),
            Err(e) => e,
        };
        assert!(!err.contains("cf-id-marker"), "error leaked client id: {err}");
        assert!(!err.contains("cf-secret-marker"), "error leaked secret: {err}");
    }

    #[test]
    fn classify_redirect_is_cf_access_auth_required() {
        // Cloudflare Access login redirect (not followed).
        let msg = classify_http_failure(&info(
            302,
            Some("https://example.cloudflareaccess.com/cdn-cgi/access/login/app?token=abc"),
            None,
            false,
            None,
            "",
        ));
        assert_eq!(msg, "Cloudflare Access の認証が必要です（CF-Access-Client-Id / Secret を確認してください）");
        // The Location URL itself is never echoed.
        assert!(!msg.contains("cloudflareaccess.com"));
        assert!(!msg.contains("token=abc"));

        let msg = classify_http_failure(&info(
            307,
            Some("https://mcp.example.invalid/cdn-cgi/access/login"),
            None,
            false,
            None,
            "<html>login</html>",
        ));
        assert_eq!(msg, CF_ACCESS_AUTH_REQUIRED);

        // Any other redirect from an MCP endpoint gets the same
        // friendly treatment (redirects are never followed).
        let msg = classify_http_failure(&info(301, Some("https://elsewhere.example.invalid/mcp"), None, false, None, ""));
        assert_eq!(msg, CF_ACCESS_AUTH_REQUIRED);
    }

    #[test]
    fn classify_200_html_login_page_is_cf_access_auth_required() {
        let html = "<!DOCTYPE html>\n<html><head><title>Sign in</title></head><body>Just a moment… cf-secret-marker</body></html>";
        let msg = classify_http_failure(&info(200, None, Some("text/html; charset=utf-8"), false, None, html));
        assert_eq!(msg, CF_ACCESS_AUTH_REQUIRED);
        // No HTML / body dump, no credentials echoed from the body.
        assert!(!msg.contains("<html"));
        assert!(!msg.contains("Just a moment"));
        assert!(!msg.contains("cf-secret-marker"));

        // HTML detected from the body alone (no content type).
        let msg = classify_http_failure(&info(200, None, None, false, None, html));
        assert_eq!(msg, CF_ACCESS_AUTH_REQUIRED);

        assert!(looks_like_html(Some("TEXT/HTML"), "{}"));
        assert!(looks_like_html(None, "  <!doctype html><html></html>"));
        assert!(!looks_like_html(Some("application/json"), r#"{"jsonrpc":"2.0"}"#));
        assert!(!looks_like_html(Some("text/event-stream"), "data: {}\n"));
    }

    #[test]
    fn classify_auth_failures() {
        // Plain 401/403 -> Splunk MCP token problem.
        assert_eq!(
            classify_http_failure(&info(401, None, Some("application/json"), false, None, r#"{"error":"unauthorized"}"#)),
            "Splunk MCP の認証に失敗しました（トークンを確認してください）"
        );
        assert_eq!(
            classify_http_failure(&info(403, None, None, false, Some("nginx"), "forbidden")),
            SPLUNK_AUTH_FAILED
        );

        // cf-access response header -> Cloudflare Access denied.
        let msg = classify_http_failure(&info(403, None, None, true, None, "forbidden"));
        assert_eq!(msg, CF_ACCESS_DENIED);
        assert!(msg.contains("Cloudflare Access denied"), "msg: {msg}");

        // Cloudflare server hint / body hint -> denied as well.
        assert_eq!(
            classify_http_failure(&info(403, None, None, false, Some("cloudflare"), "forbidden")),
            CF_ACCESS_DENIED
        );
        assert_eq!(
            classify_http_failure(&info(401, None, None, false, None, "cloudflareaccess login required")),
            CF_ACCESS_DENIED
        );
    }

    #[test]
    fn classify_other_http_status_snippet() {
        // Plain-text body: short, single-line snippet.
        let msg = classify_http_failure(&info(404, None, Some("text/plain"), false, None, "not\n  found   here\n"));
        assert_eq!(msg, "MCP HTTP 404: not found here");
        assert!(!msg.contains('\n'));

        // HTML body: status only, never the markup or its text.
        let msg = classify_http_failure(&info(
            502,
            None,
            Some("text/html"),
            false,
            None,
            "<html><body><h1>502 Bad Gateway</h1>cf-secret-marker</body></html>",
        ));
        assert_eq!(msg, "MCP HTTP 502");
        assert!(!msg.contains('<'));
        assert!(!msg.contains("cf-secret-marker"));

        // Tags are stripped from non-HTML bodies; whitespace collapses.
        let msg = classify_http_failure(&info(400, None, Some("text/plain"), false, None, "<b>bad</b>   gateway\nagain"));
        assert_eq!(msg, "MCP HTTP 400: bad gateway again");

        // Long bodies are truncated to a short snippet.
        let long = "x".repeat(500);
        let msg = classify_http_failure(&info(500, None, Some("text/plain"), false, None, &long));
        assert!(msg.starts_with("MCP HTTP 500: "));
        assert!(msg.chars().count() <= "MCP HTTP 500: ".chars().count() + 80, "msg: {msg}");
        assert!(!msg.contains('\n'));

        // Empty body: status only.
        assert_eq!(
            classify_http_failure(&info(404, None, None, false, None, "")),
            "MCP HTTP 404"
        );
    }

    #[test]
    fn classify_transport_errors() {
        for (reason, needle) in [
            ("timeout", "timeout"),
            ("failed to lookup address information: Name or service not known", "lookup"),
            ("Connection refused (os error 111)", "refused"),
            ("tls handshake failure: certificate expired", "certificate"),
            ("operation timed out after 180s", "timed out"),
        ] {
            let msg = classify_transport_error(reason);
            assert!(msg.contains("接続に失敗しました"), "msg: {msg}");
            assert!(msg.contains(needle), "msg {msg} should contain {needle}");
            assert!(!msg.contains('\n'));
        }

        // Multi-line / very long reasons are collapsed and truncated.
        let msg = classify_transport_error(&format!("boom\n{}", "y".repeat(500)));
        assert!(msg.contains("接続に失敗しました"));
        assert!(!msg.contains('\n'));
        assert!(msg.chars().count() <= 160, "msg: {msg}");

        assert!(classify_transport_error("").contains("接続に失敗しました"));
        assert!(classify_transport_error("   \n ").contains("接続に失敗しました"));
    }

    #[test]
    fn redact_credentials_cases() {
        let cfg = Config {
            authorization: Some("Bearer tok-marker".into()),
            cf_access_client_id: Some("cf-id-marker".into()),
            cf_access_client_secret: Some("cf-secret-marker".into()),
            ..Config::default()
        };
        let out = redact_credentials(
            "echo tok-marker cf-id-marker cf-secret-marker Bearer tok-marker".into(),
            &cfg,
        );
        assert!(!out.contains("tok-marker"), "out: {out}");
        assert!(!out.contains("cf-id-marker"), "out: {out}");
        assert!(!out.contains("cf-secret-marker"), "out: {out}");
        assert!(out.contains("***"));
    }

    #[test]
    fn build_agent_does_not_follow_redirects() {
        let agent = build_agent();
        assert_eq!(agent.config().max_redirects(), 0);
        assert!(!agent.config().http_status_as_error());
    }

    fn hs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
    }

    #[test]
    fn parse_extra_headers_newline_format() {
        // Basic lines, trimming, and first-colon split (value keeps ':'/URLs).
        let got = parse_extra_headers("X-Foo: bar\nX-Url: https://example.invalid:8443/a:b").unwrap();
        assert_eq!(got, hs(&[("X-Foo", "bar"), ("X-Url", "https://example.invalid:8443/a:b")]));
        let got = parse_extra_headers("  X-Foo  :   spaced value  ").unwrap();
        assert_eq!(got, hs(&[("X-Foo", "spaced value")]));
        // Empty / whitespace / comments-only inputs yield no headers.
        assert_eq!(parse_extra_headers("").unwrap(), Vec::<(String, String)>::new());
        assert_eq!(parse_extra_headers("  \n\n  ").unwrap(), Vec::<(String, String)>::new());
        assert_eq!(parse_extra_headers("# just a comment\n\n# another").unwrap(), Vec::<(String, String)>::new());
    }

    #[test]
    fn parse_extra_headers_comments_blanks_and_tab_value() {
        let src = "# heading\n\nX-Foo: bar\n   # indented comment\nX-Tab: a\tb\n";
        let got = parse_extra_headers(src).unwrap();
        assert_eq!(got, hs(&[("X-Foo", "bar"), ("X-Tab", "a\tb")]));
    }

    #[test]
    fn parse_extra_headers_json_format() {
        let got = parse_extra_headers(r#"{"X-Foo":"bar","X-Baz":"qux"}"#).unwrap();
        // serde_json without preserve_order sorts keys; compare as a set.
        let mut sorted = got.clone();
        sorted.sort();
        assert_eq!(sorted, hs(&[("X-Baz", "qux"), ("X-Foo", "bar")]));
        // Leading whitespace before '{' still selects JSON, values may contain ':'.
        let got = parse_extra_headers(r#"  {"X-Url":"https://example.invalid/a:b"}  "#).unwrap();
        assert_eq!(got, hs(&[("X-Url", "https://example.invalid/a:b")]));
        assert_eq!(parse_extra_headers("{}").unwrap(), Vec::<(String, String)>::new());
    }

    #[test]
    fn parse_extra_headers_invalid_json_errors_hide_values() {
        let err = parse_extra_headers(r#"{"X-Foo":"secret-marker",}"#).unwrap_err();
        assert!(err.contains("不正"), "err: {err}");
        assert!(!err.contains("secret-marker"), "err leaked value: {err}");
        let err = parse_extra_headers("{not json secret-marker").unwrap_err();
        assert!(!err.contains("secret-marker"), "err leaked value: {err}");
    }

    #[test]
    fn parse_extra_headers_non_string_json_values() {
        for src in [r#"{"X-Foo":123}"#, r#"{"X-Foo":true}"#, r#"{"X-Foo":null}"#, r#"{"X-Foo":["a"]}"#, r#"{"X-Foo":{"a":1}}"#] {
            let err = parse_extra_headers(src).unwrap_err();
            assert!(err.contains("X-Foo"), "err: {err} for {src}");
            assert!(err.contains("文字列"), "err: {err} for {src}");
        }
        let err = parse_extra_headers(r#"{"X-Foo":12345}"#).unwrap_err();
        assert!(!err.contains("12345"), "err leaked value: {err}");
    }

    #[test]
    fn validate_header_name_cases() {
        assert!(validate_header_name("X-Foo").is_ok());
        assert!(validate_header_name("x_custom-1.2~a|b").is_ok());
        // All RFC 7230 tchar punctuation is allowed.
        assert!(validate_header_name("!#$%&'*+-.^_`|~").is_ok());
        // Trimmed before validation.
        assert!(validate_header_name("  X-Foo  ").is_ok());
        for bad in ["", "   ", "Bad Name", "X Foo", "X\tFoo", "X-日本", "X/Foo", "X:Foo", "(X)", "日本語"] {
            assert!(validate_header_name(bad).is_err(), "expected err for {bad:?}");
        }
        // The same failures surface through parsing (both formats).
        assert!(parse_extra_headers("Bad Name: v").is_err());
        assert!(parse_extra_headers(": v").is_err());
        assert!(parse_extra_headers("X-日本: v").is_err());
        assert!(parse_extra_headers(r#"{"Bad Name":"v"}"#).is_err());
    }

    #[test]
    fn reserved_header_names_rejected_case_insensitively() {
        for name in ["Authorization", "authorization", "AUTHORIZATION", "Content-Type", "content-type", "Accept", "accept", "Mcp-Session-Id", "mcp-session-id", "MCP-SESSION-ID", "User-Agent", "user-agent", "Host", "host", "Content-Length", "content-length", "Transfer-Encoding", "Connection", "connection", "CF-Access-Client-Id", "cf-access-client-id", "CF-ACCESS-CLIENT-ID", "CF-Access-Client-Secret", "cf-access-client-secret"] {
            assert!(validate_header_name(name).is_err(), "reserved must fail: {name}");
            assert!(parse_extra_headers(&format!("{name}: some-value")).is_err(), "reserved must fail in parse: {name}");
        }
        assert!(parse_extra_headers(r#"{"authorization":"x"}"#).is_err());
        // Error may contain the NAME but never the value.
        let err = parse_extra_headers("Authorization: bearer-secret-marker").unwrap_err();
        assert!(err.contains("Authorization"), "err: {err}");
        assert!(!err.contains("bearer-secret-marker"), "err leaked value: {err}");
    }

    #[test]
    fn parse_extra_headers_rejects_bad_values() {
        // Empty values (both formats).
        assert!(parse_extra_headers("X-Foo:").is_err());
        assert!(parse_extra_headers("X-Foo:   ").is_err());
        assert!(parse_extra_headers(r#"{"X-Foo":""}"#).is_err());
        assert!(parse_extra_headers(r#"{"X-Foo":"   "}"#).is_err());
        // CR / LF / NUL / other control chars (via JSON escapes).
        for src in [r#"{"X-Foo":"a\nb-secret"}"#, r#"{"X-Foo":"a\rb"}"#, r#"{"X-Foo":"a\u0000b"}"#, r#"{"X-Foo":"a\u0001b"}"#, r#"{"X-Foo":"a\u007fb"}"#] {
            assert!(parse_extra_headers(src).is_err(), "expected err for {src:?}");
        }
        let err = parse_extra_headers(r#"{"X-Foo":"line1\nb-secret-marker"}"#).unwrap_err();
        assert!(!err.contains("b-secret-marker"), "err leaked value: {err}");
        assert!(!err.contains("line1"), "err leaked value: {err}");
        // Tab inside a value is allowed.
        assert_eq!(parse_extra_headers("X-Foo: a\tb").unwrap(), hs(&[("X-Foo", "a\tb")]));
        // validate_header_value directly.
        assert!(validate_header_value("X-Foo", "ok").is_ok());
        assert!(validate_header_value("X-Foo", "").is_err());
        assert!(validate_header_value("X-Foo", "a\rb").is_err());
        assert!(validate_header_value("X-Foo", "a\0b").is_err());
    }

    #[test]
    fn parse_extra_headers_rejects_duplicates_and_missing_colon() {
        let err = parse_extra_headers("X-Foo: one\nx-foo: two-secret").unwrap_err();
        assert!(err.contains("重複"), "err: {err}");
        assert!(!err.contains("two-secret"), "err leaked value: {err}");
        assert!(parse_extra_headers(r#"{"X-Foo":"1","x-foo":"2"}"#).is_err());
        assert!(validate_extra_headers(&hs(&[("X-A", "1"), ("x-a", "2")])).is_err());
        // Line without ':' is an error and the line content is not echoed.
        let err = parse_extra_headers("just-a-secret-no-colon").unwrap_err();
        assert!(!err.contains("just-a-secret-no-colon"), "err leaked line: {err}");
        let err = parse_extra_headers("X-Foo: ok\nno-colon-secret-here").unwrap_err();
        assert!(!err.contains("no-colon-secret-here"), "err leaked line: {err}");
    }

    #[test]
    fn validate_extra_headers_trims() {
        let got = validate_extra_headers(&hs(&[("  X-Foo ", "  bar  ")])).unwrap();
        assert_eq!(got, hs(&[("X-Foo", "bar")]));
    }

    #[test]
    fn env_extra_headers_parse_drops_invalid() {
        assert_eq!(parse_env_extra_headers(None), (Vec::new(), None));
        assert_eq!(parse_env_extra_headers(Some("   ")), (Vec::new(), None));
        assert_eq!(parse_env_extra_headers(Some("X-Foo: bar")), (hs(&[("X-Foo", "bar")]), None));
        let (headers, err) = parse_env_extra_headers(Some("Authorization: secret-marker"));
        assert!(headers.is_empty());
        let err = err.expect("invalid env headers must surface an error");
        assert!(!err.contains("secret-marker"), "err leaked value: {err}");
        let (headers, err) = parse_env_extra_headers(Some("{invalid secret-marker"));
        assert!(headers.is_empty());
        assert!(err.is_some());
    }

    #[test]
    fn apply_overrides_merges_extra_headers_case_insensitively() {
        let base = Config {
            extra_headers: hs(&[("X-Foo", "env-foo"), ("X-Bar", "env-bar")]),
            ..Config::default()
        };
        // No overrides: env headers kept.
        let kept = apply_overrides(base.clone(), &McpOverrides::default());
        assert_eq!(kept.extra_headers, base.extra_headers);
        // Same-name (different case) replaces in place; new names append.
        let merged = apply_overrides(
            base.clone(),
            &McpOverrides {
                extra_headers: hs(&[("x-foo", "ui-foo"), ("X-New", "ui-new")]),
                ..McpOverrides::default()
            },
        );
        assert_eq!(
            merged.extra_headers,
            hs(&[("x-foo", "ui-foo"), ("X-Bar", "env-bar"), ("X-New", "ui-new")])
        );
        // Overrides alone (empty base) are appended in order.
        let only = apply_overrides(
            Config::default(),
            &McpOverrides {
                extra_headers: hs(&[("X-A", "1"), ("X-B", "2")]),
                ..McpOverrides::default()
            },
        );
        assert_eq!(only.extra_headers, hs(&[("X-A", "1"), ("X-B", "2")]));
    }

    #[test]
    fn redact_credentials_scrubs_extra_header_values() {
        let cfg = Config {
            extra_headers: hs(&[("X-Api-Key", "extra-secret-marker"), ("X-Other", "other-marker")]),
            ..Config::default()
        };
        let out = redact_credentials("echoed extra-secret-marker and other-marker ok".into(), &cfg);
        assert!(!out.contains("extra-secret-marker"), "out: {out}");
        assert!(!out.contains("other-marker"), "out: {out}");
        assert!(out.contains("***"), "out: {out}");
    }

    #[test]
    fn load_config_with_rejects_invalid_override_headers_without_leaking() {
        let ov = McpOverrides {
            url: Some("https://mcp.example.invalid/mcp".into()),
            extra_headers: hs(&[("Authorization", "override-secret-marker")]),
            ..McpOverrides::default()
        };
        let err = match load_config_with(&ov) {
            Ok(_) => panic!("reserved override header must be rejected"),
            Err(e) => e,
        };
        assert!(!err.contains("override-secret-marker"), "err leaked value: {err}");
    }

    #[test]
    fn tool_names_from_list_cases() {
        let result = json!({
            "tools": [
                {"name": "splunk_run_query", "description": "run"},
                {"name": "splunk_submit_query"},
            ],
            "nextCursor": null,
        });
        assert_eq!(
            tool_names_from_list(&result),
            vec!["splunk_run_query".to_string(), "splunk_submit_query".to_string()]
        );
        // Missing key / non-array / non-object result: no names.
        assert!(tool_names_from_list(&json!({})).is_empty());
        assert!(tool_names_from_list(&json!({"tools": "nope"})).is_empty());
        assert!(tool_names_from_list(&Value::Null).is_empty());
        // Malformed entries are ignored.
        let malformed = json!({
            "tools": [
                {"name": "good"},
                {"description": "no name"},
                {"name": 42},
                {"name": null},
                "plain string",
                7,
                null,
                {"name": "also_good"},
            ],
        });
        assert_eq!(
            tool_names_from_list(&malformed),
            vec!["good".to_string(), "also_good".to_string()]
        );
    }

    #[test]
    fn missing_required_tools_cases() {
        let all: Vec<String> = REQUIRED_TOOLS.iter().map(|s| s.to_string()).collect();
        assert!(missing_required_tools(&all).is_empty());

        // Some missing: exact list, in REQUIRED_TOOLS order (not input order).
        let partial = vec![
            "splunk_get_query_results".to_string(),
            "splunk_run_query".to_string(),
            "unrelated_tool".to_string(),
        ];
        assert_eq!(
            missing_required_tools(&partial),
            vec!["splunk_submit_query", "splunk_cancel_query"]
        );

        // Empty list: all four required tools are missing.
        assert_eq!(missing_required_tools(&[]), REQUIRED_TOOLS.to_vec());
    }

    #[test]
    fn missing_tools_warning_cases() {
        assert_eq!(missing_tools_warning(&[]), None);

        let missing = ["splunk_submit_query", "splunk_cancel_query"];
        let warning = missing_tools_warning(&missing).expect("warning for missing tools");
        for name in missing {
            assert!(warning.contains(name), "warning must contain {name}: {warning}");
        }
        assert!(warning.contains("必要なツールがありません"), "warning: {warning}");

        let single = missing_tools_warning(&["splunk_run_query"]).expect("single missing tool");
        assert!(single.contains("splunk_run_query"), "warning: {single}");
    }

    #[test]
    fn parse_server_info_cases() {
        let full = json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "splunk-mcp-server", "version": "1.2.3"},
        });
        let info = parse_server_info(&full);
        assert_eq!(info.name, "splunk-mcp-server");
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.protocol_version, "2025-03-26");

        // Missing fields fall back to "?".
        let partial = parse_server_info(&json!({"serverInfo": {"name": "only-name"}}));
        assert_eq!(partial.name, "only-name");
        assert_eq!(partial.version, "?");
        assert_eq!(partial.protocol_version, "?");

        let empty = parse_server_info(&json!({}));
        assert_eq!(empty.name, "?");
        assert_eq!(empty.version, "?");
        assert_eq!(empty.protocol_version, "?");

        // Empty/whitespace/non-string fields fall back to "?" too.
        let blank = parse_server_info(&json!({
            "protocolVersion": "  ",
            "serverInfo": {"name": "", "version": 3},
        }));
        assert_eq!(blank.name, "?");
        assert_eq!(blank.version, "?");
        assert_eq!(blank.protocol_version, "?");
    }

    #[test]
    fn conn_test_report_summary_cases() {
        let server = ServerInfo {
            name: "splunk-mcp-server".to_string(),
            version: "1.2.3".to_string(),
            protocol_version: "2025-03-26".to_string(),
        };

        // OK: single line, no warning, no error.
        let ok = ConnTestReport {
            server: server.clone(),
            missing_tools: vec![],
            tools_error: None,
        };
        assert_eq!(
            ok.summary(),
            "接続OK: splunk-mcp-server 1.2.3 (protocol 2025-03-26)"
        );

        // Missing tools: warning on a new line naming every missing tool.
        let missing = ConnTestReport {
            server: server.clone(),
            missing_tools: vec!["splunk_submit_query", "splunk_cancel_query"],
            tools_error: None,
        };
        let summary = missing.summary();
        let lines: Vec<&str> = summary.lines().collect();
        assert_eq!(lines.len(), 2, "summary: {summary}");
        assert_eq!(lines[0], "接続OK: splunk-mcp-server 1.2.3 (protocol 2025-03-26)");
        assert!(lines[1].contains("splunk_submit_query"), "summary: {summary}");
        assert!(lines[1].contains("splunk_cancel_query"), "summary: {summary}");

        // tools/list failure: error line instead of the missing-tool warning.
        let failed = ConnTestReport {
            server,
            missing_tools: vec![],
            tools_error: Some("MCP error -32601: method not found".to_string()),
        };
        let summary = failed.summary();
        let lines: Vec<&str> = summary.lines().collect();
        assert_eq!(lines.len(), 2, "summary: {summary}");
        assert_eq!(lines[0], "接続OK: splunk-mcp-server 1.2.3 (protocol 2025-03-26)");
        assert_eq!(lines[1], "tools/list 失敗: MCP error -32601: method not found");
    }
}
