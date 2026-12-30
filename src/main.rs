//! splunk-gpui — a GPUI (Rust) front-end for a Splunk MCP server.
//!
//! Layout: NL input (bottom), SPL bar, timeline, virtualized log list
//! (uniform_list, full width); fields live in a left drawer (Fields button,
//! grouped, single-value fields collapsed); detail panel overlays right
//! when a row is selected.
//! Connects directly to a Splunk MCP endpoint (URL + Bearer token from
//! the settings UI or SPLUNK_GPUI_MCP_URL / SPLUNK_GPUI_MCP_TOKEN).
//! NL -> SPL generation uses an OpenAI-compatible API key directly.
//! Before the first successful fetch, local mock rows are shown; the
//! app never touches the server at startup.

use gpui::{
    div, prelude::*, px, rgb, uniform_list, AnyElement, App, Bounds, Context, Entity,
    FontWeight, FocusHandle, Focusable, KeyDownEvent, ScrollHandle, TitlebarOptions, Window,
    WindowBounds, WindowOptions,
};

mod llm;
mod mcp;
mod text_input;

use rodio::Source as _;
use text_input::TextInput;

// Color tokens (8): background 3 layers, border, text 2 levels, accent 1, danger 1.
// Accent (desaturated orange) is reserved for the currently selected condition/window.
const BG: u32 = 0x131722;
const PANEL: u32 = 0x1b2130;
const PANEL2: u32 = 0x252e42;
const BORDER: u32 = 0x3d4a66;
const TEXT: u32 = 0xe0e0e0;
const DIM: u32 = 0x9aa5b8;
const ACCENT: u32 = 0xe08d51;
const DANGER: u32 = 0xe8655a;
const MONO: &str = "Consolas";
const ROWS: usize = 10_000;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next() as usize) % xs.len()]
    }
}

#[derive(Clone)]
struct LogRow {
    time: String,
    method: String,
    path: String,
    raw: String,
    chips: Vec<(String, String)>,
    /// All scalar fields of the row (top-level cols + nested `cf.*` from raw),
    /// used for dynamic table columns and the local index.
    fields: Vec<(String, String)>,
}

struct FieldInfo {
    name: String,
    values: Vec<(String, u32)>,
}

#[derive(Clone, Copy)]
struct WindowPreset {
    label: &'static str,
    earliest: &'static str,
    span: &'static str,
}

const WINDOWS: &[WindowPreset] = &[
    WindowPreset { label: "1h", earliest: "-1h", span: "30s" },
    WindowPreset { label: "6h", earliest: "-6h", span: "5m" },
    WindowPreset { label: "24h", earliest: "-24h", span: "15m" },
    WindowPreset { label: "7d", earliest: "-7d", span: "1h" },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewMode {
    List,
    Table,
}

fn mock_logs() -> Vec<LogRow> {
    let paths = ["/", "/.env", "/.env.backup", "/.env.production", "/api/users",
                 "/checkout", "/wp-login.php", "/robots.txt"];
    let nets: [(&str, &str, &str, u32); 5] = [
        ("203.0.113.7", "US", "DFW", 64501),
        ("192.0.2.10", "JP", "KIX", 64502),
        ("198.51.100.23", "US", "IAD", 64503),
        ("203.0.113.42", "DE", "FRA", 64504),
        ("198.51.100.99", "NL", "AMS", 64505),
    ];
    let uas = ["Chrome/131 Linux", "Safari iPhone", "Twitter iPhone", "curl/8.0", "Firefox/128"];
    let mut rng = Rng(0x5eed);
    let base = 12 * 3600 + 45 * 60 + 10;
    (0..ROWS)
        .map(|i| {
            let secs = base - (i as i64) * 1;
            let (ip, country, colo, asn) = *rng.pick(&nets);
            let method = if rng.next() % 10 == 9 { "POST" } else { "GET" };
            let path: &'static str = *rng.pick(&paths);
            let ua: &'static str = *rng.pick(&uas);
            let ray = format!("a71{:013x}", rng.next());
            let us = base - secs;
            let utc = secs - 9 * 3600;
            let raw = format!(
                "{{\"ts\":\"2026-12-30T{:02}:{:02}:{:02}.{:03}Z\",\"method\":\"{method}\",\"path\":\"{path}\",\"query\":\"\",\"user_agent\":\"{ua}\",\"content_length\":\"\",\"content_type\":\"\",\"referer\":\"\",\"cf\":{{\"ip\":\"{ip}\",\"country\":\"{country}\",\"asn\":{asn},\"colo\":\"{colo}\"}},\"ray\":\"{ray}\"}}",
                utc / 3600, (utc % 3600) / 60, utc % 60, (us * 37) % 1000);
            LogRow {
                time: format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60),
                method: method.to_string(),
                path: path.to_string(),
                fields: vec![
                    ("method".into(), method.to_string()),
                    ("path".into(), path.to_string()),
                    ("cf.ip".into(), ip.to_string()),
                    ("cf.country".into(), country.to_string()),
                    ("user_agent".into(), ua.to_string()),
                    ("host".into(), "web01.example.com".into()),
                    ("source".into(), "http:web_access".into()),
                    ("sourcetype".into(), "access_combined".into()),
                    ("index".into(), "main".into()),
                ],
                chips: vec![
                    ("method".into(), method.to_string()),
                    ("path".into(), path.to_string()),
                    ("cf.ip".into(), ip.to_string()),
                    ("cf.country".into(), country.to_string()),
                    ("user_agent".into(), ua.to_string()),
                ],
                raw,
            }
        })
        .collect()
}

fn mock_timeline() -> Vec<u32> {
    (0..60u32)
        .map(|i| {
            let base = 14 + (i.wrapping_mul(37) % 23);
            if (44..=46).contains(&i) { base + 42 } else { base }
        })
        .collect()
}

fn mock_field_groups() -> Vec<(&'static str, Vec<FieldInfo>)> {
    fn f(name: &str, vals: &[(&str, u32)]) -> FieldInfo {
        FieldInfo {
            name: name.to_string(),
            values: vals.iter().map(|(v, c)| (v.to_string(), *c)).collect(),
        }
    }
    vec![
        ("Selected", vec![
            f("index", &[("main", 10000)]),
            f("sourcetype", &[("access_combined", 10000)]),
            f("host", &[("web01.example.com", 10000)]),
        ]),
        ("Request", vec![
            f("path", &[("/", 2311), ("/.env", 1180), ("/.env.backup", 1040),
                ("/api/users", 990), ("/checkout", 870), ("/wp-login.php", 760), ("/.env.production", 640), ("/robots.txt", 220)]),
            f("method", &[("GET", 9012), ("POST", 988)]),
            f("user_agent", &[("Safari iPhone", 3110), ("Chrome/131 Linux", 2980),
                ("Twitter iPhone", 2104), ("Firefox/128", 1044), ("curl/8.0", 762)]),
        ]),
        ("Client", vec![
            f("cf.country", &[("JP", 6412), ("US", 2903), ("DE", 411), ("NL", 274)]),
            f("cf.ip", &[("192.0.2.10", 3901), ("203.0.113.7", 3010),
                ("198.51.100.23", 1604), ("203.0.113.42", 930), ("198.51.100.99", 555)]),
            f("cf.colo", &[("KIX", 3901), ("DFW", 3010), ("IAD", 1604), ("FRA", 930), ("AMS", 555)]),
            f("cf.asn", &[("64502", 3901), ("64501", 3010), ("64503", 1604), ("64504", 930), ("64505", 555)]),
        ]),
        ("Content", vec![
            f("referer", &[("(empty)", 7201), ("https://t.co/", 1502), ("https://example.com/landing", 1297)]),
            f("content_type", &[("(empty)", 8810), ("application/json", 1190)]),
        ]),
    ]
}

/// Non-secret settings persisted between restarts (MCP URL, LLM base/model,
/// time zone). Credentials are NEVER persisted: tokens and API keys live in
/// memory only (settings drawer or env vars, per session).
#[derive(Clone, Default)]
struct PersistedSettings {
    mcp_url: Option<String>,
    api_base: Option<String>,
    model: Option<String>,
    tz_offset_hours: Option<i32>,
}

fn settings_file_path() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("SPLUNK_GPUI_SETTINGS_FILE") {
        if !p.trim().is_empty() {
            return Some(std::path::PathBuf::from(p));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return Some(std::path::PathBuf::from(appdata).join("splunk-gpui").join("settings.json"));
        }
    }
    let home = std::env::var("USERPROFILE").ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))?;
    Some(std::path::PathBuf::from(home).join(".config").join("splunk-gpui").join("settings.json"))
}

fn load_persisted_from(path: Option<&std::path::Path>) -> PersistedSettings {
    let Some(path) = path else { return Default::default() };
    let Ok(text) = std::fs::read_to_string(path) else { return Default::default() };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return Default::default() };
    let get = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.trim().is_empty())
    };
    PersistedSettings {
        mcp_url: get("mcp_url"),
        api_base: get("api_base"),
        model: get("model"),
        tz_offset_hours: v
            .get("tz_offset_hours")
            .and_then(|x| x.as_i64())
            .map(|n| n.clamp(-12, 14) as i32),
    }
}

fn save_persisted_to(path: Option<&std::path::Path>, s: &PersistedSettings) {
    let Some(path) = path else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let v = serde_json::json!({
        "mcp_url": s.mcp_url,
        "api_base": s.api_base,
        "model": s.model,
        "tz_offset_hours": s.tz_offset_hours,
    });
    let _ = std::fs::write(path, serde_json::to_string_pretty(&v).unwrap_or_default());
}

fn fmt_clock(secs_of_day: i64) -> String {
    let s = secs_of_day.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// Event time as a local clock (HH:MM:SS) shifted by `offset_hours` from
/// UTC (default +9, JST). ISO strings from MCP are UTC (`+00:00`); date
/// rollover is ignored (clock only).
fn fmt_event_time(v: Option<&serde_json::Value>, offset_hours: i64) -> String {
    match v {
        Some(serde_json::Value::String(s)) if s.len() >= 19 => {
            let h: i64 = s[11..13].parse().unwrap_or(0);
            let m: i64 = s[14..16].parse().unwrap_or(0);
            let sec: i64 = s[17..19].parse().unwrap_or(0);
            fmt_clock(h * 3600 + m * 60 + sec + offset_hours * 3600)
        }
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => {
            let epoch = n.as_f64().unwrap_or(0.0) as i64;
            fmt_clock(epoch + offset_hours * 3600)
        }
        _ => String::new(),
    }
}

fn get_dotted<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, path: &str) -> Option<&'a str> {
    let mut parts = path.split('.');
    let mut node = obj.get(parts.next()?)?;
    for part in parts {
        node = node.as_object().and_then(|o| o.get(part))?;
    }
    node.as_str()
}

fn scalar_str(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Display chips for a result row: priority fields first (from the row,
/// falling back to fields parsed out of `_raw`, incl. nested `cf.*`),
/// then other scalar fields alphabetically. Capped at 6.
fn build_chips(
    obj: &serde_json::Map<String, serde_json::Value>,
    raw_obj: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<(String, String)> {
    const PRIORITY: &[&str] = &[
        "method", "path", "cf.ip", "cf.country", "cf.colo", "user_agent",
        "host", "source", "sourcetype", "events", "first_seen", "last_seen", "host_count",
    ];
    fn push_chip(out: &mut Vec<(String, String)>, k: &str, v: String) {
        if !v.is_empty() && !out.iter().any(|(ek, _)| ek == k) {
            out.push((k.to_string(), v));
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for k in PRIORITY {
        let v = obj.get(*k).and_then(scalar_str)
            .or_else(|| raw_obj.and_then(|o| get_dotted(o, k)).map(|s| s.to_string()));
        if let Some(v) = v {
            push_chip(&mut out, k, v);
        }
    }
    let mut extra: Vec<&String> = obj.keys()
        .filter(|k| !k.starts_with('_') && !PRIORITY.contains(&k.as_str()))
        .collect();
    extra.sort();
    for k in extra {
        if out.len() >= 6 {
            break;
        }
        if let Some(v) = obj.get(k).and_then(scalar_str) {
            push_chip(&mut out, k, v);
        }
    }
    out.truncate(6);
    out
}

/// field -> value -> row indices, for local chip filtering.
type LocalIndex = std::collections::HashMap<String, std::collections::HashMap<String, Vec<usize>>>;

fn merged_scalars(
    obj: &serde_json::Map<String, serde_json::Value>,
    raw_obj: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |k: String, v: String| {
        if !v.is_empty() && !out.iter().any(|(ek, _)| *ek == k) {
            out.push((k, v));
        }
    };
    for (k, v) in obj {
        if k == "_raw" {
            continue;
        }
        if let Some(s) = scalar_str(v) {
            push(k.clone(), s);
        }
    }
    if let Some(ro) = raw_obj {
        for (k, v) in ro {
            match v {
                serde_json::Value::Object(inner) => {
                    for (sk, sv) in inner {
                        if let Some(s) = scalar_str(sv) {
                            push(format!("{k}.{sk}"), s);
                        }
                    }
                }
                _ => {
                    if let Some(s) = scalar_str(v) {
                        push(k.clone(), s);
                    }
                }
            }
        }
    }
    out
}

fn build_index_from_logs(logs: &[LogRow]) -> LocalIndex {
    let mut index: LocalIndex = Default::default();
    for (i, r) in logs.iter().enumerate() {
        for (k, v) in &r.fields {
            index.entry(k.clone()).or_default().entry(v.clone()).or_default().push(i);
        }
    }
    index
}

/// Table columns from the fetched rows: most frequent non-internal fields,
/// up to 6 (time is always the fixed first column).
fn visible_columns(all: &[String], hidden: &std::collections::HashSet<String>) -> Vec<String> {
    all.iter().filter(|c| !hidden.contains(c.as_str())).cloned().collect()
}

fn compute_table_columns(logs: &[LogRow]) -> Vec<String> {
    let mut freq: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for r in logs {
        for (k, _) in &r.fields {
            if !k.starts_with('_') {
                *freq.entry(k.as_str()).or_insert(0) += 1;
            }
        }
    }
    let mut cols: Vec<(&str, usize)> = freq.into_iter().collect();
    cols.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    cols.truncate(6);
    cols.into_iter().map(|(k, _)| k.to_string()).collect()
}

/// Parse a chip filter string: `field="value"` (include) or `!field="value"` (exclude).
fn parse_chip(chip: &str) -> Option<(&str, &str, bool)> {
    let (invert, rest) = match chip.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, chip),
    };
    let (field, val) = rest.split_once('=')?;
    let val = val.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(val);
    Some((field, val, invert))
}

fn rows_to_logs(rows: &[serde_json::Value], tz_offset_hours: i64) -> (Vec<LogRow>, LocalIndex) {
    let mut logs: Vec<LogRow> = Vec::new();
    let mut index: LocalIndex = Default::default();
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let raw0 = crate::mcp::row_str(obj, &["_raw"]);
        let raw: String = if raw0.is_empty() { serde_json::Value::Object(obj.clone()).to_string() } else { raw0.to_string() };
        // fast-mode results may only carry _raw + default fields;
        // fall back to fields parsed out of the raw JSON (incl. nested cf.*).
        let raw_obj = serde_json::from_str::<serde_json::Value>(&raw).ok()
            .and_then(|v| v.as_object().cloned());
        let field = |path: &str, plain: &str| -> String {
            let direct = crate::mcp::row_str(obj, &[path, plain]);
            if !direct.is_empty() {
                return direct.to_string();
            }
            raw_obj.as_ref()
                .and_then(|o| get_dotted(o, path).or_else(|| get_dotted(o, plain)))
                .unwrap_or("")
                .to_string()
        };
        let mut time = fmt_event_time(obj.get("_time"), tz_offset_hours);
        if time.is_empty() {
            // Aggregated rows (stats/timechart) may carry first_seen/last_seen instead.
            for k in ["first_seen", "last_seen"] {
                if let Some(s) = obj.get(k).and_then(serde_json::Value::as_str) {
                    if s.len() >= 19 {
                        time = s[11..19].to_string();
                        break;
                    }
                }
            }
        }
        if time.is_empty() {
            if let Some(o) = &raw_obj {
                if let Some(ts) = get_dotted(o, "ts") {
                    time = fmt_event_time(Some(&serde_json::Value::String(ts.to_string())), tz_offset_hours);
                }
            }
        }
        let merged = merged_scalars(obj, raw_obj.as_ref());
        let i = logs.len();
        for (k, v) in &merged {
            index.entry(k.clone()).or_default().entry(v.clone()).or_default().push(i);
        }
        logs.push(LogRow {
            time,
            method: field("method", "method"),
            path: field("path", "path"),
            chips: build_chips(obj, raw_obj.as_ref()),
            fields: merged,
            raw,
        });
    }
    (logs, index)
}

/// Local grep over fetched rows (raw text). `invert` negates the match.
fn grep_filter(
    logs: &[LogRow],
    pattern: &str,
    case_sensitive: bool,
    invert: bool,
    use_regex: bool,
) -> Result<Vec<usize>, String> {
    enum Matcher {
        Literal(String),
        Regex(regex::Regex),
    }
    let matcher = if use_regex {
        let re = regex::RegexBuilder::new(pattern)
            .case_insensitive(!case_sensitive)
            .build()
            .map_err(|e| e.to_string())?;
        Matcher::Regex(re)
    } else if case_sensitive {
        Matcher::Literal(pattern.to_string())
    } else {
        Matcher::Literal(pattern.to_lowercase())
    };
    Ok(logs
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            let hit = match &matcher {
                Matcher::Literal(n) => {
                    if case_sensitive {
                        r.raw.contains(n.as_str())
                    } else {
                        r.raw.to_lowercase().contains(n.as_str())
                    }
                }
                Matcher::Regex(re) => re.is_match(&r.raw),
            };
            hit != invert
        })
        .map(|(i, _)| i)
        .collect())
}

/// Sum consecutive buckets down to at most `target` bars (e.g. a
/// 2000-bucket timechart over an unbounded range).
/// Start looping the bundled break music (`assets/break.m4a`) at low volume.
/// Returns None silently when the file or an audio device is unavailable.
fn start_boss_audio(volume: f32) -> Option<(rodio::OutputStream, rodio::Sink)> {
    fn try_play<R: std::io::Read + std::io::Seek + Send + Sync + 'static>(
        reader: R,
        volume: f32,
    ) -> Option<(rodio::OutputStream, rodio::Sink)> {
        let source = rodio::Decoder::new(reader).ok()?;
        let (stream, handle) = rodio::OutputStream::try_default().ok()?;
        let sink = rodio::Sink::try_new(&handle).ok()?;
        sink.set_volume(volume);
        sink.append(source.repeat_infinite());
        Some((stream, sink))
    }
    // Embedded asset first (single-exe distribution), then files on disk.
    if let Some(x) = try_play(std::io::Cursor::new(include_bytes!("../assets/break.m4a") as &[u8]), volume) {
        return Some(x);
    }
    let mut candidates: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from("assets/break.m4a")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("../../assets/break.m4a"));
            candidates.push(dir.join("../assets/break.m4a"));
        }
    }
    let file = candidates.iter().find_map(|p| std::fs::File::open(p).ok())?;
    try_play(std::io::BufReader::new(file), volume)
}

/// Breathing-guide phase for elapsed break time: 4s inhale, 6s exhale.
/// Returns (label, circle diameter px) with smoothstep easing.
fn breath_phase(elapsed_secs: f32) -> (&'static str, f32) {
    fn smooth(k: f32) -> f32 {
        k * k * (3.0 - 2.0 * k)
    }
    let t = elapsed_secs.rem_euclid(10.0);
    if t < 4.0 {
        ("吸って…", 120.0 * (0.65 + 0.35 * smooth(t / 4.0)))
    } else {
        ("吐いて…", 120.0 * (1.0 - 0.35 * smooth((t - 4.0) / 6.0)))
    }
}

/// Small pill button used on the break screen.
fn boss_btn(id: &'static str, active: bool) -> gpui::Stateful<gpui::Div> {
    div().id(id).px(px(8.)).py(px(2.)).rounded_sm().cursor_pointer().text_xs()
        .bg(rgb(if active { ACCENT } else { PANEL2 }))
        .border_1().border_color(rgb(BORDER))
        .text_color(rgb(if active { 0x1a1206 } else { TEXT }))
        .hover(|s| s.bg(rgb(BORDER)))
}

fn downsample(values: &[u32], target: usize) -> Vec<u32> {
    if values.len() <= target || target == 0 {
        return values.to_vec();
    }
    let mut out = Vec::with_capacity(target);
    for i in 0..target {
        let start = i * values.len() / target;
        let end = ((i + 1) * values.len() / target).max(start + 1);
        out.push(values[start..end].iter().sum());
    }
    out
}

/// Field names explicitly used in the base search of the current SPL
/// (tokens of the form `field=value` before the first pipe).
fn parse_spl_fields(spl: &str) -> std::collections::HashSet<String> {
    let base = spl.split('|').next().unwrap_or(spl);
    base.split_whitespace()
        .filter_map(|tok| {
            let (field, _) = tok.split_once('=')?;
            let field = field.trim_matches('"');
            if field.is_empty() || field.starts_with("earliest") || field.starts_with("latest") {
                None
            } else {
                Some(field.to_string())
            }
        })
        .collect()
}

fn group_of(name: &str, nvals: usize, spl_fields: &std::collections::HashSet<String>) -> &'static str {
    if spl_fields.contains(name) || nvals <= 1 {
        return "Selected";
    }
    if name.starts_with("cf.") {
        return "Client";
    }
    match name {
        "path" | "method" | "user_agent" | "query" | "uri" | "http_method" | "request_method" | "status" => "Request",
        _ if name.starts_with("content_") || name == "referer" => "Content",
        _ => "Selected",
    }
}

fn fields_to_groups(rows: &[serde_json::Value], spl_fields: &std::collections::HashSet<String>) -> Vec<(&'static str, Vec<FieldInfo>)> {
    let mut groups: Vec<(&'static str, Vec<FieldInfo>)> = vec![
        ("Selected", vec![]),
        ("Request", vec![]),
        ("Client", vec![]),
        ("Content", vec![]),
    ];
    for r in rows {
        let Some(obj) = r.as_object() else { continue };
        let name = crate::mcp::row_str(obj, &["field"]).to_string();
        if name.is_empty() {
            continue;
        }
        let count: u64 = match obj.get("count") {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        };
        if count == 0 {
            continue;
        }
        let mut vals: Vec<(String, u32)> = Vec::new();
        if let Some(arr) = obj.get("values").and_then(serde_json::Value::as_str)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v.as_array().cloned())
        {
            for item in &arr {
                let Some(io) = item.as_object() else { continue };
                let val = match io.get("value") {
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => continue,
                };
                let c: u32 = match io.get("count") {
                    Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0).min(u32::MAX as u64) as u32,
                    Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(0),
                    _ => 0,
                };
                vals.push((val, c));
            }
        }
        let g = group_of(&name, vals.len(), spl_fields);
        if let Some((_, fields)) = groups.iter_mut().find(|(t, _)| *t == g) {
            fields.push(FieldInfo { name, values: vals });
        }
    }
    groups.retain(|(_, fields)| !fields.is_empty());
    groups
}

/// Path fragments that look like sensitive-file probes (shown in danger color).
const SENSITIVE_MARKERS: &[&str] = &[".env", "wp-login", ".git/", "phpinfo", "/.aws", "credentials", ".bak"];

fn is_probe(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    SENSITIVE_MARKERS.iter().any(|m| p.contains(m))
}

struct SplunkFront {
    focus_handle: FocusHandle,
    fields_scroll: ScrollHandle,
    detail_scroll: ScrollHandle,
    json_collapsed: std::collections::HashSet<String>,
    collapsed: std::collections::HashSet<String>,
    collapsed_groups: std::collections::HashSet<String>,
    chat_input: Entity<TextInput>,
    spl_input: Entity<TextInput>,
    spl: String,
    status: String,
    chips: Vec<String>,
    logs: Vec<LogRow>,
    timeline: Vec<u32>,
    selected: Option<usize>,
    win_start: Option<usize>,
    mode: ViewMode,
    fields_open: bool,
    field_groups: Vec<(&'static str, Vec<FieldInfo>)>,
    loading: bool,
    live: bool,
    window_idx: usize,
    focus_chat_pending: bool,
    grep_mode: bool,
    grep_case: bool,
    grep_invert: bool,
    grep_regex: bool,
    grep_active: Option<String>,
    visible: Vec<usize>,
    table_columns: Vec<String>,
    hidden_columns: std::collections::HashSet<String>,
    mcp_client: Option<crate::mcp::Client>,
    job_sid: crate::mcp::SidSlot,
    list_scroll: gpui::UniformListScrollHandle,
    snap_gen: usize,
    run_id: usize,
    run_started: Option<std::time::Instant>,
    boss_mode: bool,
    boss_audio: Option<(rodio::OutputStream, rodio::Sink)>,
    boss_muted: bool,
    boss_volume: f32,
    break_started: Option<std::time::Instant>,
    break_timer_secs: Option<u64>,
    break_done: bool,
    break_gen: usize,
    breath_guide: bool,
    work_started: std::time::Instant,
    rest_banner: bool,
    rest_banner_since: Option<std::time::Instant>,
    rest_reminder: bool,
    idle_loops_started: bool,
    index: LocalIndex,
    settings_open: bool,
    settings_scroll: ScrollHandle,
    set_model: Entity<TextInput>,
    cfg_model: Option<String>,
    cfg_api_base: Option<String>,
    cfg_api_key: Option<String>,
    set_api_base: Entity<TextInput>,
    set_api_key: Entity<TextInput>,
    cfg_mcp: crate::mcp::McpOverrides,
    set_mcp_url: Entity<TextInput>,
    set_mcp_auth: Entity<TextInput>,
    tz_offset_hours: i32,
    set_tz: Entity<TextInput>,
    persist_path: Option<std::path::PathBuf>,
}

impl Focusable for SplunkFront {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SplunkFront {
    fn new(cx: &mut Context<Self>) -> Self {
        let chat_input = cx.new(|cx| {
            TextInput::new(cx, "自然言語で検索… (Enterで送信 / Escで消去)", "")
        });
        let spl_initial_owned;
        let spl_initial: &str = match std::env::var("SPLUNK_GPUI_INITIAL_SPL") {
            Ok(v) if !v.trim().is_empty() => {
                spl_initial_owned = v;
                &spl_initial_owned
            }
            _ => "index=* | head 10000",
        };
        let spl_input = cx.new(|cx| TextInput::new(cx, "SPL", spl_initial));
        let env_cfg = crate::mcp::env_config();
        let persist_path = settings_file_path();
        let persisted = load_persisted_from(persist_path.as_deref());
        let tz_initial: i32 = persisted
            .tz_offset_hours
            .or_else(|| {
                std::env::var("SPLUNK_GPUI_TZ_OFFSET_HOURS")
                    .ok()
                    .and_then(|v| v.trim().parse::<i32>().ok())
                    .map(|n| n.clamp(-12, 14))
            })
            .unwrap_or(9);
        let mcp_url_initial = persisted.mcp_url.clone().unwrap_or_else(|| env_cfg.url.clone());
        let model_initial = persisted.model.clone().unwrap_or_else(crate::llm::default_model);
        let api_base_initial = persisted.api_base.clone().unwrap_or_else(crate::llm::default_api_base);
        let set_mcp_url = cx.new(|cx| {
            TextInput::new(cx, "MCP URL", &mcp_url_initial)
        });
        let set_mcp_auth = cx.new(|cx| {
            let mut input = TextInput::new(cx, "Bearer トークン", env_cfg.authorization.as_deref().unwrap_or(""));
            input.set_masked(true, cx);
            input
        });
        let set_model = cx.new(|cx| TextInput::new(cx, "model", &model_initial));
        let set_api_base = cx.new(|cx| TextInput::new(cx, "https://api.openai.com/v1", &api_base_initial));
        let set_tz = cx.new(|cx| TextInput::new(cx, "9", &tz_initial.to_string()));
        let set_api_key = cx.new(|cx| {
            let mut input = TextInput::new(cx, "APIキー", &std::env::var("SPLUNK_GPUI_API_KEY").unwrap_or_default());
            input.set_masked(true, cx);
            input
        });
        let logs = mock_logs();
        let table_columns = compute_table_columns(&logs);
        let index = build_index_from_logs(&logs);
        let visible: Vec<usize> = (0..logs.len()).collect();
        Self {
            focus_handle: cx.focus_handle(),
            fields_scroll: ScrollHandle::default(),
            detail_scroll: ScrollHandle::default(),
            json_collapsed: std::collections::HashSet::new(),
            collapsed_groups: std::collections::HashSet::new(),
            // Single-value fields start collapsed (their facet carries no distribution).
            collapsed: ["index", "sourcetype", "host"].iter().map(|s| s.to_string()).collect(),
            chat_input,
            spl_input,
            spl: spl_initial.into(),
            status: "モック表示中 — RunでMCP接続".into(),
            chips: Vec::new(),
            logs,
            visible,
            table_columns,
            hidden_columns: Default::default(),
            timeline: mock_timeline(),
            selected: None,
            win_start: None,
            mode: ViewMode::List,
            fields_open: false,
            field_groups: mock_field_groups(),
            loading: false,
            live: false,
            window_idx: 2,
            focus_chat_pending: false,
            grep_mode: false,
            grep_case: false,
            grep_invert: false,
            grep_regex: false,
            grep_active: None,
            mcp_client: None,
            job_sid: Default::default(),
            list_scroll: gpui::UniformListScrollHandle::new(),
            snap_gen: 0,
            run_id: 0,
            run_started: None,
            boss_mode: false,
            boss_audio: None,
            boss_muted: false,
            boss_volume: 0.25,
            break_started: None,
            break_timer_secs: None,
            break_done: false,
            break_gen: 0,
            breath_guide: true,
            work_started: std::time::Instant::now(),
            rest_banner: false,
            rest_banner_since: None,
            rest_reminder: true,
            idle_loops_started: false,
            index,
            settings_open: false,
            settings_scroll: ScrollHandle::default(),
            set_model,
            cfg_model: persisted.model.clone(),
            cfg_api_base: persisted.api_base.clone(),
            cfg_api_key: None,
            set_api_base,
            set_api_key,
            cfg_mcp: crate::mcp::McpOverrides {
                url: persisted.mcp_url.clone(),
                authorization: None,
            },
            set_mcp_url,
            set_mcp_auth,
            tz_offset_hours: tz_initial,
            set_tz,
            persist_path,
        }
    }

    fn submit_input(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let q = self.chat_input.read(cx).text().trim().to_string();
        if q.is_empty() {
            return;
        }
        if self.loading {
            // Do not swallow the input while a run is in flight.
            self.status = "実行中です… (完了後に再送信してください)".into();
            cx.notify();
            return;
        }
        self.chat_input.update(cx, |i, cx| i.clear(cx));
        // The NL field always goes to generation. (Direct SPL belongs in
        // the SPL bar; there is no direct-SPL shortcut from this field.)
        self.begin_run_nl(q, cx);
    }

    fn begin_run(&mut self, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        // The SPL field is the source of truth: manual edits there may not
        // have been synced into `self.spl` yet (e.g. Run button clicks).
        let field_spl = self.spl_input.read(cx).text();
        let field_spl = field_spl.trim();
        if !field_spl.is_empty() && !self.grep_mode {
            self.spl = field_spl.to_string();
        }
        if self.spl.contains("/* mock NL->SPL */") {
            self.status = "モック生成SPLのため未実行: NL欄にSPLを直接入力してください".into();
            cx.notify();
            return;
        }
        self.loading = true;
        self.status = "MCP実行中…".into();
        self.run_id += 1;
        let rid = self.run_id;
        self.run_started = Some(std::time::Instant::now());
        let spl = self.spl.clone();
        let preset = WINDOWS[self.window_idx];
        let client = match self.mcp_client.take() {
            Some(c) => Some(c),
            None => match crate::mcp::Client::with_overrides(&self.cfg_mcp) {
                Ok(c) => Some(c),
                Err(e) => {
                    self.loading = false;
                    self.run_started = None;
                    self.status = format!("MCP設定エラー: {e}");
                    cx.notify();
                    return;
                }
            },
        };
        let sid_slot = self.job_sid.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let (client, outcome) = cx.background_executor()
                .spawn(async move { crate::mcp::run_all_with(client, &spl, preset.earliest, "now", preset.span, &sid_slot) })
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.run_id == rid {
                    view.apply_outcome(outcome, client, cx);
                }
            });
        })
        .detach();
        self.spawn_ticker(rid, "MCP実行中…".into(), cx);
    }

    fn apply_outcome(
        &mut self,
        outcome: Result<crate::mcp::Outcome, String>,
        client: Option<crate::mcp::Client>,
        cx: &mut Context<Self>,
    ) {
        self.mcp_client = client;
        self.loading = false;
        self.run_started = None;
        // After any run, return focus to the NL field so the next typed
        // sentence goes to generation rather than into the SPL text.
        self.focus_chat_pending = true;
        match outcome {
            Ok(o) => {
                let rows = o.events.get("results").and_then(serde_json::Value::as_array).cloned().unwrap_or_default();
                let truncated = o.events.get("truncated").and_then(serde_json::Value::as_bool).unwrap_or(false);
                let n = rows.len();
                let (logs, index) = rows_to_logs(&rows, self.tz_offset_hours as i64);
                self.logs = logs;
                self.index = index;
                self.table_columns = compute_table_columns(&self.logs);
                self.snap_gen += 1;
                self.list_scroll.scroll_to_item_strict(0, gpui::ScrollStrategy::Top);
                self.refresh_visible();
                if !o.fields.is_empty() {
                    self.field_groups = fields_to_groups(&o.fields, &parse_spl_fields(&self.spl));
                }
                if !o.timeline.is_empty() {
                    self.timeline = downsample(&o.timeline, 160);
                }
                self.selected = None;
                self.live = true;
                self.status = format!(
                    "MCP: {n} events{}{}",
                    if truncated { " (truncated)" } else { "" },
                    if self.visible.len() != self.logs.len() {
                        format!(" (絞り込み中: {} / {})", self.visible.len(), self.logs.len())
                    } else {
                        String::new()
                    }
                );
            }
            Err(e) => {
                self.status = format!("MCPエラー: {e}");
            }
        }
        cx.notify();
    }

    fn add_chip(&mut self, chip: String) {
        if !self.chips.contains(&chip) {
            self.chips.push(chip);
            self.refresh_visible();
        }
    }

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        if ks.modifiers.control || ks.modifiers.platform || ks.modifiers.alt {
            return;
        }
        if self.boss_mode {
            match ks.key.as_str() {
                "f9" => self.toggle_boss_inner(cx, ks.modifiers.shift),
                "m" => {
                    self.boss_muted = !self.boss_muted;
                    self.apply_boss_volume();
                }
                "+" | "=" => {
                    self.boss_volume = (self.boss_volume + 0.05).min(1.0);
                    self.apply_boss_volume();
                }
                "-" | "_" => {
                    self.boss_volume = (self.boss_volume - 0.05).max(0.0);
                    self.apply_boss_volume();
                }
                "1" => self.set_break_timer(Some(5 * 60)),
                "2" => self.set_break_timer(Some(10 * 60)),
                "3" => self.set_break_timer(Some(25 * 60)),
                "0" => self.set_break_timer(None),
                "b" => self.breath_guide = !self.breath_guide,
                _ => {}
            }
            cx.notify();
            return;
        }
        let spl_focused = self.spl_input.focus_handle(cx).is_focused(window);
        match ks.key.as_str() {
            "f9" => self.toggle_boss_inner(cx, ks.modifiers.shift),
            "enter" => {
                if spl_focused {
                    // Editing the SPL bar: Enter runs it (unless IME is composing).
                    if self.spl_input.read(cx).is_composing() {
                        return;
                    }
                    let q = self.spl_input.read(cx).text();
                    if self.grep_mode {
                        self.apply_grep(q, cx);
                    } else if crate::llm::is_direct_spl(&q) {
                        self.spl = q;
                        self.begin_run(cx);
                    } else if !q.trim().is_empty() {
                        // Natural language typed into the SPL field (focus was
                        // here by mistake): route it to NL generation instead
                        // of running it as broken SPL.
                        self.begin_run_nl(q, cx);
                    }
                } else {
                    if self.chat_input.read(cx).is_composing() {
                        return;
                    }
                    self.submit_input(window, cx);
                }
            }
            "escape" => {
                let target = if spl_focused { self.spl_input.clone() } else { self.chat_input.clone() };
                target.update(cx, |i, cx| i.clear(cx));
                cx.notify();
            }
            "up" => {
                if let Some(i) = self.selected {
                    self.selected = Some(i.saturating_sub(1));
                }
            }
            "down" => {
                let next = self.selected.map(|i| i + 1).unwrap_or(0);
                if next < self.logs.len() {
                    self.selected = Some(next);
                }
            }
            _ => {}
        }
        cx.notify();
    }

    fn spawn_ticker(&self, rid: usize, phase: String, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(std::time::Duration::from_millis(500)).await;
                let done = this.update(cx, |view, cx| {
                    if view.run_id != rid || !view.loading {
                        true
                    } else {
                        let el = view.run_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                        view.status = format!("{phase} ({el}s)");
                        cx.notify();
                        false
                    }
                }).unwrap_or(true);
                if done {
                    break;
                }
            }
        })
        .detach();
    }

    fn cancel_run(&mut self, cx: &mut Context<Self>) {
        if !self.loading {
            return;
        }
        // Invalidate the in-flight run: its result is dropped on arrival.
        // Also ask the server to cancel the events job (best-effort,
        // background thread); the HTTP request itself cannot be aborted.
        if let Ok(mut g) = self.job_sid.lock() {
            if let Some(sid) = g.take() {
                let ov = self.cfg_mcp.clone();
                std::thread::spawn(move || crate::mcp::cancel_query(&ov, &sid));
            }
        }
        self.run_id += 1;
        self.loading = false;
        self.run_started = None;
        self.mcp_client = None;
        self.status = "キャンセルしました".into();
        cx.notify();
    }

    /// Compact schema summary (field names + top values) from the last
    /// successful fetch, given to the LLM so it uses real field names.
    /// Empty until real data has been fetched (mock fields would mislead it).
    fn schema_context(&self) -> String {
        if !self.live {
            return String::new();
        }
        let mut lines: Vec<String> = vec![format!(
            "時間窓: earliest={} (システム側で適用されます)",
            WINDOWS[self.window_idx].earliest
        )];
        let total = self.logs.len().max(1) as f32;
        let mut count = 0usize;
        'outer: for (_, fields) in &self.field_groups {
            for f in fields {
                if count >= 30 {
                    break 'outer;
                }
                count += 1;
                let vals: Vec<String> = f.values.iter().take(5)
                    .map(|(v, c)| format!("{v} ({:.0}%)", *c as f32 / total * 100.0))
                    .collect();
                lines.push(format!("- {}: {}", f.name, vals.join(", ")));
                if lines.join("\n").len() > 2400 {
                    break 'outer;
                }
            }
        }
        lines.join("\n")
    }

    fn begin_run_nl(&mut self, q: String, cx: &mut Context<Self>) {
        if self.loading {
            return;
        }
        self.loading = true;
        self.status = "NL→SPL生成中…".into();
        self.run_id += 1;
        let rid = self.run_id;
        self.run_started = Some(std::time::Instant::now());
        let field_spl = self.spl_input.read(cx).text();
        let current = if field_spl.trim().is_empty() {
            self.spl.clone()
        } else {
            field_spl.trim().to_string()
        };
        let preset = WINDOWS[self.window_idx];
        let llm_cfg = crate::llm::LlmConfig {
            base: self.cfg_api_base.clone().unwrap_or_else(crate::llm::default_api_base),
            model: self.cfg_model.clone().unwrap_or_else(crate::llm::default_model),
            api_key: self.cfg_api_key.clone()
                .or_else(|| std::env::var("SPLUNK_GPUI_API_KEY").ok().filter(|s| !s.trim().is_empty())),
        };
        let ov = self.cfg_mcp.clone();
        let schema = self.schema_context();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let (spl, outcome) = cx.background_executor()
                .spawn(async move { crate::llm::generate_and_run(&q, &current, preset.earliest, preset.span, &llm_cfg, &ov, &schema) })
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.run_id == rid {
                    view.apply_nl_outcome(spl, outcome, cx);
                }
            });
        })
        .detach();
        self.spawn_ticker(rid, "NL→SPL生成中…".into(), cx);
    }

    fn apply_nl_outcome(
        &mut self,
        spl: String,
        outcome: Result<crate::mcp::Outcome, String>,
        cx: &mut Context<Self>,
    ) {
        self.spl_input.update(cx, |i, cx| i.set_content(spl.clone(), cx));
        self.spl = spl;
        // Return focus to the NL field so the next question goes to the LLM,
        // not into the SPL text. Consumed at the top of render().
        self.focus_chat_pending = true;
        self.apply_outcome(outcome, None, cx);
    }

    fn refresh_visible(&mut self) {
        let mut base: Vec<usize> = match &self.grep_active {
            None => (0..self.logs.len()).collect(),
            Some(p) => grep_filter(&self.logs, p, self.grep_case, self.grep_invert, self.grep_regex)
                .unwrap_or_else(|_| (0..self.logs.len()).collect()),
        };
        // Apply chip filters (field="value" include / !field="value" exclude)
        // via the local inverted index. Non-field chips (e.g. timeline
        // window chips) do not parse and are skipped.
        for chip in &self.chips {
            let Some((field, value, invert)) = parse_chip(chip) else { continue };
            match self.index.get(field).and_then(|m| m.get(value)) {
                Some(idxs) => {
                    let set: std::collections::HashSet<usize> = idxs.iter().copied().collect();
                    if invert {
                        base.retain(|i| !set.contains(i));
                    } else {
                        base.retain(|i| set.contains(i));
                    }
                }
                None => {
                    if !invert {
                        base.clear();
                    }
                }
            }
        }
        let filtered = base.len() != self.logs.len();
        self.visible = base;
        if filtered {
            self.status = format!("絞り込み中: {} / {} events", self.visible.len(), self.logs.len());
        }
    }

    fn apply_grep(&mut self, pattern: String, cx: &mut Context<Self>) {
        let pattern = pattern.trim().to_string();
        if pattern.is_empty() {
            self.grep_active = None;
            self.refresh_visible();
            self.selected = None;
            self.status = if self.visible.len() != self.logs.len() {
                format!("絞り込み中: {} / {} events", self.visible.len(), self.logs.len())
            } else {
                format!("grep cleared: {} events", self.logs.len())
            };
            cx.notify();
            return;
        }
        match grep_filter(&self.logs, &pattern, self.grep_case, self.grep_invert, self.grep_regex) {
            Ok(_) => {
                self.grep_active = Some(pattern);
                self.refresh_visible();
                self.selected = None;
                self.status = format!("grep: {} / {} events", self.visible.len(), self.logs.len());
            }
            Err(e) => {
                self.status = format!("grepエラー: {e}");
            }
        }
        cx.notify();
    }

    fn toggle_grep_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.grep_mode {
            let spl = self.spl.clone();
            self.spl_input.update(cx, |i, cx| {
                i.set_content(spl, cx);
                i.set_placeholder("SPL", cx);
            });
            self.grep_mode = false;
            let fh = self.chat_input.focus_handle(cx);
            window.focus(&fh, cx);
        } else {
            let t = self.spl_input.read(cx).text();
            if !t.trim().is_empty() {
                self.spl = t;
            }
            let pat = self.grep_active.clone().unwrap_or_default();
            self.spl_input.update(cx, |i, cx| {
                i.set_content(pat, cx);
                i.set_placeholder("grep pattern (local)…", cx);
            });
            self.grep_mode = true;
            let fh = self.spl_input.focus_handle(cx);
            window.focus(&fh, cx);
        }
        cx.notify();
    }

    fn grep_opt(&self, id: &'static str, label: &'static str, active: bool, cx: &mut Context<Self>) -> AnyElement {
        div().id(id).px(px(7.)).py(px(2.)).rounded_md().cursor_pointer().text_xs()
            .bg(rgb(if active { PANEL2 } else { PANEL }))
            .border_1().border_color(rgb(if active { BORDER } else { PANEL }))
            .when(active, |d| d.text_color(rgb(TEXT)).font_weight(FontWeight::BOLD))
            .when(!active, |d| d.text_color(rgb(DIM)))
            .hover(|s| s.bg(rgb(PANEL2)))
            .on_click(cx.listener(move |this, _, _, cx| {
                match id {
                    "grep-case" => this.grep_case = !this.grep_case,
                    "grep-invert" => this.grep_invert = !this.grep_invert,
                    _ => this.grep_regex = !this.grep_regex,
                }
                if let Some(p) = this.grep_active.clone() {
                    this.apply_grep(p, cx);
                } else {
                    cx.notify();
                }
            }))
            .child(label)
            .into_any_element()
    }

    fn toggle_boss(&mut self, cx: &mut Context<Self>) {
        self.toggle_boss_inner(cx, false);
    }

    /// Enter/exit the break screen. `silent` (Shift+F9) enters muted —
    /// the actual boss-switch behavior; plain F9 keeps the music.
    fn toggle_boss_inner(&mut self, cx: &mut Context<Self>, silent: bool) {
        if silent && !self.boss_mode {
            self.boss_muted = true;
        }
        self.boss_mode = !self.boss_mode;
        self.break_gen += 1;
        if self.boss_mode {
            self.break_started = Some(std::time::Instant::now());
            self.break_done = false;
            self.rest_banner = false;
            self.rest_banner_since = None;
            self.boss_audio = start_boss_audio(self.boss_volume);
            self.apply_boss_volume();
            self.spawn_break_ticker(cx);
        } else {
            self.boss_audio = None;
            self.break_started = None;
            self.work_started = std::time::Instant::now();
        }
        cx.notify();
    }

    fn apply_boss_volume(&self) {
        if let Some((_, sink)) = &self.boss_audio {
            sink.set_volume(if self.boss_muted { 0.0 } else { self.boss_volume });
        }
    }

    /// Set (or clear) the break countdown; setting restarts it from now.
    fn set_break_timer(&mut self, secs: Option<u64>) {
        self.break_timer_secs = secs;
        self.break_done = false;
        if self.boss_mode {
            self.break_started = Some(std::time::Instant::now());
        }
    }

    /// 100ms ticker while resting: countdown completion + animated redraw
    /// (breathing guide). Invalidated via break_gen on exit.
    fn spawn_break_ticker(&mut self, cx: &mut Context<Self>) {
        let gen = self.break_gen;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(100))
                    .await;
                let alive = this
                    .update(cx, |view, cx| {
                        if view.break_gen != gen || !view.boss_mode {
                            return false;
                        }
                        if let (Some(start), Some(limit)) =
                            (view.break_started, view.break_timer_secs)
                        {
                            if !view.break_done && start.elapsed().as_secs() >= limit {
                                view.break_done = true;
                            }
                        }
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        })
        .detach();
    }

    /// Periodic idle check (spawned once from render): after 20 minutes
    /// of continuous work, suggest the 20-20-20 eye rest via a banner.
    /// The banner auto-hides after 30s; dismissing snoozes for 20 minutes.
    fn idle_tick(&mut self, cx: &mut Context<Self>) {
        if self.boss_mode || !self.rest_reminder {
            return;
        }
        if self.rest_banner {
            let expired = self
                .rest_banner_since
                .map(|t| t.elapsed() >= std::time::Duration::from_secs(30))
                .unwrap_or(false);
            if expired {
                self.rest_banner = false;
                self.rest_banner_since = None;
                cx.notify();
            }
        } else if self.work_started.elapsed() >= std::time::Duration::from_secs(20 * 60) {
            self.rest_banner = true;
            self.rest_banner_since = Some(std::time::Instant::now());
            cx.notify();
        }
    }

    fn apply_settings(&mut self, cx: &mut Context<Self>) {
        let model = self.set_model.read(cx).text().trim().to_string();
        self.cfg_model = if model.is_empty() { None } else { Some(model) };
        let opt = |e: &Entity<TextInput>| -> Option<String> {
            let t = e.read(cx).text().trim().to_string();
            if t.is_empty() { None } else { Some(t) }
        };
        self.cfg_mcp = crate::mcp::McpOverrides {
            url: opt(&self.set_mcp_url),
            authorization: opt(&self.set_mcp_auth),
        };
        self.cfg_api_base = opt(&self.set_api_base);
        self.cfg_api_key = opt(&self.set_api_key);
        if let Ok(n) = self.set_tz.read(cx).text().trim().parse::<i32>() {
            self.tz_offset_hours = n.clamp(-12, 14);
        }
        // Persist non-secret settings only; credentials stay session-scoped.
        save_persisted_to(
            self.persist_path.as_deref(),
            &PersistedSettings {
                mcp_url: self.cfg_mcp.url.clone(),
                api_base: self.cfg_api_base.clone(),
                model: self.cfg_model.clone(),
                tz_offset_hours: Some(self.tz_offset_hours),
            },
        );
        // Rebuild the MCP session with the new connection settings next run.
        self.mcp_client = None;
        self.settings_open = false;
        self.status = "設定を保存しました".into();
        cx.notify();
    }

    fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        div().id("settings-scroll").absolute().left_0().top_0().bottom_0().w(px(320.)).shadow_lg()
            .on_click(|_, _, cx| cx.stop_propagation())
            .px(px(12.)).py(px(12.))
            .bg(rgb(PANEL)).border_r_1().border_color(rgb(BORDER))
            .overflow_y_scroll().track_scroll(&self.settings_scroll)
            .on_scroll(|_, _, cx| cx.stop_propagation())
            .child(
                div().flex().flex_col().gap(px(12.))
                    .child(
                        div().flex().flex_row().items_center().justify_between()
                            .child(div().text_sm().font_weight(FontWeight::BOLD).child("設定"))
                            .child(
                                div().id("settings-close").px(px(8.)).py(px(2.)).rounded_sm()
                                    .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                                    .text_xs().text_color(rgb(DIM)).cursor_pointer()
                                    .hover(|s| s.bg(rgb(BORDER)))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.settings_open = false;
                                        cx.notify();
                                    }))
                                    .child("×"),
                            ),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("LLMモデル"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_model.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("LLM APIベースURL"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_api_base.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("LLM APIキー"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_api_key.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("MCP URL"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_mcp_url.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("Authorization (Bearerトークン)"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_mcp_auth.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("タイムゾーン (UTCからの時差: 時間)"))
                    .child(
                        div().flex().items_center().rounded_md()
                            .border_1().border_color(rgb(BORDER)).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                            .child(self.set_tz.clone()),
                    )
                    .child(div().text_xs().text_color(rgb(DIM))
                        .child("資格情報（トークン・APIキー）はこの起動中のみ有効で保存されません。MCP URL・APIベースURL・モデル・タイムゾーンは settings.json に保存され、次回起動時に読み込まれます。環境変数 SPLUNK_GPUI_MCP_URL / SPLUNK_GPUI_MCP_TOKEN / SPLUNK_GPUI_API_KEY / SPLUNK_GPUI_API_BASE / SPLUNK_GPUI_MODEL / SPLUNK_GPUI_TZ_OFFSET_HOURS でも指定できます（起動時の初期値）。"))
                    .child(
                        div().id("settings-save").px(px(12.)).py(px(5.)).rounded_md().cursor_pointer()
                            .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                            .text_sm().font_weight(FontWeight::BOLD).text_color(rgb(TEXT))
                            .hover(|s| s.bg(rgb(BORDER)))
                            .on_click(cx.listener(|this, _, _, cx| this.apply_settings(cx)))
                            .child("保存"),
                    ),
            )
            .into_any_element()
    }

    fn render_header(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .px(px(12.))
            .py(px(8.))
            .bg(rgb(PANEL))
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(
                div().flex().flex_row().items_center().gap(px(10.))
                    .child(div().text_lg().font_weight(FontWeight::BOLD).child("Splunk GPUI Front"))
                    .child(
                        div().px(px(6.)).py(px(1.)).rounded_sm().bg(rgb(PANEL2))
                            .border_1().border_color(rgb(BORDER))
                            .text_xs().text_color(rgb(DIM))
                            .child(if self.live { "LIVE" } else { "MOCK" }),
                    )
                    .child(div().text_xs().text_color(rgb(DIM))
                        .child(format!("{} rows / timeline {} buckets", if self.visible.len() != self.logs.len() { format!("{} / {}", self.visible.len(), self.logs.len()) } else { self.logs.len().to_string() }, self.timeline.len()))),
            )
            .child(
                div().flex().flex_row().items_center().gap(px(10.))
                    .child(
                        div().id("settings-toggle").px(px(10.)).py(px(3.)).rounded_md().cursor_pointer()
                            .bg(rgb(if self.settings_open { PANEL2 } else { PANEL }))
                            .border_1().border_color(rgb(if self.settings_open { BORDER } else { PANEL }))
                            .text_xs().text_color(rgb(if self.settings_open { TEXT } else { DIM }))
                            .hover(|s| s.bg(rgb(PANEL2)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.settings_open = !this.settings_open;
                                cx.notify();
                            }))
                            .child("設定"),
                    )
                    .child(
                        div().id("boss-toggle").px(px(10.)).py(px(3.)).rounded_md().cursor_pointer()
                            .bg(rgb(if self.boss_mode { ACCENT } else { PANEL2 }))
                            .border_1().border_color(rgb(BORDER))
                            .text_xs().font_weight(FontWeight::BOLD)
                            .text_color(rgb(if self.boss_mode { 0x1a1206 } else { DIM }))
                            .hover(|s| s.bg(rgb(BORDER)))
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_boss(cx)))
                            .child(if self.boss_mode { "復帰" } else { "休憩" }),
                    )
                    .child(div().text_sm().text_color(rgb(DIM)).truncate().child(self.status.clone())),
            )
            .into_any_element()
    }

    fn render_spl_bar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let focused = self.spl_input.focus_handle(cx).is_focused(window);
        let mut bar = div()
            .flex().flex_row().items_center().gap(px(10.))
            .px(px(12.)).py(px(8.))
            .bg(rgb(BG)).border_b_1().border_color(rgb(BORDER))
            .child(
                div().id("mode-toggle").px(px(8.)).py(px(2.)).rounded_md().cursor_pointer()
                    .bg(rgb(if self.grep_mode { ACCENT } else { PANEL2 }))
                    .border_1().border_color(rgb(BORDER))
                    .text_xs().font_weight(FontWeight::BOLD)
                    .text_color(rgb(if self.grep_mode { 0x1a1206 } else { DIM }))
                    .hover(|s| s.bg(rgb(BORDER)))
                    .on_click(cx.listener(|this, _, window, cx| this.toggle_grep_mode(window, cx)))
                    .child(if self.grep_mode { "GREP" } else { "SPL" }),
            );
        if self.grep_mode {
            bar = bar
                .child(self.grep_opt("grep-case", "Aa", self.grep_case, cx))
                .child(self.grep_opt("grep-invert", "≠", self.grep_invert, cx))
                .child(self.grep_opt("grep-regex", ".*", self.grep_regex, cx));
        }
        bar.child(
                div().flex_1().min_w_0().flex().items_center().rounded_md()
                    .border_1().border_color(rgb(if focused { TEXT } else { BORDER })).bg(rgb(BG)).px(px(8.)).font_family(MONO)
                    .child(self.spl_input.clone()),
            )
            .child(
                div().id("run-mock").px(px(12.)).py(px(4.)).rounded_md().bg(rgb(PANEL2))
                    .border_1().border_color(rgb(BORDER))
                    .text_color(rgb(TEXT)).font_weight(FontWeight::BOLD).cursor_pointer()
                    .hover(|s| s.bg(rgb(BORDER)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        if this.loading {
                            this.cancel_run(cx);
                        } else if this.grep_mode {
                            let q = this.spl_input.read(cx).text();
                            this.apply_grep(q, cx);
                        } else {
                            this.begin_run(cx);
                        }
                    }))
                    .child(if self.loading { "Cancel" } else { "Run" }),
            )
            .into_any_element()
    }

    fn render_timeline(&self, cx: &mut Context<Self>) -> AnyElement {
        let max = *self.timeline.iter().max().unwrap_or(&1) as f32;
        let mut row = div().flex().flex_row().items_end().gap(px(2.)).h(px(64.)).flex_1().min_w_0();
        for (i, v) in self.timeline.iter().enumerate() {
            let h = 4.0 + (*v as f32 / max) * 56.0;
            let hot = *v as f32 / max > 0.8;
            // Bars: muted blue-grey (hot = brighter border tone); accent only on the selected window.
            let bar_color = if self.win_start == Some(i) { ACCENT } else if hot { BORDER } else { PANEL2 };
            row = row.child(
                div().id(("bucket", i)).flex_1().h(px(h)).rounded_sm().cursor_pointer()
                    .bg(rgb(bar_color))
                    .hover(|s| s.bg(rgb(BORDER)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.win_start = Some(i);
                        let chip = format!("window: bucket {i} (mock)");
                        this.add_chip(chip);
                        this.status = format!("timeline bucket {i} clicked");
                        cx.notify();
                    })),
            );
        }
        div().flex().flex_col().gap(px(6.)).px(px(12.)).py(px(10.))
            .bg(rgb(PANEL)).border_b_1().border_color(rgb(BORDER))
            .child(div().flex().flex_row().justify_between()
                .child(div().text_xs().text_color(rgb(DIM)).child(match self.win_start {
                    Some(i) => format!("Timeline — window ends at bucket {i}{}", if self.live { "" } else { " (mock)" }),
                    None => format!("Timeline — click a bar to select a window{}", if self.live { "" } else { " (mock)" }),
                }))
                .child(div().text_xs().text_color(rgb(DIM)).child(format!("-{} 〜 now", WINDOWS[self.window_idx].label))))
            .child(row)
            .into_any_element()
    }

    fn field_section(&self, title: &'static str, fields: &[FieldInfo], idc: &mut usize, cx: &mut Context<Self>) -> AnyElement {
        let group_collapsed = self.collapsed_groups.contains(title);
        let group_name = title.to_string();
        let mut col = div().flex().flex_col().gap(px(10.))
            .child(
                div().id(title).flex().flex_row().items_center().gap(px(5.))
                    .py(px(5.)).rounded_sm().cursor_pointer()
                    .hover(|s| s.bg(rgb(PANEL2)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.collapsed_groups.remove(&group_name) {
                            this.collapsed_groups.insert(group_name.clone());
                        }
                        cx.notify();
                    }))
                    .child(div().text_xs().text_color(rgb(DIM)).child(if group_collapsed { "›" } else { "⌄" }))
                    .child(div().text_xs().font_weight(FontWeight::BOLD).text_color(rgb(DIM)).child(title.to_string())),
            );
        if group_collapsed {
            return col.into_any_element();
        }
        for f in fields {
            let is_collapsed = self.collapsed.contains(f.name.as_str());
            let name = f.name.to_string();
            *idc += 1;
            let hid = *idc;
            col = col.child(
                div().id(("fhead", hid)).flex().flex_row().items_center().gap(px(5.))
                    .px(px(4.)).py(px(6.)).rounded_sm().cursor_pointer()
                    .hover(|s| s.bg(rgb(PANEL2)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if !this.collapsed.remove(&name) {
                            this.collapsed.insert(name.clone());
                        }
                        cx.notify();
                    }))
                    .child(div().text_xs().text_color(rgb(DIM)).child(if is_collapsed { "›" } else { "⌄" }))
                    .child(div().font_family(MONO).text_sm().child(f.name.to_string())),
            );
            if is_collapsed {
                // Single-value facet collapsed to one summary line (no distribution to show).
                if f.values.len() == 1 {
                    let val = f.values[0].0.clone();
                    let count = f.values[0].1;
                    let chip = format!("{}=\"{}\"", f.name, val);
                    col = col.child(
                        div().id(("fsummary", hid))
                            .flex().flex_row().items_center().gap(px(8.))
                            .px(px(4.)).py(px(2.)).rounded_sm().cursor_pointer()
                            .hover(|s| s.bg(rgb(PANEL2)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.add_chip(chip.clone());
                                cx.notify();
                            }))
                            .child(div().flex_1().min_w_0().truncate().font_family(MONO).text_xs()
                                .text_color(rgb(DIM)).child(val.to_string()))
                            .child(div().text_xs().text_color(rgb(DIM))
                                .child(format!("{} · {:.1}%", count, count as f32 / (self.logs.len().max(1) as f32) * 100.0))),
                    );
                }
                continue;
            }
            for (val, count) in &f.values {
                let include_chip = format!("{}=\"{}\"", f.name, val);
                let exclude_chip = format!("!{}=\"{}\"", f.name, val);
                let pct = *count as f32 / (self.logs.len().max(1) as f32) * 100.0;
                *idc += 1;
                let inc = include_chip.clone();
                let inc_btn = include_chip.clone();
                let exc = exclude_chip.clone();
                col = col.child(
                    div().id(("fv", *idc))
                        .flex().flex_row().items_center().gap(px(6.))
                        .px(px(4.)).py(px(2.)).rounded_sm().cursor_pointer()
                        .hover(|s| s.bg(rgb(PANEL2)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.add_chip(inc.clone());
                            cx.notify();
                        }))
                        .child(div().flex_1().min_w_0().truncate().font_family(MONO).text_sm().child(val.to_string()))
                        .child(div().w(px(96.)).text_right().text_xs().text_color(rgb(DIM))
                            .child(format!("{} · {:.1}%", count, pct)))
                        .child(
                            div().id(("finc", *idc)).w(px(18.)).h(px(18.)).flex_none()
                                .flex().items_center().justify_center().rounded_sm()
                                .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                                .text_xs().text_color(rgb(TEXT)).cursor_pointer()
                                .hover(|s| s.bg(rgb(BORDER)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.add_chip(inc_btn.clone());
                                    cx.notify();
                                }))
                                .child("+"),
                        )
                        .child(
                            div().id(("fexc", *idc)).w(px(18.)).h(px(18.)).flex_none()
                                .flex().items_center().justify_center().rounded_sm()
                                .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                                .text_xs().text_color(rgb(DIM)).cursor_pointer()
                                .hover(|s| s.text_color(rgb(DANGER)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.add_chip(exc.clone());
                                    cx.notify();
                                }))
                                .child("−"),
                        ),
                );
            }
        }
        col.into_any_element()
    }

    fn render_fields(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut body = div().flex().flex_col().gap(px(18.))
            .child(
                div().flex().flex_row().items_center().justify_between()
                    .child(div().text_sm().font_weight(FontWeight::BOLD).child("Fields"))
                    .child(
                        div().id("fields-close").px(px(8.)).py(px(2.)).rounded_sm()
                            .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                            .text_xs().text_color(rgb(DIM)).cursor_pointer()
                            .hover(|s| s.text_color(rgb(TEXT)))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.fields_open = false;
                                cx.notify();
                            }))
                            .child("×"),
                    ),
            );
        let mut idc = 0usize;
        for (title, fields) in &self.field_groups {
            body = body.child(self.field_section(title, fields, &mut idc, cx));
        }
        div().id("fields-scroll").absolute().left_0().top_0().bottom_0().w(px(300.)).shadow_lg()
            .on_click(|_, _, cx| cx.stop_propagation())
            .px(px(12.)).py(px(12.))
            .bg(rgb(PANEL)).border_r_1().border_color(rgb(BORDER))
            .overflow_y_scroll().track_scroll(&self.fields_scroll)
            .on_scroll(|_, _, cx| cx.stop_propagation())
            .child(body)
            .into_any_element()
    }

    fn render_chips(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut row = div().flex().flex_row().flex_wrap().gap(px(6.)).px(px(12.)).py(px(6.))
            .bg(rgb(BG)).border_b_1().border_color(rgb(BORDER));
        if self.chips.is_empty() {
            return row.child(div().text_xs().text_color(rgb(DIM))
                .child("絞り込み: フィールド値・Timeline バーをクリック（AIなし）"))
                .into_any_element();
        }
        for (i, chip) in self.chips.iter().enumerate() {
            let chip = chip.clone();
            let label = format!("{chip} ×");
            row = row.child(
                div().id(("chip", i)).px(px(8.)).py(px(2.)).rounded_md().bg(rgb(PANEL))
                    .border_1().border_color(rgb(ACCENT)).text_color(rgb(ACCENT)).cursor_pointer()
                    .font_family(MONO).text_xs()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.chips.retain(|c| c != &chip);
                        this.refresh_visible();
                        if this.visible.len() == this.logs.len() {
                            this.status = format!("{} events", this.logs.len());
                        }
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        row.into_any_element()
    }

    fn mode_button(&self, label: &'static str, mode: ViewMode, cx: &mut Context<Self>) -> AnyElement {
        let active = self.mode == mode;
        div().id(label).px(px(10.)).py(px(3.)).rounded_md().cursor_pointer().text_sm()
            .bg(rgb(if active { PANEL2 } else { PANEL }))
            .border_1().border_color(rgb(if active { BORDER } else { PANEL }))
            .hover(|s| s.bg(rgb(PANEL2)))
            .when(active, |d| d.text_color(rgb(TEXT)).font_weight(FontWeight::BOLD))
            .when(!active, |d| d.text_color(rgb(DIM)))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.mode = mode;
                cx.notify();
            }))
            .child(label)
            .into_any_element()
    }

    fn render_logs(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        // Explicit equal column widths: inside uniform_list items, flex_1
        // cells are measured at max-content and pack to the left, while the
        // header (normal flow) spreads out — fixed widths keep them aligned.
        let eff_cols = visible_columns(&self.table_columns, &self.hidden_columns);
        let ncols = eff_cols.len().max(1) as f32;
        let col_w = ((window.viewport_size().width - px(76.) - px(24.) - px(10.) * ncols) / ncols).max(px(60.));
        let events_label = if self.visible.len() != self.logs.len() {
            format!("{} / {} events", self.visible.len(), self.logs.len())
        } else {
            format!("{} events{}", self.logs.len(), if self.live { "" } else { " — mock" })
        };
        let toolbar = div().flex().flex_row().items_center().gap(px(6.))
            .px(px(12.)).py(px(6.)).bg(rgb(PANEL))
            .border_b_1().border_color(rgb(BORDER))
            .child(
                div().id("fields-toggle").px(px(10.)).py(px(3.)).rounded_md().cursor_pointer().text_xs()
                    .bg(rgb(if self.fields_open { PANEL2 } else { PANEL }))
                    .border_1().border_color(rgb(if self.fields_open { BORDER } else { PANEL }))
                    .hover(|s| s.bg(rgb(PANEL2)))
                    .when(self.fields_open, |d| d.text_color(rgb(TEXT)).font_weight(FontWeight::BOLD))
                    .when(!self.fields_open, |d| d.text_color(rgb(DIM)))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.fields_open = !this.fields_open;
                        cx.notify();
                    }))
                    .child("Fields"),
            )
            .child(self.mode_button("List", ViewMode::List, cx))
            .child(self.mode_button("Table", ViewMode::Table, cx))
            .child(div().text_xs().text_color(rgb(DIM)).child("Range"))
            .child({
                let mut g = div().flex().flex_row().items_center().gap(px(4.));
                for (i, p) in WINDOWS.iter().enumerate() {
                    let active = self.window_idx == i;
                    g = g.child(
                        div().id(("win", i)).px(px(8.)).py(px(3.)).rounded_md().cursor_pointer().text_xs()
                            .bg(rgb(if active { PANEL2 } else { PANEL }))
                            .border_1().border_color(rgb(if active { BORDER } else { PANEL }))
                            .when(active, |d| d.text_color(rgb(TEXT)).font_weight(FontWeight::BOLD))
                            .when(!active, |d| d.text_color(rgb(DIM)))
                            .hover(|s| s.bg(rgb(PANEL2)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.window_idx = i;
                                this.begin_run(cx);
                            }))
                            .child(p.label),
                    );
                }
                g
            })
            .child(div().flex_1())
            .child(div().text_xs().text_color(rgb(DIM))
                .child(events_label));

        let list = match self.mode {
            ViewMode::List => uniform_list("log-rows-list", self.visible.len(), cx.processor(|this, range: std::ops::Range<usize>, _, cx| {
                range.map(|ix| {
                    let actual = this.visible[ix];
                    let r = &this.logs[actual];
                    let sel = this.selected == Some(actual);
                    // List view: raw body wraps to 2 lines, extracted-field chips on the next line (fixed 68px rows).
                    let mut chip_row = div().flex().flex_row().gap(px(4.)).overflow_hidden();
                    for (ci, (name, value)) in r.chips.iter().enumerate() {
                        let chip = format!("{name}=\"{value}\"");
                        chip_row = chip_row.child(
                            div().id(("fchip", ix * 16 + ci))
                                .px(px(6.)).py(px(1.)).rounded_sm().flex_none()
                                .border_1().border_color(rgb(BORDER)).bg(rgb(PANEL))
                                .font_family(MONO).text_xs().text_color(rgb(DIM)).cursor_pointer()
                                .hover(|s| s.text_color(rgb(TEXT)))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.add_chip(chip.clone());
                                    cx.notify();
                                }))
                                .child(format!("{name}={value}")),
                        );
                    }
                    // Zero-width spaces after commas: the compact JSON has almost no
                    // spaces, so without them GPUI hard-breaks mid-token at the edge.
                    let display_raw = r.raw.replace(',', ",\u{200b}");
                    div().id(ix).h(px(68.)).flex().flex_col().justify_start().pt(px(6.)).gap(px(5.)).overflow_hidden()
                        .px(px(12.)).cursor_pointer()
                        .when(sel, |d| d.bg(rgb(PANEL2)))
                        .hover(|s| s.bg(rgb(PANEL)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected = Some(actual);
                            cx.notify();
                        }))
                        .child(
                            // Block (column) layout so the raw text gets a definite width and wraps;
                            // inside a flex row it would be measured max-content and overflow.
                            div().flex().flex_col().relative().w_full().h(px(36.)).overflow_hidden()
                                .child(div().absolute().left_0().top_0().w(px(76.)).font_family(MONO).text_xs()
                                    .text_color(rgb(DIM)).child(r.time.clone()))
                                .child(div().pl(px(86.)).font_family(MONO).text_xs()
                                    .child(display_raw.clone())),
                        )
                        .child(chip_row)
                }).collect::<Vec<_>>()
            })),
            ViewMode::Table => {
                let cols = eff_cols.clone();
                uniform_list("log-rows-table", self.visible.len(), cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                range.map(|ix| {
                    let actual = this.visible[ix];
                    let r = &this.logs[actual];
                    let sel = this.selected == Some(actual);
                    let mut row = div().id(ix).h(px(26.)).flex().flex_row().items_center().gap(px(10.))
                        .px(px(12.)).font_family(MONO).text_xs().cursor_pointer()
                        .when(sel, |d| d.bg(rgb(PANEL2)))
                        .hover(|s| s.bg(rgb(PANEL)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected = Some(actual);
                            cx.notify();
                        }))
                        .child(div().w(px(76.)).flex_none().text_color(rgb(DIM)).child(r.time.clone()));
                    for col in &cols {
                        let val = r.fields.iter().find(|(k, _)| k == col).map(|(_, v)| v.clone()).unwrap_or_default();
                        let danger = col == "path" && is_probe(&val);
                        row = row.child(
                            div().w(col_w).flex_none().min_w_0().truncate().text_sm()
                                .text_color(rgb(if danger { DANGER } else { TEXT }))
                                .child(val),
                        );
                    }
                    row
                }).collect::<Vec<_>>()
            }))
            },
        };

        let mut col = div().flex().flex_col().flex_1().min_w_0().min_h_0()
            .on_scroll(cx.listener(|this, _, _, cx| {
                // Debounce: after wheel scrolling settles, snap the top
                // row to the viewport top so no half-cut row remains.
                this.snap_gen += 1;
                let gen = this.snap_gen;
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(std::time::Duration::from_millis(140)).await;
                    let _ = this.update(cx, |view, cx| {
                        if view.snap_gen == gen {
                            let ix = view.list_scroll.0.borrow().base_handle.logical_scroll_top().0;
                            view.list_scroll.scroll_to_item_strict(ix, gpui::ScrollStrategy::Top);
                            cx.notify();
                        }
                    });
                }).detach();
            }))
            .child(toolbar);
        if self.mode == ViewMode::Table {
            let mut header = div().flex().flex_row().items_center().gap(px(10.))
                .px(px(12.)).py(px(4.)).bg(rgb(PANEL))
                .border_b_1().border_color(rgb(BORDER))
                .font_family(MONO).text_xs().text_color(rgb(DIM))
                .child(div().w(px(76.)).flex_none().child("time"));
            for colname in &eff_cols {
                let colname_c = colname.clone();
                header = header.child(
                    div().id(colname.clone()).w(col_w).flex_none().min_w_0().truncate().cursor_pointer()
                        .hover(|s| s.bg(rgb(PANEL2)))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.hidden_columns.insert(colname_c.clone());
                            cx.notify();
                        }))
                        .child(colname.clone()),
                );
            }
            if !self.hidden_columns.is_empty() {
                header = header.child(div().flex_1()).child(
                    div().id("cols-reset").px(px(8.)).py(px(2.)).rounded_sm().cursor_pointer()
                        .border_1().border_color(rgb(BORDER)).text_color(rgb(DIM))
                        .hover(|s| s.text_color(rgb(TEXT)))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.hidden_columns.clear();
                            cx.notify();
                        }))
                        .child("列をリセット"),
                );
            }
            col = col.child(header);
        }
        col = col.child(list.flex_1().min_h_0().track_scroll(&self.list_scroll));

        let mut main_row = div().flex().flex_row().relative().flex_1().min_w_0().min_h_0().child(col);
        if let Some(ix) = self.selected {
            main_row = main_row.child(self.render_detail(ix, cx));
        }
        if self.fields_open {
            main_row = main_row.child(self.render_fields(cx));
        }
        if self.settings_open {
            main_row = main_row.child(self.render_settings(cx));
        }
        main_row.into_any_element()
    }

    fn json_header(&self, path: &str, label: &str, collapsed: bool, empty: bool, summary: &str, idc: &mut usize, cx: &mut Context<Self>) -> AnyElement {
        *idc += 1;
        let hid = *idc;
        let glyph = if empty { " " } else if collapsed { "›" } else { "⌄" };
        let path_owned = path.to_string();
        let mut head = div().id(("jhead", hid)).flex().flex_row().items_center().gap(px(6.))
            .px(px(4.)).py(px(3.)).rounded_sm();
        if !empty {
            head = head.cursor_pointer()
                .hover(|s| s.bg(rgb(PANEL2)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if !this.json_collapsed.remove(&path_owned) {
                        this.json_collapsed.insert(path_owned.clone());
                    }
                    cx.notify();
                }));
        }
        head.child(div().w(px(12.)).flex_none().text_center().text_xs().text_color(rgb(DIM)).child(glyph.to_string()))
            .child(div().font_family(MONO).text_sm().child(label.to_string()))
            .child(div().text_xs().text_color(rgb(DIM)).child(summary.to_string()))
            .into_any_element()
    }

    fn json_leaf(&self, path: &str, label: &str, disp: &str, color: u32, idc: &mut usize, cx: &mut Context<Self>) -> AnyElement {
        *idc += 1;
        let inc_id = *idc;
        *idc += 1;
        let exc_id = *idc;
        let inc = format!("{path}=\"{disp}\"");
        let exc = format!("!{path}=\"{disp}\"");
        div().flex().flex_row().items_center().gap(px(6.)).px(px(4.)).py(px(2.))
            .child(div().w(px(12.)).flex_none())
            .child(div().w(px(100.)).flex_none().truncate().font_family(MONO).text_xs()
                .text_color(rgb(DIM)).child(label.to_string()))
            .child(div().flex_1().min_w_0().truncate().font_family(MONO).text_sm()
                .text_color(rgb(color)).child(disp.to_string()))
            .child(
                div().id(("jinc", inc_id)).w(px(18.)).h(px(18.)).flex_none()
                    .flex().items_center().justify_center().rounded_sm()
                    .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                    .text_xs().text_color(rgb(TEXT)).cursor_pointer()
                    .hover(|s| s.bg(rgb(BORDER)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.add_chip(inc.clone());
                        cx.notify();
                    }))
                    .child("+"),
            )
            .child(
                div().id(("jexc", exc_id)).w(px(18.)).h(px(18.)).flex_none()
                    .flex().items_center().justify_center().rounded_sm()
                    .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                    .text_xs().text_color(rgb(DIM)).cursor_pointer()
                    .hover(|s| s.text_color(rgb(DANGER)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.add_chip(exc.clone());
                        cx.notify();
                    }))
                    .child("−"),
            )
            .into_any_element()
    }

    fn json_rows(&self, path: &str, label: &str, v: &serde_json::Value, idc: &mut usize, cx: &mut Context<Self>) -> AnyElement {
        use serde_json::Value;
        match v {
            Value::Object(map) => {
                let collapsed = self.json_collapsed.contains(path);
                let mut col = div().flex().flex_col()
                    .child(self.json_header(path, label, collapsed, map.is_empty(), &format!("{} keys", map.len()), idc, cx));
                if !collapsed && !map.is_empty() {
                    let mut kids = div().flex().flex_col().ml(px(14.)).pl(px(6.)).border_l_1().border_color(rgb(BORDER));
                    for (k2, v2) in map {
                        let p2 = format!("{path}.{k2}");
                        kids = kids.child(self.json_rows(&p2, k2, v2, idc, cx));
                    }
                    col = col.child(kids);
                }
                col.into_any_element()
            }
            Value::Array(items) => {
                let collapsed = self.json_collapsed.contains(path);
                let mut col = div().flex().flex_col()
                    .child(self.json_header(path, label, collapsed, items.is_empty(), &format!("{} items", items.len()), idc, cx));
                if !collapsed && !items.is_empty() {
                    let mut kids = div().flex().flex_col().ml(px(14.)).pl(px(6.)).border_l_1().border_color(rgb(BORDER));
                    for (i2, v2) in items.iter().enumerate().take(20) {
                        let p2 = format!("{path}.{i2}");
                        kids = kids.child(self.json_rows(&p2, &format!("[{i2}]"), v2, idc, cx));
                    }
                    if items.len() > 20 {
                        kids = kids.child(div().py(px(2.)).text_xs().text_color(rgb(DIM))
                            .child(format!("… {} more", items.len() - 20)));
                    }
                    col = col.child(kids);
                }
                col.into_any_element()
            }
            Value::String(s) => {
                let color = if path == "path" && is_probe(s) { DANGER } else { TEXT };
                self.json_leaf(path, label, s, color, idc, cx)
            }
            Value::Number(n) => self.json_leaf(path, label, &n.to_string(), TEXT, idc, cx),
            Value::Bool(b) => self.json_leaf(path, label, &b.to_string(), TEXT, idc, cx),
            Value::Null => self.json_leaf(path, label, "null", DIM, idc, cx),
        }
    }

    fn render_detail(&self, ix: usize, cx: &mut Context<Self>) -> AnyElement {
        let r = &self.logs[ix];
        let mut body = div().flex().flex_col().gap(px(8.))
            .child(
                div().flex().flex_row().items_center().justify_between()
                    .child(div().text_sm().font_weight(FontWeight::BOLD)
                        .child(format!("イベント詳細 #{ix}")))
                    .child(
                        div().id("detail-close").px(px(8.)).py(px(2.)).rounded_sm()
                            .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER))
                            .text_xs().text_color(rgb(DIM)).cursor_pointer()
                            .hover(|s| s.text_color(rgb(TEXT)))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected = None;
                                cx.notify();
                            }))
                            .child("×"),
                    ),
            )
            .child(div().font_family(MONO).text_xs().text_color(rgb(DIM))
                .child(format!("{} {} {}", r.time, r.method, r.path)))
            .child(div().text_xs().font_weight(FontWeight::BOLD).text_color(rgb(DIM)).child("_raw"))
            .child(div().font_family(MONO).text_xs().child(r.raw.clone()))
            .child(div().text_xs().font_weight(FontWeight::BOLD).text_color(rgb(DIM)).child("JSON ツリー（+ 含める / − 除外）"));
        match serde_json::from_str::<serde_json::Value>(&r.raw) {
            Ok(serde_json::Value::Object(map)) => {
                let mut idc = 0usize;
                for (k, v) in &map {
                    body = body.child(self.json_rows(k, k, v, &mut idc, cx));
                }
            }
            _ => {
                body = body.child(div().text_xs().text_color(rgb(DIM)).child("（JSONとして解釈できませんでした）"));
            }
        }
        div().id("detail-scroll").absolute().top_0().right_0().bottom_0().w(px(360.)).shadow_lg()
            .on_click(|_, _, cx| cx.stop_propagation())
            .px(px(12.)).py(px(10.))
            .bg(rgb(PANEL)).border_l_1().border_color(rgb(BORDER))
            .overflow_y_scroll().track_scroll(&self.detail_scroll)
            .on_scroll(|_, _, cx| cx.stop_propagation())
            .child(body)
            .into_any_element()
    }

    fn render_input(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let focused = self.chat_input.focus_handle(cx).is_focused(window);
        div().flex().flex_row().items_center().gap(px(10.))
            .px(px(12.)).py(px(10.)).bg(rgb(PANEL)).border_t_1().border_color(rgb(BORDER))
            .child(
                div().flex_1().min_w_0().flex().items_center().rounded_md()
                    .border_1().border_color(rgb(if focused { TEXT } else { BORDER })).bg(rgb(BG))
                    .px(px(10.)).py(px(8.)).font_family(MONO)
                    .child(self.chat_input.clone()),
            )
            .child(
                div().id("send").px(px(16.)).py(px(6.)).rounded_md().bg(rgb(PANEL2))
                    .border_1().border_color(rgb(BORDER))
                    .text_color(rgb(TEXT)).font_weight(FontWeight::BOLD).cursor_pointer()
                    .hover(|s| s.bg(rgb(BORDER)))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.submit_input(window, cx);
                        cx.notify();
                    }))
                    .child("検索"),
            )
            .into_any_element()
    }
}

impl Render for SplunkFront {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.focus_chat_pending {
            self.focus_chat_pending = false;
            let fh = self.chat_input.focus_handle(cx);
            window.focus(&fh, cx);
        }
        if !self.boss_mode && !self.idle_loops_started {
            self.idle_loops_started = true;
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(std::time::Duration::from_secs(1))
                        .await;
                    let alive = this
                        .update(cx, |view, cx| {
                            view.idle_tick(cx);
                            true
                        })
                        .unwrap_or(false);
                    if !alive {
                        break;
                    }
                }
            })
            .detach();
        }
        if self.boss_mode {
            let elapsed = self.break_started.map(|s| s.elapsed().as_secs()).unwrap_or(0);
            let time_text = match self.break_timer_secs {
                Some(limit) if self.break_done => "F9 / クリックで戻る".to_string(),
                Some(limit) => {
                    let remain = limit.saturating_sub(elapsed);
                    format!("残り {:02}:{:02}", remain / 60, remain % 60)
                }
                None => format!("経過 {:02}:{:02}", elapsed / 60, elapsed % 60),
            };
            let (breath_label, breath_d) = match self.break_started {
                Some(s) => breath_phase(s.elapsed().as_secs_f32()),
                None => ("", 120.0),
            };
            let sound_label = if self.boss_muted {
                "音声 OFF".to_string()
            } else {
                format!("音声 ON {}%", (self.boss_volume * 100.0) as u32)
            };
            return div()
                .id("boss")
                .size_full()
                .relative()
                .bg(rgb(0x0b0e13))
                .track_focus(&self.focus_handle)
                .on_key_down(cx.listener(Self::on_key))
                .on_click(cx.listener(|this, _, _, cx| this.toggle_boss(cx)))
                .child(
                    // Loaded via DirAssets (CARGO_MANIFEST_DIR base, see main()).
                    gpui::img("assets/break.png")
                        .object_fit(gpui::ObjectFit::Cover)
                        .absolute()
                        .left_0()
                        .top_0()
                        .size_full(),
                )
                .when(self.breath_guide, |d| {
                    d.child(
                        div().absolute().left_0().right_0().top_0().bottom_0()
                            .flex().items_center().justify_center()
                            .child(
                                div().w(px(breath_d)).h(px(breath_d)).rounded_full()
                                    .bg(rgb(ACCENT)).opacity(0.30),
                            ),
                    )
                })
                .child(
                    div().absolute().left_0().right_0().bottom_0()
                        .flex().flex_col().items_center().gap(px(8.)).pb(px(36.))
                        .when(self.breath_guide, |d| {
                            d.child(div().text_sm().text_color(rgb(TEXT)).child(breath_label))
                        })
                        .child(div().text_xl().font_weight(FontWeight::BOLD).text_color(rgb(TEXT))
                            .child(if self.break_done { "おつかれさまでした" } else { "休憩中" }))
                        .child(div().text_sm().text_color(rgb(TEXT)).child(time_text))
                        .child(
                            div().flex().flex_row().gap(px(6.)).items_center()
                                .child(boss_btn("boss-timer-5", self.break_timer_secs == Some(5 * 60))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.set_break_timer(Some(5 * 60));
                                        cx.notify();
                                    }))
                                    .child("5分"))
                                .child(boss_btn("boss-timer-10", self.break_timer_secs == Some(10 * 60))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.set_break_timer(Some(10 * 60));
                                        cx.notify();
                                    }))
                                    .child("10分"))
                                .child(boss_btn("boss-timer-25", self.break_timer_secs == Some(25 * 60))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.set_break_timer(Some(25 * 60));
                                        cx.notify();
                                    }))
                                    .child("25分"))
                                .child(boss_btn("boss-timer-off", self.break_timer_secs.is_none())
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.set_break_timer(None);
                                        cx.notify();
                                    }))
                                    .child("タイマーなし"))
                                .child(boss_btn("boss-vol-down", false)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.boss_volume = (this.boss_volume - 0.05).max(0.0);
                                        this.apply_boss_volume();
                                        cx.notify();
                                    }))
                                    .child("−"))
                                .child(boss_btn("boss-sound", !self.boss_muted)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.boss_muted = !this.boss_muted;
                                        this.apply_boss_volume();
                                        cx.notify();
                                    }))
                                    .child(sound_label))
                                .child(boss_btn("boss-vol-up", false)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.boss_volume = (this.boss_volume + 0.05).min(1.0);
                                        this.apply_boss_volume();
                                        cx.notify();
                                    }))
                                    .child("+"))
                                .child(boss_btn("boss-breath", self.breath_guide)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.breath_guide = !this.breath_guide;
                                        cx.notify();
                                    }))
                                    .child("呼吸ガイド")),
                        )
                        .child(div().text_xs().text_color(rgb(DIM))
                            .child("F9 / クリックで戻る ・ M: 音声 ・ +/−: 音量 ・ 1/2/3/0: タイマー ・ B: 呼吸ガイド ・ Shift+F9: 無音で入る")),
                )
                .into_any_element();
        }
        let rest_banner_el: AnyElement = if self.rest_banner && self.rest_reminder {
            div().id("rest-banner").absolute().top(px(10.)).left_0().right_0()
                .flex().justify_center()
                .child(
                    div().flex().flex_row().items_center().gap(px(8.))
                        .px(px(12.)).py(px(6.)).rounded_full()
                        .bg(rgb(PANEL2)).border_1().border_color(rgb(BORDER)).shadow_lg()
                        .child(div().text_xs().child("20分経ちました — 20秒、遠くを見ましょう"))
                        .child(
                            div().id("rest-banner-go").px(px(8.)).py(px(2.)).rounded_sm()
                                .bg(rgb(ACCENT)).text_xs().font_weight(FontWeight::BOLD)
                                .text_color(rgb(0x1a1206)).cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.set_break_timer(Some(20));
                                    this.toggle_boss(cx);
                                }))
                                .child("休憩する"),
                        )
                        .child(
                            div().id("rest-banner-close").px(px(6.)).py(px(2.)).rounded_sm()
                                .cursor_pointer().text_xs().text_color(rgb(DIM))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.rest_banner = false;
                                    this.rest_banner_since = None;
                                    this.work_started = std::time::Instant::now();
                                    cx.notify();
                                }))
                                .child("×"),
                        ),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        };
        div()
            .id("root")
            .size_full()
            .relative()
            .flex().flex_col()
            .bg(rgb(BG)).text_color(rgb(TEXT)).text_sm()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::on_key))
            .child(self.render_header(cx))
            .child(self.render_spl_bar(window, cx))
            .child(self.render_timeline(cx))
            .child(self.render_chips(cx))
            .child(self.render_logs(window, cx))
            .child(self.render_input(window, cx))
            .child(rest_banner_el)
            .into_any_element()
    }
}

/// File-backed asset source rooted at the crate directory, so `img("assets/…")`
/// works regardless of the process working directory. (The default `()`
/// asset source returns nothing, leaving every `img()` blank.)
struct DirAssets(std::path::PathBuf);

impl gpui::AssetSource for DirAssets {
    fn load(&self, path: &str) -> gpui::Result<Option<std::borrow::Cow<'static, [u8]>>> {
        // Embedded assets first (single-exe distribution), then the crate dir on disk.
        if path == "assets/break.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(include_bytes!("../assets/break.png"))));
        }
        match std::fs::read(self.0.join(path)) {
            Ok(bytes) => Ok(Some(std::borrow::Cow::Owned(bytes))),
            Err(_) => Ok(None),
        }
    }

    fn list(&self, _path: &str) -> gpui::Result<Vec<gpui::SharedString>> {
        Ok(vec![])
    }
}

fn main() {
    gpui_platform::application()
        .with_assets(DirAssets(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))))
        .run(|cx: &mut App| {
        text_input::bind_keys(cx);
        let bounds = Bounds::centered(None, gpui::size(px(1680.0), px(1000.0)), cx);
        let task = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("splunk-gpui — Splunk MCP front-end".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |_, cx| cx.new(SplunkFront::new),
        );
        cx.spawn(async move |cx| {
            if let Ok(window) = task.await {
                cx.update(|cx| {
                    let _ = window.update(cx, |view, window, cx| {
                        let fh = view.chat_input.focus_handle(cx);
                        window.focus(&fh, cx);
                        cx.activate(true);
                    });
                });
            }
        })
        .detach();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn sample_row() -> Value {
        json!({
            "_time": "2026-12-30T03:45:10.000+00:00",
            "_raw": "{\"ts\":\"2026-12-30T03:45:10.552Z\",\"method\":\"GET\",\"path\":\"/.env\",\"query\":\"\",\"user_agent\":\"curl/8.0\",\"content_length\":\"\",\"content_type\":\"\",\"referer\":\"\",\"cf\":{\"ip\":\"203.0.113.7\",\"country\":\"US\",\"asn\":64501,\"colo\":\"DFW\"},\"ray\":\"a71e0cd8a9698c58\"}"
        })
    }

    #[test]
    fn fmt_event_time_iso_is_jst() {
        assert_eq!(fmt_event_time(Some(&json!("2026-12-30T04:34:28.000+00:00")), 9), "13:34:28");
        assert_eq!(fmt_event_time(Some(&json!("2026-12-30T03:45:10.000+00:00")), 9), "12:45:10");
        assert_eq!(fmt_event_time(Some(&json!("2026-12-30T04:34:28.000+00:00")), 0), "04:34:28");
        assert_eq!(fmt_event_time(Some(&json!("2026-12-30T04:34:28.000+00:00")), -5), "23:34:28");
    }

    #[test]
    fn fmt_event_time_epoch_is_jst() {
        // 1798602310 = 2026-12-30T03:45:10Z
        assert_eq!(fmt_event_time(Some(&json!(1798602310)), 9), "12:45:10");
    }

    #[test]
    fn rows_to_logs_extracts_fields_from_raw() {
        let (logs, _index) = rows_to_logs(&[sample_row()], 9);
        assert_eq!(logs.len(), 1);
        let r = &logs[0];
        assert_eq!(r.time, "12:45:10");
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/.env");
        assert_eq!(r.fields.iter().find(|(k, _)| k == "cf.ip").map(|(_, v)| v.as_str()), Some("203.0.113.7"));
        assert_eq!(r.fields.iter().find(|(k, _)| k == "cf.country").map(|(_, v)| v.as_str()), Some("US"));
        assert_eq!(r.fields.iter().find(|(k, _)| k == "user_agent").map(|(_, v)| v.as_str()), Some("curl/8.0"));
        assert!(r.raw.contains("\"path\":\"/.env\""));
    }

    #[test]
    fn fields_to_groups_shapes() {
        let rows = vec![
            json!({"field": "host", "count": "451", "distinct_count": "1", "values": "[{\"value\":\"web01.example.com\",\"count\":451}]"}),
            json!({"field": "cf.country", "count": "451", "distinct_count": "2", "values": "[{\"value\":\"US\",\"count\":300},{\"value\":\"JP\",\"count\":151}]"}),
            json!({"field": "path", "count": "451", "distinct_count": "2", "values": "[{\"value\":\"/\",\"count\":200},{\"value\":\"/.env\",\"count\":251}]"}),
            json!({"field": "referer", "count": "451", "distinct_count": "2", "values": "[{\"value\":\"\",\"count\":400},{\"value\":\"https://t.co/\",\"count\":51}]"}),
            json!({"field": "eventtype", "count": "0", "distinct_count": "0", "values": "[]"}),
        ];
        let groups = fields_to_groups(&rows, &Default::default());
        let titles: Vec<&str> = groups.iter().map(|(t, _)| *t).collect();
        assert!(titles.contains(&"Selected"), "titles: {titles:?}");
        assert!(titles.contains(&"Client"));
        assert!(titles.contains(&"Request"));
        assert!(titles.contains(&"Content"));
        let all_names: Vec<&str> = groups.iter().flat_map(|(_, fs)| fs.iter().map(|f| f.name.as_str())).collect();
        assert!(all_names.contains(&"host"));
        assert!(all_names.contains(&"cf.country"));
        assert!(!all_names.contains(&"eventtype"));
        let host = groups.iter().flat_map(|(_, fs)| fs.iter()).find(|f| f.name == "host").unwrap();
        assert_eq!(host.values.len(), 1);
        assert_eq!(host.values[0], ("web01.example.com".to_string(), 451));
    }

    #[test]
    fn rows_to_logs_stats_row_chips_and_time() {
        let row = json!({
            "_raw": "{\"sourcetype\":\"node:sidecar:cmp\",\"events\":60,\"first_seen\":\"2026-11-29 10:55:13\",\"last_seen\":\"2026-12-01 21:24:46\",\"host_count\":1}",
            "sourcetype": "node:sidecar:cmp",
            "events": "60",
            "first_seen": "2026-11-29 10:55:13",
            "last_seen": "2026-12-01 21:24:46",
            "host_count": "1",
        });
        let (logs, _index) = rows_to_logs(&[row], 9);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].time, "10:55:13");
        let chips = &logs[0].chips;
        assert!(chips.iter().any(|(k, v)| k == "sourcetype" && v == "node:sidecar:cmp"), "chips: {chips:?}");
        assert!(chips.iter().any(|(k, v)| k == "events" && v == "60"), "chips: {chips:?}");
        assert!(chips.iter().any(|(k, v)| k == "host_count" && v == "1"), "chips: {chips:?}");
    }

    #[test]
    fn downsample_caps_and_preserves_total() {
        let v: Vec<u32> = vec![1; 2000];
        let d = downsample(&v, 160);
        assert_eq!(d.len(), 160);
        assert_eq!(d.iter().sum::<u32>(), 2000);
        assert_eq!(downsample(&[1, 2, 3], 160), vec![1, 2, 3]);
        assert_eq!(downsample(&[], 160), Vec::<u32>::new());
    }

    fn grep_fixture_logs() -> Vec<LogRow> {
        rows_to_logs(&[
            sample_row(),
            json!({"_time": "2026-12-30T03:46:10.000+00:00", "_raw": "{\"method\":\"GET\",\"path\":\"/api/users\",\"user_agent\":\"curl/8.0\"}"}),
            json!({"_time": "2026-12-30T03:47:10.000+00:00", "_raw": "{\"method\":\"GET\",\"path\":\"/.env.backup\",\"user_agent\":\"curl/8.0\"}"}),
        ], 9).0
    }

    #[test]
    fn parse_chip_cases() {
        assert_eq!(parse_chip("cf.country=\"US\""), Some(("cf.country", "US", false)));
        assert_eq!(parse_chip("!path=\"/.env\""), Some(("path", "/.env", true)));
        assert_eq!(parse_chip("window: bucket 3 (mock)"), None);
        assert_eq!(parse_chip("noequals"), None);
    }

    #[gpui::test]
    async fn chip_filters_visible_via_index(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.logs = grep_fixture_logs();
            view.index = build_index_from_logs(&view.logs);
            view.refresh_visible();
            assert_eq!(view.visible, vec![0, 1, 2]);
            view.add_chip("cf.country=\"US\"".into());
            assert_eq!(view.visible, vec![0]);
            assert!(view.status.contains("絞り込み中: 1 / 3"), "status: {}", view.status);
            view.chips.retain(|c| c != "cf.country=\"US\"");
            view.refresh_visible();
            assert_eq!(view.visible, vec![0, 1, 2]);
        }).unwrap();
    }

    #[test]
    fn grep_filter_modes() {
        let logs = grep_fixture_logs();
        assert_eq!(grep_filter(&logs, ".ENV", false, false, false).unwrap(), vec![0, 2]);
        assert_eq!(grep_filter(&logs, ".ENV", true, false, false).unwrap(), Vec::<usize>::new());
        assert_eq!(grep_filter(&logs, ".env", false, true, false).unwrap(), vec![1]);
        assert_eq!(grep_filter(&logs, "env|api", false, false, true).unwrap(), vec![0, 1, 2]);
        assert!(grep_filter(&logs, "[", false, false, true).is_err());
    }

    #[gpui::test]
    async fn apply_grep_filters_visible(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.logs = grep_fixture_logs();
            view.apply_grep(".env".into(), cx);
            assert_eq!(view.visible, vec![0, 2]);
            assert!(view.status.contains("2 / 3 events"), "status: {}", view.status);
            view.apply_grep("".into(), cx);
            assert_eq!(view.visible, vec![0, 1, 2]);
            assert!(view.grep_active.is_none());
        }).unwrap();
    }

    #[test]
    fn table_columns_from_stats_rows() {
        let rows = vec![
            json!({"cf.country": "BR", "count": "134"}),
            json!({"cf.country": "AU", "count": "133"}),
            json!({"cf.country": "JP", "count": "108"}),
        ];
        let (logs, _) = rows_to_logs(&rows, 9);
        assert_eq!(compute_table_columns(&logs), vec!["cf.country".to_string(), "count".to_string()]);
    }

    #[test]
    fn visible_columns_filters_hidden() {
        let all = vec!["cf.country".to_string(), "count".to_string(), "host".to_string()];
        let hidden: std::collections::HashSet<String> = ["host".to_string()].into_iter().collect();
        assert_eq!(visible_columns(&all, &hidden), vec!["cf.country".to_string(), "count".to_string()]);
        assert_eq!(visible_columns(&all, &Default::default()), all);
    }

    #[test]
    fn group_of_mapping() {
        let none: std::collections::HashSet<String> = Default::default();
        assert_eq!(group_of("cf.ip", 3, &none), "Client");
        assert_eq!(group_of("path", 3, &none), "Request");
        assert_eq!(group_of("referer", 2, &none), "Content");
        assert_eq!(group_of("content_type", 2, &none), "Content");
        assert_eq!(group_of("host", 1, &none), "Selected");
        assert_eq!(group_of("splunk_server", 5, &none), "Selected");
        // Fields named in the SPL go to Selected regardless of value count.
        let named = parse_spl_fields("search index=main cf.country=JP | stats count");
        assert_eq!(group_of("cf.country", 9, &named), "Selected");
        assert_eq!(group_of("cf.ip", 9, &named), "Client");
    }

    #[test]
    fn parse_spl_fields_cases() {
        let f = parse_spl_fields("index=main sourcetype=\"access_combined\" earliest=0 | stats count by host");
        assert!(f.contains("index"));
        assert!(f.contains("sourcetype"));
        assert!(!f.contains("earliest"));
        assert!(!f.contains("host"));
        assert!(parse_spl_fields("search index=_internal").contains("index"));
    }

    #[gpui::test]
    async fn down_key_advances_selection(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.focus_handle.clone();
            window.focus(&fh, cx);
            view.selected = Some(0);
        }).unwrap();
        cx.simulate_keystrokes(window.into(), "down");
        let sel = window.update(cx, |view, _, _| view.selected).unwrap();
        assert_eq!(sel, Some(1));
        cx.simulate_keystrokes(window.into(), "up");
        let sel = window.update(cx, |view, _, _| view.selected).unwrap();
        assert_eq!(sel, Some(0));
    }

    #[gpui::test]
    async fn apply_outcome_replaces_data(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        let outcome = crate::mcp::Outcome {
            events: json!({"results": [sample_row()], "truncated": false}),
            fields: vec![json!({"field": "cf.country", "count": "2", "values": "[{\"value\":\"US\",\"count\":1},{\"value\":\"JP\",\"count\":1}]"})],
            timeline: vec![3, 1, 4],
        };
        window.update(cx, |view, _, cx| view.apply_outcome(Ok(outcome), None, cx)).unwrap();
        window.update(cx, |view, _, _| {
            assert!(view.live);
            assert_eq!(view.logs.len(), 1);
            assert_eq!(view.logs[0].path, "/.env");
            assert_eq!(view.timeline, vec![3, 1, 4]);
            assert!(view.status.contains("1 events"), "status: {}", view.status);
            let client = view.field_groups.iter().find(|(t, _)| *t == "Client").expect("Client group");
            assert_eq!(client.1[0].name, "cf.country");
        }).unwrap();
    }

    #[gpui::test]
    async fn apply_nl_outcome_syncs_spl_field(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        let outcome = crate::mcp::Outcome {
            events: json!({"results": [sample_row()], "truncated": false}),
            fields: vec![],
            timeline: vec![1],
        };
        window.update(cx, |view, _, cx| {
            view.apply_nl_outcome("search index=_test".into(), Ok(outcome), cx)
        }).unwrap();
        cx.run_until_parked();
        window.update(cx, |view, window, cx| {
            let fh = view.chat_input.focus_handle(cx);
            assert!(fh.is_focused(window), "focus should return to the NL field after generation");
            assert_eq!(view.spl, "search index=_test");
            assert_eq!(view.spl_input.read(cx).text(), "search index=_test");
            assert!(view.live);
            assert_eq!(view.logs.len(), 1);
        }).unwrap();
    }

    #[gpui::test]
    async fn submit_while_loading_keeps_text(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _window, cx| {
            view.loading = true;
            view.chat_input.update(cx, |i, cx| i.set_content("second question".into(), cx));
        }).unwrap();
        window.update(cx, |view, window, cx| view.submit_input(window, cx)).unwrap();
        window.update(cx, |view, _, cx| {
            assert_eq!(view.chat_input.read(cx).text(), "second question");
            assert!(view.status.contains("実行中"), "status: {}", view.status);
        }).unwrap();
    }

    #[gpui::test]
    async fn ctrl_a_selects_all_in_spl_field(cx: &mut gpui::TestAppContext) {
        cx.update(|cx| crate::text_input::bind_keys(cx));
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.spl_input.focus_handle(cx);
            window.focus(&fh, cx);
        }).unwrap();
        cx.simulate_keystrokes(window.into(), "ctrl-a");
        window.update(cx, |view, _, cx| {
            let input = view.spl_input.read(cx);
            assert_eq!(input.selected_range(), 0..input.text().len());
            assert!(!input.text().is_empty());
        }).unwrap();
    }

    #[gpui::test]
    async fn spl_field_scrolls_to_cursor_at_end(cx: &mut gpui::TestAppContext) {
        cx.update(|cx| crate::text_input::bind_keys(cx));
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.spl_input.focus_handle(cx);
            window.focus(&fh, cx);
            let long = format!("search index=x | stats count by {}", "field".repeat(40));
            view.spl_input.update(cx, |i, cx| i.set_content(long, cx));
        }).unwrap();
        cx.simulate_keystrokes(window.into(), "end");
        cx.run_until_parked();
        let off = window.update(cx, |view, _, cx| view.spl_input.read(cx).scroll_offset()).unwrap();
        assert!(off > px(0.), "scroll_offset should follow cursor to the end, got {off:?}");
    }

    #[gpui::test]
    async fn begin_run_syncs_spl_from_field(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.cfg_mcp.url = Some("https://mcp.example.invalid/mcp".into());
            view.spl_input.update(cx, |i, cx| i.set_content("index=_test_abc".into(), cx));
            view.begin_run(cx);
            assert_eq!(view.spl, "index=_test_abc");
            assert!(view.loading);
        }).unwrap();
    }

    #[test]
    fn breath_phase_inhale_exhale() {
        let (label, d0) = breath_phase(0.0);
        assert_eq!(label, "吸って…");
        assert!(d0 < 90.0, "d0={d0}");
        let (label, d4) = breath_phase(4.0);
        assert_eq!(label, "吐いて…");
        assert!((d4 - 120.0).abs() < 0.01, "d4={d4}");
        let (label, d7) = breath_phase(7.0);
        assert_eq!(label, "吐いて…");
        assert!(d7 < d4 && d7 > 90.0, "d7={d7}");
        let (label, _) = breath_phase(10.0);
        assert_eq!(label, "吸って…");
    }

    #[test]
    fn persisted_settings_roundtrip() {
        let dir = std::env::temp_dir().join(format!("splunk-gpui-test-{}", std::process::id()));
        let path = dir.join("settings.json");
        let s = PersistedSettings {
            mcp_url: Some("https://mcp.example.invalid/mcp".into()),
            api_base: Some("https://api.example.invalid/v1".into()),
            model: Some("m1".into()),
            tz_offset_hours: Some(-5),
        };
        save_persisted_to(Some(&path), &s);
        let loaded = load_persisted_from(Some(&path));
        assert_eq!(loaded.mcp_url, s.mcp_url);
        assert_eq!(loaded.api_base, s.api_base);
        assert_eq!(loaded.model, s.model);
        assert_eq!(loaded.tz_offset_hours, Some(-5));
        let _ = std::fs::remove_dir_all(&dir);
        // Missing file yields defaults, never an error.
        assert_eq!(load_persisted_from(Some(&path)).mcp_url, None);
    }

    #[gpui::test]
    async fn secret_fields_are_masked_but_keep_content(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        cx.run_until_parked();
        window.update(cx, |view, _, cx| {
            assert!(view.set_api_key.read(cx).is_masked());
            assert!(view.set_mcp_auth.read(cx).is_masked());
            assert!(!view.set_model.read(cx).is_masked());
            view.set_api_key.update(cx, |i, cx| i.set_content("sk-secret-123".into(), cx));
            view.settings_open = true;
        }).unwrap();
        // Rendering the open settings drawer exercises masked prepaint.
        cx.run_until_parked();
        let text = window.update(cx, |view, _, cx| view.set_api_key.read(cx).text()).unwrap();
        assert_eq!(text, "sk-secret-123");
    }

    #[gpui::test]
    async fn boss_keys_mute_timer_breath(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.focus_handle.clone();
            window.focus(&fh, cx);
        }).unwrap();
        cx.simulate_keystrokes(window.into(), "f9");
        cx.simulate_keystrokes(window.into(), "m");
        let muted = window.update(cx, |view, _, _| view.boss_muted).unwrap();
        assert!(muted);
        cx.simulate_keystrokes(window.into(), "1");
        let timer = window.update(cx, |view, _, _| view.break_timer_secs).unwrap();
        assert_eq!(timer, Some(5 * 60));
        cx.simulate_keystrokes(window.into(), "b");
        let breath = window.update(cx, |view, _, _| view.breath_guide).unwrap();
        assert!(!breath);
        cx.simulate_keystrokes(window.into(), "f9");
        let off = window.update(cx, |view, _, _| view.boss_mode).unwrap();
        assert!(!off);
    }

    #[gpui::test]
    async fn rest_banner_after_20min_work(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.work_started =
                std::time::Instant::now() - std::time::Duration::from_secs(21 * 60);
            view.rest_banner = false;
            view.idle_tick(cx);
            assert!(view.rest_banner);
            // Dismiss path resets the work clock: no immediate re-banner.
            view.rest_banner = false;
            view.rest_banner_since = None;
            view.work_started = std::time::Instant::now();
            view.idle_tick(cx);
            assert!(!view.rest_banner);
        }).unwrap();
    }

    #[gpui::test]
    async fn f9_toggles_boss_mode(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.focus_handle.clone();
            window.focus(&fh, cx);
        }).unwrap();
        cx.simulate_keystrokes(window.into(), "f9");
        let on = window.update(cx, |view, _, _| view.boss_mode).unwrap();
        assert!(on);
        cx.simulate_keystrokes(window.into(), "f9");
        let off = window.update(cx, |view, _, _| view.boss_mode).unwrap();
        assert!(!off);
    }

    #[gpui::test]
    async fn renders_states_without_panic(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.fields_open = true;
            view.selected = Some(0);
            cx.notify();
        }).unwrap();
        cx.run_until_parked();
        window.update(cx, |view, _, cx| view.toggle_boss(cx)).unwrap();
        cx.run_until_parked();
        window.update(cx, |view, _, cx| view.toggle_boss(cx)).unwrap();
        cx.run_until_parked();
        window.update(cx, |view, _, _| view.mode = ViewMode::Table).unwrap();
        cx.run_until_parked();
        window.update(cx, |view, _, cx| {
            view.logs = vec![];
            view.visible = vec![];
            view.index = Default::default();
            view.selected = None;
            cx.notify();
        }).unwrap();
        cx.run_until_parked();
    }

    #[gpui::test]
    async fn cancel_run_invalidates_inflight(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.loading = true;
            view.run_id = 7;
            view.run_started = Some(std::time::Instant::now());
            view.cancel_run(cx);
            assert!(!view.loading);
            assert_eq!(view.run_id, 8);
            assert!(view.run_started.is_none());
            assert!(view.status.contains("キャンセル"), "status: {}", view.status);
        }).unwrap();
    }

    #[gpui::test]
    async fn apply_settings_stores_overrides(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, cx| {
            view.set_api_base.update(cx, |i, cx| i.set_content("https://api.example.invalid/v1".into(), cx));
            view.set_model.update(cx, |i, cx| i.set_content("test-model".into(), cx));
            view.set_mcp_url.update(cx, |i, cx| i.set_content("https://mcp.example.invalid/mcp".into(), cx));
            view.set_mcp_auth.update(cx, |i, cx| i.set_content("Bearer test-token".into(), cx));
            view.set_api_key.update(cx, |i, cx| i.set_content("sk-test".into(), cx));
            view.set_tz.update(cx, |i, cx| i.set_content("-5".into(), cx));
            view.settings_open = true;
            // Keep the persistence side effect inside a temp file.
            let persist = std::env::temp_dir()
                .join(format!("splunk-gpui-test-settings-{}.json", std::process::id()));
            view.persist_path = Some(persist.clone());
            view.apply_settings(cx);
            assert_eq!(view.cfg_api_base.as_deref(), Some("https://api.example.invalid/v1"));
            assert_eq!(view.cfg_model.as_deref(), Some("test-model"));
            assert_eq!(view.cfg_mcp.url.as_deref(), Some("https://mcp.example.invalid/mcp"));
            assert_eq!(view.cfg_mcp.authorization.as_deref(), Some("Bearer test-token"));
            assert_eq!(view.cfg_api_key.as_deref(), Some("sk-test"));
            assert_eq!(view.tz_offset_hours, -5);
            assert!(!view.settings_open);
            // Non-secret settings were persisted; secrets never are.
            let saved = std::fs::read_to_string(&persist).expect("settings file written");
            assert!(saved.contains("mcp.example.invalid"), "saved: {saved}");
            assert!(saved.contains("\"tz_offset_hours\": -5"), "saved: {saved}");
            assert!(!saved.contains("sk-test"), "API key must not be persisted");
            assert!(!saved.contains("test-token"), "MCP token must not be persisted");
            let _ = std::fs::remove_file(&persist);
        }).unwrap();
    }

    #[gpui::test]
    async fn schema_context_uses_live_field_groups(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, _, _| {
            // Before any successful fetch: no schema (mock fields would mislead).
            assert!(view.schema_context().is_empty());
            view.live = true;
            view.logs = grep_fixture_logs();
            view.field_groups = vec![("Client", vec![FieldInfo {
                name: "cf.country".into(),
                values: vec![("JP".into(), 2), ("US".into(), 1)],
            }])];
            let schema = view.schema_context();
            assert!(schema.contains("earliest=-24h"), "schema: {schema}");
            assert!(schema.contains("- cf.country: JP (67%)"), "schema: {schema}");
        }).unwrap();
    }

    #[gpui::test]
    async fn scroll_to_item_positions_row_at_top(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        cx.run_until_parked();
        window.update(cx, |view, _, _| {
            view.list_scroll.scroll_to_item_strict(3, gpui::ScrollStrategy::Top);
        }).unwrap();
        cx.run_until_parked();
        let ix = window.update(cx, |view, _, _| view.list_scroll.logical_scroll_top_index()).unwrap();
        assert_eq!(ix, 3);
    }

    #[gpui::test]
    async fn chat_input_accepts_ime_text(cx: &mut gpui::TestAppContext) {
        let window = cx.add_window(|_, cx| SplunkFront::new(cx));
        window.update(cx, |view, window, cx| {
            let fh = view.chat_input.focus_handle(cx);
            window.focus(&fh, cx);
        }).unwrap();
        cx.simulate_input(window.into(), "こんにちは");
        let text = window.update(cx, |view, _, cx| view.chat_input.read(cx).text()).unwrap();
        assert_eq!(text, "こんにちは");
    }
}
