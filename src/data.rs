//! Data adapters: MCP result rows -> LogRow / FieldInfo, local index, grep. 
#[derive(Clone)]
pub(crate) struct LogRow {
    pub(crate) time: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) raw: String,
    pub(crate) chips: Vec<(String, String)>,
    /// All scalar fields of the row (top-level cols + nested `cf.*` from raw),
    /// used for dynamic table columns and the local index.
    pub(crate) fields: Vec<(String, String)>,
}

pub(crate) struct FieldInfo {
    pub(crate) name: String,
    pub(crate) values: Vec<(String, u32)>,
}

pub(crate) fn fmt_clock(secs_of_day: i64) -> String {
    let s = secs_of_day.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// Event time as a local clock (HH:MM:SS) shifted by `offset_hours` from
/// UTC (default +9, JST). ISO strings from MCP are UTC (`+00:00`); date
/// rollover is ignored (clock only).
pub(crate) fn fmt_event_time(v: Option<&serde_json::Value>, offset_hours: i64) -> String {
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

pub(crate) fn get_dotted<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, path: &str) -> Option<&'a str> {
    let mut parts = path.split('.');
    let mut node = obj.get(parts.next()?)?;
    for part in parts {
        node = node.as_object().and_then(|o| o.get(part))?;
    }
    node.as_str()
}

pub(crate) fn scalar_str(v: &serde_json::Value) -> Option<String> {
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
pub(crate) fn build_chips(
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
pub(crate) type LocalIndex = std::collections::HashMap<String, std::collections::HashMap<String, Vec<usize>>>;

pub(crate) fn merged_scalars(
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

pub(crate) fn build_index_from_logs(logs: &[LogRow]) -> LocalIndex {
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
pub(crate) fn visible_columns(all: &[String], hidden: &std::collections::HashSet<String>) -> Vec<String> {
    all.iter().filter(|c| !hidden.contains(c.as_str())).cloned().collect()
}

pub(crate) fn compute_table_columns(logs: &[LogRow]) -> Vec<String> {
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
pub(crate) fn parse_chip(chip: &str) -> Option<(&str, &str, bool)> {
    let (invert, rest) = match chip.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, chip),
    };
    let (field, val) = rest.split_once('=')?;
    let val = val.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(val);
    Some((field, val, invert))
}

pub(crate) fn rows_to_logs(rows: &[serde_json::Value], tz_offset_hours: i64) -> (Vec<LogRow>, LocalIndex) {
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
pub(crate) fn grep_filter(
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
pub(crate) fn downsample(values: &[u32], target: usize) -> Vec<u32> {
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
pub(crate) fn parse_spl_fields(spl: &str) -> std::collections::HashSet<String> {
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

pub(crate) fn group_of(name: &str, nvals: usize, spl_fields: &std::collections::HashSet<String>) -> &'static str {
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

pub(crate) fn fields_to_groups(rows: &[serde_json::Value], spl_fields: &std::collections::HashSet<String>) -> Vec<(&'static str, Vec<FieldInfo>)> {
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
pub(crate) const SENSITIVE_MARKERS: &[&str] = &[".env", "wp-login", ".git/", "phpinfo", "/.aws", "credentials", ".bak"];

pub(crate) fn is_probe(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    SENSITIVE_MARKERS.iter().any(|m| p.contains(m))
}

