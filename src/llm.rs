//! Natural-language -> SPL generation via an OpenAI-compatible API.
//!
//! The endpoint is `{base}/chat/completions` (default base
//! `https://api.openai.com/v1`). The API key comes from the settings UI
//! or the `SPLUNK_GPUI_API_KEY` environment variable and is never
//! logged or shown in any error message. Without a key, NL generation
//! is unavailable but SPL search / Grep / filtering still work.

use serde_json::{json, Value};

const DEFAULT_MODEL: &str = "gpt-5-mini";
const MAX_ATTEMPTS: usize = 3; // initial try + up to 2 retries

pub fn default_model() -> String {
    std::env::var("SPLUNK_GPUI_MODEL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL.to_string())
}

pub fn default_api_base() -> String {
    std::env::var("SPLUNK_GPUI_API_BASE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.openai.com/v1".to_string())
}

/// LLM endpoint configuration for NL->SPL generation.
/// `base` is the API base (e.g. `https://api.openai.com/v1`); the
/// request goes to `{base}/chat/completions` with a Bearer API key.
#[derive(Clone)]
pub struct LlmConfig {
    pub base: String,
    pub model: String,
    pub api_key: Option<String>,
}

fn build_request(cfg: &LlmConfig, secret: &str, system: &str, user: &str) -> (String, Vec<(String, String)>, Value) {
    let url = format!("{}/chat/completions", cfg.base.trim_end_matches('/'));
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Authorization".to_string(), format!("Bearer {secret}")),
    ];
    let body = json!({
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    });
    (url, headers, body)
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Extract a single SPL query from an LLM response: strip code fences,
/// drop any prose lines before the first SPL-looking line, and join
/// the remaining lines with spaces.
pub fn clean_spl(raw: &str) -> String {
    let mut text = raw.trim();
    if let Some(rest) = text.strip_prefix("```spl") {
        text = rest;
    } else if let Some(rest) = text.strip_prefix("```") {
        text = rest;
    }
    if let Some(end) = text.rfind("```") {
        text = &text[..end];
    }
    let lines: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    let start = lines.iter().position(|l| {
        l.starts_with("search ") || l.starts_with("index=") || l.starts_with("idx=") || l.starts_with('|')
    });
    match start {
        Some(i) => lines[i..].join(" "),
        None => lines.join(" "),
    }
}

/// Heuristic: does this look like SPL (vs natural language)?
/// Requires an index-like first term (after an optional `search`),
/// so English sentences starting with "search for …" stay NL.
pub fn is_direct_spl(q: &str) -> bool {
    let t = q.trim();
    if t.starts_with('|') {
        return true;
    }
    let mut toks = t.split_whitespace();
    let first = match toks.next() {
        Some(f) => f,
        None => return false,
    };
    let cand = if first == "search" {
        toks.next().unwrap_or("")
    } else {
        first
    };
    cand.starts_with("index=")
        || cand.starts_with("idx=")
        || cand.starts_with("sourcetype=")
        || cand.starts_with("host=")
        || cand.starts_with("source=")
        || cand.starts_with("eventtype=")
}

fn build_user_prompt(
    user_text: &str,
    current_spl: &str,
    feedback: Option<&str>,
    schema_context: &str,
) -> String {
    let mut user = format!("現在のSPL:\n{current_spl}\n\nユーザ指示:\n{user_text}");
    if !schema_context.trim().is_empty() {
        user.push_str(&format!("\n\n利用可能なフィールド情報 (取得済みデータの集計より):\n{schema_context}"));
    }
    match feedback {
        Some(fb) => format!(
            "{user}\n\n前回のSPLで問題が発生しました:\n{fb}\n\n修正したSPLのみを出力してください。"
        ),
        None => format!("{user}\n\nこの指示を満たすSPLのみを出力してください。"),
    }
}

fn generate_spl(user_text: &str, current_spl: &str, feedback: Option<&str>, cfg: &LlmConfig, schema_context: &str) -> Result<String, String> {
    let secret = cfg.api_key.clone().filter(|s| !s.trim().is_empty())
        .ok_or("APIキー未設定 (設定画面か環境変数 SPLUNK_GPUI_API_KEY)")?;
    if crate::mcp::plain_http_blocked(&cfg.base) {
        return Err("LLM APIベースURLはHTTPSを推奨します（平文HTTPはlocalhostのみ許可）".into());
    }
    let system = "あなたはSplunk SPLの専門家です。ユーザの指示を満たすSPLクエリを1つだけ出力してください。説明文・コードフェンス・前置きは一切書かず、SPLのみを出力してください。検索は index=... の形式で始めてください。";
    let user = build_user_prompt(user_text, current_spl, feedback, schema_context);
    let (url, headers, body) = build_request(cfg, &secret, system, &user);
    let agent = crate::mcp::build_agent();
    let mut req = agent.post(&url);
    for (k, v) in &headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let mut resp = req
        .send(body.to_string().as_str())
        .map_err(|e| format!("LLMエンドポイントへ接続できません: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(format!("LLM HTTP {status}: {}", truncate(text.trim(), 200)));
    }
    let doc: Value = serde_json::from_str(&text).map_err(|e| format!("LLM応答の解析失敗: {e}"))?;
    let content = doc["choices"][0]["message"]["content"].as_str()
        .ok_or("LLM応答に content がありません")?;
    let spl = clean_spl(content);
    if spl.is_empty() {
        return Err("LLMが空のSPLを返しました".into());
    }
    Ok(spl)
}

/// Write / exfiltration commands that generated SPL must never use.
/// (Manually typed SPL in the SPL bar is the user's own input and is not
/// filtered; this list only gates LLM-generated queries.)
const BLOCKED_COMMANDS: &[&str] = &[
    "delete", "outputlookup", "outputcsv", "collect", "sendemail", "rest", "script",
];

fn blocked_command(spl: &str) -> Option<&'static str> {
    // Naive segment split on '|': a segment whose first token is a blocked
    // command. False positives need "| <blocked>" inside a quoted string,
    // which the retry feedback can resolve.
    for seg in spl.split('|') {
        let word = seg.trim().split_whitespace().next().unwrap_or("");
        if let Some(cmd) = BLOCKED_COMMANDS.iter().find(|c| **c == word) {
            return Some(cmd);
        }
    }
    None
}

/// Static checks on a generated SPL before execution. Returns a feedback
/// message when the query should be regenerated instead of run.
pub fn validate_spl(spl: &str) -> Option<String> {
    if spl.trim().is_empty() {
        return Some("SPLが空です".into());
    }
    if let Some(cmd) = blocked_command(spl) {
        return Some(format!(
            "書き込み・外部連携コマンド | {cmd} は許可されていません。読み取り専用の検索で書き直してください"
        ));
    }
    if spl.contains("@earliest") || spl.contains("@latest") {
        return Some("SPL記法エラー: @earliest/@latest は使えません（earliest=/latest= の形で書いてください）".into());
    }
    let has_agg = ["| stats", "| timechart", "| top", "| chart", "| summary", "| eventstats"]
        .iter().any(|c| spl.contains(c));
    if spl.contains("earliest=0") && has_agg && !spl.contains("| head") {
        return Some("全期間（earliest=0）の集計はサーバー負荷が高いため、時間窓を絞るか | head を付けてください".into());
    }
    None
}

fn events_len(outcome: &crate::mcp::Outcome) -> usize {
    outcome.events.get("results").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0)
}

/// Generate SPL from natural language, run it, and retry with feedback
/// on error or zero results (up to MAX_ATTEMPTS runs).
/// Returns the final SPL actually run (or the input SPL if generation failed).
pub fn generate_and_run(
    user_text: &str,
    current_spl: &str,
    earliest: &str,
    span: &str,
    cfg: &LlmConfig,
    ov: &crate::mcp::McpOverrides,
    schema_context: &str,
) -> (String, Result<crate::mcp::Outcome, String>) {
    generate_and_run_with(
        user_text,
        current_spl,
        |u, c, f| generate_spl(u, c, f, cfg, schema_context),
        |spl| match validate_spl(spl) {
            Some(warning) => Err(warning),
            None => crate::mcp::run_all_with_config(ov, spl, earliest, "now", span),
        },
    )
}

/// Retry loop with injectable generation/run steps (for deterministic tests).
pub fn generate_and_run_with<G, R>(
    user_text: &str,
    current_spl: &str,
    mut gen: G,
    mut run: R,
) -> (String, Result<crate::mcp::Outcome, String>)
where
    G: FnMut(&str, &str, Option<&str>) -> Result<String, String>,
    R: FnMut(&str) -> Result<crate::mcp::Outcome, String>,
{
    let mut spl = match gen(user_text, current_spl, None) {
        Ok(s) => s,
        Err(e) => return (current_spl.to_string(), Err(e)),
    };
    for attempt in 0..MAX_ATTEMPTS {
        match run(&spl) {
            Ok(outcome) => {
                if events_len(&outcome) > 0 || attempt + 1 == MAX_ATTEMPTS {
                    return (spl, Ok(outcome));
                }
                let feedback = format!(
                    "そのSPLの実行結果は0件でした。条件を広げて結果が返るSPLに修正してください。前回SPL: {spl}"
                );
                match gen(user_text, &spl.clone(), Some(&feedback)) {
                    Ok(next) => spl = next,
                    Err(e) => return (spl, Err(e)),
                }
            }
            Err(e) => {
                if attempt + 1 == MAX_ATTEMPTS {
                    return (spl, Err(e));
                }
                let feedback = format!("SPLエラー: {}", truncate(&e, 300));
                match gen(user_text, &spl.clone(), Some(&feedback)) {
                    Ok(next) => spl = next,
                    Err(e2) => return (spl, Err(e2)),
                }
            }
        }
    }
    (spl, Err("retry exhausted".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_spl_strips_fences_and_prose() {
        assert_eq!(clean_spl("```spl\nsearch index=main | stats count\n```"), "search index=main | stats count");
        assert_eq!(clean_spl("SPLは以下の通りです:\nsearch index=x\n| top 5 path"), "search index=x | top 5 path");
        assert_eq!(clean_spl("index=_internal | head 10"), "index=_internal | head 10");
        assert_eq!(clean_spl("  search index=y  "), "search index=y");
        assert_eq!(clean_spl(""), "");
    }

    #[test]
    fn direct_spl_detection() {
        assert!(is_direct_spl("search index=x"));
        assert!(is_direct_spl("index=_internal"));
        assert!(is_direct_spl("idx=main | stats count"));
        assert!(is_direct_spl("| head 5"));
        assert!(is_direct_spl("search index=_internal | head 5"));
        assert!(is_direct_spl("host=web01 | stats count"));
        assert!(!is_direct_spl("search for env probes in the web logs"));
        assert!(!is_direct_spl("mainインデックスの.envスキャンを出して"));
        assert!(!is_direct_spl(""));
    }

    fn outcome_with(n: usize) -> crate::mcp::Outcome {
        crate::mcp::Outcome {
            events: serde_json::json!({"results": vec![serde_json::json!({}); n]}),
            fields: vec![],
            timeline: vec![],
            warning: None,
        }
    }

    #[test]
    fn retry_on_error_then_success() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        let gens = RefCell::new(VecDeque::from(["search bad".to_string(), "search good".to_string()]));
        let feedbacks = RefCell::new(Vec::<Option<String>>::new());
        let runs = RefCell::new(VecDeque::from([
            Err("parse error".to_string()),
            Ok(outcome_with(3)),
        ]));
        let gen = |_u: &str, _c: &str, f: Option<&str>| -> Result<String, String> {
            feedbacks.borrow_mut().push(f.map(|s| s.to_string()));
            gens.borrow_mut().pop_front().ok_or_else(|| "no more gens".to_string())
        };
        let run = |_spl: &str| runs.borrow_mut().pop_front().unwrap();
        let (spl, res) = generate_and_run_with("do it", "search orig", gen, run);
        assert_eq!(spl, "search good");
        assert!(res.is_ok());
        let fbs = feedbacks.borrow();
        assert_eq!(fbs.len(), 2);
        assert!(fbs[0].is_none());
        assert!(fbs[1].as_deref().unwrap().contains("parse error"));
    }

    #[test]
    fn retry_on_zero_results() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        let gens = RefCell::new(VecDeque::from(["search narrow".to_string(), "search wide".to_string()]));
        let runs = RefCell::new(VecDeque::from([Ok(outcome_with(0)), Ok(outcome_with(2))]));
        let gen = |_u: &str, _c: &str, _f: Option<&str>| -> Result<String, String> {
            gens.borrow_mut().pop_front().ok_or_else(|| "no more gens".to_string())
        };
        let run = |_spl: &str| runs.borrow_mut().pop_front().unwrap();
        let (spl, res) = generate_and_run_with("do it", "search orig", gen, run);
        assert_eq!(spl, "search wide");
        assert_eq!(events_len(&res.unwrap()), 2);
    }

    #[test]
    fn retry_exhausted_returns_last_error() {
        use std::cell::RefCell;
        let gen_calls = RefCell::new(0usize);
        let gen = |_u: &str, _c: &str, _f: Option<&str>| -> Result<String, String> {
            *gen_calls.borrow_mut() += 1;
            Ok("search x".to_string())
        };
        let run = |_spl: &str| -> Result<crate::mcp::Outcome, String> { Err("boom".to_string()) };
        let (spl, res) = generate_and_run_with("do it", "search orig", gen, run);
        assert_eq!(spl, "search x");
        assert_eq!(res.unwrap_err(), "boom");
        assert_eq!(*gen_calls.borrow(), MAX_ATTEMPTS);
    }

    #[test]
    fn validate_spl_cases() {
        assert!(validate_spl("").is_some());
        assert!(validate_spl("index=_internal @earliest=0 | head 10000").is_some());
        assert!(validate_spl("index=_internal earliest=0 | stats count by sourcetype").is_some());
        assert!(validate_spl("index=_internal earliest=0 | stats count by sourcetype | head 100").is_none());
        assert!(validate_spl("search index=main | stats count by host").is_none());
        assert!(validate_spl("index=_internal | head 10000").is_none());
        // Write / exfiltration commands are rejected for generated SPL.
        assert!(validate_spl("search index=main | delete _time<\"2020\"").is_some());
        assert!(validate_spl("search index=main | outputlookup results").is_some());
        assert!(validate_spl("search index=main | stats count | sendemail to=a@example.com").is_some());
        assert!(validate_spl("| inputlookup users | outputcsv /tmp/x.csv").is_some());
        assert!(validate_spl("search index=main | rest /services/search/jobs").is_some());
        // …while lookups-as-search-input and ordinary pipes stay allowed.
        assert!(validate_spl("search index=main | stats count by host | head 10").is_none());
    }

    #[test]
    fn build_user_prompt_includes_schema_when_present() {
        let with_schema = build_user_prompt("u", "search index=x", None, "時間窓: earliest=-24h\n- cf.country: JP (64%)");
        assert!(with_schema.contains("cf.country: JP (64%)"));
        assert!(with_schema.contains("ユーザ指示:\nu"));
        let without = build_user_prompt("u", "search index=x", None, "");
        assert!(!without.contains("利用可能なフィールド情報"));
        let retry = build_user_prompt("u", "search index=x", Some("SPLエラー: boom"), "schema");
        assert!(retry.contains("SPLエラー: boom"));
        assert!(retry.contains("修正したSPLのみ"));
    }

    #[test]
    fn build_request_shapes() {
        let direct = LlmConfig {
            base: "https://api.openai.com/v1".into(),
            model: "gpt-5-mini".into(),
            api_key: Some("sk-test".into()),
        };
        let (url, headers, body) = build_request(&direct, "sk-test", "sys", "usr");
        assert_eq!(url, "https://api.openai.com/v1/chat/completions");
        assert!(headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer sk-test"));
        assert_eq!(body["model"], "gpt-5-mini");
        assert_eq!(body["messages"][1]["content"], "usr");

        let trailing = LlmConfig {
            base: "https://example.com/v1/".into(),
            model: "m".into(),
            api_key: None,
        };
        let (url2, _, _) = build_request(&trailing, "k", "s", "u");
        assert_eq!(url2, "https://example.com/v1/chat/completions");
    }

    #[test]
    fn generation_failure_returns_current_spl() {
        let gen = |_u: &str, _c: &str, _f: Option<&str>| -> Result<String, String> {
            Err("no secret".to_string())
        };
        let run = |_spl: &str| -> Result<crate::mcp::Outcome, String> { panic!("run must not be called") };
        let (spl, res) = generate_and_run_with("do it", "search orig", gen, run);
        assert_eq!(spl, "search orig");
        assert_eq!(res.unwrap_err(), "no secret");
    }
}
