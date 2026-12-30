//! Local mock data shown before the first successful fetch.
//! Never sent to the server or the LLM.

use crate::data::{FieldInfo, LogRow};
pub(crate) const ROWS: usize = 10_000;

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

pub(crate) fn mock_logs() -> Vec<LogRow> {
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

pub(crate) fn mock_timeline() -> Vec<u32> {
    (0..60u32)
        .map(|i| {
            let base = 14 + (i.wrapping_mul(37) % 23);
            if (44..=46).contains(&i) { base + 42 } else { base }
        })
        .collect()
}

pub(crate) fn mock_field_groups() -> Vec<(&'static str, Vec<FieldInfo>)> {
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

