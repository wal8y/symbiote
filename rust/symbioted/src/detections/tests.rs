use std::sync::Arc;
use std::time::Instant;

use symbiote_intel::ioc::{IocEntry, IocIndex};
use symbiote_sigma::{compile, RuleSet, BUILTIN_RULES};

use super::*;

async fn state() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("symbiote-detections-{}-{}", std::process::id(), uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = symbiote_core::Config { data_dir: dir.to_string_lossy().into_owned(), ..symbiote_core::Config::default() };
    (AppState::from_config(config).await.unwrap(), dir)
}

fn docs() -> Vec<String> {
    BUILTIN_RULES.split("\n---\n").map(str::to_string).collect()
}

fn ruleset(n: usize) -> RuleSet<RuleCtx> {
    let base: Vec<String> = docs().into_iter().filter(|d| d.contains("category: webserver")).collect();
    let mut entries = Vec::new();
    let mut i = 0usize;
    while entries.len() < n {
        let doc = &base[i % base.len()];
        let variant = if i < base.len() { doc.clone() } else { doc.replace("id: ", &format!("id: v{i}-")).replace("- '", &format!("- 'z{i}")).replace(": '", &format!(": 'z{i}")) };
        if let Ok(rule) = compile(&variant) {
            let ctx = RuleCtx { id: format!("r{i}"), rule: format!("sigma.r{i}"), title: rule.meta.title.clone(), severity: "high", action: Action::Log };
            entries.push((rule, ctx));
        }
        i += 1;
        assert!(i < n * 10, "could not build {n} rules");
    }
    RuleSet::new(entries)
}

fn iocs(n: usize) -> IocIndex {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (kind, value) = match i % 4 {
            0 => ("ip", format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255)),
            1 => ("cidr", format!("172.{}.{}.0/24", 16 + (i >> 16) % 16, (i >> 8) & 255)),
            2 => ("domain", format!("bad{i}.example")),
            _ => ("url", format!("bad{i}.example/p/{i}")),
        };
        out.push(IocEntry { id: i as i64, kind: kind.into(), value, feed_id: "f".into(), source: "bench".into(), confidence: 80, tags: String::new(), block: false });
    }
    IocIndex::build(out)
}

#[tokio::test(flavor = "multi_thread")]
async fn sigma_and_ioc_latency_with_200_rules() {
    let (state, dir) = state().await;
    let set = ruleset(200);
    assert_eq!(set.len(), 200);
    *hub(&state).rules.write().unwrap() = Arc::new(set);
    *hub(&state).iocs.write().unwrap() = Arc::new(iocs(50_000));
    let uas = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120", "curl/8.5.0", "sqlmap/1.8", "python-requests/2.31"];
    let paths = ["/", "/api/users/42", "/search", "/login", "/static/app.js", "/wp-login.php", "/api/orders"];
    let queries = ["", "q=shoes&page=2", "id=1%27%20union%20select%201,2--", "next=/home", "file=../../etc/passwd"];
    let mut samples = Vec::with_capacity(6000);
    for i in 0..6000usize {
        let headers = vec![
            ("host".to_string(), "shop.example".to_string()),
            ("user-agent".to_string(), uas[i % uas.len()].to_string()),
            ("accept".to_string(), "text/html,application/json".to_string()),
            ("referer".to_string(), format!("https://shop.example/p/{i}")),
            ("cookie".to_string(), "session=abc123; theme=dark".to_string()),
        ];
        let body = if i % 3 == 0 { format!("{{\"name\":\"item{i}\",\"qty\":{i}}}") } else { String::new() };
        let ip = format!("203.0.113.{}", i % 250);
        let seen = Seen { ip: &ip, forwarded: Vec::new(), method: if body.is_empty() { "GET" } else { "POST" }, path: paths[i % paths.len()], query: queries[i % queries.len()], headers: &headers, body: body.as_bytes(), text: &body, service: Some("bench") };
        let started = Instant::now();
        let checked = check_request(&state, &seen);
        let _ = check_response(&state, checked.record, &ip, seen.path, Some("bench"), 200);
        if i >= 1000 {
            samples.push(started.elapsed().as_nanos() as f64 / 1000.0);
        }
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| samples[((samples.len() - 1) as f64 * q) as usize];
    eprintln!("detections latency over {} requests, 200 Sigma rules + 50k IOCs: p50 {:.1} us, p99 {:.1} us, max {:.1} us", samples.len(), p(0.5), p(0.99), p(1.0));
    assert!(p(0.99) < 20_000.0);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn blocks_sigma_and_ioc_matches_and_maps_alerts() {
    let (state, dir) = state().await;
    let rule = compile("title: Block sqlmap\nid: test-sqlmap\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-user-agent|contains: sqlmap\n    condition: sel\ntags:\n    - attack.t1595.002\n    - attack.reconnaissance\nlevel: high\n").unwrap();
    let mut ext = std::collections::HashMap::new();
    ext.insert("sigma.test-sqlmap".to_string(), ExternalRule { title: rule.meta.title.clone(), category: "sigma", tactics: rule.meta.tactics.clone(), techniques: rule.meta.techniques.clone() });
    set_external(ext);
    let ctx = RuleCtx { id: "test-sqlmap".into(), rule: "sigma.test-sqlmap".into(), title: "Block sqlmap".into(), severity: "high", action: Action::Block };
    *hub(&state).rules.write().unwrap() = Arc::new(RuleSet::new(vec![(rule, ctx)]));
    *hub(&state).iocs.write().unwrap() = Arc::new(IocIndex::build(vec![IocEntry { id: 1, kind: "cidr".into(), value: "198.51.100.0/24".into(), feed_id: "f".into(), source: "Feodo".into(), confidence: 90, tags: "feodo".into(), block: true }]));
    let headers = vec![("user-agent".to_string(), "sqlmap/1.8".to_string())];
    let seen = Seen { ip: "203.0.113.1", forwarded: Vec::new(), method: "GET", path: "/x", query: "", headers: &headers, body: b"", text: "", service: Some("demo") };
    let v = check_request(&state, &seen).block.expect("sigma block");
    assert_eq!(v.rule, "sigma.test-sqlmap");
    let clean = vec![("user-agent".to_string(), "Mozilla".to_string())];
    let seen = Seen { ip: "198.51.100.7", forwarded: Vec::new(), method: "GET", path: "/x", query: "", headers: &clean, body: b"", text: "", service: Some("demo") };
    let v = check_request(&state, &seen).block.expect("ioc block");
    assert_eq!(v.rule, "intel.ioc_ip");
    assert!(v.message.contains("Feodo") && v.message.contains("confidence 90"));
    let seen = Seen { ip: "10.0.0.1", forwarded: vec!["198.51.100.9".into()], method: "GET", path: "/x", query: "", headers: &clean, body: b"", text: "", service: Some("demo") };
    assert!(check_request(&state, &seen).block.is_some());
    let mapped = crate::soc::map::map_alert("sigma.test-sqlmap", "demo", Some("/x"), "high", &v.message, None);
    assert_eq!(mapped.title, "Block sqlmap on /x");
    assert_eq!(mapped.techniques, vec!["T1595.002"]);
    assert_eq!(mapped.tactics, vec!["TA0043"]);
    let intel = crate::soc::map::map_alert("intel.ioc_ip", "demo", Some("/x"), "high", &v.message, None);
    assert_eq!(intel.category, "threat_intel");
    assert_eq!(intel.ip.as_deref(), Some("198.51.100.7"));
    let _ = std::fs::remove_dir_all(dir);
}
