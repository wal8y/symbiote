use super::*;

fn req<'a>(method: &'a str, path: &'a str, query: &'a str, headers: &'a [(String, String)], body: &'a str, status: Option<u16>) -> Record {
    web_record(&WebRequest { ip: "203.0.113.9", method, path, query, headers, body, body_len: body.len(), status, service: Some("demo") })
}

fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn rule(detection: &str) -> Rule {
    let text = format!("title: t\nlogsource:\n    category: webserver\ndetection:\n{detection}\nlevel: high\n");
    match compile(&text) {
        Ok(r) => r,
        Err(f) => panic!("{}", f.problem.summary()),
    }
}

fn hit(r: &Rule, rec: &Record) -> bool {
    r.matches(rec)
}

#[test]
fn builtin_rules_all_compile() {
    let all = compile_many(BUILTIN_RULES).unwrap();
    assert!(all.len() >= 30);
    let mut ids = std::collections::HashSet::new();
    for r in &all {
        match r {
            Ok(rule) => assert!(ids.insert(rule.meta.id.clone().unwrap())),
            Err(f) => panic!("{:?}: {}", f.meta.as_ref().map(|m| &m.title), f.problem.summary()),
        }
    }
}

#[test]
fn sqlmap_user_agent() {
    let rules: Vec<Rule> = compile_many(BUILTIN_RULES).unwrap().into_iter().filter_map(Result::ok).collect();
    let scanner = rules.iter().find(|r| r.meta.title.contains("Scanner User Agent")).unwrap();
    let headers = h(&[("User-Agent", "sqlmap/1.7.2#stable (https://sqlmap.org)")]);
    assert!(hit(scanner, &req("GET", "/", "", &headers, "", None)));
    let browser = h(&[("User-Agent", "Mozilla/5.0")]);
    assert!(!hit(scanner, &req("GET", "/", "", &browser, "", None)));
    assert_eq!(scanner.meta.techniques, vec!["T1595.002"]);
    assert_eq!(scanner.meta.tactics, vec!["TA0043"]);
}

#[test]
fn modifiers_contains_startswith_endswith_all_and_case() {
    let r = rule("    sel:\n        cs-uri-stem|startswith: '/Admin'\n        cs-uri-stem|endswith: '.PHP'\n    condition: sel");
    let none: Vec<(String, String)> = vec![];
    assert!(hit(&r, &req("GET", "/admin/x.php", "", &none, "", None)));
    assert!(!hit(&r, &req("GET", "/x/admin.php", "", &none, "", None)));
    let cased = rule("    sel:\n        cs-uri-stem|contains|cased: 'Admin'\n    condition: sel");
    assert!(hit(&cased, &req("GET", "/Admin", "", &none, "", None)));
    assert!(!hit(&cased, &req("GET", "/admin", "", &none, "", None)));
    let all = rule("    sel:\n        cs-uri-query|contains|all:\n            - 'union'\n            - 'select'\n    condition: sel");
    assert!(hit(&all, &req("GET", "/", "q=UNION%20SELECT", &none, "", None)));
    assert!(!hit(&all, &req("GET", "/", "q=union", &none, "", None)));
    let exact = rule("    sel:\n        cs-method: post\n    condition: sel");
    assert!(hit(&exact, &req("POST", "/", "", &none, "", None)));
    assert!(!hit(&exact, &req("GET", "/", "", &none, "", None)));
}

#[test]
fn wildcards_and_escapes_in_rules() {
    let none: Vec<(String, String)> = vec![];
    let r = rule("    sel:\n        cs-uri-stem: '/files/*.ph?'\n    condition: sel");
    assert!(hit(&r, &req("GET", "/files/a/b.php", "", &none, "", None)));
    assert!(!hit(&r, &req("GET", "/files/a.phtml", "", &none, "", None)));
    let lit = rule("    sel:\n        c-uri-query|contains: 'a\\*b'\n    condition: sel");
    assert!(hit(&lit, &req("GET", "/", "x=a*b", &none, "", None)));
    assert!(!hit(&lit, &req("GET", "/", "x=aZZb", &none, "", None)));
    let bs = rule("    sel:\n        c-uri-query|endswith: 'dir\\\\*'\n    condition: sel");
    assert!(hit(&bs, &req("GET", "/", "x=dir\\anything", &none, "", None)));
}

#[test]
fn regex_base64_base64offset_windash() {
    let none: Vec<(String, String)> = vec![];
    let re = rule("    sel:\n        cs-uri-stem|re|i: '^/API/v[0-9]+/users$'\n    condition: sel");
    assert!(hit(&re, &req("GET", "/api/v2/users", "", &none, "", None)));
    let b64 = rule("    sel:\n        c-uri-query|base64|contains: 'id;'\n    condition: sel");
    assert!(hit(&b64, &req("GET", "/", "x=aWQ7", &none, "", None)));
    let off = rule("    sel:\n        cs-body|base64offset|contains: '/bin/bash'\n    condition: sel");
    for prefix in ["", "x", "xy"] {
        let encoded = pattern::base64_plain(format!("{prefix}/bin/bash -i").as_bytes());
        assert!(hit(&off, &req("POST", "/", "", &none, &encoded, None)), "{prefix}");
    }
    assert!(!hit(&off, &req("POST", "/", "", &none, "aGVsbG8gd29ybGQ=", None)));
    let wide = rule("    sel:\n        cs-body|wide|base64offset|contains: 'cmd'\n    condition: sel");
    let encoded = pattern::base64_plain(&pattern::utf16("run cmd now", false, false));
    assert!(hit(&wide, &req("POST", "/", "", &none, &encoded, None)));
    let dash = rule("    sel:\n        c-uri-query|windash|contains: ' -enc '\n    condition: sel");
    assert!(hit(&dash, &req("GET", "/", "c=powershell /enc abc", &none, "", None)));
    assert!(hit(&dash, &req("GET", "/", "c=powershell \u{2013}enc abc", &none, "", None)));
}

#[test]
fn cidr_numbers_exists_null_and_fieldref() {
    let none: Vec<(String, String)> = vec![];
    let cidr = rule("    sel:\n        c-ip|cidr:\n            - '203.0.113.0/24'\n            - '2001:db8::/32'\n    condition: sel");
    assert!(hit(&cidr, &req("GET", "/", "", &none, "", None)));
    let other = rule("    sel:\n        c-ip|cidr: '10.0.0.0/8'\n    condition: sel");
    assert!(!hit(&other, &req("GET", "/", "", &none, "", None)));
    let num = rule("    sel:\n        sc-status|gte: 500\n    condition: sel");
    assert!(num.needs_response);
    assert!(hit(&num, &req("GET", "/", "", &none, "", Some(502))));
    assert!(!hit(&num, &req("GET", "/", "", &none, "", Some(404))));
    let lt = rule("    sel:\n        cs-bytes|lt: 10\n    condition: sel");
    assert!(hit(&lt, &req("POST", "/", "", &none, "abc", None)));
    let exists = rule("    sel:\n        cs-referer|exists: true\n    condition: sel");
    assert!(!hit(&exists, &req("GET", "/", "", &none, "", None)));
    assert!(hit(&exists, &req("GET", "/", "", &h(&[("Referer", "https://x")]), "", None)));
    let null = rule("    sel:\n        cs-user-agent: null\n    condition: sel");
    assert!(hit(&null, &req("GET", "/", "", &none, "", None)));
    assert!(!hit(&null, &req("GET", "/", "", &h(&[("User-Agent", "x")]), "", None)));
    let fr = rule("    sel:\n        cs-referer|fieldref: cs-host\n    condition: sel");
    assert!(hit(&fr, &req("GET", "/", "", &h(&[("Referer", "a.example"), ("Host", "A.example")]), "", None)));
    let status = rule("    sel:\n        sc-status: 404\n    condition: sel");
    assert!(hit(&status, &req("GET", "/", "", &none, "", Some(404))));
}

#[test]
fn keywords_lists_of_maps_and_conditions() {
    let none: Vec<(String, String)> = vec![];
    let r = rule(
        "    keywords:\n        - 'wp-login'\n        - 'xmlrpc*php'\n    sel_a:\n        - cs-method: PUT\n        - cs-method: DELETE\n    filter_x:\n        cs-uri-stem|startswith: '/safe'\n    condition: (keywords or 1 of sel_*) and not filter_x",
    );
    assert!(hit(&r, &req("GET", "/wp-login.php", "", &none, "", None)));
    assert!(hit(&r, &req("GET", "/xmlrpc.php", "", &none, "", None)));
    assert!(hit(&r, &req("DELETE", "/x", "", &none, "", None)));
    assert!(!hit(&r, &req("DELETE", "/safe/x", "", &none, "", None)));
    assert!(!hit(&r, &req("GET", "/x", "", &none, "", None)));
    let list_cond = rule("    a:\n        cs-method: GET\n    b:\n        cs-method: POST\n    condition:\n        - a\n        - b");
    assert!(hit(&list_cond, &req("POST", "/", "", &none, "", None)));
}

#[test]
fn validation_reports_lines() {
    let bad = "title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-uri|containz: a\n    condition: sel and\nlevel: severe\n";
    let Err(fail) = compile(bad) else { panic!("should fail") };
    let Problem::Invalid { errors } = fail.problem else { panic!("invalid expected") };
    assert!(errors.iter().any(|d| d.line == 6 && d.message.contains("unknown modifier 'containz'")), "{errors:?}");
    assert!(errors.iter().any(|d| d.line == 8 && d.message.contains("level")), "{errors:?}");
    let syntax = compile("title: x\ndetection: [a\n").unwrap_err();
    let Problem::Invalid { errors } = syntax.problem else { panic!() };
    assert!(errors[0].message.contains("YAML"));
    let cond = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-method: GET\n    condition: sel and nope\n").unwrap_err();
    let Problem::Invalid { errors } = cond.problem else { panic!() };
    assert_eq!(errors[0].line, 7);
    assert!(errors[0].message.contains("unknown selection 'nope'"));
}

#[test]
fn unsupported_constructs_are_skipped_with_reasons() {
    let agg = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-method: GET\n    condition: sel | count() by c-ip > 10\n").unwrap_err();
    assert!(matches!(&agg.problem, Problem::Unsupported { reason, line: 7 } if reason.contains("aggregation")));
    let corr = compile("title: x\ncorrelation:\n    type: event_count\n    rules: [a]\n").unwrap_err();
    assert!(corr.problem.summary().contains("correlation"));
    let win = compile("title: x\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    sel:\n        Image: a\n    condition: sel\n").unwrap_err();
    assert_eq!(win.problem.reason(), "logsource not supported");
    let field = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        TargetFilename: a\n    condition: sel\n").unwrap_err();
    assert_eq!(field.problem.reason(), "field not available in Symbiote");
    let look = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-uri-query|re: '(?<=a)b'\n    condition: sel\n").unwrap_err();
    assert!(look.problem.summary().contains("look-around"));
    let near = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    a:\n        cs-method: GET\n    b:\n        cs-method: POST\n    condition: a near b\n").unwrap_err();
    assert!(near.problem.summary().contains("near"));
    let expand = compile("title: x\nlogsource:\n    category: webserver\ndetection:\n    a:\n        c-ip|expand: '%admins%'\n    condition: a\n").unwrap_err();
    assert!(expand.problem.summary().contains("expand"));
}

#[test]
fn auth_and_symbiote_sources() {
    let r = compile("title: x\nlogsource:\n    product: linux\n    service: sshd\ndetection:\n    k:\n        - 'Invalid user'\n    sel:\n        src_ip|cidr: '198.51.100.0/24'\n    condition: k and sel\n").unwrap();
    let line = "Dec 18 10:00:01 web1 sshd[311]: Invalid user oracle from 198.51.100.7 port 4242";
    let rec = auth_record(&AuthLine { line, user: Some("oracle"), ip: Some("198.51.100.7"), result: Some("invalid_user"), method: None });
    assert!(r.matches(&rec));
    assert_eq!(rec.get(logsource::auth::PROCESS), Some("sshd"));
    assert_eq!(rec.get(logsource::auth::HOST), Some("web1"));
    let s = compile("title: x\nlogsource:\n    product: symbiote\ndetection:\n    sel:\n        rule|startswith: 'behavior.'\n        risk_score|gte: 70\n    condition: sel\n").unwrap();
    let rec = symbiote_record(&[("event_type", "behavior".into()), ("rule", "behavior.brute_force".into()), ("risk_score", "80".into())]);
    assert!(s.matches(&rec));
    let web = web_record(&WebRequest { ip: "1.2.3.4", method: "GET", path: "/", query: "", headers: &[], body: "", body_len: 0, status: None, service: None });
    assert!(!s.matches(&web));
}

#[test]
fn ruleset_phases() {
    let a = rule("    sel:\n        cs-method: GET\n    condition: sel");
    let b = rule("    sel:\n        sc-status: 200\n    condition: sel");
    let set = RuleSet::new(vec![(a, 1), (b, 2)]);
    let rec = req("GET", "/", "", &[], "", Some(200));
    let request: Vec<i32> = set.evaluate(&rec, Phase::Request).map(|(_, v)| *v).collect();
    let response: Vec<i32> = set.evaluate(&rec, Phase::Response).map(|(_, v)| *v).collect();
    assert_eq!((request, response), (vec![1], vec![2]));
    assert!(set.has_phase(Source::Web, Phase::Response));
}

#[test]
fn sigmahq_archive_if_present() {
    let Ok(dir) = std::env::var("SIGMA_RULES_DIR") else { return };
    let mut ok = 0;
    let mut skipped = std::collections::BTreeMap::new();
    let mut stack = vec![std::path::PathBuf::from(dir)];
    while let Some(p) = stack.pop() {
        for entry in std::fs::read_dir(&p).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "yml") {
                let text = std::fs::read_to_string(&path).unwrap();
                match compile(&text) {
                    Ok(_) => ok += 1,
                    Err(f) => {
                        let key = match &f.problem {
                            Problem::Invalid { .. } => format!("INVALID {}", f.problem.summary()),
                            _ => f.problem.reason(),
                        };
                        *skipped.entry(key).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    eprintln!("compiled {ok}");
    for (k, v) in skipped.iter().filter(|(k, _)| !k.starts_with("logsource")) {
        eprintln!("{v:5} {k}");
    }
}
