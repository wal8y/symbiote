use std::io::{self, BufRead, Write};

use serde_json::{json, Value};
use symbiote_core::Config;
use std::sync::Arc;

use symbiote_intel::Intel;
use symbiote_store::{Capability, IpPolicy, Store, User};

use crate::actions::{self, ActionError};
use crate::dbactions;

pub struct McpServer {
    pub store: Store,
    pub http: reqwest::Client,
    pub config: Config,
    pub default_token: Option<String>,
    pub intel: Arc<Intel>,
}

pub async fn serve_stdio(store: Store, config: Config) -> Result<(), io::Error> {
    let server = McpServer {
        store,
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(45))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new()),
        intel: Intel::open(&config.data_dir),
        config,
        default_token: std::env::var("SYMBIOTE_MCP_TOKEN").ok().filter(|token| !token.is_empty()),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let peer = Arc::new(crate::sampling::Peer::default());
    while let Some(line) = rx.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        if crate::sampling::intercept(&peer, &server.config, server.default_token.as_deref(), line.trim()) {
            continue;
        }
        if let Some(response) = handle_line(&server, line.trim()).await {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    crate::sampling::farewell(&peer).await;
    Ok(())
}

pub async fn handle_line(server: &McpServer, line: &str) -> Option<String> {
    let message: Value = serde_json::from_str(line).ok()?;
    if crate::sampling::is_response(&message) {
        return None;
    }
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(|item| item.as_str()).unwrap_or("");
    if id.is_none() {
        return None;
    }
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": negotiate(&message),
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "symbiote", "version": env!("CARGO_PKG_VERSION")}
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_list()})),
        "resources/list" => Ok(json!({"resources": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        "tools/call" => {
            let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
            call_tool(server, &params).await
        }
        _ => Err(json!({"code": -32601, "message": "method not found"})),
    };
    let body = match result {
        Ok(value) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    };
    Some(body.to_string())
}

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

fn negotiate(message: &Value) -> &'static str {
    let requested = message
        .pointer("/params/protocolVersion")
        .and_then(|item| item.as_str())
        .unwrap_or("");
    SUPPORTED_PROTOCOLS
        .iter()
        .find(|version| **version == requested)
        .copied()
        .unwrap_or(SUPPORTED_PROTOCOLS[0])
}

async fn call_tool(server: &McpServer, params: &Value) -> Result<Value, Value> {
    let name = params.get("name").and_then(|item| item.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let outcome = dispatch(server, name, &args).await;
    match outcome {
        Ok(value) => Ok(json!({
            "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())}],
            "isError": false
        })),
        Err(err) => Ok(json!({
            "content": [{"type": "text", "text": err.to_string()}],
            "isError": true
        })),
    }
}

async fn dispatch(server: &McpServer, name: &str, args: &Value) -> Result<Value, ActionError> {
    if name == "setup_status" {
        return Ok(serde_json::to_value(actions::setup_status(&server.store).await?).unwrap_or(json!({})));
    }
    if name == "create_admin" {
        let created = actions::create_admin(
            &server.store,
            arg_str(args, "email"),
            arg_str(args, "name"),
            arg_str(args, "password"),
        )
        .await?;
        return Ok(serde_json::to_value(created).unwrap_or(json!({})));
    }
    let caller = caller(server, args).await?;
    let value = match name {
        "set_ai_provider" => {
            actions::set_ai(
                &server.store,
                &caller,
                arg_str(args, "provider"),
                arg_str(args, "model"),
                arg_str(args, "base_url"),
                args.get("api_key").and_then(|item| item.as_str()),
            )
            .await?
        }
        "attach_service" => serde_json::to_value(
            actions::attach_service(
                &server.store,
                &caller,
                arg_str(args, "name"),
                arg_str(args, "upstream"),
                args.get("repo").and_then(|item| item.as_str()),
            )
            .await?,
        )
        .unwrap_or(json!({})),
        "list_services" => serde_json::to_value(actions::list_services(&server.store, &caller).await?).unwrap_or(json!([])),
        "list_alerts" => serde_json::to_value(actions::list_alerts(&server.store, &caller).await?).unwrap_or(json!([])),
        "start_scan" => serde_json::to_value(
            actions::start_scan(
                &server.store,
                &server.http,
                &caller,
                args.get("service").and_then(|item| item.as_str()),
                args.get("alert_id").and_then(|item| item.as_str()),
            )
            .await?,
        )
        .unwrap_or(json!({})),
        "list_findings" => serde_json::to_value(actions::list_findings(&server.store, &caller).await?).unwrap_or(json!({})),
        "start_investigation" => {
            let token = args
                .get("token")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string)
                .or_else(|| server.default_token.clone())
                .unwrap_or_default();
            match crate::core_link::investigate(&server.config, &token, arg_str(args, "event_id")).await {
                Some(result) => result?,
                None => serde_json::to_value(
                    actions::start_investigation(&server.store, &server.http, &caller, arg_str(args, "event_id")).await?,
                )
                .unwrap_or(json!({})),
            }
        }
        "grant_capability" => {
            let caps = args.get("capabilities").and_then(|item| {
                serde_json::from_value::<Vec<Capability>>(item.clone()).ok()
            });
            serde_json::to_value(
                actions::grant_capability(
                    &server.store,
                    &caller,
                    arg_str(args, "email"),
                    args.get("preset").and_then(|item| item.as_str()),
                    caps,
                )
                .await?,
            )
            .unwrap_or(json!({}))
        }
        "attach_database" => to_value(
            dbactions::attach_database(
                &server.store,
                &caller,
                arg_str(args, "name"),
                arg_str(args, "connection_string"),
                args.get("terminate_threats").and_then(|v| v.as_bool()).unwrap_or(false),
            )
            .await?,
        ),
        "list_databases" => to_value(dbactions::list_databases(&server.store, &caller).await?),
        "scan_database" => to_value(dbactions::scan_database(&server.store, &caller, arg_str(args, "name")).await?),
        "list_db_findings" => to_value(
            dbactions::list_db_findings(
                &server.store,
                &caller,
                Some(arg_str(args, "name")).filter(|s| !s.is_empty()),
                args.get("include_closed").and_then(|v| v.as_bool()).unwrap_or(false),
            )
            .await?,
        ),
        "apply_db_fix" => to_value(dbactions::apply_db_fix(&server.store, &caller, arg_str(args, "finding_id")).await?),
        "rollback_db_fix" => to_value(dbactions::rollback_db_fix(&server.store, &caller, arg_str(args, "finding_id")).await?),
        "dismiss_db_finding" => to_value(dbactions::dismiss_db_finding(&server.store, &caller, arg_str(args, "finding_id")).await?),
        "set_db_protection" => to_value(
            dbactions::set_db_protection(
                &server.store,
                &caller,
                arg_str(args, "name"),
                args.get("terminate_threats").and_then(|v| v.as_bool()).unwrap_or(false),
            )
            .await?,
        ),
        "list_db_threats" => to_value(
            dbactions::list_db_threats(&server.store, &caller, Some(arg_str(args, "name")).filter(|s| !s.is_empty())).await?,
        ),
        "hunt_requests" => {
            let text = |key: &str| Some(arg_str(args, key).to_string()).filter(|s| !s.is_empty());
            let filter = symbiote_store::HuntFilter {
                flagged: args.get("flagged").and_then(Value::as_bool).unwrap_or(true),
                rule: text("rule"),
                ip: text("ip"),
                method: text("method"),
                text: text("text"),
                service: text("service"),
                before: text("before"),
                limit: args.get("limit").and_then(Value::as_i64).unwrap_or(50).clamp(1, 200),
            };
            to_value(crate::hunt::hunt_requests(&server.store, &caller, &filter).await?)
        }
        "inspect_request" => to_value(crate::hunt::inspect_request(&server.store, &caller, arg_str(args, "id")).await?),
        "block_ip" => to_value(
            crate::hunt::set_ip_denied(
                &server.store,
                &caller,
                arg_str(args, "ip"),
                args.get("blocked").and_then(Value::as_bool).unwrap_or(true),
            )
            .await?,
        ),
        "honeypot_settings" => to_value(crate::defense::honeypot_settings(&server.store, &caller).await?),
        "list_arcade_sessions" => to_value(
            crate::defense::list_arcade_sessions(&server.store, &caller, None, args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize).await?,
        ),
        "set_honeypot" => {
            let change: crate::defense::HoneypotChange = serde_json::from_value(args.clone()).map_err(|err| ActionError::BadRequest(err.to_string()))?;
            to_value(crate::defense::change_honeypot(&server.store, &caller, change).await?)
        }
        "host_status" => crate::host::host_status(&server.store, &caller).await?,
        "list_host_detections" => crate::host::list_host_detections(
            &server.store,
            &caller,
            args.get("include_resolved").and_then(|v| v.as_bool()).unwrap_or(false),
            args.get("limit").and_then(|v| v.as_i64()).unwrap_or(100),
        )
        .await?,
        "list_scan_findings" => to_value(
            crate::defense::scan_findings(
                &server.store,
                &caller,
                Some(arg_str(args, "source")).filter(|s| !s.is_empty()),
                args.get("include_resolved").and_then(Value::as_bool).unwrap_or(false),
                args.get("limit").and_then(Value::as_i64).unwrap_or(100),
            )
            .await?,
        ),
        "lookup_ip" => {
            symbiote_store::require(&caller, Capability::ReadMonitor)?;
            let info = server
                .intel
                .lookup_str(arg_str(args, "ip"))
                .ok_or_else(|| ActionError::BadRequest("ip must be an IPv4 or IPv6 address".into()))?;
            serde_json::to_value(info).unwrap_or(json!({}))
        }
        "ip_intel_status" => {
            symbiote_store::require(&caller, Capability::ReadMonitor)?;
            serde_json::to_value(server.intel.status()).unwrap_or(json!({}))
        }
        "get_ip_policy" => {
            symbiote_store::require(&caller, Capability::ReadMonitor)?;
            let service = Some(arg_str(args, "service")).filter(|s| !s.is_empty()).unwrap_or("*");
            serde_json::to_value(server.store.ip_policy(service).await?).unwrap_or(json!({}))
        }
        "set_ip_policy" => {
            symbiote_store::require(&caller, Capability::AttachService)?;
            let current = server.store.ip_policy(Some(arg_str(args, "service")).filter(|s| !s.is_empty()).unwrap_or("*")).await?;
            let flag = |key: &str, fallback: bool| args.get(key).and_then(|v| v.as_bool()).unwrap_or(fallback);
            let allow = match args.get("allow").and_then(|v| v.as_array()) {
                Some(items) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                None => current.allow.clone(),
            };
            if allow.iter().any(|c: &String| symbiote_intel::ranges::parse_cidr(c).is_none()) {
                return Err(ActionError::BadRequest("allow entries must be IPs or CIDRs".into()));
            }
            let policy = IpPolicy {
                service: Some(arg_str(args, "service")).filter(|s| !s.is_empty()).unwrap_or("*").to_string(),
                block_datacenter: flag("block_datacenter", current.block_datacenter),
                block_tor: flag("block_tor", current.block_tor),
                block_listed: flag("block_listed", current.block_listed),
                allow,
                deny: current.deny.clone(),
                updated_at: None,
            };
            serde_json::to_value(server.store.set_ip_policy(&policy).await?).unwrap_or(json!({}))
        }
        "generate_report" => {
            let token = args
                .get("token")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string)
                .or_else(|| server.default_token.clone())
                .unwrap_or_default();
            crate::reports::generate_report(&server.config, &token, args).await?
        }
        "list_reports" => crate::reports::list_reports(&server.store, &caller, &server.config, args).await?,
        "list_destinations" => crate::notify::list_destinations(&server.store, &caller).await?,
        "test_destination" => {
            let token = args
                .get("token")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string)
                .or_else(|| server.default_token.clone())
                .unwrap_or_default();
            crate::notify::test_destination(&server.store, &caller, &server.config, &token, args).await?
        }
        "list_sigma_rules" => crate::detections::list_sigma_rules(&server.store, &caller, arg_str(args, "query"), args.get("enabled_only").and_then(Value::as_bool).unwrap_or(false)).await?,
        "test_sigma_rule" => crate::detections::test_sigma_rule(&server.store, &caller, arg_str(args, "yaml"), arg_str(args, "id"), args.get("hours").and_then(Value::as_i64).unwrap_or(24)).await?,
        "lookup_ioc" => crate::detections::lookup_ioc(&server.store, &caller, arg_str(args, "value")).await?,
        "add_ioc" => crate::detections::add_ioc(
            &server.store,
            &caller,
            &crate::detections::ManualIoc {
                value: arg_str(args, "value"),
                kind: arg_str(args, "kind"),
                confidence: args.get("confidence").and_then(Value::as_i64).unwrap_or(80),
                tags: arg_str(args, "tags"),
                description: Some(arg_str(args, "description")).filter(|s| !s.is_empty()),
                expires_days: args.get("expires_days").and_then(Value::as_i64),
            },
        )
        .await?,
        "list_playbooks" => crate::playbooks::list_playbooks(&server.store, &caller).await?,
        "list_playbook_runs" => crate::playbooks::list_playbook_runs(&server.store, &caller, args).await?,
        "run_playbook" => {
            let token = args
                .get("token")
                .and_then(|item| item.as_str())
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_string)
                .or_else(|| server.default_token.clone())
                .unwrap_or_default();
            crate::playbooks::run_playbook(&server.config, &caller, &token, args).await?
        }
        _ => return Err(ActionError::NotFound(format!("unknown tool {name}"))),
    };
    Ok(value)
}

async fn caller(server: &McpServer, args: &Value) -> Result<User, ActionError> {
    let token = args
        .get("token")
        .and_then(|item| item.as_str())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .or_else(|| server.default_token.clone())
        .ok_or(ActionError::Unauthorized)?;
    let user = server
        .store
        .user_for_token(&token)
        .await
        .map_err(|_| ActionError::Unauthorized)?;
    symbiote_store::require(&user, Capability::UseMcp)?;
    Ok(user)
}

fn to_value<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap_or(json!({}))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> &'a str {
    args.get(key).and_then(|item| item.as_str()).unwrap_or("")
}

fn tool_list() -> Value {
    json!([
        tool("setup_status", "Whether the first-run admin still needs to be created.", "{}"),
        tool("create_admin", "Create the first administrator. Works only while no users exist.", r#"{"type":"object","properties":{"email":{"type":"string"},"name":{"type":"string"},"password":{"type":"string"}},"required":["email","name","password"]}"#),
        tool("set_ai_provider", "Store the AI provider, model, and API key.", r#"{"type":"object","properties":{"token":{"type":"string"},"provider":{"type":"string"},"model":{"type":"string"},"base_url":{"type":"string"},"api_key":{"type":"string"}},"required":["provider"]}"#),
        tool("attach_service", "Attach an HTTP backend and optional git repo.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"},"upstream":{"type":"string"},"repo":{"type":"string"}},"required":["name","upstream"]}"#),
        tool("list_services", "List attached services and their health.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("list_alerts", "List open and recent alerts.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("start_scan", "Scan a configured repo for new routes and known CVEs.", r#"{"type":"object","properties":{"token":{"type":"string"},"service":{"type":"string"},"alert_id":{"type":"string"}}}"#),
        tool("list_findings", "List CVE findings and patch proposals.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("start_investigation", "Ask the configured model about one marked event.", r#"{"type":"object","properties":{"token":{"type":"string"},"event_id":{"type":"string"}},"required":["event_id"]}"#),
        tool("grant_capability", "Replace a user's capability set. Admin only.", r#"{"type":"object","properties":{"token":{"type":"string"},"email":{"type":"string"},"preset":{"type":"string"},"capabilities":{"type":"array","items":{"type":"string"}}},"required":["email"]}"#),
        tool("attach_database", "Connect a PostgreSQL or MySQL/MariaDB database, audit it, and keep monitoring it. The connection string is stored encrypted. Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"},"connection_string":{"type":"string","description":"postgres://user:pass@host:5432/db or mysql://user:pass@host:3306/db"},"terminate_threats":{"type":"boolean","description":"Kill sessions caught running attack queries"}},"required":["name","connection_string"]}"#),
        tool("list_databases", "List monitored databases with their open findings by severity.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("scan_database", "Re-audit a database now: security settings, version, privileges, and index health. Needs scan.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"}},"required":["name"]}"#),
        tool("list_db_findings", "List database findings with the SQL that fixes each one and how to roll it back.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"},"include_closed":{"type":"boolean"}}}"#),
        tool("apply_db_fix", "Run a finding's fix SQL against the database, then re-audit to verify it. Needs approve_patch.", r#"{"type":"object","properties":{"token":{"type":"string"},"finding_id":{"type":"string"}},"required":["finding_id"]}"#),
        tool("rollback_db_fix", "Undo an applied database fix with its rollback SQL. Needs approve_patch.", r#"{"type":"object","properties":{"token":{"type":"string"},"finding_id":{"type":"string"}},"required":["finding_id"]}"#),
        tool("dismiss_db_finding", "Accept the risk of a database finding and hide it. Needs approve_patch.", r#"{"type":"object","properties":{"token":{"type":"string"},"finding_id":{"type":"string"}},"required":["finding_id"]}"#),
        tool("set_db_protection", "Turn automatic termination of sessions running attack queries on or off. Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"},"terminate_threats":{"type":"boolean"}},"required":["name","terminate_threats"]}"#),
        tool("list_db_threats", "List attack queries detected in monitored databases and what was done about them.", r#"{"type":"object","properties":{"token":{"type":"string"},"name":{"type":"string"}}}"#),
        tool("hunt_requests", "Search requests that went through the Symbiote proxy. Filter by detection rule (sql_injection, xss_attempt, command_injection, log4shell, scanner, ...), source IP, method, or text found anywhere in the request (path, headers, cookies, body fields). flagged defaults to true.", r#"{"type":"object","properties":{"token":{"type":"string"},"flagged":{"type":"boolean"},"rule":{"type":"string"},"ip":{"type":"string"},"method":{"type":"string"},"text":{"type":"string"},"service":{"type":"string"},"before":{"type":"string","description":"RFC 3339 time, for paging"},"limit":{"type":"integer"}}}"#),
        tool("inspect_request", "Break one proxied request into its parts (path, query parameters, headers, cookies, body fields, uploaded files) and show which rule matched where and the exact matched text. Secrets are redacted.", r#"{"type":"object","properties":{"token":{"type":"string"},"id":{"type":"string"}},"required":["id"]}"#),
        tool("block_ip", "Deny an IP address or CIDR at the proxy for every service, or lift the block with blocked=false. Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"ip":{"type":"string"},"blocked":{"type":"boolean"}},"required":["ip"]}"#),
        tool("honeypot_settings", "Show the honeypot traps (decoy .env, .git/config, WordPress and phpMyAdmin logins, SQL dumps, cloud key endpoints) and whether attackers who touch them are denied automatically.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("set_honeypot", "Turn honeypots on or off, toggle automatic denial of attackers, replace the trap list (path ending in * matches a prefix; kind is one of env_file, git_config, wordpress_login, admin_login, php_my_admin, sql_dump, spring_actuator, cloud_keys, arcade, generic), rotate the bait credential, or configure the arcade trap (a fake 'win to unlock admin' game that never ends and never grants anything; players are reported as an incident). Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"enabled":{"type":"boolean"},"auto_deny":{"type":"boolean"},"rotate_token":{"type":"boolean"},"traps":{"type":"array","items":{"type":"object","properties":{"path":{"type":"string"},"kind":{"type":"string"},"enabled":{"type":"boolean"}},"required":["path","kind"]}},"arcade":{"type":"object","properties":{"enabled":{"type":"boolean"},"games":{"type":"array","items":{"type":"string","enum":["hexworm","volley","stackfall"]}},"deny_after_minutes":{"type":"integer","description":"Deny a player after this many minutes in the trap; 0 never denies"}}}}}"#),
        tool("list_arcade_sessions", "List who fell for the arcade trap: address, user agent, human or AI agent verdict with reasons, games played, moves, time wasted, last score, and the incident (alert) raised for them.", r#"{"type":"object","properties":{"token":{"type":"string"},"limit":{"type":"integer"}}}"#),
        tool("host_status", "Live health of the machine Symbiote runs on: CPU, memory, disks, listening ports, top processes, and open host threat detections (SSH brute force, new ports, suspicious processes, file tampering). Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("list_host_detections", "List infrastructure detections from this host and connected VPS nodes: SSH brute force, logins after failures, new listening ports, miners and temp-dir binaries, changes to passwd/sudoers/authorized_keys/cron/systemd, full disks and memory pressure.", r#"{"type":"object","properties":{"token":{"type":"string"},"include_resolved":{"type":"boolean"},"limit":{"type":"integer"}}}"#),
        tool("list_scan_findings", "List secrets found by Gitleaks in watched repositories and weaknesses found by the Nuclei self-scan of attached backends.", r#"{"type":"object","properties":{"token":{"type":"string"},"source":{"type":"string","enum":["gitleaks","nuclei"]},"include_resolved":{"type":"boolean"},"limit":{"type":"integer"}}}"#),
        tool("lookup_ip", "Geolocate an IP and classify it: datacenter/cloud provider, Tor exit, Spamhaus DROP, residential or private.", r#"{"type":"object","properties":{"token":{"type":"string"},"ip":{"type":"string"}},"required":["ip"]}"#),
        tool("ip_intel_status", "Show which IP intelligence databases and lists are loaded and how fresh they are.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("get_ip_policy", "Read the origin policy (block datacenter / Tor / Spamhaus) for a service, or '*' for the default.", r#"{"type":"object","properties":{"token":{"type":"string"},"service":{"type":"string"}}}"#),
        tool("list_destinations", "List alert and SIEM destinations (Slack, Teams, PagerDuty, email, Splunk, Elastic, syslog, Sentinel ...) with their streams, filters, last delivery and dead-letter count. Needs manage_users.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("test_destination", "Send a test alert to a destination through the running daemon and report whether it was delivered. PagerDuty and Opsgenie tests trigger and then resolve. Needs manage_users.", r#"{"type":"object","properties":{"token":{"type":"string"},"id":{"type":"string","description":"Destination id or name from list_destinations"},"severity":{"type":"string","enum":["info","low","medium","high","critical"]}},"required":["id"]}"#),
        tool("set_ip_policy", "Change the origin policy for a service ('*' = default). Omitted fields keep their value. Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"service":{"type":"string"},"block_datacenter":{"type":"boolean"},"block_tor":{"type":"boolean"},"block_listed":{"type":"boolean"},"allow":{"type":"array","items":{"type":"string"}}}}"#),
        tool("generate_report", "Build a report now from live data and return its headline, key figures and download links (HTML, PDF, CSV). kind: executive (posture, threat trend, top attacks, blocked vs allowed, incidents, MTTD/MTTR, deception catches, AI usage), soc_ops (alerts by rule and severity, analyst activity, SLA breaches), mitre (ATT&CK techniques observed vs detections available), compliance (audit trail export and user access review). Optionally deliver it to notification destinations. Needs a write capability and the daemon running.", r#"{"type":"object","properties":{"token":{"type":"string"},"kind":{"type":"string","enum":["executive","soc_ops","mitre","compliance"]},"days":{"type":"integer","description":"Period length ending now, 1-366 (default 7)"},"from":{"type":"string","description":"Start date YYYY-MM-DD or RFC 3339"},"to":{"type":"string","description":"End date YYYY-MM-DD or RFC 3339"},"timezone":{"type":"string","description":"IANA timezone for times in the report"},"formats":{"type":"array","items":{"type":"string","enum":["html","pdf","csv"]}},"destinations":{"type":"array","items":{"type":"string"},"description":"Notification destination ids to send the report to"}},"required":["kind"]}"#),
        tool("list_sigma_rules", "List Sigma detection rules (built-in, SigmaHQ imports and custom) with level, logsource, action (alert, block or log), enabled state and hit counts. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"},"query":{"type":"string","description":"Filter by title, id or tag such as attack.t1190"},"enabled_only":{"type":"boolean"}}}"#),
        tool("test_sigma_rule", "Validate a Sigma rule (YAML) or a stored rule by id and replay it against recent proxied requests and Symbiote alerts: reports how many events it would have matched, with samples. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"},"yaml":{"type":"string"},"id":{"type":"string"},"hours":{"type":"integer","description":"Look-back window in hours (default 24)"}}}"#),
        tool("lookup_ioc", "Check an IP, CIDR, domain, URL, file hash or email against the threat intel indicator store (abuse.ch, OTX, MISP, TAXII, custom lists and manual entries). Returns each match with feed, source, confidence and expiry. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"},"value":{"type":"string"}},"required":["value"]}"#),
        tool("add_ioc", "Add a manual indicator of compromise. The proxy acts on it (manual feed action, block by default) within seconds. kind is auto-detected when omitted. Needs attach_service.", r#"{"type":"object","properties":{"token":{"type":"string"},"value":{"type":"string"},"kind":{"type":"string","enum":["ip","cidr","domain","url","sha256","sha1","md5","ja3","email"]},"confidence":{"type":"integer"},"tags":{"type":"string"},"description":{"type":"string"},"expires_days":{"type":"integer"}},"required":["value"]}"#),
        tool("list_reports", "List generated reports (newest first) with headline, key figures and download links, plus the report schedules. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"},"kind":{"type":"string","enum":["executive","soc_ops","mitre","compliance"]},"limit":{"type":"integer"}}}"#),
        tool("list_playbooks", "List response playbooks (no-code SOAR): name, trigger, number of steps, on/off, version, last run, plus how many runs wait for human approval. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"}}}"#),
        tool("list_playbook_runs", "List recent playbook runs with status (succeeded, failed, waiting_approval, waiting, rejected, cancelled) and a one-line summary per step. Filter by playbook, status, or the alert/incident it ran on. Needs read_monitor.", r#"{"type":"object","properties":{"token":{"type":"string"},"playbook_id":{"type":"string"},"status":{"type":"string"},"alert_id":{"type":"string"},"incident_id":{"type":"string"},"include_steps":{"type":"boolean","description":"Include each step's output"},"limit":{"type":"integer"}}}"#),
        tool("run_playbook", "Run a playbook now through the running daemon, on an alert or incident. With dry_run=true it only reports what each step would do (nothing is blocked, sent or changed). Real runs need a write capability.", r#"{"type":"object","properties":{"token":{"type":"string"},"id":{"type":"string","description":"Playbook id from list_playbooks"},"alert_id":{"type":"string"},"incident_id":{"type":"string"},"dry_run":{"type":"boolean"}},"required":["id"]}"#)
    ])
}

fn tool(name: &str, description: &str, schema: &str) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": object_schema(schema)
    })
}

fn object_schema(schema: &str) -> Value {
    let mut value = serde_json::from_str::<Value>(schema).unwrap_or_else(|_| json!({}));
    if !value.is_object() {
        value = json!({});
    }
    value["type"] = json!("object");
    if value.get("properties").is_none() {
        value["properties"] = json!({});
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use symbiote_core::Config;

    async fn server(dir: &std::path::Path) -> McpServer {
        McpServer {
            store: Store::open(dir).await.unwrap(),
            http: reqwest::Client::new(),
            config: Config::default(),
            default_token: None,
            intel: Intel::open(dir),
        }
    }

    #[test]
    fn every_tool_has_an_object_input_schema() {
        for tool in tool_list().as_array().unwrap() {
            let schema = &tool["inputSchema"];
            assert_eq!(schema["type"], "object", "{}", tool["name"]);
            assert!(schema["properties"].is_object(), "{}", tool["name"]);
        }
    }

    #[test]
    fn negotiates_the_protocol_version() {
        let ask = |v: &str| negotiate(&json!({"params": {"protocolVersion": v}}));
        assert_eq!(ask("2024-11-05"), "2024-11-05");
        assert_eq!(ask("2025-06-18"), "2025-06-18");
        assert_eq!(ask("1999-01-01"), "2025-06-18");
    }

    #[tokio::test]
    async fn lists_tools_and_refuses_a_scan_without_a_token() {
        let dir = std::env::temp_dir().join(format!("symbiote-mcp-{}", uuid_nonce()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let server = server(&dir).await;
        let listed = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await
        .unwrap();
        assert!(listed.contains("start_scan"));
        assert!(listed.contains("grant_capability"));

        let created = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_admin","arguments":{"email":"admin@example.com","name":"Admin","password":"correct-horse"}}}"#,
        )
        .await
        .unwrap();
        assert!(created.contains("mcp_token"));
        assert!(!created.contains("\"isError\":true") && !created.contains("\"isError\": true"));

        let denied = handle_line(
            &server,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"start_scan","arguments":{}}}"#,
        )
        .await
        .unwrap();
        assert!(denied.contains("\"isError\":true") || denied.contains("\"isError\": true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn client_responses_are_not_answered_as_unknown_methods() {
        let dir = std::env::temp_dir().join(format!("symbiote-mcp-resp-{}", uuid_nonce()));
        std::fs::create_dir_all(&dir).unwrap();
        let server = server(&dir).await;
        assert!(handle_line(&server, r#"{"jsonrpc":"2.0","id":"symbiote-1","result":{"content":{"type":"text","text":"hi"}}}"#).await.is_none());
        assert!(handle_line(&server, r#"{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"no"}}"#).await.is_none());
        let unknown = handle_line(&server, r#"{"jsonrpc":"2.0","id":5,"method":"nope"}"#).await.unwrap();
        assert!(unknown.contains("-32601"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn uuid_nonce() -> String {
        format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())
    }
}
