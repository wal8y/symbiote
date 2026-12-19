use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use serde_json::Value;
use symbiote_store::{Store, User};

use super::ai_choice::{self, AiAnswer, Kind};
use super::config_file::{self, DaemonConfig};
use super::discover::{self, Discovery, Service};
use super::paths::Layout;
use super::procs;
use super::service;
use super::state::{self, Admin, AiSummary, Backend, Bind, Change, InstallState, Ports, ServiceState, TakeoverState};
use super::takeover::{self, Ctx, DockerInput, Firewall, Plan, PlanInput, RunResult, Step};
use super::tui::{Choice, Ui, UiOptions};
use super::Args;

const STEPS: &[(&str, &str)] = &[("scan", "scan"), ("protect", "protect"), ("intelligence", "intelligence"), ("admin", "administrator"), ("inject", "inject"), ("access", "access")];

fn valid_name(v: &str) -> Option<String> {
    (!symbiote_core::valid_service_name(v)).then(|| "Use 1-64 letters, digits, dots, dashes or underscores, starting with a letter or digit".into())
}

fn valid_email(v: &str) -> Option<String> {
    let v = v.trim();
    let ok = v.len() <= 254 && !v.contains(char::is_whitespace) && v.split_once('@').is_some_and(|(user, host)| !user.is_empty() && host.contains('.') && !host.starts_with('.') && !host.ends_with('.'));
    (!ok).then(|| "Enter a valid email".into())
}

fn valid_url(v: &str) -> Option<String> {
    match reqwest::Url::parse(v.trim()) {
        Ok(u) if (u.scheme() == "http" || u.scheme() == "https") && u.host_str().is_some() && symbiote_core::valid_upstream(v.trim()) => None,
        _ => Some("Enter an http:// or https:// URL".into()),
    }
}

fn valid_port(v: &str) -> Option<String> {
    takeover::parse_port(v, "port").err().map(|e| e.to_string())
}

fn none(_: &str) -> Option<String> {
    None
}

pub fn slug(text: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in text.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
            out.push(c);
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '.' || c == '_').to_string();
    if out.is_empty() || !symbiote_core::valid_service_name(&out) {
        fallback.into()
    } else {
        out
    }
}

pub fn generate_password() -> String {
    let bytes = hex::decode(symbiote_core::random_hex(18)).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn lan_address() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

pub fn links(state: &InstallState, key: &str) -> Vec<String> {
    let port = state.ports.map(|p| p.console).unwrap_or(3001);
    let mut hosts: Vec<String> = Vec::new();
    if let Some(h) = &state.public_host {
        hosts.push(h.clone());
    }
    let console = state.bind.console.as_str();
    if console == "0.0.0.0" || console == "::" || console == "127.0.0.1" || console == "localhost" {
        hosts.push("localhost".into());
    } else {
        hosts.push(console.to_string());
    }
    if console == "0.0.0.0" || console == "::" {
        if let Some(lan) = lan_address() {
            hosts.push(lan);
        }
    }
    let mut seen = Vec::new();
    for h in hosts {
        if !seen.contains(&h) {
            seen.push(h);
        }
    }
    seen.into_iter()
        .map(|h| {
            let h = if h.contains(':') && !h.starts_with('[') { format!("[{h}]") } else { h };
            format!("http://{h}:{port}{}?key={key}", crate::accesskey::ROUTE)
        })
        .collect()
}

pub fn mcp_snippets(binary: &Path, config_file: &Path, token: &str) -> Vec<(&'static str, String)> {
    let bin = binary.to_string_lossy().into_owned();
    let cfg = config_file.to_string_lossy().into_owned();
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": { "symbiote": { "command": bin, "args": ["mcp"], "env": { "SYMBIOTE_CONFIG": cfg, "SYMBIOTE_MCP_TOKEN": token } } }
    }))
    .unwrap_or_default();
    let q = takeover::quote_arg;
    vec![
        ("claude-code", format!("claude mcp add symbiote -e SYMBIOTE_CONFIG={} -e SYMBIOTE_MCP_TOKEN={token} -- {} mcp", q(&cfg), q(&bin))),
        ("codex", format!("codex mcp add symbiote --env SYMBIOTE_CONFIG={} --env SYMBIOTE_MCP_TOKEN={token} -- {} mcp", q(&cfg), q(&bin))),
        ("gemini-cli", format!("gemini mcp add -e SYMBIOTE_CONFIG={} -e SYMBIOTE_MCP_TOKEN={token} symbiote {} mcp", q(&cfg), q(&bin))),
        ("json", format!("claude_desktop_config.json, .cursor/mcp.json and similar:\n{json}")),
    ]
}

fn load_answers(file: Option<&str>) -> anyhow::Result<BTreeMap<String, String>> {
    let Some(file) = file else { return Ok(BTreeMap::new()) };
    let text = std::fs::read_to_string(file).map_err(|err| anyhow::anyhow!("could not read {file}: {err}"))?;
    let data: Value = serde_json::from_str(&text).map_err(|err| anyhow::anyhow!("{file} is not JSON: {err}"))?;
    let Value::Object(map) = data else { anyhow::bail!("The answers file must hold a JSON object") };
    Ok(map
        .into_iter()
        .filter_map(|(k, v)| {
            let s = match v {
                Value::String(s) => s,
                Value::Bool(b) => if b { "yes".into() } else { "no".into() },
                Value::Number(n) => n.to_string(),
                _ => return None,
            };
            Some((k, s))
        })
        .collect())
}

pub fn answers_from(args: &Args) -> anyhow::Result<BTreeMap<String, String>> {
    let mut answers = load_answers(args.value("answers"))?;
    for key in ["purpose", "service-name", "provider", "model", "base-url", "api-key", "email", "name", "console-port", "proxy-port", "console-host", "agent-binary"] {
        if let Some(v) = args.value(key) {
            answers.insert(key.into(), v.into());
        }
    }
    if let Some(url) = args.value("upstream") {
        answers.insert("backend".into(), "url".into());
        answers.insert("upstream".into(), url.into());
    }
    if args.flag("no-backend") {
        answers.insert("backend".into(), "none".into());
    }
    if let Some(p) = args.value("password").map(str::to_string).or_else(|| std::env::var("SYMBIOTE_ADMIN_PASSWORD").ok().filter(|v| !v.is_empty())) {
        answers.insert("password-mode".into(), "type".into());
        answers.insert("password".into(), p);
    }
    if !answers.contains_key("api-key") {
        if let Ok(key) = std::env::var("SYMBIOTE_AI_API_KEY") {
            if !key.is_empty() {
                answers.insert("api-key".into(), key);
            }
        }
    }
    for (flag, key, value) in [("takeover", "takeover", "yes"), ("no-takeover", "takeover", "no"), ("service", "service", "yes"), ("no-service", "service", "no")] {
        if args.flag(flag) {
            answers.insert(key.into(), value.into());
        }
    }
    Ok(answers)
}

struct BackendPick {
    name: String,
    url: String,
    port: u16,
    local: bool,
    service: Option<Service>,
}

struct AdminAnswer {
    email: String,
    name: String,
    password: Option<String>,
    generated: bool,
    existing: bool,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let answers = answers_from(&args)?;
    let mut ui = Ui::new(UiOptions { plain: args.flag("plain"), yes: args.flag("yes"), answers });
    ui.set_steps(STEPS);
    ui.open();
    let mut final_lines = Vec::new();
    let result = flow(&mut ui, &layout, &args, &mut final_lines).await;
    if result.is_ok() && ui.full {
        ui.blank();
        ui.wait_enter("Press Enter to close this screen. Everything shown here is printed again below.");
    }
    ui.close();
    drop(ui);
    for line in &final_lines {
        println!("{line}");
    }
    result
}

async fn flow(ui: &mut Ui, layout: &Layout, args: &Args, out: &mut Vec<String>) -> anyhow::Result<()> {
    let dry_run = args.flag("dry-run");
    let mut st = state::load(&layout.state_file)?.unwrap_or_default();
    st.data_dir = Some(layout.data_dir.to_string_lossy().into_owned());
    st.public_host = args.value("public-host").or(args.value("host")).map(str::to_string).or(st.public_host.take());

    ui.screen("scan");
    ui.typewrite("a symbiote is looking for a host.", "hover", 18).await;
    ui.blank();
    ui.line(&format!("host      {} {} ({})", std::env::consts::OS, std::env::consts::ARCH, takeover::current_platform()));
    ui.line(&format!("config    {}", layout.config_dir.display()));
    ui.line(&format!("data      {}", layout.data_dir.display()));
    ui.blank();
    ui.note("Setup finds the service you want to protect, connects an AI provider or MCP client, creates");
    ui.note("your administrator and injects Symbiote in front of the backend. Nothing on this machine");
    ui.note("changes without your yes, and `symbiote uninject` undoes everything it applies.");
    ui.blank();

    let own: Vec<u16> = st.ports.map(|p| vec![p.console, p.proxy]).unwrap_or_default();
    let only: Option<Vec<u16>> = match args.value("ports") {
        Some(list) => Some(list.split(',').map(|p| takeover::parse_port(p, "--ports")).collect::<anyhow::Result<Vec<u16>>>()?),
        None => None,
    };
    let scan = if args.flag("no-scan") {
        ui.note("--no-scan: skipping service discovery.");
        Discovery { source: "skipped".into(), containers: Vec::new(), services: Vec::new(), guess: discover::Guess::default() }
    } else {
        ui.task("scanning listening services and containers", async { Ok(discover::discover(&own, only.as_deref()).await) }).await?
    };
    let project_dir = args.value("project").map(PathBuf::from).or_else(|| std::env::current_dir().ok()).unwrap_or_else(|| PathBuf::from("."));
    let project = discover::scan_project(&project_dir);
    show_scan(ui, &scan, &project);
    let purpose = ui.text("purpose", "What are you protecting? (for example \"billing API\")", Some(st.purpose.as_deref().unwrap_or("my web application")), &|v: &str| (v.chars().count() > 200).then(|| "Keep it under 200 characters".to_string()))?;
    st.purpose = Some(purpose.clone());

    ui.screen("protect");
    ui.title("Mark the host");
    let backend = pick_backend(ui, &scan, &purpose, &st)?;
    let databases = pick_databases(ui, &scan, backend.as_ref())?;
    ui.blank();
    let avoid: Vec<u16> = scan.services.iter().map(|s| s.port).collect();
    let console_default = match st.ports {
        Some(p) => p.console,
        None => procs::pick_port(3001, &avoid)?,
    };
    let mut avoid2 = avoid.clone();
    avoid2.push(console_default);
    let proxy_default = match st.ports {
        Some(p) => p.proxy,
        None => procs::pick_port(8081, &avoid2)?,
    };
    let console_port = takeover::parse_port(&ui.text("console-port", "Console port", Some(&console_default.to_string()), &valid_port)?, "console port")?;
    let proxy_port = takeover::parse_port(&ui.text("proxy-port", "Proxy port", Some(&proxy_default.to_string()), &valid_port)?, "proxy port")?;
    if console_port == proxy_port {
        anyhow::bail!("the console and proxy ports must differ");
    }
    let console_host = ui.choose(
        "console-host",
        "Who can reach the console?",
        &[
            Choice::new("127.0.0.1", "This machine only", "use an SSH tunnel or reverse proxy from elsewhere"),
            Choice::new("0.0.0.0", "This machine and the network", "sign-in and the one-time key still required"),
        ],
        &st.bind.console.clone(),
    )?;
    st.ports = Some(Ports { console: console_port, proxy: proxy_port });
    st.bind = Bind { console: console_host, proxy: "0.0.0.0".into() };
    st.backend = backend.as_ref().map(|b| Backend {
        name: b.name.clone(),
        url: b.url.clone(),
        port: b.port,
        local: b.local,
        public: b.service.as_ref().is_some_and(|s| s.public),
        container: b.service.as_ref().and_then(|s| s.container.clone()),
    });

    ui.screen("intelligence");
    ui.title("Intelligence");
    ui.note("An AI provider powers investigations and the console assistant. API keys are stored encrypted");
    ui.note("in the Symbiote database. An agent CLI or MCP client can drive Symbiote instead.");
    ui.blank();
    let ai = pick_ai(ui)?;

    ui.screen("admin");
    ui.title("Administrator");
    ui.note("This account signs in to the dashboard and owns Symbiote.");
    ui.blank();
    let admin = pick_admin(ui, layout, &st).await?;
    st.admin = Some(Admin { email: admin.email.clone(), name: admin.name.clone() });

    let binary = procs::self_exe()?;
    st.binary = Some(binary.to_string_lossy().into_owned());
    let plan = plan_for(&st);

    ui.screen("inject");
    if dry_run {
        ui.warn("Dry run: nothing is written, started or changed.");
        ui.blank();
        ui.title(&format!("Would write {}", layout.config_file.display()));
        let preview = config_file::render(std::fs::read_to_string(&layout.config_file).ok().as_deref(), &daemon_config(&st, layout))?;
        let redacted: Vec<String> = preview.lines().map(|l| if l.starts_with("ingest_key") { "ingest_key = \"<secret>\"".to_string() } else { l.to_string() }).collect();
        ui.code(&redacted.join("\n"));
        if let Some(plan) = &plan {
            show_plan(ui, plan);
        } else {
            ui.note("No port takeover applies (no local backend, or no supported firewall).");
        }
        return Ok(());
    }

    ui.typewrite("injecting symbiote...", "crest", 45).await;
    ui.blank();
    let daemon = daemon_config(&st, layout);
    ui.task("writing the configuration", async { config_file::write(&layout.config_file, &daemon) }).await?;
    state::save(&layout.state_file, &mut st)?;

    let app = ui.task("opening the Symbiote database", open_state(&layout.config_file)).await?;
    let store = app.store.clone();
    let (user, token) = ui.task("sealing the administrator into the store", seal_admin(&store, &admin)).await?;
    if let Some(b) = &backend {
        let upstream = plan.as_ref().map(|p| p.upstream.clone()).unwrap_or_else(|| b.url.clone());
        ui.task(&format!("attaching {} ({upstream})", b.name), async {
            symbiote_mcp::attach_service(&store, &user, &b.name, &upstream, None).await.map(|_| ()).map_err(|e| anyhow::anyhow!("{e}"))
        })
        .await?;
    }
    if ai.provider != "skip" {
        let label = format!("wiring {} into Symbiote", ai_choice::find(&ai.provider).map(|p| p.label).unwrap_or("the AI provider"));
        match ui.task(&label, apply_ai(&app, &user, &ai)).await {
            Ok(summary) => {
                ui.note(&summary);
                st.ai = Some(AiSummary { provider: ai.provider.clone(), model: ai.model.clone() });
            }
            Err(_) => ui.warn("The AI provider was not saved; add it later under Settings → AI."),
        }
    }
    for (port, name, dsn) in &databases {
        let label = format!("registering database {name} (port {port}) and running its first audit");
        let attach = async { symbiote_mcp::attach_database(&store, &user, name, dsn, false).await.map(|_| ()).map_err(|e| anyhow::anyhow!("{e}")) };
        if ui.task(&label, attach).await.is_err() {
            ui.warn(&format!("{name} was not attached; add it later under Databases."));
        }
    }
    drop(store);
    drop(app);
    state::save(&layout.state_file, &mut st)?;

    let console_base = format!("http://127.0.0.1:{console_port}");
    let started = if args.flag("no-start") {
        ui.note("--no-start: Symbiote was configured but not started. Run `symbiote start`.");
        false
    } else {
        if procs::read_pid(layout).is_some() {
            ui.task("stopping the running Symbiote", async {
                procs::stop_detached(layout, Duration::from_secs(15)).await;
                Ok(())
            })
            .await?;
        }
        let start = ui
            .task("starting symbiote", async {
                let started = procs::start_detached(layout, &binary)?;
                procs::wait_for(&format!("{console_base}/api/health"), Duration::from_secs(90), Some(started.pid)).await
            })
            .await;
        if let Err(err) = start {
            let tail = procs::tail_log(layout, 15);
            if !tail.is_empty() {
                ui.code(&tail);
            }
            return Err(err);
        }
        true
    };

    if started {
        ui.blank();
        ui.typewrite("symbiote is exploring entity...", "crest", 45).await;
        ui.blank();
        let check = ui.task("checking the console", console_check(&console_base)).await;
        if check.is_err() {
            ui.warn("The console answered but setup status looks wrong; check `symbiote status`.");
        }
        if let Some(b) = &backend {
            let proxy_base = format!("http://127.0.0.1:{proxy_port}");
            if let Ok((clean, attack)) = ui.task("sending a clean request and an injection probe through the proxy", proxy_check(&proxy_base)).await {
                if ![502, 503].contains(&clean) {
                    ui.ok(&format!("clean request reached {} (HTTP {clean})", b.name));
                } else {
                    ui.warn(&format!("clean request did not reach the backend (HTTP {clean})"));
                }
                if attack == 403 {
                    ui.ok("SQL injection probe was blocked (HTTP 403)");
                } else {
                    ui.warn(&format!("SQL injection probe was not blocked (HTTP {attack})"));
                }
            }
        }
    }

    if let Some(plan) = &plan {
        apply_takeover(ui, layout, &mut st, plan, &binary).await?;
    } else if backend.as_ref().is_some_and(|b| b.local) {
        ui.note(&format!("No supported firewall was found for a port takeover. Clients can use the proxy on port {proxy_port}."));
    }
    offer_service(ui, layout, &mut st, &binary).await?;
    state::save(&layout.state_file, &mut st)?;

    ui.screen("access");
    let issued = crate::accesskey::issue(&layout.key_file(), &admin.email, crate::accesskey::DEFAULT_TTL_MINUTES)?;
    let urls = links(&st, &issued.key);
    if ui.full {
        ui.title("Symbiote is attached.");
        ui.line("Open this link once to sign in. It works one time and expires in 15 minutes:");
        ui.blank();
        for u in &urls {
            ui.tone("crest", u);
        }
        ui.blank();
    }
    out.push(String::new());
    out.push("Symbiote is attached.".into());
    out.push(String::new());
    out.push("One-time dashboard link (single use, expires in 15 minutes):".into());
    out.extend(urls.iter().map(|u| format!("  {u}")));
    out.push(String::new());
    out.push(format!("Administrator: {}", admin.email));
    if admin.generated {
        if let Some(pw) = &admin.password {
            if ui.full {
                ui.line(&format!("Administrator {} password (shown once): {pw}", admin.email));
            }
            out.push(format!("Password (shown once, store it now): {pw}"));
        }
    } else if admin.existing {
        out.push("Password: unchanged (existing administrator)".into());
    }
    let takeover_note = st.takeover.as_ref().filter(|t| t.applied).map(|t| format!("  (and port {} via takeover)", t.plan.public_port)).unwrap_or_default();
    out.push(format!("Proxy:   http://localhost:{proxy_port}{takeover_note}"));
    out.push(format!("Console: http://localhost:{console_port}"));
    out.push(format!("Config:  {}", layout.config_file.display()));
    out.push("New link: symbiote key    Status: symbiote status    Undo: symbiote uninject".into());
    if let Some(p) = ai_choice::find(&ai.provider) {
        if matches!(p.kind, Kind::Agent | Kind::McpOnly) {
            if let Some(token) = &token {
                out.push(String::new());
                out.push("MCP client configuration (contains a secret token, keep it private):".into());
                for (name, text) in mcp_snippets(&binary, &layout.config_file, token) {
                    if p.kind == Kind::McpOnly || name == p.id || name == "json" {
                        out.push(format!("[{name}]"));
                        out.push(text.clone());
                        ui.tone("crest", &format!("MCP: {name}"));
                        ui.code(&text);
                    }
                }
            }
        }
    }
    Ok(())
}

fn show_scan(ui: &mut Ui, scan: &Discovery, project: &discover::Project) {
    ui.blank();
    if scan.services.is_empty() {
        ui.warn("No listening TCP services were found. You can enter a backend URL by hand.");
    } else {
        ui.note(&format!("{} services via {}, {} containers", scan.services.len(), scan.source, scan.containers.len()));
    }
    for s in &scan.services {
        let tag = if Some(s.port) == scan.guess.backend {
            ui.bold("lit", "  backend?")
        } else if s.role == "database" {
            ui.bold("hover", "  database")
        } else {
            String::new()
        };
        ui.raw_line(&format!("    {}  {}{tag}", ui.paint("crest", &format!("{:>5}", s.port)), ui.paint("text", &discover::describe(s))));
    }
    if !project.frameworks.is_empty() || !project.compose_files.is_empty() {
        ui.blank();
        if !project.frameworks.is_empty() {
            ui.line(&format!("project   {} ({})", project.frameworks.join(", "), project.dir.display()));
        }
        for f in &project.compose_files {
            ui.line(&format!("compose   {}", f.display()));
        }
        for (svc, host, target) in project.compose_ports.iter().take(12) {
            ui.note(&format!("          {svc}: {host} -> {target}"));
        }
    }
    ui.blank();
}

fn pick_backend(ui: &mut Ui, scan: &Discovery, purpose: &str, st: &InstallState) -> anyhow::Result<Option<BackendPick>> {
    let mut http: Vec<&Service> = scan.services.iter().filter(|s| s.role != "database").collect();
    http.sort_by(|a, b| b.score.cmp(&a.score).then(a.port.cmp(&b.port)));
    let mut options: Vec<Choice> = http.iter().map(|s| Choice::new(s.port.to_string(), format!("port {}", s.port), discover::describe(s))).collect();
    options.push(Choice::new("url", "Enter a backend URL by hand", ""));
    options.push(Choice::new("none", "No backend now", "attach one later from the dashboard"));
    let default = scan.guess.backend.map(|p| p.to_string()).unwrap_or_else(|| "url".into());
    let picked = ui.choose("backend", "Which service should Symbiote sit in front of?", &options, &default)?;
    let backend = match picked.as_str() {
        "none" => return Ok(None),
        "url" => {
            let def = st.backend.as_ref().map(|b| b.url.clone()).unwrap_or_else(|| "http://127.0.0.1:3000".into());
            let url = ui.text("upstream", "Backend URL", Some(&def), &valid_url)?;
            let parsed = reqwest::Url::parse(url.trim())?;
            let port = parsed.port_or_known_default().unwrap_or(80);
            let host = parsed.host_str().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_string();
            let local = ["127.0.0.1", "localhost", "::1"].contains(&host.as_str());
            BackendPick { name: String::new(), url: url.trim().trim_end_matches('/').to_string(), port, local, service: scan.services.iter().find(|s| s.port == port).cloned() }
        }
        port => {
            let s = scan.services.iter().find(|s| s.port.to_string() == port).ok_or_else(|| anyhow::anyhow!("port {port} was not discovered"))?;
            BackendPick { name: String::new(), url: format!("http://127.0.0.1:{}", s.port), port: s.port, local: true, service: Some(s.clone()) }
        }
    };
    let container = backend.service.as_ref().and_then(|s| s.container.as_ref());
    let base = container.and_then(|c| c.compose_service.clone()).or_else(|| container.map(|c| c.name.clone())).unwrap_or_else(|| purpose.to_string());
    let def = st.backend.as_ref().map(|b| b.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| slug(&base, "backend"));
    let name = ui.text("service-name", "Name for this service", Some(&def), &valid_name)?;
    Ok(Some(BackendPick { name, ..backend }))
}

fn pick_databases(ui: &mut Ui, scan: &Discovery, backend: Option<&BackendPick>) -> anyhow::Result<Vec<(u16, String, String)>> {
    let dbs: Vec<&Service> = scan.services.iter().filter(|s| s.role == "database").collect();
    if dbs.is_empty() {
        return Ok(Vec::new());
    }
    ui.blank();
    ui.tone("crest", "Databases");
    ui.note("The database guard audits PostgreSQL and MySQL/MariaDB with a read-only session. Give it a");
    ui.note("connection string for an account you create for Symbiote, or leave it blank to skip.");
    let mut out = Vec::new();
    for s in dbs {
        let Some(db) = s.db else { continue };
        if !db.guard {
            ui.note(&format!("port {}: {} is listed but not yet supported by the database guard.", s.port, db.label));
            continue;
        }
        let key = format!("db-{}", s.port);
        let dsn = ui.secret(&key, &format!("{} on port {}: connection string (blank to skip)", db.label, s.port), Some(""), &|v: &str| {
            (!v.is_empty() && !["postgres://", "postgresql://", "mysql://", "mariadb://"].iter().any(|p| v.starts_with(p))).then(|| "Use a postgres:// or mysql:// URL, or leave it blank".to_string())
        })?;
        if dsn.is_empty() {
            continue;
        }
        let def = slug(&format!("{}-{}", backend.map(|b| b.name.as_str()).unwrap_or("app"), db.kind), "database");
        let name = ui.text(&format!("db-name-{}", s.port), "Name for this database", Some(&def), &valid_name)?;
        out.push((s.port, name, dsn));
    }
    Ok(out)
}

fn pick_ai(ui: &mut Ui) -> anyhow::Result<AiAnswer> {
    let provider = ui.choose("provider", "AI provider", &ai_choice::choices(), "skip")?;
    let p = ai_choice::find(&provider).ok_or_else(|| anyhow::anyhow!("unknown provider {provider}"))?;
    let mut out = AiAnswer { provider: p.id.to_string(), ..AiAnswer::default() };
    match p.kind {
        Kind::Api => {
            let (model, base, needs_key) = ai_choice::defaults(p);
            if p.id == "ollama" || p.id == "custom" {
                out.base_url = ui.text("base-url", "Base URL", Some(&base), &valid_url)?;
            }
            out.model = ui.text("model", "Model", (!model.is_empty()).then_some(model.as_str()), &|v: &str| v.trim().is_empty().then(|| "A model name is required".to_string()))?;
            if needs_key {
                out.api_key = ui.secret("api-key", &format!("{} API key (hidden)", p.label), None, &|v: &str| (v.trim().len() < 8).then(|| "Paste the API key".to_string()))?;
            }
        }
        Kind::Agent => match ui.answers.get("agent-binary").map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file()).or_else(|| super::paths::which(p.binary)) {
            Some(path) => {
                ui.ok(&format!("found {}", path.display()));
                out.binary = Some(path.to_string_lossy().into_owned());
            }
            None => ui.warn(&format!("`{}` is not on PATH yet. Install it, then finish under Settings → AI.", p.binary)),
        },
        Kind::McpOnly => ui.note("The MCP configuration for your client is printed at the end."),
        Kind::Skip => {}
    }
    Ok(out)
}

async fn pick_admin(ui: &mut Ui, layout: &Layout, st: &InstallState) -> anyhow::Result<AdminAnswer> {
    let default_email = st.admin.as_ref().map(|a| a.email.clone()).unwrap_or_else(|| "admin@symbiote.local".into());
    let email = ui.text("email", "Email", Some(&default_email), &valid_email)?.trim().to_lowercase();
    let existing = if layout.data_dir.join("symbiote.db").is_file() {
        let store = Store::open(&layout.data_dir).await?;
        let found = store.active_admin_by_email(&email).await?.is_some();
        drop(store);
        found
    } else {
        false
    };
    if existing {
        ui.ok(&format!("{email} is already an administrator; its password stays as it is."));
        return Ok(AdminAnswer { email, name: String::new(), password: None, generated: false, existing: true });
    }
    let default_name = st.admin.as_ref().map(|a| a.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| "Administrator".into());
    let name = ui.text("name", "Name", Some(&default_name), &|v: &str| (v.trim().is_empty() || v.chars().count() > 100).then(|| "Use 1 to 100 characters".to_string()))?;
    let mode = ui.choose(
        "password-mode",
        "Password",
        &[Choice::new("generate", "Generate a strong password", "shown once at the end"), Choice::new("type", "Type my own", "12 to 128 characters")],
        "generate",
    )?;
    if mode == "generate" {
        return Ok(AdminAnswer { email, name, password: Some(generate_password()), generated: true, existing: false });
    }
    let check = |v: &str| (v.chars().count() < 12 || v.chars().count() > 128).then(|| "Use 12 to 128 characters".to_string());
    loop {
        let password = ui.secret("password", "Password (hidden)", None, &check)?;
        if ui.answers.contains_key("password") || !ui.interactive {
            return Ok(AdminAnswer { email, name, password: Some(password), generated: false, existing: false });
        }
        let again = ui.secret("password-again", "Repeat password", None, &none)?;
        if again == password {
            return Ok(AdminAnswer { email, name, password: Some(password), generated: false, existing: false });
        }
        ui.fail("The passwords do not match.");
    }
}

async fn seal_admin(store: &Store, admin: &AdminAnswer) -> anyhow::Result<(User, Option<String>)> {
    if admin.existing {
        let user = store.active_admin_by_email(&admin.email).await?.ok_or_else(|| anyhow::anyhow!("{} is no longer an active admin", admin.email))?;
        let token = store.create_mcp_token(&user.id).await?;
        return Ok((user, Some(token)));
    }
    let password = admin.password.as_deref().ok_or_else(|| anyhow::anyhow!("no password"))?;
    if store.user_count().await? == 0 {
        let created = symbiote_mcp::create_admin(store, &admin.email, &admin.name, password).await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let user = store.get_user_by_email(&admin.email).await?;
        return Ok((user, Some(created.mcp_token)));
    }
    let caps = symbiote_store::preset("admin").unwrap_or_else(|| symbiote_store::ALL_CAPS.to_vec());
    let user = store.create_user(&admin.email, &admin.name, password, &caps).await?;
    let token = store.create_mcp_token(&user.id).await?;
    Ok((user, Some(token)))
}

async fn open_state(config_file: &Path) -> anyhow::Result<crate::state::AppState> {
    let text = std::fs::read_to_string(config_file)?;
    let file: symbiote_core::FileConfig = toml::from_str(&text)?;
    let config = symbiote_core::merge(file, symbiote_core::EnvOverlay::default());
    crate::state::AppState::from_config(config).await
}

async fn apply_ai(app: &crate::state::AppState, user: &User, ai: &AiAnswer) -> anyhow::Result<String> {
    ai_choice::apply(app, user, ai).await
}

async fn console_check(base: &str) -> anyhow::Result<()> {
    let res = procs::client().get(format!("{base}/api/auth/setup-status")).send().await?;
    let body: Value = res.json().await?;
    let needs = body.pointer("/data/needsSetup").or_else(|| body.get("needsSetup")).and_then(Value::as_bool);
    if needs == Some(true) {
        anyhow::bail!("the console still asks for setup");
    }
    Ok(())
}

async fn proxy_check(base: &str) -> anyhow::Result<(u16, u16)> {
    let http = procs::client();
    let clean = http.get(format!("{base}/")).header("user-agent", "symbiote-setup/2").send().await?.status().as_u16();
    let attack = http.get(format!("{base}/")).query(&[("id", "1' OR '1'='1' UNION SELECT password FROM users--")]).header("user-agent", "symbiote-setup/2").send().await?.status().as_u16();
    Ok((clean, attack))
}

fn daemon_config(st: &InstallState, layout: &Layout) -> DaemonConfig {
    let ports = st.ports.unwrap_or(Ports { console: 3001, proxy: 8081 });
    let upstream = st.takeover.as_ref().filter(|t| t.applied && t.plan.mechanism == "rebind").map(|t| t.plan.upstream.clone());
    DaemonConfig {
        console_port: ports.console,
        proxy_port: ports.proxy,
        console_host: st.bind.console.clone(),
        proxy_host: st.bind.proxy.clone(),
        data_dir: layout.data_dir.to_string_lossy().into_owned(),
        service: st.backend.as_ref().map(|b| (b.name.clone(), upstream.unwrap_or_else(|| b.url.clone()))),
    }
}

pub fn plan_for(st: &InstallState) -> Option<Plan> {
    let b = st.backend.as_ref()?;
    if !b.local {
        return None;
    }
    let platform = takeover::current_platform();
    let firewall = takeover::detect_firewall();
    if platform != "windows" && platform != "macos" && firewall == Firewall::None {
        return None;
    }
    let docker = b.container.as_ref().map(|c| {
        let text = c.compose_file.as_ref().and_then(|f| std::fs::read_to_string(f).ok());
        DockerInput {
            name: c.name.clone(),
            service: c.compose_service.clone(),
            container_port: Some(c.container_port),
            compose_file: text.as_ref().and(c.compose_file.clone()),
            compose_text: text,
        }
    });
    let ports = st.ports?;
    takeover::plan_takeover(&PlanInput {
        platform: platform.into(),
        public_port: u32::from(b.port),
        proxy_port: u32::from(ports.proxy),
        private_port: Some(u32::from(b.port) + 10000),
        firewall,
        docker,
    })
    .ok()
}

fn ctx(plan_platform: &str) -> Ctx {
    Ctx { is_root: procs::is_root(), platform: plan_platform.to_string(), ..Ctx::default() }
}

pub fn show_plan(ui: &mut Ui, plan: &Plan) {
    ui.blank();
    ui.title("Port takeover");
    for l in &plan.summary {
        ui.line(l);
    }
    for l in &plan.manual {
        ui.tone("hover", &format!("• {l}"));
    }
    ui.blank();
    ui.tone("crest", "Commands:");
    let c = ctx(&plan.platform);
    for step in &plan.apply {
        ui.code(&takeover::render_step(step, &c));
    }
    ui.blank();
    ui.tone("crest", "Undo (symbiote uninject):");
    for step in &plan.undo {
        ui.code(&takeover::render_step(step, &c));
    }
    if let Some(docker) = &plan.docker {
        if !docker.compose_changes.is_empty() {
            ui.blank();
            ui.tone("crest", &format!("Compose change in {}:", docker.compose_file.as_deref().unwrap_or("")));
            for change in &docker.compose_changes {
                ui.code(&format!("- {}\n+ {}", change.before.trim(), change.after.trim()));
            }
        }
    }
    ui.blank();
}

pub struct Privileged {
    pub run: RunResult,
    pub skipped: bool,
}

pub fn privileged(ui: &mut Ui, steps: &[Step], reason: &str, captures: &BTreeMap<String, String>) -> Privileged {
    let mut c = ctx(takeover::current_platform());
    c.captures = captures.clone();
    let needs = steps.iter().any(|s| s.privileged);
    let skip = || Privileged { run: RunResult { ok: false, captures: captures.clone(), ..RunResult::default() }, skipped: true };
    if needs && cfg!(windows) && !procs::is_windows_admin() {
        ui.warn(&format!("{reason} needs an elevated (Run as administrator) terminal. Skipping; run the commands above from one."));
        return skip();
    }
    if needs && !cfg!(windows) && !c.is_root {
        if super::paths::which("sudo").is_none() {
            ui.warn(&format!("{reason} needs root and sudo is not installed. Run the commands above as root."));
            return skip();
        }
        ui.note(&format!("{reason} needs root. sudo may ask for your password."));
        let was = ui.suspend();
        let status = std::process::Command::new("sudo").arg("-v").status();
        ui.resume(was);
        if !status.map(|s| s.success()).unwrap_or(false) {
            ui.warn("sudo was not authorised. Nothing privileged was run.");
            return skip();
        }
    }
    let run = takeover::run_steps(steps, &c, &mut takeover::default_exec);
    for r in &run.results {
        if r.skipped {
            ui.note(&format!("skipped: {}", r.step));
        } else if r.ok {
            ui.ok(&r.step);
        } else {
            ui.fail(&format!("{} (exit {})", r.step, r.status));
        }
    }
    Privileged { run, skipped: false }
}

async fn apply_takeover(ui: &mut Ui, layout: &Layout, st: &mut InstallState, plan: &Plan, binary: &Path) -> anyhow::Result<()> {
    show_plan(ui, plan);
    if st.backend.as_ref().is_some_and(|b| !b.public) && plan.mechanism != "rebind" {
        ui.note(&format!("Port {} only listens on loopback, so the outside world cannot reach it directly.", plan.public_port));
    }
    let yes = ui.confirm("takeover", &format!("Apply the port takeover for port {} now?", plan.public_port), false)?;
    st.takeover = Some(TakeoverState { plan: plan.clone(), applied: false, captures: BTreeMap::new(), at: state::now() });
    if !yes {
        let proxy = st.ports.map(|p| p.proxy).unwrap_or_default();
        ui.note(&format!("Skipped. Clients can use the proxy on port {proxy}; run `symbiote inject` to take the port later."));
        return Ok(());
    }
    if plan.mechanism == "rebind" {
        for l in &plan.manual {
            ui.tone("hover", &format!("• {l}"));
        }
        ui.confirm("backend-moved", &format!("Is the backend now answering on 127.0.0.1:{}?", plan.upstream_port), true)?;
        if procs::read_pid(layout).is_some() {
            procs::stop_detached(layout, Duration::from_secs(15)).await;
        }
        if !procs::port_free(plan.public_port) {
            ui.warn(&format!("Port {} is still taken. Move the backend first, then run `symbiote inject`.", plan.public_port));
            return Ok(());
        }
        if let Some(p) = st.ports.as_mut() {
            p.proxy = plan.public_port;
        }
        let name = st.backend.as_ref().map(|b| b.name.clone()).unwrap_or_else(|| "backend".into());
        config_file::set_proxy(&layout.config_file, plan.public_port, Some((name, plan.upstream.clone())))?;
        let console = st.ports.map(|p| p.console).unwrap_or(3001);
        ui.task("moving the proxy onto the public port", async {
            let started = procs::start_detached(layout, binary)?;
            procs::wait_for(&format!("http://127.0.0.1:{console}/api/health"), Duration::from_secs(90), Some(started.pid)).await
        })
        .await?;
    }
    let out = privileged(ui, &plan.apply, "The port takeover", &BTreeMap::new());
    let applied = out.run.ok && !out.skipped;
    st.takeover = Some(TakeoverState { plan: plan.clone(), applied, captures: out.run.captures.clone(), at: state::now() });
    if applied {
        ui.ok(&format!("port {} now flows through Symbiote", plan.public_port));
    } else if !out.skipped {
        ui.fail(&format!("takeover failed at: {}", out.run.failed.unwrap_or_default()));
        if let Some(last) = out.run.results.last() {
            if !last.stderr.is_empty() {
                ui.code(&last.stderr);
            }
        }
    }
    if let Some(docker) = &plan.docker {
        if let (Some(file), false) = (&docker.compose_file, docker.compose_changes.is_empty()) {
            if ui.confirm("compose-edit", &format!("Edit {file} so the container only publishes on 127.0.0.1?"), false)? {
                if let Some(change) = takeover::apply_compose_edit(Path::new(file), plan, &layout.backups)? {
                    st.changes.push(Change {
                        kind: "compose".into(),
                        file: change.file.to_string_lossy().into_owned(),
                        backup: change.backup.to_string_lossy().into_owned(),
                        at: state::now(),
                    });
                    ui.ok(&format!("edited {} line(s) in {} (backup {})", change.changes.len(), change.file.display(), change.backup.display()));
                    if let Some(cmd) = &docker.recreate {
                        ui.note(&format!("Recreate the container to use it: {cmd}"));
                    }
                }
            }
        } else {
            for l in &docker.advice {
                ui.note(l);
            }
        }
    }
    state::save(&layout.state_file, st)?;
    Ok(())
}

pub fn service_plan(layout: &Layout, st: &InstallState, binary: &Path) -> anyhow::Result<service::ServicePlan> {
    let takeover = st.takeover.as_ref().filter(|t| t.applied).map(|t| &t.plan);
    service::plan(&service::ServiceInput {
        platform: takeover::current_platform(),
        binary,
        config_file: &layout.config_file,
        logs: &layout.logs,
        user_home: &layout.user_home,
        uid: service::current_uid(),
        user: service::current_user(),
        takeover,
    })
}

async fn offer_service(ui: &mut Ui, layout: &Layout, st: &mut InstallState, binary: &Path) -> anyhow::Result<()> {
    let plan = match service_plan(layout, st, binary) {
        Ok(p) => p,
        Err(err) => {
            ui.note(&err.to_string());
            return Ok(());
        }
    };
    ui.blank();
    ui.tone("crest", "Keep Symbiote running after a reboot");
    for l in service::describe(&plan) {
        ui.code(&l);
    }
    if !ui.confirm("service", "Install this now?", false)? {
        ui.note("Skipped. Run `symbiote start` after a reboot, or `symbiote service install` later.");
        return Ok(());
    }
    let ok = install_service(ui, layout, &plan, binary).await?;
    st.service = Some(ServiceState { kind: plan.kind.clone(), installed: ok, undo: plan.undo.clone(), files: plan.files.iter().map(|f| f.path.clone()).collect(), at: state::now() });
    for n in &plan.notes {
        ui.note(n);
    }
    Ok(())
}

pub async fn install_service(ui: &mut Ui, layout: &Layout, plan: &service::ServicePlan, binary: &Path) -> anyhow::Result<bool> {
    procs::stop_detached(layout, Duration::from_secs(15)).await;
    let tmp = std::env::temp_dir().join(format!("symbiote-svc-{}", symbiote_core::random_hex(6)));
    let mut root_steps = Vec::new();
    for file in &plan.files {
        if file.privileged {
            state::create_private_dir(&tmp)?;
            let staged = tmp.join(symbiote_core::random_hex(4));
            std::fs::write(&staged, &file.content)?;
            let dir = service::unit_dir_for(&file.path).to_string_lossy().into_owned();
            root_steps.push(Step::owned(format!("Create {dir}"), vec!["mkdir".into(), "-p".into(), dir]).root());
            root_steps.push(Step::owned(format!("Install {}", file.path), vec!["install".into(), "-m".into(), "0644".into(), staged.to_string_lossy().into_owned(), file.path.clone()]).root());
        } else {
            let path = Path::new(&file.path);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, &file.content)?;
            ui.ok(&format!("wrote {}", file.path));
        }
    }
    if plan.kind == "systemd" && plan.files.iter().any(|f| f.privileged) {
        root_steps.push(Step::new("Reload systemd", &["systemctl", "daemon-reload"]).root());
    }
    let user_steps: Vec<Step> = plan.apply.iter().filter(|s| !s.privileged).cloned().collect();
    root_steps.extend(plan.apply.iter().filter(|s| s.privileged).cloned());
    let c = ctx(takeover::current_platform());
    let a = takeover::run_steps(&user_steps, &c, &mut takeover::default_exec);
    let b_ok = if root_steps.is_empty() {
        true
    } else {
        let r = privileged(ui, &root_steps, "Restoring the port takeover at boot", &BTreeMap::new());
        r.run.ok && !r.skipped
    };
    let _ = std::fs::remove_dir_all(&tmp);
    if a.ok {
        ui.ok("Symbiote starts automatically now");
    } else {
        ui.warn(&format!("service install failed: {}", a.failed.unwrap_or_default()));
        if let Some(last) = a.results.last() {
            if !last.stderr.is_empty() {
                ui.code(&last.stderr);
            }
        }
        procs::start_detached(layout, binary)?;
    }
    Ok(a.ok && b_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_passwords_and_links() {
        assert_eq!(slug("Billing API!", "x"), "billing-api");
        assert_eq!(slug("---", "backend"), "backend");
        let pw = generate_password();
        assert_eq!(pw.len(), 24);
        assert_ne!(pw, generate_password());
        let st = InstallState { ports: Some(Ports { console: 4100, proxy: 8081 }), public_host: Some("sec.example.com".into()), ..InstallState::default() };
        let l = links(&st, "k");
        assert_eq!(l[0], "http://sec.example.com:4100/symbioticdashboard?key=k");
        assert_eq!(l[1], "http://localhost:4100/symbioticdashboard?key=k");
        assert_eq!(l.len(), 2);
        assert!(valid_email("a@b.co").is_none());
        assert!(valid_email("a@b").is_some());
        assert!(valid_url("http://127.0.0.1:3000").is_none());
        assert!(valid_url("file:///etc/passwd").is_some());
    }

    #[test]
    fn flags_become_answers() {
        let argv: Vec<String> = ["--upstream", "http://127.0.0.1:9", "--no-takeover", "--service", "--provider", "ollama"].iter().map(|s| s.to_string()).collect();
        let a = answers_from(&Args::parse(&argv).unwrap()).unwrap();
        assert_eq!(a.get("backend").map(String::as_str), Some("url"));
        assert_eq!(a.get("upstream").map(String::as_str), Some("http://127.0.0.1:9"));
        assert_eq!(a.get("takeover").map(String::as_str), Some("no"));
        assert_eq!(a.get("service").map(String::as_str), Some("yes"));
        assert_eq!(a.get("provider").map(String::as_str), Some("ollama"));
    }

    #[test]
    fn mcp_snippets_point_at_the_binary_and_config() {
        let s = mcp_snippets(Path::new("/usr/local/bin/symbiote"), Path::new("/home/u/.config/symbiote/symbiote.toml"), "tok");
        assert!(s[0].1.starts_with("claude mcp add symbiote -e SYMBIOTE_CONFIG=/home/u/.config/symbiote/symbiote.toml"));
        assert!(s[0].1.ends_with("-- /usr/local/bin/symbiote mcp"));
        assert!(s.iter().any(|(n, t)| *n == "json" && t.contains("\"SYMBIOTE_MCP_TOKEN\": \"tok\"")));
    }
}
