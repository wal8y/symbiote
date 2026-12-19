use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::state::ContainerRef;

#[derive(Debug, Clone, Copy)]
pub struct DbPort {
    pub kind: &'static str,
    pub label: &'static str,
    pub guard: bool,
}

pub fn db_port(port: u16) -> Option<DbPort> {
    Some(match port {
        5432 => DbPort { kind: "postgres", label: "PostgreSQL", guard: true },
        3306 => DbPort { kind: "mysql", label: "MySQL / MariaDB", guard: true },
        27017 => DbPort { kind: "mongodb", label: "MongoDB", guard: false },
        6379 => DbPort { kind: "redis", label: "Redis", guard: false },
        1433 => DbPort { kind: "mssql", label: "Microsoft SQL Server", guard: false },
        _ => return None,
    })
}

const APP_PORTS: &[u16] = &[80, 443, 3000, 4000, 5000, 5173, 8000, 8080, 8443, 8888, 9000];
const APP_PROCESSES: &[&str] = &[
    "node", "bun", "deno", "python", "python3", "gunicorn", "uvicorn", "java", "ruby", "puma", "php", "php-fpm", "go", "dotnet", "nginx", "caddy", "httpd", "apache2",
    "docker-proxy", "rails", "beam.smp",
];

fn app_process(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    APP_PROCESSES.contains(&lower.as_str()) || (lower.starts_with("python") && lower[6..].chars().all(|c| c.is_ascii_digit() || c == '.'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub host: String,
    pub port: u16,
    pub process: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
}

#[derive(Debug, Clone)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub published: Vec<Published>,
    pub compose_file: Option<String>,
    pub compose_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub kind: String,
    pub status: Option<u16>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub detail: Option<String>,
}

impl Probe {
    fn kind(kind: &str) -> Self {
        Self { kind: kind.into(), status: None, server: None, powered_by: None, detail: None }
    }
}

#[derive(Debug, Clone)]
pub struct Service {
    pub port: u16,
    pub addresses: Vec<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub container: Option<ContainerRef>,
    pub public: bool,
    pub probe: Option<Probe>,
    pub role: String,
    pub db: Option<DbPort>,
    pub score: i32,
}

pub fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let s = addr.trim();
    let idx = s.rfind([':', '.'])?;
    let (host, port) = (&s[..idx], &s[idx + 1..]);
    if port == "*" {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    let mut host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    if let Some(pos) = host.find('%') {
        host.truncate(pos);
    }
    if host == "*" || host.is_empty() {
        host = "0.0.0.0".into();
    }
    Some((host, port))
}

pub fn is_loopback(host: &str) -> bool {
    host == "::1" || host.starts_with("127.") || host == "localhost" || host == "::ffff:127.0.0.1"
}

fn has_port_suffix(part: &str) -> bool {
    match part.rfind([':', '.']) {
        Some(idx) => {
            let tail = &part[idx + 1..];
            !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

pub fn parse_ss(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let start = usize::from(parts[0] == "LISTEN" || parts[0] == "UNCONN");
        let local = parts[start..].iter().find(|p| has_port_suffix(p) && !p.chars().all(|c| c.is_ascii_digit()));
        let Some((host, port)) = local.and_then(|l| split_host_port(l)) else { continue };
        let (process, pid) = match line.find("users:((\"") {
            Some(idx) => {
                let rest = &line[idx + 9..];
                let name = rest.split('"').next().map(str::to_string);
                let pid = rest.find("pid=").and_then(|p| rest[p + 4..].split(|c: char| !c.is_ascii_digit()).next()).and_then(|v| v.parse().ok());
                (name, pid)
            }
            None => (None, None),
        };
        out.push(Listener { host, port, process, pid });
    }
    out
}

pub fn parse_lsof(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let Some(name) = parts.iter().find(|p| **p != "(LISTEN)" && p.rsplit_once(':').is_some_and(|(_, t)| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()))) else { continue };
        let Some((host, port)) = split_host_port(name) else { continue };
        out.push(Listener { host, port, process: Some(parts[0].replace("\\x20", " ")), pid: parts[1].parse().ok() });
    }
    out
}

pub fn parse_netstat(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() != Some(&"TCP") || !parts.get(3).is_some_and(|s| s.to_ascii_uppercase().contains("LISTEN")) {
            continue;
        }
        if let Some((host, port)) = split_host_port(parts[1]) {
            out.push(Listener { host, port, process: None, pid: parts.get(4).and_then(|p| p.parse().ok()) });
        }
    }
    out
}

pub fn parse_netstat_posix(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if !parts.first().is_some_and(|p| p.starts_with("tcp")) || !line.contains("LISTEN") {
            continue;
        }
        if let Some((host, port)) = parts.get(3).and_then(|p| split_host_port(p)) {
            out.push(Listener { host, port, process: None, pid: None });
        }
    }
    out
}

pub fn parse_net_tcp_json(text: &str) -> Vec<Listener> {
    let Ok(value) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let rows = match value {
        Value::Array(rows) => rows,
        Value::Null => Vec::new(),
        other => vec![other],
    };
    rows.iter()
        .filter_map(|row| {
            let port = row.get("LocalPort").and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))?;
            let port = u16::try_from(port).ok()?;
            Some(Listener {
                host: row.get("LocalAddress").and_then(Value::as_str).unwrap_or("0.0.0.0").to_string(),
                port,
                process: row.get("ProcessName").and_then(Value::as_str).map(str::to_string),
                pid: row.get("OwningProcess").and_then(Value::as_u64).and_then(|p| u32::try_from(p).ok()),
            })
        })
        .collect()
}

pub fn parse_docker_ps(text: &str) -> Vec<Container> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else { continue };
        let field = |name: &str| row.get(name).and_then(Value::as_str).unwrap_or("").to_string();
        let mut labels = BTreeMap::new();
        for pair in field("Labels").split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                if !k.is_empty() {
                    labels.insert(k.to_string(), v.to_string());
                }
            }
        }
        let mut published = Vec::new();
        for spec in field("Ports").split(',') {
            let spec = spec.trim();
            let Some((left, right)) = spec.split_once("->") else { continue };
            let Some((container_port, proto)) = right.split_once('/') else { continue };
            if !proto.starts_with("tcp") {
                continue;
            }
            let Some((ip, host_port)) = left.rsplit_once(':') else { continue };
            let (Ok(host_port), Ok(container_port)) = (host_port.parse::<u16>(), container_port.parse::<u16>()) else { continue };
            let ip = ip.trim_start_matches('[').trim_end_matches(']');
            published.push(Published { host_ip: if ip.is_empty() { "0.0.0.0".into() } else { ip.into() }, host_port, container_port });
        }
        out.push(Container {
            name: field("Names"),
            image: field("Image"),
            published,
            compose_file: labels.get("com.docker.compose.project.config_files").and_then(|v| v.split(',').next()).filter(|v| !v.is_empty()).map(str::to_string),
            compose_service: labels.get("com.docker.compose.service").cloned(),
        });
    }
    out
}

pub fn merge_listeners(listeners: &[Listener], containers: &[Container], exclude: &[u16]) -> Vec<Service> {
    let mut by_port: BTreeMap<u16, Service> = BTreeMap::new();
    let blank = |port: u16| Service {
        port,
        addresses: Vec::new(),
        process: None,
        pid: None,
        container: None,
        public: false,
        probe: None,
        role: "other".into(),
        db: None,
        score: -1,
    };
    for l in listeners {
        if exclude.contains(&l.port) {
            continue;
        }
        let entry = by_port.entry(l.port).or_insert_with(|| blank(l.port));
        if !entry.addresses.contains(&l.host) {
            entry.addresses.push(l.host.clone());
        }
        if entry.process.is_none() {
            entry.process = l.process.clone();
        }
        if entry.pid.is_none() {
            entry.pid = l.pid;
        }
    }
    for c in containers {
        for p in &c.published {
            if exclude.contains(&p.host_port) {
                continue;
            }
            let entry = by_port.entry(p.host_port).or_insert_with(|| {
                let mut s = blank(p.host_port);
                s.process = Some("docker".into());
                s
            });
            if !entry.addresses.contains(&p.host_ip) {
                entry.addresses.push(p.host_ip.clone());
            }
            entry.container = Some(ContainerRef {
                name: c.name.clone(),
                image: c.image.clone(),
                container_port: p.container_port,
                compose_file: c.compose_file.clone(),
                compose_service: c.compose_service.clone(),
            });
        }
    }
    by_port
        .into_values()
        .map(|mut s| {
            s.public = s.addresses.iter().any(|a| !is_loopback(a));
            s
        })
        .collect()
}

pub fn classify_banner(buf: &[u8]) -> Option<Probe> {
    if buf.is_empty() {
        return None;
    }
    let text: String = buf.iter().map(|b| *b as char).collect();
    if text.starts_with("HTTP/") {
        return Some(Probe::kind("http"));
    }
    if buf.len() > 5 && buf[4] == 0x0a {
        let tail: String = text.chars().skip(5).take(35).collect();
        let version = tail.split('\0').next().unwrap_or("").to_string();
        if version.contains('.') && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Some(Probe { detail: Some(version), ..Probe::kind("mysql") });
        }
    }
    if text.starts_with("SSH-") {
        return Some(Probe { detail: text.split('\r').next().map(str::to_string), ..Probe::kind("ssh") });
    }
    if text.starts_with("220 ") || text.starts_with("220-") {
        return Some(Probe { detail: text.split('\r').next().map(str::to_string), ..Probe::kind("smtp-or-ftp") });
    }
    if buf.len() > 1 && buf[0] == 0x15 && buf[1] == 0x03 {
        return Some(Probe::kind("tls"));
    }
    Some(Probe::kind("unknown-banner"))
}

pub fn parse_http_head(text: &str) -> Option<Probe> {
    let first = text.split("\r\n").next()?;
    let rest = first.strip_prefix("HTTP/")?;
    let mut parts = rest.split(' ');
    parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let header = |name: &str| {
        text.split("\r\n").skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().chars().take(80).collect::<String>())
        })
    };
    Some(Probe { status: Some(status), server: header("server"), powered_by: header("x-powered-by"), ..Probe::kind("http") })
}

pub fn probe_host(addresses: &[String]) -> String {
    if addresses.iter().any(|a| a == "0.0.0.0") {
        return "127.0.0.1".into();
    }
    if addresses.iter().any(|a| a == "::") {
        return "::1".into();
    }
    addresses.iter().find(|a| a.contains('.')).or(addresses.first()).cloned().unwrap_or_else(|| "127.0.0.1".into())
}

pub async fn probe(host: &str, port: u16) -> Probe {
    let addr = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let connect = tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(&addr)).await;
    let mut stream = match connect {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => return Probe { detail: Some(err.kind().to_string()), ..Probe::kind("unreachable") },
        Err(_) => return Probe::kind("silent"),
    };
    let mut buf = vec![0u8; 4096];
    let mut len = 0usize;
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
        if n == 0 {
            return Probe::kind("closed");
        }
        len = n;
    }
    if len > 0 {
        return classify_banner(&buf[..len]).unwrap_or_else(|| Probe::kind("unknown"));
    }
    let request = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: symbiote-setup\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).await.is_err() {
        return Probe::kind("closed");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    while len < buf.len() {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf[len..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                len += n;
                if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    if len == 0 {
        return Probe::kind("silent");
    }
    let text: String = buf[..len].iter().map(|b| *b as char).collect();
    parse_http_head(&text).or_else(|| classify_banner(&buf[..len])).unwrap_or_else(|| Probe::kind("unknown"))
}

fn score_backend(s: &Service) -> i32 {
    if s.role == "database" || s.probe.as_ref().map(|p| p.kind.as_str()) != Some("http") {
        return -1;
    }
    let mut score = 3;
    if s.public {
        score += 2;
    }
    if s.process.as_deref().is_some_and(app_process) {
        score += 1;
    }
    if s.container.is_some() {
        score += 1;
    }
    if APP_PORTS.contains(&s.port) {
        score += 1;
    }
    score
}

pub fn annotate(services: Vec<Service>) -> Vec<Service> {
    services
        .into_iter()
        .map(|mut s| {
            s.db = db_port(s.port).or_else(|| (s.probe.as_ref().map(|p| p.kind.as_str()) == Some("mysql")).then_some(DbPort { kind: "mysql", label: "MySQL / MariaDB", guard: true }));
            s.role = if s.db.is_some() {
                "database".into()
            } else if s.probe.as_ref().map(|p| p.kind.as_str()) == Some("http") {
                "http".into()
            } else {
                "other".into()
            };
            s.score = score_backend(&s);
            s
        })
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Guess {
    pub backend: Option<u16>,
    pub databases: Vec<u16>,
}

pub fn guess(services: &[Service]) -> Guess {
    let mut backends: Vec<&Service> = services.iter().filter(|s| s.score >= 0).collect();
    backends.sort_by(|a, b| b.score.cmp(&a.score).then(a.port.cmp(&b.port)));
    Guess { backend: backends.first().map(|s| s.port), databases: services.iter().filter(|s| s.role == "database").map(|s| s.port).collect() }
}

pub fn describe(s: &Service) -> String {
    let mut bits = Vec::new();
    if let Some(db) = s.db {
        bits.push(db.label.to_string());
    } else if let Some(p) = &s.probe {
        if p.kind == "http" {
            let mut text = format!("HTTP {}", p.status.map(|v| v.to_string()).unwrap_or_default());
            if let Some(server) = &p.server {
                text.push_str(&format!(" {server}"));
            }
            if let Some(powered) = &p.powered_by {
                text.push_str(&format!(" ({powered})"));
            }
            bits.push(text);
        } else {
            bits.push(p.kind.clone());
        }
    }
    if let Some(process) = &s.process {
        bits.push(process.clone());
    }
    if let Some(c) = &s.container {
        bits.push(format!("container {}", c.name));
    }
    bits.push(if s.public { "public".into() } else { "loopback only".into() });
    bits.join(" · ")
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn list_listeners() -> (String, Vec<Listener>) {
    let platform = super::takeover::current_platform();
    if platform == "windows" {
        let script = "Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{ LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; OwningProcess=$_.OwningProcess; ProcessName=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } } | ConvertTo-Json -Compress";
        if let Some(ps) = run("powershell", &["-NoProfile", "-Command", script]) {
            return ("Get-NetTCPConnection".into(), parse_net_tcp_json(&ps));
        }
        return ("netstat".into(), run("netstat", &["-ano", "-p", "TCP"]).map(|t| parse_netstat(&t)).unwrap_or_default());
    }
    if platform == "linux" {
        if let Some(ss) = run("ss", &["-Hltnp"]) {
            return ("ss".into(), parse_ss(&ss));
        }
    }
    if let Some(lsof) = run("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"]) {
        return ("lsof".into(), parse_lsof(&lsof));
    }
    ("netstat".into(), run("netstat", &["-an"]).map(|t| parse_netstat_posix(&t)).unwrap_or_default())
}

pub fn list_containers() -> Vec<Container> {
    run("docker", &["ps", "--format", "{{json .}}"]).map(|t| parse_docker_ps(&t)).unwrap_or_default()
}

pub struct Discovery {
    pub source: String,
    pub containers: Vec<Container>,
    pub services: Vec<Service>,
    pub guess: Guess,
}

pub async fn discover(exclude: &[u16], only: Option<&[u16]>) -> Discovery {
    let (source, listeners) = tokio::task::spawn_blocking(list_listeners).await.unwrap_or_else(|_| ("none".into(), Vec::new()));
    let containers = tokio::task::spawn_blocking(list_containers).await.unwrap_or_default();
    let mut merged = merge_listeners(&listeners, &containers, exclude);
    if let Some(only) = only {
        merged.retain(|s| only.contains(&s.port));
    }
    let mut probed = Vec::new();
    for mut s in merged.into_iter().take(128) {
        if db_port(s.port).is_none() {
            s.probe = Some(probe(&probe_host(&s.addresses), s.port).await);
        }
        probed.push(s);
    }
    let services = annotate(probed);
    let guess = guess(&services);
    Discovery { source, containers, services, guess }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Project {
    pub dir: PathBuf,
    pub frameworks: Vec<String>,
    pub compose_files: Vec<PathBuf>,
    pub compose_ports: Vec<(String, u16, u16)>,
}

const COMPOSE_NAMES: &[&str] = &["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"];

pub fn detect_frameworks(files: &BTreeMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    fn push(out: &mut Vec<String>, name: &str) {
        if !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    if let Some(pkg) = files.get("package.json") {
        let deps = serde_json::from_str::<Value>(pkg).ok().map(|v| {
            let mut names = Vec::new();
            for key in ["dependencies", "devDependencies"] {
                if let Some(map) = v.get(key).and_then(Value::as_object) {
                    names.extend(map.keys().cloned());
                }
            }
            names
        });
        let deps = deps.unwrap_or_default();
        let has = |n: &str| deps.iter().any(|d| d == n);
        for (dep, label) in [("next", "Next.js"), ("nuxt", "Nuxt"), ("@nestjs/core", "NestJS"), ("express", "Express"), ("fastify", "Fastify"), ("koa", "Koa"), ("hono", "Hono"), ("@remix-run/node", "Remix"), ("@sveltejs/kit", "SvelteKit"), ("vite", "Vite")] {
            if has(dep) {
                push(&mut out, label);
            }
        }
        if out.is_empty() {
            push(&mut out, "Node.js");
        }
    }
    let py = [files.get("requirements.txt"), files.get("pyproject.toml"), files.get("Pipfile")].into_iter().flatten().map(|s| s.to_ascii_lowercase()).collect::<Vec<_>>().join("\n");
    if files.contains_key("manage.py") || py.contains("django") {
        push(&mut out, "Django");
    }
    if py.contains("fastapi") {
        push(&mut out, "FastAPI");
    }
    if py.contains("flask") {
        push(&mut out, "Flask");
    }
    if !py.is_empty() && !out.iter().any(|n| ["Django", "FastAPI", "Flask"].contains(&n.as_str())) {
        push(&mut out, "Python");
    }
    if let Some(gem) = files.get("Gemfile") {
        push(&mut out, if gem.contains("rails") { "Ruby on Rails" } else { "Ruby" });
    }
    if let Some(composer) = files.get("composer.json") {
        push(&mut out, if composer.contains("laravel/framework") { "Laravel" } else if composer.contains("symfony/") { "Symfony" } else { "PHP" });
    }
    if let Some(gomod) = files.get("go.mod") {
        push(&mut out, if gomod.contains("gin-gonic/gin") { "Go (Gin)" } else if gomod.contains("labstack/echo") { "Go (Echo)" } else if gomod.contains("gofiber/fiber") { "Go (Fiber)" } else { "Go" });
    }
    if let Some(pom) = files.get("pom.xml").or(files.get("build.gradle")).or(files.get("build.gradle.kts")) {
        push(&mut out, if pom.contains("spring-boot") || pom.contains("org.springframework.boot") { "Spring Boot" } else { "Java" });
    }
    if let Some(cargo) = files.get("Cargo.toml") {
        push(&mut out, if cargo.contains("axum") { "Rust (axum)" } else if cargo.contains("actix-web") { "Rust (actix-web)" } else { "Rust" });
    }
    if files.keys().any(|k| k.ends_with(".csproj")) {
        push(&mut out, "ASP.NET");
    }
    out
}

pub fn compose_ports(text: &str) -> Vec<(String, u16, u16)> {
    let mut out = Vec::new();
    let mut service = String::new();
    let mut in_services = false;
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 0 {
            in_services = trimmed == "services:";
            in_ports = false;
            continue;
        }
        if !in_services {
            continue;
        }
        if indent == 2 && trimmed.ends_with(':') && !trimmed.starts_with('-') {
            service = trimmed.trim_end_matches(':').to_string();
            in_ports = false;
            continue;
        }
        if trimmed == "ports:" {
            in_ports = true;
            ports_indent = indent;
            continue;
        }
        if in_ports {
            if indent <= ports_indent && !trimmed.starts_with('-') {
                in_ports = false;
                continue;
            }
            if let Some(spec) = trimmed.strip_prefix('-') {
                let spec = spec.trim().trim_matches(|c| c == '"' || c == '\'');
                let spec = spec.split('/').next().unwrap_or("");
                let parts: Vec<&str> = spec.rsplitn(3, ':').collect();
                if parts.len() >= 2 {
                    if let (Ok(target), Ok(host)) = (parts[0].parse::<u16>(), parts[1].parse::<u16>()) {
                        out.push((service.clone(), host, target));
                    }
                }
            }
        }
    }
    out
}

pub fn scan_project(dir: &Path) -> Project {
    let mut files = BTreeMap::new();
    let names = ["package.json", "requirements.txt", "pyproject.toml", "Pipfile", "manage.py", "Gemfile", "composer.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml"];
    for name in names {
        let path = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.is_file() && meta.len() < 512 * 1024 {
                files.insert(name.to_string(), std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten().take(512) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".csproj") {
                files.insert(name, String::new());
            }
        }
    }
    let mut compose_files = Vec::new();
    let mut ports = Vec::new();
    for name in COMPOSE_NAMES {
        let path = dir.join(name);
        if path.is_file() {
            if let Ok(text) = std::fs::read_to_string(&path) {
                ports.extend(compose_ports(&text));
            }
            compose_files.push(path);
        }
    }
    Project { dir: dir.to_path_buf(), frameworks: detect_frameworks(&files), compose_files, compose_ports: ports }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(port: u16, public: bool, addresses: &[&str], process: Option<&str>, probe: Option<Probe>) -> Service {
        Service {
            port,
            addresses: addresses.iter().map(|s| s.to_string()).collect(),
            process: process.map(str::to_string),
            pid: None,
            container: None,
            public,
            probe,
            role: String::new(),
            db: None,
            score: -1,
        }
    }

    #[test]
    fn listener_tables_from_ss_lsof_netstat_and_docker_are_parsed() {
        let ss = "LISTEN 0      511          0.0.0.0:3000       0.0.0.0:*    users:((\"node\",pid=4242,fd=20))\nLISTEN 0      4096       127.0.0.1:5432       0.0.0.0:*\nLISTEN 0      4096            [::]:8080          [::]:*    users:((\"java\",pid=7,fd=3))\nLISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*";
        let parsed = parse_ss(ss);
        assert_eq!(parsed[0], Listener { host: "0.0.0.0".into(), port: 3000, process: Some("node".into()), pid: Some(4242) });
        assert_eq!(parsed[2].host, "::");
        assert_eq!(parsed[3].host, "127.0.0.53");
        let headless = parse_ss("0      511          0.0.0.0:3000       0.0.0.0:*    users:((\"node\",pid=1,fd=20))");
        assert_eq!(headless[0].port, 3000);

        let lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 501 u 22u IPv6 0x1 0t0 TCP *:3000 (LISTEN)\npostgres 88 u 7u IPv4 0x2 0t0 TCP 127.0.0.1:5432 (LISTEN)";
        let l: Vec<_> = parse_lsof(lsof).into_iter().map(|l| (l.process.unwrap_or_default(), l.host, l.port)).collect();
        assert_eq!(l, vec![("node".into(), "0.0.0.0".into(), 3000), ("postgres".into(), "127.0.0.1".into(), 5432)]);

        let netstat = "  TCP    0.0.0.0:3000           0.0.0.0:0              LISTENING       1234\n  TCP    [::]:1433              [::]:0                 LISTENING       99";
        assert_eq!(parse_netstat(netstat).iter().map(|l| l.port).collect::<Vec<_>>(), vec![3000, 1433]);
        assert_eq!(parse_net_tcp_json("{\"LocalAddress\":\"::\",\"LocalPort\":5000,\"OwningProcess\":4}")[0].port, 5000);
        assert_eq!(parse_netstat_posix("tcp4       0      0  *.3000                 *.*                    LISTEN")[0].port, 3000);

        let docker = serde_json::json!({"ID": "abc", "Names": "shop-web-1", "Image": "shop", "Ports": "0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp, 127.0.0.1:6379->6379/tcp, 0.0.0.0:53->53/udp", "Labels": "com.docker.compose.project.config_files=/srv/shop/compose.yml,com.docker.compose.service=web"}).to_string();
        let c = parse_docker_ps(&docker).remove(0);
        assert_eq!(c.compose_file.as_deref(), Some("/srv/shop/compose.yml"));
        assert_eq!(c.compose_service.as_deref(), Some("web"));
        assert_eq!(c.published.iter().map(|p| p.host_port).collect::<Vec<_>>(), vec![3000, 3000, 6379]);
        assert_eq!(c.published[1].host_ip, "::");

        let merged = merge_listeners(&parsed, &[c], &[8080]);
        assert_eq!(merged.iter().find(|m| m.port == 3000).unwrap().container.as_ref().unwrap().compose_service.as_deref(), Some("web"));
        assert!(!merged.iter().find(|m| m.port == 5432).unwrap().public);
        assert!(!merged.iter().any(|m| m.port == 8080));
    }

    #[test]
    fn services_are_marked_by_port_banner_and_http_probe() {
        assert_eq!(classify_banner(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap().kind, "ssh");
        let mut mysql = vec![0x4a, 0, 0, 0, 0x0a];
        mysql.extend_from_slice(b"8.0.36\0rest");
        assert_eq!(classify_banner(&mysql).unwrap().kind, "mysql");
        let head = parse_http_head("HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Powered-By: Express\r\n\r\n").unwrap();
        assert_eq!((head.kind.as_str(), head.status, head.server.as_deref(), head.powered_by.as_deref()), ("http", Some(200), Some("nginx"), Some("Express")));
        let http = |status| Some(Probe { status: Some(status), ..Probe::kind("http") });
        let services = annotate(vec![
            svc(5432, false, &["127.0.0.1"], None, None),
            svc(6379, false, &["127.0.0.1"], None, None),
            svc(3000, true, &["0.0.0.0"], Some("node"), http(200)),
            svc(39603, false, &["127.0.0.1"], Some("claude"), http(404)),
            svc(22, true, &["0.0.0.0"], None, Some(Probe::kind("ssh"))),
        ]);
        assert_eq!(guess(&services), Guess { backend: Some(3000), databases: vec![5432, 6379] });
        assert_eq!(probe_host(&["127.0.0.53".into()]), "127.0.0.53");
        assert_eq!(probe_host(&["::".into()]), "::1");
        assert!(describe(&services[2]).contains("HTTP 200"));
    }

    #[tokio::test]
    async fn an_http_listener_is_probed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nServer: echo\r\n\r\n").await;
            }
        });
        let p = probe("127.0.0.1", port).await;
        assert_eq!(p.kind, "http");
        assert_eq!(p.status, Some(204));
        assert_eq!(p.server.as_deref(), Some("echo"));
    }

    #[test]
    fn frameworks_and_compose_ports_are_detected() {
        let mut files = BTreeMap::new();
        files.insert("package.json".to_string(), r#"{"dependencies":{"express":"4","next":"14"}}"#.to_string());
        files.insert("requirements.txt".to_string(), "Django==5.0\n".to_string());
        files.insert("go.mod".to_string(), "require github.com/gin-gonic/gin v1".to_string());
        let found = detect_frameworks(&files);
        assert!(found.contains(&"Next.js".to_string()));
        assert!(found.contains(&"Express".to_string()));
        assert!(found.contains(&"Django".to_string()));
        assert!(found.contains(&"Go (Gin)".to_string()));
        let compose = "services:\n  web:\n    image: shop\n    ports:\n      - \"3000:3000\"\n      - 127.0.0.1:9229:9229\n  db:\n    ports:\n      - '5432:5432/tcp'\nvolumes:\n  data:\n";
        assert_eq!(compose_ports(compose), vec![("web".into(), 3000, 3000), ("web".into(), 9229, 9229), ("db".into(), 5432, 5432)]);
    }
}
