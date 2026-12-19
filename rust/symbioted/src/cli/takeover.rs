use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

pub const NFT_TABLE: &str = "symbiote";
pub const PF_ANCHOR: &str = "com.apple/250.SymbioteTakeover";
pub const COMMENT: &str = "symbiote-takeover";
pub const WIN_RULE: &str = "Symbiote proxy";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Capture {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Step {
    pub desc: String,
    pub cmd: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    pub privileged: bool,
    pub optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<Capture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove: Option<String>,
}

impl Step {
    pub fn new(desc: impl Into<String>, cmd: &[&str]) -> Self {
        Self { desc: desc.into(), cmd: cmd.iter().map(|part| part.to_string()).collect(), ..Self::default() }
    }

    pub fn owned(desc: impl Into<String>, cmd: Vec<String>) -> Self {
        Self { desc: desc.into(), cmd, ..Self::default() }
    }

    pub fn root(mut self) -> Self {
        self.privileged = true;
        self
    }

    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    pub fn input(mut self, text: String) -> Self {
        self.input = Some(text);
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Persist {
    pub kind: String,
    pub file: Option<String>,
    pub content: Option<String>,
    pub anchor: Option<String>,
    pub commands: Vec<Vec<String>>,
    pub stop: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct LineChange {
    pub line: usize,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct DockerPlan {
    pub name: String,
    pub service: Option<String>,
    pub container_port: Option<u16>,
    pub compose_file: Option<String>,
    pub compose_changes: Vec<LineChange>,
    pub recreate: Option<String>,
    pub advice: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Plan {
    pub mechanism: String,
    pub platform: String,
    pub public_port: u16,
    pub proxy_port: u16,
    pub upstream_port: u16,
    pub upstream: String,
    pub apply: Vec<Step>,
    pub undo: Vec<Step>,
    pub verify: Option<Step>,
    pub persist: Option<Persist>,
    pub manual: Vec<String>,
    pub restore: Vec<String>,
    pub docker: Option<DockerPlan>,
    pub summary: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firewall {
    Nft,
    Iptables { ipv6: bool },
    None,
}

#[derive(Debug, Clone, Default)]
pub struct DockerInput {
    pub name: String,
    pub service: Option<String>,
    pub container_port: Option<u16>,
    pub compose_file: Option<String>,
    pub compose_text: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PlanInput {
    pub platform: String,
    pub public_port: u32,
    pub proxy_port: u32,
    pub private_port: Option<u32>,
    pub firewall: Firewall,
    pub docker: Option<DockerInput>,
}

pub fn port(value: u32, label: &str) -> anyhow::Result<u16> {
    if (1..=65535).contains(&value) {
        Ok(value as u16)
    } else {
        anyhow::bail!("{label} must be a TCP port between 1 and 65535")
    }
}

pub fn parse_port(text: &str, label: &str) -> anyhow::Result<u16> {
    let value: u32 = text.trim().parse().map_err(|_| anyhow::anyhow!("{label} must be a TCP port between 1 and 65535"))?;
    port(value, label)
}

pub fn nft_script(public_port: u16, proxy_port: u16) -> String {
    [
        format!("table inet {NFT_TABLE} {{}}"),
        format!("delete table inet {NFT_TABLE}"),
        format!("table inet {NFT_TABLE} {{"),
        "\tchain prerouting {".into(),
        "\t\ttype nat hook prerouting priority -110; policy accept;".into(),
        format!("\t\tiifname != \"lo\" tcp dport {public_port} redirect to :{proxy_port} comment \"{COMMENT}\""),
        "\t}".into(),
        "}".into(),
        String::new(),
    ]
    .join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Insert,
    Check,
    Delete,
}

pub fn iptables_rule(bin: &str, action: RuleAction, public_port: u16, proxy_port: u16) -> Vec<String> {
    let mut out = vec![bin.to_string(), "-t".into(), "nat".into()];
    match action {
        RuleAction::Insert => out.extend(["-I", "PREROUTING", "1"].map(String::from)),
        RuleAction::Check => out.extend(["-C", "PREROUTING"].map(String::from)),
        RuleAction::Delete => out.extend(["-D", "PREROUTING"].map(String::from)),
    }
    out.extend(
        ["!", "-i", "lo", "-p", "tcp", "--dport"].map(String::from),
    );
    out.push(public_port.to_string());
    out.extend(["-m", "comment", "--comment", COMMENT, "-j", "REDIRECT", "--to-ports"].map(String::from));
    out.push(proxy_port.to_string());
    out
}

pub fn pf_rules(public_port: u16, proxy_port: u16) -> String {
    [
        format!("rdr pass on ! lo0 inet proto tcp from any to any port {public_port} -> 127.0.0.1 port {proxy_port}"),
        format!("rdr pass on ! lo0 inet6 proto tcp from any to any port {public_port} -> ::1 port {proxy_port}"),
        String::new(),
    ]
    .join("\n")
}

fn linux_plan(public_port: u16, proxy_port: u16, firewall: Firewall) -> anyhow::Result<Plan> {
    match firewall {
        Firewall::Nft => {
            let script = nft_script(public_port, proxy_port);
            Ok(Plan {
                mechanism: "nftables".into(),
                apply: vec![Step::new(format!("Redirect external TCP {public_port} to the Symbiote proxy on {proxy_port}"), &["nft", "-f", "-"]).root().input(script.clone())],
                undo: vec![Step::new(format!("Remove the nftables table inet {NFT_TABLE}"), &["nft", "delete", "table", "inet", NFT_TABLE]).root().optional()],
                verify: Some(Step::new("List the Symbiote table", &["nft", "list", "table", "inet", NFT_TABLE]).root()),
                persist: Some(Persist { kind: "nft".into(), file: Some("/etc/symbiote/takeover.nft".into()), content: Some(script), ..Persist::default() }),
                ..Plan::default()
            })
        }
        Firewall::Iptables { ipv6 } => {
            let bins: &[&str] = if ipv6 { &["iptables", "ip6tables"] } else { &["iptables"] };
            Ok(Plan {
                mechanism: "iptables".into(),
                apply: bins
                    .iter()
                    .map(|bin| Step::owned(format!("{bin}: redirect external TCP {public_port} to {proxy_port}"), iptables_rule(bin, RuleAction::Insert, public_port, proxy_port)).root())
                    .collect(),
                undo: bins
                    .iter()
                    .map(|bin| Step::owned(format!("{bin}: remove the Symbiote redirect"), iptables_rule(bin, RuleAction::Delete, public_port, proxy_port)).root().optional())
                    .collect(),
                verify: Some(Step::owned("Check the redirect", iptables_rule("iptables", RuleAction::Check, public_port, proxy_port)).root()),
                persist: Some(Persist {
                    kind: "iptables".into(),
                    commands: bins.iter().map(|bin| iptables_rule(bin, RuleAction::Insert, public_port, proxy_port)).collect(),
                    stop: bins.iter().map(|bin| iptables_rule(bin, RuleAction::Delete, public_port, proxy_port)).collect(),
                    ..Persist::default()
                }),
                ..Plan::default()
            })
        }
        Firewall::None => anyhow::bail!("No supported firewall found. Install nftables or iptables."),
    }
}

fn mac_plan(public_port: u16, proxy_port: u16) -> Plan {
    let rules = pf_rules(public_port, proxy_port);
    let mut enable = Step::new("Enable pf and keep a reference token for undo", &["pfctl", "-E"]).root();
    enable.capture = Some(Capture { name: "pfToken".into(), pattern: r"Token\s*:\s*(\d+)".into() });
    let mut release = Step::new("Release the pf enable reference taken by Symbiote", &["pfctl", "-X", "{pfToken}"]).root().optional();
    release.requires = Some("pfToken".into());
    Plan {
        mechanism: "pf".into(),
        apply: vec![
            Step::new(format!("Load the pf anchor {PF_ANCHOR} that redirects TCP {public_port} to {proxy_port}"), &["pfctl", "-a", PF_ANCHOR, "-f", "-"]).root().input(rules.clone()),
            enable,
        ],
        undo: vec![Step::new(format!("Flush the pf anchor {PF_ANCHOR}"), &["pfctl", "-a", PF_ANCHOR, "-F", "all"]).root().optional(), release],
        verify: Some(Step::new("Show the anchor", &["pfctl", "-a", PF_ANCHOR, "-s", "nat"]).root()),
        persist: Some(Persist { kind: "pf".into(), file: Some("/etc/symbiote/takeover.pf".into()), content: Some(rules), anchor: Some(PF_ANCHOR.into()), ..Persist::default() }),
        ..Plan::default()
    }
}

pub fn windows_plan(public_port: u16, private_port: u16) -> anyhow::Result<Plan> {
    if public_port == private_port {
        anyhow::bail!("The private port must differ from the public port");
    }
    Ok(Plan {
        mechanism: "rebind".into(),
        manual: vec![
            format!("Stop the backend and start it on 127.0.0.1:{private_port} instead of port {public_port}."),
            format!("Most frameworks read the port from the environment, for example: set PORT={private_port} and HOST=127.0.0.1."),
            format!("Symbiote's proxy then listens on port {public_port} and forwards clean traffic to 127.0.0.1:{private_port}."),
        ],
        apply: vec![Step::owned(
            format!("Allow inbound TCP {public_port} to the Symbiote proxy in Windows Firewall"),
            ["netsh", "advfirewall", "firewall", "add", "rule"]
                .iter()
                .map(|s| s.to_string())
                .chain([format!("name={WIN_RULE}"), "dir=in".into(), "action=allow".into(), "protocol=TCP".into(), format!("localport={public_port}")])
                .collect(),
        )
        .root()
        .optional()],
        undo: vec![Step::owned(
            "Remove the Symbiote Windows Firewall rule",
            ["netsh", "advfirewall", "firewall", "delete", "rule"].iter().map(|s| s.to_string()).chain([format!("name={WIN_RULE}")]).collect(),
        )
        .root()
        .optional()],
        restore: vec![format!("Move the backend back to port {public_port} after Symbiote releases it.")],
        ..Plan::default()
    })
}

fn port_line() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^(\s*-\s*)(["']?)(?:(0\.0\.0\.0|\[::\]|::):)?(\d{1,5}):(\d{1,5})(/tcp)?(["']?)(\s*(?:#.*)?)$"#).expect("static compose port pattern")
    })
}

pub struct ComposeEdit {
    pub changed: bool,
    pub changes: Vec<LineChange>,
    pub text: String,
}

pub fn compose_edit(text: &str, public_port: u16, container_port: Option<u16>) -> ComposeEdit {
    let mut changes = Vec::new();
    let out: Vec<String> = text
        .split('\n')
        .enumerate()
        .map(|(index, line)| {
            let Some(m) = port_line().captures(line) else { return line.to_string() };
            let quote = m.get(2).map_or("", |g| g.as_str());
            let close = m.get(7).map_or("", |g| g.as_str());
            if quote != close {
                return line.to_string();
            }
            let host_port: u32 = m.get(4).and_then(|g| g.as_str().parse().ok()).unwrap_or(0);
            let target: u32 = m.get(5).and_then(|g| g.as_str().parse().ok()).unwrap_or(0);
            if host_port != u32::from(public_port) {
                return line.to_string();
            }
            if let Some(cp) = container_port {
                if target != u32::from(cp) {
                    return line.to_string();
                }
            }
            let q = if quote.is_empty() { "\"" } else { quote };
            let next = format!(
                "{}{q}127.0.0.1:{}:{}{}{q}{}",
                m.get(1).map_or("", |g| g.as_str()),
                m.get(4).map_or("", |g| g.as_str()),
                m.get(5).map_or("", |g| g.as_str()),
                m.get(6).map_or("", |g| g.as_str()),
                m.get(8).map_or("", |g| g.as_str()),
            );
            changes.push(LineChange { line: index + 1, before: line.to_string(), after: next.clone() });
            next
        })
        .collect();
    ComposeEdit { changed: !changes.is_empty(), changes, text: out.join("\n") }
}

pub fn docker_run_advice(public_port: u16, container_port: Option<u16>, name: &str) -> Vec<String> {
    let target = container_port.unwrap_or(public_port);
    let who = if name.is_empty() { "the container" } else { name };
    vec![
        format!("Recreate {who} with -p 127.0.0.1:{public_port}:{target} instead of -p {public_port}:{target}"),
        "so the container is only reachable from this host and every outside request passes through Symbiote.".into(),
    ]
}

pub fn plan_takeover(input: &PlanInput) -> anyhow::Result<Plan> {
    let public_port = port(input.public_port, "public port")?;
    let mut plan = match input.platform.as_str() {
        "linux" => {
            let proxy_port = port(input.proxy_port, "proxy port")?;
            let mut plan = linux_plan(public_port, proxy_port, input.firewall)?;
            plan.proxy_port = proxy_port;
            plan.upstream_port = public_port;
            plan
        }
        "macos" => {
            let proxy_port = port(input.proxy_port, "proxy port")?;
            let mut plan = mac_plan(public_port, proxy_port);
            plan.proxy_port = proxy_port;
            plan.upstream_port = public_port;
            plan
        }
        "windows" => {
            let private = port(input.private_port.unwrap_or(u32::from(public_port) + 10000), "private port")?;
            let mut plan = windows_plan(public_port, private)?;
            plan.proxy_port = public_port;
            plan.upstream_port = private;
            plan
        }
        other => anyhow::bail!("Port takeover is not supported on {other}"),
    };
    plan.platform = input.platform.clone();
    plan.public_port = public_port;
    plan.upstream = format!("http://127.0.0.1:{}", plan.upstream_port);
    if let Some(docker) = &input.docker {
        let mut out = DockerPlan { name: docker.name.clone(), service: docker.service.clone(), container_port: docker.container_port, ..DockerPlan::default() };
        match (&docker.compose_file, &docker.compose_text) {
            (Some(file), Some(text)) => {
                let edit = compose_edit(text, public_port, docker.container_port);
                out.compose_changes = edit.changes;
                out.compose_file = Some(file.clone());
                out.recreate = Some(match &docker.service {
                    Some(service) => format!("docker compose -f {} up -d {}", quote_arg(file), quote_arg(service)),
                    None => format!("docker compose -f {} up -d", quote_arg(file)),
                });
            }
            _ => out.advice = docker_run_advice(public_port, docker.container_port, &docker.name),
        }
        plan.docker = Some(out);
    }
    plan.summary = summarize(&plan);
    Ok(plan)
}

fn summarize(plan: &Plan) -> Vec<String> {
    let mut lines = Vec::new();
    if plan.mechanism == "rebind" {
        lines.push(format!("The backend moves to 127.0.0.1:{}; Symbiote's proxy takes public port {}.", plan.upstream_port, plan.public_port));
    } else {
        lines.push(format!("Outside traffic to port {} is redirected to the Symbiote proxy on port {} ({}).", plan.public_port, plan.proxy_port, plan.mechanism));
        lines.push(format!("Traffic from this host is not redirected, so the proxy reaches the backend at {}.", plan.upstream));
        lines.push("No application code or configuration changes.".into());
    }
    if let Some(docker) = &plan.docker {
        if !docker.compose_changes.is_empty() {
            lines.push(format!(
                "Docker: {} publishes the port on 127.0.0.1 only ({} line change).",
                docker.compose_file.as_deref().unwrap_or("the compose file"),
                docker.compose_changes.len()
            ));
        } else {
            lines.extend(docker.advice.iter().cloned());
        }
    }
    lines
}

pub fn quote_arg(arg: &str) -> String {
    let safe = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn substitute(cmd: &[String], captures: &BTreeMap<String, String>) -> Vec<String> {
    cmd.iter()
        .map(|part| {
            let mut out = part.clone();
            for (name, value) in captures {
                out = out.replace(&format!("{{{name}}}"), value);
            }
            out
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct Ctx {
    pub is_root: bool,
    pub platform: String,
    pub dry_run: bool,
    pub captures: BTreeMap<String, String>,
}

fn with_privilege(cmd: Vec<String>, step: &Step, ctx: &Ctx) -> Vec<String> {
    if !step.privileged || ctx.is_root || ctx.platform == "windows" {
        return cmd;
    }
    let mut out = vec!["sudo".to_string()];
    out.extend(cmd);
    out
}

pub fn render_step(step: &Step, ctx: &Ctx) -> String {
    if let Some(path) = &step.remove {
        return format!("remove {}", quote_arg(path));
    }
    let cmd = with_privilege(substitute(&step.cmd, &ctx.captures), step, ctx);
    let line = cmd.iter().map(|part| quote_arg(part)).collect::<Vec<_>>().join(" ");
    match &step.input {
        None => line,
        Some(input) => format!("{line} <<'EOF'\n{}\nEOF", input.trim_end_matches('\n')),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExecOut {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Default)]
pub struct StepResult {
    pub step: String,
    pub ok: bool,
    pub skipped: bool,
    pub command: Option<String>,
    pub status: i32,
    pub stderr: String,
}

#[derive(Debug, Clone, Default)]
pub struct RunResult {
    pub ok: bool,
    pub captures: BTreeMap<String, String>,
    pub results: Vec<StepResult>,
    pub failed: Option<String>,
}

pub fn default_exec(cmd: &[String], input: Option<&str>) -> ExecOut {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let Some((program, args)) = cmd.split_first() else {
        return ExecOut { status: 127, stderr: "empty command".into(), ..ExecOut::default() };
    };
    let mut command = Command::new(program);
    command.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if input.is_some() { Stdio::piped() } else { Stdio::inherit() });
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => return ExecOut { status: 127, stderr: err.to_string(), ..ExecOut::default() },
    };
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let _ = stdin.write_all(text.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => ExecOut {
            status: out.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Err(err) => ExecOut { status: 127, stderr: err.to_string(), ..ExecOut::default() },
    }
}

pub fn run_steps(steps: &[Step], ctx: &Ctx, exec: &mut dyn FnMut(&[String], Option<&str>) -> ExecOut) -> RunResult {
    let mut captures = ctx.captures.clone();
    let mut results = Vec::new();
    for step in steps {
        if let Some(required) = &step.requires {
            if !captures.contains_key(required) {
                results.push(StepResult { step: step.desc.clone(), skipped: true, ok: true, ..StepResult::default() });
                continue;
            }
        }
        let local = Ctx { captures: captures.clone(), ..ctx.clone() };
        if ctx.dry_run {
            results.push(StepResult { step: step.desc.clone(), ok: true, command: Some(render_step(step, &local)), ..StepResult::default() });
            continue;
        }
        if let Some(path) = &step.remove {
            let _ = std::fs::remove_file(path);
            results.push(StepResult { step: step.desc.clone(), ok: true, ..StepResult::default() });
            continue;
        }
        let cmd = with_privilege(substitute(&step.cmd, &captures), step, &local);
        let out = exec(&cmd, step.input.as_deref());
        let ok = out.status == 0;
        if ok {
            if let Some(capture) = &step.capture {
                if let Ok(re) = Regex::new(&capture.pattern) {
                    let text = format!("{}\n{}", out.stdout, out.stderr);
                    if let Some(value) = re.captures(&text).and_then(|m| m.get(1)) {
                        captures.insert(capture.name.clone(), value.as_str().to_string());
                    }
                }
            }
        }
        let stderr: String = out.stderr.trim().chars().take(500).collect();
        results.push(StepResult { step: step.desc.clone(), ok, status: out.status, stderr, ..StepResult::default() });
        if !ok && !step.optional {
            return RunResult { ok: false, captures, results, failed: Some(step.desc.clone()) };
        }
    }
    RunResult { ok: true, captures, results, failed: None }
}

pub struct AppliedEdit {
    pub file: PathBuf,
    pub backup: PathBuf,
    pub changes: Vec<LineChange>,
}

pub fn apply_compose_edit(file: &Path, plan: &Plan, backup_dir: &Path) -> anyhow::Result<Option<AppliedEdit>> {
    let text = std::fs::read_to_string(file)?;
    let edit = compose_edit(&text, plan.public_port, plan.docker.as_ref().and_then(|d| d.container_port));
    if !edit.changed {
        return Ok(None);
    }
    super::state::create_private_dir(backup_dir)?;
    let base = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "compose.yml".into());
    let backup = backup_dir.join(format!("{base}.{}.bak", chrono::Utc::now().timestamp_millis()));
    super::state::write_private(&backup, text.as_bytes())?;
    std::fs::write(file, edit.text)?;
    Ok(Some(AppliedEdit { file: file.to_path_buf(), backup, changes: edit.changes }))
}

pub fn restore_backup(file: &str, backup: &str, dry_run: bool) -> Result<String, String> {
    if dry_run {
        return Ok(format!("cp {} {}", quote_arg(backup), quote_arg(file)));
    }
    if !Path::new(backup).is_file() {
        return Err(format!("backup {backup} is missing"));
    }
    std::fs::copy(backup, file).map(|_| String::new()).map_err(|err| err.to_string())
}

pub fn current_platform() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "other"
    }
}

pub fn detect_firewall() -> Firewall {
    use super::paths::which;
    match current_platform() {
        "linux" if which("nft").is_some() => Firewall::Nft,
        "linux" if which("iptables").is_some() => Firewall::Iptables { ipv6: which("ip6tables").is_some() },
        _ => Firewall::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(platform: &str, public_port: u32, proxy_port: u32, firewall: Firewall) -> PlanInput {
        PlanInput { platform: platform.into(), public_port, proxy_port, private_port: None, firewall, docker: None }
    }

    #[test]
    fn nftables_takeover_redirects_only_external_traffic_and_is_idempotent() {
        let script = nft_script(3000, 8081);
        assert!(script.starts_with("table inet symbiote {}\ndelete table inet symbiote\n"));
        assert!(script.contains("type nat hook prerouting priority -110; policy accept;"));
        assert!(script.contains("iifname != \"lo\" tcp dport 3000 redirect to :8081"));
        assert!(!script.contains("output"));
        let plan = plan_takeover(&input("linux", 3000, 8081, Firewall::Nft)).unwrap();
        assert_eq!(plan.mechanism, "nftables");
        assert_eq!(plan.upstream, "http://127.0.0.1:3000");
        assert_eq!(plan.apply[0].cmd, ["nft", "-f", "-"]);
        assert!(plan.apply[0].privileged);
        assert_eq!(plan.undo[0].cmd, ["nft", "delete", "table", "inet", "symbiote"]);
    }

    #[test]
    fn iptables_takeover_inserts_and_deletes_the_same_rule_for_both_families() {
        let plan = plan_takeover(&input("linux", 80, 8081, Firewall::Iptables { ipv6: true })).unwrap();
        assert_eq!(plan.apply.len(), 2);
        let add = &plan.apply[0].cmd;
        let del = &plan.undo[0].cmd;
        assert_eq!(&add[..6], ["iptables", "-t", "nat", "-I", "PREROUTING", "1"]);
        assert_eq!(&add[6..], &del[5..]);
        let bang = add.iter().position(|p| p == "!").unwrap();
        assert_eq!(add[bang + 2], "lo");
        assert_eq!(add.last().unwrap(), "8081");
        assert_eq!(plan.apply[1].cmd[0], "ip6tables");
        let v4 = plan_takeover(&input("linux", 80, 8081, Firewall::Iptables { ipv6: false })).unwrap();
        assert_eq!(v4.apply.len(), 1);
    }

    #[test]
    fn macos_takeover_loads_a_pf_anchor_and_releases_its_token() {
        let plan = plan_takeover(&input("macos", 3000, 8081, Firewall::None)).unwrap();
        assert_eq!(plan.mechanism, "pf");
        let rules = plan.apply[0].input.as_deref().unwrap();
        assert!(rules.contains("rdr pass on ! lo0 inet proto tcp from any to any port 3000 -> 127.0.0.1 port 8081"));
        assert!(rules.contains("inet6 proto tcp from any to any port 3000 -> ::1 port 8081"));
        assert_eq!(plan.apply[0].cmd, ["pfctl", "-a", PF_ANCHOR, "-f", "-"]);
        assert_eq!(plan.apply[1].capture.as_ref().unwrap().name, "pfToken");
        assert_eq!(plan.undo[1].cmd, ["pfctl", "-X", "{pfToken}"]);
    }

    #[test]
    fn windows_takeover_moves_the_backend_to_a_private_port() {
        let mut i = input("windows", 3000, 8081, Firewall::None);
        i.private_port = Some(13000);
        let plan = plan_takeover(&i).unwrap();
        assert_eq!(plan.mechanism, "rebind");
        assert_eq!(plan.proxy_port, 3000);
        assert_eq!(plan.upstream, "http://127.0.0.1:13000");
        assert!(plan.manual.iter().any(|l| l.contains("PORT=13000")));
        assert_eq!(plan.apply[0].cmd[0], "netsh");
        assert_eq!(plan.undo[0].cmd[3], "delete");
        assert!(windows_plan(3000, 3000).unwrap_err().to_string().contains("differ"));
    }

    #[test]
    fn ports_are_validated_before_any_command_is_generated() {
        assert!(parse_port("3000; rm -rf /", "public port").unwrap_err().to_string().contains("TCP port"));
        assert!(plan_takeover(&input("linux", 70000, 8081, Firewall::Nft)).unwrap_err().to_string().contains("TCP port"));
        assert!(plan_takeover(&input("linux", 3000, 8081, Firewall::None)).unwrap_err().to_string().contains("firewall"));
        assert!(plan_takeover(&input("linux", 0, 8081, Firewall::Nft)).is_err());
    }

    #[test]
    fn apply_and_undo_use_sudo_in_order_and_stop_on_a_required_failure() {
        let plan = plan_takeover(&input("linux", 3000, 8081, Firewall::Iptables { ipv6: true })).unwrap();
        let mut calls: Vec<Vec<String>> = Vec::new();
        let ctx = Ctx { platform: "linux".into(), ..Ctx::default() };
        let applied = run_steps(&plan.apply, &ctx, &mut |cmd, _| {
            calls.push(cmd.to_vec());
            ExecOut::default()
        });
        assert!(applied.ok);
        assert_eq!(calls.iter().map(|c| c[0].as_str()).collect::<Vec<_>>(), ["sudo", "sudo"]);
        assert_eq!(calls.iter().map(|c| c[1].as_str()).collect::<Vec<_>>(), ["iptables", "ip6tables"]);
        calls.clear();
        let root = Ctx { is_root: true, platform: "linux".into(), ..Ctx::default() };
        let undone = run_steps(&plan.undo, &root, &mut |cmd, _| {
            calls.push(cmd.to_vec());
            ExecOut::default()
        });
        assert!(undone.ok);
        assert_eq!(calls[0][0], "iptables");
        assert_eq!(calls[0][3], "-D");
        let mut failing = |_: &[String], _: Option<&str>| ExecOut { status: 1, stderr: "permission denied".into(), ..ExecOut::default() };
        let failed = run_steps(&plan.apply, &root, &mut failing);
        assert!(!failed.ok);
        assert_eq!(failed.results.len(), 1);
        let optional = run_steps(&plan.undo, &root, &mut failing);
        assert!(optional.ok);
    }

    #[test]
    fn dry_run_renders_every_command_and_executes_nothing() {
        let plan = plan_takeover(&input("linux", 3000, 8081, Firewall::Nft)).unwrap();
        let mut executed = 0;
        let steps: Vec<Step> = plan.apply.iter().chain(plan.undo.iter()).cloned().collect();
        let ctx = Ctx { dry_run: true, platform: "linux".into(), ..Ctx::default() };
        let out = run_steps(&steps, &ctx, &mut |_, _| {
            executed += 1;
            ExecOut::default()
        });
        assert_eq!(executed, 0);
        assert_eq!(out.results.len(), 2);
        let first = out.results[0].command.as_deref().unwrap();
        assert!(first.starts_with("sudo nft -f - <<'EOF'\n"));
        assert!(first.contains("redirect to :8081"));
        assert_eq!(out.results[1].command.as_deref(), Some("sudo nft delete table inet symbiote"));
    }

    #[test]
    fn the_pf_token_captured_on_apply_is_substituted_on_undo() {
        let plan = plan_takeover(&input("macos", 3000, 8081, Firewall::None)).unwrap();
        let root = Ctx { is_root: true, platform: "macos".into(), ..Ctx::default() };
        let applied = run_steps(&plan.apply, &root, &mut |cmd, _| {
            if cmd.iter().any(|p| p == "-E") {
                ExecOut { stderr: "pf enabled\nToken : 1234567\n".into(), ..ExecOut::default() }
            } else {
                ExecOut::default()
            }
        });
        assert_eq!(applied.captures.get("pfToken").map(String::as_str), Some("1234567"));
        let mut seen = Vec::new();
        let with = Ctx { captures: applied.captures.clone(), ..root.clone() };
        run_steps(&plan.undo, &with, &mut |cmd, _| {
            seen.push(cmd.to_vec());
            ExecOut::default()
        });
        assert_eq!(seen[1], ["pfctl", "-X", "1234567"]);
        let skipped = run_steps(&plan.undo, &root, &mut |_, _| ExecOut::default());
        assert!(skipped.results[1].skipped);
    }

    #[test]
    fn compose_edit_publishes_on_loopback_and_can_be_undone() {
        let compose = "services:\n  web:\n    ports:\n      - \"3000:3000\"\n      - 9229:9229\n  db:\n    ports:\n      - '127.0.0.1:5432:5432'\n";
        let edit = compose_edit(compose, 3000, Some(3000));
        assert!(edit.changed);
        assert_eq!(edit.changes.len(), 1);
        assert!(edit.text.contains("- \"127.0.0.1:3000:3000\""));
        assert!(edit.text.contains("- 9229:9229"));
        assert!(!compose_edit(&edit.text, 3000, None).changed);
        assert!(compose_edit("    - 0.0.0.0:8080:80/tcp", 8080, None).text.contains("- \"127.0.0.1:8080:80/tcp\""));
        assert!(!compose_edit("    - \"3000:3000'", 3000, None).changed);

        let dir = std::env::temp_dir().join(format!("symbiote-compose-{}", symbiote_core::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("docker-compose.yml");
        std::fs::write(&file, compose).unwrap();
        let mut i = input("linux", 3000, 8081, Firewall::Nft);
        i.docker = Some(DockerInput {
            name: "web-1".into(),
            service: Some("web".into()),
            container_port: Some(3000),
            compose_file: Some(file.to_string_lossy().into_owned()),
            compose_text: Some(compose.into()),
        });
        let plan = plan_takeover(&i).unwrap();
        let docker = plan.docker.as_ref().unwrap();
        assert_eq!(docker.compose_changes.len(), 1);
        assert!(docker.recreate.as_deref().unwrap().ends_with("up -d web"));
        assert!(plan.summary.iter().any(|l| l.contains("127.0.0.1 only")));
        let change = apply_compose_edit(&file, &plan, &dir.join("backups")).unwrap().unwrap();
        assert_ne!(std::fs::read_to_string(&file).unwrap(), compose);
        let file_s = change.file.to_string_lossy().into_owned();
        let backup_s = change.backup.to_string_lossy().into_owned();
        assert!(restore_backup(&file_s, &backup_s, true).unwrap().starts_with("cp "));
        assert_ne!(std::fs::read_to_string(&file).unwrap(), compose);
        restore_backup(&file_s, &backup_s, false).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), compose);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn plans_survive_a_round_trip_through_the_state_file() {
        let plan = plan_takeover(&input("macos", 3000, 8081, Firewall::None)).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        let back: Plan = serde_json::from_str(&text).unwrap();
        assert_eq!(back, plan);
        assert_eq!(quote_arg("a b"), "'a b'");
        assert_eq!(quote_arg("it's"), "'it'\\''s'");
        assert_eq!(quote_arg("/usr/bin/x"), "/usr/bin/x");
    }
}
