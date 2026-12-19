use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use futures_util::stream::{self, BoxStream, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdout, Command};

pub const MCP_SERVER: &str = "symbiote";
pub const MAX_OUTPUT: usize = 4 * 1024 * 1024;

pub const DENIED_CLAUDE_TOOLS: &[&str] = &[
    "Bash", "BashOutput", "KillShell", "PowerShell", "Edit", "MultiEdit", "Write", "NotebookEdit", "Read", "Glob", "Grep", "LS", "WebFetch",
    "WebSearch", "Task", "Agent", "TodoWrite", "Skill", "SlashCommand", "ExitPlanMode",
];
pub const DENIED_GEMINI_TOOLS: &[&str] = &[
    "run_shell_command", "write_file", "replace", "read_file", "read_many_files", "list_directory", "glob", "search_file_content", "web_fetch",
    "google_web_search", "save_memory",
];
pub const PASS_ENV: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ", "TMPDIR", "SystemRoot", "APPDATA", "LOCALAPPDATA", "USERPROFILE"];

struct KindMeta {
    bin: &'static str,
    key_env: &'static str,
    home_env: &'static str,
}

fn kind_meta(kind: &str) -> Option<KindMeta> {
    match kind {
        "claude-code" => Some(KindMeta { bin: "claude", key_env: "ANTHROPIC_API_KEY", home_env: "CLAUDE_CONFIG_DIR" }),
        "codex" => Some(KindMeta { bin: "codex", key_env: "OPENAI_API_KEY", home_env: "CODEX_HOME" }),
        "gemini-cli" => Some(KindMeta { bin: "gemini", key_env: "GEMINI_API_KEY", home_env: "HOME" }),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentOptions {
    pub kind: String,
    pub binary: String,
    pub config_dir: String,
    pub max_turns: u64,
    pub timeout: Duration,
}

fn positive(value: &Value) -> Option<u64> {
    symbiote_ai::limits::positive_int(value)
}

pub fn agent_options(kind: &str, options: &Value) -> AgentOptions {
    let raw = &options["agent"];
    let binary = raw["binary"].as_str().map(str::trim).filter(|b| !b.is_empty()).map(str::to_string);
    AgentOptions {
        kind: kind.to_string(),
        binary: binary.or_else(|| kind_meta(kind).map(|m| m.bin.to_string())).unwrap_or_default(),
        config_dir: raw["configDir"].as_str().map(str::trim).unwrap_or("").to_string(),
        max_turns: positive(&raw["maxTurns"]).map(|n| n.min(50)).unwrap_or(6),
        timeout: Duration::from_secs(positive(&raw["timeoutSec"]).map(|n| n.min(1800)).unwrap_or(180)),
    }
}

pub fn scrub_env<I: IntoIterator<Item = (String, String)>>(source: I, extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = source
        .into_iter()
        .filter(|(key, value)| PASS_ENV.contains(&key.as_str()) && !value.is_empty())
        .collect();
    env.insert("TERM".into(), "dumb".into());
    env.insert("NO_COLOR".into(), "1".into());
    env.insert("CI".into(), "1".into());
    for (key, value) in extra {
        if !value.is_empty() {
            env.insert((*key).to_string(), (*value).to_string());
        }
    }
    env
}

pub fn agent_env<I: IntoIterator<Item = (String, String)>>(opts: &AgentOptions, api_key: &str, source: I) -> BTreeMap<String, String> {
    let mut extra = vec![("DISABLE_AUTOUPDATER", "1")];
    if let Some(meta) = kind_meta(&opts.kind) {
        if !opts.config_dir.is_empty() {
            extra.push((meta.home_env, opts.config_dir.as_str()));
        }
        if !api_key.is_empty() {
            extra.push((meta.key_env, api_key));
        }
    }
    scrub_env(source, &extra)
}

#[derive(Debug, Clone)]
pub struct Workspace {
    pub work: PathBuf,
    pub mcp_json: PathBuf,
    pub wrapper: PathBuf,
}

fn quote_sh(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn write_private(path: &Path, body: &[u8], mode: u32) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    std::io::Write::write_all(&mut file, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn make_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn clean_id(id: &str) -> String {
    let cleaned: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(64).collect();
    if cleaned.is_empty() { "adhoc".into() } else { cleaned }
}

pub fn prepare_workspace(base_dir: &Path, config_id: &str, mcp_binary: &Path, data_dir: &str, token: &str, core_url: Option<&str>) -> std::io::Result<Workspace> {
    let home = base_dir.join("agents").join(clean_id(config_id));
    let work = home.join("work");
    make_dir(&home)?;
    make_dir(&work)?;
    let mut env = BTreeMap::new();
    env.insert("DATA_DIR".to_string(), data_dir.to_string());
    env.insert("SYMBIOTE_MCP_TOKEN".to_string(), token.to_string());
    env.insert("SYMBIOTE_SAMPLING_BRIDGE".to_string(), "off".to_string());
    if let Some(url) = core_url.filter(|u| !u.is_empty()) {
        env.insert("SYMBIOTE_CORE_URL".to_string(), url.to_string());
    }
    let binary = mcp_binary.to_string_lossy().into_owned();
    let mcp_json = home.join("mcp.json");
    let config = json!({"mcpServers": {MCP_SERVER: {"type": "stdio", "command": binary, "args": ["mcp"], "env": env}}});
    write_private(&mcp_json, config.to_string().as_bytes(), 0o600)?;
    let (wrapper, body) = if cfg!(windows) {
        let sets: String = env.iter().map(|(k, v)| format!("set \"{k}={v}\"\r\n")).collect();
        (home.join("symbiote-mcp.cmd"), format!("@echo off\r\n{sets}\"{binary}\" mcp\r\n"))
    } else {
        let exports: String = env.iter().map(|(k, v)| format!("export {k}={}\n", quote_sh(v))).collect();
        (home.join("symbiote-mcp.sh"), format!("#!/bin/sh\n{exports}exec {} mcp\n", quote_sh(&binary)))
    };
    write_private(&wrapper, body.as_bytes(), 0o700)?;
    Ok(Workspace { work, mcp_json, wrapper })
}

pub fn write_gemini_settings(work: &Path, wrapper: &Path) -> std::io::Result<()> {
    let dir = work.join(".gemini");
    make_dir(&dir)?;
    let settings = json!({
        "mcpServers": {MCP_SERVER: {"command": wrapper.to_string_lossy(), "args": [], "trust": true}},
        "excludeTools": DENIED_GEMINI_TOOLS,
        "allowMCPServers": [MCP_SERVER],
    });
    write_private(&dir.join("settings.json"), settings.to_string().as_bytes(), 0o600)
}

#[derive(Debug, Clone, Default)]
pub struct ArgSpec<'a> {
    pub model: &'a str,
    pub max_turns: u64,
    pub system: &'a str,
    pub stream: bool,
    pub mcp_json: &'a str,
    pub wrapper: &'a str,
    pub budget_usd: Option<f64>,
}

pub fn build_args(kind: &str, spec: &ArgSpec<'_>) -> Result<Vec<String>, String> {
    let s = |v: &str| v.to_string();
    match kind {
        "claude-code" => {
            let mut args = vec![s("-p"), s("--output-format"), s(if spec.stream { "stream-json" } else { "json" })];
            if spec.stream {
                args.extend([s("--verbose"), s("--include-partial-messages")]);
            }
            if !spec.model.is_empty() {
                args.extend([s("--model"), s(spec.model)]);
            }
            args.extend([
                s("--max-turns"),
                spec.max_turns.to_string(),
                s("--mcp-config"),
                s(spec.mcp_json),
                s("--strict-mcp-config"),
                s("--tools"),
                String::new(),
                s("--allowedTools"),
                format!("mcp__{MCP_SERVER}"),
                s("--disallowedTools"),
                DENIED_CLAUDE_TOOLS.join(","),
                s("--permission-mode"),
                s("dontAsk"),
                s("--setting-sources"),
                String::new(),
                s("--disable-slash-commands"),
                s("--no-session-persistence"),
            ]);
            if !spec.system.is_empty() {
                args.extend([s("--system-prompt"), s(spec.system)]);
            }
            if let Some(budget) = spec.budget_usd {
                args.extend([s("--max-budget-usd"), format!("{:.2}", budget.max(0.01))]);
            }
            Ok(args)
        }
        "codex" => {
            let mut args = vec![
                s("exec"),
                s("--json"),
                s("--sandbox"),
                s("read-only"),
                s("--skip-git-repo-check"),
                s("-c"),
                format!("mcp_servers.{MCP_SERVER}.command={}", Value::String(spec.wrapper.to_string())),
                s("-c"),
                format!("mcp_servers.{MCP_SERVER}.args=[]"),
            ];
            if !spec.model.is_empty() {
                args.extend([s("-m"), s(spec.model)]);
            }
            args.push(s("-"));
            Ok(args)
        }
        "gemini-cli" => {
            let mut args = vec![s("--output-format"), s("json"), s("--allowed-mcp-server-names"), s(MCP_SERVER)];
            if !spec.model.is_empty() {
                args.extend([s("-m"), s(spec.model)]);
            }
            Ok(args)
        }
        other => Err(format!("unknown agent kind {other}")),
    }
}

pub fn prompt_for(kind: &str, system: &str, user: &str) -> String {
    if kind == "claude-code" || system.is_empty() {
        user.to_string()
    } else {
        format!("{system}\n\n{user}")
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentOut {
    pub text: String,
    pub input: u64,
    pub output: u64,
    pub cost: Option<f64>,
    pub estimated: bool,
    pub model: Option<String>,
}

fn n(value: &Value) -> u64 {
    value.as_u64().or_else(|| value.as_f64().filter(|f| f.is_finite() && *f > 0.0).map(|f| f as u64)).unwrap_or(0)
}

pub fn parse_claude_json(stdout: &str) -> Result<AgentOut, String> {
    let mut data: Option<Value> = None;
    for line in stdout.trim().lines().rev() {
        if let Ok(parsed) = serde_json::from_str::<Value>(line) {
            if parsed["type"] == "result" || parsed.get("result").is_some() {
                data = Some(parsed);
                break;
            }
        }
    }
    let data = match data {
        Some(d) => d,
        None => serde_json::from_str::<Value>(stdout).map_err(|_| "Claude Code returned output that is not JSON".to_string())?,
    };
    let usage = &data["usage"];
    let out = AgentOut {
        text: data["result"].as_str().unwrap_or("").to_string(),
        input: n(&usage["input_tokens"]) + n(&usage["cache_creation_input_tokens"]) + n(&usage["cache_read_input_tokens"]),
        output: n(&usage["output_tokens"]),
        cost: data["total_cost_usd"].as_f64().filter(|c| c.is_finite()),
        estimated: !usage.is_object(),
        model: data["modelUsage"].as_object().and_then(|m| m.keys().next().cloned()),
    };
    let subtype = data["subtype"].as_str().unwrap_or("");
    if data["is_error"] == true || subtype.starts_with("error") {
        let why = if !out.text.is_empty() {
            out.text.clone()
        } else if let Some(api) = data["api_error"].as_str() {
            api.to_string()
        } else if !subtype.is_empty() {
            subtype.to_string()
        } else {
            "error".to_string()
        };
        return Err(format!("Claude Code: {why}").chars().take(400).collect());
    }
    Ok(out)
}

pub fn parse_codex_jsonl(stdout: &str) -> Result<AgentOut, String> {
    let mut out = AgentOut { estimated: true, ..AgentOut::default() };
    let mut error: Option<String> = None;
    for line in stdout.lines() {
        let Ok(ev) = serde_json::from_str::<Value>(line.trim()) else { continue };
        let item = &ev["item"];
        if ev["type"] == "item.completed" && (item["type"] == "agent_message" || item["item_type"] == "assistant_message") {
            if let Some(text) = item["text"].as_str() {
                out.text = text.to_string();
            }
        }
        if ev["msg"]["type"] == "agent_message" {
            if let Some(text) = ev["msg"]["message"].as_str() {
                out.text = text.to_string();
            }
        }
        let usage = if ev["type"] == "turn.completed" {
            Some(&ev["usage"])
        } else if ev["msg"]["type"] == "token_count" {
            Some(if ev["msg"]["info"]["total_token_usage"].is_object() { &ev["msg"]["info"]["total_token_usage"] } else { &ev["msg"] })
        } else {
            None
        };
        if let Some(u) = usage.filter(|u| u.is_object()) {
            out.input = n(&u["input_tokens"]);
            out.output = n(&u["output_tokens"]);
            out.estimated = false;
        }
        if ev["type"] == "turn.failed" || ev["type"] == "error" {
            error = Some(ev["error"]["message"].as_str().or_else(|| ev["message"].as_str()).unwrap_or("Codex failed").to_string());
        }
    }
    if out.text.is_empty() {
        if let Some(err) = error {
            return Err(format!("Codex: {err}").chars().take(400).collect());
        }
    }
    Ok(out)
}

pub fn parse_gemini_json(stdout: &str) -> Result<AgentOut, String> {
    let data = match serde_json::from_str::<Value>(stdout) {
        Ok(d) => d,
        Err(_) => match stdout.find('{').and_then(|start| serde_json::from_str::<Value>(&stdout[start..]).ok()) {
            Some(d) => d,
            None => return Ok(AgentOut { text: stdout.trim().to_string(), estimated: true, ..AgentOut::default() }),
        },
    };
    if !data["error"].is_null() {
        let message = data["error"]["message"].as_str().map(str::to_string).unwrap_or_else(|| data["error"].to_string());
        return Err(format!("Gemini CLI: {message}").chars().take(400).collect());
    }
    let mut out = AgentOut { text: data["response"].as_str().unwrap_or("").to_string(), estimated: true, ..AgentOut::default() };
    if let Some(models) = data["stats"]["models"].as_object() {
        for (name, m) in models {
            let t = &m["tokens"];
            out.input += n(if t["prompt"].is_null() { &t["input"] } else { &t["prompt"] });
            out.output += n(if t["candidates"].is_null() { &t["output"] } else { &t["candidates"] });
            out.estimated = false;
            if out.model.is_none() {
                out.model = Some(name.clone());
            }
        }
    }
    Ok(out)
}

pub fn parse_output(kind: &str, stdout: &str) -> Result<AgentOut, String> {
    match kind {
        "claude-code" => parse_claude_json(stdout),
        "codex" => parse_codex_jsonl(stdout),
        _ => parse_gemini_json(stdout),
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub kind: String,
    pub bin: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
    pub input: String,
    pub timeout: Duration,
    pub max_bytes: usize,
}

fn signal_group(pid: u32, signal: i32) {
    #[cfg(unix)]
    {
        if let Ok(pid) = i32::try_from(pid) {
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, signal);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, signal);
    }
}

#[cfg(unix)]
const SIGTERM: i32 = libc::SIGTERM;
#[cfg(unix)]
const SIGKILL: i32 = libc::SIGKILL;
#[cfg(not(unix))]
const SIGTERM: i32 = 15;
#[cfg(not(unix))]
const SIGKILL: i32 = 9;

struct Running {
    child: Child,
    pid: Option<u32>,
    stderr: tokio::task::JoinHandle<String>,
    finished: bool,
}

impl Running {
    fn stop(&mut self) {
        if let Some(pid) = self.pid {
            signal_group(pid, SIGTERM);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                signal_group(pid, SIGKILL);
            });
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(pid) = self.pid {
                signal_group(pid, SIGKILL);
            }
        }
        self.stderr.abort();
    }
}

fn launch(plan: &Plan) -> Result<(Running, ChildStdout), String> {
    let mut command = Command::new(&plan.bin);
    command
        .args(&plan.args)
        .env_clear()
        .envs(&plan.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(cwd) = &plan.cwd {
        command.current_dir(cwd);
    }
    #[cfg(unix)]
    command.process_group(0);
    let name = Path::new(&plan.bin).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_else(|| plan.kind.clone());
    let label = if plan.kind.is_empty() { name } else { plan.kind.clone() };
    let mut child = command.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            format!("{label}: the CLI was not found. Set its path in the provider form.")
        } else {
            format!("{label}: {err}")
        }
    })?;
    let pid = child.id();
    let stdout = child.stdout.take().ok_or_else(|| format!("{label}: no stdout"))?;
    let stderr_pipe = child.stderr.take();
    let stderr = tokio::spawn(async move {
        let mut text = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let mut limited = pipe.take(8192);
            let _ = limited.read_to_end(&mut text).await;
            let mut rest = limited.into_inner();
            let mut sink = [0u8; 4096];
            while matches!(rest.read(&mut sink).await, Ok(n) if n > 0) {}
        }
        String::from_utf8_lossy(&text).into_owned()
    });
    if let Some(mut stdin) = child.stdin.take() {
        let input = plan.input.clone();
        tokio::spawn(async move {
            let _ = stdin.write_all(input.as_bytes()).await;
            let _ = stdin.shutdown().await;
        });
    }
    Ok((Running { child, pid, stderr, finished: false }, stdout))
}

fn tail(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    let count = trimmed.chars().count();
    trimmed.chars().skip(count.saturating_sub(max)).collect()
}

pub async fn run(plan: &Plan) -> Result<AgentOut, String> {
    let kind = plan.kind.clone();
    let (mut running, mut stdout) = launch(plan)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    let read = async {
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > plan.max_bytes {
                        return Err(format!("{kind}: output exceeded {} bytes; the agent was stopped", plan.max_bytes));
                    }
                }
                Err(err) => return Err(format!("{kind}: {err}")),
            }
        }
    };
    let outcome = tokio::time::timeout(plan.timeout, read).await;
    match outcome {
        Err(_) => {
            running.stop();
            return Err(format!("{kind}: no answer within the time limit; the agent was stopped"));
        }
        Ok(Err(message)) => {
            running.stop();
            return Err(message);
        }
        Ok(Ok(())) => {}
    }
    let status = match tokio::time::timeout(Duration::from_secs(5), running.child.wait()).await {
        Ok(Ok(status)) => status,
        _ => {
            running.stop();
            return Err(format!("{kind}: the agent did not exit"));
        }
    };
    running.finished = true;
    let stderr = (&mut running.stderr).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&out);
    match parse_output(&kind, &text) {
        Ok(parsed) => Ok(parsed),
        Err(err) if !status.success() => {
            if stderr.trim().is_empty() {
                Err(format!("{err} (exit {})", status.code().unwrap_or(-1)))
            } else {
                Err(format!("{err}: {}", tail(&stderr, 300)))
            }
        }
        Err(err) => Err(err),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum AgentPiece {
    Text(String),
    Done(AgentOut),
}

struct StreamState {
    running: Running,
    lines: tokio::io::Lines<BufReader<ChildStdout>>,
    bytes: usize,
    saw_delta: bool,
    result: Option<Value>,
    deadline: tokio::time::Instant,
    max_bytes: usize,
    done: bool,
}

pub fn stream_claude(plan: Plan) -> BoxStream<'static, Result<AgentPiece, String>> {
    let (running, stdout) = match launch(&plan) {
        Ok(pair) => pair,
        Err(err) => return stream::once(async move { Err(err) }).boxed(),
    };
    let state = StreamState {
        running,
        lines: BufReader::new(stdout).lines(),
        bytes: 0,
        saw_delta: false,
        result: None,
        deadline: tokio::time::Instant::now() + plan.timeout,
        max_bytes: plan.max_bytes,
        done: false,
    };
    stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            let next = tokio::time::timeout_at(st.deadline, st.lines.next_line()).await;
            let line = match next {
                Err(_) => {
                    st.running.stop();
                    st.done = true;
                    return Some((Err("claude-code: no answer within the time limit; the agent was stopped".to_string()), st));
                }
                Ok(Err(err)) => {
                    st.running.stop();
                    st.done = true;
                    return Some((Err(format!("claude-code: {err}")), st));
                }
                Ok(Ok(None)) => break,
                Ok(Ok(Some(line))) => line,
            };
            st.bytes += line.len() + 1;
            if st.bytes > st.max_bytes {
                st.running.stop();
                st.done = true;
                return Some((Err(format!("claude-code: output exceeded {} bytes; the agent was stopped", st.max_bytes)), st));
            }
            let Ok(ev) = serde_json::from_str::<Value>(&line) else { continue };
            match ev["type"].as_str().unwrap_or("") {
                "stream_event" => {
                    let event = &ev["event"];
                    if event["type"] == "message_start" {
                        st.saw_delta = false;
                    }
                    if event["type"] == "content_block_delta" && event["delta"]["type"] == "text_delta" {
                        if let Some(text) = event["delta"]["text"].as_str().filter(|t| !t.is_empty()) {
                            st.saw_delta = true;
                            return Some((Ok(AgentPiece::Text(text.to_string())), st));
                        }
                    }
                }
                "assistant" if !st.saw_delta => {
                    let text: String = ev["message"]["content"]
                        .as_array()
                        .map(|blocks| blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect())
                        .unwrap_or_default();
                    if !text.is_empty() {
                        return Some((Ok(AgentPiece::Text(text)), st));
                    }
                }
                "result" => st.result = Some(ev),
                _ => {}
            }
        }
        st.done = true;
        let status = tokio::time::timeout(Duration::from_secs(5), st.running.child.wait()).await;
        st.running.finished = matches!(status, Ok(Ok(_)));
        let stderr = if st.running.finished { (&mut st.running.stderr).await.unwrap_or_default() } else { String::new() };
        let Some(result) = st.result.take() else {
            let extra = if stderr.trim().is_empty() { String::new() } else { format!(": {}", tail(&stderr, 300)) };
            return Some((Err(format!("claude-code: the stream ended without a result{extra}")), st));
        };
        let parsed = parse_claude_json(&result.to_string()).map(AgentPiece::Done);
        Some((parsed, st))
    })
    .boxed()
}

pub async fn version(bin: &str, env: &BTreeMap<String, String>) -> Result<String, String> {
    let name = Path::new(bin).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_else(|| bin.to_string());
    let plan = Plan {
        kind: String::new(),
        bin: bin.to_string(),
        args: vec!["--version".into()],
        env: env.clone(),
        cwd: None,
        input: String::new(),
        timeout: Duration::from_secs(15),
        max_bytes: 4096,
    };
    let (mut running, mut stdout) = launch(&plan)?;
    let mut out = Vec::new();
    let read = async {
        let mut buf = [0u8; 1024];
        while let Ok(n) = stdout.read(&mut buf).await {
            if n == 0 || out.len() > 4096 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
    };
    if tokio::time::timeout(plan.timeout, read).await.is_err() {
        running.stop();
        return Err(format!("{name}: no answer within the time limit; the agent was stopped"));
    }
    let status = match tokio::time::timeout(Duration::from_secs(5), running.child.wait()).await {
        Ok(Ok(status)) => status,
        _ => {
            running.stop();
            return Err(format!("{name}: --version did not exit"));
        }
    };
    running.finished = true;
    if !status.success() {
        let stderr = (&mut running.stderr).await.unwrap_or_default();
        return Err(format!("{name} --version exited with {}: {}", status.code().unwrap_or(-1), tail(&stderr, 200)));
    }
    let text = String::from_utf8_lossy(&out);
    Ok(text.trim().lines().next().unwrap_or("").chars().take(120).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("symbiote-agent-{}", crate::shield::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn stub(dir: &Path, name: &str, body: &str) -> String {
        let file = dir.join(name);
        write_private(&file, format!("#!/bin/sh\n{body}\n").as_bytes(), 0o755).unwrap();
        file.to_string_lossy().into_owned()
    }

    fn plan(bin: &str, input: &str, timeout_ms: u64, max_bytes: usize, cwd: &Path) -> Plan {
        Plan {
            kind: "claude-code".into(),
            bin: bin.into(),
            args: vec!["-p".into()],
            env: scrub_env(std::env::vars(), &[]),
            cwd: Some(cwd.to_path_buf()),
            input: input.into(),
            timeout: Duration::from_millis(timeout_ms),
            max_bytes,
        }
    }

    #[test]
    fn claude_code_runs_with_only_the_symbiote_mcp_server_and_no_shell_or_file_tools() {
        let args = build_args("claude-code", &ArgSpec { model: "sonnet", max_turns: 4, system: "sys", stream: false, mcp_json: "/x/mcp.json", wrapper: "", budget_usd: Some(0.5) }).unwrap();
        let at = |flag: &str| args[args.iter().position(|a| a == flag).unwrap() + 1].clone();
        assert_eq!(args[0], "-p");
        assert_eq!(at("--output-format"), "json");
        assert_eq!(at("--mcp-config"), "/x/mcp.json");
        assert!(args.iter().any(|a| a == "--strict-mcp-config"));
        assert_eq!(at("--tools"), "");
        assert_eq!(at("--allowedTools"), "mcp__symbiote");
        let denied = at("--disallowedTools");
        for tool in ["Bash", "Edit", "Write", "WebFetch", "WebSearch", "Read", "NotebookEdit"] {
            assert!(denied.split(',').any(|d| d == tool), "{tool}");
        }
        assert_eq!(at("--permission-mode"), "dontAsk");
        assert_eq!(at("--max-turns"), "4");
        assert_eq!(at("--model"), "sonnet");
        assert_eq!(at("--system-prompt"), "sys");
        assert_eq!(at("--max-budget-usd"), "0.50");
        assert!(args.iter().any(|a| a == "--no-session-persistence"));
        assert!(!args.iter().any(|a| a == "--dangerously-skip-permissions"));
        let streaming = build_args("claude-code", &ArgSpec { max_turns: 2, stream: true, mcp_json: "/x", ..ArgSpec::default() }).unwrap();
        assert_eq!(streaming[streaming.iter().position(|a| a == "--output-format").unwrap() + 1], "stream-json");
        assert!(streaming.iter().any(|a| a == "--verbose") && streaming.iter().any(|a| a == "--include-partial-messages"));
    }

    #[test]
    fn codex_and_gemini_run_read_only_with_the_symbiote_server() {
        let codex = build_args("codex", &ArgSpec { model: "gpt-5", wrapper: "/w/symbiote-mcp.sh", ..ArgSpec::default() }).unwrap();
        assert_eq!(codex[0], "exec");
        assert_eq!(codex[codex.iter().position(|a| a == "--sandbox").unwrap() + 1], "read-only");
        assert!(codex.iter().any(|a| a.starts_with("mcp_servers.symbiote.command=")));
        assert_eq!(codex.last().unwrap(), "-");
        let gemini = build_args("gemini-cli", &ArgSpec { model: "gemini-2.5-pro", ..ArgSpec::default() }).unwrap();
        assert_eq!(gemini[gemini.iter().position(|a| a == "--allowed-mcp-server-names").unwrap() + 1], "symbiote");
        assert!(!gemini.iter().any(|a| a == "--yolo"));
        assert!(build_args("rm", &ArgSpec::default()).is_err());
    }

    #[test]
    fn the_agent_environment_carries_no_inherited_secrets() {
        let source: Vec<(String, String)> = [
            ("PATH", "/usr/bin"), ("HOME", "/home/me"), ("LANG", "C.UTF-8"), ("DATABASE_URL", "postgres://x"), ("DB_PASSWORD", "pw"),
            ("JWT_SECRET", "j"), ("OPENAI_API_KEY", "sk-other"), ("SYMBIOTE_CORE_TOKEN", "core"), ("ANTHROPIC_API_KEY", "sk-ant-env"),
            ("AWS_SECRET_ACCESS_KEY", "aws"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let opts = agent_options("claude-code", &json!({"agent": {"configDir": "/home/me/.claude-work"}}));
        let env = agent_env(&opts, "", source.clone());
        for key in ["DATABASE_URL", "DB_PASSWORD", "JWT_SECRET", "OPENAI_API_KEY", "SYMBIOTE_CORE_TOKEN", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY"] {
            assert!(!env.contains_key(key), "{key}");
        }
        assert_eq!(env["PATH"], "/usr/bin");
        assert_eq!(env["HOME"], "/home/me");
        assert_eq!(env["CLAUDE_CONFIG_DIR"], "/home/me/.claude-work");
        let own = agent_env(&agent_options("claude-code", &json!({})), "sk-ant-own", source.clone());
        assert_eq!(own["ANTHROPIC_API_KEY"], "sk-ant-own");
        let codex = agent_env(&agent_options("codex", &json!({"agent": {"configDir": "/acct/codex"}})), "", source);
        assert_eq!(codex["CODEX_HOME"], "/acct/codex");
    }

    #[test]
    fn agent_options_have_safe_defaults_and_caps() {
        let o = agent_options("claude-code", &json!({"agent": {"maxTurns": 500, "timeoutSec": 99999}}));
        assert_eq!(o.binary, "claude");
        assert_eq!(o.max_turns, 50);
        assert_eq!(o.timeout, Duration::from_secs(1800));
    }

    #[test]
    fn the_workspace_keeps_the_mcp_token_out_of_the_working_directory() {
        let dir = tmp();
        let ws = prepare_workspace(&dir, "cfg-1", Path::new("/bin/symbiote"), "/data", "tok-123", None).unwrap();
        assert!(ws.work.starts_with(ws.mcp_json.parent().unwrap()));
        assert_eq!(std::fs::read_dir(&ws.work).unwrap().count(), 0);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&ws.mcp_json).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["symbiote"]["env"]["SYMBIOTE_MCP_TOKEN"], "tok-123");
        assert_eq!(parsed["mcpServers"]["symbiote"]["args"], json!(["mcp"]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&ws.mcp_json).unwrap().permissions().mode() & 0o077, 0);
        }
        assert_eq!(clean_id("../../etc"), "etc");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parses_claude_codex_and_gemini_output() {
        let claude = parse_claude_json(&json!({"type": "result", "result": "hi", "usage": {"input_tokens": 10, "output_tokens": 3, "cache_read_input_tokens": 5}, "total_cost_usd": 0.002, "modelUsage": {"claude-x": {}}}).to_string()).unwrap();
        assert_eq!((claude.text.as_str(), claude.input, claude.output, claude.cost, claude.model.as_deref()), ("hi", 15, 3, Some(0.002), Some("claude-x")));
        assert!(parse_claude_json(&json!({"type": "result", "is_error": true, "result": "Not logged in"}).to_string()).unwrap_err().contains("Not logged in"));
        let codex = parse_codex_jsonl(&[
            json!({"type": "item.completed", "item": {"type": "agent_message", "text": "done"}}).to_string(),
            json!({"type": "turn.completed", "usage": {"input_tokens": 7, "output_tokens": 2}}).to_string(),
        ]
        .join("\n"))
        .unwrap();
        assert_eq!((codex.text.as_str(), codex.input, codex.output, codex.estimated), ("done", 7, 2, false));
        let gemini = parse_gemini_json(&json!({"response": "g", "stats": {"models": {"gemini-2.5-pro": {"tokens": {"prompt": 4, "candidates": 1}}}}}).to_string()).unwrap();
        assert_eq!((gemini.text.as_str(), gemini.input, gemini.model.as_deref()), ("g", 4, Some("gemini-2.5-pro")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_reads_a_stub_cli_and_passes_the_prompt_on_stdin() {
        let dir = tmp();
        let bin = stub(&dir, "fake-claude", r#"s=$(cat); printf '{"type":"result","result":"echo:%s:%s","usage":{"input_tokens":1,"output_tokens":2}}' "$s" "$#""#);
        let out = run(&plan(&bin, "question", 10_000, MAX_OUTPUT, &dir)).await.unwrap();
        assert_eq!(out.text, "echo:question:1");
        assert_eq!((out.input, out.output), (1, 2));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_kills_a_cli_that_hangs_and_one_that_floods_output() {
        let dir = tmp();
        let hang = stub(&dir, "hang", "sleep 30 & sleep 30");
        let started = std::time::Instant::now();
        let err = run(&plan(&hang, "", 400, MAX_OUTPUT, &dir)).await.unwrap_err();
        assert!(err.contains("time limit"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let flood = stub(&dir, "flood", "yes xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        let err = run(&plan(&flood, "", 10_000, 200_000, &dir)).await.unwrap_err();
        assert!(err.contains("exceeded"), "{err}");
        let missing = dir.join("missing").to_string_lossy().into_owned();
        let err = run(&plan(&missing, "", 1000, MAX_OUTPUT, &dir)).await.unwrap_err();
        assert!(err.contains("not found"), "{err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stream_claude_yields_text_deltas_then_usage() {
        let dir = tmp();
        let lines = [
            json!({"type": "system", "subtype": "init"}),
            json!({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hel"}}}),
            json!({"type": "stream_event", "event": {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "lo"}}}),
            json!({"type": "assistant", "message": {"content": [{"type": "text", "text": "Hello"}]}}),
            json!({"type": "result", "result": "Hello", "usage": {"input_tokens": 3, "output_tokens": 1}}),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
        std::fs::write(dir.join("out.jsonl"), format!("{lines}\n")).unwrap();
        let bin = stub(&dir, "stream", &format!("cat >/dev/null; cat {}", quote_sh(&dir.join("out.jsonl").to_string_lossy())));
        let pieces: Vec<_> = stream_claude(plan(&bin, "x", 10_000, MAX_OUTPUT, &dir)).collect().await;
        let pieces: Vec<AgentPiece> = pieces.into_iter().map(Result::unwrap).collect();
        assert_eq!(pieces[0], AgentPiece::Text("Hel".into()));
        assert_eq!(pieces[1], AgentPiece::Text("lo".into()));
        assert_eq!(pieces.len(), 3);
        match &pieces[2] {
            AgentPiece::Done(out) => assert_eq!((out.input, out.output), (3, 1)),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_test_button_only_asks_the_cli_for_its_version() {
        let dir = tmp();
        let bin = stub(&dir, "versioned", r#"if [ "$1" = "--version" ]; then echo '1.2.3 (Fake)'; else exit 9; fi"#);
        assert_eq!(version(&bin, &scrub_env(std::env::vars(), &[])).await.unwrap(), "1.2.3 (Fake)");
        let _ = std::fs::remove_dir_all(dir);
    }
}
