use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use super::paths::Layout;

const CLEARED_ENV: &[&str] = &[
    "UPSTREAM_URL", "SERVICE_NAME", "SYMBIOTE_CONFIG", "VENOM_CONFIG", "DATABASE_URL", "PORT", "PROXY_PORT", "SYMBIOTE_PORT", "GHOST_PORT", "DATA_DIR", "GHOST_DATA_DIR", "HOST",
    "CONSOLE_HOST", "PROXY_HOST", "SYMBIOTE_WEB_DIR",
];

pub fn self_exe() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    if exe.is_file() {
        return Ok(exe.canonicalize().unwrap_or(exe));
    }
    let text = exe.to_string_lossy();
    let trimmed = PathBuf::from(text.trim_end_matches(" (deleted)"));
    if trimmed.is_file() {
        return Ok(trimmed);
    }
    anyhow::bail!("the running symbiote binary was removed or replaced ({}); run the new one", exe.display())
}

pub fn read_pid(layout: &Layout) -> Option<u32> {
    let pid: u32 = fs::read_to_string(layout.pid_file()).ok()?.trim().parse().ok()?;
    (pid > 0 && alive(pid)).then_some(pid)
}

#[cfg(unix)]
pub fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    if cfg!(target_os = "linux") {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if stat.split(") ").nth(1).is_some_and(|rest| rest.starts_with('Z')) {
                return false;
            }
        }
    }
    true
}

#[cfg(windows)]
pub fn alive(pid: u32) -> bool {
    Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .stderr(Stdio::null())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\"")))
        .unwrap_or(false)
}

#[derive(Debug)]
pub struct Started {
    pub pid: u32,
    pub already: bool,
}

pub fn start_detached(layout: &Layout, binary: &Path) -> anyhow::Result<Started> {
    if let Some(pid) = read_pid(layout) {
        return Ok(Started { pid, already: true });
    }
    super::state::create_private_dir(&layout.run)?;
    super::state::create_private_dir(&layout.logs)?;
    super::state::create_private_dir(&layout.data_dir)?;
    let log = fs::OpenOptions::new().create(true).append(true).open(layout.log_file())?;
    let err = log.try_clone()?;
    let mut command = Command::new(binary);
    command.arg("up").current_dir(&layout.data_dir).stdin(Stdio::null()).stdout(Stdio::from(log)).stderr(Stdio::from(err));
    for key in CLEARED_ENV {
        command.env_remove(key);
    }
    command.env("SYMBIOTE_CONFIG", &layout.config_file);
    if std::env::var_os("RUST_LOG").is_none() {
        command.env("RUST_LOG", "symbioted=info,symbiote=info");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    let child = command.spawn()?;
    let pid = child.id();
    super::state::write_private(&layout.pid_file(), format!("{pid}\n").as_bytes())?;
    drop(child);
    Ok(Started { pid, already: false })
}

pub async fn stop_detached(layout: &Layout, timeout: Duration) -> bool {
    let Some(pid) = read_pid(layout) else {
        let _ = fs::remove_file(layout.pid_file());
        return false;
    };
    terminate(pid, false);
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline && alive(pid) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if alive(pid) {
        terminate(pid, true);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let _ = fs::remove_file(layout.pid_file());
    true
}

#[cfg(unix)]
fn terminate(pid: u32, force: bool) {
    if let Ok(pid) = libc::pid_t::try_from(pid) {
        unsafe {
            libc::kill(pid, if force { libc::SIGKILL } else { libc::SIGTERM });
        }
    }
}

#[cfg(windows)]
fn terminate(pid: u32, _force: bool) {
    let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).stdout(Stdio::null()).stderr(Stdio::null()).status();
}

pub fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("0.0.0.0", port)).is_ok() && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn pick_port(preferred: u16, avoid: &[u16]) -> anyhow::Result<u16> {
    let end = preferred.saturating_add(200);
    (preferred..end).find(|p| !avoid.contains(p) && port_free(*p)).ok_or_else(|| anyhow::anyhow!("No free port near {preferred}"))
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub async fn wait_for(url: &str, timeout: Duration, pid: Option<u32>) -> anyhow::Result<()> {
    let http = client();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last = String::from("no answer");
    while tokio::time::Instant::now() < deadline {
        match http.get(url).timeout(Duration::from_secs(2)).send().await {
            Ok(res) if res.status().as_u16() < 500 => return Ok(()),
            Ok(res) => last = format!("HTTP {}", res.status().as_u16()),
            Err(err) => last = if err.is_connect() { "connection refused".into() } else { err.to_string() },
        }
        if let Some(pid) = pid {
            if !alive(pid) {
                anyhow::bail!("Symbiote exited while starting ({last})");
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    anyhow::bail!("{url} did not answer in {}s ({last})", timeout.as_secs())
}

pub async fn probe(url: &str) -> String {
    match client().get(url).timeout(Duration::from_secs(2)).send().await {
        Ok(res) => format!("HTTP {}", res.status().as_u16()),
        Err(_) => "down".into(),
    }
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn is_windows_admin() -> bool {
    cfg!(windows) && Command::new("net").arg("session").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

pub fn tail_log(layout: &Layout, lines: usize) -> String {
    let text = fs::read_to_string(layout.log_file()).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}
