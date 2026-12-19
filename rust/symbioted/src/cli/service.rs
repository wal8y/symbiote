use std::path::{Path, PathBuf};

use super::takeover::{quote_arg, Persist, Plan, Step};

pub const UNIT: &str = "symbiote.service";
pub const TAKEOVER_UNIT: &str = "symbiote-takeover.service";
pub const AGENT_LABEL: &str = "dev.symbiote.console";
pub const PF_LABEL: &str = "dev.symbiote.takeover";
pub const TASK: &str = "Symbiote";

#[derive(Debug, Clone)]
pub struct UnitFile {
    pub path: String,
    pub content: String,
    pub privileged: bool,
}

#[derive(Debug, Clone)]
pub struct ServicePlan {
    pub kind: String,
    pub files: Vec<UnitFile>,
    pub apply: Vec<Step>,
    pub undo: Vec<Step>,
    pub notes: Vec<String>,
}

pub struct ServiceInput<'a> {
    pub platform: &'a str,
    pub binary: &'a Path,
    pub config_file: &'a Path,
    pub logs: &'a Path,
    pub user_home: &'a Path,
    pub uid: u32,
    pub user: String,
    pub takeover: Option<&'a Plan>,
}

pub fn systemd_quote(arg: &str) -> String {
    let safe = !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if safe {
        arg.to_string()
    } else {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

pub fn systemd_user_unit(binary: &Path, config_file: &Path) -> String {
    [
        "[Unit]".to_string(),
        "Description=Symbiote security console and proxy".into(),
        "After=network-online.target".into(),
        "Wants=network-online.target".into(),
        String::new(),
        "[Service]".into(),
        "Type=simple".into(),
        format!("ExecStart={} up", systemd_quote(&binary.to_string_lossy())),
        format!("Environment={}", systemd_quote(&format!("SYMBIOTE_CONFIG={}", config_file.to_string_lossy()))),
        "Restart=on-failure".into(),
        "RestartSec=3".into(),
        "NoNewPrivileges=yes".into(),
        String::new(),
        "[Install]".into(),
        "WantedBy=default.target".into(),
        String::new(),
    ]
    .join("\n")
}

pub fn systemd_takeover_unit(persist: &Persist) -> String {
    let mut lines: Vec<String> = [
        "[Unit]",
        "Description=Symbiote port takeover rules",
        "After=network-pre.target nftables.service",
        "Before=network-online.target",
        "",
        "[Service]",
        "Type=oneshot",
        "RemainAfterExit=yes",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if persist.kind == "nft" {
        lines.push(format!("ExecStart=/usr/sbin/nft -f {}", persist.file.as_deref().unwrap_or("/etc/symbiote/takeover.nft")));
        lines.push("ExecStop=-/usr/sbin/nft delete table inet symbiote".into());
    } else {
        let render = |cmd: &Vec<String>| cmd.iter().skip(1).map(|p| systemd_quote(p)).collect::<Vec<_>>().join(" ");
        for cmd in &persist.commands {
            lines.push(format!("ExecStart=/usr/sbin/{} {}", cmd.first().map(String::as_str).unwrap_or("iptables"), render(cmd)));
        }
        for cmd in &persist.stop {
            lines.push(format!("ExecStop=-/usr/sbin/{} {}", cmd.first().map(String::as_str).unwrap_or("iptables"), render(cmd)));
        }
    }
    lines.extend(["", "[Install]", "WantedBy=multi-user.target", ""].map(String::from));
    lines.join("\n")
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn plist(label: &str, args: &[String], env: &[(&str, String)], logs: Option<&Path>, keep_alive: bool) -> String {
    let mut out = vec![
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string(),
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">".into(),
        "<plist version=\"1.0\">".into(),
        "<dict>".into(),
        format!("\t<key>Label</key>\n\t<string>{}</string>", xml(label)),
        format!(
            "\t<key>ProgramArguments</key>\n\t<array>\n{}\n\t</array>",
            args.iter().map(|a| format!("\t\t<string>{}</string>", xml(a))).collect::<Vec<_>>().join("\n")
        ),
    ];
    if !env.is_empty() {
        let body = env.iter().map(|(k, v)| format!("\t\t<key>{}</key>\n\t\t<string>{}</string>", xml(k), xml(v))).collect::<Vec<_>>().join("\n");
        out.push(format!("\t<key>EnvironmentVariables</key>\n\t<dict>\n{body}\n\t</dict>"));
    }
    out.push("\t<key>RunAtLoad</key>\n\t<true/>".into());
    if keep_alive {
        out.push("\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>".into());
    }
    if let Some(logs) = logs {
        let l = xml(&logs.to_string_lossy());
        out.push(format!("\t<key>StandardOutPath</key>\n\t<string>{l}</string>\n\t<key>StandardErrorPath</key>\n\t<string>{l}</string>"));
    }
    out.push("</dict>".into());
    out.push("</plist>".into());
    out.push(String::new());
    out.join("\n")
}

pub fn windows_task_command(binary: &Path, config_file: &Path) -> String {
    format!("cmd /c set \"SYMBIOTE_CONFIG={}\" && \"{}\" up", config_file.to_string_lossy(), binary.to_string_lossy())
}

pub fn plan(input: &ServiceInput) -> anyhow::Result<ServicePlan> {
    let binary = input.binary;
    match input.platform {
        "linux" => {
            let unit_path = input.user_home.join(".config").join("systemd").join("user").join(UNIT).to_string_lossy().into_owned();
            let mut out = ServicePlan {
                kind: "systemd".into(),
                files: vec![UnitFile { path: unit_path.clone(), content: systemd_user_unit(binary, input.config_file), privileged: false }],
                apply: vec![
                    Step::new("Reload systemd user units", &["systemctl", "--user", "daemon-reload"]),
                    Step::new("Start Symbiote now and at every login", &["systemctl", "--user", "enable", "--now", UNIT]),
                ],
                undo: vec![
                    Step::new("Stop and disable the Symbiote user unit", &["systemctl", "--user", "disable", "--now", UNIT]).optional(),
                    Step { desc: "Remove the unit file".into(), remove: Some(unit_path), ..Step::default() },
                    Step::new("Reload systemd user units", &["systemctl", "--user", "daemon-reload"]).optional(),
                ],
                notes: vec![format!("To keep Symbiote running after you log out, run: loginctl enable-linger {}", input.user)],
            };
            if let Some(persist) = input.takeover.and_then(|p| p.persist.as_ref()) {
                let unit_file = format!("/etc/systemd/system/{TAKEOVER_UNIT}");
                let mut files = vec![UnitFile { path: unit_file, content: systemd_takeover_unit(persist), privileged: true }];
                if let (Some(file), Some(content)) = (&persist.file, &persist.content) {
                    files.push(UnitFile { path: file.clone(), content: content.clone(), privileged: true });
                }
                let mut undo = vec![Step::new("Disable the boot-time takeover unit", &["systemctl", "disable", TAKEOVER_UNIT]).root().optional()];
                undo.extend(files.iter().map(|f| Step::owned(format!("Remove {}", f.path), vec!["rm".into(), "-f".into(), f.path.clone()]).root().optional()));
                undo.push(Step::new("Reload systemd", &["systemctl", "daemon-reload"]).root().optional());
                undo.append(&mut out.undo);
                out.undo = undo;
                out.files.extend(files);
                out.apply.push(Step::new("Restore the port takeover at boot", &["systemctl", "enable", TAKEOVER_UNIT]).root());
            }
            Ok(out)
        }
        "macos" => {
            let agent_path = input.user_home.join("Library").join("LaunchAgents").join(format!("{AGENT_LABEL}.plist")).to_string_lossy().into_owned();
            let args = vec![binary.to_string_lossy().into_owned(), "up".into()];
            let env = [("SYMBIOTE_CONFIG", input.config_file.to_string_lossy().into_owned())];
            let log = input.logs.join("launchd.log");
            let mut out = ServicePlan {
                kind: "launchd".into(),
                files: vec![UnitFile { path: agent_path.clone(), content: plist(AGENT_LABEL, &args, &env, Some(&log), true), privileged: false }],
                apply: vec![Step::owned("Load the Symbiote launch agent", vec!["launchctl".into(), "bootstrap".into(), format!("gui/{}", input.uid), agent_path.clone()])],
                undo: vec![
                    Step::owned("Unload the Symbiote launch agent", vec!["launchctl".into(), "bootout".into(), format!("gui/{}/{AGENT_LABEL}", input.uid)]).optional(),
                    Step { desc: "Remove the launch agent".into(), remove: Some(agent_path), ..Step::default() },
                ],
                notes: Vec::new(),
            };
            if let Some(persist) = input.takeover.and_then(|p| p.persist.as_ref()) {
                let daemon_path = format!("/Library/LaunchDaemons/{PF_LABEL}.plist");
                let rules_file = persist.file.clone().unwrap_or_else(|| "/etc/symbiote/takeover.pf".into());
                let anchor = persist.anchor.clone().unwrap_or_else(|| super::takeover::PF_ANCHOR.into());
                let pf_args = ["/sbin/pfctl", "-E", "-a", &anchor, "-f", &rules_file].map(String::from).to_vec();
                out.files.push(UnitFile { path: rules_file.clone(), content: persist.content.clone().unwrap_or_default(), privileged: true });
                out.files.push(UnitFile { path: daemon_path.clone(), content: plist(PF_LABEL, &pf_args, &[], None, false), privileged: true });
                out.apply.push(Step::owned("Restore the pf redirect at boot", vec!["launchctl".into(), "bootstrap".into(), "system".into(), daemon_path.clone()]).root().optional());
                let mut undo = vec![
                    Step::owned("Unload the boot-time pf daemon", vec!["launchctl".into(), "bootout".into(), format!("system/{PF_LABEL}")]).root().optional(),
                    Step::owned(format!("Remove {daemon_path}"), vec!["rm".into(), "-f".into(), daemon_path, rules_file]).root().optional(),
                ];
                undo.append(&mut out.undo);
                out.undo = undo;
            }
            Ok(out)
        }
        "windows" => {
            let command = windows_task_command(binary, input.config_file);
            Ok(ServicePlan {
                kind: "schtasks".into(),
                files: Vec::new(),
                apply: vec![Step::owned(
                    "Start Symbiote at logon with a scheduled task",
                    ["schtasks", "/Create", "/TN", TASK, "/SC", "ONLOGON", "/RL", "LIMITED", "/TR"].iter().map(|s| s.to_string()).chain([command.clone(), "/F".into()]).collect(),
                )],
                undo: vec![Step::new("Remove the scheduled task", &["schtasks", "/Delete", "/TN", TASK, "/F"]).optional()],
                notes: vec![
                    "To run Symbiote as a Windows service before anyone logs on, wrap the same command with a service manager such as NSSM:".into(),
                    format!("nssm install Symbiote \"{}\" up  (and set SYMBIOTE_CONFIG={})", binary.to_string_lossy(), input.config_file.to_string_lossy()),
                ],
            })
        }
        other => anyhow::bail!("Service install is not supported on {other}"),
    }
}

pub fn describe(plan: &ServicePlan) -> Vec<String> {
    let mut lines = Vec::new();
    for file in &plan.files {
        lines.push(format!("write {}{}", file.path, if file.privileged { " (as root)" } else { "" }));
    }
    for step in &plan.apply {
        let cmd = step.cmd.iter().map(|p| quote_arg(p)).collect::<Vec<_>>().join(" ");
        lines.push(format!("{}{cmd}", if step.privileged { "sudo " } else { "" }));
    }
    lines
}

pub fn current_user() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "$USER".into())
}

pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::getuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

pub fn unit_dir_for(path: &str) -> PathBuf {
    Path::new(path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::takeover::{plan_takeover, Firewall, PlanInput};

    #[test]
    fn service_plans_start_symbiote_and_restore_the_takeover_at_boot() {
        let takeover = plan_takeover(&PlanInput { platform: "linux".into(), public_port: 3000, proxy_port: 8081, private_port: None, firewall: Firewall::Nft, docker: None }).unwrap();
        let p = plan(&ServiceInput {
            platform: "linux",
            binary: Path::new("/home/u/.local/bin/symbiote"),
            config_file: Path::new("/home/u/.config/symbiote/symbiote.toml"),
            logs: Path::new("/tmp/l"),
            user_home: Path::new("/home/u"),
            uid: 1000,
            user: "u".into(),
            takeover: Some(&takeover),
        })
        .unwrap();
        let unit = &p.files[0];
        assert_eq!(unit.path, "/home/u/.config/systemd/user/symbiote.service");
        assert!(unit.content.contains("ExecStart=/home/u/.local/bin/symbiote up"));
        assert!(unit.content.contains("Environment=SYMBIOTE_CONFIG=/home/u/.config/symbiote/symbiote.toml"));
        assert!(unit.content.contains("WantedBy=default.target"));
        let boot = p.files.iter().find(|f| f.path.ends_with("symbiote-takeover.service")).unwrap();
        assert!(boot.content.contains("ExecStart=/usr/sbin/nft -f /etc/symbiote/takeover.nft"));
        assert!(p.files.iter().find(|f| f.path == "/etc/symbiote/takeover.nft").unwrap().content.contains("redirect to :8081"));
        assert!(p.undo.iter().any(|s| s.cmd.iter().any(|c| c == "disable")));
        assert!(p.undo.iter().any(|s| s.remove.is_some()));

        let mac = plan(&ServiceInput {
            platform: "macos",
            binary: Path::new("/usr/local/bin/symbiote"),
            config_file: Path::new("/c/symbiote.toml"),
            logs: Path::new("/l"),
            user_home: Path::new("/Users/u"),
            uid: 501,
            user: "u".into(),
            takeover: None,
        })
        .unwrap();
        assert!(mac.files[0].content.contains("<string>up</string>"));
        assert!(mac.files[0].content.contains("<key>SYMBIOTE_CONFIG</key>"));
        assert_eq!(mac.apply[0].cmd, ["launchctl", "bootstrap", "gui/501", mac.files[0].path.as_str()]);

        let win = plan(&ServiceInput {
            platform: "windows",
            binary: Path::new("C:\\Users\\u\\.symbiote\\bin\\symbiote.exe"),
            config_file: Path::new("C:\\Users\\u\\AppData\\Roaming\\Symbiote\\symbiote.toml"),
            logs: Path::new("l"),
            user_home: Path::new("C:\\Users\\u"),
            uid: 0,
            user: "u".into(),
            takeover: None,
        })
        .unwrap();
        assert_eq!(win.apply[0].cmd[0], "schtasks");
        assert!(win.apply[0].cmd.iter().any(|c| c.contains("\"C:\\Users\\u\\.symbiote\\bin\\symbiote.exe\" up")));
    }

    #[test]
    fn iptables_boot_unit_restores_and_removes_both_rules() {
        let takeover = plan_takeover(&PlanInput { platform: "linux".into(), public_port: 80, proxy_port: 8081, private_port: None, firewall: Firewall::Iptables { ipv6: true }, docker: None }).unwrap();
        let unit = systemd_takeover_unit(takeover.persist.as_ref().unwrap());
        assert_eq!(unit.matches("ExecStart=/usr/sbin/").count(), 2);
        assert!(unit.contains("ExecStop=-/usr/sbin/ip6tables -t nat -D PREROUTING"));
        assert!(unit.contains("--to-ports 8081"));
        assert_eq!(systemd_quote("a b"), "\"a b\"");
    }
}
