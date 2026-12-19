use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use super::paths::Layout;
use super::state::{self, InstallState, ServiceState};
use super::takeover::{self, Ctx};
use super::tui::{Ui, UiOptions};
use super::wizard;
use super::{procs, service, Args};

fn require_state(layout: &Layout) -> anyhow::Result<InstallState> {
    match state::load(&layout.state_file)? {
        Some(st) if st.ports.is_some() => Ok(st),
        _ => anyhow::bail!("Symbiote is not set up yet. Run: symbiote setup"),
    }
}

fn plain_ui(args: &Args) -> Ui {
    let mut answers = BTreeMap::new();
    if args.flag("yes") {
        answers.insert("confirm".to_string(), "yes".to_string());
    }
    Ui::new(UiOptions { plain: true, yes: args.flag("yes"), answers })
}

fn binary(st: &InstallState) -> anyhow::Result<PathBuf> {
    let current = procs::self_exe()?;
    Ok(st.binary.as_ref().map(PathBuf::from).filter(|p| p.is_file()).unwrap_or(current))
}

fn key_status(layout: &Layout) -> String {
    let Ok(text) = std::fs::read_to_string(layout.key_file()) else { return "none active (symbiote key)".into() };
    let expires = serde_json::from_str::<Value>(&text).ok().and_then(|v| v.get("expiresAt").and_then(Value::as_str).map(str::to_string));
    match expires.and_then(|e| chrono::DateTime::parse_from_rfc3339(&e).ok()) {
        Some(at) if at > chrono::Utc::now() => format!("one unused link, expires {}", at.to_rfc3339()),
        _ => "none active (symbiote key)".into(),
    }
}

pub async fn status(_args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let st = require_state(&layout)?;
    let ports = st.ports.unwrap_or_default();
    let pid = procs::read_pid(&layout);
    let mut lines = vec![
        format!("config      {}", layout.config_file.display()),
        format!("data        {}", layout.data_dir.display()),
        format!("logs        {}", layout.log_file().display()),
        format!("process     {}", pid.map(|p| format!("running (pid {p})")).unwrap_or_else(|| "not started by `symbiote start`".into())),
        format!("console     http://{}:{}  {}", st.bind.console, ports.console, procs::probe(&format!("http://127.0.0.1:{}/api/health", ports.console)).await),
        format!("proxy       http://{}:{}  {}", st.bind.proxy, ports.proxy, procs::probe(&format!("http://127.0.0.1:{}/health", ports.proxy)).await),
        format!(
            "backend     {}",
            st.backend.as_ref().map(|b| format!("{} -> {}", b.name, st.takeover.as_ref().map(|t| t.plan.upstream.clone()).unwrap_or_else(|| b.url.clone()))).unwrap_or_else(|| "none".into())
        ),
        format!(
            "takeover    {}",
            match &st.takeover {
                Some(t) if t.applied => format!("applied ({}, port {} -> {})", t.plan.mechanism, t.plan.public_port, t.plan.proxy_port),
                Some(_) => "planned, not applied (symbiote inject)".into(),
                None => "none".into(),
            }
        ),
        format!("service     {}", st.service.as_ref().filter(|s| s.installed).map(|s| s.kind.clone()).unwrap_or_else(|| "not installed".into())),
        format!("ai          {}", st.ai.as_ref().map(|a| format!("{} {}", a.provider, a.model)).unwrap_or_else(|| "not configured by setup".into())),
        format!("access key  {}", key_status(&layout)),
    ];
    for c in &st.changes {
        lines.push(format!("change      {} {} (backup {})", c.kind, c.file, c.backup));
    }
    println!("{}", lines.join("\n"));
    Ok(())
}

pub async fn start(_args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let st = require_state(&layout)?;
    let bin = binary(&st)?;
    let started = procs::start_detached(&layout, &bin)?;
    if started.already {
        println!("Already running (pid {}).", started.pid);
        return Ok(());
    }
    let console = st.ports.map(|p| p.console).unwrap_or(3001);
    match procs::wait_for(&format!("http://127.0.0.1:{console}/api/health"), Duration::from_secs(60), Some(started.pid)).await {
        Ok(()) => {
            println!("Started (pid {}). Console http://127.0.0.1:{console}  Logs: {}", started.pid, layout.log_file().display());
            Ok(())
        }
        Err(err) => {
            eprintln!("{}", procs::tail_log(&layout, 20));
            Err(err)
        }
    }
}

pub async fn stop(_args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    println!("{}", if procs::stop_detached(&layout, Duration::from_secs(15)).await { "Stopped." } else { "Not running." });
    Ok(())
}

pub async fn inject(args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let mut st = require_state(&layout)?;
    let plan = match st.takeover.as_ref().map(|t| t.plan.clone()).or_else(|| wizard::plan_for(&st)) {
        Some(p) => p,
        None => anyhow::bail!("No takeover applies: no local backend is recorded, or no supported firewall was found."),
    };
    let mut ui = plain_ui(&args);
    wizard::show_plan(&mut ui, &plan);
    if args.flag("dry-run") {
        ui.line("Dry run: nothing was changed.");
        return Ok(());
    }
    if plan.mechanism == "rebind" {
        ui.warn("On Windows the takeover is a rebind: move the backend as listed above, then run `symbiote setup` again and accept the takeover.");
    }
    if !ui.confirm("confirm", "Apply these changes?", false)? {
        return Ok(());
    }
    let out = wizard::privileged(&mut ui, &plan.apply, "The port takeover", &BTreeMap::new());
    let applied = out.run.ok && !out.skipped;
    st.takeover = Some(state::TakeoverState { plan: plan.clone(), applied, captures: out.run.captures.clone(), at: state::now() });
    state::save(&layout.state_file, &mut st)?;
    if applied {
        ui.ok(&format!("port {} now flows through Symbiote", plan.public_port));
    } else if !out.skipped {
        ui.fail(&format!("failed at: {}", out.run.failed.unwrap_or_default()));
        anyhow::bail!("the takeover was not applied");
    }
    Ok(())
}

pub async fn uninject(args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let mut st = require_state(&layout)?;
    let mut ui = plain_ui(&args);
    let dry_run = args.flag("dry-run");
    let all = args.flag("all");
    let applied = st.takeover.as_ref().filter(|t| t.applied).cloned();
    let steps = applied.as_ref().map(|t| t.plan.undo.clone()).unwrap_or_default();
    let compose: Vec<state::Change> = st.changes.iter().filter(|c| c.kind == "compose").cloned().collect();
    let remove_service = all && st.service.as_ref().is_some_and(|s| s.installed);
    if steps.is_empty() && compose.is_empty() && !remove_service && !all {
        ui.line("Nothing to undo: no takeover is applied and no files were changed.");
        return Ok(());
    }
    ui.title("Symbiote will undo:");
    let mut c = Ctx { is_root: procs::is_root(), platform: takeover::current_platform().into(), ..Ctx::default() };
    if let Some(t) = &applied {
        c.captures = t.captures.clone();
    }
    for s in &steps {
        ui.code(&takeover::render_step(s, &c));
    }
    for ch in &compose {
        ui.code(&format!("restore {} from {}", ch.file, ch.backup));
    }
    if remove_service {
        for s in st.service.as_ref().map(|s| s.undo.clone()).unwrap_or_default() {
            ui.code(&takeover::render_step(&s, &c));
        }
    }
    if all {
        ui.code("stop Symbiote");
    }
    if let Some(t) = &applied {
        for l in &t.plan.restore {
            ui.line(&format!("• {l}"));
        }
    }
    if dry_run {
        let preview = Ctx { dry_run: true, ..c.clone() };
        for r in takeover::run_steps(&steps, &preview, &mut takeover::default_exec).results {
            if let Some(cmd) = r.command {
                ui.note(&format!("would run: {}", cmd.lines().next().unwrap_or("")));
            }
        }
        for ch in &compose {
            if let Ok(cmd) = takeover::restore_backup(&ch.file, &ch.backup, true) {
                ui.note(&cmd);
            }
        }
        ui.line("Dry run: nothing was changed.");
        return Ok(());
    }
    if !ui.confirm("confirm", "Undo these changes?", false)? {
        return Ok(());
    }
    if let Some(t) = &applied {
        let out = wizard::privileged(&mut ui, &steps, "Removing the port takeover", &t.captures);
        if out.skipped {
            anyhow::bail!("the takeover is still applied");
        }
        if !out.run.ok {
            ui.fail(&format!("failed at: {}", out.run.failed.unwrap_or_default()));
            anyhow::bail!("the takeover is still applied");
        }
        if let Some(tt) = st.takeover.as_mut() {
            tt.applied = false;
            tt.at = state::now();
        }
        ui.ok("port takeover removed");
        if t.plan.mechanism == "rebind" {
            let proxy = procs::pick_port(8081, &[t.plan.public_port])?;
            if let Some(p) = st.ports.as_mut() {
                p.proxy = proxy;
            }
            let name = st.backend.as_ref().map(|b| b.name.clone()).unwrap_or_else(|| "backend".into());
            super::config_file::set_proxy(&layout.config_file, proxy, Some((name, format!("http://127.0.0.1:{}", t.plan.public_port))))?;
            ui.note(&format!("The proxy moves to port {proxy} at the next start; restart with `symbiote stop && symbiote start` after the backend is back on port {}.", t.plan.public_port));
        }
    }
    let mut kept = Vec::new();
    for ch in std::mem::take(&mut st.changes) {
        if ch.kind != "compose" {
            kept.push(ch);
            continue;
        }
        match takeover::restore_backup(&ch.file, &ch.backup, false) {
            Ok(_) => ui.ok(&format!("restored {}; recreate the container to publish the port again", ch.file)),
            Err(reason) => {
                ui.fail(&format!("{}: {reason}", ch.file));
                kept.push(ch);
            }
        }
    }
    st.changes = kept;
    if remove_service {
        remove_service_unit(&mut ui, &mut st);
    }
    if all {
        procs::stop_detached(&layout, Duration::from_secs(15)).await;
        ui.ok("Symbiote stopped");
    }
    state::save(&layout.state_file, &mut st)?;
    Ok(())
}

fn remove_service_unit(ui: &mut Ui, st: &mut InstallState) {
    let undo = st.service.as_ref().map(|s| s.undo.clone()).unwrap_or_default();
    let (root, user): (Vec<_>, Vec<_>) = undo.into_iter().partition(|s| s.privileged);
    let c = Ctx { is_root: procs::is_root(), platform: takeover::current_platform().into(), ..Ctx::default() };
    if !root.is_empty() {
        wizard::privileged(ui, &root, "Removing the boot-time takeover unit", &BTreeMap::new());
    }
    takeover::run_steps(&user, &c, &mut takeover::default_exec);
    if let Some(s) = st.service.as_mut() {
        s.installed = false;
    }
    ui.ok("boot service removed");
}

pub async fn service(args: Args) -> anyhow::Result<()> {
    let layout = Layout::detect()?;
    let mut st = require_state(&layout)?;
    let mut ui = plain_ui(&args);
    match args.positional.first().map(String::as_str) {
        Some("install") => {
            let bin = binary(&st)?;
            let plan = wizard::service_plan(&layout, &st, &bin)?;
            for l in service::describe(&plan) {
                ui.code(&l);
            }
            if args.flag("dry-run") || !ui.confirm("confirm", "Install this?", false)? {
                return Ok(());
            }
            let ok = wizard::install_service(&mut ui, &layout, &plan, &bin).await?;
            st.service = Some(ServiceState { kind: plan.kind.clone(), installed: ok, undo: plan.undo.clone(), files: plan.files.iter().map(|f| f.path.clone()).collect(), at: state::now() });
            for n in &plan.notes {
                ui.note(n);
            }
            state::save(&layout.state_file, &mut st)?;
            Ok(())
        }
        Some("uninstall" | "remove") => {
            if !st.service.as_ref().is_some_and(|s| s.installed) {
                ui.line("No boot service is installed.");
                return Ok(());
            }
            let c = Ctx { is_root: procs::is_root(), platform: takeover::current_platform().into(), ..Ctx::default() };
            for s in st.service.as_ref().map(|s| s.undo.clone()).unwrap_or_default() {
                ui.code(&takeover::render_step(&s, &c));
            }
            if args.flag("dry-run") || !ui.confirm("confirm", "Remove the boot service?", false)? {
                return Ok(());
            }
            remove_service_unit(&mut ui, &mut st);
            state::save(&layout.state_file, &mut st)?;
            Ok(())
        }
        _ => anyhow::bail!("Use: symbiote service install | uninstall"),
    }
}

pub async fn health(args: Args) -> anyhow::Result<()> {
    let config = symbiote_core::load_config()?;
    let url = args.value("url").map(str::to_string).unwrap_or_else(|| format!("http://127.0.0.1:{}/api/health", config.console_port));
    let res = procs::client().get(&url).timeout(Duration::from_secs(4)).send().await?;
    if !res.status().is_success() {
        anyhow::bail!("{url} answered HTTP {}", res.status().as_u16());
    }
    println!("ok");
    Ok(())
}
