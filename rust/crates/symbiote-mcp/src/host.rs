use serde_json::{json, Value};
use symbiote_host::{human, Collector};
use symbiote_store::{require, Capability, Store, User};

use crate::actions::ActionError;

fn pct(used: u64, total: u64) -> f64 {
    if total == 0 { 0.0 } else { (used as f64 / total as f64 * 1000.0).round() / 10.0 }
}

pub async fn host_status(store: &Store, caller: &User) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let snap = tokio::task::spawn_blocking(|| {
        let mut collector = Collector::new();
        std::thread::sleep(std::time::Duration::from_millis(600));
        collector.sample(std::time::Duration::from_secs(5))
    })
    .await
    .map_err(|e| ActionError::Failed(format!("host sampling failed: {e}")))?;
    let detections = store.list_alerts_with_rule_prefix("host.", None, false, 25).await?;
    let top: Vec<Value> = snap
        .processes
        .iter()
        .take(10)
        .map(|p| json!({"pid": p.pid, "name": p.name, "user": p.user, "cpu": ((p.cpu as f64) * 10.0).round() / 10.0, "memory": human(p.mem), "command": p.cmd}))
        .collect();
    let disks: Vec<Value> = snap
        .disks
        .iter()
        .map(|d| json!({"mount": d.mount, "fs": d.fs, "used_pct": pct(d.used, d.total), "free": human(d.total.saturating_sub(d.used))}))
        .collect();
    let ports: Vec<Value> = snap
        .ports
        .iter()
        .filter(|p| p.proto == "tcp")
        .map(|p| json!({"addr": p.addr, "port": p.port, "process": p.process, "pid": p.pid, "exposed": p.exposed()}))
        .collect();
    Ok(json!({
        "host": snap.host.hostname,
        "os": snap.host.os,
        "kernel": snap.host.kernel,
        "uptime_hours": (snap.host.uptime as f64 / 360.0).round() / 10.0,
        "load": snap.host.load,
        "cpu_pct": ((snap.cpu.total as f64) * 10.0).round() / 10.0,
        "cores": snap.cpu.cores.len(),
        "memory": {"used": human(snap.mem.used), "total": human(snap.mem.total), "used_pct": pct(snap.mem.used, snap.mem.total)},
        "swap": {"used": human(snap.mem.swap_used), "total": human(snap.mem.swap_total), "used_pct": pct(snap.mem.swap_used, snap.mem.swap_total)},
        "disks": disks,
        "process_count": snap.process_count,
        "top_processes": top,
        "listening_tcp": ports,
        "open_detections": detections,
        "note": "Sampled by this MCP process on the machine it runs on. Detections come from the Symbiote daemon and connected nodes.",
    }))
}

pub async fn list_host_detections(store: &Store, caller: &User, include_resolved: bool, limit: i64) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let rows = store.list_alerts_with_rule_prefix("host.", None, include_resolved, limit).await?;
    Ok(json!({"count": rows.len(), "detections": rows}))
}
