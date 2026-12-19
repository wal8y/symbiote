use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::takeover::{Plan, Step};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InstallState {
    pub v: u32,
    pub created_at: String,
    pub updated_at: String,
    pub data_dir: Option<String>,
    pub binary: Option<String>,
    pub ports: Option<Ports>,
    pub bind: Bind,
    pub purpose: Option<String>,
    pub backend: Option<Backend>,
    pub admin: Option<Admin>,
    pub ai: Option<AiSummary>,
    pub takeover: Option<TakeoverState>,
    pub changes: Vec<Change>,
    pub service: Option<ServiceState>,
    pub public_host: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ports {
    pub console: u16,
    pub proxy: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Bind {
    pub console: String,
    pub proxy: String,
}

impl Default for Bind {
    fn default() -> Self {
        Self { console: "127.0.0.1".into(), proxy: "0.0.0.0".into() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Backend {
    pub name: String,
    pub url: String,
    pub port: u16,
    pub local: bool,
    pub public: bool,
    pub container: Option<ContainerRef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ContainerRef {
    pub name: String,
    pub image: String,
    pub container_port: u16,
    pub compose_file: Option<String>,
    pub compose_service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Admin {
    pub email: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AiSummary {
    pub provider: String,
    pub model: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TakeoverState {
    pub plan: Plan,
    #[serde(default)]
    pub applied: bool,
    #[serde(default)]
    pub captures: BTreeMap<String, String>,
    #[serde(default)]
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub kind: String,
    pub file: String,
    pub backup: String,
    #[serde(default)]
    pub at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceState {
    pub kind: String,
    pub installed: bool,
    pub undo: Vec<Step>,
    pub files: Vec<String>,
    pub at: String,
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn load(file: &Path) -> anyhow::Result<Option<InstallState>> {
    match fs::read_to_string(file) {
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|err| anyhow::anyhow!("could not read {}: {err}", file.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(anyhow::anyhow!("could not read {}: {err}", file.display())),
    }
}

pub fn save(file: &Path, state: &mut InstallState) -> anyhow::Result<()> {
    state.v = 1;
    if state.created_at.is_empty() {
        state.created_at = now();
    }
    state.updated_at = now();
    let text = format!("{}\n", serde_json::to_string_pretty(state)?);
    write_private(file, text.as_bytes())
}

pub fn write_private(file: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = file.parent() {
        create_private_dir(parent)?;
    }
    let tmp = file.with_extension(format!("{}.tmp", symbiote_core::random_hex(4)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut handle = options.open(&tmp)?;
    handle.write_all(bytes)?;
    handle.sync_all()?;
    drop(handle);
    if let Err(err) = fs::rename(&tmp, file) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

pub fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_is_written_atomically_with_owner_only_permissions() {
        let dir = std::env::temp_dir().join(format!("symbiote-state-{}", symbiote_core::random_hex(6)));
        let file = dir.join("nested").join("state.json");
        let mut state = InstallState { ports: Some(Ports { console: 3001, proxy: 8081 }), ..InstallState::default() };
        save(&file, &mut state).unwrap();
        let loaded = load(&file).unwrap().unwrap();
        assert_eq!(loaded.ports, Some(Ports { console: 3001, proxy: 8081 }));
        assert!(!loaded.created_at.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let mut again = loaded;
        again.purpose = Some("billing".into());
        save(&file, &mut again).unwrap();
        assert_eq!(load(&file).unwrap().unwrap().purpose.as_deref(), Some("billing"));
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
        assert!(load(&dir.join("missing.json")).unwrap().is_none());
        let _ = fs::remove_dir_all(dir);
    }
}
