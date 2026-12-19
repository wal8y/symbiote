use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Layout {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub state_file: PathBuf,
    pub backups: PathBuf,
    pub data_dir: PathBuf,
    pub logs: PathBuf,
    pub run: PathBuf,
    pub user_home: PathBuf,
}

impl Layout {
    pub fn detect() -> anyhow::Result<Self> {
        let config_dir = symbiote_core::user_config_dir().ok_or_else(|| anyhow::anyhow!("could not find a home directory; set SYMBIOTE_CONFIG_DIR"))?;
        let data_dir = std::env::var("DATA_DIR")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let state = super::state::load(&config_dir.join("state.json")).ok().flatten();
                state.and_then(|s| s.data_dir).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(symbiote_core::default_data_dir()))
            });
        let data_dir = absolute(&data_dir);
        let user_home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        Ok(Self::new(config_dir, data_dir, user_home))
    }

    pub fn new(config_dir: PathBuf, data_dir: PathBuf, user_home: PathBuf) -> Self {
        Self {
            config_file: config_dir.join("symbiote.toml"),
            state_file: config_dir.join("state.json"),
            backups: config_dir.join("backups"),
            logs: data_dir.join("logs"),
            run: data_dir.join("run"),
            config_dir,
            data_dir,
            user_home,
        }
    }

    pub fn pid_file(&self) -> PathBuf {
        self.run.join("symbiote.pid")
    }

    pub fn log_file(&self) -> PathBuf {
        self.logs.join("symbiote.log")
    }

    pub fn key_file(&self) -> PathBuf {
        std::env::var("SYMBIOTE_ACCESS_KEY_FILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.data_dir.join(".access-key.json"))
    }
}

pub fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir().map(|cwd| cwd.join(path)).unwrap_or_else(|_| path.to_path_buf())
}

pub fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    if !cfg!(windows) {
        for extra in ["/usr/sbin", "/sbin", "/usr/local/sbin"] {
            dirs.push(PathBuf::from(extra));
        }
    }
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ""] } else { &[""] };
    for dir in dirs {
        for ext in exts {
            let candidate = dir.join(format!("{bin}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
