use std::path::Path;

use toml::Value;

#[derive(Debug, Clone, Default)]
pub struct DaemonConfig {
    pub console_port: u16,
    pub proxy_port: u16,
    pub console_host: String,
    pub proxy_host: String,
    pub data_dir: String,
    pub service: Option<(String, String)>,
}

pub fn render(existing: Option<&str>, cfg: &DaemonConfig) -> anyhow::Result<String> {
    let mut doc: toml::Table = match existing {
        Some(text) if !text.trim().is_empty() => toml::from_str(text).map_err(|err| anyhow::anyhow!("the existing config does not parse: {err}"))?,
        _ => toml::Table::new(),
    };
    doc.insert("console_port".into(), Value::Integer(i64::from(cfg.console_port)));
    doc.insert("proxy_port".into(), Value::Integer(i64::from(cfg.proxy_port)));
    doc.insert("console_host".into(), Value::String(cfg.console_host.clone()));
    doc.insert("proxy_host".into(), Value::String(cfg.proxy_host.clone()));
    doc.insert("data_dir".into(), Value::String(cfg.data_dir.clone()));
    doc.remove("host");
    let has_ingest = doc.get("ingest_key").and_then(Value::as_str).is_some_and(|k| !k.trim().is_empty());
    if !has_ingest {
        doc.insert("ingest_key".into(), Value::String(symbiote_core::random_hex(32)));
    }
    if let Some((name, upstream)) = &cfg.service {
        let mut services: Vec<Value> = doc.get("services").and_then(Value::as_array).cloned().unwrap_or_default();
        services.retain(|s| s.get("name").and_then(Value::as_str) != Some(name.as_str()));
        let mut entry = toml::Table::new();
        entry.insert("name".into(), Value::String(name.clone()));
        entry.insert("upstream".into(), Value::String(upstream.clone()));
        services.insert(0, Value::Table(entry));
        doc.insert("services".into(), Value::Array(services));
    }
    let text = toml::to_string(&doc)?;
    let check: symbiote_core::FileConfig = toml::from_str(&text)?;
    if check.console_port != Some(cfg.console_port) {
        anyhow::bail!("the generated config did not round-trip");
    }
    Ok(text)
}

pub fn write(file: &Path, cfg: &DaemonConfig) -> anyhow::Result<()> {
    let existing = std::fs::read_to_string(file).ok();
    let text = render(existing.as_deref(), cfg)?;
    super::state::write_private(file, text.as_bytes())
}

pub fn set_proxy(file: &Path, proxy_port: u16, service: Option<(String, String)>) -> anyhow::Result<()> {
    let existing = std::fs::read_to_string(file)?;
    let current: symbiote_core::FileConfig = toml::from_str(&existing)?;
    let cfg = DaemonConfig {
        console_port: current.console_port.unwrap_or(3001),
        proxy_port,
        console_host: current.console_host.unwrap_or_else(|| "127.0.0.1".into()),
        proxy_host: current.proxy_host.unwrap_or_else(|| "0.0.0.0".into()),
        data_dir: current.data_dir.unwrap_or_else(symbiote_core::default_data_dir),
        service,
    };
    write(file, &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_keeps_unrelated_settings_and_puts_the_new_service_first() {
        let existing = "block_threshold = 55\nconsole_port = 1\n\n[[services]]\nname = \"old\"\nupstream = \"http://127.0.0.1:1\"\n\n[[services]]\nname = \"shop\"\nupstream = \"http://127.0.0.1:2\"\n";
        let cfg = DaemonConfig {
            console_port: 3001,
            proxy_port: 8081,
            console_host: "0.0.0.0".into(),
            proxy_host: "0.0.0.0".into(),
            data_dir: "/var/lib/symbiote".into(),
            service: Some(("shop".into(), "http://127.0.0.1:3000".into())),
        };
        let text = render(Some(existing), &cfg).unwrap();
        let parsed: symbiote_core::FileConfig = toml::from_str(&text).unwrap();
        assert_eq!(parsed.block_threshold, Some(55));
        assert_eq!(parsed.console_port, Some(3001));
        assert_eq!(parsed.services.len(), 2);
        assert_eq!(parsed.services[0].name, "shop");
        assert_eq!(parsed.services[0].upstream, "http://127.0.0.1:3000");
        assert_eq!(parsed.ingest_key.as_deref().map(str::len), Some(64));
        let again = render(Some(&text), &cfg).unwrap();
        let reparsed: symbiote_core::FileConfig = toml::from_str(&again).unwrap();
        assert_eq!(reparsed.ingest_key, parsed.ingest_key);
        assert!(render(Some("not = [valid"), &cfg).is_err());
    }
}
