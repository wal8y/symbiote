use std::fs;
use std::path::Path;

use serde_json::Value;
use walkdir::WalkDir;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRef {
    pub name: String,
    pub ecosystem: String,
    pub version: String,
    pub lockfile: String,
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "dist", "vendor", ".venv"];

pub fn collect_packages(repo: &Path) -> Vec<PackageRef> {
    let mut found = Vec::new();
    for entry in WalkDir::new(repo).max_depth(4).into_iter().filter_map(|item| item.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.depth() > 0
            && entry
                .path()
                .components()
                .any(|component| SKIP_DIRS.iter().any(|skip| component.as_os_str() == *skip))
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        let Ok(text) = read_capped(entry.path(), 20 * 1024 * 1024) else {
            continue;
        };
        let relative = entry
            .path()
            .strip_prefix(repo)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        match name.as_ref() {
            "package-lock.json" => found.extend(parse_package_lock(&text, &relative)),
            "Cargo.lock" => found.extend(parse_cargo_lock(&text, &relative)),
            "go.sum" => found.extend(parse_go_sum(&text, &relative)),
            "requirements.txt" => found.extend(parse_requirements(&text, &relative)),
            "poetry.lock" => found.extend(parse_poetry_lock(&text, &relative)),
            "composer.lock" => found.extend(parse_composer_lock(&text, &relative)),
            _ => {}
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    found.dedup();
    found
}

fn read_capped(path: &Path, max: usize) -> Result<String, ()> {
    let meta = fs::metadata(path).map_err(|_| ())?;
    if meta.len() as usize > max {
        return Err(());
    }
    fs::read_to_string(path).map_err(|_| ())
}

pub fn parse_package_lock(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = value.get("packages").and_then(|item| item.as_object()) {
        for (path, meta) in packages {
            if path.is_empty() {
                continue;
            }
            let Some(name) = npm_name(path) else {
                continue;
            };
            let Some(version) = meta.get("version").and_then(|item| item.as_str()) else {
                continue;
            };
            out.push(pkg(name, "npm", version, lockfile));
        }
    }
    out
}

fn npm_name(path: &str) -> Option<String> {
    let marker = "node_modules/";
    let index = path.rfind(marker)?;
    let name = &path[index + marker.len()..];
    if name.is_empty() || name.contains('/') && !name.starts_with('@') {
        if name.starts_with('@') {
            let parts: Vec<&str> = name.split('/').collect();
            if parts.len() >= 2 {
                return Some(format!("{}/{}", parts[0], parts[1]));
            }
        }
        return Some(name.rsplit('/').next()?.to_string());
    }
    Some(name.to_string())
}

pub fn parse_cargo_lock(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut name = None;
    let mut version = None;
    let mut has_source = false;
    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 has_source: &mut bool,
                 out: &mut Vec<PackageRef>| {
        if *has_source {
            if let (Some(name), Some(version)) = (name.take(), version.take()) {
                out.push(pkg(name, "crates.io", &version, lockfile));
            }
        } else {
            name.take();
            version.take();
        }
        *has_source = false;
    };
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            flush(&mut name, &mut version, &mut has_source, &mut out);
            continue;
        }
        if let Some(value) = quoted(line, "name") {
            name = Some(value);
        } else if let Some(value) = quoted(line, "version") {
            version = Some(value);
        } else if line.starts_with("source ") || line.starts_with("source=") {
            has_source = true;
        }
    }
    flush(&mut name, &mut version, &mut has_source, &mut out);
    out
}

pub fn parse_go_sum(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(module) = parts.next() else { continue };
        let Some(version) = parts.next() else { continue };
        if version.ends_with("/go.mod") {
            continue;
        }
        out.push(pkg(module, "Go", version, lockfile));
    }
    out
}

pub fn parse_requirements(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("-") {
            continue;
        }
        let Some((name, version)) = line.split_once("==") else {
            continue;
        };
        let name = name.split('[').next().unwrap_or(name).trim();
        let version = version.split(|ch: char| ch == ';' || ch == ' ' || ch == '\\').next().unwrap_or(version).trim();
        if name.is_empty() || version.is_empty() {
            continue;
        }
        out.push(pkg(name, "PyPI", version, lockfile));
    }
    out
}

pub fn parse_poetry_lock(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut name = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            name = None;
            continue;
        }
        if let Some(value) = quoted(line, "name") {
            name = Some(value);
        } else if let Some(value) = quoted(line, "version") {
            if let Some(name) = name.take() {
                out.push(pkg(name, "PyPI", &value, lockfile));
            }
        }
    }
    out
}

pub fn parse_composer_lock(text: &str, lockfile: &str) -> Vec<PackageRef> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for key in ["packages", "packages-dev"] {
        let Some(list) = value.get(key).and_then(|item| item.as_array()) else {
            continue;
        };
        for package in list {
            let Some(name) = package.get("name").and_then(|item| item.as_str()) else {
                continue;
            };
            let Some(version) = package.get("version").and_then(|item| item.as_str()) else {
                continue;
            };
            let version = version.trim_start_matches('v');
            out.push(pkg(name, "Packagist", version, lockfile));
        }
    }
    out
}

fn quoted(line: &str, field: &str) -> Option<String> {
    let rest = line.strip_prefix(field)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let rest = rest.strip_prefix('"')?.strip_suffix('"')?;
    Some(rest.to_string())
}

fn pkg(name: impl Into<String>, ecosystem: &str, version: &str, lockfile: &str) -> PackageRef {
    PackageRef {
        name: name.into(),
        ecosystem: ecosystem.into(),
        version: version.into(),
        lockfile: lockfile.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_lock_registry_packages_only() {
        let text = r#"
[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let packages = parse_cargo_lock(text, "Cargo.lock");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "serde");
        assert_eq!(packages[0].ecosystem, "crates.io");
    }

    #[test]
    fn parses_package_lock_and_requirements() {
        let lock = r#"{"packages":{"":{"name":"app"},"node_modules/left-pad":{"version":"1.3.0"},"node_modules/@scope/pkg":{"version":"2.0.0"}}}"#;
        let npm = parse_package_lock(lock, "package-lock.json");
        assert!(npm.iter().any(|pkg| pkg.name == "left-pad" && pkg.version == "1.3.0"));
        assert!(npm.iter().any(|pkg| pkg.name == "@scope/pkg"));

        let req = parse_requirements("requests==2.32.3\n# comment\n", "requirements.txt");
        assert_eq!(req[0].ecosystem, "PyPI");
        assert_eq!(req[0].version, "2.32.3");
    }

    #[test]
    fn parses_go_sum_poetry_and_composer() {
        let go = parse_go_sum("github.com/foo/bar v1.2.3 h1:abc\ngithub.com/foo/bar v1.2.3/go.mod h1:def\n", "go.sum");
        assert_eq!(go.len(), 1);
        assert_eq!(go[0].version, "v1.2.3");

        let poetry = parse_poetry_lock("[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\n", "poetry.lock");
        assert_eq!(poetry[0].name, "httpx");

        let composer = parse_composer_lock(
            r#"{"packages":[{"name":"symfony/console","version":"v6.4.0"}]}"#,
            "composer.lock",
        );
        assert_eq!(composer[0].version, "6.4.0");
        assert_eq!(composer[0].ecosystem, "Packagist");
    }
}
