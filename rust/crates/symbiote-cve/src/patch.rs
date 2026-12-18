use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

static NAME_OK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_@./+-]+$").expect("name"));
static VERSION_OK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.+_-]+$").expect("version"));

#[derive(Debug, Clone)]
pub struct PatchRequest {
    pub repo: PathBuf,
    pub ecosystem: String,
    pub package: String,
    pub to_version: String,
    pub lockfile: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedPatch {
    RewriteRequirements { file: PathBuf },
    Command { program: String, args: Vec<String> },
    Manual { instruction: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyResult {
    Applied { detail: String },
    Manual { instruction: String },
}

pub fn plan_patch(request: &PatchRequest) -> Result<PlannedPatch, String> {
    if !safe_token(&NAME_OK, &request.package) || !safe_token(&VERSION_OK, &request.to_version) {
        return Err("package name or version is not a plain pin".into());
    }
    if request.lockfile.contains("..") || request.lockfile.starts_with('/') {
        return Err("lockfile path must stay inside the repo".into());
    }
    match request.ecosystem.as_str() {
        "PyPI" if request.lockfile.ends_with("requirements.txt") => Ok(PlannedPatch::RewriteRequirements {
            file: request.repo.join(&request.lockfile),
        }),
        "npm" => Ok(PlannedPatch::Command {
            program: "npm".into(),
            args: vec![
                "install".into(),
                format!("{}@{}", request.package, request.to_version),
                "--package-lock-only".into(),
                "--ignore-scripts".into(),
            ],
        }),
        "crates.io" => Ok(PlannedPatch::Command {
            program: "cargo".into(),
            args: vec![
                "update".into(),
                "-p".into(),
                request.package.clone(),
                "--precise".into(),
                request.to_version.clone(),
            ],
        }),
        "Go" => Ok(PlannedPatch::Command {
            program: "go".into(),
            args: vec!["get".into(), format!("{}@{}", request.package, request.to_version)],
        }),
        "PyPI" => Ok(PlannedPatch::Command {
            program: "poetry".into(),
            args: vec!["add".into(), format!("{}=={}", request.package, request.to_version)],
        }),
        "Packagist" => Ok(PlannedPatch::Command {
            program: "composer".into(),
            args: vec![
                "update".into(),
                format!("{}:{}", request.package, request.to_version),
                "--no-scripts".into(),
            ],
        }),
        other => Ok(PlannedPatch::Manual {
            instruction: format!("set {other} package {} to {}", request.package, request.to_version),
        }),
    }
}

pub fn apply_patch(request: &PatchRequest) -> Result<ApplyResult, String> {
    match plan_patch(request)? {
        PlannedPatch::RewriteRequirements { file } => {
            rewrite_requirements(&file, &request.package, &request.to_version)?;
            Ok(ApplyResult::Applied {
                detail: format!("pinned {} to {} in {}", request.package, request.to_version, file.display()),
            })
        }
        PlannedPatch::Manual { instruction } => Ok(ApplyResult::Manual { instruction }),
        PlannedPatch::Command { program, args } => {
            if !program_exists(&program) {
                return Ok(ApplyResult::Manual {
                    instruction: format!(
                        "{program} is not installed. Set {} to {} in {}",
                        request.package, request.to_version, request.lockfile
                    ),
                });
            }
            let output = Command::new(&program)
                .args(&args)
                .current_dir(&request.repo)
                .output()
                .map_err(|err| err.to_string())?;
            if output.status.success() {
                Ok(ApplyResult::Applied {
                    detail: format!("{program} updated {} to {}", request.package, request.to_version),
                })
            } else {
                let err = String::from_utf8_lossy(&output.stderr);
                let out = String::from_utf8_lossy(&output.stdout);
                Err(format!("{program} failed: {} {}", err.trim(), out.trim()).trim().to_string())
            }
        }
    }
}

fn rewrite_requirements(file: &Path, package: &str, version: &str) -> Result<(), String> {
    let text = fs::read_to_string(file).map_err(|err| err.to_string())?;
    let mut changed = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((name, _)) = trimmed.split_once("==") {
            let bare = name.split('[').next().unwrap_or(name).trim();
            if normalize_py(bare) == normalize_py(package) {
                let prefix = line.find(name).map(|index| &line[..index]).unwrap_or("");
                lines.push(format!("{prefix}{bare}=={version}"));
                changed = true;
                continue;
            }
        }
        lines.push(line.to_string());
    }
    if !changed {
        return Err(format!("no {package}== pin in {}", file.display()));
    }
    fs::write(file, lines.join("\n") + "\n").map_err(|err| err.to_string())
}

fn normalize_py(name: &str) -> String {
    name.chars()
        .map(|ch| if ch == '_' { '-' } else { ch })
        .collect::<String>()
        .to_lowercase()
}

fn safe_token(pattern: &Regex, value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-') && !value.contains("..") && pattern.is_match(value)
}

fn program_exists(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_plan_is_argv_not_a_shell_string() {
        let request = PatchRequest {
            repo: PathBuf::from("/tmp/app"),
            ecosystem: "npm".into(),
            package: "left-pad".into(),
            to_version: "1.3.1".into(),
            lockfile: "package-lock.json".into(),
        };
        match plan_patch(&request).unwrap() {
            PlannedPatch::Command { program, args } => {
                assert_eq!(program, "npm");
                assert_eq!(args[1], "left-pad@1.3.1");
                assert!(args.iter().any(|arg| arg == "--ignore-scripts"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_a_package_name_that_looks_like_a_flag() {
        let request = PatchRequest {
            repo: PathBuf::from("/tmp/app"),
            ecosystem: "crates.io".into(),
            package: "--precise".into(),
            to_version: "1.0.0".into(),
            lockfile: "Cargo.lock".into(),
        };
        assert!(plan_patch(&request).is_err());
    }

    #[test]
    fn rewrites_only_the_named_requirements_pin() {
        let dir = std::env::temp_dir().join(format!("symbiote-req-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("requirements.txt");
        fs::write(&file, "requests==2.31.0\nflask==3.0.0\n").unwrap();
        let request = PatchRequest {
            repo: dir.clone(),
            ecosystem: "PyPI".into(),
            package: "requests".into(),
            to_version: "2.32.3".into(),
            lockfile: "requirements.txt".into(),
        };
        match apply_patch(&request).unwrap() {
            ApplyResult::Applied { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("requests==2.32.3"));
        assert!(text.contains("flask==3.0.0"));
        let _ = fs::remove_dir_all(&dir);
    }
}
