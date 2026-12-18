use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHit {
    pub method: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub sha: String,
    pub subject: String,
    pub files: Vec<String>,
    pub routes: Vec<RouteHit>,
    pub new_surface: bool,
}

static EXPRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:app|router)\.(get|post|put|patch|delete|all)\(\s*['\"]([^'\"]+)['\"]"#)
        .expect("express")
});

static AXUM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\.route\(\s*['\"]([^'\"]+)['\"]"#).expect("axum")
});

static FASTAPI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)@\w+\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]"#).expect("fastapi")
});

pub fn inspect_commit(repo: &Path) -> Result<CommitInfo, String> {
    let sha = git(repo, &["rev-parse", "HEAD"])?;
    let sha = sha.trim().to_string();
    if sha.is_empty() {
        return Err("repository has no commits".into());
    }
    let subject = git(repo, &["log", "-1", "--format=%s"])
        .unwrap_or_default()
        .trim()
        .chars()
        .take(200)
        .collect();
    let files_text = git(repo, &["show", "-1", "--name-only", "--pretty=format:"]).unwrap_or_default();
    let files: Vec<String> = files_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(100)
        .map(str::to_string)
        .collect();
    let patch = git(repo, &["show", "-1", "--pretty=format:", "--unified=0"]).unwrap_or_default();
    let patch = patch.chars().take(256_000).collect::<String>();
    let routes = parse_routes_from_diff(&patch);
    let new_surface = !routes.is_empty() || files.iter().any(|file| is_route_file(file));
    Ok(CommitInfo {
        sha,
        subject,
        files,
        routes,
        new_surface,
    })
}

pub fn parse_routes_from_diff(diff: &str) -> Vec<RouteHit> {
    let mut routes = Vec::new();
    for line in diff.lines() {
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if added.starts_with('+') {
            continue;
        }
        if let Some(caps) = EXPRESS.captures(added) {
            routes.push(RouteHit {
                method: caps.get(1).map(|m| m.as_str().to_uppercase()).unwrap_or_else(|| "GET".into()),
                path: caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_default(),
            });
        } else if let Some(caps) = FASTAPI.captures(added) {
            routes.push(RouteHit {
                method: caps.get(1).map(|m| m.as_str().to_uppercase()).unwrap_or_else(|| "GET".into()),
                path: caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_default(),
            });
        } else if let Some(caps) = AXUM.captures(added) {
            routes.push(RouteHit {
                method: "ANY".into(),
                path: caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(),
            });
        }
    }
    routes.retain(|route| route.path.starts_with('/'));
    routes.sort_by(|a, b| a.path.cmp(&b.path).then(a.method.cmp(&b.method)));
    routes.dedup();
    routes
}

fn is_route_file(path: &str) -> bool {
    let path = path.to_lowercase();
    ["route", "router", "controller", "endpoint", "handler"]
        .iter()
        .any(|needle| path.contains(needle))
}

fn git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|err| format!("git failed: {err}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git {} failed: {}", args.join(" "), err.trim()));
    }
    String::from_utf8(output.stdout).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_express_axum_and_fastapi_routes_from_added_lines() {
        let diff = r#"
diff --git a/routes.js b/routes.js
+++ b/routes.js
+app.get('/billing', handler)
+router.post("/login", handler)
+.route("/health")
+@app.get('/items')
-app.delete('/old')
"#;
        let routes = parse_routes_from_diff(diff);
        assert!(routes.iter().any(|route| route.method == "GET" && route.path == "/billing"));
        assert!(routes.iter().any(|route| route.method == "POST" && route.path == "/login"));
        assert!(routes.iter().any(|route| route.method == "ANY" && route.path == "/health"));
        assert!(routes.iter().any(|route| route.method == "GET" && route.path == "/items"));
        assert!(!routes.iter().any(|route| route.path == "/old"));
    }
}
