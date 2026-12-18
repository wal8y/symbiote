mod git;
mod osv;
mod parse;
mod patch;

pub use git::{inspect_commit, CommitInfo, RouteHit};
pub use osv::{query_osv, OsvHit};
pub use parse::{collect_packages, PackageRef};
pub use patch::{apply_patch, plan_patch, ApplyResult, PatchRequest, PlannedPatch};

use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CveError {
    #[error("{0}")]
    Message(String),
    #[error("osv request failed")]
    Http(#[from] reqwest::Error),
}

pub async fn scan_repo(repo: &Path, client: &reqwest::Client) -> Result<ScanReport, CveError> {
    if !repo.is_dir() {
        return Err(CveError::Message("repo path is not a directory".into()));
    }
    let commit = inspect_commit(repo).map_err(CveError::Message)?;
    let packages = collect_packages(repo);
    let hits = if packages.is_empty() {
        Vec::new()
    } else {
        query_osv(client, &packages).await?
    };
    Ok(ScanReport {
        repo: repo.display().to_string(),
        routes: commit.routes,
        hits,
        notes: if packages.is_empty() {
            vec!["no lockfiles found".into()]
        } else {
            Vec::new()
        },
    })
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub repo: String,
    pub routes: Vec<RouteHit>,
    pub hits: Vec<OsvHit>,
    pub notes: Vec<String>,
}
