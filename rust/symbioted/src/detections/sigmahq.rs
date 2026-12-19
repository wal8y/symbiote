use std::collections::BTreeMap;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use symbiote_sigma::{compile, Problem};

use super::hub;
use super::rules::{rule_id, save_row};
use crate::state::AppState;

pub const VERSION: &str = "r2026-07-01";
pub const ARCHIVE: &str = "sigma_all_rules.zip";
pub const SHA256: &str = "5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085";
pub const LICENSE: &str = "SigmaHQ rules are licensed under the Detection Rule License (DRL) 1.1 (https://github.com/SigmaHQ/Detection-Rule-License). Use requires attribution: each imported rule keeps its author and references, and Symbiote shows this notice where the rules are listed. Rules are downloaded at runtime from the official SigmaHQ release and are not part of Symbiote.";
const MAX_ARCHIVE: usize = 32 * 1024 * 1024;
const MAX_ENTRY: usize = 1024 * 1024;
const MAX_TOTAL: usize = 96 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ImportStatus {
    pub state: String,
    pub version: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub scanned: usize,
    pub imported: usize,
    pub skipped: usize,
    pub skipped_reasons: BTreeMap<String, usize>,
    pub error: Option<String>,
}

fn source() -> (String, String) {
    let url = std::env::var("SYMBIOTE_SIGMAHQ_URL").ok().filter(|u| !u.trim().is_empty()).unwrap_or_else(|| format!("https://github.com/SigmaHQ/sigma/releases/download/{VERSION}/{ARCHIVE}"));
    let sha = std::env::var("SYMBIOTE_SIGMAHQ_SHA256").ok().filter(|s| s.len() == 64).unwrap_or_else(|| SHA256.to_string());
    (url, sha.to_ascii_lowercase())
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

pub fn read_zip(bytes: &[u8], mut keep: impl FnMut(&str) -> bool) -> Result<Vec<(String, String)>, String> {
    let tail_start = bytes.len().saturating_sub(65_557);
    let eocd = (tail_start..bytes.len().saturating_sub(21)).rev().find(|&i| bytes.get(i..i + 4) == Some(&[0x50, 0x4b, 0x05, 0x06])).ok_or("not a zip archive")?;
    let count = u16_at(bytes, eocd + 10).ok_or("truncated zip")?;
    let mut at = u32_at(bytes, eocd + 16).ok_or("truncated zip")?;
    if count > 50_000 {
        return Err("zip has too many entries".into());
    }
    let mut out = Vec::new();
    let mut total = 0usize;
    for _ in 0..count {
        if bytes.get(at..at + 4) != Some(&[0x50, 0x4b, 0x01, 0x02]) {
            return Err("bad central directory".into());
        }
        let method = u16_at(bytes, at + 10).ok_or("truncated zip")?;
        let csize = u32_at(bytes, at + 20).ok_or("truncated zip")?;
        let usize_ = u32_at(bytes, at + 24).ok_or("truncated zip")?;
        let nlen = u16_at(bytes, at + 28).ok_or("truncated zip")?;
        let elen = u16_at(bytes, at + 30).ok_or("truncated zip")?;
        let clen = u16_at(bytes, at + 32).ok_or("truncated zip")?;
        let local = u32_at(bytes, at + 42).ok_or("truncated zip")?;
        let name = String::from_utf8_lossy(bytes.get(at + 46..at + 46 + nlen).ok_or("truncated zip")?).to_string();
        at += 46 + nlen + elen + clen;
        if name.ends_with('/') || !keep(&name) || usize_ > MAX_ENTRY {
            continue;
        }
        if bytes.get(local..local + 4) != Some(&[0x50, 0x4b, 0x03, 0x04]) {
            return Err("bad local header".into());
        }
        let lname = u16_at(bytes, local + 26).ok_or("truncated zip")?;
        let lextra = u16_at(bytes, local + 28).ok_or("truncated zip")?;
        let start = local + 30 + lname + lextra;
        let data = bytes.get(start..start + csize).ok_or("truncated zip entry")?;
        let mut text = Vec::with_capacity(usize_.min(MAX_ENTRY));
        match method {
            0 => text.extend_from_slice(data),
            8 => {
                flate2::read::DeflateDecoder::new(data).take(MAX_ENTRY as u64 + 1).read_to_end(&mut text).map_err(|e| format!("inflate {name}: {e}"))?;
            }
            _ => continue,
        }
        if text.len() > MAX_ENTRY {
            continue;
        }
        total += text.len();
        if total > MAX_TOTAL {
            return Err("archive expands beyond the size cap".into());
        }
        out.push((name, String::from_utf8_lossy(&text).into_owned()));
    }
    Ok(out)
}

fn set(state: &AppState, f: impl FnOnce(&mut ImportStatus)) {
    if let Ok(mut s) = hub(state).sigmahq.lock() {
        f(&mut s);
    }
}

pub fn status(state: &AppState) -> ImportStatus {
    hub(state).sigmahq.lock().map(|s| s.clone()).unwrap_or_default()
}

async fn download(state: &AppState, url: &str, sha: &str) -> Result<Vec<u8>, String> {
    let dir = std::path::Path::new(&state.config.data_dir).join("sigma");
    let cached = dir.join(format!("sigmahq-{VERSION}-{}.zip", &sha[..12]));
    if let Ok(bytes) = std::fs::read(&cached) {
        if hex::encode(Sha256::digest(&bytes)) == sha {
            return Ok(bytes);
        }
    }
    let response = state.http.get(url).send().await.map_err(|e| format!("download failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("download failed: HTTP {}", response.status()));
    }
    if response.content_length().is_some_and(|n| n as usize > MAX_ARCHIVE) {
        return Err("archive is larger than 32 MiB".into());
    }
    let mut bytes = Vec::new();
    let mut stream = response;
    while let Some(chunk) = stream.chunk().await.map_err(|e| format!("download failed: {e}"))? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_ARCHIVE {
            return Err("archive is larger than 32 MiB".into());
        }
    }
    let got = hex::encode(Sha256::digest(&bytes));
    if got != sha {
        return Err(format!("sha256 mismatch: expected {sha}, got {got}; refusing to import"));
    }
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(&cached, &bytes);
    Ok(bytes)
}

pub async fn run_import(state: AppState) {
    let (url, sha) = source();
    set(&state, |s| {
        *s = ImportStatus { state: "running".into(), version: VERSION.into(), started_at: Some(chrono::Utc::now().to_rfc3339()), ..ImportStatus::default() };
    });
    let result = async {
        let bytes = download(&state, &url, &sha).await?;
        let files = read_zip(&bytes, |name| name.ends_with(".yml") && (name.starts_with("rules/") || name.starts_with("rules-emerging-threats/") || name.starts_with("rules-threat-hunting/")))?;
        let mut imported = 0usize;
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        let scanned = files.len();
        state.store.delete_sigma_origin("sigmahq").await.map_err(|e| e.to_string())?;
        for (_, text) in files {
            match compile(&text) {
                Ok(rule) => {
                    let id = rule_id(&rule.meta);
                    if let Ok(Some(existing)) = state.store.get_sigma_rule(&id).await {
                        if existing.origin != "sigmahq" {
                            *reasons.entry("id already used by another rule".into()).or_insert(0) += 1;
                            continue;
                        }
                    }
                    let enabled = !matches!(rule.meta.status.as_deref(), Some("deprecated" | "unsupported"));
                    match state.store.save_sigma_rule(&save_row(&rule, &id, "sigmahq", &text, enabled, "alert"), false).await {
                        Ok(_) => imported += 1,
                        Err(err) => *reasons.entry(format!("store error: {err}")).or_insert(0) += 1,
                    }
                }
                Err(fail) => {
                    let key = match &fail.problem {
                        Problem::Invalid { .. } => "invalid rule".to_string(),
                        p => p.reason(),
                    };
                    *reasons.entry(key).or_insert(0) += 1;
                }
            }
        }
        Ok::<_, String>((scanned, imported, reasons))
    }
    .await;
    match result {
        Ok((scanned, imported, reasons)) => {
            let skipped = reasons.values().sum();
            super::rules::reload(&state).await;
            set(&state, |s| {
                s.state = "done".into();
                s.scanned = scanned;
                s.imported = imported;
                s.skipped = skipped;
                s.skipped_reasons = reasons;
                s.finished_at = Some(chrono::Utc::now().to_rfc3339());
            });
            let _ = state.store.set_setting("detections.sigmahq", &serde_json::to_string(&status(&state)).unwrap_or_default()).await;
            super::changed(&state).await;
        }
        Err(err) => set(&state, |s| {
            s.state = "error".into();
            s.error = Some(err);
            s.finished_at = Some(chrono::Utc::now().to_rfc3339());
        }),
    }
}

pub async fn load_saved(state: &AppState) {
    if let Ok(Some(text)) = state.store.setting("detections.sigmahq").await {
        if let Ok(saved) = serde_json::from_str::<ImportStatus>(&text) {
            set(state, |s| {
                if s.state.is_empty() {
                    *s = saved;
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_stored_and_deflated_entries() {
        let mut zip = Vec::new();
        let mut central = Vec::new();
        let entries: [(&str, &[u8], u16); 2] = [("rules/a.yml", b"title: a\n", 0), ("rules/b.yml", b"title: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n", 8)];
        for (name, data, method) in entries {
            let payload = if method == 8 {
                let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                std::io::Write::write_all(&mut enc, data).unwrap();
                enc.finish().unwrap()
            } else {
                data.to_vec()
            };
            let offset = zip.len() as u32;
            zip.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0]);
            zip.extend_from_slice(&method.to_le_bytes());
            zip.extend_from_slice(&[0; 8]);
            zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(&payload);
            central.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 2, 0, 2, 0]);
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&[0, 0]);
        let files = read_zip(&zip, |_| true).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[1].1, "title: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n");
        assert!(read_zip(b"nope", |_| true).is_err());
    }

    #[test]
    fn real_archive_if_present() {
        let Ok(path) = std::env::var("SIGMAHQ_ZIP") else { return };
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), SHA256);
        let files = read_zip(&bytes, |n| n.ends_with(".yml")).unwrap();
        let ok = files.iter().filter(|(_, t)| compile(t).is_ok()).count();
        eprintln!("archive files {} compiled {ok}", files.len());
        assert!(ok > 50);
    }
}
