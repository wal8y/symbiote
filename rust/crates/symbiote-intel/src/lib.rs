pub mod feeds;
pub mod ioc;
pub mod ranges;
pub mod sources;

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use maxminddb::{geoip2, Reader};
use serde::Serialize;
use tracing::{info, warn};

use ranges::RangeSet;
use sources::{Kind, HOSTING_ASNS, HOSTING_HINTS, SOURCES};

const LIST_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const DB_MAX_AGE: Duration = Duration::from_secs(32 * 24 * 3600);
const CACHE_LIMIT: usize = 50_000;

#[derive(Debug, Clone, Serialize, Default)]
pub struct IpInfo {
    pub ip: String,
    pub private: bool,
    pub country: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub datacenter: Option<String>,
    pub tor: bool,
    pub listed: bool,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SourceStatus {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub ranges: usize,
    pub updated_at: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Status {
    pub geo_db: Option<String>,
    pub asn_db: Option<String>,
    pub sources: Vec<SourceStatus>,
    pub refreshed_at: Option<String>,
    pub attribution: &'static str,
}

#[derive(Default)]
struct Inner {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    datacenter: RangeSet,
    tor: RangeSet,
    listed: RangeSet,
    status: Status,
}

pub struct Intel {
    dir: PathBuf,
    inner: RwLock<Inner>,
    cache: Mutex<HashMap<IpAddr, IpInfo>>,
    http: reqwest::Client,
    refreshing: tokio::sync::Mutex<()>,
}

impl Intel {
    pub fn open(data_dir: impl AsRef<Path>) -> Arc<Self> {
        let dir = data_dir.as_ref().join("intel");
        let _ = std::fs::create_dir_all(dir.join("lists"));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent("symbiote-intel/0.1")
            .build()
            .unwrap_or_default();
        let intel = Arc::new(Self {
            dir,
            inner: RwLock::new(Inner::default()),
            cache: Mutex::new(HashMap::new()),
            http,
            refreshing: tokio::sync::Mutex::new(()),
        });
        intel.reload();
        intel
    }

    fn reload(&self) {
        let mut inner = Inner {
            city: open_db(&self.dir.join("dbip-city-lite.mmdb")),
            asn: open_db(&self.dir.join("dbip-asn-lite.mmdb")),
            ..Inner::default()
        };
        let mut dc = Vec::new();
        let mut tor = Vec::new();
        let mut listed = Vec::new();
        let mut statuses = Vec::new();
        for source in SOURCES {
            let file = self.list_path(source.id);
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            let entries: Vec<(String, String)> =
                text.lines().filter(|l| !l.is_empty()).map(|l| (l.to_string(), source.label.to_string())).collect();
            statuses.push(SourceStatus {
                id: source.id.into(),
                label: source.label.into(),
                kind: kind_name(source.kind).into(),
                ranges: entries.len(),
                updated_at: modified(&file),
                error: None,
            });
            match source.kind {
                Kind::Datacenter => dc.extend(entries),
                Kind::Tor => tor.extend(entries),
                Kind::Listed => listed.extend(entries),
            }
        }
        inner.datacenter = RangeSet::build(dc);
        inner.tor = RangeSet::build(tor);
        inner.listed = RangeSet::build(listed);
        inner.status = Status {
            geo_db: inner.city.as_ref().map(|r| r.metadata.database_type.clone()),
            asn_db: inner.asn.as_ref().map(|r| r.metadata.database_type.clone()),
            sources: statuses,
            refreshed_at: modified(&self.dir.join("lists")),
            attribution: "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0",
        };
        if let Ok(mut guard) = self.inner.write() {
            *guard = inner;
        }
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    fn list_path(&self, id: &str) -> PathBuf {
        self.dir.join("lists").join(format!("{id}.txt"))
    }

    pub fn status(&self) -> Status {
        self.inner.read().map(|i| i.status.clone()).unwrap_or_default()
    }

    pub fn lookup_str(&self, ip: &str) -> Option<IpInfo> {
        ip.trim().parse::<IpAddr>().ok().map(|ip| self.lookup(ip))
    }

    pub fn lookup(&self, ip: IpAddr) -> IpInfo {
        if let Some(hit) = self.cache.lock().ok().and_then(|c| c.get(&ip).cloned()) {
            return hit;
        }
        let info = self.compute(ip);
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= CACHE_LIMIT {
                cache.clear();
            }
            cache.insert(ip, info.clone());
        }
        info
    }

    fn compute(&self, ip: IpAddr) -> IpInfo {
        let mut info = IpInfo { ip: ip.to_string(), ..IpInfo::default() };
        if is_private(ip) {
            info.private = true;
            info.verdict = "private".into();
            return info;
        }
        let Ok(inner) = self.inner.read() else {
            info.verdict = "unknown".into();
            return info;
        };
        if let Some(reader) = &inner.city {
            if let Ok(city) = reader.lookup::<geoip2::City>(ip) {
                if let Some(country) = city.country {
                    info.country = country.iso_code.map(str::to_string);
                    info.country_name = country.names.and_then(|n| n.get("en").map(|s| s.to_string()));
                }
                info.city = city.city.and_then(|c| c.names).and_then(|n| n.get("en").map(|s| s.to_string()));
                if let Some(loc) = city.location {
                    info.lat = loc.latitude;
                    info.lon = loc.longitude;
                }
            }
        }
        if let Some(reader) = &inner.asn {
            if let Ok(asn) = reader.lookup::<geoip2::Asn>(ip) {
                info.asn = asn.autonomous_system_number;
                info.org = asn.autonomous_system_organization.map(str::to_string);
            }
        }
        info.tor = inner.tor.lookup(ip).is_some();
        info.listed = inner.listed.lookup(ip).is_some();
        info.datacenter = inner
            .datacenter
            .lookup(ip)
            .map(str::to_string)
            .or_else(|| info.asn.and_then(|n| HOSTING_ASNS.iter().find(|(a, _)| *a == n).map(|(_, l)| l.to_string())))
            .or_else(|| {
                let org = info.org.as_deref()?.to_ascii_lowercase();
                HOSTING_HINTS.iter().any(|h| org.contains(h)).then(|| info.org.clone().unwrap_or_default())
            });
        info.verdict = if info.tor {
            "tor"
        } else if info.listed {
            "listed"
        } else if info.datacenter.is_some() {
            "datacenter"
        } else if info.country.is_some() || info.asn.is_some() {
            "residential"
        } else {
            "unknown"
        }
        .into();
        info
    }

    pub async fn refresh(&self, force: bool) -> Status {
        let _guard = self.refreshing.lock().await;
        let mut errors: HashMap<&str, String> = HashMap::new();

        for (kind, file) in [("city", "dbip-city-lite.mmdb"), ("asn", "dbip-asn-lite.mmdb")] {
            let path = self.dir.join(file);
            if !force && fresh(&path, DB_MAX_AGE) {
                continue;
            }
            if let Err(err) = self.download_dbip(kind, &path).await {
                warn!(%err, kind, "db-ip download");
                errors.insert(if kind == "city" { "geo" } else { "asn" }, err);
            }
        }

        for source in SOURCES {
            let path = self.list_path(source.id);
            if !force && fresh(&path, LIST_MAX_AGE) {
                continue;
            }
            let mut cidrs = Vec::new();
            let mut failed = None;
            for url in source.urls {
                match self.fetch_text(url).await {
                    Ok(text) => cidrs.extend((source.parse)(&text)),
                    Err(err) => failed = Some(err),
                }
            }
            match (cidrs.is_empty(), failed) {
                (false, _) => {
                    let tmp = path.with_extension("tmp");
                    if tokio::fs::write(&tmp, cidrs.join("\n")).await.is_ok() {
                        let _ = tokio::fs::rename(&tmp, &path).await;
                    }
                }
                (true, err) => {
                    errors.insert(source.id, err.unwrap_or_else(|| "empty list".into()));
                }
            }
        }
        let _ = filetime_touch(&self.dir.join("lists"));
        self.reload();
        let mut status = self.status();
        for s in &mut status.sources {
            if let Some(err) = errors.get(s.id.as_str()) {
                s.error = Some(err.clone());
            }
        }
        info!(datacenter = status.sources.iter().filter(|s| s.kind == "datacenter").map(|s| s.ranges).sum::<usize>(), "ip intel refreshed");
        status
    }

    pub fn spawn_updater(self: &Arc<Self>) {
        let intel = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                intel.refresh(false).await;
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            }
        });
    }

    async fn fetch_text(&self, url: &str) -> Result<String, String> {
        let res = self.http.get(url).send().await.map_err(|e| e.to_string())?;
        if !res.status().is_success() {
            return Err(format!("{url}: HTTP {}", res.status()));
        }
        res.text().await.map_err(|e| e.to_string())
    }

    async fn download_dbip(&self, kind: &str, dest: &Path) -> Result<(), String> {
        let now = chrono::Utc::now();
        let prev = now - chrono::Duration::days(28);
        let mut last_err = String::new();
        for month in [now.format("%Y-%m").to_string(), prev.format("%Y-%m").to_string()] {
            let url = format!("https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz");
            let res = match self.http.get(&url).timeout(Duration::from_secs(300)).send().await {
                Ok(r) if r.status().is_success() => r,
                Ok(r) => {
                    last_err = format!("{url}: HTTP {}", r.status());
                    continue;
                }
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
            };
            let gz = res.bytes().await.map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut raw).map_err(|e| e.to_string())?;
            Reader::from_source(raw.clone()).map_err(|e| format!("invalid database: {e}"))?;
            let tmp = dest.with_extension("tmp");
            tokio::fs::write(&tmp, raw).await.map_err(|e| e.to_string())?;
            tokio::fs::rename(&tmp, dest).await.map_err(|e| e.to_string())?;
            info!(%url, "downloaded db-ip database");
            return Ok(());
        }
        Err(last_err)
    }
}

fn open_db(path: &Path) -> Option<Reader<Vec<u8>>> {
    let bytes = std::fs::read(path).ok()?;
    Reader::from_source(bytes).ok()
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Datacenter => "datacenter",
        Kind::Tor => "tor",
        Kind::Listed => "listed",
    }
}

fn modified(path: &Path) -> Option<String> {
    let time = std::fs::metadata(path).ok()?.modified().ok()?;
    Some(chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339())
}

fn fresh(path: &Path, max_age: Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < max_age && std::fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false))
}

fn filetime_touch(dir: &Path) -> std::io::Result<()> {
    let marker = dir.join(".refreshed");
    std::fs::write(&marker, b"")?;
    std::fs::remove_file(marker)
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback() || v6.is_unspecified() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses_short_circuit() {
        let intel = Intel::open(std::env::temp_dir().join("symbiote-intel-test-private"));
        for ip in ["127.0.0.1", "10.2.3.4", "192.168.1.1", "100.64.0.1", "::1", "fd00::1", "::ffff:10.0.0.1"] {
            let info = intel.lookup_str(ip).unwrap();
            assert!(info.private, "{ip}");
            assert_eq!(info.verdict, "private");
        }
        assert!(!is_private("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn classifies_from_cached_lists_without_network() {
        let dir = std::env::temp_dir().join(format!("symbiote-intel-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("intel/lists")).unwrap();
        std::fs::write(dir.join("intel/lists/aws.txt"), "3.4.0.0/16\n").unwrap();
        std::fs::write(dir.join("intel/lists/tor.txt"), "185.220.101.1\n").unwrap();
        std::fs::write(dir.join("intel/lists/spamhaus.txt"), "1.10.16.0/20\n").unwrap();
        let intel = Intel::open(&dir);
        let aws = intel.lookup_str("3.4.5.6").unwrap();
        assert_eq!(aws.datacenter.as_deref(), Some("AWS"));
        assert_eq!(aws.verdict, "datacenter");
        assert_eq!(intel.lookup_str("185.220.101.1").unwrap().verdict, "tor");
        assert_eq!(intel.lookup_str("1.10.20.1").unwrap().verdict, "listed");
        assert_eq!(intel.lookup_str("9.9.9.9").unwrap().verdict, "unknown");
        let _ = std::fs::remove_dir_all(dir);
    }
}
