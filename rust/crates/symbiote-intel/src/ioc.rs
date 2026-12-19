use std::collections::HashMap;
use std::net::IpAddr;

use serde::Serialize;

use crate::ranges::{parse_cidr, to_u128};

pub const KINDS: [&str; 9] = ["ip", "cidr", "domain", "url", "sha256", "sha1", "md5", "ja3", "email"];

pub fn is_kind(kind: &str) -> bool {
    KINDS.contains(&kind)
}

fn hex_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn normalize_domain(value: &str) -> Option<String> {
    let v = value.trim().trim_end_matches('.').trim_start_matches("*.").to_ascii_lowercase();
    if v.len() < 3 || v.len() > 253 || !v.contains('.') || v.parse::<IpAddr>().is_ok() {
        return None;
    }
    let ok = v.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && !label.starts_with('-')
    });
    let tld_ok = v.rsplit('.').next().is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic()));
    (ok && tld_ok).then_some(v)
}

pub fn host_of(value: &str) -> Option<String> {
    let rest = value.trim();
    let rest = rest.split_once("://").map(|(_, r)| r).unwrap_or(rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(authority)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

pub fn normalize_url(value: &str) -> Option<String> {
    let raw = value.trim();
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), raw),
    };
    if !matches!(scheme.as_str(), "http" | "https" | "ftp") {
        return None;
    }
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..cut];
    let tail = &rest[cut..];
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority).to_ascii_lowercase();
    let authority = match authority.rsplit_once(':') {
        Some((h, p)) if !authority.ends_with(']') && ((scheme == "http" && p == "80") || (scheme == "https" && p == "443")) => h.to_string(),
        _ => authority,
    };
    let authority = authority.trim_end_matches('.').to_string();
    let host_ok = match host_of(&format!("x://{authority}")) {
        Some(h) => h.parse::<IpAddr>().is_ok() || normalize_domain(&h).is_some() || (h == "localhost"),
        None => false,
    };
    let port_ok = authority.starts_with('[') || authority.rsplit_once(':').is_none_or(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !host_ok || !port_ok {
        return None;
    }
    let tail = tail.split('#').next().unwrap_or("");
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    let mut out = format!("{authority}{path}");
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

pub fn normalize(kind: &str, value: &str) -> Option<(String, String)> {
    let v = value.trim();
    if v.is_empty() || v.len() > 4096 {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    let out = match kind {
        "ip" => {
            let ip: IpAddr = v.trim_start_matches('[').trim_end_matches(']').parse().ok()?;
            let ip = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                other => other,
            };
            ("ip", ip.to_string())
        }
        "cidr" => {
            let (addr, bits) = v.split_once('/')?;
            let ip: IpAddr = addr.parse().ok()?;
            let bits: u8 = bits.parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            if bits > max {
                return None;
            }
            if bits == max {
                return Some(("ip".into(), ip.to_string()));
            }
            parse_cidr(v)?;
            ("cidr", format!("{ip}/{bits}"))
        }
        "domain" => ("domain", normalize_domain(v)?),
        "url" => ("url", normalize_url(v)?),
        "sha256" if hex_len(&lower, 64) => ("sha256", lower),
        "sha1" if hex_len(&lower, 40) => ("sha1", lower),
        "md5" if hex_len(&lower, 32) => ("md5", lower),
        "ja3" if hex_len(&lower, 32) => ("ja3", lower),
        "email" => {
            let (local, domain) = lower.rsplit_once('@')?;
            if local.is_empty() || local.len() > 64 || normalize_domain(domain).is_none() {
                return None;
            }
            ("email", lower.clone())
        }
        "auto" => return detect(v),
        _ => return None,
    };
    Some((out.0.to_string(), out.1))
}

pub fn detect(value: &str) -> Option<(String, String)> {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    if v.contains("://") {
        return normalize("url", v);
    }
    if v.contains('/') && normalize("cidr", v).is_some() {
        return normalize("cidr", v);
    }
    if let Some(out) = normalize("ip", v) {
        return Some(out);
    }
    if let Some((host, port)) = v.rsplit_once(':') {
        if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() {
            if let Some(out) = normalize("ip", host) {
                return Some(out);
            }
        }
    }
    if hex_len(&lower, 64) {
        return Some(("sha256".into(), lower));
    }
    if hex_len(&lower, 40) {
        return Some(("sha1".into(), lower));
    }
    if hex_len(&lower, 32) {
        return Some(("md5".into(), lower));
    }
    if v.contains('@') {
        return normalize("email", v);
    }
    if v.contains('/') {
        return normalize("url", v);
    }
    normalize("domain", v)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IocEntry {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub feed_id: String,
    pub source: String,
    pub confidence: i64,
    pub tags: String,
    pub block: bool,
}

#[derive(Default)]
pub struct IocIndex {
    entries: Vec<IocEntry>,
    ips: HashMap<u128, Vec<u32>>,
    ranges: Vec<(u128, u128, u32)>,
    max_end: Vec<u128>,
    values: HashMap<(u8, String), Vec<u32>>,
}

fn kind_code(kind: &str) -> u8 {
    KINDS.iter().position(|k| *k == kind).unwrap_or(255) as u8
}

impl IocIndex {
    pub fn build(entries: Vec<IocEntry>) -> Self {
        let mut index = IocIndex { entries, ..IocIndex::default() };
        for (i, e) in index.entries.iter().enumerate() {
            let i = i as u32;
            match e.kind.as_str() {
                "ip" => {
                    if let Ok(ip) = e.value.parse::<IpAddr>() {
                        index.ips.entry(to_u128(ip)).or_default().push(i);
                    }
                }
                "cidr" => {
                    if let Some((a, b)) = parse_cidr(&e.value) {
                        index.ranges.push((a, b, i));
                    }
                }
                other => index.values.entry((kind_code(other), e.value.clone())).or_default().push(i),
            }
        }
        index.ranges.sort_by_key(|r| r.0);
        let mut running = 0u128;
        index.max_end = index
            .ranges
            .iter()
            .map(|r| {
                running = running.max(r.1);
                running
            })
            .collect();
        index
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn pick(&self, ids: &[u32], out: &mut Vec<IocEntry>) {
        for &i in ids {
            if let Some(e) = self.entries.get(i as usize) {
                if out.len() < 32 && !out.iter().any(|o| o.id == e.id) {
                    out.push(e.clone());
                }
            }
        }
    }

    pub fn ip(&self, ip: IpAddr) -> Vec<IocEntry> {
        let x = to_u128(ip);
        let mut out = Vec::new();
        if let Some(ids) = self.ips.get(&x) {
            self.pick(ids, &mut out);
        }
        let pos = self.ranges.partition_point(|r| r.0 <= x);
        let mut i = pos;
        while i > 0 {
            i -= 1;
            if self.max_end[i] < x {
                break;
            }
            let (a, b, id) = self.ranges[i];
            if a <= x && x <= b {
                self.pick(&[id], &mut out);
            }
        }
        out
    }

    pub fn domain(&self, host: &str) -> Vec<IocEntry> {
        let mut out = Vec::new();
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.parse::<IpAddr>().is_ok() || self.values.is_empty() {
            return out;
        }
        let code = kind_code("domain");
        let mut rest = host.as_str();
        loop {
            if !rest.contains('.') {
                break;
            }
            if let Some(ids) = self.values.get(&(code, rest.to_string())) {
                self.pick(ids, &mut out);
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => break,
            }
        }
        out
    }

    pub fn exact(&self, kind: &str, value: &str) -> Vec<IocEntry> {
        let mut out = Vec::new();
        if let Some(ids) = self.values.get(&(kind_code(kind), value.to_string())) {
            self.pick(ids, &mut out);
        }
        out
    }

    pub fn url(&self, url: &str) -> Vec<IocEntry> {
        let Some(norm) = normalize_url(url) else { return Vec::new() };
        let mut out = self.exact("url", &norm);
        if let Some((without, _)) = norm.split_once('?') {
            for e in self.exact("url", without) {
                if !out.iter().any(|o| o.id == e.id) {
                    out.push(e);
                }
            }
        }
        out
    }

    pub fn hash(&self, hex: &str) -> Vec<IocEntry> {
        let lower = hex.to_ascii_lowercase();
        let kind = match lower.len() {
            64 => "sha256",
            40 => "sha1",
            32 => "md5",
            _ => return Vec::new(),
        };
        self.exact(kind, &lower)
    }

    pub fn lookup(&self, value: &str) -> Vec<IocEntry> {
        let Some((kind, norm)) = detect(value) else { return Vec::new() };
        match kind.as_str() {
            "ip" => norm.parse::<IpAddr>().map(|ip| self.ip(ip)).unwrap_or_default(),
            "domain" => self.domain(&norm),
            "url" => {
                let mut out = self.url(&norm);
                if let Some(host) = host_of(&norm) {
                    out.extend(self.domain(&host));
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        out.extend(self.ip(ip));
                    }
                }
                out
            }
            "md5" => {
                let mut out = self.exact("md5", &norm);
                out.extend(self.exact("ja3", &norm));
                out
            }
            other => self.exact(other, &norm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: i64, kind: &str, value: &str) -> IocEntry {
        IocEntry { id, kind: kind.into(), value: value.into(), feed_id: "f".into(), source: "test".into(), confidence: 80, tags: String::new(), block: true }
    }

    #[test]
    fn normalizes_values() {
        assert_eq!(normalize("ip", "::ffff:1.2.3.4").unwrap().1, "1.2.3.4");
        assert_eq!(normalize("cidr", "10.0.0.0/8").unwrap(), ("cidr".into(), "10.0.0.0/8".into()));
        assert_eq!(normalize("cidr", "10.1.2.3/32").unwrap(), ("ip".into(), "10.1.2.3".into()));
        assert!(normalize("cidr", "10.0.0.0/40").is_none());
        assert_eq!(normalize("domain", "*.Evil.Example.COM.").unwrap().1, "evil.example.com");
        assert_eq!(normalize("domain", "www.evil.com").unwrap().1, "www.evil.com");
        assert!(normalize("domain", "1.2.3.4").is_none());
        assert!(normalize("domain", "no_tld").is_none());
        assert_eq!(normalize_url("HTTP://User@Evil.COM:80/a/b?x=1#frag").unwrap(), "evil.com/a/b?x=1");
        assert_eq!(normalize_url("https://evil.com:443").unwrap(), "evil.com/");
        assert_eq!(normalize_url("https://evil.com:8443/x").unwrap(), "evil.com:8443/x");
        assert_eq!(normalize_url("evil.com/payload.exe").unwrap(), "evil.com/payload.exe");
        assert!(normalize_url("javascript:alert(1)").is_none());
        assert_eq!(normalize("sha256", &"A".repeat(64)).unwrap().1, "a".repeat(64));
        assert!(normalize("md5", "xyz").is_none());
        assert_eq!(normalize("email", "Bad@Evil.com").unwrap().1, "bad@evil.com");
        assert_eq!(detect("1.2.3.4:8080").unwrap(), ("ip".into(), "1.2.3.4".into()));
        assert_eq!(detect("http://x.example/a").unwrap().0, "url");
        assert_eq!(detect(&"b".repeat(40)).unwrap().0, "sha1");
        assert_eq!(host_of("http://u:p@[2001:db8::1]:8080/x").as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn index_matches_cidr_domain_suffix_and_urls() {
        let index = IocIndex::build(vec![
            entry(1, "ip", "203.0.113.7"),
            entry(2, "cidr", "198.51.100.0/24"),
            entry(3, "cidr", "10.0.0.0/8"),
            entry(4, "cidr", "10.9.0.0/16"),
            entry(5, "domain", "evil.example"),
            entry(6, "url", "bad.example/dl/payload.exe"),
            entry(7, "sha256", &"c".repeat(64)),
            entry(8, "cidr", "2001:db8::/32"),
        ]);
        assert_eq!(index.ip("203.0.113.7".parse().unwrap())[0].id, 1);
        assert_eq!(index.ip("198.51.100.200".parse().unwrap())[0].id, 2);
        assert!(index.ip("198.51.101.1".parse().unwrap()).is_empty());
        let mut nested: Vec<i64> = index.ip("10.9.1.1".parse().unwrap()).iter().map(|e| e.id).collect();
        nested.sort();
        assert_eq!(nested, vec![3, 4]);
        assert_eq!(index.ip("10.200.0.1".parse().unwrap()).len(), 1);
        assert_eq!(index.ip("2001:db8::5".parse().unwrap())[0].id, 8);
        assert_eq!(index.ip("::ffff:203.0.113.7".parse().unwrap())[0].id, 1);
        assert_eq!(index.domain("cdn.Evil.Example")[0].id, 5);
        assert_eq!(index.domain("evil.example")[0].id, 5);
        assert!(index.domain("notevil.example").is_empty());
        assert!(index.domain("example").is_empty());
        assert_eq!(index.url("http://BAD.example:80/dl/payload.exe?x=1")[0].id, 6);
        assert!(index.url("http://bad.example/dl/other.exe").is_empty());
        assert_eq!(index.hash(&"C".repeat(64))[0].id, 7);
        assert_eq!(index.lookup("https://a.evil.example/x")[0].id, 5);
        assert_eq!(index.lookup("198.51.100.1")[0].id, 2);
    }
}
