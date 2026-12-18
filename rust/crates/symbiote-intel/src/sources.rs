use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Datacenter,
    Tor,
    Listed,
}

pub struct Source {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub urls: &'static [&'static str],
    pub parse: fn(&str) -> Vec<String>,
}

pub const SOURCES: &[Source] = &[
    Source { id: "aws", label: "AWS", kind: Kind::Datacenter, urls: &["https://ip-ranges.amazonaws.com/ip-ranges.json"], parse: parse_aws },
    Source { id: "gcp", label: "Google Cloud", kind: Kind::Datacenter, urls: &["https://www.gstatic.com/ipranges/cloud.json"], parse: parse_gcp },
    Source {
        id: "cloudflare",
        label: "Cloudflare",
        kind: Kind::Datacenter,
        urls: &["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"],
        parse: parse_lines,
    },
    Source { id: "oracle", label: "Oracle Cloud", kind: Kind::Datacenter, urls: &["https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"], parse: parse_oracle },
    Source { id: "digitalocean", label: "DigitalOcean", kind: Kind::Datacenter, urls: &["https://digitalocean.com/geo/google.csv"], parse: parse_csv_first },
    Source { id: "linode", label: "Akamai Linode", kind: Kind::Datacenter, urls: &["https://geoip.linode.com/"], parse: parse_csv_first },
    Source { id: "tor", label: "Tor exit", kind: Kind::Tor, urls: &["https://check.torproject.org/torbulkexitlist"], parse: parse_lines },
    Source {
        id: "spamhaus",
        label: "Spamhaus DROP",
        kind: Kind::Listed,
        urls: &["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
        parse: parse_ndjson_cidr,
    },
];

pub const HOSTING_ASNS: &[(u32, &str)] = &[
    (16509, "AWS"), (14618, "AWS"), (15169, "Google Cloud"), (396982, "Google Cloud"), (8075, "Microsoft Azure"),
    (13335, "Cloudflare"), (14061, "DigitalOcean"), (16276, "OVHcloud"), (24940, "Hetzner"), (213230, "Hetzner"),
    (63949, "Akamai Linode"), (20473, "Vultr"), (51167, "Contabo"), (40021, "Contabo"), (31898, "Oracle Cloud"),
    (45102, "Alibaba Cloud"), (37963, "Alibaba Cloud"), (132203, "Tencent Cloud"), (45090, "Tencent Cloud"), (9009, "M247"),
    (60781, "Leaseweb"), (28753, "Leaseweb"), (16265, "Leaseweb"), (12876, "Scaleway"), (36352, "ColoCrossing"),
    (212238, "Datacamp"), (53667, "FranTech"), (46606, "Unified Layer"), (19318, "Interserver"), (62240, "Clouvider"),
    (197540, "netcup"), (8100, "QuadraNet"), (35916, "Multacom"), (54290, "Hostwinds"),
    (55286, "B2 Net"), (136907, "Huawei Cloud"), (55990, "Huawei Cloud"), (49981, "WorldStream"), (57043, "Hostkey"),
    (206264, "Amarutu"), (30633, "Leaseweb"), (398101, "GoDaddy"), (26496, "GoDaddy"),
];

pub const HOSTING_HINTS: &[&str] = &[
    "hosting", "host ", "datacenter", "data center", "cloud", "server", "vps", "colo", "dedicated", "compute",
];

fn parse_aws(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let mut out = Vec::new();
    for (list, key) in [("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")] {
        if let Some(items) = v[list].as_array() {
            out.extend(items.iter().filter_map(|p| p[key].as_str().map(str::to_string)));
        }
    }
    out
}

fn parse_gcp(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    v["prefixes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|p| p["ipv4Prefix"].as_str().or_else(|| p["ipv6Prefix"].as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_oracle(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let mut out = Vec::new();
    for region in v["regions"].as_array().into_iter().flatten() {
        for c in region["cidrs"].as_array().into_iter().flatten() {
            if let Some(cidr) = c["cidr"].as_str() {
                out.push(cidr.to_string());
            }
        }
    }
    out
}

fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn parse_csv_first(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split(',').next())
        .map(|s| s.trim().to_string())
        .collect()
}

fn parse_ndjson_cidr(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["cidr"].as_str().map(str::to_string))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_format() {
        assert_eq!(parse_aws(r#"{"prefixes":[{"ip_prefix":"3.4.0.0/16"}],"ipv6_prefixes":[{"ipv6_prefix":"2600::/32"}]}"#).len(), 2);
        assert_eq!(parse_gcp(r#"{"prefixes":[{"ipv4Prefix":"34.1.0.0/16"},{"ipv6Prefix":"2600:1900::/28"}]}"#).len(), 2);
        assert_eq!(parse_oracle(r#"{"regions":[{"cidrs":[{"cidr":"129.1.0.0/16"}]}]}"#), vec!["129.1.0.0/16"]);
        assert_eq!(parse_csv_first("# c\n5.101.96.0/21,NL,NL-NH,Amsterdam,\n"), vec!["5.101.96.0/21"]);
        assert_eq!(parse_ndjson_cidr("{\"cidr\":\"1.10.16.0/20\"}\n{\"type\":\"metadata\"}"), vec!["1.10.16.0/20"]);
        assert_eq!(parse_lines("1.2.3.4\n\n# x\n5.6.7.8"), vec!["1.2.3.4", "5.6.7.8"]);
    }
}
