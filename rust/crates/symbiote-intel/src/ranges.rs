use std::net::IpAddr;

pub fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => u128::from(v4.to_ipv6_mapped()),
            None => u128::from(v6),
        },
    }
}

pub fn parse_cidr(text: &str) -> Option<(u128, u128)> {
    let text = text.trim();
    let (addr, len) = match text.split_once('/') {
        Some((addr, len)) => (addr, Some(len.trim().parse::<u32>().ok()?)),
        None => (text, None),
    };
    let ip: IpAddr = addr.trim().parse().ok()?;
    let (base, bits) = match ip {
        IpAddr::V4(v4) => {
            let len = len.unwrap_or(32);
            if len > 32 {
                return None;
            }
            (u128::from(v4.to_ipv6_mapped()), len + 96)
        }
        IpAddr::V6(v6) => {
            let len = len.unwrap_or(128);
            if len > 128 {
                return None;
            }
            (u128::from(v6), len)
        }
    };
    let host_bits = 128 - bits;
    let mask = if host_bits == 128 { u128::MAX } else { (1u128 << host_bits) - 1 };
    let start = base & !mask;
    Some((start, start | mask))
}

#[derive(Default, Clone)]
pub struct RangeSet {
    ranges: Vec<(u128, u128, u16)>,
    max_end: Vec<u128>,
    labels: Vec<String>,
}

impl RangeSet {
    pub fn build(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut labels: Vec<String> = Vec::new();
        let mut ranges = Vec::new();
        for (cidr, label) in entries {
            let Some((start, end)) = parse_cidr(&cidr) else { continue };
            let idx = match labels.iter().position(|l| *l == label) {
                Some(i) => i,
                None => {
                    labels.push(label);
                    labels.len() - 1
                }
            };
            ranges.push((start, end, idx as u16));
        }
        ranges.sort_unstable_by_key(|r| (r.0, std::cmp::Reverse(r.1)));
        ranges.dedup_by_key(|r| (r.0, r.1));
        let mut max_end = Vec::with_capacity(ranges.len());
        let mut running = 0u128;
        for r in &ranges {
            running = running.max(r.1);
            max_end.push(running);
        }
        Self { ranges, max_end, labels }
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        let x = to_u128(ip);
        let mut i = self.ranges.partition_point(|r| r.0 <= x);
        let mut best: Option<(u128, u16)> = None;
        while i > 0 {
            i -= 1;
            if self.max_end[i] < x {
                break;
            }
            let (start, end, label) = self.ranges[i];
            if end >= x {
                let width = end - start;
                if best.is_none_or(|(w, _)| width < w) {
                    best = Some((width, label));
                }
            }
        }
        best.map(|(_, label)| self.labels[label as usize].as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[(&str, &str)]) -> RangeSet {
        RangeSet::build(entries.iter().map(|(c, l)| (c.to_string(), l.to_string())))
    }

    #[test]
    fn matches_v4_v6_and_prefers_the_narrowest_range() {
        let s = set(&[("10.0.0.0/8", "wide"), ("10.1.2.0/24", "narrow"), ("2606:4700::/32", "cf")]);
        assert_eq!(s.lookup("10.1.2.3".parse().unwrap()), Some("narrow"));
        assert_eq!(s.lookup("10.9.9.9".parse().unwrap()), Some("wide"));
        assert_eq!(s.lookup("11.0.0.1".parse().unwrap()), None);
        assert_eq!(s.lookup("2606:4700::1".parse().unwrap()), Some("cf"));
        assert_eq!(s.lookup("::ffff:10.1.2.3".parse().unwrap()), Some("narrow"));
    }

    #[test]
    fn a_wide_range_far_behind_still_matches() {
        let mut entries = vec![("1.0.0.0/8".to_string(), "big".to_string())];
        for i in 0..200 {
            entries.push((format!("1.{i}.0.0/24"), "small".to_string()));
        }
        let s = RangeSet::build(entries);
        assert_eq!(s.lookup("1.250.0.1".parse().unwrap()), Some("big"));
    }

    #[test]
    fn rejects_bad_prefix_lengths() {
        assert!(parse_cidr("1.2.3.4/33").is_none());
        assert!(parse_cidr("nonsense").is_none());
        assert_eq!(parse_cidr("1.2.3.4").map(|(a, b)| a == b), Some(true));
    }
}
