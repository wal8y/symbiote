use std::collections::HashSet;
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use base64::Engine as _;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
pub const MAX_PATTERN_LEN: usize = 4096;
const MAX_VARIANTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Exact,
    Contains,
    Starts,
    Ends,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Lit(char),
    Any,
    One,
}

pub fn parse_wildcards(value: &str) -> Vec<Piece> {
    let mut out = Vec::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some('*') | Some('?') | Some('\\') => {
                    if let Some(next) = chars.next() {
                        out.push(Piece::Lit(next));
                    }
                }
                _ => out.push(Piece::Lit('\\')),
            },
            '*' => out.push(Piece::Any),
            '?' => out.push(Piece::One),
            other => out.push(Piece::Lit(other)),
        }
    }
    out
}

fn literal(pieces: &[Piece]) -> Option<String> {
    pieces.iter().map(|p| if let Piece::Lit(c) = p { Some(*c) } else { None }).collect()
}

fn glob_regex(pieces: &[Piece], kind: Kind) -> String {
    let mut out = String::from("(?s)");
    if matches!(kind, Kind::Exact | Kind::Starts) {
        out.push('^');
    }
    let mut lit = String::new();
    for piece in pieces {
        match piece {
            Piece::Lit(c) => lit.push(*c),
            Piece::Any | Piece::One => {
                out.push_str(&regex::escape(&lit));
                lit.clear();
                out.push_str(if *piece == Piece::Any { ".*" } else { "." });
            }
        }
    }
    out.push_str(&regex::escape(&lit));
    if matches!(kind, Kind::Exact | Kind::Ends) {
        out.push('$');
    }
    out
}

#[derive(Debug, Clone)]
pub struct Pat {
    pub kind: Kind,
    pub pieces: Vec<Piece>,
}

impl Pat {
    pub fn new(kind: Kind, value: &str, cased: bool) -> Self {
        let value = if cased { value.to_string() } else { value.to_lowercase() };
        Pat { kind, pieces: parse_wildcards(&value) }
    }

    pub fn from_literal(kind: Kind, value: &str, cased: bool) -> Self {
        let value = if cased { value.to_string() } else { value.to_lowercase() };
        Pat { kind, pieces: value.chars().map(Piece::Lit).collect() }
    }
}

#[derive(Debug)]
enum Single {
    Exact(String),
    Contains(String),
    Starts(String),
    Ends(String),
    Glob(Regex),
}

impl Single {
    fn hit(&self, text: &str) -> bool {
        match self {
            Single::Exact(s) => text == s,
            Single::Contains(s) => text.contains(s.as_str()),
            Single::Starts(s) => text.starts_with(s.as_str()),
            Single::Ends(s) => text.ends_with(s.as_str()),
            Single::Glob(re) => re.is_match(text),
        }
    }
}

#[derive(Debug)]
pub struct StrMatcher {
    pub cased: bool,
    all: bool,
    exact: HashSet<String>,
    contains: Option<AhoCorasick>,
    contains_count: usize,
    starts: Vec<String>,
    ends: Vec<String>,
    globs: Option<RegexSet>,
    singles: Vec<Single>,
}

fn build_regex(pattern: &str, ci: bool, multi: bool, dot: bool) -> Result<Regex, String> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err(format!("regular expression is longer than {MAX_PATTERN_LEN} characters"));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(ci)
        .multi_line(multi)
        .dot_matches_new_line(dot)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(64)
        .build()
        .map_err(|err| short_regex_error(&err))
}

fn short_regex_error(err: &regex::Error) -> String {
    let text = err.to_string();
    if text.contains("look-around") || text.contains("backreferences") {
        "regex not supported by the Rust engine (look-around or backreference)".into()
    } else if text.contains("size limit") {
        "regex is too large".into()
    } else {
        format!("invalid regex: {}", text.lines().last().unwrap_or("").trim())
    }
}

pub fn compile_regex(pattern: &str, ci: bool, multi: bool, dot: bool) -> Result<Regex, String> {
    build_regex(pattern, ci, multi, dot)
}

impl StrMatcher {
    pub fn build(pats: Vec<Pat>, cased: bool, all: bool) -> Result<Self, String> {
        let mut m = StrMatcher {
            cased,
            all,
            exact: HashSet::new(),
            contains: None,
            contains_count: 0,
            starts: Vec::new(),
            ends: Vec::new(),
            globs: None,
            singles: Vec::new(),
        };
        let mut contains = Vec::new();
        let mut globs = Vec::new();
        for pat in pats {
            match literal(&pat.pieces) {
                Some(lit) => match pat.kind {
                    Kind::Exact => {
                        if all {
                            m.singles.push(Single::Exact(lit));
                        } else {
                            m.exact.insert(lit);
                        }
                    }
                    Kind::Contains => {
                        if lit.is_empty() {
                            if all {
                                m.singles.push(Single::Contains(lit));
                            } else {
                                m.starts.push(lit);
                            }
                        } else {
                            contains.push(lit);
                        }
                    }
                    Kind::Starts => {
                        if all {
                            m.singles.push(Single::Starts(lit));
                        } else {
                            m.starts.push(lit);
                        }
                    }
                    Kind::Ends => {
                        if all {
                            m.singles.push(Single::Ends(lit));
                        } else {
                            m.ends.push(lit);
                        }
                    }
                },
                None => {
                    let re = glob_regex(&pat.pieces, pat.kind);
                    if all {
                        m.singles.push(Single::Glob(build_regex(&re, false, false, false)?));
                    } else {
                        globs.push(re);
                    }
                }
            }
        }
        if !contains.is_empty() {
            contains.sort();
            contains.dedup();
            if contains.len() == 1 && !all {
                m.singles.push(Single::Contains(contains.remove(0)));
            } else {
                m.contains_count = contains.len();
                m.contains = Some(AhoCorasick::new(&contains).map_err(|err| err.to_string())?);
            }
        }
        if !globs.is_empty() {
            if globs.iter().map(String::len).sum::<usize>() > MAX_PATTERN_LEN * 16 {
                return Err("too many wildcard patterns".into());
            }
            m.globs = Some(
                RegexSetBuilder::new(&globs)
                    .size_limit(REGEX_SIZE_LIMIT * 4)
                    .dfa_size_limit(REGEX_SIZE_LIMIT * 4)
                    .build()
                    .map_err(|err| short_regex_error(&err))?,
            );
        }
        Ok(m)
    }

    pub fn is_match(&self, text: &str) -> bool {
        if self.all {
            if let Some(ac) = &self.contains {
                let mut seen = vec![false; self.contains_count];
                let mut left = self.contains_count;
                for hit in ac.find_overlapping_iter(text) {
                    let id = hit.pattern().as_usize();
                    if !seen[id] {
                        seen[id] = true;
                        left -= 1;
                        if left == 0 {
                            break;
                        }
                    }
                }
                if left > 0 {
                    return false;
                }
            }
            return self.singles.iter().all(|s| s.hit(text));
        }
        if !self.exact.is_empty() && self.exact.contains(text) {
            return true;
        }
        if let Some(ac) = &self.contains {
            if ac.is_match(text) {
                return true;
            }
        }
        if self.starts.iter().any(|s| text.starts_with(s.as_str())) || self.ends.iter().any(|s| text.ends_with(s.as_str())) {
            return true;
        }
        if self.singles.iter().any(|s| s.hit(text)) {
            return true;
        }
        self.globs.as_ref().is_some_and(|set| set.is_match(text))
    }
}

pub fn base64_plain(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn base64_offsets(bytes: &[u8]) -> Vec<String> {
    const START: [usize; 3] = [0, 2, 3];
    const END: [usize; 3] = [0, 3, 2];
    let mut out = Vec::with_capacity(3);
    for i in 0..3 {
        let mut input = vec![b' '; i];
        input.extend_from_slice(bytes);
        let encoded = base64_plain(&input);
        let start = START[i];
        let end = encoded.len().saturating_sub(END[(bytes.len() + i) % 3]);
        if start < end {
            out.push(encoded[start..end].to_string());
        }
    }
    out
}

pub fn utf16(value: &str, big_endian: bool, bom: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() * 2 + 2);
    if bom {
        out.extend_from_slice(if big_endian { &[0xfe, 0xff] } else { &[0xff, 0xfe] });
    }
    for unit in value.encode_utf16() {
        let bytes = if big_endian { unit.to_be_bytes() } else { unit.to_le_bytes() };
        out.extend_from_slice(&bytes);
    }
    out
}

const DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

pub fn windash(value: &str) -> Vec<String> {
    let chars: Vec<char> = value.chars().collect();
    let word = |c: Option<&char>| c.is_some_and(|c| c.is_alphanumeric() || *c == '_');
    let spots: Vec<usize> = (0..chars.len())
        .filter(|&i| (chars[i] == '-' || chars[i] == '/') && !word(i.checked_sub(1).and_then(|p| chars.get(p))) && word(chars.get(i + 1)))
        .collect();
    if spots.is_empty() {
        return vec![value.to_string()];
    }
    let total = DASHES.len().checked_pow(spots.len() as u32).unwrap_or(usize::MAX);
    if total > MAX_VARIANTS {
        return DASHES
            .iter()
            .map(|d| chars.iter().enumerate().map(|(i, c)| if spots.contains(&i) { *d } else { *c }).collect())
            .collect();
    }
    let mut out = Vec::with_capacity(total);
    for n in 0..total {
        let mut code = n;
        let mut variant = chars.clone();
        for &spot in &spots {
            variant[spot] = DASHES[code % DASHES.len()];
            code /= DASHES.len();
        }
        out.push(variant.into_iter().collect());
    }
    out
}

pub fn parse_cidr(text: &str) -> Option<(u128, u128)> {
    let text = text.trim();
    let (addr, bits) = match text.split_once('/') {
        Some((a, b)) => (a, Some(b.parse::<u32>().ok()?)),
        None => (text, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let (value, width) = match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)) | (0xffffu128 << 32), 32u32),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (u128::from(u32::from(v4)) | (0xffffu128 << 32), 32u32),
            None => (u128::from(v6), 128u32),
        },
    };
    let bits = bits.unwrap_or(width);
    if bits > width {
        return None;
    }
    let host = width - bits;
    let mask = if host == 0 { 0 } else if host >= 128 { u128::MAX } else { (1u128 << host) - 1 };
    let start = value & !mask;
    Some((start, start | mask))
}

pub fn ip_value(text: &str) -> Option<u128> {
    parse_cidr(text.trim().trim_start_matches('[').trim_end_matches(']')).filter(|(a, b)| a == b).map(|(a, _)| a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(kind: Kind, values: &[&str], all: bool) -> StrMatcher {
        StrMatcher::build(values.iter().map(|v| Pat::new(kind, v, false)).collect(), false, all).unwrap()
    }

    #[test]
    fn wildcard_escaping() {
        assert_eq!(parse_wildcards(r"a\*b"), vec![Piece::Lit('a'), Piece::Lit('*'), Piece::Lit('b')]);
        assert_eq!(parse_wildcards(r"a\\*"), vec![Piece::Lit('a'), Piece::Lit('\\'), Piece::Any]);
        assert_eq!(parse_wildcards(r"c:\windows"), "c:\\windows".chars().map(Piece::Lit).collect::<Vec<_>>());
        assert_eq!(parse_wildcards(r"a?\?"), vec![Piece::Lit('a'), Piece::One, Piece::Lit('?')]);
        let star = m(Kind::Exact, &[r"price\*2"], false);
        assert!(star.is_match("price*2"));
        assert!(!star.is_match("price12"));
        let glob = m(Kind::Exact, &["*/wp-login.ph?"], false);
        assert!(glob.is_match("/blog/wp-login.php"));
        assert!(!glob.is_match("/blog/wp-login.php5"));
        let q = m(Kind::Contains, &["union?select"], false);
        assert!(q.is_match("1 union+select 2"));
        assert!(q.is_match("1 union select 2"));
    }

    #[test]
    fn kinds_any_and_all() {
        let any = m(Kind::Contains, &["../", "etc/passwd"], false);
        assert!(any.is_match("/x/../y"));
        assert!(!any.is_match("/x/y"));
        let all = m(Kind::Contains, &["select", "from"], true);
        assert!(all.is_match("select a from b"));
        assert!(!all.is_match("select a"));
        let starts = m(Kind::Starts, &["/admin"], false);
        assert!(starts.is_match("/admin/x") && !starts.is_match("/x/admin"));
        let ends = m(Kind::Ends, &[".php"], false);
        assert!(ends.is_match("/a.php") && !ends.is_match("/a.php5"));
        let exact = m(Kind::Exact, &["get", "post"], false);
        assert!(exact.is_match("post") && !exact.is_match("posts"));
    }

    #[test]
    fn base64_variants() {
        assert_eq!(base64_plain(b"/bin/bash"), "L2Jpbi9iYXNo");
        assert_eq!(base64_offsets(b"/bin/bash"), vec!["L2Jpbi9iYXNo", "9iaW4vYmFza", "vYmluL2Jhc2"]);
        assert_eq!(base64_offsets(b"http://"), vec!["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"]);
        let wide = base64_plain(&utf16("ab", false, false));
        assert_eq!(wide, "YQBiAA==");
    }

    #[test]
    fn windash_variants() {
        let v = windash("-enc x");
        assert!(v.contains(&"-enc x".to_string()) && v.contains(&"/enc x".to_string()) && v.contains(&"\u{2013}enc x".to_string()));
        assert_eq!(v.len(), 5);
        assert_eq!(windash("a-b").len(), 1);
    }

    #[test]
    fn cidr_ranges() {
        let (a, b) = parse_cidr("10.0.0.0/8").unwrap();
        let ip = ip_value("10.2.3.4").unwrap();
        assert!(a <= ip && ip <= b);
        assert!(!(a..=b).contains(&ip_value("11.0.0.1").unwrap()));
        let (c, d) = parse_cidr("2001:db8::/32").unwrap();
        assert!((c..=d).contains(&ip_value("2001:db8::1").unwrap()));
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert_eq!(ip_value("::ffff:10.2.3.4"), Some(ip));
    }

    #[test]
    fn regex_limits() {
        assert!(compile_regex("(?=x)", false, false, false).unwrap_err().contains("look-around"));
        assert!(compile_regex("a{1000}{1000}", false, false, false).is_err());
        assert!(compile_regex("^/api/v[0-9]+", true, false, false).unwrap().is_match("/API/v2"));
    }
}
