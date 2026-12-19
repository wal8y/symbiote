pub const TACTICS: [(&str, &str); 14] = [
    ("reconnaissance", "TA0043"),
    ("resource_development", "TA0042"),
    ("initial_access", "TA0001"),
    ("execution", "TA0002"),
    ("persistence", "TA0003"),
    ("privilege_escalation", "TA0004"),
    ("defense_evasion", "TA0005"),
    ("credential_access", "TA0006"),
    ("discovery", "TA0007"),
    ("lateral_movement", "TA0008"),
    ("collection", "TA0009"),
    ("exfiltration", "TA0010"),
    ("command_and_control", "TA0011"),
    ("impact", "TA0040"),
];

fn technique(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix('t')?;
    let (main, sub) = match rest.split_once('.') {
        Some((m, s)) => (m, Some(s)),
        None => (rest, None),
    };
    if main.len() != 4 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match sub {
        Some(s) if s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()) => Some(format!("T{main}.{s}")),
        Some(_) => None,
        None => Some(format!("T{main}")),
    }
}

pub fn from_tags(tags: &[String]) -> (Vec<String>, Vec<String>) {
    let mut tactics = Vec::new();
    let mut techniques = Vec::new();
    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("attack.") else { continue };
        if let Some(t) = technique(rest) {
            if !techniques.contains(&t) {
                techniques.push(t);
            }
            continue;
        }
        let name = rest.replace('-', "_");
        let id = TACTICS.iter().find(|(n, _)| *n == name).map(|(_, id)| id.to_string()).or_else(|| {
            let up = rest.to_ascii_uppercase();
            (up.starts_with("TA") && up.len() == 6 && up[2..].bytes().all(|b| b.is_ascii_digit())).then_some(up)
        });
        if let Some(id) = id {
            if !tactics.contains(&id) {
                tactics.push(id);
            }
        }
    }
    (tactics, techniques)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_to_ids() {
        let tags: Vec<String> = ["attack.initial-access", "attack.T1190", "attack.t1059.007", "attack.credential_access", "attack.g0032", "cve.2021-44228", "attack.t12"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (tactics, techniques) = from_tags(&tags);
        assert_eq!(tactics, vec!["TA0001", "TA0006"]);
        assert_eq!(techniques, vec!["T1190", "T1059.007"]);
    }
}
