const MASK: &str = "[redacted]";

const SECRET_WORDS: &[&str] = &[
    "password", "passwd", "passphrase", "pwd", "secret", "token", "apikey", "api_key", "api-key", "access_key",
    "access-key", "accesskey", "private_key", "private-key", "privatekey", "credential", "auth", "session", "cookie",
    "client_secret", "client-secret", "signature", "dsn",
];

const TOKEN_PREFIXES: &[&str] = &[
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "sk_live_", "sk_test_", "rk_live_",
    "xoxb-", "xoxp-", "xoxa-", "xoxs-", "AKIA", "ASIA", "AIza", "hf_", "npm_", "pypi-", "sym_node_",
];

fn secret_name(name: &str) -> bool {
    let lower = name.trim_start_matches('-').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 64 {
        return false;
    }
    SECRET_WORDS.iter().any(|word| lower.contains(word))
}

fn looks_like_token(value: &str) -> bool {
    let trimmed = value.trim_matches(|c| c == '"' || c == '\'');
    if TOKEN_PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix) && trimmed.len() >= prefix.len() + 8) {
        return true;
    }
    if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 && trimmed.len() > 30 {
        return true;
    }
    if trimmed.len() < 32 || trimmed.starts_with('/') || trimmed.contains("://") {
        return false;
    }
    let allowed = trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'));
    let upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    let lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    let digit = trimmed.chars().any(|c| c.is_ascii_digit());
    let hex = trimmed.len() >= 40 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    allowed && ((upper && lower && digit) || hex)
}

fn redact_url(value: &str) -> Option<String> {
    let scheme = value.find("://")?;
    let rest = &value[scheme + 3..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let at = authority.rfind('@')?;
    let userinfo = &authority[..at];
    let user = userinfo.split(':').next().unwrap_or("");
    let masked = if userinfo.contains(':') { format!("{user}:{MASK}") } else { MASK.to_string() };
    Some(format!("{}{}{}", &value[..scheme + 3], masked, &rest[at..]))
}

fn redact_query(value: &str) -> String {
    let Some(q) = value.find('?') else { return value.to_string() };
    let (head, query) = value.split_at(q + 1);
    let parts: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, _)) if secret_name(k) => format!("{k}={MASK}"),
            _ => pair.to_string(),
        })
        .collect();
    format!("{head}{}", parts.join("&"))
}

pub fn redact_arg(arg: &str) -> String {
    if let Some(rest) = arg.strip_prefix("Bearer ").or_else(|| arg.strip_prefix("bearer ")) {
        if !rest.is_empty() {
            return format!("Bearer {MASK}");
        }
    }
    let lower = arg.to_ascii_lowercase();
    if lower.starts_with("authorization:") || lower.starts_with("cookie:") || lower.starts_with("x-api-key:") {
        let colon = arg.find(':').unwrap_or(arg.len());
        return format!("{}: {MASK}", &arg[..colon]);
    }
    if let Some(url) = redact_url(arg) {
        return redact_query(&url);
    }
    if arg.contains("://") && arg.contains('?') {
        return redact_query(arg);
    }
    if let Some((name, value)) = arg.split_once('=') {
        if !value.is_empty() && secret_name(name) && !name.contains('/') {
            return format!("{name}={MASK}");
        }
        if looks_like_token(value) {
            return format!("{name}={MASK}");
        }
    }
    if looks_like_token(arg) {
        return MASK.to_string();
    }
    arg.to_string()
}

pub fn redact_command(args: &[String], max_chars: usize) -> String {
    let mut out: Vec<String> = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for arg in args {
        if mask_next {
            mask_next = false;
            if !arg.starts_with('-') || arg.len() == 1 {
                out.push(MASK.to_string());
                continue;
            }
        }
        if arg.starts_with('-') && !arg.contains('=') && secret_name(arg) {
            mask_next = true;
            out.push(arg.clone());
            continue;
        }
        if arg.len() > 2 && arg.starts_with("-p") && !arg.starts_with("--") && arg[2..].chars().any(|c| !c.is_ascii_digit()) && args.first().map(|a| a.contains("mysql") || a.contains("mariadb")).unwrap_or(false) {
            out.push(format!("-p{MASK}"));
            continue;
        }
        out.push(redact_arg(arg));
    }
    truncate(&out.join(" "), max_chars)
}

pub fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(parts: &[&str]) -> String {
        redact_command(&parts.iter().map(|s| s.to_string()).collect::<Vec<_>>(), 500)
    }

    #[test]
    fn masks_flag_values() {
        assert_eq!(cmd(&["app", "--password", "hunter2", "--port", "80"]), "app --password [redacted] --port 80");
        assert_eq!(cmd(&["app", "--api-key=abc123", "-v"]), "app --api-key=[redacted] -v");
        assert_eq!(cmd(&["app", "--token", "x", "--debug"]), "app --token [redacted] --debug");
    }

    #[test]
    fn masks_env_style_and_urls() {
        assert_eq!(cmd(&["env", "DB_PASSWORD=s3cret", "PATH=/usr/bin"]), "env DB_PASSWORD=[redacted] PATH=/usr/bin");
        assert_eq!(
            cmd(&["psql", "postgres://admin:topsecret@db:5432/app"]),
            "psql postgres://admin:[redacted]@db:5432/app"
        );
        assert_eq!(cmd(&["curl", "https://x.io/a?token=abc&page=2"]), "curl https://x.io/a?token=[redacted]&page=2");
        assert_eq!(cmd(&["curl", "-H", "Authorization: Bearer abc.def"]), "curl -H Authorization: [redacted]");
    }

    #[test]
    fn masks_known_tokens_and_entropy() {
        assert_eq!(cmd(&["gh", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"]), "gh [redacted]");
        assert_eq!(cmd(&["aws", "AKIAABCDEFGHIJKLMNOP"]), "aws [redacted]");
        assert_eq!(cmd(&["run", "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVcXz"]), "run [redacted]");
        assert_eq!(cmd(&["mysql", "-uroot", "-pS3cretPw"]), "mysql -uroot -p[redacted]");
    }

    #[test]
    fn keeps_ordinary_arguments() {
        assert_eq!(
            cmd(&["/usr/bin/node", "--max-old-space-size=4096", "/srv/app/server.js", "--port", "3000"]),
            "/usr/bin/node --max-old-space-size=4096 /srv/app/server.js --port 3000"
        );
        assert_eq!(cmd(&["ssh", "-p", "2222", "host"]), "ssh -p 2222 host");
    }

    #[test]
    fn truncates_long_lines() {
        let long: Vec<String> = (0..200).map(|i| format!("arg{i}")).collect();
        let out = redact_command(&long, 50);
        assert_eq!(out.chars().count(), 50);
        assert!(out.ends_with('…'));
    }
}
