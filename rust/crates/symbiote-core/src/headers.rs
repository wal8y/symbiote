pub fn security_headers(production: bool) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("x-content-type-options", "nosniff".to_string()),
        ("x-frame-options", "DENY".to_string()),
        ("referrer-policy", "no-referrer".to_string()),
        ("x-xss-protection", "0".to_string()),
        ("permissions-policy", "interest-cohort=()".to_string()),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'".to_string(),
        ),
    ];
    if production {
        headers.push((
            "strict-transport-security",
            "max-age=15552000; includeSubDomains".to_string(),
        ));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_adds_hsts_and_always_sets_nosniff() {
        let dev = security_headers(false);
        assert!(dev.iter().any(|(k, v)| *k == "x-content-type-options" && v == "nosniff"));
        assert!(dev.iter().any(|(k, v)| *k == "x-frame-options" && v == "DENY"));
        assert!(!dev.iter().any(|(k, _)| *k == "strict-transport-security"));

        let prod = security_headers(true);
        assert!(prod.iter().any(|(k, v)| *k == "strict-transport-security" && v.contains("max-age")));
    }
}
