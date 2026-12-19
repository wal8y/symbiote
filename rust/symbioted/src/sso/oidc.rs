use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const ALLOWED_ALGS: [Algorithm; 3] = [Algorithm::RS256, Algorithm::ES256, Algorithm::PS256];
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    Malformed,
    Algorithm(String),
    UnknownKey,
    BadKey,
    Signature,
    Expired,
    NotYetValid,
    Issuer,
    Audience,
    IssuedAt,
    Nonce,
    Claims(String),
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OidcError::Malformed => write!(f, "the ID token is malformed"),
            OidcError::Algorithm(alg) => write!(f, "the ID token algorithm {alg} is not allowed"),
            OidcError::UnknownKey => write!(f, "the ID token was signed with an unknown key"),
            OidcError::BadKey => write!(f, "the signing key does not fit the token algorithm"),
            OidcError::Signature => write!(f, "the ID token signature is invalid"),
            OidcError::Expired => write!(f, "the ID token has expired"),
            OidcError::NotYetValid => write!(f, "the ID token is not valid yet"),
            OidcError::Issuer => write!(f, "the ID token issuer does not match"),
            OidcError::Audience => write!(f, "the ID token audience does not match"),
            OidcError::IssuedAt => write!(f, "the ID token issue time is out of range"),
            OidcError::Nonce => write!(f, "the ID token nonce does not match"),
            OidcError::Claims(text) => write!(f, "the ID token claims are invalid: {text}"),
        }
    }
}

pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: i64,
    pub skew_secs: u64,
    pub max_age_secs: i64,
}

pub fn random_urlsafe(bytes: usize) -> String {
    symbiote_store::random_secret(bytes.clamp(16, 64))
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn pkce_pair() -> (String, String) {
    let verifier = random_urlsafe(48);
    let challenge = pkce_challenge(&verifier);
    (verifier, challenge)
}

fn same(left: &str, right: &str) -> bool {
    crate::auth::constant_eq(left.as_bytes(), right.as_bytes())
}

fn key_fits(alg: Algorithm, params: &AlgorithmParameters) -> bool {
    match params {
        AlgorithmParameters::RSA(_) => matches!(alg, Algorithm::RS256 | Algorithm::PS256),
        AlgorithmParameters::EllipticCurve(_) => alg == Algorithm::ES256,
        _ => false,
    }
}

fn key_alg_matches(declared: Option<KeyAlgorithm>, alg: Algorithm) -> bool {
    let Some(declared) = declared else { return true };
    matches!(
        (declared, alg),
        (KeyAlgorithm::RS256, Algorithm::RS256) | (KeyAlgorithm::ES256, Algorithm::ES256) | (KeyAlgorithm::PS256, Algorithm::PS256)
    )
}

#[cfg(test)]
pub fn header_kid(token: &str) -> Option<String> {
    decode_header(token).ok().and_then(|header| header.kid)
}

pub fn validate_id_token(token: &str, keys: &JwkSet, expect: &Expect<'_>) -> Result<Value, OidcError> {
    if token.is_empty() || token.len() > MAX_TOKEN_LEN || token.split('.').count() != 3 {
        return Err(OidcError::Malformed);
    }
    let raw_alg = token
        .split('.')
        .next()
        .and_then(|part| URL_SAFE_NO_PAD.decode(part).ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|header| header["alg"].as_str().map(str::to_string))
        .ok_or(OidcError::Malformed)?;
    let header = decode_header(token).map_err(|_| OidcError::Algorithm(raw_alg.clone()))?;
    if !ALLOWED_ALGS.contains(&header.alg) {
        return Err(OidcError::Algorithm(raw_alg));
    }
    let candidates: Vec<_> = keys
        .keys
        .iter()
        .filter(|jwk| !matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)))
        .filter(|jwk| match (&header.kid, &jwk.common.key_id) {
            (Some(kid), Some(id)) => kid == id,
            (Some(_), None) => false,
            (None, _) => true,
        })
        .filter(|jwk| key_fits(header.alg, &jwk.algorithm) && key_alg_matches(jwk.common.key_algorithm, header.alg))
        .collect();
    let jwk = match candidates.as_slice() {
        [one] => *one,
        [] => {
            let named = header.kid.as_ref().is_some_and(|kid| keys.keys.iter().any(|jwk| jwk.common.key_id.as_ref() == Some(kid)));
            return Err(if named { OidcError::BadKey } else { OidcError::UnknownKey });
        }
        _ => return Err(OidcError::UnknownKey),
    };
    let key = DecodingKey::from_jwk(jwk).map_err(|_| OidcError::BadKey)?;
    let mut validation = Validation::new(header.alg);
    validation.algorithms = vec![header.alg];
    validation.leeway = expect.skew_secs;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[expect.issuer]);
    validation.set_audience(&[expect.client_id]);
    validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
    let data = decode::<Value>(token, &key, &validation).map_err(|err| {
        use jsonwebtoken::errors::ErrorKind;
        match err.kind() {
            ErrorKind::InvalidSignature => OidcError::Signature,
            ErrorKind::ExpiredSignature => OidcError::Expired,
            ErrorKind::ImmatureSignature => OidcError::NotYetValid,
            ErrorKind::InvalidIssuer => OidcError::Issuer,
            ErrorKind::InvalidAudience => OidcError::Audience,
            ErrorKind::MissingRequiredClaim(claim) => OidcError::Claims(format!("missing {claim}")),
            ErrorKind::InvalidAlgorithm => OidcError::Algorithm(raw_alg.clone()),
            _ => OidcError::Signature,
        }
    })?;
    let claims = data.claims;
    let skew = expect.skew_secs as i64;
    let exp = claims["exp"].as_i64().ok_or_else(|| OidcError::Claims("exp".into()))?;
    if exp + skew < expect.now {
        return Err(OidcError::Expired);
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64) {
        if nbf - skew > expect.now {
            return Err(OidcError::NotYetValid);
        }
    }
    let iat = claims["iat"].as_i64().ok_or(OidcError::IssuedAt)?;
    if iat - skew > expect.now || iat + expect.max_age_secs < expect.now {
        return Err(OidcError::IssuedAt);
    }
    if claims["iss"].as_str() != Some(expect.issuer) {
        return Err(OidcError::Issuer);
    }
    let audiences: Vec<&str> = match &claims["aud"] {
        Value::String(one) => vec![one.as_str()],
        Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&expect.client_id) {
        return Err(OidcError::Audience);
    }
    if audiences.len() > 1 || claims.get("azp").is_some() {
        if let Some(azp) = claims.get("azp") {
            if azp.as_str() != Some(expect.client_id) {
                return Err(OidcError::Audience);
            }
        } else {
            return Err(OidcError::Audience);
        }
    }
    let nonce = claims["nonce"].as_str().ok_or(OidcError::Nonce)?;
    if !same(nonce, expect.nonce) {
        return Err(OidcError::Nonce);
    }
    let sub = claims["sub"].as_str().unwrap_or("");
    if sub.is_empty() || sub.len() > 255 {
        return Err(OidcError::Claims("sub".into()));
    }
    Ok(claims)
}

pub fn claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(found) = claims.get(path) {
        return Some(found);
    }
    let mut node = claims;
    for part in path.split('.') {
        node = node.get(part)?;
    }
    Some(node)
}

pub fn claim_values(claims: &Value, path: &str) -> Vec<String> {
    match claim_path(claims, path) {
        Some(Value::String(one)) => one.split([',', ' ']).filter(|s| !s.is_empty()).map(str::to_string).collect(),
        Some(Value::Array(list)) => list.iter().filter_map(|item| item.as_str().map(str::to_string)).take(500).collect(),
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct RoleRule {
    pub claim: Option<String>,
    pub value: String,
    pub role: String,
}

fn rank(role: &str) -> u8 {
    match role {
        "admin" => 3,
        "analyst" => 2,
        "viewer" => 1,
        other if other.starts_with("custom:") => 2,
        _ => 0,
    }
}

pub fn map_role(claims: &Value, groups_claim: &str, rules: &[RoleRule], default_role: &str) -> String {
    let mut best: Option<&RoleRule> = None;
    for rule in rules {
        if rank(&rule.role) == 0 || rule.value.trim().is_empty() {
            continue;
        }
        let path = rule.claim.as_deref().filter(|c| !c.trim().is_empty()).unwrap_or(groups_claim);
        let values = claim_values(claims, path);
        let hit = values.iter().any(|value| value.eq_ignore_ascii_case(rule.value.trim()));
        if hit && best.is_none_or(|current| rank(&rule.role) > rank(&current.role)) {
            best = Some(rule);
        }
    }
    match best {
        Some(rule) => rule.role.clone(),
        None if rank(default_role) > 0 => default_role.to_string(),
        None => "viewer".to_string(),
    }
}

pub fn email_domain_allowed(email: &str, allowed: &[String]) -> bool {
    let list: Vec<String> = allowed.iter().map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    if list.is_empty() {
        return true;
    }
    let Some((_, domain)) = email.rsplit_once('@') else { return false };
    let domain = domain.to_ascii_lowercase();
    list.iter().any(|allowed| *allowed == domain)
}

pub fn email_verified(claims: &Value) -> Option<bool> {
    match claims.get("email_verified") {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::String(text)) => Some(text.eq_ignore_ascii_case("true")),
        _ => None,
    }
}

pub fn host_of(url: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    Some((parsed.scheme().to_string(), host))
}

pub fn endpoint_allowed(issuer: &str, endpoint: &str, extra_hosts: &[String]) -> bool {
    let (Some((issuer_scheme, issuer_host)), Some((scheme, host))) = (host_of(issuer), host_of(endpoint)) else {
        return false;
    };
    if scheme != "https" && !(scheme == "http" && issuer_scheme == "http") {
        return false;
    }
    if host == issuer_host {
        return true;
    }
    let bare = host.split(':').next().unwrap_or("");
    extra_hosts.iter().any(|allowed| {
        let allowed = allowed.trim().to_ascii_lowercase();
        !allowed.is_empty() && (allowed == host || allowed == bare || (allowed.starts_with('.') && bare.ends_with(&allowed)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const KEY: &str = include_str!("../../tests/fixtures/oidc-rsa.pem");
    const OTHER: &str = include_str!("../../tests/fixtures/oidc-rsa-other.pem");
    const JWKS: &str = include_str!("../../tests/fixtures/oidc-jwks.json");
    const NOW: i64 = 1_800_000_000;

    fn jwks() -> JwkSet {
        serde_json::from_str(JWKS).unwrap()
    }

    fn claims() -> Value {
        json!({"iss": "https://idp.example", "aud": "client-1", "sub": "u-1", "exp": NOW + 300, "iat": NOW - 5, "nonce": "n-123", "email": "a@corp.example", "email_verified": true})
    }

    fn sign(claims: &Value, pem: &str, alg: Algorithm, kid: Option<&str>) -> String {
        let mut header = Header::new(alg);
        header.kid = kid.map(str::to_string);
        encode(&header, claims, &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap()
    }

    fn expect() -> Expect<'static> {
        Expect { issuer: "https://idp.example", client_id: "client-1", nonce: "n-123", now: NOW, skew_secs: 60, max_age_secs: 3600 }
    }

    fn check(token: &str) -> Result<Value, OidcError> {
        validate_id_token(token, &jwks(), &expect())
    }

    fn b64(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn valid_token_passes() {
        let token = sign(&claims(), KEY, Algorithm::RS256, Some("k1"));
        let out = check(&token).unwrap();
        assert_eq!(out["sub"], "u-1");
        let token = sign(&claims(), KEY, Algorithm::RS256, None);
        assert!(check(&token).is_ok());
    }

    #[test]
    fn bad_signature_rejected() {
        let token = sign(&claims(), OTHER, Algorithm::RS256, Some("k1"));
        assert_eq!(check(&token), Err(OidcError::Signature));
        let good = sign(&claims(), KEY, Algorithm::RS256, Some("k1"));
        let mut parts: Vec<String> = good.split('.').map(str::to_string).collect();
        let mut tampered = claims();
        tampered["sub"] = json!("admin");
        parts[1] = b64(&tampered);
        assert_eq!(check(&parts.join(".")), Err(OidcError::Signature));
    }

    #[test]
    fn wrong_audience_and_issuer_rejected() {
        let mut c = claims();
        c["aud"] = json!("someone-else");
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Audience));
        let mut c = claims();
        c["aud"] = json!(["client-1", "api"]);
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Audience));
        c["azp"] = json!("client-1");
        assert!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))).is_ok());
        let mut c = claims();
        c["iss"] = json!("https://evil.example");
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Issuer));
    }

    #[test]
    fn expiry_nbf_and_iat_checked_with_skew() {
        let mut c = claims();
        c["exp"] = json!(NOW - 61);
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Expired));
        c["exp"] = json!(NOW - 30);
        assert!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))).is_ok());
        let mut c = claims();
        c["nbf"] = json!(NOW + 120);
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::NotYetValid));
        let mut c = claims();
        c["iat"] = json!(NOW + 600);
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::IssuedAt));
        let mut c = claims();
        c["iat"] = json!(NOW - 7200);
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::IssuedAt));
    }

    #[test]
    fn nonce_mismatch_rejected() {
        let mut c = claims();
        c["nonce"] = json!("other");
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Nonce));
        let mut c = claims();
        c.as_object_mut().unwrap().remove("nonce");
        assert_eq!(check(&sign(&c, KEY, Algorithm::RS256, Some("k1"))), Err(OidcError::Nonce));
    }

    #[test]
    fn alg_none_and_hmac_rejected() {
        let unsigned = format!("{}.{}.", b64(&json!({"alg": "none", "typ": "JWT"})), b64(&claims()));
        assert!(matches!(check(&unsigned), Err(OidcError::Algorithm(_))));
        let unsigned = format!("{}.{}.", b64(&json!({"alg": "none", "kid": "k1"})), b64(&claims()));
        assert!(matches!(check(&unsigned), Err(OidcError::Algorithm(_))));
        let jwk: Value = serde_json::from_str::<Value>(JWKS).unwrap()["keys"][0].clone();
        let secret = jwk["n"].as_str().unwrap().as_bytes().to_vec();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("k1".into());
        let forged = encode(&header, &claims(), &EncodingKey::from_secret(&secret)).unwrap();
        assert!(matches!(check(&forged), Err(OidcError::Algorithm(_))));
        let es_header = format!("{}.{}.sig", b64(&json!({"alg": "ES256", "kid": "k1"})), b64(&claims()));
        assert_eq!(check(&es_header), Err(OidcError::BadKey));
    }

    #[test]
    fn unknown_kid_signals_rotation() {
        let token = sign(&claims(), KEY, Algorithm::RS256, Some("k2"));
        assert_eq!(check(&token), Err(OidcError::UnknownKey));
        assert_eq!(header_kid(&token).as_deref(), Some("k2"));
        let mut rotated: Value = serde_json::from_str(JWKS).unwrap();
        rotated["keys"][0]["kid"] = json!("k2");
        let set: JwkSet = serde_json::from_value(rotated).unwrap();
        assert!(validate_id_token(&token, &set, &expect()).is_ok());
    }

    #[test]
    fn pkce_matches_rfc7636_vector() {
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let (verifier, challenge) = pkce_pair();
        assert!(verifier.len() >= 43 && verifier.len() <= 128);
        assert!(verifier.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(pkce_challenge(&verifier), challenge);
        assert_ne!(pkce_pair().0, verifier);
    }

    #[test]
    fn group_mapping_picks_highest_role() {
        let rules = vec![
            RoleRule { claim: None, value: "soc-viewers".into(), role: "viewer".into() },
            RoleRule { claim: None, value: "soc-analysts".into(), role: "analyst".into() },
            RoleRule { claim: None, value: "SOC-Admins".into(), role: "admin".into() },
            RoleRule { claim: Some("realm_access.roles".into()), value: "responder".into(), role: "custom:r1".into() },
        ];
        let c = json!({"groups": ["soc-viewers", "soc-admins"]});
        assert_eq!(map_role(&c, "groups", &rules, "viewer"), "admin");
        let c = json!({"groups": ["soc-analysts"]});
        assert_eq!(map_role(&c, "groups", &rules, "viewer"), "analyst");
        let c = json!({"groups": "other", "realm_access": {"roles": ["responder"]}});
        assert_eq!(map_role(&c, "groups", &rules, "viewer"), "custom:r1");
        let c = json!({"groups": []});
        assert_eq!(map_role(&c, "groups", &rules, "viewer"), "viewer");
        assert_eq!(map_role(&c, "groups", &rules, "bogus"), "viewer");
        assert_eq!(map_role(&json!({}), "groups", &rules, "analyst"), "analyst");
    }

    #[test]
    fn domains_and_endpoints() {
        assert!(email_domain_allowed("a@corp.example", &["corp.example".into()]));
        assert!(email_domain_allowed("a@Corp.Example", &["@corp.example".into()]));
        assert!(!email_domain_allowed("a@evil.example", &["corp.example".into()]));
        assert!(!email_domain_allowed("a@sub.corp.example", &["corp.example".into()]));
        assert!(email_domain_allowed("a@x.y", &[]));
        assert!(endpoint_allowed("https://accounts.google.com", "https://oauth2.googleapis.com/token", &["oauth2.googleapis.com".into()]));
        assert!(!endpoint_allowed("https://accounts.google.com", "https://evil.example/token", &[]));
        assert!(!endpoint_allowed("https://idp.example", "http://idp.example/token", &[]));
        assert!(endpoint_allowed("http://127.0.0.1:9000", "http://127.0.0.1:9000/token", &[]));
        assert!(!endpoint_allowed("http://127.0.0.1:9000", "http://127.0.0.1:9001/token", &[]));
        assert!(endpoint_allowed("https://login.example", "https://keys.idp.example/jwks", &[".idp.example".into()]));
        assert_eq!(email_verified(&json!({"email_verified": "true"})), Some(true));
        assert_eq!(email_verified(&json!({})), None);
    }
}
