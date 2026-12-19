use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_store::User;

use crate::api::{ok_with, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{CurrentUser, RequireAdmin, Role};
use crate::state::AppState;

pub const STEP: u64 = 30;
pub const DIGITS: u32 = 6;
const PENDING_TTL: Duration = Duration::from_secs(600);
const ISSUER: &str = "Symbiote";
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    #[cfg(test)]
    Sha256,
    #[cfg(test)]
    Sha512,
}

fn mac(hash: Hash, key: &[u8], message: &[u8]) -> Vec<u8> {
    match hash {
        Hash::Sha1 => {
            let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!("hmac accepts any key length"));
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        #[cfg(test)]
        Hash::Sha256 => {
            let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!("hmac accepts any key length"));
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
        #[cfg(test)]
        Hash::Sha512 => {
            let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!("hmac accepts any key length"));
            m.update(message);
            m.finalize().into_bytes().to_vec()
        }
    }
}

pub fn hotp(hash: Hash, key: &[u8], counter: u64, digits: u32) -> u32 {
    let digest = mac(hash, key, &counter.to_be_bytes());
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let code = (u32::from(digest[offset]) & 0x7f) << 24 | u32::from(digest[offset + 1]) << 16 | u32::from(digest[offset + 2]) << 8 | u32::from(digest[offset + 3]);
    code % 10u32.pow(digits)
}

#[cfg(test)]
pub fn totp(hash: Hash, key: &[u8], unix: u64, digits: u32) -> u32 {
    hotp(hash, key, unix / STEP, digits)
}

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for ch in text.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let value = ALPHABET.iter().position(|a| *a as char == ch.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

pub fn verify(secret_b32: &str, code: &str, unix: u64, last_step: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let key = base32_decode(secret_b32)?;
    let now_step = (unix / STEP) as i64;
    let mut found = None;
    for step in [now_step - 1, now_step, now_step + 1] {
        if step <= last_step || step < 0 {
            continue;
        }
        let expected = format!("{:0width$}", hotp(Hash::Sha1, &key, step as u64, DIGITS), width = DIGITS as usize);
        if crate::auth::constant_eq(expected.as_bytes(), code.as_bytes()) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

pub fn new_secret() -> String {
    let hex = symbiote_store::random_secret(20);
    let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
    base32_encode(&bytes)
}

pub fn recovery_codes() -> Vec<String> {
    (0..10)
        .map(|_| {
            let hex = symbiote_store::random_secret(8);
            let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
            let text: String = base32_encode(&bytes).chars().take(12).collect();
            format!("{}-{}-{}", &text[0..4], &text[4..8], &text[8..12])
        })
        .collect()
}

pub fn otpauth_uri(email: &str, secret: &str) -> String {
    let label: String = url::form_urlencoded::byte_serialize(format!("{ISSUER}:{email}").as_bytes()).collect();
    format!("otpauth://totp/{label}?secret={secret}&issuer={ISSUER}&algorithm=SHA1&digits={DIGITS}&period={STEP}")
}

pub fn qr_svg(text: &str) -> Option<String> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .dark_color(qrcode::render::svg::Color("#000000"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .build(),
    )
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

#[derive(Default)]
struct PendingEnrollments {
    map: Mutex<HashMap<String, (String, Instant)>>,
}

impl PendingEnrollments {
    fn get_or_create(&self, user_id: &str) -> String {
        let mut map = self.map.lock().unwrap_or_else(|err| err.into_inner());
        map.retain(|_, (_, at)| at.elapsed() < PENDING_TTL);
        if map.len() > 5000 {
            map.clear();
        }
        map.entry(user_id.to_string()).or_insert_with(|| (new_secret(), Instant::now())).0.clone()
    }

    fn fresh(&self, user_id: &str) -> String {
        let mut map = self.map.lock().unwrap_or_else(|err| err.into_inner());
        let secret = new_secret();
        map.insert(user_id.to_string(), (secret.clone(), Instant::now()));
        secret
    }

    fn peek(&self, user_id: &str) -> Option<String> {
        let map = self.map.lock().unwrap_or_else(|err| err.into_inner());
        map.get(user_id).filter(|(_, at)| at.elapsed() < PENDING_TTL).map(|(s, _)| s.clone())
    }

    fn remove(&self, user_id: &str) {
        self.map.lock().unwrap_or_else(|err| err.into_inner()).remove(user_id);
    }
}

fn enrollment(email: &str, secret: &str) -> Value {
    let uri = otpauth_uri(email, secret);
    json!({"secret": secret, "uri": uri, "qrSvg": qr_svg(&uri)})
}

pub async fn required_for(state: &AppState, user: &User) -> bool {
    let policy = crate::sso::policy(state).await;
    if policy.mfa_required_roles.is_empty() {
        return false;
    }
    let role = Role::of(user).as_str();
    let custom = state.store.user_extras().await.ok().and_then(|list| list.into_iter().find(|e| e.user_id == user.id)).and_then(|e| e.custom_role);
    policy.mfa_required_roles.iter().any(|r| r == role || custom.as_ref().is_some_and(|c| r.strip_prefix("custom:") == Some(c.as_str())))
}

fn mfa_error(message: &str, code: &'static str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, message).with_code(code)
}

pub async fn login_gate(state: &AppState, user: &User, otp: Option<&str>, recovery: Option<&str>, ip: Option<String>) -> Result<Value, ApiError> {
    if let Some((secret, last_step)) = state.store.mfa_secret(&user.id).await? {
        if let Some(code) = recovery.map(str::trim).filter(|c| !c.is_empty()) {
            if state.store.use_recovery_code(&user.id, code).await? {
                let left = state.store.mfa_status(&user.id).await?.recovery_left;
                record(state, Actor::user(user, ip), "user.mfa_recovery_used", Some(("user", &user.id)), json!({"recoveryLeft": left})).await;
                return Ok(json!({"recoveryUsed": true, "recoveryLeft": left}));
            }
            record(state, Actor::user(user, ip), "user.mfa_failed", Some(("user", &user.id)), json!({"method": "recovery"})).await;
            return Err(mfa_error("That recovery code is not valid", "mfa_invalid").with("mfaRequired", json!(true)));
        }
        let Some(code) = otp.map(str::trim).filter(|c| !c.is_empty()) else {
            return Err(mfa_error("Enter the 6-digit code from your authenticator app", "mfa_required").with("mfaRequired", json!(true)));
        };
        let step = verify(&secret, code, unix_now(), last_step);
        let claimed = match step {
            Some(step) => state.store.claim_mfa_step(&user.id, step).await?,
            None => false,
        };
        if !claimed {
            record(state, Actor::user(user, ip), "user.mfa_failed", Some(("user", &user.id)), json!({"method": "totp"})).await;
            return Err(mfa_error("That code is not valid. Wait for a new code and try again.", "mfa_invalid").with("mfaRequired", json!(true)));
        }
        return Ok(json!({"verified": true}));
    }
    if !required_for(state, user).await || state.store.user_auth_source(&user.id).await? != "local" {
        return Ok(Value::Null);
    }
    let pending = state.ext.get::<PendingEnrollments>();
    if let (Some(code), Some(secret)) = (otp.map(str::trim).filter(|c| !c.is_empty()), pending.peek(&user.id)) {
        if let Some(step) = verify(&secret, code, unix_now(), 0) {
            let codes = recovery_codes();
            state.store.enable_mfa(&user.id, &secret, &codes, step).await?;
            pending.remove(&user.id);
            record(state, Actor::user(user, ip), "user.mfa_enabled", Some(("user", &user.id)), json!({"enforced": true})).await;
            return Ok(json!({"enrolled": true, "recoveryCodes": codes}));
        }
        return Err(mfa_error("That code is not valid. Scan the QR code and try again.", "mfa_enroll").with("mfaEnroll", enrollment(&user.email, &secret)));
    }
    let secret = pending.get_or_create(&user.id);
    Err(mfa_error("Your role requires two-factor authentication. Scan the QR code and enter the code to finish signing in.", "mfa_enroll").with("mfaEnroll", enrollment(&user.email, &secret)))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/mfa", get(status))
        .route("/api/auth/mfa/enroll", post(enroll))
        .route("/api/auth/mfa/confirm", post(confirm))
        .route("/api/auth/mfa/recovery-codes", post(regenerate))
        .route("/api/auth/mfa/disable", post(disable))
        .route("/api/access/users/{id}/mfa", delete(admin_reset))
}

async fn status(State(state): State<AppState>, current: CurrentUser) -> ApiResult {
    let status = state.store.mfa_status(current.id()).await?;
    let source = state.store.user_auth_source(current.id()).await?;
    Ok(ok_with(json!({
        "enabled": status.enabled,
        "enabledAt": status.enabled_at,
        "recoveryLeft": status.recovery_left,
        "required": required_for(&state, &current.user).await,
        "eligible": source == "local",
        "authSource": source,
    })))
}

fn require_session(current: &CurrentUser) -> Result<(), ApiError> {
    if current.session_id().is_none() {
        return Err(ApiError::forbidden("Two-factor settings can only be changed from a signed-in browser session"));
    }
    Ok(())
}

async fn enroll(State(state): State<AppState>, current: CurrentUser) -> ApiResult {
    require_session(&current)?;
    if state.store.user_auth_source(current.id()).await? != "local" {
        return Err(ApiError::bad("Two-factor authentication for single sign-on accounts is handled by your identity provider"));
    }
    if state.store.mfa_status(current.id()).await?.enabled {
        return Err(ApiError::conflict("Two-factor authentication is already on"));
    }
    let secret = state.ext.get::<PendingEnrollments>().fresh(current.id());
    Ok(ok_with(enrollment(current.email(), &secret)))
}

#[derive(Deserialize)]
struct CodeBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
}

async fn confirm(State(state): State<AppState>, current: CurrentUser, Json(body): Json<CodeBody>) -> ApiResult {
    require_session(&current)?;
    let pending = state.ext.get::<PendingEnrollments>();
    let secret = pending.peek(current.id()).ok_or_else(|| ApiError::bad("Start enrolment again; the setup code expired"))?;
    let step = verify(&secret, &body.code, unix_now(), 0).ok_or_else(|| ApiError::bad("That code is not valid. Check the time on your device and try again."))?;
    let codes = recovery_codes();
    state.store.enable_mfa(current.id(), &secret, &codes, step).await?;
    pending.remove(current.id());
    record(&state, Actor::from(&current), "user.mfa_enabled", Some(("user", current.id())), json!({})).await;
    Ok(ok_with(json!({"enabled": true, "recoveryCodes": codes})))
}

async fn check_code(state: &AppState, user_id: &str, code: &str) -> Result<bool, ApiError> {
    let Some((secret, last)) = state.store.mfa_secret(user_id).await? else { return Ok(false) };
    match verify(&secret, code, unix_now(), last) {
        Some(step) => Ok(state.store.claim_mfa_step(user_id, step).await?),
        None => Ok(state.store.use_recovery_code(user_id, code).await?),
    }
}

async fn regenerate(State(state): State<AppState>, current: CurrentUser, Json(body): Json<CodeBody>) -> ApiResult {
    require_session(&current)?;
    if !check_code(&state, current.id(), &body.code).await? {
        return Err(ApiError::bad("That code is not valid"));
    }
    let codes = recovery_codes();
    state.store.replace_recovery_codes(current.id(), &codes).await?;
    record(&state, Actor::from(&current), "user.mfa_recovery_regenerated", Some(("user", current.id())), json!({})).await;
    Ok(ok_with(json!({"recoveryCodes": codes})))
}

async fn disable(State(state): State<AppState>, current: CurrentUser, Json(body): Json<CodeBody>) -> ApiResult {
    require_session(&current)?;
    if required_for(&state, &current.user).await {
        return Err(ApiError::forbidden("Your role requires two-factor authentication"));
    }
    if state.store.verify_login(current.email(), &body.password).await.is_err() {
        return Err(ApiError::bad("Password is wrong"));
    }
    if !check_code(&state, current.id(), &body.code).await? {
        return Err(ApiError::bad("That code is not valid"));
    }
    state.store.disable_mfa(current.id()).await?;
    record(&state, Actor::from(&current), "user.mfa_disabled", Some(("user", current.id())), json!({})).await;
    Ok(ok_with(json!({"enabled": false})))
}

async fn admin_reset(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let user = state.store.get_user(&id).await.map_err(|_| ApiError::not_found("User not found"))?;
    let removed = state.store.disable_mfa(&id).await?;
    record(&state, Actor::from(&admin), "user.mfa_reset", Some(("user", &id)), json!({"email": user.email, "removed": removed})).await;
    Ok(ok_with(json!({"reset": removed})))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMES: [u64; 6] = [59, 1_111_111_109, 1_111_111_111, 1_234_567_890, 2_000_000_000, 20_000_000_000];

    #[test]
    fn rfc6238_sha1_vectors() {
        let key = b"12345678901234567890";
        let want = [94287082, 7081804, 14050471, 89005924, 69279037, 65353130];
        for (time, code) in TIMES.iter().zip(want) {
            assert_eq!(totp(Hash::Sha1, key, *time, 8), code, "t={time}");
        }
    }

    #[test]
    fn rfc6238_sha256_and_sha512_vectors() {
        let key256 = b"12345678901234567890123456789012";
        let want256 = [46119246, 68084774, 67062674, 91819424, 90698825, 77737706];
        let key512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let want512 = [90693936, 25091201, 99943326, 93441116, 38618901, 47863826];
        for (i, time) in TIMES.iter().enumerate() {
            assert_eq!(totp(Hash::Sha256, key256, *time, 8), want256[i]);
            assert_eq!(totp(Hash::Sha512, key512, *time, 8), want512[i]);
        }
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        let want = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (counter, code) in want.iter().enumerate() {
            assert_eq!(hotp(Hash::Sha1, b"12345678901234567890", counter as u64, 6), *code);
        }
    }

    #[test]
    fn base32_round_trip_and_known_value() {
        assert_eq!(base32_encode(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), b"12345678901234567890");
        assert!(base32_decode("not*base32").is_none());
        let secret = new_secret();
        assert_eq!(secret.len(), 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
    }

    #[test]
    fn verify_accepts_window_and_blocks_replay() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let now = 1_111_111_111;
        let code = format!("{:06}", totp(Hash::Sha1, b"12345678901234567890", now, 6));
        let step = verify(secret, &code, now, 0).unwrap();
        assert_eq!(step, (now / STEP) as i64);
        assert!(verify(secret, &code, now, step).is_none());
        assert!(verify(secret, &code, now + 30, 0).is_some());
        assert!(verify(secret, &code, now + 90, 0).is_none());
        assert!(verify(secret, "12345", now, 0).is_none());
        assert!(verify(secret, "abcdef", now, 0).is_none());
    }

    #[test]
    fn recovery_codes_are_unique_and_formatted() {
        let codes = recovery_codes();
        assert_eq!(codes.len(), 10);
        let mut sorted = codes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 10);
        assert!(codes.iter().all(|c| c.len() == 14 && c.matches('-').count() == 2));
    }

    #[test]
    fn otpauth_uri_and_qr() {
        let uri = otpauth_uri("a@b.co", "ABC");
        assert!(uri.starts_with("otpauth://totp/Symbiote%3Aa%40b.co?secret=ABC&issuer=Symbiote"));
        let svg = qr_svg(&uri).unwrap();
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
    }
}
