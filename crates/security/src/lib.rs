//! Service authentication primitives.
//!
//! Two schemes are supported:
//!
//! * **Bearer key** — `Authorization: Bearer sada_<key_id>.<secret>`. The
//!   server stores only `SHA-256(secret)` and compares in constant time.
//! * **Request signature** — `X-SADA-Key-Id`, `X-SADA-Timestamp`,
//!   `X-SADA-Signature` over `method\npath\ntimestamp\nsha256(body)` using
//!   HMAC-SHA256. Signatures expire, which bounds replay.
//!
//! Neither scheme carries tenant identity in the request body. Tenant authority
//! always comes from the stored identity row.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use sada_domain::{Scope, ServiceIdentity};

/// Prefix on every key id so a leaked string is recognizable in logs and
/// secret scanners.
pub const KEY_PREFIX: &str = "sada_";

/// Bytes of entropy in a generated secret.
pub const SECRET_BYTES: usize = 32;

/// Maximum accepted `Authorization` header length.
pub const MAX_AUTH_HEADER_LEN: usize = 256;

/// Maximum accepted signature clock skew, in seconds.
pub const MAX_SIGNATURE_SKEW_SECONDS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    Malformed,
    UnknownKeyId,
    BadSecret,
    Revoked,
    MissingScope(&'static str),
    StaleSignature,
    BadSignature,
    RateLimited,
}

impl AuthError {
    /// Safe public code. Never includes the presented key or secret.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "auth.missing",
            Self::Malformed => "auth.malformed",
            Self::UnknownKeyId => "auth.unauthenticated",
            Self::BadSecret => "auth.unauthenticated",
            Self::Revoked => "auth.revoked",
            Self::MissingScope(_) => "auth.forbidden",
            Self::StaleSignature => "auth.stale_signature",
            Self::BadSignature => "auth.unauthenticated",
            Self::RateLimited => "rate.limited",
        }
    }

    /// Only rate limiting is worth retrying, and only after the window.
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::RateLimited)
    }

    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Missing
            | Self::Malformed
            | Self::UnknownKeyId
            | Self::BadSecret
            | Self::BadSignature
            | Self::StaleSignature => 401,
            Self::Revoked | Self::MissingScope(_) => 403,
            Self::RateLimited => 429,
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

/// A key presented by a client, already split into lookup id and secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedKey {
    pub key_id: String,
    pub secret: String,
}

/// Parse an `Authorization: Bearer ...` header.
pub fn parse_authorization(header: &str) -> Result<PresentedKey, AuthError> {
    if header.is_empty() {
        return Err(AuthError::Missing);
    }
    if header.len() > MAX_AUTH_HEADER_LEN {
        return Err(AuthError::Malformed);
    }
    let (scheme, token) = header.split_once(' ').ok_or(AuthError::Malformed)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AuthError::Malformed);
    }
    parse_token(token.trim())
}

/// Parse `sada_<key_id>.<secret>`.
pub fn parse_token(token: &str) -> Result<PresentedKey, AuthError> {
    let rest = token.strip_prefix(KEY_PREFIX).ok_or(AuthError::Malformed)?;
    let (key_id, secret) = rest.split_once('.').ok_or(AuthError::Malformed)?;
    if key_id.is_empty() || secret.is_empty() {
        return Err(AuthError::Malformed);
    }
    if !key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuthError::Malformed);
    }
    if !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AuthError::Malformed);
    }
    Ok(PresentedKey {
        key_id: key_id.to_ascii_lowercase(),
        secret: secret.to_ascii_lowercase(),
    })
}

/// Generate a fresh key id and secret. The plaintext secret is returned once
/// and never stored; only [`hash_secret`] is persisted.
#[must_use]
pub fn generate_key_material() -> (String, String) {
    let mut rng = rand::rngs::OsRng;
    let mut id_bytes = [0_u8; 8];
    let mut secret_bytes = [0_u8; SECRET_BYTES];
    rng.fill_bytes(&mut id_bytes);
    rng.fill_bytes(&mut secret_bytes);
    (hex::encode(id_bytes), hex::encode(secret_bytes))
}

/// SHA-256 over the secret. Secrets are high-entropy random values, so a fast
/// digest is appropriate; a password KDF would only add cost without adding
/// resistance to guessing.
#[must_use]
pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Constant-time secret comparison.
#[must_use]
pub fn verify_secret(secret: &str, stored_hash: &str) -> bool {
    let Ok(expected) = hex::decode(stored_hash) else {
        return false;
    };
    let actual = Sha256::digest(secret.as_bytes());
    expected.len() == actual.len() && expected.ct_eq(actual.as_slice()).into()
}

/// Reject an identity that is not active or lacks the required scope.
pub fn authorize(identity: &ServiceIdentity, scope: Scope) -> Result<(), AuthError> {
    if !identity.status.is_active() {
        return Err(AuthError::Revoked);
    }
    if !identity.has_scope(scope) {
        return Err(AuthError::MissingScope(scope.as_str()));
    }
    Ok(())
}

/// Outcome of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    pub allowed: bool,
    pub remaining: u32,
    pub retry_after_seconds: u64,
}

/// Fixed-window counter keyed by identity.
///
/// Deliberately in-process and bounded: it protects one instance from one noisy
/// identity. A distributed limit belongs at the edge, not in application logic.
pub struct RateLimiter {
    limit: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
    max_keys: usize,
}

impl RateLimiter {
    #[must_use]
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            buckets: Mutex::new(HashMap::new()),
            max_keys: 10_000,
        }
    }

    /// Record one request for `key` and report whether it is allowed.
    pub fn check(&self, key: &str, now: Instant) -> RateDecision {
        let mut buckets = match self.buckets.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if buckets.len() >= self.max_keys && !buckets.contains_key(key) {
            // Bound memory under a key-spraying attacker by dropping expired
            // windows; if none expired, drop an arbitrary entry.
            buckets.retain(|_, (started, _)| now.duration_since(*started) < self.window);
            if buckets.len() >= self.max_keys {
                if let Some(victim) = buckets.keys().next().cloned() {
                    buckets.remove(&victim);
                }
            }
        }

        let entry = buckets.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);

        let elapsed = now.duration_since(entry.0);
        let retry_after = self.window.saturating_sub(elapsed).as_secs().max(1);
        RateDecision {
            allowed: entry.1 <= self.limit,
            remaining: self.limit.saturating_sub(entry.1),
            retry_after_seconds: retry_after,
        }
    }
}

type HmacSha256 = Hmac<Sha256>;

/// Canonical string that gets signed. Including the body digest means the
/// signature covers content without requiring the signer to keep raw bytes.
#[must_use]
pub fn canonical_signature_input(method: &str, path: &str, timestamp: i64, body: &[u8]) -> String {
    let body_digest = hex::encode(Sha256::digest(body));
    format!(
        "{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        timestamp,
        body_digest
    )
}

/// HMAC-SHA256 signature, hex encoded.
///
/// The HMAC key is `SHA-256(secret)`, which is exactly what the server stores.
/// This lets the verifier work without ever holding the plaintext secret.
#[must_use]
pub fn sign_request(
    secret_hex: &str,
    method: &str,
    path: &str,
    timestamp: i64,
    body: &[u8],
) -> Option<String> {
    let key = Sha256::digest(secret_hex.as_bytes());
    let mut mac = HmacSha256::new_from_slice(&key).ok()?;
    mac.update(canonical_signature_input(method, path, timestamp, body).as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// Verify a signature and its timestamp window using the stored secret hash.
///
/// `stored_hash` is the 64-character SHA-256 digest persisted in the identity
/// row. Passing a plaintext secret here fails closed.
pub fn verify_request_signature(
    stored_hash: &str,
    method: &str,
    path: &str,
    timestamp: i64,
    body: &[u8],
    presented_signature: &str,
    now_epoch_seconds: i64,
) -> Result<(), AuthError> {
    verify_request_signature_with_skew(
        stored_hash,
        method,
        path,
        timestamp,
        body,
        presented_signature,
        now_epoch_seconds,
        MAX_SIGNATURE_SKEW_SECONDS,
    )
}

/// Verify a signature with an explicit skew window.
///
/// Production callers pass the configured skew; the fixed default keeps direct
/// library callers on the documented 300-second window.
pub fn verify_request_signature_with_skew(
    stored_hash: &str,
    method: &str,
    path: &str,
    timestamp: i64,
    body: &[u8],
    presented_signature: &str,
    now_epoch_seconds: i64,
    skew_seconds: i64,
) -> Result<(), AuthError> {
    if skew_seconds < 0 {
        return Err(AuthError::Malformed);
    }
    let delta = now_epoch_seconds
        .checked_sub(timestamp)
        .ok_or(AuthError::StaleSignature)?
        .unsigned_abs();
    if delta > skew_seconds.unsigned_abs() {
        return Err(AuthError::StaleSignature);
    }
    let key = hex::decode(stored_hash).map_err(|_| AuthError::BadSignature)?;
    let mut mac = HmacSha256::new_from_slice(&key).map_err(|_| AuthError::BadSignature)?;
    mac.update(canonical_signature_input(method, path, timestamp, body).as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    let expected_bytes = expected.as_bytes();
    let presented_bytes = presented_signature.as_bytes();
    if expected_bytes.len() != presented_bytes.len() {
        return Err(AuthError::BadSignature);
    }
    if expected_bytes.ct_eq(presented_bytes).into() {
        Ok(())
    } else {
        Err(AuthError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_domain::{IdentityStatus, TenantId};
    use time::OffsetDateTime;

    fn identity(scopes: Vec<Scope>) -> ServiceIdentity {
        ServiceIdentity {
            identity_id: uuid_like(),
            tenant_id: TenantId::new(),
            name: "test".to_owned(),
            key_id: "0011223344556677".to_owned(),
            secret_hash: hash_secret("deadbeef"),
            scopes,
            status: IdentityStatus::Active,
            created_at: OffsetDateTime::now_utc(),
            last_used_at: None,
            revoked_at: None,
        }
    }

    fn uuid_like() -> uuid::Uuid {
        uuid::Uuid::nil()
    }

    #[test]
    fn token_round_trips() {
        let (key_id, secret) = generate_key_material();
        let token = format!("{KEY_PREFIX}{key_id}.{secret}");
        let parsed = parse_token(&token).expect("parses");
        assert_eq!(parsed.key_id, key_id);
        assert_eq!(parsed.secret, secret);
    }

    #[test]
    fn bearer_header_is_case_insensitive() {
        let (key_id, secret) = generate_key_material();
        let header = format!("bearer {KEY_PREFIX}{key_id}.{secret}");
        assert!(parse_authorization(&header).is_ok());
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        for bad in [
            "",
            "Bearer",
            "Basic abc",
            "Bearer nope",
            "Bearer sada_.abc",
            "Bearer sada_zz.nothex",
            "Bearer sada_0011.nothex",
        ] {
            assert!(parse_authorization(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn secret_hash_verifies_only_the_right_secret() {
        let hash = hash_secret("correct-horse");
        assert!(verify_secret("correct-horse", &hash));
        assert!(!verify_secret("correct-horsf", &hash));
        assert!(!verify_secret("correct-horse", "not-hex"));
    }

    #[test]
    fn revoked_identity_fails_authorization() {
        let mut item = identity(vec![Scope::EventsWrite]);
        item.status = IdentityStatus::Revoked;
        assert_eq!(
            authorize(&item, Scope::EventsWrite),
            Err(AuthError::Revoked)
        );
    }

    #[test]
    fn missing_scope_is_forbidden() {
        let item = identity(vec![Scope::EventsWrite]);
        assert_eq!(
            authorize(&item, Scope::AuditRead),
            Err(AuthError::MissingScope("audit:read"))
        );
    }

    #[test]
    fn rate_limiter_blocks_after_the_limit_and_recovers() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        let start = Instant::now();
        assert!(limiter.check("k", start).allowed);
        assert!(limiter.check("k", start).allowed);
        let blocked = limiter.check("k", start);
        assert!(!blocked.allowed);
        assert_eq!(blocked.retry_after_seconds, 60);
        assert!(limiter.check("k", start + Duration::from_secs(61)).allowed);
    }

    #[test]
    fn rate_limiter_isolates_keys() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60));
        let start = Instant::now();
        assert!(limiter.check("a", start).allowed);
        assert!(!limiter.check("a", start).allowed);
        assert!(limiter.check("b", start).allowed);
    }

    #[test]
    fn signature_verifies_and_covers_the_body() {
        let secret = "11".repeat(SECRET_BYTES);
        let signature =
            sign_request(&secret, "POST", "/api/v1/events", 1_700_000_000, b"{}").expect("signs");
        assert!(verify_request_signature(
            &hash_secret(&secret),
            "POST",
            "/api/v1/events",
            1_700_000_000,
            b"{}",
            &signature,
            1_700_000_010
        )
        .is_ok());
        assert_eq!(
            verify_request_signature(
                &hash_secret(&secret),
                "POST",
                "/api/v1/events",
                1_700_000_000,
                b"{\"a\":1}",
                &signature,
                1_700_000_010
            ),
            Err(AuthError::BadSignature)
        );
    }

    #[test]
    fn stale_signatures_are_rejected() {
        let secret = "22".repeat(SECRET_BYTES);
        let signature =
            sign_request(&secret, "GET", "/api/v1/incidents", 1_000, b"").expect("signs");
        assert_eq!(
            verify_request_signature(
                &hash_secret(&secret),
                "GET",
                "/api/v1/incidents",
                1_000,
                b"",
                &signature,
                1_000 + MAX_SIGNATURE_SKEW_SECONDS + 1
            ),
            Err(AuthError::StaleSignature)
        );
    }
}
