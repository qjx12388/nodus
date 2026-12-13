use argon2::{Algorithm, Argon2, Params, Version};
use axum::{
    extract::{FromRequestParts, State},
    http::{header, request::Parts},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Secret as TotpSecret, Totp};
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::error::{Result, ServerError};
use crate::state::AppState;
use crate::{db_exec, db_fetch_optional};

type HmacSha256 = Hmac<Sha256>;

const MAX_FAILED_LOGIN_ATTEMPTS: i64 = 5;
const LOCKOUT_SECS: i64 = 60;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub email: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader<'a> {
    alg: &'a str,
    typ: &'a str,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtClaims {
    sub: String,
    email: String,
    iat: i64,
    exp: i64,
    jti: String,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ServerError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> std::result::Result<Self, Self::Rejection> {
        let auth_hdr = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ServerError::Unauthorized("missing authorization header".into()))?;
        let token = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
            .ok_or_else(|| ServerError::Unauthorized("expected Bearer token".into()))?;
        verify_jwt(token, &state.cfg.jwt_secret)
    }
}

pub fn sign_jwt(user_id: Uuid, email: &str, secret: &[u8], ttl_secs: i64) -> Result<String> {
    let now = Utc::now().timestamp();
    let hdr_json = serde_json::to_vec(&JwtHeader {
        alg: "HS256",
        typ: "JWT",
    })
    .map_err(|e| ServerError::Internal(e.to_string()))?;
    let claims_json = serde_json::to_vec(&JwtClaims {
        sub: user_id.to_string(),
        email: email.to_string(),
        iat: now,
        exp: now + ttl_secs,
        jti: Uuid::now_v7().to_string(),
    })
    .map_err(|e| ServerError::Internal(e.to_string()))?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(hdr_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| ServerError::Internal(format!("hmac key: {e}")))?;
    mac.update(signing_input.as_bytes());
    let sig = mac.finalize().into_bytes();
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig)
    ))
}

pub fn verify_jwt(token: &str, secret: &[u8]) -> Result<AuthUser> {
    let mut parts = token.split('.');
    let h = parts
        .next()
        .ok_or_else(|| ServerError::Unauthorized("malformed jwt".into()))?;
    let p = parts
        .next()
        .ok_or_else(|| ServerError::Unauthorized("malformed jwt".into()))?;
    let s = parts
        .next()
        .ok_or_else(|| ServerError::Unauthorized("malformed jwt".into()))?;
    if parts.next().is_some() {
        return Err(ServerError::Unauthorized("malformed jwt".into()));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| ServerError::Unauthorized("invalid jwt signature encoding".into()))?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| ServerError::Internal(format!("hmac key: {e}")))?;
    mac.update(format!("{h}.{p}").as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| ServerError::Unauthorized("invalid jwt signature".into()))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(p)
        .map_err(|_| ServerError::Unauthorized("invalid jwt claims encoding".into()))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| ServerError::Unauthorized("invalid jwt claims".into()))?;

    if Utc::now().timestamp() >= claims.exp {
        return Err(ServerError::Unauthorized("access token expired".into()));
    }

    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| ServerError::Unauthorized("invalid jwt subject".into()))?;
    Ok(AuthUser {
        user_id,
        email: claims.email,
    })
}

pub fn hash_password(password: &str, mem_kib: u32) -> Result<String> {
    let salt: [u8; 16] = nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;
    let params = Params::new(mem_kib, 2, 1, Some(32))
        .map_err(|e| ServerError::Internal(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut digest = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), &salt, &mut digest)
        .map_err(|e| ServerError::Internal(e.to_string()))?;
    Ok(format!(
        "v1:{mem_kib}:{}:{}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(digest)
    ))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split(':');
    let Some("v1") = parts.next() else {
        return false;
    };
    let Some(mem_s) = parts.next() else {
        return false;
    };
    let Some(salt_s) = parts.next() else {
        return false;
    };
    let Some(hash_s) = parts.next() else {
        return false;
    };
    let Ok(mem_kib) = mem_s.parse::<u32>() else {
        return false;
    };
    let (Ok(salt), Ok(expected)) = (
        URL_SAFE_NO_PAD.decode(salt_s),
        URL_SAFE_NO_PAD.decode(hash_s),
    ) else {
        return false;
    };
    let Ok(params) = Params::new(mem_kib, 2, 1, Some(32)) else {
        return false;
    };
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut actual = [0u8; 32];
    if argon2
        .hash_password_into(password.as_bytes(), &salt, &mut actual)
        .is_err()
    {
        return false;
    }
    constant_time_eq(&actual, &expected)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub async fn issue_token_pair(
    state: &AppState,
    user_id: Uuid,
    email: &str,
) -> Result<(String, String)> {
    let access_token = sign_jwt(
        user_id,
        email,
        &state.cfg.jwt_secret,
        state.cfg.access_ttl_secs,
    )?;
    let raw_refresh: [u8; 32] =
        nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;
    let refresh_token = format!("ndrt_{}", URL_SAFE_NO_PAD.encode(raw_refresh));
    let token_hash = sha256_hex(&refresh_token);
    let now = Utc::now().timestamp();
    let expires_at = now + state.cfg.refresh_ttl_secs;

    db_exec!(
        &state.db,
        "INSERT INTO refresh_tokens (token_hash, user_id, used, revoked, expires_at, created_at)
         VALUES ($1, $2, 0, 0, $3, $4)",
        [token_hash, user_id.to_string(), expires_at, now]
    );
    Ok((access_token, refresh_token))
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    pub user_id: Option<Uuid>,
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub encrypted_identity_bundle: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthResponse {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub access_token: String,
    pub refresh_token: String,
    pub totp_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TotpEnrollResponse {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserProfileDto {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub totp_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct UpdateKeysRequest {
    pub x25519_pub: [u8; 32],
    pub ed25519_pub: [u8; 32],
    pub encrypted_identity_bundle: Option<String>,
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<AuthResponse>> {
    let email = req.email.trim().to_ascii_lowercase();
    if !email.contains('@') || req.password.len() < 8 {
        return Err(ServerError::BadRequest(
            "valid email and password (>= 8 chars) required".into(),
        ));
    }

    let existing: Option<String> = db_fetch_optional!(
        &state.db,
        "SELECT id FROM users WHERE email = $1",
        [email.clone()],
        |r| r.get::<String, _>("id")
    );
    if existing.is_some() {
        return Err(ServerError::Conflict {
            code: "EMAIL_EXISTS",
            message: "an account with that email already exists".into(),
        });
    }

    let user_id = req.user_id.unwrap_or_else(Uuid::now_v7);
    let display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user"))
        .to_string();
    let pw_hash = hash_password(&req.password, state.cfg.argon2_memory_kib)?;
    let now = Utc::now().timestamp();

    db_exec!(
        &state.db,
        "INSERT INTO users (id, email, display_name, password_hash, x25519_pub, ed25519_pub, encrypted_identity_bundle, totp_enabled, failed_attempts, locked_until, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, 0, $8, $9)",
        [
            user_id.to_string(),
            email.clone(),
            display_name.clone(),
            pw_hash,
            req.x25519_pub.to_vec(),
            req.ed25519_pub.to_vec(),
            req.encrypted_identity_bundle,
            now,
            now,
        ]
    );

    let (access_token, refresh_token) = issue_token_pair(&state, user_id, &email).await?;
    let _ = record_audit_event(
        &state,
        None,
        Some(user_id),
        Some(&email),
        "auth.register",
        "user",
        &user_id.to_string(),
        serde_json::json!({}),
    )
    .await;

    Ok(Json(AuthResponse {
        user_id,
        email,
        display_name,
        access_token,
        refresh_token,
        totp_enabled: false,
    }))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>> {
    let email = req.email.trim().to_ascii_lowercase();
    let now = Utc::now().timestamp();

    let row_opt = db_fetch_optional!(
        &state.db,
        "SELECT id, display_name, password_hash, totp_secret, totp_enabled, failed_attempts, locked_until
         FROM users WHERE email = $1",
        [email.clone()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("display_name"),
            r.get::<String, _>("password_hash"),
            r.get::<Option<String>, _>("totp_secret"),
            r.get::<i64, _>("totp_enabled"),
            r.get::<i64, _>("failed_attempts"),
            r.get::<i64, _>("locked_until"),
        )
    );

    let Some((id_str, display_name, pw_hash, totp_secret, totp_enabled, failed, locked_until)) =
        row_opt
    else {
        return Err(ServerError::Unauthorized("invalid credentials".into()));
    };
    let user_id = Uuid::parse_str(&id_str).map_err(|e| ServerError::Internal(e.to_string()))?;

    if locked_until > now {
        return Err(ServerError::RateLimited {
            code: "ACCOUNT_LOCKED",
            message: format!("account locked; retry in {}s", locked_until - now),
        });
    }

    if !verify_password(&req.password, &pw_hash) {
        let next_failed = failed + 1;
        let next_lock = if next_failed >= MAX_FAILED_LOGIN_ATTEMPTS {
            now + LOCKOUT_SECS
        } else {
            0
        };
        db_exec!(
            &state.db,
            "UPDATE users SET failed_attempts = $1, locked_until = $2, updated_at = $3 WHERE id = $4",
            [next_failed, next_lock, now, id_str.clone()]
        );
        let _ = record_audit_event(
            &state,
            None,
            Some(user_id),
            Some(&email),
            if next_lock > 0 {
                "auth.lockout_triggered"
            } else {
                "auth.login_failed"
            },
            "user",
            &id_str,
            serde_json::json!({ "failed_attempts": next_failed }),
        )
        .await;
        return Err(ServerError::Unauthorized("invalid credentials".into()));
    }

    let has_totp = totp_enabled != 0;
    if has_totp {
        let Some(code) = req.totp_code.as_deref().map(str::trim) else {
            return Err(ServerError::TotpRequired);
        };
        let sec = totp_secret
            .as_deref()
            .ok_or_else(|| ServerError::Internal("totp enabled without secret".into()))?;
        let totp = build_totp(sec, &email)?;
        if totp.check_current(code).is_none() {
            return Err(ServerError::Unauthorized("invalid 2FA code".into()));
        }
    }

    db_exec!(
        &state.db,
        "UPDATE users SET failed_attempts = 0, locked_until = 0, updated_at = $1 WHERE id = $2",
        [now, id_str]
    );
    let (access_token, refresh_token) = issue_token_pair(&state, user_id, &email).await?;
    let _ = record_audit_event(
        &state,
        None,
        Some(user_id),
        Some(&email),
        "auth.login",
        "user",
        &user_id.to_string(),
        serde_json::json!({}),
    )
    .await;

    Ok(Json(AuthResponse {
        user_id,
        email,
        display_name,
        access_token,
        refresh_token,
        totp_enabled: has_totp,
    }))
}

pub async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> Result<Json<AuthResponse>> {
    let token_hash = sha256_hex(req.refresh_token.trim());
    let now = Utc::now().timestamp();

    let row_opt = db_fetch_optional!(
        &state.db,
        "SELECT user_id, used, revoked, expires_at FROM refresh_tokens WHERE token_hash = $1",
        [token_hash.clone()],
        |r| (
            r.get::<String, _>("user_id"),
            r.get::<i64, _>("used"),
            r.get::<i64, _>("revoked"),
            r.get::<i64, _>("expires_at"),
        )
    );

    let Some((user_id_str, used, revoked, expires_at)) = row_opt else {
        return Err(ServerError::Unauthorized("invalid refresh token".into()));
    };
    let user_id =
        Uuid::parse_str(&user_id_str).map_err(|e| ServerError::Internal(e.to_string()))?;

    if used != 0 || revoked != 0 {
        // Refresh token reuse attack detected: revoke ALL refresh tokens for this user.
        db_exec!(
            &state.db,
            "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = $1",
            [user_id_str.clone()]
        );
        let _ = record_audit_event(
            &state,
            None,
            Some(user_id),
            None,
            "auth.refresh_reuse_detected",
            "user",
            &user_id_str,
            serde_json::json!({ "revoked_all": true }),
        )
        .await;
        return Err(ServerError::Unauthorized(
            "refresh token reuse detected; all sessions revoked".into(),
        ));
    }

    if now >= expires_at {
        return Err(ServerError::Unauthorized("refresh token expired".into()));
    }

    let affected = db_exec!(
        &state.db,
        "UPDATE refresh_tokens SET used = 1 WHERE token_hash = $1 AND used = 0 AND revoked = 0",
        [token_hash]
    );
    if affected == 0 {
        db_exec!(
            &state.db,
            "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = $1",
            [user_id_str]
        );
        return Err(ServerError::Unauthorized(
            "refresh token already consumed".into(),
        ));
    }

    let user_row = db_fetch_optional!(
        &state.db,
        "SELECT email, display_name, totp_enabled FROM users WHERE id = $1",
        [user_id.to_string()],
        |r| (
            r.get::<String, _>("email"),
            r.get::<String, _>("display_name"),
            r.get::<i64, _>("totp_enabled"),
        )
    )
    .ok_or_else(|| ServerError::Unauthorized("user not found".into()))?;

    let (access_token, refresh_token) = issue_token_pair(&state, user_id, &user_row.0).await?;
    Ok(Json(AuthResponse {
        user_id,
        email: user_row.0,
        display_name: user_row.1,
        access_token,
        refresh_token,
        totp_enabled: user_row.2 != 0,
    }))
}

pub async fn logout(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<LogoutRequest>,
) -> Result<Json<serde_json::Value>> {
    if let Some(rt) = req.refresh_token {
        db_exec!(
            &state.db,
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = $1 AND user_id = $2",
            [sha256_hex(rt.trim()), auth.user_id.to_string()]
        );
    } else {
        db_exec!(
            &state.db,
            "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = $1",
            [auth.user_id.to_string()]
        );
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn enroll_totp(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<TotpEnrollResponse>> {
    let secret = TotpSecret::generate();
    let secret_b32 = secret.to_base32();
    let totp = build_totp(&secret_b32, &auth.email)?;
    let otpauth_uri = totp
        .to_url()
        .map_err(|e| ServerError::Internal(format!("totp url: {e}")))?;

    db_exec!(
        &state.db,
        "UPDATE users SET totp_pending_secret = $1, updated_at = $2 WHERE id = $3",
        [secret_b32.clone(), Utc::now().timestamp(), auth.user_id.to_string()]
    );

    Ok(Json(TotpEnrollResponse {
        secret_base32: secret_b32,
        otpauth_uri,
    }))
}

pub async fn verify_totp_enroll(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<TotpVerifyRequest>,
) -> Result<Json<serde_json::Value>> {
    let pending = db_fetch_optional!(
        &state.db,
        "SELECT totp_pending_secret FROM users WHERE id = $1",
        [auth.user_id.to_string()],
        |r| r.get::<Option<String>, _>("totp_pending_secret")
    )
    .flatten()
    .ok_or_else(|| ServerError::BadRequest("no pending 2FA enrollment".into()))?;

    let totp = build_totp(&pending, &auth.email)?;
    if totp.check_current(req.code.trim()).is_none() {
        return Err(ServerError::Unauthorized("invalid 2FA code".into()));
    }

    db_exec!(
        &state.db,
        "UPDATE users SET totp_secret = $1, totp_pending_secret = NULL, totp_enabled = 1, updated_at = $2 WHERE id = $3",
        [pending, Utc::now().timestamp(), auth.user_id.to_string()]
    );

    let _ = record_audit_event(
        &state,
        None,
        Some(auth.user_id),
        Some(&auth.email),
        "auth.totp_enabled",
        "user",
        &auth.user_id.to_string(),
        serde_json::json!({}),
    )
    .await;

    Ok(Json(serde_json::json!({ "enabled": true })))
}

pub async fn get_me(State(state): State<AppState>, auth: AuthUser) -> Result<Json<UserProfileDto>> {
    let row = db_fetch_optional!(
        &state.db,
        "SELECT email, display_name, x25519_pub, ed25519_pub, totp_enabled FROM users WHERE id = $1",
        [auth.user_id.to_string()],
        |r| (
            r.get::<String, _>("email"),
            r.get::<String, _>("display_name"),
            r.get::<Vec<u8>, _>("x25519_pub"),
            r.get::<Vec<u8>, _>("ed25519_pub"),
            r.get::<i64, _>("totp_enabled"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("user not found".into()))?;

    Ok(Json(UserProfileDto {
        user_id: auth.user_id,
        email: row.0,
        display_name: row.1,
        x25519_pub: to_32(&row.2)?,
        ed25519_pub: to_32(&row.3)?,
        totp_enabled: row.4 != 0,
    }))
}

pub async fn update_my_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UpdateKeysRequest>,
) -> Result<Json<serde_json::Value>> {
    db_exec!(
        &state.db,
        "UPDATE users SET x25519_pub = $1, ed25519_pub = $2, encrypted_identity_bundle = $3, updated_at = $4 WHERE id = $5",
        [
            req.x25519_pub.to_vec(),
            req.ed25519_pub.to_vec(),
            req.encrypted_identity_bundle,
            Utc::now().timestamp(),
            auth.user_id.to_string(),
        ]
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub(crate) fn to_32(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() != 32 {
        return Err(ServerError::Internal("invalid 32-byte key in db".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn build_totp(secret_b32: &str, email: &str) -> Result<Totp> {
    let sec = TotpSecret::try_from_base32(secret_b32)
        .map_err(|e| ServerError::Internal(format!("invalid totp secret: {e}")))?;
    TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(sec)
        .with_account_name(email.to_string())
        .with_issuer(Some("Nodus"))
        .build()
        .map_err(|e| ServerError::Internal(format!("totp build: {e}")))
}
