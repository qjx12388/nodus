use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use chrono::{DateTime, Utc};
use nodus_core::{VaultPermission, VaultRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::auth::{hash_password, issue_token_pair, AuthResponse, AuthUser};
use crate::error::{Result, ServerError};
use crate::state::AppState;
use crate::teams::require_team_permission;
use crate::{db_exec, db_fetch_all, db_fetch_optional};

#[derive(Debug, Deserialize)]
pub struct UpsertSsoConfigRequest {
    pub provider_kind: String, // "oidc" | "saml"
    pub name: String,
    pub oidc_issuer: Option<String>,
    pub oidc_client_id: Option<String>,
    pub oidc_client_secret: Option<String>,
    pub oidc_auth_endpoint: Option<String>,
    pub oidc_token_endpoint: Option<String>,
    pub oidc_userinfo_endpoint: Option<String>,
    pub saml_idp_entity_id: Option<String>,
    pub saml_sso_url: Option<String>,
    pub saml_idp_cert_sha256: Option<String>,
    pub allowed_domains: Option<String>,
    pub default_team_id: Option<Uuid>,
    pub default_role: Option<VaultRole>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SsoConfigDto {
    pub id: String,
    pub org_id: String,
    pub provider_kind: String,
    pub name: String,
    pub oidc_issuer: Option<String>,
    pub oidc_client_id: Option<String>,
    pub saml_idp_entity_id: Option<String>,
    pub allowed_domains: Option<String>,
    pub default_team_id: Option<String>,
    pub default_role: String,
}

#[derive(Debug, Deserialize)]
pub struct OidcStartQuery {
    pub org_id: String,
    pub redirect_uri: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OidcStartResponse {
    pub authorization_url: String,
    pub state: String,
    pub code_challenge: String,
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackRequest {
    pub org_id: String,
    pub state: String,
    pub code: String,
    pub x25519_pub: Option<[u8; 32]>,
    pub ed25519_pub: Option<[u8; 32]>,
}

async fn enforce_sso_admin(
    state: &AppState,
    auth: &AuthUser,
    org_id: &str,
    default_team_id: Option<Uuid>,
) -> Result<()> {
    if let Some(tid) = default_team_id {
        require_team_permission(state, tid, auth.user_id, VaultPermission::MANAGE_MEMBERS)
            .await?;
        return Ok(());
    }
    if let Ok(org_uuid) = Uuid::parse_str(org_id) {
        let team_exists = db_fetch_optional!(
            &state.db,
            "SELECT id FROM teams WHERE id = $1",
            [org_uuid.to_string()],
            |r| r.get::<String, _>("id")
        );
        if team_exists.is_some() {
            require_team_permission(state, org_uuid, auth.user_id, VaultPermission::MANAGE_MEMBERS)
                .await?;
            return Ok(());
        }
    }
    // Check if org_id already binds to any existing SSO config referencing a team.
    let linked_team = db_fetch_optional!(
        &state.db,
        "SELECT default_team_id FROM sso_configs WHERE org_id = $1 AND default_team_id IS NOT NULL LIMIT 1",
        [org_id.to_string()],
        |r| r.get::<Option<String>, _>("default_team_id")
    )
    .flatten()
    .and_then(|s| Uuid::parse_str(&s).ok());
    if let Some(tid) = linked_team {
        require_team_permission(state, tid, auth.user_id, VaultPermission::MANAGE_MEMBERS)
            .await?;
    }
    Ok(())
}

pub async fn upsert_sso_config(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(org_id): Path<String>,
    Json(req): Json<UpsertSsoConfigRequest>,
) -> Result<Json<SsoConfigDto>> {
    enforce_sso_admin(&state, &auth, &org_id, req.default_team_id).await?;

    let kind = req.provider_kind.trim().to_ascii_lowercase();
    if kind != "oidc" && kind != "saml" {
        return Err(ServerError::BadRequest(
            "provider_kind must be 'oidc' or 'saml'".into(),
        ));
    }

    let id = Uuid::now_v7().to_string();
    let now = Utc::now().timestamp();
    let default_role = req
        .default_role
        .unwrap_or(VaultRole::Operator)
        .as_str()
        .to_string();
    let default_team_str = req.default_team_id.map(|u| u.to_string());

    db_exec!(
        &state.db,
        "INSERT INTO sso_configs (
            id, org_id, provider_kind, name, oidc_issuer, oidc_client_id, oidc_client_secret,
            oidc_auth_endpoint, oidc_token_endpoint, oidc_userinfo_endpoint,
            saml_idp_entity_id, saml_sso_url, saml_idp_cert_sha256,
            allowed_domains, default_team_id, default_role, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        [
            id.clone(),
            org_id.clone(),
            kind.clone(),
            req.name.clone(),
            req.oidc_issuer.clone(),
            req.oidc_client_id.clone(),
            req.oidc_client_secret,
            req.oidc_auth_endpoint,
            req.oidc_token_endpoint,
            req.oidc_userinfo_endpoint,
            req.saml_idp_entity_id.clone(),
            req.saml_sso_url,
            req.saml_idp_cert_sha256,
            req.allowed_domains.clone(),
            default_team_str.clone(),
            default_role.clone(),
            now,
        ]
    );

    let team_uuid = req.default_team_id;
    let _ = record_audit_event(
        &state,
        team_uuid,
        Some(auth.user_id),
        Some(&auth.email),
        "sso.config_created",
        "sso_config",
        &id,
        serde_json::json!({ "org_id": org_id, "provider_kind": kind }),
    )
    .await;

    Ok(Json(SsoConfigDto {
        id,
        org_id,
        provider_kind: kind,
        name: req.name,
        oidc_issuer: req.oidc_issuer,
        oidc_client_id: req.oidc_client_id,
        saml_idp_entity_id: req.saml_idp_entity_id,
        allowed_domains: req.allowed_domains,
        default_team_id: default_team_str,
        default_role,
    }))
}

pub async fn list_sso_configs(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(org_id): Path<String>,
) -> Result<Json<Vec<SsoConfigDto>>> {
    enforce_sso_admin(&state, &auth, &org_id, None).await?;
    let rows = db_fetch_all!(
        &state.db,
        "SELECT id, org_id, provider_kind, name, oidc_issuer, oidc_client_id, saml_idp_entity_id, allowed_domains, default_team_id, default_role
         FROM sso_configs WHERE org_id = $1 ORDER BY created_at DESC",
        [org_id],
        |r| SsoConfigDto {
            id: r.get("id"),
            org_id: r.get("org_id"),
            provider_kind: r.get("provider_kind"),
            name: r.get("name"),
            oidc_issuer: r.get("oidc_issuer"),
            oidc_client_id: r.get("oidc_client_id"),
            saml_idp_entity_id: r.get("saml_idp_entity_id"),
            allowed_domains: r.get("allowed_domains"),
            default_team_id: r.get("default_team_id"),
            default_role: r.get("default_role"),
        }
    );
    Ok(Json(rows))
}

pub async fn oidc_start(
    State(state): State<AppState>,
    Query(q): Query<OidcStartQuery>,
) -> Result<Json<OidcStartResponse>> {
    let cfg = db_fetch_optional!(
        &state.db,
        "SELECT id, oidc_issuer, oidc_client_id, oidc_auth_endpoint
         FROM sso_configs WHERE org_id = $1 AND provider_kind = 'oidc'
         ORDER BY created_at DESC LIMIT 1",
        [q.org_id.clone()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<Option<String>, _>("oidc_issuer"),
            r.get::<Option<String>, _>("oidc_client_id"),
            r.get::<Option<String>, _>("oidc_auth_endpoint"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("no OIDC configuration for organization".into()))?;

    let auth_endpoint = cfg
        .3
        .or_else(|| cfg.1.as_ref().map(|iss| format!("{}/authorize", iss.trim_end_matches('/'))))
        .ok_or_else(|| ServerError::BadRequest("oidc auth endpoint not configured".into()))?;
    let client_id = cfg
        .2
        .ok_or_else(|| ServerError::BadRequest("oidc client_id not configured".into()))?;

    let state_bytes: [u8; 24] =
        nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;
    let verifier_bytes: [u8; 32] =
        nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;

    let st = URL_SAFE_NO_PAD.encode(state_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let expires_at = Utc::now().timestamp() + 600;

    db_exec!(
        &state.db,
        "INSERT INTO sso_states (state, org_id, config_id, code_verifier, redirect_uri, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
        [
            st.clone(),
            q.org_id,
            cfg.0,
            verifier,
            q.redirect_uri.clone(),
            expires_at,
        ]
    );

    let sep = if auth_endpoint.contains('?') { '&' } else { '?' };
    let authorization_url = format!(
        "{auth_endpoint}{sep}response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}&code_challenge={}&code_challenge_method=S256",
        url_encode(&client_id),
        url_encode(&q.redirect_uri),
        url_encode(&st),
        url_encode(&challenge),
    );

    Ok(Json(OidcStartResponse {
        authorization_url,
        state: st,
        code_challenge: challenge,
    }))
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    Json(req): Json<OidcCallbackRequest>,
) -> Result<Json<AuthResponse>> {
    let st_row = db_fetch_optional!(
        &state.db,
        "SELECT config_id, code_verifier, redirect_uri, expires_at
         FROM sso_states WHERE state = $1 AND org_id = $2",
        [req.state.clone(), req.org_id.clone()],
        |r| (
            r.get::<String, _>("config_id"),
            r.get::<String, _>("code_verifier"),
            r.get::<String, _>("redirect_uri"),
            r.get::<i64, _>("expires_at"),
        )
    )
    .ok_or_else(|| ServerError::Unauthorized("invalid or unknown OIDC state".into()))?;

    db_exec!(
        &state.db,
        "DELETE FROM sso_states WHERE state = $1",
        [req.state]
    );
    if Utc::now().timestamp() > st_row.3 {
        return Err(ServerError::Unauthorized("OIDC login state expired".into()));
    }

    let cfg = db_fetch_optional!(
        &state.db,
        "SELECT oidc_issuer, oidc_client_id, oidc_client_secret, oidc_token_endpoint, oidc_userinfo_endpoint,
                allowed_domains, default_team_id, default_role
         FROM sso_configs WHERE id = $1",
        [st_row.0],
        |r| (
            r.get::<Option<String>, _>("oidc_issuer"),
            r.get::<Option<String>, _>("oidc_client_id"),
            r.get::<Option<String>, _>("oidc_client_secret"),
            r.get::<Option<String>, _>("oidc_token_endpoint"),
            r.get::<Option<String>, _>("oidc_userinfo_endpoint"),
            r.get::<Option<String>, _>("allowed_domains"),
            r.get::<Option<String>, _>("default_team_id"),
            r.get::<String, _>("default_role"),
        )
    )
    .ok_or_else(|| ServerError::Internal("SSO config missing".into()))?;

    let token_ep = cfg
        .3
        .or_else(|| cfg.0.as_ref().map(|iss| format!("{}/token", iss.trim_end_matches('/'))))
        .ok_or_else(|| ServerError::BadRequest("oidc token endpoint missing".into()))?;
    let client_id = cfg.1.unwrap_or_default();
    let client_secret = cfg.2.unwrap_or_default();

    let token_res = state
        .http_for(&token_ep)
        .post(&token_ep)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", req.code.as_str()),
            ("redirect_uri", st_row.2.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code_verifier", st_row.1.as_str()),
        ])
        .send()
        .await
        .map_err(|e| ServerError::Unauthorized(format!("oidc token exchange failed: {e}")))?;

    if !token_res.status().is_success() {
        let txt = token_res.text().await.unwrap_or_default();
        return Err(ServerError::Unauthorized(format!(
            "oidc token endpoint rejected code: {txt}"
        )));
    }
    let token_json: serde_json::Value = token_res
        .json()
        .await
        .map_err(|e| ServerError::Unauthorized(format!("invalid oidc token json: {e}")))?;

    let claims = if let Some(ui_ep) = cfg
        .4
        .or_else(|| cfg.0.as_ref().map(|iss| format!("{}/userinfo", iss.trim_end_matches('/'))))
    {
        let access_tok = token_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServerError::Unauthorized("missing oidc access_token".into()))?;
        let ui_res = state
            .http_for(&ui_ep)
            .get(&ui_ep)
            .bearer_auth(access_tok)
            .send()
            .await
            .map_err(|e| ServerError::Unauthorized(format!("oidc userinfo failed: {e}")))?;
        if !ui_res.status().is_success() {
            return Err(ServerError::Unauthorized("oidc userinfo rejected token".into()));
        }
        ui_res
            .json::<serde_json::Value>()
            .await
            .map_err(|e| ServerError::Unauthorized(format!("invalid userinfo json: {e}")))?
    } else if let Some(id_tok) = token_json.get("id_token").and_then(|v| v.as_str()) {
        decode_unverified_jwt_payload(id_tok)?
    } else {
        return Err(ServerError::Unauthorized("missing userinfo/id_token".into()));
    };

    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ServerError::Unauthorized("oidc claims missing email".into()))?
        .trim()
        .to_ascii_lowercase();
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or(&email);
    let display_name = claims
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user"));

    jit_login(
        &state,
        &req.org_id,
        "oidc",
        &email,
        display_name,
        sub,
        cfg.5.as_deref(),
        cfg.6.as_deref(),
        &cfg.7,
        req.x25519_pub,
        req.ed25519_pub,
    )
    .await
}

pub async fn saml_metadata(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
) -> impl IntoResponse {
    let base = state.cfg.public_base_url.trim_end_matches('/');
    let entity_id = format!("{base}/v1/sso/saml/{org_id}/metadata");
    let acs_url = format!("{base}/v1/sso/saml/{org_id}/acs");
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs_url}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
    );
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/samlmetadata+xml"),
        )],
        xml,
    )
}

#[derive(Debug, Deserialize)]
struct SamlJsonPost {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    x25519_pub: Option<[u8; 32]>,
    ed25519_pub: Option<[u8; 32]>,
}

pub async fn saml_acs(
    State(state): State<AppState>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AuthResponse>> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();

    let (saml_b64, xpub, epub) = if ct.contains("application/json") {
        let parsed: SamlJsonPost = serde_json::from_slice(&body)
            .map_err(|e| ServerError::BadRequest(format!("invalid SAML json: {e}")))?;
        (parsed.saml_response, parsed.x25519_pub, parsed.ed25519_pub)
    } else {
        let form = String::from_utf8(body.to_vec())
            .map_err(|_| ServerError::BadRequest("invalid utf8 SAML form".into()))?;
        let raw_b64 = extract_form_param(&form, "SAMLResponse")
            .ok_or_else(|| ServerError::BadRequest("missing SAMLResponse field".into()))?;
        (raw_b64, None, None)
    };

    let xml_bytes = STANDARD
        .decode(saml_b64.trim())
        .map_err(|_| ServerError::BadRequest("SAMLResponse is not valid base64".into()))?;
    let xml = String::from_utf8(xml_bytes)
        .map_err(|_| ServerError::BadRequest("SAMLResponse XML is not valid UTF-8".into()))?;

    let cfg = db_fetch_optional!(
        &state.db,
        "SELECT saml_idp_entity_id, saml_idp_cert_sha256, allowed_domains, default_team_id, default_role
         FROM sso_configs WHERE org_id = $1 AND provider_kind = 'saml'
         ORDER BY created_at DESC LIMIT 1",
        [org_id.clone()],
        |r| (
            r.get::<Option<String>, _>("saml_idp_entity_id"),
            r.get::<Option<String>, _>("saml_idp_cert_sha256"),
            r.get::<Option<String>, _>("allowed_domains"),
            r.get::<Option<String>, _>("default_team_id"),
            r.get::<String, _>("default_role"),
        )
    )
    .ok_or_else(|| ServerError::NotFound("no SAML configuration for organization".into()))?;

    let expected_sp = format!(
        "{}/v1/sso/saml/{org_id}/metadata",
        state.cfg.public_base_url.trim_end_matches('/')
    );
    let parsed = parse_and_validate_saml(
        &xml,
        cfg.0.as_deref(),
        &expected_sp,
        cfg.1.as_deref(),
    )?;

    // Reject assertion replay.
    let now = Utc::now().timestamp();
    let seen = db_fetch_optional!(
        &state.db,
        "SELECT assertion_id FROM saml_replay_cache WHERE assertion_id = $1",
        [parsed.assertion_id.clone()],
        |r| r.get::<String, _>("assertion_id")
    );
    if seen.is_some() {
        return Err(ServerError::Unauthorized(
            "SAML assertion replay detected".into(),
        ));
    }
    db_exec!(
        &state.db,
        "INSERT INTO saml_replay_cache (assertion_id, expires_at) VALUES ($1, $2)",
        [parsed.assertion_id, now + 3600]
    );

    let effective_role = parsed.role.unwrap_or(cfg.4);
    jit_login(
        &state,
        &org_id,
        "saml",
        &parsed.email,
        &parsed.display_name,
        &parsed.name_id,
        cfg.2.as_deref(),
        cfg.3.as_deref(),
        &effective_role,
        xpub,
        epub,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn jit_login(
    state: &AppState,
    org_id: &str,
    provider: &str,
    email: &str,
    display_name: &str,
    sso_subject: &str,
    allowed_domains: Option<&str>,
    default_team_id: Option<&str>,
    default_role: &str,
    x25519_pub: Option<[u8; 32]>,
    ed25519_pub: Option<[u8; 32]>,
) -> Result<Json<AuthResponse>> {
    if let Some(domains) = allowed_domains {
        let dom = email.split('@').nth(1).unwrap_or("");
        let ok = domains
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|d| d.eq_ignore_ascii_case(dom));
        if !ok {
            return Err(ServerError::Forbidden(
                "email domain not allowed by SSO policy".into(),
            ));
        }
    }

    let now = Utc::now().timestamp();
    let existing = db_fetch_optional!(
        &state.db,
        "SELECT id, display_name, totp_enabled FROM users WHERE email = $1",
        [email.to_string()],
        |r| (
            r.get::<String, _>("id"),
            r.get::<String, _>("display_name"),
            r.get::<i64, _>("totp_enabled"),
        )
    );

    let (user_id, final_name, totp_enabled) = if let Some((id_s, name, totp)) = existing {
        let uid = Uuid::parse_str(&id_s).map_err(|e| ServerError::Internal(e.to_string()))?;
        (uid, name, totp != 0)
    } else {
        let uid = Uuid::now_v7();
        let rand_pw: [u8; 24] =
            nodus_crypto::random_bytes().map_err(|e| ServerError::Internal(e.to_string()))?;
        let pw_hash = hash_password(&hex::encode(rand_pw), state.cfg.argon2_memory_kib)?;
        let xpub = x25519_pub.unwrap_or([0u8; 32]);
        let epub = ed25519_pub.unwrap_or([0u8; 32]);
        db_exec!(
            &state.db,
            "INSERT INTO users (id, email, display_name, password_hash, x25519_pub, ed25519_pub, sso_subject, totp_enabled, failed_attempts, locked_until, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, 0, $8, $9)",
            [
                uid.to_string(),
                email.to_string(),
                display_name.to_string(),
                pw_hash,
                xpub.to_vec(),
                epub.to_vec(),
                sso_subject.to_string(),
                now,
                now,
            ]
        );
        (uid, display_name.to_string(), false)
    };

    let team_uuid = default_team_id.and_then(|s| Uuid::parse_str(s).ok());
    if let Some(tid) = team_uuid {
        let role = VaultRole::parse(default_role)
            .unwrap_or(VaultRole::Operator)
            .as_str()
            .to_string();
        db_exec!(
            &state.db,
            "INSERT INTO team_members (team_id, user_id, role, added_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (team_id, user_id) DO NOTHING",
            [tid.to_string(), user_id.to_string(), role, now]
        );
    }

    let (access_token, refresh_token) = issue_token_pair(state, user_id, email).await?;
    let _ = record_audit_event(
        state,
        team_uuid,
        Some(user_id),
        Some(email),
        "auth.sso_login",
        "user",
        &user_id.to_string(),
        serde_json::json!({ "provider": provider, "org_id": org_id }),
    )
    .await;

    Ok(Json(AuthResponse {
        user_id,
        email: email.to_string(),
        display_name: final_name,
        access_token,
        refresh_token,
        totp_enabled,
    }))
}

struct ParsedSamlAssertion {
    assertion_id: String,
    name_id: String,
    email: String,
    display_name: String,
    role: Option<String>,
}

fn parse_and_validate_saml(
    xml: &str,
    expected_issuer: Option<&str>,
    expected_audience: &str,
    expected_cert_sha256: Option<&str>,
) -> Result<ParsedSamlAssertion> {
    let assertion_id = extract_xml_attr(xml, "Assertion", "ID")
        .or_else(|| extract_xml_attr(xml, "Response", "ID"))
        .ok_or_else(|| ServerError::Unauthorized("SAML assertion missing ID".into()))?;

    let issuer = extract_xml_text(xml, "Issuer")
        .ok_or_else(|| ServerError::Unauthorized("SAML assertion missing Issuer".into()))?;
    if let Some(exp_iss) = expected_issuer
        && issuer.trim() != exp_iss.trim()
    {
        return Err(ServerError::Unauthorized(format!(
            "SAML issuer mismatch: expected '{exp_iss}', got '{issuer}'"
        )));
    }

    if let Some(aud) = extract_xml_text(xml, "Audience")
        && aud.trim() != expected_audience
    {
        return Err(ServerError::Unauthorized(format!(
            "SAML audience mismatch: expected '{expected_audience}', got '{aud}'"
        )));
    }

    if let Some(not_before) = extract_xml_attr(xml, "Conditions", "NotBefore") {
        let nb = DateTime::parse_from_rfc3339(not_before.trim())
            .map_err(|_| ServerError::Unauthorized("invalid SAML NotBefore timestamp".into()))?;
        if Utc::now().timestamp() + 60 < nb.timestamp() {
            return Err(ServerError::Unauthorized("SAML assertion not yet valid".into()));
        }
    }
    if let Some(not_after) = extract_xml_attr(xml, "Conditions", "NotOnOrAfter") {
        let na = DateTime::parse_from_rfc3339(not_after.trim())
            .map_err(|_| ServerError::Unauthorized("invalid SAML NotOnOrAfter timestamp".into()))?;
        if Utc::now().timestamp() - 60 >= na.timestamp() {
            return Err(ServerError::Unauthorized("SAML assertion expired".into()));
        }
    }

    if let Some(expected_fp) = expected_cert_sha256 {
        let cert_b64 = extract_xml_text(xml, "X509Certificate")
            .ok_or_else(|| ServerError::Unauthorized("SAML assertion missing X509Certificate".into()))?;
        let cleaned: String = cert_b64.chars().filter(|c| !c.is_whitespace()).collect();
        let der = STANDARD
            .decode(cleaned)
            .map_err(|_| ServerError::Unauthorized("invalid SAML X509Certificate".into()))?;
        let actual_fp = hex::encode(Sha256::digest(&der));
        if !actual_fp.eq_ignore_ascii_case(expected_fp.trim()) {
            return Err(ServerError::Unauthorized(
                "SAML X509Certificate fingerprint mismatch".into(),
            ));
        }
    }

    let name_id = extract_xml_text(xml, "NameID")
        .ok_or_else(|| ServerError::Unauthorized("SAML assertion missing NameID".into()))?;
    let email = extract_saml_attribute(xml, "email")
        .or_else(|| extract_saml_attribute(xml, "mail"))
        .unwrap_or_else(|| name_id.clone())
        .trim()
        .to_ascii_lowercase();
    if !email.contains('@') {
        return Err(ServerError::Unauthorized(
            "SAML assertion missing valid email".into(),
        ));
    }
    let display_name = extract_saml_attribute(xml, "displayName")
        .or_else(|| extract_saml_attribute(xml, "name"))
        .unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
    let role = extract_saml_attribute(xml, "role");

    Ok(ParsedSamlAssertion {
        assertion_id,
        name_id,
        email,
        display_name,
        role,
    })
}

fn find_xml_open_tag(xml: &str, open: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = xml[offset..].find(open) {
        let start = offset + rel;
        let next_idx = start + open.len();
        if let Some(ch) = xml[next_idx..].chars().next()
            && (ch == '>' || ch.is_whitespace() || ch == '/')
        {
            return Some(start);
        }
        offset = next_idx;
    }
    None
}

fn extract_xml_text(xml: &str, local_tag: &str) -> Option<String> {
    for prefix in ["", "saml:", "saml2:", "samlp:", "ds:"] {
        let open = format!("<{prefix}{local_tag}");
        if let Some(start) = find_xml_open_tag(xml, &open) {
            let after = &xml[start + open.len()..];
            if let Some(gt) = after.find('>') {
                let body = &after[gt + 1..];
                let close = format!("</{prefix}{local_tag}>");
                if let Some(end) = body.find(&close) {
                    return Some(body[..end].trim().to_string());
                }
            }
        }
    }
    None
}

fn extract_xml_attr(xml: &str, local_tag: &str, attr: &str) -> Option<String> {
    for prefix in ["", "saml:", "saml2:", "samlp:"] {
        let open = format!("<{prefix}{local_tag}");
        if let Some(start) = find_xml_open_tag(xml, &open) {
            let rest = &xml[start..];
            if let Some(gt) = rest.find('>') {
                let header_slice = &rest[..gt];
                let needle = format!("{attr}=\"");
                if let Some(apos) = header_slice.find(&needle) {
                    let vstart = &header_slice[apos + needle.len()..];
                    if let Some(endq) = vstart.find('"') {
                        return Some(vstart[..endq].to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_saml_attribute(xml: &str, attr_name: &str) -> Option<String> {
    let needle_dq = format!("Name=\"{attr_name}\"");
    let pos = xml.find(&needle_dq)?;
    let rest = &xml[pos..];
    extract_xml_text(rest, "AttributeValue")
}

fn decode_unverified_jwt_payload(jwt: &str) -> Result<serde_json::Value> {
    let payload_b64 = jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| ServerError::Unauthorized("malformed id_token".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ServerError::Unauthorized("invalid id_token payload".into()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| ServerError::Unauthorized("invalid id_token claims json".into()))
}

fn extract_form_param(form: &str, key: &str) -> Option<String> {
    for pair in form.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(url_decode(v));
        }
    }
    None
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_s) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_s, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
