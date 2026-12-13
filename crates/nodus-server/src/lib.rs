pub mod ai_proxy;
pub mod audit;
pub mod auth;
pub mod db;
pub mod error;
pub mod live_share;
pub mod sso;
pub mod state;
pub mod sync;
pub mod teams;

use axum::{
    extract::State,
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use crate::state::AppState;

async fn healthz(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "db": state.db.backend_name(),
    }))
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        // Auth & Identity
        .route("/v1/auth/register", post(auth::register))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/refresh", post(auth::refresh))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/2fa/enroll", post(auth::enroll_totp))
        .route("/v1/auth/2fa/verify", post(auth::verify_totp_enroll))
        .route("/v1/users/me", get(auth::get_me))
        .route("/v1/users/me/keys", put(auth::update_my_keys))
        // SSO (OIDC + SAML 2.0)
        .route(
            "/v1/orgs/{org_id}/sso",
            post(sso::upsert_sso_config).get(sso::list_sso_configs),
        )
        .route("/v1/sso/oidc/start", get(sso::oidc_start))
        .route("/v1/sso/oidc/callback", post(sso::oidc_callback))
        .route("/v1/sso/saml/{org_id}/metadata", get(sso::saml_metadata))
        .route("/v1/sso/saml/{org_id}/acs", post(sso::saml_acs))
        // Teams, Vaults & RBAC
        .route("/v1/teams", post(teams::create_team).get(teams::list_teams))
        .route("/v1/teams/{team_id}/members", get(teams::list_team_members).post(teams::add_team_member))
        .route(
            "/v1/teams/{team_id}/members/{user_id}",
            patch(teams::update_team_member_role).delete(teams::remove_team_member),
        )
        .route("/v1/teams/{team_id}/vaults", post(teams::create_team_vault))
        .route("/v1/vaults", get(teams::list_my_vaults).post(teams::register_personal_vault))
        .route("/v1/vaults/{vault_id}/rotate", post(teams::rotate_vault_keys))
        // E2EE Delta Sync
        .route("/v1/sync/push", post(sync::push_sync))
        .route("/v1/sync/pull", get(sync::pull_sync))
        .route("/v1/ws/sync", get(sync::ws_sync))
        // Tamper-Evident Audit Log
        .route("/v1/audit/events", get(audit::list_audit_events))
        .route("/v1/audit/verify", get(audit::verify_audit_log))
        // Live Terminal Share Relay
        .route("/v1/share/sessions", post(live_share::create_share_session))
        .route("/v1/share/sessions/{session_id}", delete(live_share::close_share_session))
        .route(
            "/v1/share/sessions/{session_id}/participants/{guest_id}/role",
            post(live_share::set_participant_role),
        )
        .route("/v1/ws/share/{session_id}", get(live_share::ws_share))
        // AI Proxy & Quota
        .route("/v1/ai/complete", post(ai_proxy::complete_ai))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
