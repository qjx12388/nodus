use axum::{extract::State, Json};
use chrono::Utc;
use nodus_core::VaultPermission;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::audit::record_audit_event;
use crate::auth::AuthUser;
use crate::error::{Result, ServerError};
use crate::state::AppState;
use crate::teams::require_team_permission;
use crate::{db_exec, db_fetch_optional};

#[derive(Debug, Deserialize)]
pub struct AiCompleteRequest {
    pub team_id: Option<Uuid>,
    pub model: Option<String>,
    pub system_prompt: Option<String>,
    pub prompt: String,
    pub max_tokens: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AiCompleteResponse {
    pub content: String,
    pub model: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub monthly_used_tokens: i64,
    pub monthly_limit_tokens: i64,
}

pub async fn complete_ai(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<AiCompleteRequest>,
) -> Result<Json<AiCompleteResponse>> {
    if let Some(tid) = req.team_id {
        require_team_permission(&state, tid, auth.user_id, VaultPermission::CONNECT).await?;
    }

    // Refuse accidental raw key material even if client missed redaction.
    if req.prompt.contains("PRIVATE KEY-----") {
        return Err(ServerError::BadRequest(
            "refusing unredacted private key in AI proxy payload".into(),
        ));
    }

    let month_key = Utc::now().format("%Y-%m").to_string();
    let limit = if let Some(tid) = req.team_id {
        db_fetch_optional!(
            &state.db,
            "SELECT ai_monthly_token_limit FROM teams WHERE id = $1",
            [tid.to_string()],
            |r| r.get::<i64, _>("ai_monthly_token_limit")
        )
        .unwrap_or(state.cfg.ai_default_monthly_limit)
    } else {
        state.cfg.ai_default_monthly_limit
    };

    let used = match req.team_id {
        Some(tid) => db_fetch_optional!(
            &state.db,
            "SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total
             FROM ai_usage WHERE team_id = $1 AND month_key = $2",
            [tid.to_string(), month_key.clone()],
            |r| r.get::<i64, _>("total")
        )
        .unwrap_or(0),
        None => db_fetch_optional!(
            &state.db,
            "SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total
             FROM ai_usage WHERE user_id = $1 AND team_id IS NULL AND month_key = $2",
            [auth.user_id.to_string(), month_key.clone()],
            |r| r.get::<i64, _>("total")
        )
        .unwrap_or(0),
    };

    if used >= limit {
        return Err(ServerError::RateLimited {
            code: "QUOTA_EXCEEDED",
            message: format!("monthly AI token quota exceeded ({used}/{limit})"),
        });
    }

    let upstream_url = state
        .cfg
        .ai_upstream_url
        .as_deref()
        .ok_or_else(|| ServerError::BadRequest("AI proxy upstream not configured on server".into()))?;
    let model = req
        .model
        .unwrap_or_else(|| "gpt-4o-mini".to_string());

    let mut messages = Vec::new();
    if let Some(sys) = req.system_prompt.as_deref() {
        messages.push(serde_json::json!({ "role": "system", "content": sys }));
    }
    messages.push(serde_json::json!({ "role": "user", "content": req.prompt }));

    let mut builder = state.http_for(upstream_url).post(upstream_url).json(&serde_json::json!({
        "model": model,
        "messages": messages,
        "max_tokens": req.max_tokens.unwrap_or(512),
    }));
    if let Some(key) = state.cfg.ai_upstream_key.as_deref() {
        builder = builder.bearer_auth(key);
    }

    let res = builder
        .send()
        .await
        .map_err(|e| ServerError::Internal(format!("ai upstream error: {e}")))?;
    if !res.status().is_success() {
        let code = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(ServerError::Internal(format!(
            "ai upstream returned {code}: {body}"
        )));
    }

    let json: serde_json::Value = res
        .json()
        .await
        .map_err(|e| ServerError::Internal(format!("invalid ai upstream json: {e}")))?;

    let content = json["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let prompt_tokens = json["usage"]["prompt_tokens"]
        .as_i64()
        .unwrap_or((req.prompt.len() / 4).max(1) as i64);
    let completion_tokens = json["usage"]["completion_tokens"]
        .as_i64()
        .unwrap_or((content.len() / 4).max(1) as i64);

    let now = Utc::now().timestamp();
    db_exec!(
        &state.db,
        "INSERT INTO ai_usage (user_id, team_id, month_key, prompt_tokens, completion_tokens, model, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        [
            auth.user_id.to_string(),
            req.team_id.map(|t| t.to_string()),
            month_key,
            prompt_tokens,
            completion_tokens,
            model.clone(),
            now,
        ]
    );

    let _ = record_audit_event(
        &state,
        req.team_id,
        Some(auth.user_id),
        Some(&auth.email),
        "ai.proxy_request",
        "ai",
        &model,
        serde_json::json!({ "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens }),
    )
    .await;

    let monthly_used_tokens = used + prompt_tokens + completion_tokens;
    Ok(Json(AiCompleteResponse {
        content,
        model,
        prompt_tokens,
        completion_tokens,
        monthly_used_tokens,
        monthly_limit_tokens: limit,
    }))
}
