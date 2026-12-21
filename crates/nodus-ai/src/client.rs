use futures::StreamExt;
use nodus_sync::SyncClient;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::error::{AiError, Result};
use crate::redactor::{RedactionResult, SecretRedactor};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AiProviderConfig {
    OpenAiCompatible {
        endpoint: String,
        api_key: String,
        model: String,
    },
    Anthropic {
        endpoint: String,
        api_key: String,
        model: String,
    },
    Ollama {
        endpoint: String,
        model: String,
    },
    NodusServerProxy {
        base_url: String,
        access_token: String,
        team_id: Option<Uuid>,
        model: String,
    },
}

#[derive(Debug, Clone)]
pub struct AiCompletion {
    pub content: String,
    pub model: String,
    pub redactions_applied: usize,
    pub redacted_prompt: String,
}

pub struct AiClient;

impl AiClient {
    fn prepare_redacted(system_prompt: Option<&str>, prompt: &str) -> (Option<String>, RedactionResult) {
        let sys_redacted = system_prompt.map(|s| SecretRedactor::redact(s).text);
        let user_redacted = SecretRedactor::redact(prompt);
        (sys_redacted, user_redacted)
    }

    pub async fn complete(
        provider: &AiProviderConfig,
        system_prompt: Option<&str>,
        prompt: &str,
    ) -> Result<AiCompletion> {
        let (sys_opt, red_user) = Self::prepare_redacted(system_prompt, prompt);

        match provider {
            AiProviderConfig::OpenAiCompatible {
                endpoint,
                api_key,
                model,
            } => {
                let url = normalize_openai_url(endpoint);
                let http = build_http_client(&url, Some(std::time::Duration::from_secs(60)))?;
                let mut messages = Vec::new();
                if let Some(sys) = &sys_opt {
                    messages.push(serde_json::json!({ "role": "system", "content": sys }));
                }
                messages.push(serde_json::json!({ "role": "user", "content": red_user.text }));

                let mut req = http.post(url).json(&serde_json::json!({
                    "model": model,
                    "messages": messages,
                    "stream": false,
                }));
                if !api_key.is_empty() {
                    req = req.bearer_auth(api_key);
                }
                let res = req.send().await?;
                let status = res.status().as_u16();
                let txt = res.text().await?;
                if status >= 400 {
                    return Err(AiError::Provider { status, body: txt });
                }
                let json: serde_json::Value =
                    serde_json::from_str(&txt).map_err(|e| AiError::Parse(e.to_string()))?;
                let content = json["choices"][0]["message"]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                Ok(AiCompletion {
                    content,
                    model: model.clone(),
                    redactions_applied: red_user.redactions_count,
                    redacted_prompt: red_user.text,
                })
            }
            AiProviderConfig::Anthropic {
                endpoint,
                api_key,
                model,
            } => {
                let url = format!("{}/v1/messages", endpoint.trim_end_matches('/'));
                let http = build_http_client(&url, Some(std::time::Duration::from_secs(60)))?;
                let mut body = serde_json::json!({
                    "model": model,
                    "max_tokens": 1024,
                    "messages": [{ "role": "user", "content": red_user.text }],
                });
                if let Some(sys) = &sys_opt {
                    body["system"] = serde_json::json!(sys);
                }
                let res = http
                    .post(url)
                    .header("x-api-key", api_key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await?;
                let status = res.status().as_u16();
                let txt = res.text().await?;
                if status >= 400 {
                    return Err(AiError::Provider { status, body: txt });
                }
                let json: serde_json::Value =
                    serde_json::from_str(&txt).map_err(|e| AiError::Parse(e.to_string()))?;
                let content = json["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                Ok(AiCompletion {
                    content,
                    model: model.clone(),
                    redactions_applied: red_user.redactions_count,
                    redacted_prompt: red_user.text,
                })
            }
            AiProviderConfig::Ollama { endpoint, model } => {
                let url = format!("{}/api/chat", endpoint.trim_end_matches('/'));
                let http = build_http_client(&url, Some(std::time::Duration::from_secs(60)))?;
                let mut messages = Vec::new();
                if let Some(sys) = &sys_opt {
                    messages.push(serde_json::json!({ "role": "system", "content": sys }));
                }
                messages.push(serde_json::json!({ "role": "user", "content": red_user.text }));
                let res = http
                    .post(url)
                    .json(&serde_json::json!({
                        "model": model,
                        "messages": messages,
                        "stream": false,
                    }))
                    .send()
                    .await?;
                let status = res.status().as_u16();
                let txt = res.text().await?;
                if status >= 400 {
                    return Err(AiError::Provider { status, body: txt });
                }
                let json: serde_json::Value =
                    serde_json::from_str(&txt).map_err(|e| AiError::Parse(e.to_string()))?;
                let content = json["message"]["content"]
                    .as_str()
                    .or_else(|| json["response"].as_str())
                    .unwrap_or_default()
                    .to_string();
                Ok(AiCompletion {
                    content,
                    model: model.clone(),
                    redactions_applied: red_user.redactions_count,
                    redacted_prompt: red_user.text,
                })
            }
            AiProviderConfig::NodusServerProxy {
                base_url,
                access_token,
                team_id,
                model,
            } => {
                let client = SyncClient::new(base_url)?;
                client.set_session(Some(nodus_sync::AuthSession {
                    user_id: Uuid::nil(),
                    email: String::new(),
                    display_name: String::new(),
                    access_token: access_token.clone(),
                    refresh_token: String::new(),
                    totp_enabled: false,
                }));
                let res = client
                    .complete_ai(
                        *team_id,
                        Some(model.as_str()),
                        sys_opt.as_deref(),
                        &red_user.text,
                        Some(512),
                    )
                    .await?;
                Ok(AiCompletion {
                    content: res.content,
                    model: res.model,
                    redactions_applied: red_user.redactions_count,
                    redacted_prompt: red_user.text,
                })
            }
        }
    }

    pub async fn complete_stream(
        provider: AiProviderConfig,
        system_prompt: Option<String>,
        prompt: String,
    ) -> Result<(mpsc::UnboundedReceiver<Result<String>>, usize)> {
        let (sys_opt, red_user) = Self::prepare_redacted(system_prompt.as_deref(), &prompt);
        let red_count = red_user.redactions_count;
        let (tx, rx) = mpsc::unbounded_channel();

        match provider {
            AiProviderConfig::OpenAiCompatible {
                endpoint,
                api_key,
                model,
            } => {
                let url = normalize_openai_url(&endpoint);
                let http = build_http_client(&url, None)?;
                let mut messages = Vec::new();
                if let Some(sys) = &sys_opt {
                    messages.push(serde_json::json!({ "role": "system", "content": sys }));
                }
                messages.push(serde_json::json!({ "role": "user", "content": red_user.text }));

                let mut req = http.post(url).json(&serde_json::json!({
                    "model": model,
                    "messages": messages,
                    "stream": true,
                }));
                if !api_key.is_empty() {
                    req = req.bearer_auth(api_key);
                }
                let res = req.send().await?;
                let status = res.status().as_u16();
                if status >= 400 {
                    let body = res.text().await.unwrap_or_default();
                    return Err(AiError::Provider { status, body });
                }

                tokio::spawn(async move {
                    let mut stream = res.bytes_stream();
                    let mut buf = String::new();
                    while let Some(item) = stream.next().await {
                        match item {
                            Ok(bytes) => {
                                buf.push_str(&String::from_utf8_lossy(&bytes));
                                while let Some(nl) = buf.find('\n') {
                                    let line = buf[..nl].trim().to_string();
                                    buf.drain(..=nl);
                                    if let Some(data) = line.strip_prefix("data: ") {
                                        if data == "[DONE]" {
                                            return;
                                        }
                                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data)
                                            && let Some(delta) = v["choices"][0]["delta"]["content"].as_str()
                                            && !delta.is_empty()
                                        {
                                            let _ = tx.send(Ok(delta.to_string()));
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(Err(AiError::Http(e)));
                                return;
                            }
                        }
                    }
                });
                Ok((rx, red_count))
            }
            other => {
                let comp = Self::complete(&other, sys_opt.as_deref(), &red_user.text).await?;
                let _ = tx.send(Ok(comp.content));
                Ok((rx, red_count))
            }
        }
    }

    pub async fn command_from_prompt(
        provider: &AiProviderConfig,
        os_hint: &str,
        goal: &str,
    ) -> Result<AiCompletion> {
        let sys = format!(
            "You generate safe, concise single-line {os_hint} shell commands. Return ONLY the command without markdown fences."
        );
        Self::complete(provider, Some(&sys), goal).await
    }

    pub async fn explain_error(
        provider: &AiProviderConfig,
        terminal_excerpt: &str,
    ) -> Result<AiCompletion> {
        let sys = "Explain the root cause of this terminal error output and give exact remediation commands.";
        Self::complete(provider, Some(sys), terminal_excerpt).await
    }
}

fn build_http_client(
    url: &str,
    timeout: Option<std::time::Duration>,
) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder();
    if let Some(t) = timeout {
        b = b.timeout(t);
    }
    if nodus_core::is_loopback_url(url) {
        b = b.no_proxy();
    }
    Ok(b.build()?)
}

fn normalize_openai_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    }
}
