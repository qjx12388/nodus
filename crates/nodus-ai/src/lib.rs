pub mod autocomplete;
pub mod client;
pub mod error;
pub mod redactor;

pub use autocomplete::*;
pub use client::*;
pub use error::*;
pub use redactor::*;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{body::Bytes, routing::post, Router};
    use nodus_core::{HlcTimestamp, Snippet};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn redactor_strips_private_keys_aws_keys_tokens_jwts_and_db_passwords() {
        let raw = r#"
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
export OPENAI_API_KEY=sk-proj-abc1234567890abcdef12345
export GH_TOKEN=ghp_1234567890abcdefghijklmnop
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
DATABASE_URL=postgres://admin:UltraSecretPw99@10.0.1.5:5432/prod
password=MySuperSecretValue123
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=
-----END OPENSSH PRIVATE KEY-----
"#;
        let out = SecretRedactor::redact(raw);
        assert!(out.redactions_count >= 5);
        for leak in [
            "AKIAIOSFODNN7EXAMPLE",
            "sk-proj-abc1234567890abcdef12345",
            "ghp_1234567890abcdefghijklmnop",
            "UltraSecretPw99",
            "MySuperSecretValue123",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ] {
            assert!(!out.text.contains(leak), "secret leaked: {leak}");
        }
    }

    #[test]
    fn offline_autocomplete_ranks_history_then_snippets_then_builtin() {
        let hist = vec![
            "systemctl restart postgres".into(),
            "systemctl status nginx".into(),
        ];
        let snippets = vec![Snippet {
            id: Uuid::now_v7(),
            vault_id: Uuid::now_v7(),
            package_id: None,
            name: "Restart Worker".into(),
            description: String::new(),
            script: "systemctl restart worker".into(),
            tags: vec![],
            updated_hlc: HlcTimestamp::now("n1"),
            deleted: false,
        }];

        let sugs = AutocompleteEngine::suggest("sys", &hist, &snippets, 5);
        assert!(!sugs.is_empty());
        assert_eq!(sugs[0].source, SuggestionSource::HostHistory);
        assert_eq!(
            AutocompleteEngine::ghost_suffix("systemctl res", &hist, &snippets),
            Some("tart postgres".into())
        );
    }

    #[tokio::test]
    async fn streaming_and_blocking_ai_client_always_redact_before_network() {
        let received = Arc::new(Mutex::new(String::new()));
        let rec_clone = received.clone();

        async fn mock_chat(
            axum::extract::State(cap): axum::extract::State<Arc<Mutex<String>>>,
            body: Bytes,
        ) -> String {
            let txt = String::from_utf8_lossy(&body).into_owned();
            *cap.lock().unwrap() = txt;
            "data: {\"choices\":[{\"delta\":{\"content\":\"ss \"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"-tulpn\"}}]}\n\ndata: [DONE]\n\n".into()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/v1/chat/completions", post(mock_chat))
            .with_state(rec_clone);
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let provider = AiProviderConfig::OpenAiCompatible {
            endpoint: format!("http://{addr}"),
            api_key: "sk-local-test".into(),
            model: "gpt-4o-mini".into(),
        };
        let (mut rx, redactions) = AiClient::complete_stream(
            provider,
            None,
            "Why does connecting to postgres://dbuser:RealSecret99@10.0.0.5:5432/app fail with AKIAIOSFODNN7EXAMPLE?".to_string(),
        )
        .await
        .unwrap();

        assert!(redactions >= 2);
        let mut collected = String::new();
        while let Some(chunk) = rx.recv().await {
            collected.push_str(&chunk.unwrap());
        }
        assert_eq!(collected, "ss -tulpn");

        let sent = received.lock().unwrap().clone();
        assert!(!sent.contains("RealSecret99"));
        assert!(!sent.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(sent.contains("[REDACTED:"));
    }
}
