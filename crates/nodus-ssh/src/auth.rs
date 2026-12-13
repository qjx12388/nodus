use async_trait::async_trait;
use nodus_vault::OpaqueAuthHandle;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{decode_secret_key, PrivateKeyWithHashAlg};
use ssh_key::Certificate;
use std::sync::Arc;

use crate::error::{Result, SshError};
use crate::handler::NodusSshHandler;

#[derive(Debug, Clone)]
pub struct KbPrompt {
    pub prompt: String,
    pub echo: bool,
}

#[async_trait]
pub trait AuthPrompter: Send + Sync {
    async fn prompt_keyboard_interactive(
        &self,
        _name: &str,
        _instructions: &str,
        _prompts: &[KbPrompt],
    ) -> Option<Vec<String>> {
        None
    }

    async fn prompt_password(&self, _user: &str, _host: &str) -> Option<String> {
        None
    }

    async fn prompt_passphrase(&self, _key_hint: &str) -> Option<String> {
        None
    }

    async fn on_fido2_touch_required(&self) {}
}

pub struct NullAuthPrompter;

#[async_trait]
impl AuthPrompter for NullAuthPrompter {}

pub async fn authenticate_session(
    handle: &mut Handle<NodusSshHandler>,
    auth: &OpaqueAuthHandle,
    prompter: &dyn AuthPrompter,
) -> Result<()> {
    let user = auth.username.as_str();

    // 1. OpenSSH User Certificate + private key
    if let (Some(cert_str), Some(key_str)) =
        (auth.certificate_openssh.as_deref(), auth.private_key_openssh())
        && let Ok(cert) = Certificate::from_openssh(cert_str)
        && let Ok(priv_key) = decode_key_with_fallback(key_str, auth.passphrase(), prompter).await
    {
        let hash_alg = if priv_key.algorithm().is_rsa() {
            handle.best_supported_rsa_hash().await.ok().flatten().flatten()
        } else {
            None
        };
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(priv_key), hash_alg);
        if let Ok(AuthResult::Success) = handle
            .authenticate_openssh_cert(user, key_with_alg, cert)
            .await
        {
            return Ok(());
        }
    }

    // 2. Private key authentication (Ed25519 / ECDSA / RSA / ML-DSA)
    if let Some(key_str) = auth.private_key_openssh() {
        let priv_key = decode_key_with_fallback(key_str, auth.passphrase(), prompter).await?;
        let hash_alg = if priv_key.algorithm().is_rsa() {
            handle.best_supported_rsa_hash().await.ok().flatten().flatten()
        } else {
            None
        };
        let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(priv_key), hash_alg);
        if matches!(
            handle.authenticate_publickey(user, key_with_alg).await?,
            AuthResult::Success
        ) {
            return Ok(());
        }
    }

    // 3. FIDO2 hardware keys / OS SSH Agent (`SSH_AUTH_SOCK`)
    #[cfg(unix)]
    if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_env().await
        && let Ok(identities) = agent.request_identities().await
    {
        for ident in identities {
                let pubkey = ident.public_key();
                if auth.fido2_application.is_some() {
                    prompter.on_fido2_touch_required().await;
                }
                let hash_alg = if pubkey.algorithm().is_rsa() {
                    handle.best_supported_rsa_hash().await.ok().flatten().flatten()
                } else {
                    None
                };
            if let Ok(AuthResult::Success) = handle
                .authenticate_publickey_with(user, pubkey.into_owned(), hash_alg, &mut agent)
                .await
            {
                return Ok(());
            }
        }
    }

    // 4. Password authentication
    if let Some(pw) = auth.password()
        && matches!(handle.authenticate_password(user, pw).await?, AuthResult::Success)
    {
        return Ok(());
    }

    // 5. Keyboard-interactive (PAM / 2FA)
    if let Ok(mut kb_resp) = handle.authenticate_keyboard_interactive_start(user, None).await {
        loop {
            match kb_resp {
                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                KeyboardInteractiveAuthResponse::Failure { .. } => break,
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let mapped: Vec<KbPrompt> = prompts
                        .into_iter()
                        .map(|p| KbPrompt {
                            prompt: p.prompt,
                            echo: p.echo,
                        })
                        .collect();
                    let answers = if let Some(ans) = prompter
                        .prompt_keyboard_interactive(&name, &instructions, &mapped)
                        .await
                    {
                        ans
                    } else if mapped.len() == 1
                        && mapped[0].prompt.to_ascii_lowercase().contains("password")
                        && let Some(pw) = auth.password()
                    {
                        vec![pw.to_string()]
                    } else {
                        break;
                    };
                    kb_resp = handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                }
            }
        }
    }

    // Interactive password fallback if user didn't store one
    if auth.password().is_none()
        && let Some(pw) = prompter.prompt_password(user, &auth.host.address).await
        && matches!(handle.authenticate_password(user, &pw).await?, AuthResult::Success)
    {
        return Ok(());
    }

    Err(SshError::AuthenticationFailed {
        user: auth.username.clone(),
        host: auth.host.address.clone(),
        port: auth.host.ssh.port,
    })
}

async fn decode_key_with_fallback(
    key_str: &str,
    passphrase: Option<&str>,
    prompter: &dyn AuthPrompter,
) -> Result<ssh_key::PrivateKey> {
    match decode_secret_key(key_str, passphrase) {
        Ok(k) => Ok(k),
        Err(_) if passphrase.is_none() => {
            if let Some(pp) = prompter.prompt_passphrase("SSH Private Key").await {
                Ok(decode_secret_key(key_str, Some(&pp))?)
            } else {
                Ok(decode_secret_key(key_str, None)?)
            }
        }
        Err(e) => Err(e.into()),
    }
}
