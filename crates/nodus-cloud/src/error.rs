use thiserror::Error;

pub type Result<T> = std::result::Result<T, CloudError>;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("url parse error: {0}")]
    Url(#[from] url::ParseError),

    #[error("cloud provider returned {status}: {body}")]
    ProviderApi { status: u16, body: String },

    #[error("vault error: {0}")]
    Vault(#[from] nodus_vault::VaultError),

    #[error("invalid cloud configuration: {0}")]
    Config(String),

    #[error("response parse error: {0}")]
    Parse(String),
}
