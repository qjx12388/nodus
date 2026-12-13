use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("group hierarchy cycle detected at group {0}")]
    GroupCycle(Uuid),

    #[error("cannot split workspace beyond maximum of {max} panes")]
    MaxSplitPanesReached { max: usize },

    #[error("pane {0} not found in workspace layout")]
    PaneNotFound(Uuid),

    #[error("cannot close the last remaining pane in a workspace")]
    CannotCloseLastPane,

    #[error("missing required snippet variable '{0}'")]
    MissingSnippetVariable(String),

    #[error("permission denied: role {role:?} lacks {required:?}")]
    PermissionDenied {
        role: crate::vault::VaultRole,
        required: crate::vault::VaultPermission,
    },

    #[error("invalid theme JSON: {0}")]
    InvalidTheme(String),

    #[error("invalid protocol configuration: {0}")]
    InvalidConfig(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
