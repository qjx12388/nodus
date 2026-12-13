use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::hlc::HlcTimestamp;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetVar {
    pub name: String,
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub package_id: Option<Uuid>,
    pub name: String,
    pub description: String,
    pub script: String,
    pub tags: Vec<String>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetPackage {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}

/// Extract unique `{{var}}` and `{{var:default}}` placeholders in appearance order.
pub fn extract_variables(script: &str) -> Vec<SnippetVar> {
    let mut vars = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut rest = script;
    while let Some(start) = rest.find("{{") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("}}") else {
            break;
        };
        let inner = after_start[..end].trim();
        if !inner.is_empty() {
            let (name, default_value) = match inner.split_once(':') {
                Some((n, d)) => (n.trim(), Some(d.to_string())),
                None => (inner, None),
            };
            if !name.is_empty() && seen.insert(name.to_string()) {
                vars.push(SnippetVar {
                    name: name.to_string(),
                    default_value,
                });
            }
        }
        rest = &after_start[end + 2..];
    }
    vars
}

/// Render a snippet substituting `{{var}}` and `{{var:default}}` placeholders.
pub fn render_snippet(script: &str, values: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(script.len());
    let mut rest = script;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find("}}") else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let inner = after_start[..end].trim();
        let (name, default_value) = match inner.split_once(':') {
            Some((n, d)) => (n.trim(), Some(d)),
            None => (inner, None),
        };
        if let Some(val) = values.get(name) {
            out.push_str(val);
        } else if let Some(def) = default_value {
            out.push_str(def);
        } else {
            return Err(CoreError::MissingSnippetVariable(name.to_string()));
        }
        rest = &after_start[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}
