use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub text: String,
    pub redactions_count: usize,
    pub categories: Vec<&'static str>,
}

static PEM_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    )
    .expect("valid pem regex")
});

static AWS_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:AKIA|ASIA|AROA)[0-9A-Z]{16}\b").expect("valid aws key regex")
});

static TOKEN_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|dop_v1_[a-f0-9]{32,})\b",
    )
    .expect("valid token prefix regex")
});

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
        .expect("valid jwt regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(authorization\s*:\s*bearer\s+|bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)")
        .expect("valid bearer regex")
});

static URL_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"((?:postgres|postgresql|mysql|mongodb|redis|amqp|https?|ssh)://[^:\s/]+:)([^@\s]+)(@)")
        .expect("valid url cred regex")
});

static KV_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(password|passwd|pwd|secret|secret_access_key|api_key|apikey|token|access_token|refresh_token|private_key)\s*([:=])\s*['"]?([^\s'";,]+)['"]?"#)
        .expect("valid kv secret regex")
});

pub struct SecretRedactor;

impl SecretRedactor {
    /// Deterministically redact private keys, cloud credentials, bearer tokens, JWTs,
    /// credentialed URLs, and inline password/token assignments before any outbound LLM request.
    pub fn redact(input: &str) -> RedactionResult {
        let mut text = input.to_string();
        let mut count = 0usize;
        let mut categories = Vec::new();

        let steps: [(&Regex, &str, &str); 4] = [
            (&PEM_KEY_RE, "[REDACTED:PRIVATE_KEY]", "private_key"),
            (&AWS_KEY_RE, "[REDACTED:AWS_ACCESS_KEY]", "aws_key"),
            (&TOKEN_PREFIX_RE, "[REDACTED:API_TOKEN]", "api_token"),
            (&JWT_RE, "[REDACTED:JWT]", "jwt"),
        ];
        for (re, repl, cat) in steps {
            let matches = re.find_iter(&text).count();
            if matches > 0 {
                count += matches;
                categories.push(cat);
                text = re.replace_all(&text, repl).into_owned();
            }
        }

        let bearer_matches = BEARER_RE.find_iter(&text).count();
        if bearer_matches > 0 {
            count += bearer_matches;
            categories.push("bearer");
            text = BEARER_RE
                .replace_all(&text, "${1}[REDACTED:BEARER]")
                .into_owned();
        }

        let url_matches = URL_CRED_RE.find_iter(&text).count();
        if url_matches > 0 {
            count += url_matches;
            categories.push("url_password");
            text = URL_CRED_RE
                .replace_all(&text, "${1}[REDACTED:PASSWORD]${3}")
                .into_owned();
        }

        let kv_matches = KV_SECRET_RE.find_iter(&text).count();
        if kv_matches > 0 {
            count += kv_matches;
            categories.push("kv_secret");
            text = KV_SECRET_RE
                .replace_all(&text, "${1}${2}[REDACTED:SECRET]")
                .into_owned();
        }

        RedactionResult {
            text,
            redactions_count: count,
            categories,
        }
    }
}
