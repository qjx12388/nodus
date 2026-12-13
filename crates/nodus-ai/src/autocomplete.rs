use std::collections::HashSet;

use nodus_core::Snippet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuggestionSource {
    HostHistory,
    Snippet,
    BuiltinCatalog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutocompleteSuggestion {
    pub command: String,
    pub description: Option<String>,
    pub source: SuggestionSource,
}

const BUILTIN_COMMANDS: &[(&str, &str)] = &[
    ("systemctl status ", "Check systemd unit status"),
    ("systemctl restart ", "Restart systemd service"),
    ("journalctl -xeu ", "Inspect recent logs for unit"),
    ("journalctl -f -u ", "Follow live logs for unit"),
    ("docker ps -a", "List all containers"),
    ("docker logs --tail 200 -f ", "Stream container logs"),
    ("docker compose up -d", "Start compose stack detached"),
    ("docker system df", "Inspect Docker disk usage"),
    ("kubectl get pods -A", "List pods in all namespaces"),
    ("kubectl logs -f ", "Follow Kubernetes pod logs"),
    ("kubectl describe pod ", "Describe Kubernetes pod"),
    ("ss -tulpn", "List listening TCP/UDP sockets & PIDs"),
    ("lsof -i -P -n", "List open network sockets"),
    ("df -hT", "Show mounted filesystem usage"),
    ("du -sh * | sort -h", "Inspect directory sizes sorted"),
    ("free -h", "Display memory & swap usage"),
    ("top -o %CPU", "Monitor live CPU processes"),
    ("git status -sb", "Show concise git branch & status"),
    ("git log --oneline -n 20", "Recent git commits"),
    ("git diff --stat", "Summary of unstaged git diff"),
    ("tar -czf archive.tar.gz ", "Create gzipped tar archive"),
    ("rsync -avz --progress ", "Sync files over SSH"),
    ("curl -fsSLI ", "Inspect HTTP response headers"),
    ("dig +short ", "Query DNS records"),
    ("ip -br addr", "Concise network interfaces & IPs"),
    ("uname -a", "Kernel and architecture info"),
    ("uptime", "Load average and uptime"),
    ("tail -n 200 -f ", "Tail log file"),
    ("grep -rn ", "Recursive regex search"),
];

pub struct AutocompleteEngine;

impl AutocompleteEngine {
    /// Offline completion ranking: Host history (newest first) > Saved snippets > Curated CLI catalog.
    pub fn suggest(
        prefix: &str,
        host_history: &[String],
        snippets: &[Snippet],
        limit: usize,
    ) -> Vec<AutocompleteSuggestion> {
        let q = prefix.trim_start();
        if q.is_empty() || limit == 0 {
            return Vec::new();
        }
        let q_lower = q.to_ascii_lowercase();
        let mut seen = HashSet::new();
        let mut prefix_hits = Vec::new();
        let mut fuzzy_hits = Vec::new();

        for cmd in host_history {
            let trimmed = cmd.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let sug = AutocompleteSuggestion {
                command: trimmed.to_string(),
                description: Some("Host history".into()),
                source: SuggestionSource::HostHistory,
            };
            if lower.starts_with(&q_lower) {
                prefix_hits.push(sug);
            } else if lower.contains(&q_lower) {
                fuzzy_hits.push(sug);
            }
        }

        for snip in snippets {
            let cmd = snip.script.trim();
            if cmd.is_empty() || !seen.insert(cmd.to_string()) {
                continue;
            }
            let lower = cmd.to_ascii_lowercase();
            let name_lower = snip.name.to_ascii_lowercase();
            let sug = AutocompleteSuggestion {
                command: cmd.to_string(),
                description: Some(format!("Snippet: {}", snip.name)),
                source: SuggestionSource::Snippet,
            };
            if lower.starts_with(&q_lower) || name_lower.starts_with(&q_lower) {
                prefix_hits.push(sug);
            } else if lower.contains(&q_lower) || name_lower.contains(&q_lower) {
                fuzzy_hits.push(sug);
            }
        }

        for (cmd, desc) in BUILTIN_COMMANDS {
            if !seen.insert((*cmd).to_string()) {
                continue;
            }
            let lower = cmd.to_ascii_lowercase();
            let sug = AutocompleteSuggestion {
                command: (*cmd).to_string(),
                description: Some((*desc).to_string()),
                source: SuggestionSource::BuiltinCatalog,
            };
            if lower.starts_with(&q_lower) {
                prefix_hits.push(sug);
            } else if lower.contains(&q_lower) {
                fuzzy_hits.push(sug);
            }
        }

        prefix_hits.extend(fuzzy_hits);
        prefix_hits.truncate(limit);
        prefix_hits
    }

    /// Return the remaining inline ghost-text suffix for the top prefix completion, if any.
    pub fn ghost_suffix(
        line_before_cursor: &str,
        host_history: &[String],
        snippets: &[Snippet],
    ) -> Option<String> {
        let sugs = Self::suggest(line_before_cursor, host_history, snippets, 3);
        for s in sugs {
            if let Some(rest) = s.command.strip_prefix(line_before_cursor)
                && !rest.is_empty()
            {
                return Some(rest.to_string());
            }
        }
        None
    }
}
