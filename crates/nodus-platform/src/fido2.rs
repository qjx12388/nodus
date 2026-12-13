use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct AgentSocketInfo {
    pub label: String,
    pub path: PathBuf,
    pub is_reachable: bool,
    pub hardware_fido2_supported: bool,
}

/// Discovers local SSH / FIDO2 (`sk-*`) agents (ssh-agent, Secretive, 1Password, YubiKey Agent).
pub struct Fido2Bridge;

impl Fido2Bridge {
    /// Discover active SSH agent sockets and OpenSSH FIDO2 (`sk-*`) capability on this machine.
    pub fn discover_agents() -> Vec<AgentSocketInfo> {
        let mut results = Vec::new();
        let fido2_supported = Self::openssh_supports_sk();

        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK")
            && !sock.trim().is_empty()
        {
            let path = PathBuf::from(&sock);
            results.push(AgentSocketInfo {
                label: "Default SSH_AUTH_SOCK".into(),
                is_reachable: path.exists(),
                path,
                hardware_fido2_supported: fido2_supported,
            });
        }

        if let Some(home) = dirs::home_dir() {
            let known_agents = [
                (
                    "1Password SSH Agent",
                    home.join("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
                ),
                (
                    "1Password SSH Agent (Linux)",
                    home.join(".1password/agent.sock"),
                ),
                (
                    "Secretive Secure Enclave",
                    home.join("Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"),
                ),
                (
                    "YubiKey Agent",
                    home.join(".ssh/yubikey-agent.sock"),
                ),
            ];
            for (label, path) in known_agents {
                if path.exists() && !results.iter().any(|r| r.path == path) {
                    results.push(AgentSocketInfo {
                        label: label.into(),
                        path,
                        is_reachable: true,
                        hardware_fido2_supported: fido2_supported,
                    });
                }
            }
        }

        results
    }

    /// Check whether local OpenSSH / security-key provider supports `sk-ssh-ed25519@openssh.com`.
    pub fn openssh_supports_sk() -> bool {
        Command::new("ssh")
            .arg("-Q")
            .arg("key")
            .output()
            .ok()
            .is_some_and(|out| {
                let stdout = String::from_utf8_lossy(&out.stdout);
                stdout.contains("sk-ssh-ed25519@openssh.com")
                    || stdout.contains("sk-ecdsa-sha2-nistp256@openssh.com")
            })
    }
}
