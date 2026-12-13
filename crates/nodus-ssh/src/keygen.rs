use nodus_core::{compute_sha256_fingerprint, HlcTimestamp, KeyAlgorithm, SshKeyRecord};
use ssh_key::{
    encoding::Encode,
    getrandom::SysRng,
    rand_core::UnwrapErr,
    Algorithm, EcdsaCurve, LineEnding, PrivateKey,
};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::chain::SshConnection;
use crate::error::{Result, SshError};

pub fn generate_keypair(
    vault_id: Uuid,
    label: impl Into<String>,
    alg: KeyAlgorithm,
    passphrase: Option<&str>,
    hlc: HlcTimestamp,
) -> Result<SshKeyRecord> {
    let ssh_alg = match alg {
        KeyAlgorithm::Ed25519 | KeyAlgorithm::Fido2SkEd25519 => Algorithm::Ed25519,
        KeyAlgorithm::EcdsaP256 | KeyAlgorithm::Fido2SkEcdsa => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        KeyAlgorithm::EcdsaP384 => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        KeyAlgorithm::Rsa => Algorithm::Rsa { hash: None },
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa87 => Algorithm::Ed25519,
    };

    let mut rng = UnwrapErr(SysRng);
    let mut priv_key = PrivateKey::random(&mut rng, ssh_alg)?;
    if let Some(pp) = passphrase
        && !pp.is_empty()
    {
        priv_key = priv_key.encrypt(&mut rng, pp)?;
    }

    let pub_openssh = priv_key.public_key().to_openssh()?;
    let pem = priv_key.to_openssh(LineEnding::LF)?;

    let mut wire = Vec::new();
    let _ = priv_key.public_key().key_data().encode(&mut wire);
    let fp = compute_sha256_fingerprint(&wire);

    Ok(SshKeyRecord {
        id: Uuid::now_v7(),
        vault_id,
        label: label.into(),
        algorithm: alg,
        public_key_openssh: pub_openssh,
        private_key_openssh: Some(pem.to_string()),
        passphrase: passphrase.map(ToString::to_string),
        certificate_openssh: None,
        fido2_application: None,
        fingerprint_sha256: fp,
        tags: vec![],
        updated_hlc: hlc,
        deleted: false,
    })
}

/// One-click `ssh-copy-id`: safely creates `~/.ssh` (`0700`) and appends `public_key_openssh`
/// to `~/.ssh/authorized_keys` (`0600`) only if not already present.
pub async fn deploy_public_key(conn: &SshConnection, public_key_openssh: &str) -> Result<()> {
    let clean = public_key_openssh.trim().replace('\'', "'\\''");
    if clean.is_empty() || clean.contains('\n') || clean.contains('\r') {
        return Err(SshError::TunnelError("invalid OpenSSH public key line".into()));
    }
    let cmd = format!(
        "umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -qxF '{clean}' ~/.ssh/authorized_keys || printf '%s\\n' '{clean}' >> ~/.ssh/authorized_keys)"
    );
    let out = conn.exec_command(&cmd, &BTreeMap::new()).await?;
    if out.exit_code.unwrap_or(1) != 0 {
        return Err(SshError::TunnelError(format!(
            "deploy_public_key failed (exit {:?}): {}",
            out.exit_code,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}
