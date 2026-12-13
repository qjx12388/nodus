pub mod backup;
pub mod db;
pub mod error;
pub mod importers;
pub mod store;

pub use backup::*;
pub use error::*;
pub use store::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::importers::{
        known_hosts::{export_known_hosts, import_known_hosts_str},
        putty::{import_ppk_key, import_putty_session_str},
        ssh_config::{export_ssh_config, import_ssh_config_str},
    };
    use chrono::Utc;
    use nodus_core::{
        EffectiveHostConfig, Host, Identity, KeyAlgorithm, SshKeyRecord, Vault, VaultEntity,
        VaultKind, VaultRole,
    };
    use nodus_crypto::{create_vault_key_grant, KdfParams, UserIdentityKeys, VaultKey};
    use std::collections::HashMap;
    use tempfile::tempdir;
    use uuid::Uuid;

    #[test]
    fn vault_init_zero_plaintext_at_rest_unlock_lock_and_recovery() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");

        let (mut store, recovery) =
            VaultStore::init_personal(&db_path, "master-pw", KdfParams::fast_for_tests()).unwrap();
        let vid = store.personal_vault_id().unwrap();
        let hlc = store.next_hlc().unwrap();

        let ident = Identity {
            id: Uuid::now_v7(),
            vault_id: vid,
            label: "prod-root".into(),
            username: "deploy".into(),
            password: Some("SUPER_SECRET_PASSWORD_9911".into()),
            key_id: None,
            tags: vec![],
            updated_hlc: hlc.clone(),
            deleted: false,
        };
        let mut host = Host::new_ssh(vid, "prod-db-01", "10.99.88.77", hlc);
        host.identity_id = Some(ident.id);
        store.put_entity(VaultEntity::Identity(ident)).unwrap();
        store.put_entity(VaultEntity::Host(host)).unwrap();

        // Outbox should have queued 2 encrypted mutations.
        assert_eq!(store.pending_outbox(Some(vid)).unwrap().len(), 2);

        store.record_host_command(vid, Uuid::now_v7(), "systemctl restart postgres").unwrap();
        store.lock();
        assert!(!store.is_unlocked());
        assert!(matches!(store.list_hosts(vid), Err(VaultError::Locked)));

        // Verify raw SQLite file bytes contain ZERO plaintext secrets or host addresses!
        let raw_db = std::fs::read(&db_path).unwrap();
        assert!(
            !raw_db.windows(b"SUPER_SECRET_PASSWORD_9911".len()).any(|w| w == b"SUPER_SECRET_PASSWORD_9911"),
            "plaintext password leaked to SQLite file!"
        );
        assert!(
            !raw_db.windows(b"10.99.88.77".len()).any(|w| w == b"10.99.88.77"),
            "plaintext host IP leaked to SQLite file!"
        );

        // Wrong password fails
        let mut reopened = VaultStore::open_locked(&db_path).unwrap();
        assert!(reopened.unlock("bad-pw").is_err());

        // Correct password unlocks
        let kek = reopened.unlock("master-pw").unwrap();
        assert_eq!(reopened.list_hosts(vid).unwrap().len(), 1);
        assert_eq!(reopened.list_identities(vid).unwrap()[0].password.as_deref(), Some("SUPER_SECRET_PASSWORD_9911"));

        // Biometric KEK unlock
        reopened.lock();
        reopened.unlock_with_kek(&kek).unwrap();
        assert_eq!(reopened.list_hosts(vid).unwrap()[0].label, "prod-db-01");

        // Recovery key resets password cleanly
        reopened.lock();
        reopened
            .recover_with_recovery_key(&recovery, "new-master-pw", KdfParams::fast_for_tests())
            .unwrap();
        reopened.lock();
        reopened.unlock("new-master-pw").unwrap();
        assert_eq!(reopened.list_hosts(vid).unwrap().len(), 1);
    }

    #[test]
    fn operator_role_can_connect_without_revealing_secrets() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("team.db");
        let (mut op_store, _) =
            VaultStore::init_personal(&db_path, "op-pw", KdfParams::fast_for_tests()).unwrap();
        let op_user_id = op_store.user_id().unwrap();
        let op_x25519 = op_store.identity_keys().unwrap().x25519_public.to_bytes();

        let admin_keys = UserIdentityKeys::generate().unwrap();
        let admin_id = Uuid::now_v7();
        let team_vault_id = Uuid::now_v7();
        let team_key = VaultKey::random().unwrap();

        let grant = create_vault_key_grant(
            team_vault_id,
            1,
            &team_key,
            op_user_id,
            &op_x25519,
            VaultRole::Operator,
            admin_id,
            &admin_keys,
        )
        .unwrap();

        let team_vault = Vault {
            id: team_vault_id,
            name: "Prod Team".into(),
            kind: VaultKind::Team,
            org_id: Some(Uuid::now_v7()),
            key_epoch: 1,
            role: VaultRole::Operator,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        op_store
            .upsert_team_vault_from_grant(team_vault, &grant, admin_keys.ed25519_verifying.as_bytes())
            .unwrap();

        // Simulate pulling remote encrypted host + identity + key from server
        let hlc = nodus_core::HlcTimestamp::new(5000, 0, "admin");
        let key_rec = SshKeyRecord {
            id: Uuid::now_v7(),
            vault_id: team_vault_id,
            label: "prod-deploy-key".into(),
            algorithm: KeyAlgorithm::Ed25519,
            public_key_openssh: "ssh-ed25519 AAAA".into(),
            private_key_openssh: Some("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET".into()),
            passphrase: Some("keypass".into()),
            certificate_openssh: None,
            fido2_application: None,
            fingerprint_sha256: "SHA256:abc".into(),
            tags: vec![],
            updated_hlc: hlc.clone(),
            deleted: false,
        };
        let ident = Identity {
            id: Uuid::now_v7(),
            vault_id: team_vault_id,
            label: "prod-op".into(),
            username: "ops".into(),
            password: Some("prod-pw-secret".into()),
            key_id: Some(key_rec.id),
            tags: vec![],
            updated_hlc: hlc.clone(),
            deleted: false,
        };
        let mut host = Host::new_ssh(team_vault_id, "api-prod", "10.1.2.3", hlc);
        host.identity_id = Some(ident.id);

        let env_k = nodus_crypto::seal_envelope(
            &team_key,
            team_vault_id,
            1,
            key_rec.id,
            "ssh_key",
            &serde_json::to_vec(&VaultEntity::SshKey(key_rec.clone())).unwrap(),
        )
        .unwrap();
        let env_i = nodus_crypto::seal_envelope(
            &team_key,
            team_vault_id,
            1,
            ident.id,
            "identity",
            &serde_json::to_vec(&VaultEntity::Identity(ident.clone())).unwrap(),
        )
        .unwrap();
        let env_h = nodus_crypto::seal_envelope(
            &team_key,
            team_vault_id,
            1,
            host.id,
            "host",
            &serde_json::to_vec(&VaultEntity::Host(host.clone())).unwrap(),
        )
        .unwrap();

        op_store
            .apply_remote_envelopes(team_vault_id, &[env_k, env_i, env_h], 3)
            .unwrap();

        // Operator CANNOT reveal secrets or write mutations
        assert!(op_store.reveal_ssh_key(team_vault_id, key_rec.id).is_err());
        assert!(op_store.reveal_identity(team_vault_id, ident.id).is_err());
        assert!(op_store.list_keys(team_vault_id).unwrap()[0].private_key_openssh.is_none());
        assert!(op_store.list_identities(team_vault_id).unwrap()[0].password.is_none());
        assert!(op_store.delete_entity(team_vault_id, host.id).is_err());

        // Operator CAN obtain OpaqueAuthHandle for connecting
        let auth = op_store.resolve_auth_handle(team_vault_id, host.id).unwrap();
        assert_eq!(auth.username, "ops");
        assert_eq!(auth.password(), Some("prod-pw-secret"));
    }

    #[test]
    fn ssh_config_known_hosts_putty_and_backup_roundtrips() {
        let vid = Uuid::now_v7();
        let hlc = nodus_core::HlcTimestamp::new(100, 0, "n1");

        let cfg = r#"
Host bastion
    HostName 198.51.100.10
    User ops
    Port 2222
    ForwardAgent yes

Host app-prod
    HostName 10.0.5.9
    User deploy
    ProxyJump bastion
    LocalForward 5432 127.0.0.1:5432
    DynamicForward 1080
"#;
        let imported = import_ssh_config_str(cfg, None, vid, &[], hlc.clone()).unwrap();
        assert_eq!(imported.hosts.len(), 2);
        assert_eq!(imported.tunnels.len(), 2);
        let app = &imported.hosts[1];
        assert_eq!(app.jump_chain.as_ref().unwrap().len(), 1);
        assert_eq!(app.jump_chain.as_ref().unwrap()[0].host_id, imported.hosts[0].id);

        let effs: Vec<EffectiveHostConfig> = imported
            .hosts
            .iter()
            .map(|h| EffectiveHostConfig::resolve(h, &HashMap::new()).unwrap())
            .collect();
        let exported = export_ssh_config(&effs, &imported.identities, &imported.tunnels);
        assert!(exported.contains("ProxyJump bastion"));
        assert!(exported.contains("LocalForward 127.0.0.1:5432 127.0.0.1:5432"));
        assert!(exported.contains("DynamicForward 127.0.0.1:1080"));

        // known_hosts import/export
        let kh_text = "[db.internal]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti\n";
        let (khs, warns) = import_known_hosts_str(kh_text, vid, hlc.clone()).unwrap();
        assert!(warns.is_empty());
        assert_eq!(khs.len(), 1);
        assert_eq!(khs[0].port, 2222);
        assert!(khs[0].fingerprint_sha256.starts_with("SHA256:"));
        let kh_out = export_known_hosts(&khs);
        assert!(kh_out.contains("[db.internal]:2222 ssh-ed25519"));

        // PuTTY PPK v3 & session import
        let (putty_host, putty_ident) = import_putty_session_str(
            "router-serial",
            "HostName=192.168.1.1\nPortNumber=23\nUserName=admin\nProtocolName=Telnet\n",
            vid,
            hlc.clone(),
        )
        .unwrap();
        assert_eq!(putty_host.telnet.port, 23);
        assert_eq!(putty_ident.unwrap().username, "admin");
        let rec = import_ppk_key(
            "\
PuTTY-User-Key-File-3: ssh-ed25519
Encryption: none
Comment: user@example.com
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XF
Sqti
Private-Lines: 1
AAAAILYGwiLRDBba4WxwpNRRc0cuxhfgXGVpINJuVsCPtZHt
Private-MAC: 94140d0344fad6aa1bf7b71e9c93db11ccac8a232f8a51e11c024869d608c82d
",
            None,
            "test-ppk",
            vid,
            hlc,
        )
        .unwrap();
        assert!(rec.fingerprint_sha256.starts_with("SHA256:"));
        assert!(rec.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(rec
            .private_key_openssh
            .as_deref()
            .unwrap()
            .contains("BEGIN OPENSSH PRIVATE KEY"));

        // Encrypted backup round-trip
        let dir = tempdir().unwrap();
        let (mut src, _) = VaultStore::init_personal(
            &dir.path().join("src.db"),
            "pw1",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        let src_vid = src.personal_vault_id().unwrap();
        for mut h in imported.hosts {
            h.vault_id = src_vid;
            src.put_entity(VaultEntity::Host(h)).unwrap();
        }
        let archive = export_vault_backup(&src, src_vid, "backup-pw", KdfParams::fast_for_tests()).unwrap();

        let (mut dst, _) = VaultStore::init_personal(
            &dir.path().join("dst.db"),
            "pw2",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        let dst_vid = dst.personal_vault_id().unwrap();
        let count = import_vault_backup(&mut dst, dst_vid, "backup-pw", &archive).unwrap();
        assert_eq!(count, 2);
        assert_eq!(dst.list_hosts(dst_vid).unwrap().len(), 2);
    }
}
