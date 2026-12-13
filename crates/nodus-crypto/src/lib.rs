pub mod audit;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod live_share;
pub mod rotation;

pub use audit::*;
pub use envelope::*;
pub use error::*;
pub use identity::*;
pub use kdf::*;
pub use live_share::*;
pub use rotation::*;

#[cfg(test)]
mod tests {
    use super::*;
    use nodus_core::VaultRole;
    use uuid::Uuid;

    #[test]
    fn kdf_recovery_key_and_identity_bundle_roundtrip() {
        let user_id = Uuid::now_v7();
        let salt = random_bytes::<32>().unwrap();
        let kek = derive_master_kek("correct horse battery staple", &salt, &KdfParams::fast_for_tests()).unwrap();

        let keys = UserIdentityKeys::generate().unwrap();
        let bundle = keys.encrypt_bundle(user_id, &kek).unwrap();
        let decrypted = UserIdentityKeys::decrypt_bundle(&bundle, &kek).unwrap();
        assert_eq!(decrypted.x25519_public.as_bytes(), keys.x25519_public.as_bytes());
        assert_eq!(decrypted.ed25519_verifying.as_bytes(), keys.ed25519_verifying.as_bytes());

        let wrong_kek = derive_master_kek("wrong password", &salt, &KdfParams::fast_for_tests()).unwrap();
        assert!(matches!(
            UserIdentityKeys::decrypt_bundle(&bundle, &wrong_kek),
            Err(CryptoError::DecryptFailed)
        ));

        let rk = RecoveryKey::generate().unwrap();
        let formatted = rk.to_formatted_string();
        assert!(formatted.starts_with("NODUS-"));
        let parsed = RecoveryKey::from_formatted_string(&formatted).unwrap();
        assert_eq!(parsed.as_kek().as_bytes(), rk.as_kek().as_bytes());
    }

    #[test]
    fn envelope_seal_open_and_aad_tamper_rejection() {
        let vault_id = Uuid::now_v7();
        let entity_id = Uuid::now_v7();
        let key = VaultKey::random().unwrap();
        let env = seal_envelope(&key, vault_id, 1, entity_id, "host", b"secret payload").unwrap();

        let pt = open_envelope(&key, &env).unwrap();
        assert_eq!(pt, b"secret payload");

        // Swapping vault_id, entity_id, key_epoch, or entity_type MUST fail authentication.
        let mut swapped_vault = env.clone();
        swapped_vault.vault_id = Uuid::now_v7();
        assert!(matches!(open_envelope(&key, &swapped_vault), Err(CryptoError::DecryptFailed)));

        let mut swapped_epoch = env.clone();
        swapped_epoch.key_epoch = 2;
        assert!(matches!(open_envelope(&key, &swapped_epoch), Err(CryptoError::DecryptFailed)));

        let mut swapped_type = env.clone();
        swapped_type.entity_type = "identity".into();
        assert!(matches!(open_envelope(&key, &swapped_type), Err(CryptoError::DecryptFailed)));
    }

    #[test]
    fn team_grant_signature_verification_and_epoch_rotation() {
        let vault_id = Uuid::now_v7();
        let admin_id = Uuid::now_v7();
        let alice_id = Uuid::now_v7();
        let bob_id = Uuid::now_v7();

        let admin_keys = UserIdentityKeys::generate().unwrap();
        let alice_keys = UserIdentityKeys::generate().unwrap();
        let bob_keys = UserIdentityKeys::generate().unwrap();
        let attacker_keys = UserIdentityKeys::generate().unwrap();

        let epoch1_key = VaultKey::random().unwrap();
        let grant_alice = create_vault_key_grant(
            vault_id,
            1,
            &epoch1_key,
            alice_id,
            alice_keys.x25519_public.as_bytes(),
            VaultRole::Operator,
            admin_id,
            &admin_keys,
        )
        .unwrap();

        let unwrapped = verify_and_unwrap_grant(
            &grant_alice,
            admin_keys.ed25519_verifying.as_bytes(),
            alice_id,
            &alice_keys,
        )
        .unwrap();
        assert_eq!(unwrapped.as_bytes(), epoch1_key.as_bytes());

        // Forged grantor signature or role escalation MUST be rejected.
        let mut escalated = grant_alice.clone();
        escalated.role = VaultRole::Owner;
        assert!(matches!(
            verify_and_unwrap_grant(&escalated, admin_keys.ed25519_verifying.as_bytes(), alice_id, &alice_keys),
            Err(CryptoError::InvalidSignature)
        ));

        let forged_grant = create_vault_key_grant(
            vault_id,
            1,
            &epoch1_key,
            alice_id,
            alice_keys.x25519_public.as_bytes(),
            VaultRole::Admin,
            admin_id,
            &attacker_keys,
        )
        .unwrap();
        assert!(matches!(
            verify_and_unwrap_grant(&forged_grant, admin_keys.ed25519_verifying.as_bytes(), alice_id, &alice_keys),
            Err(CryptoError::InvalidSignature)
        ));

        // Revoke Bob -> rotate to epoch 2 for Alice only.
        let (epoch2, epoch2_key, grants) = rotate_vault_key(
            vault_id,
            1,
            &[VaultMemberTarget {
                user_id: alice_id,
                x25519_pub: alice_keys.x25519_public.to_bytes(),
                role: VaultRole::Operator,
            }],
            admin_id,
            &admin_keys,
        )
        .unwrap();
        assert_eq!(epoch2, 2);
        assert_eq!(grants.len(), 1);
        assert!(verify_and_unwrap_grant(
            &grants[0],
            admin_keys.ed25519_verifying.as_bytes(),
            bob_id,
            &bob_keys,
        )
        .is_err());

        // New secret sealed under epoch 2 cannot be opened with Bob's old epoch 1 key.
        let env2 = seal_envelope(&epoch2_key, vault_id, epoch2, Uuid::now_v7(), "identity", b"new-secret").unwrap();
        assert!(matches!(open_envelope(&epoch1_key, &env2), Err(CryptoError::DecryptFailed)));
        assert_eq!(open_envelope(&epoch2_key, &env2).unwrap(), b"new-secret");
    }

    #[test]
    fn live_share_e2ee_anti_replay_and_audit_chain() {
        let (h_sec, h_pub) = LiveShareCipher::generate_ephemeral().unwrap();
        let (g_sec, g_pub) = LiveShareCipher::generate_ephemeral().unwrap();
        let sid = b"share-session-42";

        let mut host = LiveShareCipher::from_handshake(h_sec, &g_pub, sid, true).unwrap();
        let mut guest = LiveShareCipher::from_handshake(g_sec, &h_pub, sid, false).unwrap();

        let frame = host.seal_frame(b"ls -la\r\n").unwrap();
        assert_eq!(guest.open_frame(&frame).unwrap(), b"ls -la\r\n");
        // Replay must fail!
        assert!(matches!(guest.open_frame(&frame), Err(CryptoError::DecryptFailed)));
        // Reflection back to host must fail!
        assert!(matches!(host.open_frame(&frame), Err(CryptoError::DecryptFailed)));

        // Audit chain verification + tamper detection
        let h1 = compute_audit_entry_hash(&GENESIS_AUDIT_HASH, b"evt1");
        let h2 = compute_audit_entry_hash(&h1, b"evt2");
        verify_audit_chain([
            (&GENESIS_AUDIT_HASH, b"evt1".as_slice(), &h1),
            (&h1, b"evt2".as_slice(), &h2),
        ])
        .unwrap();

        assert!(matches!(
            verify_audit_chain([
                (&GENESIS_AUDIT_HASH, b"evt1-tampered".as_slice(), &h1),
                (&h1, b"evt2".as_slice(), &h2),
            ]),
            Err(CryptoError::AuditChainBroken { index: 0 })
        ));
    }
}
