use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::State as AxumState,
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
use chrono::Utc;
use nodus_core::{Host, Identity, Vault, VaultEntity, VaultKind, VaultRole};
use nodus_crypto::{
    create_vault_key_grant, rotate_vault_key, KdfParams, VaultKey, VaultMemberTarget,
};
use nodus_server::build_router;
use nodus_server::state::{AppState, ServerConfig};
use nodus_sync::{
    GuestShareEvent, HostShareEvent, LiveShareGuest, LiveShareHost, LoginPayload, RegisterPayload,
    ShareParticipantRole, SyncClient, SyncEngine, SyncError,
};
use nodus_vault::VaultStore;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Secret as TotpSecret};
use uuid::Uuid;

struct TestServer {
    base_url: String,
    db_path: PathBuf,
    _dir: tempfile::TempDir,
}

async fn spawn_test_server(ai_upstream: Option<String>, ai_limit: i64) -> TestServer {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("server.db");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let cfg = ServerConfig {
        database_url: db_path.to_string_lossy().into_owned(),
        bind_addr: addr.to_string(),
        jwt_secret: b"test-suite-jwt-secret-0123456789abcdef".to_vec(),
        access_ttl_secs: 3600,
        refresh_ttl_secs: 86400,
        ai_upstream_url: ai_upstream,
        ai_upstream_key: Some("sk-test-upstream".into()),
        ai_default_monthly_limit: ai_limit,
        public_base_url: base_url.clone(),
        argon2_memory_kib: 1024,
    };
    let state = AppState::new(cfg).await.unwrap();
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    TestServer {
        base_url,
        db_path,
        _dir: dir,
    }
}

async fn register_store_user(
    client: &SyncClient,
    store: &VaultStore,
    email: &str,
    password: &str,
) -> Uuid {
    let keys = store.identity_keys().unwrap();
    let uid = store.user_id().unwrap();
    client
        .register(RegisterPayload {
            user_id: Some(uid),
            email: email.into(),
            password: password.into(),
            display_name: Some(email.split('@').next().unwrap().into()),
            x25519_pub: keys.x25519_public.to_bytes(),
            ed25519_pub: keys.ed25519_verifying.to_bytes(),
            encrypted_identity_bundle: None,
        })
        .await
        .unwrap();
    uid
}

#[tokio::test]
async fn auth_lockout_totp_and_refresh_reuse_revocation() {
    let srv = spawn_test_server(None, 1000).await;
    let c1 = SyncClient::new(&srv.base_url).unwrap();
    let mut dummy_key = [7u8; 32];
    dummy_key[0] = 9;

    c1.register(RegisterPayload {
        user_id: None,
        email: "alice@example.com".into(),
        password: "StrongPassword!1".into(),
        display_name: Some("Alice".into()),
        x25519_pub: dummy_key,
        ed25519_pub: dummy_key,
        encrypted_identity_bundle: None,
    })
    .await
    .unwrap();

    // 5 failed password attempts trigger lockout -> 6th gets 429 ACCOUNT_LOCKED even with valid password.
    for _ in 0..5 {
        let err = c1
            .login(LoginPayload {
                email: "alice@example.com".into(),
                password: "WrongPassword!".into(),
                totp_code: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SyncError::Server { status: 401, .. }));
    }
    let locked_err = c1
        .login(LoginPayload {
            email: "alice@example.com".into(),
            password: "StrongPassword!1".into(),
            totp_code: None,
        })
        .await
        .unwrap_err();
    match locked_err {
        SyncError::Server { status, code, .. } => {
            assert_eq!(status, 429);
            assert_eq!(code, "ACCOUNT_LOCKED");
        }
        other => panic!("expected ACCOUNT_LOCKED, got {other:?}"),
    }

    // User 2: TOTP 2FA enroll + verify + login + single-use refresh reuse detection.
    let c2 = SyncClient::new(&srv.base_url).unwrap();
    let s2 = c2
        .register(RegisterPayload {
            user_id: None,
            email: "bob@example.com".into(),
            password: "BobPassword!99".into(),
            display_name: Some("Bob".into()),
            x25519_pub: dummy_key,
            ed25519_pub: dummy_key,
            encrypted_identity_bundle: None,
        })
        .await
        .unwrap();
    let rt1 = s2.refresh_token.clone();

    let enroll = c2.enroll_totp().await.unwrap();
    assert!(enroll.otpauth_uri.starts_with("otpauth://totp/"));
    let sec = TotpSecret::try_from_base32(&enroll.secret_base32).unwrap();
    let totp = TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(sec)
        .with_account_name("bob@example.com")
        .with_issuer(Some("Nodus"))
        .build()
        .unwrap();
    let code = totp.generate_current().to_string();
    assert!(c2.verify_totp_enroll(&code).await.unwrap());

    // Login without TOTP fails with TOTP_REQUIRED
    let err = c2
        .login(LoginPayload {
            email: "bob@example.com".into(),
            password: "BobPassword!99".into(),
            totp_code: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        SyncError::Server { status: 401, ref code, .. } if code == "TOTP_REQUIRED"
    ));

    // Login with current TOTP succeeds
    let valid_code = totp.generate_current().to_string();
    let logged_in = c2
        .login(LoginPayload {
            email: "bob@example.com".into(),
            password: "BobPassword!99".into(),
            totp_code: Some(valid_code),
        })
        .await
        .unwrap();
    assert!(logged_in.totp_enabled);

    // Refresh once using rt1 -> gets rt2
    c2.set_session(Some(s2));
    let refreshed = c2.refresh_tokens().await.unwrap();
    let rt2 = refreshed.refresh_token.clone();
    assert_ne!(rt1, rt2);

    // Replaying consumed rt1 triggers reuse detection and revokes rt2 as well!
    let mut replay_sess = refreshed.clone();
    replay_sess.refresh_token = rt1;
    c2.set_session(Some(replay_sess));
    assert!(c2.refresh_tokens().await.is_err());

    let mut post_revocation_sess = refreshed;
    post_revocation_sess.refresh_token = rt2;
    c2.set_session(Some(post_revocation_sess));
    assert!(
        c2.refresh_tokens().await.is_err(),
        "reuse detection must revoke all active refresh tokens for user"
    );
}

#[tokio::test]
async fn personal_vault_two_device_e2ee_sync_and_conflict_copy() {
    let srv = spawn_test_server(None, 1000).await;
    let client_a = SyncClient::new(&srv.base_url).unwrap();
    let client_b = SyncClient::new(&srv.base_url).unwrap();

    let dir = tempdir().unwrap();
    let db_a = dir.path().join("device_a.db");
    let db_b = dir.path().join("device_b.db");

    let (mut store_a, _) =
        VaultStore::init_personal(&db_a, "vault-pw", KdfParams::fast_for_tests()).unwrap();
    store_a.set_device_node_id("device-a".into()).unwrap();
    register_store_user(&client_a, &store_a, "syncuser@example.com", "AccountPass!123").await;
    let vid = store_a.personal_vault_id().unwrap();

    // Drop store_a briefly so SQLite checkpoints WAL to db_a, then clone db_a -> db_b for device B.
    drop(store_a);
    std::fs::copy(&db_a, &db_b).unwrap();
    let mut store_a = VaultStore::open_locked(&db_a).unwrap();
    store_a.unlock("vault-pw").unwrap();
    let mut store_b = VaultStore::open_locked(&db_b).unwrap();
    store_b.unlock("vault-pw").unwrap();
    store_b.set_device_node_id("device-b".into()).unwrap();
    client_b
        .login(LoginPayload {
            email: "syncuser@example.com".into(),
            password: "AccountPass!123".into(),
            totp_code: None,
        })
        .await
        .unwrap();

    // Device A writes secret Identity + Host and syncs.
    let hlc_id = store_a.next_hlc().unwrap();
    let ident = Identity {
        id: Uuid::now_v7(),
        vault_id: vid,
        label: "prod-admin".into(),
        username: "root".into(),
        password: Some("SUPER_SECRET_SYNC_PW_9876".into()),
        key_id: None,
        tags: vec![],
        updated_hlc: hlc_id,
        deleted: false,
    };
    let hlc_h = store_a.next_hlc().unwrap();
    let mut host = Host::new_ssh(vid, "edge-gateway-01", "198.51.100.42", hlc_h);
    host.identity_id = Some(ident.id);
    let host_id = host.id;
    store_a.put_entity(VaultEntity::Identity(ident)).unwrap();
    store_a.put_entity(VaultEntity::Host(host)).unwrap();

    let r_a1 = SyncEngine::sync_now(&client_a, &mut store_a).await.unwrap();
    assert_eq!(r_a1.pushed, 2);

    // Server SQLite DB MUST contain ZERO plaintext secrets, host labels, or IPs!
    let raw_srv = std::fs::read(&srv.db_path).unwrap();
    for secret in [b"SUPER_SECRET_SYNC_PW_9876".as_slice(), b"198.51.100.42", b"edge-gateway-01"] {
        assert!(
            !raw_srv.windows(secret.len()).any(|w| w == secret),
            "plaintext leaked to server database!"
        );
    }

    // Device B pulls encrypted envelopes and decrypts locally.
    let r_b1 = SyncEngine::sync_now(&client_b, &mut store_b).await.unwrap();
    assert_eq!(r_b1.pulled, 2);
    assert_eq!(store_b.get_host(vid, host_id).unwrap().label, "edge-gateway-01");

    // Offline concurrent conflict on BOTH devices for host_id:
    let mut ha = store_a.get_host(vid, host_id).unwrap();
    ha.label = "edge-gateway-alpha".into();
    ha.updated_hlc = store_a.next_hlc().unwrap();
    store_a.put_entity(VaultEntity::Host(ha)).unwrap();

    let mut hb = store_b.get_host(vid, host_id).unwrap();
    hb.label = "edge-gateway-beta".into();
    hb.updated_hlc = store_b.next_hlc().unwrap();
    store_b.put_entity(VaultEntity::Host(hb)).unwrap();

    // Device A pushes first; then Device B syncs -> conflict copy created automatically!
    SyncEngine::sync_now(&client_a, &mut store_a).await.unwrap();
    let r_b2 = SyncEngine::sync_now(&client_b, &mut store_b).await.unwrap();
    assert_eq!(r_b2.conflicts.len(), 1, "expected 1 concurrent conflict copy");

    // Device A syncs again -> both devices converge to holding both versions cleanly.
    SyncEngine::sync_now(&client_a, &mut store_a).await.unwrap();
    let hosts_a = store_a.list_hosts(vid).unwrap();
    let hosts_b = store_b.list_hosts(vid).unwrap();
    assert_eq!(hosts_a.len(), 2);
    assert_eq!(hosts_b.len(), 2);
    assert!(hosts_b.iter().any(|h| h.label.contains("(conflict copy)")));
}

#[tokio::test]
async fn team_rbac_and_key_epoch_rotation_on_revocation() {
    let srv = spawn_test_server(None, 1000).await;
    let dir = tempdir().unwrap();

    let (mut owner_store, _) = VaultStore::init_personal(
        &dir.path().join("owner.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let (mut editor_store, _) = VaultStore::init_personal(
        &dir.path().join("editor.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let (mut operator_store, _) = VaultStore::init_personal(
        &dir.path().join("operator.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let (mut viewer_store, _) = VaultStore::init_personal(
        &dir.path().join("viewer.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();

    let c_owner = SyncClient::new(&srv.base_url).unwrap();
    let c_editor = SyncClient::new(&srv.base_url).unwrap();
    let c_operator = SyncClient::new(&srv.base_url).unwrap();
    let c_viewer = SyncClient::new(&srv.base_url).unwrap();

    let owner_uid = register_store_user(&c_owner, &owner_store, "owner@acme.dev", "Pass1234!").await;
    let editor_uid = register_store_user(&c_editor, &editor_store, "editor@acme.dev", "Pass1234!").await;
    let operator_uid = register_store_user(&c_operator, &operator_store, "op@acme.dev", "Pass1234!").await;
    let viewer_uid = register_store_user(&c_viewer, &viewer_store, "viewer@acme.dev", "Pass1234!").await;

    let team = c_owner.create_team("Platform Ops").await.unwrap();
    let team_vault_id = Uuid::now_v7();
    let vkey_e1 = VaultKey::random().unwrap();
    let owner_keys = owner_store.identity_keys().unwrap().clone();

    let owner_grant = create_vault_key_grant(
        team_vault_id,
        1,
        &vkey_e1,
        owner_uid,
        &owner_keys.x25519_public.to_bytes(),
        VaultRole::Owner,
        owner_uid,
        &owner_keys,
    )
    .unwrap();
    c_owner
        .create_team_vault(team.team_id, team_vault_id, "Prod Fleet", &owner_grant)
        .await
        .unwrap();

    let team_vault = Vault {
        id: team_vault_id,
        name: "Prod Fleet".into(),
        kind: VaultKind::Team,
        org_id: Some(team.team_id),
        key_epoch: 1,
        role: VaultRole::Owner,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    owner_store
        .upsert_team_vault_from_grant(
            team_vault.clone(),
            &owner_grant,
            &owner_keys.ed25519_verifying.to_bytes(),
        )
        .unwrap();

    // Invite Editor, Operator, Viewer with epoch-1 grants
    for (uid, email, role, pub_k) in [
        (
            editor_uid,
            "editor@acme.dev",
            VaultRole::Editor,
            editor_store.identity_keys().unwrap().x25519_public.to_bytes(),
        ),
        (
            operator_uid,
            "op@acme.dev",
            VaultRole::Operator,
            operator_store.identity_keys().unwrap().x25519_public.to_bytes(),
        ),
        (
            viewer_uid,
            "viewer@acme.dev",
            VaultRole::Viewer,
            viewer_store.identity_keys().unwrap().x25519_public.to_bytes(),
        ),
    ] {
        let g = create_vault_key_grant(
            team_vault_id,
            1,
            &vkey_e1,
            uid,
            &pub_k,
            role,
            owner_uid,
            &owner_keys,
        )
        .unwrap();
        c_owner
            .add_team_member(team.team_id, email, role, vec![g])
            .await
            .unwrap();
    }

    // Owner pushes initial team host
    let hlc1 = owner_store.next_hlc().unwrap();
    let h1 = Host::new_ssh(team_vault_id, "prod-k8s-01", "10.10.1.10", hlc1);
    owner_store.put_entity(VaultEntity::Host(h1)).unwrap();
    SyncEngine::sync_now(&c_owner, &mut owner_store).await.unwrap();

    // Operator & Viewer pull cleanly via SyncEngine
    SyncEngine::sync_now(&c_operator, &mut operator_store).await.unwrap();
    SyncEngine::sync_now(&c_viewer, &mut viewer_store).await.unwrap();
    assert_eq!(operator_store.list_hosts(team_vault_id).unwrap().len(), 1);
    assert_eq!(viewer_store.list_hosts(team_vault_id).unwrap().len(), 1);

    // Prepare a real encrypted envelope as Owner to test server RBAC rejection against Operator/Viewer
    let hlc_test = owner_store.next_hlc().unwrap();
    let bogus_item = nodus_sync::PushItemPayload {
        entity_id: Uuid::now_v7(),
        entity_type: "host".into(),
        key_epoch: 1,
        hlc_wall: hlc_test.wall_ms as i64,
        hlc_logical: hlc_test.logical as i64,
        hlc_node: hlc_test.node_id,
        deleted: false,
        envelope: nodus_crypto::seal_envelope(
            &vkey_e1,
            team_vault_id,
            1,
            Uuid::now_v7(),
            "host",
            b"{}",
        )
        .unwrap(),
    };
    let op_err = c_operator
        .push_sync(team_vault_id, std::slice::from_ref(&bogus_item))
        .await
        .unwrap_err();
    assert!(matches!(op_err, SyncError::Server { status: 403, .. }));
    let vw_err = c_viewer
        .push_sync(team_vault_id, &[bogus_item])
        .await
        .unwrap_err();
    assert!(matches!(vw_err, SyncError::Server { status: 403, .. }));

    // Editor pushes a legitimate host -> succeeds!
    SyncEngine::sync_now(&c_editor, &mut editor_store).await.unwrap();
    let hlc_ed = editor_store.next_hlc().unwrap();
    let ed_host = Host::new_ssh(team_vault_id, "editor-added-02", "10.10.1.20", hlc_ed);
    editor_store.put_entity(VaultEntity::Host(ed_host)).unwrap();
    let ed_sync = SyncEngine::sync_now(&c_editor, &mut editor_store).await.unwrap();
    assert_eq!(ed_sync.pushed, 1);

    // Owner revokes Editor + rotates vault key to epoch 2 (only Owner, Operator, Viewer remain).
    c_owner
        .remove_team_member(team.team_id, editor_uid)
        .await
        .unwrap();

    let remaining = vec![
        VaultMemberTarget {
            user_id: owner_uid,
            x25519_pub: owner_keys.x25519_public.to_bytes(),
            role: VaultRole::Owner,
        },
        VaultMemberTarget {
            user_id: operator_uid,
            x25519_pub: operator_store.identity_keys().unwrap().x25519_public.to_bytes(),
            role: VaultRole::Operator,
        },
        VaultMemberTarget {
            user_id: viewer_uid,
            x25519_pub: viewer_store.identity_keys().unwrap().x25519_public.to_bytes(),
            role: VaultRole::Viewer,
        },
    ];
    let (new_epoch, _new_key, grants) =
        rotate_vault_key(team_vault_id, 1, &remaining, owner_uid, &owner_keys).unwrap();
    assert_eq!(new_epoch, 2);

    c_owner
        .rotate_vault_keys(team_vault_id, new_epoch, grants.clone())
        .await
        .unwrap();

    // Sync Owner to install epoch 2 grant locally, then create epoch-2 secret host.
    SyncEngine::sync_now(&c_owner, &mut owner_store).await.unwrap();
    let hlc2 = owner_store.next_hlc().unwrap();
    let ep2_host = Host::new_ssh(team_vault_id, "epoch2-vault-db", "10.20.2.99", hlc2);
    let ep2_host_id = ep2_host.id;
    owner_store.put_entity(VaultEntity::Host(ep2_host)).unwrap();
    SyncEngine::sync_now(&c_owner, &mut owner_store).await.unwrap();

    // Removed Editor cannot pull from server (403)
    let ed_pull_err = c_editor.pull_sync(team_vault_id, 0).await.unwrap_err();
    assert!(matches!(ed_pull_err, SyncError::Server { status: 403, .. }));

    // Remaining Operator DOES receive epoch-2 key grant and decrypts epoch2-vault-db!
    SyncEngine::sync_now(&c_operator, &mut operator_store).await.unwrap();
    assert!(operator_store.get_host(team_vault_id, ep2_host_id).is_ok());

    // Removed Editor ALSO cannot decrypt epoch-2 envelope even if leaked from server!
    let leaked_pull = c_owner.pull_sync(team_vault_id, 0).await.unwrap();
    let ep2_env = leaked_pull
        .items
        .into_iter()
        .find(|i| i.entity_id == ep2_host_id)
        .unwrap()
        .envelope;
    assert_eq!(ep2_env.key_epoch, 2);
    assert!(
        editor_store.open_remote_envelope(&ep2_env).is_err(),
        "removed member must NOT be able to decrypt epoch 2 envelope"
    );
}

#[tokio::test]
async fn tamper_evident_audit_log_and_csv_export() {
    let srv = spawn_test_server(None, 1000).await;
    let dir = tempdir().unwrap();
    let (store, _) = VaultStore::init_personal(
        &dir.path().join("admin.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let c = SyncClient::new(&srv.base_url).unwrap();
    register_store_user(&c, &store, "auditor@acme.dev", "AuditPass!123").await;
    let team = c.create_team("Security Team").await.unwrap();

    let events = c.list_audit_events(Some(team.team_id), None).await.unwrap();
    assert!(!events.is_empty());
    let csv = c.export_audit_csv(Some(team.team_id)).await.unwrap();
    assert!(csv.starts_with("seq,event_id,"));
    assert!(csv.contains("team.created"));

    let verify_ok = c.verify_audit(Some(team.team_id)).await.unwrap();
    assert!(verify_ok.valid);
    assert!(verify_ok.count >= 2);

    // Directly tamper 1 byte in SQLite metadata_json -> chain verification MUST fail!
    let raw_pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", srv.db_path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE audit_events SET metadata_json = '{\"tampered\":true}' WHERE seq = 1")
        .execute(&raw_pool)
        .await
        .unwrap();
    raw_pool.close().await;

    let verify_tampered = c.verify_audit(Some(team.team_id)).await.unwrap();
    assert!(
        !verify_tampered.valid,
        "hash-chain verification must detect tampered audit row!"
    );
}

#[tokio::test]
async fn sso_oidc_pkce_and_saml_acs_with_replay_protection() {
    let srv = spawn_test_server(None, 1000).await;
    let dir = tempdir().unwrap();
    let (admin_store, _) = VaultStore::init_personal(
        &dir.path().join("sso_admin.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let (member_store, _) = VaultStore::init_personal(
        &dir.path().join("sso_op.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();

    let c_admin = SyncClient::new(&srv.base_url).unwrap();
    let c_op = SyncClient::new(&srv.base_url).unwrap();
    register_store_user(&c_admin, &admin_store, "ssoadmin@corp.test", "AdminPass!99").await;
    register_store_user(&c_op, &member_store, "nonadmin@corp.test", "OpPass!99").await;

    let team = c_admin.create_team("Enterprise Org").await.unwrap();
    c_admin
        .add_team_member(team.team_id, "nonadmin@corp.test", VaultRole::Operator, vec![])
        .await
        .unwrap();

    // Non-admin must get 403 trying to configure SSO for team
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let forbidden_res = http
        .post(format!("{}/v1/orgs/{}/sso", srv.base_url, team.team_id))
        .bearer_auth(c_op.access_token().unwrap())
        .json(&serde_json::json!({
            "provider_kind": "oidc",
            "name": "Evil IdP",
            "default_team_id": team.team_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_res.status().as_u16(), 403);

    // Local Mock OIDC IdP enforcing PKCE S256
    let expected_challenge: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let expected_clone = expected_challenge.clone();

    #[derive(serde::Deserialize)]
    struct TokenForm {
        code: String,
        code_verifier: String,
    }
    async fn mock_token(
        AxumState(chal): AxumState<Arc<Mutex<Option<String>>>>,
        Form(form): Form<TokenForm>,
    ) -> Json<serde_json::Value> {
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
        let exp = chal.lock().unwrap().clone().unwrap();
        assert_eq!(computed, exp, "PKCE S256 verifier mismatch!");
        assert_eq!(form.code, "auth-code-xyz");
        Json(serde_json::json!({ "access_token": "idp-tok-123", "token_type": "Bearer" }))
    }
    async fn mock_userinfo() -> Json<serde_json::Value> {
        Json(serde_json::json!({
            "sub": "okta-user-007",
            "email": "jit-oidc@corp.test",
            "name": "JIT OIDC User"
        }))
    }

    let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let idp_router = Router::new()
        .route("/token", post(mock_token))
        .route("/userinfo", get(mock_userinfo))
        .with_state(expected_clone);
    tokio::spawn(async move {
        axum::serve(idp_listener, idp_router).await.unwrap();
    });

    // Configure OIDC SSO as team Admin
    let cfg_res = http
        .post(format!("{}/v1/orgs/{}/sso", srv.base_url, team.team_id))
        .bearer_auth(c_admin.access_token().unwrap())
        .json(&serde_json::json!({
            "provider_kind": "oidc",
            "name": "Corp OIDC",
            "oidc_issuer": format!("http://{idp_addr}"),
            "oidc_client_id": "nodus-client",
            "oidc_client_secret": "secret",
            "oidc_auth_endpoint": format!("http://{idp_addr}/authorize"),
            "oidc_token_endpoint": format!("http://{idp_addr}/token"),
            "oidc_userinfo_endpoint": format!("http://{idp_addr}/userinfo"),
            "allowed_domains": "corp.test",
            "default_team_id": team.team_id,
            "default_role": VaultRole::Editor,
        }))
        .send()
        .await
        .unwrap();
    assert!(cfg_res.status().is_success());

    let start_json: serde_json::Value = http
        .get(format!("{}/v1/sso/oidc/start", srv.base_url))
        .query(&[
            ("org_id", team.team_id.to_string()),
            ("redirect_uri", "nodus://sso/callback".into()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    *expected_challenge.lock().unwrap() =
        Some(start_json["code_challenge"].as_str().unwrap().to_string());

    let cb_res = http
        .post(format!("{}/v1/sso/oidc/callback", srv.base_url))
        .json(&serde_json::json!({
            "org_id": team.team_id.to_string(),
            "state": start_json["state"],
            "code": "auth-code-xyz"
        }))
        .send()
        .await
        .unwrap();
    assert!(cb_res.status().is_success());
    let oidc_auth: serde_json::Value = cb_res.json().await.unwrap();
    assert_eq!(oidc_auth["email"], "jit-oidc@corp.test");

    // Configure SAML 2.0 + verify metadata & ACS JIT + replay protection
    let cert_der = b"fake-idp-x509-certificate-der-bytes-for-test";
    let cert_fp = hex::encode(Sha256::digest(cert_der));
    let saml_cfg_res = http
        .post(format!("{}/v1/orgs/{}/sso", srv.base_url, team.team_id))
        .bearer_auth(c_admin.access_token().unwrap())
        .json(&serde_json::json!({
            "provider_kind": "saml",
            "name": "Corp SAML",
            "saml_idp_entity_id": "https://idp.corp.test/saml/metadata",
            "saml_sso_url": "https://idp.corp.test/saml/sso",
            "saml_idp_cert_sha256": cert_fp,
            "allowed_domains": "corp.test",
            "default_team_id": team.team_id,
            "default_role": VaultRole::Operator,
        }))
        .send()
        .await
        .unwrap();
    assert!(saml_cfg_res.status().is_success());

    let metadata_xml = http
        .get(format!("{}/v1/sso/saml/{}/metadata", srv.base_url, team.team_id))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metadata_xml.contains("<md:EntityDescriptor"));

    let sp_entity_id = format!("{}/v1/sso/saml/{}/metadata", srv.base_url, team.team_id);
    let nb = (Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
    let na = (Utc::now() + chrono::Duration::minutes(10)).to_rfc3339();
    let cert_b64 = STANDARD.encode(cert_der);
    let assertion_id = format!("_assert_{}", Uuid::now_v7());
    let saml_xml = format!(
        r#"<samlp:Response ID="_resp_1"><saml:Assertion ID="{assertion_id}">
            <saml:Issuer>https://idp.corp.test/saml/metadata</saml:Issuer>
            <ds:Signature><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:KeyInfo></ds:Signature>
            <saml:Subject><saml:NameID>jit-saml@corp.test</saml:NameID></saml:Subject>
            <saml:Conditions NotBefore="{nb}" NotOnOrAfter="{na}">
                <saml:AudienceRestriction><saml:Audience>{sp_entity_id}</saml:Audience></saml:AudienceRestriction>
            </saml:Conditions>
            <saml:AttributeStatement>
                <saml:Attribute Name="email"><saml:AttributeValue>jit-saml@corp.test</saml:AttributeValue></saml:Attribute>
                <saml:Attribute Name="displayName"><saml:AttributeValue>SAML Engineer</saml:AttributeValue></saml:Attribute>
            </saml:AttributeStatement>
        </saml:Assertion></samlp:Response>"#
    );
    let saml_b64 = STANDARD.encode(saml_xml.as_bytes());
    let acs_res = http
        .post(format!("{}/v1/sso/saml/{}/acs", srv.base_url, team.team_id))
        .json(&serde_json::json!({ "SAMLResponse": saml_b64 }))
        .send()
        .await
        .unwrap();
    assert!(acs_res.status().is_success());
    let acs_json: serde_json::Value = acs_res.json().await.unwrap();
    assert_eq!(acs_json["email"], "jit-saml@corp.test");

    // Replaying exact same SAML assertion MUST be rejected!
    let replay_res = http
        .post(format!("{}/v1/sso/saml/{}/acs", srv.base_url, team.team_id))
        .json(&serde_json::json!({ "SAMLResponse": saml_b64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_res.status().as_u16(), 401);
}

#[tokio::test]
async fn live_share_e2ee_relay_enforces_spectator_vs_collaborator() {
    let srv = spawn_test_server(None, 1000).await;
    let dir = tempdir().unwrap();
    let (host_store, _) = VaultStore::init_personal(
        &dir.path().join("host.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let c_host = SyncClient::new(&srv.base_url).unwrap();
    register_store_user(&c_host, &host_store, "host@share.dev", "HostPass!1").await;

    let (host, mut host_rx) = LiveShareHost::start(&c_host, "Prod Incident", "read_write")
        .await
        .unwrap();

    let (guest, mut guest_rx) = LiveShareGuest::connect(
        &host.session.ws_url,
        host.session.session_id,
        &host.session.join_code,
        "OnCall Guest",
    )
    .await
    .unwrap();

    // Wait for guest_id & handshake completion
    let mut guest_id_opt = None;
    let mut handshake_ready = false;
    let mut host_sees_guest = false;
    for _ in 0..10 {
        tokio::select! {
            Some(ev) = host_rx.recv() => {
                if let HostShareEvent::GuestJoined { guest_id, .. } = ev {
                    guest_id_opt = Some(guest_id);
                    host_sees_guest = true;
                }
            }
            Some(ev) = guest_rx.recv() => {
                match ev {
                    GuestShareEvent::RoleChanged { guest_id, .. } => guest_id_opt = Some(guest_id),
                    GuestShareEvent::HandshakeReady => handshake_ready = true,
                    _ => {}
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => break,
        }
        if host_sees_guest && handshake_ready && guest_id_opt.is_some() {
            break;
        }
    }
    let guest_id = guest_id_opt.unwrap();
    assert!(handshake_ready);

    // Host sends E2EE terminal output -> Guest decrypts cleanly
    host.send_terminal_output(b"root@prod:~# uptime\n")
        .await
        .unwrap();
    let out = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = guest_rx.recv().await {
            if let GuestShareEvent::Output(b) = ev {
                return b;
            }
        }
        panic!("guest channel closed before output");
    })
    .await
    .unwrap();
    assert_eq!(out, b"root@prod:~# uptime\n");

    // Spectator tries sending terminal input -> relay drops frame & notifies guest
    guest.send_input(b"rm -rf /\n").await.unwrap();
    let rejected = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = guest_rx.recv().await {
            if let GuestShareEvent::Rejected { reason } = ev {
                return reason;
            }
        }
        panic!("expected rejection");
    })
    .await
    .unwrap();
    assert_eq!(rejected, "spectator_cannot_send_input");
    assert!(
        tokio::time::timeout(Duration::from_millis(120), host_rx.recv())
            .await
            .is_err(),
        "host must NOT receive Spectator terminal input"
    );

    // Host promotes Guest to Collaborator -> Guest input now arrives decrypted at Host
    host.set_guest_role(&c_host, guest_id, ShareParticipantRole::Collaborator)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    guest.send_input(b"journalctl -xe\n").await.unwrap();

    let inp = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = host_rx.recv().await {
            if let HostShareEvent::GuestInput { bytes, .. } = ev {
                return bytes;
            }
        }
        panic!("expected guest input");
    })
    .await
    .unwrap();
    assert_eq!(inp, b"journalctl -xe\n");

    host.close(&c_host).await.unwrap();
}

#[tokio::test]
async fn ai_proxy_enforces_monthly_token_quota() {
    async fn mock_openai() -> Json<serde_json::Value> {
        Json(serde_json::json!({
            "choices": [{ "message": { "content": "ss -tulpn" } }],
            "usage": { "prompt_tokens": 60, "completion_tokens": 40 }
        }))
    }
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route("/v1/chat/completions", post(mock_openai));
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router).await.unwrap();
    });

    let srv = spawn_test_server(
        Some(format!("http://{upstream_addr}/v1/chat/completions")),
        150,
    )
    .await;
    let dir = tempdir().unwrap();
    let (store, _) = VaultStore::init_personal(
        &dir.path().join("ai.db"),
        "pw",
        KdfParams::fast_for_tests(),
    )
    .unwrap();
    let client = SyncClient::new(&srv.base_url).unwrap();
    register_store_user(&client, &store, "ai@acme.dev", "Pass1234!").await;

    // 1st call consumes 100 / 150 tokens -> ok
    let r1 = client
        .complete_ai(None, Some("gpt-4o-mini"), None, "show listening sockets", Some(64))
        .await
        .unwrap();
    assert_eq!(r1.content, "ss -tulpn");
    assert_eq!(r1.monthly_used_tokens, 100);

    // 2nd call consumes another 100 (total 200 >= 150 limit) -> ok
    let r2 = client
        .complete_ai(None, Some("gpt-4o-mini"), None, "check disk", Some(64))
        .await
        .unwrap();
    assert_eq!(r2.monthly_used_tokens, 200);

    // 3rd call hits 429 QUOTA_EXCEEDED
    let err = client
        .complete_ai(None, Some("gpt-4o-mini"), None, "list pods", Some(64))
        .await
        .unwrap_err();
    match err {
        SyncError::Server { status, code, .. } => {
            assert_eq!(status, 429);
            assert_eq!(code, "QUOTA_EXCEEDED");
        }
        other => panic!("expected QUOTA_EXCEEDED, got {other:?}"),
    }
}
