pub mod aws;
pub mod digitalocean;
pub mod error;
pub mod sigv4;
pub mod sync;

pub use aws::*;
pub use digitalocean::*;
pub use error::*;
pub use sigv4::*;
pub use sync::*;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        extract::Query,
        http::HeaderMap,
        routing::{get, post},
        Json, Router,
    };
    use nodus_core::{
        CloudCredentials, CloudIntegration, CloudProviderKind, IpPreference, VaultEntity,
    };
    use nodus_crypto::KdfParams;
    use nodus_vault::VaultStore;
    use serde::Deserialize;
    use tempfile::tempdir;
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn aws_sigv4_ec2_lightsail_do_and_override_preserving_sync() {
        let saw_sigv4 = Arc::new(Mutex::new(false));
        let saw_sigv4_ec2 = saw_sigv4.clone();

        async fn mock_ec2(
            axum::extract::State(flag): axum::extract::State<Arc<Mutex<bool>>>,
            headers: HeaderMap,
        ) -> String {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if auth.starts_with("AWS4-HMAC-SHA256 ") && auth.contains("/us-east-1/ec2/aws4_request")
            {
                *flag.lock().unwrap() = true;
            }
            r#"<DescribeInstancesResponse><reservationSet><item><instancesSet>
                <item>
                    <instanceId>i-0abc1111</instanceId>
                    <instanceState><name>running</name></instanceState>
                    <ipAddress>54.1.2.3</ipAddress>
                    <privateIpAddress>10.0.1.5</privateIpAddress>
                    <platformDetails>Ubuntu</platformDetails>
                    <tagSet>
                        <item><key>Name</key><value>api-edge-1</value></item>
                        <item><key>env</key><value>prod</value></item>
                    </tagSet>
                </item>
                <item>
                    <instanceId>i-0dead999</instanceId>
                    <instanceState><name>terminated</name></instanceState>
                    <ipAddress>54.9.9.9</ipAddress>
                </item>
            </instancesSet></item></reservationSet></DescribeInstancesResponse>"#
                .into()
        }

        async fn mock_lightsail() -> Json<serde_json::Value> {
            Json(serde_json::json!({
                "instances": [{
                    "name": "ls-web-01",
                    "arn": "arn:aws:lightsail:us-east-1:123:Instance/ls-web-01",
                    "publicIpAddress": "3.220.10.20",
                    "privateIpAddress": "172.26.1.10",
                    "username": "bitnami",
                    "state": { "name": "running" },
                    "tags": [{ "key": "tier", "value": "web" }]
                }]
            }))
        }

        #[derive(Deserialize)]
        struct DoPage {
            page: Option<usize>,
        }
        async fn mock_do(
            axum::extract::State(base): axum::extract::State<Arc<Mutex<String>>>,
            Query(q): Query<DoPage>,
        ) -> Json<serde_json::Value> {
            let page = q.page.unwrap_or(1);
            let b = base.lock().unwrap().clone();
            if page == 1 {
                Json(serde_json::json!({
                    "droplets": [{
                        "id": 1001,
                        "name": "do-db-1",
                        "status": "active",
                        "region": { "slug": "nyc3" },
                        "networks": { "v4": [{ "ip_address": "165.227.1.1", "type": "public" }] },
                        "tags": ["postgres"]
                    }],
                    "links": { "pages": { "next": format!("{b}/v2/droplets?per_page=200&page=2") } }
                }))
            } else {
                Json(serde_json::json!({
                    "droplets": [{
                        "id": 1002,
                        "name": "do-worker-2",
                        "status": "active",
                        "region": { "slug": "nyc3" },
                        "networks": { "v4": [{ "ip_address": "165.227.1.2", "type": "public" }] },
                        "tags": []
                    }],
                    "links": { "pages": {} }
                }))
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let do_base = Arc::new(Mutex::new(base_url.clone()));

        let ec2_router = Router::new()
            .route("/", post(mock_ec2))
            .with_state(saw_sigv4_ec2);
        let ls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ls_addr = ls_listener.local_addr().unwrap();
        let ls_router = Router::new().route("/", post(mock_lightsail));
        let do_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let do_addr = do_listener.local_addr().unwrap();
        *do_base.lock().unwrap() = format!("http://{do_addr}");
        let do_router = Router::new()
            .route("/v2/droplets", get(mock_do))
            .with_state(do_base);

        tokio::spawn(async move { axum::serve(listener, ec2_router).await.unwrap() });
        tokio::spawn(async move { axum::serve(ls_listener, ls_router).await.unwrap() });
        tokio::spawn(async move { axum::serve(do_listener, do_router).await.unwrap() });

        let dir = tempdir().unwrap();
        let (mut store, _) = VaultStore::init_personal(
            &dir.path().join("cloud.db"),
            "pw",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        let vid = store.personal_vault_id().unwrap();

        let hlc = store.next_hlc().unwrap();
        let mut aws_int = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name: "AWS Prod".into(),
            target_group_id: None,
            tag_filter: vec![],
            credentials: CloudCredentials::Aws {
                access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
                session_token: None,
                role_arn: None,
                regions: vec!["us-east-1".into()],
                ip_preference: IpPreference::PublicThenPrivate,
                include_lightsail: true,
            },
            default_identity_id: None,
            last_sync_at: None,
            updated_hlc: hlc,
            deleted: false,
        };
        let overrides = CloudEndpointOverrides {
            ec2_url: Some(base_url.clone()),
            lightsail_url: Some(format!("http://{ls_addr}")),
            digitalocean_url: Some(format!("http://{do_addr}")),
        };

        let rep = sync_integration_live(&mut store, vid, &mut aws_int, &overrides)
            .await
            .unwrap();
        assert!(*saw_sigv4.lock().unwrap(), "SigV4 header missing or invalid");
        assert_eq!(rep.created, 2); // EC2 i-0abc1111 + Lightsail ls-web-01 (terminated skipped)

        // Customize user label + custom tag on i-0abc1111, then re-sync with changed IP and missing Lightsail!
        let mut ec2_host = store
            .list_hosts(vid)
            .unwrap()
            .into_iter()
            .find(|h| h.cloud_origin.as_ref().is_some_and(|o| o.external_id == "i-0abc1111"))
            .unwrap();
        ec2_host.label = "Custom Production Gateway".into();
        ec2_host.notes = "Keep this note".into();
        ec2_host.tags.push("my-custom-tag".into());
        ec2_host.updated_hlc = store.next_hlc().unwrap();
        store.put_entity(VaultEntity::Host(ec2_host.clone())).unwrap();

        let rep2 = sync_cloud_hosts(
            &mut store,
            vid,
            &aws_int,
            vec![DiscoveredCloudHost {
                provider: CloudProviderKind::Aws,
                external_id: "i-0abc1111".into(),
                default_label: "new-aws-name".into(),
                address: "54.99.99.99".into(),
                region: "us-east-1".into(),
                os_user_hint: Some("ubuntu".into()),
                tags: vec!["env:prod".into()],
            }],
        )
        .unwrap();
        assert_eq!(rep2.updated, 1);
        assert_eq!(rep2.marked_stale, 1); // ls-web-01 vanished -> marked stale!

        let after_ec2 = store.get_host(vid, ec2_host.id).unwrap();
        assert_eq!(after_ec2.label, "Custom Production Gateway");
        assert_eq!(after_ec2.notes, "Keep this note");
        assert_eq!(after_ec2.address, "54.99.99.99");
        assert!(after_ec2.tags.contains(&"my-custom-tag".to_string()));
        assert!(!after_ec2.stale);

        let after_ls = store
            .list_hosts(vid)
            .unwrap()
            .into_iter()
            .find(|h| h.label == "ls-web-01")
            .unwrap();
        assert!(after_ls.stale);

        // DigitalOcean pagination across 2 pages -> creates 2 droplets
        let hlc_do = store.next_hlc().unwrap();
        let mut do_int = CloudIntegration {
            id: Uuid::now_v7(),
            vault_id: vid,
            name: "DO NYC3".into(),
            target_group_id: None,
            tag_filter: vec![],
            credentials: CloudCredentials::DigitalOcean {
                api_token: "dop_v1_test".into(),
            },
            default_identity_id: None,
            last_sync_at: None,
            updated_hlc: hlc_do,
            deleted: false,
        };
        let rep_do = sync_integration_live(&mut store, vid, &mut do_int, &overrides)
            .await
            .unwrap();
        assert_eq!(rep_do.created, 2);
    }
}
