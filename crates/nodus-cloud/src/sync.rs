use std::collections::{HashMap, HashSet};

use chrono::Utc;
use nodus_core::{CloudCredentials, CloudIntegration, CloudOrigin, Host, IpPreference, VaultEntity};
use nodus_vault::VaultStore;
use uuid::Uuid;

use crate::aws::{fetch_ec2_instances, fetch_lightsail_instances, DiscoveredCloudHost};
use crate::digitalocean::fetch_digitalocean_droplets;
use crate::error::Result;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CloudSyncReport {
    pub created: usize,
    pub updated: usize,
    pub marked_stale: usize,
    pub total_discovered: usize,
}

#[derive(Debug, Default, Clone)]
pub struct CloudEndpointOverrides {
    pub ec2_url: Option<String>,
    pub lightsail_url: Option<String>,
    pub digitalocean_url: Option<String>,
}

/// Synchronize discovered cloud instances into `store` while strictly preserving user overrides
/// (`label`, `group_id`, `identity_id`, `username_override`, `notes`, custom tags, SSH overrides).
/// Instances absent from `discovered` are marked `stale = true` rather than destroyed.
pub fn sync_cloud_hosts(
    store: &mut VaultStore,
    vault_id: Uuid,
    integration: &CloudIntegration,
    discovered: Vec<DiscoveredCloudHost>,
) -> Result<CloudSyncReport> {
    let mut filtered = Vec::with_capacity(discovered.len());
    for d in discovered {
        if integration.tag_filter.is_empty()
            || integration
                .tag_filter
                .iter()
                .any(|f| d.tags.iter().any(|t| t == f))
        {
            filtered.push(d);
        }
    }

    let mut report = CloudSyncReport {
        total_discovered: filtered.len(),
        ..Default::default()
    };

    let existing_hosts = store.list_hosts(vault_id)?;
    let mut by_external: HashMap<String, Host> = HashMap::new();
    for h in existing_hosts {
        if let Some(origin) = &h.cloud_origin
            && origin.integration_id == integration.id
        {
            by_external.insert(origin.external_id.clone(), h);
        }
    }

    let now = Utc::now();
    let mut seen_external = HashSet::new();

    for d in filtered {
        seen_external.insert(d.external_id.clone());
        if let Some(mut existing) = by_external.remove(&d.external_id) {
            // Preserve label, group_id, identity_id, username_override, notes, ssh options, existing tags!
            existing.address = d.address;
            existing.stale = false;
            for tag in d.tags {
                if !existing.tags.contains(&tag) {
                    existing.tags.push(tag);
                }
            }
            existing.cloud_origin = Some(CloudOrigin {
                integration_id: integration.id,
                provider: d.provider,
                external_id: d.external_id,
                region: d.region,
                last_synced_at: now,
            });
            existing.updated_hlc = store.next_hlc()?;
            store.put_entity(VaultEntity::Host(existing))?;
            report.updated += 1;
        } else {
            let hlc = store.next_hlc()?;
            let mut host = Host::new_ssh(vault_id, d.default_label, d.address, hlc);
            host.group_id = integration.target_group_id;
            host.identity_id = integration.default_identity_id;
            host.username_override = d.os_user_hint;
            host.tags = d.tags;
            host.cloud_origin = Some(CloudOrigin {
                integration_id: integration.id,
                provider: d.provider,
                external_id: d.external_id,
                region: d.region,
                last_synced_at: now,
            });
            store.put_entity(VaultEntity::Host(host))?;
            report.created += 1;
        }
    }

    // Non-destructively mark vanished instances stale.
    for (_, mut missing) in by_external {
        if !missing.stale {
            missing.stale = true;
            missing.updated_hlc = store.next_hlc()?;
            store.put_entity(VaultEntity::Host(missing))?;
            report.marked_stale += 1;
        }
    }

    Ok(report)
}

pub async fn sync_integration_live(
    store: &mut VaultStore,
    vault_id: Uuid,
    integration: &mut CloudIntegration,
    overrides: &CloudEndpointOverrides,
) -> Result<CloudSyncReport> {
    let use_no_proxy = [
        overrides.ec2_url.as_deref(),
        overrides.lightsail_url.as_deref(),
        overrides.digitalocean_url.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(nodus_core::is_loopback_url);
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20));
    if use_no_proxy {
        builder = builder.no_proxy();
    }
    let http = builder.build()?;

    let mut discovered = Vec::new();
    match &integration.credentials {
        CloudCredentials::Aws {
            access_key_id,
            secret_access_key,
            session_token,
            regions,
            ip_preference,
            include_lightsail,
            ..
        } => {
            let regs = if regions.is_empty() {
                vec!["us-east-1".to_string()]
            } else {
                regions.clone()
            };
            for region in regs {
                let ec2 = fetch_ec2_instances(
                    &http,
                    access_key_id,
                    secret_access_key,
                    session_token.as_deref(),
                    &region,
                    *ip_preference,
                    overrides.ec2_url.as_deref(),
                )
                .await?;
                discovered.extend(ec2);
                if *include_lightsail {
                    let ls = fetch_lightsail_instances(
                        &http,
                        access_key_id,
                        secret_access_key,
                        session_token.as_deref(),
                        &region,
                        *ip_preference,
                        overrides.lightsail_url.as_deref(),
                    )
                    .await?;
                    discovered.extend(ls);
                }
            }
        }
        CloudCredentials::DigitalOcean { api_token } => {
            let _ = IpPreference::PublicThenPrivate;
            let dos = fetch_digitalocean_droplets(
                &http,
                api_token,
                overrides.digitalocean_url.as_deref(),
            )
            .await?;
            discovered.extend(dos);
        }
    }

    let report = sync_cloud_hosts(store, vault_id, integration, discovered)?;
    integration.last_sync_at = Some(Utc::now());
    integration.updated_hlc = store.next_hlc()?;
    store.put_entity(VaultEntity::CloudIntegration(integration.clone()))?;
    Ok(report)
}
