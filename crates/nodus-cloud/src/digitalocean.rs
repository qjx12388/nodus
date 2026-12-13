use nodus_core::CloudProviderKind;
use serde::Deserialize;

use crate::aws::DiscoveredCloudHost;
use crate::error::{CloudError, Result};

#[derive(Debug, Deserialize)]
struct DoDropletsResponse {
    droplets: Vec<DoDroplet>,
    #[serde(default)]
    links: Option<DoLinks>,
}

#[derive(Debug, Deserialize)]
struct DoLinks {
    pages: Option<DoPages>,
}

#[derive(Debug, Deserialize)]
struct DoPages {
    next: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DoDroplet {
    id: u64,
    name: String,
    status: String,
    region: DoRegion,
    networks: DoNetworks,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DoRegion {
    slug: String,
}

#[derive(Debug, Deserialize)]
struct DoNetworks {
    #[serde(default)]
    v4: Vec<DoV4Net>,
}

#[derive(Debug, Deserialize)]
struct DoV4Net {
    ip_address: String,
    #[serde(rename = "type")]
    net_type: String,
}

pub async fn fetch_digitalocean_droplets(
    http: &reqwest::Client,
    api_token: &str,
    endpoint_override: Option<&str>,
) -> Result<Vec<DiscoveredCloudHost>> {
    let base = endpoint_override
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| "https://api.digitalocean.com".into());

    let mut next_url = Some(format!("{base}/v2/droplets?per_page=200&page=1"));
    let mut out = Vec::new();
    let mut guard_pages = 0usize;

    while let Some(url) = next_url.take() {
        guard_pages += 1;
        if guard_pages > 100 {
            break;
        }
        let res = http
            .get(&url)
            .bearer_auth(api_token)
            .send()
            .await?;
        let status = res.status().as_u16();
        let txt = res.text().await?;
        if status >= 400 {
            return Err(CloudError::ProviderApi { status, body: txt });
        }

        let parsed: DoDropletsResponse =
            serde_json::from_str(&txt).map_err(|e| CloudError::Parse(e.to_string()))?;

        for d in parsed.droplets {
            if d.status == "archive" {
                continue;
            }
            let pub_ip = d
                .networks
                .v4
                .iter()
                .find(|n| n.net_type == "public")
                .map(|n| n.ip_address.clone());
            let priv_ip = d
                .networks
                .v4
                .iter()
                .find(|n| n.net_type == "private")
                .map(|n| n.ip_address.clone());
            let Some(address) = pub_ip.or(priv_ip) else {
                continue;
            };

            let mut tags = d.tags;
            tags.push(format!("region:{}", d.region.slug));
            tags.push("provider:digitalocean".into());

            out.push(DiscoveredCloudHost {
                provider: CloudProviderKind::DigitalOcean,
                external_id: d.id.to_string(),
                default_label: d.name,
                address,
                region: d.region.slug,
                os_user_hint: Some("root".into()),
                tags,
            });
        }

        next_url = parsed.links.and_then(|l| l.pages).and_then(|p| p.next);
    }

    Ok(out)
}
