use chrono::Utc;
use nodus_core::{CloudProviderKind, IpPreference};
use serde::Deserialize;
use url::Url;

use crate::error::{CloudError, Result};
use crate::sigv4::sign_aws_v4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredCloudHost {
    pub provider: CloudProviderKind,
    pub external_id: String,
    pub default_label: String,
    pub address: String,
    pub region: String,
    pub os_user_hint: Option<String>,
    pub tags: Vec<String>,
}

pub async fn fetch_ec2_instances(
    http: &reqwest::Client,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    ip_pref: IpPreference,
    endpoint_override: Option<&str>,
) -> Result<Vec<DiscoveredCloudHost>> {
    let base = endpoint_override
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://ec2.{region}.amazonaws.com"));
    let parsed = Url::parse(&base)?;
    let host_hdr = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("localhost")),
        None => parsed.host_str().unwrap_or("localhost").to_string(),
    };
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let body = "Action=DescribeInstances&Version=2016-11-15";

    let signed = sign_aws_v4(
        "POST",
        &host_hdr,
        path,
        "",
        &[(
            "content-type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )],
        body.as_bytes(),
        access_key,
        secret_key,
        session_token,
        region,
        "ec2",
        Utc::now(),
    )?;

    let mut req = http
        .post(&base)
        .header("host", &host_hdr)
        .header("x-amz-date", &signed.x_amz_date)
        .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
        .header("authorization", &signed.authorization)
        .header(
            "content-type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(body);
    if let Some(tok) = &signed.x_amz_security_token {
        req = req.header("x-amz-security-token", tok);
    }

    let res = req.send().await?;
    let status = res.status().as_u16();
    let xml = res.text().await?;
    if status >= 400 {
        return Err(CloudError::ProviderApi { status, body: xml });
    }

    Ok(parse_ec2_describe_instances_xml(&xml, region, ip_pref))
}

pub fn parse_ec2_describe_instances_xml(
    xml: &str,
    region: &str,
    ip_pref: IpPreference,
) -> Vec<DiscoveredCloudHost> {
    let mut hosts = Vec::new();
    for res_block in split_xml_blocks(xml, "instancesSet") {
        for item in split_xml_top_items(&res_block) {
            let Some(instance_id) = xml_first_text(&item, "instanceId") else {
                continue;
            };
            let state_name = xml_first_block(&item, "instanceState")
                .and_then(|s| xml_first_text(&s, "name"))
                .unwrap_or_else(|| "running".into());
            if state_name == "terminated" || state_name == "shutting-down" {
                continue;
            }

            let pub_ip = xml_first_text(&item, "ipAddress");
            let priv_ip = xml_first_text(&item, "privateIpAddress");
            let pub_dns = xml_first_text(&item, "dnsName");
            let priv_dns = xml_first_text(&item, "privateDnsName");

            let address = match ip_pref {
                IpPreference::PublicThenPrivate => pub_ip
                    .clone()
                    .or(priv_ip.clone())
                    .or(pub_dns)
                    .or(priv_dns)
                    .unwrap_or_default(),
                IpPreference::PrivateOnly => priv_ip.clone().or(priv_dns).unwrap_or_default(),
                IpPreference::DnsName => pub_dns
                    .or(priv_dns)
                    .or(pub_ip)
                    .or(priv_ip)
                    .unwrap_or_default(),
            };
            if address.is_empty() {
                continue;
            }

            let mut name_tag: Option<String> = None;
            let mut tags = Vec::new();
            if let Some(tag_set) = xml_first_block(&item, "tagSet") {
                for kv in split_xml_top_items(&tag_set) {
                    if let (Some(k), Some(v)) = (xml_first_text(&kv, "key"), xml_first_text(&kv, "value"))
                    {
                        if k == "Name" && !v.is_empty() {
                            name_tag = Some(v.clone());
                        } else if !k.is_empty() {
                            tags.push(if v.is_empty() { k } else { format!("{k}:{v}") });
                        }
                    }
                }
            }

            let platform_details = xml_first_text(&item, "platformDetails")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let os_user_hint = if platform_details.contains("ubuntu") {
                Some("ubuntu".into())
            } else if platform_details.contains("debian") {
                Some("admin".into())
            } else if platform_details.contains("red hat") || platform_details.contains("amazon") {
                Some("ec2-user".into())
            } else {
                None
            };

            let default_label = name_tag.unwrap_or_else(|| instance_id.clone());
            tags.push(format!("region:{region}"));
            tags.push("provider:aws-ec2".into());

            hosts.push(DiscoveredCloudHost {
                provider: CloudProviderKind::Aws,
                external_id: instance_id,
                default_label,
                address,
                region: region.to_string(),
                os_user_hint,
                tags,
            });
        }
    }
    hosts
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LightsailResponse {
    #[serde(default)]
    instances: Vec<LightsailInstance>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LightsailInstance {
    name: String,
    arn: Option<String>,
    public_ip_address: Option<String>,
    private_ip_address: Option<String>,
    username: Option<String>,
    state: Option<LightsailState>,
    #[serde(default)]
    tags: Vec<LightsailTag>,
}

#[derive(Debug, Deserialize)]
struct LightsailState {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LightsailTag {
    key: String,
    value: Option<String>,
}

pub async fn fetch_lightsail_instances(
    http: &reqwest::Client,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    ip_pref: IpPreference,
    endpoint_override: Option<&str>,
) -> Result<Vec<DiscoveredCloudHost>> {
    let base = endpoint_override
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://lightsail.{region}.amazonaws.com"));
    let parsed = Url::parse(&base)?;
    let host_hdr = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("localhost")),
        None => parsed.host_str().unwrap_or("localhost").to_string(),
    };
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let body = "{}";

    let signed = sign_aws_v4(
        "POST",
        &host_hdr,
        path,
        "",
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "Lightsail_20161128.GetInstances"),
        ],
        body.as_bytes(),
        access_key,
        secret_key,
        session_token,
        region,
        "lightsail",
        Utc::now(),
    )?;

    let mut req = http
        .post(&base)
        .header("host", &host_hdr)
        .header("x-amz-date", &signed.x_amz_date)
        .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
        .header("authorization", &signed.authorization)
        .header("x-amz-target", "Lightsail_20161128.GetInstances")
        .header("content-type", "application/x-amz-json-1.1")
        .body(body);
    if let Some(tok) = &signed.x_amz_security_token {
        req = req.header("x-amz-security-token", tok);
    }

    let res = req.send().await?;
    let status = res.status().as_u16();
    let txt = res.text().await?;
    if status >= 400 {
        return Err(CloudError::ProviderApi { status, body: txt });
    }

    let parsed: LightsailResponse =
        serde_json::from_str(&txt).map_err(|e| CloudError::Parse(e.to_string()))?;
    let mut out = Vec::new();
    for inst in parsed.instances {
        if let Some(st) = inst.state.and_then(|s| s.name)
            && (st == "stopped" || st == "stopping" || st == "deleting")
        {
            continue;
        }
        let address = match ip_pref {
            IpPreference::PrivateOnly => inst.private_ip_address.unwrap_or_default(),
            _ => inst
                .public_ip_address
                .or(inst.private_ip_address)
                .unwrap_or_default(),
        };
        if address.is_empty() {
            continue;
        }
        let mut tags: Vec<String> = inst
            .tags
            .into_iter()
            .map(|t| match t.value {
                Some(v) if !v.is_empty() => format!("{}:{v}", t.key),
                _ => t.key,
            })
            .collect();
        tags.push(format!("region:{region}"));
        tags.push("provider:aws-lightsail".into());

        out.push(DiscoveredCloudHost {
            provider: CloudProviderKind::Aws,
            external_id: inst.arn.unwrap_or_else(|| format!("lightsail:{region}:{}", inst.name)),
            default_label: inst.name,
            address,
            region: region.to_string(),
            os_user_hint: inst.username,
            tags,
        });
    }
    Ok(out)
}

fn split_xml_blocks(xml: &str, tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut pos = 0;
    while let Some(s) = xml[pos..].find(&open) {
        let start = pos + s + open.len();
        if let Some(e) = xml[start..].find(&close) {
            out.push(xml[start..start + e].to_string());
            pos = start + e + close.len();
        } else {
            break;
        }
    }
    out
}

fn split_xml_top_items(xml: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut cur_start: Option<usize> = None;
    let mut i = 0;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if xml[i..].starts_with("<item>") {
            if depth == 0 {
                cur_start = Some(i + 6);
            }
            depth += 1;
            i += 6;
        } else if xml[i..].starts_with("</item>") {
            depth = depth.saturating_sub(1);
            if depth == 0
                && let Some(st) = cur_start.take()
            {
                items.push(xml[st..i].to_string());
            }
            i += 7;
        } else {
            i += 1;
        }
    }
    items
}

fn xml_first_block(xml: &str, tag: &str) -> Option<String> {
    split_xml_blocks(xml, tag).into_iter().next()
}

fn xml_first_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}
