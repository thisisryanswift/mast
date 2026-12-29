//! Declarative, idempotent setup of a running MAST instance (`mast apply -f manifest.json`).

use std::path::Path;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::remote::{
    GrantSave, ServiceAddArgs, VaultCreateArgs, build_oauth_client_payload, build_service_payload,
    build_vault_payload, deny, find_grant, save_grant,
};
use crate::session::{RemoteConfig, Session, StepUp, id_of, with_session};
use crate::terminal::emit_json;

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    vaults: Vec<VaultCreateArgs>,
    #[serde(default)]
    services: Vec<ServiceAddArgs>,
    #[serde(default)]
    agents: Vec<ManifestAgent>,
    #[serde(default)]
    grants: Vec<ManifestGrant>,
    #[serde(default)]
    bundles: Vec<ManifestBundle>,
}

#[derive(Deserialize)]
struct ManifestAgent {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct ManifestGrant {
    agent: String,
    vault: String,
    service: String,
    #[serde(default = "deny")]
    unknown_tool_action: String,
    #[serde(default)]
    rules: Vec<ManifestRule>,
}

#[derive(Deserialize)]
struct ManifestRule {
    capability: String,
    effect: String,
    #[serde(default)]
    constraints: Option<Map<String, Value>>,
    priority: Option<i64>,
}

#[derive(Deserialize)]
struct ManifestBundle {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
    services: Vec<ManifestBundleEntry>,
}

#[derive(Deserialize)]
struct ManifestBundleEntry {
    vault: String,
    service: String,
    tool_prefix: String,
}

/// What was done, as `--json` prints it.
#[derive(Default, Serialize)]
struct Summary {
    vaults_created: u32,
    vaults_updated: u32,
    services_created: u32,
    services_updated: u32,
    services_existing: u32,
    agents_created: u32,
    grants_upserted: u32,
    bundles_upserted: u32,
    /// `<vault>/<service>` of Services that still need an upstream login.
    oauth_pending: Vec<String>,
}

pub async fn apply(cfg: &RemoteConfig, file: &Path, restore_revoked: bool) -> Result<(), String> {
    let raw = if file == Path::new("-") {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading manifest from stdin: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(file)
            .map_err(|e| format!("could not read manifest {}: {e}", file.display()))?
    };
    let manifest: Manifest = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid manifest JSON at line {} column {}",
            e.line(),
            e.column()
        )
    })?;

    with_session(cfg, StepUp::First, async |session| {
        let mut summary = Summary::default();
        apply_vaults(session, &manifest.vaults, &mut summary).await?;
        apply_services(session, &manifest.services, &mut summary).await?;
        apply_agents(session, &manifest.agents, &mut summary).await?;
        apply_grants(session, &manifest.grants, restore_revoked, &mut summary).await?;
        apply_bundles(session, &manifest.bundles, &mut summary).await?;

        if cfg.json {
            return emit_json(&json!(summary));
        }
        println!(
            "applied manifest: vaults (+{} ~{}), services (+{} ={}), agents (+{}), grants ({}), \
             bundles ({})",
            summary.vaults_created,
            summary.vaults_updated,
            summary.services_created,
            summary.services_existing,
            summary.agents_created,
            summary.grants_upserted,
            summary.bundles_upserted,
        );
        if !summary.oauth_pending.is_empty() {
            println!("OAuth 2.1 enrollment still needed:");
            for pair in &summary.oauth_pending {
                let (v, s) = pair.split_once('/').unwrap_or(("", pair));
                println!("  mast service oauth-start --vault {v} {s}");
            }
        }
        Ok(())
    })
    .await
}

/// Creates missing Vaults and updates the name and host policy of existing ones.
async fn apply_vaults(
    session: &Session,
    wanted: &[VaultCreateArgs],
    summary: &mut Summary,
) -> Result<(), String> {
    let existing_vaults = session.call_json(Method::GET, "/vaults", None).await?;
    for mv in wanted {
        if let Some(found) = existing_vaults["vaults"]
            .as_array()
            .and_then(|arr| arr.iter().find(|v| v["slug"] == mv.slug))
        {
            let vid = id_of(found, "vault")?;
            let needs_patch = found["display_name"] != mv.display_name
                || found["unmatched_host_policy"] != mv.unmatched_host_policy;
            if needs_patch {
                session
                    .call_json(
                        Method::PATCH,
                        &format!("/vaults/{vid}"),
                        Some(&json!({
                            "display_name": mv.display_name,
                            "unmatched_host_policy": mv.unmatched_host_policy,
                        })),
                    )
                    .await?;
                summary.vaults_updated += 1;
            }
        } else {
            let payload = build_vault_payload(mv)?;
            session
                .call_json(Method::POST, "/vaults", Some(&payload))
                .await?;
            summary.vaults_created += 1;
        }
    }
    Ok(())
}

/// Creates missing Services, and updates the hosts and path prefix of existing ones.
///
/// An existing OAuth Service that has no upstream tokens yet also gets the manifest's OAuth
/// client, which replaces one registered earlier. No other secret in the manifest is sent for a
/// Service that exists, but the server drops tokens and static secrets if its hosts widen.
async fn apply_services(
    session: &Session,
    wanted: &[ServiceAddArgs],
    summary: &mut Summary,
) -> Result<(), String> {
    for ms in wanted {
        let v = session.resolve_vault(&ms.vault).await?;
        let vid = id_of(&v, "vault")?;
        let listed = session
            .call_json(Method::GET, &format!("/vaults/{vid}/services"), None)
            .await?;
        let existing = listed["services"]
            .as_array()
            .and_then(|arr| arr.iter().find(|s| s["slug"] == ms.slug));
        if let Some(svc) = existing {
            let sid = id_of(svc, "service")?;
            let mut patch = Map::new();
            if ms.service_kind == "http_upstream" {
                let mut proxy_patch = Map::new();
                if !ms.allowed_hosts.is_empty() {
                    let current_hosts: Vec<String> = svc["allowed_hosts"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    let desired_hosts: Vec<String> = ms
                        .allowed_hosts
                        .iter()
                        .map(|h| h.trim().to_ascii_lowercase())
                        .collect();
                    if current_hosts != desired_hosts {
                        proxy_patch.insert("allowed_hosts".into(), json!(ms.allowed_hosts));
                    }
                }
                if let Some(prefix) = &ms.path_prefix
                    && svc["path_prefix"].as_str() != Some(prefix.as_str())
                {
                    proxy_patch.insert("path_prefix".into(), json!(prefix));
                }
                if !proxy_patch.is_empty() {
                    patch.insert("proxy_config".into(), Value::Object(proxy_patch));
                }
            }
            if svc["auth_mode"] == "oauth21"
                && !svc["has_credential"].as_bool().unwrap_or(false)
                && ms.oauth_client_id_env.is_some()
                && let Some(oauth_client) = build_oauth_client_payload(ms)?
            {
                patch.insert("oauth_client".into(), oauth_client);
            }
            if !patch.is_empty() {
                session
                    .call_json(
                        Method::PATCH,
                        &format!("/services/{sid}"),
                        Some(&Value::Object(patch)),
                    )
                    .await?;
                summary.services_updated += 1;
            }
            summary.services_existing += 1;
            if svc["auth_mode"] == "oauth21" && !svc["has_credential"].as_bool().unwrap_or(false) {
                summary
                    .oauth_pending
                    .push(format!("{}/{}", ms.vault, ms.slug));
            }
        } else {
            let payload = build_service_payload(ms)?;
            let created = session
                .call_json(
                    Method::POST,
                    &format!("/vaults/{vid}/services"),
                    Some(&payload),
                )
                .await?;
            summary.services_created += 1;
            if created["service"]["auth_mode"] == "oauth21"
                && !created["service"]["has_credential"]
                    .as_bool()
                    .unwrap_or(false)
            {
                summary
                    .oauth_pending
                    .push(format!("{}/{}", ms.vault, ms.slug));
            }
        }
    }
    Ok(())
}

/// Creates missing Agents.
async fn apply_agents(
    session: &Session,
    wanted: &[ManifestAgent],
    summary: &mut Summary,
) -> Result<(), String> {
    let existing_agents = session.call_json(Method::GET, "/agents", None).await?;
    for ma in wanted {
        let exists = existing_agents["agents"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|a| a["slug"] == ma.slug));
        if !exists {
            session
                .call_json(
                    Method::POST,
                    "/agents",
                    Some(&json!({
                        "slug": ma.slug,
                        "display_name": ma.display_name,
                        "description": ma.description,
                    })),
                )
                .await?;
            summary.agents_created += 1;
        }
    }
    Ok(())
}

/// Gives every Grant exactly the policy in the manifest.
async fn apply_grants(
    session: &Session,
    wanted: &[ManifestGrant],
    restore_revoked: bool,
    summary: &mut Summary,
) -> Result<(), String> {
    for mg in wanted {
        let a = session.resolve_agent(&mg.agent).await?;
        let aid = id_of(&a, "agent")?;
        let s = session.resolve_service(&mg.vault, &mg.service).await?;
        let sid = id_of(&s, "service")?;
        let rules: Vec<Value> = mg
            .rules
            .iter()
            .map(|r| {
                let mut obj = json!({
                    "capability": r.capability,
                    "effect": r.effect,
                });
                if let Some(c) = &r.constraints {
                    obj["constraints"] = Value::Object(c.clone());
                }
                if let Some(p) = r.priority {
                    obj["priority"] = json!(p);
                }
                obj
            })
            .collect();
        let existing = find_grant(session, aid, sid).await?;
        let revoked = existing
            .as_ref()
            .is_some_and(|grant| !grant["revoked_at"].is_null());
        if revoked && !restore_revoked {
            return Err(format!(
                "the Grant for {} on {}/{} is revoked; pass --restore-revoked to restore it \
                 with the manifest's policy",
                mg.agent, mg.vault, mg.service
            ));
        }
        save_grant(
            session,
            GrantSave {
                agent_id: aid,
                service: &s,
                existing: existing.as_ref(),
                service_revision: s["service_revision"].as_str().unwrap_or_default(),
                unknown_tool_action: Some(&mg.unknown_tool_action),
                rules: &rules,
                restore: revoked,
                require_active: false,
            },
        )
        .await?;
        summary.grants_upserted += 1;
    }
    Ok(())
}

/// Creates or replaces Bundles.
async fn apply_bundles(
    session: &Session,
    wanted: &[ManifestBundle],
    summary: &mut Summary,
) -> Result<(), String> {
    let existing_bundles = session.call_json(Method::GET, "/bundles", None).await?;
    for mb in wanted {
        let mut entries = Vec::with_capacity(mb.services.len());
        for entry in &mb.services {
            let s = session
                .resolve_service(&entry.vault, &entry.service)
                .await?;
            let sid = id_of(&s, "service")?;
            entries.push(json!({ "service_id": sid, "tool_prefix": entry.tool_prefix }));
        }
        if let Some(found) = existing_bundles["bundles"]
            .as_array()
            .and_then(|arr| arr.iter().find(|b| b["slug"] == mb.slug))
        {
            let bid = id_of(found, "bundle")?;
            session
                .call_json(
                    Method::PATCH,
                    &format!("/bundles/{bid}"),
                    Some(&json!({
                        "display_name": mb.display_name,
                        "description": mb.description,
                        "services": entries,
                    })),
                )
                .await?;
        } else {
            session
                .call_json(
                    Method::POST,
                    "/bundles",
                    Some(&json!({
                        "slug": mb.slug,
                        "display_name": mb.display_name,
                        "description": mb.description,
                        "services": entries,
                    })),
                )
                .await?;
        }
        summary.bundles_upserted += 1;
    }
    Ok(())
}
