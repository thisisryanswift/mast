//! Declarative, idempotent setup of a running MAST instance (`mast apply -f manifest.json`).

use std::path::Path;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::grant_plan::ask_to_apply;
use crate::remote::{
    GrantSave, ServiceAddArgs, VaultCreateArgs, build_oauth_client_payload, build_service_payload,
    build_vault_payload, deny, find_grant, save_grant,
};
use crate::session::{RemoteConfig, Session, StepUp, id_of, with_session};
use crate::terminal::{emit_json, printable};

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
    service_edits: Vec<ServiceEdit>,
}

/// What the server says an edit costs. A server that leaves any of it out is not believed.
#[derive(Clone, Deserialize, Serialize)]
struct EditImpact {
    service_revision: String,
    hosts_widened: bool,
    credentials_invalidated: bool,
    oauth_client_cleared: bool,
    oauth_flows_cleared: bool,
    discovered_tools_cleared: bool,
    active_leases_revoked: u64,
    pending_approvals_expired: u64,
}

/// An edit of an existing Service, as `--json` prints it.
#[derive(Clone, Serialize)]
struct ServiceEdit {
    /// `<vault>/<service>`.
    service: String,
    changes: Vec<&'static str>,
    impact: EditImpact,
}

/// What the manifest means for one Service, decided before anything is saved.
enum ServicePlan {
    Create,
    Keep {
        /// `ServiceDto`.
        service: Value,
    },
    Edit {
        service: Value,
        /// The body of the `PATCH`. May hold a client secret.
        patch: Value,
        edit: ServiceEdit,
    },
}

pub struct ApplyArgs {
    pub restore_revoked: bool,
    /// Only show what would happen to the Services.
    pub dry_run: bool,
    /// Do not ask before an edit that costs something.
    pub yes: bool,
}

pub async fn apply(cfg: &RemoteConfig, file: &Path, args: ApplyArgs) -> Result<(), String> {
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

    // Looking needs no step-up.
    let step_up = if args.dry_run {
        StepUp::NotYet
    } else {
        StepUp::First
    };
    with_session(cfg, step_up, async |session| {
        let plans = plan_services(session, &manifest).await?;
        if args.dry_run {
            return show_plans(cfg, &manifest.services, &plans);
        }
        accept_edits(&plans, args.yes)?;
        let mut summary = Summary::default();
        apply_vaults(session, &manifest.vaults, &mut summary).await?;
        apply_services(session, &manifest.services, plans, &mut summary).await?;
        apply_agents(session, &manifest.agents, &mut summary).await?;
        apply_grants(
            session,
            &manifest.grants,
            args.restore_revoked,
            &mut summary,
        )
        .await?;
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

fn service_name(wanted: &ServiceAddArgs) -> String {
    format!("{}/{}", wanted.vault, wanted.slug)
}

/// Decides what to do about every Service, and asks the server what each edit costs. Saves
/// nothing.
async fn plan_services(session: &Session, manifest: &Manifest) -> Result<Vec<ServicePlan>, String> {
    let mut plans = Vec::with_capacity(manifest.services.len());
    if manifest.services.is_empty() {
        return Ok(plans);
    }
    let vaults = session.call_json(Method::GET, "/vaults", None).await?;
    let vault_exists = |slug: &str| {
        let mut vaults = vaults["vaults"].as_array().into_iter().flatten();
        vaults.any(|v| v["slug"] == slug)
    };
    let mut names = std::collections::HashSet::new();
    for ms in &manifest.services {
        if !names.insert((&ms.vault, &ms.slug)) {
            return Err(format!(
                "the manifest lists the Service {} more than once",
                printable(&service_name(ms))
            ));
        }
        let new_vault = manifest.vaults.iter().any(|v| v.slug == ms.vault);
        if new_vault && !vault_exists(&ms.vault) {
            plans.push(ServicePlan::Create);
            continue;
        }
        let v = session.resolve_vault(&ms.vault).await?;
        let vid = id_of(&v, "vault")?;
        let listed = session
            .call_json(Method::GET, &format!("/vaults/{vid}/services"), None)
            .await?;
        let existing = listed["services"]
            .as_array()
            .and_then(|arr| arr.iter().find(|s| s["slug"] == ms.slug));
        plans.push(match existing {
            Some(service) => plan_edit(session, ms, service.clone()).await?,
            None => ServicePlan::Create,
        });
    }
    Ok(plans)
}

/// The hosts and path prefix of an existing Service follow the manifest.
///
/// An existing OAuth Service that has no upstream tokens yet also gets the manifest's OAuth
/// client, which replaces one registered earlier. No other secret in the manifest is sent for a
/// Service that exists.
async fn plan_edit(
    session: &Session,
    ms: &ServiceAddArgs,
    service: Value,
) -> Result<ServicePlan, String> {
    let mut patch = Map::new();
    let mut changes = Vec::new();
    if ms.service_kind == "http_upstream" {
        let mut proxy_patch = Map::new();
        if !ms.allowed_hosts.is_empty() {
            let current_hosts: Vec<&str> = service["allowed_hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let desired_hosts: Vec<String> = ms
                .allowed_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            if current_hosts != desired_hosts {
                proxy_patch.insert("allowed_hosts".into(), json!(ms.allowed_hosts));
                changes.push("allowed_hosts");
            }
        }
        if let Some(prefix) = &ms.path_prefix
            && service["path_prefix"].as_str() != Some(prefix.as_str())
        {
            proxy_patch.insert("path_prefix".into(), json!(prefix));
            changes.push("path_prefix");
        }
        if !proxy_patch.is_empty() {
            patch.insert("proxy_config".into(), Value::Object(proxy_patch));
        }
    }
    if needs_enrollment(&service)
        && ms.oauth_client_id_env.is_some()
        && let Some(oauth_client) = build_oauth_client_payload(ms)?
    {
        patch.insert("oauth_client".into(), oauth_client);
        changes.push("oauth_client");
    }
    if patch.is_empty() {
        return Ok(ServicePlan::Keep { service });
    }
    let mut patch = Value::Object(patch);
    let sid = id_of(&service, "service")?;
    let preview = session
        .call_json(
            Method::POST,
            &format!("/services/{sid}/edit-preview"),
            Some(&without_client_secret(&patch)),
        )
        .await?;
    let impact: EditImpact = serde_json::from_value(preview).map_err(|_| {
        format!(
            "the server did not say what editing {} costs; nothing was saved",
            printable(&service_name(ms))
        )
    })?;
    patch["expected_service_revision"] = json!(impact.service_revision);
    Ok(ServicePlan::Edit {
        service,
        patch,
        edit: ServiceEdit {
            service: service_name(ms),
            changes,
            impact,
        },
    })
}

/// `patch` as a preview gets it, which only has to know whether there is a client secret.
fn without_client_secret(patch: &Value) -> Value {
    let mut preview = patch.clone();
    let client = preview.get_mut("oauth_client");
    if let Some(client) = client.and_then(Value::as_object_mut)
        && client.remove("client_secret").is_some()
    {
        client.insert("client_secret_withheld".into(), json!(true));
    }
    preview
}

fn needs_enrollment(service: &Value) -> bool {
    service["auth_mode"] == "oauth21" && !service["has_credential"].as_bool().unwrap_or(false)
}

impl EditImpact {
    /// What saving takes away, if anything.
    fn losses(&self) -> Vec<String> {
        let count = |n: u64, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        let mut losses = Vec::new();
        if self.oauth_client_cleared {
            losses.push("deletes its stored Credentials, including the static OAuth client".into());
        } else if self.credentials_invalidated {
            losses.push("deletes its stored Credential, which has to be set up again".into());
        }
        if self.active_leases_revoked > 0 {
            let leases = count(self.active_leases_revoked, "active Lease");
            losses.push(format!("revokes {leases}"));
        }
        if self.pending_approvals_expired > 0 {
            let requests = count(self.pending_approvals_expired, "pending Approval Request");
            losses.push(format!("expires {requests}"));
        }
        if self.oauth_flows_cleared {
            losses.push("cancels the OAuth 2.1 enrollment in progress".into());
        }
        if self.discovered_tools_cleared {
            losses.push("clears its discovered tools until they are synced again".into());
        }
        losses
    }
}

impl ServiceEdit {
    fn describe(&self) -> String {
        let name = printable(&self.service);
        let mut out = format!("update {name} ({})", self.changes.join(", "));
        if self.impact.hosts_widened {
            out.push_str("\n  - lets it reach a host it cannot reach now");
        }
        for loss in self.impact.losses() {
            out.push_str("\n  - ");
            out.push_str(&loss);
        }
        out
    }
}

fn show_plans(
    cfg: &RemoteConfig,
    wanted: &[ServiceAddArgs],
    plans: &[ServicePlan],
) -> Result<(), String> {
    if cfg.json {
        let services: Vec<Value> = wanted
            .iter()
            .zip(plans)
            .map(|(ms, plan)| match plan {
                ServicePlan::Create => json!({ "service": service_name(ms), "action": "create" }),
                ServicePlan::Keep { .. } => {
                    json!({ "service": service_name(ms), "action": "none" })
                }
                ServicePlan::Edit { edit, .. } => {
                    let mut edit = json!(edit);
                    edit["action"] = json!("update");
                    edit
                }
            })
            .collect();
        return emit_json(&json!({ "dry_run": true, "services": services }));
    }
    for (ms, plan) in wanted.iter().zip(plans) {
        let name = printable(&service_name(ms));
        match plan {
            ServicePlan::Create => println!("create {name}"),
            ServicePlan::Keep { .. } => println!("keep {name}"),
            ServicePlan::Edit { edit, .. } => println!("{}", edit.describe()),
        }
    }
    println!("Dry run: nothing was saved. Only the manifest's Services were checked.");
    Ok(())
}

/// Warns about every edit that takes something away, and asks on a terminal. Without one, the
/// manifest is applied as written.
fn accept_edits(plans: &[ServicePlan], yes: bool) -> Result<(), String> {
    use std::io::IsTerminal;
    let costly: Vec<_> = plans
        .iter()
        .filter_map(|plan| match plan {
            ServicePlan::Edit { edit, .. } if !edit.impact.losses().is_empty() => Some(edit),
            _ => None,
        })
        .collect();
    if costly.is_empty() {
        return Ok(());
    }
    for edit in costly {
        eprintln!("warning: {}", edit.describe());
    }
    if yes || !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Ok(());
    }
    let accepted = ask_to_apply(&mut std::io::stdin().lock(), &mut std::io::stderr())
        .map_err(|e| format!("could not read an answer: {e}"))?;
    if accepted {
        Ok(())
    } else {
        Err("nothing was saved".into())
    }
}

/// Creates missing Services and saves the planned edits, each only if the Service is still the
/// one that was planned for.
async fn apply_services(
    session: &Session,
    wanted: &[ServiceAddArgs],
    plans: Vec<ServicePlan>,
    summary: &mut Summary,
) -> Result<(), String> {
    for (ms, plan) in wanted.iter().zip(plans) {
        let pending = match plan {
            ServicePlan::Create => {
                let v = session.resolve_vault(&ms.vault).await?;
                let path = format!("/vaults/{}/services", id_of(&v, "vault")?);
                let payload = build_service_payload(ms)?;
                let created = session
                    .call_json(Method::POST, &path, Some(&payload))
                    .await?;
                summary.services_created += 1;
                needs_enrollment(&created["service"])
            }
            ServicePlan::Keep { service } => {
                summary.services_existing += 1;
                needs_enrollment(&service)
            }
            ServicePlan::Edit {
                service,
                patch,
                edit,
            } => {
                let path = format!("/services/{}", id_of(&service, "service")?);
                let saved = session
                    .call_json(Method::PATCH, &path, Some(&patch))
                    .await?;
                summary.services_updated += 1;
                summary.services_existing += 1;
                summary.service_edits.push(edit);
                needs_enrollment(&saved["service"])
            }
        };
        if pending {
            summary.oauth_pending.push(service_name(ms));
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
