//! Declarative, idempotent setup of a running MAST instance (`mast apply -f manifest.json`).

use std::path::Path;

use mast_core::CredentialKind;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::grant_plan::ask_to_apply;
use crate::remote::{
    GrantSave, OAuthClient, ServiceAddArgs, VaultCreateArgs, build_vault_payload, deny, find_grant,
    new_service, oauth_client, save_grant,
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
    approval_mode: Option<String>,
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
    invalidated_credential_kinds: Vec<CredentialKind>,
    oauth_client_cleared: bool,
    oauth_client_secret_cleared: bool,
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

/// The changes to an existing Service.
struct ServicePatch {
    proxy_config: Option<Value>,
    oauth_client: Option<OAuthClient>,
}

/// How a request carries the secret of an OAuth client.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum SentSecret<'a> {
    ClientSecret(&'a str),
    /// For a preview, which only has to know that there is one.
    ClientSecretWithheld(bool),
}

#[derive(Serialize)]
struct SentClient<'a> {
    #[serde(flatten)]
    fields: &'a Map<String, Value>,
    #[serde(flatten)]
    secret: Option<SentSecret<'a>>,
}

/// The body of a `PATCH` or its preview. Borrows everything, so that sending a secret is the
/// only time it leaves its [`mast_core::SecretString`].
#[derive(Serialize)]
struct SentPatch<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    proxy_config: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth_client: Option<SentClient<'a>>,
    expected_service_revision: &'a str,
}

impl ServicePatch {
    fn body<'a>(
        &'a self,
        expected_service_revision: &'a str,
        secret: impl Fn(&'a OAuthClient) -> Option<SentSecret<'a>>,
    ) -> SentPatch<'a> {
        SentPatch {
            proxy_config: self.proxy_config.as_ref(),
            oauth_client: self.oauth_client.as_ref().map(|client| SentClient {
                fields: &client.fields,
                secret: secret(client),
            }),
            expected_service_revision,
        }
    }

    /// Asks what saving this would cost the Service at `revision`. Does not send the client
    /// secret.
    async fn preview(&self, session: &Session, id: &str, revision: &str) -> Result<Value, String> {
        let body = self.body(revision, |client| {
            let withheld = SentSecret::ClientSecretWithheld(true);
            client.secret.as_ref().map(|_| withheld)
        });
        let path = format!("/services/{id}/edit-preview");
        session
            .call_with_secrets(Method::POST, &path, &body, &self.secrets())
            .await
    }

    /// Saves this, unless the Service is not at `revision` anymore.
    async fn save(&self, session: &Session, id: &str, revision: &str) -> Result<Value, String> {
        let body = self.body(revision, |client| {
            let secret = client.secret.as_ref()?;
            Some(SentSecret::ClientSecret(secret.expose_secret()))
        });
        let path = format!("/services/{id}");
        session
            .call_with_secrets(Method::PATCH, &path, &body, &self.secrets())
            .await
    }

    /// What the server's messages must not repeat.
    fn secrets(&self) -> Vec<&str> {
        let client = self.oauth_client.iter();
        client.flat_map(OAuthClient::secrets).collect()
    }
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
        patch: ServicePatch,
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
    let mut manifest: Manifest = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid manifest JSON at line {} column {}",
            e.line(),
            e.column()
        )
    })?;

    // The server trims these too, so that they name the same Vaults and Services everywhere.
    let vaults = manifest.vaults.iter_mut().map(|vault| &mut vault.slug);
    let services = manifest.services.iter_mut();
    for name in vaults.chain(services.flat_map(|s| [&mut s.vault, &mut s.slug])) {
        *name = name.trim().to_owned();
    }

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

/// The Vaults or Services in a list from the server, called `kind`. An error if it is not a
/// list, or if anything in it cannot be identified: what is missing from it gets created.
fn listed<'a>(answer: &'a Value, kind: &str) -> Result<&'a [Value], String> {
    let named = |item: &Value| {
        ["id", "slug"].iter().all(|key| {
            let text = item[key].as_str();
            text.is_some_and(|text| !text.trim().is_empty())
        })
    };
    answer[kind]
        .as_array()
        .filter(|items| items.iter().all(named))
        .map(Vec::as_slice)
        .ok_or_else(|| format!("the server sent an invalid list of {kind}"))
}

/// Creates missing Vaults and updates the name and host policy of existing ones.
async fn apply_vaults(
    session: &Session,
    wanted: &[VaultCreateArgs],
    summary: &mut Summary,
) -> Result<(), String> {
    let existing_vaults = session.call_json(Method::GET, "/vaults", None).await?;
    let existing_vaults = listed(&existing_vaults, "vaults")?;
    for mv in wanted {
        if let Some(found) = existing_vaults.iter().find(|v| v["slug"] == mv.slug) {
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
    let vaults = listed(&vaults, "vaults")?;
    let vault_exists = |slug: &str| vaults.iter().any(|v| v["slug"] == slug);
    // By Vault ID, because a Vault can be named by its ID or its slug. One that the manifest
    // creates has no ID yet, and only its slug to go by.
    let mut seen = std::collections::HashSet::new();
    for ms in &manifest.services {
        let new_vault = manifest.vaults.iter().any(|v| v.slug == ms.vault);
        let vault = if new_vault && !vault_exists(&ms.vault) {
            None
        } else {
            Some(session.resolve_vault(&ms.vault).await?)
        };
        let vid = vault.as_ref().map(|v| id_of(v, "vault")).transpose()?;
        let key = (vid.is_some(), vid.unwrap_or(&ms.vault).to_owned());
        if !seen.insert((key, &ms.slug)) {
            return Err(format!(
                "the manifest lists the Service {} more than once",
                printable(&service_name(ms))
            ));
        }
        let Some(vid) = vid else {
            plans.push(ServicePlan::Create);
            continue;
        };
        let services = session
            .call_json(Method::GET, &format!("/vaults/{vid}/services"), None)
            .await?;
        let mut services = listed(&services, "services")?.iter();
        plans.push(match services.find(|s| s["slug"] == ms.slug) {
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
    let mut patch = ServicePatch {
        proxy_config: None,
        oauth_client: None,
    };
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
            patch.proxy_config = Some(Value::Object(proxy_patch));
        }
    }
    if needs_enrollment(&service)
        && ms.oauth_client_id_env.is_some()
        && let Some(client) = oauth_client(ms)?
    {
        patch.oauth_client = Some(client);
        changes.push("oauth_client");
    }
    if changes.is_empty() {
        return Ok(ServicePlan::Keep { service });
    }
    // The changes were worked out from `service`, so they are for that revision and no other.
    let name = printable(&service_name(ms));
    let revision = service["service_revision"]
        .as_str()
        .filter(|revision| !revision.trim().is_empty())
        .ok_or_else(|| format!("missing revision of the Service {name}; nothing was saved"))?;
    let preview = patch
        .preview(session, id_of(&service, "service")?, revision)
        .await
        .map_err(|e| format!("could not preview the edit of {name}, so nothing was saved: {e}"))?;
    let impact = EditImpact::parse(preview).ok_or_else(|| {
        format!("the server did not say what editing {name} costs; nothing was saved")
    })?;
    if impact.service_revision != revision {
        return Err(format!(
            "the Service {name} changed while the manifest was compared with it; nothing was \
             saved. Run the command again"
        ));
    }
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

fn needs_enrollment(service: &Value) -> bool {
    service["auth_mode"] == "oauth21" && !service["has_credential"].as_bool().unwrap_or(false)
}

fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Oauth21Tokens => "OAuth 2.1 tokens",
        CredentialKind::Oauth21Client => "static OAuth client",
        CredentialKind::StaticSecret => "static secret",
        CredentialKind::SshCaKey => "SSH CA key",
        CredentialKind::GenericLogin => "generic login",
    }
}

impl EditImpact {
    /// `None` if anything is missing, mistyped or contradictory.
    fn parse(preview: Value) -> Option<Self> {
        let impact: Self = serde_json::from_value(preview).ok()?;
        let kinds = &impact.invalidated_credential_kinds;
        let consistent = !impact.service_revision.trim().is_empty()
            && impact.credentials_invalidated != kinds.is_empty()
            && impact.oauth_client_cleared == kinds.contains(&CredentialKind::Oauth21Client)
            // A deleted client is not one that lost its secret.
            && !(impact.oauth_client_cleared && impact.oauth_client_secret_cleared);
        consistent.then_some(impact)
    }

    /// Everything a User has to know before saving, if there is anything.
    fn effects(&self) -> Vec<String> {
        let count = |n: u64, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
        let mut effects = Vec::new();
        if self.hosts_widened {
            effects.push("lets it reach a host it cannot reach now".into());
        }
        for kind in &self.invalidated_credential_kinds {
            effects.push(format!("deletes its stored {}", kind_name(*kind)));
        }
        if self.oauth_client_secret_cleared {
            let effect = "deletes the client secret of its static OAuth client, which becomes a \
                          public client";
            effects.push(effect.into());
        }
        if self.active_leases_revoked > 0 {
            let leases = count(self.active_leases_revoked, "active Lease");
            effects.push(format!("revokes {leases}"));
        }
        if self.pending_approvals_expired > 0 {
            let requests = count(self.pending_approvals_expired, "pending Approval Request");
            effects.push(format!("expires {requests}"));
        }
        if self.oauth_flows_cleared {
            effects.push("cancels the OAuth 2.1 enrollment in progress".into());
        }
        if self.discovered_tools_cleared {
            effects.push("clears its discovered tools until they are synced again".into());
        }
        effects
    }
}

impl ServiceEdit {
    fn describe(&self) -> String {
        let name = printable(&self.service);
        let mut out = format!("update {name} ({})", self.changes.join(", "));
        for effect in self.impact.effects() {
            out.push_str("\n  - ");
            out.push_str(&effect);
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

/// Warns about every edit that takes something away or reaches a new host, and asks on a terminal. Without one, the
/// manifest is applied as written.
fn accept_edits(plans: &[ServicePlan], yes: bool) -> Result<(), String> {
    use std::io::IsTerminal;
    let notable: Vec<_> = plans
        .iter()
        .filter_map(|plan| match plan {
            ServicePlan::Edit { edit, .. } if !edit.impact.effects().is_empty() => Some(edit),
            _ => None,
        })
        .collect();
    if notable.is_empty() {
        return Ok(());
    }
    for edit in notable {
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
                let service = new_service(ms)?;
                let created = service.create(session, id_of(&v, "vault")?).await?;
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
                let sid = id_of(&service, "service")?;
                let revision = &edit.impact.service_revision;
                let saved = patch.save(session, sid, revision).await?;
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
                if let Some(mode) = &r.approval_mode {
                    obj["approval_mode"] = json!(mode);
                }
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
