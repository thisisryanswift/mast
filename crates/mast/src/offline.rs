//! Offline commands operating directly on the SQLite database and host key file.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use mast_core::*;
use mast_crypto::{
    Argon2KdfParams, AuditArchive, AuditArchiveManifest, AuditArchiveSummary, AuditCheckpointClaim,
    AuditSigningKey, AuditVerifyingKey, EnvelopeAad, Key256, PqRecoveryKeypair, SealedRecord,
    VaultKeyRing, decrypt_record, default_audit_signing_key_path, seal_recovery_kit,
    unseal_recovery_kit, wrap_vault_key_with_host_key, wrap_vault_key_with_password,
};
use mast_server::audit_verify::{
    CheckpointVerificationMode, ExpectedCheckpoint, verify_store_audit_chain_with_mode,
    verify_store_audit_chain_with_options,
};
use mast_server::routes::audit::live_checkpoint_dto;
use mast_server::vault_keys::{self, AdminBootstrap};
use mast_store::traits::AuditCutoff;
use mast_store::{
    AuditRepo, CredentialRepo, MfaRepo, ServiceRepo, SqliteStore, UserRepo, VaultRepo,
};
use serde_json::json;

use crate::{open_store, read_secret_env};

const SUITE: CryptoSuiteId = CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1;

fn load_host_key(path: &Path) -> Result<Key256, String> {
    mast_crypto::load_or_create_host_key(path).map_err(|e| format!("{e} ({})", path.display()))
}

pub fn resolve_audit_signing_key_path(override_path: Option<PathBuf>, db: &Path) -> PathBuf {
    override_path.unwrap_or_else(|| default_audit_signing_key_path(db))
}

fn load_or_create_audit_signing_key(
    override_path: Option<&Path>,
    db: &Path,
) -> Result<(PathBuf, AuditSigningKey), String> {
    let path = resolve_audit_signing_key_path(override_path.map(Path::to_path_buf), db);
    let key = mast_crypto::load_or_create_audit_signing_key(&path)
        .map_err(|e| format!("{e} ({})", path.display()))?;
    Ok((path, key))
}

fn load_existing_audit_signing_key(
    override_path: Option<&Path>,
    db: &Path,
) -> Result<(PathBuf, AuditSigningKey), String> {
    let path = resolve_audit_signing_key_path(override_path.map(Path::to_path_buf), db);
    let key = mast_crypto::load_audit_signing_key(&path)
        .map_err(|e| format!("{e} ({})", path.display()))?;
    Ok((path, key))
}

pub fn default_archive_manifest_path(archive_path: &Path) -> PathBuf {
    let mut os = archive_path.as_os_str().to_os_string();
    os.push(".manifest.json");
    PathBuf::from(os)
}

fn create_private(path: &Path) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|e| {
        format!(
            "could not create {} (refusing to overwrite): {e}",
            path.display()
        )
    })
}

fn write_private(path: &Path, contents: &str) -> Result<(), String> {
    let mut file = create_private(path)?;
    file.write_all(contents.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("could not write {}: {e}", path.display()))
}

struct KitFiles {
    public_key: String,
    kit_path: PathBuf,
    secret_path: Option<PathBuf>,
}

/// Seals `vault_key` into a kit, records the `pq_recovery` wrapper, and writes files.
async fn export_kit(
    store: &SqliteStore,
    vault: &Vault,
    vault_key: &Key256,
    recipient: Option<String>,
    out_dir: &Path,
) -> Result<KitFiles, String> {
    let (public_key, secret) = match recipient {
        Some(public) => (public, None),
        None => {
            let keypair = PqRecoveryKeypair::generate();
            (keypair.public_key.clone(), Some(keypair.secret_key))
        }
    };
    let kek_version =
        u32::try_from(vault.kek_version).map_err(|_| "invalid kek_version".to_owned())?;
    let kit = seal_recovery_kit(&vault.id, kek_version, vault_key, &public_key)
        .map_err(|e| e.to_string())?;
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("could not create {}: {e}", out_dir.display()))?;
    let stamp = now_ms();
    let kit_path = out_dir.join(format!("mast-recovery-{}-{stamp}.kit", vault.slug));
    write_private(&kit_path, &kit)?;
    let secret_path = match &secret {
        Some(secret) => {
            let path = out_dir.join(format!("mast-recovery-{}-{stamp}.secret", vault.slug));
            write_private(&path, &format!("{}\n", secret.expose_secret()))?;
            Some(path)
        }
        None => None,
    };
    let wrapper = VaultKeyWrapper {
        id: VaultKeyWrapperId::new(),
        vault_id: vault.id.clone(),
        user_id: None,
        wrapper_kind: WrapperKind::PqRecovery,
        suite_id: SUITE,
        kek_version: vault.kek_version,
        kdf_params_json: Some(json!({ "recipient_public_key": public_key }).to_string()),
        wrapped_vk: kit.into_bytes(),
        created_at: stamp,
    };
    let exported = AuditRecord::RecoveryKitExportedOffline {
        vault,
        generated_keypair: secret.is_some(),
    }
    .at(now_ms());
    store
        .add_vault_key_wrapper_with_audit(&wrapper, exported)
        .await
        .map_err(|e| e.to_string())?;
    Ok(KitFiles {
        public_key,
        kit_path,
        secret_path,
    })
}

fn print_kit(files: &KitFiles) {
    println!("  Recovery Kit suite:  {}", SUITE.as_str());
    println!(
        "  Recipient public key: {}…",
        &files.public_key[..files.public_key.len().min(48)]
    );
    println!("  Armored kit:          {}", files.kit_path.display());
    if let Some(secret) = &files.secret_path {
        println!(
            "  Recovery secret key:  {} (0600; move it offline, it is shown nowhere else)",
            secret.display()
        );
    }
}

pub struct InitArgs {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password_env: String,
    pub db: PathBuf,
    pub host_key: PathBuf,
    pub audit_signing_key: Option<PathBuf>,
    pub recovery_dir: Option<PathBuf>,
}

pub async fn init(args: InitArgs) -> Result<(), String> {
    let password = read_secret_env(&args.password_env)?;
    let store = open_store(&args.db).await?;
    let host_key = load_host_key(&args.host_key)?;
    let (audit_key_path, audit_key) =
        load_or_create_audit_signing_key(args.audit_signing_key.as_deref(), &args.db)?;
    let keyring = VaultKeyRing::new();
    let (user, vault) = vault_keys::bootstrap_admin(
        &store,
        &host_key,
        &keyring,
        AdminBootstrap {
            username: &args.username.trim().to_ascii_lowercase(),
            display_name: &args.display_name,
            email: args.email.as_deref(),
            password: &password,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    // Per-User hybrid ML-KEM-768 + X25519 keypair for Shared / Team Vaults (ADR-0006).
    vault_keys::ensure_user_pq_key(&store, &user.id, &password, mast_core::now_ms())
        .await
        .map_err(|e| e.to_string())?;
    let vault_key = keyring.get(&vault.id).map_err(|e| e.to_string())?;
    let out_dir = args.recovery_dir.unwrap_or_else(|| {
        args.db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });
    let files = export_kit(&store, &vault, &vault_key, None, &out_dir).await?;
    println!("MAST initialized.");
    println!("  Admin user:     {} ({})", user.username, user.id);
    println!(
        "  Default vault:  {} (auto_unlock, host-sealed)",
        vault.slug
    );
    println!("  Database:       {}", args.db.display());
    println!("  Host key:       {}", args.host_key.display());
    println!(
        "  Audit key:      {} (key_id {}…)",
        audit_key_path.display(),
        &audit_key.key_id()[..16]
    );
    print_kit(&files);
    Ok(())
}

async fn audit_store(db: &Path) -> Result<SqliteStore, String> {
    if !std::fs::metadata(db).is_ok_and(|meta| meta.is_file()) {
        return Err(format!("database {} does not exist", db.display()));
    }
    open_store(db).await
}

pub fn audit_export_key(
    db: &Path,
    audit_signing_key: Option<&Path>,
    out: Option<&Path>,
    _json: bool,
) -> Result<(), String> {
    let (_, signer) = load_existing_audit_signing_key(audit_signing_key, db)?;
    let doc = signer.verifying_key().to_document();
    let rendered = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        }
        write_private(out_path, &format!("{rendered}\n"))?;
    }
    println!("{rendered}");
    Ok(())
}

pub async fn audit_checkpoint(
    db: &Path,
    audit_signing_key: Option<&Path>,
    out: Option<&Path>,
    _json: bool,
) -> Result<(), String> {
    let store = audit_store(db).await?;
    let result = async {
        let (_, signer) = load_or_create_audit_signing_key(audit_signing_key, db)?;
        let preflight = verify_store_audit_chain_with_mode(
            &store,
            CheckpointVerificationMode::IfPresent {
                expected_key: Some(signer.verifying_key()),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        if !preflight.report.valid {
            return Err(format!(
                "cannot create a checkpoint: Audit Log failed verification at seq {}",
                preflight.report.first_invalid_seq.unwrap_or_default()
            ));
        }
        let (head_seq, head_hash) = preflight
            .verified_head
            .ok_or_else(|| "cannot create a checkpoint: Audit Log has no events".to_owned())?;
        let live = match store
            .latest_live_audit_checkpoint()
            .await
            .map_err(|e| e.to_string())?
        {
            Some(existing) if existing.seq == head_seq => {
                if existing.event_hash != head_hash
                    || existing.signature.suite_id != signer.suite_id()
                    || existing.signature.key_id != signer.key_id()
                    || existing.signature.public_key != signer.verifying_key().public_key()
                {
                    return Err(
                        "conflicting live audit checkpoint already exists at current head".into(),
                    );
                }
                existing
            }
            _ => {
                let signed_at = now_ms();
                let signature = signer
                    .sign_live_checkpoint(head_seq, &head_hash, signed_at)
                    .map_err(|e| e.to_string())?;
                let live = LiveAuditCheckpoint {
                    seq: head_seq,
                    event_hash: head_hash,
                    signature,
                };
                store
                    .record_live_audit_checkpoint(None, &live)
                    .await
                    .map_err(|e| e.to_string())?;
                live
            }
        };
        let dto = live_checkpoint_dto(&live);
        let rendered = serde_json::to_string_pretty(&dto).map_err(|e| e.to_string())?;
        if let Some(out_path) = out {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
            }
            write_private(out_path, &format!("{rendered}\n"))?;
        }
        println!("{rendered}");
        Ok(())
    }
    .await;
    store.close().await;
    result
}

pub fn verify_archive(
    file: &Path,
    manifest: Option<&Path>,
    verifying_key: Option<&Path>,
    prev: Option<&str>,
    start: Option<i64>,
    sha256: Option<&str>,
    end: Option<i64>,
) -> Result<(), String> {
    let pinned_vk = verifying_key
        .map(AuditVerifyingKey::load_from_file)
        .transpose()
        .map_err(|e| e.to_string())?;
    let reader =
        BufReader::new(File::open(file).map_err(|e| format!("could not open archive: {e}"))?);
    let summary =
        mast_crypto::verify_audit_archive(reader, prev, start).map_err(|e| e.to_string())?;
    summary
        .check_completion(sha256, end)
        .map_err(|e| e.to_string())?;

    let default_manifest = default_archive_manifest_path(file);
    let resolved_manifest = if let Some(explicit) = manifest {
        Some(explicit.to_path_buf())
    } else if pinned_vk.is_some() || default_manifest.exists() {
        Some(default_manifest)
    } else {
        None
    };

    let mut output = json!(summary);
    output["valid"] = json!(true);
    if let Some(manifest_path) = resolved_manifest {
        let raw_manifest = std::fs::read_to_string(&manifest_path).map_err(|e| {
            format!(
                "could not read archive manifest {}: {e}",
                manifest_path.display()
            )
        })?;
        let parsed_manifest: AuditArchiveManifest = serde_json::from_str(&raw_manifest)
            .map_err(|_| format!("invalid archive manifest {}", manifest_path.display()))?;
        parsed_manifest
            .verify(&summary, pinned_vk.as_ref())
            .map_err(|e| e.to_string())?;
        output["signature_valid"] = json!(true);
        output["suite_id"] = json!(parsed_manifest.suite_id.as_str());
        output["key_id"] = json!(parsed_manifest.key_id);
        output["archived_at"] = json!(parsed_manifest.archived_at);
    } else {
        output["signature_valid"] = json!(null);
    }
    println!("{output}");
    Ok(())
}

pub async fn audit_archive(
    db: &Path,
    audit_signing_key: Option<&Path>,
    out: &Path,
    manifest: Option<&Path>,
    days: Option<u64>,
    before_seq: Option<i64>,
    vacuum: bool,
) -> Result<(), String> {
    let cutoff = match (days, before_seq) {
        (None, Some(seq)) => AuditCutoff::BeforeSeq(seq),
        (Some(days), None) => {
            let age = days
                .checked_mul(86_400_000)
                .and_then(|n| i64::try_from(n).ok())
                .ok_or("day count is too large")?;
            AuditCutoff::BeforeTime(now_ms() - age)
        }
        _ => return Err("specify one archive cutoff".into()),
    };
    let manifest_path = manifest
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_archive_manifest_path(out));
    if manifest_path == out {
        return Err("manifest path must differ from archive output path".into());
    }
    let store = audit_store(db).await?;
    let result = async {
        let (_, signer) = load_or_create_audit_signing_key(audit_signing_key, db)?;
        archive_prefix(&store, &signer, out, &manifest_path, cutoff, vacuum).await
    }
    .await;
    store.close().await;
    result
}

fn publish_atomic_file(target: &Path, contents: &[u8]) -> Result<(), String> {
    let mut partial = target.as_os_str().to_owned();
    partial.push(format!(".partial.{}", std::process::id()));
    let partial_path = Path::new(&partial);
    let mut file = create_private(partial_path)?;
    let written = file
        .write_all(contents)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("could not write {}: {e}", partial_path.display()))
        .and_then(|()| {
            std::fs::hard_link(partial_path, target).map_err(|e| {
                format!(
                    "could not publish {} without overwriting: {e}",
                    target.display()
                )
            })
        });
    drop(file);
    let cleanup = std::fs::remove_file(partial_path).map_err(|e| {
        format!(
            "could not remove partial file {}: {e}",
            partial_path.display()
        )
    });
    written?;
    cleanup
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("directory sync failed for {}: {e}", parent.display()))
}

async fn archive_prefix(
    store: &dyn AuditRepo,
    signer: &AuditSigningKey,
    out: &Path,
    manifest_path: &Path,
    cutoff: AuditCutoff,
    vacuum: bool,
) -> Result<(), String> {
    let preflight = verify_store_audit_chain_with_mode(
        store,
        CheckpointVerificationMode::IfPresent {
            expected_key: Some(signer.verifying_key()),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    if !preflight.report.valid {
        return Err(format!(
            "cannot archive Audit Log: chain or checkpoint verification failed at seq {}",
            preflight.report.first_invalid_seq.unwrap_or_default()
        ));
    }
    let checkpoint = store
        .latest_audit_checkpoint()
        .await
        .map_err(|e| e.to_string())?;
    let (after, previous) = match checkpoint {
        Some(cp) => (cp.seq, cp.event_hash),
        None => (0, AUDIT_GENESIS_PREV_HASH.to_vec()),
    };
    let archive = AuditArchive::new(after, previous).map_err(|e| e.to_string())?;
    if store
        .min_audit_seq()
        .await
        .map_err(|e| e.to_string())?
        .is_some_and(|seq| seq <= after)
    {
        return Err("unexpected Audit Event before the live segment".into());
    }
    let Some(target) = store
        .audit_archive_target(cutoff)
        .await
        .map_err(|e| e.to_string())?
    else {
        println!("{}", json!({ "archived_count": 0 }));
        return Ok(());
    };
    if std::fs::symlink_metadata(out).is_ok() {
        return Err(format!(
            "could not publish {} without overwriting: file already exists",
            out.display()
        ));
    }
    if std::fs::symlink_metadata(manifest_path).is_ok() {
        return Err(format!(
            "could not publish {} without overwriting: file already exists",
            manifest_path.display()
        ));
    }
    // A killed writer may leave a private partial file, never a prefix at the final path.
    let mut partial = out.as_os_str().to_owned();
    partial.push(format!(".partial.{}", std::process::id()));
    let file = create_private(Path::new(&partial))?;
    let published = write_archive(store, archive, after, target, file)
        .await
        .and_then(|summary| {
            std::fs::hard_link(&partial, out).map_err(|e| {
                format!(
                    "could not publish {} without overwriting: {e}",
                    out.display()
                )
            })?;
            Ok(summary)
        });
    std::fs::remove_file(&partial).map_err(|e| format!("could not remove partial archive: {e}"))?;
    let summary = published?;

    let archived_at = now_ms();
    let sig = match signer.sign_archive_checkpoint(
        summary.to_seq,
        &summary.event_hash,
        &summary.archive_sha256,
        archived_at,
    ) {
        Ok(sig) => sig,
        Err(e) => {
            let _ = std::fs::remove_file(out);
            return Err(e.to_string());
        }
    };
    let manifest = AuditArchiveManifest::from_signed_summary(&summary, &sig);
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        let _ = std::fs::remove_file(out);
        e.to_string()
    })?;
    manifest_bytes.push(b'\n');
    if let Err(e) = publish_atomic_file(manifest_path, &manifest_bytes) {
        let _ = std::fs::remove_file(out);
        return Err(e);
    }

    // Persist the new directory entries as well as the files before deleting any rows.
    #[cfg(unix)]
    {
        sync_parent_dir(out)?;
        if manifest_path.parent() != out.parent() {
            sync_parent_dir(manifest_path)?;
        }
    }

    // From here on, keep the durable archive and manifest even in case of an ambiguous commit failure.
    let checkpoint = AuditCheckpoint {
        seq: summary.to_seq,
        event_hash: summary.event_hash.clone(),
        archived_count: summary.archived_count,
        archive_sha256: summary.archive_sha256.clone(),
        archived_at,
        signature: Some(sig.clone()),
    };
    store
        .record_checkpoint_and_prune_audit(&checkpoint)
        .await
        .map_err(|e| e.to_string())?;
    let mut output = json!(summary);
    output["out_path"] = json!(out.to_string_lossy());
    output["manifest_path"] = json!(manifest_path.to_string_lossy());
    output["archived_at"] = json!(archived_at);
    output["suite_id"] = json!(sig.suite_id.as_str());
    output["key_id"] = json!(sig.key_id);
    println!("{output}");
    if vacuum {
        store
            .vacuum_after_archive()
            .await
            .map_err(|e| format!("archive committed but VACUUM failed: {e}"))?;
    }
    Ok(())
}

async fn write_archive(
    store: &dyn AuditRepo,
    mut archive: AuditArchive,
    mut cursor: i64,
    target: i64,
    file: File,
) -> Result<AuditArchiveSummary, String> {
    let mut writer = BufWriter::new(file);
    while cursor < target {
        let events = store
            .list_audit_events_after_seq(cursor, 1000)
            .await
            .map_err(|e| e.to_string())?;
        if events.is_empty() {
            return Err("audit archive target disappeared".into());
        }
        for event in events {
            let line = archive.push(&event).map_err(|e| e.to_string())?;
            writer
                .write_all(line.as_bytes())
                .map_err(|e| format!("archive write failed: {e}"))?;
            cursor = event.seq;
            if cursor == target {
                break;
            }
        }
    }
    writer
        .flush()
        .and_then(|_| writer.get_ref().sync_all())
        .map_err(|e| format!("archive sync failed: {e}"))?;
    archive.finish().map_err(|e| e.to_string())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCheckpointReceiptDto {
    seq: i64,
    event_hash_hex: String,
    kind: String,
    #[serde(default)]
    archive_sha256_hex: Option<String>,
    suite_id: AuditSignatureSuiteId,
    key_id: String,
    public_key: String,
    signature: String,
    signed_at: i64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedCheckpointReceiptDto {
    checkpoint: SignedCheckpointReceiptDto,
}

fn is_lower_hex_len(raw: &str, expected_len: usize) -> bool {
    raw.len() == expected_len && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn load_and_verify_expected_checkpoint(
    path: &Path,
    pinned_vk: &AuditVerifyingKey,
) -> Result<ExpectedCheckpoint, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "could not read expected checkpoint receipt {}: {e}",
            path.display()
        )
    })?;
    let json_val: serde_json::Value = serde_json::from_str(&raw).map_err(|_| {
        format!(
            "invalid expected checkpoint receipt JSON {}",
            path.display()
        )
    })?;
    let dto: SignedCheckpointReceiptDto = if json_val
        .as_object()
        .is_some_and(|obj| obj.contains_key("checkpoint"))
    {
        serde_json::from_value::<WrappedCheckpointReceiptDto>(json_val)
            .map(|w| w.checkpoint)
            .map_err(|_| {
                format!(
                    "invalid expected checkpoint receipt JSON {}",
                    path.display()
                )
            })?
    } else {
        serde_json::from_value(json_val).map_err(|_| {
            format!(
                "invalid expected checkpoint receipt JSON {}",
                path.display()
            )
        })?
    };

    if dto.seq <= 0 || !is_lower_hex_len(&dto.event_hash_hex, AUDIT_HASH_LEN * 2) {
        return Err("expected checkpoint receipt has invalid seq or event_hash_hex".into());
    }
    let event_hash =
        hex::decode(&dto.event_hash_hex).map_err(|_| "invalid event_hash_hex".to_owned())?;
    let kind = AuditCheckpointKind::parse(&dto.kind)
        .ok_or_else(|| "expected checkpoint receipt has unknown kind".to_owned())?;
    let claim = match kind {
        AuditCheckpointKind::Live => {
            if dto.archive_sha256_hex.is_some() {
                return Err(
                    "live checkpoint receipt must not contain archive_sha256_hex".to_owned(),
                );
            }
            AuditCheckpointClaim::live(
                dto.suite_id,
                &dto.key_id,
                dto.seq,
                &event_hash,
                dto.signed_at,
            )
            .map_err(|e| e.to_string())?
        }
        AuditCheckpointKind::Archive => {
            let Some(sha_hex) = &dto.archive_sha256_hex else {
                return Err("archive checkpoint receipt requires archive_sha256_hex".to_owned());
            };
            if !is_lower_hex_len(sha_hex, 64) {
                return Err("archive checkpoint receipt has invalid archive_sha256_hex".to_owned());
            }
            let sha_bytes =
                hex::decode(sha_hex).map_err(|_| "invalid archive_sha256_hex".to_owned())?;
            AuditCheckpointClaim::archive(
                dto.suite_id,
                &dto.key_id,
                dto.seq,
                &event_hash,
                &sha_bytes,
                dto.signed_at,
            )
            .map_err(|e| e.to_string())?
        }
    };
    let receipt_vk = AuditVerifyingKey::parse(&dto.public_key).map_err(|e| e.to_string())?;
    if receipt_vk.suite_id() != dto.suite_id || receipt_vk.key_id() != dto.key_id {
        return Err("expected checkpoint receipt key metadata mismatch".into());
    }
    if &receipt_vk != pinned_vk {
        return Err(
            "expected checkpoint receipt was not signed by the supplied verifying key".into(),
        );
    }
    pinned_vk
        .verify_checkpoint_base64(&claim, &dto.signature)
        .map_err(|e| e.to_string())?;
    Ok(ExpectedCheckpoint {
        seq: dto.seq,
        event_hash,
    })
}

pub async fn audit_verify(
    db: &Path,
    verifying_key: Option<&Path>,
    expect_checkpoint: Option<&Path>,
) -> Result<bool, String> {
    if expect_checkpoint.is_some() && verifying_key.is_none() {
        return Err("--expect-checkpoint requires --verifying-key".into());
    }
    let pinned_vk = verifying_key
        .map(AuditVerifyingKey::load_from_file)
        .transpose()
        .map_err(|e| e.to_string())?;
    let expected_cp = match (expect_checkpoint, pinned_vk.as_ref()) {
        (Some(path), Some(vk)) => Some(load_and_verify_expected_checkpoint(path, vk)?),
        (None, _) => None,
        (Some(_), None) => unreachable!("checked above"),
    };
    let mode = match &pinned_vk {
        Some(vk) => CheckpointVerificationMode::Required(vk),
        None => CheckpointVerificationMode::IfPresent { expected_key: None },
    };
    let store = audit_store(db).await?;
    let result = verify_store_audit_chain_with_options(&store, mode, expected_cp.as_ref()).await;
    store.close().await;
    let result = result.map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    let report = result.report;
    if report.valid {
        eprintln!("audit chain OK: {} event(s) verified", report.checked_count);
    } else if let (Some(expected), Some(latest_archive_seq)) =
        (expected_cp.as_ref(), result.checkpoint_seq)
        && expected.seq < latest_archive_seq
    {
        eprintln!(
            "AUDIT CHAIN TAMPERED: expected checkpoint seq {} precedes latest archive boundary seq {} (a fresh post-archive checkpoint receipt is required once archiving passes an older receipt)",
            expected.seq, latest_archive_seq
        );
    } else {
        eprintln!(
            "AUDIT CHAIN TAMPERED: first invalid seq {}",
            report.first_invalid_seq.unwrap_or_default()
        );
    }
    Ok(report.valid)
}

async fn resolve_vault(store: &SqliteStore, raw: &str) -> Result<Vault, String> {
    if let Some(vault) = store
        .get_vault_by_id(&VaultId::from(raw))
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(vault);
    }
    store
        .find_unique_vault_by_slug(raw)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("vault {raw} not found"))
}

pub struct ExportArgs {
    pub vault: String,
    pub db: PathBuf,
    pub host_key: PathBuf,
    pub recipient_public_key: Option<String>,
    pub master_password_env: Option<String>,
    pub out_dir: PathBuf,
}

pub async fn recovery_export(args: ExportArgs) -> Result<(), String> {
    let store = open_store(&args.db).await?;
    let vault = resolve_vault(&store, &args.vault).await?;
    let vault_key = match vault.lock_policy {
        VaultLockPolicy::AutoUnlock => {
            let host_key = load_host_key(&args.host_key)?;
            vault_keys::unwrap_with_host_key(&store, &host_key, &vault).await
        }
        VaultLockPolicy::RamLocked => {
            let env = args
                .master_password_env
                .as_deref()
                .ok_or("ram_locked vaults require --master-password-env")?;
            vault_keys::unwrap_with_password(&store, &vault, &read_secret_env(env)?).await
        }
    }
    .map_err(|e| e.to_string())?;
    let files = export_kit(
        &store,
        &vault,
        &vault_key,
        args.recipient_public_key,
        &args.out_dir,
    )
    .await?;
    println!("Recovery Kit exported for vault {}.", vault.slug);
    print_kit(&files);
    Ok(())
}

pub struct RestoreArgs {
    pub kit: PathBuf,
    pub secret_env: String,
    pub db: PathBuf,
    pub host_key: PathBuf,
    pub new_master_password_env: Option<String>,
}

pub async fn recovery_restore(args: RestoreArgs) -> Result<(), String> {
    let armored = std::fs::read_to_string(&args.kit)
        .map_err(|e| format!("could not read {}: {e}", args.kit.display()))?;
    let secret = read_secret_env(&args.secret_env)?;
    // Tolerate surrounding whitespace (e.g. extra trailing newlines from copy/paste).
    let recovered = unseal_recovery_kit(armored.trim(), &secret).map_err(|e| e.to_string())?;
    let store = open_store(&args.db).await?;
    let vault = store
        .get_vault_by_id(&recovered.vault_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("vault {} is not in this database", recovered.vault_id))?;
    if i64::from(recovered.kek_version) != vault.kek_version {
        return Err("recovery kit kek_version does not match the vault".into());
    }
    // Prove the recovered key against stored ciphertext before trusting it.
    let mut verified_credentials = 0;
    for service in store
        .list_services_for_vault(&vault.id)
        .await
        .map_err(|e| e.to_string())?
    {
        for credential in store
            .list_credentials_for_service(&service.id)
            .await
            .map_err(|e| e.to_string())?
        {
            let aad = EnvelopeAad::for_credential(&credential).map_err(|e| e.to_string())?;
            let sealed = SealedRecord {
                wrapped_dek: credential.wrapped_dek.clone(),
                ciphertext: credential.ciphertext.clone(),
            };
            decrypt_record(&recovered.vault_key, &aad, &sealed).map_err(|_| {
                "recovered key does not decrypt this vault's credentials".to_owned()
            })?;
            verified_credentials += 1;
        }
    }
    let now = now_ms();
    let wrapper = match vault.lock_policy {
        VaultLockPolicy::AutoUnlock => {
            let host_key = load_host_key(&args.host_key)?;
            VaultKeyWrapper {
                id: VaultKeyWrapperId::new(),
                vault_id: vault.id.clone(),
                user_id: None,
                wrapper_kind: WrapperKind::HostSealed,
                suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
                kek_version: vault.kek_version,
                kdf_params_json: None,
                wrapped_vk: wrap_vault_key_with_host_key(
                    &host_key,
                    &vault.id,
                    recovered.kek_version,
                    &recovered.vault_key,
                )
                .map_err(|e| e.to_string())?,
                created_at: now,
            }
        }
        VaultLockPolicy::RamLocked => {
            let env = args
                .new_master_password_env
                .as_deref()
                .ok_or("ram_locked vaults require --new-master-password-env")?;
            let password = read_secret_env(env)?;
            vault_keys::validate_password(&password).map_err(|e| e.to_string())?;
            let params = Argon2KdfParams::generate();
            VaultKeyWrapper {
                id: VaultKeyWrapperId::new(),
                vault_id: vault.id.clone(),
                user_id: None,
                wrapper_kind: WrapperKind::MasterPassword,
                suite_id: CryptoSuiteId::Argon2idXChaCha20Poly1305V1,
                kek_version: vault.kek_version,
                kdf_params_json: Some(serde_json::to_string(&params).map_err(|e| e.to_string())?),
                wrapped_vk: wrap_vault_key_with_password(
                    &password,
                    &params,
                    &vault.id,
                    recovered.kek_version,
                    &recovered.vault_key,
                )
                .map_err(|e| e.to_string())?,
                created_at: now,
            }
        }
    };
    let recovered = AuditRecord::VaultRecovered {
        vault: &vault,
        wrapper_kind: wrapper.wrapper_kind,
        verified_credentials,
    }
    .at(now_ms());
    store
        .add_vault_key_wrapper_with_audit(&wrapper, recovered)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "Vault {} recovered: new {} wrapper added ({verified_credentials} credential(s) verified).",
        vault.slug,
        wrapper.wrapper_kind.as_str()
    );
    Ok(())
}

/// Offline break-glass recovery: disables TOTP 2FA, deletes recovery codes, and resets
/// `require_strong_auth` for `username`, recording a tamper-evident audit event.
pub async fn mfa_disable(db: &Path, username: &str) -> Result<(), String> {
    if !db.exists() {
        return Err(format!("database {} does not exist", db.display()));
    }
    let normalized = username.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("username is required".into());
    }
    let store = open_store(db).await?;
    let user = store
        .get_user_by_username(&normalized)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("user '{normalized}' not found"))?;
    let changed = store
        .disable_user_mfa_offline(&user.id, now_ms())
        .await
        .map_err(|e| e.to_string())?;
    if changed {
        println!(
            "Disabled 2FA and cleared strong-auth login policy for user '{}' ({}).",
            user.username, user.id
        );
    } else {
        println!(
            "User '{}' ({}) had neither 2FA nor strong-auth login policy enabled.",
            user.username, user.id
        );
    }
    Ok(())
}
