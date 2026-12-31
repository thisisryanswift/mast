//! Offline commands operating directly on the SQLite database and host key file.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use mast_core::*;
use mast_crypto::{
    Argon2KdfParams, AuditArchive, AuditArchiveSummary, EnvelopeAad, Key256, PqRecoveryKeypair,
    SealedRecord, VaultKeyRing, decrypt_record, seal_recovery_kit, unseal_recovery_kit,
    wrap_vault_key_with_host_key, wrap_vault_key_with_password,
};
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
    store
        .add_vault_key_wrapper(&VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: vault.id.clone(),
            user_id: None,
            wrapper_kind: WrapperKind::PqRecovery,
            suite_id: SUITE,
            kek_version: vault.kek_version,
            kdf_params_json: Some(json!({ "recipient_public_key": public_key }).to_string()),
            wrapped_vk: kit.into_bytes(),
            created_at: stamp,
        })
        .await
        .map_err(|e| e.to_string())?;
    store
        .append_audit_event(
            AuditRecord::RecoveryKitExportedOffline {
                vault,
                generated_keypair: secret.is_some(),
            }
            .at(now_ms()),
        )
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
    pub recovery_dir: Option<PathBuf>,
}

pub async fn init(args: InitArgs) -> Result<(), String> {
    let password = read_secret_env(&args.password_env)?;
    let store = open_store(&args.db).await?;
    let host_key = load_host_key(&args.host_key)?;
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
    print_kit(&files);
    Ok(())
}

async fn audit_store(db: &Path) -> Result<SqliteStore, String> {
    if !db.exists() {
        return Err(format!("database {} does not exist", db.display()));
    }
    open_store(db).await
}

pub fn verify_archive(
    file: &Path,
    prev: Option<&str>,
    start: Option<i64>,
    sha256: Option<&str>,
    end: Option<i64>,
) -> Result<(), String> {
    let reader =
        BufReader::new(File::open(file).map_err(|e| format!("could not open archive: {e}"))?);
    let summary =
        mast_crypto::verify_audit_archive(reader, prev, start).map_err(|e| e.to_string())?;
    summary
        .check_completion(sha256, end)
        .map_err(|e| e.to_string())?;
    let mut output = json!(summary);
    output["valid"] = json!(true);
    println!("{output}");
    Ok(())
}

pub async fn audit_archive(
    db: &Path,
    out: &Path,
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
    let store = audit_store(db).await?;
    let result = archive_prefix(&store, out, cutoff, vacuum).await;
    store.close().await;
    result
}

async fn archive_prefix(
    store: &dyn AuditRepo,
    out: &Path,
    cutoff: AuditCutoff,
    vacuum: bool,
) -> Result<(), String> {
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
    // Persist the new directory entry as well as the file before deleting any rows.
    #[cfg(unix)]
    {
        let parent = out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("archive directory sync failed: {e}"))?;
    }

    // From here on, keep the durable archive even in case of an ambiguous commit failure.
    let checkpoint = AuditCheckpoint {
        seq: summary.to_seq,
        event_hash: summary.event_hash.clone(),
        archived_count: summary.archived_count,
        archive_sha256: summary.archive_sha256.clone(),
        archived_at: now_ms(),
    };
    store
        .record_checkpoint_and_prune_audit(&checkpoint)
        .await
        .map_err(|e| e.to_string())?;
    let mut output = json!(summary);
    output["out_path"] = json!(out.to_string_lossy());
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

pub async fn audit_verify(db: &Path) -> Result<bool, String> {
    let store = audit_store(db).await?;
    let result = mast_server::audit_verify::verify_store_audit_chain(&store).await;
    store.close().await;
    let result = result.map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    let report = result.report;
    if report.valid {
        eprintln!("audit chain OK: {} event(s) verified", report.checked_count);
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
    store
        .add_vault_key_wrapper(&wrapper)
        .await
        .map_err(|e| e.to_string())?;
    store
        .append_audit_event(
            AuditRecord::VaultRecovered {
                vault: &vault,
                wrapper_kind: wrapper.wrapper_kind,
                verified_credentials,
            }
            .at(now_ms()),
        )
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
        .disable_user_mfa(&user.id, None, false)
        .await
        .map_err(|e| e.to_string())?;
    store
        .append_audit_event(
            AuditRecord::MfaDisabledOffline {
                user: &user,
                changed,
            }
            .at(now_ms()),
        )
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
