//! CLI sessions cached between commands, one per MAST URL.
//!
//! A cached session is as powerful as its User's password until it expires, so the file must be
//! the User's own regular file with mode `0600`. Anything else is refused, never repaired.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use mast_core::{SecretString, now_ms};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;
use zeroize::Zeroizing;

const FILE_ENV: &str = "MAST_SESSION_FILE";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginMethod {
    Password,
    Browser,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedSession {
    #[serde(serialize_with = "write_secret", deserialize_with = "read_secret")]
    pub token: SecretString,
    pub username: String,
    pub login_method: LoginMethod,
    /// When the server ends the session (Unix milliseconds).
    pub expires_at: i64,
}

fn write_secret<S: Serializer>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

fn read_secret<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SecretString, D::Error> {
    String::deserialize(deserializer).map(SecretString::new)
}

#[derive(Serialize, Deserialize)]
struct Contents {
    version: u32,
    sessions: BTreeMap<String, CachedSession>,
}

impl Default for Contents {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            sessions: BTreeMap::new(),
        }
    }
}

/// The key a session is cached under, and the only base URL it is ever sent to.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw.trim()).map_err(|_| format!("'{raw}' is not a valid MAST URL"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("the MAST URL must start with http:// or https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the MAST URL must not contain credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the MAST URL must not contain a query or fragment".into());
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub struct SessionStore {
    path: PathBuf,
    /// The directory is MAST's own, so its mode may be tightened.
    owns_dir: bool,
}

impl SessionStore {
    /// `None` if neither `MAST_SESSION_FILE`, `XDG_STATE_HOME` nor `HOME` says where it is.
    pub fn locate() -> Option<Self> {
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        if let Some(path) = var(FILE_ENV) {
            return Some(Self {
                path: path.into(),
                owns_dir: false,
            });
        }
        let state = var("XDG_STATE_HOME")
            .map(PathBuf::from)
            // The XDG specification says to ignore relative paths.
            .filter(|path| path.is_absolute())
            .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".local/state")))?;
        Some(Self {
            path: state.join("mast/sessions.json"),
            owns_dir: true,
        })
    }

    pub fn required() -> Result<Self, String> {
        Self::locate()
            .ok_or_else(|| format!("cannot tell where to keep sessions; set HOME or {FILE_ENV}"))
    }

    pub fn get(&self, url: &str) -> Result<Option<CachedSession>, String> {
        Ok(self.read()?.sessions.remove(url))
    }

    /// Fails if a session could not be saved, so that a login is not attempted in vain.
    pub fn check_writable(&self) -> Result<(), String> {
        self.locked(|_| ())
    }

    /// Caches `session` for `url` and returns the one it replaces. Drops expired sessions.
    pub fn put(&self, url: &str, session: CachedSession) -> Result<Option<CachedSession>, String> {
        self.locked(|contents| {
            let replaced = contents.sessions.insert(url.to_owned(), session);
            let now = now_ms();
            contents.sessions.retain(|_, s| s.expires_at > now);
            replaced
        })
    }

    /// Forgets the session for `url`, unless another command replaced `token` meanwhile.
    pub fn remove(&self, url: &str, token: &SecretString) -> Result<(), String> {
        self.locked(|contents| {
            if contents
                .sessions
                .get(url)
                .is_some_and(|s| s.token == *token)
            {
                contents.sessions.remove(url);
            }
        })
    }

    fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        }
    }

    fn fail(&self, error: impl std::fmt::Display) -> String {
        format!("session file {}: {error}", self.path.display())
    }

    /// Updates the file while holding a lock, so that concurrent commands lose nothing.
    fn locked<T>(&self, update: impl FnOnce(&mut Contents) -> T) -> Result<T, String> {
        self.prepare_dir()?;
        let mut lock_path = self.path.clone().into_os_string();
        lock_path.push(".lock");
        let lock = private_file(fs::OpenOptions::new().write(true).create(true))
            .open(&lock_path)
            .map_err(|e| self.fail(e))?;
        lock.lock().map_err(|e| self.fail(e))?;
        let mut contents = self.read()?;
        let result = update(&mut contents);
        self.write(&contents)?;
        Ok(result)
    }

    fn read(&self) -> Result<Contents, String> {
        let file = match private_file(fs::OpenOptions::new().read(true)).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Contents::default()),
            Err(_) if self.path.is_symlink() => {
                return Err(self.fail("refusing to follow a symbolic link; remove it"));
            }
            Err(e) => return Err(self.fail(e)),
        };
        // Checks the opened file, which nobody can swap for another.
        self.check_file(&file)?;
        let mut raw = Zeroizing::new(Vec::new());
        file.take(MAX_FILE_BYTES)
            .read_to_end(&mut raw)
            .map_err(|e| self.fail(e))?;
        // serde errors may quote the input, so only say where it is wrong.
        let contents: Contents = serde_json::from_slice(&raw).map_err(|e| {
            self.fail(format!(
                "not a valid session file (line {} column {}); delete it and run `mast login`",
                e.line(),
                e.column()
            ))
        })?;
        if contents.version != FORMAT_VERSION {
            return Err(self.fail("written by another version of mast; delete it"));
        }
        Ok(contents)
    }

    fn write(&self, contents: &Contents) -> Result<(), String> {
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(contents).map_err(|e| self.fail(e))?);
        let name = format!(".sessions-{}.tmp", mast_core::SessionId::new());
        let temporary = self.dir().join(name);
        let written = private_file(fs::OpenOptions::new().write(true).create_new(true))
            .open(&temporary)
            .and_then(|mut file| {
                restrict(&file, 0o600)?;
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| fs::rename(&temporary, &self.path));
        written.map_err(|e| {
            let _ = fs::remove_file(&temporary);
            self.fail(e)
        })
    }

    #[cfg(unix)]
    fn check_file(&self, file: &File) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|e| self.fail(e))?;
        if !meta.is_file() {
            return Err(self.fail("not a regular file"));
        }
        if meta.uid() != effective_uid() {
            return Err(self.fail("refusing to use a file that belongs to another user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(self.fail(format!(
                "refusing to use a file that others can access (mode {:04o}); its sessions may \
                 have leaked. Delete it and run `mast login`",
                meta.mode() & 0o7777
            )));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn check_file(&self, file: &File) -> Result<(), String> {
        let meta = file.metadata().map_err(|e| self.fail(e))?;
        if !meta.is_file() || self.path.is_symlink() {
            return Err(self.fail("not a regular file"));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn prepare_dir(&self) -> Result<(), String> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let dir = self.dir();
        let fail = |e: String| format!("session directory {}: {e}", dir.display());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| fail(e.to_string()))?;
        let opened = fs::OpenOptions::new()
            .read(true)
            .custom_flags_nofollow()
            .open(dir)
            .map_err(|e| fail(format!("refusing to use it ({e}); is it a symbolic link?")))?;
        let meta = opened.metadata().map_err(|e| fail(e.to_string()))?;
        if !meta.is_dir() || meta.uid() != effective_uid() {
            return Err(fail("not a directory that belongs to you".into()));
        }
        if meta.mode() & 0o077 != 0 {
            if !self.owns_dir {
                return Err(fail("others can access it; it must have mode 0700".into()));
            }
            restrict(&opened, 0o700).map_err(|e| fail(e.to_string()))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn prepare_dir(&self) -> Result<(), String> {
        fs::create_dir_all(self.dir()).map_err(|e| self.fail(e))
    }
}

#[cfg(unix)]
trait NoFollow {
    fn custom_flags_nofollow(&mut self) -> &mut Self;
}

#[cfg(unix)]
impl NoFollow for fs::OpenOptions {
    fn custom_flags_nofollow(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO must not hang before it is refused.
        self.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    }
}

/// Never follows a symbolic link, and creates files with mode `0600`.
#[cfg(unix)]
fn private_file(options: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags_nofollow()
}

#[cfg(not(unix))]
fn private_file(options: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    options
}

#[cfg(unix)]
fn restrict(file: &File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn restrict(_: &File, _: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_urls_share_a_session_and_different_origins_do_not() {
        let key = |raw| normalize_url(raw).unwrap();
        assert_eq!(
            key("https://mast.example.test"),
            "https://mast.example.test"
        );
        assert_eq!(
            key("HTTPS://MAST.example.test:443/"),
            key("https://mast.example.test")
        );
        assert_eq!(
            key("https://mast.example.test/sub/"),
            "https://mast.example.test/sub"
        );
        assert_ne!(
            key("http://mast.example.test"),
            key("https://mast.example.test")
        );
        assert_ne!(
            key("https://mast.example.test:8443"),
            key("https://mast.example.test")
        );
        for bad in [
            "mast.example.test",
            "file:///etc/passwd",
            "https://user:pw@mast.example.test",
            "https://mast.example.test/?next=x",
        ] {
            assert!(normalize_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_output_redacts_the_token() {
        let session = CachedSession {
            token: "very-secret".into(),
            username: "alice".into(),
            login_method: LoginMethod::Browser,
            expires_at: 0,
        };
        assert!(!format!("{session:?}").contains("very-secret"));
    }
}
