//! CLI sessions cached between commands, one per MAST URL.
//!
//! A cached session is as powerful as its User's password until it expires, so the file must be
//! the User's own regular file with mode `0600`, in their own `0700` directory. Anything else is
//! refused, never repaired. The directory is opened once, component by component without
//! following symbolic links, and everything in it is reached through that descriptor, so
//! replacing a part of the path cannot redirect an operation.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use mast_core::{SecretString, now_ms};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::server_url::ServerUrl;

const FILE_ENV: &str = "MAST_SESSION_FILE";
const MAX_FILE_BYTES: usize = 1024 * 1024;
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

pub struct SessionStore {
    path: PathBuf,
    /// The directory is MAST's own, so its mode may be tightened when saving.
    owns_dir: bool,
}

impl SessionStore {
    /// `None` if neither `MAST_SESSION_FILE`, `XDG_STATE_HOME` nor `HOME` says where it is.
    pub fn locate() -> Result<Option<Self>, String> {
        if let Some(path) = std::env::var_os(FILE_ENV) {
            if path.is_empty() {
                return Err(format!(
                    "{FILE_ENV} is set but empty; unset it or name a file"
                ));
            }
            return Ok(Some(Self {
                path: path.into(),
                owns_dir: false,
            }));
        }
        let var = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let state = var("XDG_STATE_HOME")
            .map(PathBuf::from)
            // The XDG specification says to ignore relative paths.
            .filter(|path| path.is_absolute())
            .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".local/state")));
        Ok(state.map(|state| Self {
            path: state.join("mast/sessions.json"),
            owns_dir: true,
        }))
    }

    pub fn required() -> Result<Self, String> {
        Self::locate()?
            .ok_or_else(|| format!("cannot tell where to keep sessions; set HOME or {FILE_ENV}"))
    }

    pub fn get(&self, url: &ServerUrl) -> Result<Option<CachedSession>, String> {
        match Dir::open(self.dir(), false) {
            Ok(dir) => {
                dir.check_private()?;
                Ok(self.read(&dir)?.sessions.remove(url.as_str()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(self.dir_error(&e)),
        }
    }

    /// Fails if a session could not be saved, so that a login is not attempted in vain.
    pub fn check_writable(&self) -> Result<(), String> {
        self.locked(|_| ())
    }

    /// Caches `session` for `url` and returns the one it replaces. Drops expired sessions.
    pub fn put(
        &self,
        url: &ServerUrl,
        session: CachedSession,
    ) -> Result<Option<CachedSession>, String> {
        self.locked(|contents| {
            let replaced = contents.sessions.insert(url.as_str().to_owned(), session);
            let now = now_ms();
            contents.sessions.retain(|_, s| s.expires_at > now);
            replaced
        })
    }

    /// Forgets the session for `url`, unless another command replaced `token` meanwhile.
    pub fn remove(&self, url: &ServerUrl, token: &SecretString) -> Result<(), String> {
        self.locked(|contents| {
            let cached = contents.sessions.get(url.as_str());
            if cached.is_some_and(|s| s.token == *token) {
                contents.sessions.remove(url.as_str());
            }
        })
    }

    fn dir(&self) -> &Path {
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        }
    }

    fn name(&self) -> Result<&OsStr, String> {
        self.path
            .file_name()
            .ok_or_else(|| self.fail("not a file name"))
    }

    fn fail(&self, error: impl std::fmt::Display) -> String {
        format!("session file {}: {error}", self.path.display())
    }

    fn dir_error(&self, error: &io::Error) -> String {
        format!("session directory {}: {error}", self.dir().display())
    }

    /// Updates the file while holding a lock, so that concurrent commands lose nothing.
    fn locked<T>(&self, update: impl FnOnce(&mut Contents) -> T) -> Result<T, String> {
        let dir = Dir::open(self.dir(), true).map_err(|e| self.dir_error(&e))?;
        if self.owns_dir {
            dir.tighten()?;
        }
        dir.check_private()?;
        let mut lock_name = self.name()?.to_owned();
        lock_name.push(".lock");
        let lock = dir
            .open_or_create(&lock_name)
            .and_then(|lock| check_private_file(&lock).map(|()| lock))
            .map_err(|e| self.fail(format!("cannot use its .lock file: {e}")))?;
        lock.lock().map_err(|e| self.fail(e))?;
        let mut contents = self.read(&dir)?;
        let result = update(&mut contents);
        self.write(&dir, &contents)?;
        Ok(result)
    }

    fn read(&self, dir: &Dir) -> Result<Contents, String> {
        let file = match dir.open_existing(self.name()?) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Contents::default()),
            Err(_) if self.path.is_symlink() => {
                return Err(self.fail("refusing to follow a symbolic link; remove it"));
            }
            Err(e) => return Err(self.fail(e)),
        };
        // Checks the opened file, which nobody can swap for another.
        check_private_file(&file).map_err(|e| self.fail(e))?;
        let mut raw = Zeroizing::new(Vec::with_capacity(8192));
        file.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| self.fail(e))?;
        if raw.len() > MAX_FILE_BYTES {
            return Err(self.fail("larger than 1 MiB, so not a session file; delete it"));
        }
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

    fn write(&self, dir: &Dir, contents: &Contents) -> Result<(), String> {
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(contents).map_err(|e| self.fail(e))?);
        // It could not be read again.
        if bytes.len() > MAX_FILE_BYTES {
            return Err(self.fail("too many sessions to save; run `mast logout` for some"));
        }
        let temporary = OsString::from(format!(".sessions-{}.tmp", mast_core::SessionId::new()));
        let name = self.name()?;
        dir.create_new(&temporary)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| dir.rename(&temporary, name))
            .map_err(|e| {
                dir.remove(&temporary);
                self.fail(e)
            })
    }
}

/// An open directory. Its entries are never reached through its path again.
struct Dir {
    path: PathBuf,
    #[cfg(unix)]
    file: File,
}

#[cfg(unix)]
mod unix {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Component;

    use super::*;

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
    }

    fn succeeded(result: libc::c_int) -> io::Result<()> {
        match result {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(super) fn effective_uid() -> u32 {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Only for going through a directory, which does not take permission to list it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TRAVERSE: libc::c_int = libc::O_PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const TRAVERSE: libc::c_int = libc::O_RDONLY;
    const MAX_ALIASES: usize = 8;

    /// Opens `name` in `parent`, or fails if that is a symbolic link or not a directory.
    fn open_child(parent: &File, name: &OsStr, access: libc::c_int) -> io::Result<File> {
        let name = c_name(name)?;
        let flags = access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `name` is a C string, and a returned descriptor belongs to nobody else.
        unsafe {
            match libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) {
                -1 => Err(io::Error::last_os_error()),
                fd => Ok(File::from_raw_fd(fd)),
            }
        }
    }

    fn make_child(parent: &File, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: `name` is a C string and `parent` is open.
        match succeeded(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) }) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }

    /// The target and owner of `name` in `parent`, if it is a symbolic link.
    fn read_link(parent: &File, name: &OsStr) -> Option<(PathBuf, u32)> {
        let name = c_name(name).ok()?;
        let mut target = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: `name` is a C string, and both calls write only to the buffers given to them,
        // within their size. An all-zero `stat` is valid.
        unsafe {
            let mut meta: libc::stat = std::mem::zeroed();
            let nofollow = libc::AT_SYMLINK_NOFOLLOW;
            let dir = parent.as_raw_fd();
            if libc::fstatat(dir, name.as_ptr(), &mut meta, nofollow) != 0
                || meta.st_mode & libc::S_IFMT != libc::S_IFLNK
            {
                return None;
            }
            let buffer = target.as_mut_ptr().cast();
            let length = libc::readlinkat(dir, name.as_ptr(), buffer, target.len());
            target.truncate(usize::try_from(length).ok()?);
            Some((OsString::from_vec(target).into(), meta.st_uid))
        }
    }

    /// The names to go through, last one first.
    fn steps(path: &Path) -> Vec<OsString> {
        let named = path.components().rev().filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        });
        named.collect()
    }

    /// Opens a directory from `/` (or the working directory) down, one component at a time, so
    /// that no symbolic link on the way decides where it ends up. The only exceptions are
    /// links that root placed directly in `/`, such as `/home` or `/tmp` on some systems.
    /// With `create`, missing directories are made with mode `0700`.
    fn walk(path: &Path, create: bool) -> io::Result<File> {
        let start = |path| File::open(path);
        let mut at_root = path.is_absolute();
        let mut dir = start(if at_root { "/" } else { "." })?;
        let mut walked = PathBuf::from(if at_root { "/" } else { "" });
        let mut steps = steps(path);
        let mut aliases = 0;
        while let Some(name) = steps.pop() {
            let mut child = open_child(&dir, &name, TRAVERSE);
            if create && matches!(&child, Err(e) if e.kind() == io::ErrorKind::NotFound) {
                make_child(&dir, &name)?;
                child = open_child(&dir, &name, TRAVERSE);
            }
            match child {
                Ok(child) => {
                    walked.push(&name);
                    let mode = child.metadata()?.mode();
                    if mode & 0o1002 == 0o002 {
                        return Err(io::Error::other(format!(
                            "anyone can replace what is in {}",
                            walked.display()
                        )));
                    }
                    dir = child;
                    at_root = false;
                }
                Err(error) => {
                    let Some((target, owner)) = read_link(&dir, &name) else {
                        return Err(error);
                    };
                    aliases += 1;
                    if !(at_root && owner == 0 && aliases <= MAX_ALIASES) {
                        return Err(io::Error::other(format!(
                            "refusing to follow the symbolic link {}; name the real directory in \
                             XDG_STATE_HOME or {FILE_ENV}",
                            walked.join(&name).display()
                        )));
                    }
                    // Relative or not, it starts in `/`, which is where this is.
                    steps.extend(self::steps(&target));
                }
            }
        }
        open_child(&dir, OsStr::new("."), libc::O_RDONLY)
    }

    impl Dir {
        pub(super) fn open(path: &Path, create: bool) -> io::Result<Self> {
            Ok(Self {
                path: path.to_owned(),
                file: walk(path, create)?,
            })
        }

        fn fail(&self, error: impl std::fmt::Display) -> String {
            format!("session directory {}: {error}", self.path.display())
        }

        pub(super) fn check_private(&self) -> Result<(), String> {
            let meta = self.file.metadata().map_err(|e| self.fail(e))?;
            if meta.uid() != effective_uid() {
                return Err(self.fail("refusing to use a directory of another user"));
            }
            if meta.mode() & 0o077 != 0 {
                return Err(self.fail("others can access it; it must have mode 0700"));
            }
            Ok(())
        }

        /// Removes access that only let others look. If they could write, its contents cannot
        /// be trusted, and it is left for `check_private` to refuse.
        pub(super) fn tighten(&self) -> Result<(), String> {
            let meta = self.file.metadata().map_err(|e| self.fail(e))?;
            if meta.uid() == effective_uid() && meta.mode() & 0o022 == 0 {
                self.file
                    .set_permissions(fs::Permissions::from_mode(0o700))
                    .map_err(|e| self.fail(e))?;
            }
            Ok(())
        }

        /// Never follows a symbolic link, and does not wait for the other end of a FIFO.
        fn open_at(&self, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
            let name = c_name(name)?;
            let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
            let mode: libc::c_uint = 0o600;
            // SAFETY: `name` is a C string, and a returned descriptor belongs to nobody else.
            unsafe {
                match libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags, mode) {
                    -1 => Err(io::Error::last_os_error()),
                    fd => Ok(File::from_raw_fd(fd)),
                }
            }
        }

        pub(super) fn open_existing(&self, name: &OsStr) -> io::Result<File> {
            self.open_at(name, libc::O_RDONLY)
        }

        pub(super) fn open_or_create(&self, name: &OsStr) -> io::Result<File> {
            self.open_at(name, libc::O_RDWR | libc::O_CREAT)
        }

        pub(super) fn create_new(&self, name: &OsStr) -> io::Result<File> {
            self.open_at(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        }

        pub(super) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
            let (from, to) = (c_name(from)?, c_name(to)?);
            let dir = self.file.as_raw_fd();
            // SAFETY: both names are C strings and `dir` is open.
            succeeded(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) })
        }

        pub(super) fn remove(&self, name: &OsStr) {
            if let Ok(name) = c_name(name) {
                // SAFETY: `name` is a C string and the directory is open.
                unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) };
            }
        }
    }

    pub(super) fn check_private_file(file: &File) -> io::Result<()> {
        let meta = file.metadata()?;
        let problem = if !meta.is_file() {
            "not a regular file".to_owned()
        } else if meta.uid() != effective_uid() {
            "refusing to use a file that belongs to another user".to_owned()
        } else if meta.mode() & 0o077 != 0 {
            format!(
                "refusing to use a file that others can access (mode {:04o}); its sessions may \
                 have leaked. Delete it and run `mast login`",
                meta.mode() & 0o7777
            )
        } else {
            return Ok(());
        };
        Err(io::Error::other(problem))
    }
}

#[cfg(unix)]
use unix::check_private_file;

/// Without Unix permissions, the User's profile directory has to keep others out.
#[cfg(not(unix))]
mod other {
    use super::*;

    impl Dir {
        pub(super) fn open(path: &Path, create: bool) -> io::Result<Self> {
            if create {
                fs::create_dir_all(path)?;
            }
            fs::metadata(path)?;
            Ok(Self {
                path: path.to_owned(),
            })
        }

        pub(super) fn check_private(&self) -> Result<(), String> {
            Ok(())
        }

        pub(super) fn tighten(&self) -> Result<(), String> {
            Ok(())
        }

        pub(super) fn open_existing(&self, name: &OsStr) -> io::Result<File> {
            let path = self.path.join(name);
            if path.is_symlink() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            File::open(path)
        }

        pub(super) fn open_or_create(&self, name: &OsStr) -> io::Result<File> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(false);
            options.open(self.path.join(name))
        }

        pub(super) fn create_new(&self, name: &OsStr) -> io::Result<File> {
            File::create_new(self.path.join(name))
        }

        pub(super) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
            fs::rename(self.path.join(from), self.path.join(to))
        }

        pub(super) fn remove(&self, name: &OsStr) {
            let _ = fs::remove_file(self.path.join(name));
        }
    }

    pub(super) fn check_private_file(file: &File) -> io::Result<()> {
        if file.metadata()?.is_file() {
            Ok(())
        } else {
            Err(io::Error::other("not a regular file"))
        }
    }
}

#[cfg(not(unix))]
use other::check_private_file;

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let name = format!("mast-store-{}", mast_core::VaultId::new());
            let path = std::env::temp_dir().join(name);
            Dir::open(&path, true).unwrap();
            Self(path)
        }

        fn store(&self) -> SessionStore {
            SessionStore {
                path: self.0.join("sessions.json"),
                owns_dir: false,
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn url(n: usize) -> ServerUrl {
        ServerUrl::parse(&format!("https://host-{n}.example.test")).unwrap()
    }

    fn session(token: &str) -> CachedSession {
        CachedSession {
            token: token.into(),
            username: "alice".into(),
            login_method: LoginMethod::Browser,
            expires_at: now_ms() + 60_000,
        }
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn debug_output_redacts_the_token() {
        assert!(!format!("{:?}", session("very-secret")).contains("very-secret"));
    }

    #[test]
    fn concurrent_writers_lose_nothing() {
        let dir = TempDir::new();
        std::thread::scope(|scope| {
            for n in 0..16 {
                let store = dir.store();
                scope.spawn(move || store.put(&url(n), session("token")).unwrap());
            }
        });
        for n in 0..16 {
            assert!(dir.store().get(&url(n)).unwrap().is_some(), "{n}");
        }
        // The file and its lock; no temporary files.
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn a_newer_session_survives_removing_an_older_one() {
        let dir = TempDir::new();
        let store = dir.store();
        store.put(&url(1), session("old")).unwrap();
        store.put(&url(1), session("new")).unwrap();
        store.remove(&url(1), &"old".into()).unwrap();
        let kept = store.get(&url(1)).unwrap().unwrap();
        assert_eq!(kept.token.expose_secret(), "new");
    }

    #[test]
    fn unsafe_directories_are_refused_for_reads_and_writes() {
        let dir = TempDir::new();
        dir.store().put(&url(1), session("token")).unwrap();
        let refused = |store: &SessionStore, reason: &str| {
            for error in [
                store.get(&url(1)).err(),
                store.check_writable().err(),
                store.remove(&url(1), &"token".into()).err(),
            ] {
                let error = error.expect("accepted an unsafe directory");
                assert!(error.contains(reason), "{error}");
            }
        };

        let link = dir.0.with_extension("link");
        symlink(&dir.0, &link).unwrap();
        let linked = SessionStore {
            path: link.join("sessions.json"),
            owns_dir: true,
        };
        refused(&linked, "symbolic link");
        fs::remove_file(link).unwrap();

        chmod(&dir.0, 0o750);
        refused(&dir.store(), "must have mode 0700");
        // Even MAST's own directory, if others could have changed what is in it.
        chmod(&dir.0, 0o770);
        let own = SessionStore {
            owns_dir: true,
            ..dir.store()
        };
        refused(&own, "must have mode 0700");
        chmod(&dir.0, 0o700);
        assert!(dir.store().get(&url(1)).unwrap().is_some());
    }

    #[test]
    fn a_replaced_directory_does_not_redirect_an_open_one() {
        let dir = TempDir::new();
        let (original, moved) = (dir.0.join("a"), dir.0.join("b"));
        let open = Dir::open(&original, true).unwrap();
        fs::rename(&original, &moved).unwrap();
        Dir::open(&original, true).unwrap();
        open.create_new(OsStr::new("temporary")).unwrap();
        open.rename(OsStr::new("temporary"), OsStr::new("final"))
            .unwrap();
        assert!(moved.join("final").exists());
        assert_eq!(fs::read_dir(&original).unwrap().count(), 0);
    }

    #[test]
    fn links_earlier_in_the_path_are_refused_and_nothing_is_created_behind_them() {
        let dir = TempDir::new();
        let real = dir.0.join("real");
        let through = |path: &str| SessionStore {
            path: dir.0.join(path).join("mast/sessions.json"),
            owns_dir: true,
        };
        let direct = through("real");
        direct.put(&url(1), session("token")).unwrap();
        symlink(&real, dir.0.join("link")).unwrap();
        symlink("real", dir.0.join("relative")).unwrap();
        symlink(dir.0.join("missing"), dir.0.join("dangling")).unwrap();
        for path in [
            "link",
            "relative",
            "dangling",
            "link/deeper",
            "real/../link",
        ] {
            let store = through(path);
            for error in [
                store.get(&url(1)).err(),
                store.put(&url(2), session("token")).err(),
            ] {
                let error = error.unwrap_or_else(|| panic!("followed {path}"));
                assert!(error.contains("symbolic link"), "{path}: {error}");
            }
        }
        assert!(!dir.0.join("missing").exists() && !real.join("deeper").exists());

        // The same path, once one of its directories was swapped for a link.
        fs::rename(&real, dir.0.join("moved")).unwrap();
        symlink(dir.0.join("moved"), &real).unwrap();
        assert!(direct.get(&url(1)).unwrap_err().contains("symbolic link"));
    }

    #[test]
    fn a_directory_anyone_can_change_is_not_passed_through() {
        let dir = TempDir::new();
        let open = dir.0.join("open");
        let store = SessionStore {
            path: open.join("mast/sessions.json"),
            owns_dir: true,
        };
        store.put(&url(1), session("token")).unwrap();
        chmod(&open, 0o777);
        let error = store.get(&url(1)).unwrap_err();
        assert!(error.contains("anyone can replace"), "{error}");
        // Sticky, like `/tmp`: only owners can replace their entries.
        chmod(&open, 0o1777);
        assert!(store.get(&url(1)).unwrap().is_some());
        // Passing through takes no permission to list.
        chmod(&open, 0o300);
        #[cfg(target_os = "linux")]
        assert!(store.get(&url(1)).unwrap().is_some());
        chmod(&open, 0o700);
    }

    #[test]
    fn unsafe_lock_files_are_refused() {
        let dir = TempDir::new();
        let store = dir.store();
        let lock = dir.0.join("sessions.json.lock");
        store.put(&url(1), session("token")).unwrap();

        chmod(&lock, 0o666);
        assert!(store.check_writable().unwrap_err().contains(".lock"));
        fs::remove_file(&lock).unwrap();
        fs::write(dir.0.join("elsewhere"), "").unwrap();
        symlink(dir.0.join("elsewhere"), &lock).unwrap();
        assert!(store.check_writable().unwrap_err().contains(".lock"));
        fs::remove_file(&lock).unwrap();
        fs::create_dir(&lock).unwrap();
        assert!(store.check_writable().unwrap_err().contains(".lock"));
        fs::remove_dir(&lock).unwrap();
        store.check_writable().unwrap();
    }

    #[test]
    fn sessions_that_do_not_fit_are_refused_and_the_file_stays_readable() {
        let dir = TempDir::new();
        let store = dir.store();
        store.put(&url(1), session("token")).unwrap();
        let before = fs::read(&store.path).unwrap();
        let huge = session(&"x".repeat(MAX_FILE_BYTES));
        assert!(store.put(&url(2), huge).unwrap_err().contains("too many"));
        assert_eq!(fs::read(&store.path).unwrap(), before);

        // Exactly the limit is fine; one byte more is not, though it starts like valid JSON.
        let mut padded = before;
        padded.resize(MAX_FILE_BYTES, b' ');
        fs::write(&store.path, &padded).unwrap();
        assert!(store.get(&url(1)).unwrap().is_some());
        padded.push(b' ');
        fs::write(&store.path, &padded).unwrap();
        assert!(store.get(&url(1)).unwrap_err().contains("1 MiB"));
    }
}
