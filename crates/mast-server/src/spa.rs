//! React SPA with history-API fallback: embedded `web/apps/ui/dist`, or a directory on disk
//! for development (`mast serve --ui-dir`).

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, StatusCode, Uri};
use rust_embed::RustEmbed;

use crate::error::ApiError;

#[derive(RustEmbed)]
#[folder = "../../web/apps/ui/dist"]
struct Assets;

/// A built Web UI on disk that replaces the embedded one, for development only.
///
/// Holds a canonical root that contained an `index.html` when it was opened. Requests never
/// read outside that root, including through symlinks.
#[derive(Clone, Debug)]
pub struct UiDir {
    root: Arc<Path>,
}

/// Where a request path leads inside the Web UI.
enum Asset {
    Found(Cow<'static, [u8]>),
    /// No such file, so an SPA route may answer.
    Missing,
    /// The path is malformed or leaves the Web UI directory. Always a 404.
    Rejected,
}

impl UiDir {
    /// Fails unless `path` is a directory with a readable `index.html` that stays inside it.
    pub fn open(path: &Path) -> Result<Self, String> {
        let root = path
            .canonicalize()
            .map_err(|e| format!("could not open UI directory {}: {e}", path.display()))?;
        if !root.is_dir() {
            return Err(format!(
                "UI directory {} is not a directory",
                path.display()
            ));
        }
        let dir = Self { root: root.into() };
        match dir.resolve("index.html") {
            // Otherwise an unreadable page would only show up as a 404 on every UI route.
            Ok(Some(index)) => match std::fs::File::open(&index) {
                Ok(_) => Ok(dir),
                Err(e) => Err(format!("could not read {}: {e}", index.display())),
            },
            _ => Err(format!(
                "UI directory {} has no index.html; build it with `pnpm --dir web build`",
                path.display()
            )),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The file a percent-encoded relative path names, `None` if there is none, or an error
    /// if the path must not be served at all.
    fn resolve(&self, relative: &str) -> Result<Option<PathBuf>, ()> {
        let relative = percent_decode(relative).ok_or(())?;
        let plain = Path::new(&relative)
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
        if !plain || relative.contains(['\0', '\\']) {
            return Err(());
        }
        let Ok(file) = self.root.join(&relative).canonicalize() else {
            return Ok(None);
        };
        if !file.starts_with(&self.root) {
            return Err(());
        }
        Ok(file.is_file().then_some(file))
    }

    async fn get(&self, relative: &str) -> Asset {
        match self.resolve(relative) {
            Ok(Some(file)) => match tokio::fs::read(file).await {
                Ok(data) => Asset::Found(data.into()),
                Err(_) => Asset::Rejected,
            },
            Ok(None) => Asset::Missing,
            Err(()) => Asset::Rejected,
        }
    }
}

/// `None` for a malformed escape or for bytes that are not UTF-8.
fn percent_decode(path: &str) -> Option<String> {
    let mut parts = path.split('%');
    let mut bytes = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (escape, rest) = part.as_bytes().split_at_checked(2)?;
        bytes.extend(hex::decode(escape).ok()?);
        bytes.extend(rest);
    }
    String::from_utf8(bytes).ok()
}

async fn load(ui_dir: Option<&UiDir>, relative: &str) -> Asset {
    match ui_dir {
        Some(dir) => dir.get(relative).await,
        None => Assets::get(relative).map_or(Asset::Missing, |file| Asset::Found(file.data)),
    }
}

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const NO_CACHE: &str = "no-cache";

fn is_reserved(path: &str) -> bool {
    [
        "/api",
        "/mcp",
        "/proxy",
        "/oauth",
        "/oauth2",
        "/.well-known",
    ]
    .iter()
    .any(|prefix| path == *prefix || path.starts_with(&format!("{prefix}/")))
}

fn asset_response(path: &str, data: Cow<'static, [u8]>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") {
        IMMUTABLE
    } else {
        NO_CACHE
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime.as_ref())
        .header(CACHE_CONTROL, cache)
        .body(Body::from(data.into_owned()))
        .expect("static response")
}

/// Fallback for nested `/api/v1` and `/mcp` routers (which see prefix-stripped paths).
pub async fn json_not_found() -> Response {
    ApiError::not_found("Route not found").into_response()
}

/// Router fallback: JSON 404 for API/MCP/proxy/OAuth/well-known paths, static assets, else `index.html`.
/// Assets come from `ui_dir` when given, otherwise from the embedded build.
pub async fn fallback(ui_dir: Option<UiDir>, method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if is_reserved(path) {
        return ApiError::not_found("Route not found").into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "not_found",
            "Method not allowed",
        )
        .into_response();
    }
    let relative = path.trim_start_matches('/');
    if !relative.is_empty() {
        match load(ui_dir.as_ref(), relative).await {
            Asset::Found(data) => return asset_response(relative, data),
            // Missing hashed assets must 404 rather than return HTML.
            Asset::Missing if !relative.starts_with("assets/") => {}
            Asset::Missing | Asset::Rejected => {
                return ApiError::not_found("Asset not found").into_response();
            }
        }
    }
    match load(ui_dir.as_ref(), "index.html").await {
        Asset::Found(data) => asset_response("index.html", data),
        Asset::Missing | Asset::Rejected => {
            ApiError::not_found("Web UI is not built").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use mast_crypto::Key256;
    use mast_store::SqliteStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::{AppState, ServerConfig};

    /// `<temp>/ui` is a small Web UI, next to a file that must stay out of reach.
    struct Site {
        temp: PathBuf,
    }

    impl Site {
        fn new() -> Self {
            let temp =
                std::env::temp_dir().join(format!("mast-ui-dir-{}", mast_core::VaultId::new()));
            std::fs::create_dir_all(temp.join("ui/assets")).unwrap();
            std::fs::write(temp.join("ui/index.html"), "disk index").unwrap();
            std::fs::write(temp.join("ui/assets/app-1.js"), "disk script").unwrap();
            std::fs::write(temp.join("outside.txt"), "outside").unwrap();
            Self { temp }
        }

        fn ui(&self) -> PathBuf {
            self.temp.join("ui")
        }

        async fn serve(&self) -> std::net::SocketAddr {
            serve(Some(UiDir::open(&self.ui()).unwrap())).await
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.temp);
        }
    }

    async fn serve(ui_dir: Option<UiDir>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = SqliteStore::connect_in_memory().await.unwrap();
        let config = ServerConfig::new(format!("http://{addr}"));
        let state = AppState::new(Arc::new(store), Key256::generate(), config).unwrap();
        tokio::spawn(crate::serve_with_ui_dir(listener, state, ui_dir));
        addr
    }

    /// Sends the path as is. An HTTP client would resolve `..` before sending it.
    async fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let status = response.split(' ').nth(1).unwrap().parse().unwrap();
        (status, response)
    }

    #[tokio::test]
    async fn ui_dir_serves_assets_and_falls_back_to_index_for_navigation() {
        let site = Site::new();
        let addr = site.serve().await;

        let (status, script) = get(addr, "/assets/app-1.js").await;
        assert_eq!(status, 200);
        assert!(script.contains("content-type: text/javascript"), "{script}");
        assert!(script.ends_with("disk script"), "{script}");

        for path in [
            "/",
            "/index.html",
            "/vaults/team%20ops/services?tab=1",
            "/assets",
        ] {
            let (status, page) = get(addr, path).await;
            assert_eq!(status, 200, "{path}");
            assert!(page.contains("content-type: text/html"), "{path}: {page}");
            assert!(page.ends_with("disk index"), "{path}: {page}");
        }
        assert_eq!(get(addr, "/assets/gone.js").await.0, 404);
    }

    #[tokio::test]
    async fn ui_dir_never_answers_for_backend_paths() {
        let site = Site::new();
        for dir in ["api", "mcp", "proxy", "oauth"] {
            std::fs::create_dir(site.ui().join(dir)).unwrap();
            std::fs::write(site.ui().join(dir).join("nope"), "shadow").unwrap();
        }
        let addr = site.serve().await;
        assert_eq!(get(addr, "/api/v1/health").await.0, 200);
        for path in [
            "/api/nope",
            "/api/v1/nope",
            "/mcp/nope",
            "/proxy/nope",
            "/oauth/nope",
        ] {
            let (status, body) = get(addr, path).await;
            assert!((400..500).contains(&status), "{path}: {status}");
            assert!(
                !body.contains("disk index") && !body.contains("shadow"),
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn ui_dir_rejects_path_traversal() {
        let site = Site::new();
        let addr = site.serve().await;
        for path in [
            "/../outside.txt",
            "/assets/../../outside.txt",
            "/assets/../index.html",
            "/%2e%2e/outside.txt",
            "/%2E%2E%2Foutside.txt",
            "/..%5coutside.txt",
            "/%2Fetc/hostname",
            "/index.html%00.js",
            "/%zz",
            "/%2",
            "/%ff",
        ] {
            let (status, body) = get(addr, path).await;
            assert_eq!(status, 404, "{path}: {body}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ui_dir_follows_symlinks_only_inside_itself() {
        use std::os::unix::fs::symlink;

        let site = Site::new();
        let ui = site.ui();
        symlink(site.temp.join("outside.txt"), ui.join("escape.txt")).unwrap();
        symlink(&site.temp, ui.join("up")).unwrap();
        symlink(ui.join("assets/app-1.js"), ui.join("alias.js")).unwrap();
        let addr = site.serve().await;
        for path in ["/escape.txt", "/up/outside.txt"] {
            let (status, body) = get(addr, path).await;
            assert_eq!(status, 404, "{path}: {body}");
        }
        let (status, body) = get(addr, "/alias.js").await;
        assert_eq!(status, 200);
        assert!(body.ends_with("disk script"), "{body}");

        std::fs::remove_file(ui.join("index.html")).unwrap();
        symlink(site.temp.join("outside.txt"), ui.join("index.html")).unwrap();
        assert_eq!(get(addr, "/vaults").await.0, 404);
        assert!(UiDir::open(&ui).is_err());
    }

    #[test]
    fn ui_dir_must_be_a_directory_with_an_index() {
        let site = Site::new();
        assert!(UiDir::open(&site.temp.join("absent")).is_err());
        assert!(UiDir::open(&site.temp.join("outside.txt")).is_err());
        let error = UiDir::open(&site.ui().join("assets")).unwrap_err();
        assert!(error.contains("no index.html"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn ui_dir_must_have_a_readable_index() {
        use std::fs::{File, Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let site = Site::new();
        let index = site.ui().join("index.html");
        set_permissions(&index, Permissions::from_mode(0o000)).unwrap();
        // Root and CAP_DAC_OVERRIDE read the file whatever its mode.
        let mode_is_ignored = File::open(&index).is_ok();
        let opened = UiDir::open(&site.ui());
        set_permissions(&index, Permissions::from_mode(0o644)).unwrap();
        if mode_is_ignored {
            return;
        }
        let error = opened.unwrap_err();
        assert!(error.contains("could not read"), "{error}");
        assert!(UiDir::open(&site.ui()).is_ok());
    }

    #[tokio::test]
    async fn embedded_ui_is_served_without_a_ui_dir() {
        let index = Assets::get("index.html").unwrap();
        let addr = serve(None).await;
        for path in ["/", "/vaults"] {
            let (status, page) = get(addr, path).await;
            assert_eq!(status, 200, "{path}");
            assert!(page.as_bytes().ends_with(&index.data), "{path}");
        }
    }
}
