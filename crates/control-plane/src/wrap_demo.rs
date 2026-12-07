//! The public ct-wrap demo page, as an ordinary web application behind `ct-agent expose --web`.
//!
//! The demo page is not special to ct-wrap: it is a directory of static files (page, script,
//! subtitles, video) that this control plane serves for one host name. A browser does not reach
//! it here directly. In the intended deployment the front door passes TLS for that host name
//! through to a `ct-agent expose --web` entrance (TLS 1.3, X25519MLKEM768 only), which delivers
//! the ct-wrap shell; the browser runs the `ct-e2e/1` handshake itself, and its service worker
//! fetches every file of the page through the channel. The entrance forwards those requests to
//! this control plane with the browser's `Host`, and only for that host this module answers.
//! The page shows the state of the channel it was delivered over; a page that reached a browser
//! any other way says so in red (`docs/landing/ct-wrap/status.js`).
//!
//! Two pieces, both off unless configured:
//!
//! - `CT_WRAP_DEMO_HOST` + `CT_WRAP_DEMO_DIR`: requests whose `Host` is that name get the files
//!   of that directory and nothing else of the control plane (GET and HEAD, flat names only,
//!   one byte range per request for the video). Every other host is unchanged.
//! - `CT_WRAP_DEMO_INVITE_URL` (with the host): `GET /ct-wrap/live` on every other host asks
//!   that loopback URL for a fresh invite code of the demo channel
//!   (`scripts/ct-wrap-demo/einladung.py`, which runs `ct-agent expose invite`) and redirects
//!   to `https://<host>/#<code>` (`CT_WRAP_DEMO_ORIGIN` replaces `https://<host>`, e.g. for a
//!   port other than 443). The fragment never reaches a server; the shell takes it out
//!   of the address bar. The redirect itself travels over the TLS of the host it was asked on,
//!   which is classical: whoever terminates that TLS could read the code (ADR-0028, Z2 and N6).
//!
//! `/ct-wrap/live` needs a portal login by default: the invite is only minted for a request that
//! carries a valid portal session cookie (`ct_portal_session`, the same signed, host-only session
//! every portal page uses). Without one the visitor is redirected to `/portal/login?next=/ct-wrap/live`
//! and no code is minted (the invite source is not called). The member is named after the login (the
//! verified e-mail if it is a plain address, else a pseudonymous `sub-<hash>` of the OIDC subject) and
//! the name is passed to the invite source as `?name=`, so access can be revoked per person.
//! `CT_WRAP_DEMO_LIVE_REQUIRE_LOGIN=0` (or `false`) restores the anonymous behaviour; the default is
//! to require the login.

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Path on the other hosts that hands out an invitation to the demo channel.
pub const LIVE_PATH: &str = "/ct-wrap/live";
/// Largest byte range sent for an open range (`bytes=N-`): a media element asks for the rest of
/// the file and takes what it gets, so one request never holds more than this.
const OPEN_RANGE_MAX: u64 = 2 * 1024 * 1024;
/// Read size of the file stream.
const CHUNK: usize = 64 * 1024;
/// How long the invite source may take.
const INVITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration of the demo page.
#[derive(Clone, Debug)]
pub struct WrapDemoConfig {
    /// Host name the demo page is served for (lower case, no port).
    pub host: String,
    /// Directory with the page's files.
    pub dir: PathBuf,
    /// Loopback URL that answers a `GET` with one fresh invite code (text/plain).
    pub invite_url: Option<String>,
    /// Origin the invitation link points at; `https://<host>` unless set.
    pub origin: String,
    /// `/ct-wrap/live` only for a request with a valid portal session (default: yes,
    /// `CT_WRAP_DEMO_LIVE_REQUIRE_LOGIN=0` switches it off).
    pub require_login: bool,
}

impl WrapDemoConfig {
    /// `CT_WRAP_DEMO_HOST` and `CT_WRAP_DEMO_DIR` set and non-empty, else `None`.
    pub fn from_env() -> Option<Self> {
        let var = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let host = var("CT_WRAP_DEMO_HOST")?.to_ascii_lowercase();
        let dir = PathBuf::from(var("CT_WRAP_DEMO_DIR")?);
        let origin = var("CT_WRAP_DEMO_ORIGIN").unwrap_or_else(|| format!("https://{host}"));
        Some(Self {
            host,
            dir,
            invite_url: var("CT_WRAP_DEMO_INVITE_URL"),
            origin,
            require_login: !matches!(
                var("CT_WRAP_DEMO_LIVE_REQUIRE_LOGIN")
                    .map(|v| v.to_ascii_lowercase())
                    .as_deref(),
                Some("0" | "false" | "no" | "off")
            ),
        })
    }
}

/// Put the demo page in front of `app` (outermost, so no other route of the control plane is
/// reachable under the demo host). `None` leaves `app` unchanged.
///
/// `session_key` verifies the portal session cookie that `/ct-wrap/live` requires.
pub fn with_wrap_demo(app: Router, config: Option<WrapDemoConfig>, session_key: &[u8]) -> Router {
    match config {
        Some(config) => {
            eprintln!(
                "ct-control-plane: ct-wrap demo page for host {} from {}{}",
                config.host,
                config.dir.display(),
                if config.invite_url.is_some() {
                    ", invitations at /ct-wrap/live"
                } else {
                    ""
                }
            );
            let config = std::sync::Arc::new(config);
            let key: std::sync::Arc<[u8]> = std::sync::Arc::from(session_key);
            app.layer(axum::middleware::from_fn(
                move |req: Request, next: Next| {
                    let config = config.clone();
                    let key = key.clone();
                    async move { dispatch(&config, &key, req, next).await }
                },
            ))
        }
        None => app,
    }
}

async fn dispatch(config: &WrapDemoConfig, key: &[u8], req: Request, next: Next) -> Response {
    if request_host(req.headers()).as_deref() == Some(config.host.as_str()) {
        return serve_file(&config.dir, req.method(), req.uri().path(), req.headers()).await;
    }
    if req.uri().path() == LIVE_PATH {
        if let Some(url) = &config.invite_url {
            if req.method() != Method::GET {
                return StatusCode::METHOD_NOT_ALLOWED.into_response();
            }
            let name = if config.require_login {
                match crate::portal::session_claims_for(key, req.headers()) {
                    Some(claims) => Some(member_name(&claims)),
                    // No login: to the portal login and back here; no code is minted.
                    None => return login_redirect(),
                }
            } else {
                None
            };
            return live_redirect(url, &config.origin, name.as_deref()).await;
        }
    }
    next.run(req).await
}

/// The request's host name: `Host` without the port, lower case.
fn request_host(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?.trim();
    let name = if host.starts_with('[') {
        // An IPv6 literal: the name ends with the bracket.
        &host[..host.find(']').map_or(host.len(), |i| i + 1)]
    } else {
        host.split_once(':').map_or(host, |(name, _)| name)
    };
    Some(name.trim_end_matches('.').to_ascii_lowercase())
}

/// A file name of the demo directory: one path segment of letters, digits, `.`, `_`, `-`, not
/// starting with a dot. `/` is `index.html`.
fn file_name(path: &str) -> Option<&str> {
    let name = path.strip_prefix('/')?;
    if name.is_empty() {
        return Some("index.html");
    }
    let ok = name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    ok.then_some(name)
}

fn content_type(name: &str) -> &'static str {
    match name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("vtt") => "text/vtt; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        _ => "application/octet-stream",
    }
}

/// The page may load its own files and nothing else; media may also come from a `blob:`.
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// One byte range of a file of `len` bytes, from a `Range` header. `Ok(None)`: no usable range,
/// answer with the whole file (also for several ranges, RFC 9110 §14.2 allows ignoring them).
/// `Err(())`: unsatisfiable (416).
fn byte_range(headers: &HeaderMap, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(value) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return Ok(None);
    };
    let num = |s: &str| -> Option<u64> {
        let s = s.trim();
        (!s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    };
    match (num(first), num(last)) {
        // bytes=N-M
        (Some(a), Some(b)) if a <= b => {
            if a >= len {
                Err(())
            } else {
                Ok(Some((a, b.min(len - 1))))
            }
        }
        // bytes=N-
        (Some(a), None) if last.trim().is_empty() => {
            if a >= len {
                Err(())
            } else {
                Ok(Some((a, (a + OPEN_RANGE_MAX - 1).min(len - 1))))
            }
        }
        // bytes=-N (the last N bytes)
        (None, Some(n)) if first.trim().is_empty() => {
            if n == 0 || len == 0 {
                Err(())
            } else {
                Ok(Some((len.saturating_sub(n), len - 1)))
            }
        }
        _ => Ok(None),
    }
}

async fn serve_file(dir: &Path, method: &Method, path: &str, headers: &HeaderMap) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let Some(name) = file_name(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let full = dir.join(name);
    // A regular file of the directory itself; a link is not followed.
    let len = match tokio::fs::symlink_metadata(&full).await {
        Ok(meta) if meta.file_type().is_file() => meta.len(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let range = match byte_range(headers, len) {
        Ok(range) => range,
        Err(()) => {
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{len}"))],
            )
                .into_response();
        }
    };
    let (status, start, count) = match range {
        Some((a, b)) => (StatusCode::PARTIAL_CONTENT, a, b - a + 1),
        None => (StatusCode::OK, 0, len),
    };
    let mut response = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type(name))
        .header(header::CONTENT_LENGTH, count)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(
            header::CACHE_CONTROL,
            if name.ends_with(".html") || name.ends_with(".js") {
                "no-cache"
            } else {
                "public, max-age=3600"
            },
        );
    if status == StatusCode::PARTIAL_CONTENT {
        response = response.header(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{len}", start, start + count - 1),
        );
    }
    if name.ends_with(".html") {
        response = response.header(header::CONTENT_SECURITY_POLICY, PAGE_CSP);
    }
    if method == Method::HEAD || count == 0 {
        return response
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let mut file = match tokio::fs::File::open(&full).await {
        Ok(f) => f,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    // Streamed in chunks: a request holds at most one chunk in memory.
    let stream = futures::stream::unfold((file, count), |(mut file, left)| async move {
        if left == 0 {
            return None;
        }
        let mut buf = vec![0u8; (left as usize).min(CHUNK)];
        match file.read(&mut buf).await {
            Ok(0) => Some((
                Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
                (file, 0),
            )),
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(buf), (file, left - n as u64)))
            }
            Err(e) => Some((Err(e), (file, 0))),
        }
    });
    response
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// An invite code as `ct-agent expose invite` prints it: `ctw1-` and base32.
fn is_invite_code(code: &str) -> bool {
    code.len() <= 512
        && code
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("ctw1-"))
        && code.len() > 5
        && code[5..].bytes().all(|b| b.is_ascii_alphanumeric())
}

fn no_store(status: StatusCode, text: &'static str) -> Response {
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        text,
    )
        .into_response()
}

/// Where an anonymous visitor of `/ct-wrap/live` goes: the portal login, returning here.
fn login_redirect() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (
                header::LOCATION,
                HeaderValue::from_static("/portal/login?next=/ct-wrap/live"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
    )
        .into_response()
}

/// The member name of a login, for the invite source: the verified e-mail when it is a plain
/// address of at most 128 characters (`[A-Za-z0-9._@+-]`, so an operator can revoke that person),
/// else `sub-` and 16 hex digits of the SHA-256 of the OIDC subject (stable, pseudonymous).
fn member_name(claims: &crate::portal::SessionClaims) -> String {
    if let Some(email) = claims.email.as_deref() {
        let email = email.trim().to_ascii_lowercase();
        if !email.is_empty()
            && email.len() <= 128
            && email
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
        {
            return email;
        }
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(claims.subject.as_bytes());
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("sub-{hex}")
}

async fn live_redirect(invite_url: &str, origin: &str, name: Option<&str>) -> Response {
    let client = match reqwest::Client::builder().timeout(INVITE_TIMEOUT).build() {
        Ok(c) => c,
        Err(_) => {
            return no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                "ct-wrap demo: no invitation available\n",
            )
        }
    };
    let mut request = client.get(invite_url);
    if let Some(name) = name {
        request = request.query(&[("name", name)]);
    }
    let answer = match request.send().await {
        Ok(a) => a,
        Err(_) => {
            return no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                "ct-wrap demo: no invitation available\n",
            )
        }
    };
    if answer.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return no_store(
            StatusCode::TOO_MANY_REQUESTS,
            "ct-wrap demo: many visitors right now, please try again in a minute\n",
        );
    }
    if !answer.status().is_success() {
        return no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            "ct-wrap demo: no invitation available\n",
        );
    }
    let code = match answer.text().await {
        Ok(t) => t.trim().to_string(),
        Err(_) => {
            return no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                "ct-wrap demo: no invitation available\n",
            )
        }
    };
    if !is_invite_code(&code) {
        return no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            "ct-wrap demo: no invitation available\n",
        );
    }
    let location = format!("{}/#{code}", origin.trim_end_matches('/'));
    let Ok(location) = HeaderValue::from_str(&location) else {
        return no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            "ct-wrap demo: no invitation available\n",
        );
    };
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
        ],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tower::ServiceExt;

    struct TempDir(PathBuf);
    impl TempDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir_with_files() -> TempDir {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ct-cp-wrapdemo-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html><title>demo</title>").unwrap();
        let video: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.join("clip.mp4"), &video).unwrap();
        std::fs::write(dir.join(".hidden"), "x").unwrap();
        TempDir(dir)
    }

    const KEY: &[u8] = b"wrap-demo-test-session-key-0123456789";

    fn app(dir: &Path, invite_url: Option<String>) -> Router {
        app_with(dir, invite_url, false)
    }

    fn app_with(dir: &Path, invite_url: Option<String>, require_login: bool) -> Router {
        let inner = Router::new()
            .route("/", get(|| async { "control plane" }))
            .route("/secret", get(|| async { "cp route" }));
        with_wrap_demo(
            inner,
            Some(WrapDemoConfig {
                host: "wrap.example".into(),
                dir: dir.to_path_buf(),
                invite_url,
                origin: "https://wrap.example".into(),
                require_login,
            }),
            KEY,
        )
    }

    async fn get_with(app: Router, host: &str, path: &str, range: Option<&str>) -> Response {
        let mut req = axum::http::Request::builder()
            .uri(path)
            .header("host", host);
        if let Some(r) = range {
            req = req.header("range", r);
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    async fn body(resp: Response) -> Vec<u8> {
        axum::body::to_bytes(resp.into_body(), 64 << 20)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn the_demo_host_gets_the_page_and_nothing_of_the_control_plane() {
        let dir = dir_with_files();
        let resp = get_with(app(dir.path(), None), "wrap.example", "/", None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(body(resp).await, b"<!doctype html><title>demo</title>");
        // The host with a port and in upper case is the same host.
        let resp = get_with(
            app(dir.path(), None),
            "WRAP.example:8443",
            "/index.html",
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        // A route of the control plane does not exist under the demo host.
        for path in ["/secret", "/.hidden", "/../index.html", "/a/b", "/%2e%2e/x"] {
            let resp = get_with(app(dir.path(), None), "wrap.example", path, None).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        }
        // Another host is the control plane, unchanged.
        let resp = get_with(app(dir.path(), None), "portal.example", "/secret", None).await;
        assert_eq!(body(resp).await, b"cp route");
    }

    #[tokio::test]
    async fn only_get_and_head() {
        let dir = dir_with_files();
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/")
            .header("host", "wrap.example")
            .body(Body::empty())
            .unwrap();
        let resp = app(dir.path(), None).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        let req = axum::http::Request::builder()
            .method("HEAD")
            .uri("/clip.mp4")
            .header("host", "wrap.example")
            .body(Body::empty())
            .unwrap();
        let resp = app(dir.path(), None).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_LENGTH], "5000000");
        assert_eq!(resp.headers()[header::ACCEPT_RANGES], "bytes");
        assert!(body(resp).await.is_empty());
    }

    #[tokio::test]
    async fn the_video_answers_byte_ranges() {
        let dir = dir_with_files();
        let all: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=100-199"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()[header::CONTENT_RANGE],
            "bytes 100-199/5000000"
        );
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "video/mp4");
        assert_eq!(body(resp).await, &all[100..200]);
        // An open range is capped; the media element asks again from where it got.
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=0-"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()[header::CONTENT_RANGE],
            format!("bytes 0-{}/5000000", OPEN_RANGE_MAX - 1)
        );
        assert_eq!(body(resp).await, &all[..OPEN_RANGE_MAX as usize]);
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=4999000-"),
        )
        .await;
        assert_eq!(
            resp.headers()[header::CONTENT_RANGE],
            "bytes 4999000-4999999/5000000"
        );
        assert_eq!(body(resp).await, &all[4_999_000..]);
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=-10"),
        )
        .await;
        assert_eq!(body(resp).await, &all[4_999_990..]);
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=6000000-"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(resp.headers()[header::CONTENT_RANGE], "bytes */5000000");
        // Without a range, or with several, the whole file.
        let resp = get_with(
            app(dir.path(), None),
            "wrap.example",
            "/clip.mp4",
            Some("bytes=0-1,5-6"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body(resp).await.len(), 5_000_000);
    }

    #[test]
    fn invite_codes_are_recognised() {
        assert!(is_invite_code("ctw1-abcdefghijklmnopqrstuvwxyz234567"));
        assert!(!is_invite_code("ctw1-"));
        assert!(!is_invite_code("ctw1-abc\r\nLocation: x"));
        assert!(!is_invite_code("https://evil/#ctw1-abc"));
    }

    #[tokio::test]
    async fn live_redirects_to_the_demo_host_with_a_fresh_code() {
        let source = Router::new().route("/", get(|| async { "ctw1-abcdefgh234567\n" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, source).await.unwrap() });
        let dir = dir_with_files();
        let resp = get_with(
            app(dir.path(), Some(format!("http://{addr}/"))),
            "portal.example",
            LIVE_PATH,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "https://wrap.example/#ctw1-abcdefgh234567"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        // A source that answers something else gives no redirect.
        let bad = Router::new().route("/", get(|| async { "<html>no</html>" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, bad).await.unwrap() });
        let resp = get_with(
            app(dir.path(), Some(format!("http://{addr}/"))),
            "portal.example",
            LIVE_PATH,
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        // Without an invite source the path is the control plane's (here: none).
        let resp = get_with(app(dir.path(), None), "portal.example", LIVE_PATH, None).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// An invite source that counts its calls and records the `name` it was asked with.
    async fn counting_source(
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::extract::Query;
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let names = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (c, n) = (calls.clone(), names.clone());
        let source = Router::new().route(
            "/",
            get(move |Query(q): Query<std::collections::HashMap<String, String>>| {
                let (c, n) = (c.clone(), n.clone());
                async move {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    n.lock().unwrap().push(q.get("name").cloned().unwrap_or_default());
                    "ctw1-abcdefgh234567\n"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, source).await.unwrap() });
        (format!("http://{addr}/"), calls, names)
    }

    async fn live_with_cookie(app: Router, cookie: Option<&str>) -> Response {
        let mut req = axum::http::Request::builder()
            .uri(LIVE_PATH)
            .header("host", "portal.example");
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn live_without_login_goes_to_the_login_and_mints_no_code() {
        let (url, calls, _) = counting_source().await;
        let dir = dir_with_files();
        for cookie in [
            None,
            Some("ct_portal_session=garbage.value"),
            // Signed with another key.
            Some(format!("ct_portal_session={}", crate::portal::sign_session_for_test(b"other-key-other-key-other-key", "oidc-subject-xyz")).as_str()),
        ] {
            let resp = live_with_cookie(app_with(dir.path(), Some(url.clone()), true), cookie).await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                resp.headers()[header::LOCATION],
                "/portal/login?next=/ct-wrap/live"
            );
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(resp.headers()[header::REFERRER_POLICY], "no-referrer");
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0, "the invite source was not called");
    }

    #[tokio::test]
    async fn live_with_login_mints_a_code_for_that_member() {
        let (url, calls, names) = counting_source().await;
        let dir = dir_with_files();
        let token = crate::portal::sign_session_with_email_for_test(KEY, "oidc-subject-xyz", "Ada@Example.org");
        let cookie = format!("ct_portal_session={token}");
        let resp = live_with_cookie(app_with(dir.path(), Some(url.clone()), true), Some(&cookie)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "https://wrap.example/#ctw1-abcdefgh234567"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[header::REFERRER_POLICY], "no-referrer");
        // A session without e-mail: a stable pseudonymous name.
        let token = crate::portal::sign_session_for_test(KEY, "oidc-subject-xyz");
        let cookie = format!("ct_portal_session={token}");
        let resp = live_with_cookie(app_with(dir.path(), Some(url), true), Some(&cookie)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        let names = names.lock().unwrap();
        assert_eq!(names[0], "ada@example.org");
        assert!(names[1].starts_with("sub-") && names[1].len() == 20, "{}", names[1]);
        assert!(!names[1].contains("oidc-subject-xyz"), "the subject itself is not passed on");
    }

    #[test]
    fn member_names_are_plain_and_bounded() {
        let c = |sub: &str, email: Option<&str>| crate::portal::SessionClaims {
            subject: sub.into(),
            email: email.map(Into::into),
        };
        assert_eq!(member_name(&c("s", Some(" A.B+x@Example.ORG "))), "a.b+x@example.org");
        for bad in ["a b@example.org", "a&b=c@example.org", "\u{e4}@example.org", &"a".repeat(130)] {
            assert!(member_name(&c("s", Some(bad))).starts_with("sub-"), "{bad}");
        }
        assert_eq!(member_name(&c("s", None)), member_name(&c("s", None)));
        assert_ne!(member_name(&c("s", None)), member_name(&c("t", None)));
    }

    #[test]
    fn login_is_required_unless_switched_off() {
        // Only the explicit off values switch it off; the default and anything else require it.
        let on = |v: Option<&str>| {
            !matches!(v.map(|s| s.to_ascii_lowercase()).as_deref(), Some("0" | "false" | "no" | "off"))
        };
        assert!(on(None) && on(Some("1")) && on(Some("")) && on(Some("yes")));
        assert!(!on(Some("0")) && !on(Some("False")));
    }

    #[test]
    fn host_names() {
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::HOST, HeaderValue::from_str(v).unwrap());
            request_host(&m)
        };
        assert_eq!(h("Wrap.Example:443").as_deref(), Some("wrap.example"));
        assert_eq!(h("wrap.example.").as_deref(), Some("wrap.example"));
        assert_eq!(h("[::1]").as_deref(), Some("[::1]"));
        assert_eq!(h("[::1]:8443").as_deref(), Some("[::1]"));
    }
}
