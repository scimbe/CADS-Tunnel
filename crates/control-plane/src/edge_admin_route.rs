//! #936: the control plane's calls to the edge admin API that name a tunnel by its routing
//! token. The token is a bearer credential, so it travels in the `x-ct-routing-token`
//! header on the token-less route (`POST /admin/revoke`, `GET /admin/tunnel-status`, ...)
//! and never in a URL path, where it would land in every proxy/LB/access log in between
//! (#666). The URL form is kept only as a *fallback*, for the one case where it is the
//! only thing that can work: the edge predates #936 (mixed rollout), which shows as a
//! 404/405 on the header route.
//!
//! The fallback is opt-in per call site (`fallback_on_404`) and only sound for routes whose
//! edge handler never answers 404 itself -- `revoke` and `tunnel-status` (200/400/401 only).
//! `history` and `receipts` DO answer 404 ("store disabled"), so a 404 there is ambiguous and
//! those fail open exactly as they always did: against an old edge the card is simply empty
//! until the edge is updated. Rollout order is therefore **edge first, then control plane**.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use reqwest::{Client, Method, Response};

/// Header carrying the routing token on the edge admin API (same name `authorize-host`
/// has used since #666).
pub(crate) const ROUTING_TOKEN_HEADER: &str = "x-ct-routing-token";

/// `true` the first time `prefix` falls back (so the notice is logged once per route).
fn first_fallback(prefix: &str) -> bool {
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(prefix.to_string())
}

/// Send `method` `{base}{prefix}` with the routing token in [`ROUTING_TOKEN_HEADER`] and the
/// shared secret in `x-ct-admin-token`. With `fallback_on_404`, a 404/405 answer (an edge
/// that predates the header route) is retried once as `{base}{prefix}/{token}`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_edge_admin(
    client: &Client,
    method: Method,
    base: &str,
    prefix: &str,
    routing_token: &str,
    admin_token: &str,
    query: &[(&str, String)],
    fallback_on_404: bool,
) -> reqwest::Result<Response> {
    let base = base.trim_end_matches('/');
    let resp = client
        .request(method.clone(), format!("{base}{prefix}"))
        .query(query)
        .header("x-ct-admin-token", admin_token)
        .header(ROUTING_TOKEN_HEADER, routing_token)
        .send()
        .await?;
    if fallback_on_404 && matches!(resp.status().as_u16(), 404 | 405) {
        if first_fallback(prefix) {
            eprintln!(
                "ct-cp: edge answered {} for {prefix} (header form) -- it predates #936; falling back to the \
                 token-in-URL form for this route. Update the edge, then the control plane (#936)",
                resp.status()
            );
        }
        return client
            .request(method, format!("{base}{prefix}/{routing_token}"))
            .query(query)
            .header("x-ct-admin-token", admin_token)
            .send()
            .await;
    }
    Ok(resp)
}

/// Test support: a recording mock edge shared with the other modules' #936 tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::ROUTING_TOKEN_HEADER;
    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::routing::any;
    use axum::Router;
    use std::sync::{Arc, Mutex};

    pub(crate) type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

    /// A mock edge that records every request's full URI and `x-ct-routing-token`, and
    /// answers `status_for(uri.path())`.
    pub(crate) async fn recording_edge(status_for: fn(&str) -> StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let app = Router::new().fallback(any(move |uri: Uri, h: HeaderMap| {
            let s = s2.clone();
            async move {
                let hdr = h.get(ROUTING_TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(str::to_string);
                s.lock().unwrap().push((uri.to_string(), hdr));
                (status_for(uri.path()), "{\"connected\":false}")
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), seen)
    }

}

#[cfg(test)]
mod tests {
    use super::test_support::recording_edge;
    use super::*;
    use axum::http::StatusCode;

    const TOK: &str = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

    #[tokio::test]
    async fn the_token_travels_in_the_header_and_never_in_the_url() {
        let (base, seen) = recording_edge(|_| StatusCode::OK).await;
        let r = send_edge_admin(&Client::new(), Method::GET, &base, "/admin/tunnel-status", TOK, "adm", &[], true)
            .await
            .unwrap();
        assert!(r.status().is_success());
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "no fallback when the header route answers");
        assert!(!seen[0].0.contains(TOK), "token leaked into the URL: {}", seen[0].0);
        assert_eq!(seen[0].1.as_deref(), Some(TOK));
    }

    #[tokio::test]
    async fn an_old_edge_404_falls_back_to_the_url_form_once_and_only_when_asked() {
        // Old edge: only the legacy `/:token` form exists.
        let (base, seen) = recording_edge(|p| if p.ends_with(TOK) { StatusCode::OK } else { StatusCode::NOT_FOUND }).await;
        let c = Client::new();
        let r = send_edge_admin(&c, Method::POST, &base, "/admin/revoke", TOK, "adm", &[], true).await.unwrap();
        assert!(r.status().is_success(), "the fallback reached the legacy route");
        assert_eq!(seen.lock().unwrap().len(), 2);
        // Without the opt-in a 404 is just a 404 (history/receipts: ambiguous with "store disabled").
        let r = send_edge_admin(&c, Method::GET, &base, "/internal/tunnel/history", TOK, "adm", &[], false).await.unwrap();
        assert_eq!(r.status(), 404);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3, "exactly one extra request, no retry");
        assert!(!seen[2].0.contains(TOK), "{}", seen[2].0);
    }

    #[test]
    fn the_fallback_notice_is_once_per_route() {
        assert!(first_fallback("/admin/route-for-test-936"));
        assert!(!first_fallback("/admin/route-for-test-936"));
    }
}
