//! #936: the control plane's receivers that still serve a routing-token-in-URL form (path
//! segment or query) next to the `x-ct-routing-token` header form. [`warn_legacy_token_forms`]
//! wraps a router so a request that matched such a route logs, once per (route, caller), that
//! the URL form is deprecated -- naming the route *pattern* and the peer address only, never
//! the path, the query, or any header value.

use std::sync::Arc;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use ct_common::legacy_token::LegacyTokenWarn;

/// One deprecated URL form: a router pattern, and -- when only a query parameter of an
/// otherwise-fine route carries the token (`/internal/edges/lookup?token=`) -- that key.
#[derive(Clone, Copy)]
pub(crate) struct LegacySpec {
    pub pattern: &'static str,
    pub query_key: Option<&'static str>,
}

#[derive(Clone)]
struct LayerState {
    warn: Arc<LegacyTokenWarn>,
    specs: &'static [LegacySpec],
}

fn query_has_key(query: Option<&str>, key: &str) -> bool {
    query.is_some_and(|q| q.split('&').any(|kv| kv.split('=').next() == Some(key)))
}

async fn layer(State(st): State<LayerState>, req: Request, next: Next) -> Response {
    if let Some(route) = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_string()) {
        let hit = st.specs.iter().any(|s| {
            s.pattern == route && s.query_key.map_or(true, |k| query_has_key(req.uri().query(), k))
        });
        if hit {
            // The transport's peer, never the client's address that `ConnectInfo` carries when
            // the edge hands it over: this is written to the log, and a client's address must
            // not enter a log that so far held the edge's.
            let caller = crate::client_addr::transport_peer(req.extensions())
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            st.warn.note(&route, &caller);
        }
    }
    next.run(req).await
}

/// Wrap `router` (already `with_state`d) with the once-per-caller deprecation notice.
pub(crate) fn warn_legacy_token_forms(router: Router, specs: &'static [LegacySpec]) -> Router {
    warn_legacy_token_forms_with(router, specs, Arc::new(LegacyTokenWarn::stderr("ct-cp")))
}

/// [`warn_legacy_token_forms`] with an injectable sink (tests).
pub(crate) fn warn_legacy_token_forms_with(
    router: Router,
    specs: &'static [LegacySpec],
    warn: Arc<LegacyTokenWarn>,
) -> Router {
    router.route_layer(axum::middleware::from_fn_with_state(LayerState { warn, specs }, layer))
}

/// `GET /registry/resolve/:token` (header sibling: `GET /registry/resolve`).
pub(crate) const RESOLVE_LEGACY: &[LegacySpec] = &[LegacySpec { pattern: "/registry/resolve/:token", query_key: None }];
/// `POST /registry/authorize-host/:token/:host` (header sibling: `/registry/authorize-host/:host`).
pub(crate) const AUTHORIZE_HOST_LEGACY: &[LegacySpec] =
    &[LegacySpec { pattern: "/registry/authorize-host/:token/:host", query_key: None }];
/// `GET /internal/edges/lookup?token=` (header sibling: `x-ct-routing-token`).
pub(crate) const MESH_LOOKUP_LEGACY: &[LegacySpec] =
    &[LegacySpec { pattern: "/internal/edges/lookup", query_key: Some("token") }];

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use std::sync::Mutex;
    use tower::ServiceExt;

    #[test]
    fn query_key_matching_is_exact() {
        assert!(query_has_key(Some("host=a&token=b"), "token"));
        assert!(!query_has_key(Some("host=a&mytoken=b"), "token"));
        assert!(!query_has_key(None, "token"));
    }

    #[tokio::test]
    async fn warns_once_per_caller_for_the_query_form_only() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = lines.clone();
        let warn = Arc::new(LegacyTokenWarn::with_sink("ct-cp", move |s| l2.lock().unwrap().push(s.to_string())));
        let app = warn_legacy_token_forms_with(
            Router::new().route("/internal/edges/lookup", get(|| async { "ok" })),
            MESH_LOOKUP_LEGACY,
            warn,
        );
        let tok = "ab".repeat(32);
        for uri in [format!("/internal/edges/lookup?token={tok}"), format!("/internal/edges/lookup?token={tok}")] {
            app.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        }
        app.clone().oneshot(Request::get("/internal/edges/lookup?host=h.example").body(Body::empty()).unwrap()).await.unwrap();
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(!lines[0].contains(&tok) && lines[0].contains("/internal/edges/lookup"), "{}", lines[0]);
    }

    /// The caller in this log is the transport's peer, never the client's address that
    /// `ConnectInfo` carries when the edge handed it over.
    #[tokio::test]
    async fn the_log_names_the_transport_peer_not_the_client_address() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = lines.clone();
        let warn = Arc::new(LegacyTokenWarn::with_sink("ct-cp", move |s| l2.lock().unwrap().push(s.to_string())));
        let app = warn_legacy_token_forms_with(
            Router::new().route("/internal/edges/lookup", get(|| async { "ok" })),
            MESH_LOOKUP_LEGACY,
            warn,
        );
        let mut req = Request::get(format!("/internal/edges/lookup?token={}", "ab".repeat(32))).body(Body::empty()).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo("203.0.113.9:0".parse::<std::net::SocketAddr>().unwrap()));
        req.extensions_mut().insert(crate::client_addr::TransportPeer("10.9.8.7:5555".parse().unwrap()));
        app.oneshot(req).await.unwrap();
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("10.9.8.7") && !lines[0].contains("203.0.113.9"), "{}", lines[0]);
    }
}
