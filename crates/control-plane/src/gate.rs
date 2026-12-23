//! Browser-Plane login gate (#382-follow): let a tunnel owner protect their
//! public content behind a Keycloak login, restricted to a per-tunnel email
//! allow-list (`crate::storage::SqliteTunnelStore`'s `require_login`/
//! `tunnel_login_allowlist`). The tunnel owner toggles this and manages the
//! allow-list from the portal (see `portal_api.rs`'s tunnel-settings routes);
//! this module is the gate itself, sitting in front of the demo's own origin
//! via Caddy's `forward_auth` directive.
//!
//! Fully additive: a separate router, separate OIDC callback, and separate
//! session cookie from the existing customer portal login (`portal.rs`) --
//! zero changes to that already-tested path. Uses its **own** registered
//! redirect URI (`CT_GATE_REDIRECT_URI`, defaulting to swapping the portal's
//! own `/portal/callback` for `/gate/callback` when unset) -- this must be
//! added to the Keycloak client's `redirectUris` (`ct-demo-realm.json`, and
//! applied to an already-running realm via the Admin REST API, the exact
//! pattern `scripts/apply-realm-theme.sh` already uses for `accountTheme`).
//!
//! Flow: Caddy's `forward_auth` calls `GET /gate/check` for every request to a
//! gated hostname. No/invalid `ct_gate_session` cookie -> `401`, which Caddy's
//! `handle_errors` turns into a redirect to `GET /gate/start`. That mints a
//! CSRF state + a short-lived cookie recording which hostname/path the visitor
//! wanted, then sends them through the SAME Keycloak realm the portal uses.
//! `GET /gate/callback` verifies the CSRF state, exchanges the code, checks the
//! resulting email against that hostname's allow-list, and either mints a
//! `ct_gate_session` cookie (scoped to the parent domain via
//! `CT_GATE_COOKIE_DOMAIN`, so it's shared across every `*.<zone>` subdomain)
//! and redirects back to the original URL, or shows a clear "not on the access
//! list" page.
//!
//! Share links (#780): the tunnel owner can mint a time-boxed, optionally
//! single-use link from the portal (`portal_api/share.rs`). `GET /gate/share?
//! host=<gated hostname>&token=<token>` redeems it (`SqliteTunnelStore::
//! redeem_share_link`) and mints the SAME `ct_gate_session` cookie the OIDC
//! callback mints -- bound to that one hostname, with the synthetic subject
//! `share:<link id>` in the identity slot and the LINK's expiry as the session's
//! expiry (signed payload and cookie `Max-Age` alike, so a copied cookie dies
//! with the link). No account is involved. `gate_check` honors such a session
//! only for its own hostname, and additionally re-checks that the link is still
//! unrevoked and unexpired, so a revoke in the portal ends live sessions at once.
//! This covers every hostname the login gate covers (Gelb); a Grün/passthrough
//! hostname is never seen by this gate at all -- the agent-side counterpart is
//! ct-agent#185.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::{Form, Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

use crate::oidc::OidcVerifierHandle;
use crate::portal::{identity_from_verified_id_token, oidc_http_client, urlencode, ExchangedIdentity, PortalOidc};
use crate::storage::SqliteTunnelStore;

/// #429: `__Host-`-prefixed, same reasoning as `portal.rs`'s `STATE_COOKIE` --
/// every gated hostname lives on this same shared zone, so without the
/// prefix any OTHER customer subdomain could inject a same-named,
/// `Domain=`-scoped cookie that collides with this one on a victim's gate
/// callback (a login-CSRF against a *different* tenant's gate this time,
/// same mechanism). `__Host-` forces `Secure` + no `Domain=` + `Path=/`,
/// which browsers enforce can only ever be set by the exact host being
/// navigated to -- no subdomain can inject a collision anymore.
const GATE_STATE_COOKIE: &str = "__Host-ct_gate_state";
const GATE_TARGET_COOKIE: &str = "ct_gate_target";
const GATE_SESSION_COOKIE: &str = "ct_gate_session";
const GATE_SESSION_TTL_SECS: u64 = 8 * 60 * 60;
/// #780: the identity slot of a gate session minted from a share link holds
/// `share:<link id>` instead of an email. Keycloak never issues an email
/// containing a colon-prefixed scheme, so the prefix alone tells the two apart;
/// `gate_check` reports it verbatim in `X-Gate-Email` (an origin can tell a
/// share visitor from a signed-in account by the missing `@`).
const GATE_SHARE_SUBJECT_PREFIX: &str = "share:";

/// Exchanges an authorization `code` (against the gate's own `redirect_uri`)
/// for the authenticated identity. Injectable so `gate_callback` is
/// hermetically testable without a live IdP -- same pattern as `portal.rs`'s
/// own `Exchanger`.
type GateExchanger =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<ExchangedIdentity, String>> + Send>> + Send + Sync>;

#[derive(Clone)]
struct GateState {
    tunnels: Arc<SqliteTunnelStore>,
    oidc: Option<PortalOidc>,
    exchange: GateExchanger,
    session_key: Arc<[u8]>,
    /// `Domain=` attribute for `ct_gate_session` (e.g. `.bunsenbrenner.org`), so
    /// the cookie set from this host is sent back on requests to any gated
    /// `*.bunsenbrenner.org` subdomain -- without it the cookie would only ever
    /// be readable on whichever exact host happened to mint it. `None` disables
    /// the gate entirely (routes answer 503): a gate cookie scoped to just one
    /// host is not the cross-subdomain primitive this feature needs.
    cookie_domain: Option<Arc<str>>,
    /// M2M bearer-token path for `/gate/check` (#382-follow): a *different*
    /// verifier than `oidc` above -- `oidc` is authorization-code-flow config
    /// for the interactive browser login this gate already does; `verifier`
    /// validates an already-issued token (real service-account JWTs from
    /// #42's `client_credentials` flow) presented directly in the request,
    /// the same `OidcVerifierHandle` every other bearer-token-accepting route
    /// in this crate already shares (`service.rs::subject_of`). See
    /// `gate_check`'s own doc comment for why this doesn't widen the gate's
    /// actual security property.
    verifier: OidcVerifierHandle,
    /// Whether an email-**allow-list** match must additionally carry the IdP's
    /// `email_verified: true` claim (`CT_GATE_REQUIRE_VERIFIED_EMAIL`). The
    /// allow-list keys on email, but with an open-self-registration realm and no
    /// `verifyEmail`, a self-asserted email is not proof of ownership — so an
    /// unverified account registering an allow-listed address would pass the gate.
    ///
    /// The code default stays `false` (an operator whose realm has no confirmation
    /// flow must not be locked out by upgrading), but **the shipped deployment sets
    /// it to `1`** in `docker/deploy/compose.sso.yml`: since 2026-08-16 ct-demo runs
    /// `verifyEmail=true` over a working SMTP sender, which is exactly the
    /// precondition this doc used to name as missing. Requiring it before that would
    /// have locked out every self-registered user. The
    /// `allow_any_login` path is deliberately unaffected — it never consults the
    /// email at all, so it carries no ownership claim to weaken.
    require_verified_email: bool,
    /// #780: where `share_link_redeemed` rows go. `None` on a router built without
    /// an audit log (every existing test); the redemption itself never depends on it.
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
    /// `CT_GATE_CLIENT_ROUTES`: logins for these host/path prefixes use their own
    /// Keycloak client instead of `oidc.client_id` (so the client can carry its own
    /// `login_theme`). Empty = every gate login uses `oidc.client_id`, as before.
    client_routes: Arc<[GateClientRoute]>,
}

/// Build the Browser-Plane login-gate router: `GET /gate/check` (Caddy
/// `forward_auth` target), `GET /gate/start` (begins the Keycloak login),
/// `GET /gate/callback` (the OIDC redirect target), `GET /gate/share` (#780,
/// redeems a share link). Mounted unconditionally; each handler answers `503`
/// until both `oidc` and `CT_GATE_COOKIE_DOMAIN` are configured, matching this
/// project's opt-in-until-configured convention. `audit` receives
/// `share_link_redeemed` rows (#780); `None` just skips them.
pub fn gate_router(
    tunnels: Arc<SqliteTunnelStore>,
    oidc: Option<PortalOidc>,
    session_key: &[u8],
    verifier: OidcVerifierHandle,
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
) -> Router {
    let cookie_domain = std::env::var("CT_GATE_COOKIE_DOMAIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Arc::from);
    let exchange = default_gate_exchanger();
    let require_verified_email = crate::portal::is_truthy_env("CT_GATE_REQUIRE_VERIFIED_EMAIL");
    let client_routes = parse_client_routes(&std::env::var("CT_GATE_CLIENT_ROUTES").unwrap_or_default(), |k| {
        std::env::var(k).ok()
    });
    for r in client_routes.iter() {
        eprintln!("ct-cp: gate client route {}{} -> {}", r.host, r.path_prefix, r.client_id);
    }
    gate_router_full(
        tunnels,
        oidc,
        session_key,
        exchange,
        cookie_domain,
        verifier,
        require_verified_email,
        audit,
        client_routes.into(),
    )
}

/// Test-only 6-arg builder: keeps the pre-`CT_GATE_REQUIRE_VERIFIED_EMAIL` behavior
/// (email-allow-list match does NOT additionally require a verified email). Production
/// goes through [`gate_router`] → [`gate_router_full`]; only the tests below still use
/// this thin `require_verified_email = false` shim, so it is `#[cfg(test)]`.
#[cfg(test)]
fn gate_router_with(
    tunnels: Arc<SqliteTunnelStore>,
    oidc: Option<PortalOidc>,
    session_key: &[u8],
    exchange: GateExchanger,
    cookie_domain: Option<Arc<str>>,
    verifier: OidcVerifierHandle,
) -> Router {
    gate_router_full(tunnels, oidc, session_key, exchange, cookie_domain, verifier, false, None, Arc::from(Vec::new()))
}

#[allow(clippy::too_many_arguments)]
fn gate_router_full(
    tunnels: Arc<SqliteTunnelStore>,
    oidc: Option<PortalOidc>,
    session_key: &[u8],
    exchange: GateExchanger,
    cookie_domain: Option<Arc<str>>,
    verifier: OidcVerifierHandle,
    require_verified_email: bool,
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
    client_routes: Arc<[GateClientRoute]>,
) -> Router {
    let state = GateState {
        tunnels,
        oidc,
        exchange,
        session_key: Arc::from(session_key.to_vec()),
        cookie_domain,
        verifier,
        require_verified_email,
        audit,
        client_routes,
    };
    Router::new()
        .route("/gate/check", get(gate_check))
        .route("/gate/start", get(gate_start))
        .route("/gate/callback", get(gate_callback))
        .route("/gate/share", get(gate_share))
        .route("/gate/logout", get(gate_logout))
        .route("/gate/request-access", get(gate_request_access_form).post(gate_request_access_submit))
        .with_state(state)
}

/// The production code->identity exchanger: structurally identical to
/// `portal.rs`'s `default_exchanger`, except the token exchange's
/// `redirect_uri` is resolved per-call from the `PortalOidc` handed to the
/// closure at call time (the gate's own, via [`gate_redirect_uri`]) rather
/// than the portal's -- the token endpoint rejects a mismatch against what
/// was sent in the authorize request.
fn default_gate_exchanger() -> GateExchanger {
    Arc::new(move |code: String| {
        Box::pin(async move {
            // The caller (gate_callback) already resolved cfg+redirect_uri once;
            // re-deriving here would need them threaded through the closure's
            // capture, which the injectable-for-tests shape doesn't have. So the
            // production exchanger is invoked with `code` PRE-FORMATTED by
            // gate_callback to carry the resolved redirect_uri alongside it --
            // see the `\u{0}`-joined encoding below and its matching split.
            let Some(ExchangeArgs { code, redirect_uri, token_url, jwks_url, client_id, issuer, code_verifier, secret_env }) =
                decode_exchange_args(&code)
            else {
                return Err("malformed internal exchange arguments".to_string());
            };
            // The secret is resolved here, by the NAME of its variable, so it never travels
            // through the packed argument string (and never into a log line).
            let secret = std::env::var(&secret_env).map_err(|_| format!("missing {secret_env}"))?;
            let form = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("client_id", client_id.as_str()),
                ("client_secret", secret.as_str()),
                ("code_verifier", code_verifier.as_str()),
            ];
            let resp = oidc_http_client()
                .post(&token_url)
                .form(&form)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("token endpoint returned {}", resp.status()));
            }
            let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
            let id_token = body
                .get("id_token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "token response has no id_token".to_string())?;
            let jwks: serde_json::Value = oidc_http_client()
                .get(&jwks_url)
                .send()
                .await
                .map_err(|e| e.to_string())?
                .json()
                .await
                .map_err(|e| e.to_string())?;
            identity_from_verified_id_token(id_token, &jwks, &issuer, &client_id)
        })
    })
}

/// Packs everything the production exchanger's closure needs (it captures
/// nothing itself, unlike the portal's exchanger, so this is threaded through
/// via the `code` string) -- see [`encode_exchange_args`]/[`decode_exchange_args`].
/// A `\u{0}`-joined encoding is safe here: neither an OAuth authorization code
/// nor any of these URLs/ids can contain a NUL byte.
fn encode_exchange_args(code: &str, redirect_uri: &str, client: &GateClient, code_verifier: &str) -> String {
    let cfg = &client.cfg;
    format!(
        "{code}\u{0}{redirect_uri}\u{0}{}\u{0}{}\u{0}{}\u{0}{}\u{0}{code_verifier}\u{0}{}",
        cfg.token_url,
        cfg.jwks_url(),
        cfg.client_id,
        cfg.issuer(),
        client.secret_env
    )
}

/// What the production exchanger needs for one code->token exchange. `secret_env` is the
/// NAME of the variable holding the client secret, not the secret.
#[derive(Debug, PartialEq, Eq)]
struct ExchangeArgs {
    code: String,
    redirect_uri: String,
    token_url: String,
    jwks_url: String,
    client_id: String,
    issuer: String,
    code_verifier: String,
    secret_env: String,
}

fn decode_exchange_args(packed: &str) -> Option<ExchangeArgs> {
    let mut parts = packed.splitn(8, '\u{0}').map(str::to_string);
    let args = ExchangeArgs {
        code: parts.next()?,
        redirect_uri: parts.next()?,
        token_url: parts.next()?,
        jwks_url: parts.next()?,
        client_id: parts.next()?,
        issuer: parts.next()?,
        code_verifier: parts.next()?,
        secret_env: parts.next()?,
    };
    Some(args)
}

/// Default gate client: the portal's own (`CT_OIDC_CLIENT_ID`, secret in `CT_OIDC_CLIENT_SECRET`).
const DEFAULT_CLIENT_SECRET_ENV: &str = "CT_OIDC_CLIENT_SECRET";

/// One entry of `CT_GATE_CLIENT_ROUTES`: logins whose target is `host` and whose return path
/// is `path_prefix` or below it use Keycloak client `client_id` (secret in `secret_env`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct GateClientRoute {
    host: String,
    /// `""` (the whole host) or `/segment[/segment...]` without a trailing slash.
    path_prefix: String,
    client_id: String,
    secret_env: String,
}

/// The client a single gate login runs with: the portal config with `client_id` swapped,
/// plus where its secret lives.
struct GateClient {
    cfg: PortalOidc,
    secret_env: String,
}

/// `CT_GATE_CLIENT_SECRET_<CLIENT ID>`, upper case, anything but `[A-Z0-9]` as `_`:
/// `mydailyidea` -> `CT_GATE_CLIENT_SECRET_MYDAILYIDEA`.
fn client_secret_env(client_id: &str) -> String {
    let id: String = client_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    format!("CT_GATE_CLIENT_SECRET_{id}")
}

/// Parse `CT_GATE_CLIENT_ROUTES`: entries `host[/path/prefix]=client-id`, separated by commas
/// or whitespace, e.g. `demos-34a13a96.bunsenbrenner.org/duell=mydailyidea`. An entry that
/// does not parse, or whose secret variable is unset or empty, is skipped with a log line --
/// that login then keeps using the default client, which still works, instead of breaking.
fn parse_client_routes(spec: &str, get: impl Fn(&str) -> Option<String>) -> Vec<GateClientRoute> {
    let valid_host = |h: &str| {
        !h.is_empty() && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    };
    let valid_prefix = |p: &str| {
        p.is_empty()
            || (p.starts_with('/')
                && !p.contains("//")
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'-' || b == b'_'))
    };
    let valid_client = |c: &str| {
        !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    let mut out = Vec::new();
    for entry in spec.split(|c: char| c == ',' || c.is_whitespace()).filter(|e| !e.is_empty()) {
        let Some((target, client_id)) = entry.split_once('=') else {
            eprintln!("ct-cp: CT_GATE_CLIENT_ROUTES: ignoring {entry:?} (expected host[/path]=client-id)");
            continue;
        };
        let target = target.to_ascii_lowercase();
        let (host, path_prefix) = match target.find('/') {
            Some(i) => (target[..i].to_string(), target[i..].trim_end_matches('/').to_string()),
            None => (target.clone(), String::new()),
        };
        if !valid_host(&host) || !valid_prefix(&path_prefix) || !valid_client(client_id) {
            eprintln!("ct-cp: CT_GATE_CLIENT_ROUTES: ignoring {entry:?} (invalid host, path or client id)");
            continue;
        }
        let secret_env = client_secret_env(client_id);
        if get(&secret_env).map(|s| s.trim().is_empty()).unwrap_or(true) {
            eprintln!("ct-cp: CT_GATE_CLIENT_ROUTES: ignoring {entry:?} ({secret_env} is not set)");
            continue;
        }
        out.push(GateClientRoute { host, path_prefix, client_id: client_id.to_string(), secret_env });
    }
    out
}

/// The route for a login to `host` returning to `return_path`: the longest matching path
/// prefix wins; a prefix matches itself and anything below it (`/duell`, `/duell/x`,
/// `/duell?x`), never a sibling that merely starts with the same letters (`/duellx`).
fn route_for<'a>(routes: &'a [GateClientRoute], host: &str, return_path: &str) -> Option<&'a GateClientRoute> {
    let under = |prefix: &str| {
        prefix.is_empty()
            || return_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
    };
    routes
        .iter()
        .filter(|r| r.host == host && under(&r.path_prefix))
        .max_by_key(|r| r.path_prefix.len())
}

fn gate_client(cfg: &PortalOidc, routes: &[GateClientRoute], host: &str, return_path: &str) -> GateClient {
    match route_for(routes, host, return_path) {
        Some(r) => GateClient {
            cfg: PortalOidc { client_id: r.client_id.clone(), ..cfg.clone() },
            secret_env: r.secret_env.clone(),
        },
        None => GateClient { cfg: cfg.clone(), secret_env: DEFAULT_CLIENT_SECRET_ENV.to_string() },
    }
}

/// Keycloak page language for a gate login: `lang` from `/gate/start` when it names one of
/// the realm's locales (`de`, `en`, also as `de-DE`/`de_AT`), otherwise `en` -- the
/// English-first default every gate login had before, so apps that send nothing see no change.
fn gate_ui_locale(lang: Option<&str>) -> &'static str {
    let base = lang.unwrap_or("").trim().to_ascii_lowercase();
    let base = base.split(['-', '_']).next().unwrap_or("");
    match base {
        "de" => "de",
        _ => "en",
    }
}

const GATE_PKCE_CTX: &[u8] = b"ct-gate-pkce-v1";

/// PKCE code_verifier (RFC 7636) for the login with this `state`: a MAC over the state, so
/// it needs no cookie or server-side store of its own, is never sent to the browser, and
/// cannot be computed without the gate's key even by someone who knows the state.
/// 32 bytes base64url without padding = 43 characters, the RFC's minimum length.
fn pkce_verifier(key: &[u8], state: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(GATE_PKCE_CTX);
    m.update(state.as_bytes());
    URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
}

/// S256 challenge: base64url(SHA-256(verifier)) without padding.
fn pkce_challenge(verifier: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::Digest;
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn gate_unconfigured() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "Browser-Plane login gate is not configured on this deployment").into_response()
}

/// The gate's own redirect URI: `CT_GATE_REDIRECT_URI` if set, else the
/// portal's `redirect_uri` with `/portal/callback` swapped for `/gate/callback`
/// -- a sensible zero-extra-config default for the common case where both
/// live on the same host.
fn gate_redirect_uri(portal_redirect_uri: &str) -> Option<String> {
    std::env::var("CT_GATE_REDIRECT_URI")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            portal_redirect_uri
                .ends_with("/portal/callback")
                .then(|| portal_redirect_uri.replace("/portal/callback", "/gate/callback"))
        })
}

#[derive(Deserialize)]
struct CheckQuery {
    host: Option<String>,
}

/// The verified-email response header `GET /gate/check` sets on a `200` when a
/// real gate session backs it (never on the "not gated at all" `200` -- there's
/// no identity to report there). A demo's Caddyfile forwards this into the
/// actual request via `forward_auth`'s `copy_headers`, so the origin/bridge can
/// read who's really signed in instead of trusting anything client-supplied.
const GATE_EMAIL_HEADER: &str = "x-gate-email";
/// The OIDC subject (`sub` of the id_token) of the login behind a gate session, next to `X-Gate-Email`.
/// An origin that already trusts `X-Gate-Email` (it called `/gate/check` itself, or Caddy copied the
/// header from this response) can bind an account to the subject instead of the e-mail alone, so an
/// address re-used at an identity provider cannot take over the account (CADS-DEMO-wrapper #137,
/// security review M3). Same contract as the email header: present on EVERY 200, and EXPLICITLY EMPTY
/// whenever there is no login subject -- not gated, a session minted before sessions carried the
/// subject, a share-link session, a bearer service account -- so a client-supplied value is always
/// overwritten and absence never means anything.
const GATE_SUB_HEADER: &str = "x-gate-sub";

/// `GET /gate/check`: Caddy's `forward_auth` target. `X-Forwarded-Host` (Caddy
/// sets this automatically) or a `?host=` query param names the hostname being
/// visited. A demo's Caddyfile wires this call UNCONDITIONALLY -- the on/off
/// toggle lives entirely server-side (the tunnel owner's `require_login`
/// setting), not in Caddy's own config -- so: `200` immediately when the host
/// doesn't have the gate enabled at all; `200` (with the verified email in
/// `X-Gate-Email`, and the login's OIDC subject in `X-Gate-Sub`) when it does AND a valid,
/// unexpired `ct_gate_session` cookie for exactly that host is present.
///
/// Otherwise a `302` straight to `/gate/start` -- **not** a bare `401` for
/// Caddy's `handle_errors` to convert. Confirmed against Caddy's own docs:
/// `forward_auth` copies a non-2xx auth-backend response straight to the
/// client verbatim, it never reaches `handle_errors` at all ("this response
/// should typically involve a redirect to the login page... of the
/// authentication gateway" -- i.e. issuing the redirect is *this handler's*
/// job, not Caddy's). An earlier version of this handler returned a bare
/// `401` and relied on `handle_errors`, which never actually fired -- caught
/// live testing the first real gated demo (devsystem-demo.bunsenbrenner.org,
/// #382), not from re-reading the docs first.
async fn gate_check(State(st): State<GateState>, headers: HeaderMap, Query(q): Query<CheckQuery>) -> Response {
    // #393: normalize at the boundary -- DNS hostnames are case-insensitive
    // (RFC 4343), and everything downstream of this point (the target cookie
    // this handler's own redirect below encodes, the session claims minted
    // at /gate/callback, `claims.host == host` a few lines down) compares
    // this value verbatim. storage.rs's own lookups are additionally
    // COLLATE NOCASE as defense-in-depth against already-stored mixed-case
    // data, but the request/session/target flow itself needs ONE canonical
    // casing to stay internally consistent across the whole login round trip.
    let Some(host) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or(q.host)
        .map(|h| h.to_ascii_lowercase())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match st.tunnels.require_login_for_hostname(&host) {
        // #433: this used to be a bare `200` with NO `X-Gate-Email` header at
        // all -- fine for a well-behaved `forward_auth copy_headers` config
        // (which only forwards headers this response actually sets), but a
        // reverse proxy configured to copy the auth response's headers onto
        // the ALREADY-INCOMING client request (rather than starting from a
        // clean slate) would leave whatever `X-Gate-Email` value the CLIENT
        // itself supplied completely untouched on the "not gated at all"
        // path -- there being nothing here to overwrite it with. The origin
        // is meant to trust this header as verified identity; a client that
        // can set it directly defeats that. Setting it explicitly to EMPTY
        // here means any client-supplied value is always overwritten with a
        // definite "no identity", never silently left as whatever the client
        // sent, regardless of how the reverse proxy's copy semantics work.
        Ok(false) => {
            return (
                StatusCode::OK,
                [(GATE_EMAIL_HEADER, HeaderValue::from_static("")), (GATE_SUB_HEADER, HeaderValue::from_static(""))],
            )
                .into_response()
        }
        Ok(true) => {}
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let now = now_secs();
    if let Some(claims) =
        cookie_value(&headers, GATE_SESSION_COOKIE).and_then(|t| verify_gate_session(&st.session_key, &t, now))
    {
        // #780: a session minted from a share link is honored exactly like a login
        // session for ITS host (the host binding above is what keeps it from
        // satisfying any other host's gate -- the allow-list is never consulted for
        // it), PLUS the link itself must still be unrevoked and unexpired: the
        // cookie is stateless, so this one primary-key lookup is what makes a
        // portal-side Revoke take effect on sessions already handed out.
        // A login session is re-checked against the hostname's CURRENT allow-list, so
        // removing an email (or turning "any login" off, or the hostname changing hands)
        // takes effect immediately instead of when the 8h cookie expires.
        let still_authorized = || match claims.email.strip_prefix(GATE_SHARE_SUBJECT_PREFIX) {
            Some(link_id) => matches!(st.tunnels.share_link_active(link_id, &host, now), Ok(true)),
            None => {
                matches!(st.tunnels.allow_any_login_for_hostname(&host), Ok(true))
                    || matches!(st.tunnels.email_allowed_for_hostname(&host, &claims.email), Ok(true))
            }
        };
        if claims.host == host && still_authorized() {
            if let Ok(v) = HeaderValue::from_str(&claims.email) {
                // The subject only for a login session (share links have none); a subject that cannot
                // ride in a header value is reported as empty -- never a guess, never the email.
                let login = !claims.email.starts_with(GATE_SHARE_SUBJECT_PREFIX);
                let sub = claims
                    .subject
                    .as_deref()
                    .filter(|s| login && !s.is_empty())
                    .and_then(|s| HeaderValue::from_str(s).ok())
                    .unwrap_or_else(|| HeaderValue::from_static(""));
                return (StatusCode::OK, [(GATE_EMAIL_HEADER, v), (GATE_SUB_HEADER, sub)]).into_response();
            }
            // A malformed/non-ASCII email can't ride in a header value -- fall
            // through to the redirect below (no identity to report is worse
            // than none at all here).
        }
    }
    // M2M path (#382-follow): a headless caller (e.g. devsystem_iterate --remote)
    // has no browser session to hold `ct_gate_session` and never will -- it can
    // only ever authenticate via a real, already-verified `Authorization: Bearer`
    // token (a #42 service-account `client_credentials` JWT). Accepting it here
    // is NOT a scope-widening of the gate's own security property, for the same
    // reason `service.rs::subject_of_topology`'s doc comment gives for its
    // identical dual-auth precedent: both paths must resolve to a subject this
    // host's OWNER explicitly allow-listed -- reusing `tunnel_login_allowlist`
    // (the exact table/check `email_allowed_for_hostname` already enforces for
    // the cookie path, not a new parallel authorization surface) rather than
    // trusting any valid token from any service account anywhere. The column is
    // untyped TEXT; a service-account token's `sub` (its real Keycloak client id)
    // is stored/checked the same way an email is -- the owner adds it to the
    // allow-list the same way, from the same UI, once #42-follow exposes that.
    if let Ok(subject) = crate::service::subject_of(&st.verifier, &headers) {
        // #501: same order as the browser callback -- allow-any first, then the strict
        // list. The bearer token was already cryptographically verified by subject_of.
        if matches!(st.tunnels.allow_any_login_for_hostname(&host), Ok(true))
            || matches!(st.tunnels.email_allowed_for_hostname(&host, &subject), Ok(true))
        {
            if let Ok(v) = HeaderValue::from_str(&subject) {
                // A service account is no person's login: its client id already rides in X-Gate-Email,
                // X-Gate-Sub stays explicitly empty (no account binding for M2M callers).
                return (StatusCode::OK, [(GATE_EMAIL_HEADER, v), (GATE_SUB_HEADER, HeaderValue::from_static(""))]).into_response();
            }
        }
    }
    let Some(cfg) = &st.oidc else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(gate_host) = gate_public_host(&cfg.redirect_uri) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // Caddy's forward_auth sets X-Forwarded-Uri to the ORIGINAL request path
    // the visitor wanted -- so the round trip through Keycloak lands them back
    // where they meant to go, not always the site root.
    let return_path = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    let location = format!(
        "https://{gate_host}/gate/start?host={}&return={}",
        urlencode(&host),
        urlencode(return_path)
    );
    (StatusCode::FOUND, [(axum::http::header::LOCATION, location)]).into_response()
}

/// The control plane's own public host, e.g. `bunsenbrenner.org` from
/// `https://bunsenbrenner.org/portal/callback` -- where `/gate/start` (and
/// this whole gate router) actually lives, as opposed to whichever gated
/// hostname `gate_check` was just asked about.
fn gate_public_host(portal_redirect_uri: &str) -> Option<&str> {
    portal_redirect_uri.strip_prefix("https://").or_else(|| portal_redirect_uri.strip_prefix("http://"))?.split('/').next()
}

#[derive(Deserialize)]
struct StartQuery {
    host: String,
    #[serde(rename = "return")]
    return_path: Option<String>,
    /// Optional page language of the app that sent the visitor here (`de`, `en`).
    lang: Option<String>,
}

/// `GET /gate/start?host=X&return=Y`: begins the Keycloak login for the gate.
/// `404` if `host` doesn't have the login gate enabled at all -- refusing to
/// act as an open redirect for an arbitrary hostname that isn't actually gated.
async fn gate_start(State(st): State<GateState>, Query(q): Query<StartQuery>) -> Response {
    // #393: this endpoint is independently public (not just reached via
    // gate_check's own redirect), so it normalizes its own `host` too --
    // this is what actually flows into the target cookie below and becomes
    // /gate/callback's `claims.host`, so it's the canonical point where the
    // whole login round trip's casing gets fixed for good.
    let host = q.host.to_ascii_lowercase();
    let (Some(cfg), Some(_domain)) = (&st.oidc, &st.cookie_domain) else {
        return gate_unconfigured();
    };
    match st.tunnels.require_login_for_hostname(&host) {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "this hostname does not require login").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
    let Some(redirect_uri) = gate_redirect_uri(&cfg.redirect_uri) else {
        return gate_unconfigured();
    };
    let return_path = safe_return_path(q.return_path);
    let target = format!("{host}|{return_path}");
    let state = bound_state(&st.session_key, &target);
    let client = gate_client(cfg, &st.client_routes, &host, &return_path);
    let challenge = pkce_challenge(&pkce_verifier(&st.session_key, &state));
    let authorize_url =
        client.cfg.authorize_redirect_to(&state, &redirect_uri, gate_ui_locale(q.lang.as_deref()), &challenge);
    let mut resp = Redirect::to(&authorize_url).into_response();
    set_cookie(&mut resp, &gate_state_cookie(&state));
    set_cookie(&mut resp, &gate_target_cookie(&target));
    resp
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

/// `GET /gate/callback`: the gate's own OIDC redirect target -- see the module
/// doc comment for the full flow. Verifies CSRF state, exchanges the code,
/// checks the resulting email against the target hostname's allow-list, and
/// either mints `ct_gate_session` + redirects back, or shows a clear rejection
/// page (no session minted).
async fn gate_callback(State(st): State<GateState>, headers: HeaderMap, Query(q): Query<CallbackQuery>) -> Response {
    let (Some(cfg), Some(domain)) = (&st.oidc, &st.cookie_domain) else {
        return gate_unconfigured();
    };
    let code = q.code.as_deref().unwrap_or("");
    let state = q.state.as_deref().unwrap_or("");
    if code.is_empty() || state.is_empty() {
        return gate_sign_in_incomplete(&headers, StatusCode::BAD_REQUEST);
    }
    if cookie_value(&headers, GATE_STATE_COOKIE).as_deref() != Some(state) {
        return gate_csrf_mismatch_response(&headers);
    }
    let Some(target) = cookie_value(&headers, GATE_TARGET_COOKIE) else {
        return (StatusCode::BAD_REQUEST, "missing gate target -- please retry from the original link").into_response();
    };
    // The target cookie is not `__Host-`, so a sibling subdomain can plant one; only
    // the target this login was started for (bound into the `__Host-` state) counts.
    if !state_binds_target(&st.session_key, state, &target) {
        let mut resp = (StatusCode::FORBIDDEN, "gate target does not match this login").into_response();
        set_cookie(&mut resp, &cleared_gate_state_cookie());
        set_cookie(&mut resp, &cleared_gate_target_cookie());
        return resp;
    }
    let Some((host, return_path)) = target.split_once('|') else {
        // #1000: clear both cookies on this failure branch too, matching every
        // other failure branch below -- otherwise a stale target cookie
        // survives this error until its 600s Max-Age and can feed the
        // CSRF-mismatch retry page on a later, unrelated callback.
        let mut resp = (StatusCode::BAD_REQUEST, "malformed gate target").into_response();
        set_cookie(&mut resp, &cleared_gate_state_cookie());
        set_cookie(&mut resp, &cleared_gate_target_cookie());
        return resp;
    };
    let Some(redirect_uri) = gate_redirect_uri(&cfg.redirect_uri) else {
        // #1000: same reasoning as the malformed-target branch just above.
        let mut resp = gate_unconfigured();
        set_cookie(&mut resp, &cleared_gate_state_cookie());
        set_cookie(&mut resp, &cleared_gate_target_cookie());
        return resp;
    };

    // Same host + return path as at /gate/start (both bound into the state), so the same
    // client; the verifier is re-derived from the state that was just checked above.
    let client = gate_client(cfg, &st.client_routes, host, return_path);
    let packed = encode_exchange_args(code, &redirect_uri, &client, &pkce_verifier(&st.session_key, state));
    match (st.exchange)(packed).await {
        Ok(identity) => {
            let email = identity.email.unwrap_or_default();
            // #501: "any authenticated account" mode short-circuits the allow-list -- the
            // successful OIDC exchange above IS the legitimation then. Checked first so an
            // empty allow-list no longer means "nobody" for self-service tunnels; with the
            // flag off (the default), behavior is byte-for-byte the strict membership check.
            //
            // CT_GATE_REQUIRE_VERIFIED_EMAIL: the allow-list keys on email, but in an
            // open-self-registration realm with no verifyEmail a self-asserted email is not
            // proof of ownership -- so under the flag an allow-list match ALSO requires the
            // IdP's `email_verified`. `allow_any_login` is untouched: it never reads the
            // email, so there is no ownership claim to protect there.
            let email_allowlisted = st.tunnels.email_allowed_for_hostname(host, &email).unwrap_or(false)
                && (!st.require_verified_email || identity.email_verified);
            let allowed =
                st.tunnels.allow_any_login_for_hostname(host).unwrap_or(false) || email_allowlisted;
            if !allowed {
                let mut resp = (StatusCode::FORBIDDEN, Html(access_denied_html(host))).into_response();
                set_cookie(&mut resp, &cleared_gate_state_cookie());
                set_cookie(&mut resp, &cleared_gate_target_cookie());
                return resp;
            }
            let now = now_secs();
            let token =
                sign_gate_session_for_subject(&st.session_key, host, &email, &identity.subject, now + GATE_SESSION_TTL_SECS);
            let mut resp = Redirect::to(&format!("https://{host}{return_path}")).into_response();
            set_cookie(&mut resp, &gate_session_cookie(&token, domain));
            set_cookie(&mut resp, &cleared_gate_state_cookie());
            set_cookie(&mut resp, &cleared_gate_target_cookie());
            resp
        }
        Err(e) => {
            eprintln!("ct-cp: gate OIDC code exchange failed: {e}");
            let mut resp = (StatusCode::BAD_GATEWAY, "sign-in failed").into_response();
            set_cookie(&mut resp, &cleared_gate_state_cookie());
            set_cookie(&mut resp, &cleared_gate_target_cookie());
            resp
        }
    }
}

#[derive(Deserialize)]
struct ShareQuery {
    host: String,
    token: Option<String>,
    #[serde(rename = "return")]
    return_path: Option<String>,
}

/// Longest share-link token this route bothers hashing: the real ones are 43
/// characters (32 bytes, unpadded base64url); anything far longer is junk.
const MAX_SHARE_TOKEN_LEN: usize = 128;

/// `GET /gate/share?host=X&token=T[&return=/path]` (#780): redeem a share link
/// for gated hostname `host`. On success mints the same host-bound
/// `ct_gate_session` cookie [`gate_callback`] mints -- identity slot
/// `share:<link id>`, expiry = the LINK's expiry (signed payload and `Max-Age`
/// both) -- and redirects to `https://<host><return>`; `return` must be an
/// absolute path and defaults to `/`. `host` is validated the same way
/// [`gate_start`] validates its own (404 unless the login gate is on for it),
/// so this route can't be turned into an open redirect either: the only
/// redirect target is a hostname that is both gated and named by a row whose
/// token hash the visitor just proved knowledge of. An expired, used-up,
/// revoked, or unknown token gets [`share_denied_html`] with a `403` and no
/// cookie.
async fn gate_share(State(st): State<GateState>, Query(q): Query<ShareQuery>) -> Response {
    let host = q.host.to_ascii_lowercase();
    let Some(domain) = &st.cookie_domain else {
        return gate_unconfigured();
    };
    match st.tunnels.require_login_for_hostname(&host) {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "this hostname does not require login").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
    let token = q.token.unwrap_or_default();
    if token.is_empty() || token.len() > MAX_SHARE_TOKEN_LEN {
        return (StatusCode::FORBIDDEN, Html(share_denied_html(&host))).into_response();
    }
    let now = now_secs();
    match st.tunnels.redeem_share_link(&host, &token, now) {
        Ok(Some(link)) => {
            let subject = format!("{GATE_SHARE_SUBJECT_PREFIX}{}", link.link_id);
            if let Some(log) = &st.audit {
                // Best-effort by that store's own contract; detail names the link, never
                // the token.
                let _ = log.record(
                    &subject,
                    "share_link_redeemed",
                    Some(&link.tunnel_id),
                    Some(&format!("link={} host={host} single_use={}", link.link_id, link.single_use)),
                );
            }
            let exp = link.expires_at.max(now + 1);
            let session = sign_gate_session(&st.session_key, &host, &subject, exp);
            let return_path = safe_return_path(q.return_path);
            let mut resp = Redirect::to(&format!("https://{host}{return_path}")).into_response();
            set_cookie(&mut resp, &gate_session_cookie_with_max_age(&session, domain, exp - now));
            resp
        }
        // #1001: this denial means only that THIS redeem attempt is refused (an
        // expired/used/unknown token) -- it does not itself end a session minted
        // from an earlier, valid redeem of the same (now-revoked) link. Live-session
        // revocation is enforced separately in gate_check (share_link_active), on
        // every request; neither path is the sole gate on its own.
        Ok(None) => (StatusCode::FORBIDDEN, Html(share_denied_html(&host))).into_response(),
        Err(e) => {
            eprintln!("ct-cp: gate share-link redeem failed: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "share link lookup failed").into_response()
        }
    }
}

/// Shared `<!doctype html>...<style>...<div class="card">...</div>` shell for the gate's
/// small set of static pages (#...): only the title and the card's inner HTML differ page
/// to page; `extra_style` appends further CSS rules inside the same `<style>` block (e.g.
/// the request-access form's input/label/button rules, or the CSRF page's `.retry` button)
/// for the one or two pages that need them, `""` for the rest.
fn gate_page(title: &str, inner_html: &str, extra_style: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
 :root{{--bg:#0e1116;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
       --accent:#d98a4f;--accent-ink:#20130a;--serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}}
 body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      display:flex;min-height:100vh;align-items:center;justify-content:center}}
 .card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:2.5rem;max-width:480px}}
 h1{{font-family:var(--serif);font-weight:600;font-size:1.4rem;margin:.2rem 0 1rem}}
 p{{color:var(--muted);font-size:.95rem;line-height:1.5}}
 a{{color:var(--accent)}}
 code{{background:#0d1117;border:1px solid var(--border);border-radius:6px;padding:.1rem .35rem}}
{extra_style}</style></head><body>
<div class="card">
{inner_html}
</div>
</body></html>"#
    )
}

/// The share-link denial page (#780): the specific line is what a recipient
/// needs ("ask for a new link"), and the normal sign-in is offered as the
/// alternative for someone who does have an account on the access list.
fn share_denied_html(host: &str) -> String {
    let inner = format!(
        r#" <h1>This share link is no longer valid</h1>
 <p>This share link has expired or was already used. Ask whoever shared
    <code>{host}</code> with you for a new one.</p>
 <p>Have an account on its access list?
    <a href="/gate/start?host={host_q}&amp;return=%2F">Sign in instead</a>.</p>"#,
        host = crate::portal::escape(host),
        host_q = urlencode(host),
    );
    gate_page("Share link not valid", &inner, "")
}

/// The CSRF-state cookie is a single slot per browser/host: a second
/// `/gate/start` in flight at the same time (a second tab, a reload of the
/// Keycloak redirect, going back and retrying) silently overwrites it, so
/// completing an earlier attempt lands here with a state that no longer
/// matches. Rather than a dead-end error, `ct_gate_target` is left untouched
/// on this path (only the success/denied/exchange-error branches clear it),
/// so it still names the most recent attempt's host+return -- enough to offer
/// a one-click "try again" straight back into `/gate/start` instead of making
/// the visitor navigate back to wherever they started.
/// "Sign in again" for the target a visitor started from (`/gate/start` re-checks that the host is gated).
fn gate_retry_url(headers: &HeaderMap) -> Option<String> {
    let target = cookie_value(headers, GATE_TARGET_COOKIE)?;
    let (host, return_path) = target.split_once('|')?;
    Some(format!("/gate/start?host={}&return={}", urlencode(host), urlencode(return_path)))
}

/// `/gate/callback` reached without a code or state (a link straight to the IdP, an IdP error, a
/// reload): a short page instead of bare text, status unchanged, with a way to start over for the
/// target the visitor came from when the browser still has it. Never continues by itself and echoes
/// nothing from the request.
fn gate_sign_in_incomplete(headers: &HeaderMap, status: StatusCode) -> Response {
    let button = match gate_retry_url(headers) {
        Some(url) => format!(r#" <a class="retry" href="{url}">Sign in again</a>"#),
        None => String::new(),
    };
    let inner = format!(
        r#" <h1>Sign-in could not be completed</h1>
 <p>The sign-in did not finish in this browser. This happens when a sign-in link is opened directly,
    when the page was reloaded, or when the sign-in was started in another tab. Nothing was changed.
    Open the page you wanted again to sign in.</p>
{button}"#
    );
    let extra_style = r#" a.retry{display:inline-block;margin-top:1rem;background:var(--accent);color:var(--accent-ink);
      font-weight:600;text-decoration:none;padding:.6rem 1.1rem;border-radius:8px}
"#;
    let mut resp = (status, Html(gate_page("Sign-in not completed", &inner, extra_style))).into_response();
    let h = resp.headers_mut();
    h.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(axum::http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    resp
}

fn gate_csrf_mismatch_response(headers: &HeaderMap) -> Response {
    let retry = gate_retry_url(headers);
    match retry {
        Some(retry_url) => {
            let mut resp = (StatusCode::FORBIDDEN, Html(csrf_expired_html(&retry_url))).into_response();
            set_cookie(&mut resp, &cleared_gate_state_cookie());
            set_cookie(&mut resp, &cleared_gate_target_cookie());
            resp
        }
        // No target cookie either -- nothing to recover to (e.g. a forged
        // callback hit with no prior /gate/start at all); the old plain
        // 403 is the honest response here.
        None => gate_sign_in_incomplete(headers, StatusCode::FORBIDDEN),
    }
}

#[derive(Deserialize)]
struct LogoutQuery {
    host: Option<String>,
    #[serde(rename = "return")]
    return_path: Option<String>,
}

/// `GET /gate/logout`: clears the `ct_gate_session` cookie -- the piece that
/// was entirely missing before (#214-follow): `ct_gate_session` is HttpOnly by
/// design (same reasoning as the portal's own session cookie), so no
/// client-side JS on a gated page could ever clear it, and there was no
/// server route to do it either. Logs the visitor out of **every** gated
/// hostname at once (the cookie is shared across the whole `Domain=` zone by
/// design -- see `gate_session_cookie`), matching how a single Keycloak SSO
/// identity backs every gate session. Does **not** end the underlying
/// Keycloak SSO session (unlike `/portal/logout`'s RP-Initiated Logout) --
/// deliberately scoped to just this gate, since the same `ct-portal` Keycloak
/// client also backs the portal login, and ending that SSO session here would
/// silently log the visitor out of the portal too, a much bigger blast radius
/// than "log out of this one gated demo" implies.
async fn gate_logout(State(st): State<GateState>, Query(q): Query<LogoutQuery>) -> Response {
    let Some(domain) = &st.cookie_domain else {
        return gate_unconfigured();
    };
    // #428: `q.host` used to go straight into the redirect target with no
    // check that it's a real, currently-tracked hostname at all -- a bare
    // `?host=evil.example` issued a 302 to an attacker from this trusted
    // origin (a phishing primitive that also launders the domain's
    // reputation). Validated against `routing_token_for_hostname` (the same
    // durable `subject_tunnels` lookup every other real-hostname check in
    // this module uses) before it's ever allowed into the redirect target;
    // an unknown host falls through to the same safe default as "no host
    // given at all". Lowercased first, matching #393's normalize-at-entry
    // convention (the lookup itself isn't `COLLATE NOCASE`).
    let known_host = q
        .host
        .map(|h| h.to_ascii_lowercase())
        .filter(|h| matches!(st.tunnels.routing_token_for_hostname(h), Ok(Some(_))));
    let target = match known_host {
        Some(host) => {
            let return_path = safe_return_path(q.return_path);
            format!("https://{host}{return_path}")
        }
        // No specific (or no *known*) hostname given -- land on the control plane's own
        // public host (the same one /gate/start's redirects resolve to),
        // never a bare, hardcoded domain.
        None => match st.oidc.as_ref().and_then(|cfg| gate_public_host(&cfg.redirect_uri)) {
            Some(h) => format!("https://{h}/"),
            None => return gate_unconfigured(),
        },
    };
    let mut resp = Redirect::to(&target).into_response();
    set_cookie(&mut resp, &cleared_gate_session_cookie(domain));
    resp
}

/// Shown when the CSRF-state cookie no longer matches the callback's `state`
/// -- almost always a second `/gate/start` (another tab, a reload, going back
/// and retrying) clobbering the single state-cookie slot before the first
/// attempt finished, not an actual forged callback. `retry_url` is built by
/// [`gate_csrf_mismatch_response`] entirely from `urlencode`-escaped pieces of
/// our own previously-set `ct_gate_target` cookie, so it's safe to embed as-is.
fn csrf_expired_html(retry_url: &str) -> String {
    let inner = format!(
        r#" <h1>Sign-in session expired</h1>
 <p>This usually happens when sign-in was started twice at once &mdash; a second
    tab, a page reload, or going back and trying again. Just start over below;
    it only takes a moment.</p>
 <a class="retry" href="{retry_url}">Try signing in again</a>"#
    );
    let extra_style = r#" a.retry{display:inline-block;margin-top:1rem;background:var(--accent);color:var(--accent-ink);
      font-weight:600;text-decoration:none;padding:.6rem 1.1rem;border-radius:8px}
 a.retry:hover{filter:brightness(1.05)}
"#;
    gate_page("Sign-in session expired", &inner, extra_style)
}

fn access_denied_html(host: &str) -> String {
    let inner = format!(
        r#" <h1>You're not on the access list</h1>
 <p>Your sign-in succeeded, but your email isn't on the list of people invited to
    <code>{host}</code>. If you think this is a mistake, contact whoever shared
    this link with you.</p>
 <p>New here and don't know who to ask?
    <a href="/gate/request-access?host={host_q}">Request access</a> instead.</p>"#,
        host = crate::portal::escape(host),
        host_q = urlencode(host),
    );
    gate_page("Not on the access list", &inner, "")
}

/// `GET /gate/request-access?host=...` (#382-follow, issue #18): the real
/// self-service next step linked from `access_denied_html` above -- a visitor
/// who just failed the allow-list check gets a real form instead of a dead
/// end with no way to reach whoever administers it. Only rendered for a
/// hostname that actually has the gate enabled right now (mirrors
/// `record_access_request`'s own check) -- a stray or typo'd host gets an
/// honest 404 rather than a form that can never actually be recorded.
async fn gate_request_access_form(State(st): State<GateState>, Query(q): Query<RequestAccessQuery>) -> Response {
    // #393: normalized here too -- rendered into the form's own hidden `host`
    // field below, so the POST submit (gate_request_access_submit) inherits
    // the same canonical casing without needing its own separate fix.
    let host = q.host.to_ascii_lowercase();
    match st.tunnels.require_login_for_hostname(&host) {
        Ok(true) => Html(request_access_form_html(&host, None)).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown or ungated hostname").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "lookup failed").into_response(),
    }
}

#[derive(Deserialize)]
struct RequestAccessQuery {
    host: String,
}

#[derive(Deserialize)]
struct RequestAccessForm {
    host: String,
    email: String,
    #[serde(default)]
    note: String,
}

async fn gate_request_access_submit(State(st): State<GateState>, Form(form): Form<RequestAccessForm>) -> Response {
    let email = form.email.trim();
    // Real bound, not just cosmetic: the column has no length constraint of its
    // own (SQLite is dynamically typed), so an unbounded note/email would let a
    // single submission bloat this table -- same discipline as every other
    // free-text field this session's own Trojan-Source/injection sweep already
    // applies elsewhere in this codebase's request bodies.
    let note: String = form.note.chars().take(500).collect();
    if !crate::portal::valid_email(email) {
        return Html(request_access_form_html(&form.host, Some("Enter a real email address."))).into_response();
    }
    match st.tunnels.record_access_request(&form.host, email, &note, now_secs()) {
        Ok(true) => Html(request_recorded_html(&form.host)).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "unknown or ungated hostname").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "could not record the request").into_response(),
    }
}

fn request_access_form_html(host: &str, error: Option<&str>) -> String {
    let host_escaped = crate::portal::escape(host);
    let error_html = error
        .map(|e| format!(r#"<p class="err">{}</p>"#, crate::portal::escape(e)))
        .unwrap_or_default();
    let inner = format!(
        r#" <h1>Request access</h1>
 <p>Ask the owner of <code>{host_escaped}</code> to add you to its access list.</p>
 {error_html}
 <form method="post" action="/gate/request-access">
  <input type="hidden" name="host" value="{host_escaped}">
  <label>Your email
   <input type="email" name="email" required maxlength="254" placeholder="you@example.com">
  </label>
  <label>Note (optional)
   <textarea name="note" maxlength="500" rows="3" placeholder="Who you are / why you're asking"></textarea>
  </label>
  <button type="submit">Send request</button>
 </form>"#
    );
    let extra_style = r#" p.err{color:#f0883e}
 label{display:block;margin-top:1rem;font-size:.9rem;color:var(--text)}
 input,textarea{width:100%;box-sizing:border-box;margin-top:.3rem;background:#0d1117;border:1px solid var(--border);
       border-radius:6px;color:var(--text);padding:.5rem;font:inherit}
 button{margin-top:1.4rem;background:var(--accent);color:var(--accent-ink);border:0;border-radius:8px;
       padding:.55rem 1.1rem;font-weight:600;cursor:pointer}
"#;
    gate_page("Request access", &inner, extra_style)
}

fn request_recorded_html(host: &str) -> String {
    let host_escaped = crate::portal::escape(host);
    let inner = format!(
        r#" <h1>Request recorded</h1>
 <p>The owner of <code>{host_escaped}</code> can see your request and grant access from their
    dashboard. No automatic notification is sent -- if it's urgent, reach them another way too.</p>"#
    );
    gate_page("Request recorded", &inner, "")
}

/// The in-host path to return to after login. It ends up in a `Set-Cookie` value and a
/// `Location` header, so anything but a plain absolute path (no `;`/`,` that would add
/// cookie attributes, no whitespace or control characters) falls back to `/`.
fn safe_return_path(path: Option<String>) -> String {
    path.filter(|p| p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic() && b != b';' && b != b','))
        .unwrap_or_else(|| "/".to_string())
}

fn set_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let part = part.trim();
        part.strip_prefix(name).and_then(|rest| rest.strip_prefix('=')).map(str::to_string)
    })
}

fn random_state() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn gate_state_cookie(state: &str) -> String {
    format!("{GATE_STATE_COOKIE}={state}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax")
}

fn cleared_gate_state_cookie() -> String {
    format!("{GATE_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

fn gate_target_cookie(target: &str) -> String {
    format!("{GATE_TARGET_COOKIE}={target}; Path=/gate; Max-Age=600; HttpOnly; Secure; SameSite=Lax")
}

fn cleared_gate_target_cookie() -> String {
    format!("{GATE_TARGET_COOKIE}=; Path=/gate; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

/// `Domain=` (not `Path=`) scoped, unlike every other cookie here: this one
/// must be readable by `GET /gate/check` when a visitor hits ANY gated
/// `*.<zone>` subdomain, not just the host that minted it.
fn gate_session_cookie(token: &str, domain: &str) -> String {
    gate_session_cookie_with_max_age(token, domain, GATE_SESSION_TTL_SECS)
}

/// [`gate_session_cookie`] with an explicit `Max-Age` (#780): a share-link
/// session's cookie lives exactly as long as the link's remaining TTL, matching
/// the `exp` inside its signed payload. Every other attribute is identical, so
/// [`cleared_gate_session_cookie`] clears this one too.
fn gate_session_cookie_with_max_age(token: &str, domain: &str, max_age_secs: u64) -> String {
    format!(
        "{GATE_SESSION_COOKIE}={token}; Domain={domain}; Path=/; Max-Age={max_age_secs}; \
         HttpOnly; Secure; SameSite=Lax"
    )
}

/// The same cookie with an immediate expiry -- `Domain=`/`Path=` MUST match
/// [`gate_session_cookie`] exactly, or the browser treats this as a
/// *different* cookie and the original one survives untouched (#214-follow).
pub(crate) fn cleared_gate_session_cookie(domain: &str) -> String {
    format!("{GATE_SESSION_COOKIE}=; Domain={domain}; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

use ct_common::time::now_secs;

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation label, distinct from `portal.rs`'s own `SESSION_CTX` (even
/// though both may share the same signing key bytes) -- a gate-session token
/// must never be reinterpretable as a portal session or vice versa.
const GATE_SESSION_CTX: &[u8] = b"ct-gate-session-v1";

fn gate_session_mac(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(GATE_SESSION_CTX);
    m.update(payload);
    m.finalize().into_bytes().to_vec()
}

use ct_common::hex::encode as hex;

use ct_common::hex::decode as unhex;

use ct_common::ct::eq as ct_eq;

const GATE_TARGET_CTX: &[u8] = b"ct-gate-target-v1";

fn target_tag(key: &[u8], nonce: &str, target: &str) -> String {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(GATE_TARGET_CTX);
    m.update(nonce.as_bytes());
    m.update(b"\0");
    m.update(target.as_bytes());
    hex(&m.finalize().into_bytes()[..16])
}

/// OIDC `state` for a gate login: a random nonce plus a MAC over the target it was
/// started for, so the callback can tell the real target cookie from a planted one.
fn bound_state(key: &[u8], target: &str) -> String {
    let nonce = random_state();
    let tag = target_tag(key, &nonce, target);
    format!("{nonce}.{tag}")
}

fn state_binds_target(key: &[u8], state: &str, target: &str) -> bool {
    state
        .split_once('.')
        .is_some_and(|(nonce, tag)| ct_eq(tag.as_bytes(), target_tag(key, nonce, target).as_bytes()))
}

fn sign_gate_session(key: &[u8], host: &str, email: &str, exp: u64) -> String {
    let payload = format!("{}:{}:{exp}", hex(host.as_bytes()), hex(email.as_bytes()));
    format!("{payload}.{}", hex(&gate_session_mac(key, payload.as_bytes())))
}

/// Like [`sign_gate_session`], plus the OIDC subject as an optional fourth payload field. Only the
/// login path mints it: [`delegated_subject`] needs an account, and an email is not one. Sessions
/// minted earlier keep working for `/gate/check`; they just cannot be delegated until the next login.
fn sign_gate_session_for_subject(key: &[u8], host: &str, email: &str, subject: &str, exp: u64) -> String {
    let payload = format!("{}:{}:{exp}:{}", hex(host.as_bytes()), hex(email.as_bytes()), hex(subject.as_bytes()));
    format!("{payload}.{}", hex(&gate_session_mac(key, payload.as_bytes())))
}

struct GateSessionClaims {
    host: String,
    email: String,
    subject: Option<String>,
}

/// The account behind a gate session, for a trusted origin acting for its own visitor (see
/// `installations.rs`). `ct_gate_session` is `Domain=`-scoped, so every tunnel on the zone sees it:
/// the session alone must never grant anything beyond its host. Hence the caller names the one host
/// it is configured for, and share-link sessions (no account) and pre-subject sessions yield `None`.
pub(crate) fn delegated_subject(key: &[u8], token: &str, host: &str, now: u64) -> Option<String> {
    let claims = verify_gate_session(key, token, now)?;
    if !claims.host.eq_ignore_ascii_case(host) || claims.email.starts_with(GATE_SHARE_SUBJECT_PREFIX) {
        return None;
    }
    claims.subject.filter(|s| !s.is_empty())
}

/// Accepts a token signed under the current key or, during a rotation (#862), under the
/// verify-only `CT_PORTAL_SESSION_KEY_PREVIOUS`. Signing only ever uses the current key.
fn verify_gate_session(key: &[u8], token: &str, now: u64) -> Option<GateSessionClaims> {
    verify_gate_session_with(key, crate::key_rotation::previous_session_key(), token, now)
}

fn verify_gate_session_with(key: &[u8], previous: Option<&[u8]>, token: &str, now: u64) -> Option<GateSessionClaims> {
    ct_common::rotation::verify_with_either(key, previous, |k| verify_gate_session_one(k, token, now))
}

fn verify_gate_session_one(key: &[u8], token: &str, now: u64) -> Option<GateSessionClaims> {
    let (payload, tag_hex) = token.rsplit_once('.')?;
    let mut parts = payload.splitn(4, ':');
    let host_hex = parts.next()?;
    let email_hex = parts.next()?;
    let exp_str = parts.next()?;
    let subject_hex = parts.next();
    if exp_str.parse::<u64>().ok()? <= now {
        return None;
    }
    if !ct_eq(&gate_session_mac(key, payload.as_bytes()), &unhex(tag_hex)?) {
        return None;
    }
    let host = String::from_utf8(unhex(host_hex)?).ok()?;
    let email = String::from_utf8(unhex(email_hex)?).ok()?;
    let subject = match subject_hex {
        Some(h) => Some(String::from_utf8(unhex(h)?).ok()?),
        None => None,
    };
    Some(GateSessionClaims { host, email, subject })
}

#[cfg(test)]
pub(crate) fn sign_gate_session_for_test(key: &[u8], host: &str, email: &str, subject: Option<&str>, exp: u64) -> String {
    match subject {
        Some(s) => sign_gate_session_for_subject(key, host, email, s, exp),
        None => sign_gate_session(key, host, email, exp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_path_cannot_inject_cookie_attributes_or_leave_the_host() {
        assert_eq!(safe_return_path(Some("/app/page?x=1".into())), "/app/page?x=1");
        assert_eq!(safe_return_path(None), "/");
        assert_eq!(safe_return_path(Some("https://evil.example/".into())), "/");
        assert_eq!(safe_return_path(Some("/;Domain=example.com;Path=/".into())), "/");
        assert_eq!(safe_return_path(Some("/a,b".into())), "/");
        assert_eq!(safe_return_path(Some("/a b".into())), "/");
        assert_eq!(safe_return_path(Some("/a\r\nSet-Cookie: x=1".into())), "/");
    }
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const TEST_KEY: &[u8] = b"test-session-key";

    /// #862: rotation. The previous session key is verify-only for gate sessions too.
    #[test]
    fn rotated_gate_session_current_and_previous_accepted_unrelated_rejected_862() {
        const OLD: &[u8] = b"gate-old-session-key";
        let now = 1_000_000u64;
        let exp = now + 3600;
        let old = sign_gate_session_for_subject(OLD, "a.example", "o@example.com", "sub-old", exp);
        let new = sign_gate_session(TEST_KEY, "a.example", "n@example.com", exp);
        let other = sign_gate_session(b"unrelated-key", "a.example", "x@example.com", exp);
        let ok = |k: &[u8], p: Option<&[u8]>, t: &str, at: u64| verify_gate_session_with(k, p, t, at);

        assert_eq!(ok(TEST_KEY, Some(OLD), &new, now).unwrap().email, "n@example.com");
        let c = ok(TEST_KEY, Some(OLD), &old, now).expect("old gate session still valid");
        assert_eq!((c.email.as_str(), c.subject.as_deref()), ("o@example.com", Some("sub-old")));
        assert!(ok(TEST_KEY, Some(OLD), &other, now).is_none());
        assert!(ok(TEST_KEY, None, &old, now).is_none(), "no previous configured");
        assert!(ok(TEST_KEY, Some(OLD), &old, exp + 1).is_none(), "expiry still enforced");
        assert!(ok(TEST_KEY, Some(TEST_KEY), &old, now).is_none(), "previous == current is just the current key");
        // minted with the current key => not valid for a verifier that only knows the previous one
        assert!(ok(OLD, None, &new, now).is_none());
    }

    /// An OIDC `state` correctly bound to `target` (`host|return`), as
    /// `/gate/start` mints it, but with a fixed nonce so a test can put the same
    /// value in both the query and the cookie.
    fn test_state(target: &str) -> String {
        format!("testnonce.{}", super::target_tag(TEST_KEY, "testnonce", target))
    }

    fn callback_uri(target: &str) -> String {
        format!("/gate/callback?code=abc&state={}", test_state(target))
    }

    fn callback_cookie(target: &str) -> String {
        format!("{GATE_STATE_COOKIE}={}; {GATE_TARGET_COOKIE}={target}", test_state(target))
    }

    fn cfg() -> PortalOidc {
        PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".to_string(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".to_string(),
            client_id: "ct-portal".to_string(),
            redirect_uri: "https://bunsenbrenner.org/portal/callback".to_string(),
        }
    }

    fn stub_exchanger(email: &str) -> GateExchanger {
        let email = email.to_string();
        Arc::new(move |_code: String| {
            let email = email.clone();
            Box::pin(async move {
                Ok(ExchangedIdentity {
                    subject: "test-subject".to_string(),
                    email: Some(email),
                    email_verified: true,
                })
            })
        })
    }

    /// Like [`stub_exchanger`] but the IdP does NOT assert `email_verified` — a
    /// self-registered account in an open-registration, no-verifyEmail realm.
    fn stub_exchanger_unverified(email: &str) -> GateExchanger {
        let email = email.to_string();
        Arc::new(move |_code: String| {
            let email = email.clone();
            Box::pin(async move {
                Ok(ExchangedIdentity {
                    subject: "test-subject".to_string(),
                    email: Some(email),
                    email_verified: false,
                })
            })
        })
    }

    fn failing_exchanger() -> GateExchanger {
        Arc::new(|_code: String| Box::pin(async move { Err("boom".to_string()) }))
    }

    #[test]
    fn gate_session_roundtrips_and_rejects_a_wrong_host_or_expired_token() {
        let now = 1_000_000u64;
        let token = sign_gate_session(TEST_KEY, "demo.example", "alice@example.com", now + 3600);
        let claims = verify_gate_session(TEST_KEY, &token, now).unwrap();
        assert_eq!(claims.host, "demo.example");

        assert!(verify_gate_session(TEST_KEY, &token, now + 3601).is_none(), "expired token rejected");
        assert!(verify_gate_session(b"wrong-key", &token, now).is_none(), "wrong key rejected");
        assert!(verify_gate_session(TEST_KEY, "garbage", now).is_none(), "malformed token rejected");
    }

    #[test]
    fn gate_redirect_uri_defaults_by_swapping_the_portal_callback_path() {
        assert_eq!(
            gate_redirect_uri("https://bunsenbrenner.org/portal/callback"),
            Some("https://bunsenbrenner.org/gate/callback".to_string())
        );
        assert_eq!(gate_redirect_uri("https://bunsenbrenner.org/something-else"), None);
    }

    #[tokio::test]
    async fn gate_check_is_always_200_for_a_hostname_that_doesnt_require_login() {
        // The on/off toggle lives entirely server-side -- a demo's Caddyfile calls
        // /gate/check unconditionally, so an ungated hostname must never 401 just
        // because no session cookie is present.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create("alice", "demo", Some("not-gated.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        // Deliberately never call set_require_login.
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "not-gated.bunsenbrenner.org")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn gate_check_requires_a_session_cookie_matching_the_requested_host() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "alice@example.com", now_secs()).unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());

        // No cookie at all -> 302 straight to /gate/start (NOT a bare 401 --
        // forward_auth copies our response to the client verbatim, so this
        // handler must issue the redirect itself; Caddy's handle_errors never
        // sees a forward_auth non-2xx at all).
        let bare = app
            .clone()
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("x-forwarded-uri", "/room/1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bare.status(), StatusCode::FOUND);
        let location = bare.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.starts_with("https://bunsenbrenner.org/gate/start?"), "got {location}");
        assert!(location.contains("host=demo.bunsenbrenner.org"));
        assert!(location.contains("return=%2Froom%2F1"), "carries the original path so the round trip lands back where the visitor meant to go: {location}");

        // A valid session for a DIFFERENT host -> still redirected (no cross-tunnel replay).
        let now = now_secs();
        let wrong_host_token = sign_gate_session(TEST_KEY, "other.bunsenbrenner.org", "alice@example.com", now + 3600);
        let wrong = app
            .clone()
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("cookie", format!("{GATE_SESSION_COOKIE}={wrong_host_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::FOUND, "a session minted for a different host is refused");

        // A valid session for the RIGHT host -> 200, with the verified email
        // available to Caddy's forward_auth via X-Gate-Email.
        let right_token = sign_gate_session(TEST_KEY, "demo.bunsenbrenner.org", "alice@example.com", now + 3600);
        let ok = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("cookie", format!("{GATE_SESSION_COOKIE}={right_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(GATE_EMAIL_HEADER).unwrap(), "alice@example.com");
    }

    #[tokio::test]
    async fn gate_check_stops_admitting_a_session_once_its_email_leaves_the_allow_list() {
        // A gate session is an 8h cookie; removing someone from the allow-list
        // (or switching allow-any off) must take effect on the next request,
        // not when that cookie happens to expire.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", now_secs()).unwrap());
        let app = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("bob@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let token = sign_gate_session(TEST_KEY, "demo.bunsenbrenner.org", "bob@example.com", now_secs() + 3600);
        let check = |app: Router| {
            let token = token.clone();
            async move {
                app.oneshot(
                    Request::get("/gate/check")
                        .header("x-forwarded-host", "demo.bunsenbrenner.org")
                        .header("cookie", format!("{GATE_SESSION_COOKIE}={token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
            }
        };
        assert_eq!(check(app.clone()).await, StatusCode::OK, "allow-listed session passes");
        assert!(tunnels.login_allowlist_remove("alice", &t.id, "bob@example.com").unwrap());
        assert_eq!(check(app).await, StatusCode::FOUND, "the same, still-unexpired session is refused after removal");
    }

    #[tokio::test]
    async fn gate_callback_refuses_a_target_cookie_the_state_was_not_minted_for() {
        // A sibling tunnel on the shared cookie domain can plant
        // `ct_gate_target`; the state MAC must catch a swapped target even
        // when the state itself round-trips correctly.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", now_secs()).unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("bob@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let minted_for = "demo.bunsenbrenner.org|/room/1";
        let state = test_state(minted_for);
        let resp = app
            .oneshot(
                Request::get(format!("/gate/callback?code=abc&state={state}"))
                    .header(
                        "cookie",
                        format!("{GATE_STATE_COOKIE}={state}; {GATE_TARGET_COOKIE}=demo.bunsenbrenner.org|/evil"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get_all("set-cookie").iter().all(|c| !c.to_str().unwrap().starts_with(&format!("{GATE_SESSION_COOKIE}="))), "no session minted");
    }

    #[tokio::test]
    async fn gate_callback_clears_both_cookies_on_a_malformed_target_1000() {
        // #1000: a target cookie that round-trips the state MAC correctly (so
        // state_binds_target passes) but has no '|' separator -- malformed, not
        // tampered. Before this fix, this branch returned BAD_REQUEST without
        // clearing either cookie, unlike every other failure branch in this
        // handler.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("bob@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let target = "no-pipe-here";
        let state = test_state(target);
        let resp = app
            .oneshot(
                Request::get(format!("/gate/callback?code=abc&state={state}"))
                    .header("cookie", format!("{GATE_STATE_COOKIE}={state}; {GATE_TARGET_COOKIE}={target}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let set_cookies: Vec<String> = resp.headers().get_all("set-cookie").iter().map(|c| c.to_str().unwrap().to_string()).collect();
        assert!(set_cookies.contains(&cleared_gate_state_cookie()), "state cookie must be cleared: {set_cookies:?}");
        assert!(set_cookies.contains(&cleared_gate_target_cookie()), "target cookie must be cleared: {set_cookies:?}");
    }

    #[tokio::test]
    async fn gate_check_sets_an_explicitly_empty_email_header_when_the_hostname_isnt_gated_at_all_433() {
        // #433: this used to omit the header entirely on the "not gated" path,
        // relying on ABSENCE as the "no verified identity" signal -- fragile
        // under a reverse-proxy config that copies auth-response headers onto
        // an already-incoming client request rather than a clean slate, where
        // an absent header leaves a client-forged `X-Gate-Email` untouched
        // instead of overwriting it. Now the header is always present, and
        // explicitly EMPTY (not absent) is the "no verified identity" signal
        // -- a value a client-supplied header can be overwritten with but
        // never be genuinely mistaken for, regardless of proxy copy semantics.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create("alice", "demo", Some("not-gated.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "not-gated.bunsenbrenner.org")
                    // A client attempting to spoof identity by supplying the
                    // header itself -- this must never survive as a non-empty
                    // value on the response Caddy would copy from.
                    .header(GATE_EMAIL_HEADER, "attacker@evil.example")
                    .header(GATE_SUB_HEADER, "attacker-subject")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(GATE_EMAIL_HEADER).map(|v| v.to_str().unwrap()),
            Some(""),
            "must be explicitly empty, not absent and not the client-supplied value"
        );
        assert_eq!(
            resp.headers().get(GATE_SUB_HEADER).map(|v| v.to_str().unwrap()),
            Some(""),
            "X-Gate-Sub follows the same contract: explicitly empty, never the client-supplied value"
        );
    }

    /// CADS-DEMO-wrapper #137 (security review M3): a login session carries the OIDC subject; /gate/check hands it to
    /// the origin in X-Gate-Sub next to X-Gate-Email, so the origin can bind the account to the subject. A session
    /// minted before sessions carried the subject reports it EXPLICITLY EMPTY (never absent, never the email).
    #[tokio::test]
    async fn gate_check_reports_the_login_subject_in_x_gate_sub_and_empty_for_a_session_without_one() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "alice@example.com", now_secs()).unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let now = now_secs();
        let get = |token: String, spoof: Option<&'static str>| {
            let app = app.clone();
            async move {
                let mut r = Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("cookie", format!("{GATE_SESSION_COOKIE}={token}"));
                if let Some(v) = spoof {
                    r = r.header(GATE_SUB_HEADER, v);
                }
                app.oneshot(r.body(Body::empty()).unwrap()).await.unwrap()
            }
        };

        // a login session with its subject: both headers, the subject exactly as the id_token's sub
        let with_sub = sign_gate_session_for_subject(TEST_KEY, "demo.bunsenbrenner.org", "alice@example.com", "f3a1c2d4-5b6e-4f70-8a91-b2c3d4e5f607", now + 3600);
        let ok = get(with_sub, Some("attacker-subject")).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(GATE_EMAIL_HEADER).unwrap(), "alice@example.com");
        assert_eq!(ok.headers().get(GATE_SUB_HEADER).unwrap(), "f3a1c2d4-5b6e-4f70-8a91-b2c3d4e5f607", "the session's subject, not the client's");
        assert_eq!(ok.headers().get_all(GATE_SUB_HEADER).iter().count(), 1, "exactly one X-Gate-Sub");

        // a session minted before sessions carried the subject: still admitted, X-Gate-Sub explicitly empty
        let pre = sign_gate_session(TEST_KEY, "demo.bunsenbrenner.org", "alice@example.com", now + 3600);
        let old = get(pre, Some("attacker-subject")).await;
        assert_eq!(old.status(), StatusCode::OK);
        assert_eq!(old.headers().get(GATE_EMAIL_HEADER).unwrap(), "alice@example.com");
        assert_eq!(old.headers().get(GATE_SUB_HEADER).map(|v| v.to_str().unwrap()), Some(""));

        // the subject is covered by the session MAC: changing it in the cookie is a forged session -> redirect
        let forged = sign_gate_session_for_subject(TEST_KEY, "demo.bunsenbrenner.org", "alice@example.com", "victim-subject", now + 3600);
        let (payload, tag) = forged.rsplit_once('.').unwrap();
        let mut parts: Vec<&str> = payload.split(':').collect();
        let other = hex(b"attacker-subject");
        parts[3] = &other;
        let tampered = format!("{}.{tag}", parts.join(":"));
        assert_eq!(get(tampered, None).await.status(), StatusCode::FOUND, "a session with a swapped subject is not a session");
    }

    /// #382-follow (M2M): a headless caller with no browser session (e.g.
    /// `devsystem_iterate --remote`) can never hold `ct_gate_session`, but a
    /// real Keycloak service-account bearer token whose subject the tunnel
    /// owner explicitly allow-listed must clear the gate exactly like a
    /// cookie session does -- same 200 + X-Gate-Email contract.
    #[tokio::test]
    async fn gate_check_accepts_an_allow_listed_bearer_token_as_an_alternative_to_the_cookie() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};

        let secret = b"realm-secret";
        let issuer = "https://kc.example/realms/ct";
        let verifier = std::sync::Arc::new(crate::oidc::OidcVerifier::from_hs_secret(secret, issuer));

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels
            .login_allowlist_add("alice", &t.id, "svc-android-build@clients", now_secs())
            .unwrap());

        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::new(Some(verifier)),
        );

        let now = now_secs();
        let claims = serde_json::json!({ "sub": "svc-android-build@clients", "iss": issuer, "exp": now + 3600 });
        let jwt = encode(&JwtHeader::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret)).unwrap();

        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "an allow-listed service-account token clears the gate");
        assert_eq!(resp.headers().get(GATE_EMAIL_HEADER).unwrap(), "svc-android-build@clients");
        assert_eq!(
            resp.headers().get(GATE_SUB_HEADER).map(|v| v.to_str().unwrap()),
            Some(""),
            "a service account is no person's login: no subject for account binding"
        );
    }

    /// A valid, correctly-signed bearer token whose subject the owner never
    /// allow-listed must NOT bypass the gate -- it's a real credential, just
    /// not one this host's owner authorized, so it falls through to the
    /// normal redirect exactly like "no credential at all" would.
    #[tokio::test]
    async fn gate_check_falls_through_to_redirect_for_a_valid_bearer_token_thats_not_allow_listed() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};

        let secret = b"realm-secret";
        let issuer = "https://kc.example/realms/ct";
        let verifier = std::sync::Arc::new(crate::oidc::OidcVerifier::from_hs_secret(secret, issuer));

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        // Deliberately never allow-list this subject.

        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::new(Some(verifier)),
        );

        let now = now_secs();
        let claims = serde_json::json!({ "sub": "some-other-service@clients", "iss": issuer, "exp": now + 3600 });
        let jwt = encode(&JwtHeader::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(secret)).unwrap();

        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("authorization", format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND, "a valid but non-allow-listed token doesn't bypass the gate");
    }

    /// An invalid/malformed/garbage bearer token must never bypass the gate
    /// either -- `subject_of` returning `Err` is just another reason to fall
    /// through to the normal redirect, not a special case.
    #[tokio::test]
    async fn gate_check_falls_through_to_redirect_for_a_malformed_bearer_token() {
        let secret = b"realm-secret";
        let issuer = "https://kc.example/realms/ct";
        let verifier = std::sync::Arc::new(crate::oidc::OidcVerifier::from_hs_secret(secret, issuer));

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::new(Some(verifier)),
        );

        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("authorization", "Bearer not-a-real-jwt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND, "a malformed token doesn't bypass the gate");
    }

    #[tokio::test]
    async fn gate_start_refuses_to_act_as_an_open_redirect_for_a_hostname_that_isnt_gated() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(Request::get("/gate/start?host=not-gated.bunsenbrenner.org&return=/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn gate_start_mints_csrf_and_target_cookies_and_redirects_to_keycloak_for_a_gated_hostname() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get("/gate/start?host=demo.bunsenbrenner.org&return=/room/1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.starts_with("https://kc.example/realms/ct/protocol/openid-connect/auth?"));
        assert!(location.contains("redirect_uri=https%3A%2F%2Fbunsenbrenner.org%2Fgate%2Fcallback"));
        assert!(
            location.contains("&prompt=login&"),
            "devsystem#20: gate_start must force a real re-auth, never silently reuse an existing Keycloak SSO session: {location}"
        );

        let cookies: Vec<_> = resp.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect();
        let state_cookie = cookies
            .iter()
            .find(|c| c.starts_with(&format!("{GATE_STATE_COOKIE}=")))
            .expect("sets the state cookie");
        // #429: the real guarantees the `__Host-` prefix's name relies on --
        // browsers refuse to honor the prefix at all unless these hold, so
        // this is what actually makes the cookie un-collidable by another
        // subdomain of the shared zone.
        assert!(!state_cookie.contains("Domain="), "__Host- cookies must be host-only, no Domain=: {state_cookie}");
        assert!(
            state_cookie.contains("Path=/;") || state_cookie.ends_with("Path=/"),
            "__Host- requires exact Path=/: {state_cookie}"
        );
        assert!(state_cookie.contains("Secure"), "__Host- requires Secure: {state_cookie}");
        assert!(cookies
            .iter()
            .any(|c| c.starts_with(&format!("{GATE_TARGET_COOKIE}=demo.bunsenbrenner.org"))));
    }

    #[tokio::test]
    // devsystem#20: reported live -- clicking the in-app "logout" link only clears
    // this host's own gate cookie (see `gate_logout`'s doc comment), so the very
    // next "Sign in" click silently re-authenticated as the SAME account via the
    // still-live `auth.bunsenbrenner.org` SSO session, with no prompt at all. This
    // is the one place `gate_start` can still force a real credentials check.
    async fn gate_start_forces_a_real_reauth_instead_of_silently_reusing_an_existing_sso_session_devsystem_20() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(Request::get("/gate/start?host=demo.bunsenbrenner.org&return=/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.contains("prompt=login"),
            "must send the standard OIDC prompt=login parameter so Keycloak re-authenticates \
             regardless of any existing SSO session, instead of silently redirecting straight \
             back into the app as whoever was already signed in: {location}"
        );
    }

    #[tokio::test]
    async fn gate_callback_rejects_a_mismatched_or_missing_csrf_state() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());

        let no_state = app
            .clone()
            .oneshot(Request::get("/gate/callback?code=abc&state=xyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(no_state.status(), StatusCode::FORBIDDEN, "no state cookie at all -> refused");

        let mismatched = app
            .oneshot(
                Request::get("/gate/callback?code=abc&state=xyz")
                    .header("cookie", format!("{GATE_STATE_COOKIE}=different"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatched.status(), StatusCode::FORBIDDEN, "mismatched state -> refused");
    }

    /// The realistic case behind #CSRF-state reports: a second `/gate/start`
    /// (another tab, a reload) overwrote `ct_gate_state` before the first
    /// attempt's Keycloak redirect landed back at `/gate/callback`. The
    /// mismatch is still refused, but since `ct_gate_target` still names a
    /// real host+return (untouched on this path), the response should offer a
    /// one-click way back into `/gate/start` instead of a dead end.
    #[tokio::test]
    async fn gate_callback_csrf_mismatch_offers_a_retry_link_when_target_cookie_present() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );

        let resp = app
            .oneshot(
                Request::get("/gate/callback?code=abc&state=stale-state")
                    .header(
                        "cookie",
                        format!("{GATE_STATE_COOKIE}=fresh-state-from-second-tab; {GATE_TARGET_COOKIE}=demo.bunsenbrenner.org|/room/1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "still refused -- CSRF protection itself is unaffected");
        // Stale state/target cookies get cleared so the retry starts clean.
        let set_cookies: Vec<_> = resp.headers().get_all(SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect();
        assert!(set_cookies.iter().any(|c| c.starts_with(&format!("{GATE_STATE_COOKIE}=;"))), "clears the stale state cookie");
        assert!(set_cookies.iter().any(|c| c.starts_with(&format!("{GATE_TARGET_COOKIE}=;"))), "clears the stale target cookie");

        let body = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains("/gate/start?host=demo.bunsenbrenner.org&return=%2Froom%2F1"),
            "offers a retry link built from the still-present target cookie, got: {html}"
        );
    }

    #[tokio::test]
    async fn gate_callback_denies_a_successful_login_whose_email_is_not_allow_listed() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        // Deliberately do NOT allow-list bob@example.com.

        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("bob@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/room/1"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/room/1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            !resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap().starts_with(&format!("{GATE_SESSION_COOKIE}="))),
            "no gate session is minted for a successful-but-unlisted login"
        );
    }

    #[tokio::test]
    async fn allowlist_requires_verified_email_under_the_flag_but_allow_any_is_unaffected() {
        // CT_GATE_REQUIRE_VERIFIED_EMAIL: an allow-listed but UNVERIFIED email is rejected
        // when the flag is on (an open-self-registration, no-verifyEmail realm makes a
        // self-asserted email no proof of ownership); a verified one passes; the flag OFF is
        // the existing behavior; and `allow_any_login` never consults the email, so an
        // unverified account still passes there.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", now_secs()).unwrap());

        async fn status(
            tunnels: Arc<SqliteTunnelStore>,
            exchange: GateExchanger,
            require_verified: bool,
        ) -> StatusCode {
            let app = gate_router_full(
                tunnels,
                Some(cfg()),
                TEST_KEY,
                exchange,
                Some(Arc::from(".bunsenbrenner.org")),
                OidcVerifierHandle::empty(),
                require_verified,
                None,
                Arc::from(Vec::new()),
            );
            app.oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/join.html"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/join.html"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }

        // Flag ON + allow-listed but UNVERIFIED -> rejected.
        assert_eq!(
            status(tunnels.clone(), stub_exchanger_unverified("bob@example.com"), true).await,
            StatusCode::FORBIDDEN,
            "an unverified allow-listed email must not pass the gate under the flag"
        );
        // Flag ON + allow-listed AND verified -> passes.
        assert_eq!(
            status(tunnels.clone(), stub_exchanger("bob@example.com"), true).await,
            StatusCode::SEE_OTHER,
            "a verified allow-listed email passes"
        );
        // Flag OFF + allow-listed but UNVERIFIED -> passes (pre-flag behavior preserved).
        assert_eq!(
            status(tunnels.clone(), stub_exchanger_unverified("bob@example.com"), false).await,
            StatusCode::SEE_OTHER,
            "flag off keeps the existing byte-for-byte behavior"
        );
        // allow_any_login + UNVERIFIED + flag ON -> passes (email never consulted).
        assert!(tunnels.set_allow_any_login("alice", &t.id, true).unwrap());
        assert_eq!(
            status(tunnels.clone(), stub_exchanger_unverified("nobody@example.com"), true).await,
            StatusCode::SEE_OTHER,
            "allow_any_login carries no email claim, so the verified-email flag never applies to it"
        );
    }

    /// The gate's fail-closed property, pinned instead of merely intended.
    ///
    /// Both membership checks discard the error (`unwrap_or(false)` / `matches!(.., Ok(true))`),
    /// so a database that cannot be read is treated as "not allowed". That is the right
    /// direction and it is written down nowhere a test can defend -- a later refactor to
    /// `?` or `unwrap_or(true)` would still pass every existing gate test, because they all
    /// use a healthy store. This one takes the store away mid-flight.
    #[tokio::test]
    async fn an_unreadable_store_denies_the_gate_instead_of_admitting() {
        let dir = std::env::temp_dir().join(format!("ct-gate-failclosed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tunnels.db").to_string_lossy().into_owned();

        let tunnels = Arc::new(SqliteTunnelStore::open(&path).unwrap());
        let t = tunnels
            .create("alice", "demo", Some("demo.bunsenbrenner.org"))
            .unwrap()
            .created()
            .expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        // Deliberately permissive to begin with: without the sabotage below this login WOULD
        // be admitted, so a pass here cannot come from the account simply not being allowed.
        assert!(tunnels.set_allow_any_login("alice", &t.id, true).unwrap());
        assert!(tunnels.allow_any_login_for_hostname("demo.bunsenbrenner.org").unwrap());

        // Pull both tables the gate consults out from under the live connection.
        {
            let other = rusqlite::Connection::open(&path).expect("second connection");
            other.execute("DROP TABLE tunnel_login_allowlist", []).expect("drop allowlist");
            other.execute("DROP TABLE subject_tunnels", []).expect("drop tunnels");
        }
        assert!(
            tunnels.allow_any_login_for_hostname("demo.bunsenbrenner.org").is_err(),
            "the store must now be genuinely broken -- otherwise this test proves nothing"
        );

        let app = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("fresh@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/join.html"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/join.html"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a store that cannot answer must DENY -- an error here must never read as \
             'no restriction configured'"
        );
        assert!(
            !resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap_or_default().starts_with(&format!("{GATE_SESSION_COOKIE}="))),
            "and it must mint no session cookie"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn allow_any_login_admits_a_fresh_account_and_off_keeps_the_strict_list_501() {
        // #501: with "allow any signed-in account" ON, a successful login whose email is
        // NOT on the allow-list passes the gate (the OIDC exchange IS the legitimation);
        // with the flag OFF the very same account is rejected exactly as before -- the
        // issue's pre-registered falsification criterion, both directions.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.set_allow_any_login("alice", &t.id, true).unwrap());
        assert_eq!(tunnels.allow_any_login("alice", &t.id).unwrap(), Some(true));
        assert!(tunnels.allow_any_login_for_hostname("Demo.Bunsenbrenner.ORG").unwrap(), "NOCASE like #393");
        // Deliberately no allow-list entry for fresh@example.com.

        let app = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("fresh@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/join.html"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/join.html"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "any authenticated account passes with the flag on");
        assert_eq!(resp.headers().get("location").unwrap(), "https://demo.bunsenbrenner.org/join.html");
        assert!(
            resp.headers()
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap().starts_with(&format!("{GATE_SESSION_COOKIE}="))),
            "a real gate session is minted -- X-Gate-Email keeps carrying the verified identity"
        );

        // Flip the flag OFF: the same fresh account must be rejected again (strict list).
        assert!(tunnels.set_allow_any_login("alice", &t.id, false).unwrap());
        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("fresh@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/join.html"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/join.html"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "flag off = byte-for-byte the strict behavior");
    }

    #[tokio::test]
    async fn gate_callback_admits_a_successful_login_whose_email_is_allow_listed() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", now_secs()).unwrap());

        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("bob@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .clone()
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/room/1"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/room/1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "https://demo.bunsenbrenner.org/room/1");
        let session_cookie = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|c| c.starts_with(&format!("{GATE_SESSION_COOKIE}=")))
            .expect("gate session cookie minted for an allow-listed, successful login");
        assert!(session_cookie.contains("Domain=.bunsenbrenner.org"), "scoped to the parent domain");

        // GET /gate/check with that minted cookie now succeeds for the gated host.
        let token = session_cookie.split(';').next().unwrap().strip_prefix(&format!("{GATE_SESSION_COOKIE}=")).unwrap();
        let check = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("cookie", format!("{GATE_SESSION_COOKIE}={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(check.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn gate_callback_shows_bad_gateway_on_a_failed_exchange_and_mints_no_session() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app = gate_router_with(tunnels, Some(cfg()), TEST_KEY, failing_exchanger(), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/room/1"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/room/1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(!resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|c| c.to_str().unwrap().starts_with(&format!("{GATE_SESSION_COOKIE}="))));
    }

    #[tokio::test]
    async fn gate_logout_clears_the_session_cookie_and_redirects_back_to_the_gated_host() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());

        let resp = app
            .clone()
            .oneshot(
                Request::get("/gate/logout?host=demo.bunsenbrenner.org&return=/room/1")
                    .header("cookie", format!("{GATE_SESSION_COOKIE}=some-token"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "https://demo.bunsenbrenner.org/room/1");
        let cleared = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|c| c.starts_with(&format!("{GATE_SESSION_COOKIE}=")))
            .expect("clears the gate session cookie");
        assert!(cleared.contains("Max-Age=0"), "actually expires it, not just overwrites: {cleared}");
        assert!(cleared.contains("Domain=.bunsenbrenner.org"), "same Domain= as the cookie that was set, or the browser won't clear it: {cleared}");

        // After logout, a fresh /gate/check for the same host is refused again --
        // proves this isn't just a redirect theater, the session is genuinely gone.
        let recheck = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org")
                    .header("cookie", "ct_gate_session=")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(recheck.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn gate_logout_refuses_to_redirect_to_an_unknown_host_428() {
        // #428: `?host=` used to go straight into the redirect target with no
        // check that it names a real, currently-tracked hostname -- a bare
        // `?host=evil.example` issued a 302 to an attacker from this trusted
        // origin. Only `demo.bunsenbrenner.org` is a real tunnel here;
        // `evil.example` is not, and must fall back to the safe default
        // (the control plane's own public host) instead of redirecting there.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());

        let resp = app
            .oneshot(
                Request::get("/gate/logout?host=evil.example&return=/steal-session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(!location.contains("evil.example"), "must never redirect to an unknown host: {location}");
        assert_eq!(location, "https://bunsenbrenner.org/", "falls back to the same safe default as no host at all");
    }

    #[tokio::test]
    async fn gate_logout_without_a_host_falls_back_to_the_control_planes_own_public_host() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(Request::get("/gate/logout").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "https://bunsenbrenner.org/");
    }

    /// #382-follow, issue #18: the "not on the access list" page must actually
    /// link somewhere real, not just apologize -- a visitor arriving with no
    /// prior contact otherwise has no discoverable next step at all.
    #[tokio::test]
    async fn gate_callback_denial_page_links_to_the_real_request_access_form() {
        use axum::body::to_bytes;

        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("bob@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(
                Request::get(callback_uri("demo.bunsenbrenner.org|/room/1"))
                    .header(
                        "cookie",
                        callback_cookie("demo.bunsenbrenner.org|/room/1"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains("/gate/request-access?host=demo.bunsenbrenner.org"),
            "the denial page must link a real visitor to a real next step, not just apologize: {html}"
        );
    }

    #[tokio::test]
    async fn gate_request_access_form_404s_for_an_ungated_or_unknown_hostname() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app =
            gate_router_with(tunnels, Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());
        let resp = app
            .oneshot(Request::get("/gate/request-access?host=not-a-real-host.bunsenbrenner.org").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "a stray/typo'd host must not render a form that can never be recorded");
    }

    #[tokio::test]
    async fn gate_request_access_submit_records_a_real_request_the_owner_can_see_and_rejects_a_bad_email() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app =
            gate_router_with(tunnels.clone(), Some(cfg()), TEST_KEY, stub_exchanger("alice@example.com"), Some(Arc::from(".bunsenbrenner.org")), OidcVerifierHandle::empty());

        // A bad email is rejected before ever touching storage.
        let bad = app
            .clone()
            .oneshot(
                Request::post("/gate/request-access")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("host=demo.bunsenbrenner.org&email=not-an-email&note="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::OK, "re-renders the form (with an error), not a redirect or a 400");
        assert!(tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap().is_empty(), "the bad submission must not have been recorded");

        // A real submission is recorded and visible to the tunnel's real owner.
        let ok = app
            .oneshot(
                Request::post("/gate/request-access")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("host=demo.bunsenbrenner.org&email=carol%40example.com&note=found+via+the+README"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        let pending = tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, "carol@example.com");
        assert_eq!(pending[0].1, "found via the README");
    }

    #[tokio::test]
    async fn record_access_request_is_idempotent_per_hostname_and_email_and_rejects_an_ungated_host() {
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");

        // Not yet gated -- rejected outright, not silently recorded.
        assert!(!tunnels.record_access_request("demo.bunsenbrenner.org", "carol@example.com", "hi", 100).unwrap());

        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.record_access_request("demo.bunsenbrenner.org", "carol@example.com", "first note", 100).unwrap());
        assert!(tunnels.record_access_request("demo.bunsenbrenner.org", "carol@example.com", "updated note", 200).unwrap());

        let pending = tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap();
        assert_eq!(pending.len(), 1, "resubmitting the same email must refresh, not duplicate");
        assert_eq!(pending[0].1, "updated note");
        assert_eq!(pending[0].2, 200);
    }

    #[tokio::test]
    async fn require_login_and_email_allowed_match_hostname_case_insensitively_393() {
        // #393: the real auth-bypass shape -- enroll a hostname with ONE casing,
        // then query with a DIFFERENT casing (exactly what a mixed-case gate
        // input vs. the stored casing would produce). Before this fix,
        // require_login_for_hostname would have returned `false` (gate not
        // required -> the tunnel admitted with NO authentication), and
        // email_allowed_for_hostname would have returned `false` even for a
        // correctly allow-listed email (a real lockout).
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let t = tunnels.create("alice", "demo", Some("Demo.Bunsenbrenner.Org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.login_allowlist_add("alice", &t.id, "bob@example.com", 100).unwrap());

        // Queried with every casing variant a real gate input could produce.
        for variant in ["demo.bunsenbrenner.org", "DEMO.BUNSENBRENNER.ORG", "Demo.Bunsenbrenner.Org"] {
            assert!(
                tunnels.require_login_for_hostname(variant).unwrap(),
                "require_login_for_hostname({variant}) must find the gated tunnel regardless of casing -- \
                 a false negative here means the gate is silently bypassed"
            );
            assert!(
                tunnels.email_allowed_for_hostname(variant, "bob@example.com").unwrap(),
                "email_allowed_for_hostname({variant}) must find the allow-listed email regardless of casing -- \
                 a false negative here locks out a correctly-added user"
            );
        }
        // An email that genuinely isn't allow-listed is still correctly denied --
        // the case-insensitivity fix must not have widened this into "anyone".
        assert!(!tunnels.email_allowed_for_hostname("demo.bunsenbrenner.org", "eve@example.com").unwrap());
    }

    #[tokio::test]
    async fn pending_access_requests_finds_a_request_recorded_under_different_hostname_casing_393() {
        // #393: record_access_request is called with the GATE's own caller-
        // supplied hostname casing, while pending_access_requests looks it up
        // via the tunnel's canonical (owner-facing) hostname -- these two must
        // never be assumed to agree in casing.
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let t = tunnels.create("alice", "demo", Some("Demo.Bunsenbrenner.Org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        assert!(tunnels
            .record_access_request("demo.bunsenbrenner.org", "carol@example.com", "hi", 100)
            .unwrap());

        let pending = tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap();
        assert_eq!(pending.len(), 1, "the request must be visible to the owner despite the casing mismatch");
        assert_eq!(pending[0].0, "carol@example.com");

        assert!(
            tunnels.dismiss_access_request("alice", &t.id, "carol@example.com").unwrap(),
            "dismissal must also find the row despite the same casing mismatch"
        );
        assert!(tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap().is_empty());
    }

    #[tokio::test]
    async fn gate_check_still_requires_login_when_x_forwarded_host_casing_differs_from_enrollment_393() {
        // #393: the actual end-to-end auth-bypass this issue describes --
        // a tunnel enrolled/require_login-enabled under one hostname casing,
        // then a real gate_check request arriving with X-Forwarded-Host in a
        // DIFFERENT casing (exactly what a proxy/CDN/browser could plausibly
        // send). Before this fix this returned 200 with no X-Gate-Email header
        // set -- the exact "admitted with no authentication at all" shape.
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some("Demo.Bunsenbrenner.Org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());

        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );

        let resp = app
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", "demo.bunsenbrenner.org") // enrolled as "Demo.Bunsenbrenner.Org"
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Gate required, no session cookie present -> a 302 redirect to
        // /gate/start, not the 200-no-auth-required bypass response.
        assert_ne!(
            resp.status(),
            StatusCode::OK,
            "a casing mismatch between the request and the enrolled hostname must never \
             read as \"this hostname doesn't require login\""
        );
        assert_eq!(resp.status(), StatusCode::FOUND, "must redirect to the real login flow");
    }

    #[tokio::test]
    async fn granting_access_via_the_allowlist_auto_dismisses_the_matching_pending_request() {
        // dismiss_access_request itself, and the auto-dismiss wiring in
        // login_allowlist_add_route (portal_api.rs), are exercised together
        // here at the storage layer -- the route's own auto-dismiss call is a
        // thin, untestable-in-isolation wrapper around exactly this method.
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let t = tunnels.create("alice", "demo", Some("demo.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.record_access_request("demo.bunsenbrenner.org", "carol@example.com", "", 100).unwrap());

        assert!(tunnels.dismiss_access_request("alice", &t.id, "carol@example.com").unwrap());
        assert!(tunnels.pending_access_requests("alice", &t.id).unwrap().unwrap().is_empty());
        // Dismissing again (nothing left to dismiss) is an honest no-op, not an error.
        assert!(!tunnels.dismiss_access_request("alice", &t.id, "carol@example.com").unwrap());
    }

    // ===== #780 share links (begin) =====

    const DEMO: &str = "demo.bunsenbrenner.org";
    const OTHER: &str = "other.bunsenbrenner.org";

    /// Two gated tunnels (alice's `demo`, bob's `other`) behind a configured gate.
    fn share_app() -> (Router, Arc<SqliteTunnelStore>, String) {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "demo", Some(DEMO)).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        let o = tunnels.create("bob", "other", Some(OTHER)).unwrap().created().expect("hostname is free in this test");
        assert!(tunnels.set_require_login("bob", &o.id, true).unwrap());
        let app = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        (app, tunnels, t.id)
    }

    fn mint(tunnels: &SqliteTunnelStore, tunnel_id: &str, ttl: u64, single_use: bool, now: u64) -> (String, String) {
        match tunnels.mint_share_link("alice", tunnel_id, Some("test"), ttl, single_use, now).unwrap() {
            crate::storage::ShareLinkMint::Minted { link_id, token, .. } => (link_id, token),
            other => panic!("expected a minted link, got {other:?}"),
        }
    }

    async fn redeem(app: &Router, host: &str, token: &str, extra: &str) -> Response {
        app.clone()
            .oneshot(
                Request::get(format!("/gate/share?host={host}&token={token}{extra}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    /// The `ct_gate_session=<token>` pair from a redeem response, plus the full header.
    fn session_cookie(resp: &Response) -> (String, String) {
        let raw = resp
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .find(|c| c.starts_with(&format!("{GATE_SESSION_COOKIE}=")))
            .expect("sets the gate session cookie");
        (raw.split(';').next().unwrap().to_string(), raw)
    }

    async fn check(app: &Router, host: &str, cookie: &str) -> Response {
        app.clone()
            .oneshot(
                Request::get("/gate/check")
                    .header("x-forwarded-host", host)
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn body_text(resp: Response) -> String {
        let body = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn gate_share_valid_token_mints_a_host_bound_session_that_passes_only_its_own_hosts_check_780() {
        let (app, tunnels, tid) = share_app();
        let now = now_secs();
        let (link_id, token) = mint(&tunnels, &tid, 3600, false, now);

        let resp = redeem(&app, DEMO, &token, "&return=%2Froom%2F1").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), &format!("https://{DEMO}/room/1"));
        let (cookie, raw) = session_cookie(&resp);
        assert!(raw.contains("Domain=.bunsenbrenner.org"), "same zone-wide cookie the OIDC callback mints: {raw}");
        assert!(raw.contains("HttpOnly") && raw.contains("Secure"), "{raw}");
        let max_age: u64 = raw
            .split(';')
            .map(str::trim)
            .find_map(|a| a.strip_prefix("Max-Age="))
            .expect("Max-Age present")
            .parse()
            .unwrap();
        assert!((3590..=3600).contains(&max_age), "Max-Age is the link's remaining TTL, not the 8 h login default: {max_age}");
        // The signed payload carries the link's expiry and the synthetic subject.
        let claims = verify_gate_session(TEST_KEY, cookie.strip_prefix("ct_gate_session=").unwrap(), now).unwrap();
        assert_eq!(claims.host, DEMO);
        assert_eq!(claims.email, format!("share:{link_id}"));
        assert!(
            verify_gate_session(TEST_KEY, cookie.strip_prefix("ct_gate_session=").unwrap(), now + 3601).is_none(),
            "a copied cookie dies with the link"
        );

        // Passes the gate for its own host, reporting the synthetic subject ...
        let ok = check(&app, DEMO, &cookie).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(GATE_EMAIL_HEADER).unwrap(), &format!("share:{link_id}"));
        assert_eq!(ok.headers().get(GATE_SUB_HEADER).map(|v| v.to_str().unwrap()), Some(""), "a share link is no account: no subject");
        // ... and is refused for another gated host, even one whose allow-list is empty
        // (no cross-host replay -- the allow-list is never consulted for a share session).
        let other = check(&app, OTHER, &cookie).await;
        assert_eq!(other.status(), StatusCode::FOUND, "redirected to the real login flow");
        assert!(other.headers().get("location").unwrap().to_str().unwrap().contains("/gate/start?"));

        // A reusable link redeems again.
        assert_eq!(redeem(&app, DEMO, &token, "").await.status(), StatusCode::SEE_OTHER);
    }

    /// ADR-0030: the key origin of a web application host is never a gated page. The gate decides
    /// per exact hostname; the key origin is no row of its own, so its answer is "not gated" for
    /// ever, whatever the application host asks for. That is the rule, not an accident: K serves
    /// only the signed bundle of ct-wrap and the tunnel socket (every operation needs a member's
    /// keys), it is framed by a page of the application, and a login redirect in that frame
    /// (no gate cookie of its own, a login page that refuses to be framed) would only break the
    /// application. A session or share link of the application host passes for that host only.
    #[tokio::test]
    async fn the_key_origin_of_a_gated_web_application_host_is_never_gated_itself() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create_wrap_host("alice", "demo", DEMO, None).unwrap().created().expect("claimed");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        let keys = ct_common::keyhost::key_host(DEMO).unwrap();
        assert_eq!(tunnels.key_host_of(&t.id).unwrap().as_deref(), Some(keys.as_str()));
        let app = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let bare = |host: &str| {
            let app = app.clone();
            let req = Request::get("/gate/check").header("x-forwarded-host", host.to_string()).body(Body::empty()).unwrap();
            async move { app.oneshot(req).await.unwrap() }
        };
        assert_eq!(bare(DEMO).await.status(), StatusCode::FOUND, "the application host is gated");
        let k = bare(&keys).await;
        assert_eq!(k.status(), StatusCode::OK, "its key origin is not");
        assert_eq!(k.headers().get(GATE_EMAIL_HEADER).unwrap(), "", "and carries no identity");
        // Not by a session of the application host either way round, and not by a share link:
        // a link is redeemable only on the host that has a login requirement of its own.
        let (_, token) = mint(&tunnels, &t.id, 3600, false, now_secs());
        assert_eq!(redeem(&app, &keys, &token, "").await.status(), StatusCode::NOT_FOUND);
        let session = sign_gate_session(TEST_KEY, DEMO, "alice@example.com", now_secs() + 3600);
        assert_eq!(check(&app, &keys, &format!("{GATE_SESSION_COOKIE}={session}")).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn gate_share_return_path_defaults_to_root_and_never_leaves_the_gated_host_780() {
        let (app, tunnels, tid) = share_app();
        let (_, token) = mint(&tunnels, &tid, 3600, false, now_secs());
        let resp = redeem(&app, DEMO, &token, "").await;
        assert_eq!(resp.headers().get("location").unwrap(), &format!("https://{DEMO}/"));
        let resp = redeem(&app, DEMO, &token, "&return=https%3A%2F%2Fevil.example%2F").await;
        assert_eq!(resp.headers().get("location").unwrap(), &format!("https://{DEMO}/"), "a non-path return is ignored");
    }

    #[tokio::test]
    async fn gate_share_denies_an_expired_token_with_the_specific_line_and_no_cookie_780() {
        let (app, tunnels, tid) = share_app();
        let now = now_secs();
        // Minted two hours ago with a one-hour TTL: already expired.
        let (_, token) = mint(&tunnels, &tid, 3600, false, now - 7200);
        let resp = redeem(&app, DEMO, &token, "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get_all(SET_COOKIE).iter().next().is_none(), "no session on a denial");
        let html = body_text(resp).await;
        assert!(html.contains("This share link has expired or was already used"), "got: {html}");
        assert!(html.contains("/gate/start?host=demo.bunsenbrenner.org"), "offers the normal sign-in");

        // Unknown token and a missing token: same page.
        let resp = redeem(&app, DEMO, "not-a-real-token", "").await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let resp = app
            .clone()
            .oneshot(Request::get(format!("/gate/share?host={DEMO}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn gate_share_single_use_token_redeems_once_but_its_session_keeps_passing_780() {
        let (app, tunnels, tid) = share_app();
        let (_, token) = mint(&tunnels, &tid, 3600, true, now_secs());

        let first = redeem(&app, DEMO, &token, "").await;
        assert_eq!(first.status(), StatusCode::SEE_OTHER);
        let (cookie, _) = session_cookie(&first);

        let second = redeem(&app, DEMO, &token, "").await;
        assert_eq!(second.status(), StatusCode::FORBIDDEN, "a single-use token is spent");
        assert!(body_text(second).await.contains("This share link has expired or was already used"));

        assert_eq!(check(&app, DEMO, &cookie).await.status(), StatusCode::OK, "the one session lives on until the link expires");
    }

    #[tokio::test]
    async fn gate_share_revoked_link_is_denied_and_its_live_sessions_stop_passing_780() {
        let (app, tunnels, tid) = share_app();
        let now = now_secs();
        let (link_id, token) = mint(&tunnels, &tid, 3600, false, now);

        let resp = redeem(&app, DEMO, &token, "").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let (cookie, _) = session_cookie(&resp);
        assert_eq!(check(&app, DEMO, &cookie).await.status(), StatusCode::OK);

        assert!(tunnels.revoke_share_link("alice", &tid, &link_id, now).unwrap());
        assert_eq!(redeem(&app, DEMO, &token, "").await.status(), StatusCode::FORBIDDEN, "revoked token");
        assert_eq!(
            check(&app, DEMO, &cookie).await.status(),
            StatusCode::FOUND,
            "the stateless cookie is still validly signed, but the gate re-checks the link"
        );
    }

    #[tokio::test]
    async fn gate_share_refuses_a_token_for_another_host_and_an_ungated_or_unconfigured_gate_780() {
        let (app, tunnels, tid) = share_app();
        let (_, token) = mint(&tunnels, &tid, 3600, false, now_secs());
        // The token was minted for DEMO; presenting it for OTHER (gated, bob's) fails.
        assert_eq!(redeem(&app, OTHER, &token, "").await.status(), StatusCode::FORBIDDEN);
        // An ungated hostname 404s before any token work, like /gate/start.
        tunnels.create("carol", "open", Some("open.bunsenbrenner.org")).unwrap().created().expect("hostname is free in this test");
        assert_eq!(redeem(&app, "open.bunsenbrenner.org", &token, "").await.status(), StatusCode::NOT_FOUND);
        // No cookie domain configured: 503, same as every other gate route.
        let unconfigured = gate_router_with(
            tunnels.clone(),
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("alice@example.com"),
            None,
            OidcVerifierHandle::empty(),
        );
        assert_eq!(redeem(&unconfigured, DEMO, &token, "").await.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    // ===== #780 share links (end) =====

    // ---- per-host/path client (CT_GATE_CLIENT_ROUTES), PKCE, page language ----

    fn mdi_routes() -> Arc<[GateClientRoute]> {
        parse_client_routes("demos-34a13a96.bunsenbrenner.org/duell=mydailyidea", |k| {
            (k == "CT_GATE_CLIENT_SECRET_MYDAILYIDEA").then(|| "s3cret".to_string())
        })
        .into()
    }

    fn gallery_router(exchange: GateExchanger) -> Router {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels
            .create("alice", "gallery", Some("demos-34a13a96.bunsenbrenner.org"))
            .unwrap()
            .created()
            .expect("hostname is free in this test");
        assert!(tunnels.set_require_login("alice", &t.id, true).unwrap());
        assert!(tunnels.set_allow_any_login("alice", &t.id, true).unwrap());
        gate_router_full(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            exchange,
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
            false,
            None,
            mdi_routes(),
        )
    }

    fn query_param(url: &str, name: &str) -> Option<String> {
        url.split_once('?')?.1.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == name).then(|| v.to_string())
        })
    }

    async fn start_location(app: Router, uri: &str) -> (String, String) {
        let resp = app.oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{uri}");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap().to_string();
        let state = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|c| c.to_str().ok())
            .find_map(|c| c.strip_prefix(&format!("{GATE_STATE_COOKIE}=")).map(|v| v.split(';').next().unwrap().to_string()))
            .expect("state cookie");
        (loc, state)
    }

    #[test]
    fn client_routes_parse_host_path_and_client_and_skip_what_cannot_work() {
        let secret = |k: &str| (k == "CT_GATE_CLIENT_SECRET_MYDAILYIDEA" || k == "CT_GATE_CLIENT_SECRET_OTHER_APP").then(|| "x".to_string());
        let r = parse_client_routes(
            " Demos-34a13a96.bunsenbrenner.org/duell/=mydailyidea,demo.example.org=other-app  no-equals-sign \
             bad_host/x=mydailyidea x.example.org/../etc=mydailyidea y.example.org=missing-secret z.example.org=bad!id",
            secret,
        );
        assert_eq!(
            r,
            vec![
                GateClientRoute {
                    host: "demos-34a13a96.bunsenbrenner.org".into(),
                    path_prefix: "/duell".into(),
                    client_id: "mydailyidea".into(),
                    secret_env: "CT_GATE_CLIENT_SECRET_MYDAILYIDEA".into(),
                },
                GateClientRoute {
                    host: "demo.example.org".into(),
                    path_prefix: "".into(),
                    client_id: "other-app".into(),
                    secret_env: "CT_GATE_CLIENT_SECRET_OTHER_APP".into(),
                },
            ]
        );
        assert!(parse_client_routes("", secret).is_empty(), "unset = no routes = everything on the default client");
        assert!(
            parse_client_routes("demo.example.org=mydailyidea", |_| Some("  ".to_string())).is_empty(),
            "a blank secret is as good as none: keep the default client instead of a login that 502s"
        );
    }

    #[test]
    fn route_for_matches_the_prefix_and_below_never_a_sibling_or_another_host() {
        let routes = mdi_routes();
        let host = "demos-34a13a96.bunsenbrenner.org";
        for p in ["/duell", "/duell/", "/duell/feier", "/duell?x=1", "/duell#a"] {
            assert_eq!(route_for(&routes, host, p).map(|r| r.client_id.as_str()), Some("mydailyidea"), "{p}");
        }
        for p in ["/", "/duellx", "/d/travel", "/api/duell", "/Duell"] {
            assert!(route_for(&routes, host, p).is_none(), "{p} is the rest of the gallery: stays on ct-portal");
        }
        assert!(route_for(&routes, "demo.bunsenbrenner.org", "/duell").is_none(), "other hosts are untouched");

        let nested = parse_client_routes("h.example=whole-host h.example/a=a h.example/a/b=ab", |_| Some("x".into()));
        assert_eq!(route_for(&nested, "h.example", "/a/b/c").unwrap().client_id, "ab", "longest prefix wins");
        assert_eq!(route_for(&nested, "h.example", "/a/c").unwrap().client_id, "a");
        assert_eq!(route_for(&nested, "h.example", "/z").unwrap().client_id, "whole-host");
    }

    #[test]
    fn gate_ui_locale_takes_only_a_known_language_and_defaults_to_english() {
        for (input, want) in [
            (None, "en"),
            (Some(""), "en"),
            (Some("en"), "en"),
            (Some("de"), "de"),
            (Some("DE"), "de"),
            (Some("de-DE"), "de"),
            (Some("de_AT"), "de"),
            (Some("fr"), "en"),
            (Some("de&prompt=none"), "en"),
            (Some("<script>"), "en"),
        ] {
            assert_eq!(gate_ui_locale(input), want, "{input:?}");
        }
    }

    #[test]
    fn pkce_verifier_is_rfc_shaped_bound_to_state_and_key_and_its_challenge_is_s256() {
        let v = pkce_verifier(TEST_KEY, "nonce.tag");
        assert_eq!(v.len(), 43, "RFC 7636 minimum length");
        assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "unreserved characters only: {v}");
        assert_eq!(v, pkce_verifier(TEST_KEY, "nonce.tag"), "re-derivable at the callback");
        assert_ne!(v, pkce_verifier(TEST_KEY, "other.tag"));
        assert_ne!(v, pkce_verifier(b"another-key", "nonce.tag"), "not computable from the state alone");
        // Expected value computed independently: base64url(sha256(v)) without padding (Python hashlib).
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mJ92K1qUdtOWBpb8kJ27E5A3a7lDw0"),
            "dSeDqO-ArYvvvE6Sm4EGDvhjVnM849vxLB2Yx2gw4dI"
        );
    }

    #[tokio::test]
    async fn gate_start_uses_the_routed_client_only_for_its_path_and_passes_lang_and_pkce() {
        let (loc, state) = start_location(
            gallery_router(stub_exchanger("a@example.com")),
            "/gate/start?host=demos-34a13a96.bunsenbrenner.org&return=/duell&lang=de",
        )
        .await;
        assert_eq!(query_param(&loc, "client_id").as_deref(), Some("mydailyidea"), "{loc}");
        assert_eq!(query_param(&loc, "ui_locales").as_deref(), Some("de"), "{loc}");
        assert_eq!(query_param(&loc, "code_challenge_method").as_deref(), Some("S256"));
        let state = urldecode_for_test(&state);
        assert_eq!(
            query_param(&loc, "code_challenge").as_deref(),
            Some(pkce_challenge(&pkce_verifier(TEST_KEY, &state)).as_str())
        );
        assert!(loc.contains("&prompt=login&"), "devsystem#20 still holds on the routed client: {loc}");

        let (loc, _) = start_location(
            gallery_router(stub_exchanger("a@example.com")),
            "/gate/start?host=demos-34a13a96.bunsenbrenner.org&return=/d/travel",
        )
        .await;
        assert_eq!(query_param(&loc, "client_id").as_deref(), Some("ct-portal"), "rest of the gallery: {loc}");
        assert_eq!(query_param(&loc, "ui_locales").as_deref(), Some("en"), "no lang = English, as before: {loc}");
        assert_eq!(query_param(&loc, "code_challenge_method").as_deref(), Some("S256"));
    }

    fn urldecode_for_test(s: &str) -> String {
        // the state is nonce.hex -- nothing in it is percent-encoded, but stay honest if it ever is
        s.replace("%2E", ".")
    }

    fn recording_exchanger(seen: Arc<std::sync::Mutex<Vec<String>>>) -> GateExchanger {
        Arc::new(move |packed: String| {
            seen.lock().unwrap().push(packed);
            Box::pin(async move {
                Ok(ExchangedIdentity { subject: "s".into(), email: Some("a@example.com".into()), email_verified: true })
            })
        })
    }

    #[tokio::test]
    async fn gate_callback_exchanges_with_the_same_client_its_secret_variable_and_the_pkce_verifier() {
        for (target, want_client, want_secret_env) in [
            ("demos-34a13a96.bunsenbrenner.org|/duell", "mydailyidea", "CT_GATE_CLIENT_SECRET_MYDAILYIDEA"),
            ("demos-34a13a96.bunsenbrenner.org|/d/travel", "ct-portal", "CT_OIDC_CLIENT_SECRET"),
        ] {
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let resp = gallery_router(recording_exchanger(seen.clone()))
                .oneshot(
                    Request::get(callback_uri(target)).header("cookie", callback_cookie(target)).body(Body::empty()).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{target}");
            let packed = seen.lock().unwrap().pop().expect("exchanger called");
            let args = decode_exchange_args(&packed).expect("well-formed");
            assert_eq!(args.client_id, want_client, "{target}");
            assert_eq!(args.secret_env, want_secret_env, "{target}");
            assert_eq!(args.code, "abc");
            assert_eq!(args.code_verifier, pkce_verifier(TEST_KEY, &test_state(target)), "{target}");
            assert!(!packed.contains("s3cret"), "the secret itself never travels in the packed arguments");
        }
    }

    #[tokio::test]
    async fn gate_callback_without_code_or_state_shows_a_page_and_keeps_the_target() {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let app = gate_router_with(
            tunnels,
            Some(cfg()),
            TEST_KEY,
            stub_exchanger("bob@example.com"),
            Some(Arc::from(".bunsenbrenner.org")),
            OidcVerifierHandle::empty(),
        );
        let get = |uri: &str, cookie: Option<&str>| {
            let mut r = Request::get(uri.to_string());
            if let Some(c) = cookie {
                r = r.header("cookie", c);
            }
            app.clone().oneshot(r.body(Body::empty()).unwrap())
        };
        // An IdP error: no code. Status unchanged (400), a page, the retry for the stored target.
        let resp = get("/gate/callback?error=access_denied&error_description=%3Cb%3Ex&state=zz", Some("ct_gate_target=a.bunsenbrenner.org|/x%3Fq")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let html = body_text(resp).await;
        assert!(html.contains("Sign-in could not be completed"), "{html}");
        assert!(html.contains(r#"href="/gate/start?host=a.bunsenbrenner.org&return="#), "{html}");
        assert!(!html.contains("access_denied") && !html.contains("<b>") && !html.contains("zz"), "nothing reflected: {html}");
        // No target cookie: still a page, no retry button, status unchanged.
        let resp = get("/gate/callback", None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let html = body_text(resp).await;
        assert!(html.contains("Sign-in could not be completed") && !html.contains("class=\"retry\""), "{html}");
        // A wrong state without any target: the page too, 403 as before.
        let resp = get("/gate/callback?code=a&state=b", None).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(body_text(resp).await.contains("Sign-in could not be completed"));
    }
}
