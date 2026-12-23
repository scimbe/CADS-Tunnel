//! Customer self-service portal (#25) — server-rendered, self-contained HTML
//! (CSP-safe, no external assets), distinct from the operator status page at `/`.
//!
//! - PP1: the portal shell (`GET /portal`) + SSO-login entry (`GET /portal/login`)
//!   that starts the OIDC Authorization Code flow.
//! - PP2: `GET /portal/callback` with the CSRF-`state` cookie binding.
//! - PP3 (this addition): the **signed session** primitive — a tamper-proof
//!   session cookie, the logged-in customer home (`GET /portal/home`) gated on it,
//!   and logout (`GET /portal/logout`). The code→token exchange that mints a
//!   session at the callback lands in PP4.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

/// Name of the single-use CSRF cookie that binds the `state` in the authorize
/// redirect to the browser, so the callback can reject a forged/replayed `state`.
/// #429: `__Host-`-prefixed (not just plain `ct_portal_state`). Every customer
/// tunnel lives on a subdomain of this same shared zone (e.g.
/// `site-a1b2c3d4.bunsenbrenner.org`), and per RFC 6265 ANY subdomain can set a
/// cookie of the SAME NAME scoped to the parent domain (`Domain=bunsenbrenner.org`)
/// even though this cookie is itself issued Domain-less -- the browser doesn't
/// distinguish cookies by who set them, only by name+domain+path, so a
/// same-named cookie injected by a hostile customer subdomain can shadow or
/// collide with the real one on the callback request. A malicious customer
/// could set `state` to a value of their own choosing this way, then trick a
/// victim into completing the OAuth callback with that attacker-known state --
/// a login-CSRF that logs the victim into the attacker's own identity. Browsers
/// enforce three real guarantees for a `__Host-`-prefixed cookie name: `Secure`
/// required, no `Domain=` attribute allowed (strictly host-only), and
/// `Path=/` required -- critically, the no-`Domain=` + host-only rule means
/// only a response from THIS EXACT host can ever set or overwrite it, so no
/// subdomain can inject a same-named collision anymore. Path had to widen from
/// `/portal` to `/` to satisfy the prefix's own requirement -- harmless for a
/// short-lived (600s), single-use token read at exactly one endpoint.
const STATE_COOKIE: &str = "__Host-ct_portal_state";

/// Name of the signed session cookie identifying the logged-in customer.
const SESSION_COOKIE: &str = "ct_portal_session";

/// Session lifetime (8 hours).
const SESSION_TTL_SECS: u64 = 8 * 60 * 60;

/// The identity extracted from a verified id_token at the OIDC callback: the
/// durable account key (`sub`) plus the optional `email` claim used to make the
/// access-list decision (#43) and, when the IdP also asserts `email_verified`
/// (#248-follow), carried into the session so the channel-allowlist self-service
/// claim can trust it without a second round-trip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangedIdentity {
    pub subject: String,
    pub email: Option<String>,
    /// The id_token's own `email_verified` claim. `false` for any IdP/claim shape
    /// that doesn't explicitly assert it — #248-follow's allow-list claim only
    /// ever trusts an email carried with this `true`, so an unverified-email IdP
    /// (or one that omits the claim) simply can't self-claim, only fall back to
    /// the existing owner-driven `/me/channels/*/members` flow.
    pub email_verified: bool,
}

/// Exchanges an authorization `code` for the authenticated identity (OIDC `sub` and
/// `email`). Injectable so the callback flow is hermetically testable without a
/// live IdP; the production default calls the token endpoint over TLS.
type Exchanger =
    Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<ExchangedIdentity, String>> + Send>> + Send + Sync>;

/// Router state: the OIDC login config, the session-cookie signing key, the
/// code→identity exchanger, and the optional email-domain access-list (#43).
#[derive(Clone)]
struct PortalState {
    oidc: Option<PortalOidc>,
    session_key: Arc<[u8]>,
    exchange: Exchanger,
    /// `None` = the acceptance gate is OFF (allow every authenticated subject);
    /// `Some(domains)` = admit only subjects whose id_token email is under one of
    /// these lowercase domains.
    allowed_domains: Option<Arc<[String]>>,
    /// Whether the session's email must carry the IdP's `email_verified: true`
    /// claim to be usable for the self-service channel-allowlist claim flow
    /// (`CT_PORTAL_REQUIRE_VERIFIED_EMAIL`). Off by default: this realm has no
    /// real email-confirmation mechanism wired up yet (no verification email is
    /// ever sent), so requiring `email_verified` today just permanently locks
    /// every self-registered user out of claiming an allow-listed channel, not a
    /// real security gate. Flip to `true` once a genuine confirmation flow
    /// exists — the check itself (`verified_email` below) is unchanged, only
    /// which claim it's allowed to trust.
    require_verified_email: bool,
}

/// OIDC login configuration for the Authorization Code flow (#25). Built from
/// env at startup. The client **secret** is deliberately NOT held here — it is
/// only needed at the callback token exchange (PP2) and read from the
/// environment then, never logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalOidc {
    /// The IdP authorize endpoint (Keycloak: `<issuer>/protocol/openid-connect/auth`).
    pub authorize_url: String,
    /// The IdP token endpoint (Keycloak: `<issuer>/protocol/openid-connect/token`),
    /// where the callback exchanges the authorization code (PP4).
    pub token_url: String,
    pub client_id: String,
    pub redirect_uri: String,
}

impl PortalOidc {
    /// Read the login config from `CT_OIDC_CLIENT_ID`, `CT_OIDC_REDIRECT_URI`,
    /// and either `CT_OIDC_AUTHORIZE_URL` or (derived) `CT_OIDC_ISSUER`. Returns
    /// `None` if login is not fully configured — the portal then shows the shell
    /// but the login button reports "SSO not configured".
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Testable core of [`from_env`]: resolve the config from a variable lookup.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let nonempty = |k: &str| get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let client_id = nonempty("CT_OIDC_CLIENT_ID")?;
        let redirect_uri = nonempty("CT_OIDC_REDIRECT_URI")?;
        let issuer = nonempty("CT_OIDC_ISSUER");
        let authorize_url = nonempty("CT_OIDC_AUTHORIZE_URL").or_else(|| {
            issuer
                .as_deref()
                .map(|iss| format!("{}/protocol/openid-connect/auth", iss.trim_end_matches('/')))
        })?;
        // Token endpoint: explicit, else issuer-derived, else swap the authorize
        // path for the token path (Keycloak's `/auth` -> `/token`).
        let token_url = nonempty("CT_OIDC_TOKEN_URL")
            .or_else(|| {
                issuer
                    .as_deref()
                    .map(|iss| format!("{}/protocol/openid-connect/token", iss.trim_end_matches('/')))
            })
            .unwrap_or_else(|| authorize_url.replace("/auth", "/token"));
        Some(Self {
            authorize_url,
            token_url,
            client_id,
            redirect_uri,
        })
    }

    /// The realm issuer (an id_token's `iss`), derived from the token endpoint by
    /// stripping Keycloak's `/protocol/openid-connect/token` suffix (#82).
    pub(crate) fn issuer(&self) -> &str {
        self.token_url
            .strip_suffix("/protocol/openid-connect/token")
            .unwrap_or(&self.token_url)
    }

    /// The realm JWKS (signing-key) endpoint used to verify the id_token (#82).
    pub(crate) fn jwks_url(&self) -> String {
        crate::oidc::jwks_uri_for(self.issuer())
    }

    /// Keycloak's own Account Console for this realm -- where a customer can
    /// change their password, review active sessions, and set up 2FA, without
    /// CADS-Tunnel reimplementing any of that itself. Carries `referrer`/
    /// `referrer_uri` (Keycloak's own account-console feature, not something
    /// this crate invented) so the console renders a real "Back to bunsenbrenner"
    /// link -- `referrer` must be a client with `referrer_uri` among its
    /// registered redirect URIs (`ct-portal`'s now include `/portal/account`) or
    /// Keycloak silently drops both params. `redirect_to` is the exact page to
    /// return to, e.g. `/portal/account` -- kept a parameter (not hardcoded)
    /// so a caller reachable at a different portal path still gets a correct link.
    pub(crate) fn account_console_url_with_referrer(&self, portal_origin: &str, redirect_to: &str) -> String {
        format!(
            "{}/account?referrer={}&referrer_uri={}&kc_locale=en",
            self.issuer(),
            urlencode(&self.client_id),
            urlencode(&format!("{portal_origin}{redirect_to}")),
        )
    }

    /// Build the Authorization Code redirect URL, carrying a CSRF `state`. `idp_hint`
    /// (Keycloak's `kc_idp_hint`) sends the browser straight to a specific brokered
    /// identity provider (e.g. `google`, `github`) instead of Keycloak's own
    /// provider-chooser screen -- the "Continue with Google/GitHub" buttons on the
    /// portal shell use this so picking a provider is a single click, not two.
    /// `login_hint` is the standard OIDC param (Keycloak honors it) that pre-fills
    /// the username/email field on Keycloak's own login+register form -- lets the
    /// landing page's email-first entry point hand the typed address straight
    /// through instead of the visitor retyping it a second time.
    /// `start_at_register` swaps the target from Keycloak's login form to its
    /// registration form (`/protocol/openid-connect/registrations`, same params,
    /// Keycloak's own documented deep link) -- the landing page's email-first CTA
    /// is a new-visitor path, so it should land someone with no account yet
    /// straight on "create an account", not on a login screen with the register
    /// link buried. `/portal`'s own "Sign in" links keep going through the
    /// ordinary `/auth` login form via `false`.
    pub(crate) fn authorize_redirect(
        &self,
        state: &str,
        idp_hint: Option<&str>,
        login_hint: Option<&str>,
        start_at_register: bool,
    ) -> String {
        let base = if start_at_register {
            std::borrow::Cow::Owned(self.authorize_url.replace("/protocol/openid-connect/auth", "/protocol/openid-connect/registrations"))
        } else {
            std::borrow::Cow::Borrowed(&self.authorize_url)
        };
        let hint_param = idp_hint
            .map(|h| format!("&kc_idp_hint={}", urlencode(h)))
            .unwrap_or_default();
        let login_hint_param = login_hint
            .filter(|h| !h.is_empty())
            .map(|h| format!("&login_hint={}", urlencode(h)))
            .unwrap_or_default();
        format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid&state={}{}{}&ui_locales=en",
            base,
            urlencode(&self.client_id),
            urlencode(&self.redirect_uri),
            urlencode(state),
            hint_param,
            login_hint_param,
        )
    }

    /// Like [`authorize_redirect`](Self::authorize_redirect), but for a caller
    /// with its own separately-registered `redirect_uri` instead of `self`'s
    /// (#382-follow: the Browser-Plane login gate has its own callback,
    /// `/gate/callback`, distinct from the portal's `/portal/callback` -- the
    /// authorize request's `redirect_uri` must exactly match whichever one the
    /// later token exchange will send). No idp/login hint or register-mode
    /// support -- the gate flow doesn't need either.
    ///
    /// (devsystem#20) Always sends `prompt=login` (a standard OIDC parameter,
    /// which Keycloak honors) -- without it, an explicit "Sign in" click here
    /// silently reuses any still-live `auth.bunsenbrenner.org` SSO session
    /// instead of asking for credentials, which is indistinguishable from the
    /// gate's own logout having done nothing: clicking logout only clears this
    /// host's own gate cookie (see `gate_logout`'s doc comment), so the next
    /// "Sign in" click is the one place this route can still force a real
    /// re-auth. The sole caller today is `gate_start`; if `authorize_redirect_to`
    /// ever gets a second caller that legitimately wants silent SSO reuse, that
    /// caller needs its own explicit opt-out, not a shared default that forgets
    /// this bug.
    ///
    /// `ui_locale` is the Keycloak page language (`ui_locales`). The caller passes a
    /// validated value; the gate's default stays `en` (English-first, 351861b) and
    /// only an app that names its own language explicitly gets another one.
    /// `code_challenge` is the PKCE S256 challenge (RFC 7636) for this login.
    pub(crate) fn authorize_redirect_to(
        &self,
        state: &str,
        redirect_uri: &str,
        ui_locale: &str,
        code_challenge: &str,
    ) -> String {
        format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid&state={}&prompt=login&ui_locales={}&code_challenge={}&code_challenge_method=S256",
            self.authorize_url,
            urlencode(&self.client_id),
            urlencode(redirect_uri),
            urlencode(state),
            urlencode(ui_locale),
            urlencode(code_challenge),
        )
    }

    /// RP-Initiated Logout (OIDC): end the session at the IdP too, not just
    /// locally. Clearing only our own session cookie leaves Keycloak's own SSO
    /// session alive, so the next "sign in" click (or a silent re-auth) logs
    /// the user straight back in without asking for credentials again --
    /// which looks exactly like logout doing nothing. `post_logout_redirect_uri`
    /// is the portal root (the callback URL with its `/callback` suffix
    /// stripped); the realm's `ct-portal` client already allow-lists exactly
    /// this in `post.logout.redirect.uris` (`docker/deploy/keycloak/ct-demo-realm.json`).
    fn end_session_redirect(&self) -> String {
        let portal_root = self.redirect_uri.trim_end_matches("/callback");
        format!(
            "{}/protocol/openid-connect/logout?client_id={}&post_logout_redirect_uri={}",
            self.issuer(),
            urlencode(&self.client_id),
            urlencode(portal_root),
        )
    }
}

/// Build the customer portal router (#25 PP1): `GET /portal` (shell) and
/// `GET /portal/login` (SSO Authorization Code redirect). The email-domain
/// access-list (#43) is read from `CT_PORTAL_ALLOWED_EMAIL_DOMAINS` here, and
/// whether the channel-allowlist self-service claim flow requires an
/// `email_verified` id_token claim from `CT_PORTAL_REQUIRE_VERIFIED_EMAIL`
/// (see [`PortalState::require_verified_email`]'s doc comment — off by
/// default until a real email-confirmation mechanism exists).
pub fn portal_router(oidc: Option<PortalOidc>, session_key: &[u8]) -> Router {
    let exchange = default_exchanger(oidc.clone());
    let allowed_domains = parse_allowed_domains(std::env::var("CT_PORTAL_ALLOWED_EMAIL_DOMAINS").ok());
    let require_verified_email = is_truthy_env("CT_PORTAL_REQUIRE_VERIFIED_EMAIL");
    portal_router_with(oidc, session_key, exchange, allowed_domains, require_verified_email)
}

/// `CT_GATE_COOKIE_DOMAIN`, if set. The portal session itself no longer uses it (see
/// [`session_cookie`]); logout still needs it to clear the zone-wide session cookie
/// earlier releases minted.
pub(crate) fn configured_cookie_domain() -> Option<String> {
    std::env::var("CT_GATE_COOKIE_DOMAIN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Any non-empty value other than `"0"`/`"false"` (case-insensitive) counts as
/// truthy — matches this project's other opt-in-flag env vars
/// (`CT_EDGE_REQUIRE_HOST_AUTH` etc.).
pub(crate) fn is_truthy_env(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            !v.is_empty() && v != "0" && v != "false"
        })
        .unwrap_or(false)
}

/// Parse `CT_PORTAL_ALLOWED_EMAIL_DOMAINS` (comma-separated) into a lowercase
/// domain allow-list. `None` = the acceptance gate is OFF (unset/empty → admit
/// every authenticated subject), matching the project's opt-in-restriction
/// pattern (`CT_EDGE_REQUIRE_HOST_AUTH`): the policy stays disabled until an
/// operator names the domains, so zero-config self-host is unaffected. `Some`
/// enables the gate for exactly those domains (a leading `@` is tolerated).
fn parse_allowed_domains(raw: Option<String>) -> Option<Arc<[String]>> {
    let list: Vec<String> = raw?
        .split(',')
        .map(|s| s.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (!list.is_empty()).then(|| Arc::from(list))
}

/// Is `email` admitted by the domain allow-list? The domain is the case-insensitive
/// part after the last `@`. A missing/malformed email is rejected — the list is
/// only consulted when the gate is enabled, so "no email" means "not on the list".
fn email_domain_allowed(email: Option<&str>, allowed: &[String]) -> bool {
    match email
        .and_then(|e| e.rsplit_once('@'))
        .map(|(_, d)| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
    {
        Some(domain) => allowed.iter().any(|a| a == &domain),
        None => false,
    }
}

/// Router builder with an injectable exchanger + access-list (for tests).
fn portal_router_with(
    oidc: Option<PortalOidc>,
    session_key: &[u8],
    exchange: Exchanger,
    allowed_domains: Option<Arc<[String]>>,
    require_verified_email: bool,
) -> Router {
    let state = PortalState {
        oidc,
        session_key: Arc::from(session_key.to_vec()),
        exchange,
        allowed_domains,
        require_verified_email,
    };
    Router::new()
        .route("/portal", get(portal_home))
        .route("/portal/login", get(portal_login))
        .route("/portal/callback", get(portal_callback))
        .route("/portal/home", get(portal_home_authed))
        .route("/portal/logout", get(portal_logout))
        .with_state(state)
}

/// The production code→subject exchanger: POST the authorization code to the
/// IdP token endpoint (confidential client — secret read from
/// `CT_OIDC_CLIENT_SECRET` at call time, never stored or logged), then read the
/// `sub` from the returned `id_token`. The id_token is obtained directly from
/// the token endpoint over the authenticated TLS back-channel, so its `sub` is
/// taken as-is; full JWKS signature verification is a hardening follow-up.
/// Timeout for the OIDC back-channel calls a portal login makes (#96): each callback
/// fetches the token exchange + the realm JWKS, so a slow/hanging IdP must fail fast
/// rather than pile up blocked login requests and wedge the login path. Kept short —
/// these are single HTTP round-trips to the realm.
const OIDC_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A reqwest client for the OIDC back-channel with a bounded total + connect timeout
/// (#96), so a hanging IdP errors instead of blocking forever. `timeout` is
/// parameterised so tests can drive a short window; production uses [`OIDC_HTTP_TIMEOUT`].
fn oidc_http_client_with(timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// #349: a fresh `reqwest::Client` means a fresh connection pool -- a new TLS handshake
/// and DNS lookup to the IdP on every single call, instead of reusing a warm keep-alive
/// connection. Built once (lazily, on first use) and cloned thereafter -- `Client::clone`
/// is cheap (an `Arc` bump), so every caller shares the same pool without needing to
/// thread a client through `State`.
pub(crate) fn oidc_http_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| oidc_http_client_with(OIDC_HTTP_TIMEOUT)).clone()
}

fn default_exchanger(oidc: Option<PortalOidc>) -> Exchanger {
    Arc::new(move |code: String| {
        let oidc = oidc.clone();
        Box::pin(async move {
            let cfg = oidc.ok_or_else(|| "SSO not configured".to_string())?;
            let secret = std::env::var("CT_OIDC_CLIENT_SECRET")
                .map_err(|_| "missing CT_OIDC_CLIENT_SECRET".to_string())?;
            let form = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", cfg.redirect_uri.as_str()),
                ("client_id", cfg.client_id.as_str()),
                ("client_secret", secret.as_str()),
            ];
            let resp = oidc_http_client()
                .post(&cfg.token_url)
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
            // #82: verify the id_token's signature against the realm JWKS (kid-bound),
            // issuer, audience and expiry BEFORE trusting its sub/email. The TLS
            // back-channel is not a substitute for verifying the token itself — a
            // tampered/confused response could otherwise inject an arbitrary subject.
            let jwks: serde_json::Value = oidc_http_client()
                .get(cfg.jwks_url())
                .send()
                .await
                .map_err(|e| e.to_string())?
                .json()
                .await
                .map_err(|e| e.to_string())?;
            identity_from_verified_id_token(id_token, &jwks, cfg.issuer(), &cfg.client_id)
        })
    })
}

/// Verify an id_token against the realm JWKS and extract the `sub` (required) and
/// `email` (optional, #43 access-list gate). #82: replaces the previous insecure
/// decode — the signature (RS256, key selected by the token's `kid`), the issuer,
/// the audience (an id_token's `aud` IS the client that requested it) and expiry
/// are all checked, so a tampered token endpoint response cannot inject a subject.
/// Kept standalone so it is unit-tested directly against a JWKS.
pub(crate) fn identity_from_verified_id_token(
    jwt: &str,
    jwks: &serde_json::Value,
    issuer: &str,
    client_id: &str,
) -> Result<ExchangedIdentity, String> {
    let (n, e) = crate::oidc::token_kid(jwt)
        .as_deref()
        .and_then(|kid| crate::oidc::jwks_signing_key_for_kid(jwks, kid))
        .or_else(|| crate::oidc::jwks_signing_key(jwks))
        .ok_or_else(|| "no usable RS256 signing key in realm JWKS".to_string())?;
    let key = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e).map_err(|e| e.to_string())?;
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.set_issuer(&[issuer]);
    v.set_audience(&[client_id]);
    v.validate_exp = true;
    let data = jsonwebtoken::decode::<serde_json::Value>(jwt, &key, &v).map_err(|e| e.to_string())?;
    let subject = data
        .claims
        .get("sub")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "id_token has no sub".to_string())?;
    let email = data
        .claims
        .get("email")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string());
    let email_verified = data
        .claims
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(ExchangedIdentity { subject, email, email_verified })
}

/// `/portal`: the site's own entry point (#337-follow). When OIDC is configured
/// (the normal production case), this skips the separate pre-login card entirely
/// and redirects straight into the real Keycloak login form -- the SAME redirect
/// [`portal_login`] builds, just reached without an extra click through an
/// intermediate screen first. Two template systems (this Rust-rendered card, then
/// Keycloak's own login theme) presenting themselves as one step read as "bolted
/// together" (flagged in PR #337's design pass, confirmed live by the operator
/// looking at the actual deployed site) -- collapsing the hop removes both the
/// extra click and the jarring handoff. When OIDC is NOT configured (local/dev/
/// self-host without SSO wired up yet), this still renders the old pre-login card
/// -- it's a genuinely working entry point in that case (its own "Continue with
/// email" hits `/portal/login`, which reports [`sso_unconfigured`] the same way),
/// whereas redirecting straight into a login flow that doesn't exist would leave
/// the site's own landing page showing nothing at all.
async fn portal_home(State(st): State<PortalState>, Query(q): Query<LoginQuery>, headers: HeaderMap) -> Response {
    match st.oidc {
        Some(cfg) => {
            // Same CSRF-state-cookie dance portal_login already does -- this and
            // portal_login now reach an identical result; /portal/login stays as
            // its own route for any existing bookmarked/linked-to URLs.
            let next = sanitized_next(q.next.as_deref());
            if let Some(redirect) = redirect_to_canonical_login_host(&headers, &cfg.redirect_uri, next.as_deref()) {
                return redirect;
            }
            let state = random_state();
            let mut resp = Redirect::to(&cfg.authorize_redirect(&state, None, None, false)).into_response();
            set_cookie(&mut resp, &state_cookie(&state));
            // #521: an unauthenticated deep link (e.g. a claim page) redirects here
            // with ?next=<portal path>; carry it across the OIDC round-trip.
            if let Some(next) = next {
                set_cookie(&mut resp, &next_cookie(&next));
            }
            resp
        }
        None => Html(portal_home_html(std::env::var("CT_PORTAL_SOCIAL_PROVIDERS").ok().as_deref())).into_response(),
    }
}

/// Render the logged-out portal shell, with the social-login buttons gated on
/// `CT_PORTAL_SOCIAL_PROVIDERS` (comma-separated: `google`, `github` — matches
/// [`known_idp_hint`]'s allowlist). Default (unset/empty) shows **none** of them.
///
/// Found live, 2026-08-02: both "Continue with Google" and "Continue with GitHub" led
/// to a raw 502 — Keycloak's `google`/`github` identity-provider entries in the
/// `ct-demo` realm are registered and enabled, but their `config` has no `clientId`/
/// `clientSecret` at all (never actually set up with real OAuth app credentials), so
/// Keycloak's own `createAuthorizationUrl` throws building the redirect
/// ("IllegalArgumentException: Value is null") before the button ever does anything
/// useful. These buttons were unconditionally shown regardless, so EVERY visitor who
/// clicked either one hit a dead end. Since fixing this for real means an operator
/// registering actual OAuth apps with Google/GitHub and supplying real credentials —
/// not something fixable in code — the safe fix is to stop advertising a broken path:
/// hide a provider's button until its real credentials are configured and
/// `CT_PORTAL_SOCIAL_PROVIDERS` says so explicitly. "Continue with email" (proven live,
/// fully functional) always renders regardless.
fn portal_home_html(enabled_raw: Option<&str>) -> String {
    let enabled: std::collections::HashSet<&str> = enabled_raw
        .map(|s| s.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();
    let mut providers = String::new();
    if enabled.contains("google") {
        providers.push_str(
            r#"<a class="provider" href="/portal/login?kc_idp_hint=google">
   <svg viewBox="0 0 18 18"><path fill='#4285F4' d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84c-.21 1.13-.84 2.09-1.8 2.73v2.27h2.92c1.7-1.57 2.68-3.87 2.68-6.64z"/><path fill='#34A853' d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.27c-.81.54-1.84.86-3.04.86-2.34 0-4.32-1.58-5.03-3.71H.96v2.33C2.44 15.98 5.48 18 9 18z"/><path fill='#FBBC05' d="M3.97 10.7c-.18-.54-.28-1.11-.28-1.7s.1-1.16.28-1.7V4.97H.96A8.99 8.99 0 0 0 0 9c0 1.45.35 2.83.96 4.03l3.01-2.33z"/><path fill='#EA4335' d="M9 3.58c1.32 0 2.51.45 3.44 1.35l2.59-2.59C13.46.89 11.43 0 9 0 5.48 0 2.44 2.02.96 4.97l3.01 2.33C4.68 5.16 6.66 3.58 9 3.58z"/></svg>
   Continue with Google
  </a>
  "#,
        );
    }
    if enabled.contains("github") {
        providers.push_str(
            r#"<a class="provider" href="/portal/login?kc_idp_hint=github">
   <svg viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
   Continue with GitHub
  </a>"#,
        );
    }
    // The "or" divider only makes sense between at least one social button and the
    // email path -- omit it (and the now-empty providers wrapper) when none are enabled,
    // so a default deployment shows a clean single "Continue with email" card, not an
    // empty box + a dangling divider.
    let providers_block = if providers.is_empty() {
        String::new()
    } else {
        format!("<div class=\"providers\">\n  {providers}\n </div>\n\n <div class=\"divider\">or</div>\n\n")
    };
    format!("{PORTAL_HTML_HEAD}{providers_block}{PORTAL_HTML_TAIL}")
}

/// `kc_idp_hint` from the portal shell's "Continue with Google/GitHub" buttons.
/// Allowlisted against the identity providers actually declared in the `ct-demo`
/// realm (`keycloak/ct-demo-realm.json`) -- anything else is dropped rather than
/// passed through, since this value is embedded verbatim into a redirect URL.
/// `login_hint` comes from the landing page's email-first entry point -- passed
/// through as-is (urlencoded at the call site); it only pre-fills a form field,
/// never authenticates anything, so it needs no allowlisting. `register`, when
/// present at all (any value, including empty), routes to Keycloak's
/// registration form instead of its login form -- also not a security-relevant
/// value, just which of Keycloak's own two forms to land on.
#[derive(Deserialize)]
struct LoginQuery {
    kc_idp_hint: Option<String>,
    login_hint: Option<String>,
    register: Option<String>,
    /// #521: portal-internal post-login target (see [`sanitized_next`]).
    next: Option<String>,
}

fn known_idp_hint(hint: Option<&str>) -> Option<&str> {
    hint.filter(|h| matches!(*h, "google" | "github" | "gitlab" | "haw-gitlab"))
}

async fn portal_login(State(st): State<PortalState>, Query(q): Query<LoginQuery>, headers: HeaderMap) -> Response {
    match st.oidc {
        Some(cfg) => {
            let next = sanitized_next(q.next.as_deref());
            if let Some(redirect) = redirect_to_canonical_login_host(&headers, &cfg.redirect_uri, next.as_deref()) {
                return redirect;
            }
            // Mint the CSRF `state`, carry it BOTH in the authorize redirect and
            // in a single-use HttpOnly cookie so the callback can prove the
            // response came back to the same browser we sent out.
            let state = random_state();
            let hint = known_idp_hint(q.kc_idp_hint.as_deref());
            let mut resp = Redirect::to(&cfg.authorize_redirect(
                &state,
                hint,
                q.login_hint.as_deref(),
                q.register.is_some(),
            ))
            .into_response();
            set_cookie(&mut resp, &state_cookie(&state));
            if let Some(next) = next {
                set_cookie(&mut resp, &next_cookie(&next));
            }
            resp
        }
        None => sso_unconfigured(),
    }
}

/// Query parameters the IdP appends to the `redirect_uri` on success.
#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

/// `GET /portal/callback` (#25 PP2): the OIDC Authorization Code redirect target.
///
/// This sub-packet enforces the **CSRF `state` binding**: the `state` echoed by
/// the IdP must equal the one in the single-use cookie set at login, else the
/// request is rejected before anything else happens. On a valid `state` the
/// single-use cookie is cleared. The code→token exchange and the session cookie
/// land in PP3 — `code` is intentionally not consumed yet.
async fn portal_callback(
    State(st): State<PortalState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    if st.oidc.is_none() {
        return sso_unconfigured();
    }
    let code = q.code.as_deref().unwrap_or("");
    let state = q.state.as_deref().unwrap_or("");
    if code.is_empty() || state.is_empty() {
        return sign_in_incomplete(StatusCode::BAD_REQUEST);
    }
    // The `state` must match the single-use cookie from login (CSRF defence).
    if cookie_value(&headers, STATE_COOKIE).as_deref() != Some(state) {
        return sign_in_incomplete(StatusCode::FORBIDDEN);
    }
    // Valid state (PP4): exchange the code for the subject, then mint a session
    // cookie and land the customer on their home. The single-use state cookie is
    // retired either way.
    match (st.exchange)(code.to_string()).await {
        Ok(identity) => {
            // #43 acceptance gate: when an email-domain access-list is configured,
            // only subjects whose id_token email is under an allowed domain may
            // mint a session. A clear 403 page (not a generic error) makes an
            // access-policy rejection obviously distinct from a broken login, and
            // no session cookie is set. The gate is skipped entirely when OFF.
            if let Some(allowed) = &st.allowed_domains {
                if !email_domain_allowed(identity.email.as_deref(), allowed) {
                    let mut resp = (StatusCode::FORBIDDEN, Html(ACCESS_DENIED_HTML)).into_response();
                    set_cookie(&mut resp, &cleared_state_cookie());
                    return resp;
                }
            }
            let subject = identity.subject;
            // #248-follow, relaxed by CT_PORTAL_REQUIRE_VERIFIED_EMAIL (default off,
            // see PortalState::require_verified_email's doc comment): only a
            // *verified* email is supposed to ride along in the session, so an
            // unverified/absent one means the allow-list claim route can't find a
            // usable email later. But with no real email-confirmation mechanism
            // wired up in this realm, `email_verified` is never actually true for a
            // self-registered user — enforcing it today just permanently locks
            // everyone out of the self-service claim flow, not a real security
            // control. Until a genuine confirmation flow exists, trust whatever
            // email the IdP asserts regardless of its `email_verified` claim.
            let verified_email = if st.require_verified_email {
                identity.email_verified.then_some(identity.email).flatten()
            } else {
                identity.email
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let token = sign_session_with_email(
                &st.session_key,
                &subject,
                verified_email.as_deref(),
                now + SESSION_TTL_SECS,
            );
            // #521: honor the deep-link target the login started from (sanitized
            // AGAIN on the way out -- the cookie is client-influenced input).
            let target = cookie_value(&headers, NEXT_COOKIE)
                .as_deref()
                .and_then(|v| sanitized_next(Some(v)))
                .unwrap_or_else(|| "/portal/home".to_string());
            let mut resp = Redirect::to(&target).into_response();
            set_cookie(&mut resp, &session_cookie(&token));
            set_cookie(&mut resp, &cleared_state_cookie());
            set_cookie(&mut resp, &cleared_next_cookie());
            resp
        }
        Err(e) => {
            // Don't surface IdP/exchange error detail to the browser, but DO log it
            // server-side (#65): a bare 502 with nothing in the logs gave an operator
            // no lead on client-secret drift. The message never reaches the browser.
            eprintln!("ct-cp: OIDC code exchange failed: {e}");
            let mut resp = (StatusCode::BAD_GATEWAY, "sign-in failed").into_response();
            set_cookie(&mut resp, &cleared_state_cookie());
            resp
        }
    }
}

/// The page a visitor gets when `/portal/callback` is reached without a usable sign-in: no code or
/// state (a link that went straight to the IdP, an IdP error, a reload), or a state that does not match
/// this browser's cookie. Same status code as before; it only says what happened and offers to start
/// over. It never continues the login by itself and echoes nothing from the request.
fn sign_in_incomplete(status: StatusCode) -> Response {
    let mut resp = (status, Html(SIGN_IN_INCOMPLETE_HTML)).into_response();
    let h = resp.headers_mut();
    h.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(axum::http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    resp
}

const SIGN_IN_INCOMPLETE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>CADS-Tunnel — sign-in not completed</title>
<style>
 :root{--bg:#0e1116;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
       --accent:#d98a4f;--accent-ink:#20130a;--serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      display:flex;min-height:100vh;align-items:center;justify-content:center}
 .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:2.5rem;max-width:480px;margin:1rem}
 h1{font-family:var(--serif);font-weight:600;font-size:1.4rem;margin:.2rem 0 1rem}
 p{color:var(--muted);font-size:.95rem;line-height:1.5}
 a.btn{display:inline-block;margin-top:1.4rem;background:var(--accent);color:var(--accent-ink);text-decoration:none;
       padding:.55rem 1.1rem;border-radius:8px;font-weight:600}
</style></head><body>
<div class="card">
 <h1>Sign-in could not be completed</h1>
 <p>The sign-in did not finish in this browser. This happens when a sign-in link is opened directly,
    when the page was reloaded, or when the sign-in was started in another tab or browser.
    Nothing was changed &mdash; start again below.</p>
 <a class="btn" href="/portal/login">Sign in again</a>
</div>
</body></html>"#;

/// `GET /portal/home` (#25 PP3): the logged-in customer home. Gated on a valid
/// signed session cookie; without one the visitor is bounced to the shell.
async fn portal_home_authed(State(st): State<PortalState>, headers: HeaderMap) -> Response {
    match session_subject(&st, &headers) {
        Some(sub) => Html(home_html(&sub)).into_response(),
        None => Redirect::to("/portal").into_response(),
    }
}

/// `GET /portal/logout` (#25 PP3): clear the session cookie AND end the session
/// at the IdP (RP-Initiated Logout, [`PortalOidc::end_session_redirect`]) --
/// clearing only our own cookie leaves Keycloak's SSO session alive, so the
/// next sign-in silently re-authenticates without asking for credentials
/// again, which looks like logout not working. Falls back to a plain local
/// redirect when OIDC isn't configured (dev/test).
async fn portal_logout(State(st): State<PortalState>) -> Response {
    let mut resp = match &st.oidc {
        Some(cfg) => Redirect::to(&cfg.end_session_redirect()).into_response(),
        None => Redirect::to("/portal").into_response(),
    };
    for cookie in portal_logout_cookies(configured_cookie_domain().as_deref()) {
        set_cookie(&mut resp, &cookie);
    }
    resp
}

/// What `/portal/logout` clears: the portal session, and the login gate's zone-wide session. It ends
/// the identity-provider session that backs both; a gate cookie left behind kept the visitor signed in
/// on every gated page after "log out" (a gated page cannot clear the HttpOnly cookie itself).
fn portal_logout_cookies(domain: Option<&str>) -> Vec<String> {
    let mut clears = cleared_session_cookies(domain);
    clears.extend(domain.map(crate::gate::cleared_gate_session_cookie));
    clears
}

fn sso_unconfigured() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "SSO login is not configured on this deployment",
    )
        .into_response()
}

/// Shown (with `403`) when a successfully-authenticated subject is not on the
/// email-domain access-list (#43): a clear acceptance-policy rejection, distinct
/// from a broken login, with no session minted. Self-contained/CSP-safe.
const ACCESS_DENIED_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CADS-Tunnel — access not permitted</title>
<style>
 :root{--bg:#0e1116;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
       --accent:#d98a4f;--accent-ink:#20130a;--serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      display:flex;min-height:100vh;align-items:center;justify-content:center}
 .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:2.5rem;max-width:480px;
       animation:cardIn .32s ease-out}
 @keyframes cardIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
 h1{font-family:var(--serif);font-weight:600;font-size:1.4rem;margin:.2rem 0 1rem}
 p{color:var(--muted);font-size:.95rem;line-height:1.5}
 a.btn{display:inline-block;margin-top:1.4rem;background:var(--accent);color:var(--accent-ink);text-decoration:none;
       padding:.55rem 1.1rem;border-radius:8px;border:0;font-weight:600;transition:background .15s ease,transform .08s ease}
 a.btn:hover{background:#e39a63} a.btn:active{transform:scale(.96)}
 @media (prefers-reduced-motion: reduce){ *{animation:none!important;transition:none!important} }
</style></head><body>
<div class="card">
 <h1>You're not on the access list</h1>
 <p>Your sign-in succeeded, but your email domain isn't permitted on this
    deployment yet. If you think you should have access, contact the operator.</p>
 <a class="btn" href="/portal">Back</a>
</div>
</body></html>"#;

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation label mixed into every session MAC, so the signing key can
/// never be confused with another use of the same secret.
const SESSION_CTX: &[u8] = b"ct-portal-session-v1";

fn session_mac(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(SESSION_CTX);
    m.update(payload);
    m.finalize().into_bytes().to_vec()
}

/// Mint a signed session token for `subject`, valid until `exp` (unix seconds), no
/// email. Format: `<hex(subject)>:<exp>:.<hex(hmac)>` — opaque, tamper-evident, and
/// the subject carries no secret. Since #248-follow, production only ever mints via
/// [`sign_session_with_email`] (the callback always knows whether it has a verified
/// email); this bare form is now purely a test convenience for call sites that don't
/// care about the email field.
#[cfg(test)]
fn sign_session(key: &[u8], subject: &str, exp: u64) -> String {
    sign_session_with_email(key, subject, None, exp)
}

/// [`sign_session`] plus an optional verified email (#248-follow), carried the same
/// tamper-evident way: `<hex(subject)>:<exp>:<hex(email) or empty>.<hex(hmac)>`. The
/// email segment is empty (not merely absent) when there's none, so parsing stays a
/// fixed 3-field split — an older 2-field token from before this addition fails the
/// MAC check outright (payload bytes differ) rather than silently misparsing, so it
/// just bounces the visitor to log in again, same as any other invalid session.
fn sign_session_with_email(key: &[u8], subject: &str, email: Option<&str>, exp: u64) -> String {
    let email_hex = email.map(|e| hex(e.as_bytes())).unwrap_or_default();
    let payload = format!("{}:{exp}:{email_hex}", hex(subject.as_bytes()));
    format!("{payload}.{}", hex(&session_mac(key, payload.as_bytes())))
}

/// The verified claims carried by a session token (#248-follow): the durable
/// subject, plus the verified email (if any) minted alongside it at login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionClaims {
    pub subject: String,
    pub email: Option<String>,
}

/// Verify a session token and return its subject if the MAC checks out and it
/// has not expired (`now` in unix seconds). Constant-time MAC comparison.
fn verify_session(key: &[u8], token: &str, now: u64) -> Option<String> {
    verify_session_full(key, token, now).map(|c| c.subject)
}

/// [`verify_session`], also returning the session's verified email (#248-follow).
/// Accepts a token signed under the current key or, during a rotation (#862), under the
/// verify-only `CT_PORTAL_SESSION_KEY_PREVIOUS`.
fn verify_session_full(key: &[u8], token: &str, now: u64) -> Option<SessionClaims> {
    verify_session_full_with(key, crate::key_rotation::previous_session_key(), token, now)
}

fn verify_session_full_with(key: &[u8], previous: Option<&[u8]>, token: &str, now: u64) -> Option<SessionClaims> {
    ct_common::rotation::verify_with_either(key, previous, |k| verify_session_one(k, token, now))
}

fn verify_session_one(key: &[u8], token: &str, now: u64) -> Option<SessionClaims> {
    let (payload, tag_hex) = token.rsplit_once('.')?;
    let mut parts = payload.splitn(3, ':');
    let sub_hex = parts.next()?;
    let exp_str = parts.next()?;
    let email_hex = parts.next().unwrap_or("");
    if exp_str.parse::<u64>().ok()? <= now {
        return None;
    }
    if !ct_eq(&session_mac(key, payload.as_bytes()), &unhex(tag_hex)?) {
        return None;
    }
    let subject = String::from_utf8(unhex(sub_hex)?).ok()?;
    let email = if email_hex.is_empty() {
        None
    } else {
        String::from_utf8(unhex(email_hex)?).ok()
    };
    Some(SessionClaims { subject, email })
}

use ct_common::ct::eq as ct_eq;

/// Resolve the subject of the request's session cookie, if valid and unexpired.
fn session_subject(st: &PortalState, headers: &HeaderMap) -> Option<String> {
    session_subject_for(&st.session_key, headers)
}

/// Resolve the logged-in subject from a request's session cookie against `key`.
/// Shared with the authed portal API (`portal_api`) so every portal endpoint
/// gates on the same signed session.
pub(crate) fn session_subject_for(key: &[u8], headers: &HeaderMap) -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_session(key, &cookie_value(headers, SESSION_COOKIE)?, now)
}

/// Resolve the full session claims (subject + verified email, if any) from a
/// request's session cookie against `key` (#248-follow). Shared with the
/// channel-allowlist claim route (`portal_api`), which needs the verified email
/// `session_subject_for` deliberately doesn't expose.
pub(crate) fn session_claims_for(key: &[u8], headers: &HeaderMap) -> Option<SessionClaims> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_session_full(key, &cookie_value(headers, SESSION_COOKIE)?, now)
}

/// Mint a valid session token for `subject` (test helper for sibling modules).
#[cfg(test)]
pub(crate) fn sign_session_for_test(key: &[u8], subject: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    sign_session(key, subject, now + SESSION_TTL_SECS)
}

/// Mint a valid session token carrying a verified email too (test helper, #248-follow).
#[cfg(test)]
pub(crate) fn sign_session_with_email_for_test(key: &[u8], subject: &str, email: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    sign_session_with_email(key, subject, Some(email), now + SESSION_TTL_SECS)
}

/// The portal session cookie is always host-only. Customer tunnels are served on
/// `*.<zone>`, so a `Domain=<zone>` cookie would be sent to every tunnel origin, where
/// its owner could log and replay it. The admin console runs on the portal host
/// (`/admin-ui`) for the same reason; `admin.<zone>` only redirects there.
fn session_cookie(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_TTL_SECS}; HttpOnly; Secure; SameSite=Lax")
}

/// Clears for the host-only session cookie and, when `CT_GATE_COOKIE_DOMAIN` is set,
/// for the zone-wide variant earlier releases minted (a clear only removes the cookie
/// whose `Domain=` it matches). Every value is its own `Set-Cookie` header.
pub(crate) fn cleared_session_cookies(domain: Option<&str>) -> Vec<String> {
    let host_only = format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
    let mut clears = vec![host_only];
    if let Some(d) = domain {
        clears.push(format!("{SESSION_COOKIE}=; Domain={d}; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"));
    }
    clears
}

use ct_common::hex::encode as hex;

use ct_common::hex::decode as unhex;

/// HTML-escape untrusted text before embedding it in the page.
///
/// #436: was a `flat_map` returning a fresh `Vec<char>` per input character
/// (including the common `other => vec![other]` no-op arm) -- every ordinary
/// character in every escaped string cost a heap allocation. Now pushes
/// directly into one pre-sized `String`, zero allocations for the common case.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// The logged-in customer home page (self-contained, CSP-safe).
fn home_html(subject: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CADS-Tunnel — your account</title>
<style>
 :root{{--bg:#0e1116;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
       --accent:#d98a4f;--accent-hover:#e39a63;--accent-ink:#20130a;--accent2:#5fb8ab;
       --serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}}
 body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);color:var(--text);
      display:flex;min-height:100vh;align-items:center;justify-content:center}}
 .card{{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:2.5rem;max-width:480px;
       animation:cardIn .32s ease-out}}
 @keyframes cardIn{{from{{opacity:0;transform:translateY(6px)}}to{{opacity:1;transform:translateY(0)}}}}
 @keyframes pulse{{0%,100%{{opacity:1}}50%{{opacity:.35}}}}
 h1{{font-family:var(--serif);font-weight:600;font-size:1.45rem;margin:.2rem 0 .5rem}}
 .sub{{color:var(--muted);font-size:.9rem;word-break:break-all;display:flex;align-items:center;gap:.5rem;margin-bottom:.4rem}}
 .sub i{{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--accent2);
        animation:pulse 1.6s ease-in-out infinite;flex-shrink:0}}
 a.btn{{display:inline-block;margin-top:1.4rem;background:#21262d;color:var(--text);text-decoration:none;
       padding:.55rem 1.1rem;border-radius:8px;border:1px solid var(--border);transition:background .15s ease,transform .08s ease}}
 a.btn:hover{{background:#30363d}} a.btn:active{{transform:scale(.96)}}
 a.pri{{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);margin-right:.6rem;font-weight:600}}
 a.pri:hover{{background:var(--accent-hover)}}
 @media (prefers-reduced-motion: reduce){{ *{{animation:none!important;transition:none!important}} }}
</style></head><body>
<div class="card">
 <h1>Signed in</h1>
 <div class="sub"><i></i>Subject: {subject}</div>
 <a class="btn pri" href="/portal/tunnels">Manage tunnels &rarr;</a>
 <a class="btn" href="/portal/logout">Sign out</a>
</div>
</body></html>"#,
        subject = escape(subject)
    )
}

/// Attach a `Set-Cookie` header (skipped silently if the value is not a valid
/// header — it never is for our fixed, percent-safe cookie strings).
fn set_cookie(resp: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        resp.headers_mut().append(SET_COOKIE, v);
    }
}

/// The single-use CSRF state cookie: HttpOnly (no JS access), Secure (HTTPS
/// only), SameSite=Lax (sent on the top-level IdP redirect back), scoped to
/// `/portal`, expiring in 10 minutes.
///
/// **Cannot be `Domain=`-widened, ever**: `STATE_COOKIE` carries the `__Host-`
/// prefix specifically so ONLY this exact host can set/overwrite it (see its own
/// doc comment) -- the `__Host-` prefix's browser-enforced contract explicitly
/// FORBIDS a `Domain=` attribute; a `Set-Cookie` combining both is silently
/// dropped by the browser, not degraded. That means a login initiated on a
/// non-canonical host (e.g. `admin.<zone>`) can never have its state cookie
/// survive the trip to the OIDC callback (fixed to `redirect_uri`'s host) --
/// this is real, live-reproduced ("invalid or missing CSRF state" the first
/// time the admin console's login was exercised). The actual fix lives one
/// layer up: [`redirect_to_canonical_login_host`] sends a non-canonical-host
/// login attempt to the canonical host FIRST, so this cookie is always minted
/// and read on the exact same host it already assumes -- no change needed here.
fn state_cookie(state: &str) -> String {
    format!("{STATE_COOKIE}={state}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax")
}

/// The same cookie with an immediate expiry, to retire it after the callback.
fn cleared_state_cookie() -> String {
    format!("{STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

/// #521: the post-login return target, carried across the OIDC round-trip in its
/// own single-use cookie (same lifetime/flags as the CSRF state cookie). Without
/// it, an unauthenticated deep link -- the claim page is the field case -- landed
/// on the portal home after sign-in and the participant had to find their way
/// back (measured as real first-contact friction by the docs tester).
///
/// Not `__Host-`-prefixed, so `Domain=`-widening would be *possible* here, but
/// deliberately not done: [`redirect_to_canonical_login_host`] means this cookie
/// is now always minted and read on the canonical host too (same fix as the
/// state cookie above), so there is nothing left for widening to solve --
/// keeping it host-only is simply the smaller, more restrictive cookie.
const NEXT_COOKIE: &str = "ct_portal_next";

fn next_cookie(next: &str) -> String {
    format!("{NEXT_COOKIE}={next}; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax")
}

fn cleared_next_cookie() -> String {
    format!("{NEXT_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

/// ADR-0025 Decision 5 addendum: the actual fix for "login started on a
/// non-canonical host never completes" (the class the __Host- state cookie
/// makes structurally impossible to solve by widening a cookie's `Domain=`).
/// If the request didn't arrive on `redirect_uri`'s own host, bounce it to
/// that canonical host's `/portal/login` BEFORE any state/next cookie is
/// minted -- carrying the intended post-login target as a plain query param
/// (not yet a cookie, so no cookie-domain problem to solve at this hop
/// either). The entire OIDC round trip then always happens on exactly one
/// host, satisfying `__Host-`'s contract by construction; only the FINAL
/// session cookie (already `Domain=`-scoped via [`configured_cookie_domain`],
/// and NOT `__Host-`-prefixed) needs to cross back to the originating host,
/// which it already does correctly.
///
/// Host detection: `x-forwarded-host` first (an HTTP-aware fronting proxy,
/// e.g. Caddy -- same header `gate.rs`'s own routes already trust), falling
/// back to the plain `Host` header. The fallback is NOT a minor nicety --
/// found live, first real deploy of this fix: `ct-edge`'s own front door
/// (`crates/edge/src/serve.rs`'s `FrontDoorRoute::Proxy` arm) is a raw
/// byte-level `copy_bidirectional` pipe after TLS termination, not an
/// HTTP-aware reverse proxy -- it never sets `x-forwarded-host` (nothing
/// does, on this path), but the browser's original `Host:` header rides
/// through completely unmodified. Checking `x-forwarded-host`-only left this
/// fix a no-op against the actual production topology; the CSRF error
/// persisted identically after "fixing" it. Both header names are checked so
/// this keeps working whether `ct-edge`'s raw pipe or a real HTTP proxy sits
/// in front.
///
/// Returns `None` (proceed normally) when already on the canonical host, when
/// neither header is present, or when `redirect_uri` is unparseable.
fn redirect_to_canonical_login_host(headers: &HeaderMap, redirect_uri: &str, next: Option<&str>) -> Option<Response> {
    let (scheme, rest) = redirect_uri.split_once("://")?;
    let canonical_host = rest.split('/').next()?;
    let request_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(axum::http::header::HOST))
        .and_then(|v| v.to_str().ok())?;
    if request_host.eq_ignore_ascii_case(canonical_host) {
        return None;
    }
    let mut url = format!("{scheme}://{canonical_host}/portal/login");
    if let Some(n) = next {
        url = format!("{url}?next={}", urlencode(n));
    }
    Some(Redirect::to(&url).into_response())
}

/// #521: accept only portal-internal paths as post-login targets -- anything else
/// (absolute URLs, protocol-relative `//host`, backslash tricks, control chars,
/// oversized values) is dropped, never "fixed": this value becomes a redirect
/// Location, so the only safe failure mode is falling back to the default home.
fn sanitized_next(raw: Option<&str>) -> Option<String> {
    let v = raw?.trim();
    // `/ct-wrap/live` (the ct-wrap demo invitation, crate::wrap_demo) is the one non-portal target.
    let in_scope =
        v.starts_with("/portal") || v == "/admin-ui" || v.starts_with("/admin-ui/") || v == "/ct-wrap/live";
    if in_scope
        && !v.starts_with("//")
        && v.len() <= 512
        && !v.contains('\\')
        && v.chars().all(|c| !c.is_control())
    {
        Some(v.to_string())
    } else {
        None
    }
}

/// Read a named cookie from the request `Cookie` header, if present.
pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|part| {
        let part = part.trim();
        part.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
            .map(|v| v.to_string())
    })
}

/// A fresh, unpredictable CSRF `state` value. PP2 will bind it to a cookie and
/// validate it at the callback; here it simply makes the redirect single-use-ish.
fn random_state() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Percent-encode a query-parameter value (encode everything but the RFC 3986
/// unreserved set), so `redirect_uri` (with `:` and `/`) survives intact.
pub(crate) fn urlencode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            // #436: was `out.push_str(&format!("%{b:02X}"))` -- a small heap
            // allocation per escaped byte. `write!` formats straight into `out`.
            _ => { let _ = write!(out, "%{b:02X}"); }
        }
    }
    out
}

/// Percent-encode one URL path segment of a value that came from a user, so
/// that a `/`, `?`, `#` or `..` inside it cannot change which route a rendered
/// form or link points at. Returns `None` when no encoding can make the value a
/// usable segment: the empty string and the dot segments `.` / `..` (browsers
/// resolve those, also in their `%2e` spelling, before the request is sent).
/// The caller then renders the row without an action instead of a wrong one.
pub(crate) fn path_segment(s: &str) -> Option<String> {
    if s.is_empty() || s == "." || s == ".." {
        return None;
    }
    Some(urlencode(s))
}

/// `{prefix}{segment}{suffix}` with `value` percent-encoded as one path segment
/// (see [`path_segment`]). The result only contains URL-safe ASCII from `value`,
/// so it needs no further HTML escaping.
pub(crate) fn segment_url(prefix: &str, value: &str, suffix: &str) -> Option<String> {
    path_segment(value).map(|seg| format!("{prefix}{seg}{suffix}"))
}

/// Characters that never belong into an identifier or e-mail address that is
/// later placed into a URL, a form value or a log line: control characters,
/// whitespace (incl. U+2028/2029), invisible/bidirectional formatting marks and
/// `/ \ ? # % < > "`.
fn unsafe_identifier_char(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c, '/' | '\\' | '?' | '#' | '%' | '<' | '>' | '"')
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// A non-empty, bounded identifier made only of characters that are safe to
/// carry through URLs and HTML (see [`unsafe_identifier_char`]). For values
/// that are not e-mail addresses, e.g. a grantee subject.
pub(crate) fn is_safe_identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 254 && !s.chars().any(unsafe_identifier_char)
}

/// The one shape check for every input that stores an e-mail address (anonymous
/// access request, login allow-list, channel allow-list, topology shares):
/// safe characters only and exactly one `@` with a non-empty local and domain
/// part. This is NOT verification of ownership.
pub(crate) fn valid_email(s: &str) -> bool {
    if !is_safe_identifier(s) {
        return false;
    }
    match s.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    }
}

/// Serialise `v` as JSON for embedding inside a `<script>` element: `<` (which
/// could close the element or open a comment) and the line separators U+2028 /
/// U+2029 (a syntax error in older script engines) are written as `\uXXXX`
/// escapes, which any JSON/JS parser reads back as the same characters.
pub(crate) fn json_for_script<T: serde::Serialize + ?Sized>(v: &T) -> String {
    let json = serde_json::to_string(v).unwrap_or_else(|_| "null".to_string());
    json.replace('<', "\\u003c").replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029")
}

/// The customer portal shell (logged-out state): a self-contained, CSP-safe HTML
/// page offering real "Continue with Google/GitHub" buttons (via Keycloak's
/// `kc_idp_hint`, #portal-idp-hint), each shown only when actually enabled+configured
/// (`CT_PORTAL_SOCIAL_PROVIDERS`, see [`portal_home_html`]), plus a direct email/
/// password path that always works -- one click straight into the right flow instead
/// of a single generic "Sign in with SSO" button that just forwarded to another
/// chooser screen.
const PORTAL_HTML_HEAD: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bunsenbrenner.org — sign in or create an account</title>
<style>
 /* Design tokens shared across the whole sign-in -> account journey -- see
    docs/design/tokens.md. Must match crates/control-plane/src/portal_api.rs
    `page()`, docker/deploy/keycloak/themes/ct-bunsenbrenner/login/resources/css/ct-login.css,
    and .../account/resources/css/ct-account.css exactly (no shared build step
    across the Rust binary and the Keycloak theme, so these four copies are
    kept in sync by hand -- diff them if this page ever looks "bolted together"
    against the others again). Pulled from the landing page's own actual brand
    (bunsenbrenner.org: warm orange primary, teal secondary, serif display type) --
    not invented here, and not the generic GitHub-dark blue/green this page used
    before. */
 :root{--bg:#0e1116;--panel:#161b22;--border:#30363d;--border2:#3d4551;--text:#e6edf3;--muted:#8b949e;
       --accent2:#5fb8ab;--accent2-hover:#7cc9bd;--primary:#d98a4f;--primary-hover:#e39a63;--primary-ink:#20130a;
       --serif:ui-serif,Georgia,"Iowan Old Style","Palatino Linotype",serif}
 *{box-sizing:border-box}
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;background:var(--bg);
      color:var(--text);display:flex;min-height:100vh;align-items:center;justify-content:center;padding:1.5rem}
 .card{background:linear-gradient(180deg,#1c2128,var(--panel));border:1px solid var(--border);border-radius:14px;
       padding:2.3rem 2.1rem;max-width:400px;width:100%;animation:cardIn .32s ease-out}
 @keyframes cardIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
 @keyframes flameGlow{0%,100%{filter:drop-shadow(0 0 2px rgba(217,138,79,.15))}50%{filter:drop-shadow(0 0 7px rgba(217,138,79,.55))}}
 @keyframes itemIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:translateY(0)}}
 .back{display:inline-block;margin-bottom:1.2rem;color:var(--accent2);font-size:.85rem;text-decoration:none;
       transition:color .15s ease}
 .back:hover{color:var(--accent2-hover)}
 h1{font-family:var(--serif);font-weight:600;font-size:1.5rem;margin:.2rem 0 .4rem;letter-spacing:-.01em}
 h1 .flame{display:inline-block;animation:flameGlow 2.4s ease-in-out infinite}
 .sub{color:var(--muted);font-size:.9rem;margin-bottom:1.6rem}
 .providers{display:flex;flex-direction:column;gap:.65rem;margin-bottom:1.2rem}
 a.provider{display:flex;align-items:center;gap:.7rem;background:#0d1117;border:1px solid var(--border);
   border-radius:9px;padding:.7rem 1rem;color:var(--text);text-decoration:none;font-weight:600;font-size:.92rem;
   transition:border-color .15s ease,background .15s ease,transform .08s ease;
   animation:itemIn .3s ease-out backwards}
 a.provider:nth-of-type(1){animation-delay:60ms} a.provider:nth-of-type(2){animation-delay:100ms}
 a.provider:nth-of-type(3){animation-delay:140ms}
 a.provider:hover{border-color:var(--border2);background:#1c2128;transform:translateY(-1px)}
 a.provider svg{width:1.1rem;height:1.1rem;flex-shrink:0}
 .divider{display:flex;align-items:center;gap:.7rem;color:var(--muted);font-size:.74rem;text-transform:uppercase;
   letter-spacing:.05em;margin:.9rem 0}
 .divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--border)}
 a.btn-email{display:block;text-align:center;background:var(--primary);color:var(--primary-ink);text-decoration:none;padding:.7rem 1.4rem;
       border-radius:9px;font-weight:600;transition:background .15s ease,transform .08s ease;
       animation:itemIn .3s ease-out backwards;animation-delay:180ms}
 a.btn-email:hover{background:var(--primary-hover)} a.btn-email:active{transform:scale(.97)}
 .foot{color:var(--muted);font-size:.8rem;margin-top:1.6rem;text-align:center}
 @media (prefers-reduced-motion: reduce){ *{animation:none!important;transition:none!important} }
</style></head><body>
<div class="card">
 <a class="back" href="/">&larr; bunsenbrenner.org</a>
 <h1><span class="flame">&#128293;</span> Sign in or create an account</h1>
 <div class="sub">One account for your tunnels, pipelines, and agents.</div>

 "#;

const PORTAL_HTML_TAIL: &str = r#"<a class="btn-email" href="/portal/login">Continue with email</a>

 <div class="foot">Provider-blind tunnels — the operator never sees your payload.</div>
</div>
</body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn oidc_back_channel_client_times_out_a_hanging_idp() {
        // #96: a hanging IdP (accepts the TCP connection but never sends a response)
        // must make the OIDC back-channel call fail FAST via the client timeout, not
        // block the login path forever piling up requests.
        use std::time::{Duration, Instant};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((sock, _)) = listener.accept().await {
                    // Hold the connection open, never writing a response.
                    tokio::spawn(async move {
                        let _held = sock;
                        std::future::pending::<()>().await;
                    });
                }
            }
        });

        let client = oidc_http_client_with(Duration::from_millis(400));
        let start = Instant::now();
        let result = client.get(format!("http://{addr}/token")).send().await;
        let elapsed = start.elapsed();

        assert!(result.is_err(), "a hanging IdP errors, it does not hang the login path");
        assert!(elapsed < Duration::from_secs(2), "failed fast in {elapsed:?}, not forever");
    }

    #[tokio::test]
    async fn oidc_http_client_is_built_once_and_reuses_its_connection_pool_349() {
        // #349: the real property claimed -- "one call to oidc_http_client() reuses the
        // same client, so a real keep-alive TCP connection is reused across requests" --
        // not just "the function still returns a working client". Pre-fix, every call
        // built a brand-new `reqwest::Client` (a brand-new connection pool with nothing
        // cached in it), so two calls would each open their OWN TCP connection to the
        // same server. A real local server counts distinct TCP accepts; two
        // oidc_http_client() calls each making one request must add up to exactly ONE
        // accept if the client (and therefore its pool) is actually being reused.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        // Serve requests on this SAME connection (HTTP/1.1 keep-alive)
                        // until the client closes it -- proves reuse, not just
                        // "the first request succeeded".
                        loop {
                            let n = match sock.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        buf.clear();
                        let body = b"{}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err()
                            || sock.write_all(body).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });

        let url = format!("http://{addr}/");
        oidc_http_client().get(&url).send().await.unwrap();
        oidc_http_client().get(&url).send().await.unwrap();
        // Let the connection settle back into the pool's idle state before asserting.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "two oidc_http_client() calls making one request each must share a single \
             pooled TCP connection -- a distinct accept means a fresh client (and pool) \
             was built per call, exactly the regression this fix closes"
        );
    }

    #[test]
    fn account_console_url_carries_a_valid_referrer_back_to_the_portal() {
        // Keycloak/account overhaul follow-up: "missing a back to bunsenbrenner
        // account link" -- Keycloak's account console (keycloak.v3) renders a
        // real "Back to <app>" link only when `referrer`/`referrer_uri` are
        // present AND `referrer_uri` matches one of `referrer`'s own registered
        // redirect URIs; this proves the URL this crate builds actually carries
        // both, correctly encoded.
        let cfg = PortalOidc::from_lookup(|k| match k {
            "CT_OIDC_CLIENT_ID" => Some("ct-portal".into()),
            "CT_OIDC_REDIRECT_URI" => Some("https://bunsenbrenner.org/portal/callback".into()),
            "CT_OIDC_ISSUER" => Some("https://auth.bunsenbrenner.org/realms/ct-demo".into()),
            _ => None,
        })
        .unwrap();
        let url = cfg.account_console_url_with_referrer("https://bunsenbrenner.org", "/portal/account");
        assert_eq!(
            url,
            "https://auth.bunsenbrenner.org/realms/ct-demo/account\
             ?referrer=ct-portal&referrer_uri=https%3A%2F%2Fbunsenbrenner.org%2Fportal%2Faccount\
             &kc_locale=en"
        );
    }

    const TEST_KEY: &[u8] = b"portal-test-session-key";

    /// #862: rotation. The previous key is verify-only.
    #[test]
    fn rotated_session_key_current_and_previous_accepted_unrelated_rejected_862() {
        const OLD: &[u8] = b"portal-old-session-key";
        let now = 1_000_000u64;
        let exp = now + SESSION_TTL_SECS;
        let with_old = sign_session_with_email(OLD, "kc-old", Some("o@example.com"), exp);
        let with_new = sign_session_with_email(TEST_KEY, "kc-new", None, exp);
        let unrelated = sign_session_with_email(b"some-unrelated-key", "kc-evil", None, exp);

        // current accepted; previous accepted; unrelated rejected
        assert_eq!(verify_session_full_with(TEST_KEY, Some(OLD), &with_new, now).unwrap().subject, "kc-new");
        let c = verify_session_full_with(TEST_KEY, Some(OLD), &with_old, now).expect("old cookie still valid");
        assert_eq!((c.subject.as_str(), c.email.as_deref()), ("kc-old", Some("o@example.com")));
        assert!(verify_session_full_with(TEST_KEY, Some(OLD), &unrelated, now).is_none());
        // no previous configured: the old cookie is NOT accepted (behaviour as before rotation support)
        assert!(verify_session_full_with(TEST_KEY, None, &with_old, now).is_none());
        // expiry and tampering are still enforced under the previous key
        assert!(verify_session_full_with(TEST_KEY, Some(OLD), &with_old, exp + 1).is_none());
        let mut bad = with_old.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'a' { 'b' } else { 'a' });
        assert!(verify_session_full_with(TEST_KEY, Some(OLD), &bad, now).is_none());
        // previous == current behaves as a single key
        assert!(verify_session_full_with(TEST_KEY, Some(TEST_KEY), &with_new, now).is_some());
        assert!(verify_session_full_with(TEST_KEY, Some(TEST_KEY), &with_old, now).is_none());
    }

    /// #862: the previous key never signs. Everything minted uses the current key, so it is
    /// rejected by a verifier that only holds the previous key.
    #[test]
    fn a_session_minted_now_is_not_signed_with_the_previous_key_862() {
        const OLD: &[u8] = b"portal-old-session-key";
        let now = 1_000_000u64;
        let minted = sign_session_with_email(TEST_KEY, "kc-new", None, now + SESSION_TTL_SECS);
        assert!(verify_session_full_with(OLD, None, &minted, now).is_none(), "not signed with the previous key");
        assert!(verify_session_full_with(TEST_KEY, None, &minted, now).is_some());
    }

    /// An injected exchanger returning a fixed subject and no email.
    fn stub_exchanger(subject: &'static str) -> Exchanger {
        Arc::new(move |_code| {
            Box::pin(async move {
                Ok(ExchangedIdentity {
                    subject: subject.to_string(),
                    email: None,
                    email_verified: false,
                })
            })
        })
    }

    /// An injected exchanger returning a fixed subject + **verified** email (#43
    /// gate tests, #248-follow allow-list-claim tests).
    fn stub_exchanger_email(subject: &'static str, email: &'static str) -> Exchanger {
        Arc::new(move |_code| {
            Box::pin(async move {
                Ok(ExchangedIdentity {
                    subject: subject.to_string(),
                    email: Some(email.to_string()),
                    email_verified: true,
                })
            })
        })
    }

    /// An injected exchanger returning a fixed subject + an **unverified** email
    /// (`email_verified: false`) — this realm's actual current shape, since no
    /// email-confirmation flow sends the IdP a verification step.
    fn stub_exchanger_unverified_email(subject: &'static str, email: &'static str) -> Exchanger {
        Arc::new(move |_code| {
            Box::pin(async move {
                Ok(ExchangedIdentity {
                    subject: subject.to_string(),
                    email: Some(email.to_string()),
                    email_verified: false,
                })
            })
        })
    }

    /// An injected exchanger that always fails (simulates an IdP/token error).
    fn failing_exchanger() -> Exchanger {
        Arc::new(|_code| Box::pin(async { Err("boom".to_string()) }))
    }

    #[test]
    fn from_lookup_derives_authorize_url_from_issuer() {
        let cfg = PortalOidc::from_lookup(|k| {
            match k {
                "CT_OIDC_CLIENT_ID" => Some("ct-portal".into()),
                "CT_OIDC_REDIRECT_URI" => Some("https://portal.example/portal/callback".into()),
                "CT_OIDC_ISSUER" => Some("https://kc.example/realms/ct/".into()),
                _ => None,
            }
        })
        .expect("configured");
        assert_eq!(
            cfg.authorize_url,
            "https://kc.example/realms/ct/protocol/openid-connect/auth"
        );
        assert_eq!(
            cfg.token_url,
            "https://kc.example/realms/ct/protocol/openid-connect/token"
        );
        // Missing redirect_uri -> not configured.
        assert!(PortalOidc::from_lookup(|k| (k == "CT_OIDC_CLIENT_ID").then(|| "x".into())).is_none());
    }

    #[test]
    fn demo_realm_matches_the_portal_oidc_contract() {
        // #42 KC1: the declarative Keycloak realm shipped for the SSO overlay must
        // stay in lock-step with what PortalOidc::from_env will actually consume —
        // a drifted client_id/redirect/realm-name would 503 the live login. Embed
        // the realm export at compile time (so a missing/renamed file fails the
        // build) and ground its client against the portal's own config derivation.
        let raw = include_str!("../../../docker/deploy/keycloak/ct-demo-realm.json");
        let realm: serde_json::Value = serde_json::from_str(raw).expect("realm export is valid JSON");

        assert_eq!(realm["realm"], "ct-demo", "realm name");
        assert_eq!(realm["registrationAllowed"], true, "self-registration on (no shipped credential)");
        assert_eq!(realm["defaultSignatureAlgorithm"], "RS256", "RS256 — the from_rsa_pem path");

        // #42 regression: Keycloak's RealmRepresentation deserializer is STRICT —
        // any unknown top-level field (e.g. a `_comment` doc note) aborts
        // --import-realm on every boot and crash-loops the container. Keep the
        // realm export free of non-schema fields; put explanation in comments in
        // compose.sso.yml / the runbook instead.
        for key in realm.as_object().expect("realm is an object").keys() {
            assert!(
                !key.starts_with('_'),
                "non-schema realm field {key:?} breaks Keycloak's strict import"
            );
        }

        let client = realm["clients"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["clientId"] == "ct-portal"))
            .expect("ct-portal client present");
        assert_eq!(client["publicClient"], false, "confidential client (secret-backed)");
        assert_eq!(client["standardFlowEnabled"], true, "Authorization Code flow");

        // #65: the confidential client's secret must be PINNED to the env placeholder
        // so Keycloak adopts the same value on every ephemeral realm reimport (else it
        // mints a fresh random secret and the control-plane's CT_OIDC_CLIENT_SECRET
        // drifts → every login 401/502s). CRITICAL: the realm-import resolver looks the
        // placeholder up via System.getenv(<inner>), so it MUST be `${KC_PORTAL_CLIENT_SECRET}`
        // — the `${env.KC_...}` form is NEVER substituted (verified live against KC 25.0:
        // it stays a literal and 401s the token exchange). Assert the exact resolvable form.
        let secret = client["secret"].as_str().unwrap_or("");
        assert_eq!(
            secret, "${KC_PORTAL_CLIENT_SECRET}",
            "ct-portal secret must be the resolvable ${{KC_PORTAL_CLIENT_SECRET}} placeholder (NOT ${{env....}}, which realm import leaves literal), got {secret:?}"
        );

        // #65 regression guard: the `${env.X}` form silently fails realm-import
        // substitution (System.getenv(\"env.X\") is null) and leaves a literal that
        // breaks the login. It must never reappear ANYWHERE in the realm export.
        assert!(
            !raw.contains("${env."),
            "realm export must not use the ${{env.VAR}} form — realm import does not substitute it (#65)"
        );

        // #42 regression: `defaultClientScopes` may only name real Keycloak client
        // scopes. `openid` is the request-time scope param (the portal sends
        // scope=openid), NOT a client scope — listing it fails the realm import.
        if let Some(scopes) = client["defaultClientScopes"].as_array() {
            assert!(
                !scopes.iter().any(|s| s == "openid"),
                "'openid' is not a Keycloak client scope; it breaks the realm import"
            );
        }

        // #49: identity-brokering providers (google/github/gitlab) are declared, with
        // credentials sourced from ${KC_*:} placeholders (resolvable form, empty
        // default so an unconfigured broker imports blank instead of a literal) —
        // never baked into the export. #65: same env-prefix fix as the portal secret.
        let idps = realm["identityProviders"].as_array().expect("identityProviders present");
        for want in ["google", "github", "gitlab"] {
            let idp = idps
                .iter()
                .find(|p| p["alias"] == want)
                .unwrap_or_else(|| panic!("{want} broker declared"));
            assert_eq!(idp["providerId"], want, "{want} providerId");
            // #669: the brokered e-mail is NOT trusted any more. Keycloak then runs its own
            // VERIFY_EMAIL required action for a new social user (smtpServer + verifyEmail are
            // set below), and only after that does the id_token carry `email_verified: true`
            // for #43's/#527's gate -- so the gate keeps working, it just no longer delegates
            // the verification to whatever the upstream IdP asserted.
            assert_eq!(idp["trustEmail"], false, "{want} trustEmail must be off (#669)");
            let cid = idp["config"]["clientId"].as_str().unwrap_or("");
            let sec = idp["config"]["clientSecret"].as_str().unwrap_or("");
            assert!(cid.starts_with("${KC_") && cid.ends_with(":}"), "{want} clientId from a resolvable ${{KC_*:}} placeholder, not baked/env-prefixed: {cid}");
            assert!(sec.starts_with("${KC_") && sec.ends_with(":}"), "{want} clientSecret from a resolvable ${{KC_*:}} placeholder, not baked/env-prefixed: {sec}");
        }

        // #857: the one IdP that keeps `trustEmail: true` is the institutional, self-hosted
        // GitLab. Decision (owner, #857): we trust the verified e-mails that instance asserts
        // (its accounts are provisioned by the institution), so Keycloak must not demand a
        // second verification mail for it. JSON has no comments (a `_comment` field stops
        // Keycloak from booting, 2026-08-16), so the reason lives here and in
        // docs/deploy/keycloak-sso.md. Flipping it, or trusting any other IdP, is a decision
        // -- change this test together with the doc and scripts/apply-realm-trustemail.sh.
        let haw = idps
            .iter()
            .find(|p| p["alias"] == "haw-gitlab")
            .expect("haw-gitlab broker declared");
        assert_eq!(haw["trustEmail"], true, "haw-gitlab keeps trustEmail=true (#857)");
        let trusted: Vec<&str> = idps
            .iter()
            .filter(|p| p["trustEmail"] == true)
            .filter_map(|p| p["alias"].as_str())
            .collect();
        assert_eq!(trusted, ["haw-gitlab"], "only haw-gitlab may trust the brokered e-mail (#857)");

        let redirect = client["redirectUris"]
            .as_array()
            .and_then(|u| u.iter().find_map(|v| v.as_str().filter(|s| s.ends_with("/portal/callback"))))
            .expect("a /portal/callback redirect URI");

        // Feed the realm's own client_id + redirect + a realm-shaped issuer into
        // the portal's config derivation: it must resolve to Keycloak's real
        // authorize/token endpoints for THIS realm. This is the exact wiring KC3
        // will place in the compose env, proven consistent here.
        let client_id = client["clientId"].as_str().unwrap().to_string();
        let redirect_owned = redirect.to_string();
        let issuer = "https://kc.example/realms/ct-demo".to_string();
        let cfg = PortalOidc::from_lookup(|k| match k {
            "CT_OIDC_CLIENT_ID" => Some(client_id.clone()),
            "CT_OIDC_REDIRECT_URI" => Some(redirect_owned.clone()),
            "CT_OIDC_ISSUER" => Some(issuer.clone()),
            _ => None,
        })
        .expect("realm-derived config is fully resolvable");
        assert_eq!(cfg.client_id, "ct-portal");
        assert_eq!(
            cfg.authorize_url,
            "https://kc.example/realms/ct-demo/protocol/openid-connect/auth"
        );
        assert_eq!(
            cfg.token_url,
            "https://kc.example/realms/ct-demo/protocol/openid-connect/token"
        );
    }

    #[test]
    fn realm_ct_portal_access_token_carries_sub_claim() {
        // #92: setting the ct-portal client's `defaultClientScopes` explicitly
        // ("email"/"profile") overrides Keycloak's realm defaults and drops the
        // built-in `basic` scope that emits `sub`, so the ACCESS token loses `sub`.
        // That breaks OidcVerifier::subject() for EVERY /me/* bearer endpoint
        // (billing + the #81 channel registry). Guard that the client ships an
        // explicit protocol mapper putting `sub` into the access token, so this
        // realm-config regression is caught hermetically instead of only live.
        let raw = include_str!("../../../docker/deploy/keycloak/ct-demo-realm.json");
        let realm: serde_json::Value = serde_json::from_str(raw).expect("realm export is valid JSON");
        let client = realm["clients"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["clientId"] == "ct-portal"))
            .expect("ct-portal client present");

        let sub_mapper = client["protocolMappers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|m| m["config"]["claim.name"] == "sub")
            .expect("ct-portal must ship a `sub` protocol mapper (else the access token has no sub — #92)");

        assert_eq!(
            sub_mapper["config"]["access.token.claim"], "true",
            "the sub mapper must emit into the ACCESS token — that is the token /me/* verifies"
        );
        // Maps the user's stable id (the same value the id_token's sub carries), not
        // a recyclable username, so the bearer identity matches the browser-session one.
        assert_eq!(sub_mapper["config"]["user.attribute"], "id", "sub = the user's stable id");
    }

    #[test]
    fn sso_compose_wires_the_control_plane_to_the_demo_realm() {
        // #42 KC3: the SSO overlay must feed the control-plane exactly the
        // client_id, redirect and realm that the declarative realm + portal code
        // already agree on (grounded in demo_realm_matches_the_portal_oidc_contract).
        // Embed the compose at compile time so drift fails the build, and ensure no
        // client secret is ever committed in the compose.
        let compose = include_str!("../../../docker/deploy/compose.sso.yml");
        assert!(
            compose.contains(r#"CT_OIDC_CLIENT_ID: "ct-portal""#),
            "compose client id matches the realm's ct-portal client"
        );
        assert!(compose.contains("/portal/callback"), "redirect uri hits the /portal/callback route");
        assert!(compose.contains("/realms/ct-demo"), "issuer points at the ct-demo realm");
        // #65: the client secret is single-sourced from ONE .env var
        // (KC_PORTAL_CLIENT_SECRET) that both drives Keycloak's realm import AND the
        // control-plane's code→token exchange — so they can never drift across a
        // Keycloak reimport. Neither side may carry a baked-in literal value.
        for var in ["KC_PORTAL_CLIENT_SECRET", "CT_OIDC_CLIENT_SECRET"] {
            let line = compose
                .lines()
                .find(|l| l.trim().starts_with(&format!("{var}:")))
                .unwrap_or_else(|| panic!("{var} must be wired in the compose"));
            assert!(
                line.contains("${KC_PORTAL_CLIENT_SECRET"),
                "{var} must reference the single .env var, not a literal secret: {line}"
            );
        }

        // #42 regression (bug 2): Keycloak 25 serves /health on the management
        // interface :9000, not the main :8080 — probing 8080 404s and the
        // healthcheck never passes, so depends_on: service_healthy never resolves.
        assert!(
            compose.contains("localhost/9000"),
            "the Keycloak healthcheck must probe the :9000 management port"
        );
        assert!(
            !compose.contains("localhost/8080"),
            "the healthcheck must not probe :8080 (health 404s there on KC 25)"
        );

        // #42 regression (bug 3), updated 2026-09-08 for the 25.0.6 -> 26.7.3 upgrade:
        // the pinned image is 26+, where the admin bootstrap env is KC_BOOTSTRAP_ADMIN_*
        // (KEYCLOAK_ADMIN[_PASSWORD] is now silently ignored). The compose still sets
        // both pairs from the same .env values -- harmless on either Keycloak major
        // version, and the real admin already exists in the persisted prod DB either
        // way -- but the version-correct pair (KC_BOOTSTRAP_ADMIN_*) must be present,
        // or a genuinely fresh/empty DB would boot with no admin and no way to fetch a
        // client secret, exactly the failure mode this test originally guarded.
        assert!(
            !compose.contains(r#"image: quay.io/keycloak/keycloak:25."#),
            "this guard's admin-bootstrap-var assertions below assume a 26+ image -- update both together if repinning to 25.x"
        );
        // Check active (non-comment) lines only — a comment may still mention the
        // other name to explain the pitfall.
        let sets_bootstrap_admin = compose
            .lines()
            .any(|l| l.trim().starts_with("KC_BOOTSTRAP_ADMIN_USERNAME"))
            && compose
                .lines()
                .any(|l| l.trim().starts_with("KC_BOOTSTRAP_ADMIN_PASSWORD"));
        assert!(
            sets_bootstrap_admin,
            "KC_BOOTSTRAP_ADMIN_USERNAME/_PASSWORD must be set -- KEYCLOAK_ADMIN[_PASSWORD] alone is silently ignored on 26+, leaving no admin user at all on a fresh DB"
        );

        // #48: Keycloak is reached through the edge :443 front door (auth route),
        // NOT a published host port — so the SSO URLs are externally reachable.
        assert!(
            compose.contains("CT_EDGE_AUTH_HOST"),
            "the Auth (Keycloak) route is wired onto the edge front door"
        );
        assert!(
            !compose.contains("KEYCLOAK_PORT"),
            "Keycloak must not publish a host port — it's reached via the front door only"
        );
    }

    #[test]
    fn frontdoor_overlay_wires_the_443_front_door() {
        // #60 regression: the :443 front door (Portal landing page / SSO / browser
        // tunnels) must be REPRODUCIBLE from a checked-in compose overlay — not a
        // local uncommitted patch. compose.frontdoor.yml must enable CT_FRONT_DOOR,
        // route the Portal, mount its cert, and publish :443.
        let fd = include_str!("../../../docker/deploy/compose.frontdoor.yml");
        assert!(fd.contains("CT_FRONT_DOOR"), "front-door listener enabled");
        assert!(fd.contains("CT_EDGE_PORTAL_HOST"), "Portal host routed");
        assert!(fd.contains("CT_CP_PROXY_ADDR"), "Portal upstream (control plane) set");
        assert!(fd.contains("CT_EDGE_PORTAL_CERT"), "Portal TLS cert wired (FD4-a)");
        assert!(fd.contains("/certs/portal"), "Portal cert dir mounted");
        // #305: the container binds unprivileged 8443/8080 internally (non-root,
        // uid 65532, can't bind <1024) -- Docker's own port-publish mapping does the
        // host:443/80 -> container:8443/8080 translation, so what must hold externally
        // is that the HOST side of the mapping is still 443/80, not that the container
        // side is too.
        assert!(fd.contains(r#""443:8443""#), "the host's :443 is published (mapped to the container's unprivileged 8443)");
        // env_file on the edge, so the above are overridable from .env (the gap #60 hit).
        assert!(fd.contains("env_file"), "edge reads .env for the front-door vars");
        // #66: the :80 -> :443 redirect must also be wired (env var + published port),
        // else plain http://<zone>/ is connection-refused. Same gap class as #60.
        assert!(fd.contains("CT_EDGE_HTTP_REDIRECT"), "the :80->:443 redirect listener is enabled");
        assert!(fd.contains(r#""80:8080""#), "the host's :80 is published (mapped to the container's unprivileged 8080, #305)");
        // #68: the customer install one-liner's public base URL must be wired from
        // the front door's Portal host — else it defaults to https://localhost.
        let base_line = fd
            .lines()
            .find(|l| l.trim().starts_with("CT_PORTAL_BASE_URL:"))
            .expect("CT_PORTAL_BASE_URL wired in the overlay (#68)");
        assert!(
            base_line.contains("${PORTAL_PUBLIC_HOST"),
            "install base URL derives from PORTAL_PUBLIC_HOST, not a localhost default: {base_line}"
        );
    }

    #[test]
    fn selfhost_compose_binds_plaintext_ports_to_loopback() {
        // #85: the base self-host stack must NOT publish the control plane's plain-HTTP
        // :8090 (OIDC bearer tokens + portal session cookies in cleartext) or the
        // unauthenticated edge /metrics :9600 on a public interface — bind both host
        // publishes to loopback. Public access is the :443 front door. The mesh-plane
        // :4433 data plane stays public (opaque, authenticated).
        let sh = include_str!("../../../docker/deploy/compose.selfhost.yml");
        // Only `ports:` list items (`- "host:container"`), not env-var lines.
        let published = |container_port: &str| -> Vec<String> {
            sh.lines()
                .map(str::trim)
                .filter(|l| l.starts_with("- \"") && l.trim_end_matches('"').ends_with(container_port))
                .map(|l| l.trim_start_matches("- \"").trim_end_matches('"').to_string())
                .collect()
        };
        for line in published(":8090") {
            assert!(line.starts_with("127.0.0.1:"), "control-plane :8090 must be loopback-bound, got {line:?}");
        }
        for line in published(":9600") {
            assert!(line.starts_with("127.0.0.1:"), "edge metrics :9600 must be loopback-bound, got {line:?}");
        }
        // The mesh-plane data plane is intentionally still published to all interfaces.
        assert!(
            sh.contains(":4433/tcp") && !sh.contains("127.0.0.1:${EDGE_PORT:-4433}:4433"),
            "the :4433 tunnel data plane stays publicly reachable"
        );
    }

    /// #521: only portal-internal paths survive as post-login targets -- this
    /// value becomes a redirect Location, so everything suspicious drops to the
    /// default home instead of being "fixed".
    #[test]
    fn sanitized_next_accepts_only_portal_internal_paths() {
        assert_eq!(sanitized_next(Some("/portal/channels/ab12/claim")).as_deref(), Some("/portal/channels/ab12/claim"));
        // #514 claim-invite: the invite deep link carries a query string and must survive.
        let invite = format!("/portal/claim?invite={}", "A".repeat(43));
        assert_eq!(sanitized_next(Some(&invite)).as_deref(), Some(invite.as_str()));
        assert_eq!(sanitized_next(Some(" /portal/tunnels ")).as_deref(), Some("/portal/tunnels"));
        assert_eq!(sanitized_next(Some("https://evil.example/portal")), None, "absolute URL");
        assert_eq!(sanitized_next(Some("//evil.example/portal")), None, "protocol-relative");
        assert_eq!(sanitized_next(Some("/admin-ui")).as_deref(), Some("/admin-ui"), "admin console on the portal host");
        assert_eq!(sanitized_next(Some("/admin-ui/accounts")).as_deref(), Some("/admin-ui/accounts"));
        assert_eq!(sanitized_next(Some("/ct-wrap/live")).as_deref(), Some("/ct-wrap/live"), "ct-wrap demo invitation");
        assert_eq!(sanitized_next(Some("/ct-wrap/live/x")), None, "only that exact path");
        assert_eq!(sanitized_next(Some("/admin-uix")), None, "prefix look-alike");
        assert_eq!(sanitized_next(Some("/admin/revoke/x")), None, "outside the portal tree");
        assert_eq!(sanitized_next(Some("/portal\\evil")), None, "backslash trick");
        assert_eq!(sanitized_next(Some("/portal/\r\nSet-Cookie: x=1")), None, "control chars");
        assert_eq!(sanitized_next(Some(&format!("/portal/{}", "a".repeat(600)))), None, "oversized");
        assert_eq!(sanitized_next(None), None);
    }

    #[tokio::test]
    async fn portal_home_renders_the_sso_cta() {
        let app = portal_router(None, TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Continue with email"), "direct email/password login CTA present");
        assert!(html.contains(r#"href="/portal/login""#), "the email path links to the plain login route");
        assert!(!html.contains("http://") && !html.contains("https://cdn"), "self-contained, no external assets");
    }

    #[tokio::test]
    async fn portal_home_skips_straight_to_keycloak_when_oidc_is_configured() {
        // #337-follow: the operator looked at the deployed site and asked why the
        // pre-login card is still a separate screen before the real Keycloak login
        // form -- exactly the "two template systems for one step" PR #337 itself
        // flagged. With OIDC configured (every real deployment), /portal now
        // redirects straight into Keycloak -- same destination/CSRF-cookie
        // machinery login_redirects_to_the_authorize_endpoint already proves for
        // /portal/login, just reached without the extra hop.
        let app = portal_router(Some(cfg()), TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "no intermediate card -- straight to the redirect");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.starts_with("https://kc.example/realms/ct/protocol/openid-connect/auth?"), "goes to the real Keycloak login form: {loc}");
        assert!(loc.contains("response_type=code") && loc.contains("client_id=ct-portal"), "a genuine authorize request: {loc}");
        // The same CSRF state-cookie pairing /portal/login uses -- proven working
        // by login_binds_state_in_an_httponly_cookie_matching_the_redirect below;
        // this just confirms /portal ALSO sets one, not a redirect with no cookie.
        let set_cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains("HttpOnly"), "CSRF state cookie is HttpOnly: {set_cookie}");
    }

    #[test]
    fn portal_home_hides_social_buttons_by_default_but_shows_them_once_configured() {
        // Found live, 2026-08-02: "Continue with Google"/"Continue with GitHub" were
        // ALWAYS shown, but Keycloak's google/github identity providers in the live
        // ct-demo realm had no real clientId/clientSecret configured at all (the
        // compose-level KC_GOOGLE_CLIENT_ID/etc. env vars default to empty and were
        // never actually set) -- every visitor who clicked either button hit a raw
        // 502 ("Could not create authentication request"). Default (no
        // CT_PORTAL_SOCIAL_PROVIDERS) must show NEITHER button, only the always-
        // working email path -- and the "or" divider must not dangle with nothing
        // above it. Setting the env var re-enables exactly the named provider(s),
        // for once an operator actually configures real OAuth credentials.
        let default_html = portal_home_html(None);
        assert!(!default_html.contains("kc_idp_hint=google"), "no Google button by default");
        assert!(!default_html.contains("kc_idp_hint=github"), "no GitHub button by default");
        assert!(!default_html.contains("class=\"divider\""), "no dangling 'or' divider with nothing above it");
        assert!(default_html.contains("Continue with email"), "the always-working path still renders");

        let google_only = portal_home_html(Some("google"));
        assert!(google_only.contains(r#"href="/portal/login?kc_idp_hint=google""#), "Google shown once enabled");
        assert!(!google_only.contains("kc_idp_hint=github"), "GitHub still hidden, not enabled");
        assert!(google_only.contains("class=\"divider\""), "divider present once at least one provider shows");

        let both = portal_home_html(Some(" google , github "));
        assert!(both.contains("kc_idp_hint=google") && both.contains("kc_idp_hint=github"), "both enabled (whitespace-tolerant)");

        // An empty string is treated the same as unset (matches this project's other
        // opt-in-flag env var conventions).
        assert!(!portal_home_html(Some("")).contains("kc_idp_hint"));
        // An unrecognized token is silently ignored, not rendered as a broken button.
        assert!(!portal_home_html(Some("facebook")).contains("kc_idp_hint"));
    }

    #[tokio::test]
    async fn login_redirects_to_the_authorize_endpoint() {
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.starts_with("https://kc.example/realms/ct/protocol/openid-connect/auth?"));
        assert!(loc.contains("response_type=code"));
        assert!(loc.contains("client_id=ct-portal"));
        assert!(loc.contains("redirect_uri=https%3A%2F%2Fportal.example%2Fportal%2Fcallback"));
        assert!(loc.contains("scope=openid"));
        assert!(loc.contains("state="), "carries a CSRF state");
    }

    /// ADR-0025 Decision 5 addendum: the actual fix for "invalid or missing CSRF
    /// state" when login is reached via a non-canonical host (e.g. `admin.<zone>`
    /// fronting the same control-plane) -- `STATE_COOKIE`'s `__Host-` prefix makes
    /// widening its `Domain=` impossible (browsers silently drop such a
    /// `Set-Cookie` outright), so the fix bounces to the canonical
    /// (`redirect_uri`) host's OWN `/portal/login` BEFORE any state cookie is
    /// minted, instead of setting one that could never survive the round trip.
    /// Fail-first: before `redirect_to_canonical_login_host` existed, this request
    /// went straight to Keycloak with a state cookie scoped to `admin.example` --
    /// exactly the cookie the callback (landing on `portal.example`) could never
    /// read back.
    #[tokio::test]
    async fn login_from_a_non_canonical_host_bounces_to_the_canonical_host_first_0025() {
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login?next=/portal/topologies")
                    .header("x-forwarded-host", "admin.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "a redirect, not straight to Keycloak");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(
            loc, "https://portal.example/portal/login?next=%2Fportal%2Ftopologies",
            "bounces to the canonical host's own /portal/login, carrying next as a plain query param: {loc}"
        );
        assert!(
            resp.headers().get("set-cookie").is_none(),
            "no state/next cookie minted on the bounce -- it would be scoped to the wrong host: {:?}",
            resp.headers().get("set-cookie")
        );
    }

    /// The ACTUAL production scenario, not just the header a fronting HTTP proxy
    /// would add: `ct-edge`'s own front door is a raw byte-level pipe after TLS
    /// termination (`FrontDoorRoute::Proxy`'s `copy_bidirectional` in
    /// `crates/edge/src/serve.rs`) -- it never sets `x-forwarded-host`, only the
    /// browser's own `Host:` header survives, unmodified. Fail-first against the
    /// FIRST version of this fix (merged, deployed, and live-verified via curl --
    /// but only with `x-forwarded-host` set, which nothing in production ever
    /// sets): this test uses ONLY `Host`, no `x-forwarded-host` at all, and would
    /// have failed against that version (the bounce never fires, straight to
    /// Keycloak with a doomed state cookie -- the exact "invalid or missing CSRF
    /// state" reported live against the real deployment after that first fix).
    #[tokio::test]
    async fn login_bounces_using_the_plain_host_header_when_no_forwarding_proxy_sets_x_forwarded_host_0025() {
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login")
                    .header(axum::http::header::HOST, "admin.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "a redirect, not straight to Keycloak");
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert_eq!(loc, "https://portal.example/portal/login", "bounces via the plain Host header alone");
        assert!(resp.headers().get("set-cookie").is_none(), "no cookie minted on the bounce");
    }

    /// The bounce must not fire when already on the canonical host -- otherwise
    /// every real login would loop or add a pointless extra hop.
    #[tokio::test]
    async fn login_on_the_canonical_host_proceeds_straight_to_keycloak_0025() {
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login")
                    .header("x-forwarded-host", "portal.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.starts_with("https://kc.example/"), "already canonical -- straight to Keycloak, no bounce: {loc}");
        assert!(resp.headers().get("set-cookie").is_some(), "state cookie IS minted on the canonical host");
    }

    #[tokio::test]
    async fn login_passes_a_known_idp_hint_but_drops_an_unknown_one() {
        // The portal shell's "Continue with Google/GitHub" buttons send
        // ?kc_idp_hint=<provider> so Keycloak skips straight to that broker
        // instead of showing its own chooser. Only providers actually declared
        // in the ct-demo realm are allowlisted -- anything else is dropped
        // rather than reflected verbatim into the redirect URL.
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg.clone()), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login?kc_idp_hint=google")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("kc_idp_hint=google"), "known hint is passed through, got {loc}");

        let app2 = portal_router(Some(cfg), TEST_KEY);
        let resp2 = app2
            .oneshot(
                Request::get("/portal/login?kc_idp_hint=evil.com%2Fx")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::SEE_OTHER);
        let loc2 = resp2.headers().get("location").unwrap().to_str().unwrap();
        assert!(!loc2.contains("kc_idp_hint"), "an unrecognized hint is dropped, not reflected, got {loc2}");
    }

    #[tokio::test]
    async fn login_passes_the_haw_gitlab_idp_hint_through() {
        // 2026-09-08: `haw-gitlab` (git.haw-hamburg.de, the fourth realm IdP) was
        // missing from `known_idp_hint`'s allowlist -- a caller-supplied
        // `?kc_idp_hint=haw-gitlab` was silently dropped, same as any unknown
        // provider. That forced a landing page to bypass `/portal/login` entirely
        // and hit Keycloak's authorize endpoint directly, which skipped this
        // route's CSRF `state` cookie and surfaced as "missing code or state" at
        // `/portal/callback`. Fixed by adding the alias here -- this pins it.
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login?kc_idp_hint=haw-gitlab")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("kc_idp_hint=haw-gitlab"), "haw-gitlab hint is passed through, got {loc}");
        assert!(resp.headers().get("set-cookie").is_some(), "state cookie IS minted, same as every other hint");
    }

    #[tokio::test]
    async fn login_passes_the_landing_pages_email_through_as_a_login_hint() {
        // The landing page's email-first entry point submits straight to
        // /portal/login?login_hint=<email> -- Keycloak pre-fills its own
        // login+register form with it. No allowlist needed (unlike kc_idp_hint):
        // this only pre-fills a form field client-side, it authenticates nothing.
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login?login_hint=me%40example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(loc.contains("login_hint=me%40example.com"), "email is passed through, got {loc}");
    }

    #[tokio::test]
    async fn login_with_register_lands_on_keycloaks_registration_form_not_login() {
        // The landing page's email-first CTA is a new-visitor path -- a first-time
        // visitor typing their email and hitting "Continue" should land on
        // Keycloak's own account-creation form, not its login form with the
        // register link buried in it. /portal/login?register (any value, or bare)
        // swaps the target from .../auth to .../registrations, Keycloak's own
        // documented deep link for this, keeping every other param identical.
        let cfg = PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        };
        let app = portal_router(Some(cfg.clone()), TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/login?register=1&login_hint=me%40example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            loc.starts_with("https://kc.example/realms/ct/protocol/openid-connect/registrations?"),
            "routes to the registrations form, got {loc}"
        );
        assert!(loc.contains("login_hint=me%40example.com"), "still carries the email, got {loc}");
        assert!(loc.contains("client_id=ct-portal") && loc.contains("state="), "other params unaffected, got {loc}");

        // Without ?register, the ordinary /portal "Sign in" links still land on login.
        let app2 = portal_router(Some(cfg), TEST_KEY);
        let resp2 = app2.oneshot(Request::get("/portal/login").body(Body::empty()).unwrap()).await.unwrap();
        let loc2 = resp2.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            loc2.starts_with("https://kc.example/realms/ct/protocol/openid-connect/auth?"),
            "plain /portal/login still goes to the login form, got {loc2}"
        );
    }

    fn cfg() -> PortalOidc {
        PortalOidc {
            authorize_url: "https://kc.example/realms/ct/protocol/openid-connect/auth".into(),
            token_url: "https://kc.example/realms/ct/protocol/openid-connect/token".into(),
            client_id: "ct-portal".into(),
            redirect_uri: "https://portal.example/portal/callback".into(),
        }
    }

    #[tokio::test]
    async fn login_binds_state_in_an_httponly_cookie_matching_the_redirect() {
        // #25 PP2: the CSRF state travels both in the redirect and a single-use cookie.
        let app = portal_router(Some(cfg()), TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap().to_string();
        let cookie = resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("__Host-ct_portal_state="), "sets the state cookie");
        assert!(cookie.contains("HttpOnly"), "not readable by JS");
        assert!(cookie.contains("Secure"), "HTTPS only");
        assert!(cookie.contains("SameSite=Lax"), "sent on the IdP top-level redirect back");
        // #429: the three attributes browsers actually enforce the `__Host-`
        // prefix's guarantees against -- Secure is asserted above; `Domain=`
        // must be absent (host-only, so no other subdomain of the shared zone
        // can set/overwrite this cookie for THIS host) and `Path=/` must be
        // exact (the prefix's own requirement). Missing any one of these and
        // a real browser would silently refuse to set a `__Host-`-prefixed
        // cookie at all -- so this is a real correctness check, not
        // decoration.
        assert!(!cookie.contains("Domain="), "__Host- cookies must be host-only, no Domain=: {cookie}");
        assert!(cookie.contains("Path=/;") || cookie.ends_with("Path=/"), "__Host- requires exact Path=/: {cookie}");
        // The cookie's state must equal the redirect's state.
        let from_cookie = cookie
            .split(';')
            .next()
            .unwrap()
            .trim_start_matches("__Host-ct_portal_state=")
            .to_string();
        assert!(
            loc.contains(&format!("state={from_cookie}")),
            "redirect state matches the cookie"
        );
    }

    #[tokio::test]
    async fn callback_rejects_missing_params_and_mismatched_state() {
        let app = portal_router(Some(cfg()), TEST_KEY);

        // Missing code/state -> 400.
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/callback?code=abc").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Sign-in could not be completed") && html.contains(r#"href="/portal/login">Sign in again"#), "{html}");

        // An IdP error (no code), with values that must never be reflected.
        let resp = app
            .clone()
            .oneshot(
                Request::get("/portal/callback?error=access_denied&error_description=%3Cscript%3Ealert(1)%3C/script%3E&state=s9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let html = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("Sign in again") && !html.contains("script") && !html.contains("access_denied") && !html.contains("s9"));
        // The page itself makes no automatic move (no redirect, no meta refresh, no script).
        assert!(!html.contains("http-equiv") && !html.contains("<script"));

        // State present but no cookie -> 403 (CSRF).
        let resp = app
            .clone()
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // State present but cookie differs -> 403 (CSRF).
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=OTHER")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn callback_exchanges_the_code_and_mints_a_session() {
        // #25 PP4: valid state -> exchange -> session cookie -> redirect to home.
        let app = portal_router_with(Some(cfg()), TEST_KEY, stub_exchanger("kc-user-9"), None, false);
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/portal/home");

        // Two Set-Cookie headers: a valid session, and the state cookie cleared.
        let cookies: Vec<String> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        let session = cookies
            .iter()
            .find(|c| c.starts_with("ct_portal_session="))
            .expect("session cookie set");
        assert!(session.contains("HttpOnly") && session.contains("Secure"));
        assert!(
            cookies.iter().any(|c| c.starts_with("__Host-ct_portal_state=;")),
            "state cookie cleared"
        );
        // The minted session verifies to the exchanged subject.
        let token = session
            .strip_prefix("ct_portal_session=")
            .and_then(|s| s.split(';').next())
            .unwrap();
        assert_eq!(
            verify_session(TEST_KEY, token, 0).as_deref(),
            Some("kc-user-9")
        );
    }

    #[tokio::test]
    async fn callback_reports_bad_gateway_when_exchange_fails() {
        let app = portal_router_with(Some(cfg()), TEST_KEY, failing_exchanger(), None, false);
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        // No session is minted on a failed exchange; the state cookie is retired.
        let cookies: Vec<String> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(cookies.iter().all(|c| !c.starts_with("ct_portal_session=")), "no session");
        assert!(cookies.iter().any(|c| c.starts_with("__Host-ct_portal_state=;")), "state cleared");
    }

    /// Sign an id_token with a throwaway RSA key (RS256, kid `k1`) and return it
    /// with the matching JWKS — the realm-signing-key model, hermetic (#82).
    fn signed_id_token_and_jwks(claims: serde_json::Value) -> (String, serde_json::Value) {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa::traits::PublicKeyParts;
        use rsa::{RsaPrivateKey, RsaPublicKey};
        let mut rng = rand::rngs::OsRng;
        let private = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
        let public = RsaPublicKey::from(&private);
        let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
        let pem = private.to_pkcs8_pem(LineEnding::LF).expect("pem");
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("k1".to_string());
        let jwt = encode(&h, &claims, &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap();
        let jwks = serde_json::json!({"keys": [
            {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": n, "e": e}
        ]});
        (jwt, jwks)
    }

    #[test]
    fn id_token_signature_issuer_and_audience_are_verified() {
        let iss = "https://kc.example/realms/ct-demo";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // A validly-signed id_token yields sub + email.
        let (jwt, jwks) = signed_id_token_and_jwks(
            serde_json::json!({"sub":"kc-user-42","email":"a@becke.biz","iss":iss,"aud":"ct-portal","exp":now+3600}),
        );
        let id = identity_from_verified_id_token(&jwt, &jwks, iss, "ct-portal").unwrap();
        assert_eq!(id.subject, "kc-user-42");
        assert_eq!(id.email.as_deref(), Some("a@becke.biz"));

        // #82 core: a token NOT signed by the realm key (attacker-forged, same kid)
        // is rejected — the JWKS-published key doesn't match the signature.
        let (forged, _) = signed_id_token_and_jwks(
            serde_json::json!({"sub":"attacker","iss":iss,"aud":"ct-portal","exp":now+3600}),
        );
        assert!(
            identity_from_verified_id_token(&forged, &jwks, iss, "ct-portal").is_err(),
            "a token not signed by the realm key must be rejected"
        );

        // Wrong issuer and wrong audience are rejected.
        let (bad_iss, j2) = signed_id_token_and_jwks(
            serde_json::json!({"sub":"x","iss":"https://evil/realms/x","aud":"ct-portal","exp":now+3600}),
        );
        assert!(identity_from_verified_id_token(&bad_iss, &j2, iss, "ct-portal").is_err(), "wrong issuer rejected");
        let (bad_aud, j3) = signed_id_token_and_jwks(
            serde_json::json!({"sub":"x","iss":iss,"aud":"other-client","exp":now+3600}),
        );
        assert!(identity_from_verified_id_token(&bad_aud, &j3, iss, "ct-portal").is_err(), "wrong audience rejected");

        // #43: sub required, email optional; garbage rejected.
        let (no_email, j4) = signed_id_token_and_jwks(
            serde_json::json!({"sub":"kc-user-7","iss":iss,"aud":"ct-portal","exp":now+3600}),
        );
        assert_eq!(identity_from_verified_id_token(&no_email, &j4, iss, "ct-portal").unwrap().email, None);
        assert!(identity_from_verified_id_token("garbage", &jwks, iss, "ct-portal").is_err());
    }

    #[test]
    fn allowed_domains_parses_and_matches_case_insensitively() {
        // #43: unset/empty -> gate OFF (None). A leading '@' and whitespace are
        // tolerated; matching is on the case-folded domain after the last '@'.
        assert!(parse_allowed_domains(None).is_none(), "unset -> gate off");
        assert!(parse_allowed_domains(Some("  , ".into())).is_none(), "empty entries -> off");

        let allow = parse_allowed_domains(Some(" becke.biz , @Example.org ".into())).unwrap();
        assert_eq!(&*allow, &["becke.biz".to_string(), "example.org".to_string()]);

        assert!(email_domain_allowed(Some("Alice@Becke.BIZ"), &allow), "case-insensitive host");
        assert!(email_domain_allowed(Some("x@example.org"), &allow));
        assert!(!email_domain_allowed(Some("mallory@evil.test"), &allow), "other domain rejected");
        assert!(!email_domain_allowed(None, &allow), "no email -> rejected when gate on");
        assert!(!email_domain_allowed(Some("no-at-sign"), &allow), "malformed -> rejected");
    }

    #[tokio::test]
    async fn callback_gate_admits_allowed_domain_and_mints_a_session() {
        // #43: an allowed-domain subject reaches /portal/home WITH a session cookie.
        let allow = parse_allowed_domains(Some("becke.biz".into()));
        let app = portal_router_with(
            Some(cfg()),
            TEST_KEY,
            stub_exchanger_email("kc-user-9", "dev@becke.biz"),
            allow,
            false,
        );
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/portal/home");
        assert!(
            resp.headers()
                .get_all("set-cookie")
                .iter()
                .any(|c| c.to_str().unwrap().starts_with("ct_portal_session=")
                    && !c.to_str().unwrap().contains("ct_portal_session=;")),
            "an allowed subject gets a real session cookie"
        );
    }

    #[tokio::test]
    async fn callback_carries_the_verified_email_into_the_session_248() {
        // #248-follow: `stub_exchanger_email` returns `email_verified: true`, so the
        // minted session's claims carry the email too, not just the subject — the
        // allow-list claim route reads exactly this.
        let app = portal_router_with(Some(cfg()), TEST_KEY, stub_exchanger_email("kc-user-9", "dev@becke.biz"), None, false);
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let session = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .find(|c| c.starts_with("ct_portal_session=") && !c.contains("ct_portal_session=;"))
            .expect("session cookie set");
        let token = session.strip_prefix("ct_portal_session=").and_then(|s| s.split(';').next()).unwrap();
        let claims = session_claims_for(TEST_KEY, &HeaderMap::from_iter([(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}")).unwrap(),
        )]))
        .expect("valid session");
        assert_eq!(claims.subject, "kc-user-9");
        assert_eq!(claims.email.as_deref(), Some("dev@becke.biz"));
    }

    /// The switch this fix adds: with no real email-confirmation mechanism wired
    /// up, `email_verified` is never true for a self-registered user, so requiring
    /// it (the pre-fix behavior) permanently locked everyone out of the
    /// self-service channel-allowlist claim flow. Default (`require_verified_email:
    /// false`) must still carry the email into the session despite
    /// `email_verified: false`.
    #[tokio::test]
    async fn unverified_email_still_rides_along_when_the_verified_requirement_is_off() {
        let app = portal_router_with(
            Some(cfg()),
            TEST_KEY,
            stub_exchanger_unverified_email("kc-user-9", "dev@becke.biz"),
            None,
            false, // require_verified_email: off (the new default)
        );
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let session = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .find(|c| c.starts_with("ct_portal_session=") && !c.contains("ct_portal_session=;"))
            .expect("session cookie set");
        let token = session.strip_prefix("ct_portal_session=").and_then(|s| s.split(';').next()).unwrap();
        let claims = session_claims_for(TEST_KEY, &HeaderMap::from_iter([(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}")).unwrap(),
        )]))
        .expect("valid session");
        assert_eq!(
            claims.email.as_deref(),
            Some("dev@becke.biz"),
            "an unverified email still rides along when the strict requirement is off"
        );
    }

    /// The flip side: once an operator turns `CT_PORTAL_REQUIRE_VERIFIED_EMAIL`
    /// on (a real confirmation flow exists), the original strict behavior must
    /// still hold -- an unverified email must NOT ride along.
    #[tokio::test]
    async fn unverified_email_is_dropped_when_the_verified_requirement_is_on() {
        let app = portal_router_with(
            Some(cfg()),
            TEST_KEY,
            stub_exchanger_unverified_email("kc-user-9", "dev@becke.biz"),
            None,
            true, // require_verified_email: on
        );
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let session = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .find(|c| c.starts_with("ct_portal_session=") && !c.contains("ct_portal_session=;"))
            .expect("session cookie set");
        let token = session.strip_prefix("ct_portal_session=").and_then(|s| s.split(';').next()).unwrap();
        let claims = session_claims_for(TEST_KEY, &HeaderMap::from_iter([(
            COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}")).unwrap(),
        )]))
        .expect("valid session");
        assert_eq!(
            claims.email, None,
            "an unverified email must NOT ride along once the strict requirement is on"
        );
    }

    #[tokio::test]
    async fn callback_gate_rejects_disallowed_domain_without_a_session() {
        // #43: a non-allowed-domain subject is 403'd with the access-list page and
        // NO session cookie — an obvious acceptance-policy rejection.
        let allow = parse_allowed_domains(Some("becke.biz".into()));
        let app = portal_router_with(
            Some(cfg()),
            TEST_KEY,
            stub_exchanger_email("kc-user-x", "mallory@evil.test"),
            allow,
            false,
        );
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let sets: Vec<String> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert!(
            !sets.iter().any(|c| c.starts_with("ct_portal_session=")
                && !c.contains("ct_portal_session=;")),
            "no session cookie is minted for a rejected subject"
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("not on the access list"),
            "a clear access-policy message, not a generic error"
        );
    }

    #[tokio::test]
    async fn callback_gate_off_admits_any_domain() {
        // #43: with the gate OFF (None), any authenticated subject is admitted —
        // zero-config self-host is unchanged even with an email present.
        let app = portal_router_with(
            Some(cfg()),
            TEST_KEY,
            stub_exchanger_email("kc-user-z", "anyone@wherever.test"),
            None,
            false,
        );
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .header("cookie", "__Host-ct_portal_state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "gate off -> admitted");
    }

    #[tokio::test]
    async fn callback_reports_unconfigured_without_oidc() {
        let app = portal_router(None, TEST_KEY);
        let resp = app
            .oneshot(
                Request::get("/portal/callback?code=abc&state=s1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn login_without_config_reports_unconfigured() {
        let app = portal_router(None, TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn session_sign_verify_roundtrips_and_rejects_tampering() {
        // #25 PP3: a signed session yields its subject; any tampering fails.
        let now = 1_000_000u64;
        let tok = sign_session(TEST_KEY, "kc-user-7", now + SESSION_TTL_SECS);
        assert_eq!(verify_session(TEST_KEY, &tok, now).as_deref(), Some("kc-user-7"));

        // Wrong key -> rejected.
        assert!(verify_session(b"other-key", &tok, now).is_none());
        // Expired -> rejected.
        assert!(verify_session(TEST_KEY, &tok, now + SESSION_TTL_SECS + 1).is_none());
        // Flipped MAC byte -> rejected.
        let mut bad = tok.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'a' { 'b' } else { 'a' });
        assert!(verify_session(TEST_KEY, &bad, now).is_none());
        // Garbage -> rejected, no panic.
        assert!(verify_session(TEST_KEY, "not-a-token", now).is_none());
    }

    #[test]
    fn session_with_email_roundtrips_and_email_less_session_has_no_email_248() {
        let now = 1_000_000u64;
        // A session minted with a verified email carries it through `verify_session_full`.
        let tok = sign_session_with_email(TEST_KEY, "kc-user-9", Some("nat@example.com"), now + SESSION_TTL_SECS);
        let claims = verify_session_full(TEST_KEY, &tok, now).expect("valid session");
        assert_eq!(claims.subject, "kc-user-9");
        assert_eq!(claims.email.as_deref(), Some("nat@example.com"));
        // `verify_session` (subject-only callers) still works unchanged.
        assert_eq!(verify_session(TEST_KEY, &tok, now).as_deref(), Some("kc-user-9"));

        // A plain `sign_session` (no email) carries `None` — never a stray empty string.
        let tok_no_email = sign_session(TEST_KEY, "kc-user-9", now + SESSION_TTL_SECS);
        let claims = verify_session_full(TEST_KEY, &tok_no_email, now).expect("valid session");
        assert_eq!(claims.email, None);

        // Tampering with an email-carrying session is still rejected the same way.
        let mut bad = tok.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == 'a' { 'b' } else { 'a' });
        assert!(verify_session_full(TEST_KEY, &bad, now).is_none());
    }

    #[tokio::test]
    async fn home_requires_a_valid_session_else_redirects() {
        let app = portal_router(Some(cfg()), TEST_KEY);

        // No session cookie -> bounce to the shell.
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/home").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");

        // A valid session cookie -> the logged-in home showing the subject.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tok = sign_session(TEST_KEY, "kc-user-7", now + SESSION_TTL_SECS);
        let resp = app
            .oneshot(
                Request::get("/portal/home")
                    .header("cookie", format!("{SESSION_COOKIE}={tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("kc-user-7"), "shows the signed-in subject");
        assert!(html.contains("/portal/logout"), "offers sign-out");
        // #67: home must offer a discoverable path into tunnel management — else a
        // signed-in customer can't reach the product without knowing the URL.
        assert!(
            html.contains(r#"href="/portal/tunnels""#),
            "links to tunnel management (#67)"
        );
    }

    #[tokio::test]
    async fn logout_clears_the_session_cookie_and_ends_the_idp_session() {
        // Clearing only our own cookie leaves Keycloak's SSO session alive, so the
        // next sign-in silently re-authenticates -- logout must also redirect
        // through the IdP's RP-Initiated Logout endpoint (#logout-fix).
        let app = portal_router(Some(cfg()), TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal/logout").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            location.starts_with("https://kc.example/realms/ct/protocol/openid-connect/logout?"),
            "redirects through the IdP's end_session_endpoint, got {location}"
        );
        assert!(location.contains("client_id=ct-portal"));
        assert!(
            location.contains("post_logout_redirect_uri=https%3A%2F%2Fportal.example%2Fportal"),
            "post_logout_redirect_uri is the portal root (allow-listed in the realm's \
             post.logout.redirect.uris), got {location}"
        );
        let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(cookie.starts_with("ct_portal_session=;"), "session cookie cleared");
        assert!(cookie.contains("Max-Age=0"));
    }

    #[test]
    fn portal_logout_also_ends_the_gate_session_of_the_zone() {
        let clears = portal_logout_cookies(Some(".example.test"));
        assert!(clears.iter().any(|c| c.starts_with("ct_portal_session=;")), "{clears:?}");
        let gate = clears.iter().find(|c| c.starts_with("ct_gate_session=;")).expect("gate session cleared");
        assert!(gate.contains("Domain=.example.test;") && gate.contains("Max-Age=0"), "{gate}");
        assert!(portal_logout_cookies(None).iter().all(|c| c.starts_with("ct_portal_session=;")), "no zone, no gate");
    }

    #[tokio::test]
    async fn logout_falls_back_to_a_local_redirect_without_oidc() {
        let app = portal_router(None, TEST_KEY);
        let resp = app
            .oneshot(Request::get("/portal/logout").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");
        let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(cookie.starts_with("ct_portal_session=;"), "session cookie still cleared");
    }

    #[test]
    fn session_cookie_carries_the_hardening_flags() {
        let c = session_cookie("tok123");
        assert!(c.starts_with("ct_portal_session=tok123;"));
        for flag in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"] {
            assert!(c.contains(flag), "cookie sets {flag}");
        }
        // #237-follow: Path=/ specifically (not just any Path=... substring match), so the
        // browser actually attaches this cookie to /me/topologies* requests too.
        assert!(c.contains("Path=/;"), "scoped to the whole site, not just /portal");
        assert!(!c.contains("Domain="), "no Domain= when unconfigured -- stays host-only");
    }

    #[test]
    fn session_cookie_is_host_only_so_tunnel_origins_never_receive_it() {
        std::env::set_var("CT_GATE_COOKIE_DOMAIN", ".bunsenbrenner.org");
        let c = session_cookie("tok123");
        std::env::remove_var("CT_GATE_COOKIE_DOMAIN");
        assert!(!c.contains("Domain="), "never widened to the zone, whatever is configured: {c}");
    }

    /// Logout must also clear the zone-wide cookie earlier releases minted, or that
    /// still-valid session keeps reaching every tunnel origin until it expires.
    #[test]
    fn logout_clears_both_the_host_only_and_the_legacy_zone_cookie() {
        let clears = cleared_session_cookies(Some(".bunsenbrenner.org"));
        assert_eq!(clears.len(), 2);
        assert!(clears.iter().all(|c| c.contains("Max-Age=0")));
        assert!(clears.iter().any(|c| !c.contains("Domain=")), "host-only clear");
        assert!(clears.iter().any(|c| c.contains("Domain=.bunsenbrenner.org;")), "legacy zone clear");
        assert_eq!(cleared_session_cookies(None).len(), 1, "nothing zone-wide to clear when unconfigured");
    }

    #[test]
    fn configured_cookie_domain_trims_and_treats_empty_as_unset() {
        std::env::set_var("CT_GATE_COOKIE_DOMAIN", " .bunsenbrenner.org ");
        assert_eq!(configured_cookie_domain().as_deref(), Some(".bunsenbrenner.org"));
        std::env::set_var("CT_GATE_COOKIE_DOMAIN", "");
        assert_eq!(configured_cookie_domain(), None, "empty is not a valid domain");
        std::env::remove_var("CT_GATE_COOKIE_DOMAIN");
        assert_eq!(configured_cookie_domain(), None, "unset stays unset");
    }
}
