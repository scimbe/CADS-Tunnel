//! Rot/Gelb/Grün certificate-tier admission broker (#233): the control-plane
//! half of moving thousands of new customers/day past Let's Encrypt's
//! 50-certificates-per-registered-domain-per-7-days ceiling without ever
//! sharing an agent's TLS private key.
//!
//! `ct-agent` cannot become a thin ACME client driven by this crate — Cargo
//! forbids the cycle (`ct-agent` already depends on `ct-control-plane`). So
//! this module is deliberately **not** an ACME client: it is an admission
//! gate, a CA-assignment ledger, and a self-throttled rate-limit budget
//! tracker. `ct-agent`'s own `acme_client`/`acme_orchestrate` keep driving
//! the real ACME wire protocol exactly as before; they just poll
//! [`admission`] first and report back via [`issuance_complete`].
//!
//! Every hostname starts **Rot** (created, not yet reachable), is promoted to
//! **Gelb** once it is live via the shared edge wildcard certificate (see the
//! `ct-edge` Gelb-termination path), and finally reaches **Grün** once its own
//! individually-issued, agent-held-key certificate exists. A Gelb hostname
//! sits in a FIFO queue; [`run_admission_loop`] periodically offers the
//! front-of-queue hostnames a 48h claim window against whichever CA in
//! [`ct_common::acme_ca::active_rotation`] currently has the most headroom —
//! a CA assignment, once offered, is **permanent** ([`SqliteTunnelStore::offer_claim`]/
//! [`SqliteTunnelStore::record_issuance_complete`] both refuse to rewrite an
//! already-set `assigned_ca`): every renewal reuses the same CA forever.
//!
//! Ownership is gated exactly like [`crate::dns01_challenge`]: an agent
//! proves it owns a hostname via the same routing token
//! [`crate::edge_mesh::SqliteEdgeMesh::token_owns_hostname`] already checks.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::edge_mesh::SqliteEdgeMesh;
use crate::storage::SqliteTunnelStore;

/// CADS-Tunnel#797: rows requeued this run by the legacy-lapsed sweep (step 3b of
/// `sweep_once`). Should stay `0` forever once every pre-#758 lapsed row has been
/// swept exactly once; a nonzero total is only expected right after this fix first
/// ships, or if `lapse_expired_claims`'s auto-requeue itself regresses. Logged on
/// every nonzero tick (see step 3b) -- not currently surfaced on `/status`, since
/// nothing else in this module is either; wire it in there too if it needs to be
/// alertable beyond the log line.
static LEGACY_LAPSED_REQUEUED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How long a front-of-queue claim offer stays open before lapsing.
const CLAIM_WINDOW_SECS: i64 = 48 * 3600;
/// #467: the Gelb re-affirm sweep (step 2 of `sweep_once`) used to push every
/// currently-Gelb hostname sequentially, one SQLite lookup plus one HTTP round
/// trip (5s timeout) each, with no limit -- at a few thousand Gelb hostnames one
/// tick becomes tens of seconds to minutes of pure I/O, stalling the admission
/// steps that run after it in the same tick. Bounded, concurrent batches instead:
/// each batch runs its pushes concurrently (`join_all`), and batches themselves
/// run sequentially so total in-flight HTTP connections to the edge stay capped.
const GELB_REAFFIRM_BATCH_SIZE: usize = 50;
/// The rate-limit ledger's rolling window — matches Let's Encrypt's own
/// "per 7 days" framing; every CA in the rotation is budgeted against the
/// same window for simplicity, even where a CA's real limit isn't weekly.
pub(crate) const BUDGET_WINDOW_SECS: i64 = 7 * 24 * 3600;

#[derive(Clone)]
struct AcmeBrokerState {
    edge_mesh: Arc<SqliteEdgeMesh>,
    tunnels: Arc<SqliteTunnelStore>,
    /// The edge admin API's (url, token) — same pair
    /// [`crate::portal_api`]'s `authorize_hostname` already uses — needed
    /// here so [`issuance_complete`] can revert a hostname's channel tier back
    /// to ordinary passthrough (`?channel_tier` absent) the moment it reaches
    /// Grün. `None` when unconfigured: the channel-tier push is then simply
    /// skipped (logged), matching this crate's "absent unless configured" style.
    edge_admin: Option<(String, String)>,
}

/// Build the admission-broker router. Always mounted (unlike
/// [`crate::dns01_challenge`], this needs no DNS backend) — the background
/// [`run_admission_loop`] is what's opt-in, via `CT_CP_ACME_BROKER_ENABLED`,
/// so a deployment that hasn't turned the feature on simply never promotes
/// anything past Rot and these endpoints stay quiet.
pub fn acme_broker_router(
    edge_mesh: Arc<SqliteEdgeMesh>,
    tunnels: Arc<SqliteTunnelStore>,
    edge_admin: Option<(String, String)>,
) -> Router {
    Router::new()
        // #666/#671: the routing token is a bearer credential -- carrying it in the URL
        // path means it lands in every proxy/LB/access log between here and the agent.
        // The `:hostname`-only routes below (token via the `x-ct-agent-token` header
        // instead) are the fix; the original `:token/:hostname` routes stay mounted,
        // unchanged, for back-compat during a mixed-version rollout (an older `ct-agent`
        // still calling the path form must keep working). Both forward to the same
        // inner logic -- only how the token is extracted differs.
        .route("/agent/acme-admission/:token/:hostname", get(admission))
        .route("/agent/acme-admission/:hostname", get(admission_via_header))
        .route("/agent/acme-issuance-complete/:token/:hostname", post(issuance_complete))
        .route("/agent/acme-issuance-complete/:hostname", post(issuance_complete_via_header))
        .with_state(AcmeBrokerState { edge_mesh, tunnels, edge_admin })
}

/// #666/#671: header carrying the routing token for the `:hostname`-only route forms,
/// so it never appears in a URL path/log. Distinct from `x-ct-admin-token` (a different
/// credential, the shared edge-admin secret) and from `authorization: Bearer` (reserved
/// in case this endpoint ever sits behind infrastructure that inspects that header).
const AGENT_TOKEN_HEADER: &str = "x-ct-agent-token";

fn token_from_header(headers: &axum::http::HeaderMap) -> Result<String, (StatusCode, String)> {
    headers
        .get(AGENT_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .ok_or((StatusCode::UNAUTHORIZED, format!("missing or empty {AGENT_TOKEN_HEADER} header")))
}

/// Push this hostname's current **channel** tier to the edge (#233) — which
/// TLS termination channel serves it (shared wildcard cert vs. its own).
/// Named `channel_tier`/`push_channel_tier` specifically to stay distinct
/// from the unrelated user-facing *feature* tier (Standard/paid, see
/// `portal_api.rs`). The SAME `POST
/// /admin/authorize-host/:token/:host[?channel_tier=gelb]` call
/// `portal_api::authorize_hostname` already makes, just re-issued whenever
/// the channel tier itself changes rather than only at tunnel creation.
/// `gelb=true` on the Rot->Gelb transition (so the edge starts terminating
/// with the shared wildcard cert); `gelb=false` once a hostname reaches Grün
/// (so the edge reverts to ordinary passthrough and the browser sees the
/// origin's own, now-issued certificate). Best-effort and logged, never fails
/// the caller — exactly [`crate::portal_api::authorize_hostname`]'s own
/// posture, since the hostname's DB state is already correct either way.
/// Returns whether the push actually reached the edge and succeeded (#264) -- the
/// caller uses this to decide whether a Gruen revert is confirmed or needs a retry
/// (see [`SqliteTunnelStore::pending_revert_hostnames`]); a Gelb-tier push has no
/// such follow-up today (the sweep already unconditionally re-affirms every row in
/// [`SqliteTunnelStore::gelb_hostnames`] every tick regardless of this return value).
async fn push_channel_tier(
    edge_admin: &Option<(String, String)>,
    tunnels: &SqliteTunnelStore,
    hostname: &str,
    gelb: bool,
) -> bool {
    // ADR-0030: the key origin of a web application host is served under the same tunnel and
    // follows its tier (the wildcard certificate of Gelb covers both names; in Gruen the agent
    // holds a certificate for both), so one push is two. Both are always attempted; the answer
    // is whether both landed, which is what a Gruen revert needs to confirm.
    let key_host = match tunnels.key_host_for_hostname(hostname) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("ct-cp: acme_broker: key-host lookup for {hostname} failed: {e}");
            None
        }
    };
    let app = push_channel_tier_one(edge_admin, tunnels, hostname, gelb).await;
    match key_host {
        Some(k) => push_channel_tier_one(edge_admin, tunnels, &k, gelb).await && app,
        None => app,
    }
}

async fn push_channel_tier_one(
    edge_admin: &Option<(String, String)>,
    tunnels: &SqliteTunnelStore,
    hostname: &str,
    gelb: bool,
) -> bool {
    let Some((url, token)) = edge_admin else {
        eprintln!(
            "ct-cp: acme_broker: channel-tier push SKIPPED for {hostname} (gelb={gelb}) — edge admin API not \
             configured (set CT_CP_EDGE_ADMIN_URL + CT_CP_EDGE_ADMIN_TOKEN)"
        );
        return false;
    };
    let routing_token = match tunnels.routing_token_for_name(hostname) {
        Ok(Some(t)) => t,
        Ok(None) => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} skipped — no routing token on record");
            return false;
        }
        Err(e) => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} failed to look up routing token: {e}");
            return false;
        }
    };
    // #666: routing token via the `x-ct-routing-token` header, not the URL path --
    // mirrors this same module's own `x-ct-agent-token` fix for the agent-facing
    // routes, applied here to the CP->edge admin hop (edge/src/admin.rs's
    // `:host`-only route). The hostname is appended as an encoded path segment
    // (not interpolated into a format string) so a request carrying the admin
    // token cannot be steered to another admin path or gain extra query
    // parameters from an unexpected character in a stored hostname.
    let mut endpoint = match reqwest::Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} failed: bad edge admin URL: {e}");
            return false;
        }
    };
    if let Ok(mut segments) = endpoint.path_segments_mut() {
        segments.pop_if_empty().extend(["admin", "authorize-host", hostname]);
    } else {
        eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} failed: edge admin URL cannot take path segments");
        return false;
    }
    if gelb {
        endpoint.query_pairs_mut().append_pair("channel_tier", "gelb");
    }
    match crate::portal_api::edge_admin_http_client()
        .post(endpoint.as_str())
        .header("x-ct-admin-token", token.as_str())
        .header("x-ct-routing-token", routing_token.as_str())
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} (gelb={gelb}) succeeded");
            true
        }
        Ok(r) => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} returned {}", r.status());
            false
        }
        Err(e) => {
            eprintln!("ct-cp: acme_broker: channel-tier push for {hostname} failed: {e}");
            false
        }
    }
}

async fn authorize(state: &AcmeBrokerState, token: &str, hostname: &str) -> Result<(), (StatusCode, String)> {
    // ADR-0030: the key origin of a web application host is served by the same tunnel and token.
    let hostname = &state
        .tunnels
        .tunnel_host_of_name(hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // #286: `mesh_ownership` is best-effort bookkeeping (`EdgeMeshHandle::forget`
    // swallows a DELETE failure on revoke — see its own doc comment), so a stale row
    // there must never be sufficient on its own; also require the DURABLE
    // `subject_tunnels` record to currently agree this token owns this hostname. A
    // revoked tunnel's row is gone (transactional delete, #327), so this closes the
    // gap regardless of whether the best-effort mesh_ownership cleanup succeeded.
    let mesh_owns = state
        .edge_mesh
        .token_owns_hostname(token, hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let durable_owns = state
        .tunnels
        .routing_token_for_hostname(hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .as_deref()
        == Some(token);
    if mesh_owns && durable_owns {
        Ok(())
    } else {
        Err((StatusCode::FORBIDDEN, "this token is not the recorded owner of this hostname".to_string()))
    }
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct AssignedCaResponse {
    name: String,
    directory_url: String,
    requires_eab: bool,
    eab_kid: Option<String>,
    eab_hmac_key_b64url: Option<String>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct AdmissionResponse {
    status: String,
    may_issue_now: bool,
    assigned_ca: Option<AssignedCaResponse>,
    claim_deadline: Option<i64>,
}

/// #263: this response carries EAB secrets (`assigned_ca.eab_hmac_key_b64url`) once
/// `may_issue_now` is true. The endpoint stays GET (auth lives in the path, and
/// `ct-agent`'s ACME flow already calls it that way — changing the method is a
/// breaking wire change this fix doesn't need to make), but every response is marked
/// `no-store` so a shared/intermediary cache in front of the control plane (CDN,
/// reverse proxy) never persists a secret-bearing body, even one whose auth the cache
/// can't see (it's in the path, not a header it necessarily keys on).
const NO_STORE: (axum::http::HeaderName, &str) = (axum::http::header::CACHE_CONTROL, "no-store");

async fn admission(
    State(state): State<AcmeBrokerState>,
    Path((token, hostname)): Path<(String, String)>,
) -> Result<([(axum::http::HeaderName, &'static str); 1], Json<AdmissionResponse>), (StatusCode, String)> {
    admission_inner(state, token, hostname).await
}

/// #666/#671: same as [`admission`], token via the `x-ct-agent-token` header instead
/// of the URL path.
async fn admission_via_header(
    State(state): State<AcmeBrokerState>,
    Path(hostname): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<([(axum::http::HeaderName, &'static str); 1], Json<AdmissionResponse>), (StatusCode, String)> {
    let token = token_from_header(&headers)?;
    admission_inner(state, token, hostname).await
}

async fn admission_inner(
    state: AcmeBrokerState,
    token: String,
    hostname: String,
) -> Result<([(axum::http::HeaderName, &'static str); 1], Json<AdmissionResponse>), (StatusCode, String)> {
    authorize(&state, &token, &hostname).await?;
    let hostname = state.tunnels.tunnel_host_of_name(&hostname).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let admission = state
        .tunnels
        .cert_admission_for_hostname(&hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "no tunnel with this hostname".to_string()))?;

    let may_issue_now = admission.may_issue_now(now_secs());
    let assigned_ca = if may_issue_now { admission.assigned_ca.as_deref().and_then(ca_response_for) } else { None };

    Ok((
        [NO_STORE],
        Json(AdmissionResponse { status: admission.status, may_issue_now, assigned_ca, claim_deadline: admission.claim_deadline }),
    ))
}

async fn issuance_complete(
    State(state): State<AcmeBrokerState>,
    Path((token, hostname)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    issuance_complete_inner(state, token, hostname).await
}

/// #666/#671: same as [`issuance_complete`], token via the `x-ct-agent-token` header
/// instead of the URL path.
async fn issuance_complete_via_header(
    State(state): State<AcmeBrokerState>,
    Path(hostname): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, (StatusCode, String)> {
    let token = token_from_header(&headers)?;
    issuance_complete_inner(state, token, hostname).await
}

async fn issuance_complete_inner(
    state: AcmeBrokerState,
    token: String,
    hostname: String,
) -> Result<StatusCode, (StatusCode, String)> {
    authorize(&state, &token, &hostname).await?;
    // ADR-0030: a completion for the key origin completes the one slot of its tunnel.
    let hostname = state.tunnels.tunnel_host_of_name(&hostname).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // #261: a valid routing token for this hostname is who-can-call, not
    // what-they-can-claim -- reject completion outright unless this hostname
    // was actually offered a CA (or is already gruen, a renewal) rather than
    // trusting the agent's bare self-report of "I issued a certificate".
    // Otherwise a buggy or malicious agent could flip a never-offered (`rot`)
    // hostname straight to `gruen`, reverting the edge to origin-passthrough
    // for a host with no real certificate -- a self-inflicted TLS outage the
    // DB would then falsely record as a successful issuance.
    //
    // #957: this used to check `claim_state == "offered"` without comparing
    // `claim_deadline` to now, unlike `may_issue_now` (the admission poll's
    // own check for the identical question, "may this hostname issue right
    // now"). `claim_state` only flips away from `offered` when the
    // `lapse_expired_claims` sweep actually runs; between the deadline
    // passing and the next sweep tick, a row with an expired deadline still
    // reads `claim_state == "offered"`, so completion was accepted for an
    // offer that had already closed. Reuse `may_issue_now` so this endpoint
    // and the admission poll can never disagree about the SAME question.
    let eligible = state
        .tunnels
        .cert_admission_for_hostname(&hostname)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .is_some_and(|a| a.may_issue_now(now_secs()));
    if !eligible {
        return Err((
            StatusCode::CONFLICT,
            "hostname was never offered a CA (or the offer lapsed) -- issuance-complete refused".to_string(),
        ));
    }
    let domain = registered_domain(&hostname);
    state
        .tunnels
        .record_issuance_complete(&hostname, &domain, now_secs())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Now that this hostname has its own real certificate, revert the edge to
    // ordinary passthrough -- otherwise it would stay stuck terminating with
    // the shared wildcard cert forever, the browser never seeing the
    // origin's own newly-issued one. #264: `record_issuance_complete` already
    // marked this hostname `pending_revert`; only clear that flag if the push
    // actually landed -- a failure here is now retried by the sweep instead of
    // silently forgotten (the DB said Gruen, the edge kept believing Gelb).
    if push_channel_tier(&state.edge_admin, &state.tunnels, &hostname, false).await {
        if let Err(e) = state.tunnels.clear_pending_revert(&hostname) {
            eprintln!("ct-cp: acme_broker: failed to clear pending_revert for {hostname}: {e}");
        }
    }
    Ok(StatusCode::OK)
}

/// `CT_CP_ACME_INTERNAL_DIRECTORY` (AP-34): the directory URL of the operator's own ACME authority.
/// When set it is the only CA new hostnames are assigned to (see
/// [`ct_common::acme_ca::rotation_with`]); unset, nothing changes. Read once; a value that is not
/// usable is reported once and leaves the rotation empty -- no hostname is assigned to a public CA
/// by accident of a typo.
fn internal_ca_config() -> Result<Option<&'static ct_common::acme_ca::CaProfile>, String> {
    static CONFIG: std::sync::OnceLock<Result<Option<&'static ct_common::acme_ca::CaProfile>, String>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let configured = std::env::var("CT_CP_ACME_INTERNAL_DIRECTORY").ok().filter(|v| !v.trim().is_empty());
            let result = match configured {
                None => Ok(None),
                Some(url) => ct_common::acme_ca::internal_profile(&url)
                    .map(Some)
                    .map_err(|e| format!("CT_CP_ACME_INTERNAL_DIRECTORY: {e}")),
            };
            match &result {
                Ok(Some(ca)) => eprintln!("ct-cp: acme_broker: internal ACME authority {} is the only CA assigned", ca.directory_url),
                Err(e) => eprintln!("ct-cp: acme_broker: {e} -- NO hostname will be assigned a CA until it is fixed"),
                Ok(None) => {}
            }
            result
        })
        .clone()
}

fn internal_ca() -> Option<&'static ct_common::acme_ca::CaProfile> {
    internal_ca_config().ok().flatten()
}

fn ca_response_for(name: &str) -> Option<AssignedCaResponse> {
    let profile = ct_common::acme_ca::all_known_with(internal_ca()).into_iter().find(|c| c.name == name)?;
    let (eab_kid, eab_hmac_key_b64url) = eab_for_ca(name);
    Some(AssignedCaResponse {
        name: profile.name.to_string(),
        directory_url: profile.directory_url.to_string(),
        requires_eab: profile.requires_eab,
        eab_kid,
        eab_hmac_key_b64url,
    })
}

/// Operator-configured EAB credentials for CAs that require them — one fixed
/// pair per CA (not per customer), same trust tier as a `directory_url`
/// itself. Absent (both `None`) for Let's Encrypt and for any CA this
/// deployment hasn't been given credentials for yet.
fn eab_for_ca(name: &str) -> (Option<String>, Option<String>) {
    eab_for_ca_with(name, |k| std::env::var(k).ok())
}

/// Testable core of [`eab_for_ca`] behind an injectable lookup, matching this
/// crate's `from_env_with` convention elsewhere -- avoids mutating real
/// process env vars (flaky under parallel test execution) just to prove
/// [`pick_ca`]'s EAB-credential gate.
fn eab_for_ca_with(name: &str, get: impl Fn(&str) -> Option<String>) -> (Option<String>, Option<String>) {
    let (kid_var, hmac_var) = match name {
        "zerossl" => ("CT_CP_ACME_EAB_ZEROSSL_KID", "CT_CP_ACME_EAB_ZEROSSL_HMAC"),
        "google-trust-services" => ("CT_CP_ACME_EAB_GTS_KID", "CT_CP_ACME_EAB_GTS_HMAC"),
        "ssl.com" => ("CT_CP_ACME_EAB_SSLCOM_KID", "CT_CP_ACME_EAB_SSLCOM_HMAC"),
        _ => return (None, None),
    };
    let get = |k: &str| get(k).filter(|s| !s.is_empty());
    (get(kid_var), get(hmac_var))
}

/// The registered domain (eTLD+1) a hostname falls under, used to key the
/// rate-limit ledger. Duplicated rather than shared across a crate boundary
/// on purpose (mirrors `dns01_challenge.rs`'s `dns01_record_name`) — this
/// fleet only ever mints single-level subdomains of its own configured
/// zone(s), so "everything but the leftmost label, unless there IS no
/// leftmost label to strip" is exact today; a multi-zone future would make
/// this a config lookup instead.
fn registered_domain(hostname: &str) -> String {
    let labels: Vec<&str> = hostname.split('.').collect();
    if labels.len() <= 2 {
        hostname.to_string()
    } else {
        labels[1..].join(".")
    }
}

use ct_common::time::now_secs_i64 as now_secs;

/// Phase-1 conservative budget per CA per [`BUDGET_WINDOW_SECS`] — deliberately
/// **below** each CA's real documented (or, for GTS, assumed) limit. This
/// buffer is the actual "work against throttling/limits" mechanism: the
/// broker never lets its own bookkeeping get close enough to a real 429 to
/// risk one. ZeroSSL's real limit is "free, unlimited"; its budget here
/// exists only as a runaway-bug circuit breaker, not a real constraint.
fn budget_for(ca_name: &str) -> i64 {
    match ca_name {
        "letsencrypt" => 40,
        // The operator's own authority has no public rate limit to budget against.
        ct_common::acme_ca::INTERNAL_CA_NAME => 1_000_000,
        "zerossl" => 200,
        "google-trust-services" => 40,
        _ => 0,
    }
}

/// Pick the CA with the greatest remaining headroom for `domain` right now,
/// or `None` if every CA in the active rotation is at or over its budget --
/// or, just as importantly, has no CA left that could actually complete an
/// order. Least-utilized-first rather than a fixed round-robin counter or
/// fixed weights: GTS's real free-tier cap is unverified (see
/// `ct_common::acme_ca`'s own doc comments), so hardcoding a weight for an
/// unverified limit would be worse than adapting to actual usage.
///
/// A CA that `requires_eab` but has no EAB credentials configured for this
/// deployment (`eab_for_ca` returns `(None, None)`) is skipped entirely, not
/// merely deprioritized (found live, #229): `assigned_ca` is permanent once
/// offered (never rewritten), so assigning a CA this deployment can't
/// actually authenticate to would permanently strand that hostname at
/// Gelb -- ZeroSSL's real free-tier budget (200/7d) so outweighs Let's
/// Encrypt's (40/7d) that it would win this pick almost every time an
/// operator forgot to configure its EAB credentials, silently breaking
/// Gelb->Grün for nearly every future admission, not just the one that
/// happened to surface it.
fn pick_ca(tunnels: &SqliteTunnelStore, domain: &str, now: i64) -> rusqlite::Result<Option<&'static str>> {
    let rotation = match internal_ca_config() {
        Ok(internal) => ct_common::acme_ca::rotation_with(internal),
        // Configured but unusable: no CA at all, never a silent fall back to a public one.
        Err(_) => Vec::new(),
    };
    pick_ca_with(tunnels, domain, now, &rotation, eab_for_ca)
}

/// Testable core of [`pick_ca`] behind an injectable EAB lookup (same rationale as
/// [`eab_for_ca_with`]) and an injectable `rotation` (#262-follow) -- lets a test exercise
/// this function's own multi-CA selection/EAB-gating logic against a hypothetical rotation
/// without needing the real, deliberately Let's-Encrypt-only [`ct_common::acme_ca::active_rotation`]
/// (#262) to actually contain more than one CA. [`pick_ca`] is the only production caller and
/// always passes the real rotation.
fn pick_ca_with(
    tunnels: &SqliteTunnelStore,
    domain: &str,
    now: i64,
    rotation: &[&'static ct_common::acme_ca::CaProfile],
    eab_lookup: impl Fn(&str) -> (Option<String>, Option<String>),
) -> rusqlite::Result<Option<&'static str>> {
    let since = now - BUDGET_WINDOW_SECS;
    let mut best: Option<(&'static str, i64)> = None;
    for ca in rotation {
        if ca.requires_eab {
            let (kid, hmac) = eab_lookup(ca.name);
            if kid.is_none() || hmac.is_none() {
                continue;
            }
        }
        let budget = budget_for(ca.name);
        let (used, reserved) = tunnels.ca_budget_usage(ca.name, domain, since)?;
        let headroom = budget - used - reserved;
        if headroom > 0 && best.is_none_or(|(_, best_headroom)| headroom > best_headroom) {
            best = Some((ca.name, headroom));
        }
    }
    Ok(best.map(|(name, _)| name))
}

/// Promote one hostname from Rot to Gelb right now, if it's ready (the edge
/// already knows it owns this hostname). Called synchronously from
/// [`crate::portal_api::authorize_hostname`] right after a successful edge
/// authorize, so a freshly-created tunnel reaches Gelb immediately instead of
/// waiting for the next [`run_admission_loop`] tick (up to
/// `CT_CP_ACME_BROKER_TICK_SECS`, default 60s) — found live (#233 follow-up):
/// despite this module's own doc comments long claiming `authorize_hostname`
/// "already pushes channel_tier=gelb synchronously on the happy path", no call
/// site ever actually did that; every fresh tunnel silently sat in Rot for a
/// full tick no matter how fast the edge-authorize itself was. `sweep_once`'s
/// Rot→Gelb step remains as the safety net (edge admin unset, a transient
/// error here, or a restart missing this synchronous path) — not the primary
/// mechanism it was always meant to be.
pub(crate) async fn try_promote_rot_to_gelb(
    tunnels: &SqliteTunnelStore,
    edge_mesh: &crate::edge_mesh::EdgeMeshHandle,
    edge_admin: &Option<(String, String)>,
    hostname: &str,
) {
    let now = now_secs();
    match edge_mesh.lookup_by_host(hostname).map(|owned| owned.is_some()) {
        Ok(true) => match tunnels.enter_gelb_queue(hostname, now) {
            Ok(true) => {
                push_channel_tier(edge_admin, tunnels, hostname, true).await;
            }
            Ok(false) => {} // already past Rot (e.g. a retry) -- nothing to do
            Err(e) => eprintln!("ct-cp: acme_broker: enter_gelb_queue for {hostname} failed: {e}"),
        },
        Ok(false) => {} // edge doesn't know this hostname yet -- the sweep will catch it
        Err(e) => eprintln!("ct-cp: acme_broker: edge_mesh lookup for {hostname} failed: {e}"),
    }
}

/// One admission-loop tick: Rot→Gelb safety net (pushing the Gelb tier to the
/// edge as each hostname is promoted), claim-deadline lapses, then offer CA
/// assignments to as much of the Gelb queue as current budget allows
/// (stopping, not erroring, the moment no CA has headroom — the rest of the
/// queue simply waits for the next tick).
async fn sweep_once(
    tunnels: &SqliteTunnelStore,
    edge_mesh: &SqliteEdgeMesh,
    edge_admin: &Option<(String, String)>,
) -> rusqlite::Result<()> {
    let now = now_secs();

    // 1. Rot -> Gelb safety net: `portal_api::authorize_hostname` calls
    // `try_promote_rot_to_gelb` synchronously on the happy path; this catches
    // the cases where that call failed or raced (edge admin unset, transient
    // error), and is also where a fresh admission-loop tick learns about any
    // hostname the synchronous path missed.
    //
    // #468: each hostname's own step used to propagate `?`, so one transient
    // SQLITE_BUSY or one persistently malformed row aborted the ENTIRE tick --
    // every remaining step (Gelb re-affirm, claim lapsing, new admissions) got
    // skipped for every OTHER tenant too, not just the one hostname that
    // errored. Fault-isolated per hostname now: log and continue, reserving
    // `?` for the top-level list queries (`rot_hostnames()` etc.) that
    // genuinely should abort the tick if THEY fail.
    for hostname in tunnels.rot_hostnames()? {
        let promoted = edge_mesh
            .lookup_by_host(&hostname)
            .and_then(|owned| if owned.is_some() { tunnels.enter_gelb_queue(&hostname, now) } else { Ok(false) });
        match promoted {
            Ok(true) => {
                push_channel_tier(edge_admin, tunnels, &hostname, true).await;
            }
            Ok(false) => {}
            Err(e) => eprintln!("ct-cp: acme_broker: sweep step 1 (rot->gelb) for {hostname} failed: {e}"),
        }
    }

    // 2. Re-affirm channel_tier=gelb for every currently-Gelb hostname (#229
    // follow-up): the edge's `gelb_hosts` is in-memory-only with no
    // rehydration on restart, so any edge restart silently reverts these
    // hosts to plain SNI passthrough -- which forwards raw TLS bytes to a
    // Gelb-tier's plain-HTTP origin, producing handshake failures downstream.
    // Re-pushing every tick is a cheap, idempotent no-op on the edge in the
    // steady state and self-heals within one tick of any restart.
    //
    // #467: used to push sequentially, one SQLite lookup plus one HTTP round
    // trip (5s timeout) per hostname, unbounded -- at a few thousand Gelb
    // hostnames this alone could take tens of seconds to minutes, stalling
    // the claim-lapsing and admission steps that run after it in this same
    // tick. Bounded, concurrent batches instead (each `push_channel_tier` is
    // already fire-and-forget/best-effort, no `?` to fault-isolate here).
    for batch in tunnels.gelb_hostnames()?.chunks(GELB_REAFFIRM_BATCH_SIZE) {
        futures::future::join_all(
            batch.iter().map(|hostname| push_channel_tier(edge_admin, tunnels, hostname, true)),
        )
        .await;
    }

    // 2b. Retry the Gelb->Gruen revert push for any hostname it didn't confirm land
    // on yet (#264): unlike step 2 above, this is bounded and self-terminating --
    // once the push succeeds, `clear_pending_revert` removes the hostname from
    // `pending_revert_hostnames` for good, so this never grows into an ever-larger
    // per-tick re-push of every Gruen hostname a deployment has ever issued.
    // #468: `clear_pending_revert`'s own `?` fault-isolated per hostname, same
    // reasoning as step 1.
    for hostname in tunnels.pending_revert_hostnames()? {
        if push_channel_tier(edge_admin, tunnels, &hostname, false).await {
            if let Err(e) = tunnels.clear_pending_revert(&hostname) {
                eprintln!("ct-cp: acme_broker: sweep step 2b clear_pending_revert for {hostname} failed: {e}");
            }
        }
    }

    // 3. Lapse expired claims -- must run before the admission sweep below so
    // a just-lapsed hostname's freed budget can be reused the same tick. A
    // single bulk statement, not a per-hostname loop, so `?` here genuinely
    // should abort the tick on failure (#468's own carve-out).
    tunnels.lapse_expired_claims(now)?;

    // 3b. CADS-Tunnel#797: catch any row that dead-ended at `claim_state='lapsed'`
    // *before* step 3's auto-requeue existed (#758) -- that fix only fires on a
    // fresh expiry transition, so a pre-existing lapsed row is otherwise never
    // touched again automatically and just sits there until the owner notices and
    // manually reclaims. Runs every tick (cheap, a single bulk statement, `0` rows
    // in the steady state) rather than only at startup, so it also catches any
    // lapsed row a bug elsewhere produces outside the normal expiry path.
    let legacy_requeued = tunnels.requeue_legacy_lapsed_claims(now)?;
    if legacy_requeued > 0 {
        let total = LEGACY_LAPSED_REQUEUED.fetch_add(legacy_requeued as u64, std::sync::atomic::Ordering::Relaxed)
            + legacy_requeued as u64;
        eprintln!(
            "ct-cp: acme_broker: requeued {legacy_requeued} legacy lapsed claim(s) this tick \
             ({total} total) -- CADS-Tunnel#797. Expected only right after this fix first ships; \
             a recurring nonzero count means something is producing `claim_state='lapsed'` rows \
             outside the normal expiry path again."
        );
    }

    // 4. Admit as much of the FIFO queue as current CA headroom allows.
    // #468: `pick_ca`/`offer_claim`'s own `?`s fault-isolated per hostname --
    // a `None` (no CA has headroom) still correctly `break`s the queue scan;
    // only a genuine per-hostname DB error is now logged-and-skipped instead
    // of aborting the whole tick (leaving the rest of the queue unadmitted).
    for hostname in tunnels.gelb_queue_fifo()? {
        let domain = registered_domain(&hostname);
        match pick_ca(tunnels, &domain, now) {
            Ok(Some(ca)) => {
                if let Err(e) = tunnels.offer_claim(&hostname, ca, now, now + CLAIM_WINDOW_SECS) {
                    eprintln!("ct-cp: acme_broker: sweep step 4 offer_claim for {hostname} failed: {e}");
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("ct-cp: acme_broker: sweep step 4 pick_ca for {hostname} failed: {e}");
            }
        }
    }
    Ok(())
}

/// Run [`sweep_once`] forever on `tick`, opt-in via `CT_CP_ACME_BROKER_ENABLED`
/// at the call site (this function itself has no such gate — the caller
/// decides whether to spawn it at all, matching this crate's "absent unless
/// configured" convention). Best-effort: a sweep error is logged, not fatal,
/// so a transient DB hiccup never kills the loop. `edge_admin` is the same
/// (url, token) pair the router's channel-tier-push uses — passed here too so the
/// Rot->Gelb transition can push `channel_tier=gelb` the moment it happens, not only
/// on the next tunnel-creation-time push.
pub async fn run_admission_loop(
    tunnels: Arc<SqliteTunnelStore>,
    edge_mesh: Arc<SqliteEdgeMesh>,
    edge_admin: Option<(String, String)>,
    tick: Duration,
) -> ! {
    loop {
        if let Err(e) = sweep_once(&tunnels, &edge_mesh, &edge_admin).await {
            eprintln!("ct-cp: acme_broker: sweep failed: {e}");
        }
        tokio::time::sleep(tick).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use std::sync::Mutex;
    use tower::ServiceExt;

    fn stores() -> (Arc<SqliteEdgeMesh>, Arc<SqliteTunnelStore>) {
        (Arc::new(SqliteEdgeMesh::open_in_memory().unwrap()), Arc::new(SqliteTunnelStore::open_in_memory().unwrap()))
    }

    #[tokio::test]
    async fn admission_requires_the_owning_token_and_reports_rot_by_default() {
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        let app = acme_broker_router(edge_mesh, tunnels, None);
        let path = format!("/agent/acme-admission/{}/app.example.com", t.routing_token);

        let resp = app.clone().oneshot(Request::get(&path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: AdmissionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.status, "rot");
        assert!(!parsed.may_issue_now);
        assert_eq!(parsed.assigned_ca, None);

        // The wrong token is refused, same as dns01_challenge's authorization.
        let resp = app
            .oneshot(Request::get("/agent/acme-admission/wrong-token/app.example.com").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// #666/#671: the token must be acceptable via the `x-ct-agent-token` header on the
    /// `:hostname`-only route, not just the URL path -- this is the whole point of the
    /// fix (URL paths land in access logs, a header carrying the same bearer credential
    /// does not). A missing/empty header, or the wrong token in a present header, must
    /// both be refused exactly like the path form's wrong-token case.
    #[tokio::test]
    async fn admission_accepts_the_routing_token_via_header_not_just_url_path_666() {
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        let app = acme_broker_router(edge_mesh, tunnels, None);

        let resp = app
            .clone()
            .oneshot(
                Request::get("/agent/acme-admission/app.example.com")
                    .header(AGENT_TOKEN_HEADER, &t.routing_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a correct token via the header must be admitted");
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: AdmissionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.status, "rot");

        let resp = app
            .clone()
            .oneshot(Request::get("/agent/acme-admission/app.example.com").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no header at all must be refused, not treated as no-owner");

        let resp = app
            .oneshot(
                Request::get("/agent/acme-admission/app.example.com")
                    .header(AGENT_TOKEN_HEADER, "wrong-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "a wrong token via the header is refused exactly like the path form");
    }

    /// #666/#671: same header-based acceptance, mirrored for `issuance-complete` --
    /// proves the fix covers both endpoints named in the issue, not just admission.
    #[tokio::test]
    async fn issuance_complete_accepts_the_routing_token_via_header_666() {
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        tunnels.enter_gelb_queue("app.example.com", 0).unwrap();
        tunnels.offer_claim("app.example.com", "letsencrypt", 0, now_secs() + 100).unwrap();
        let app = acme_broker_router(edge_mesh, tunnels, None);

        let resp = app
            .clone()
            .oneshot(
                Request::post("/agent/acme-issuance-complete/app.example.com")
                    .header(AGENT_TOKEN_HEADER, &t.routing_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "a correct token via the header must be accepted");

        let resp = app
            .oneshot(Request::post("/agent/acme-issuance-complete/app.example.com").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "no header at all must be refused");
    }

    #[tokio::test]
    async fn admission_response_is_marked_no_store_263() {
        // #263: this response can carry EAB secrets once may_issue_now is true --
        // every response (secrets present or not) must tell a shared/intermediary
        // cache never to persist it.
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        let app = acme_broker_router(edge_mesh, tunnels, None);
        let path = format!("/agent/acme-admission/{}/app.example.com", t.routing_token);

        let resp = app.oneshot(Request::get(&path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(axum::http::header::CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn admission_is_refused_once_mesh_ownership_is_stale_relative_to_the_durable_tunnel_286() {
        // #286: `mesh_ownership` is best-effort (a revoke's forget() can fail and
        // leave a stale row). Proves the actual bug this closes: even when
        // mesh_ownership still (incorrectly) claims a token owns a hostname, the
        // durable subject_tunnels record must ALSO agree, or admission is refused.
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        // Revoke the tunnel at the durable layer WITHOUT touching mesh_ownership --
        // simulating exactly the failure mode #286 describes (forget()'s DELETE
        // silently failed and left the stale row behind).
        tunnels.revoke("alice", &t.id, 1_000).unwrap();
        assert!(
            edge_mesh.token_owns_hostname(&t.routing_token, "app.example.com").unwrap(),
            "sanity: the stale mesh_ownership row is still there"
        );

        let app = acme_broker_router(edge_mesh, tunnels, None);
        let path = format!("/agent/acme-admission/{}/app.example.com", t.routing_token);
        let resp = app.oneshot(Request::get(&path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "a revoked tunnel must not admit even with a stale mesh_ownership row"
        );
    }

    #[tokio::test]
    async fn admission_reports_may_issue_now_only_within_an_open_offer_or_once_gruen() {
        let (edge_mesh, tunnels) = stores();
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        tunnels.enter_gelb_queue("app.example.com", 100).unwrap();
        let admission_path = format!("/agent/acme-admission/{}/app.example.com", t.routing_token);
        let issuance_complete_path = format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token);

        let far_future = now_secs() + 100;
        tunnels.offer_claim("app.example.com", "letsencrypt", 100, far_future).unwrap();
        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), None);
        let resp = app.oneshot(Request::get(&admission_path).body(Body::empty()).unwrap()).await.unwrap();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: AdmissionResponse = serde_json::from_slice(&body).unwrap();
        assert!(parsed.may_issue_now, "an open, unexpired offer allows issuance");
        assert_eq!(parsed.assigned_ca.as_ref().unwrap().name, "letsencrypt");
        assert_eq!(parsed.claim_deadline, Some(far_future));

        // A completed issuance flips to gruen and keeps may_issue_now true forever after.
        let app = acme_broker_router(edge_mesh, tunnels.clone(), None);
        let resp = app
            .clone()
            .oneshot(Request::post(&issuance_complete_path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app.oneshot(Request::get(&admission_path).body(Body::empty()).unwrap()).await.unwrap();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: AdmissionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.status, "gruen");
        assert!(parsed.may_issue_now, "gruen always may_issue_now -- renewals forever");
        assert_eq!(parsed.assigned_ca.as_ref().unwrap().name, "letsencrypt", "same CA, never re-rolled");
    }

    #[test]
    fn registered_domain_strips_exactly_the_leftmost_label() {
        assert_eq!(registered_domain("customer1.bunsenbrenner.org"), "bunsenbrenner.org");
        assert_eq!(registered_domain("bunsenbrenner.org"), "bunsenbrenner.org", "no leftmost label to strip");
    }

    /// An EAB lookup standing in for "every CA has its credentials
    /// configured" -- the tests that exercise budget-based selection care
    /// about that logic specifically, not the EAB gate (covered separately
    /// below), so they inject this rather than depend on real process env vars.
    /// AP-34: with an internal authority configured, every new hostname is assigned to it -- never to
    /// a public CA -- and it is resolvable by name for the response the agent receives, with its own
    /// directory URL and no EAB.
    #[test]
    fn an_internal_authority_is_the_only_ca_assigned_and_has_a_budget() {
        let internal = ct_common::acme_ca::internal_profile("https://ca.internal.example/acme/dir").unwrap();
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let rotation = ct_common::acme_ca::rotation_with(Some(internal));
        let no_eab = |_: &str| (None, None);
        assert!(budget_for(ct_common::acme_ca::INTERNAL_CA_NAME) > 1_000, "it must be assignable, not budgeted to zero");
        assert_eq!(pick_ca_with(&tunnels, "example.com", 100, &rotation, no_eab).unwrap(), Some("internal"));
        // An unusable configuration leaves nothing to pick -- not a fall back to a public CA.
        assert_eq!(pick_ca_with(&tunnels, "example.com", 100, &[], no_eab).unwrap(), None);
        // Resolved by name, with the directory the agent must use.
        let known = ct_common::acme_ca::all_known_with(Some(internal));
        let profile = known.into_iter().find(|c| c.name == "internal").expect("resolvable");
        assert_eq!(profile.directory_url, "https://ca.internal.example/acme/dir");
        assert_eq!(eab_for_ca_with("internal", |_| Some("x".into())), (None, None), "no EAB is ever disclosed for it");
    }

    fn all_eab_configured(_name: &str) -> (Option<String>, Option<String>) {
        (Some("kid".to_string()), Some("hmac".to_string()))
    }

    /// #262-follow: a hypothetical multi-CA rotation for testing `pick_ca_with`'s own
    /// selection/EAB-gating logic in isolation from the real, deliberately
    /// Let's-Encrypt-only `active_rotation()` (#262) -- exercises the exact same code path
    /// production would use if a second CA were ever re-added.
    fn hypothetical_multi_ca_rotation() -> Vec<&'static ct_common::acme_ca::CaProfile> {
        vec![
            &ct_common::acme_ca::LETS_ENCRYPT,
            &ct_common::acme_ca::ZEROSSL,
            &ct_common::acme_ca::GOOGLE_TRUST_SERVICES,
        ]
    }

    #[test]
    fn pick_ca_favors_the_least_utilized_ca_and_returns_none_when_all_are_exhausted() {
        let rotation = hypothetical_multi_ca_rotation();
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        tunnels.create("alice", "a", Some("a.example.com")).unwrap().created().expect("hostname is free in this test");
        tunnels.create("alice", "b", Some("b.example.com")).unwrap().created().expect("hostname is free in this test");
        tunnels.enter_gelb_queue("a.example.com", 1).unwrap();
        tunnels.enter_gelb_queue("b.example.com", 2).unwrap();
        // Burn most of Let's Encrypt's budget (40) so ZeroSSL/GTS look relatively fresher.
        for i in 0..35 {
            let host = format!("burn{i}.example.com");
            tunnels.create("alice", &host, Some(&host)).unwrap().created().expect("hostname is free in this test");
            tunnels.enter_gelb_queue(&host, 3).unwrap();
            tunnels.offer_claim(&host, "letsencrypt", 3, 999_999_999).unwrap();
            tunnels.record_issuance_complete(&host, "example.com", 3).unwrap();
        }

        let picked = pick_ca_with(&tunnels, "example.com", 100, &rotation, all_eab_configured).unwrap();
        assert_ne!(picked, Some("letsencrypt"), "letsencrypt is down to 5 headroom, others have their full budget");

        // Exhaust every CA's budget entirely -- no CA should be pickable.
        let tunnels2 = SqliteTunnelStore::open_in_memory().unwrap();
        for ca in ["letsencrypt", "zerossl", "google-trust-services"] {
            let budget = budget_for(ca);
            for i in 0..budget {
                let host = format!("{ca}-{i}.example.com");
                tunnels2.create("alice", &host, Some(&host)).unwrap().created().expect("hostname is free in this test");
                tunnels2.enter_gelb_queue(&host, 1).unwrap();
                tunnels2.offer_claim(&host, ca, 1, 999_999_999).unwrap();
                tunnels2.record_issuance_complete(&host, "example.com", 1).unwrap();
            }
        }
        assert_eq!(
            pick_ca_with(&tunnels2, "example.com", 100, &rotation, all_eab_configured).unwrap(),
            None,
            "every CA exhausted -- nothing pickable"
        );
    }

    #[test]
    fn pick_ca_never_assigns_a_ca_that_requires_eab_but_has_no_credentials_configured() {
        // #229: assigned_ca is permanent once offered (never rewritten), so
        // picking a CA this deployment can't actually authenticate to would
        // permanently strand that hostname at Gelb. ZeroSSL's budget (200/7d)
        // dwarfs Let's Encrypt's (40/7d), so with no EAB lookup at all it
        // would otherwise win every single time.
        let rotation = hypothetical_multi_ca_rotation();
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        let none_configured = |_: &str| (None, None);
        let picked = pick_ca_with(&tunnels, "example.com", 100, &rotation, none_configured).unwrap();
        assert_eq!(
            picked,
            Some("letsencrypt"),
            "letsencrypt needs no EAB and has full budget -- the only CA that's actually usable"
        );

        // Once ZeroSSL's credentials ARE configured, it wins back on budget headroom.
        let with_zerossl = |name: &str| {
            if name == "zerossl" {
                (Some("kid".to_string()), Some("hmac".to_string()))
            } else {
                (None, None)
            }
        };
        assert_eq!(
            pick_ca_with(&tunnels, "example.com", 100, &rotation, with_zerossl).unwrap(),
            Some("zerossl")
        );
    }

    #[tokio::test]
    async fn sweep_once_promotes_rot_to_gelb_lapses_offers_and_admits_the_queue() {
        let edge_mesh = SqliteEdgeMesh::open_in_memory().unwrap();
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        // Not yet edge-authorized -> stays rot through a sweep. No edge_admin
        // configured (None) -- proves the sweep still runs to completion and
        // simply skips (logs) the channel-tier push, rather than failing the tick.
        sweep_once(&tunnels, &edge_mesh, &None).await.unwrap();
        assert_eq!(tunnels.cert_admission_for_hostname("app.example.com").unwrap().unwrap().status, "rot");

        // Edge authorization lands -> the safety net promotes it, and the
        // admission step immediately offers it a CA (budget is wide open).
        // `lookup_by_host` joins against `mesh_edges`, so the edge itself
        // must have a heartbeat row too, not just the ownership record.
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership("tok1", Some("app.example.com"), "edge-1", 0).unwrap();
        sweep_once(&tunnels, &edge_mesh, &None).await.unwrap();
        let a = tunnels.cert_admission_for_hostname("app.example.com").unwrap().unwrap();
        assert_eq!(a.status, "gelb");
        assert_eq!(a.claim_state, "offered");
        assert!(a.assigned_ca.is_some());
    }

    #[tokio::test]
    async fn sweep_once_requeues_a_pre_existing_legacy_lapsed_row_and_it_gets_readmitted() {
        // CADS-Tunnel#797: end-to-end through the real sweep tick, not just the
        // storage method in isolation -- a legacy lapsed row must come all the way
        // back around to a fresh CA offer within the same run, exactly as if the
        // owner had clicked "reclaim" themselves.
        let edge_mesh = SqliteEdgeMesh::open_in_memory().unwrap();
        let tunnels = SqliteTunnelStore::open_in_memory().unwrap();
        tunnels.create("alice", "a", Some("a.example")).unwrap().created().expect("hostname is free in this test");
        tunnels.enter_gelb_queue("a.example", 100).unwrap();
        tunnels.set_lapsed_for_test("a.example").unwrap();
        assert_eq!(tunnels.cert_admission_for_hostname("a.example").unwrap().unwrap().claim_state, "lapsed");

        let before = LEGACY_LAPSED_REQUEUED.load(std::sync::atomic::Ordering::Relaxed);
        sweep_once(&tunnels, &edge_mesh, &None).await.unwrap();
        assert_eq!(LEGACY_LAPSED_REQUEUED.load(std::sync::atomic::Ordering::Relaxed), before + 1);

        let admission = tunnels.cert_admission_for_hostname("a.example").unwrap().unwrap();
        assert_eq!(admission.claim_state, "offered", "readmitted and immediately offered a CA, budget is wide open");

        // A second tick with nothing legacy left to catch doesn't bump the counter again.
        sweep_once(&tunnels, &edge_mesh, &None).await.unwrap();
        assert_eq!(LEGACY_LAPSED_REQUEUED.load(std::sync::atomic::Ordering::Relaxed), before + 1);
    }

    /// A minimal mock edge admin API recording every `authorize-host` call it receives:
    /// (path incl. query string, the admin-token header, the #666 routing-token header).
    /// #666: mounts only the `:host`-only header-form route -- `push_channel_tier` (the
    /// real caller) forwards via that route now, not the legacy `:token/:host` path
    /// form, so a call landing here at all already proves the header form is in use.
    async fn spawn_mock_edge_admin() -> (String, Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>) {
        use axum::extract::{OriginalUri, State as AxState};
        let calls: Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>> = Arc::new(Mutex::new(Vec::new()));
        async fn authorize_host(
            AxState(calls): AxState<Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>>,
            OriginalUri(uri): OriginalUri,
            headers: axum::http::HeaderMap,
        ) -> StatusCode {
            let token_hdr = headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()).map(str::to_string);
            let routing_hdr = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).map(str::to_string);
            calls.lock().unwrap().push((uri.to_string(), token_hdr, routing_hdr));
            StatusCode::OK
        }
        let app = Router::new()
            .route("/admin/authorize-host/:host", axum::routing::post(authorize_host))
            .with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), calls)
    }

    #[tokio::test]
    async fn the_key_host_of_a_web_application_host_follows_the_tier_and_shares_the_one_certificate_slot() {
        // ADR-0030: Gelb terminates with the wildcard certificate for both names, Gruen needs
        // the agent's own certificate for both; the tier pushes, the admission poll and the
        // completion are the one slot of the tunnel, asked under either name.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));
        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create_wrap_host("alice", "web", "app.example.com", None).unwrap().created().unwrap();
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();

        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        let gelb: std::collections::BTreeSet<String> = calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.0.contains("channel_tier=gelb"))
            .map(|c| c.0.split('?').next().unwrap().to_string())
            .collect();
        assert_eq!(
            gelb.into_iter().collect::<Vec<_>>(),
            ["/admin/authorize-host/app-keys.example.com", "/admin/authorize-host/app.example.com"],
            "both names go Gelb"
        );
        assert!(calls.lock().unwrap().iter().all(|c| c.2.as_deref() == Some(t.routing_token.as_str())), "with the one token");

        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let ask = |host: &str| {
            app.clone().oneshot(Request::get(format!("/agent/acme-admission/{}/{host}", t.routing_token)).body(Body::empty()).unwrap())
        };
        let a = ask("app.example.com").await.unwrap();
        let k = ask("app-keys.example.com").await.unwrap();
        assert_eq!((a.status(), k.status()), (StatusCode::OK, StatusCode::OK));
        let (a, k) = (to_bytes(a.into_body(), usize::MAX).await.unwrap(), to_bytes(k.into_body(), usize::MAX).await.unwrap());
        assert_eq!(a, k, "one slot, one answer");
        let stranger = app
            .clone()
            .oneshot(Request::get(format!("/agent/acme-admission/{}/app-keys.example.com", "ab".repeat(32))).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(stranger.status(), StatusCode::FORBIDDEN);

        // Completing the slot under the key host's name reverts both names to passthrough.
        let before = calls.lock().unwrap().len();
        let resp = app
            .clone()
            .oneshot(Request::post(format!("/agent/acme-issuance-complete/{}/app-keys.example.com", t.routing_token)).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = calls.lock().unwrap();
        let reverts: Vec<_> = seen[before..].iter().filter(|c| !c.0.contains("channel_tier=")).map(|c| c.0.clone()).collect();
        assert_eq!(reverts.len(), 2, "{reverts:?}");
        assert!(reverts.contains(&"/admin/authorize-host/app-keys.example.com".to_string()) && reverts.contains(&"/admin/authorize-host/app.example.com".to_string()));
        assert_eq!(tunnels.cert_admission_for_hostname("app.example.com").unwrap().unwrap().status, "gruen");
        assert!(tunnels.pending_revert_hostnames().unwrap().is_empty(), "both reverts landed");
    }

    #[tokio::test]
    async fn sweep_pushes_tier_gelb_to_the_edge_and_issuance_complete_reverts_it() {
        // #233: the end-to-end wiring -- a Rot->Gelb promotion must reach the
        // edge's real authorize-host endpoint with `?channel_tier=gelb`, and
        // completing an issuance must push again with NO tier (reverting to
        // ordinary passthrough), using the tunnel's actual routing token.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();

        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        {
            let seen = calls.lock().unwrap();
            // One push from the Rot->Gelb promotion itself, one from the
            // same-tick Gelb re-affirm pass (#229 follow-up) -- both `channel_tier=gelb`
            // for the same host, since the re-affirm pass sees the row it just promoted.
            assert_eq!(seen.len(), 2, "promotion push + same-tick re-affirm push");
            for call in seen.iter() {
                assert!(
                    call.0.contains("/admin/authorize-host/app.example.com") && call.0.contains("channel_tier=gelb"),
                    "{}",
                    call.0
                );
                assert_eq!(call.1.as_deref(), Some("sekret"), "admin-token header");
                assert_eq!(call.2.as_deref(), Some(t.routing_token.as_str()), "#666: routing token via header, not path");
            }
        }

        // Complete the issuance (front-of-queue offer already exists after the sweep).
        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let resp = app
            .oneshot(
                Request::post(format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let seen = calls.lock().unwrap();
        assert_eq!(seen.len(), 3, "issuance-complete pushes a third, reverting channel-tier update");
        assert!(!seen[2].0.contains("channel_tier="), "no channel_tier param -> revert to ordinary passthrough: {}", seen[2].0);
    }

    #[tokio::test]
    async fn issuance_complete_is_refused_for_a_hostname_never_offered_a_ca_261() {
        // #261: a valid routing token authenticates WHO is calling, not WHAT
        // they're claiming -- a hostname that's never been through admission
        // (still `rot`, no offer, no assigned_ca) must not be flippable
        // straight to `gruen` by a bare self-report. Regression test for the
        // exact scenario the finding described: no sweep, no offer, just a
        // token holder calling issuance-complete directly.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        // Deliberately no sweep_once() / no offer_claim() -- this hostname is
        // still fresh `rot`, exactly as `create` left it.

        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let resp = app
            .oneshot(
                Request::post(format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "a never-offered hostname must not complete issuance");

        let admission = tunnels.cert_admission_for_hostname("app.example.com").unwrap().unwrap();
        assert_eq!(admission.status, "rot", "refused call must not have mutated admission state");

        assert!(calls.lock().unwrap().is_empty(), "refused call must never push a channel-tier revert to the edge");
    }

    #[tokio::test]
    async fn issuance_complete_is_refused_after_a_claim_offer_lapses_261() {
        // A narrower version of the same bug: an offer that WAS real but has
        // since expired (never claimed) must not be completable either --
        // `lapse_expired_claims` clears assigned_ca and flips claim_state, so
        // this exercises the guard against a stale/replayed completion call
        // arriving after the window closed, not just a never-offered host.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        tunnels.enter_gelb_queue("app.example.com", 0).unwrap();
        tunnels.offer_claim("app.example.com", "letsencrypt", 0, 10).unwrap();
        tunnels.lapse_expired_claims(999).unwrap();

        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let resp = app
            .oneshot(
                Request::post(format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "a lapsed offer must not be completable");
        assert!(calls.lock().unwrap().is_empty(), "refused call must never push a channel-tier revert to the edge");
    }

    #[tokio::test]
    async fn issuance_complete_is_refused_for_an_expired_offer_even_before_the_sweep_runs_957() {
        // #957: narrower still than the #261 test above, which only proves the
        // POST-sweep state (lapse_expired_claims already flipped claim_state
        // away from "offered"). claim_state only changes when that sweep
        // actually runs -- between the deadline passing and the next sweep
        // tick, a row with an expired claim_deadline still reads
        // claim_state == "offered". The old eligibility check only looked at
        // status/claim_state, so it would have accepted this call; it must be
        // refused on the deadline alone, with no sweep involved at all.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        tunnels.enter_gelb_queue("app.example.com", 0).unwrap();
        // Deadline of 1 (one second after the epoch) is in the past relative to
        // any real now_secs() this test could ever run at -- no sweep call at
        // all, so claim_state is still exactly "offered" when the endpoint is hit.
        tunnels.offer_claim("app.example.com", "letsencrypt", 0, 1).unwrap();
        let admission = tunnels.cert_admission_for_hostname("app.example.com").unwrap().unwrap();
        assert_eq!(admission.claim_state, "offered", "sanity: no sweep ran, the row is still in its pre-expiry shape");
        assert!(!admission.may_issue_now(now_secs()), "sanity: the deadline really has passed");

        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let resp = app
            .oneshot(
                Request::post(format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT, "an expired-but-not-yet-swept offer must not be completable");
        assert!(calls.lock().unwrap().is_empty(), "refused call must never push a channel-tier revert to the edge");
    }

    /// Like [`spawn_mock_edge_admin`], but every call fails (500) while `failing` is
    /// true -- lets a test force `push_channel_tier` to report failure on demand.
    /// #666: mounts the `:host`-only header-form route, matching the real caller.
    async fn spawn_mock_edge_admin_with_failure_toggle(
    ) -> (String, Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>, Arc<std::sync::atomic::AtomicBool>) {
        use axum::extract::{OriginalUri, State as AxState};
        let calls: Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>> = Arc::new(Mutex::new(Vec::new()));
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        async fn authorize_host(
            AxState((calls, failing)): AxState<(
                Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>,
                Arc<std::sync::atomic::AtomicBool>,
            )>,
            OriginalUri(uri): OriginalUri,
            headers: axum::http::HeaderMap,
        ) -> StatusCode {
            let token_hdr = headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()).map(str::to_string);
            let routing_hdr = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).map(str::to_string);
            calls.lock().unwrap().push((uri.to_string(), token_hdr, routing_hdr));
            if failing.load(std::sync::atomic::Ordering::SeqCst) {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::OK
            }
        }
        let app = Router::new()
            .route("/admin/authorize-host/:host", axum::routing::post(authorize_host))
            .with_state((calls.clone(), failing.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), calls, failing)
    }

    #[tokio::test]
    async fn a_failed_revert_push_is_retried_by_the_sweep_until_it_lands_264() {
        // #264: issuance_complete's revert push is best-effort -- a failure used to
        // just get logged and forgotten, leaving the DB Gruen while the edge kept
        // believing Gelb (terminating with the shared wildcard cert) forever. Prove
        // the sweep now retries it, and stops retrying once it actually lands.
        let (edge_url, calls, failing) = spawn_mock_edge_admin_with_failure_toggle().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();
        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap(); // Rot -> Gelb

        // Make the edge fail every push, then complete the issuance -- the revert
        // push fails, but the endpoint still reports success to the caller
        // (best-effort, unchanged), and the hostname is now Gruen + pending_revert.
        failing.store(true, std::sync::atomic::Ordering::SeqCst);
        let app = acme_broker_router(edge_mesh.clone(), tunnels.clone(), edge_admin.clone());
        let resp = app
            .oneshot(
                Request::post(format!("/agent/acme-issuance-complete/{}/app.example.com", t.routing_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "issuance-complete still succeeds even though the revert push failed");
        assert_eq!(
            tunnels.pending_revert_hostnames().unwrap(),
            vec!["app.example.com".to_string()],
            "the failed revert is tracked as pending"
        );

        // Still failing: a sweep retries it, but it's still pending.
        let calls_before = calls.lock().unwrap().len();
        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        assert!(calls.lock().unwrap().len() > calls_before, "the sweep retried the revert push");
        assert_eq!(tunnels.pending_revert_hostnames().unwrap(), vec!["app.example.com".to_string()], "still pending -- still failing");

        // The edge recovers: the next sweep's retry lands, and the flag clears.
        failing.store(false, std::sync::atomic::Ordering::SeqCst);
        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        assert!(tunnels.pending_revert_hostnames().unwrap().is_empty(), "cleared once the retry actually succeeds");

        // And it STAYS cleared -- a further sweep doesn't re-push a confirmed revert
        // (bounded/self-terminating, unlike the unconditional Gelb re-affirm above).
        let calls_before = calls.lock().unwrap().len();
        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        let revert_calls_since: usize =
            calls.lock().unwrap()[calls_before..].iter().filter(|(uri, _, _)| !uri.contains("channel_tier=")).count();
        assert_eq!(revert_calls_since, 0, "a confirmed revert is never re-pushed");
    }

    #[tokio::test]
    async fn sweep_re_affirms_tier_gelb_on_every_tick_even_with_no_new_transition() {
        // #229 follow-up: the edge's `gelb_hosts` is in-memory-only and has no
        // rehydration on restart -- any edge restart silently reverts a
        // still-Gelb hostname to ordinary SNI passthrough. Proves the sweep
        // re-pushes channel_tier=gelb on a LATER tick too, not only at the moment of
        // the Rot->Gelb transition, so an edge restart self-heals within one
        // tick no matter when it happens.
        let (edge_url, calls) = spawn_mock_edge_admin().await;
        let edge_admin = Some((edge_url, "sekret".to_string()));

        let edge_mesh = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = tunnels.create("alice", "web", Some("app.example.com")).unwrap().created().expect("hostname is free in this test");
        edge_mesh.heartbeat("edge-1", "127.0.0.1:1234", None, now_secs()).unwrap();
        edge_mesh.record_ownership(&t.routing_token, Some("app.example.com"), "edge-1", 0).unwrap();

        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        let after_first_tick = calls.lock().unwrap().len();
        assert!(after_first_tick >= 1, "at least the promotion push happened");

        // Simulate an edge restart wiping `gelb_hosts` -- nothing in this
        // store changes, there is no new Rot->Gelb transition to trigger.
        sweep_once(&tunnels, &edge_mesh, &edge_admin).await.unwrap();
        let after_second_tick = calls.lock().unwrap().len();
        assert!(
            after_second_tick > after_first_tick,
            "a second tick with no new transition must still re-push channel_tier=gelb for the still-Gelb hostname"
        );
        let seen = calls.lock().unwrap();
        assert!(seen.last().unwrap().0.contains("channel_tier=gelb"));
    }
}
