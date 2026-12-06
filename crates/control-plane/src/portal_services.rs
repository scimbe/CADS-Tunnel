//! Portal page "Services": the owner's view of the channels with profile `legacy-forward`
//! (ct-wrap, see [`crate::wrap`]).
//!
//! Two pages and two actions, behind the portal session **and a pass for the service**:
//!
//! - `GET  /portal/services/unlock#pass=...`: a page that hands the pass in by POST; the
//!   pass rides in the fragment, which the browser never sends, so it reaches no access log
//! - `POST /portal/services/unlock` (form field `pass`): hand in a pass, get the service's
//!   pages
//! - `GET  /portal/services/unlock?pass=...`: the same for agents that still print the pass
//!   in the query
//! - `GET  /portal/services`: the owner's unlocked services
//! - `GET  /portal/services/:channel`: one service: what it offers, its members with their
//!   last connection and the post-quantum status each end reports, the open invitations
//! - `POST /portal/services/:channel/members/:holder/revoke`
//! - `POST /portal/services/:channel/invitations/:commit/withdraw`
//!
//! ## What the page can and cannot know
//!
//! The control plane is not on the data path and holds no key of a service. Two columns say
//! where their content comes from:
//!
//! - **Last connection** is what the edge observed: the member's holder key answered the
//!   edge's possession challenge at that time. It says the member reached the edge, not that
//!   an end-to-end session was established.
//! - **Post-quantum status** is what the member's own agent reported, signed with its holder
//!   key ([`ct_common::ctwrap::report`]). It is a statement by that end about itself. The
//!   page shows it as such, with its age, and shows nothing when there is no report. The
//!   enforcement is not here: both ends refuse a session that is not `ct-e2e/1`.
//!
//! Members and invitations are created by the provider's `ct-agent expose`, which holds the
//! operator key; the portal cannot create either. It can end them.
//!
//! ## A sign-in alone opens nothing here
//!
//! The portal session comes from an OIDC login, and an OIDC token is an RS256 signature. With
//! RSA and elliptic curves counted as broken (decision 30) a session proves nothing, so it
//! lists no service, shows no member and revokes nobody. A service's pages open with a
//! **pass**: `ct-agent expose portal-pass` asks the control plane for one with a request
//! signed by the service's operator key (Ed25519 and ML-DSA-65, [`crate::wrap`]) and prints a
//! link; opening it in the signed-in browser sets a cookie for that one service, for
//! [`UNLOCK_TTL_SECS`]. Pass and cookie are HMACs under the control plane's session key and
//! name the service and the account; neither is a signature.
//!
//! What this does not cover: pass and cookie travel over the browser's TLS connection, whose
//! server authentication is a classical certificate. Someone who can impersonate the portal
//! to the browser can take them while they are valid. Whoever needs more than that runs the
//! same actions from the provider's host (`ct-agent expose revoke`, `expose invite`), which
//! sign every request.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use ct_common::channel::ChannelId;
use ct_common::ctwrap::channel_id::{short_fingerprint, PolicyFlags, ServiceProto, WrapManifest};
use ct_common::hex;
use serde::Deserialize;

use crate::portal::escape;
use crate::portal_api::{page, utc_ymd_hm};
use crate::storage::SqliteChannelStore;
use crate::wrap::{report_view, OpenInvitationRow, ReportView, WrapMemberRow};

/// How long a service's pages stay open after a pass was handed in.
pub const UNLOCK_TTL_SECS: u64 = 8 * 3600;

/// A status report older than this is shown as stale. Agents report at start, on every
/// change and every five minutes.
pub const REPORT_FRESH_SECS: u64 = 15 * 60;

#[derive(Clone)]
struct ServicesState {
    session_key: Arc<[u8]>,
    channels: Arc<SqliteChannelStore>,
    /// Edge admin API (`url`, `token`) for the presence lookup; `None` when not configured.
    edge_admin: Option<(String, String)>,
}

/// Build the router of the "Services" pages.
pub fn services_portal_router(
    session_key: &[u8],
    channels: Arc<SqliteChannelStore>,
    edge_admin: Option<(String, String)>,
) -> Router {
    Router::new()
        .route("/portal/services", get(services_page))
        .route("/portal/services/unlock", get(unlock_route).post(unlock_post_route))
        .route("/portal/services/:channel", get(service_page))
        .route("/portal/services/:channel/members/:holder/revoke", post(revoke_route))
        .route("/portal/services/:channel/invitations/:commit/withdraw", post(withdraw_route))
        .with_state(ServicesState { session_key: Arc::from(session_key.to_vec()), channels, edge_admin })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn internal(context: &str, e: impl std::fmt::Display) -> Response {
    eprintln!("ct-cp portal: {context}: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string()).into_response()
}

/// The one answer for a service that does not exist, is another account's, or is not
/// unlocked: a session that proves nothing must not be able to tell them apart.
fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        "no such service, or its page is locked: run `ct-agent expose portal-pass` on the provider's host and open the link it prints"
            .to_string(),
    )
        .into_response()
}

fn unlock_cookie_name(channel: &ChannelId) -> String {
    format!("ct_wrap_pass_{}", &hex::encode(&channel.0)[..16])
}

/// True if this browser handed in a pass for `channel` under the account `subject`.
fn unlocked(st: &ServicesState, headers: &HeaderMap, subject: &str, channel: &ChannelId) -> bool {
    crate::portal::cookie_value(headers, &unlock_cookie_name(channel))
        .and_then(|token| crate::wrap::portal_pass_channel(&st.session_key, 'c', &token, subject, unix_now()))
        .is_some_and(|c| c == *channel)
}

#[derive(Deserialize)]
struct UnlockQuery {
    #[serde(default)]
    pass: String,
}

/// Refusal of a state-changing request that a browser says came from another origin. The
/// router of the whole control plane refuses these already; this keeps the routes safe on
/// their own (#1185).
fn cross_origin() -> Response {
    (StatusCode::FORBIDDEN, "cross-origin request refused".to_string()).into_response()
}

/// The page behind a link `/portal/services/unlock#pass=...`: a form that posts the pass, and
/// a script that takes it from the fragment, clears the fragment and submits. Without
/// JavaScript the pass can be pasted.
const UNLOCK_PAGE: &str = r#"<h1>Open a service</h1>
<form method="post" action="/portal/services/unlock" id="unlock">
<p class="help">Paste the pass that <code>ct-agent expose portal-pass</code> printed, or open the link it printed in this browser.</p>
<p><input name="pass" id="pass" autocomplete="off" spellcheck="false" required> <button class="btn" type="submit">Open</button></p>
</form>
<script>(function(){var m=/^#pass=([A-Za-z0-9.]+)$/.exec(location.hash);if(!m)return;history.replaceState(null,"",location.pathname);document.getElementById("pass").value=m[1];document.getElementById("unlock").submit();})();</script>"#;

/// `GET /portal/services/unlock`: with `?pass=` the exchange (older agents print that link),
/// without it the page that posts a pass from the fragment.
async fn unlock_route(State(st): State<ServicesState>, headers: HeaderMap, Query(q): Query<UnlockQuery>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    if q.pass.trim().is_empty() {
        let mut resp = Html(page("Open a service", UNLOCK_PAGE, claims.email.as_deref())).into_response();
        resp.headers_mut().insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
        resp.headers_mut().insert(axum::http::header::REFERRER_POLICY, axum::http::HeaderValue::from_static("no-referrer"));
        return resp;
    }
    exchange_pass(&st, &claims.subject, &q.pass)
}

/// `POST /portal/services/unlock`: the pass in the form body, out of every URL.
async fn unlock_post_route(State(st): State<ServicesState>, headers: HeaderMap, Form(f): Form<UnlockQuery>) -> Response {
    if !crate::service::is_same_origin_request(&headers) {
        return cross_origin();
    }
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    exchange_pass(&st, &subject, &f.pass)
}

/// Exchange a pass for the cookie that opens one service's pages in this browser.
fn exchange_pass(st: &ServicesState, subject: &str, pass: &str) -> Response {
    let now = unix_now();
    let Some(channel) = crate::wrap::portal_pass_channel(&st.session_key, 'p', pass.trim(), subject, now) else {
        return (
            StatusCode::FORBIDDEN,
            "this pass is not valid for this account, or it has expired; run `ct-agent expose portal-pass` again".to_string(),
        )
            .into_response();
    };
    let cookie = format!(
        "{}={}; Path=/portal/services; Max-Age={UNLOCK_TTL_SECS}; HttpOnly; Secure; SameSite=Lax",
        unlock_cookie_name(&channel),
        crate::wrap::portal_pass_token(&st.session_key, 'c', &channel, subject, now + UNLOCK_TTL_SECS),
    );
    let mut resp = Redirect::to(&format!("/portal/services/{}", hex::encode(&channel.0))).into_response();
    if let Ok(value) = axum::http::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, value);
    }
    resp
}

async fn services_page(State(st): State<ServicesState>, headers: HeaderMap) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let owned = match st.channels.wrap_channels_owned_by(&claims.subject) {
        Ok(v) => v,
        Err(e) => return internal("services list", e),
    };
    let now = unix_now();
    let mut cards = String::new();
    let mut locked = 0usize;
    for (channel, row) in &owned {
        if !unlocked(&st, &headers, &claims.subject, channel) {
            locked += 1;
            continue;
        }
        let manifest = WrapManifest::decode(&row.manifest).ok();
        let members = st.channels.wrap_members(channel, &claims.subject).ok().flatten().unwrap_or_default();
        let open =
            st.channels.wrap_open_invitations(channel, &claims.subject, now).ok().flatten().unwrap_or_default();
        let channel_hex = hex::encode(&channel.0);
        cards.push_str(&format!(
            r#"<div class="tunnel-card">
<div class="row"><span class="k">Service</span><span class="v"><a href="/portal/services/{channel_hex}"><strong>{fp}</strong></a></span></div>
<div class="row"><span class="k">Offers</span><span class="v">{services}</span></div>
<div class="row"><span class="k">Members</span><span class="v">{members}</span></div>
<div class="row"><span class="k">Open invitations</span><span class="v">{open}</span></div>
</div>"#,
            fp = escape(&short_fingerprint(channel)),
            services = manifest.as_ref().map(services_inline).unwrap_or_else(|| "unreadable manifest".to_string()),
            members = members.len(),
            open = open.len(),
        ));
    }
    if owned.is_empty() {
        cards.push_str(
            r#"<p class="help">No services yet. A service appears here once <code>ct-agent expose</code> has registered it with this account.</p>"#,
        );
    }
    if locked > 0 {
        cards.push_str(&format!(
            r#"<p class="help">{locked} service{s} of this account {are} locked in this browser. A sign-in alone does not open a service's page: run <code>ct-agent expose portal-pass</code> on the provider's host and open the link it prints.</p>"#,
            s = if locked == 1 { "" } else { "s" },
            are = if locked == 1 { "is" } else { "are" },
        ));
    }
    let body = format!(
        r#"<h1>Services</h1>
<p class="help">A service carries an unchanged application between a provider (<code>ct-agent expose</code>) and its users (<code>ct-agent wrap</code>) under hybrid post-quantum end-to-end encryption. This account's control plane stores the service's public records and never holds one of its keys.</p>
<div class="tunnel-grid">{cards}</div>"#
    );
    Html(page("Services", &body, claims.email.as_deref())).into_response()
}

fn services_inline(manifest: &WrapManifest) -> String {
    if manifest.body.services.is_empty() {
        return "nothing".to_string();
    }
    manifest
        .body
        .services
        .iter()
        .map(|s| {
            let proto = match s.proto {
                ServiceProto::Tcp => "tcp",
                ServiceProto::Udp => "udp",
            };
            format!("<code>{}</code> ({proto}/{})", escape(&s.name), s.port)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `3 min ago`, `2 h ago`, `5 d ago`; under a minute `just now`.
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => "just now".to_string(),
        60..=3_599 => format!("{} min ago", secs / 60),
        3_600..=86_399 => format!("{} h ago", secs / 3_600),
        _ => format!("{} d ago", secs / 86_400),
    }
}

fn short_hex(bytes: &[u8; 32]) -> String {
    let h = hex::encode(bytes);
    format!("{}…{}", &h[..8], &h[56..])
}

/// What the edge observed about one holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Presence {
    parked_now: bool,
    last_seen_secs_ago: u64,
}

#[derive(Deserialize)]
struct EdgePresenceHolder {
    holder: String,
    parked_now: bool,
    last_seen_secs_ago: u64,
}

#[derive(Deserialize)]
struct EdgePresenceList {
    holders: Vec<EdgePresenceHolder>,
}

fn presence_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        })
        .clone()
}

/// Ask the edge who it has seen on `channel`. Best effort, two seconds at most: `None` when
/// no edge admin API is configured or the edge does not answer, and the page then says so
/// instead of showing "never".
async fn edge_presence(edge_admin: Option<&(String, String)>, channel: &ChannelId) -> Option<HashMap<String, Presence>> {
    let (url, token) = edge_admin?;
    let endpoint = format!("{}/internal/channel/presence/{}", url.trim_end_matches('/'), hex::encode(&channel.0));
    let resp = presence_client().get(&endpoint).header("x-ct-admin-token", token.as_str()).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let list = resp.json::<EdgePresenceList>().await.ok()?;
    Some(
        list.holders
            .into_iter()
            .map(|h| {
                (h.holder.to_ascii_lowercase(), Presence { parked_now: h.parked_now, last_seen_secs_ago: h.last_seen_secs_ago })
            })
            .collect(),
    )
}

/// The "last connection" cell.
fn presence_cell(presence: Option<&HashMap<String, Presence>>, holder: &[u8; 32]) -> String {
    let Some(map) = presence else {
        return r#"<span class="help">edge not reachable</span>"#.to_string();
    };
    match map.get(&hex::encode(holder)) {
        Some(p) if p.parked_now => {
            r#"<span class="status-dot live"></span>waiting at the edge now"#.to_string()
        }
        Some(p) => format!(r#"<span class="status-dot off"></span>{}"#, ago(p.last_seen_secs_ago)),
        None => r#"<span class="status-dot off"></span>not seen by this edge"#.to_string(),
    }
}

/// The verdict the page prints for a member's report, with the CSS class of its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqVerdict {
    /// No report stored.
    NoReport,
    /// The report is older than [`REPORT_FRESH_SECS`].
    Stale,
    /// Reports another end-to-end suite than `ct-e2e/1`.
    WrongSuite,
    /// `ct-e2e/1` end to end, but a policy check of the profile is reported off.
    PolicyOff,
    /// `ct-e2e/1` end to end; the hop to the edge is classical or unknown.
    HopClassical,
    /// `ct-e2e/1` end to end, hybrid hop, edge CA pinned, revocation required.
    Hybrid,
}

fn pq_verdict(report: Option<&ReportView>, now: u64) -> PqVerdict {
    let Some(r) = report else { return PqVerdict::NoReport };
    if now.saturating_sub(r.received_at) > REPORT_FRESH_SECS {
        return PqVerdict::Stale;
    }
    if r.suite != ct_common::ctwrap::e2e::SUITE_NAME {
        return PqVerdict::WrongSuite;
    }
    if !r.edge_ca_pinned || !r.revocation_required {
        return PqVerdict::PolicyOff;
    }
    if r.hop != "hybrid" {
        return PqVerdict::HopClassical;
    }
    PqVerdict::Hybrid
}

/// The "post-quantum status" cell: the verdict, then exactly what was reported.
fn pq_cell(report: Option<&ReportView>, now: u64) -> String {
    let verdict = pq_verdict(report, now);
    let Some(r) = report else {
        return r#"<span class="help">no report from this member yet</span>"#.to_string();
    };
    let (class, headline) = match verdict {
        PqVerdict::Hybrid => ("tier-gruen", "hybrid end to end and to the edge"),
        PqVerdict::HopClassical => ("tier-gelb", "hybrid end to end; hop to the edge not hybrid"),
        PqVerdict::PolicyOff => ("tier-rot", "a required check is reported off"),
        PqVerdict::WrongSuite => ("tier-rot", "not the required suite"),
        PqVerdict::Stale => ("tier-gelb", "report is stale"),
        PqVerdict::NoReport => ("tier-gelb", "no report"),
    };
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    format!(
        r#"<span class="tier {class}"><span class="tier-dot"></span>{headline}</span>
<span class="help">reported {age} by <code>{role}</code> {version}: suite {suite}, edge hop {hop}, edge CA pinned {pinned}, revocation required {revocation}, {sessions} session(s) up{last}</span>"#,
        age = ago(now.saturating_sub(r.received_at)),
        role = escape(&r.role),
        version = escape(&r.agent_version),
        suite = escape(&r.suite),
        hop = escape(&r.hop),
        pinned = yes_no(r.edge_ca_pinned),
        revocation = yes_no(r.revocation_required),
        sessions = r.sessions,
        last = if r.last_session_at == 0 {
            String::new()
        } else {
            format!(", last session started {} UTC", utc_ymd_hm(i64::try_from(r.last_session_at).unwrap_or(i64::MAX)))
        },
    )
}

fn member_row(
    channel_hex: &str,
    provider: &[u8; 32],
    m: &WrapMemberRow,
    presence: Option<&HashMap<String, Presence>>,
    now: u64,
) -> String {
    let holder_hex = hex::encode(&m.holder);
    let report = m.report.as_ref().and_then(|(bytes, at)| report_view(bytes, *at));
    let who = if &m.holder == provider {
        "provider".to_string()
    } else {
        m.label.as_deref().map(escape).unwrap_or_else(|| "user".to_string())
    };
    let grant = match (m.grant_digest, m.grant_expires_at) {
        (Some(_), Some(exp)) if exp <= now => r#"<span class="tier tier-rot">grant expired</span>"#.to_string(),
        (Some(_), Some(exp)) => format!("until {} UTC", utc_ymd_hm(i64::try_from(exp).unwrap_or(i64::MAX))),
        // A member row without a grant v2: nobody can join with it. Shown, so that a row
        // that did not come through this service's own flow is visible to the owner.
        _ => r#"<span class="tier tier-rot">no grant: cannot connect</span>"#.to_string(),
    };
    format!(
        r#"<tr><td><strong>{who}</strong><br><code title="{holder_hex}">{short}</code></td><td>{presence}</td><td style="white-space:normal">{pq}</td><td>{grant}</td><td><form class="inline" method="post" action="/portal/services/{channel_hex}/members/{holder_hex}/revoke" onsubmit="return confirm('Revoke this member? Its sessions end and it cannot reconnect.')"><button class="danger" type="submit">Revoke</button></form></td></tr>"#,
        short = short_hex(&m.holder),
        presence = presence_cell(presence, &m.holder),
        pq = pq_cell(report.as_ref(), now),
    )
}

fn invitation_row(channel_hex: &str, i: &OpenInvitationRow) -> String {
    let commit_hex = hex::encode(&i.seed_commit);
    format!(
        r#"<tr><td>{label}</td><td>{redeem_by} UTC</td><td>{pending}</td><td><form class="inline" method="post" action="/portal/services/{channel_hex}/invitations/{commit_hex}/withdraw"><button class="sec" type="submit">Withdraw</button></form></td></tr>"#,
        label = i.label.as_deref().map(escape).unwrap_or_else(|| "(no label)".to_string()),
        redeem_by = utc_ymd_hm(i64::try_from(i.redeem_by).unwrap_or(i64::MAX)),
        pending = if i.pending == 0 { "not used yet".to_string() } else { format!("{} request(s) waiting for the provider", i.pending) },
    )
}

fn policy_line(policy: PolicyFlags) -> String {
    let mut parts = Vec::new();
    if policy.has(PolicyFlags::PQ_REQUIRED) {
        parts.push("post-quantum required");
    }
    if policy.has(PolicyFlags::REVOCATION_REQUIRED) {
        parts.push("revocation checks required");
    }
    if policy.has(PolicyFlags::EDGE_CA_PIN_REQUIRED) {
        parts.push("edge CA pinned");
    }
    if policy.has(PolicyFlags::CONFIRM_MEMBERS) {
        parts.push("provider confirms each new member");
    }
    parts.join(", ")
}

async fn service_page(State(st): State<ServicesState>, headers: HeaderMap, Path(channel_hex): Path<String>) -> Response {
    let Some(claims) = crate::portal::session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let Some(channel) = hex::decode_32(&channel_hex).map(ChannelId) else {
        return not_found();
    };
    if !unlocked(&st, &headers, &claims.subject, &channel) {
        return not_found();
    }
    // Owner-scoped: a channel of another account answers exactly like one that does not exist.
    let members = match st.channels.wrap_members(&channel, &claims.subject) {
        Ok(Some(m)) => m,
        Ok(None) => return not_found(),
        Err(e) => return internal("service members", e),
    };
    let row = match st.channels.wrap_channel(&channel) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(),
        Err(e) => return internal("service manifest", e),
    };
    let manifest = match WrapManifest::decode(&row.manifest) {
        Ok(m) => m,
        Err(e) => return internal("service manifest decode", e),
    };
    let now = unix_now();
    let invitations = match st.channels.wrap_open_invitations(&channel, &claims.subject, now) {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => return internal("service invitations", e),
    };
    let presence = edge_presence(st.edge_admin.as_ref(), &channel).await;
    let channel_hex = hex::encode(&channel.0);
    let body = service_html(&channel_hex, &channel, &manifest, row.serial, &members, &invitations, presence.as_ref(), now);
    Html(page("Service", &body, claims.email.as_deref())).into_response()
}

#[allow(clippy::too_many_arguments)]
fn service_html(
    channel_hex: &str,
    channel: &ChannelId,
    manifest: &WrapManifest,
    serial: u64,
    members: &[WrapMemberRow],
    invitations: &[OpenInvitationRow],
    presence: Option<&HashMap<String, Presence>>,
    now: u64,
) -> String {
    let provider = manifest.descriptor.holder;
    let member_rows: String =
        members.iter().map(|m| member_row(channel_hex, &provider, m, presence, now)).collect();
    let members_table = if members.is_empty() {
        r#"<p class="help">No members. The provider's <code>ct-agent expose</code> registers itself and every user it issues a grant to.</p>"#.to_string()
    } else {
        format!(
            r#"<table class="history"><thead><tr><th>Member</th><th>Last connection (seen by the edge)</th><th>Post-quantum status (reported by the member)</th><th>Grant</th><th></th></tr></thead><tbody>{member_rows}</tbody></table>
<p class="help">The status column is each member's own signed statement about itself; this page cannot verify it. It is not what enforces the encryption: both ends refuse any session that is not hybrid end to end.</p>"#
        )
    };
    let invitation_rows: String = invitations.iter().map(|i| invitation_row(channel_hex, i)).collect();
    let invitations_table = if invitations.is_empty() {
        r#"<p class="help">No open invitations. The provider creates one with <code>ct-agent expose invite</code>; each is good for one member.</p>"#.to_string()
    } else {
        format!(
            r#"<table class="history"><thead><tr><th>For</th><th>Redeem by</th><th>State</th><th></th></tr></thead><tbody>{invitation_rows}</tbody></table>"#
        )
    };
    format!(
        r#"<h1>Service {fp}</h1>
<div class="row"><span class="k">Channel id</span><span class="v"><code>{channel_hex}</code></span></div>
<div class="row"><span class="k">Profile</span><span class="v">legacy-forward, suite {suite}</span></div>
<div class="row"><span class="k">Policy</span><span class="v">{policy}</span></div>
<div class="row"><span class="k">Offers</span><span class="v">{services}</span></div>
<div class="row"><span class="k">Edges</span><span class="v">{edges}</span></div>
<div class="row"><span class="k">Manifest</span><span class="v">serial {serial}, signed by the provider's operator key</span></div>
<p class="help">The channel id is the fingerprint of the provider's keys and of this policy. Users compare <strong>{fp}</strong> with what the provider told them; nothing this control plane stores can change it.</p>
<h2>Members</h2>
{members_table}
<h2>Open invitations</h2>
{invitations_table}
<p><a class="btn sec" href="/portal/services">All services</a></p>"#,
        fp = escape(&short_fingerprint(channel)),
        suite = ct_common::ctwrap::e2e::SUITE_NAME,
        policy = policy_line(manifest.descriptor.policy),
        services = services_inline(manifest),
        edges = if manifest.body.edges.is_empty() {
            "none listed".to_string()
        } else {
            manifest.body.edges.iter().map(|e| format!("<code>{}</code>", escape(e))).collect::<Vec<_>>().join(", ")
        },
    )
}

async fn revoke_route(
    State(st): State<ServicesState>,
    headers: HeaderMap,
    Path((channel_hex, holder_hex)): Path<(String, String)>,
) -> Response {
    if !crate::service::is_same_origin_request(&headers) {
        return cross_origin();
    }
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let (Some(channel), Some(holder)) = (hex::decode_32(&channel_hex).map(ChannelId), hex::decode_32(&holder_hex))
    else {
        return not_found();
    };
    if !unlocked(&st, &headers, &subject, &channel) {
        return not_found();
    }
    match st.channels.wrap_revoke_member(&channel, &subject, &holder, unix_now()) {
        Ok(Some(digest)) => {
            eprintln!(
                "ct-cp: wrap_member_revoked channel={} holder={} grant={} via portal",
                hex::encode(&channel.0),
                hex::encode(&holder),
                digest.map(|d| hex::encode(&d)).unwrap_or_else(|| "none".to_string())
            );
            Redirect::to(&format!("/portal/services/{}", hex::encode(&channel.0))).into_response()
        }
        Ok(None) => not_found(),
        Err(e) => internal("service revoke", e),
    }
}

async fn withdraw_route(
    State(st): State<ServicesState>,
    headers: HeaderMap,
    Path((channel_hex, commit_hex)): Path<(String, String)>,
) -> Response {
    if !crate::service::is_same_origin_request(&headers) {
        return cross_origin();
    }
    let Some(subject) = crate::portal::session_subject_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let (Some(channel), Some(commit)) = (hex::decode_32(&channel_hex).map(ChannelId), hex::decode_32(&commit_hex))
    else {
        return not_found();
    };
    if !unlocked(&st, &headers, &subject, &channel) {
        return not_found();
    }
    match st.channels.wrap_withdraw_invitation(&channel, &subject, &commit, unix_now()) {
        Ok(Some(true)) => Redirect::to(&format!("/portal/services/{}", hex::encode(&channel.0))).into_response(),
        Ok(Some(false)) | Ok(None) => not_found(),
        Err(e) => internal("service withdraw", e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portal::sign_session_with_email_for_test;
    use crate::wrap::test_support::Fixture;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    const KEY: &[u8] = b"portal-services-test-session-key";

    fn cookie(subject: &str) -> String {
        format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, subject, &format!("{subject}@example.org")))
    }

    /// The session of `subject` together with the unlock cookie of the fixture's service, as
    /// the browser holds them after a pass was handed in.
    fn open(subject: &str, fx: &Fixture) -> String {
        let token = crate::wrap::portal_pass_token(KEY, 'c', &fx.channel(), subject, unix_now() + 600);
        format!("{}; {}={token}", cookie(subject), unlock_cookie_name(&fx.channel()))
    }

    async fn get_page(app: &Router, path: &str, cookies: Option<&str>) -> (StatusCode, String) {
        let mut req = Request::get(path);
        if let Some(c) = cookies {
            req = req.header("cookie", c);
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        (status, body)
    }

    async fn post_form(app: &Router, path: &str, cookies: Option<&str>) -> (StatusCode, Option<String>) {
        let mut req = Request::post(path);
        if let Some(c) = cookies {
            req = req.header("cookie", c);
        }
        let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        (resp.status(), resp.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string))
    }

    #[test]
    fn ago_and_short_hex_read_well() {
        assert_eq!(ago(0), "just now");
        assert_eq!(ago(59), "just now");
        assert_eq!(ago(60), "1 min ago");
        assert_eq!(ago(3_599), "59 min ago");
        assert_eq!(ago(7_200), "2 h ago");
        assert_eq!(ago(3 * 86_400 + 5), "3 d ago");
        assert_eq!(short_hex(&[0xab; 32]), "abababab…abababab");
    }

    fn view(suite: &str, hop: &str, pinned: bool, revocation: bool, received_at: u64) -> ReportView {
        ReportView {
            role: "wrap".into(),
            suite: suite.into(),
            hop: hop.into(),
            edge_ca_pinned: pinned,
            revocation_required: revocation,
            sessions: 1,
            last_session_at: 0,
            reported_at: received_at,
            received_at,
            agent_version: "0.9.0".into(),
        }
    }

    #[test]
    fn the_verdict_is_green_only_for_a_fresh_report_of_the_full_profile() {
        let now = 10_000;
        assert_eq!(pq_verdict(None, now), PqVerdict::NoReport);
        assert_eq!(pq_verdict(Some(&view("ct-e2e/1", "hybrid", true, true, now - 5)), now), PqVerdict::Hybrid);
        assert_eq!(
            pq_verdict(Some(&view("ct-e2e/1", "hybrid", true, true, now - REPORT_FRESH_SECS - 1)), now),
            PqVerdict::Stale
        );
        assert_eq!(pq_verdict(Some(&view("unknown (9)", "hybrid", true, true, now)), now), PqVerdict::WrongSuite);
        assert_eq!(pq_verdict(Some(&view("ct-e2e/1", "hybrid", false, true, now)), now), PqVerdict::PolicyOff);
        assert_eq!(pq_verdict(Some(&view("ct-e2e/1", "hybrid", true, false, now)), now), PqVerdict::PolicyOff);
        assert_eq!(pq_verdict(Some(&view("ct-e2e/1", "classical", true, true, now)), now), PqVerdict::HopClassical);
        assert_eq!(pq_verdict(Some(&view("ct-e2e/1", "unknown", true, true, now)), now), PqVerdict::HopClassical);
    }

    #[test]
    fn the_presence_cell_tells_unknown_from_never() {
        let h = [7u8; 32];
        assert!(presence_cell(None, &h).contains("edge not reachable"));
        let mut map = HashMap::new();
        assert!(presence_cell(Some(&map), &h).contains("not seen by this edge"));
        map.insert(hex::encode(&h), Presence { parked_now: false, last_seen_secs_ago: 125 });
        assert!(presence_cell(Some(&map), &h).contains("2 min ago"));
        map.insert(hex::encode(&h), Presence { parked_now: true, last_seen_secs_ago: 0 });
        assert!(presence_cell(Some(&map), &h).contains("waiting at the edge now"));
    }

    #[tokio::test]
    async fn the_pages_need_a_session_and_show_only_the_owners_services() {
        let fx = Fixture::new(0x41, "alice");
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let channel_hex = hex::encode(&fx.channel().0);

        let resp = app.clone().oneshot(Request::get("/portal/services").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "logged out: bounced to the login");
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");

        let (status, body) = get_page(&app, "/portal/services", Some(&open("alice", &fx))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&short_fingerprint(&fx.channel())), "the owner sees the service");
        assert!(body.contains("<code>ssh</code> (tcp/2222)"), "and what it offers: {body}");

        let (status, body) = get_page(&app, "/portal/services", Some(&open("mallory", &fx))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains(&short_fingerprint(&fx.channel())), "another account does not");
        assert!(body.contains("No services yet"));

        let (status, _) = get_page(&app, &format!("/portal/services/{channel_hex}"), Some(&open("mallory", &fx))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "nor the detail page");
        let (status, _) = get_page(&app, "/portal/services/zz", Some(&open("alice", &fx))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_service_page_shows_members_reports_and_invitations_and_revokes() {
        let fx = Fixture::new(0x42, "alice");
        let now = unix_now();
        let provider = fx.add_provider(now);
        let (user, commit) = fx.invite_and_issue(0x51, Some("Bob <laptop>"), now);
        let open_commit = fx.invite(Some("Carol"), now);
        fx.report(&user, ct_common::ctwrap::report::HopKex::Hybrid, now);

        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let channel_hex = hex::encode(&fx.channel().0);
        let path = format!("/portal/services/{channel_hex}");
        let (status, body) = get_page(&app, &path, Some(&open("alice", &fx))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<strong>provider</strong>"), "the provider's own membership");
        assert!(body.contains("Bob &lt;laptop&gt;"), "labels are escaped: {body}");
        assert!(!body.contains("Bob <laptop>"));
        assert!(body.contains("hybrid end to end and to the edge"), "the user's report");
        assert!(body.contains("no report from this member yet"), "the provider has not reported");
        assert!(body.contains("edge not reachable"), "no edge admin API configured: said, not guessed");
        assert!(body.contains("reported by the member"), "the column says whose statement it is");
        assert!(body.contains("Carol"), "the open invitation");
        assert!(!body.contains(&hex::encode(&commit)), "a redeemed invitation is not open");
        assert!(body.contains("post-quantum required, revocation checks required, edge CA pinned"));

        // Another account can do neither action.
        let user_hex = hex::encode(&user.verifying_key().to_bytes());
        let revoke = format!("{path}/members/{user_hex}/revoke");
        let withdraw = format!("{path}/invitations/{}/withdraw", hex::encode(&open_commit));
        assert_eq!(post_form(&app, &revoke, Some(&open("mallory", &fx))).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&app, &withdraw, Some(&open("mallory", &fx))).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&app, &revoke, None).await, (StatusCode::SEE_OTHER, Some("/portal".to_string())));
        assert!(fx.channels.is_member(&fx.channel(), &user.verifying_key().to_bytes()).unwrap());

        // The owner revokes the user: gone from the members, grant on the revocation list.
        let digest = fx.grant_digest(&user.verifying_key().to_bytes()).expect("grant stored");
        assert_eq!(post_form(&app, &revoke, Some(&open("alice", &fx))).await, (StatusCode::SEE_OTHER, Some(path.clone())));
        assert!(!fx.channels.is_member(&fx.channel(), &user.verifying_key().to_bytes()).unwrap());
        assert!(fx.channels.is_grant_revoked(&fx.channel(), &digest).unwrap());
        assert!(fx.channels.is_member(&fx.channel(), &provider).unwrap(), "nobody else is touched");

        assert_eq!(post_form(&app, &withdraw, Some(&open("alice", &fx))).await, (StatusCode::SEE_OTHER, Some(path.clone())));
        let (_, body) = get_page(&app, &path, Some(&open("alice", &fx))).await;
        assert!(!body.contains("Carol"), "the withdrawn invitation is gone");
        assert!(!body.contains("Bob"), "and so is the revoked member");
    }

    #[tokio::test]
    async fn a_member_row_without_a_grant_is_shown_as_unable_to_connect() {
        // G20 from the owner's chair: a row written into the database by hand shows up
        // and is marked for what it is.
        let fx = Fixture::new(0x43, "alice");
        let injected = [0xEE; 32];
        fx.inject_member_row(&injected);
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let (status, body) =
            get_page(&app, &format!("/portal/services/{}", hex::encode(&fx.channel().0)), Some(&open("alice", &fx))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&short_hex(&injected)));
        assert!(body.contains("no grant: cannot connect"));
    }

    /// Decision 30: a session is an OIDC login, and an OIDC token is an RS256 signature. A
    /// session alone lists nothing, shows nothing and ends nothing.
    #[tokio::test]
    async fn a_session_alone_lists_shows_and_revokes_nothing() {
        let fx = Fixture::new(0x44, "alice");
        let now = unix_now();
        let (user, _) = fx.invite_and_issue(0x52, Some("Bob"), now);
        let open_commit = fx.invite(Some("Carol"), now);
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let channel_hex = hex::encode(&fx.channel().0);
        let path = format!("/portal/services/{channel_hex}");
        let session = cookie("alice");

        let (status, body) = get_page(&app, "/portal/services", Some(&session)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!body.contains(&short_fingerprint(&fx.channel())), "the list names no service: {body}");
        assert!(!body.contains(&channel_hex));
        assert!(body.contains("1 service of this account is locked"), "it says why: {body}");
        assert!(body.contains("ct-agent expose portal-pass"));

        let (status, body) = get_page(&app, &path, Some(&session)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(!body.contains("Bob"));
        let (_, no_such) = get_page(&app, &format!("/portal/services/{}", "ab".repeat(32)), Some(&session)).await;
        assert_eq!(body, no_such, "a locked service answers like one that does not exist");

        let user_pk = user.verifying_key().to_bytes();
        let revoke = format!("{path}/members/{}/revoke", hex::encode(&user_pk));
        let withdraw = format!("{path}/invitations/{}/withdraw", hex::encode(&open_commit));
        assert_eq!(post_form(&app, &revoke, Some(&session)).await.0, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&app, &withdraw, Some(&session)).await.0, StatusCode::NOT_FOUND);
        assert!(fx.channels.is_member(&fx.channel(), &user_pk).unwrap(), "nobody was revoked");
        assert_eq!(fx.channels.wrap_open_invitations(&fx.channel(), "alice", now).unwrap().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_pass_opens_one_service_for_one_account_and_nothing_else_is_a_pass() {
        let fx = Fixture::new(0x45, "alice");
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let channel = fx.channel();
        let channel_hex = hex::encode(&channel.0);
        let now = unix_now();
        let pass = crate::wrap::portal_pass_token(KEY, 'p', &channel, "alice", now + 60);

        let unlock = |pass: &str, cookies: Option<String>| {
            let app = app.clone();
            let mut req = Request::get(format!("/portal/services/unlock?pass={pass}"));
            if let Some(c) = cookies {
                req = req.header("cookie", c);
            }
            async move { app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap() }
        };

        let resp = unlock(&pass, None).await;
        assert_eq!(resp.headers().get("location").unwrap(), "/portal", "no session: the login first");
        assert!(resp.headers().get("set-cookie").is_none());

        for (what, bad_pass, subject) in [
            ("another account's session", pass.clone(), "mallory"),
            ("an expired pass", crate::wrap::portal_pass_token(KEY, 'p', &channel, "alice", now - 1), "alice"),
            ("a cookie token handed in as a pass", crate::wrap::portal_pass_token(KEY, 'c', &channel, "alice", now + 60), "alice"),
            ("a pass under another key", crate::wrap::portal_pass_token(b"other-key", 'p', &channel, "alice", now + 60), "alice"),
            ("a pass with a later expiry written in", pass.replace(&format!(".{}.", now + 60), &format!(".{}.", now + 6000)), "alice"),
        ] {
            let resp = unlock(&bad_pass, Some(cookie(subject))).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{what}");
            assert!(resp.headers().get("set-cookie").is_none(), "{what}");
        }

        let resp = unlock(&pass, Some(cookie("alice"))).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap().to_str().unwrap(), format!("/portal/services/{channel_hex}"));
        let set = resp.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
        assert!(set.contains("HttpOnly; Secure; SameSite=Lax") && set.contains("Path=/portal/services"), "{set}");
        let unlock_cookie = set.split(';').next().unwrap().to_string();

        let cookies = format!("{}; {unlock_cookie}", cookie("alice"));
        let (status, body) = get_page(&app, &format!("/portal/services/{channel_hex}"), Some(&cookies)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, list) = get_page(&app, "/portal/services", Some(&cookies)).await;
        assert!(list.contains(&short_fingerprint(&channel)));

        // The cookie is bound to the account and to the service.
        let stolen = format!("{}; {unlock_cookie}", cookie("mallory"));
        assert_eq!(get_page(&app, &format!("/portal/services/{channel_hex}"), Some(&stolen)).await.0, StatusCode::NOT_FOUND);
        // The pass itself is not the cookie.
        let pass_as_cookie = format!("{}; {}={pass}", cookie("alice"), unlock_cookie_name(&channel));
        assert_eq!(
            get_page(&app, &format!("/portal/services/{channel_hex}"), Some(&pass_as_cookie)).await.0,
            StatusCode::NOT_FOUND
        );
    }
    async fn post_with(app: &Router, path: &str, headers: &[(&str, &str)], body: &str) -> Response {
        let mut req = Request::post(path).header("content-type", "application/x-www-form-urlencoded");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap()
    }

    /// #1185: revoke and withdraw refuse a request the browser marks as cross-origin, on
    /// their own, without the control plane's outer CSRF layer.
    #[tokio::test]
    async fn revoke_and_withdraw_refuse_a_cross_origin_request() {
        let fx = Fixture::new(0x46, "alice");
        let now = unix_now();
        let (user, _) = fx.invite_and_issue(0x53, Some("Bob"), now);
        let open_commit = fx.invite(Some("Carol"), now);
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let path = format!("/portal/services/{}", hex::encode(&fx.channel().0));
        let user_pk = user.verifying_key().to_bytes();
        let revoke = format!("{path}/members/{}/revoke", hex::encode(&user_pk));
        let withdraw = format!("{path}/invitations/{}/withdraw", hex::encode(&open_commit));
        let cookies = open("alice", &fx);

        for target in [&revoke, &withdraw] {
            for cross in [
                vec![("sec-fetch-site", "cross-site")],
                vec![("sec-fetch-site", "same-site")],
                vec![("origin", "https://evil.example"), ("host", "cp.example")],
            ] {
                let mut headers = vec![("cookie", cookies.as_str())];
                headers.extend(cross.iter().copied());
                let resp = post_with(&app, target, &headers, "").await;
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{target} {cross:?}");
            }
        }
        assert!(fx.channels.is_member(&fx.channel(), &user_pk).unwrap(), "nobody was revoked");
        assert_eq!(fx.channels.wrap_open_invitations(&fx.channel(), "alice", now).unwrap().unwrap().len(), 1);

        // The same requests from the portal's own page go through.
        let same = [("cookie", cookies.as_str()), ("sec-fetch-site", "same-origin")];
        assert_eq!(post_with(&app, &revoke, &same, "").await.status(), StatusCode::SEE_OTHER);
        assert_eq!(post_with(&app, &withdraw, &same, "").await.status(), StatusCode::SEE_OTHER);
        assert!(!fx.channels.is_member(&fx.channel(), &user_pk).unwrap());
    }

    /// #1185: the pass can be handed in without ever standing in a URL the server sees: the
    /// link carries it in the fragment, the page posts it.
    #[tokio::test]
    async fn a_pass_is_handed_in_by_post_and_the_unlock_page_carries_none() {
        let fx = Fixture::new(0x47, "alice");
        let app = services_portal_router(KEY, fx.channels.clone(), None);
        let channel = fx.channel();
        let channel_hex = hex::encode(&channel.0);
        let pass = crate::wrap::portal_pass_token(KEY, 'p', &channel, "alice", unix_now() + 60);
        let session = cookie("alice");

        // What the browser requests for `/portal/services/unlock#pass=...`: no pass at all.
        let resp = app
            .clone()
            .oneshot(Request::get("/portal/services/unlock").header("cookie", &session).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("set-cookie").is_none());
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let body = String::from_utf8(to_bytes(resp.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(body.contains(r#"<form method="post" action="/portal/services/unlock""#), "{body}");
        assert!(body.contains("location.hash") && body.contains("history.replaceState"), "{body}");

        // A cross-origin post of a pass is refused and sets nothing.
        let form = format!("pass={pass}");
        let resp = post_with(&app, "/portal/services/unlock", &[("cookie", &session), ("sec-fetch-site", "cross-site")], &form).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("set-cookie").is_none());
        // Without a session: the login first.
        let resp = post_with(&app, "/portal/services/unlock", &[("sec-fetch-site", "same-origin")], &form).await;
        assert_eq!(resp.headers().get("location").unwrap(), "/portal");
        // Another account's session, or a pass that is none.
        let mallory = cookie("mallory");
        for (who, body) in [(mallory.as_str(), form.as_str()), (session.as_str(), "pass=p.00.1.00"), (session.as_str(), "pass=")] {
            let resp = post_with(&app, "/portal/services/unlock", &[("cookie", who), ("sec-fetch-site", "same-origin")], body).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{body}");
            assert!(resp.headers().get("set-cookie").is_none());
        }

        // The owner's browser posts it: the service opens.
        let resp = post_with(&app, "/portal/services/unlock", &[("cookie", &session), ("sec-fetch-site", "same-origin")], &form).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap().to_str().unwrap(), format!("/portal/services/{channel_hex}"));
        let set = resp.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
        let cookies = format!("{session}; {}", set.split(';').next().unwrap());
        assert_eq!(get_page(&app, &format!("/portal/services/{channel_hex}"), Some(&cookies)).await.0, StatusCode::OK);
    }
}
