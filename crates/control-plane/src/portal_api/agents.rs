//! #859 (rest of #514): `GET /portal/agents` -- the logged-in account's agent identities
//! (the holders it claimed on channels through the portal) and their grants, in one place.
//!
//! First stage, deliberately read-only: **display and re-fetch of grants**. There is no key
//! generation here (the private halves of holder and Noise keys are created and kept by the
//! agent / the claim page's in-browser WASM; the platform never receives one), no new
//! identity lifecycle and no new authorization rule. Everything shown is public data: ids,
//! public keys, claim time and the decoded claims of the owner-signed grant.
//!
//! The page reuses existing routes only:
//! * session gate: [`session_claims_for`], same as [`channels_page`] (no session -> redirect
//!   to `/portal`);
//! * re-fetch: the browser calls the existing `GET /portal/channels/:channel/grant`
//!   ([`fetch_deposited_grant`], session-bound, resolved through the caller's own claims);
//! * revocation and roster stay where they are -- owner-scoped on the channel's manage page,
//!   which this page links to for the channels the caller owns. There is no member-scoped
//!   revoke route in the backend, so none is offered here.
//!
//! State-changing requests do not exist on this page; the cookie-CSRF guard for `/portal/*`
//! writes (`reject_cross_site_cookie_writes`) stays in front of the other portal routes.

use super::*;
use crate::storage::ClaimedIdentity;
use ct_common::channel::{ChannelId, Direction, Rights, SignedChannelGrant};

/// What the page can say about one identity's grant. Pure data, so the rendering is testable.
#[derive(Debug, PartialEq, Eq)]
enum GrantState {
    /// The owner has not deposited a grant yet.
    Waiting,
    /// Deposited, verifies structurally, not expired, not on the revocation list.
    Active { direction: &'static str, rights: &'static str, delegable: bool, expires_at: u64 },
    Expired { expires_at: u64 },
    Revoked,
    /// Stored bytes that do not decode as a grant (should not happen; shown, not hidden).
    Unreadable,
}

fn grant_state(channels: &crate::storage::SqliteChannelStore, id: &ClaimedIdentity, now: u64) -> GrantState {
    let Some(hex_str) = id.grant_hex.as_deref() else { return GrantState::Waiting };
    let Some(signed) = hex_decode(hex_str).and_then(|b| SignedChannelGrant::decode(&b).ok()) else {
        return GrantState::Unreadable;
    };
    // A grant that is on the revocation list is reported as revoked even when it has
    // expired in the meantime; an unknown revocation state falls back to "not revoked" only
    // because the edge verifier, not this page, is the authority.
    if channels.is_grant_revoked(&id.channel, &signed.digest()).unwrap_or(false) {
        return GrantState::Revoked;
    }
    let g = &signed.grant;
    if g.expires_at <= now {
        return GrantState::Expired { expires_at: g.expires_at };
    }
    GrantState::Active {
        direction: match g.direction {
            Direction::Initiate => "initiate",
            Direction::Accept => "accept",
            Direction::Both => "both",
        },
        rights: match g.rights {
            Rights::Read => "r",
            Rights::Write => "w",
            Rights::ReadWrite => "rw",
        },
        delegable: g.delegable,
        expires_at: g.expires_at,
    }
}

fn grant_state_html(s: &GrantState) -> String {
    match s {
        GrantState::Waiting => r#"<span class="tier" style="color:#f0c674">Waiting for your channel owner's grant</span>"#.into(),
        GrantState::Active { direction, rights, delegable, expires_at } => format!(
            r#"<span class="tier" style="color:#3fb950">Active</span> direction <code>{}</code>, rights <code>{}</code>{}, expires (unix) <code>{expires_at}</code>"#,
            escape(direction),
            escape(rights),
            if *delegable { ", delegable" } else { "" },
        ),
        GrantState::Expired { expires_at } => {
            format!(r#"<span class="tier" style="color:#f85149">Expired</span> (unix <code>{expires_at}</code>) -- ask the channel owner to deposit a new one"#)
        }
        GrantState::Revoked => r#"<span class="tier" style="color:#f85149">Revoked</span> -- ask the channel owner to deposit a new one"#.into(),
        GrantState::Unreadable => r#"<span class="tier" style="color:#f85149">Stored grant is unreadable</span>"#.into(),
    }
}

fn identity_row_html(id: &ClaimedIdentity, state: &GrantState) -> String {
    let channel_hex = hex(&id.channel.0);
    let holder_hex = hex(&id.holder);
    let noise = id.noise_pubkey.map(|n| hex(&n)).unwrap_or_else(|| "(none recorded)".to_string());
    // Re-fetch only makes sense once there is something deposited; the button is still
    // rendered for the waiting state so a member can poll without reloading the page.
    format!(
        r#"<div class="card-block" data-channel="{ch}" data-holder="{hd}">
<div class="row"><span class="k">Channel</span><span class="v"><code>{ch}</code> <a class="btn sec" href="/portal/channels/{ch}/claim">Open</a></span></div>
<div class="row"><span class="k">Holder (public key)</span><span class="v"><code>{hd}</code></span></div>
<div class="row"><span class="k">Noise (public key)</span><span class="v"><code>{nz}</code></span></div>
<div class="row"><span class="k">Claimed (unix)</span><span class="v"><code>{at}</code></span></div>
<div class="row"><span class="k">Grant</span><span class="v">{st}</span></div>
<div><button class="btn sec refetch-grant" type="button" data-channel="{ch}" data-holder="{hd}">Re-fetch grant</button>
<pre class="grant-out" hidden></pre></div>
</div>"#,
        ch = escape(&channel_hex),
        hd = escape(&holder_hex),
        nz = escape(&noise),
        at = id.claimed_at,
        st = grant_state_html(state),
    )
}

fn owned_links_html(owned: &[ChannelId]) -> String {
    if owned.is_empty() {
        return r#"<p class="help">You don't own any channels.</p>"#.to_string();
    }
    owned
        .iter()
        .map(|c| {
            let h = escape(&hex(&c.0));
            format!(r#"<div class="row"><span class="v"><code>{h}</code></span><span><a class="btn sec" href="/portal/channels/{h}/manage">Roster &amp; revocation</a></span></div>"#)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The re-fetch glue: one delegated click handler, `fetch` of the existing same-origin
/// endpoint, output via `textContent` (never `innerHTML`), so nothing from the response is
/// interpreted as markup. Only the grant of the clicked holder is shown.
const SCRIPT: &str = r#"<script>
document.addEventListener('click', async (ev) => {
  const btn = ev.target.closest('.refetch-grant');
  if (!btn) return;
  const out = btn.parentElement.querySelector('.grant-out');
  out.hidden = false;
  out.textContent = 'Fetching...';
  try {
    const r = await fetch('/portal/channels/' + encodeURIComponent(btn.dataset.channel) + '/grant', { credentials: 'same-origin' });
    if (!r.ok) { out.textContent = 'Not available (HTTP ' + r.status + ').'; return; }
    const j = await r.json();
    const mine = (j.identities || []).find((i) => i.holder === btn.dataset.holder);
    out.textContent = mine && mine.grant ? mine.grant : 'No grant deposited yet for this identity.';
  } catch (e) { out.textContent = 'Fetch failed.'; }
});
</script>"#;

pub(super) fn agents_html(
    identities: &[(ClaimedIdentity, GrantState)],
    owned: &[ChannelId],
    email: Option<&str>,
) -> String {
    let rows = if identities.is_empty() {
        r#"<p class="help">No claimed agent identities yet. Claim a channel membership from a channel invitation on
the <a href="/portal/channels">Channels</a> page; the identity then shows up here together with its grant.</p>"#
            .to_string()
    } else {
        identities.iter().map(|(i, s)| identity_row_html(i, s)).collect::<Vec<_>>().join("\n")
    };
    let body = format!(
        r#"<h1>Your agents</h1>
<p class="help">Agent identities your account claimed on channels, with the signed grants your channel owners
deposited for them. Everything here is public data: ids, public keys and grant claims. The matching
<strong>private keys never reach this server</strong> -- they are created and kept by your agent (or in your browser during
a claim) and cannot be shown or recovered here. A grant is useless without the holder's private key.</p>
<h2>Identities and grants</h2>
{rows}
<h2>Channels you own</h2>
<p class="help">Roster and revocation are owner actions and live on each channel's manage page.</p>
{owned_html}
{SCRIPT}"#,
        owned_html = owned_links_html(owned),
    );
    page("your agents", &body, email)
}

/// `GET /portal/agents`.
pub(super) async fn agents_page(State(st): State<ClaimState>, headers: HeaderMap) -> Response {
    let Some(claims) = session_claims_for(&st.session_key, &headers) else {
        return Redirect::to("/portal").into_response();
    };
    let ids = match st.channels.claimed_identities_for_subject(&claims.subject) {
        Ok(v) => v,
        Err(e) => return internal_error("agents_page/claimed_identities", e).into_response(),
    };
    let owned = match st.channels.channels_owned_by(&claims.subject) {
        Ok(v) => v,
        Err(e) => return internal_error("agents_page/channels_owned_by", e).into_response(),
    };
    let now = unix_now();
    let with_state: Vec<_> = ids
        .into_iter()
        .map(|i| {
            let s = grant_state(&st.channels, &i, now);
            (i, s)
        })
        .collect();
    Html(agents_html(&with_state, &owned, claims.email.as_deref())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portal::sign_session_with_email_for_test;
    use crate::storage::{GrantDepositOutcome, SqliteChannelStore};
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use ct_common::channel::{member_noise_attest_bytes, ChannelGrant, UnixSeconds};
    use ed25519_dalek::{Signer, SigningKey};
    use tower::ServiceExt;

    const KEY: &[u8] = b"agents-page-test-session-key-32b";

    struct Fx {
        channels: Arc<SqliteChannelStore>,
        app: Router,
    }

    fn fx() -> Fx {
        let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
        let app = channel_claim_router(
            KEY,
            channels.clone(),
            None,
            Arc::new(crate::storage::SqliteLedger::open_in_memory().unwrap()),
            "https://portal.example",
            "/nonexistent/ct-edge-ca.der",
        );
        Fx { channels, app }
    }

    fn cookie(subject: &str, email: &str) -> String {
        format!("ct_portal_session={}", sign_session_with_email_for_test(KEY, subject, email))
    }

    /// Owner registers `ch`, allow-lists `email`, and `subject` claims `holder_seed` on it.
    /// Returns (holder pubkey, noise pubkey).
    fn claim(f: &Fx, ch: &ChannelId, subject: &str, email: &str, holder_seed: u8) -> ([u8; 32], [u8; 32]) {
        assert!(f.channels.register_channel(ch, &[0x22u8; 32], "owner-x").unwrap());
        assert!(f.channels.allowlist_add(ch, "owner-x", email, 1_000).unwrap());
        let sk = SigningKey::from_bytes(&[holder_seed; 32]);
        let holder = sk.verifying_key().to_bytes();
        let noise = [holder_seed ^ 0x5a; 32];
        let att = sk.sign(&member_noise_attest_bytes(ch, &holder, &noise)).to_bytes();
        let out = f.channels.claim_via_allowlist(ch, email, &holder, &noise, &att, 2_000, Some(subject)).unwrap();
        assert_eq!(out, crate::storage::ClaimOutcome::Claimed);
        (holder, noise)
    }

    fn signed_grant_hex(ch: &ChannelId, holder: [u8; 32], expires_at: UnixSeconds) -> (String, SignedChannelGrant) {
        let g = SignedChannelGrant {
            grant: ChannelGrant { channel: *ch, holder, direction: Direction::Accept, rights: Rights::ReadWrite, delegable: false, expires_at },
            signature: [0xabu8; 64],
        };
        (hex(&g.encode()), g)
    }

    async fn get(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Option<String>, String) {
        let mut b = Request::get(path);
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        let resp = app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let loc = resp.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
        let body = String::from_utf8(to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        (status, loc, body)
    }

    #[tokio::test]
    async fn agents_page_requires_a_session() {
        let f = fx();
        let (status, loc, body) = get(&f.app, "/portal/agents", None).await;
        assert!(status.is_redirection(), "same behaviour as /portal/channels: {status}");
        assert_eq!(loc.as_deref(), Some("/portal"));
        assert!(!body.contains("Your agents"));
        let (s2, l2, _) = get(&f.app, "/portal/channels", None).await;
        assert_eq!((s2, l2.as_deref()), (status, Some("/portal")), "sibling page answers identically");
        // A forged session cookie is no session.
        let (s3, _, _) = get(&f.app, "/portal/agents", Some("ct_portal_session=forged")).await;
        assert!(s3.is_redirection());
    }

    #[tokio::test]
    async fn agents_page_lists_only_the_callers_own_identities() {
        let f = fx();
        let ch_a = ChannelId([0x61u8; 32]);
        let ch_b = ChannelId([0x62u8; 32]);
        let (holder_a, noise_a) = claim(&f, &ch_a, "subj-alice", "alice@example.com", 0xc1);
        let (holder_b, noise_b) = claim(&f, &ch_b, "subj-bob", "bob@example.com", 0xc2);

        let (status, _, html) = get(&f.app, "/portal/agents", Some(&cookie("subj-alice", "alice@example.com"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(&hex(&holder_a)) && html.contains(&hex(&noise_a)) && html.contains(&hex(&ch_a.0)));
        assert!(!html.contains(&hex(&holder_b)), "bob's holder key is not visible to alice");
        assert!(!html.contains(&hex(&noise_b)));
        assert!(!html.contains(&hex(&ch_b.0)), "bob's channel is not visible to alice");

        let (_, _, html_b) = get(&f.app, "/portal/agents", Some(&cookie("subj-bob", "bob@example.com"))).await;
        assert!(html_b.contains(&hex(&holder_b)) && !html_b.contains(&hex(&holder_a)));

        // A third account sees the empty state, not anyone's data.
        let (_, _, html_c) = get(&f.app, "/portal/agents", Some(&cookie("subj-carol", "carol@example.com"))).await;
        assert!(html_c.contains("No claimed agent identities yet"));
        assert!(!html_c.contains(&hex(&holder_a)) && !html_c.contains(&hex(&holder_b)));
    }

    #[tokio::test]
    async fn agents_page_shows_grant_state_and_never_private_key_material() {
        let f = fx();
        let ch = ChannelId([0x63u8; 32]);
        let seed = 0xc3u8;
        let (holder, _) = claim(&f, &ch, "subj-alice", "alice@example.com", seed);
        let ck = cookie("subj-alice", "alice@example.com");

        let (_, _, waiting) = get(&f.app, "/portal/agents", Some(&ck)).await;
        assert!(waiting.contains("Waiting for your channel owner"));

        let far = unix_now() + 86_400;
        let (grant_hex, signed) = signed_grant_hex(&ch, holder, far);
        assert_eq!(f.channels.deposit_grant(&ch, "owner-x", &holder, &grant_hex, 3_000).unwrap(), GrantDepositOutcome::Deposited);
        let (_, _, active) = get(&f.app, "/portal/agents", Some(&ck)).await;
        assert!(active.contains("Active") && active.contains("<code>accept</code>") && active.contains("<code>rw</code>"));
        assert!(!active.contains(&grant_hex), "the page renders claims, the grant bytes only come through the re-fetch");

        // Public data only: neither the holder's private seed (hex), nor any key-ish marker.
        let seed_hex = hex(&[seed; 32]);
        for html in [&waiting, &active] {
            assert!(!html.contains(&seed_hex), "private seed must never be rendered");
            assert!(!html.contains("BEGIN PRIVATE") && !html.to_lowercase().contains("secret"));
        }

        // Revoked on the channel's revocation list -> reported as revoked.
        f.channels.revoke_grant(&ch, &signed.digest(), far, unix_now()).unwrap();
        let (_, _, revoked) = get(&f.app, "/portal/agents", Some(&ck)).await;
        assert!(revoked.contains("Revoked"));

        // Expired grant (redeposit) -> reported as expired.
        let (expired_hex, _) = signed_grant_hex(&ch, holder, 5);
        f.channels.deposit_grant(&ch, "owner-x", &holder, &expired_hex, 4_000).unwrap();
        let (_, _, expired) = get(&f.app, "/portal/agents", Some(&ck)).await;
        assert!(expired.contains("Expired"));
    }

    #[tokio::test]
    async fn refetch_uses_the_existing_endpoint_and_stays_scoped_to_the_caller() {
        let f = fx();
        let ch = ChannelId([0x64u8; 32]);
        let (holder, _) = claim(&f, &ch, "subj-alice", "alice@example.com", 0xc4);
        let (grant_hex, _) = signed_grant_hex(&ch, holder, unix_now() + 1000);
        f.channels.deposit_grant(&ch, "owner-x", &holder, &grant_hex, 3_000).unwrap();
        let path = format!("/portal/channels/{}/grant", hex(&ch.0));

        // The page wires the button to exactly that route.
        let (_, _, html) = get(&f.app, "/portal/agents", Some(&cookie("subj-alice", "alice@example.com"))).await;
        assert!(html.contains("/portal/channels/' + encodeURIComponent(btn.dataset.channel) + '/grant"));
        assert!(html.contains(r#"class="btn sec refetch-grant""#));
        assert!(!html.contains(".innerHTML"), "response data is only ever written via textContent");

        let (s, _, body) = get(&f.app, &path, Some(&cookie("subj-alice", "alice@example.com"))).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["identities"][0]["grant"], serde_json::json!(grant_hex));
        // Another account cannot re-fetch it; no session cannot either.
        let (s, _, _) = get(&f.app, &path, Some(&cookie("subj-bob", "bob@example.com"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _, _) = get(&f.app, &path, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn owned_channels_link_to_the_owner_scoped_manage_page_and_the_nav_links_here() {
        let f = fx();
        let ch = ChannelId([0x65u8; 32]);
        assert!(f.channels.register_channel(&ch, &[0x22u8; 32], "subj-owner").unwrap());
        let (_, _, html) = get(&f.app, "/portal/agents", Some(&cookie("subj-owner", "o@example.com"))).await;
        assert!(html.contains(&format!("/portal/channels/{}/manage", hex(&ch.0))));
        assert!(html.contains(r#"<a href="/portal/agents">Agents</a>"#), "portal navigation links the page");
        let (_, _, other) = get(&f.app, "/portal/agents", Some(&cookie("subj-other", "x@example.com"))).await;
        assert!(!other.contains(&hex(&ch.0)));
    }

    /// The page has no state-changing route of its own: a write to it is refused (405), and
    /// the cookie-CSRF guard that fronts every `/portal/*` write in the full control-plane
    /// router refuses a cross-origin one first (403) -- the guard is the one the other
    /// portal pages rely on, exercised here against this path.
    #[tokio::test]
    async fn the_page_has_no_write_route_and_cross_origin_writes_are_refused() {
        let f = fx();
        let ck = cookie("subj-alice", "alice@example.com");
        let resp = f
            .app
            .clone()
            .oneshot(Request::post("/portal/agents").header("cookie", &ck).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        let guarded = f.app.clone().layer(axum::middleware::from_fn(crate::service::reject_cross_site_cookie_writes));
        let resp = guarded
            .clone()
            .oneshot(Request::post("/portal/agents").header("cookie", &ck).header("sec-fetch-site", "same-site").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // Reads stay unaffected by the guard.
        let resp = guarded
            .oneshot(Request::get("/portal/agents").header("cookie", &ck).header("sec-fetch-site", "same-origin").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
