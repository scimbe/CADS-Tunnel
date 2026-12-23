//! Pushes from the control plane to the edge that must not be lost: a tunnel revoke and a
//! tunnel's access window. The edge learns about a revoke only through this push (it reads
//! `revoked_tokens` at boot) and enforces an access window only once it has it, so a push that
//! failed -- edge restarting, network blip -- left the old state serving until the next restart,
//! with only a log line to show for it.
//!
//! A failed push is now recorded in `pending_edge_pushes` and retried here with backoff until the
//! edge acknowledges it. The portal says so honestly while an owner has undelivered pushes
//! ([`pending_notice`]). The retry derives what to send from the *current* state, so the edge
//! ends up with the latest window rather than a replay of every step.

use std::sync::Arc;
use std::time::Duration;

use ct_common::access_window::AccessPolicy;

use crate::storage::{SqliteTunnelStore, EDGE_PUSH_ACCESS, EDGE_PUSH_REVOKE};

/// How often the loop looks for due pushes.
const RETRY_TICK: Duration = Duration::from_secs(15);
/// At most this many pushes per tick.
const BATCH: u32 = 100;

/// `POST /admin/revoke` for one routing token. `Err` carries a log-safe reason.
pub(crate) async fn send_revoke(edge_url: &str, edge_token: &str, routing_token: &str) -> Result<(), String> {
    match crate::edge_admin_route::send_edge_admin(
        &crate::portal_api::edge_admin_http_client(),
        reqwest::Method::POST,
        edge_url,
        "/admin/revoke",
        routing_token,
        edge_token,
        &[],
        true,
    )
    .await
    {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("the edge answered {}", r.status())),
        // The error's Display embeds the request URL, which can carry the routing token.
        Err(e) => Err(crate::portal_api::redact_routing_tokens(&e.to_string())),
    }
}

/// Push (or, with `None`, clear) one tunnel's access window. `Err` carries a log-safe reason.
pub(crate) async fn send_access(
    edge_url: &str,
    edge_token: &str,
    routing_token: &str,
    policy: Option<&AccessPolicy>,
) -> Result<(), String> {
    let endpoint = format!("{}/internal/tunnel/access-policy", edge_url.trim_end_matches('/'));
    match crate::portal_api::edge_admin_http_client()
        .post(&endpoint)
        .header("x-ct-admin-token", edge_token)
        .header("x-ct-routing-token", routing_token)
        .json(&policy)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("the edge answered {}", r.status())),
        Err(e) => Err(crate::portal_api::redact_routing_tokens(&e.to_string())),
    }
}

/// Deliver what is due. Returns how many were delivered.
pub(crate) async fn deliver_due(store: &SqliteTunnelStore, edge: &(String, String), now: i64) -> usize {
    let due = match store.due_edge_pushes(now, BATCH) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("ct-cp: edge pushes: listing the pending ones failed: {e}");
            return 0;
        }
    };
    let mut delivered = 0;
    for p in due {
        let result = match p.kind.as_str() {
            EDGE_PUSH_REVOKE => send_revoke(&edge.0, &edge.1, &p.routing_token).await,
            EDGE_PUSH_ACCESS => match store.routing_token_is_live(&p.routing_token) {
                // The tunnel is gone: its revoke push (a separate entry) is what matters now.
                Ok(false) => Ok(()),
                Ok(true) => match store.access_policy_for_token(&p.routing_token) {
                    Ok(policy) => send_access(&edge.0, &edge.1, &p.routing_token, policy.as_ref()).await,
                    Err(e) => Err(format!("reading the stored window failed: {e}")),
                },
                Err(e) => Err(format!("reading the tunnel failed: {e}")),
            },
            other => {
                eprintln!("ct-cp: edge pushes: dropping an entry of unknown kind {other:?}");
                Ok(())
            }
        };
        match result {
            Ok(()) => {
                delivered += 1;
                if let Err(e) = store.complete_edge_push(&p.kind, &p.routing_token) {
                    eprintln!("ct-cp: edge pushes: marking one delivered failed: {e}");
                }
            }
            Err(why) => {
                // Loud on the first failures and then every 20th: a long outage must not flood the log.
                if p.attempts < 3 || p.attempts % 20 == 0 {
                    eprintln!(
                        "ct-cp: edge push ({}) for tunnel {} still failing after {} attempt(s): {why}; retrying",
                        p.kind, p.tunnel_id, p.attempts + 1
                    );
                }
                if let Err(e) = store.defer_edge_push(&p.kind, &p.routing_token, now) {
                    eprintln!("ct-cp: edge pushes: rescheduling one failed: {e}");
                }
            }
        }
    }
    delivered
}

/// Record a failed push so the loop delivers it; logs (never fails the caller) if even that fails.
pub(crate) fn remember_failed(
    store: &SqliteTunnelStore,
    kind: &str,
    routing_token: &str,
    tunnel_id: &str,
    subject: Option<&str>,
) {
    if let Err(e) = store.queue_edge_push(kind, routing_token, tunnel_id, subject, ct_common::time::now_secs_i64()) {
        eprintln!("ct-cp: could not record the failed edge push ({kind}) for tunnel {tunnel_id}: {e} -- the edge will not learn of it until its next restart");
    }
}

/// The notice for the tunnels page while this owner has pushes the edge has not confirmed;
/// empty when there are none. Escaped-safe static text.
pub(crate) fn pending_notice(count: u32) -> String {
    if count == 0 {
        return String::new();
    }
    format!(
        r#"<div style="border:1px solid #7d4e00;background:#3d2e00;color:#f0c674;border-radius:8px;padding:.7rem .9rem;margin:1rem 0;font-size:.9rem">
{count} recent change(s) -- a revoked tunnel or an access window -- could not be delivered to the edge yet. Until the edge confirms,
it may keep serving the previous state. Delivery is retried automatically; reload this page to see when it is done.</div>"#
    )
}

/// What [`run_edge_push_loop`] needs from `main.rs`.
pub struct EdgePushLoopConfig {
    pub db_path: String,
    /// `(base_url, admin_token)`; `None` leaves everything pending (logged once).
    pub edge_admin: Option<(String, String)>,
}

/// Retry undelivered edge pushes until `shutdown` turns `true`.
pub async fn run_edge_push_loop(cfg: EdgePushLoopConfig, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let Some(edge) = cfg.edge_admin else {
        eprintln!("ct-cp: edge pushes: CT_CP_EDGE_ADMIN_URL/TOKEN unset -- failed pushes are not retried");
        return;
    };
    let store = match SqliteTunnelStore::open(&cfg.db_path) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("ct-cp: edge pushes: cannot open the tunnel store, retries disabled: {e}");
            return;
        }
    };
    let mut interval = tokio::time::interval(RETRY_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = interval.tick() => {
                let n = deliver_due(&store, &edge, ct_common::time::now_secs_i64()).await;
                if n > 0 {
                    eprintln!("ct-cp: edge pushes: delivered {n} previously failed push(es)");
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}
