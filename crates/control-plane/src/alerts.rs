//! Dead-man alerts (#777): a tunnel owner registers a webhook per tunnel; a
//! background loop asks the edge once a minute whether the tunnel is up and POSTs a
//! signed `tunnel.down` once it has been unreachable for the owner's threshold, then a
//! `tunnel.up` when it returns. No new notification infrastructure: the receiver is
//! whatever the owner already runs (a pager bridge, a chat hook, a script).
//!
//! # Webhook contract
//!
//! Every delivery is `POST <webhook_url>` with
//!
//! * `Content-Type: application/json`
//! * `X-CT-Timestamp: <unix seconds>` -- when the request was signed/sent
//! * `X-CT-Signature: sha256=<hex>` -- HMAC-SHA256, keyed with the alert's secret
//!   exactly as shown once in the portal (its ASCII bytes), over the ASCII string
//!   `"<X-CT-Timestamp>.<raw request body>"` -- the same `"<timestamp>.<body>"`
//!   convention [`crate::payment_provider::WebhookVerifier`] verifies inbound, so a
//!   receiver can reuse any Stripe-style verifier.
//!
//! and the JSON body
//!
//! ```json
//! {
//!   "event": "tunnel.down" | "tunnel.up" | "tunnel.test",
//!   "tunnel_id": "<portal tunnel id>",
//!   "name": "<tunnel display name>",
//!   "since": <unix seconds the current state began: outage start for down, recovery for up>,
//!   "threshold_secs": <the alert's configured threshold>,
//!   "sent_at": <unix seconds, equals X-CT-Timestamp>
//! }
//! ```
//!
//! A receiver should recompute the HMAC over `"<X-CT-Timestamp>.<body>"`, compare it
//! constant-time against the header (strip the `sha256=` prefix), and reject timestamps
//! outside a few minutes of its own clock. Any 2xx acknowledges the delivery; anything
//! else (or no answer within 5 s) is retried twice more inside the same tick with 2 s /
//! 8 s backoff, then logged as `failed` on the tunnel card. The "Test" button sends a
//! single-attempt `tunnel.test` with the same headers.
//!
//! **Redelivery (#1023).** The state transition is persisted even when its delivery failed
//! (otherwise a broken receiver would be hammered every tick), so a receiver that was down for
//! longer than the in-tick retries used to lose that `tunnel.down`/`tunnel.up` for good. The failed
//! event is now marked for redelivery and sent again, byte-for-byte the same event (same
//! `event`/`since`, a fresh `sent_at`/timestamp/signature), on later ticks: 1 minute, then 5, then
//! 15 minutes after each failure, one attempt each, at most three redeliveries -- after the third
//! failure it is given up (the `failed` rows stay on the card). A redelivery spends the owner's
//! hourly budget like any delivery and, when that is spent, simply waits for the next tick. It is
//! dropped as soon as the alert's state moves on (the next transition supersedes it), the alert is
//! edited, or it succeeds. A receiver may therefore see the same event more than once, with
//! different `sent_at`; it should treat `(event, tunnel_id, since)` as the idempotency key.
//!
//! # Semantics
//!
//! `up` = the edge's `GET /admin/tunnel-status/:token` reports `connected` OR its
//! `GET /internal/tunnel/history/:token` reports an `open` session. If the edge cannot
//! be asked at all (no `CT_CP_EDGE_ADMIN_URL`, timeout, error) the alert is simply not
//! evaluated that tick -- an unreachable edge is never reported as a down tunnel. The
//! pure decision is [`next_transition`]; `down` fires once, only after the tunnel has
//! been unreachable for at least `threshold_secs` measured from when it was last seen
//! up (or from the alert's creation if it never was), and `up` fires once on recovery.
//! Per owner, at most [`MAX_DELIVERIES_PER_HOUR`] deliveries actually go out per hour;
//! beyond that an alert is left un-transitioned (so it catches up once the window
//! frees) and a single `skipped` row is logged. Neither the secret nor the webhook
//! URL's query string ever reaches a log line or a delivery-log row.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use futures::StreamExt;
use serde::{Deserialize, Serialize};

use crate::audit_log::SqliteAuditLog;
use crate::payment_provider::WebhookVerifier;
use crate::webhook_guard::{check_url, GuardedResolver, WebhookPolicy};
use crate::portal::{escape, SessionClaims};
use crate::storage::{AlertDelivery, AlertRetry, AlertRow, AlertUpsert, SqliteTunnelStore, TunnelAlert};

/// How often the loop evaluates every enabled alert.
pub const ALERT_TICK: Duration = Duration::from_secs(60);
/// Per-owner delivery budget (deliveries that actually went out, `ok` or `failed`,
/// across all of the owner's alerts) per rolling hour.
pub const MAX_DELIVERIES_PER_HOUR: i64 = 20;
/// Per-attempt HTTP timeout for a webhook delivery.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Attempts per delivery inside one tick (the loop), and the waits between them.
const LOOP_ATTEMPTS: usize = 3;
#[cfg(not(test))]
const BACKOFF: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(8)];
/// Tests wait a few milliseconds, not ten seconds, between in-tick attempts.
#[cfg(test)]
const BACKOFF: [Duration; 2] = [Duration::from_millis(5), Duration::from_millis(5)];
/// #1023: when a failed transition delivery is tried again on a later tick, measured from the
/// failure that scheduled it: the first redelivery after the first delay, the second after the
/// second (counted from the first redelivery's failure), and so on. Its length is also the
/// maximum number of redeliveries; a failure of the last one gives the event up.
const REDELIVERY_DELAYS: [i64; 3] = [60, 5 * 60, 15 * 60];
/// How many alerts one tick probes/delivers at the same time (#937). Bounded so a mass
/// outage cannot open an unbounded number of sockets, wide enough that a handful of dead
/// receivers cannot hold the rest back.
const ALERT_CONCURRENCY: usize = 16;
/// Hard cap for one alert's whole delivery (all attempts and backoffs): three attempts of
/// [`DELIVERY_TIMEOUT`] plus the backoffs, with slack. A receiver that cannot be given up
/// on by the per-attempt timeout (a stuck resolver, say) still cannot hold a tick slot longer.
const DELIVERY_BUDGET: Duration = Duration::from_secs(30);
/// Threshold bounds as the portal form accepts them: 1 minute .. 7 days.
const MIN_THRESHOLD_MINUTES: i64 = 1;
const MAX_THRESHOLD_MINUTES: i64 = 7 * 24 * 60;
/// Delivery rows the tunnel card shows.
const CARD_DELIVERIES: u32 = 5;
/// The delivery-log detail / 429 body for a rate-limited delivery, derived from
/// [`MAX_DELIVERIES_PER_HOUR`] so the number cannot drift from the actual budget.
fn rate_limit_detail() -> String {
    format!("rate limit: at most {MAX_DELIVERIES_PER_HOUR} deliveries per hour per account")
}

/// What a delivery announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertEvent {
    Down,
    Up,
    Test,
}

impl AlertEvent {
    /// The `event` field / delivery-log value.
    pub fn wire(self) -> &'static str {
        match self {
            AlertEvent::Down => "tunnel.down",
            AlertEvent::Up => "tunnel.up",
            AlertEvent::Test => "tunnel.test",
        }
    }
}

/// The pure decision of one evaluation. `state` is the alert's persisted state
/// (`"unknown"` | `"up"` | `"down"`), `up` the edge's answer this tick, `since` the
/// reference the outage is measured from (the last time the tunnel was seen up, or the
/// alert's creation if never), `now`/`threshold_secs` unix seconds.
///
/// * down, not yet in `down`, and `now - since >= threshold` -> `Down`, exactly once
///   (the caller then persists `"down"`, after which this returns `None` while down);
/// * down but under the threshold -> `None` (flap suppression, no state change);
/// * up while in `down` -> `Up`, exactly once;
/// * up otherwise -> `None`.
pub fn next_transition(state: &str, up: bool, since: i64, now: i64, threshold_secs: i64) -> Option<AlertEvent> {
    match (up, state) {
        (true, "down") => Some(AlertEvent::Up),
        (true, _) | (false, "down") => None,
        (false, _) => (now.saturating_sub(since) >= threshold_secs).then_some(AlertEvent::Down),
    }
}

/// The JSON body of one delivery (see the module doc).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertPayload {
    pub event: String,
    pub tunnel_id: String,
    pub name: String,
    pub since: i64,
    pub threshold_secs: i64,
    pub sent_at: i64,
}

impl AlertPayload {
    fn new(event: AlertEvent, row: &AlertRow, since: i64, sent_at: i64) -> Self {
        Self {
            event: event.wire().to_string(),
            tunnel_id: row.alert.tunnel_id.clone(),
            name: row.name.clone(),
            since,
            threshold_secs: row.alert.threshold_secs,
            sent_at,
        }
    }
}

/// The `X-CT-Signature` header value for `body` sent at `ts`: `sha256=<hex HMAC over
/// "<ts>.<body>">`, keyed with the secret's own bytes as shown to the owner.
pub fn signature_header(secret: &str, ts: u64, body: &[u8]) -> String {
    format!("sha256={}", WebhookVerifier::new(secret.as_bytes(), 0).sign(ts, body))
}

/// How one delivery went; `detail` is safe for the delivery log (no URL, no secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryOutcome {
    pub ok: bool,
    pub detail: String,
}

impl DeliveryOutcome {
    fn status(&self) -> &'static str {
        if self.ok {
            "ok"
        } else {
            "failed"
        }
    }
}

/// The outbound webhook client plus the egress policy it enforces (#927).
///
/// * 5 s per attempt and NO redirect following -- a redirect would let an owner-supplied
///   URL bounce this process at an address nobody validated.
/// * No proxy (`HTTP(S)_PROXY` is ignored): through a proxy the *proxy* resolves and
///   dials, which would bypass the address check below.
/// * DNS goes through [`GuardedResolver`]: the socket is opened to exactly the public
///   addresses it returns, so a rebinding answer cannot reach an internal host.
///
/// On a builder error the caller must fail closed (no delivery) rather than fall back to
/// a default `reqwest::Client`, which has no timeout, follows redirects and resolves
/// anything.
pub(crate) struct WebhookClient {
    http: reqwest::Client,
    policy: WebhookPolicy,
}

impl WebhookClient {
    pub(crate) fn with_policy(policy: WebhookPolicy) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(DELIVERY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(GuardedResolver::new(&policy)))
            .user_agent("ct-control-plane-alerts/1")
            .build()?;
        Ok(Self { http, policy })
    }
}

/// The production client: policy from the operator environment (see
/// [`crate::webhook_guard`]); strict by default.
pub(crate) fn delivery_http_client() -> Result<WebhookClient, reqwest::Error> {
    WebhookClient::with_policy(WebhookPolicy::from_env())
}

fn test_aware_client() -> Result<WebhookClient, reqwest::Error> {
    // The unit tests' mock receivers live on loopback.
    #[cfg(test)]
    return test_client();
    #[cfg(not(test))]
    delivery_http_client()
}

#[cfg(test)]
fn test_client() -> Result<WebhookClient, reqwest::Error> {
    WebhookClient::with_policy(WebhookPolicy::loopback_for_tests())
}

/// The shared client for one-off deliveries outside the loop (the portal's Test
/// button), built once instead of per request. `None` if construction ever failed --
/// logged once, and every call after that returns the same cached `None` rather than
/// retrying a build that is unlikely to start succeeding.
fn shared_delivery_http_client() -> Option<&'static WebhookClient> {
    static CLIENT: std::sync::OnceLock<Option<WebhookClient>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| match test_aware_client() {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("ct-cp: alerts: building the delivery HTTP client failed, Test deliveries disabled: {e}");
                None
            }
        })
        .as_ref()
}

/// POST `payload` to `url`, signed with `secret`, up to `attempts` times with
/// [`BACKOFF`] between attempts. The signed timestamp is `payload.sent_at`.
pub(crate) async fn deliver(
    client: &WebhookClient,
    url: &str,
    secret: &str,
    payload: &AlertPayload,
    attempts: usize,
) -> DeliveryOutcome {
    let body = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(_) => {
            return DeliveryOutcome {
                ok: false,
                detail: "payload serialization failed".to_string(),
            }
        }
    };
    let ts = u64::try_from(payload.sent_at).unwrap_or(0);
    let signature = signature_header(secret, ts, &body);
    // Re-checked on every delivery, not only at registration: an alert stored before
    // the guard (or under a looser operator policy) must not keep reaching internal
    // targets. A refused target is final -- no retries, nothing sent.
    let parsed = reqwest::Url::parse(url).map_err(|_| "not a valid URL").and_then(|u| check_url(&u, &client.policy).map(|()| u));
    let target = match parsed {
        Ok(u) => u,
        Err(why) => {
            eprintln!("ct-cp: alerts: delivery to {} refused: {why}", url_host_for_log(url));
            return DeliveryOutcome { ok: false, detail: "failed: target not permitted".to_string() };
        }
    };
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            tokio::time::sleep(BACKOFF[(attempt - 1).min(BACKOFF.len() - 1)]).await;
        }
        let sent = client
            .http
            .post(target.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-CT-Timestamp", ts.to_string())
            .header("X-CT-Signature", &signature)
            .timeout(DELIVERY_TIMEOUT)
            .body(body.clone())
            .send()
            .await;
        // Only "delivered or not" is recorded and shown: the receiver's status code,
        // a timeout vs. a refused connection, etc. would let an owner probe whatever
        // the URL points at (#927). Details go to nobody, deliberately.
        if matches!(&sent, Ok(resp) if resp.status().is_success()) {
            return DeliveryOutcome { ok: true, detail: format!("delivered (attempt {})", attempt + 1) };
        }
    }
    DeliveryOutcome { ok: false, detail: format!("failed after {} attempt(s)", attempts.max(1)) }
}

/// The edge-admin lookups the loop needs, mirroring `portal_api`'s
/// `edge_tunnel_status`/`edge_tunnel_history` (same routes, same admin-token header,
/// same 2 s fail-open timeout) without depending on that module's private state.
pub(crate) struct EdgeProbe {
    base: String,
    token: String,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct EdgeStatusResp {
    connected: bool,
}

#[derive(Deserialize)]
struct EdgeHistoryResp {
    #[serde(default)]
    open: bool,
}

impl EdgeProbe {
    pub(crate) fn new(base_url: &str, token: &str) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }

    /// #936: the routing token rides in `x-ct-routing-token` on the token-less `prefix` route
    /// (see `edge_admin_route`), never in the URL.
    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        prefix: &str,
        routing_token_hex: &str,
        query: &[(&str, String)],
        fallback_on_404: bool,
    ) -> Option<T> {
        let resp = crate::edge_admin_route::send_edge_admin(
            &self.http,
            reqwest::Method::GET,
            &self.base,
            prefix,
            routing_token_hex,
            &self.token,
            query,
            fallback_on_404,
        )
        .await
        .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<T>().await.ok()
    }

    /// `Some(up)` when the edge answered at least one of the two lookups; `None` when it
    /// could be asked neither way (never treated as "down" by the caller).
    pub(crate) async fn tunnel_up(&self, routing_token_hex: &str) -> Option<bool> {
        // tunnel-status never answers 404 itself, so a 404 means "old edge" -> URL-form fallback.
        let status = self.get_json::<EdgeStatusResp>("/admin/tunnel-status", routing_token_hex, &[], true).await;
        if status.as_ref().map(|s| s.connected) == Some(true) {
            // Already up per the cheaper check -- the history lookup can only confirm
            // the same answer, so skip it.
            return Some(true);
        }
        // history answers 404 when its store is disabled: ambiguous, so no fallback (fail open).
        let history = self
            .get_json::<EdgeHistoryResp>("/internal/tunnel/history", routing_token_hex, &[("limit", "1".to_string())], false)
            .await;
        match (status, history) {
            (None, None) => None,
            (s, h) => Some(s.map(|s| s.connected).unwrap_or(false) || h.map(|h| h.open).unwrap_or(false)),
        }
    }
}

/// The same `CT_CP_EDGE_ADMIN_URL`/`CT_CP_EDGE_ADMIN_TOKEN` pair `service.rs` wires
/// into the portal -- read here too so `main.rs` can spawn the loop without threading
/// the router's internal config out.
pub fn edge_admin_from_env() -> Option<(String, String)> {
    let url = std::env::var("CT_CP_EDGE_ADMIN_URL").ok().filter(|s| !s.is_empty())?;
    let token = std::env::var("CT_CP_EDGE_ADMIN_TOKEN").ok().filter(|s| !s.is_empty())?;
    Some((url, token))
}

/// What [`run_alert_loop`] needs from `main.rs`.
pub struct AlertLoopConfig {
    /// The control-plane SQLite path; the loop opens its own [`SqliteTunnelStore`] on
    /// it, same as every other store shares that one file.
    pub db_path: String,
    /// `(base_url, admin_token)` of the edge admin API; `None` means every alert is
    /// left unevaluated (logged once at start), never reported down.
    pub edge_admin: Option<(String, String)>,
}

/// Run the alert loop until `shutdown` turns `true` (or its sender goes away). Spawned
/// once from `main.rs`; every tick is [`tick`].
pub async fn run_alert_loop(cfg: AlertLoopConfig, shutdown: tokio::sync::watch::Receiver<bool>) {
    let store = match SqliteTunnelStore::open(&cfg.db_path) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("ct-cp: alerts: cannot open the tunnel store, dead-man alerts disabled: {e}");
            return;
        }
    };
    let probe = match &cfg.edge_admin {
        Some((url, token)) => Some(EdgeProbe::new(url, token)),
        None => {
            eprintln!("ct-cp: alerts: CT_CP_EDGE_ADMIN_URL unset -- dead-man alerts are stored but never evaluated");
            None
        }
    };
    run_alert_loop_with(store, probe, shutdown, ALERT_TICK).await;
}

/// [`run_alert_loop`] with injectable store/probe/period (tests). `MissedTickBehavior::
/// Skip`: a tick that overran (many slow receivers) does not burst-catch-up; it just
/// waits for the next period boundary.
pub(crate) async fn run_alert_loop_with(
    store: Arc<SqliteTunnelStore>,
    probe: Option<EdgeProbe>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    period: Duration,
) {
    let http = match delivery_http_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ct-cp: alerts: building the delivery HTTP client failed, dead-man alerts disabled: {e}");
            return;
        }
    };
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = interval.tick() => {
                // A tick no longer starts new alerts once shutdown is signalled; those already
                // in flight finish within DELIVERY_BUDGET, so their reserved slot and state
                // are settled instead of being dropped half-way (which would re-deliver).
                tick_with(&store, probe.as_ref(), &http, unix_now(), Some(&shutdown)).await;
            }
            changed = shutdown.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
    eprintln!("ct-cp: alerts: loop stopped (shutdown)");
}

/// One evaluation pass over every enabled alert. Alerts are handled concurrently (at most
/// [`ALERT_CONCURRENCY`] at a time, #937): one dead receiver's retries and backoffs occupy
/// one slot, not the whole tick. Each alert is independent -- its own tunnel, its own
/// receiver -- and the per-owner hourly budget is spent through the atomic
/// [`reserve_slot`], so running them side by side cannot overspend it. `now` is injected
/// for the tests' deterministic thresholds.
#[cfg(test)]
pub(crate) async fn tick(store: &SqliteTunnelStore, probe: Option<&EdgeProbe>, http: &WebhookClient, now: i64) {
    tick_with(store, probe, http, now, None).await;
}

/// [`tick`] that stops *starting* alerts once `shutdown` is `true` (the loop's own signal).
pub(crate) async fn tick_with(
    store: &SqliteTunnelStore,
    probe: Option<&EdgeProbe>,
    http: &WebhookClient,
    now: i64,
    shutdown: Option<&tokio::sync::watch::Receiver<bool>>,
) {
    let Some(probe) = probe else {
        return;
    };
    let rows = match store.all_enabled_alerts() {
        Ok(rows) => rows,
        Err(e) => {
            eprintln!("ct-cp: alerts: listing alerts failed: {e}");
            return;
        }
    };
    futures::stream::iter(rows)
        .for_each_concurrent(ALERT_CONCURRENCY, |row| async move {
            if shutdown.map(|s| *s.borrow()).unwrap_or(false) {
                return;
            }
            let Some(up) = probe.tunnel_up(&row.routing_token).await else {
                return;
            };
            evaluate_one(store, http, &row, up, now).await;
        })
        .await;
}

/// Fold one edge answer into one alert: persist the "seen up" hint, decide via
/// [`next_transition`], deliver + log + transition. The transition is persisted even
/// when the delivery failed -- otherwise a broken receiver would be hammered with the
/// same event's three attempts every single tick.
///
/// `listed` is the row as the tick listed it, possibly long ago (#980): other alerts'
/// probes and deliveries ran in between. The alert is therefore re-read right here and the
/// decision and delivery use the *current* row (URL, secret, threshold, state); an alert
/// that was deleted or disabled meanwhile is skipped. The state write after the delivery
/// is a compare-and-set against that row, so an edit made *during* the delivery is never
/// overwritten with the decision taken for the old configuration.
pub(crate) async fn evaluate_one(
    store: &SqliteTunnelStore,
    http: &WebhookClient,
    listed: &AlertRow,
    up: bool,
    now: i64,
) {
    let row = &match store.enabled_alert_row(&listed.alert.tunnel_id) {
        Ok(Some(fresh)) => fresh,
        Ok(None) => return, // removed, disabled or its tunnel revoked since the tick listed it
        Err(e) => {
            eprintln!("ct-cp: alerts: re-reading alert for tunnel {} failed: {e}", listed.alert.tunnel_id);
            return;
        }
    };
    let a = &row.alert;
    if up {
        if let Err(e) = store.touch_alert_seen(&a.tunnel_id, now) {
            eprintln!("ct-cp: alerts: recording last-seen for tunnel {} failed: {e}", a.tunnel_id);
        }
    }
    let reference = if up { now } else { a.last_seen_hint.unwrap_or(a.state_since) };
    match next_transition(&a.state, up, reference, now, a.threshold_secs) {
        None => {
            if up && a.state != "up" {
                write_state(store, row, "up", now);
            } else if let Some(retry) = &row.retry {
                redeliver(store, http, row, retry, now).await;
            }
        }
        Some(event) => {
            let since = if event == AlertEvent::Down { reference } else { now };
            // #945: the budget slot is reserved atomically BEFORE sending and settled after.
            let Some(slot) = reserve_slot(store, &a.subject, &a.tunnel_id, event, now) else {
                record_skipped_once(store, row, event, now);
                return;
            };
            let payload = AlertPayload::new(event, row, since, unix_now());
            let outcome = match tokio::time::timeout(
                DELIVERY_BUDGET,
                deliver(http, &a.webhook_url, &row.secret_hex, &payload, LOOP_ATTEMPTS),
            )
            .await
            {
                Ok(o) => o,
                Err(_) => DeliveryOutcome { ok: false, detail: "failed: delivery timed out".to_string() },
            };
            settle_slot(store, &a.tunnel_id, slot, now, &outcome);
            let new_state = match event {
                AlertEvent::Down => "down",
                AlertEvent::Up => "up",
                AlertEvent::Test => a.state.as_str(),
            };
            // #1023: a failed transition stays marked for redelivery on a later tick; the state
            // change retires whatever was pending for the old state (and a success needs none).
            let retry = (!outcome.ok && event != AlertEvent::Test).then(|| (event.wire(), 0, now + REDELIVERY_DELAYS[0]));
            write_state_and_retry(store, row, new_state, since, retry);
            eprintln!(
                "ct-cp: alerts: {} for tunnel {} -> {} : {} ({})",
                event.wire(),
                a.tunnel_id,
                url_host_for_log(&a.webhook_url),
                outcome.status(),
                outcome.detail
            );
        }
    }
}

/// Persist a decision taken against `row`, only if the alert is still that row (#980).
fn write_state(store: &SqliteTunnelStore, row: &AlertRow, state: &str, since: i64) {
    write_state_and_retry(store, row, state, since, None);
}

/// [`write_state`] that also writes the redelivery marker (#1023) in the same compare-and-set.
fn write_state_and_retry(
    store: &SqliteTunnelStore,
    row: &AlertRow,
    state: &str,
    since: i64,
    retry: Option<(&str, i64, i64)>,
) {
    match store.set_alert_state_and_retry_if_unchanged(row, state, since, retry) {
        Ok(true) => {}
        Ok(false) => eprintln!(
            "ct-cp: alerts: tunnel {} was edited or removed meanwhile, state left for the next tick",
            row.alert.tunnel_id
        ),
        Err(e) => eprintln!("ct-cp: alerts: writing state for tunnel {} failed: {e}", row.alert.tunnel_id),
    }
}

/// One redelivery attempt of a failed transition event (#1023), called from [`evaluate_one`] when
/// the alert's state did not change this tick and `row` carries a marker. Not yet due: nothing.
/// Due: the same budget slot, signing and [`DELIVERY_BUDGET`] cap as a first delivery, but a single
/// attempt (the later ticks replace the in-tick backoff). The marker is then cleared on success,
/// advanced to the next delay on failure, or cleared for good after the last one -- every write a
/// compare-and-set against `row`, so an edit made meanwhile wins (#980).
async fn redeliver(store: &SqliteTunnelStore, http: &WebhookClient, row: &AlertRow, retry: &AlertRetry, now: i64) {
    if now < retry.next_at {
        return;
    }
    let a = &row.alert;
    let event = match (retry.event.as_str(), a.state.as_str()) {
        ("tunnel.down", "down") => AlertEvent::Down,
        ("tunnel.up", "up") => AlertEvent::Up,
        // A marker that no longer fits the state (cannot happen through the store's own writes) is
        // dropped rather than sent: announcing an event the alert is not in would be wrong.
        _ => {
            clear_retry(store, row);
            return;
        }
    };
    // The budget is spent like for any delivery; when it is gone the marker stays and the next
    // tick asks again (one `skipped` row per streak, as for a first delivery).
    let Some(slot) = reserve_slot(store, &a.subject, &a.tunnel_id, event, now) else {
        record_skipped_once(store, row, event, now);
        return;
    };
    let payload = AlertPayload::new(event, row, a.state_since, unix_now());
    let outcome = match tokio::time::timeout(DELIVERY_BUDGET, deliver(http, &a.webhook_url, &row.secret_hex, &payload, 1)).await {
        Ok(o) => o,
        Err(_) => DeliveryOutcome { ok: false, detail: "failed: delivery timed out".to_string() },
    };
    settle_slot(store, &a.tunnel_id, slot, now, &outcome);
    let done = retry.attempts + 1;
    let next = if outcome.ok {
        None
    } else {
        REDELIVERY_DELAYS.get(done as usize).map(|delay| (event.wire(), done, now + delay))
    };
    match store.set_alert_retry_if_unchanged(row, next) {
        Ok(true) => {}
        Ok(false) => eprintln!(
            "ct-cp: alerts: tunnel {} was edited or removed meanwhile, redelivery marker left alone",
            a.tunnel_id
        ),
        Err(e) => eprintln!("ct-cp: alerts: writing the redelivery marker for tunnel {} failed: {e}", a.tunnel_id),
    }
    eprintln!(
        "ct-cp: alerts: redelivery {done}/{} of {} for tunnel {} -> {} : {} ({}){}",
        REDELIVERY_DELAYS.len(),
        event.wire(),
        a.tunnel_id,
        url_host_for_log(&a.webhook_url),
        outcome.status(),
        outcome.detail,
        if !outcome.ok && next.is_none() { ", giving up" } else { "" }
    );
}

fn clear_retry(store: &SqliteTunnelStore, row: &AlertRow) {
    if let Err(e) = store.set_alert_retry_if_unchanged(row, None) {
        eprintln!("ct-cp: alerts: clearing the redelivery marker for tunnel {} failed: {e}", row.alert.tunnel_id);
    }
}

/// Whether `subject` has used up its hourly delivery budget as of `now`. A store error
/// counts as limited: refusing one delivery is the cheaper mistake than an unbounded
/// burst while the database is unhappy. This is a read-only peek (tests, display); every
/// delivery path must spend through [`reserve_slot`], never "check, then send" (#945).
#[cfg(test)]
pub(crate) fn rate_limited(store: &SqliteTunnelStore, subject: &str, now: i64) -> bool {
    match store.delivery_count_since(subject, now - 3600) {
        Ok(n) => n >= MAX_DELIVERIES_PER_HOUR,
        Err(e) => {
            eprintln!("ct-cp: alerts: counting deliveries for the rate limit failed, refusing: {e}");
            true
        }
    }
}

/// Spend one slot of `subject`'s hourly budget BEFORE sending (#945): the check and the
/// consumption are one atomic store step, shared by the loop and the Test button, so N
/// concurrent deliveries can never exceed [`MAX_DELIVERIES_PER_HOUR`]. `None` = refuse
/// (budget spent, or the store failed -- fail closed). Pair every `Some` with
/// [`settle_slot`].
fn reserve_slot(store: &SqliteTunnelStore, subject: &str, tunnel_id: &str, event: AlertEvent, now: i64) -> Option<i64> {
    match store.reserve_delivery(subject, tunnel_id, now, event.wire(), MAX_DELIVERIES_PER_HOUR) {
        Ok(slot) => slot,
        Err(e) => {
            eprintln!("ct-cp: alerts: reserving a delivery slot failed, refusing: {e}");
            None
        }
    }
}

/// Record the real outcome on a slot taken with [`reserve_slot`].
fn settle_slot(store: &SqliteTunnelStore, tunnel_id: &str, slot: i64, now: i64, outcome: &DeliveryOutcome) {
    if let Err(e) = store.finish_delivery(slot, tunnel_id, now, outcome.status(), Some(&outcome.detail)) {
        eprintln!("ct-cp: alerts: recording delivery for tunnel {tunnel_id} failed: {e}");
    }
}

/// Log a rate-limit refusal, but only once per (tunnel, event) streak -- a flapping
/// tunnel refused every tick must not push the real deliveries out of the kept log.
fn record_skipped_once(store: &SqliteTunnelStore, row: &AlertRow, event: AlertEvent, now: i64) {
    let last = store
        .deliveries_for(&row.alert.subject, &row.alert.tunnel_id, 1)
        .ok()
        .and_then(|v| v.into_iter().next());
    if last.map(|d| d.status == "skipped" && d.event == event.wire()).unwrap_or(false) {
        return;
    }
    let _ = store.record_delivery(&row.alert.tunnel_id, now, event.wire(), "skipped", Some(rate_limit_detail().as_str()));
}

/// `scheme://host[:port]` of a webhook URL -- the only part of it that ever appears in
/// a log line or audit row (the path/query may carry a receiver's own token).
fn url_host_for_log(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{}://{h}:{p}", u.scheme()),
            (Some(h), None) => format!("{}://{h}", u.scheme()),
            (None, _) => "<no host>".to_string(),
        },
        Err(_) => "<unparseable>".to_string(),
    }
}

use ct_common::time::now_secs_i64 as unix_now;

// ----- portal side -----

/// The tunnel card's alert form, as posted to `POST /portal/tunnels/:id/alert`.
/// `threshold_minutes` is a string so a non-numeric value is a clean 400 from
/// [`parse_threshold_minutes`] rather than axum's generic 422.
#[derive(Deserialize)]
pub struct AlertForm {
    pub webhook_url: String,
    pub threshold_minutes: String,
}

/// A webhook target as the portal accepts it: `https://` (plain `http://` only with the
/// operator opt-in), no embedded credentials, and no IP-literal / `localhost` target
/// that is loopback, private, link-local or otherwise internal (#927). Host names are
/// additionally checked against their resolved addresses at connect time.
pub fn validate_webhook_url(raw: &str) -> Result<reqwest::Url, &'static str> {
    validate_webhook_url_with(raw, &WebhookPolicy::from_env())
}

pub(crate) fn validate_webhook_url_with(raw: &str, policy: &WebhookPolicy) -> Result<reqwest::Url, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return Err("webhook URL must be between 1 and 2048 characters");
    }
    let url = reqwest::Url::parse(raw).map_err(|_| "webhook URL is not a valid absolute URL")?;
    if url.host_str().is_none() {
        return Err("webhook URL needs a host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("webhook URL must not embed credentials");
    }
    check_url(&url, policy)?;
    Ok(url)
}

/// Whole minutes in `1..=10080` (7 days), returned as seconds.
pub fn parse_threshold_minutes(raw: &str) -> Result<i64, &'static str> {
    let minutes: i64 = raw.trim().parse().map_err(|_| "threshold must be a whole number of minutes")?;
    if !(MIN_THRESHOLD_MINUTES..=MAX_THRESHOLD_MINUTES).contains(&minutes) {
        return Err("threshold must be between 1 minute and 7 days");
    }
    Ok(minutes * 60)
}

fn audit(audit: Option<&SqliteAuditLog>, claims: &SessionClaims, action: &str, tunnel_id: &str, detail: &str) {
    if let Some(log) = audit {
        // Best-effort by that store's own contract (its doc: never fail the action).
        let _ = log.record(&claims.subject, action, Some(tunnel_id), Some(detail));
    }
}

fn internal(context: &str, e: impl std::fmt::Display) -> Response {
    eprintln!("ct-cp: alerts: {context}: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

/// `POST /portal/tunnels/:id/alert`: validate, upsert, and -- on a fresh create only --
/// answer with the secret-once page instead of the usual redirect. 404 for a foreign /
/// unknown tunnel ("existence leaks nothing", as every owner-scoped tunnel action),
/// 400 for a bad URL or threshold.
pub(crate) fn set_alert(
    store: &SqliteTunnelStore,
    audit_log: Option<&SqliteAuditLog>,
    claims: &SessionClaims,
    tunnel_id: &str,
    form: AlertForm,
) -> Response {
    let url = match validate_webhook_url(&form.webhook_url) {
        Ok(u) => u,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let threshold_secs = match parse_threshold_minutes(&form.threshold_minutes) {
        Ok(s) => s,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let detail = format!("receiver={} threshold_secs={threshold_secs}", url_host_for_log(url.as_str()));
    match store.upsert_alert(&claims.subject, tunnel_id, url.as_str(), threshold_secs, unix_now()) {
        Ok(None) => (StatusCode::NOT_FOUND, "unknown tunnel").into_response(),
        Ok(Some(AlertUpsert::Updated)) => {
            audit(audit_log, claims, "tunnel_alert_set", tunnel_id, &detail);
            Redirect::to("/portal/tunnels").into_response()
        }
        Ok(Some(AlertUpsert::Created { secret_hex })) => {
            audit(audit_log, claims, "tunnel_alert_set", tunnel_id, &format!("{detail} created"));
            let body = secret_once_html(&secret_hex, &url_host_for_log(url.as_str()));
            let page = crate::portal_api::page("dead-man alert", &body, claims.email.as_deref());
            let mut resp = Html(page).into_response();
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => internal("set_alert/upsert", e),
    }
}

/// `POST /portal/tunnels/:id/alert/test`: one immediate, single-attempt `tunnel.test`
/// delivery, logged like any other; 404 foreign/unknown/no alert, 429 when the owner's
/// hourly budget is spent (the button must not be an amplifier).
pub(crate) async fn test_alert(
    store: &SqliteTunnelStore,
    audit_log: Option<&SqliteAuditLog>,
    claims: &SessionClaims,
    tunnel_id: &str,
) -> Response {
    let row = match store.alert_row_for(&claims.subject, tunnel_id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "unknown tunnel or no alert configured").into_response(),
        Err(e) => return internal("test_alert/lookup", e),
    };
    let now = unix_now();
    let Some(http) = shared_delivery_http_client() else {
        return internal("test_alert/client", "delivery HTTP client unavailable");
    };
    // #945: Test spends the same hourly budget as a real alert, reserved atomically before
    // the (slow) send -- it is neither a bypass nor a race.
    let Some(slot) = reserve_slot(store, &claims.subject, tunnel_id, AlertEvent::Test, now) else {
        record_skipped_once(store, &row, AlertEvent::Test, now);
        return (StatusCode::TOO_MANY_REQUESTS, rate_limit_detail()).into_response();
    };
    let payload = AlertPayload::new(AlertEvent::Test, &row, row.alert.state_since, now);
    let outcome = deliver(http, &row.alert.webhook_url, &row.secret_hex, &payload, 1).await;
    settle_slot(store, tunnel_id, slot, now, &outcome);
    audit(audit_log, claims, "tunnel_alert_test", tunnel_id, &format!("{}: {}", outcome.status(), outcome.detail));
    Redirect::to("/portal/tunnels").into_response()
}

/// `POST /portal/tunnels/:id/alert/delete`: 404 foreign/unknown/none, else redirect.
pub(crate) fn delete_alert(
    store: &SqliteTunnelStore,
    audit_log: Option<&SqliteAuditLog>,
    claims: &SessionClaims,
    tunnel_id: &str,
) -> Response {
    match store.delete_alert(&claims.subject, tunnel_id) {
        Ok(true) => {
            audit(audit_log, claims, "tunnel_alert_deleted", tunnel_id, "");
            Redirect::to("/portal/tunnels").into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, "unknown tunnel or no alert configured").into_response(),
        Err(e) => internal("delete_alert", e),
    }
}

/// The per-tunnel "Dead-man alert" card blocks for the tunnels page, keyed by tunnel
/// id -- pre-rendered here so `portal_api::tunnels_html` stays a pure renderer and its
/// only knowledge of this feature is one placeholder. Owner scoping is the store's
/// (`alert_for`/`deliveries_for`), and the caller only renders a block on owned cards.
pub(crate) fn card_blocks(store: &SqliteTunnelStore, subject: &str, tunnel_ids: &[&str]) -> HashMap<String, String> {
    tunnel_ids
        .iter()
        .map(|id| {
            let alert = store.alert_for(subject, id).unwrap_or(None);
            let deliveries = store.deliveries_for(subject, id, CARD_DELIVERIES).unwrap_or_default();
            (id.to_string(), card_html(id, alert.as_ref(), &deliveries))
        })
        .collect()
}

fn state_label(alert: &TunnelAlert) -> String {
    match alert.state.as_str() {
        "up" => format!("up since {} UTC", crate::portal_api::utc_ymd_hm(alert.state_since)),
        "down" => format!("DOWN since {} UTC", crate::portal_api::utc_ymd_hm(alert.state_since)),
        _ => "not checked yet".to_string(),
    }
}

/// One card block. Reuses the page's existing `details.history`/`table.history` styling
/// so this needs no CSS of its own.
fn card_html(tunnel_id: &str, alert: Option<&TunnelAlert>, deliveries: &[AlertDelivery]) -> String {
    let id = escape(tunnel_id);
    let (summary, status_line, url, minutes, submit) = match alert {
        Some(a) => {
            let last = match (&a.last_delivery_status, a.last_delivery_at) {
                (Some(s), Some(at)) => format!(
                    " &middot; last delivery {} at {} UTC",
                    escape(s),
                    crate::portal_api::utc_ymd_hm(at)
                ),
                _ => String::new(),
            };
            (
                state_label(a),
                format!(
                    r#"<div class="row"><span class="k">Status:</span><span class="v">{}{last}</span></div>"#,
                    state_label(a)
                ),
                escape(&a.webhook_url),
                (a.threshold_secs / 60).max(1).to_string(),
                "Save",
            )
        }
        None => ("not configured".to_string(), String::new(), String::new(), "5".to_string(), "Set up"),
    };
    let actions = if alert.is_some() {
        format!(
            r#"<div class="actions">
 <form class="inline" method="post" action="/portal/tunnels/{id}/alert/test"><button type="submit" class="sec">Test</button></form>
 <form class="inline" method="post" action="/portal/tunnels/{id}/alert/delete"><button type="submit" class="sec">Remove</button></form>
</div>"#
        )
    } else {
        String::new()
    };
    let log = if deliveries.is_empty() {
        if alert.is_some() {
            r#"<p class="help">No deliveries yet. Use Test to send a signed <code>tunnel.test</code> event now.</p>"#
                .to_string()
        } else {
            String::new()
        }
    } else {
        let rows = deliveries
            .iter()
            .map(|d| {
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    crate::portal_api::utc_ymd_hm(d.ts),
                    escape(&d.event),
                    escape(&d.status),
                    d.detail.as_deref().map(escape).unwrap_or_else(|| "&ndash;".to_string()),
                )
            })
            .collect::<String>();
        format!(
            r#"<table class="history"><thead><tr><th>When (UTC)</th><th>Event</th><th>Status</th><th>Detail</th></tr></thead>
<tbody>{rows}</tbody></table>"#
        )
    };
    format!(
        r#"<details class="history alert"><summary class="row"><span class="k">Dead-man alert</span><span class="v">{summary}</span></summary>
{status_line}
<form method="post" action="/portal/tunnels/{id}/alert">
 <label>Webhook URL
  <input type="url" name="webhook_url" value="{url}" required maxlength="2048" placeholder="https://hooks.example/ct-alerts">
 </label>
 <label>Threshold (minutes)
  <input type="number" name="threshold_minutes" value="{minutes}" min="1" max="10080" required>
 </label>
 <button type="submit" class="sec">{submit}</button>
</form>
{actions}
{log}
<p class="help">Sends a signed <code>tunnel.down</code> once this tunnel has been unreachable for the threshold, and
<code>tunnel.up</code> when it is back. Checked once a minute; at most {MAX_DELIVERIES_PER_HOUR} deliveries per hour per account.</p>
</details>"#
    )
}

/// The create-only confirmation page: the secret, shown here and never again.
fn secret_once_html(secret_hex: &str, receiver: &str) -> String {
    format!(
        r#"<h1>Dead-man alert configured</h1>
<p>Alerts for this tunnel will be POSTed to <code>{receiver}</code>.</p>
<div class="warn">This signing secret is shown <strong>once</strong> and will not be shown again. Copy it into your
receiver now. To rotate it, remove the alert on the tunnel card and set it up again.</div>
<div class="code-block">
 <div class="code-block-head"><span>webhook secret</span><button class="copy-btn" onclick="copyCode(this)" type="button">Copy</button></div>
 <pre><code>{secret}</code></pre>
</div>
<h2>Verifying a delivery</h2>
<p class="help">Every POST carries <code>X-CT-Timestamp</code> (unix seconds) and
<code>X-CT-Signature: sha256=&lt;hex&gt;</code>, an HMAC-SHA256 keyed with this secret over the string
<code>&lt;timestamp&gt;.&lt;raw body&gt;</code>. Recompute it, compare in constant time, and reject timestamps more than a
few minutes off your clock. The JSON body has <code>event</code> (<code>tunnel.down</code>, <code>tunnel.up</code>,
<code>tunnel.test</code>), <code>tunnel_id</code>, <code>name</code>, <code>since</code>, <code>threshold_secs</code> and
<code>sent_at</code>. Use <em>Test</em> on the tunnel card to send a <code>tunnel.test</code> event right away.</p>
<p><a class="btn sec" href="/portal/tunnels">Back to tunnels</a></p>"#,
        receiver = escape(receiver),
        secret = escape(secret_hex),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{SqliteBootstrap, SqliteEnrollment, SqliteLedger};
    use axum::body::{to_bytes, Body};
    use axum::http::{HeaderMap, Request};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use tower::ServiceExt;

    const KEY: &[u8] = b"alerts-test-key";

    // ----- pure decision -----

    #[test]
    fn next_transition_holds_while_down_is_under_the_threshold() {
        assert_eq!(next_transition("up", false, 1_000, 1_100, 300), None);
        assert_eq!(next_transition("unknown", false, 1_000, 1_299, 300), None);
    }

    #[test]
    fn next_transition_fires_down_once_past_the_threshold_then_stays_quiet() {
        assert_eq!(next_transition("up", false, 1_000, 1_300, 300), Some(AlertEvent::Down));
        assert_eq!(next_transition("unknown", false, 1_000, 5_000, 300), Some(AlertEvent::Down));
        // Once persisted as "down", the same observation is silent.
        assert_eq!(next_transition("down", false, 1_000, 9_000, 300), None);
    }

    #[test]
    fn next_transition_fires_up_once_on_recovery_and_never_while_up() {
        assert_eq!(next_transition("down", true, 1_000, 1_400, 300), Some(AlertEvent::Up));
        assert_eq!(next_transition("up", true, 1_000, 1_400, 300), None);
        assert_eq!(next_transition("unknown", true, 1_000, 1_400, 300), None);
    }

    // ----- signing -----

    #[test]
    fn signature_header_is_the_hmac_over_timestamp_dot_body_the_inbound_verifier_accepts() {
        let secret = "0123abcd";
        let body = br#"{"event":"tunnel.down","tunnel_id":"t1"}"#;
        let ts = 1_757_100_000u64;
        let header = signature_header(secret, ts, body);
        let hex = header.strip_prefix("sha256=").expect("prefixed");
        // The exact receiver-side check: recompute over "<ts>.<body>" with the secret's bytes.
        assert_eq!(WebhookVerifier::new(secret.as_bytes(), 300).verify(ts, body, hex, ts + 1), Ok(()));
        assert!(WebhookVerifier::new(b"other".to_vec(), 300).verify(ts, body, hex, ts).is_err());
        assert!(WebhookVerifier::new(secret.as_bytes(), 300).verify(ts + 1, body, hex, ts).is_err());
    }

    // ----- URL / threshold validation -----

    #[test]
    fn webhook_url_validation_is_https_only_and_refuses_internal_targets() {
        let strict = WebhookPolicy::default();
        let v = |u: &str| validate_webhook_url_with(u, &strict);
        assert!(v("https://hooks.example/ct?token=x").is_ok());
        assert!(v("http://hooks.example/ct").is_err(), "plain http to a real host");
        for internal in [
            "http://127.0.0.1:8080/hook",
            "https://127.0.0.1:8080/hook",
            "http://localhost/hook",
            "https://localhost/hook",
            "https://[::1]:9/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://10.1.2.3/x",
            "https://[::ffff:127.0.0.1]/x",
        ] {
            assert!(v(internal).is_err(), "{internal}");
        }
        assert!(v("ftp://hooks.example/ct").is_err());
        assert!(v("javascript:alert(1)").is_err());
        assert!(v("https://user:pw@hooks.example/ct").is_err(), "embedded credentials");
        assert!(v("").is_err());
        assert!(v("not a url").is_err());
        // Operator opt-ins.
        let lab = WebhookPolicy::loopback_for_tests();
        assert!(validate_webhook_url_with("http://127.0.0.1:8080/hook", &lab).is_ok());
    }

    #[test]
    fn threshold_minutes_parse_to_seconds_within_bounds() {
        assert_eq!(parse_threshold_minutes("5"), Ok(300));
        assert_eq!(parse_threshold_minutes(" 1 "), Ok(60));
        assert!(parse_threshold_minutes("0").is_err());
        assert!(parse_threshold_minutes("-3").is_err());
        assert!(parse_threshold_minutes("10081").is_err());
        assert!(parse_threshold_minutes("five").is_err());
    }

    #[test]
    fn log_host_never_carries_the_path_or_query() {
        assert_eq!(url_host_for_log("https://hooks.example/ct?token=SECRET"), "https://hooks.example");
        assert_eq!(url_host_for_log("http://127.0.0.1:8080/x?y=1"), "http://127.0.0.1:8080");
        assert_eq!(url_host_for_log("nope"), "<unparseable>");
    }

    // ----- storage round trip -----

    fn store_with_tunnel() -> (Arc<SqliteTunnelStore>, String) {
        let store = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let t = store.create("alice", "web", None).unwrap().created().expect("no hostname collision");
        (store, t.id)
    }

    #[test]
    fn storage_round_trip_mints_the_secret_once_keeps_it_on_update_and_is_owner_scoped() {
        let (store, id) = store_with_tunnel();
        let created = store.upsert_alert("alice", &id, "https://hooks.example/a", 300, 1_000).unwrap();
        let secret = match created {
            Some(AlertUpsert::Created { secret_hex }) => secret_hex,
            other => panic!("expected Created, got {other:?}"),
        };
        assert_eq!(secret.len(), 64, "32 random bytes, hex");

        let a = store.alert_for("alice", &id).unwrap().expect("stored");
        assert_eq!(a.webhook_url, "https://hooks.example/a");
        assert_eq!(a.threshold_secs, 300);
        assert_eq!(a.state, "unknown");
        assert_eq!(a.state_since, 1_000);
        assert!(a.enabled);

        // Update: URL/threshold replaced, secret untouched, state reset to unknown.
        store.set_alert_state(&id, "down", 1_500).unwrap();
        assert_eq!(
            store.upsert_alert("alice", &id, "https://hooks.example/b", 600, 2_000).unwrap(),
            Some(AlertUpsert::Updated)
        );
        let row = store.alert_row_for("alice", &id).unwrap().expect("stored");
        assert_eq!(row.secret_hex, secret, "the secret survives an update");
        assert_eq!(row.alert.webhook_url, "https://hooks.example/b");
        assert_eq!(row.alert.threshold_secs, 600);
        assert_eq!(row.alert.state, "unknown");
        assert_eq!(row.name, "web");
        assert!(!row.routing_token.is_empty());

        // Owner scoping: a stranger can neither create, read, nor delete.
        assert_eq!(store.upsert_alert("bob", &id, "https://evil.example/", 60, 0).unwrap(), None);
        assert_eq!(store.alert_for("bob", &id).unwrap(), None);
        assert_eq!(store.alert_row_for("bob", &id).unwrap(), None);
        assert!(!store.delete_alert("bob", &id).unwrap());
        assert_eq!(store.upsert_alert("alice", "no-such-id", "https://x.example/", 60, 0).unwrap(), None);

        // The loop's work list sees it; delete removes it and its log.
        assert_eq!(store.all_enabled_alerts().unwrap().len(), 1);
        store.record_delivery(&id, 2_100, "tunnel.test", "ok", Some("HTTP 200")).unwrap();
        assert_eq!(store.deliveries_for("alice", &id, 10).unwrap().len(), 1);
        assert!(store.deliveries_for("bob", &id, 10).unwrap().is_empty());
        assert!(store.delete_alert("alice", &id).unwrap());
        assert_eq!(store.alert_for("alice", &id).unwrap(), None);
        assert!(store.all_enabled_alerts().unwrap().is_empty());
        assert!(!store.delete_alert("alice", &id).unwrap(), "already gone");
    }

    #[test]
    fn record_delivery_prunes_to_fifty_and_tracks_the_failure_streak() {
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, "https://hooks.example/a", 300, 0).unwrap();
        for i in 0..60 {
            store.record_delivery(&id, i, "tunnel.down", "failed", Some("HTTP 500")).unwrap();
        }
        let kept = store.deliveries_for("alice", &id, 100).unwrap();
        assert_eq!(kept.len() as i64, crate::storage::ALERT_DELIVERY_KEEP);
        assert_eq!(kept[0].ts, 59, "newest first");
        assert_eq!(kept.last().unwrap().ts, 10, "the oldest ten were pruned");
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!(a.failures, 60);
        assert_eq!(a.last_delivery_status.as_deref(), Some("failed"));
        store.record_delivery(&id, 100, "tunnel.up", "ok", None).unwrap();
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!(a.failures, 0, "a success resets the streak");
        assert_eq!(a.last_delivery_at, Some(100));
        store.record_delivery(&id, 101, "tunnel.up", "skipped", Some(rate_limit_detail().as_str())).unwrap();
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().failures, 0, "skipped leaves the streak alone");
    }

    // ----- mock servers -----

    /// What the mock receiver saw: `(X-CT-Timestamp, X-CT-Signature, raw body)` per POST.
    type Received = Arc<Mutex<Vec<(u64, String, Vec<u8>)>>>;

    async fn mock_webhook() -> (String, Received) {
        mock_webhook_delayed(0).await
    }

    /// Like [`mock_webhook`], but answers only after `delay_ms` -- a slow receiver, which is
    /// what widens the window between a budget check and the delivery that spends it.
    async fn mock_webhook_delayed(delay_ms: u64) -> (String, Received) {
        let received: Received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        let app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let sink = sink.clone();
                async move {
                    assert_eq!(
                        headers.get("content-type").and_then(|v| v.to_str().ok()),
                        Some("application/json")
                    );
                    let ts: u64 = headers.get("x-ct-timestamp").unwrap().to_str().unwrap().parse().unwrap();
                    let sig = headers.get("x-ct-signature").unwrap().to_str().unwrap().to_string();
                    sink.lock().unwrap().push((ts, sig, body.to_vec()));
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    StatusCode::NO_CONTENT
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/hook"), received)
    }

    /// A mock edge whose `/admin/tunnel-status/:token` answers `connected` from a flag
    /// and which has NO history route (an older edge: 404 -> fail open on that half).
    async fn mock_edge(connected: Arc<AtomicBool>) -> EdgeProbe {
        let app = Router::new().route(
            "/admin/tunnel-status", // #936: header form only (no `:token` path route)
            get(move |headers: HeaderMap| {
                let connected = connected.clone();
                async move {
                    assert_eq!(headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()), Some("edge-secret"));
                    Json(serde_json::json!({ "connected": connected.load(Ordering::SeqCst) }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        EdgeProbe::new(&format!("http://{addr}"), "edge-secret")
    }

    fn verify_received(secret: &str, (ts, sig, body): &(u64, String, Vec<u8>)) -> AlertPayload {
        let hex = sig.strip_prefix("sha256=").expect("sha256= prefix");
        WebhookVerifier::new(secret.as_bytes(), 300).verify(*ts, body, hex, *ts).expect("valid signature");
        let payload: AlertPayload = serde_json::from_slice(body).expect("json body");
        assert_eq!(payload.sent_at as u64, *ts, "sent_at equals the signed timestamp");
        payload
    }

    // ----- loop -----

    #[tokio::test]
    async fn loop_tick_fires_down_once_after_the_threshold_and_up_once_on_recovery() {
        let (hook_url, received) = mock_webhook().await;
        let connected = Arc::new(AtomicBool::new(false));
        let probe = mock_edge(connected.clone()).await;
        let (store, id) = store_with_tunnel();
        let secret = match store.upsert_alert("alice", &id, &hook_url, 300, 0).unwrap() {
            Some(AlertUpsert::Created { secret_hex }) => secret_hex,
            other => panic!("{other:?}"),
        };
        let http = test_client().unwrap();

        // Down from creation, still under the threshold: nothing, state untouched.
        tick(&store, Some(&probe), &http, 100).await;
        assert!(received.lock().unwrap().is_empty());
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "unknown");

        // Past the threshold: exactly one tunnel.down, `since` = the reference (creation).
        tick(&store, Some(&probe), &http, 400).await;
        tick(&store, Some(&probe), &http, 460).await;
        {
            let got = received.lock().unwrap();
            assert_eq!(got.len(), 1, "down fires once, not every tick");
            let p = verify_received(&secret, &got[0]);
            assert_eq!(p.event, "tunnel.down");
            assert_eq!(p.tunnel_id, id);
            assert_eq!(p.name, "web");
            assert_eq!(p.since, 0);
            assert_eq!(p.threshold_secs, 300);
        }
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!(a.state, "down");
        assert_eq!(a.state_since, 0);
        assert_eq!(a.last_delivery_status.as_deref(), Some("ok"));

        // Recovery: exactly one tunnel.up, then quiet while up.
        connected.store(true, Ordering::SeqCst);
        tick(&store, Some(&probe), &http, 500).await;
        tick(&store, Some(&probe), &http, 560).await;
        {
            let got = received.lock().unwrap();
            assert_eq!(got.len(), 2);
            let p = verify_received(&secret, &got[1]);
            assert_eq!(p.event, "tunnel.up");
            assert_eq!(p.since, 500);
        }
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!(a.state, "up");
        assert_eq!(a.state_since, 500);
        assert_eq!(a.last_seen_hint, Some(560));

        // A short blip under the threshold after that: no event, still "up".
        connected.store(false, Ordering::SeqCst);
        tick(&store, Some(&probe), &http, 700).await;
        assert_eq!(received.lock().unwrap().len(), 2);
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "up");
        // ...but measured from the last seen-up time (560), 860 crosses it.
        tick(&store, Some(&probe), &http, 860).await;
        let got = received.lock().unwrap();
        assert_eq!(got.len(), 3);
        let p = verify_received(&secret, &got[2]);
        assert_eq!(p.event, "tunnel.down");
        assert_eq!(p.since, 560, "outage start is the last time the tunnel was seen up");

        let log = store.deliveries_for("alice", &id, 10).unwrap();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].event, "tunnel.down");
        assert_eq!(log[0].status, "ok");
        assert_eq!(log[0].detail.as_deref(), Some("delivered (attempt 1)"));
    }

    #[tokio::test]
    async fn loop_tick_leaves_an_alert_alone_when_the_edge_cannot_be_asked() {
        // A dead edge port: both lookups fail -> None -> no evaluation, never "down".
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let probe = EdgeProbe::new(&format!("http://{addr}"), "edge-secret");
        let (hook_url, received) = mock_webhook().await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        tick(&store, Some(&probe), &test_client().unwrap(), 10_000).await;
        assert!(received.lock().unwrap().is_empty());
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "unknown");
        // And with no edge configured at all, likewise.
        tick(&store, None, &test_client().unwrap(), 10_000).await;
        assert!(received.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rate_limit_refuses_the_twenty_first_delivery_in_an_hour() {
        let (hook_url, received) = mock_webhook().await;
        let connected = Arc::new(AtomicBool::new(false));
        let probe = mock_edge(connected).await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        let now = 10_000;
        for i in 0..19 {
            store.record_delivery(&id, now - 100 - i, "tunnel.up", "ok", None).unwrap();
        }
        assert!(!rate_limited(&store, "alice", now), "19 in the window is still allowed");
        store.record_delivery(&id, now - 50, "tunnel.down", "failed", Some("HTTP 500")).unwrap();
        assert!(rate_limited(&store, "alice", now), "20 in the window spends the budget");
        assert!(!rate_limited(&store, "bob", now), "per owner, not global");

        // The 21st (a real down transition) is refused: nothing sent, state NOT transitioned
        // (so it catches up later), one skipped row -- and only one, however often refused.
        let http = test_client().unwrap();
        tick(&store, Some(&probe), &http, now).await;
        tick(&store, Some(&probe), &http, now + 60).await;
        assert!(received.lock().unwrap().is_empty(), "no delivery went out");
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!(a.state, "unknown", "left un-transitioned to catch up once the window frees");
        let log = store.deliveries_for("alice", &id, 100).unwrap();
        assert_eq!(log.iter().filter(|d| d.status == "skipped").count(), 1);
        assert_eq!(log[0].detail.as_deref(), Some(rate_limit_detail().as_str()));
        assert!(rate_limited(&store, "alice", now), "a skipped row does not extend the budget");

        // An hour later the window has freed and the alert fires.
        assert!(!rate_limited(&store, "alice", now + 3_601));
        tick(&store, Some(&probe), &http, now + 3_601).await;
        assert_eq!(received.lock().unwrap().len(), 1);
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "down");
    }

    #[tokio::test]
    async fn loop_stops_when_the_shutdown_signal_fires() {
        let (store, _id) = store_with_tunnel();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_alert_loop_with(store, None, rx, Duration::from_millis(20)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!handle.is_finished(), "runs until told to stop");
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle).await.expect("stops promptly").unwrap();
    }

    // ----- concurrency and revalidation (#937, #980) -----

    /// `n` tunnels of "alice", their alert ids sorted ascending (= the order
    /// `all_enabled_alerts` returns them in).
    fn store_with_tunnels(n: usize) -> (Arc<SqliteTunnelStore>, Vec<String>) {
        let store = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let mut ids: Vec<String> = (0..n)
            .map(|i| store.create("alice", &format!("web{i}"), None).unwrap().created().expect("no collision").id)
            .collect();
        ids.sort();
        (store, ids)
    }

    #[tokio::test]
    async fn one_slow_receiver_does_not_delay_the_other_alerts_937() {
        // The slow receiver belongs to the alert listed FIRST, so a sequential tick would
        // reach the fast one only after the slow delivery finished.
        let (slow_url, slow_seen) = mock_webhook_delayed(2_000).await;
        let (fast_url, fast_seen) = mock_webhook().await;
        let (store, ids) = store_with_tunnels(2);
        store.upsert_alert("alice", &ids[0], &slow_url, 60, 0).unwrap();
        store.upsert_alert("alice", &ids[1], &fast_url, 60, 0).unwrap();
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;

        let st = store.clone();
        let tick_task = tokio::spawn(async move {
            let http = test_client().unwrap();
            tick(&st, Some(&probe), &http, 1_000).await;
        });
        tokio::time::timeout(Duration::from_millis(1_000), async {
            while fast_seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the fast receiver is served while the slow one is still being waited on");
        // The slow alert's own probe and delivery run as a separate task: it has not necessarily
        // reached its receiver at the instant the fast one was served (asserting that at once failed
        // about one run in thirty under load). Wait for it -- well inside the 2 s it then holds the tick.
        tokio::time::timeout(Duration::from_millis(1_000), async {
            while slow_seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the slow delivery started alongside the fast one, not after it");
        assert!(!tick_task.is_finished(), "the slow delivery is still in flight");
        assert_eq!(slow_seen.lock().unwrap().len(), 1, "both deliveries started together");

        tick_task.await.unwrap();
        assert_eq!(store.alert_for("alice", &ids[0]).unwrap().unwrap().state, "down");
        assert_eq!(store.alert_for("alice", &ids[1]).unwrap().unwrap().state, "down");
    }

    #[tokio::test]
    async fn a_tick_after_shutdown_starts_no_new_alert_937() {
        let (hook_url, seen) = mock_webhook().await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;
        let (_tx, rx) = tokio::sync::watch::channel(true);
        tick_with(&store, Some(&probe), &test_client().unwrap(), 1_000, Some(&rx)).await;
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "unknown");
    }

    #[tokio::test]
    async fn an_alert_edited_during_its_delivery_keeps_its_fresh_state_980() {
        let (old_url, old_seen) = mock_webhook_delayed(600).await;
        let (new_url, new_seen) = mock_webhook().await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &old_url, 60, 0).unwrap();
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;

        let st = store.clone();
        let tick_task = tokio::spawn(async move {
            tick(&st, Some(&probe), &test_client().unwrap(), 1_000).await;
        });
        // Wait until the delivery to the old URL is under way, then the owner replaces it.
        tokio::time::timeout(Duration::from_secs(2), async {
            while old_seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        store.upsert_alert("alice", &id, &new_url, 60, 1_001).unwrap();
        tick_task.await.unwrap();

        // The stale "down" decision must not overwrite the reset: the new receiver has not
        // been told anything yet, so the alert is still "unknown" ...
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!((a.state.as_str(), a.state_since), ("unknown", 1_001));
        assert!(new_seen.lock().unwrap().is_empty());
        // ... and the next tick tells it.
        tick(&store, Some(&mock_edge(Arc::new(AtomicBool::new(false))).await), &test_client().unwrap(), 1_100).await;
        assert_eq!(new_seen.lock().unwrap().len(), 1, "the new receiver gets its tunnel.down");
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "down");
    }

    #[tokio::test]
    async fn a_listed_alert_that_was_replaced_or_removed_is_not_delivered_to_the_old_url_980() {
        let (old_url, old_seen) = mock_webhook().await;
        let (new_url, new_seen) = mock_webhook().await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &old_url, 60, 0).unwrap();
        let http = test_client().unwrap();
        let listed = store.all_enabled_alerts().unwrap().remove(0);

        // Replaced after the tick listed it: the delivery goes to the current URL.
        store.upsert_alert("alice", &id, &new_url, 60, 500).unwrap();
        evaluate_one(&store, &http, &listed, false, 1_000).await;
        assert!(old_seen.lock().unwrap().is_empty(), "never the replaced URL");
        assert_eq!(new_seen.lock().unwrap().len(), 1);

        // Removed after listing: nothing is sent at all.
        assert!(store.delete_alert("alice", &id).unwrap());
        evaluate_one(&store, &http, &listed, false, 2_000).await;
        assert_eq!(new_seen.lock().unwrap().len(), 1);
        assert!(old_seen.lock().unwrap().is_empty());
    }

    // ----- #1023 redelivery -----

    /// A receiver that answers 503 until `healthy` is set; records every POST.
    async fn mock_webhook_flaky(healthy: Arc<AtomicBool>) -> (String, Received) {
        let received: Received = Arc::new(Mutex::new(Vec::new()));
        let sink = received.clone();
        let app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let (sink, healthy) = (sink.clone(), healthy.clone());
                async move {
                    let ts: u64 = headers.get("x-ct-timestamp").unwrap().to_str().unwrap().parse().unwrap();
                    let sig = headers.get("x-ct-signature").unwrap().to_str().unwrap().to_string();
                    sink.lock().unwrap().push((ts, sig, body.to_vec()));
                    if healthy.load(Ordering::SeqCst) {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}/hook"), received)
    }

    fn pending(store: &SqliteTunnelStore) -> Option<AlertRetry> {
        store.all_enabled_alerts().unwrap().remove(0).retry
    }

    #[tokio::test]
    async fn a_failed_down_is_redelivered_on_later_ticks_with_bounded_backoff_1023() {
        let healthy = Arc::new(AtomicBool::new(false));
        let (hook_url, received) = mock_webhook_flaky(healthy.clone()).await;
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;
        let (store, id) = store_with_tunnel();
        let secret = match store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap() {
            Some(AlertUpsert::Created { secret_hex }) => secret_hex,
            other => panic!("{other:?}"),
        };
        let http = test_client().unwrap();
        let posts = || received.lock().unwrap().len();

        // The down fires with its three in-tick attempts, fails, and is marked for redelivery.
        tick(&store, Some(&probe), &http, 1_000).await;
        assert_eq!(posts(), LOOP_ATTEMPTS);
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!((a.state.as_str(), a.last_delivery_status.as_deref()), ("down", Some("failed")), "state persisted");
        assert_eq!(pending(&store), Some(AlertRetry { event: "tunnel.down".into(), attempts: 0, next_at: 1_060 }));

        // Not due yet: quiet.
        tick(&store, Some(&probe), &http, 1_030).await;
        assert_eq!(posts(), LOOP_ATTEMPTS, "no hammering before the first delay");

        // Redelivery 1 after 1 min (one attempt), fails; next after 5 min.
        tick(&store, Some(&probe), &http, 1_060).await;
        assert_eq!(posts(), LOOP_ATTEMPTS + 1);
        assert_eq!(pending(&store), Some(AlertRetry { event: "tunnel.down".into(), attempts: 1, next_at: 1_360 }));
        tick(&store, Some(&probe), &http, 1_359).await;
        assert_eq!(posts(), LOOP_ATTEMPTS + 1);

        // The receiver is back: redelivery 2 succeeds and clears the marker.
        healthy.store(true, Ordering::SeqCst);
        tick(&store, Some(&probe), &http, 1_360).await;
        assert_eq!(posts(), LOOP_ATTEMPTS + 2);
        assert_eq!(pending(&store), None, "delivered -> nothing pending");
        tick(&store, Some(&probe), &http, 5_000).await;
        tick(&store, Some(&probe), &http, 9_000).await;
        assert_eq!(posts(), LOOP_ATTEMPTS + 2, "and nothing more is ever sent for it");

        // The redelivered event is the same one, freshly signed.
        let got = received.lock().unwrap();
        let (first, last) = (verify_received(&secret, &got[0]), verify_received(&secret, got.last().unwrap()));
        assert_eq!((last.event.as_str(), last.since, last.tunnel_id.as_str()), (first.event.as_str(), first.since, id.as_str()));
        assert_eq!(last.event, "tunnel.down");
        drop(got);
        let a = store.alert_for("alice", &id).unwrap().unwrap();
        assert_eq!((a.last_delivery_status.as_deref(), a.failures), (Some("ok"), 0), "the streak ends with the success");
    }

    #[tokio::test]
    async fn redelivery_gives_up_after_three_tries_1023() {
        let (hook_url, received) = mock_webhook_flaky(Arc::new(AtomicBool::new(false))).await;
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        let http = test_client().unwrap();
        tick(&store, Some(&probe), &http, 1_000).await; // down, 3 attempts
        tick(&store, Some(&probe), &http, 1_060).await; // redelivery 1 (+60 s)
        tick(&store, Some(&probe), &http, 1_360).await; // redelivery 2 (+300 s)
        assert!(pending(&store).is_some());
        tick(&store, Some(&probe), &http, 2_260).await; // redelivery 3 (+900 s) -- the last
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS + 3);
        assert_eq!(pending(&store), None, "given up after the third redelivery");
        for t in [3_000, 10_000, 100_000] {
            tick(&store, Some(&probe), &http, t).await;
        }
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS + 3, "no fourth redelivery, ever");
        assert_eq!(store.alert_for("alice", &id).unwrap().unwrap().state, "down", "the state itself is untouched");
    }

    #[tokio::test]
    async fn a_redelivery_spends_the_hourly_budget_and_waits_when_it_is_gone_1023() {
        let (hook_url, received) = mock_webhook_flaky(Arc::new(AtomicBool::new(false))).await;
        let probe = mock_edge(Arc::new(AtomicBool::new(false))).await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        let http = test_client().unwrap();
        // 18 deliveries already used this hour: the failing down takes the 19th, one redelivery the 20th.
        for i in 0..(MAX_DELIVERIES_PER_HOUR - 2) {
            store.record_delivery(&id, 990 + i, "tunnel.test", "ok", None).unwrap();
        }
        tick(&store, Some(&probe), &http, 1_000).await;
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS);
        tick(&store, Some(&probe), &http, 1_060).await; // redelivery 1 takes the last slot
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS + 1);
        assert_eq!(store.delivery_count_since("alice", 1_060 - 3600).unwrap(), MAX_DELIVERIES_PER_HOUR);
        // Budget gone: the next redelivery is due at 1360 but waits (marker kept, nothing sent).
        tick(&store, Some(&probe), &http, 1_360).await;
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS + 1, "no send beyond the budget");
        assert_eq!(pending(&store).map(|r| r.attempts), Some(1), "the marker waits for the window to free");
        // Once the hour has passed it goes out.
        tick(&store, Some(&probe), &http, 5_000).await;
        assert_eq!(received.lock().unwrap().len(), LOOP_ATTEMPTS + 2);
    }

    #[tokio::test]
    async fn recovery_and_edits_retire_a_pending_redelivery_1023() {
        let healthy = Arc::new(AtomicBool::new(false));
        let (hook_url, received) = mock_webhook_flaky(healthy.clone()).await;
        let connected = Arc::new(AtomicBool::new(false));
        let probe = mock_edge(connected.clone()).await;
        let (store, id) = store_with_tunnel();
        store.upsert_alert("alice", &id, &hook_url, 60, 0).unwrap();
        let http = test_client().unwrap();
        tick(&store, Some(&probe), &http, 1_000).await; // down fails
        assert!(pending(&store).is_some());

        // The tunnel comes back and the receiver too: the transition to up supersedes the stale down.
        connected.store(true, Ordering::SeqCst);
        healthy.store(true, Ordering::SeqCst);
        tick(&store, Some(&probe), &http, 1_010).await;
        assert_eq!(pending(&store), None);
        let events: Vec<String> = received
            .lock()
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice::<AlertPayload>(&r.2).unwrap().event)
            .collect();
        assert_eq!(events, ["tunnel.down", "tunnel.down", "tunnel.down", "tunnel.up"], "no down redelivery after the up");
        tick(&store, Some(&probe), &http, 9_000).await;
        assert_eq!(received.lock().unwrap().len(), 4);

        // An edit of the alert drops a pending marker with the rest of the old state.
        healthy.store(false, Ordering::SeqCst);
        connected.store(false, Ordering::SeqCst);
        tick(&store, Some(&probe), &http, 10_000).await; // down (since 9_000: last seen up) fails again
        assert!(pending(&store).is_some());
        store.upsert_alert("alice", &id, &hook_url, 120, 10_001).unwrap();
        assert_eq!(pending(&store), None, "an edit clears the marker");
    }

    /// The marker columns are additive: a database file written before #1023 gains them in place.
    #[test]
    fn opening_a_pre_1023_database_adds_the_redelivery_columns_in_place() {
        let path = std::env::temp_dir().join(format!("ct_alerts_1023_{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE tunnel_alerts (
                     tunnel_id TEXT PRIMARY KEY, subject TEXT NOT NULL, webhook_url TEXT NOT NULL,
                     secret_hex TEXT NOT NULL, threshold_secs INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                     state TEXT NOT NULL DEFAULT 'unknown', state_since INTEGER NOT NULL, last_seen_hint INTEGER,
                     last_delivery_at INTEGER, last_delivery_status TEXT, failures INTEGER NOT NULL DEFAULT 0,
                     created_at INTEGER NOT NULL
                 );
                 INSERT INTO tunnel_alerts (tunnel_id, subject, webhook_url, secret_hex, threshold_secs, state_since, created_at)
                 VALUES ('t1', 'alice', 'https://example.org/h', 'aa', 60, 0, 0);",
            )
            .unwrap();
        }
        let store = SqliteTunnelStore::open(path.to_str().unwrap()).unwrap();
        drop(store);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let cols: Vec<String> = conn
            .prepare("PRAGMA table_info(tunnel_alerts)")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for c in ["retry_event", "retry_attempts", "retry_next_at"] {
            assert!(cols.iter().any(|x| x == c), "{c} added: {cols:?}");
        }
        let (attempts, event): (i64, Option<String>) = conn
            .query_row("SELECT retry_attempts, retry_event FROM tunnel_alerts WHERE tunnel_id = 't1'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!((attempts, event), (0, None), "the existing row is untouched, nothing pending");
        let _ = std::fs::remove_file(&path);
    }

    // ----- portal routes -----

    fn portal_app() -> (Router, Arc<SqliteTunnelStore>) {
        let tunnels = Arc::new(SqliteTunnelStore::open_in_memory().unwrap());
        let edge_mesh = crate::edge_mesh::EdgeMeshHandle::new(
            Arc::new(crate::edge_mesh::SqliteEdgeMesh::open_in_memory().unwrap()),
            Arc::from("test-edge"),
        );
        let app = crate::portal_api::portal_api_router(
            KEY,
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            tunnels.clone(),
            Arc::new(SqliteEnrollment::open_in_memory().unwrap()),
            Arc::new(SqliteBootstrap::open_in_memory().unwrap()),
            "https://portal.example",
            None,
            None,
            None,
            None,
            edge_mesh,
            None,
        );
        (app, tunnels)
    }

    fn cookie(subject: &str) -> String {
        format!("ct_portal_session={}", crate::portal::sign_session_for_test(KEY, subject))
    }

    async fn post_form(app: &Router, path: &str, subject: &str, form: &str) -> (StatusCode, String) {
        let resp = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header("cookie", cookie(subject))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn get_page(app: &Router, path: &str, subject: &str) -> (StatusCode, String) {
        let resp = app
            .clone()
            .oneshot(Request::get(path).header("cookie", cookie(subject)).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn portal_create_rejects_bad_input_with_400_is_owner_scoped_404_and_shows_the_secret_once() {
        let (app, tunnels) = portal_app();
        let t = tunnels.create("alice", "web", None).unwrap().created().unwrap();
        let path = format!("/portal/tunnels/{}/alert", t.id);

        let plain_http = "webhook_url=http%3A%2F%2Fhooks.example%2Fct&threshold_minutes=5";
        let (status, _) = post_form(&app, &path, "alice", plain_http).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "plain http to a real host");
        let zero = "webhook_url=https%3A%2F%2Fhooks.example%2Fct&threshold_minutes=0";
        let (status, _) = post_form(&app, &path, "alice", zero).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "threshold < 1");
        let nan = "webhook_url=https%3A%2F%2Fhooks.example%2Fct&threshold_minutes=x";
        let (status, _) = post_form(&app, &path, "alice", nan).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "non-numeric threshold");
        assert_eq!(tunnels.alert_for("alice", &t.id).unwrap(), None, "nothing stored on a 400");

        let good = "webhook_url=https%3A%2F%2Fhooks.example%2Fct%3Ftoken%3Dabc&threshold_minutes=5";
        let (status, _) = post_form(&app, &path, "bob", good).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "a stranger gets 404, never 403");
        let (status, _) = post_form(&app, "/portal/tunnels/no-such-id/alert", "alice", good).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The owner's create answers with the secret-once page (200, not a redirect).
        let (status, html) = post_form(&app, &path, "alice", good).await;
        assert_eq!(status, StatusCode::OK);
        let row = tunnels.alert_row_for("alice", &t.id).unwrap().expect("stored");
        assert!(html.contains(&row.secret_hex), "the secret is rendered exactly here");
        assert!(html.contains("will not be shown again"));
        assert!(html.contains("copyCode(this)"), "a Copy button");
        assert!(html.contains("https://hooks.example"), "the receiver host is named");
        assert!(!html.contains("token=abc"), "the URL's query never appears on the page");
        assert_eq!(row.alert.threshold_secs, 300);

        // An update redirects and does NOT show the secret again; the card never does either.
        let update = "webhook_url=https%3A%2F%2Fhooks.example%2Fv2&threshold_minutes=10";
        let (status, html) = post_form(&app, &path, "alice", update).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(!html.contains(&row.secret_hex));
        let (status, html) = get_page(&app, "/portal/tunnels", "alice").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Dead-man alert"), "{html}");
        assert!(html.contains("https://hooks.example/v2"), "the form is prefilled with the current URL");
        assert!(html.contains(r#"value="10""#), "and threshold");
        assert!(html.contains("not checked yet"));
        assert!(html.contains(&format!("/portal/tunnels/{}/alert/test", t.id)));
        assert!(html.contains(&format!("/portal/tunnels/{}/alert/delete", t.id)));
        assert!(!html.contains(&row.secret_hex), "the secret is never rendered on the card");
        assert_eq!(tunnels.alert_row_for("alice", &t.id).unwrap().unwrap().secret_hex, row.secret_hex);

        // Remove: owner-scoped too, and the card offers set-up again afterwards.
        let del = format!("/portal/tunnels/{}/alert/delete", t.id);
        assert_eq!(post_form(&app, &del, "bob", "").await.0, StatusCode::NOT_FOUND);
        assert_eq!(post_form(&app, &del, "alice", "").await.0, StatusCode::SEE_OTHER);
        assert_eq!(post_form(&app, &del, "alice", "").await.0, StatusCode::NOT_FOUND, "already removed");
        let (_, html) = get_page(&app, "/portal/tunnels", "alice").await;
        assert!(html.contains("not configured"));
    }

    #[tokio::test]
    async fn portal_test_route_delivers_a_signed_tunnel_test_event_and_logs_it() {
        let (hook_url, received) = mock_webhook().await;
        let (app, tunnels) = portal_app();
        let t = tunnels.create("alice", "web", None).unwrap().created().unwrap();
        let secret = match tunnels.upsert_alert("alice", &t.id, &hook_url, 300, 1_000).unwrap() {
            Some(AlertUpsert::Created { secret_hex }) => secret_hex,
            other => panic!("{other:?}"),
        };
        let path = format!("/portal/tunnels/{}/alert/test", t.id);

        assert_eq!(post_form(&app, &path, "bob", "").await.0, StatusCode::NOT_FOUND);
        assert!(received.lock().unwrap().is_empty());

        let (status, _) = post_form(&app, &path, "alice", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let got = received.lock().unwrap();
        assert_eq!(got.len(), 1);
        let p = verify_received(&secret, &got[0]);
        assert_eq!(p.event, "tunnel.test");
        assert_eq!(p.tunnel_id, t.id);
        assert_eq!(p.name, "web");
        assert_eq!(p.threshold_secs, 300);
        assert_eq!(p.since, 1_000);
        drop(got);

        let log = tunnels.deliveries_for("alice", &t.id, 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].event, "tunnel.test");
        assert_eq!(log[0].status, "ok");
        let (_, html) = get_page(&app, "/portal/tunnels", "alice").await;
        assert!(html.contains("<td>tunnel.test</td><td>ok</td>"), "{html}");

        // A spent budget makes the button answer 429 instead of sending.
        for i in 0..19 {
            tunnels.record_delivery(&t.id, unix_now() - i, "tunnel.up", "ok", None).unwrap();
        }
        let (status, body) = post_form(&app, &path, "alice", "").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(received.lock().unwrap().len(), 1, "nothing more was sent");
    }

    /// #945: the budget check and its consumption are one step. 20 parallel Test presses
    /// against a slow receiver with 5 slots left must send exactly 5 -- before the fix every
    /// request read the same pre-delivery count and all 20 went out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_test_presses_never_exceed_the_hourly_budget() {
        let (hook_url, received) = mock_webhook_delayed(300).await;
        let (app, tunnels) = portal_app();
        let t = tunnels.create("alice", "web", None).unwrap().created().unwrap();
        tunnels.upsert_alert("alice", &t.id, &hook_url, 300, 1_000).unwrap();
        let used = MAX_DELIVERIES_PER_HOUR - 5;
        for i in 0..used {
            tunnels.record_delivery(&t.id, unix_now() - i, "tunnel.up", "ok", None).unwrap();
        }
        let path = format!("/portal/tunnels/{}/alert/test", t.id);
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (app, path) = (app.clone(), path.clone());
            set.spawn(async move { post_form(&app, &path, "alice", "").await.0 });
        }
        let (mut accepted, mut refused) = (0, 0);
        while let Some(status) = set.join_next().await {
            match status.unwrap() {
                StatusCode::SEE_OTHER => accepted += 1,
                StatusCode::TOO_MANY_REQUESTS => refused += 1,
                other => panic!("unexpected {other}"),
            }
        }
        assert_eq!((accepted, refused), (5, 15), "exactly the remaining budget is accepted");
        assert_eq!(received.lock().unwrap().len(), 5, "and exactly that many requests went out");
        let spent = tunnels.delivery_count_since("alice", unix_now() - 3_600).unwrap();
        assert_eq!(spent, MAX_DELIVERIES_PER_HOUR, "the budget is spent, not exceeded");
    }

    /// #945: the Test button draws on the same hourly budget as real down/up alerts -- it is
    /// not a way around it, and it cannot starve them past the limit either.
    #[tokio::test]
    async fn test_deliveries_count_against_the_budget_shared_with_real_alerts() {
        let (hook_url, received) = mock_webhook().await;
        let connected = Arc::new(AtomicBool::new(false));
        let probe = mock_edge(connected).await;
        let (app, tunnels) = portal_app();
        let t = tunnels.create("alice", "web", None).unwrap().created().unwrap();
        tunnels.upsert_alert("alice", &t.id, &hook_url, 60, 0).unwrap();
        let path = format!("/portal/tunnels/{}/alert/test", t.id);
        for n in 0..MAX_DELIVERIES_PER_HOUR {
            let (status, body) = post_form(&app, &path, "alice", "").await;
            assert_eq!(status, StatusCode::SEE_OTHER, "test {n}: {body}");
        }
        assert_eq!(tunnels.delivery_count_since("alice", unix_now() - 3_600).unwrap(), MAX_DELIVERIES_PER_HOUR);
        let (status, _) = post_form(&app, &path, "alice", "").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "Test is refused once the budget is spent");

        // The real alert path sees the budget the Test presses spent.
        tick(&tunnels, Some(&probe), &test_client().unwrap(), unix_now()).await;
        assert_eq!(received.lock().unwrap().len(), MAX_DELIVERIES_PER_HOUR as usize, "no down alert went out");
        assert_eq!(tunnels.alert_for("alice", &t.id).unwrap().unwrap().state, "unknown");
    }

    #[tokio::test]
    async fn portal_test_route_logs_a_failed_delivery_without_leaking_the_url() {
        // A dead receiver port: connection refused -> "failed", detail classified only.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let (app, tunnels) = portal_app();
        let t = tunnels.create("alice", "web", None).unwrap().created().unwrap();
        tunnels.upsert_alert("alice", &t.id, &format!("http://{addr}/hook?token=SECRET"), 300, 0).unwrap();
        let (status, _) = post_form(&app, &format!("/portal/tunnels/{}/alert/test", t.id), "alice", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let log = tunnels.deliveries_for("alice", &t.id, 10).unwrap();
        assert_eq!(log[0].status, "failed");
        let detail = log[0].detail.clone().unwrap();
        assert_eq!(detail, "failed after 1 attempt(s)", "coarse outcome only");
        assert!(!detail.contains("SECRET") && !detail.contains("hook"), "{detail}");
        assert_eq!(tunnels.alert_for("alice", &t.id).unwrap().unwrap().failures, 1);
    }

    /// #927: with the default (strict) policy a webhook to loopback is refused both at
    /// registration and at delivery, the receiver never sees a request, and the outcome
    /// is a coarse "failed" that reveals nothing about the target.
    #[tokio::test]
    async fn loopback_webhook_is_refused_without_operator_opt_in() {
        let (hook_url, received) = mock_webhook().await; // http://127.0.0.1:<port>/hook
        let strict = WebhookPolicy::default();
        assert!(validate_webhook_url_with(&hook_url, &strict).is_err(), "registration refuses it");
        assert!(validate_webhook_url_with(&hook_url.replace("http://", "https://"), &strict).is_err());

        // A row stored before the guard existed: delivery must still refuse.
        let (store, id) = store_with_tunnel();
        let secret = match store.upsert_alert("alice", &id, &hook_url, 300, 0).unwrap() {
            Some(AlertUpsert::Created { secret_hex }) => secret_hex,
            other => panic!("{other:?}"),
        };
        let row = store.alert_row_for("alice", &id).unwrap().unwrap();
        let payload = AlertPayload::new(AlertEvent::Test, &row, 0, 1_000);
        let client = WebhookClient::with_policy(strict.clone()).unwrap();
        let out = deliver(&client, &hook_url, &secret, &payload, 3).await;
        assert!(!out.ok);
        assert_eq!(out.detail, "failed: target not permitted");
        assert!(received.lock().unwrap().is_empty(), "the loopback receiver was never contacted");

        // A host *name* is stopped at connect time by the resolver, on the resolved address.
        let by_name = hook_url.replace("127.0.0.1", "localhost.");
        let out = deliver(&client, &by_name, &secret, &payload, 1).await;
        assert!(!out.ok);
        assert!(received.lock().unwrap().is_empty());

        // Control: the same receiver is reachable once the operator allow-lists it.
        let lab = WebhookClient::with_policy(WebhookPolicy::loopback_for_tests()).unwrap();
        assert!(deliver(&lab, &hook_url, &secret, &payload, 1).await.ok);
        assert_eq!(received.lock().unwrap().len(), 1);
    }

    /// #936: the alert probe runs once a minute per alert; its edge calls must name the tunnel
    /// in `x-ct-routing-token`, never in the URL path (where the token lands in every
    /// proxy/LB/access log between the control plane and the edge).
    #[tokio::test]
    async fn the_probe_sends_the_routing_token_in_a_header_never_in_the_url_936() {
        use crate::edge_admin_route::test_support::recording_edge;
        let (base, seen) = recording_edge(|_| axum::http::StatusCode::OK).await;
        let probe = EdgeProbe::new(&base, "edge-secret");
        let tok = "7d".repeat(32);
        // The mock answers `{"connected":false}` for both lookups, so both are issued.
        assert_eq!(probe.tunnel_up(&tok).await, Some(false));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "tunnel-status then history: {seen:?}");
        for (uri, hdr) in seen.iter() {
            assert!(!uri.contains(&tok), "routing token in the URL: {uri}");
            assert_eq!(hdr.as_deref(), Some(tok.as_str()), "{uri}");
        }
        assert!(seen[0].0.starts_with("/admin/tunnel-status") && seen[1].0.starts_with("/internal/tunnel/history?limit=1"), "{seen:?}");
    }
}
