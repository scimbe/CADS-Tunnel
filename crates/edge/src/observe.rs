//! Edge observability endpoint (#10, ADR-0016).
//!
//! Serves the Edge's data-plane gauges over HTTP in the Prometheus text
//! exposition format so a scraper can read `GET /metrics`. The Edge is
//! provider-blind, so this exposes **only metadata/counters** — how many tunnels
//! and Agent registrations the Edge is serving — never any payload.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use quinn::Connection;

use crate::state::{ConnectionCap, EdgeState};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Gauge lines for the earliest leaf-certificate expiry (#1041); empty when unknown.
/// `seconds_left` is negative once a certificate has expired.
fn leaf_cert_expiry_lines(not_after: Option<i64>, now: i64) -> String {
    let Some(na) = not_after else { return String::new() };
    format!(
        "# HELP ct_edge_leaf_cert_not_after_timestamp_seconds Earliest expiry (unix time) of \
         the leaf certificates this edge process issued for its acceptors; they are not rotated \
         in-process, so this is when a restart becomes mandatory (#1041).\n\
         # TYPE ct_edge_leaf_cert_not_after_timestamp_seconds gauge\n\
         ct_edge_leaf_cert_not_after_timestamp_seconds {na}\n\
         # HELP ct_edge_leaf_cert_seconds_left Seconds until that expiry; negative = already \
         expired. scripts/edge-watch.sh alarms below CT_EDGE_CERT_MIN_DAYS (default 14 days).\n\
         # TYPE ct_edge_leaf_cert_seconds_left gauge\n\
         ct_edge_leaf_cert_seconds_left {left}\n",
        left = na.saturating_sub(now),
    )
}

/// Render the Edge's live gauges in the Prometheus text exposition format.
/// Generic over the handle type so it is unit-testable without live QUIC
/// connections (O1: live gauges; cumulative counters land in O2).
///
/// `ws_channel_cap` is the video-conferencing feature's browser WebSocket channel
/// listener's connection cap (`None` when that listener/cap is disabled) -- unlike
/// every gauge above, which reads from `EdgeState`, this reads directly from the
/// `ConnectionCap` itself (ws_channel.rs has no `EdgeState` of its own; wiring one in
/// just for this would be a much larger, unrelated change for one metric).
pub fn render_edge_metrics<H: Clone>(
    state: &EdgeState<H>,
    ws_channel_cap: Option<&ConnectionCap>,
) -> String {
    // #775: no sample at all before the reaper's first tick (a few seconds after
    // boot) -- same "absent renders nothing" convention as every other best-effort
    // gauge in this file, rather than a misleading placeholder value.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let reaper_tick_line = match state.reap_tick_secs_ago(now) {
        Some(secs) => format!("ct_edge_tcp_fallback_reaper_last_tick_seconds_ago {secs}\n"),
        None => String::new(),
    };
    // trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    // One line per `AgentKeyReason`, summed across every tracked tunnel --
    // never a per-tunnel identifier (the hash prefix stays admin-only).
    let agent_key_violations = {
        use crate::state::AgentKeyReason;
        let mut s = String::from(
            "# HELP ct_edge_agent_key_violations_total Agent-key policy observations since \
             start, by reason, summed across every tracked tunnel.\n\
             # TYPE ct_edge_agent_key_violations_total counter\n",
        );
        for reason in AgentKeyReason::ALL {
            s.push_str(&format!(
                "ct_edge_agent_key_violations_total{{reason=\"{}\"}} {}\n",
                reason.as_str(),
                state.agent_key_violations_by_reason(reason)
            ));
        }
        s
    };
    let (relay_bytes_browser, relay_bytes_dataplane, relay_bytes_tcp_fallback) =
        state.relay_bytes_by_kind();
    let (channel_relay_bytes, channel_splices) = crate::channel_broker::channel_relay_totals();
    let mut out = format!(
        "# HELP ct_edge_active_tunnels Distinct routing tokens with at least one live agent.\n\
         # TYPE ct_edge_active_tunnels gauge\n\
         ct_edge_active_tunnels {tunnels}\n\
         # HELP ct_edge_active_agents Total live agent registrations (redundant agents counted).\n\
         # TYPE ct_edge_active_agents gauge\n\
         ct_edge_active_agents {agents}\n\
         # HELP ct_edge_registrations_total Agent registrations accepted since start.\n\
         # TYPE ct_edge_registrations_total counter\n\
         ct_edge_registrations_total {registrations}\n\
         {agent_key_violations}\
         # HELP ct_edge_agent_key_authority_refused_total Agent-key states refused because they came from another control-plane database or under another note key than this Edge accepts.\n\
         # TYPE ct_edge_agent_key_authority_refused_total counter\n\
         ct_edge_agent_key_authority_refused_total {authority_refused}\n\
         # HELP ct_edge_relays_total Client relays served since start.\n\
         # TYPE ct_edge_relays_total counter\n\
         ct_edge_relays_total {relays}\n\
         # HELP ct_edge_relay_bytes_total Bytes relayed (both directions) since start.\n\
         # TYPE ct_edge_relay_bytes_total counter\n\
         ct_edge_relay_bytes_total {relay_bytes}\n\
         # HELP ct_edge_relay_bytes_kind_total Relayed bytes split by plane (#517 V1: the\n\
         # traffic-offload measurement base -- browser = SNI/Gelb browser traffic to a QUIC\n\
         # agent, dataplane = QUIC client relays, tcp_fallback = every relay with a TLS-TCP\n\
         # fallback leg, agent-side (a parked fallback agent, #534) or client-side (the :4433\n\
         # 'C'/'M' roles); the three sum to ct_edge_relay_bytes_total).\n\
         # TYPE ct_edge_relay_bytes_kind_total counter\n\
         ct_edge_relay_bytes_kind_total{{kind=\"browser\"}} {relay_bytes_browser}\n\
         ct_edge_relay_bytes_kind_total{{kind=\"dataplane\"}} {relay_bytes_dataplane}\n\
         ct_edge_relay_bytes_kind_total{{kind=\"tcp_fallback\"}} {relay_bytes_tcp_fallback}\n\
         # HELP ct_edge_channel_relay_bytes_total Bytes relayed through CHANNEL splices\n\
         # (both directions, both completer families) since start -- previously not\n\
         # counted anywhere (#517 V1).\n\
         # TYPE ct_edge_channel_relay_bytes_total counter\n\
         ct_edge_channel_relay_bytes_total {channel_relay_bytes}\n\
         # HELP ct_edge_channel_splices_total Completed channel relay splices since start.\n\
         # TYPE ct_edge_channel_splices_total counter\n\
         ct_edge_channel_splices_total {channel_splices}\n\
         # HELP ct_edge_channel_rendezvous_pairs_total Completed rendezvous pairings since \
start -- the edge handed both sides the other's endpoint and left the data path (#517 V1). \
Read WITH _splices_total: pairs>0 and splices==0 means the channel plane offloaded \
completely, while both at 0 means nothing was measured, not that offload succeeded.\n\
         # TYPE ct_edge_channel_rendezvous_pairs_total counter\n\
         ct_edge_channel_rendezvous_pairs_total {channel_pairs}\n\
         # HELP ct_edge_channel_park_reaped_total Channel-pairer parks reaped past their TTL\n\
         # with no partner since start (#530) -- the channel plane's counterpart to\n\
         # ct_edge_tcp_fallback_reaped_total. Counts EVERY reap (including ones whose log\n\
         # line the bounded reap logging suppresses); a steady rate is the designed\n\
         # serve-loop re-park cycle (ct-agent#21), a sustained CHANGE in the rate is the\n\
         # regression signal.\n\
         # TYPE ct_edge_channel_park_reaped_total counter\n\
         ct_edge_channel_park_reaped_total {channel_park_reaped}\n\
         # HELP ct_edge_channel_park_superseded_total Parks torn down because the SAME holder\n\
         # re-joined past the per-member park-queue cap. Split out from the reap counter\n\
         # because the two are identical on the wire BY DESIGN (both send the park-expiry\n\
         # signal so a live client re-parks instead of reading a refusal) and mean opposite\n\
         # things: a rising reap rate means nobody is coming, a rising supersede rate means\n\
         # one holder keeps re-joining before its partner arrives -- a client retry storm.\n\
         # Before this existed a supersede incremented nothing, so parks-minus-reaps drifted\n\
         # upward and read as healthy live parks.\n\
         # TYPE ct_edge_channel_park_superseded_total counter\n\
         ct_edge_channel_park_superseded_total {channel_park_superseded}\n\
         # HELP ct_edge_front_door_client_aborts_total :443 front-door connections that ended\n\
         # in a BENIGN client abort (ECONNRESET, EPIPE, or a peer that dropped the connection\n\
         # without sending TLS close_notify) since start (#533) -- normal client behavior, not\n\
         # an edge fault: a 2026-08-16 load test produced 158 of these from 340 SUCCESSFUL\n\
         # requests. Counts EVERY such abort, including the ones whose log line the bounded\n\
         # front-door abort logging suppresses, so the rate stays fully visible while the log\n\
         # keeps only a bounded sample. Errors that are NOT provably benign are never counted\n\
         # here and are still logged line by line (#127).\n\
         # TYPE ct_edge_front_door_client_aborts_total counter\n\
         ct_edge_front_door_client_aborts_total {front_door_client_aborts}\n\
         # HELP ct_edge_channel_join_refusals_total Channel-join refusals decided since start,\n\
         # INCLUDING the ones whose log line the repeat-refusal guard aggregates.\n\
         # TYPE ct_edge_channel_join_refusals_total counter\n\
         ct_edge_channel_join_refusals_total {jr_rejects}\n\
         # HELP ct_edge_channel_join_refusals_throttled_total Refusal responses held back by the\n\
         # repeat-refusal tarpit (N identical refusals in a row from one peer+channel+reason).\n\
         # TYPE ct_edge_channel_join_refusals_throttled_total counter\n\
         ct_edge_channel_join_refusals_throttled_total {jr_throttled}\n\
         # HELP ct_edge_channel_join_refusals_tarpit_shed_total Refusals that deserved a delay but\n\
         # were answered at once because the tarpit slots were all taken.\n\
         # TYPE ct_edge_channel_join_refusals_tarpit_shed_total counter\n\
         ct_edge_channel_join_refusals_tarpit_shed_total {jr_shed}\n\
         # HELP ct_edge_channel_join_refusals_log_suppressed_total Refusal log lines aggregated\n\
         # into the window summary instead of being written one by one.\n\
         # TYPE ct_edge_channel_join_refusals_log_suppressed_total counter\n\
         ct_edge_channel_join_refusals_log_suppressed_total {jr_suppressed}\n\
         # HELP ct_edge_channel_join_refusals_evicted_total Streak entries evicted at the table\n\
         # cap. Rising together with tracked_keys at max = key rotation or a spread storm.\n\
         # TYPE ct_edge_channel_join_refusals_evicted_total counter\n\
         ct_edge_channel_join_refusals_evicted_total {jr_evicted}\n\
         # HELP ct_edge_channel_join_refusals_tracked_keys Streaks currently tracked.\n\
         # TYPE ct_edge_channel_join_refusals_tracked_keys gauge\n\
         ct_edge_channel_join_refusals_tracked_keys {jr_tracked}\n\
         # HELP ct_edge_channel_join_refusals_tracked_keys_max Capacity of that table.\n\
         # TYPE ct_edge_channel_join_refusals_tracked_keys_max gauge\n\
         ct_edge_channel_join_refusals_tracked_keys_max {jr_max}\n\
         # HELP ct_edge_channel_join_refusals_tarpitted Connections being held by the tarpit now.\n\
         # TYPE ct_edge_channel_join_refusals_tarpitted gauge\n\
         ct_edge_channel_join_refusals_tarpitted {jr_now}\n\
         # HELP ct_edge_failovers_total Relays that failed over to a non-primary agent.\n\
         # TYPE ct_edge_failovers_total counter\n\
         ct_edge_failovers_total {failovers}\n\
         # HELP ct_edge_tcp_fallback_parked TLS-TCP fallback registrations parked right now \
         (the fallback counterpart to ct_edge_active_tunnels).\n\
         # TYPE ct_edge_tcp_fallback_parked gauge\n\
         ct_edge_tcp_fallback_parked {tcp_parked}\n\
         # HELP ct_edge_tcp_fallback_parks_total TLS-TCP fallback parks since start; its RATE is \
         the fallback pool's churn rate (each park is one agent-side connection joining the pool).\n\
         # TYPE ct_edge_tcp_fallback_parks_total counter\n\
         ct_edge_tcp_fallback_parks_total {tcp_parks}\n\
         # HELP ct_edge_tcp_fallback_reaped_total Dead TLS-TCP fallback parks reaped by the\n\
         # periodic sweep since start (#522). Its RATE is the park-orphan rate; a sustained\n\
         # rise is the regression signal that agents are abandoning parks faster than usual.\n\
         # TYPE ct_edge_tcp_fallback_reaped_total counter\n\
         ct_edge_tcp_fallback_reaped_total {tcp_reaped}\n\
         # HELP ct_edge_tcp_fallback_reaper_last_tick_seconds_ago (#775) Seconds since the #522\n\
         # reaper's tick loop last ran, unconditionally on every tick regardless of whether\n\
         # anything was reaped. Absent before the first tick. A value climbing well past 10\n\
         # means the tick loop itself died -- distinct from ct_edge_tcp_fallback_reaped_total\n\
         # simply not moving, which is equally true of a live reaper finding nothing to reap.\n\
         # TYPE ct_edge_tcp_fallback_reaper_last_tick_seconds_ago gauge\n\
         {reaper_tick_line}\
         # HELP ct_edge_tcp_fallback_deliveries_total TLS-TCP fallback parks consumed by a client.\n\
         # TYPE ct_edge_tcp_fallback_deliveries_total counter\n\
         ct_edge_tcp_fallback_deliveries_total {tcp_deliveries}\n",
        tunnels = state.active_tunnels(),
        agents = state.total_registrations(),
        registrations = state.registrations_total(),
        agent_key_violations = agent_key_violations,
        authority_refused = state.agent_key_authority_refused(),
        relays = state.relays_total(),
        relay_bytes = state.relay_bytes_total(),
        relay_bytes_browser = relay_bytes_browser,
        relay_bytes_dataplane = relay_bytes_dataplane,
        relay_bytes_tcp_fallback = relay_bytes_tcp_fallback,
        channel_relay_bytes = channel_relay_bytes,
        channel_splices = channel_splices,
        channel_pairs = crate::channel_broker::channel_rendezvous_pairs_total(),
        channel_park_reaped = crate::channel_broker::channel_park_reaped_total(),
        channel_park_superseded = crate::channel_broker::channel_park_superseded_total(),
        front_door_client_aborts = crate::serve::front_door_client_aborts_total(),
        jr_rejects = crate::join_reject_guard::global().rejects_total(),
        jr_throttled = crate::join_reject_guard::global().throttled_total(),
        jr_shed = crate::join_reject_guard::global().tarpit_shed_total(),
        jr_suppressed = crate::join_reject_guard::global().log_suppressed_total(),
        jr_evicted = crate::join_reject_guard::global().evictions_total(),
        jr_tracked = crate::join_reject_guard::global().tracked_keys(),
        jr_max = crate::join_reject_guard::global().max_keys(),
        jr_now = crate::join_reject_guard::global().tarpitted_now(),
        failovers = state.failovers_total(),
        tcp_parked = state.tcp_parked(),
        reaper_tick_line = reaper_tick_line,
        tcp_parks = state.tcp_parks_total(),
        tcp_reaped = state.tcp_reaped_total(),
        tcp_deliveries = state.tcp_deliveries_total(),
    );
    // ct-agent#329: the bounded wait a Client takes when it found the pool empty.
    // ct_edge_tcp_fallback_deliveries_total counts a Client that waited ~3 s exactly like
    // one served at once, and nothing counted one that gave up -- so an agent whose pool
    // stopped refilling during its QUIC reprobe was invisible here. Every outcome row
    // renders from the first scrape on (#558: absent and zero must not look alike).
    {
        use crate::state::TcpDeliverWaitOutcome;
        out.push_str(
            "# HELP ct_edge_tcp_fallback_deliver_waits_total Clients that found the token's \
             TLS-TCP fallback pool empty and no working QUIC registration, and so waited \
             up to CT_EDGE_TCP_FALLBACK_DELIVER_WAIT_MS for a parked registration, by \
             how the wait ended (ct-agent#329): delivered = one arrived and took the Client; \
             timed_out = none arrived within the bound, the Client got an error; raced = one \
             arrived, but a concurrent Client took it or it was dead, and this Client got an \
             error. A sustained timed_out rate means an agent's pool does not refill in time, \
             or the agent is gone -- the edge log names the host.\n\
             # TYPE ct_edge_tcp_fallback_deliver_waits_total counter\n",
        );
        for outcome in TcpDeliverWaitOutcome::ALL {
            out.push_str(&format!(
                "ct_edge_tcp_fallback_deliver_waits_total{{outcome=\"{}\"}} {}\n",
                outcome.label(),
                state.tcp_deliver_waits_total(outcome)
            ));
        }
        out.push_str(
            "# HELP ct_edge_tcp_fallback_deliver_wait_seconds_total Seconds those Clients spent \
             waiting, summed per outcome. Divided by ct_edge_tcp_fallback_deliver_waits_total \
             it is the mean wait: for delivered, how long a Client was held before it was \
             served -- near zero while the agent's pool refills promptly, approaching the bound \
             when it does not (ct-agent#329). timed_out adds about the bound each time.\n\
             # TYPE ct_edge_tcp_fallback_deliver_wait_seconds_total counter\n",
        );
        for outcome in TcpDeliverWaitOutcome::ALL {
            let ms = state.tcp_deliver_wait_millis_total(outcome);
            out.push_str(&format!(
                "ct_edge_tcp_fallback_deliver_wait_seconds_total{{outcome=\"{}\"}} {}.{:03}\n",
                outcome.label(),
                ms / 1000,
                ms % 1000
            ));
        }
    }
    // #779: front-door connections refused because the hostname's tunnel was outside
    // its access window (both the SNI-passthrough and the Gelb leg). Separate from
    // ct_edge_front_door_client_aborts_total on purpose: this is the edge's own decision,
    // not a client going away, and an alert on it means "a closed hostname is being hit".
    out.push_str(&format!(
        "# HELP ct_edge_access_window_refused_total :443 front-door connections refused because \
         the hostname's tunnel was outside its owner-set access window (#779).\n\
         # TYPE ct_edge_access_window_refused_total counter\n\
         ct_edge_access_window_refused_total {refused}\n",
        refused = state.access_window_refused_total(),
    ));
    // #497 slice 2: broker-loop liveness. Raw unix seconds (0 = loop never started); a
    // scraper alerts on staleness -- with the loops' own 10s idle tick, a value older than
    // ~30s means the accept loop is wedged, not idle (the 2026-08-13 outage class, invisible
    // to the process-level healthcheck).
    out.push_str(&format!(
        "# HELP ct_edge_channel_broker_loop_last_seen_seconds Unix time of each QUIC broker \
         accept loop's last iteration (idle ticks included); 0 = never started. Staleness \
         beyond ~30s means the loop is wedged.\n\
         # TYPE ct_edge_channel_broker_loop_last_seen_seconds gauge\n\
         ct_edge_channel_broker_loop_last_seen_seconds{{loop=\"relay\"}} {relay}\n\
         ct_edge_channel_broker_loop_last_seen_seconds{{loop=\"rendezvous\"}} {rendezvous}\n",
        relay = state.relay_broker_heartbeat().last_seen(),
        rendezvous = state.rendezvous_broker_heartbeat().last_seen(),
    ));
    // #546: does a member's ADVERTISED endpoint match the source address the edge actually
    // observed? Counting only -- nothing is refused on this basis. `cross_family` is broken
    // out because a dual-stack member legitimately advertises the other family, and folding
    // it into `mismatch` would bury the signal in a legitimate case.
    {
        let (m, cf, mm, na, un) = crate::channel_broker::endpoint_attestation_totals();
        out.push_str(&format!(
            "# HELP ct_edge_channel_endpoint_attestation_total Channel joins by how the \
advertised endpoint relates to the edge-observed source address (#546). `mismatch` is the \
one enforcement refuses: observed on a GLOBAL address, advertised a different one of the \
same family. `unobservable` is a member the edge saw on a private address, where equality is \
structurally impossible -- kept separate so `mismatch` answers the enforcement question on \
its own. `cross_family` is ordinary dual-stack.\n\
         # TYPE ct_edge_channel_endpoint_attestation_total counter\n\
         ct_edge_channel_endpoint_attestation_total{{result=\"matches\"}} {m}\n\
         ct_edge_channel_endpoint_attestation_total{{result=\"cross_family\"}} {cf}\n\
         ct_edge_channel_endpoint_attestation_total{{result=\"mismatch\"}} {mm}\n\
         ct_edge_channel_endpoint_attestation_total{{result=\"no_address\"}} {na}\n\
         ct_edge_channel_endpoint_attestation_total{{result=\"unobservable\"}} {un}\n",
        ));
    }
    // #539: the companion gauge, without which the one above is ambiguous at 0 -- a loop the
    // edge never meant to run and one that was meant to run and never came up both read as 0.
    // Alert on `expected_since > 0 AND last_seen == 0` for longer than a boot; that is a loop
    // that failed to bind, and it is invisible in the last_seen gauge alone.
    out.push_str(&format!(
        "# HELP ct_edge_channel_broker_loop_expected_since_seconds Unix time at which the edge \
         decided to run each QUIC broker accept loop; 0 = deliberately not run (e.g. the #103 \
         address-collision guard). Paired with _last_seen_seconds: expected but never seen = \
         the loop failed to come up.\n\
         # TYPE ct_edge_channel_broker_loop_expected_since_seconds gauge\n\
         ct_edge_channel_broker_loop_expected_since_seconds{{loop=\"relay\"}} {relay}\n\
         ct_edge_channel_broker_loop_expected_since_seconds{{loop=\"rendezvous\"}} {rendezvous}\n",
        relay = state.relay_broker_heartbeat().expected_since(),
        rendezvous = state.rendezvous_broker_heartbeat().expected_since(),
    ));
    // ct-agent#308: live splices the edge cut because an authorization ended. Every reason has
    // its row from the first scrape (#558): a missing `grant_expired` row would read as "this
    // edge does not cut at expiry", where a zero says "no grant has expired mid-splice yet".
    out.push_str(
        "# HELP ct_edge_channel_splice_cuts_total Live channel splices the edge cut because an \
         authorization ended: the member was removed from the channel (not_member, #555), its \
         grant was revoked (grant_revoked, #866) or the earlier of the two grants expired \
         (grant_expired, ct-agent#308).\n\
         # TYPE ct_edge_channel_splice_cuts_total counter\n",
    );
    for (reason, n) in crate::channel_broker::channel_splice_cut_totals() {
        out.push_str(&format!("ct_edge_channel_splice_cuts_total{{reason=\"{reason}\"}} {n}\n"));
    }
    // #558: which `:443` channel legs the park-keepalive and the longer park TTL actually
    // apply to. Both are gated on the negotiated ALPN, so without this split neither #500's
    // NUL ticks nor #506's TTL can be confirmed to be reaching anything.
    let (ka_legs, plain_legs) = crate::channel_broker::channel_park_leg_totals();
    out.push_str(&format!(
        "# HELP ct_edge_channel_park_legs_total :443 channel legs admitted to the pairer, split \
         by whether the client negotiated the park-keepalive ALPN. `keepalive=\"no\"` is NOT an \
         error -- a browser member on :4437 cannot choose an ALPN at all -- it is the answer to \
         \"who does the long park TTL apply to\". Read this BEFORE raising \
         CT_EDGE_KA_PARK_TTL_SECS: with `keepalive=\"yes\"` at 0 the value changes nothing, \
         however high it is set. AFTER raising it, do NOT read the ratio as adoption: these \
         count ADMISSIONS, not members, and a longer TTL makes each keepalive leg re-park \
         far less often while plain legs keep their 30s cycle -- so the yes-share falls by \
         construction. Measured here 2026-08-18: 82% before the raise, 60% after, with no \
         client change whatsoever.\n\
         # TYPE ct_edge_channel_park_legs_total counter\n\
         ct_edge_channel_park_legs_total{{keepalive=\"yes\"}} {ka_legs}\n\
         ct_edge_channel_park_legs_total{{keepalive=\"no\"}} {plain_legs}\n",
    ));
    // #553 follow-up: the TCP accept loops are health-gated but were not observable, and a
    // 200 from `/healthz` could not tell "all four registered and beating" from "none
    // registered at all" -- an empty map passes the same check. Found while verifying the
    // deploy that shipped the gating: there was no way to confirm from outside that it was
    // doing anything. Each registered listener gets a row here, so registration itself is
    // visible and staleness is graphable before it turns into a hard 503.
    let listeners = state.listener_heartbeats();
    out.push_str(
        "# HELP ct_edge_listener_loop_last_seen_seconds Unix time of each TCP accept loop's \
         last iteration (10s idle tick included, so a quiet edge stays fresh). A row exists \
         only for a listener this edge decided to run; no rows at all means none were \
         registered, which is NOT the same as all of them being healthy.\n\
         # TYPE ct_edge_listener_loop_last_seen_seconds gauge\n",
    );
    for (label, hb) in &listeners {
        out.push_str(&format!(
            "ct_edge_listener_loop_last_seen_seconds{{listener=\"{label}\"}} {}\n",
            hb.last_seen()
        ));
    }
    out.push_str(
        "# HELP ct_edge_listener_loop_expected_since_seconds Unix time at which the edge \
         decided to run each TCP accept loop. Paired with _last_seen_seconds: expected but \
         never seen = the listener failed to bind.\n\
         # TYPE ct_edge_listener_loop_expected_since_seconds gauge\n",
    );
    for (label, hb) in &listeners {
        out.push_str(&format!(
            "ct_edge_listener_loop_expected_since_seconds{{listener=\"{label}\"}} {}\n",
            hb.expected_since()
        ));
    }
    // #335: connections a listener's cap shed before the TLS handshake. The client sees a
    // completed TCP connect and then a close with zero bytes -- "tls handshake eof", which
    // looks exactly like a broken cert or a hostile middlebox. This row is what separates
    // "the edge is refusing load" from "something is mangling TLS"; a row missing entirely
    // means that listener has never shed, which is not the same as it not being capped.
    out.push_str(
        "# HELP ct_edge_listener_conn_cap_sheds_total Connections dropped before the TLS \
         handshake because the listener's connection cap was full, by listener.\n\
         # TYPE ct_edge_listener_conn_cap_sheds_total counter\n",
    );
    for (label, n) in crate::transport::listener_shed_totals() {
        out.push_str(&format!(
            "ct_edge_listener_conn_cap_sheds_total{{listener=\"{label}\"}} {n}\n"
        ));
    }
    // Per-source cap on not-yet-admitted connections (source_guard.rs): refusals by
    // listener, how many unproven connections exist right now, and Retry packets sent
    // for QUIC address validation.
    out.push_str(
        "# HELP ct_edge_unadmitted_source_sheds_total Connections refused because their source \
         IP (IPv6: /64) already had its allowance of not-yet-admitted connections, by listener.\n\
         # TYPE ct_edge_unadmitted_source_sheds_total counter\n",
    );
    for (label, n) in crate::source_guard::source_shed_totals() {
        out.push_str(&format!(
            "ct_edge_unadmitted_source_sheds_total{{listener=\"{label}\"}} {n}\n"
        ));
    }
    out.push_str(&format!(
        "# HELP ct_edge_unadmitted_connections Connections currently counted against a per-source \
         allowance (accepted but not yet registered, proven or handed to a long-lived path).\n\
         # TYPE ct_edge_unadmitted_connections gauge\n\
         ct_edge_unadmitted_connections {}\n\
         # HELP ct_edge_quic_retries_sent_total QUIC Retry packets sent to peers whose source \
         address was not yet validated.\n\
         # TYPE ct_edge_quic_retries_sent_total counter\n\
         ct_edge_quic_retries_sent_total {}\n",
        crate::source_guard::unadmitted_now(),
        crate::source_guard::quic_retries_sent()
    ));
    out.push_str(
        "# HELP ct_edge_deferred_writes_dropped_total Session-history and audit-log writes dropped \
         because their writer thread was too far behind (a registration flood); accepted writes are \
         never lost or reordered.\n\
         # TYPE ct_edge_deferred_writes_dropped_total counter\n",
    );
    for (store, n) in crate::blocking_writer::dropped_totals() {
        out.push_str(&format!("ct_edge_deferred_writes_dropped_total{{store=\"{store}\"}} {n}\n"));
    }
    // Which of those rows can actually fail /healthz. Without it, the two rows above are
    // ambiguous in the direction that matters: an operator seeing "expected but never seen"
    // cannot tell whether the container is about to restart itself or whether nothing at all
    // will happen. Those call for different responses, and the difference is invisible in
    // the data. A separate series rather than a label on the existing ones -- adding a label
    // to a series that is already being graphed would break the graph.
    out.push_str(
        "# HELP ct_edge_listener_loop_health_gating 1 if this listener's death turns /healthz \
         into a 503 (and therefore restarts the container), 0 if it is watched but never \
         fatal -- the :80 redirect only serves a convenience redirect, so losing it must not \
         tear down every live tunnel.\n\
         # TYPE ct_edge_listener_loop_health_gating gauge\n",
    );
    for (label, _) in &listeners {
        out.push_str(&format!(
            "ct_edge_listener_loop_health_gating{{listener=\"{label}\"}} {}\n",
            u8::from(state.listener_is_health_gating(label))
        ));
    }
    // #551: the per-IP join-refusal penalty (#414/#542/#547) had no surface at all. Both
    // numbers are needed and they answer different questions: `sheds_total` says whether
    // the penalty has ever done anything, `tracked_ips` says whether it still CAN.
    let penalty = state.join_refusal_penalty();
    out.push_str(&format!(
        "# HELP ct_edge_channel_join_penalty_sheds_total Channel-join connections shed \
         pre-handshake because their source IP exhausted its definitive-refusal budget.\n\
         # TYPE ct_edge_channel_join_penalty_sheds_total counter\n\
         ct_edge_channel_join_penalty_sheds_total {sheds}\n\
         # HELP ct_edge_channel_join_penalty_tracked_ips Distinct source IPs currently \
         tracked by the penalty. Read this against ..._max: the table evicts oldest-first \
         at the bound, so a value AT the bound means entries are being pushed out before \
         they can reach the per-IP budget and the penalty is degraded -- which is what a \
         refusal storm spread across many sources looks like. A high value is not \
         reassurance.\n\
         # TYPE ct_edge_channel_join_penalty_tracked_ips gauge\n\
         ct_edge_channel_join_penalty_tracked_ips {tracked}\n\
         # HELP ct_edge_channel_join_penalty_tracked_ips_max Capacity of that table, so a \
         scraper can alert on the ratio instead of a hard-coded bound.\n\
         # TYPE ct_edge_channel_join_penalty_tracked_ips_max gauge\n\
         ct_edge_channel_join_penalty_tracked_ips_max {tracked_max}\n",
        sheds = penalty.shed_total(),
        tracked = penalty.tracked_ips(),
        tracked_max = penalty.max_tracked_ips(),
    ));
    // #776: the in-memory per-token timing/byte maps used to grow forever; the tunnel-
    // history flush loop now evicts idle tokens. This gauge is what proves the bound is
    // actually being applied (a monotonically rising value with a stable fleet means the
    // eviction is not running -- e.g. the history store is disabled).
    out.push_str(&format!(
        "# HELP ct_edge_tunnel_history_tracked_tokens Distinct routing tokens currently held \
         in the in-memory tunnel timing/byte maps; bounded by the tunnel-history idle \
         eviction (#776, CT_EDGE_TUNNEL_IDLE_EVICT_SECS) when the history store is on.\n\
         # TYPE ct_edge_tunnel_history_tracked_tokens gauge\n\
         ct_edge_tunnel_history_tracked_tokens {tracked}\n",
        tracked = state.tunnel_history_tracked_tokens(),
    ));
    // #1041: how long the leaf certificates this process presents stay valid. They are
    // baked in at startup and not rotated in-process yet, so an edge that runs longer
    // than the leaf validity (90 days) would start presenting expired certificates;
    // scripts/edge-watch.sh alarms on ..._seconds_left. Absent (no leaf issued by this
    // process) renders nothing, like every other best-effort gauge here.
    out.push_str(&leaf_cert_expiry_lines(
        crate::pki::earliest_leaf_not_after_unix(),
        i64::try_from(now).unwrap_or(i64::MAX),
    ));
    // JA4 TLS-ClientHello fingerprinting: informational only -- see `crate::ja4`'s
    // module doc for what this is and is deliberately NOT (no reputation lookup, no
    // admission/blocking decision anywhere reads these numbers). `total`/`evictions`
    // make the bound's health legible even when the per-fingerprint breakdown below
    // is incomplete, the same "both numbers, not just one" reasoning as the
    // join-penalty block above.
    {
        let ja4 = state.ja4_observations();
        out.push_str(&format!(
            "# HELP ct_edge_ja4_observed_total ClientHellos JA4-fingerprinted at the :443 \
front door since start. Informational only -- no admission or routing decision anywhere \
in this codebase is EVER made from a JA4 value (see crate::ja4's module doc).\n\
             # TYPE ct_edge_ja4_observed_total counter\n\
             ct_edge_ja4_observed_total {total}\n\
             # HELP ct_edge_ja4_tracked_fingerprints Distinct JA4 fingerprint strings \
currently tracked. Read against ..._max: the table evicts oldest-first at the bound, so a \
value AT the bound means the per-fingerprint breakdown below is incomplete, the same \
reading as ct_edge_channel_join_penalty_tracked_ips.\n\
             # TYPE ct_edge_ja4_tracked_fingerprints gauge\n\
             ct_edge_ja4_tracked_fingerprints {tracked}\n\
             # HELP ct_edge_ja4_tracked_fingerprints_max Capacity of that table, so a \
scraper can read the ratio instead of a hard-coded bound.\n\
             # TYPE ct_edge_ja4_tracked_fingerprints_max gauge\n\
             ct_edge_ja4_tracked_fingerprints_max {max}\n\
             # HELP ct_edge_ja4_evictions_total Distinct fingerprints evicted (FIFO) to \
make room for a new one since start -- a rising rate means real distinct-fingerprint \
traffic exceeds the tracked bound.\n\
             # TYPE ct_edge_ja4_evictions_total counter\n\
             ct_edge_ja4_evictions_total {evictions}\n\
             # HELP ct_edge_ja4_fingerprint_total Connections observed per JA4 \
fingerprint, for the currently-tracked subset only (see \
ct_edge_ja4_tracked_fingerprints_max). Informational only.\n\
             # TYPE ct_edge_ja4_fingerprint_total counter\n",
            total = ja4.total(),
            tracked = ja4.tracked_fingerprints(),
            max = ja4.max_tracked_fingerprints(),
            evictions = ja4.evictions(),
        ));
        for (fp, count) in ja4.snapshot() {
            out.push_str(&format!(
                "ct_edge_ja4_fingerprint_total{{ja4=\"{}\"}} {count}\n",
                escape_prometheus_label(&fp)
            ));
        }
    }
    if let Some(cap) = ws_channel_cap {
        out.push_str(&format!(
            "# HELP ct_edge_ws_channel_connections Browser WebSocket Agent-Fabric channel \
             connections currently admitted (video-conferencing feature).\n\
             # TYPE ct_edge_ws_channel_connections gauge\n\
             ct_edge_ws_channel_connections {in_use}\n\
             # HELP ct_edge_ws_channel_connections_max The configured cap (CT_EDGE_MAX_WS_CHANNEL_CONNECTIONS).\n\
             # TYPE ct_edge_ws_channel_connections_max gauge\n\
             ct_edge_ws_channel_connections_max {max}\n\
             # HELP ct_edge_ws_channel_shed_total WS channel connections shed since start (cap was full).\n\
             # TYPE ct_edge_ws_channel_shed_total counter\n\
             ct_edge_ws_channel_shed_total {shed}\n",
            in_use = cap.in_use(),
            max = cap.max(),
            shed = cap.shed_total(),
        ));
    }
    out
}

/// Escape a string for safe embedding inside a Prometheus text-exposition label
/// value (`{label="..."}`): the exposition format requires backslash, double-quote,
/// and newline to be backslash-escaped inside a label value. Every OTHER label
/// value rendered by this file is an internal, trusted string (a static loop/
/// listener name, a `kind`/`keepalive`/`result` enum-like tag) -- `ja4`
/// (`ct_edge_ja4_fingerprint_total`) is the first one built from
/// attacker-controlled bytes: JA4's ALPN field embeds up to two characters taken
/// directly from the ClientHello's own ALPN value (see `ja4.rs`'s `alpn_code`), so
/// a hostile client can choose an ALPN string whose first byte is `"` or `\`.
/// Without this, that value could break out of the label's quotes in the
/// rendered text and inject additional fake-looking metric lines into the
/// scrape. Order matters: backslashes are escaped FIRST, so the backslashes just
/// introduced by escaping a quote/newline are not themselves re-escaped.
fn escape_prometheus_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// #498: how stale a broker-loop heartbeat may be before `/healthz` reports the loop as
/// wedged. The loops beat every iteration INCLUDING their 10s idle tick, so 60s (6 missed
/// ticks) is far above scheduler jitter and far below the latency at which an operator (or
/// a dependent's `service_healthy` condition) needs the truth.
pub const BROKER_HEALTH_MAX_AGE_SECS: u64 = 60;

/// One broker accept loop as health sees it: whether the edge meant to run it
/// ([`BrokerHeartbeat::expected_since`]) and when it last iterated
/// ([`BrokerHeartbeat::last_seen`]). Both are needed -- see [`broker_loops_health`].
pub struct BrokerLoopStatus {
    pub name: &'static str,
    pub last_seen: u64,
    pub expected_since: u64,
}

impl BrokerLoopStatus {
    pub fn of(name: &'static str, hb: &crate::state::BrokerHeartbeat) -> Self {
        Self {
            name,
            last_seen: hb.last_seen(),
            expected_since: hb.expected_since(),
        }
    }
}

/// #498/#539: pure health classifier over the QUIC broker accept loops. Each loop is in
/// exactly one of three states, and the point of this function is that the third is not
/// silently folded into the first:
///
/// - **not expected** (`expected_since == 0`) -- the edge deliberately does not run it. The
///   relay loop legitimately refuses to start on an address collision (the #103 guard); that
///   is a configuration decision, not a fault, so it is healthy.
/// - **expected but never seen** (`expected_since > 0, last_seen == 0`) -- the edge meant to
///   run it and it never iterated. #539: this used to be healthy, because it was
///   indistinguishable from the case above. A failure to bind the relay listener lands here,
///   reaches only an `eprintln!`, and left `/healthz` answering 200 forever while agents that
///   are BOTH behind NAT -- the ones with no other path -- could not pair at all. Now it goes
///   stale `max_age` after the intent was declared, which also covers boot: the first beat
///   falls within one idle tick of spawn, well inside the window.
/// - **beating** (`last_seen > 0`) -- stale once the last beat is older than `max_age`.
///
/// `Err` names every unhealthy loop and says which of the two ways it is unhealthy, since the
/// operator response differs (a wedged loop is a restart; one that never came up is a port or
/// certificate problem at boot). Pure -- the caller supplies `now` -- so tests need no clock.
pub fn broker_loops_health(
    loops: &[BrokerLoopStatus],
    now: u64,
    max_age_secs: u64,
) -> Result<(), String> {
    let mut bad = Vec::new();
    for l in loops {
        if l.last_seen > 0 {
            let age = now.saturating_sub(l.last_seen);
            if age > max_age_secs {
                bad.push(format!("{} (wedged, last beat {age}s ago)", l.name));
            }
        } else if l.expected_since > 0 {
            let age = now.saturating_sub(l.expected_since);
            if age > max_age_secs {
                bad.push(format!("{} (never started, expected {age}s ago)", l.name));
            }
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "channel broker loop(s) not serving: {} -- the accept loop is not iterating (idle \
             ticks included), so channel joins on that transport stall (#498/#539)",
            bad.join(", ")
        ))
    }
}

/// Build the metrics router: `GET /metrics` renders the current gauges; `GET /healthz` (#498)
/// answers 200 only while the broker accept loops are provably iterating -- the container
/// healthcheck's probe target, so "healthy" means "can admit channel joins", not merely "the
/// metrics HTTP server responds".
pub fn metrics_router(
    state: Arc<EdgeState<Connection>>,
    ws_channel_cap: Option<ConnectionCap>,
) -> Router {
    Router::new()
        .route("/metrics", get(render))
        .route("/healthz", get(healthz))
        .with_state((state, ws_channel_cap))
}

async fn render(
    State((state, ws_channel_cap)): State<(Arc<EdgeState<Connection>>, Option<ConnectionCap>)>,
) -> impl IntoResponse {
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4")],
        render_edge_metrics(&*state, ws_channel_cap.as_ref()),
    )
}

async fn healthz(
    State((state, _)): State<(Arc<EdgeState<Connection>>, Option<ConnectionCap>)>,
) -> impl IntoResponse {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // #553: the TCP accept loops are checked by the SAME classifier as the QUIC brokers.
    // Kept as one list on purpose -- two parallel health paths drift, and the listener that
    // carries every public hostname is precisely the one that must not be the exception.
    // Advisory listeners are deliberately absent here: they are reported in /metrics but
    // must never restart the container (see `EdgeState::advisory_listeners`).
    let listeners = state.gating_listener_heartbeats();
    let mut loops = vec![
        BrokerLoopStatus::of("relay", &state.relay_broker_heartbeat()),
        BrokerLoopStatus::of("rendezvous", &state.rendezvous_broker_heartbeat()),
    ];
    loops.extend(
        listeners
            .iter()
            .map(|(label, hb)| BrokerLoopStatus::of(label, hb)),
    );
    match broker_loops_health(&loops, now, BROKER_HEALTH_MAX_AGE_SECS) {
        // #573: the 200 names what it checked. The two brokers above are hardcoded, so this
        // endpoint can never pass on an empty set -- but the LISTENERS are whatever registered
        // itself, and a bare "ok" reported two green brokers exactly like five green loops.
        // Dropping an `expect_listener` call in a refactor would shrink health gating silently:
        // the listener would still serve, so nothing would look wrong, and its later death
        // would no longer restart the container. Naming the scope makes the shrink visible
        // from outside -- to an operator, and to `edge-watch.sh`, which alarms when this set
        // gets smaller than it was on the previous run. Same reasoning the /metrics rows were
        // given (see the HELP text above); it was never applied to /healthz's own answer.
        Ok(()) => (
            axum::http::StatusCode::OK,
            format!(
                "ok -- {} loops checked: {}\n",
                loops.len(),
                loops.iter().map(|l| l.name).collect::<Vec<_>>().join(", ")
            ),
        ),
        Err(why) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            format!("{why}\n"),
        ),
    }
}

/// Bind `listen` and serve the Edge metrics endpoint until the process exits.
pub async fn serve_metrics(
    listen: SocketAddr,
    state: Arc<EdgeState<Connection>>,
    ws_channel_cap: Option<ConnectionCap>,
) -> Result<(), BoxError> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, metrics_router(state, ws_channel_cap)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::RelayKind;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use ct_common::RoutingToken;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn token(b: u8) -> RoutingToken {
        RoutingToken([b; 32])
    }

    #[test]
    fn gauges_reflect_registered_agents() {
        // Two agents on token A (redundant, #8) + one on token B → 2 tunnels,
        // 3 registrations. Generic over the handle so no live QUIC is needed.
        let state: EdgeState<u32> = EdgeState::new();
        state.register(token(1), 10);
        state.register(token(1), 11);
        state.register(token(2), 20);
        let body = render_edge_metrics(&state, None);
        assert!(body.contains("ct_edge_active_tunnels 2"), "{body}");
        assert!(body.contains("ct_edge_active_agents 3"), "{body}");
    }

    #[test]
    fn cumulative_counters_render_after_activity() {
        // #10 O2: registrations count every registration; relays/bytes/failovers
        // reflect data-plane activity.
        let state: EdgeState<u32> = EdgeState::new();
        state.register(token(1), 10);
        state.register(token(1), 11); // redundant → 2 registrations
        state.note_relay(&token(1), 100, 50, RelayKind::DataPlane);
        state.note_failover();
        // #517 V1: the per-plane split renders alongside the historical total.
        state.note_relay(&token(1), 7, 3, RelayKind::Browser);
        state.note_relay(&token(1), 1, 1, RelayKind::TcpFallback);
        let body = render_edge_metrics(&state, None);
        assert!(body.contains("ct_edge_registrations_total 2"), "{body}");
        assert!(body.contains("ct_edge_relays_total 3"), "{body}");
        assert!(body.contains("ct_edge_relay_bytes_total 162"), "{body}");
        assert!(body.contains("ct_edge_failovers_total 1"), "{body}");
        assert!(
            body.contains(r#"ct_edge_relay_bytes_kind_total{kind="browser"} 10"#),
            "{body}"
        );
        assert!(
            body.contains(r#"ct_edge_relay_bytes_kind_total{kind="dataplane"} 150"#),
            "{body}"
        );
        assert!(
            body.contains(r#"ct_edge_relay_bytes_kind_total{kind="tcp_fallback"} 2"#),
            "{body}"
        );
        assert!(body.contains("ct_edge_channel_relay_bytes_total"), "{body}");
        assert!(body.contains("ct_edge_channel_splices_total"), "{body}");
        // #530: the channel-pairer reap counter renders (value is a process-wide
        // static shared with other tests, so assert presence, not a number).
        assert!(body.contains("ct_edge_channel_park_reaped_total"), "{body}");
        // ...and beside it the supersede counter, which is the whole point of the split:
        // if only one of the two renders, an operator reading /metrics cannot tell a
        // "nobody is coming" churn from a same-holder retry storm.
        assert!(
            body.contains("ct_edge_channel_park_superseded_total"),
            "{body}"
        );
        // #533: same for the front-door benign client-abort counter.
        assert!(
            body.contains("ct_edge_front_door_client_aborts_total"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn metrics_endpoint_serves_prometheus() {
        let state = Arc::new(EdgeState::<Connection>::new());
        let app = metrics_router(state, None);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "text/plain; version=0.0.4"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("ct_edge_active_tunnels 0"),
            "empty edge → 0 tunnels: {text}"
        );
        assert!(text.contains("ct_edge_active_agents 0"));
        assert!(
            !text.contains("ct_edge_ws_channel_"),
            "no ws_channel_cap -> no ws-channel gauges at all: {text}"
        );
    }

    /// Test helper: a loop that is running and last beat at `last_seen`.
    fn beating(name: &'static str, last_seen: u64) -> BrokerLoopStatus {
        BrokerLoopStatus {
            name,
            last_seen,
            expected_since: last_seen.saturating_sub(1),
        }
    }
    /// Test helper: a loop the edge deliberately does not run (#103 guard).
    fn not_expected(name: &'static str) -> BrokerLoopStatus {
        BrokerLoopStatus {
            name,
            last_seen: 0,
            expected_since: 0,
        }
    }
    /// Test helper: a loop the edge meant to run that has never iterated (#539).
    fn expected_but_silent(name: &'static str, since: u64) -> BrokerLoopStatus {
        BrokerLoopStatus {
            name,
            last_seen: 0,
            expected_since: since,
        }
    }

    #[test]
    fn broker_loops_health_classifies_fresh_stale_and_never_started_498() {
        // Fresh beats within the window -> healthy.
        assert!(broker_loops_health(
            &[beating("relay", 1_000), beating("rendezvous", 1_005)],
            1_030,
            60
        )
        .is_ok());
        // Exactly at the boundary is still healthy; one past it is not.
        assert!(broker_loops_health(
            &[beating("relay", 940), beating("rendezvous", 1_000)],
            1_000,
            60
        )
        .is_ok());
        let why = broker_loops_health(
            &[beating("relay", 939), beating("rendezvous", 1_000)],
            1_000,
            60,
        )
        .expect_err("61s old = wedged");
        assert!(
            why.contains("relay") && why.contains("61s"),
            "names the stale loop and age: {why}"
        );
        assert!(
            !why.contains("rendezvous ("),
            "the fresh loop is not named: {why}"
        );
        // Both stale -> both named.
        let why = broker_loops_health(
            &[beating("relay", 100), beating("rendezvous", 200)],
            1_000,
            60,
        )
        .expect_err("both wedged");
        assert!(why.contains("relay") && why.contains("rendezvous"), "{why}");
        // A loop the edge never meant to run stays healthy -- the #103 address-collision
        // guard is a configuration decision, not a fault.
        assert!(broker_loops_health(
            &[not_expected("relay"), beating("rendezvous", 1_000)],
            1_030,
            60
        )
        .is_ok());
        assert!(broker_loops_health(
            &[not_expected("relay"), not_expected("rendezvous")],
            1_030,
            60
        )
        .is_ok());
    }

    #[test]
    fn broker_loop_expected_but_never_started_is_unhealthy_539() {
        // THE #539 CASE, and the one the old classifier could not see: the edge decided to
        // run the relay, the listener failed to bind (only an `eprintln!` says so), and the
        // loop never beat. Previously indistinguishable from "deliberately not run", so
        // /healthz answered 200 forever while both-NAT'd peers could not pair at all.
        let why = broker_loops_health(
            &[
                expected_but_silent("relay", 1_000),
                beating("rendezvous", 1_100),
            ],
            1_100,
            60,
        )
        .expect_err("expected for 100s without a single beat is not healthy");
        assert!(
            why.contains("relay") && why.contains("never started"),
            "{why}"
        );
        assert!(
            !why.contains("wedged"),
            "a loop that never came up is not a wedged loop -- the operator response differs \
             (port/certificate at boot vs. restart): {why}"
        );

        // Boot is not a false alarm: within the window, an expected-but-not-yet-beating loop
        // is healthy. This is what makes the check safe to arm without racing `start_period`.
        assert!(
            broker_loops_health(&[expected_but_silent("relay", 1_000)], 1_030, 60).is_ok(),
            "30s after the intent, the first beat may still be pending"
        );
        assert!(
            broker_loops_health(&[expected_but_silent("relay", 1_000)], 1_060, 60).is_ok(),
            "the boundary itself is still healthy, matching the beating case"
        );

        // The intent clock must not be restartable, or a loop that keeps re-declaring itself
        // would never age out.
        let hb = crate::state::BrokerHeartbeat::new();
        assert_eq!(hb.expected_since(), 0, "a fresh heartbeat expects nothing");
        hb.expect_start(1_000);
        hb.expect_start(9_000);
        assert_eq!(hb.expected_since(), 1_000, "first declaration wins");
    }

    #[tokio::test]
    async fn healthz_endpoint_reports_200_fresh_and_503_wedged_498() {
        // Router-level: a fresh heartbeat answers 200 "ok"; a stale one flips the SAME
        // endpoint to 503 with a body naming the wedged loop -- the exact signal the
        // container healthcheck consumes (#498).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.relay_broker_heartbeat().beat(now);
        state.rendezvous_broker_heartbeat().beat(now);
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        state
            .relay_broker_heartbeat()
            .beat(now - BROKER_HEALTH_MAX_AGE_SECS - 120);
        let resp = metrics_router(state, None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("relay") && text.contains("#498"),
            "names the wedged loop: {text}"
        );
    }

    /// An advisory listener must be BOTH: reported in `/metrics`, and unable to fail
    /// `/healthz`. Either half alone is the wrong answer.
    ///
    /// The `:80` redirect was left unregistered by #553 for a good reason — restarting every
    /// live tunnel over a lost convenience redirect is worse than the fault — but with only
    /// "fatal" and "invisible" on offer, that reason forced the failure mode this whole
    /// family of checks exists against: a dead listener and a healthy one produced the same
    /// output, namely nothing.
    ///
    /// Both halves are asserted against a listener that is EXPECTED AND NEVER BEAT, i.e.
    /// exactly a failed bind, and a gating listener is put beside it in the same state to
    /// show the two are treated differently rather than the check being asleep.
    /// #573: a passing `/healthz` states which loops it passed on.
    ///
    /// The two brokers are hardcoded into the check, so it can never pass on an empty set --
    /// but the listeners are whatever registered itself, and a bare `ok` read the same for two
    /// green brokers as for five green loops. A refactor that dropped an `expect_listener`
    /// call would shrink health gating without changing anything an operator can see: the
    /// listener keeps serving, so nothing looks wrong, and only its LATER death would go
    /// unnoticed -- no 503, no container restart.
    ///
    /// Asserted through the router, not against the formatter, so the scope really travels to
    /// a caller. `edge-watch.sh` consumes exactly this line.
    #[tokio::test]
    async fn a_passing_healthz_names_the_loops_it_checked_573() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.relay_broker_heartbeat().beat(now);
        state.rendezvous_broker_heartbeat().beat(now);
        let fd = state.expect_listener(":443 front door", now);
        fd.beat(now);
        // Advisory listeners are not part of the gated set and must not be counted here --
        // reporting one as "checked" would overstate what the 200 actually covers.
        state.expect_listener_advisory(":80 redirect", now - BROKER_HEALTH_MAX_AGE_SECS - 120);

        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "everything gating is fresh");
        let body = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();

        for expected in ["relay", "rendezvous", ":443 front door"] {
            assert!(
                body.contains(expected),
                "a passing /healthz must name {expected} among the loops it checked, \
                 otherwise a shrinking gated set is invisible from outside: {body:?}"
            );
        }
        assert!(
            body.contains("3 loops"),
            "the count must be stated too -- names alone still let a reader assume \
             completeness they cannot verify: {body:?}"
        );
        assert!(
            !body.contains(":80 redirect"),
            "an advisory listener never gates /healthz and must not be reported as \
             checked: {body:?}"
        );
    }

    #[tokio::test]
    async fn an_advisory_listener_is_reported_but_never_fails_healthz() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.relay_broker_heartbeat().beat(now);
        state.rendezvous_broker_heartbeat().beat(now);
        // Long past the grace window, so "never started" is already decided.
        let dead_long_ago = now - BROKER_HEALTH_MAX_AGE_SECS - 120;
        state.expect_listener_advisory(":80 redirect", dead_long_ago);

        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a dead advisory listener must not restart the container"
        );

        let body = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains(
                "ct_edge_listener_loop_expected_since_seconds{listener=\":80 redirect\"}"
            ),
            "not fatal must not mean not reported: {text}"
        );
        assert!(
            text.contains("ct_edge_listener_loop_health_gating{listener=\":80 redirect\"} 0"),
            "the row must say it cannot fail the check, or a reader cannot tell an imminent \
             restart from nothing happening: {text}"
        );

        // The control: the SAME state, the SAME "expected, never beat" condition, on a
        // gating listener -- 503. Without this the test above would also pass if the whole
        // never-started check had stopped working.
        state.expect_listener(":443 front door", dead_long_ago);
        let resp = metrics_router(state, None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a gating listener still fails"
        );
    }

    #[tokio::test]
    async fn healthz_reports_503_when_an_expected_loop_never_started_539() {
        // End to end through the real router, because the point of #539 is what the CONTAINER
        // healthcheck sees. A guard that has never been made to fire is a claim, not a guard.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.rendezvous_broker_heartbeat().beat(now);

        // Relay untouched: never expected, never beat -- a deliberate no-relay edge is healthy.
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a deliberately unstarted relay is not a fault"
        );

        // Now the edge declares it MEANT to run the relay, long enough ago that a first beat
        // was due -- the bind-failure signature. Same state, opposite verdict.
        state
            .relay_broker_heartbeat()
            .expect_start(now - BROKER_HEALTH_MAX_AGE_SECS - 120);
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("relay") && text.contains("never started"),
            "{text}"
        );

        // And the metrics side carries the same distinction, so monitoring is not left with
        // the ambiguous 0 that made this invisible in the first place.
        let metrics = render_edge_metrics(&*state, None);
        let declared = now - BROKER_HEALTH_MAX_AGE_SECS - 120;
        assert!(
            metrics.contains(&format!(
                "ct_edge_channel_broker_loop_expected_since_seconds{{loop=\"relay\"}} {declared}"
            )),
            "the relay's declared intent must be exposed, not just consulted: {metrics}"
        );
        assert!(
            metrics.contains("ct_edge_channel_broker_loop_last_seen_seconds{loop=\"relay\"} 0"),
            "and it is the PAIR that identifies a failed start -- intent set, no beat: {metrics}"
        );
    }

    #[test]
    fn ws_channel_gauges_reflect_the_caps_real_state_when_present() {
        // Video-conferencing feature: the cap's own in_use()/max()/shed_total() feed
        // these gauges directly, so this is a real (not merely "does it render")
        // check -- admit 2 of a 3-slot cap, force one shed, and confirm the exact
        // numbers show up.
        let state: EdgeState<u32> = EdgeState::new();
        let cap = ConnectionCap::new(3);
        let _p1 = cap.try_admit().expect("slot 1");
        let _p2 = cap.try_admit().expect("slot 2");
        cap.note_shed();
        let body = render_edge_metrics(&state, Some(&cap));
        assert!(body.contains("ct_edge_ws_channel_connections 2"), "{body}");
        assert!(
            body.contains("ct_edge_ws_channel_connections_max 3"),
            "{body}"
        );
        assert!(body.contains("ct_edge_ws_channel_shed_total 1"), "{body}");
    }

    /// #553: a dead TCP accept loop must flip `/healthz`, not just the QUIC brokers.
    ///
    /// The gap this closes: both broker heartbeats fresh, `:443` gone. Every public
    /// hostname is dark, and before this the endpoint answered 200 — so the container
    /// healthcheck stayed green and `restart: unless-stopped` never fired.
    #[tokio::test]
    async fn healthz_reports_503_when_a_registered_tcp_listener_goes_stale_553() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.relay_broker_heartbeat().beat(now);
        state.rendezvous_broker_heartbeat().beat(now);

        // The front door is registered and beating: healthy.
        let fd = state.expect_listener(":443 front door", now);
        fd.beat(now);
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "brokers and listener all fresh"
        );

        // Its task dies. The BROKERS ARE STILL FINE -- that is the whole point, and the
        // reason checking only them was not enough.
        fd.beat(now - BROKER_HEALTH_MAX_AGE_SECS - 120);
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a dead :443 accept loop must not be reported as healthy just because the \
             QUIC brokers are alive"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains(":443 front door"),
            "the response must NAME the dead loop -- an operator cannot act on a bare 503: {body}"
        );
    }

    /// #553: a listener declared expected that never starts must also fail, not pass as
    /// "this edge simply does not run one" (#539's distinction, applied to listeners).
    #[tokio::test]
    async fn healthz_reports_503_for_a_registered_listener_that_never_started_553() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = Arc::new(EdgeState::<Connection>::new());
        state.relay_broker_heartbeat().beat(now);
        state.rendezvous_broker_heartbeat().beat(now);

        // Configured long enough ago to be past the grace window, and it never beat once —
        // a bind failure looks exactly like this.
        let _ = state.expect_listener("TCP fallback", now - BROKER_HEALTH_MAX_AGE_SECS - 120);
        let resp = metrics_router(state.clone(), None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // ...and an edge that never registered one at all stays healthy: not running a
        // listener is a configuration choice, not a fault.
        let bare = Arc::new(EdgeState::<Connection>::new());
        bare.relay_broker_heartbeat().beat(now);
        bare.rendezvous_broker_heartbeat().beat(now);
        let resp = metrics_router(bare, None)
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "an unregistered listener must not be confused with a broken one"
        );
    }

    /// #558: both park-leg rows must always be present, including at zero.
    ///
    /// An absent `keepalive="yes"` row and a zero one mean very different things to an
    /// operator about to raise `CT_EDGE_KA_PARK_TTL_SECS` — absent reads as "this edge does
    /// not report it", zero reads as "nothing would be affected". Only the second is a
    /// finding, and it is the one that explains a setting that changes nothing.
    #[test]
    fn park_leg_rows_are_emitted_in_both_flavours_even_at_zero_558() {
        let state: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&state, None);
        for flavour in ["yes", "no"] {
            assert!(
                body.contains(&format!(
                    "ct_edge_channel_park_legs_total{{keepalive=\"{flavour}\"}}"
                )),
                "the {flavour} row must exist even before any leg parks: {body}"
            );
        }
        assert!(
            body.contains("Read this BEFORE raising"),
            "the HELP text must carry the reading, or the number gets used the wrong way round"
        );
    }

    /// ct-agent#329: the deliver-wait rows reach `GET /metrics` -- one per outcome from the
    /// first scrape on (an absent `timed_out` row must not read like a quiet one), and the
    /// summed wait in seconds with millisecond precision. Paused clock: the waits below are
    /// exact virtual time.
    #[tokio::test(start_paused = true)]
    async fn tcp_fallback_deliver_wait_rows_render_per_outcome_in_metrics_329() {
        use crate::state::{BoxedStream, TcpDeliverWaitOutcome};
        use std::time::Duration;

        async fn scrape(state: &Arc<EdgeState<Connection>>) -> String {
            let resp = metrics_router(state.clone(), None)
                .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(body.to_vec()).unwrap()
        }

        let state = Arc::new(EdgeState::<Connection>::new());
        let text = scrape(&state).await;
        for name in [
            "ct_edge_tcp_fallback_deliver_waits_total",
            "ct_edge_tcp_fallback_deliver_wait_seconds_total",
        ] {
            assert!(text.contains(&format!("# TYPE {name} counter\n")), "{name}: {text}");
        }
        for outcome in TcpDeliverWaitOutcome::ALL.map(TcpDeliverWaitOutcome::label) {
            assert!(
                text.contains(&format!(
                    "ct_edge_tcp_fallback_deliver_waits_total{{outcome=\"{outcome}\"}} 0\n"
                )),
                "the {outcome} row must exist before anything waited: {text}"
            );
            assert!(
                text.contains(&format!(
                    "ct_edge_tcp_fallback_deliver_wait_seconds_total{{outcome=\"{outcome}\"}} 0.000\n"
                )),
                "{text}"
            );
        }

        // Two Clients wait out a 1.5 s bound; a third is served after 1.05 s.
        for _ in 0..2 {
            let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
            state
                .wait_and_deliver_to_tcp_agent(&token(7), client, Duration::from_millis(1500))
                .await;
        }
        let s = state.clone();
        let agent = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1050)).await;
            s.park_tcp_agent(token(7)).await
        });
        let client: BoxedStream = Box::new(tokio::io::duplex(16).0);
        state
            .wait_and_deliver_to_tcp_agent(&token(7), client, Duration::from_millis(1500))
            .await;
        assert!(agent.await.unwrap().is_ok());

        let text = scrape(&state).await;
        for row in [
            "ct_edge_tcp_fallback_deliver_waits_total{outcome=\"timed_out\"} 2\n",
            "ct_edge_tcp_fallback_deliver_wait_seconds_total{outcome=\"timed_out\"} 3.000\n",
            "ct_edge_tcp_fallback_deliver_waits_total{outcome=\"delivered\"} 1\n",
            "ct_edge_tcp_fallback_deliver_wait_seconds_total{outcome=\"delivered\"} 1.050\n",
            "ct_edge_tcp_fallback_deliver_waits_total{outcome=\"raced\"} 0\n",
        ] {
            assert!(text.contains(row), "{row:?} missing: {text}");
        }
    }

    /// ct-agent#308: every splice-cut reason has its row from the first scrape (#558). A
    /// missing `grant_expired` row reads as an edge that does not cut at expiry at all.
    #[test]
    fn splice_cut_rows_are_emitted_even_at_zero_308() {
        let state: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&state, None);
        assert!(body.contains("# TYPE ct_edge_channel_splice_cuts_total counter"), "{body}");
        for reason in ["not_member", "grant_revoked", "grant_expired"] {
            assert!(
                body.contains(&format!("ct_edge_channel_splice_cuts_total{{reason=\"{reason}\"}} ")),
                "the {reason} row must exist before any splice is cut: {body}"
            );
        }
    }

    /// #1041: the expiry gauge states how long the baked-in leaf still lives, goes
    /// negative after expiry, and renders nothing when no leaf is known.
    #[test]
    fn leaf_cert_expiry_gauge_1041() {
        assert_eq!(leaf_cert_expiry_lines(None, 1_700_000_000), "");
        let body = leaf_cert_expiry_lines(Some(1_700_000_000 + 10 * 86_400), 1_700_000_000);
        assert!(body.contains("ct_edge_leaf_cert_seconds_left 864000\n"), "{body}");
        assert!(
            body.contains("ct_edge_leaf_cert_not_after_timestamp_seconds 1700864000\n"),
            "{body}"
        );
        let expired = leaf_cert_expiry_lines(Some(1_700_000_000 - 5), 1_700_000_000);
        assert!(expired.contains("ct_edge_leaf_cert_seconds_left -5\n"), "{expired}");
    }

    /// #1041: the gauge is wired into the real metrics body once a leaf was issued.
    #[test]
    fn metrics_body_carries_leaf_cert_gauge_1041() {
        let ca = crate::pki::Ca::new("ct-edge-ca-1041-metrics").unwrap();
        let _ = ca.issue(vec!["example.test".into()]).unwrap();
        let state: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&state, None);
        let left: i64 = body
            .lines()
            .find_map(|l| l.strip_prefix("ct_edge_leaf_cert_seconds_left "))
            .expect("gauge missing from /metrics")
            .parse()
            .unwrap();
        assert!(left > 80 * 86_400 && left <= 90 * 86_400 + 5, "{left}");
    }

    /// #553 follow-up: a registered listener must be VISIBLE, and an edge with none must be
    /// visibly different from one where all are healthy. `/healthz` cannot tell those apart
    /// — an empty map passes it — which is exactly what made the deploy unverifiable.
    #[test]
    fn listener_heartbeats_are_visible_in_metrics_553() {
        let now = 1_700_000_000u64;
        let bare: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&bare, None);
        assert!(
            !body.contains("ct_edge_listener_loop_last_seen_seconds{listener="),
            "an edge that registered no listener must emit no rows, so 'none' cannot be \
             mistaken for 'all fine': {body}"
        );

        let state: EdgeState<u32> = EdgeState::new();
        let fd = state.expect_listener(":443 front door", now);
        let _tcp = state.expect_listener("TCP fallback", now);
        fd.beat(now + 5);

        let body = render_edge_metrics(&state, None);
        assert!(
            body.contains(
                "ct_edge_listener_loop_last_seen_seconds{listener=\":443 front door\"} 1700000005"
            ),
            "a beating listener must report its beat: {body}"
        );
        assert!(
            body.contains("ct_edge_listener_loop_last_seen_seconds{listener=\"TCP fallback\"} 0"),
            "one that never beat must report 0, not be absent: {body}"
        );
        assert!(
            body.contains("ct_edge_listener_loop_expected_since_seconds{listener=\"TCP fallback\"} 1700000000"),
            "...and pair it with the intent, which is what separates 'never came up' from \
             'never wanted': {body}"
        );
    }

    /// #551: the join-penalty numbers must track the penalty's REAL state, not just render.
    #[test]
    fn join_penalty_metrics_reflect_real_sheds_and_tracked_ips_551() {
        let state: EdgeState<u32> = EdgeState::new();
        let penalty = state.join_refusal_penalty();

        // Nothing has happened yet: both numbers present and zero. The zero matters -- an
        // absent metric and a quiet penalty must not look the same to a scraper.
        let body = render_edge_metrics(&state, None);
        assert!(
            body.contains("ct_edge_channel_join_penalty_sheds_total 0"),
            "{body}"
        );
        assert!(
            body.contains("ct_edge_channel_join_penalty_tracked_ips 0"),
            "{body}"
        );
        assert!(
            body.contains(&format!(
                "ct_edge_channel_join_penalty_tracked_ips_max {}",
                penalty.max_tracked_ips()
            )),
            "the bound must be exported so the gauge can be read as a ratio: {body}"
        );

        penalty.note_shed();
        penalty.note_shed();
        penalty.note_shed();
        for ip in ["203.0.113.1", "203.0.113.2"] {
            let _ = penalty.note_definitive_refusal(ip.parse().unwrap(), 60);
        }

        let body = render_edge_metrics(&state, None);
        assert!(
            body.contains("ct_edge_channel_join_penalty_sheds_total 3"),
            "{body}"
        );
        assert!(
            body.contains("ct_edge_channel_join_penalty_tracked_ips 2"),
            "two distinct sources refused, so two are tracked: {body}"
        );
    }

    /// JA4 fingerprinting: the counter/gauge family renders, at zero before any
    /// activity (so absent-vs-quiet isn't ambiguous to a scraper, same reasoning
    /// every other bounded-map metric in this file gets) and reflecting real
    /// per-fingerprint counts after some.
    #[test]
    fn ja4_metrics_render_zero_then_reflect_real_activity() {
        let state: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&state, None);
        assert!(body.contains("ct_edge_ja4_observed_total 0"), "{body}");
        assert!(
            body.contains("ct_edge_ja4_tracked_fingerprints 0"),
            "{body}"
        );
        assert!(body.contains("ct_edge_ja4_evictions_total 0"), "{body}");
        assert!(
            body.contains(&format!(
                "ct_edge_ja4_tracked_fingerprints_max {}",
                state.ja4_observations().max_tracked_fingerprints()
            )),
            "the bound must be exported so the gauge can be read as a ratio: {body}"
        );
        assert!(
            !body.contains("ct_edge_ja4_fingerprint_total{"),
            "no fingerprint observed yet -> no per-fingerprint rows at all: {body}"
        );

        state.note_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1");
        state.note_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1");
        state.note_ja4("t12i0208d00_000000000000_000000000000");

        let body = render_edge_metrics(&state, None);
        assert!(body.contains("ct_edge_ja4_observed_total 3"), "{body}");
        assert!(
            body.contains("ct_edge_ja4_tracked_fingerprints 2"),
            "two distinct fingerprints: {body}"
        );
        assert!(
            body.contains(
                "ct_edge_ja4_fingerprint_total{ja4=\"t13d1516h2_8daaf6152771_e5627efa2ab1\"} 2"
            ),
            "the repeated fingerprint's own count: {body}"
        );
        assert!(
            body.contains(
                "ct_edge_ja4_fingerprint_total{ja4=\"t12i0208d00_000000000000_000000000000\"} 1"
            ),
            "{body}"
        );
    }

    /// #<ja4-issue>: `ja4` is the first label value in this file built from
    /// attacker-controlled bytes (JA4's ALPN field embeds raw ClientHello ALPN
    /// characters). A hostile fingerprint string containing a literal `"` must
    /// render as a properly escaped label value, never break out of the
    /// label's quotes and inject text that looks like a second metric line.
    #[test]
    fn ja4_fingerprint_label_is_escaped_against_injection() {
        let state: EdgeState<u32> = EdgeState::new();
        let hostile = "t13d1516\"2_8daaf6152771_e5627efa2ab1\"} ct_edge_evil_metric 999 #";
        state.note_ja4(hostile);
        let body = render_edge_metrics(&state, None);
        assert!(
            body.contains("ct_edge_ja4_fingerprint_total{ja4=\"t13d1516\\\"2_8daaf6152771_e5627efa2ab1\\\"} ct_edge_evil_metric 999 #\"} 1"),
            "the quote characters must be backslash-escaped in place, not dropped or left \
             unescaped: {body:?}"
        );
        assert!(
            !body.contains("ct_edge_evil_metric 999 #\"} 1\nct_edge"),
            "must never produce a line that reads as an independent, unescaped metric \
             series: {body:?}"
        );
    }

    /// The sharper version of the same attack: a fingerprint containing a literal
    /// newline (unreachable from a real `compute_ja4` output today, but this is a
    /// defense-in-depth test of the renderer itself, not of `ja4.rs`'s current
    /// output shape) must not be able to inject an ADDITIONAL, structurally
    /// independent Prometheus line into the scrape.
    #[test]
    fn ja4_fingerprint_label_newline_cannot_forge_a_new_metric_line() {
        let state: EdgeState<u32> = EdgeState::new();
        let hostile = "real\"}\nct_edge_forged_metric 1\n#";
        state.note_ja4(hostile);
        let body = render_edge_metrics(&state, None);
        // The escaped `\n` keeps the whole hostile value on ONE physical line inside
        // one label value -- no line in the output is the bare forged series.
        assert!(
            !body.lines().any(|l| l == "ct_edge_forged_metric 1"),
            "the embedded newline must not split into a standalone forged metric line: {body:?}"
        );
        assert!(
            body.contains("real\\\"}\\nct_edge_forged_metric 1\\n#"),
            "escaped in place instead: {body:?}"
        );
    }

    #[test]
    fn escape_prometheus_label_escapes_backslash_before_quote_and_newline() {
        // Order matters: escaping quotes/newlines FIRST would double-escape the
        // backslashes that step introduces.
        assert_eq!(escape_prometheus_label("a\\b"), "a\\\\b");
        assert_eq!(escape_prometheus_label("a\"b"), "a\\\"b");
        assert_eq!(escape_prometheus_label("a\nb"), "a\\nb");
        assert_eq!(escape_prometheus_label("\\\"\n"), "\\\\\\\"\\n");
        assert_eq!(escape_prometheus_label("plain"), "plain");
    }

    // trace: INC-20261011-305, INC-20261011-004, AUF-20261011-049
    /// ct_edge_agent_key_violations_total renders one line per reason, summed
    /// across tunnels -- and never a per-tunnel hash prefix, unlike the
    /// admin-only status endpoint.
    #[test]
    fn agent_key_admin_049_violations_metric_renders_summed_by_reason() {
        use crate::state::{AgentKeyAction, AgentKeyMode, AgentKeyReason};
        let state: EdgeState<u32> = EdgeState::new();
        state.note_agent_key_violation(
            &token(5),
            AgentKeyReason::Unproven,
            AgentKeyAction::Admitted,
            AgentKeyMode::Log,
            None,
        );
        state.note_agent_key_violation(
            &token(6),
            AgentKeyReason::Unproven,
            AgentKeyAction::Admitted,
            AgentKeyMode::Log,
            None,
        );
        let body = render_edge_metrics(&state, None);
        assert!(
            body.contains("ct_edge_agent_key_violations_total{reason=\"unproven\"} 2"),
            "{body}"
        );
        assert!(
            !body.contains(
                &token(5)
                    .0
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            "no per-tunnel identifier leaks into the export"
        );
    }

    // trace: #1036 -- a reason added to `AgentKeyReason` can no longer be
    // silently missing from the renderer, since both read the same `ALL`.
    #[test]
    fn agent_key_violations_metric_renders_one_row_per_all_reason() {
        use crate::state::AgentKeyReason;
        let state: EdgeState<u32> = EdgeState::new();
        let body = render_edge_metrics(&state, None);
        let row_count = body
            .lines()
            .filter(|line| line.starts_with("ct_edge_agent_key_violations_total{"))
            .count();
        assert_eq!(row_count, AgentKeyReason::ALL.len());
    }
}
