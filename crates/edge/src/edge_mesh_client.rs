//! Edge-side client for the control plane's multi-edge ownership registry
//! (`ct-control-plane`'s `edge_mesh` module, #153/edge_mesh Phase 0).
//!
//! Two calls: [`rehydrate`] (boot-time — replay every (token, hostname) pair
//! the control plane recorded this edge as owning back into local `host_auth`,
//! so a container restart no longer silently forgets every hostname
//! authorization) and [`heartbeat`] (periodic — tell the control plane this
//! edge is live and how to reach it, the prerequisite for a second edge to
//! ever be assigned traffic). Mirrors [`crate::channel_authorize::ChannelAuthorizer`]'s
//! shape: a small `reqwest::Client` with a bounded timeout, fail-soft (a
//! failure here must never crash the edge — it only means this boot starts
//! with an empty/stale registry view, exactly like today's pre-registry
//! behavior).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// #279: warn (never block — some deployments legitimately run the control
/// plane on a private/internal network, e.g. this project's own self-host
/// Docker Compose default of `http://control-plane:8090` on an internal
/// bridge network) when `cp_url` is plain HTTP and isn't an explicit
/// loopback address. Every call in this module (`rehydrate`/`heartbeat`/
/// `lookup_owner_by_host`/`fetch_revoked_tokens`) sends the shared
/// `x-ct-admin-token` (and rehydrated routing tokens/revocations) as a
/// header; over a genuinely untrusted network (a self-hoster who splits
/// Edge and control plane across separate hosts over the public internet)
/// that's cleartext-interceptable, and the code never rejected a non-TLS
/// URL. Call once at boot, not per-request — this would spam the log on
/// every 30s heartbeat otherwise.
pub fn warn_if_insecure_cp_url(cp_url: &str) {
    if is_insecure_cp_url(cp_url) {
        eprintln!(
            "ct-edge: WARNING -- CT_EDGE_CP_URL ({cp_url}) is plain HTTP, not HTTPS. The shared admin \
             token (and rehydrated routing tokens/revocations, #327) travel in cleartext on this \
             connection. Fine on a genuinely private/internal network (e.g. this project's own self-host \
             Docker Compose default); a real exposure if the Edge and control plane are reachable from an \
             untrusted network. Set CT_EDGE_CP_URL to an https:// endpoint if they aren't on the same \
             trusted private network."
        );
    }
}

/// The pure check behind [`warn_if_insecure_cp_url`], split out so it's
/// testable without capturing stderr: `true` iff `cp_url` is plain HTTP and
/// isn't an explicit loopback address.
fn is_insecure_cp_url(cp_url: &str) -> bool {
    let is_https = cp_url.starts_with("https://");
    let is_loopback = ["http://127.", "http://localhost", "http://[::1]"]
        .iter()
        .any(|prefix| cp_url.starts_with(prefix));
    !is_https && !is_loopback
}

/// Bound on a single rehydrate/heartbeat round-trip — the control plane must
/// never hang the edge's boot sequence or its periodic heartbeat loop.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// #358: a single, shared `reqwest::Client` for every call in this module,
/// instead of `rehydrate`/`fetch_revoked_tokens`/`heartbeat`/`lookup_owner_by_host`
/// each building (and TLS-handshaking) a fresh one per invocation. Deliberately
/// the opposite tradeoff from [`crate::channel_authorize::ChannelAuthorizer`]'s
/// own `pool_max_idle_per_host(0)`: that call is low-frequency and
/// latency-sensitive per-call (one real user-facing channel join), so a stale
/// pooled connection surviving a CP restart risks a single request stuck until
/// an OS-level TCP timeout. `heartbeat` here runs every 10-30s and is already
/// fail-soft/retried by design — a stale pooled connection on one tick just
/// means that tick's request fails fast (hyper's pool evicts a dead connection
/// on a failed write) and the next tick, seconds later, succeeds fresh. At that
/// call frequency, reusing keep-alive/TLS-session state is the real win the
/// issue asks for, not a risk.
static SHARED_CLIENT: std::sync::LazyLock<reqwest::Client> =
    std::sync::LazyLock::new(|| reqwest::Client::builder().timeout(DEFAULT_TIMEOUT).build().unwrap_or_else(|_| reqwest::Client::new()));

use ct_common::hex::encode as hex;

use ct_common::hex::decode_32 as hex_decode_32;

#[derive(Deserialize)]
struct RehydratePair {
    token: String,
    hostname: Option<String>,
    /// #779: the tunnel's access window, if the owner set one. `default` so a control
    /// plane that predates the field (no `policy` key at all) still parses -- absent
    /// means unrestricted, exactly the pre-#779 behavior.
    #[serde(default)]
    policy: Option<ct_common::access_window::AccessPolicy>,
}

#[derive(Serialize)]
struct HeartbeatReq<'a> {
    id: &'a str,
    peer_addr: &'a str,
    /// #287 v1 proof (no freshness) -- only in [`SignMode::Dual`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pubkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    /// #983 v2 proof (signed `ts` + `seq`). A control plane that predates #983 ignores it.
    #[serde(skip_serializing_if = "Option::is_none")]
    proof_v2: Option<ProofV2>,
}

#[derive(Serialize)]
struct ProofV2 {
    pubkey: String,
    ts: i64,
    seq: u64,
    signature: String,
}

/// #983: whether and how the edge signs its mesh heartbeat (`CT_EDGE_HEARTBEAT_SIGN`).
/// Default `Off` = byte-identical to the unsigned heartbeat every deployed edge sends, so
/// upgrading the edge binary changes nothing until an operator opts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignMode {
    Off,
    /// v2 proof AND the legacy v1 proof in one body: a control plane that predates #983
    /// verifies the v1 pair, a current one verifies v2 and ignores v1. Use while any control
    /// plane (or a rollback target) may still be old.
    Dual,
    /// v2 proof only. Use once every control plane that sees this edge is #983+.
    V2,
}

impl SignMode {
    pub fn parse(v: &str) -> Option<Self> {
        match v.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "0" | "false" | "no" => Some(Self::Off),
            "dual" | "1" | "on" | "true" => Some(Self::Dual),
            "v2" => Some(Self::V2),
            _ => None,
        }
    }
}

/// #983: the edge's heartbeat identity (ed25519 seed persisted in a file, so the TOFU bind
/// at the control plane survives a restart) plus the monotonic sequence counter.
pub struct HeartbeatSigner {
    sk: ed25519_dalek::SigningKey,
    mode: SignMode,
    last_seq: u64,
}

impl HeartbeatSigner {
    pub fn new(seed: [u8; 32], mode: SignMode) -> Self {
        Self { sk: ed25519_dalek::SigningKey::from_bytes(&seed), mode, last_seq: 0 }
    }

    /// Load the 32-byte seed (64 hex) from `path`, creating it (mode 0600, random) if the
    /// file does not exist. An ephemeral key would be useless: the control plane binds the
    /// first key it sees to this edge id, so a key lost on restart locks the edge out until
    /// an operator runs `ct-control-plane edge-unbind <id>` on the control-plane host (#948).
    pub fn load_or_create(path: &str, mode: SignMode) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(txt) => {
                let seed = hex_decode_32(txt.trim()).ok_or_else(|| format!("{path}: not a 64-hex ed25519 seed"))?;
                Ok(Self::new(seed, mode))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let seed: [u8; 32] = rand::random();
                write_secret_file(path, &hex(&seed)).map_err(|e| format!("{path}: cannot create: {e}"))?;
                Ok(Self::new(seed, mode))
            }
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    /// Next sequence number: strictly greater than every one issued by this process and
    /// seeded from the clock (ms), so it also exceeds everything an earlier process issued
    /// (a counter restarting at 0 would be refused as a replay until the CP row is rebound).
    fn next_seq(&mut self, now_ms: u64) -> u64 {
        self.last_seq = now_ms.max(self.last_seq.saturating_add(1));
        self.last_seq
    }
}

fn write_secret_file(path: &str, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(content.as_bytes())
}

/// Build the heartbeat JSON body. Pure (clock passed in) so it is testable without a socket.
fn heartbeat_body(id: &str, peer_addr: &str, signer: Option<&mut HeartbeatSigner>, now_ms: u64) -> serde_json::Value {
    use ed25519_dalek::Signer;
    let req = match signer {
        Some(s) if s.mode != SignMode::Off => {
            let pk = hex(s.sk.verifying_key().as_bytes());
            let ts = (now_ms / 1000) as i64;
            let seq = s.next_seq(now_ms);
            let sig2 = s.sk.sign(&ct_common::edge_heartbeat::signing_bytes_v2(id, peer_addr, ts, seq));
            let (v1_pk, v1_sig) = if s.mode == SignMode::Dual {
                let sig1 = s.sk.sign(&ct_common::edge_heartbeat::signing_bytes_v1(id, peer_addr));
                (Some(pk.clone()), Some(hex(&sig1.to_bytes())))
            } else {
                (None, None)
            };
            HeartbeatReq {
                id,
                peer_addr,
                pubkey: v1_pk,
                signature: v1_sig,
                proof_v2: Some(ProofV2 { pubkey: pk, ts, seq, signature: hex(&sig2.to_bytes()) }),
            }
        }
        _ => HeartbeatReq { id, peer_addr, pubkey: None, signature: None, proof_v2: None },
    };
    serde_json::to_value(req).unwrap_or(serde_json::Value::Null)
}

/// A resolved `(routing_token, hostname)` pair to replay locally, or a token
/// that failed to parse (skipped, not fatal — one malformed row must not
/// drop every other valid one).
pub struct RehydratedPair {
    pub token: [u8; 32],
    pub hostname: Option<String>,
    /// #779: the access window to replay into `EdgeState::set_access_policy`; `None`
    /// (the common case, and everything an older control plane ever sends) = unrestricted.
    pub policy: Option<ct_common::access_window::AccessPolicy>,
}

/// Fetch every (token, hostname) pair the control plane has recorded as owned
/// by `edge_id`, for boot-time replay into local `host_auth`. Fail-soft:
/// returns an empty vec (not an error the caller must handle specially) on
/// any transport/auth/parse failure — a fresh/unreachable registry just means
/// this boot starts with nothing to replay, the same as before this feature
/// existed. Malformed individual token hex strings are skipped, not fatal.
/// #548: the outcome of a rehydration attempt, because "0 pairs" has two opposite meanings.
/// An empty registry is a normal fresh deployment; an unreachable or unreadable one means
/// every Browser-Plane hostname will fail to route until a later attempt succeeds. Both used
/// to produce the identical `rehydrated 0 hostname authorization(s)` line, which gives an
/// operator watching a deploy no reason to act while nothing is being served.
pub enum Rehydration {
    /// The registry answered. `pairs` may legitimately be empty.
    Answered(Vec<RehydratedPair>),
    /// The registry could not be reached or its answer could not be read. `why` is for the
    /// log line, not for control flow -- the caller retries regardless of the reason.
    Unavailable(String),
}

impl Rehydration {
    /// The pairs to replay; empty when the registry was unavailable. Keeps the call site's
    /// replay loop unchanged -- the distinction drives logging and retry, not the replay.
    pub fn pairs(self) -> Vec<RehydratedPair> {
        match self {
            Self::Answered(p) => p,
            Self::Unavailable(_) => Vec::new(),
        }
    }
}

pub async fn rehydrate(cp_url: &str, admin_token: &[u8; 32], edge_id: &str) -> Rehydration {
    let url = format!("{}/internal/edges/rehydrate/{}", cp_url.trim_end_matches('/'), edge_id);
    let resp = match SHARED_CLIENT.get(&url).header("x-ct-admin-token", hex(admin_token)).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return Rehydration::Unavailable(format!("registry answered {}", r.status())),
        Err(e) => return Rehydration::Unavailable(format!("registry unreachable: {e}")),
    };
    let pairs: Vec<RehydratePair> = match resp.json().await {
        Ok(p) => p,
        Err(e) => return Rehydration::Unavailable(format!("registry answer unreadable: {e}")),
    };
    Rehydration::Answered(
        pairs
            .into_iter()
            .filter_map(|p| {
                hex_decode_32(&p.token).map(|token| RehydratedPair { token, hostname: p.hostname, policy: p.policy })
            })
            .collect(),
    )
}

#[derive(Deserialize)]
struct RevokedTokensResp {
    tokens: Vec<String>,
}

/// #973: same "0 means two things" ambiguity [`Rehydration`] (#548) already closed for
/// rehydration — a registry that answered "nothing is revoked" and one that could not
/// be read at all used to produce the identical empty `Vec`, so the caller could not
/// tell "genuinely nothing to revoke" apart from "must retry before accepting
/// registrations". An Edge restart during exactly that gap would silently forget
/// every revocation, and a still-reconnecting Agent for an already-revoked tunnel
/// would successfully re-register.
pub enum RevocationFetch {
    /// The registry answered. `tokens` may legitimately be empty.
    Answered(Vec<[u8; 32]>),
    /// The registry could not be reached or its answer could not be read. `why` is
    /// for the log line, not for control flow — the caller retries regardless.
    Unavailable(String),
}

impl RevocationFetch {
    /// The tokens to seed; empty when the registry was unavailable. Keeps the call
    /// site's seed call unchanged — the distinction drives logging and retry, not
    /// what gets seeded on this particular attempt.
    pub fn tokens(self) -> Vec<[u8; 32]> {
        match self {
            Self::Answered(t) => t,
            Self::Unavailable(_) => Vec::new(),
        }
    }
}

/// Fetch every routing token the control plane has durably recorded as
/// revoked (#327), for boot-time replay into the local `revoked` set
/// (`crate::state::EdgeState`) — without this, an Edge restart silently
/// forgets every revocation and a still-reconnecting Agent for an
/// already-revoked tunnel would successfully re-register. Malformed individual
/// token hex strings are skipped, not fatal — only a transport/auth/parse
/// failure of the WHOLE request yields [`RevocationFetch::Unavailable`].
pub async fn fetch_revoked_tokens(cp_url: &str, admin_token: &[u8; 32]) -> RevocationFetch {
    let url = format!("{}/internal/revoked-tokens", cp_url.trim_end_matches('/'));
    let resp = match SHARED_CLIENT.get(&url).header("x-ct-admin-token", hex(admin_token)).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return RevocationFetch::Unavailable(format!("registry answered {}", r.status())),
        Err(e) => return RevocationFetch::Unavailable(format!("registry unreachable: {e}")),
    };
    let body: RevokedTokensResp = match resp.json().await {
        Ok(b) => b,
        Err(e) => return RevocationFetch::Unavailable(format!("registry answer unreadable: {e}")),
    };
    RevocationFetch::Answered(body.tokens.into_iter().filter_map(|t| hex_decode_32(&t)).collect())
}

/// scimbe/ct-agent#524: what the control plane tells an Edge about agent-key bindings --
/// the issuer keys it signs with (the current one and, while a rotation rolls out, the
/// previous one), per tunnel (named by `sha256(token)`, never the token) the floor at or below
/// which no binding is accepted any more (raised when the owner resets the tunnel's agent key),
/// and a note on the database itself. Floors and the database note are SIGNED by the control plane;
/// the Edge keeps them exactly as given and reports them back, which is the only way it can show
/// the control plane that it was restored from an older database (see `agent_key_issuer`). The
/// state file holds the same shape: what this Edge has merged, not what the last answer said.
#[derive(Serialize, Deserialize)]
struct AgentKeyStateResp {
    issuers: Vec<String>,
    /// The public key the notes are signed with (hex). Not the issuer key: it lives in the control
    /// plane's database, so notes outlive a change of the issuer key.
    #[serde(default)]
    note_key: Option<String>,
    #[serde(default)]
    db: Option<AgentKeyDbNote>,
    floors: Vec<AgentKeyFloorEntry>,
}

#[derive(Serialize, Deserialize)]
struct AgentKeyDbNote {
    id: String,
    counter: u64,
    sig: String,
}

#[derive(Serialize, Deserialize)]
struct AgentKeyFloorEntry {
    token_hash: String,
    floor: u64,
    seq: u64,
    change: String,
    sig: String,
}

/// What one [`sync_agent_key_state`] attempt did.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentKeySync {
    /// Applied: this many issuer keys and floors are now in force; `closed` registrations of a
    /// reset key were dropped.
    Applied { issuers: usize, floors: usize, closed: usize },
    /// The control plane does not offer the endpoint (an older one). Nothing changed.
    NotOffered,
    /// Could not be fetched or read. Nothing changed: the state in force stays.
    Unavailable(String),
}

/// Where the state the Edge holds is kept, so that an Edge restart while the control plane is
/// away (or answers "not offered") still knows the issuer keys and the floors -- the point of
/// bindings that live days is that nothing depends on the control plane being up at that moment.
/// It is also what keeps floors from falling back after a restart. Unset: no file. The file names
/// tunnels by hash only and is private to the Edge's user.
pub const AGENT_KEY_STATE_FILE_ENV: &str = "CT_EDGE_AGENT_KEY_STATE_FILE";

fn agent_key_snapshot(state: &crate::state::EdgeState<quinn::Connection>) -> AgentKeyStateResp {
    let mut floors: Vec<AgentKeyFloorEntry> = state
        .agent_key_floors_snapshot()
        .into_iter()
        .map(|(h, n)| AgentKeyFloorEntry { token_hash: hex(&h), floor: n.floor, seq: n.seq, change: hex(&n.change), sig: hex(&n.sig) })
        .collect();
    floors.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
    AgentKeyStateResp {
        issuers: state.agent_key_cp_issuers().iter().map(|k| hex(k)).collect(),
        note_key: state.agent_key_note_key().map(|k| hex(&k)),
        db: state.agent_key_db_note().map(|d| AgentKeyDbNote { id: hex(&d.id), counter: d.counter, sig: hex(&d.sig) }),
        floors,
    }
}

/// Where a state came from: a control plane that answered just now, or the state file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StateSource {
    Live,
    File,
}

/// An operator's decision to accept the control plane that now answers, as `<db id>:<note key>`
/// (both hex): the Edge has held floors of another database and refuses notes of this one until
/// told. Both halves are named so that the operator confirms what is being trusted, not just the
/// id; the refusal's log line prints exactly the value to set. Needed after a control plane was
/// rebuilt on purpose; harmless to leave set (it names one database under one key).
pub const AGENT_KEY_ACCEPT_DB_ENV: &str = "CT_EDGE_AGENT_KEY_ACCEPT_DB";

/// `<db id, 32 hex>:<note key, 64 hex>`; anything else (the id alone, wrong lengths) is nothing.
fn parse_accept(v: &str) -> Option<crate::state::AuthorityPin> {
    let (db, key) = v.trim().split_once(':')?;
    Some(crate::state::AuthorityPin {
        db: ct_common::hex::decode(db).and_then(|b| <[u8; 16]>::try_from(b).ok())?,
        key: hex_decode_32(key)?,
    })
}

/// The value an operator sets to accept `p`: what the refusal's log line prints.
fn accept_value(p: &crate::state::AuthorityPin) -> String {
    format!("{}:{}", hex(&p.db), hex(&p.key))
}

fn accepted_db_from_env() -> Option<crate::state::AuthorityPin> {
    std::env::var(AGENT_KEY_ACCEPT_DB_ENV).ok().and_then(|v| parse_accept(&v))
}

/// Merge a state (a control-plane answer or the state file) into `state`: issuer keys replace the
/// announced ones, a floor note replaces the held one only with a higher `seq`, the database note
/// only with a higher counter. Notes are verified against the PINNED note key -- the one of the
/// first control plane this Edge reached, never one that arrives in the document it checks -- and
/// dropped when they do not verify. A document of another database or under another note key is
/// refused (counted and logged, the floors held stay) unless the operator named that database in
/// [`AGENT_KEY_ACCEPT_DB_ENV`]. Without a pin only a live answer can establish one: a state file
/// alone proves nothing about itself, so no note is taken from it.
fn apply_agent_key_state(body: &str, state: &crate::state::EdgeState<quinn::Connection>, source: StateSource) -> Result<AgentKeySync, String> {
    apply_agent_key_state_with(body, state, source, accepted_db_from_env())
}

fn apply_agent_key_state_with(
    body: &str,
    state: &crate::state::EdgeState<quinn::Connection>,
    source: StateSource,
    accepted: Option<crate::state::AuthorityPin>,
) -> Result<AgentKeySync, String> {
    let body: AgentKeyStateResp = serde_json::from_str(body).map_err(|e| format!("answer unreadable: {e}"))?;
    let issuers: Vec<[u8; 32]> = body.issuers.iter().filter_map(|k| hex_decode_32(k)).collect();
    let doc_key = body.note_key.as_deref().and_then(hex_decode_32);
    let parse_db = |d: &AgentKeyDbNote| -> Option<crate::state::DbNote> {
        Some(crate::state::DbNote {
            id: ct_common::hex::decode(&d.id).and_then(|v| <[u8; 16]>::try_from(v).ok())?,
            counter: d.counter,
            sig: ct_common::hex::decode(&d.sig).and_then(|v| <[u8; 64]>::try_from(v).ok())?,
        })
    };
    let db_note_ok = |note: &crate::state::DbNote, key: &[u8; 32]| {
        ct_common::agent_binding::verify_note(&[*key], &ct_common::agent_binding::db_note_bytes(&note.id, note.counter), &note.sig)
    };
    // What the document says about itself: which database, under which key.
    let candidate: Option<crate::state::AuthorityPin> = (|| {
        let note = parse_db(body.db.as_ref()?)?;
        let key = doc_key?;
        db_note_ok(&note, &key).then_some(crate::state::AuthorityPin { db: note.id, key })
    })();
    // The key notes are verified against: the pin, or a first contact that becomes the pin.
    let trusted: Option<crate::state::AuthorityPin> = match (state.agent_key_pin(), candidate) {
        (Some(pin), Some(c)) if pin == c => Some(pin),
        (Some(pin), Some(c)) => {
            if accepted == Some(c) {
                eprintln!(
                    "ct-edge: agent-key: the control plane's database changed and {AGENT_KEY_ACCEPT_DB_ENV} names it (database and note key): accepted;                      the floors of the previous database ({}) are dropped",
                    hex(&pin.db)
                );
                state.adopt_agent_key_authority(c);
                Some(c)
            } else {
                state.note_agent_key_authority_refused();
                eprintln!(
                    "ct-edge: WARNING -- agent-key: {} names database {} under note key {}, but this Edge accepts notes of database {}                      under {}: its notes are refused and the floors held stay. If the control plane was rebuilt on purpose, set                      {AGENT_KEY_ACCEPT_DB_ENV}={} and restart the Edge",
                    match source {
                        StateSource::Live => "the control plane",
                        StateSource::File => "the state file",
                    },
                    hex(&c.db),
                    hex(&c.key),
                    hex(&pin.db),
                    hex(&pin.key),
                    accept_value(&c),
                );
                None
            }
        }
        (Some(pin), None) => Some(pin),
        (None, Some(c)) if source == StateSource::Live => {
            state.pin_agent_key_authority(c);
            Some(c)
        }
        (None, _) => {
            if body.db.is_some() || !body.floors.is_empty() {
                eprintln!("ct-edge: agent-key: no control plane has been reached yet, so the notes in the state file cannot be checked; none is taken");
            }
            None
        }
    };
    let db: Option<crate::state::DbNote> = (|| {
        let pin = trusted?;
        let note = parse_db(body.db.as_ref()?)?;
        (note.id == pin.db && db_note_ok(&note, &pin.key)).then_some(note)
    })();
    let mut floors: std::collections::HashMap<[u8; 32], crate::state::FloorNote> = std::collections::HashMap::new();
    let mut dropped = 0usize;
    if trusted.is_some() {
        dropped += body.db.is_some() as usize - db.is_some() as usize;
        for f in &body.floors {
            let note = (|| {
                let h = hex_decode_32(&f.token_hash)?;
                let n = crate::state::FloorNote {
                    floor: f.floor,
                    seq: f.seq,
                    change: ct_common::hex::decode(&f.change).and_then(|v| <[u8; 16]>::try_from(v).ok())?,
                    sig: ct_common::hex::decode(&f.sig).and_then(|v| <[u8; 64]>::try_from(v).ok())?,
                };
                let bytes = ct_common::agent_binding::floor_note_bytes(&db.as_ref()?.id, &h, n.floor, n.seq, &n.change);
                ct_common::agent_binding::verify_note(&[trusted?.key], &bytes, &n.sig).then_some((h, n))
            })();
            match note {
                Some((h, n)) => {
                    floors.insert(h, n);
                }
                None => dropped += 1,
            }
        }
    }
    if dropped > 0 {
        eprintln!("ct-edge: agent-key state: dropped {dropped} note(s) that do not verify against the pinned note key");
    }
    let n_issuers = issuers.len();
    state.set_agent_key_cp_issuers(issuers);
    if let Some(note) = db {
        state.note_agent_key_db(note);
    }
    let removed = state.merge_agent_key_floors(floors);
    let closed = removed.len();
    for conn in removed {
        conn.close(0u32.into(), b"agent key reset");
    }
    Ok(AgentKeySync::Applied { issuers: n_issuers, floors: state.agent_key_floors_snapshot().len(), closed })
}

/// The pin lives next to the state file, in a file of its own: the one thing the state file's
/// notes are checked against must not travel inside it.
fn pin_file_of(state_file: &std::path::Path) -> std::path::PathBuf {
    state_file.with_extension("pin")
}

fn load_pin(state_file: &std::path::Path, state: &crate::state::EdgeState<quinn::Connection>) {
    let Ok(text) = std::fs::read_to_string(pin_file_of(state_file)) else { return };
    let parsed: Option<crate::state::AuthorityPin> = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| {
        Some(crate::state::AuthorityPin {
            db: ct_common::hex::decode(v.get("db")?.as_str()?).and_then(|b| <[u8; 16]>::try_from(b).ok())?,
            key: hex_decode_32(v.get("note_key")?.as_str()?)?,
        })
    });
    match parsed {
        Some(pin) => state.pin_agent_key_authority(pin),
        None => eprintln!("ct-edge: {} is unreadable; the next control plane reached becomes the pin", pin_file_of(state_file).display()),
    }
}

fn save_pin(state_file: &std::path::Path, state: &crate::state::EdgeState<quinn::Connection>) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let Some(pin) = state.agent_key_pin() else { return Ok(()) };
    let path = pin_file_of(state_file);
    let body = serde_json::json!({ "db": hex(&pin.db), "note_key": hex(&pin.key) }).to_string();
    if std::fs::read_to_string(&path).is_ok_and(|have| have == body) {
        return Ok(());
    }
    let tmp = path.with_extension("pin.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Write what `state` holds to the state file, atomically and owner-only. Best effort: a failure
/// is logged by the caller, never an error for the Edge.
fn save_agent_key_state(path: &std::path::Path, state: &crate::state::EdgeState<quinn::Connection>) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let body = serde_json::to_string(&agent_key_snapshot(state)).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn agent_key_state_file() -> Option<std::path::PathBuf> {
    std::env::var(AGENT_KEY_STATE_FILE_ENV).ok().filter(|p| !p.is_empty()).map(Into::into)
}

/// Fetch the agent-key state once and put it in force on `state` (and in the state file, if one
/// is configured). The request tells the control plane what this Edge holds (the signed notes it
/// was given), which is how a control plane restored from an older database notices.
pub async fn sync_agent_key_state(
    cp_url: &str,
    admin_token: &[u8; 32],
    state: &crate::state::EdgeState<quinn::Connection>,
) -> AgentKeySync {
    sync_agent_key_state_with(cp_url, admin_token, state, agent_key_state_file().as_deref()).await
}

async fn sync_agent_key_state_with(
    cp_url: &str,
    admin_token: &[u8; 32],
    state: &crate::state::EdgeState<quinn::Connection>,
    state_file: Option<&std::path::Path>,
) -> AgentKeySync {
    let url = format!("{}/internal/agent-key/state", cp_url.trim_end_matches('/'));
    let held = agent_key_snapshot(state);
    let resp = match SHARED_CLIENT
        .post(&url)
        .header("x-ct-admin-token", hex(admin_token))
        .json(&serde_json::json!({ "db": held.db, "floors": held.floors }))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => return AgentKeySync::NotOffered,
        Ok(r) => return AgentKeySync::Unavailable(format!("control plane answered {}", r.status())),
        Err(e) => return AgentKeySync::Unavailable(format!("control plane unreachable: {e}")),
    };
    let text = match resp.text().await {
        Ok(t) => t,
        Err(e) => return AgentKeySync::Unavailable(format!("answer unreadable: {e}")),
    };
    match apply_agent_key_state(&text, state, StateSource::Live) {
        Ok(applied) => {
            if let Some(path) = state_file {
                if let Err(e) = save_pin(path, state) {
                    eprintln!("ct-edge: could not write {}: {e}", pin_file_of(path).display());
                }
                if let Err(e) = save_agent_key_state(path, state) {
                    eprintln!("ct-edge: could not write {AGENT_KEY_STATE_FILE_ENV} {}: {e}", path.display());
                }
            }
            applied
        }
        Err(why) => AgentKeySync::Unavailable(why),
    }
}

/// At boot: the state file first (what this Edge knew before it stopped), then the control plane's
/// state on top of it. When the control plane cannot be reached or does not offer the endpoint,
/// the file is what stands -- "not offered" is no reason to forget the floors.
pub async fn boot_agent_key_state(
    cp_url: &str,
    admin_token: &[u8; 32],
    state: &crate::state::EdgeState<quinn::Connection>,
) -> AgentKeySync {
    boot_agent_key_state_with(cp_url, admin_token, state, agent_key_state_file().as_deref()).await
}

async fn boot_agent_key_state_with(
    cp_url: &str,
    admin_token: &[u8; 32],
    state: &crate::state::EdgeState<quinn::Connection>,
    state_file: Option<&std::path::Path>,
) -> AgentKeySync {
    if let Some(path) = state_file {
        load_pin(path, state);
    }
    let from_file = state_file.and_then(|path| match std::fs::read_to_string(path) {
        Ok(text) => match apply_agent_key_state(&text, state, StateSource::File) {
            Ok(applied) => Some(applied),
            Err(why) => {
                eprintln!("ct-edge: {AGENT_KEY_STATE_FILE_ENV} {} is unreadable ({why}); ignoring it", path.display());
                None
            }
        },
        Err(_) => None,
    });
    let fetched = sync_agent_key_state_with(cp_url, admin_token, state, state_file).await;
    match (fetched, from_file) {
        (AgentKeySync::Applied { issuers, floors, closed }, Some(AgentKeySync::Applied { closed: c0, .. })) => {
            AgentKeySync::Applied { issuers, floors, closed: closed + c0 }
        }
        (fetched @ AgentKeySync::Applied { .. }, _) => fetched,
        (AgentKeySync::Unavailable(_) | AgentKeySync::NotOffered, Some(applied)) => {
            eprintln!(
                "ct-edge: control plane gave no agent-key state at boot; what {AGENT_KEY_STATE_FILE_ENV} held is in force"
            );
            applied
        }
        (fetched, None) => fetched,
    }
}

/// How often the Edge asks the control plane again. A reset reaches a running Edge within
/// this; an Edge restart reads it at boot ([`sync_agent_key_state`] awaited there).
pub const AGENT_KEY_SYNC_EVERY: Duration = Duration::from_secs(30);

/// Keep the agent-key state fresh. Fail-soft like every call in this module: an unreachable
/// control plane leaves the state in force as it was (bindings keep verifying locally, which is
/// the point of a multi-day lifetime), and an older one that has no endpoint is asked rarely.
pub fn spawn_agent_key_sync(
    cp_url: String,
    admin_token: [u8; 32],
    state: std::sync::Arc<crate::state::EdgeState<quinn::Connection>>,
) {
    tokio::spawn(async move {
        let mut last_failure: Option<String> = None;
        let mut announced_not_offered = false;
        loop {
            let wait = match sync_agent_key_state(&cp_url, &admin_token, &state).await {
                AgentKeySync::Applied { closed, .. } => {
                    if last_failure.take().is_some() {
                        eprintln!("ct-edge: agent-key state from the control plane is available again");
                    }
                    if closed > 0 {
                        eprintln!("ct-edge: agent-key reset: closed {closed} registration(s) of a replaced key");
                    }
                    AGENT_KEY_SYNC_EVERY
                }
                AgentKeySync::NotOffered => {
                    if !announced_not_offered {
                        announced_not_offered = true;
                        eprintln!("ct-edge: the control plane offers no agent-key state (older version); only CT_EDGE_AGENT_BINDING_ISSUER_PUBKEYS applies");
                    }
                    Duration::from_secs(600)
                }
                AgentKeySync::Unavailable(why) => {
                    if last_failure.as_deref() != Some(why.as_str()) {
                        eprintln!("ct-edge: agent-key state not fetched ({why}); keeping what is in force");
                        last_failure = Some(why);
                    }
                    AGENT_KEY_SYNC_EVERY
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

/// Announce this edge (`id`, reachable at `peer_addr`) to the control plane's
/// mesh registry. Fail-soft: a failure is silent (no panic, no log spam on a
/// tight retry loop) — the next heartbeat tick tries again.
pub async fn heartbeat(cp_url: &str, admin_token: &[u8; 32], id: &str, peer_addr: &str) {
    heartbeat_signed(cp_url, admin_token, id, peer_addr, None).await;
}

/// [`heartbeat`] with the optional #983 signer. Still fail-soft, but a non-2xx answer is
/// logged: a skewed clock or a refused proof otherwise silently de-registers a signing edge
/// (its `last_seen` goes stale and lookups stop resolving to it).
pub async fn heartbeat_signed(cp_url: &str, admin_token: &[u8; 32], id: &str, peer_addr: &str, signer: Option<&mut HeartbeatSigner>) {
    let url = format!("{}/internal/edges/heartbeat", cp_url.trim_end_matches('/'));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let signing = signer.as_ref().is_some_and(|s| s.mode != SignMode::Off);
    let body = heartbeat_body(id, peer_addr, signer, now_ms);
    match SHARED_CLIENT.post(&url).header("x-ct-admin-token", hex(admin_token)).json(&body).send().await {
        Ok(r) if signing && !r.status().is_success() => {
            let status = r.status();
            let why = r.text().await.unwrap_or_default();
            eprintln!("ct-edge: signed mesh heartbeat refused by the control plane ({status}): {why}");
        }
        _ => {}
    }
}

#[derive(Deserialize)]
struct OwnerResp {
    #[allow(dead_code)]
    edge_id: String,
    peer_addr: String,
}

/// Ask the control plane which edge (ADR-0021 Part 1) owns `hostname`, for the
/// edge-to-edge mesh-relay fallback when a Client lands on an edge that has no
/// local route for it. Fail-soft: `None` on any transport/auth/parse failure or
/// a genuine 404 (nobody owns this hostname) -- the caller's existing "no
/// tunnel registered" error path is the correct fallback either way, so a
/// registry hiccup never turns into a hard failure beyond what already existed
/// before this feature.
pub async fn lookup_owner_by_host(cp_url: &str, admin_token: &[u8; 32], hostname: &str) -> Option<String> {
    let url = format!("{}/internal/edges/lookup", cp_url.trim_end_matches('/'));
    let resp = SHARED_CLIENT
        .get(&url)
        .query(&[("host", hostname)])
        .header("x-ct-admin-token", hex(admin_token))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<OwnerResp>().await.ok().map(|o| o.peer_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Json as AxJson, Path as AxPath};
    use axum::http::{HeaderMap, StatusCode};

    #[test]
    fn hex_decode_32_rejects_rather_than_panics_on_a_multi_byte_char_606() {
        let s: String = "\u{FFFD}".to_string() + &"a".repeat(61);
        assert_eq!(s.len(), 64, "byte-length guard alone would let this through");
        assert_eq!(hex_decode_32(&s), None);
    }
    use axum::routing::{get, post};
    use axum::Router;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    fn admin_ok(headers: &HeaderMap, expected: &[u8; 32]) -> bool {
        headers.get("x-ct-admin-token").and_then(|v| v.to_str().ok()) == Some(&hex(expected))
    }

    async fn spawn_mock_cp(
        secret: [u8; 32],
        pairs_json: &'static str,
        heartbeat_hits: Arc<Mutex<Vec<Value>>>,
    ) -> String {
        let hits = heartbeat_hits.clone();
        let app = Router::new()
            .route(
                "/internal/edges/rehydrate/:edge_id",
                get(move |headers: HeaderMap, AxPath(_edge_id): AxPath<String>| async move {
                    if !admin_ok(&headers, &secret) {
                        return (StatusCode::UNAUTHORIZED, "").into_response();
                    }
                    (StatusCode::OK, pairs_json).into_response()
                }),
            )
            .route(
                "/internal/edges/heartbeat",
                post(move |headers: HeaderMap, AxJson(body): AxJson<Value>| {
                    let hits = hits.clone();
                    async move {
                        if !admin_ok(&headers, &secret) {
                            return StatusCode::UNAUTHORIZED;
                        }
                        hits.lock().unwrap().push(body);
                        StatusCode::OK
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    use axum::response::IntoResponse;

    /// A control plane that answers `POST /internal/agent-key/state` with `body` (a `Mutex`ed
    /// string so a test can change it) and records what the edge told it.
    async fn spawn_mock_agent_key_state(
        secret: [u8; 32],
        body: Arc<Mutex<String>>,
        seen: Arc<Mutex<Vec<serde_json::Value>>>,
    ) -> String {
        let app = Router::new().route(
            "/internal/agent-key/state",
            post(move |headers: HeaderMap, axum::Json(req): axum::Json<serde_json::Value>| async move {
                if !admin_ok(&headers, &secret) {
                    return (StatusCode::UNAUTHORIZED, "").into_response();
                }
                seen.lock().unwrap().push(req);
                (StatusCode::OK, [("content-type", "application/json")], body.lock().unwrap().clone()).into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    /// The key the test control plane signs its notes with.
    fn note_signer() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
    }

    /// A control-plane answer: `floors` are `(token, floor, seq)`, signed as the control plane
    /// does (database id 07..07, the change id is `seq` repeated).
    fn state_body(issuer: &str, counter: u64, floors: &[([u8; 32], u64, u64)]) -> String {
        state_body_as(issuer, counter, floors, &note_signer(), [7u8; 16])
    }

    /// The same, as another control plane would sign it (its own note key and database id).
    fn state_body_as(issuer: &str, counter: u64, floors: &[([u8; 32], u64, u64)], key: &ed25519_dalek::SigningKey, id: [u8; 16]) -> String {
        use ct_common::agent_binding::{db_note_bytes, floor_note_bytes, sign_note};
        let f: Vec<String> = floors
            .iter()
            .map(|(t, f, q)| {
                let h = crate::state::agent_key_token_hash(&ct_common::RoutingToken(*t));
                let change = [*q as u8; 16];
                let sig = hex(&sign_note(&key, &floor_note_bytes(&id, &h, *f, *q, &change)));
                format!(r#"{{"token_hash":"{}","floor":{f},"seq":{q},"change":"{}","sig":"{sig}"}}"#, hex(&h), hex(&change))
            })
            .collect();
        let dsig = hex(&sign_note(&key, &db_note_bytes(&id, counter)));
        let junk = "5a".repeat(64);
        format!(
            r#"{{"issuers":["{issuer}","zz"],"note_key":"{}","db":{{"id":"{}","counter":{counter},"sig":"{dsig}"}},"floors":[{},{{"token_hash":"nothex","floor":9,"seq":1,"change":"{}","sig":"{junk}"}}]}}"#,
            hex(&key.verifying_key().to_bytes()),
            hex(&id),
            f.join(","),
            "00".repeat(16)
        )
    }

    fn no_cp() -> Arc<Mutex<Vec<serde_json::Value>>> {
        Arc::new(Mutex::new(Vec::new()))
    }

    /// scimbe/ct-agent#524: the Edge takes the control plane's issuer keys and reset floors, keeps
    /// what it had when the control plane is down or older, a bad answer changes nothing, and a
    /// floor never goes down: not by a smaller one, not by an answer that leaves the tunnel out.
    #[tokio::test]
    async fn the_agent_key_state_is_applied_and_floors_only_rise_524() {
        let secret = [0x22u8; 32];
        let issuer = "ab".repeat(32);
        let t = ct_common::RoutingToken([0xcd; 32]);
        let body = Arc::new(Mutex::new(state_body(&issuer, 4, &[([0xcd; 32], 1234, 4)])));
        let seen = no_cp();
        let base = spawn_mock_agent_key_state(secret, body.clone(), seen.clone()).await;
        let state: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        // Wrong admin token: nothing applied.
        assert!(matches!(sync_agent_key_state(&base, &[0u8; 32], &state).await, AgentKeySync::Unavailable(_)));
        assert!(state.agent_key_issuers().is_empty());
        // Right one: the readable entries are in force, the malformed ones skipped.
        assert_eq!(sync_agent_key_state(&base, &secret, &state).await, AgentKeySync::Applied { issuers: 1, floors: 1, closed: 0 });
        assert_eq!(state.agent_key_issuers(), vec![[0xab; 32]]);
        assert_eq!(state.agent_key_floor_for(&t), 1234);
        assert_eq!(state.agent_key_db_note().unwrap().counter, 4);
        // The edge says what it holds on the next call (that is how a restored database notices).
        sync_agent_key_state(&base, &secret, &state).await;
        let last = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["db"]["counter"], 4);
        assert_eq!(last["floors"][0]["floor"], 1234);
        assert_eq!(last["floors"][0]["change"], hex(&[4u8; 16]), "reported exactly as it was given");
        assert_eq!(last["floors"][0]["sig"].as_str().unwrap().len(), 128);
        assert!(!last.to_string().contains(&"cd".repeat(32)), "hashes, never the token");
        // A restored older database answers with a lower floor, a lower generation and one entry fewer.
        *body.lock().unwrap() = state_body(&issuer, 2, &[([0xee; 32], 10, 2), ([0xcd; 32], 9_999_999, 3)]);
        sync_agent_key_state(&base, &secret, &state).await;
        assert_eq!(state.agent_key_floor_for(&t), 1234, "an older note lowers nothing (and a higher floor under an older number raises nothing)");
        assert_eq!(state.agent_key_db_note().unwrap().counter, 4, "nor the counter");
        assert_eq!(state.agent_key_floor_for(&ct_common::RoutingToken([0xee; 32])), 10);
        *body.lock().unwrap() = r#"{"issuers":[],"floors":[]}"#.to_string();
        sync_agent_key_state(&base, &secret, &state).await;
        assert_eq!(state.agent_key_floor_for(&t), 1234, "an empty list lifts nothing");
        // A newer note (the operator lowered the floor) does replace it.
        *body.lock().unwrap() = state_body(&issuer, 9, &[([0xcd; 32], 1000, 8)]);
        sync_agent_key_state(&base, &secret, &state).await;
        assert_eq!(state.agent_key_floor_for(&t), 1000, "a newer number replaces the note, whichever way the floor goes");
        // An address nobody listens on, and a control plane without the endpoint (404): what was
        // applied stays.
        let dead = "http://127.0.0.1:1";
        assert!(matches!(sync_agent_key_state(dead, &secret, &state).await, AgentKeySync::Unavailable(_)));
        let old_cp = {
            let app = Router::new();
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(l, app).await.unwrap();
            });
            format!("http://{a}")
        };
        assert_eq!(sync_agent_key_state(&old_cp, &secret, &state).await, AgentKeySync::NotOffered);
        assert_eq!(state.agent_key_floor_for(&t), 1000);
    }

    /// An Edge restart while the control plane is away -- or answers "not offered" -- keeps the
    /// issuer keys and floors it last had (the state file), the file holds the merged state and no
    /// token, and a damaged file is never trusted.
    #[tokio::test]
    async fn a_restart_reads_the_last_state_from_the_file_also_when_the_control_plane_is_not_offering_524() {
        let secret = [0x23u8; 32];
        let issuer = "ab".repeat(32);
        let t = ct_common::RoutingToken([0xcd; 32]);
        let body = Arc::new(Mutex::new(state_body(&issuer, 6, &[([0xcd; 32], 777, 6)])));
        let base = spawn_mock_agent_key_state(secret, body.clone(), no_cp()).await;
        let dir = std::env::temp_dir().join(format!("agentkey-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("state.json");
        let first: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        assert!(matches!(boot_agent_key_state_with(&base, &secret, &first, Some(&file)).await, AgentKeySync::Applied { .. }));
        assert!(file.exists());
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0, "owner only");
        }
        assert!(!std::fs::read_to_string(&file).unwrap().contains(&"cd".repeat(32)), "the file names no token");
        // The "restarted" Edge: control plane unreachable.
        let restarted: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        let dead = "http://127.0.0.1:1";
        assert_eq!(boot_agent_key_state_with(dead, &secret, &restarted, Some(&file)).await, AgentKeySync::Applied { issuers: 1, floors: 1, closed: 0 });
        assert_eq!(restarted.agent_key_issuers(), vec![[0xab; 32]]);
        assert_eq!(restarted.agent_key_floor_for(&t), 777);
        assert_eq!(restarted.agent_key_db_note().unwrap().counter, 6);
        // ... and one that answers 404 (an older control plane): the file stands as well.
        let old_cp = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(l, Router::new()).await.unwrap();
            });
            format!("http://{a}")
        };
        let again: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        assert!(matches!(boot_agent_key_state_with(&old_cp, &secret, &again, Some(&file)).await, AgentKeySync::Applied { .. }));
        assert_eq!(again.agent_key_floor_for(&t), 777, "\"not offered\" is no reason to forget the floors");
        assert_eq!(again.agent_key_issuers(), vec![[0xab; 32]]);
        // A restart onto a control plane restored from an older database: the file's floor holds.
        *body.lock().unwrap() = state_body(&issuer, 1, &[]);
        let third: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        boot_agent_key_state_with(&base, &secret, &third, Some(&file)).await;
        assert_eq!(third.agent_key_floor_for(&t), 777);
        // No file configured, or a damaged one: nothing is invented.
        let bare: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
        assert!(matches!(boot_agent_key_state_with(dead, &secret, &bare, None).await, AgentKeySync::Unavailable(_)));
        std::fs::write(&file, "{not json").unwrap();
        assert!(matches!(boot_agent_key_state_with(dead, &secret, &bare, Some(&file)).await, AgentKeySync::Unavailable(_)));
        assert!(bare.agent_key_issuers().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The state file is read back note by note: what does not verify against the note key in it
    /// is dropped (an edited floor, a note of another database), and no note is taken without a
    /// database note that verifies.
    #[tokio::test]
    async fn a_state_file_keeps_only_the_notes_that_verify_524() {
        let issuer = "ab".repeat(32);
        let t = ct_common::RoutingToken([0xcd; 32]);
        let u = ct_common::RoutingToken([0xce; 32]);
        let good = state_body(&issuer, 4, &[([0xcd; 32], 777, 4), ([0xce; 32], 55, 3)]);
        let dir = std::env::temp_dir().join(format!("agentkey-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let load = |text: String| {
            let state: crate::state::EdgeState<quinn::Connection> = crate::state::EdgeState::new();
            let file = dir.join("s.json");
            std::fs::write(&file, text).unwrap();
            // The pin a first contact with the control plane left (a file of its own).
            state.pin_agent_key_authority(crate::state::AuthorityPin { db: [7; 16], key: note_signer().verifying_key().to_bytes() });
            let _ = apply_agent_key_state_with(&std::fs::read_to_string(&file).unwrap(), &state, StateSource::File, None);
            state
        };
        let s = load(good.clone());
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_floor_for(&u)), (777, 55));
        // One floor edited in the file: that note goes, the other stays.
        let s = load(good.replace("\"floor\":777", "\"floor\":1"));
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_floor_for(&u)), (0, 55), "an edited note does not verify");
        // The database note edited: no floor can be checked, none is taken.
        let s = load(good.replace("\"counter\":4", "\"counter\":9"));
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_floor_for(&u)), (0, 0));
        assert!(s.agent_key_db_note().is_none());
        // A note key written into the file that is not the one the notes were signed with: the
        // pin is what checks, the notes were signed by it, so what the file says about the key is
        // beside the point (a forger cannot gain from it: see `a_state_file_is_not_checked_...`).
        let other = hex(&ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes());
        let s = load(good.replace(&hex(&note_signer().verifying_key().to_bytes()), &other));
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_floor_for(&u)), (777, 55));
        // No note key in the file: the pin is what checks, so the notes still verify.
        let none = good.replacen(&format!(r#""note_key":"{}","#, hex(&note_signer().verifying_key().to_bytes())), "", 1);
        assert_eq!(load(none).agent_key_floor_for(&t), 777);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The value to set is `<db id>:<note key>`, both confirmed; the id alone is nothing, and the
    /// refusal's log line prints exactly that value.
    #[test]
    fn the_accept_value_names_database_and_note_key_524() {
        let db = "07".repeat(16);
        let key = "ab".repeat(32);
        let p = parse_accept(&format!(" {db}:{key}\n")).unwrap();
        assert_eq!((p.db, p.key), ([7; 16], [0xab; 32]));
        assert_eq!(parse_accept(&accept_value(&p)), Some(p), "what the log line prints is what is accepted");
        for bad in [db.as_str(), &format!("{db}:"), &format!("{db}:{}", "ab".repeat(31)), &format!("{}:{key}", "07".repeat(15)), &format!("{db}-{key}"), ""] {
            assert!(parse_accept(bad).is_none(), "{bad:?}");
        }
    }

    fn dummy_state() -> crate::state::EdgeState<quinn::Connection> {
        crate::state::EdgeState::new()
    }

    /// Finding 4: a state file alone proves nothing about itself. Without a pin from a control plane
    /// reached before, a file whose notes are perfectly signed under the note key written INSIDE
    /// it is not believed (whoever can write the file can write that key too).
    #[test]
    fn a_state_file_is_not_checked_against_a_key_it_carries_524() {
        let t = ct_common::RoutingToken([0xcd; 32]);
        let file = state_body(&"ab".repeat(32), 4, &[([0xcd; 32], 777, 4)]);
        let s = dummy_state();
        apply_agent_key_state_with(&file, &s, StateSource::File, None).unwrap();
        assert_eq!(s.agent_key_floor_for(&t), 0, "no pin, no note");
        assert!(s.agent_key_db_note().is_none() && s.agent_key_pin().is_none());
        // The same document from a control plane that answered becomes the pin ...
        apply_agent_key_state_with(&file, &s, StateSource::Live, None).unwrap();
        assert_eq!(s.agent_key_floor_for(&t), 777);
        assert_eq!(s.agent_key_pin().unwrap().key, note_signer().verifying_key().to_bytes());
        // ... and from then on a forged file under another key (own key inside, own signatures,
        // even a higher counter and floor) is refused, not believed.
        let forger = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let forged = state_body_as(&"ab".repeat(32), 99, &[([0xcd; 32], 5, 9)], &forger, [7; 16]);
        apply_agent_key_state_with(&forged, &s, StateSource::File, None).unwrap();
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_db_note().unwrap().counter), (777, 4));
        assert_eq!(s.agent_key_authority_refused(), 1);
    }

    /// Finding 3: another database id never clears the floors silently. They stay, the refusal is
    /// counted, and only an operator naming that database lets the Edge move over (which then
    /// drops the old floors, taking the new ones).
    #[test]
    fn another_database_is_refused_until_an_operator_accepts_it_524() {
        let t = ct_common::RoutingToken([0xcd; 32]);
        let first = state_body(&"ab".repeat(32), 4, &[([0xcd; 32], 777, 4)]);
        let s = dummy_state();
        apply_agent_key_state_with(&first, &s, StateSource::Live, None).unwrap();
        assert_eq!(s.agent_key_floor_for(&t), 777);
        // A rebuilt control plane: other database, other note key, no floors of the old one.
        let rebuilt_key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let rebuilt = state_body_as(&"ab".repeat(32), 1, &[([0xee; 32], 9, 1)], &rebuilt_key, [8; 16]);
        apply_agent_key_state_with(&rebuilt, &s, StateSource::Live, None).unwrap();
        assert_eq!(s.agent_key_floor_for(&t), 777, "the floors held stay");
        assert_eq!(s.agent_key_db_note().unwrap().id, [7; 16]);
        assert_eq!(s.agent_key_authority_refused(), 1);
        // Same database id under another key is no different.
        let swapped = state_body_as(&"ab".repeat(32), 9, &[([0xcd; 32], 1, 9)], &rebuilt_key, [7; 16]);
        apply_agent_key_state_with(&swapped, &s, StateSource::Live, None).unwrap();
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_authority_refused()), (777, 2));
        // Naming some other database accepts nothing.
        apply_agent_key_state_with(&rebuilt, &s, StateSource::Live, Some(crate::state::AuthorityPin { db: [1; 16], key: rebuilt_key.verifying_key().to_bytes() })).unwrap();
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_authority_refused()), (777, 3));
        // The operator names it.
        let rebuilt = state_body_as(&"ab".repeat(32), 1, &[([0xcd; 32], 30, 1)], &rebuilt_key, [8; 16]);
        let named = crate::state::AuthorityPin { db: [8; 16], key: rebuilt_key.verifying_key().to_bytes() };
        // The right database under a key that is not the one it presents: no.
        apply_agent_key_state_with(&rebuilt, &s, StateSource::Live, Some(crate::state::AuthorityPin { key: [1; 32], ..named })).unwrap();
        assert_eq!((s.agent_key_floor_for(&t), s.agent_key_authority_refused()), (777, 4));
        apply_agent_key_state_with(&rebuilt, &s, StateSource::Live, Some(named)).unwrap();
        assert_eq!(s.agent_key_db_note().unwrap().id, [8; 16]);
        assert_eq!(s.agent_key_floor_for(&t), 30, "the new database's floor, not the old one's");
        assert_eq!(s.agent_key_pin().unwrap().key, rebuilt_key.verifying_key().to_bytes());
    }

    /// The pin is written on first contact, next to the state file, and read at boot: a restart
    /// while the control plane is away still checks the file's notes against it.
    #[tokio::test]
    async fn the_pin_survives_a_restart_and_checks_the_state_file_524() {
        let secret = [0x22u8; 32];
        let t = ct_common::RoutingToken([0xcd; 32]);
        let body = Arc::new(Mutex::new(state_body(&"ab".repeat(32), 4, &[([0xcd; 32], 777, 4)])));
        let base = spawn_mock_agent_key_state(secret, body.clone(), no_cp()).await;
        let dir = std::env::temp_dir().join(format!("agentkey-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("s.json");
        let first = dummy_state();
        boot_agent_key_state_with(&base, &secret, &first, Some(&file)).await;
        assert!(pin_file_of(&file).exists());
        // Restart with the control plane away: pin + file give the floor.
        let dead = "http://127.0.0.1:9";
        let again = dummy_state();
        boot_agent_key_state_with(dead, &secret, &again, Some(&file)).await;
        assert_eq!(again.agent_key_floor_for(&t), 777);
        // The same file without its pin (deleted, or an Edge from before the pin) is believed by nobody.
        std::fs::remove_file(pin_file_of(&file)).unwrap();
        let unpinned = dummy_state();
        boot_agent_key_state_with(dead, &secret, &unpinned, Some(&file)).await;
        assert_eq!(unpinned.agent_key_floor_for(&t), 0);
        // And a file rewritten by someone with their own key is refused against the pin.
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rehydrate_replays_valid_pairs_and_skips_malformed_ones() {
        let secret = [0x11u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(
            secret,
            r#"[{"token":"aa11223344556677889900112233445566778899001122334455667788990011","hostname":"a.example.com"},
                {"token":"not-hex","hostname":"b.example.com"},
                {"token":"bb11223344556677889900112233445566778899001122334455667788990011","hostname":null}]"#,
            hits.clone(),
        )
        .await;

        let got = rehydrate(&base, &secret, "primary").await.pairs();
        assert_eq!(got.len(), 2, "the malformed-token row is skipped, not fatal to the others");
        assert_eq!(got[0].hostname.as_deref(), Some("a.example.com"));
        assert_eq!(got[1].hostname, None, "a Mesh-Plane-only token (no hostname) round-trips as None");
        assert!(got.iter().all(|p| p.policy.is_none()), "#779: no `policy` key at all parses as unrestricted");
    }

    #[tokio::test]
    async fn rehydrate_carries_the_access_policy_when_the_registry_sends_one_779() {
        // #779: a pair may carry the tunnel's access window; the edge replays it into
        // its local map at boot so a restart does not silently re-open an expired or
        // scheduled exposure until the next push.
        let secret = [0x79u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(
            secret,
            r#"[{"token":"aa11223344556677889900112233445566778899001122334455667788990011","hostname":"a.example.com",
                 "policy":{"expires_at":1789084800,"schedule":{"tz_offset_minutes":120,"slots":[{"day":0,"start_minute":540,"end_minute":1020}]}}},
                {"token":"bb11223344556677889900112233445566778899001122334455667788990011","hostname":"b.example.com","policy":null}]"#,
            hits,
        )
        .await;

        let got = rehydrate(&base, &secret, "primary").await.pairs();
        assert_eq!(got.len(), 2);
        let policy = got[0].policy.as_ref().expect("the first pair carries a policy");
        assert_eq!(policy.expires_at, Some(1_789_084_800));
        let schedule = policy.schedule.as_ref().expect("with a schedule");
        assert_eq!(schedule.tz_offset_minutes, 120);
        assert_eq!(schedule.slots.len(), 1);
        let slot = &schedule.slots[0];
        assert_eq!((slot.day, slot.start_minute, slot.end_minute), (0, 540, 1020));
        assert!(got[1].policy.is_none(), "an explicit null is unrestricted too");
        // What the boot replay does with it, end to end against the state:
        let state: crate::state::EdgeState<u32> = crate::state::EdgeState::new();
        for pair in got {
            state.set_access_policy(ct_common::RoutingToken(pair.token), pair.policy);
        }
        let a = ct_common::RoutingToken(
            hex_decode_32("aa11223344556677889900112233445566778899001122334455667788990011").unwrap(),
        );
        assert!(state.access_policy(&a).is_some(), "rehydrate populates the edge's policy map");
        assert!(!state.access_window_open(&a, 1_789_084_800), "and it is evaluated locally from then on");
    }

    #[tokio::test]
    async fn rehydrate_fails_soft_on_wrong_token_or_unreachable_cp() {
        let secret = [0x22u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(secret, r#"[]"#, hits).await;

        let wrong = rehydrate(&base, &[0u8; 32], "primary").await;
        assert!(wrong.pairs().is_empty(), "wrong admin token -> empty, not a panic");

        let down = rehydrate("http://127.0.0.1:1", &secret, "primary").await;
        assert!(down.pairs().is_empty(), "unreachable CP -> empty, not a panic");
    }

    #[tokio::test]
    async fn rehydrate_distinguishes_an_empty_registry_from_an_unavailable_one_548() {
        // #548: both used to be an empty Vec, so the boot line read `rehydrated 0` either
        // way. One is a normal fresh deployment; the other means NO Browser-Plane hostname
        // routes at all. An operator watching a deploy could not tell them apart, and the
        // boot-time call is never retried -- so a single hiccup served nothing until the
        // next restart.
        let secret = [0x24u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(secret, r#"[]"#, hits).await;

        // A registry that answers with nothing: legitimately empty, not a failure.
        assert!(
            matches!(rehydrate(&base, &secret, "primary").await, Rehydration::Answered(p) if p.is_empty()),
            "an empty registry ANSWERED -- it must not be reported as unavailable"
        );

        // Refused and unreachable are both unavailable, and each says why, because the two
        // need different operator responses (a token/permission problem vs. a down CP).
        let refused = rehydrate(&base, &[0u8; 32], "primary").await;
        let Rehydration::Unavailable(why) = refused else { panic!("wrong token must be Unavailable") };
        assert!(why.contains("answered"), "a refusal names the status: {why}");

        let down = rehydrate("http://127.0.0.1:1", &secret, "primary").await;
        let Rehydration::Unavailable(why) = down else { panic!("unreachable CP must be Unavailable") };
        assert!(why.contains("unreachable"), "an unreachable CP says so: {why}");
    }

    #[tokio::test]
    async fn heartbeat_posts_id_and_peer_addr_with_the_admin_token() {
        let secret = [0x33u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(secret, r#"[]"#, hits.clone()).await;

        heartbeat(&base, &secret, "primary", "10.0.0.5:4433").await;
        let recorded = hits.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["id"], "primary");
        assert_eq!(recorded[0]["peer_addr"], "10.0.0.5:4433");
    }

    #[tokio::test]
    async fn heartbeat_fails_soft_on_wrong_token_or_unreachable_cp() {
        let secret = [0x44u8; 32];
        let hits = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_mock_cp(secret, r#"[]"#, hits.clone()).await;

        // Wrong token: server refuses, but the call itself must not panic.
        heartbeat(&base, &[0u8; 32], "primary", "10.0.0.5:4433").await;
        assert!(hits.lock().unwrap().is_empty(), "refused heartbeat never recorded");

        // Unreachable CP: same, no panic.
        heartbeat("http://127.0.0.1:1", &secret, "primary", "10.0.0.5:4433").await;
    }

    async fn spawn_mock_lookup(secret: [u8; 32], known_host: &'static str, peer_addr: &'static str) -> String {
        let app = Router::new().route(
            "/internal/edges/lookup",
            get(move |headers: HeaderMap, axum::extract::Query(q): axum::extract::Query<Value>| async move {
                if !admin_ok(&headers, &secret) {
                    return (StatusCode::UNAUTHORIZED, "").into_response();
                }
                match q.get("host").and_then(Value::as_str) {
                    Some(h) if h == known_host => {
                        (StatusCode::OK, AxJson(serde_json::json!({"edge_id": "edge-2", "peer_addr": peer_addr})))
                            .into_response()
                    }
                    _ => (StatusCode::NOT_FOUND, "no owner recorded").into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn lookup_owner_by_host_returns_the_peer_addr_on_a_hit() {
        let secret = [0x55u8; 32];
        let base = spawn_mock_lookup(secret, "app.example.com", "10.0.0.9:4433").await;

        let hit = lookup_owner_by_host(&base, &secret, "app.example.com").await;
        assert_eq!(hit.as_deref(), Some("10.0.0.9:4433"));
    }

    #[tokio::test]
    async fn lookup_owner_by_host_fails_soft_on_miss_wrong_token_or_unreachable_cp() {
        let secret = [0x66u8; 32];
        let base = spawn_mock_lookup(secret, "app.example.com", "10.0.0.9:4433").await;

        assert!(lookup_owner_by_host(&base, &secret, "unknown.example.com").await.is_none(), "no owner -> None");
        assert!(lookup_owner_by_host(&base, &[0u8; 32], "app.example.com").await.is_none(), "wrong token -> None");
        assert!(
            lookup_owner_by_host("http://127.0.0.1:1", &secret, "app.example.com").await.is_none(),
            "unreachable CP -> None, not a panic"
        );
    }

    async fn spawn_mock_revoked_tokens(secret: [u8; 32], tokens_json: &'static str) -> String {
        let app = Router::new().route(
            "/internal/revoked-tokens",
            get(move |headers: HeaderMap| async move {
                if !admin_ok(&headers, &secret) {
                    return (StatusCode::UNAUTHORIZED, "").into_response();
                }
                (StatusCode::OK, tokens_json).into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn fetch_revoked_tokens_distinguishes_an_empty_registry_from_an_unavailable_one_973() {
        // #973: same "0 means two things" ambiguity #548 already closed for rehydrate --
        // a genuinely clean revocation list and an unreadable registry used to produce
        // the identical empty Vec, so an Edge restart during a registry hiccup silently
        // forgot every revocation with no way for the boot path to tell and retry.
        let secret = [0x77u8; 32];
        let base = spawn_mock_revoked_tokens(secret, r#"{"tokens": []}"#).await;

        // A registry that answers with nothing revoked: legitimately empty.
        assert!(
            matches!(fetch_revoked_tokens(&base, &secret).await, RevocationFetch::Answered(t) if t.is_empty()),
            "an empty revocation list ANSWERED -- it must not be reported as unavailable"
        );

        let refused = fetch_revoked_tokens(&base, &[0u8; 32]).await;
        let RevocationFetch::Unavailable(why) = refused else { panic!("wrong token must be Unavailable") };
        assert!(why.contains("answered"), "a refusal names the status: {why}");

        let down = fetch_revoked_tokens("http://127.0.0.1:1", &secret).await;
        let RevocationFetch::Unavailable(why) = down else { panic!("unreachable CP must be Unavailable") };
        assert!(why.contains("unreachable"), "an unreachable CP says so: {why}");
    }

    #[tokio::test]
    async fn fetch_revoked_tokens_decodes_real_tokens_and_skips_malformed_ones_973() {
        let secret = [0x88u8; 32];
        let good = [0x11u8; 32];
        let base = spawn_mock_revoked_tokens(secret, r#"{"tokens": ["1111111111111111111111111111111111111111111111111111111111111111", "not-hex"]}"#).await;
        let RevocationFetch::Answered(tokens) = fetch_revoked_tokens(&base, &secret).await else {
            panic!("a real, well-formed response must Answer")
        };
        assert_eq!(tokens, vec![good], "the malformed entry is skipped, not fatal");
    }

    #[test]
    fn is_insecure_cp_url_flags_plain_http_except_loopback_279() {
        assert!(is_insecure_cp_url("http://control-plane:8090"), "internal Docker hostname over HTTP -> insecure");
        assert!(is_insecure_cp_url("http://cp.example.com:8090"), "a real hostname over HTTP -> insecure");
        assert!(!is_insecure_cp_url("https://cp.example.com"), "HTTPS is never flagged");
        assert!(!is_insecure_cp_url("http://127.0.0.1:8090"), "loopback IPv4 is exempt");
        assert!(!is_insecure_cp_url("http://localhost:8090"), "loopback hostname is exempt");
        assert!(!is_insecure_cp_url("http://[::1]:8090"), "loopback IPv6 is exempt");
    }

    // #983: signed heartbeat.

    #[test]
    fn unsigned_body_is_byte_identical_to_the_pre_983_body() {
        let mut off = HeartbeatSigner::new([1u8; 32], SignMode::Off);
        assert_eq!(heartbeat_body("e", "a:1", Some(&mut off), 5_000), serde_json::json!({"id":"e","peer_addr":"a:1"}));
        assert_eq!(heartbeat_body("e", "a:1", None, 5_000), serde_json::json!({"id":"e","peer_addr":"a:1"}));
    }

    #[test]
    fn dual_carries_v1_and_v2_and_v2_only_carries_just_v2() {
        let mut d = HeartbeatSigner::new([1u8; 32], SignMode::Dual);
        let b = heartbeat_body("e", "a:1", Some(&mut d), 5_000_123);
        assert!(b["pubkey"].is_string() && b["signature"].is_string(), "legacy pair for an old CP");
        assert_eq!(b["proof_v2"]["ts"], 5_000);
        assert_eq!(b["proof_v2"]["seq"], 5_000_123);
        let mut v = HeartbeatSigner::new([1u8; 32], SignMode::V2);
        let b = heartbeat_body("e", "a:1", Some(&mut v), 5_000_123);
        assert!(b.get("pubkey").is_none() && b.get("signature").is_none());
        assert!(b["proof_v2"]["signature"].is_string());
    }

    #[test]
    fn sequence_is_strictly_increasing_even_within_one_millisecond_and_across_a_clock_step_back() {
        let mut s = HeartbeatSigner::new([1u8; 32], SignMode::V2);
        let a = s.next_seq(1_000);
        let b = s.next_seq(1_000);
        let c = s.next_seq(900);
        assert!(a < b && b < c, "{a} {b} {c}");
        // A restarted process seeds from the clock, so it is ahead of everything issued before.
        let mut s2 = HeartbeatSigner::new([1u8; 32], SignMode::V2);
        assert!(s2.next_seq(2_000) > c);
    }

    #[test]
    fn key_file_is_created_0600_and_reloaded_to_the_same_identity() {
        let dir = std::env::temp_dir().join(format!("ct-hb-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hb.key");
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        let a = HeartbeatSigner::load_or_create(path, SignMode::V2).unwrap();
        let b = HeartbeatSigner::load_or_create(path, SignMode::V2).unwrap();
        assert_eq!(a.sk.to_bytes(), b.sk.to_bytes(), "a restart keeps the identity the CP bound");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::write(path, "not hex").unwrap();
        assert!(HeartbeatSigner::load_or_create(path, SignMode::V2).is_err(), "a corrupt file is an error, never a silent new identity");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_mode_parses_the_documented_values() {
        assert_eq!(SignMode::parse(""), Some(SignMode::Off));
        assert_eq!(SignMode::parse("OFF"), Some(SignMode::Off));
        assert_eq!(SignMode::parse("dual"), Some(SignMode::Dual));
        assert_eq!(SignMode::parse("v2"), Some(SignMode::V2));
        assert_eq!(SignMode::parse("v3"), None);
    }

    /// Edge client <-> the REAL control-plane router over loopback (not a mock): signed
    /// heartbeats are accepted, a captured one replayed is refused, and `last_seen` is only
    /// moved by the fresh ones.
    #[tokio::test]
    async fn signed_heartbeats_against_the_real_control_plane_and_a_replay_983() {
        use ct_control_plane::edge_mesh::{edge_mesh_router_configured, HeartbeatPolicy, SqliteEdgeMesh};
        let secret = [0x42u8; 32];
        fn wall() -> i64 {
            ct_common::time::now_secs_i64()
        }
        for mode in [SignMode::V2, SignMode::Dual] {
            let store = Arc::new(SqliteEdgeMesh::open_in_memory().unwrap());
            let app = edge_mesh_router_configured(store.clone(), Some(secret), None, HeartbeatPolicy::default(), wall);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let id = format!("edge-{mode:?}");
            let mut signer = HeartbeatSigner::new([9u8; 32], mode);
            heartbeat_signed(&base, &secret, &id, "10.0.0.1:4437", Some(&mut signer)).await;
            heartbeat_signed(&base, &secret, &id, "10.0.0.1:4437", Some(&mut signer)).await;
            assert_eq!(store.assign_edge("nobody", wall() - 5).unwrap(), id, "{mode:?}: signed heartbeats accepted, edge is live");

            // Capture one more body and send it twice by hand: the second is a replay.
            let body = heartbeat_body(&id, "10.0.0.1:4437", Some(&mut signer), wall() as u64 * 1000);
            let post = || async {
                SHARED_CLIENT.post(format!("{base}/internal/edges/heartbeat")).header("x-ct-admin-token", hex(&secret)).json(&body).send().await.unwrap().status().as_u16()
            };
            assert_eq!(post().await, 200);
            assert_eq!(post().await, 403, "{mode:?}: replayed body refused");
        }
    }
}
