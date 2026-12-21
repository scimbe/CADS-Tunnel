//! #925/#926: billing guarantees of `/me/ai/*` against a MOCK backend (a local
//! axum server; no real LLM/transcription API, no real keys).
//!
//! 1 credit == 1 token here (`standard_ai_credits_per_1k_tokens = 1000`), 1 credit
//! per second of audio (`standard_stt_credits_per_minute = 60`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use tower::ServiceExt;

use crate::ai_usage::{ai_usage_router_with_pricing, AiBackendConfig};
use crate::oidc::{OidcVerifier, OidcVerifierHandle};
use crate::pricing::PricingConfig;
use crate::storage::SqliteLedger;

const SECRET: &[u8] = b"realm-secret";
const ISSUER: &str = "https://kc/realms/ct";

#[derive(Clone)]
struct Mock {
    started: Arc<AtomicUsize>,
    finished: Arc<AtomicUsize>,
    delay: Duration,
    status: StatusCode,
    total_tokens: u64,
}

async fn mock_handler(State(m): State<Mock>) -> (StatusCode, Json<serde_json::Value>) {
    m.started.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(m.delay).await;
    m.finished.fetch_add(1, Ordering::SeqCst);
    (m.status, Json(serde_json::json!({ "text": "ok", "usage": { "total_tokens": m.total_tokens } })))
}

async fn spawn_mock(delay_ms: u64, status: StatusCode, total_tokens: u64) -> (String, Mock) {
    let m = Mock { started: Arc::new(AtomicUsize::new(0)), finished: Arc::new(AtomicUsize::new(0)), delay: Duration::from_millis(delay_ms), status, total_tokens };
    let app = Router::new().route("/v1/chat/completions", post(mock_handler)).route("/v1/audio/transcriptions", post(mock_handler)).with_state(m.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, m)
}

fn jwt(sub: &str) -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let claims = serde_json::json!({ "sub": sub, "iss": ISSUER, "exp": now + 3600 });
    encode(&Header::new(Algorithm::HS256), &claims, &EncodingKey::from_secret(SECRET)).unwrap()
}

fn pricing() -> PricingConfig {
    PricingConfig {
        standard_ai_credits_per_1k_tokens: Some(1000),
        standard_stt_credits_per_minute: Some(60),
        free_ai_seconds_cap: Some(10_000),
        ..Default::default()
    }
}

fn app(ledger: Arc<SqliteLedger>, url: &str) -> Router {
    let oidc = Arc::new(OidcVerifier::from_hs_secret(SECRET, ISSUER));
    let backends = AiBackendConfig { standard_url: Some(url.into()), ..Default::default() };
    ai_usage_router_with_pricing(ledger, OidcVerifierHandle::from(Some(oidc)), backends, pricing())
}

fn post_json(path: &str, sub: &str, body: serde_json::Value) -> Request<Body> {
    Request::post(path).header("authorization", format!("Bearer {}", jwt(sub))).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()
}

fn chat_body(prompt_bytes: usize, max_tokens: u32) -> serde_json::Value {
    serde_json::json!({ "messages": [{ "role": "user", "content": "x".repeat(prompt_bytes) }], "max_tokens": max_tokens })
}

fn funded(sub: &str, credits: u64) -> (Arc<SqliteLedger>, crate::accounts::AccountId) {
    let ledger = Arc::new(SqliteLedger::open_in_memory().unwrap());
    let account = ledger.account_for_subject(sub).unwrap();
    ledger.credit(&account, credits).unwrap();
    (ledger, account)
}

/// (a) A long prompt with a small `max_tokens` must be admitted against prompt +
/// completion, not `max_tokens` alone: an account that can only cover the
/// completion is refused BEFORE the backend does any work, and an account that can
/// cover the worst case is billed the backend-reported total (prompt included).
#[tokio::test(flavor = "multi_thread")]
async fn a_long_prompt_is_billed_and_admitted_for_its_prompt_tokens() {
    let (url, mock) = spawn_mock(0, StatusCode::OK, 1100).await;

    // Balance 200 covers max_tokens (100) but not a ~3000-byte prompt (>= 1000 tokens).
    let (ledger, account) = funded("a-poor", 200);
    let resp = app(ledger.clone(), &url).oneshot(post_json("/me/ai/chat", "a-poor", chat_body(3000, 100))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED, "refused up front: cannot cover prompt + max_tokens");
    assert_eq!(mock.started.load(Ordering::SeqCst), 0, "no backend work for an account that cannot pay for it");
    assert_eq!(ledger.balance(&account).unwrap(), 200);

    // Balance 5000 covers the worst case: billed the reported total (1100), not 100.
    let (ledger, account) = funded("a-rich", 5000);
    let resp = app(ledger.clone(), &url).oneshot(post_json("/me/ai/chat", "a-rich", chat_body(3000, 100))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(ledger.balance(&account).unwrap(), 5000 - 1100, "prompt tokens are billed");
}

/// (b) N parallel requests against a balance that covers exactly ONE worst case:
/// exactly one reaches the backend; the rest are refused up front.
#[tokio::test(flavor = "multi_thread")]
async fn parallel_requests_cannot_overdraw_the_balance() {
    let (url, mock) = spawn_mock(300, StatusCode::OK, 150).await;
    // Worst case of this request: ceil(prompt/3) + 100, ~ 100 + a few tokens.
    let (ledger, account) = funded("b-user", 150);
    let router = app(ledger.clone(), &url);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let r = router.clone();
        tasks.push(tokio::spawn(async move { r.oneshot(post_json("/me/ai/chat", "b-user", chat_body(30, 100))).await.unwrap().status() }));
    }
    let mut ok = 0;
    let mut refused = 0;
    for t in tasks {
        match t.await.unwrap() {
            StatusCode::OK => ok += 1,
            StatusCode::PAYMENT_REQUIRED => refused += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 1, "exactly one request may run");
    assert_eq!(refused, 7);
    assert_eq!(mock.started.load(Ordering::SeqCst), 1, "backend ran exactly once");
    assert_eq!(ledger.balance(&account).unwrap(), 0, "billed the reported 150 tokens");
}

/// (c) Transcription: backend failure restores the balance AND the free-seconds counter.
#[tokio::test(flavor = "multi_thread")]
async fn transcription_backend_failure_refunds_balance_and_free_seconds() {
    let (url, mock) = spawn_mock(0, StatusCode::INTERNAL_SERVER_ERROR, 0).await;
    let (ledger, account) = funded("c-user", 1000);
    let resp = app(ledger.clone(), &url).oneshot(post_json("/me/ai/transcribe", "c-user", serde_json::json!({ "audio_base64": "AAAA", "duration_seconds": 120 }))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(mock.started.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.balance(&account).unwrap(), 1000, "credits restored");
    assert_eq!(ledger.ai_usage_for(&account).unwrap().unwrap().free_seconds_used, 0, "free seconds restored");
}

/// (d) A client that disconnects mid-call must still be settled: the work was done.
#[tokio::test(flavor = "multi_thread")]
async fn client_disconnect_mid_call_is_still_settled() {
    let (url, mock) = spawn_mock(400, StatusCode::OK, 300).await;
    let (ledger, account) = funded("d-user", 5000);
    let router = app(ledger.clone(), &url);
    let handle = tokio::spawn(async move { router.oneshot(post_json("/me/ai/chat", "d-user", chat_body(30, 200))).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(mock.started.load(Ordering::SeqCst), 1);
    handle.abort(); // the client goes away while the backend is still working
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while ledger.balance(&account).unwrap() != 5000 - 300 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(mock.finished.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.balance(&account).unwrap(), 5000 - 300, "settled to the reported usage despite the disconnect");
}

/// Ledger-level lifecycle: settle credits back the unused part, settle/refund are
/// idempotent, an under-estimated prompt is topped up from what is left (never
/// below zero), and a reservation orphaned by a crash is refunded by the sweeper.
#[test]
fn reservation_lifecycle_settle_refund_idempotency_and_crash_sweep() {
    use crate::storage::AiReserveKind;
    let (ledger, account) = funded("lifecycle", 1000);

    // settle below the reservation credits the difference back; a second settle/refund is a no-op
    let id = ledger.reserve_ai(&account, 400, AiReserveKind::Chat, Some(5)).unwrap();
    assert_eq!(ledger.balance(&account).unwrap(), 600);
    assert_eq!(ledger.settle_ai_reservation(&id, 100).unwrap(), Some(100));
    assert_eq!(ledger.balance(&account).unwrap(), 900);
    assert_eq!(ledger.settle_ai_reservation(&id, 100).unwrap(), None);
    assert!(!ledger.refund_ai_reservation(&id).unwrap());
    assert_eq!(ledger.balance(&account).unwrap(), 900);
    assert_eq!(ledger.ai_usage_for(&account).unwrap().unwrap().free_requests_used, 1, "a settled request stays counted");

    // actual above the reservation: topped up from the remaining balance, capped at it
    let id = ledger.reserve_ai(&account, 100, AiReserveKind::Chat, None).unwrap();
    assert_eq!(ledger.settle_ai_reservation(&id, 5000).unwrap(), Some(100 + 800));
    assert_eq!(ledger.balance(&account).unwrap(), 0);

    // full refund restores balance and the free-request counter; double refund is a no-op
    ledger.credit(&account, 50).unwrap();
    let used = ledger.ai_usage_for(&account).unwrap().unwrap().free_requests_used;
    let id = ledger.reserve_ai(&account, 50, AiReserveKind::Chat, None).unwrap();
    assert!(ledger.refund_ai_reservation(&id).unwrap());
    assert!(!ledger.refund_ai_reservation(&id).unwrap());
    assert_eq!(ledger.balance(&account).unwrap(), 50);
    assert_eq!(ledger.ai_usage_for(&account).unwrap().unwrap().free_requests_used, used);

    // crash between reserve and settle: nothing settles it; the sweeper refunds in full
    let _orphan = ledger.reserve_ai(&account, 50, AiReserveKind::Transcribe { duration_seconds: 30 }, None).unwrap();
    assert_eq!(ledger.balance(&account).unwrap(), 0);
    assert_eq!(ledger.sweep_expired_ai_reservations(3600).unwrap(), 0, "young reservations are left alone");
    assert_eq!(ledger.sweep_expired_ai_reservations(0).unwrap(), 1);
    assert_eq!(ledger.balance(&account).unwrap(), 50);
    assert_eq!(ledger.ai_usage_for(&account).unwrap().unwrap().free_seconds_used, 0);
}

/// The free-tier request cap is enforced atomically at reservation time.
#[test]
fn free_cap_is_enforced_at_reservation_and_released_by_refund() {
    use crate::storage::AiReserveKind;
    let (ledger, account) = funded("cap", 1000);
    let id = ledger.reserve_ai(&account, 1, AiReserveKind::Chat, Some(1)).unwrap();
    assert!(ledger.reserve_ai(&account, 1, AiReserveKind::Chat, Some(1)).is_err(), "cap reached while the first is in flight");
    ledger.refund_ai_reservation(&id).unwrap();
    ledger.reserve_ai(&account, 1, AiReserveKind::Chat, Some(1)).expect("slot released by the refund");
}
