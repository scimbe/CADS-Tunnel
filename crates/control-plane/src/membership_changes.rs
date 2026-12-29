//! A signal for "a channel's membership may have narrowed", so `/channel/grant-status` can
//! answer a held request the moment a grant is revoked or a member removed, instead of the
//! member asking again on a timer (#grant-status long poll).
//!
//! It is a counter, process-wide: every store method that can turn a `valid` answer into
//! `revoked` or `not-member` bumps it when it returns ([`Bump`], held for the method's body,
//! so the write has been committed — or rolled back — by then). A held request subscribes
//! *before* it computes its answer, so no bump between the two is lost. A bump wakes every held
//! request, which computes its answer again and keeps waiting when it is still `valid`; that is
//! the price of not keying by channel, and it is paid only on a removal, which is rare.
//!
//! What this does not see: a write by another process to the same database. A held request
//! never waits longer than its own bound, and the member asks again at once, so such a change
//! is seen within that bound — never later than without this signal.

use std::sync::LazyLock;
use tokio::sync::watch;

static CHANGES: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::channel(0).0);

/// A receiver that sees every bump from now on.
pub fn subscribe() -> watch::Receiver<u64> {
    CHANGES.subscribe()
}

/// Held for the body of a store method that can narrow a membership; bumps the counter when
/// dropped.
pub struct Bump;

impl Drop for Bump {
    fn drop(&mut self) {
        CHANGES.send_modify(|n| *n = n.wrapping_add(1));
    }
}
