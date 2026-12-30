//! In-band key renewal of a `ct-e2e/1` session: the session moves to fresh keys while every
//! stream it carries keeps running (CTO decision 29, ADR-0027 section 7).
//!
//! A renewal is a complete `ct-e2e/1` handshake -- fresh X25519 and ML-KEM ephemerals, both
//! static ML-KEM encapsulations, key confirmation -- whose two messages travel **inside** the
//! session they renew, and whose prologue names that session
//! ([`super::e2e::prologue_renewal`]). The new keys depend on nothing the old keys protect:
//! whoever learns a session's transport keys learns nothing about the next generation.
//!
//! What this module adds is the move itself: the point at which each direction of the
//! record stream changes keys, without a byte lost, repeated or out of order.
//!
//! ## The move
//!
//! A session is one ordered stream of Noise records per direction (the framing of
//! [`crate::noise::noise_pump`]: 2-byte length, ciphertext). A direction changes keys at a
//! record boundary that the sender chooses and marks:
//!
//! ```text
//! ... data(old keys) | switch(old keys) | data(new keys) ...
//! ```
//!
//! The **switch record** is a record with an empty plaintext under the keys that are being
//! left: 16 bytes, an AEAD tag. No pump sends an empty record for any other reason (an empty
//! read is the end of the stream), so its meaning is unambiguous, and it is authentic: only
//! the peer of this session can produce it, and only at this position, because it uses the
//! next nonce of the old keys. Everything behind it in that direction is under the new keys,
//! starting at nonce 0. The plaintext stream above the records does not notice the move.
//!
//! The two directions move one after the other, and the order is the handshake's:
//!
//! 1. The initiator holds the new keys once message 2 verified
//!    ([`RenewalHandle::install_initiator`]). Its sending direction moves at the next record
//!    boundary: switch record, then the **confirmation** (the first record under the new
//!    keys, exactly the confirmation of a handshake that opens a session), then data.
//! 2. The responder holds the new keys unconfirmed ([`RenewalHandle::install_responder`]). It
//!    does nothing with them until the initiator's switch record arrives; the record behind
//!    it must be the confirmation and must verify
//!    ([`super::e2e::PendingResponder::confirm`]). Only then is the initiator authenticated
//!    for the new keys, and only then does the responder move its own sending direction:
//!    switch record, then data.
//! 3. The initiator reads the responder's switch record and moves its receiving direction.
//!    Both ends drop the old keys; the renewal is complete
//!    ([`RenewalHandle::completed`]).
//!
//! Between 1 and 3 an end holds two generations: it sends under one and receives under the
//! other. That is all the overlap there is, and it lasts one round trip.
//!
//! ## What can go wrong, and what happens then
//!
//! - A switch record that arrives when no renewal is in flight, a confirmation that does
//!   not verify, a record that does not decrypt: the pump ends with an error, the session is
//!   over. These cannot happen between two correct ends; they are a peer that breaks the
//!   protocol or an attacker who already holds the old keys, and such an attacker gains
//!   nothing from the attempt: the new keys are not derived from the old ones.
//! - A renewal that is never completed (the peer does not answer, or answers and never
//!   switches) changes nothing on the wire of this module. The caller notices by its own
//!   deadline and falls back to building a new session.
//! - A session that never renews is, byte for byte, the record stream of
//!   [`crate::noise::noise_pump`]. An end that does not know this module is therefore a
//!   valid peer for as long as no renewal is started with it, which is what the capability
//!   announcement of the layer above is for.

use std::io;
use std::sync::{Arc, Mutex};

use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{watch, Notify};

use super::e2e::{Established, PendingResponder};
use crate::noise::{frame, read_frame_into};

/// Length of a switch record: an empty plaintext and its AEAD tag.
pub const SWITCH_RECORD_LEN: usize = 16;
/// Plaintext bytes per record, as in [`crate::noise::noise_pump`].
const CHUNK: usize = 16 * 1024;
/// Largest record a peer may send.
const MAX_RECORD: usize = u16::MAX as usize;
/// How long the sending direction may take to hand over what the plaintext side wrote
/// before it went away.
const LOCAL_GONE_FLUSH: std::time::Duration = std::time::Duration::from_secs(30);

/// How the receiving direction of a pump ended, when it was not an error of the session.
enum InboundEnd {
    /// The peer closed its sending direction (or the transport is gone).
    Peer,
    /// The plaintext side takes nothing any more: its end was closed or dropped.
    LocalGone,
}

fn protocol(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("ct-e2e/1 key renewal: {what}"))
}

fn noise_err(e: snow::Error) -> io::Error {
    io::Error::other(e.to_string())
}

/// What a received record was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    /// `n` bytes of the plaintext stream, in the output buffer.
    Data(usize),
    /// The peer's switch record: from the next record on the peer sends under new keys.
    Switch,
    /// The confirmation of a renewal verified (responder only). The own sending direction
    /// must move now: [`SessionKeys::take_switch`] has something to return.
    Confirmed,
}

/// The keys of one session across its renewals, without I/O: which generation each
/// direction uses, and what a renewal in flight still has to do.
///
/// [`e2e_pump`] drives it for a byte stream; an end without tasks and sockets (a browser)
/// can drive it itself with [`SessionKeys::seal`], [`SessionKeys::open`] and
/// [`SessionKeys::take_switch`].
pub struct SessionKeys {
    /// The newest generation.
    cur: TransportState,
    /// The generation before it, for as long as a direction still uses it.
    old: Option<TransportState>,
    send_on_old: bool,
    recv_on_old: bool,
    /// What the sending direction writes right behind its switch record (the initiator's
    /// confirmation, already framed; nothing for the responder). `Some`: a switch is due.
    switch_due: Option<Vec<u8>>,
    /// Responder: message 2 is out, the keys are unconfirmed.
    pending: Option<PendingResponder>,
    /// Responder: the initiator's switch record arrived; the next record is its confirmation.
    await_confirmation: bool,
    /// Renewals completed.
    completed: u64,
    /// Plaintext bytes sealed and opened under the newest generation, and under the one before
    /// it while a direction still uses it. The mesh engine bounds key use with these.
    used_cur: u64,
    used_old: u64,
    /// How many key sets have become the newest one (the first counts as 0): a change means
    /// the age of a generation starts over.
    generation: u64,
}

/// Overwrite the keys of a transport state that is not used any more. `snow` does not wipe a
/// `TransportState` when it is dropped; `rekey_manually` replaces the key in place, so the key
/// that protected a retired generation does not stay in the memory of a live session.
/// (Copies on the stack during a record's encryption are not reached by this.)
pub fn wipe_transport(transport: &mut TransportState) {
    let zero = [0u8; 32];
    transport.rekey_manually(Some(&zero), Some(&zero));
    #[cfg(test)]
    WIPES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Test probe: how many transport states have been wiped by [`wipe_transport`].
#[cfg(test)]
pub(crate) static WIPES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl Drop for SessionKeys {
    fn drop(&mut self) {
        wipe_transport(&mut self.cur);
        if let Some(old) = self.old.as_mut() {
            wipe_transport(old);
        }
        if let Some(pending) = self.pending.take() {
            pending.wipe();
        }
    }
}

impl SessionKeys {
    /// The keys of a session that was just established.
    pub fn new(transport: TransportState) -> Self {
        Self {
            cur: transport,
            old: None,
            send_on_old: false,
            recv_on_old: false,
            switch_due: None,
            pending: None,
            await_confirmation: false,
            completed: 0,
            used_cur: 0,
            used_old: 0,
            generation: 0,
        }
    }

    /// Plaintext bytes carried under the newest generation.
    pub fn used_newest(&self) -> u64 {
        self.used_cur
    }

    /// Plaintext bytes carried under the generation before the newest, `None` when no
    /// direction uses it any more.
    pub fn used_previous(&self) -> Option<u64> {
        self.old.as_ref().map(|_| self.used_old)
    }

    /// The number of key sets that have become the newest one since the session began.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The newest generation becomes the previous one; `next` takes its place.
    fn advance(&mut self, next: TransportState) {
        self.old = Some(std::mem::replace(&mut self.cur, next));
        self.used_old = self.used_cur;
        self.used_cur = 0;
        self.generation += 1;
    }

    /// How many renewals this session has completed.
    pub fn completed(&self) -> u64 {
        self.completed
    }

    /// Whether a renewal is past the point where it can be dropped: an end has moved a
    /// direction, or is about to.
    pub fn moving(&self) -> bool {
        self.old.is_some() || self.await_confirmation
    }

    fn sender(&mut self) -> &mut TransportState {
        match (&mut self.old, self.send_on_old) {
            (Some(old), true) => old,
            _ => &mut self.cur,
        }
    }

    fn receiver(&mut self) -> &mut TransportState {
        match (&mut self.old, self.recv_on_old) {
            (Some(old), true) => old,
            _ => &mut self.cur,
        }
    }

    fn settle(&mut self) {
        if self.old.is_some() && !self.send_on_old && !self.recv_on_old {
            if let Some(mut old) = self.old.take() {
                wipe_transport(&mut old);
            }
            self.used_old = 0;
            self.completed += 1;
        }
    }

    /// Initiator: message 2 of a renewal verified. `established` are the new keys,
    /// `confirmation` the record [`super::e2e::Initiator::finish`] returned with them. The
    /// sending direction moves at the next record boundary ([`SessionKeys::take_switch`]).
    pub fn install_initiator(&mut self, established: Established, confirmation: &[u8]) -> io::Result<()> {
        if self.moving() || self.pending.is_some() || self.switch_due.is_some() {
            return Err(protocol("a renewal is already in flight"));
        }
        self.advance(established.transport);
        self.send_on_old = true;
        self.recv_on_old = true;
        self.switch_due = Some(frame(confirmation));
        Ok(())
    }

    /// Responder: message 2 of a renewal is about to be sent; `pending` are the new keys,
    /// unconfirmed. Nothing moves until the initiator's switch record and confirmation
    /// arrive. An earlier renewal that the initiator never confirmed is replaced.
    ///
    /// Call this **before** message 2 is handed to the session: the initiator's switch
    /// record can follow message 2 at once.
    pub fn install_responder(&mut self, pending: PendingResponder) -> io::Result<()> {
        if self.moving() || self.switch_due.is_some() {
            return Err(protocol("a renewal is already in flight"));
        }
        // A renewal the initiator never confirmed is replaced, and its keys are overwritten.
        if let Some(replaced) = self.pending.replace(pending) {
            replaced.wipe();
        }
        Ok(())
    }

    /// Drop a renewal the responder answered and the initiator has not confirmed. Returns
    /// whether there was one.
    pub fn abandon_pending(&mut self) -> bool {
        if self.await_confirmation {
            return false;
        }
        match self.pending.take() {
            Some(pending) => {
                pending.wipe();
                true
            }
            None => false,
        }
    }

    /// The peer's sending direction ended: no switch record and no confirmation will come. A
    /// renewal the responder had answered is dropped; a direction that waited for the peer's
    /// switch stays on the keys it has, and the old keys are wiped once nothing uses them.
    pub fn recv_closed(&mut self) {
        if self.await_confirmation {
            self.await_confirmation = false;
            if let Some(pending) = self.pending.take() {
                pending.wipe();
            }
        }
        if self.recv_on_old {
            self.recv_on_old = false;
            self.settle();
        }
    }

    /// This end's sending direction ended, after it wrote what was due. Nothing is switched or
    /// confirmed from here on.
    pub fn send_closed(&mut self) {
        self.switch_due = None;
        if self.send_on_old {
            self.send_on_old = false;
            self.settle();
        }
    }

    /// Encrypt `plaintext` (not empty) for the sending direction into `out`, framed:
    /// `out[..n]` is `len(u16) ‖ record`. `out` must hold `2 + plaintext.len() + 16` bytes.
    pub fn seal(&mut self, plaintext: &[u8], out: &mut [u8]) -> io::Result<usize> {
        if plaintext.is_empty() {
            return Err(protocol("an empty record is the switch record"));
        }
        let n = self.sender().write_message(plaintext, &mut out[2..]).map_err(noise_err)?;
        out[..2].copy_from_slice(&(n as u16).to_be_bytes());
        if self.send_on_old && self.old.is_some() {
            self.used_old = self.used_old.saturating_add(plaintext.len() as u64);
        } else {
            self.used_cur = self.used_cur.saturating_add(plaintext.len() as u64);
        }
        Ok(2 + n)
    }

    /// If the sending direction has to move now: the bytes to write before any further
    /// record -- the switch record under the keys being left and, for the initiator, the
    /// confirmation under the new ones -- and the direction has moved when this returns.
    pub fn take_switch(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(behind) = self.switch_due.take() else { return Ok(None) };
        if self.old.is_none() || !self.send_on_old {
            return Err(protocol("a switch is due and there is nothing to switch from"));
        }
        let mut out = vec![0u8; 2 + SWITCH_RECORD_LEN];
        let n = self.sender().write_message(&[], &mut out[2..]).map_err(noise_err)?;
        debug_assert_eq!(n, SWITCH_RECORD_LEN);
        out[..2].copy_from_slice(&(n as u16).to_be_bytes());
        out.truncate(2 + n);
        out.extend_from_slice(&behind);
        self.send_on_old = false;
        self.settle();
        Ok(Some(out))
    }

    /// Decrypt one received record (without its length prefix) into `out`, which must hold
    /// 65535 bytes.
    pub fn open(&mut self, record: &[u8], out: &mut [u8]) -> io::Result<Opened> {
        if self.await_confirmation {
            // The first record under the new keys. `confirm` consumes the pending keys: a
            // record that is not the confirmation leaves this session without any.
            let pending = self.pending.take().ok_or_else(|| protocol("no pending keys to confirm"))?;
            let established =
                pending.confirm(record).map_err(|_| protocol("the peer switched keys without confirming them"))?;
            self.await_confirmation = false;
            self.advance(established.transport);
            self.recv_on_old = false;
            self.send_on_old = true;
            self.switch_due = Some(Vec::new());
            return Ok(Opened::Confirmed);
        }
        let on_old = self.recv_on_old && self.old.is_some();
        let n = self.receiver().read_message(record, out).map_err(noise_err)?;
        if n > 0 {
            if on_old {
                self.used_old = self.used_old.saturating_add(n as u64);
            } else {
                self.used_cur = self.used_cur.saturating_add(n as u64);
            }
            return Ok(Opened::Data(n));
        }
        // An empty record: the peer's sending direction moves here.
        if self.old.is_some() && self.recv_on_old {
            self.recv_on_old = false;
            self.settle();
            return Ok(Opened::Switch);
        }
        if self.pending.is_some() && self.old.is_none() {
            self.await_confirmation = true;
            return Ok(Opened::Switch);
        }
        Err(protocol("a switch record without a renewal"))
    }
}

struct Shared {
    keys: Mutex<SessionKeys>,
    /// Wakes the sending direction when a switch is due and no plaintext is waiting.
    wake: Notify,
    completed: watch::Sender<u64>,
}

impl Shared {
    fn lock(&self) -> io::Result<std::sync::MutexGuard<'_, SessionKeys>> {
        // As in `noise::lock_session`: a panic inside a crypto step may have left a nonce
        // torn. Fail this session; never reuse the state.
        self.keys.lock().map_err(|_| io::Error::other("session keys poisoned by an earlier panic; closing this session"))
    }

    fn publish(&self, completed: u64) {
        self.completed.send_if_modified(|c| {
            let changed = *c != completed;
            *c = completed;
            changed
        });
    }
}

/// The caller's side of a running [`e2e_pump`]: hands it the keys of a renewal and learns
/// when the session has moved.
#[derive(Clone)]
pub struct RenewalHandle {
    shared: Arc<Shared>,
}

impl RenewalHandle {
    /// See [`SessionKeys::install_initiator`]. The pump moves the sending direction at once,
    /// also on a session that is idle.
    pub fn install_initiator(&self, established: Established, confirmation: &[u8]) -> io::Result<()> {
        self.shared.lock()?.install_initiator(established, confirmation)?;
        self.shared.wake.notify_one();
        Ok(())
    }

    /// See [`SessionKeys::install_responder`]. Call it before message 2 is sent.
    pub fn install_responder(&self, pending: PendingResponder) -> io::Result<()> {
        self.shared.lock()?.install_responder(pending)
    }

    /// See [`SessionKeys::abandon_pending`].
    pub fn abandon_pending(&self) -> bool {
        self.shared.lock().map(|mut k| k.abandon_pending()).unwrap_or(false)
    }

    /// The number of completed renewals; changes when the session has moved to new keys in
    /// both directions and the old ones are dropped.
    pub fn completed(&self) -> watch::Receiver<u64> {
        self.shared.completed.subscribe()
    }

    /// Whether a renewal has begun to move a direction and is not complete.
    pub fn moving(&self) -> bool {
        self.shared.lock().map(|k| k.moving()).unwrap_or(false)
    }
}

/// Pump a plaintext stream over an established `ct-e2e/1` session whose keys can be renewed
/// in-band. Returns the handle for renewals and the pump itself.
///
/// Without a renewal this is [`crate::noise::noise_pump`]: the same records, the same
/// half-close in both directions, the same end on a record that does not decrypt. The future
/// resolves when both directions have ended, or with the first error.
///
/// One difference, on purpose: a plaintext side that goes away while the peer is still
/// sending ends the receiving direction and is not an error. The sending direction first
/// hands over everything the plaintext side wrote. (`noise_pump` ends at once there and
/// drops what it had not sent yet.)
pub fn e2e_pump<C, P>(transport: TransportState, cipher: C, plain: P) -> (RenewalHandle, impl std::future::Future<Output = io::Result<()>>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let (completed, _) = watch::channel(0u64);
    let shared = Arc::new(Shared { keys: Mutex::new(SessionKeys::new(transport)), wake: Notify::new(), completed });
    let handle = RenewalHandle { shared: shared.clone() };
    (handle, run(shared, cipher, plain))
}

async fn run<C, P>(shared: Arc<Shared>, cipher: C, plain: P) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(cipher);
    let (mut p_read, mut p_write) = tokio::io::split(plain);

    // plaintext -> records
    let outbound = async {
        let mut buf = vec![0u8; CHUNK];
        let mut ct = vec![0u8; 2 + CHUNK + 256];
        loop {
            // A move of this direction goes out before any further record.
            let switch = {
                let mut keys = shared.lock()?;
                let switch = keys.take_switch()?;
                let completed = keys.completed();
                drop(keys);
                shared.publish(completed);
                switch
            };
            if let Some(bytes) = switch {
                c_write.write_all(&bytes).await?;
                c_write.flush().await?;
                continue;
            }
            let n = tokio::select! {
                n = p_read.read(&mut buf) => n?,
                () = shared.wake.notified() => continue,
            };
            if n == 0 {
                let _ = c_write.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            let total = shared.lock()?.seal(&buf[..n], &mut ct)?;
            c_write.write_all(&ct[..total]).await?;
            c_write.flush().await?;
        }
    };

    // records -> plaintext
    let inbound = async {
        let mut pt = vec![0u8; MAX_RECORD];
        let mut record = Vec::with_capacity(CHUNK + 256);
        loop {
            let n = match read_frame_into(&mut c_read, &mut record).await {
                Ok(n) => n,
                Err(_) => {
                    let _ = p_write.shutdown().await;
                    return Ok::<InboundEnd, io::Error>(InboundEnd::Peer);
                }
            };
            let opened = shared.lock().and_then(|mut keys| {
                let opened = keys.open(&record[..n], &mut pt)?;
                Ok((opened, keys.completed()))
            });
            let (opened, completed) = match opened {
                Ok(o) => o,
                Err(e) => {
                    let _ = p_write.shutdown().await;
                    return Err(e);
                }
            };
            match opened {
                Opened::Data(len) => {
                    // Nobody takes the plaintext any more. That ends this direction; it
                    // says nothing about the other one, which may still hold bytes the
                    // plaintext side wrote before it went away.
                    if p_write.write_all(&pt[..len]).await.is_err() || p_write.flush().await.is_err() {
                        let _ = p_write.shutdown().await;
                        return Ok(InboundEnd::LocalGone);
                    }
                }
                Opened::Switch => shared.publish(completed),
                // The own direction moves now, whether or not plaintext is waiting.
                Opened::Confirmed => shared.wake.notify_one(),
            }
        }
    };

    // Both directions to their end, or the first error. One case is not an error of the
    // session and must not cut the other direction short: the plaintext side went away
    // (the engine above ended after its last frame) while the peer was still sending. What
    // it wrote before is still owed to the peer, so the sending direction runs on until it
    // has read the plaintext side to its end and closed the direction in order.
    tokio::pin!(outbound);
    tokio::pin!(inbound);
    tokio::select! {
        sent = &mut outbound => {
            sent?;
            inbound.await.map(|_| ())
        }
        received = &mut inbound => match received? {
            InboundEnd::Peer => outbound.await,
            InboundEnd::LocalGone => match tokio::time::timeout(LOCAL_GONE_FLUSH, outbound).await {
                Ok(sent) => sent,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "the plaintext side went away and its last bytes could not be sent")),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::ChannelId;
    use crate::ctwrap::e2e::{Initiator, Responder, CONFIRMATION_LEN};
    use crate::ctwrap::mlkem::MlKemKeypair;
    use crate::noise::{noise_pump, take_frame};
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use tokio::io::duplex;

    const CHANNEL: ChannelId = ChannelId([0x77; 32]);
    const I_NOISE: [u8; 32] = [0x11; 32];
    const R_NOISE: [u8; 32] = [0x22; 32];

    fn rng(n: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([n; 32])
    }

    fn public(private: &[u8; 32]) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
    }

    struct Ends {
        i_mlkem: MlKemKeypair,
        r_mlkem: MlKemKeypair,
    }

    fn ends() -> Ends {
        Ends { i_mlkem: MlKemKeypair::generate(&mut rng(1)), r_mlkem: MlKemKeypair::generate(&mut rng(2)) }
    }

    /// One handshake between the two ends: to open a session (`previous` is `None`) or to
    /// renew one. Returns the initiator's keys and confirmation and the responder's pending
    /// keys.
    fn handshake(e: &Ends, previous: Option<&[u8; 32]>, seed: u8) -> (Established, Vec<u8>, PendingResponder) {
        let (mut ri, mut rr) = (rng(seed), rng(seed.wrapping_add(100)));
        let r_pub = public(&R_NOISE);
        let (initiator, m1) = match previous {
            None => Initiator::start(&CHANNEL, &I_NOISE, &e.i_mlkem, &r_pub, e.r_mlkem.public(), b"grant", &mut ri),
            Some(p) => Initiator::start_renewal(&CHANNEL, &I_NOISE, &e.i_mlkem, &r_pub, e.r_mlkem.public(), b"grant", p, &mut ri),
        }
        .unwrap();
        let (responder, payload) = match previous {
            None => Responder::read_message1(&CHANNEL, &R_NOISE, &e.r_mlkem, &m1, &mut rr),
            Some(p) => Responder::read_message1_renewal(&CHANNEL, &R_NOISE, &e.r_mlkem, &m1, p, &mut rr),
        }
        .unwrap();
        assert_eq!(payload, b"grant");
        let (m2, pending) = responder.write_message2(e.i_mlkem.public(), b"answer", &mut rr).unwrap();
        let (established, confirmation) = initiator.finish(&m2).unwrap();
        assert_eq!(confirmation.len(), CONFIRMATION_LEN);
        (established, confirmation, pending)
    }

    /// A session that is up: the keys of both ends and its handshake hash.
    fn session(e: &Ends, seed: u8) -> (SessionKeys, SessionKeys, [u8; 32]) {
        let (i, confirmation, pending) = handshake(e, None, seed);
        let r = pending.confirm(&confirmation).unwrap();
        assert_eq!(i.handshake_hash, r.handshake_hash);
        let hash = i.handshake_hash;
        (SessionKeys::new(i.transport), SessionKeys::new(r.transport), hash)
    }

    fn seal(k: &mut SessionKeys, plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 2 + plain.len() + 16];
        let n = k.seal(plain, &mut out).unwrap();
        out.truncate(n);
        out
    }

    /// Feed framed bytes to `k`; returns the plaintext and what else happened.
    fn open_all(k: &mut SessionKeys, mut wire: &[u8]) -> io::Result<(Vec<u8>, Vec<Opened>)> {
        let (mut plain, mut events, mut buf) = (Vec::new(), Vec::new(), vec![0u8; MAX_RECORD]);
        while let Some((record, used)) = take_frame(wire) {
            match k.open(record, &mut buf)? {
                Opened::Data(n) => plain.extend_from_slice(&buf[..n]),
                other => events.push(other),
            }
            wire = &wire[used..];
        }
        assert!(wire.is_empty(), "a partial frame is left");
        Ok((plain, events))
    }

    /// One whole renewal on the state machines, step by step, with data in both directions
    /// at every point of it. Returns the new handshake hash.
    fn renew(e: &Ends, i: &mut SessionKeys, r: &mut SessionKeys, previous: &[u8; 32], seed: u8) -> [u8; 32] {
        let (established, confirmation, pending) = handshake(e, Some(previous), seed);
        let hash = established.handshake_hash;
        assert_eq!(pending.handshake_hash(), &hash);
        // The responder holds the keys first (it installs them before message 2 leaves).
        r.install_responder(pending).unwrap();
        assert_eq!(r.take_switch().unwrap(), None, "the responder moves nothing before the confirmation");
        // Old keys still carry both directions.
        assert_eq!(open_all(r, &seal(i, b"i-before")).unwrap().0, b"i-before");
        assert_eq!(open_all(i, &seal(r, b"r-before")).unwrap().0, b"r-before");
        i.install_initiator(established, &confirmation).unwrap();
        assert!(i.moving());
        // The initiator's direction moves: switch record, confirmation, then data.
        let switch = i.take_switch().unwrap().expect("a switch is due");
        assert_eq!(switch.len(), 2 + SWITCH_RECORD_LEN + 2 + CONFIRMATION_LEN);
        assert_eq!(i.take_switch().unwrap(), None, "once");
        let after = seal(i, b"i-after");
        // The responder still sends under the old keys until it has read the confirmation.
        assert_eq!(open_all(i, &seal(r, b"r-meanwhile")).unwrap().0, b"r-meanwhile");
        assert_eq!(open_all(r, &switch).unwrap(), (Vec::new(), vec![Opened::Switch, Opened::Confirmed]));
        assert_eq!(open_all(r, &after).unwrap().0, b"i-after");
        assert_eq!(r.completed() + 1, i.completed() + 1, "neither is complete yet");
        let back = r.take_switch().unwrap().expect("the responder moves after the confirmation");
        assert_eq!(back.len(), 2 + SWITCH_RECORD_LEN);
        assert!(!r.moving(), "the responder has dropped the old keys");
        let r_after = seal(r, b"r-after");
        assert_eq!(open_all(i, &back).unwrap(), (Vec::new(), vec![Opened::Switch]));
        assert!(!i.moving(), "the initiator has dropped the old keys");
        assert_eq!(open_all(i, &r_after).unwrap().0, b"r-after");
        hash
    }

    #[test]
    fn a_session_moves_to_new_keys_and_every_byte_arrives_once_and_in_order() {
        let e = ends();
        let (mut i, mut r, mut hash) = session(&e, 10);
        for generation in 1..=4u8 {
            let next = renew(&e, &mut i, &mut r, &hash, 20 + generation);
            assert_ne!(next, hash, "every generation has its own handshake hash");
            hash = next;
            assert_eq!((i.completed(), r.completed()), (u64::from(generation), u64::from(generation)));
        }
    }

    /// The keys of a generation are not derived from the generation before: the transport
    /// state of the session as it was before the renewal opens nothing sent after it, at
    /// whatever nonce it is tried.
    #[test]
    fn the_old_keys_open_nothing_that_is_sent_after_the_move() {
        let e = ends();
        let (mut i, mut r, hash) = session(&e, 10);
        // The same handshake with the same randomness once more: what an attacker holds who
        // took the transport keys of the first generation from the responder's memory.
        let (_, confirmation, pending) = handshake(&e, None, 10);
        let mut thief = pending.confirm(&confirmation).unwrap().transport;
        let mut buf = vec![0u8; MAX_RECORD];
        let before = seal(&mut i, b"before");
        let n = thief.read_message(&before[2..], &mut buf).expect("control: the thief reads the old generation");
        assert_eq!(&buf[..n], b"before");
        assert_eq!(open_all(&mut r, &before).unwrap().0, b"before");
        renew(&e, &mut i, &mut r, &hash, 21);
        let after = seal(&mut i, b"after the move");
        for nonce in 0..64 {
            thief.set_receiving_nonce(nonce);
            assert!(thief.read_message(&after[2..], &mut buf).is_err(), "the old keys opened a record of the new generation (nonce {nonce})");
        }
        assert_eq!(open_all(&mut r, &after).unwrap().0, b"after the move");
    }

    #[test]
    fn a_renewal_message_is_bound_to_its_session_and_generation() {
        let e = ends();
        let (_, _, hash_a) = session(&e, 10);
        let (_, _, hash_b) = session(&e, 11);
        assert_ne!(hash_a, hash_b);
        let r_pub = public(&R_NOISE);
        let (_, m1) = Initiator::start_renewal(&CHANNEL, &I_NOISE, &e.i_mlkem, &r_pub, e.r_mlkem.public(), b"g", &hash_a, &mut rng(30)).unwrap();
        // Accepted for the session it was made for ...
        assert!(Responder::read_message1_renewal(&CHANNEL, &R_NOISE, &e.r_mlkem, &m1, &hash_a, &mut rng(31)).is_ok());
        // ... and for no other session, no other generation, and not as the opening of one.
        assert!(Responder::read_message1_renewal(&CHANNEL, &R_NOISE, &e.r_mlkem, &m1, &hash_b, &mut rng(31)).is_err());
        assert!(Responder::read_message1(&CHANNEL, &R_NOISE, &e.r_mlkem, &m1, &mut rng(31)).is_err());
        // And a message 1 that opens a session is not a renewal of any.
        let (_, opening) = Initiator::start(&CHANNEL, &I_NOISE, &e.i_mlkem, &r_pub, e.r_mlkem.public(), b"g", &mut rng(30)).unwrap();
        assert!(Responder::read_message1_renewal(&CHANNEL, &R_NOISE, &e.r_mlkem, &opening, &hash_a, &mut rng(31)).is_err());
        assert!(Responder::read_message1(&CHANNEL, &R_NOISE, &e.r_mlkem, &opening, &mut rng(31)).is_ok(), "control");
    }

    #[test]
    fn a_switch_record_without_a_renewal_ends_the_session() {
        let e = ends();
        let (mut i, mut r, hash) = session(&e, 10);
        // The initiator moves although the responder never answered a renewal.
        let (established, confirmation, _pending_never_installed) = handshake(&e, Some(&hash), 21);
        i.install_initiator(established, &confirmation).unwrap();
        let switch = i.take_switch().unwrap().unwrap();
        let err = open_all(&mut r, &switch).unwrap_err();
        assert!(err.to_string().contains("a switch record without a renewal"), "{err}");
    }

    #[test]
    fn a_switch_without_a_valid_confirmation_ends_the_session() {
        let e = ends();
        let (mut i, mut r, hash) = session(&e, 10);
        let (established, confirmation, pending) = handshake(&e, Some(&hash), 21);
        r.install_responder(pending).unwrap();
        // The confirmation of another handshake: right length, wrong keys.
        let (_, foreign, _) = handshake(&e, Some(&hash), 22);
        assert_ne!(foreign, confirmation);
        i.install_initiator(established, &foreign).unwrap();
        let switch = i.take_switch().unwrap().unwrap();
        let err = open_all(&mut r, &switch).unwrap_err();
        assert!(err.to_string().contains("without confirming"), "{err}");
        // And data in the place of the confirmation is no confirmation either.
        let (mut i, mut r, hash) = session(&e, 12);
        let (established, confirmation, pending) = handshake(&e, Some(&hash), 23);
        r.install_responder(pending).unwrap();
        i.install_initiator(established, &confirmation).unwrap();
        let switch = i.take_switch().unwrap().unwrap();
        let only_switch = &switch[..2 + SWITCH_RECORD_LEN];
        assert_eq!(open_all(&mut r, only_switch).unwrap().1, vec![Opened::Switch]);
        let data = seal(&mut i, b"data where the confirmation belongs");
        assert!(open_all(&mut r, &data).is_err());
    }

    #[test]
    fn one_renewal_at_a_time_and_an_unconfirmed_one_can_be_replaced() {
        let e = ends();
        let (mut i, mut r, hash) = session(&e, 10);
        let (est1, conf1, pending1) = handshake(&e, Some(&hash), 21);
        let (est2, conf2, pending2) = handshake(&e, Some(&hash), 22);
        // The responder answered twice (the initiator gave up on the first): the second
        // answer replaces the first, and the first confirmation no longer fits.
        r.install_responder(pending1).unwrap();
        r.install_responder(pending2).unwrap();
        i.install_initiator(est2, &conf2).unwrap();
        assert!(i.install_initiator(est1, &conf1).is_err(), "the initiator has one renewal in flight");
        let switch = i.take_switch().unwrap().unwrap();
        assert_eq!(open_all(&mut r, &switch).unwrap().1, vec![Opened::Switch, Opened::Confirmed]);
        let (_, _, pending3) = handshake(&e, Some(&hash), 23);
        assert!(r.install_responder(pending3).is_err(), "not while a direction is moving");
        assert!(!r.abandon_pending());
        let back = r.take_switch().unwrap().unwrap();
        assert_eq!(open_all(&mut i, &back).unwrap().1, vec![Opened::Switch]);
        assert_eq!((i.completed(), r.completed()), (1, 1));
        // An answered renewal nobody confirms is dropped on request and changes nothing.
        let (_, _, pending4) = handshake(&e, Some(&hash), 24);
        r.install_responder(pending4).unwrap();
        assert!(r.abandon_pending());
        assert!(!r.abandon_pending());
        assert_eq!(open_all(&mut r, &seal(&mut i, b"still up")).unwrap().0, b"still up");
    }

    #[test]
    fn an_empty_record_is_never_data() {
        let e = ends();
        let (mut i, _, _) = session(&e, 10);
        let mut out = [0u8; 64];
        assert!(i.seal(&[], &mut out).is_err());
    }

    /// Without a renewal the pump puts exactly the bytes of `noise_pump` on the wire: an end
    /// that only knows `noise_pump` is a valid peer of a session that does not renew.
    #[tokio::test]
    async fn without_a_renewal_the_wire_is_the_wire_of_noise_pump() {
        let e = ends();
        let mut payload = vec![0u8; 100_000];
        rng(40).fill_bytes(&mut payload);
        let mut wires = Vec::new();
        for which in 0..2 {
            // The same handshake with the same randomness: the same keys both times.
            let (established, _, _) = handshake(&e, None, 10);
            let (mut app, plain) = duplex(1 << 20);
            let (cipher, mut wire) = duplex(1 << 20);
            // Everything is written before the pump starts, so both pumps read the same
            // chunks and the record boundaries are the same.
            app.write_all(&payload).await.unwrap();
            app.shutdown().await.unwrap();
            let pump = async {
                if which == 0 {
                    noise_pump(established.transport, cipher, plain).await
                } else {
                    e2e_pump(established.transport, cipher, plain).1.await
                }
            };
            let read = async {
                let mut out = Vec::new();
                wire.read_to_end(&mut out).await.unwrap();
                drop(wire);
                out
            };
            let (_, out) = tokio::join!(pump, read);
            wires.push(out);
        }
        assert!(wires[0].len() > payload.len());
        assert!(wires[0] == wires[1], "the record stream of a session that does not renew differs from noise_pump's");
        // And it is the payload, under the keys of that handshake.
        let (_, confirmation, pending) = handshake(&e, None, 10);
        let mut r = pending.confirm(&confirmation).unwrap().transport;
        // The confirmation used the initiator's nonce 0; it was not sent on this wire.
        r.set_receiving_nonce(1);
        let (mut plain, mut buf, mut wire) = (Vec::new(), vec![0u8; MAX_RECORD], &wires[1][..]);
        while let Some((record, used)) = take_frame(wire) {
            let n = r.read_message(record, &mut buf).unwrap();
            plain.extend_from_slice(&buf[..n]);
            wire = &wire[used..];
        }
        assert!(plain == payload);
    }

    /// Two pumps back to back, random data in both directions the whole time, and renewals
    /// while it flows -- also while one direction is idle. Every byte arrives once and in
    /// order, and both ends count the renewals.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_pump_renews_under_load_in_both_directions_without_a_gap() {
        const TOTAL: usize = 6 << 20;
        const RENEWALS: u64 = 12;
        let e = Arc::new(ends());
        let (i0, confirmation, pending) = handshake(&e, None, 10);
        let r0 = pending.confirm(&confirmation).unwrap();
        let mut hash = i0.handshake_hash;
        let (i_app, i_plain) = duplex(64 * 1024);
        let (r_app, r_plain) = duplex(64 * 1024);
        let (i_cipher, r_cipher) = duplex(64 * 1024);
        let (i_handle, i_pump) = e2e_pump(i0.transport, i_cipher, i_plain);
        let (r_handle, r_pump) = e2e_pump(r0.transport, r_cipher, r_plain);
        let pumps = tokio::spawn(async move { tokio::try_join!(i_pump, r_pump).map(|_| ()) });

        async fn stream(mut app: tokio::io::DuplexStream, seed_out: u8, total: usize) -> [u8; 32] {
            use sha2::{Digest, Sha256};
            let (mut rd, mut wr) = tokio::io::split(&mut app);
            let send = async {
                let mut g = rng(seed_out);
                let mut left = total;
                while left > 0 {
                    let n = (1 + g.next_u32() as usize % 40_000).min(left);
                    let mut part = vec![0u8; n];
                    g.fill_bytes(&mut part);
                    wr.write_all(&part).await.unwrap();
                    left -= n;
                }
            };
            let recv = async {
                let mut h = Sha256::new();
                let mut left = total;
                let mut buf = vec![0u8; 50_000];
                while left > 0 {
                    let n = rd.read(&mut buf).await.unwrap();
                    assert!(n > 0, "the stream ended {left} bytes early");
                    assert!(n <= left, "more bytes than were sent");
                    h.update(&buf[..n]);
                    left -= n;
                }
                let digest: [u8; 32] = h.finalize().into();
                digest
            };
            tokio::join!(send, recv).1
        }
        fn expected(seed: u8, total: usize) -> [u8; 32] {
            use sha2::{Digest, Sha256};
            let mut g = rng(seed);
            let mut h = Sha256::new();
            let mut left = total;
            while left > 0 {
                let n = (1 + g.next_u32() as usize % 40_000).min(left);
                let mut part = vec![0u8; n];
                g.fill_bytes(&mut part);
                h.update(&part);
                left -= n;
            }
            h.finalize().into()
        }

        let i_side = tokio::spawn(stream(i_app, 50, TOTAL));
        let r_side = tokio::spawn(stream(r_app, 60, TOTAL));
        let mut i_done = i_handle.completed();
        for generation in 1..=RENEWALS {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            let (established, confirmation, pending) = handshake(&e, Some(&hash), 100 + generation as u8);
            hash = established.handshake_hash;
            r_handle.install_responder(pending).unwrap();
            i_handle.install_initiator(established, &confirmation).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(20), i_done.wait_for(|c| *c == generation))
                .await
                .expect("the renewal completes")
                .unwrap();
            assert_eq!(*r_handle.completed().borrow(), generation, "the responder completes before the initiator");
            assert!(!i_handle.moving() && !r_handle.moving());
        }
        let (got_at_i, got_at_r) = (i_side.await.unwrap(), r_side.await.unwrap());
        assert_eq!(got_at_i, expected(60, TOTAL), "responder -> initiator: every byte once, in order");
        assert_eq!(got_at_r, expected(50, TOTAL), "initiator -> responder: every byte once, in order");
        // Both applications are gone: both directions end in order, as with noise_pump.
        tokio::time::timeout(std::time::Duration::from_secs(10), pumps).await.expect("the pumps end").unwrap().unwrap();
    }

    /// A session without any traffic renews as well: the switch does not wait for plaintext.
    #[tokio::test]
    async fn an_idle_session_renews() {
        let e = ends();
        let (i0, confirmation, pending) = handshake(&e, None, 10);
        let r0 = pending.confirm(&confirmation).unwrap();
        let hash = i0.handshake_hash;
        let (mut i_app, i_plain) = duplex(4096);
        let (mut r_app, r_plain) = duplex(4096);
        let (i_cipher, r_cipher) = duplex(4096);
        let (i_handle, i_pump) = e2e_pump(i0.transport, i_cipher, i_plain);
        let (r_handle, r_pump) = e2e_pump(r0.transport, r_cipher, r_plain);
        let pumps = tokio::spawn(async move { tokio::try_join!(i_pump, r_pump).map(|_| ()) });
        let (established, confirmation, pending) = handshake(&e, Some(&hash), 21);
        r_handle.install_responder(pending).unwrap();
        i_handle.install_initiator(established, &confirmation).unwrap();
        let mut done = i_handle.completed();
        tokio::time::timeout(std::time::Duration::from_secs(5), done.wait_for(|c| *c == 1)).await.expect("no byte of plaintext was needed").unwrap();
        // And the session works under the new keys.
        i_app.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        r_app.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        r_app.write_all(b"pong").await.unwrap();
        i_app.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop((i_app, r_app));
        tokio::time::timeout(std::time::Duration::from_secs(5), pumps).await.unwrap().unwrap().unwrap();
    }

    /// A peer that switches without a renewal ends the pump with an error, and the plaintext
    /// side sees the end.
    #[tokio::test]
    async fn the_pump_ends_on_a_switch_that_was_never_agreed() {
        let e = ends();
        let (i0, confirmation, pending) = handshake(&e, None, 10);
        let r0 = pending.confirm(&confirmation).unwrap();
        let hash = i0.handshake_hash;
        let (_i_app, i_plain) = duplex(4096);
        let (mut r_app, r_plain) = duplex(4096);
        let (i_cipher, r_cipher) = duplex(4096);
        let (i_handle, i_pump) = e2e_pump(i0.transport, i_cipher, i_plain);
        let (_r_handle, r_pump) = e2e_pump(r0.transport, r_cipher, r_plain);
        let _i = tokio::spawn(i_pump);
        let r = tokio::spawn(r_pump);
        let (established, confirmation, _never_installed) = handshake(&e, Some(&hash), 21);
        i_handle.install_initiator(established, &confirmation).unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), r).await.unwrap().unwrap().unwrap_err();
        assert!(err.to_string().contains("a switch record without a renewal"), "{err}");
        let mut buf = [0u8; 1];
        assert_eq!(r_app.read(&mut buf).await.unwrap(), 0, "the plaintext side is closed");
    }
    /// Found by gate G22 (an older member, a provider past its backstop): the plaintext side
    /// of a pump ends -- its last bytes written, its end dropped -- while the peer is still
    /// sending. A record that arrives then has nowhere to go. That must not cost the bytes
    /// the plaintext side had already handed over: they go out, the direction is closed in
    /// order, and only then does the pump end. Before, the failed delivery ended the pump at
    /// once and the tail was lost: the peer saw a transfer that ended early.
    #[tokio::test]
    async fn what_the_plaintext_side_wrote_before_it_went_away_still_reaches_the_peer() {
        let e = ends();
        let (i, confirmation, pending) = handshake(&e, None, 60);
        let mut r = SessionKeys::new(pending.confirm(&confirmation).unwrap().transport);
        // A transport that takes little at a time: the tail is still in the pump's hands
        // when the record from the peer arrives.
        let (cipher_here, mut cipher_peer) = duplex(1024);
        let (plain_pump, mut plain_app) = duplex(64 * 1024);
        let tail: Vec<u8> = (0..48 * 1024u32).map(|n| (n % 253) as u8).collect();
        plain_app.write_all(&tail).await.unwrap();
        drop(plain_app);
        let (_handle, pump) = e2e_pump(i.transport, cipher_here, plain_pump);
        let pump = tokio::spawn(pump);
        // The peer sends while it has read nothing yet.
        cipher_peer.write_all(&seal(&mut r, b"credit for what you sent")).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Now it reads: everything, then the end of the direction.
        let mut wire = Vec::new();
        cipher_peer.read_to_end(&mut wire).await.unwrap();
        let (plain, events) = open_all(&mut r, &wire).unwrap();
        assert!(events.is_empty());
        assert_eq!(plain.len(), tail.len(), "the tail arrived completely");
        assert!(plain == tail);
        pump.await.unwrap().expect("a plaintext side that went away is an end, not an error");
    }
}
