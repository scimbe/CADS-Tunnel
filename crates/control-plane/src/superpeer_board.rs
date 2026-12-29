//! Soft-state board of the superpeer reports of channel members (ADR-0031).
//!
//! The control plane keeps each member's newest holder-signed
//! [`SuperpeerReport`](ct_common::superpeer::SuperpeerReport) for [`REPORT_TTL_SECS`] and hands the
//! current ones to members of the same channel. It decides nothing: every member checks the
//! signatures and runs the election itself. Nothing here is persisted: a restarted control plane
//! has every report back within one renewal ([`REPORT_INTERVAL_SECS`]); with several replicas,
//! each holds the reports sent to it, so members may elect from different views until their
//! renewals reach the same replica -- a member then uses another superpeer, or none, never a
//! forged one.
//!
//! [`REPORT_TTL_SECS`]: ct_common::superpeer::REPORT_TTL_SECS
//! [`REPORT_INTERVAL_SECS`]: ct_common::superpeer::REPORT_INTERVAL_SECS

use std::collections::HashMap;
use std::sync::Mutex;

use ct_common::channel::ChannelId;
use ct_common::superpeer::{SuperpeerReport, REPORT_TTL_SECS};

/// The most reports kept per channel (one per member).
pub const MAX_REPORTS_PER_CHANNEL: usize = 256;
/// The most channels with reports.
pub const MAX_CHANNELS: usize = 4096;

/// Why a report was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardFull {
    Channel,
    Channels,
}

#[derive(Default)]
pub struct SuperpeerBoard {
    reports: Mutex<HashMap<ChannelId, HashMap<[u8; 32], SuperpeerReport>>>,
}

impl SuperpeerBoard {
    /// Keep `report` (already verified and authorized by the caller) unless an equal or newer
    /// one of the same holder is held. Expired reports are dropped first.
    pub fn put(&self, report: SuperpeerReport, now: u64) -> Result<(), BoardFull> {
        let mut all = self.reports.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let live = |r: &SuperpeerReport| r.ts.saturating_add(REPORT_TTL_SECS) > now;
        if !all.contains_key(&report.channel) {
            if all.len() >= MAX_CHANNELS {
                all.retain(|_, m| {
                    m.retain(|_, r| live(r));
                    !m.is_empty()
                });
            }
            if all.len() >= MAX_CHANNELS {
                return Err(BoardFull::Channels);
            }
        }
        let held = all.entry(report.channel).or_default();
        held.retain(|_, r| live(r));
        if !held.contains_key(&report.holder) && held.len() >= MAX_REPORTS_PER_CHANNEL {
            return Err(BoardFull::Channel);
        }
        match held.get(&report.holder) {
            Some(old) if old.ts >= report.ts => {}
            _ => {
                held.insert(report.holder, report);
            }
        }
        Ok(())
    }

    /// The reports of `channel` that are not expired at `now`, in holder order.
    pub fn current(&self, channel: &ChannelId, now: u64) -> Vec<SuperpeerReport> {
        let all = self.reports.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<SuperpeerReport> = all
            .get(channel)
            .map(|m| m.values().filter(|r| r.ts.saturating_add(REPORT_TTL_SECS) > now).cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|r| r.holder);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ct_common::superpeer::ReachClass;
    use ed25519_dalek::SigningKey;

    fn report(ch: u8, holder: u8, ts: u64) -> SuperpeerReport {
        SuperpeerReport::sign(
            ChannelId([ch; 32]),
            ReachClass::Public,
            Some("203.0.113.1:4433".parse().unwrap()),
            ts,
            &SigningKey::from_bytes(&[holder; 32]),
        )
    }

    #[test]
    fn the_newest_report_per_holder_is_kept_until_it_expires() {
        let b = SuperpeerBoard::default();
        let ch = ChannelId([1; 32]);
        b.put(report(1, 1, 100), 100).unwrap();
        b.put(report(1, 1, 90), 100).unwrap();
        assert_eq!(b.current(&ch, 100)[0].ts, 100, "an older report does not replace a newer one");
        b.put(report(1, 2, 100), 100).unwrap();
        assert_eq!(b.current(&ch, 100).len(), 2);
        assert!(b.current(&ChannelId([2; 32]), 100).is_empty(), "channels are separate");
        assert!(b.current(&ch, 100 + REPORT_TTL_SECS).is_empty(), "a report counts only for its TTL");
    }

    #[test]
    fn the_board_is_bounded_per_channel_and_frees_expired_room() {
        let b = SuperpeerBoard::default();
        for h in 0..MAX_REPORTS_PER_CHANNEL {
            let key = SigningKey::from_bytes(&{
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&(h as u64).to_le_bytes());
                k
            });
            let r = SuperpeerReport::sign(ChannelId([1; 32]), ReachClass::Nat, None, 100, &key);
            b.put(r, 100).unwrap();
        }
        assert_eq!(b.put(report(1, 0xEE, 100), 100), Err(BoardFull::Channel));
        assert_eq!(b.put(report(1, 0xEE, 200), 200), Ok(()), "expired reports make room");
    }
}
