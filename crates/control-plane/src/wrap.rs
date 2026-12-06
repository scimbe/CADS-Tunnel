//! ct-wrap on the control plane: the channel profile `legacy-forward`.
//!
//! A `legacy-forward` channel carries an unchanged legacy application between `ct-agent wrap`
//! (user) and `ct-agent expose` (provider) under the hybrid end-to-end suite `ct-e2e/1`
//! ([`ct_common::ctwrap`]). The control plane's part is deliberately small: **it stores bytes
//! and it never holds a key that matters.**
//!
//! | what | who writes | who reads | what the control plane checks |
//! |---|---|---|---|
//! | manifest (descriptor + edges, services, CA list) | owner | anyone who knows the channel id | hashes to the channel id, operator's hybrid signature, serial never goes back |
//! | invitation (hash commitment of a one-time seed) | owner | anyone who knows the commitment | operator's hybrid signature, deadline |
//! | open redemption (`RedeemRequest`) | anyone holding an invite code | owner (`expose` collects) | belongs to a stored invitation byte for byte, Noise attestation, deadline |
//! | grant v2 | owner (`expose` signs) | the member | operator's hybrid signature, names exactly the request's holder, Noise key and ML-KEM key |
//! | status report | a member, signed with its holder key | owner (portal page) | signature, membership, newer than the last one |
//!
//! ## What it cannot do
//!
//! - **Issue a grant.** The operator key never leaves the provider's host. A grant deposited
//!   here is verified against the operator key inside the channel's own descriptor, and the
//!   descriptor hashes to the channel id; the control plane cannot substitute either.
//! - **Redeem an invitation.** The proof of the invite code is a MAC only `expose` can check
//!   ([`ct_common::ctwrap::invite`]). The control plane sees the request and cannot make one.
//! - **Make a member.** A member row is written only together with a grant v2 that verifies.
//!   A row someone writes into the database by hand has no grant, and the edge and both ends
//!   ask for the grant, not for the row (gate G20, `tests` below and `ct-edge`).
//! - **Swap the manifest.** `wrap` recomputes the channel id from whatever it is served and
//!   verifies the operator's signature (gate G19).
//!
//! What it can do is refuse or delay: drop a redemption, withhold a grant, serve an old (but
//! never an older-than-pinned) manifest. Revocation works through it, which is why the
//! profile's ends run with revocation in `require` mode.
//!
//! ## One invitation, one grant
//!
//! A redemption is stored per `(channel, seed commitment, holder)`. Several may be pending
//! for one invitation (the control plane cannot tell which one carries the right MAC); the
//! owner answers each with a grant or a rejection. The first grant closes the invitation:
//! every other pending request for it is rejected, and later deposits are refused. The same
//! request deposited again gets the stored answer, so a lost reply is not a lost invitation.
//!
//! ## HTTP surface
//!
//! Owner, authenticated like every `/me/channels` route (bearer or portal session):
//!
//! - `POST /me/wrap/channels` `{manifest}`: register a channel of the profile, or publish a
//!   newer manifest for it
//! - `GET  /me/wrap/channels`
//! - `POST /me/wrap/channels/:channel/members` `{grant, noise_attestation}`: add a member the
//!   owner signed a grant for directly (the `expose` side's own membership)
//! - `GET  /me/wrap/channels/:channel/members`
//! - `POST /me/wrap/channels/:channel/members/:holder/revoke`
//! - `POST /me/wrap/channels/:channel/invitations` `{invitation, label?}`
//! - `POST /me/wrap/channels/:channel/invitations/:commit/withdraw`
//! - `GET  /me/wrap/channels/:channel/redemptions`: the open ones
//! - `POST /me/wrap/channels/:channel/redemptions/:id/grant` `{grant}`
//! - `POST /me/wrap/channels/:channel/redemptions/:id/reject` `{reason}`
//!
//! Public (no account; what is served is either public or useless without a secret):
//!
//! - `GET  /wrap/v1/channels/:channel/manifest`
//! - `GET  /wrap/v1/channels/:channel/invitations/:commit`
//! - `POST /wrap/v1/redemptions` `{request}`
//! - `GET  /wrap/v1/channels/:channel/redemptions/:commit/:holder`
//! - `POST /wrap/v1/status` `{report}`
//! - `GET  /wrap/v1/channels/:channel/revocations`
//!
//! and one more owner route, `POST /me/wrap/channels/:channel/revocations` `{revocations}`:
//! the operator-signed revocation list of the channel. The control plane verifies the
//! operator's signature, stores the bytes for the members to fetch, and takes every digest on
//! it as a revocation for its edge.
//!
//! All byte fields are lowercase hex.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ct_common::channel::{verify_member_noise_attestation, ChannelId};
use ct_common::ctwrap::channel_id::{short_fingerprint, ManifestError, ManifestPin, WrapManifest};
use ct_common::ctwrap::grant::{verify_grant_for_wrap_channel, GrantAny, SignedChannelGrantV2};
use ct_common::ctwrap::invite::{RedeemRequest, SignedWrapInvitation};
use ct_common::ctwrap::report::SignedWrapStatusReport;
use ct_common::ctwrap::revocation::RevocationList;
use ct_common::hex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::oidc::OidcVerifierHandle;
use crate::storage::{SqliteChannelStore, SqliteLedger};

/// The profile name, as the edge's authorize answer and the portal show it.
pub const PROFILE_LEGACY_FORWARD: &str = ct_common::ctwrap::PROFILE_LEGACY_FORWARD;

/// Tables of this module keyed by `channel`. `SqliteChannelStore::delete_channel` deletes
/// their rows together with the classic dependent tables.
pub(crate) const WRAP_CHANNEL_TABLES: [&str; 6] = [
    "wrap_channels",
    "wrap_invitations",
    "wrap_redemptions",
    "wrap_grants",
    "wrap_status_reports",
    "wrap_revocations",
];

/// Invitations a channel may hold that are neither redeemed nor withdrawn nor expired.
pub const MAX_OPEN_INVITATIONS: i64 = 1024;
/// Pending redemptions one invitation may have at a time.
pub const MAX_PENDING_PER_INVITATION: i64 = 4;
/// Pending redemptions a channel may have at a time.
pub const MAX_PENDING_PER_CHANNEL: i64 = 256;
/// How far a status report's own time may be from the control plane's clock.
pub const STATUS_SKEW_SECS: u64 = 300;
/// Rows of answered or abandoned redemptions and of dead invitations are dropped this long
/// after they stopped mattering.
const RETAIN_SECS: u64 = 30 * 24 * 3600;
const MAX_LABEL: usize = 80;
const MAX_REASON: usize = 40;

/// Create this module's tables. Additive: nothing existing is altered.
pub(crate) fn ensure_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS wrap_channels (
             channel         BLOB PRIMARY KEY,
             manifest        BLOB NOT NULL,
             serial          INTEGER NOT NULL,
             manifest_digest BLOB NOT NULL,
             registered_at   INTEGER NOT NULL,
             updated_at      INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS wrap_invitations (
             channel      BLOB NOT NULL,
             seed_commit  BLOB NOT NULL,
             invitation   BLOB NOT NULL,
             redeem_by    INTEGER NOT NULL,
             label        TEXT,
             created_at   INTEGER NOT NULL,
             withdrawn_at INTEGER,
             PRIMARY KEY (channel, seed_commit)
         );
         CREATE TABLE IF NOT EXISTS wrap_redemptions (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             channel     BLOB NOT NULL,
             seed_commit BLOB NOT NULL,
             holder      BLOB NOT NULL,
             request     BLOB NOT NULL,
             status      TEXT NOT NULL,
             reason      TEXT,
             created_at  INTEGER NOT NULL,
             answered_at INTEGER,
             UNIQUE (channel, seed_commit, holder)
         );
         CREATE INDEX IF NOT EXISTS idx_wrap_redemptions_status
             ON wrap_redemptions (channel, status);
         CREATE TABLE IF NOT EXISTS wrap_grants (
             channel      BLOB NOT NULL,
             holder       BLOB NOT NULL,
             grant_bytes  BLOB NOT NULL,
             grant_digest BLOB NOT NULL,
             expires_at   INTEGER NOT NULL,
             issued_at    INTEGER NOT NULL,
             seed_commit  BLOB,
             PRIMARY KEY (channel, holder)
         );
         CREATE TABLE IF NOT EXISTS wrap_status_reports (
             channel     BLOB NOT NULL,
             holder      BLOB NOT NULL,
             report      BLOB NOT NULL,
             reported_at INTEGER NOT NULL,
             received_at INTEGER NOT NULL,
             PRIMARY KEY (channel, holder)
         );
         CREATE TABLE IF NOT EXISTS wrap_revocations (
             channel    BLOB PRIMARY KEY,
             list       BLOB NOT NULL,
             issued_at  INTEGER NOT NULL,
             updated_at INTEGER NOT NULL
         );",
    )
}

fn db_time(t: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX)
}

fn blob32(v: Vec<u8>) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(v.as_slice()).ok()
}

fn owns(conn: &Connection, channel: &ChannelId, owner: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM channels WHERE channel = ?1 AND owner = ?2", params![&channel.0[..], owner], |_| Ok(()))
        .optional()?
        .is_some())
}

fn is_wrap(conn: &Connection, channel: &ChannelId) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM wrap_channels WHERE channel = ?1", params![&channel.0[..]], |_| Ok(()))
        .optional()?
        .is_some())
}

/// How registering a channel of the profile, or publishing a manifest for it, resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapRegisterOutcome {
    /// A new channel.
    Registered,
    /// The stored manifest is this one already.
    Unchanged,
    /// A newer manifest replaced the stored one.
    Updated,
    /// The channel id is registered to another subject.
    OwnedByAnother,
    /// The owner has reached its channel limit.
    OverLimit,
    /// The id is registered as a classic channel under an operator key that is not the
    /// Ed25519 half of this manifest's operator.
    OperatorMismatch,
    /// The manifest's serial is lower than the stored one.
    Rollback,
    /// Same serial as the stored manifest, different content.
    SerialReused,
}

/// A stored manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapChannelRow {
    /// The encoded [`WrapManifest`].
    pub manifest: Vec<u8>,
    /// Its serial.
    pub serial: u64,
    /// When the channel was registered with the profile.
    pub registered_at: u64,
    /// When the manifest last changed.
    pub updated_at: u64,
}

/// How storing an invitation resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationOutcome {
    /// Stored.
    Stored,
    /// These exact bytes are stored already.
    Unchanged,
    /// Not the owner, or not a channel of the profile.
    NotOwner,
    /// Another invitation is stored under this commitment.
    Conflict,
    /// Too many open invitations on the channel.
    TooMany,
}

/// How depositing a redemption resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepositOutcome {
    /// Waiting for the owner.
    Pending,
    /// This holder's request was answered with a grant already.
    Issued,
    /// This holder's request was rejected already; `reason` as the owner gave it.
    Rejected(Option<String>),
    /// No such invitation on this channel, or the request does not carry it byte for byte.
    UnknownInvitation,
    /// The invitation was withdrawn.
    Withdrawn,
    /// The redemption deadline has passed.
    Expired,
    /// The invitation was redeemed by another holder.
    AlreadyRedeemed,
    /// This holder already deposited a different request for this invitation.
    Conflict,
    /// Too many pending requests; try again later.
    TooMany,
}

/// A pending redemption, as the owner collects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRedemption {
    /// Row id, the handle for the answer.
    pub id: i64,
    /// The encoded [`RedeemRequest`].
    pub request: Vec<u8>,
    /// When it was deposited.
    pub created_at: u64,
}

/// How answering a redemption resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerOutcome {
    /// Done.
    Done,
    /// Not the owner (or unknown channel).
    NotOwner,
    /// No such redemption on this channel.
    NotFound,
    /// It was answered before.
    NotPending,
    /// The request stored under this id is not the one the grant was verified against.
    Changed,
    /// The invitation was redeemed by another holder in the meantime.
    AlreadyRedeemed,
}

/// What a member sees when it asks for the answer to its redemption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedemptionStatus {
    /// Not answered yet.
    Pending,
    /// The grant.
    Issued(Vec<u8>),
    /// Rejected.
    Rejected(Option<String>),
    /// A grant was issued and the member has since been removed.
    Revoked,
}

/// How storing a status report resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOutcome {
    /// Stored.
    Stored,
    /// Not newer than the stored report.
    Stale,
    /// The holder is not a member of a channel of the profile.
    NotMember,
}

/// One member of a channel of the profile, for the owner's view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapMemberRow {
    /// Holder key.
    pub holder: [u8; 32],
    /// Registered Noise key.
    pub noise_pubkey: Option<[u8; 32]>,
    /// Digest of the member's grant v2 (what a revocation names). `None` for a member row
    /// without a grant: such a member cannot join.
    pub grant_digest: Option<[u8; 32]>,
    /// Expiry of that grant.
    pub grant_expires_at: Option<u64>,
    /// When the grant was stored.
    pub issued_at: Option<u64>,
    /// The owner's label of the invitation the member redeemed.
    pub label: Option<String>,
    /// The member's latest status report (encoded), and when it arrived.
    pub report: Option<(Vec<u8>, u64)>,
}

/// One open invitation, for the owner's view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenInvitationRow {
    /// Seed commitment.
    pub seed_commit: [u8; 32],
    /// Owner's label.
    pub label: Option<String>,
    /// Redemption deadline.
    pub redeem_by: u64,
    /// Requests waiting for an answer.
    pub pending: i64,
}

impl SqliteChannelStore {
    /// Register `manifest`'s channel with the profile under `owner`, or replace the stored
    /// manifest by a newer one. The caller has verified the manifest
    /// ([`WrapManifest::verify`] against its own descriptor's channel id); this method
    /// enforces ownership, the channel limit and the serial.
    ///
    /// The channel row carries the Ed25519 half of the operator key, so every existing
    /// reader of `channels.operator` keeps working. That key is never rotated for a channel
    /// of the profile: the channel id commits to it.
    pub fn wrap_register(
        &self,
        manifest: &WrapManifest,
        owner: &str,
        max_channels: u32,
        now: u64,
    ) -> rusqlite::Result<WrapRegisterOutcome> {
        let channel = manifest.descriptor.channel_id();
        let operator = *manifest.descriptor.operator.ed25519();
        let encoded = manifest.encode();
        let digest = manifest.digest();
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        let existing: Option<(Vec<u8>, String)> = tx
            .query_row("SELECT operator, owner FROM channels WHERE channel = ?1", params![&channel.0[..]], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        match existing {
            Some((_, existing_owner)) if existing_owner != owner => return Ok(WrapRegisterOutcome::OwnedByAnother),
            Some((existing_operator, _)) => {
                if existing_operator.as_slice() != operator {
                    return Ok(WrapRegisterOutcome::OperatorMismatch);
                }
            }
            None => {
                let owned: u32 =
                    tx.query_row("SELECT COUNT(*) FROM channels WHERE owner = ?1", params![owner], |r| r.get(0))?;
                if owned >= max_channels {
                    return Ok(WrapRegisterOutcome::OverLimit);
                }
                tx.execute(
                    "INSERT INTO channels (channel, operator, owner) VALUES (?1, ?2, ?3)",
                    params![&channel.0[..], &operator[..], owner],
                )?;
            }
        }
        let stored: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT serial, manifest_digest FROM wrap_channels WHERE channel = ?1",
                params![&channel.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let outcome = match stored {
            None => {
                tx.execute(
                    "INSERT INTO wrap_channels (channel, manifest, serial, manifest_digest, registered_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                    params![&channel.0[..], &encoded, db_time(manifest.body.serial), &digest[..], db_time(now)],
                )?;
                WrapRegisterOutcome::Registered
            }
            Some((serial, stored_digest)) => {
                let pin = ManifestPin {
                    channel,
                    serial: u64::try_from(serial).unwrap_or(u64::MAX),
                    digest: blob32(stored_digest).unwrap_or([0u8; 32]),
                };
                if manifest.body.serial < pin.serial {
                    return Ok(WrapRegisterOutcome::Rollback);
                }
                if manifest.body.serial == pin.serial {
                    return Ok(if digest == pin.digest {
                        WrapRegisterOutcome::Unchanged
                    } else {
                        WrapRegisterOutcome::SerialReused
                    });
                }
                tx.execute(
                    "UPDATE wrap_channels SET manifest = ?2, serial = ?3, manifest_digest = ?4, updated_at = ?5 \
                     WHERE channel = ?1",
                    params![&channel.0[..], &encoded, db_time(manifest.body.serial), &digest[..], db_time(now)],
                )?;
                WrapRegisterOutcome::Updated
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// The stored manifest of `channel`, if it is a channel of the profile.
    pub fn wrap_channel(&self, channel: &ChannelId) -> rusqlite::Result<Option<WrapChannelRow>> {
        self.wrap_reader()
            .query_row(
                "SELECT manifest, serial, registered_at, updated_at FROM wrap_channels WHERE channel = ?1",
                params![&channel.0[..]],
                |r| {
                    Ok(WrapChannelRow {
                        manifest: r.get(0)?,
                        serial: r.get::<_, i64>(1)? as u64,
                        registered_at: r.get::<_, i64>(2)? as u64,
                        updated_at: r.get::<_, i64>(3)? as u64,
                    })
                },
            )
            .optional()
    }

    /// Whether `channel` is registered with the profile `legacy-forward`.
    pub fn is_wrap_channel(&self, channel: &ChannelId) -> rusqlite::Result<bool> {
        is_wrap(&self.wrap_reader(), channel)
    }

    /// The channels of the profile `owner` owns, with their stored manifests, sorted by id.
    pub fn wrap_channels_owned_by(&self, owner: &str) -> rusqlite::Result<Vec<(ChannelId, WrapChannelRow)>> {
        let conn = self.wrap_reader();
        let mut stmt = conn.prepare(
            "SELECT w.channel, w.manifest, w.serial, w.registered_at, w.updated_at FROM wrap_channels w \
             JOIN channels c ON c.channel = w.channel WHERE c.owner = ?1 ORDER BY w.channel",
        )?;
        let rows = stmt
            .query_map(params![owner], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    WrapChannelRow {
                        manifest: r.get(1)?,
                        serial: r.get::<_, i64>(2)? as u64,
                        registered_at: r.get::<_, i64>(3)? as u64,
                        updated_at: r.get::<_, i64>(4)? as u64,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().filter_map(|(c, row)| blob32(c).map(|c| (ChannelId(c), row))).collect())
    }

    /// Store a member together with the grant v2 that makes it one. The caller has verified
    /// the grant against the channel's descriptor and the attestation against the holder key.
    /// `false` if `owner` does not own a channel of the profile with this id.
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_add_member(
        &self,
        channel: &ChannelId,
        owner: &str,
        grant: &SignedChannelGrantV2,
        noise_attestation: &[u8; 64],
        now: u64,
    ) -> rusqlite::Result<bool> {
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        if !owns(&tx, channel, owner)? || !is_wrap(&tx, channel)? {
            return Ok(false);
        }
        write_member(&tx, channel, grant, noise_attestation, None, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// Store an invitation the caller has verified ([`SignedWrapInvitation::verify`]).
    pub fn wrap_put_invitation(
        &self,
        channel: &ChannelId,
        owner: &str,
        invitation: &SignedWrapInvitation,
        label: Option<&str>,
        now: u64,
    ) -> rusqlite::Result<InvitationOutcome> {
        let commit = invitation.invitation.seed_commit;
        let encoded = invitation.encode();
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        if !owns(&tx, channel, owner)? || !is_wrap(&tx, channel)? {
            return Ok(InvitationOutcome::NotOwner);
        }
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT invitation FROM wrap_invitations WHERE channel = ?1 AND seed_commit = ?2",
                params![&channel.0[..], &commit[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            return Ok(if existing == encoded { InvitationOutcome::Unchanged } else { InvitationOutcome::Conflict });
        }
        prune(&tx, now)?;
        let open: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wrap_invitations i WHERE i.channel = ?1 AND i.withdrawn_at IS NULL \
             AND i.redeem_by > ?2 AND NOT EXISTS (SELECT 1 FROM wrap_grants g \
             WHERE g.channel = i.channel AND g.seed_commit = i.seed_commit)",
            params![&channel.0[..], db_time(now)],
            |r| r.get(0),
        )?;
        if open >= MAX_OPEN_INVITATIONS {
            return Ok(InvitationOutcome::TooMany);
        }
        tx.execute(
            "INSERT INTO wrap_invitations (channel, seed_commit, invitation, redeem_by, label, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &channel.0[..],
                &commit[..],
                &encoded,
                db_time(invitation.invitation.redeem_by),
                label,
                db_time(now)
            ],
        )?;
        tx.commit()?;
        Ok(InvitationOutcome::Stored)
    }

    /// Withdraw an invitation: it is no longer served, pending requests for it are rejected
    /// and new ones refused. `None` if not the owner, `Some(false)` if there is no such
    /// invitation. A grant already issued for it is not touched; revoke the member for that.
    pub fn wrap_withdraw_invitation(
        &self,
        channel: &ChannelId,
        owner: &str,
        seed_commit: &[u8; 32],
        now: u64,
    ) -> rusqlite::Result<Option<bool>> {
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        if !owns(&tx, channel, owner)? {
            return Ok(None);
        }
        let n = tx.execute(
            "UPDATE wrap_invitations SET withdrawn_at = COALESCE(withdrawn_at, ?3) \
             WHERE channel = ?1 AND seed_commit = ?2",
            params![&channel.0[..], &seed_commit[..], db_time(now)],
        )?;
        tx.execute(
            "UPDATE wrap_redemptions SET status = 'rejected', reason = 'withdrawn', answered_at = ?3 \
             WHERE channel = ?1 AND seed_commit = ?2 AND status = 'pending'",
            params![&channel.0[..], &seed_commit[..], db_time(now)],
        )?;
        tx.commit()?;
        Ok(Some(n > 0))
    }

    /// The stored invitation for a commitment, unless it was withdrawn.
    pub fn wrap_invitation(&self, channel: &ChannelId, seed_commit: &[u8; 32]) -> rusqlite::Result<Option<Vec<u8>>> {
        self.wrap_reader()
            .query_row(
                "SELECT invitation FROM wrap_invitations WHERE channel = ?1 AND seed_commit = ?2 AND withdrawn_at IS NULL",
                params![&channel.0[..], &seed_commit[..]],
                |r| r.get(0),
            )
            .optional()
    }

    /// Deposit a redemption request. The caller has decoded it and verified the holder's
    /// Noise attestation; this method ties it to a stored invitation and enforces that one
    /// invitation yields one grant.
    pub fn wrap_deposit_redemption(&self, request: &RedeemRequest, now: u64) -> rusqlite::Result<DepositOutcome> {
        let inv = &request.invitation.invitation;
        let channel = inv.channel;
        let commit = inv.seed_commit;
        let encoded = request.encode();
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        let stored: Option<(Vec<u8>, Option<i64>)> = tx
            .query_row(
                "SELECT invitation, withdrawn_at FROM wrap_invitations WHERE channel = ?1 AND seed_commit = ?2",
                params![&channel.0[..], &commit[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((invitation, withdrawn_at)) = stored else {
            return Ok(DepositOutcome::UnknownInvitation);
        };
        // Byte for byte the invitation the owner stored: its hybrid signature was verified
        // when it was stored, so it is not verified again on this unauthenticated path.
        if invitation != request.invitation.encode() {
            return Ok(DepositOutcome::UnknownInvitation);
        }
        // An answer that exists is returned whatever happened to the invitation since.
        let mine: Option<(Vec<u8>, String, Option<String>)> = tx
            .query_row(
                "SELECT request, status, reason FROM wrap_redemptions \
                 WHERE channel = ?1 AND seed_commit = ?2 AND holder = ?3",
                params![&channel.0[..], &commit[..], &request.holder[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((stored_request, status, reason)) = mine {
            if stored_request != encoded {
                return Ok(DepositOutcome::Conflict);
            }
            return Ok(match status.as_str() {
                "issued" => DepositOutcome::Issued,
                "rejected" => DepositOutcome::Rejected(reason),
                _ => DepositOutcome::Pending,
            });
        }
        if withdrawn_at.is_some() {
            return Ok(DepositOutcome::Withdrawn);
        }
        if now >= inv.redeem_by {
            return Ok(DepositOutcome::Expired);
        }
        let redeemed: bool = tx
            .query_row(
                "SELECT 1 FROM wrap_grants WHERE channel = ?1 AND seed_commit = ?2",
                params![&channel.0[..], &commit[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if redeemed {
            return Ok(DepositOutcome::AlreadyRedeemed);
        }
        prune(&tx, now)?;
        let pending_here: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wrap_redemptions WHERE channel = ?1 AND seed_commit = ?2 AND status = 'pending'",
            params![&channel.0[..], &commit[..]],
            |r| r.get(0),
        )?;
        let pending_channel: i64 = tx.query_row(
            "SELECT COUNT(*) FROM wrap_redemptions WHERE channel = ?1 AND status = 'pending'",
            params![&channel.0[..]],
            |r| r.get(0),
        )?;
        if pending_here >= MAX_PENDING_PER_INVITATION || pending_channel >= MAX_PENDING_PER_CHANNEL {
            return Ok(DepositOutcome::TooMany);
        }
        tx.execute(
            "INSERT INTO wrap_redemptions (channel, seed_commit, holder, request, status, created_at) \
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            params![&channel.0[..], &commit[..], &request.holder[..], &encoded, db_time(now)],
        )?;
        tx.commit()?;
        Ok(DepositOutcome::Pending)
    }

    /// The pending redemptions of `channel`, oldest first. `None` if not the owner.
    pub fn wrap_pending_redemptions(
        &self,
        channel: &ChannelId,
        owner: &str,
    ) -> rusqlite::Result<Option<Vec<PendingRedemption>>> {
        let conn = self.wrap_reader();
        if !owns(&conn, channel, owner)? {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT id, request, created_at FROM wrap_redemptions WHERE channel = ?1 AND status = 'pending' \
             ORDER BY id LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![&channel.0[..], MAX_PENDING_PER_CHANNEL], |r| {
                Ok(PendingRedemption { id: r.get(0)?, request: r.get(1)?, created_at: r.get::<_, i64>(2)? as u64 })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(rows))
    }

    /// One redemption's stored request, whatever its state. `None` if not the owner or
    /// there is no such row on this channel.
    pub fn wrap_redemption_request(
        &self,
        channel: &ChannelId,
        owner: &str,
        id: i64,
    ) -> rusqlite::Result<Option<Vec<u8>>> {
        let conn = self.wrap_reader();
        if !owns(&conn, channel, owner)? {
            return Ok(None);
        }
        conn.query_row(
            "SELECT request FROM wrap_redemptions WHERE channel = ?1 AND id = ?2",
            params![&channel.0[..], id],
            |r| r.get(0),
        )
        .optional()
    }

    /// Answer redemption `id` with `grant`. The caller has verified the grant against the
    /// channel's descriptor and against `request` (the bytes it read under this id). In one
    /// transaction: the row is still pending and still holds `request`, no grant exists for
    /// its invitation yet; then the member and its grant are written, the row is marked
    /// issued, and every other pending request for the invitation is rejected.
    pub fn wrap_issue(
        &self,
        channel: &ChannelId,
        owner: &str,
        id: i64,
        request: &RedeemRequest,
        grant: &SignedChannelGrantV2,
        now: u64,
    ) -> rusqlite::Result<AnswerOutcome> {
        let commit = request.invitation.invitation.seed_commit;
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        if !owns(&tx, channel, owner)? || !is_wrap(&tx, channel)? {
            return Ok(AnswerOutcome::NotOwner);
        }
        let row: Option<(Vec<u8>, String)> = tx
            .query_row(
                "SELECT request, status FROM wrap_redemptions WHERE channel = ?1 AND id = ?2",
                params![&channel.0[..], id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stored, status)) = row else {
            return Ok(AnswerOutcome::NotFound);
        };
        if stored != request.encode() {
            return Ok(AnswerOutcome::Changed);
        }
        if status != "pending" {
            return Ok(AnswerOutcome::NotPending);
        }
        let redeemed: bool = tx
            .query_row(
                "SELECT 1 FROM wrap_grants WHERE channel = ?1 AND seed_commit = ?2",
                params![&channel.0[..], &commit[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if redeemed {
            return Ok(AnswerOutcome::AlreadyRedeemed);
        }
        write_member(&tx, channel, grant, &request.noise_attestation, Some(&commit), now)?;
        tx.execute(
            "UPDATE wrap_redemptions SET status = 'issued', answered_at = ?3 WHERE channel = ?1 AND id = ?2",
            params![&channel.0[..], id, db_time(now)],
        )?;
        tx.execute(
            "UPDATE wrap_redemptions SET status = 'rejected', reason = 'superseded', answered_at = ?3 \
             WHERE channel = ?1 AND seed_commit = ?2 AND status = 'pending'",
            params![&channel.0[..], &commit[..], db_time(now)],
        )?;
        tx.commit()?;
        Ok(AnswerOutcome::Done)
    }

    /// Reject redemption `id`. `reason` is a short token for the requester.
    pub fn wrap_reject(
        &self,
        channel: &ChannelId,
        owner: &str,
        id: i64,
        reason: &str,
        now: u64,
    ) -> rusqlite::Result<AnswerOutcome> {
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        if !owns(&tx, channel, owner)? {
            return Ok(AnswerOutcome::NotOwner);
        }
        let status: Option<String> = tx
            .query_row(
                "SELECT status FROM wrap_redemptions WHERE channel = ?1 AND id = ?2",
                params![&channel.0[..], id],
                |r| r.get(0),
            )
            .optional()?;
        match status.as_deref() {
            None => return Ok(AnswerOutcome::NotFound),
            Some("pending") => {}
            Some(_) => return Ok(AnswerOutcome::NotPending),
        }
        tx.execute(
            "UPDATE wrap_redemptions SET status = 'rejected', reason = ?3, answered_at = ?4 \
             WHERE channel = ?1 AND id = ?2",
            params![&channel.0[..], id, reason, db_time(now)],
        )?;
        tx.commit()?;
        Ok(AnswerOutcome::Done)
    }

    /// The answer to the redemption `holder` deposited for `seed_commit`, if there is one.
    pub fn wrap_redemption_status(
        &self,
        channel: &ChannelId,
        seed_commit: &[u8; 32],
        holder: &[u8; 32],
    ) -> rusqlite::Result<Option<RedemptionStatus>> {
        let conn = self.wrap_reader();
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT status, reason FROM wrap_redemptions WHERE channel = ?1 AND seed_commit = ?2 AND holder = ?3",
                params![&channel.0[..], &seed_commit[..], &holder[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((status, reason)) = row else {
            return Ok(None);
        };
        Ok(Some(match status.as_str() {
            "issued" => {
                // The grant is handed out only while the holder is a member: a removed
                // member does not get its grant back from here.
                let grant: Option<Vec<u8>> = conn
                    .query_row(
                        "SELECT g.grant_bytes FROM wrap_grants g JOIN channel_members m \
                         ON m.channel = g.channel AND m.holder = g.holder \
                         WHERE g.channel = ?1 AND g.holder = ?2 AND g.seed_commit = ?3",
                        params![&channel.0[..], &holder[..], &seed_commit[..]],
                        |r| r.get(0),
                    )
                    .optional()?;
                match grant {
                    Some(g) => RedemptionStatus::Issued(g),
                    None => RedemptionStatus::Revoked,
                }
            }
            "rejected" => RedemptionStatus::Rejected(reason),
            _ => RedemptionStatus::Pending,
        }))
    }

    /// Store a member's status report. The caller has verified its signature and its time.
    pub fn wrap_put_report(
        &self,
        report: &SignedWrapStatusReport,
        received_at: u64,
    ) -> rusqlite::Result<ReportOutcome> {
        let r = &report.report;
        let mut guard = self.wrap_writer();
        let tx = write_tx(&mut guard)?;
        let member: bool = tx
            .query_row(
                "SELECT 1 FROM channel_members m JOIN wrap_channels w ON w.channel = m.channel \
                 WHERE m.channel = ?1 AND m.holder = ?2",
                params![&r.channel.0[..], &r.holder[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !member {
            return Ok(ReportOutcome::NotMember);
        }
        let last: Option<i64> = tx
            .query_row(
                "SELECT reported_at FROM wrap_status_reports WHERE channel = ?1 AND holder = ?2",
                params![&r.channel.0[..], &r.holder[..]],
                |row| row.get(0),
            )
            .optional()?;
        if last.is_some_and(|last| db_time(r.reported_at) <= last) {
            return Ok(ReportOutcome::Stale);
        }
        tx.execute(
            "INSERT OR REPLACE INTO wrap_status_reports (channel, holder, report, reported_at, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&r.channel.0[..], &r.holder[..], &report.encode(), db_time(r.reported_at), db_time(received_at)],
        )?;
        tx.commit()?;
        Ok(ReportOutcome::Stored)
    }

    /// The members of a channel of the profile, with grant and latest report. `None` if not
    /// the owner or not a channel of the profile.
    pub fn wrap_members(&self, channel: &ChannelId, owner: &str) -> rusqlite::Result<Option<Vec<WrapMemberRow>>> {
        let conn = self.wrap_reader();
        if !owns(&conn, channel, owner)? || !is_wrap(&conn, channel)? {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT m.holder, m.noise_pubkey, g.grant_digest, g.expires_at, g.issued_at, i.label, s.report, s.received_at \
             FROM channel_members m \
             LEFT JOIN wrap_grants g ON g.channel = m.channel AND g.holder = m.holder \
             LEFT JOIN wrap_invitations i ON i.channel = g.channel AND i.seed_commit = g.seed_commit \
             LEFT JOIN wrap_status_reports s ON s.channel = m.channel AND s.holder = m.holder \
             WHERE m.channel = ?1 ORDER BY m.holder",
        )?;
        let rows = stmt
            .query_map(params![&channel.0[..]], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(
            rows.into_iter()
                .filter_map(|(holder, noise, digest, expires, issued, label, report, received)| {
                    Some(WrapMemberRow {
                        holder: blob32(holder)?,
                        noise_pubkey: noise.and_then(blob32),
                        grant_digest: digest.and_then(blob32),
                        grant_expires_at: expires.map(|v| v as u64),
                        issued_at: issued.map(|v| v as u64),
                        label,
                        report: report.zip(received.map(|v| v as u64)),
                    })
                })
                .collect(),
        ))
    }

    /// The open invitations of a channel (not withdrawn, not expired, not redeemed), newest
    /// first. `None` if not the owner.
    pub fn wrap_open_invitations(
        &self,
        channel: &ChannelId,
        owner: &str,
        now: u64,
    ) -> rusqlite::Result<Option<Vec<OpenInvitationRow>>> {
        let conn = self.wrap_reader();
        if !owns(&conn, channel, owner)? {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT i.seed_commit, i.label, i.redeem_by, \
             (SELECT COUNT(*) FROM wrap_redemptions r WHERE r.channel = i.channel \
              AND r.seed_commit = i.seed_commit AND r.status = 'pending') \
             FROM wrap_invitations i WHERE i.channel = ?1 AND i.withdrawn_at IS NULL AND i.redeem_by > ?2 \
             AND NOT EXISTS (SELECT 1 FROM wrap_grants g WHERE g.channel = i.channel AND g.seed_commit = i.seed_commit) \
             ORDER BY i.created_at DESC, i.seed_commit",
        )?;
        let rows = stmt
            .query_map(params![&channel.0[..], db_time(now)], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(
            rows.into_iter()
                .filter_map(|(commit, label, redeem_by, pending)| {
                    Some(OpenInvitationRow { seed_commit: blob32(commit)?, label, redeem_by: redeem_by as u64, pending })
                })
                .collect(),
        ))
    }

    /// Revoke a member of a channel of the profile: its grant goes on the revocation list
    /// (the edge cuts a running relay leg, both ends end the session at their next recheck),
    /// then the member is removed (new joins are refused). `None` if not the owner or not a
    /// channel of the profile; `Some(digest)` names the revoked grant, if the member had one.
    ///
    /// The two steps are separate writes on purpose and in this order: each is idempotent,
    /// and after the first alone the grant is already dead.
    pub fn wrap_revoke_member(
        &self,
        channel: &ChannelId,
        owner: &str,
        holder: &[u8; 32],
        now: u64,
    ) -> rusqlite::Result<Option<Option<[u8; 32]>>> {
        let grant: Option<(Vec<u8>, i64)> = {
            let conn = self.wrap_reader();
            if !owns(&conn, channel, owner)? || !is_wrap(&conn, channel)? {
                return Ok(None);
            }
            conn.query_row(
                "SELECT grant_digest, expires_at FROM wrap_grants WHERE channel = ?1 AND holder = ?2",
                params![&channel.0[..], &holder[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
        };
        let digest = grant.as_ref().and_then(|(d, _)| blob32(d.clone()));
        if let (Some(digest), Some((_, expires_at))) = (digest, grant.as_ref()) {
            self.revoke_grant(channel, &digest, u64::try_from(*expires_at).unwrap_or(u64::MAX), now)?;
        }
        // `false` here can only mean the ownership changed since the check above.
        if !self.remove_member(channel, owner, holder)? {
            return Ok(None);
        }
        self.wrap_writer().execute(
            "DELETE FROM wrap_status_reports WHERE channel = ?1 AND holder = ?2",
            params![&channel.0[..], &holder[..]],
        )?;
        Ok(Some(digest))
    }
}

/// A revoked grant whose expiry the control plane does not know (it never stored the grant)
/// stays on the edge's revocation list this long. Longer than any grant `expose` issues.
const UNKNOWN_GRANT_REVOCATION_SECS: u64 = 400 * 24 * 3600;

/// Result of storing a revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationsOutcome {
    /// Stored; this many digests were new to the edge's revocation list.
    Stored(usize),
    /// A list signed later is already stored; nothing changed.
    Stale,
    /// Not the owner, or not a channel of the profile.
    NotOwner,
}

impl SqliteChannelStore {
    /// Store the operator-signed revocation list of a channel and apply it: every digest goes
    /// on the edge's revocation list (the edge cuts a running relay leg at its next sweep),
    /// and a member whose current grant is on the list is removed (new joins are refused).
    ///
    /// The caller has verified the operator's signature (`RevocationList::verify_signature`);
    /// `bytes` is the signed wire form that members fetch and verify themselves. A list never
    /// replaces one signed later, so an old list cannot be played back to this route.
    pub fn wrap_put_revocations(
        &self,
        channel: &ChannelId,
        owner: &str,
        list: &RevocationList,
        bytes: &[u8],
        now: u64,
    ) -> rusqlite::Result<RevocationsOutcome> {
        let known: Vec<(Vec<u8>, Vec<u8>, i64)> = {
            let conn = self.wrap_reader();
            if !owns(&conn, channel, owner)? || !is_wrap(&conn, channel)? {
                return Ok(RevocationsOutcome::NotOwner);
            }
            let stored: Option<i64> = conn
                .query_row(
                    "SELECT issued_at FROM wrap_revocations WHERE channel = ?1",
                    params![&channel.0[..]],
                    |r| r.get(0),
                )
                .optional()?;
            if stored.is_some_and(|s| s > db_time(list.issued_at)) {
                return Ok(RevocationsOutcome::Stale);
            }
            let mut stmt =
                conn.prepare("SELECT holder, grant_digest, expires_at FROM wrap_grants WHERE channel = ?1")?;
            let rows = stmt.query_map(params![&channel.0[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut fresh = 0usize;
        for digest in &list.digests {
            let member = known.iter().find(|(_, d, _)| d[..] == digest[..]);
            let expires_at = member
                .map(|(_, _, e)| u64::try_from(*e).unwrap_or(u64::MAX))
                .unwrap_or_else(|| now.saturating_add(UNKNOWN_GRANT_REVOCATION_SECS));
            if self.revoke_grant(channel, digest, expires_at, now)? == Some(true) && expires_at > now {
                fresh += 1;
            }
            if let Some(holder) = member.and_then(|(h, _, _)| blob32(h.clone())) {
                if !self.remove_member(channel, owner, &holder)? {
                    return Ok(RevocationsOutcome::NotOwner);
                }
                self.wrap_writer().execute(
                    "DELETE FROM wrap_status_reports WHERE channel = ?1 AND holder = ?2",
                    params![&channel.0[..], &holder[..]],
                )?;
            }
        }
        self.wrap_writer().execute(
            "INSERT INTO wrap_revocations (channel, list, issued_at, updated_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(channel) DO UPDATE SET list = excluded.list, issued_at = excluded.issued_at, \
             updated_at = excluded.updated_at WHERE excluded.issued_at >= wrap_revocations.issued_at",
            params![&channel.0[..], bytes, db_time(list.issued_at), db_time(now)],
        )?;
        Ok(RevocationsOutcome::Stored(fresh))
    }

    /// The stored revocation list of `channel` and when the operator signed it.
    pub fn wrap_revocations(&self, channel: &ChannelId) -> rusqlite::Result<Option<(Vec<u8>, u64)>> {
        self.wrap_reader()
            .query_row(
                "SELECT list, issued_at FROM wrap_revocations WHERE channel = ?1",
                params![&channel.0[..]],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .optional()
    }
}

/// Write a member row and its grant. Same statement as `SqliteChannelStore::add_member` for
/// the member; the grant replaces an earlier one of the same holder.
fn write_member(
    tx: &Connection,
    channel: &ChannelId,
    grant: &SignedChannelGrantV2,
    noise_attestation: &[u8; 64],
    seed_commit: Option<&[u8; 32]>,
    now: u64,
) -> rusqlite::Result<()> {
    let holder = &grant.grant.base.holder;
    tx.execute(
        "INSERT OR REPLACE INTO channel_members (channel, holder, noise_pubkey, noise_attestation) \
         VALUES (?1, ?2, ?3, ?4)",
        params![&channel.0[..], &holder[..], &grant.grant.noise_pubkey[..], &noise_attestation[..]],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO wrap_grants (channel, holder, grant_bytes, grant_digest, expires_at, issued_at, seed_commit) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            &channel.0[..],
            &holder[..],
            &grant.encode(),
            &grant.digest()[..],
            db_time(grant.grant.base.expires_at),
            db_time(now),
            seed_commit.map(|c| &c[..])
        ],
    )?;
    Ok(())
}

/// Drop rows that no longer matter: answered or abandoned redemptions and dead invitations,
/// [`RETAIN_SECS`] after the fact. Runs inside the writes that add rows, so the tables stay
/// bounded without a separate job.
/// The transaction of a method that reads and then writes. It takes the write lock at once
/// (`BEGIN IMMEDIATE`). Every store of the control plane has a connection of its own to the
/// same file; a deferred transaction that has read and then finds another connection's commit
/// in between cannot be upgraded, and SQLite fails it at once with "database is locked"
/// without waiting for `busy_timeout`. That made a provider's upload answer 500 whenever the
/// control plane wrote anything else at that moment.
fn write_tx(conn: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
}

fn prune(tx: &Connection, now: u64) -> rusqlite::Result<()> {
    let cutoff = db_time(now.saturating_sub(RETAIN_SECS));
    tx.execute(
        "DELETE FROM wrap_redemptions WHERE status != 'issued' AND COALESCE(answered_at, created_at) < ?1",
        params![cutoff],
    )?;
    tx.execute(
        "DELETE FROM wrap_invitations WHERE (redeem_by < ?1 OR (withdrawn_at IS NOT NULL AND withdrawn_at < ?1)) \
         AND NOT EXISTS (SELECT 1 FROM wrap_grants g WHERE g.channel = wrap_invitations.channel \
         AND g.seed_commit = wrap_invitations.seed_commit)",
        params![cutoff],
    )?;
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

type ApiError = (StatusCode, String);

fn bad(msg: &str) -> ApiError {
    (StatusCode::BAD_REQUEST, msg.to_string())
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn channel_of(hex32: &str) -> Result<ChannelId, ApiError> {
    hex::decode_32(hex32).map(ChannelId).ok_or_else(|| bad("malformed channel"))
}

fn bytes_of(field: &str, value: &str) -> Result<Vec<u8>, ApiError> {
    hex::decode(value.trim()).ok_or_else(|| bad(&format!("{field} is not hex")))
}

/// The manifest of a channel of the profile, decoded. `404` if the channel is not one.
fn manifest_of(channels: &SqliteChannelStore, channel: &ChannelId) -> Result<WrapManifest, ApiError> {
    let row = channels
        .wrap_channel(channel)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "not a legacy-forward channel".to_string()))?;
    WrapManifest::decode(&row.manifest).map_err(internal)
}

/// State of the owner routes: the same three things every `/me/channels` route needs.
#[derive(Clone)]
pub struct WrapOwnerState {
    channels: Arc<SqliteChannelStore>,
    verifier: OidcVerifierHandle,
    session_key: Arc<[u8]>,
    ledger: Arc<SqliteLedger>,
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
}

impl WrapOwnerState {
    fn owner(&self, headers: &HeaderMap) -> Result<String, ApiError> {
        crate::service::subject_of_channel(&self.session_key, &self.verifier, headers)
    }

    fn audit(&self, owner: &str, action: &str, channel_hex: &str, detail: &str) {
        if let Some(audit) = &self.audit {
            let _ = audit.record(owner, action, Some(channel_hex), Some(detail));
        }
    }
}

/// The owner routes (`/me/wrap/...`).
pub fn wrap_owner_router(
    channels: Arc<SqliteChannelStore>,
    verifier: OidcVerifierHandle,
    session_key: Arc<[u8]>,
    ledger: Arc<SqliteLedger>,
    audit: Option<Arc<crate::audit_log::SqliteAuditLog>>,
) -> Router {
    Router::new()
        .route("/me/wrap/channels", post(register_channel).get(list_channels))
        .route("/me/wrap/channels/:channel/members", post(add_member).get(list_members))
        .route("/me/wrap/channels/:channel/members/:holder/revoke", post(revoke_member))
        .route("/me/wrap/channels/:channel/invitations", post(put_invitation))
        .route("/me/wrap/channels/:channel/invitations/:commit/withdraw", post(withdraw_invitation))
        .route("/me/wrap/channels/:channel/redemptions", get(pending_redemptions))
        .route("/me/wrap/channels/:channel/redemptions/:id/grant", post(answer_grant))
        .route("/me/wrap/channels/:channel/redemptions/:id/reject", post(answer_reject))
        .route("/me/wrap/channels/:channel/revocations", post(put_revocations))
        .with_state(WrapOwnerState { channels, verifier, session_key, ledger, audit })
}

/// The public routes (`/wrap/v1/...`). The two `POST`s write rows without an account; they
/// are on the control plane's per-address write limit (`service::UNAUTH_WRITE_PATHS`).
pub fn wrap_public_router(channels: Arc<SqliteChannelStore>) -> Router {
    Router::new()
        .route("/wrap/v1/channels/:channel/manifest", get(public_manifest))
        .route("/wrap/v1/channels/:channel/invitations/:commit", get(public_invitation))
        .route(PUBLIC_REDEMPTIONS_PATH, post(public_deposit))
        .route("/wrap/v1/channels/:channel/redemptions/:commit/:holder", get(public_redemption_status))
        .route(PUBLIC_STATUS_PATH, post(public_report))
        .route("/wrap/v1/channels/:channel/revocations", get(public_revocations))
        .with_state(channels)
}

/// `POST` path for depositing a redemption.
pub(crate) const PUBLIC_REDEMPTIONS_PATH: &str = "/wrap/v1/redemptions";
/// `POST` path for a status report.
pub(crate) const PUBLIC_STATUS_PATH: &str = "/wrap/v1/status";

#[derive(Deserialize)]
struct ManifestReq {
    manifest: String,
}

#[derive(Serialize, Deserialize)]
struct RegisterResp {
    channel: String,
    serial: u64,
    /// `registered`, `unchanged` or `updated`.
    outcome: String,
    fingerprint: String,
}

fn manifest_error_status(e: ManifestError) -> ApiError {
    (StatusCode::BAD_REQUEST, format!("manifest rejected: {e}"))
}

async fn register_channel(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Json(req): Json<ManifestReq>,
) -> Result<Json<RegisterResp>, ApiError> {
    let owner = state.owner(&headers)?;
    let manifest = WrapManifest::decode(&bytes_of("manifest", &req.manifest)?).map_err(manifest_error_status)?;
    // Self-certifying: the id is whatever the descriptor hashes to. A manifest that names
    // another operator, another policy or another CA list is simply another channel.
    let channel = manifest.descriptor.channel_id();
    manifest.verify(&channel, None).map_err(manifest_error_status)?;
    let account = state.ledger.account_for_subject(&owner).map_err(internal)?;
    let max = state.ledger.max_channels(&account).map_err(internal)?;
    let channel_hex = hex::encode(&channel.0);
    let outcome = match state.channels.wrap_register(&manifest, &owner, max, unix_now()).map_err(internal)? {
        WrapRegisterOutcome::Registered => {
            state.audit(
                &owner,
                "wrap_channel_registered",
                &channel_hex,
                &format!("operator={} serial={}", hex::encode(manifest.descriptor.operator.ed25519()), manifest.body.serial),
            );
            "registered"
        }
        WrapRegisterOutcome::Unchanged => "unchanged",
        WrapRegisterOutcome::Updated => {
            state.audit(&owner, "wrap_manifest_updated", &channel_hex, &format!("serial={}", manifest.body.serial));
            "updated"
        }
        WrapRegisterOutcome::OwnedByAnother => {
            return Err((StatusCode::FORBIDDEN, "channel owned by another subject".to_string()))
        }
        WrapRegisterOutcome::OverLimit => {
            return Err((
                StatusCode::FORBIDDEN,
                "the Standard tier includes 100 channels per account; ask the operator to raise your account's limit"
                    .to_string(),
            ))
        }
        WrapRegisterOutcome::OperatorMismatch => {
            return Err((
                StatusCode::CONFLICT,
                "this channel id is registered with an operator key its descriptor does not name".to_string(),
            ))
        }
        WrapRegisterOutcome::Rollback => {
            return Err((StatusCode::CONFLICT, "manifest serial is older than the stored one".to_string()))
        }
        WrapRegisterOutcome::SerialReused => {
            return Err((StatusCode::CONFLICT, "manifest reuses the stored serial with different content".to_string()))
        }
    };
    Ok(Json(RegisterResp {
        fingerprint: short_fingerprint(&channel),
        channel: channel_hex,
        serial: manifest.body.serial,
        outcome: outcome.to_string(),
    }))
}

#[derive(Serialize, Deserialize)]
struct ChannelView {
    channel: String,
    fingerprint: String,
    serial: u64,
}

#[derive(Serialize, Deserialize)]
struct ChannelsResp {
    channels: Vec<ChannelView>,
}

async fn list_channels(State(state): State<WrapOwnerState>, headers: HeaderMap) -> Result<Json<ChannelsResp>, ApiError> {
    let owner = state.owner(&headers)?;
    let channels = state
        .channels
        .wrap_channels_owned_by(&owner)
        .map_err(internal)?
        .into_iter()
        .map(|(c, row)| ChannelView { fingerprint: short_fingerprint(&c), channel: hex::encode(&c.0), serial: row.serial })
        .collect();
    Ok(Json(ChannelsResp { channels }))
}

/// Decode `grant_hex` as a grant v2 of `channel` and verify it the way `wrap` will: signed
/// by the operator in the channel's descriptor, naming exactly this holder and these two
/// handshake keys, not expired. A grant v1 is refused.
fn verified_grant(
    manifest: &WrapManifest,
    grant_hex: &str,
    expect: Option<(&[u8; 32], &[u8; 32], &ct_common::ctwrap::mlkem::MlKemPublicKey)>,
    now: u64,
) -> Result<SignedChannelGrantV2, ApiError> {
    let bytes = bytes_of("grant", grant_hex)?;
    let grant = match GrantAny::decode(&bytes) {
        Ok(GrantAny::V2(g)) => g,
        Ok(GrantAny::V1(_)) => return Err(bad("a legacy-forward channel takes a grant v2, this is a grant v1")),
        Err(e) => return Err(bad(&format!("grant rejected: {e}"))),
    };
    let (holder, noise, mlkem) =
        expect.unwrap_or((&grant.grant.base.holder, &grant.grant.noise_pubkey, &grant.grant.holder_mlkem));
    verify_grant_for_wrap_channel(&manifest.descriptor, &bytes, holder, noise, mlkem, now)
        .map_err(|e| bad(&format!("grant rejected: {e}")))
}

#[derive(Deserialize)]
struct AddMemberReq {
    grant: String,
    noise_attestation: String,
}

async fn add_member(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Json(req): Json<AddMemberReq>,
) -> Result<StatusCode, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    // Ownership first, so a stranger learns nothing about the channel from the errors below.
    if state.channels.wrap_members(&channel, &owner).map_err(internal)?.is_none() {
        return Err((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()));
    }
    let manifest = manifest_of(&state.channels, &channel)?;
    let grant = verified_grant(&manifest, &req.grant, None, unix_now())?;
    let attestation =
        crate::service::hex_decode_64(req.noise_attestation.trim()).ok_or_else(|| bad("malformed noise_attestation"))?;
    if !verify_member_noise_attestation(&channel, &grant.grant.base.holder, &grant.grant.noise_pubkey, &attestation) {
        return Err(bad("noise_attestation does not verify against the holder key"));
    }
    if !state.channels.wrap_add_member(&channel, &owner, &grant, &attestation, unix_now()).map_err(internal)? {
        return Err((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()));
    }
    state.audit(
        &owner,
        "wrap_member_added",
        &channel_hex,
        &format!("holder={} grant={}", hex::encode(&grant.grant.base.holder), hex::encode(&grant.digest())),
    );
    Ok(StatusCode::OK)
}

/// One member, as `GET /me/wrap/channels/:channel/members` returns it.
#[derive(Serialize, Deserialize)]
pub struct MemberView {
    /// Holder key.
    pub holder: String,
    /// Registered Noise key.
    pub noise_pubkey: Option<String>,
    /// Digest of the member's grant v2.
    pub grant_digest: Option<String>,
    /// Its expiry.
    pub grant_expires_at: Option<u64>,
    /// When it was stored.
    pub issued_at: Option<u64>,
    /// Label of the invitation the member redeemed.
    pub label: Option<String>,
    /// What the member last reported about itself. Self-reported.
    pub reported: Option<ReportView>,
}

/// A member's latest status report. Every field is what the member says about itself.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReportView {
    /// `expose` or `wrap`.
    pub role: String,
    /// End-to-end suite the member runs (`ct-e2e/1`), or `unknown (<id>)`.
    pub suite: String,
    /// `hybrid`, `classical` or `unknown`: the member's hop to the edge.
    pub hop: String,
    /// Edge certificate checked against the manifest's CA list.
    pub edge_ca_pinned: bool,
    /// Revocation checks in `require` mode.
    pub revocation_required: bool,
    /// End-to-end sessions up.
    pub sessions: u32,
    /// Start of the most recent session; 0 if none.
    pub last_session_at: u64,
    /// When the member made the report.
    pub reported_at: u64,
    /// When the control plane received it.
    pub received_at: u64,
    /// The member's agent version.
    pub agent_version: String,
}

pub(crate) fn report_view(encoded: &[u8], received_at: u64) -> Option<ReportView> {
    let r = SignedWrapStatusReport::decode(encoded).ok()?.report;
    Some(ReportView {
        role: r.role.label().to_string(),
        suite: if r.suite == ct_common::ctwrap::e2e::SUITE_ID_E2E1 {
            ct_common::ctwrap::e2e::SUITE_NAME.to_string()
        } else {
            format!("unknown ({})", r.suite)
        },
        hop: r.hop.label().to_string(),
        edge_ca_pinned: r.edge_ca_pinned,
        revocation_required: r.revocation_required,
        sessions: r.sessions,
        last_session_at: r.last_session_at,
        reported_at: r.reported_at,
        received_at,
        agent_version: r.agent_version,
    })
}

#[derive(Serialize, Deserialize)]
struct MembersResp {
    members: Vec<MemberView>,
}

async fn list_members(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
) -> Result<Json<MembersResp>, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let rows = state
        .channels
        .wrap_members(&channel, &owner)
        .map_err(internal)?
        .ok_or((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()))?;
    Ok(Json(MembersResp {
        members: rows
            .into_iter()
            .map(|m| MemberView {
                holder: hex::encode(&m.holder),
                noise_pubkey: m.noise_pubkey.map(|n| hex::encode(&n)),
                grant_digest: m.grant_digest.map(|d| hex::encode(&d)),
                grant_expires_at: m.grant_expires_at,
                issued_at: m.issued_at,
                label: m.label,
                reported: m.report.and_then(|(bytes, at)| report_view(&bytes, at)),
            })
            .collect(),
    }))
}

#[derive(Serialize, Deserialize)]
struct RevokeResp {
    /// Digest of the grant that went on the revocation list, if the member had one.
    revoked_grant: Option<String>,
}

async fn revoke_member(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path((channel_hex, holder_hex)): Path<(String, String)>,
) -> Result<Json<RevokeResp>, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let holder = hex::decode_32(&holder_hex).ok_or_else(|| bad("malformed holder"))?;
    let digest = state
        .channels
        .wrap_revoke_member(&channel, &owner, &holder, unix_now())
        .map_err(internal)?
        .ok_or((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()))?;
    state.audit(
        &owner,
        "wrap_member_revoked",
        &channel_hex,
        &format!("holder={holder_hex} grant={}", digest.map(|d| hex::encode(&d)).unwrap_or_else(|| "none".into())),
    );
    Ok(Json(RevokeResp { revoked_grant: digest.map(|d| hex::encode(&d)) }))
}

#[derive(Deserialize)]
struct InvitationReq {
    invitation: String,
    #[serde(default)]
    label: Option<String>,
}

fn clean_label(label: Option<String>) -> Result<Option<String>, ApiError> {
    match label.map(|l| l.trim().to_string()).filter(|l| !l.is_empty()) {
        None => Ok(None),
        Some(l) if l.chars().count() <= MAX_LABEL && !l.chars().any(char::is_control) => Ok(Some(l)),
        Some(_) => Err(bad("label too long or contains control characters")),
    }
}

async fn put_invitation(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Json(req): Json<InvitationReq>,
) -> Result<StatusCode, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    if state.channels.wrap_members(&channel, &owner).map_err(internal)?.is_none() {
        return Err((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()));
    }
    let manifest = manifest_of(&state.channels, &channel)?;
    let invitation = SignedWrapInvitation::decode(&bytes_of("invitation", &req.invitation)?)
        .map_err(|e| bad(&format!("invitation rejected: {e}")))?;
    let now = unix_now();
    invitation.verify(&manifest.descriptor, now).map_err(|e| bad(&format!("invitation rejected: {e}")))?;
    let label = clean_label(req.label)?;
    match state.channels.wrap_put_invitation(&channel, &owner, &invitation, label.as_deref(), now).map_err(internal)? {
        InvitationOutcome::Stored | InvitationOutcome::Unchanged => Ok(StatusCode::OK),
        InvitationOutcome::NotOwner => {
            Err((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()))
        }
        InvitationOutcome::Conflict => {
            Err((StatusCode::CONFLICT, "another invitation is stored under this commitment".to_string()))
        }
        InvitationOutcome::TooMany => {
            Err((StatusCode::TOO_MANY_REQUESTS, "too many open invitations on this channel".to_string()))
        }
    }
}

async fn withdraw_invitation(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path((channel_hex, commit_hex)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let commit = hex::decode_32(&commit_hex).ok_or_else(|| bad("malformed commitment"))?;
    match state.channels.wrap_withdraw_invitation(&channel, &owner, &commit, unix_now()).map_err(internal)? {
        Some(true) => {
            state.audit(&owner, "wrap_invitation_withdrawn", &channel_hex, &format!("commit={commit_hex}"));
            Ok(StatusCode::OK)
        }
        Some(false) => Err((StatusCode::NOT_FOUND, "no such invitation".to_string())),
        None => Err((StatusCode::FORBIDDEN, "not the channel owner".to_string())),
    }
}

#[derive(Serialize, Deserialize)]
struct PendingView {
    id: i64,
    request: String,
    created_at: u64,
}

#[derive(Serialize, Deserialize)]
struct PendingResp {
    redemptions: Vec<PendingView>,
}

async fn pending_redemptions(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
) -> Result<Json<PendingResp>, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let rows = state
        .channels
        .wrap_pending_redemptions(&channel, &owner)
        .map_err(internal)?
        .ok_or((StatusCode::FORBIDDEN, "not the channel owner".to_string()))?;
    Ok(Json(PendingResp {
        redemptions: rows
            .into_iter()
            .map(|r| PendingView { id: r.id, request: hex::encode(&r.request), created_at: r.created_at })
            .collect(),
    }))
}

fn answer_status(outcome: AnswerOutcome) -> Result<StatusCode, ApiError> {
    match outcome {
        AnswerOutcome::Done => Ok(StatusCode::OK),
        AnswerOutcome::NotOwner => Err((StatusCode::FORBIDDEN, "not the channel owner".to_string())),
        AnswerOutcome::NotFound => Err((StatusCode::NOT_FOUND, "no such redemption".to_string())),
        AnswerOutcome::NotPending => Err((StatusCode::CONFLICT, "this redemption was answered already".to_string())),
        AnswerOutcome::Changed => Err((StatusCode::CONFLICT, "the redemption changed; collect it again".to_string())),
        AnswerOutcome::AlreadyRedeemed => {
            Err((StatusCode::CONFLICT, "the invitation was redeemed by another holder".to_string()))
        }
    }
}

#[derive(Deserialize)]
struct GrantReq {
    grant: String,
}

async fn answer_grant(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path((channel_hex, id)): Path<(String, i64)>,
    Json(req): Json<GrantReq>,
) -> Result<StatusCode, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let stored = state
        .channels
        .wrap_redemption_request(&channel, &owner, id)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no such redemption".to_string()))?;
    let request = RedeemRequest::decode(&stored).map_err(internal)?;
    let manifest = manifest_of(&state.channels, &channel)?;
    let now = unix_now();
    // The grant must name exactly the holder, the Noise key and the ML-KEM key of the
    // request it answers. A grant for other keys is not an answer to this request.
    let grant = verified_grant(
        &manifest,
        &req.grant,
        Some((&request.holder, &request.noise_pubkey, &request.holder_mlkem)),
        now,
    )?;
    let outcome = state.channels.wrap_issue(&channel, &owner, id, &request, &grant, now).map_err(internal)?;
    if outcome == AnswerOutcome::Done {
        state.audit(
            &owner,
            "wrap_grant_issued",
            &channel_hex,
            &format!("holder={} grant={}", hex::encode(&request.holder), hex::encode(&grant.digest())),
        );
    }
    answer_status(outcome)
}

#[derive(Deserialize)]
struct RejectReq {
    reason: String,
}

fn reason_ok(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= MAX_REASON
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

async fn answer_reject(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path((channel_hex, id)): Path<(String, i64)>,
    Json(req): Json<RejectReq>,
) -> Result<StatusCode, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    if !reason_ok(&req.reason) {
        return Err(bad("reason must be a short token of a-z, 0-9 and -"));
    }
    answer_status(state.channels.wrap_reject(&channel, &owner, id, &req.reason, unix_now()).map_err(internal)?)
}

#[derive(Serialize, Deserialize)]
struct RevocationsBody {
    /// The operator-signed list (`ct_common::ctwrap::revocation`), hex.
    revocations: String,
    /// When the operator signed it. Informational in a request: the signed bytes decide.
    #[serde(default)]
    issued_at: u64,
}

#[derive(Serialize, Deserialize)]
struct RevocationsStored {
    issued_at: u64,
    /// Digests that were new to the edge's revocation list.
    newly_revoked: usize,
}

async fn put_revocations(
    State(state): State<WrapOwnerState>,
    headers: HeaderMap,
    Path(channel_hex): Path<String>,
    Json(req): Json<RevocationsBody>,
) -> Result<Json<RevocationsStored>, ApiError> {
    let owner = state.owner(&headers)?;
    let channel = channel_of(&channel_hex)?;
    let bytes = bytes_of("revocations", &req.revocations)?;
    let manifest = manifest_of(&state.channels, &channel)?;
    // The authority for a revocation is the operator's signature, not the account: an owner
    // session alone (a stolen cookie, the portal) cannot make up a list.
    let list = RevocationList::verify_signature(&manifest.descriptor, &bytes).map_err(|e| bad(&e.to_string()))?;
    let now = unix_now();
    if list.issued_at > now.saturating_add(ct_common::ctwrap::revocation::MAX_FUTURE_SECS) {
        return Err(bad("revocation list: signed in the future"));
    }
    match state.channels.wrap_put_revocations(&channel, &owner, &list, &bytes, now).map_err(internal)? {
        RevocationsOutcome::Stored(fresh) => {
            if fresh > 0 {
                state.audit(&owner, "wrap_revocations_applied", &channel_hex, &format!("newly_revoked={fresh}"));
            }
            Ok(Json(RevocationsStored { issued_at: list.issued_at, newly_revoked: fresh }))
        }
        RevocationsOutcome::Stale => Err((StatusCode::CONFLICT, "a later revocation list is stored".to_string())),
        RevocationsOutcome::NotOwner => {
            Err((StatusCode::FORBIDDEN, "not the owner of a legacy-forward channel with this id".to_string()))
        }
    }
}

async fn public_revocations(
    State(channels): State<Arc<SqliteChannelStore>>,
    Path(channel_hex): Path<String>,
) -> Result<Json<RevocationsBody>, ApiError> {
    let channel = channel_of(&channel_hex)?;
    let (list, issued_at) = channels
        .wrap_revocations(&channel)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no revocation list for this channel".to_string()))?;
    Ok(Json(RevocationsBody { revocations: hex::encode(&list), issued_at }))
}

#[derive(Serialize, Deserialize)]
struct ManifestResp {
    manifest: String,
    serial: u64,
}

async fn public_manifest(
    State(channels): State<Arc<SqliteChannelStore>>,
    Path(channel_hex): Path<String>,
) -> Result<Json<ManifestResp>, ApiError> {
    let channel = channel_of(&channel_hex)?;
    let row = channels
        .wrap_channel(&channel)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no such channel".to_string()))?;
    Ok(Json(ManifestResp { manifest: hex::encode(&row.manifest), serial: row.serial }))
}

#[derive(Serialize, Deserialize)]
struct InvitationResp {
    invitation: String,
}

async fn public_invitation(
    State(channels): State<Arc<SqliteChannelStore>>,
    Path((channel_hex, commit_hex)): Path<(String, String)>,
) -> Result<Json<InvitationResp>, ApiError> {
    let channel = channel_of(&channel_hex)?;
    let commit = hex::decode_32(&commit_hex).ok_or_else(|| bad("malformed commitment"))?;
    let invitation = channels
        .wrap_invitation(&channel, &commit)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no such invitation".to_string()))?;
    Ok(Json(InvitationResp { invitation: hex::encode(&invitation) }))
}

#[derive(Deserialize)]
struct DepositReq {
    request: String,
}

#[derive(Serialize, Deserialize)]
struct DepositResp {
    /// `pending`, `issued` or `rejected`.
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

async fn public_deposit(
    State(channels): State<Arc<SqliteChannelStore>>,
    Json(req): Json<DepositReq>,
) -> Result<Json<DepositResp>, ApiError> {
    let request = RedeemRequest::decode(&bytes_of("request", &req.request)?)
        .map_err(|e| bad(&format!("redemption rejected: {e}")))?;
    let inv = &request.invitation.invitation;
    // The holder vouches for its Noise key (attestation v1). Cheap, and it keeps a request
    // nobody could ever get a grant for out of the table.
    if !verify_member_noise_attestation(&inv.channel, &request.holder, &request.noise_pubkey, &request.noise_attestation)
    {
        return Err(bad("noise_attestation does not verify against the holder key"));
    }
    // What this cannot check is the proof of the invite code: that is a MAC only the
    // provider's `expose` holds the key for. A request with a wrong MAC waits here until
    // `expose` rejects it.
    let done = |status: &str, reason: Option<String>| Ok(Json(DepositResp { status: status.to_string(), reason }));
    match channels.wrap_deposit_redemption(&request, unix_now()).map_err(internal)? {
        DepositOutcome::Pending => done("pending", None),
        DepositOutcome::Issued => done("issued", None),
        DepositOutcome::Rejected(reason) => done("rejected", reason),
        DepositOutcome::UnknownInvitation => Err((StatusCode::NOT_FOUND, "no such invitation".to_string())),
        DepositOutcome::Withdrawn => Err((StatusCode::GONE, "the invitation was withdrawn".to_string())),
        DepositOutcome::Expired => Err((StatusCode::GONE, "the invitation has expired".to_string())),
        DepositOutcome::AlreadyRedeemed => {
            Err((StatusCode::CONFLICT, "the invitation was already redeemed".to_string()))
        }
        DepositOutcome::Conflict => Err((
            StatusCode::CONFLICT,
            "this holder already deposited a different request for this invitation".to_string(),
        )),
        DepositOutcome::TooMany => {
            Err((StatusCode::TOO_MANY_REQUESTS, "too many pending redemptions; try again later".to_string()))
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StatusResp {
    /// `pending`, `issued`, `rejected` or `revoked`.
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

async fn public_redemption_status(
    State(channels): State<Arc<SqliteChannelStore>>,
    Path((channel_hex, commit_hex, holder_hex)): Path<(String, String, String)>,
) -> Result<Json<StatusResp>, ApiError> {
    let channel = channel_of(&channel_hex)?;
    let commit = hex::decode_32(&commit_hex).ok_or_else(|| bad("malformed commitment"))?;
    let holder = hex::decode_32(&holder_hex).ok_or_else(|| bad("malformed holder"))?;
    let status = channels
        .wrap_redemption_status(&channel, &commit, &holder)
        .map_err(internal)?
        .ok_or((StatusCode::NOT_FOUND, "no such redemption".to_string()))?;
    let (status, grant, reason) = match status {
        RedemptionStatus::Pending => ("pending", None, None),
        RedemptionStatus::Issued(g) => ("issued", Some(hex::encode(&g)), None),
        RedemptionStatus::Rejected(r) => ("rejected", None, r),
        RedemptionStatus::Revoked => ("revoked", None, None),
    };
    Ok(Json(StatusResp { status: status.to_string(), grant, reason }))
}

#[derive(Deserialize)]
struct ReportReq {
    report: String,
}

async fn public_report(
    State(channels): State<Arc<SqliteChannelStore>>,
    Json(req): Json<ReportReq>,
) -> Result<StatusCode, ApiError> {
    let report = SignedWrapStatusReport::decode(&bytes_of("report", &req.report)?)
        .map_err(|e| bad(&format!("report rejected: {e}")))?;
    report.verify().map_err(|e| (StatusCode::FORBIDDEN, format!("report rejected: {e}")))?;
    let now = unix_now();
    if report.report.reported_at.abs_diff(now) > STATUS_SKEW_SECS {
        return Err(bad("report time is too far from the server clock"));
    }
    match channels.wrap_put_report(&report, now).map_err(internal)? {
        ReportOutcome::Stored => Ok(StatusCode::OK),
        ReportOutcome::Stale => Err((StatusCode::CONFLICT, "a report at least this new is stored".to_string())),
        // The same answer for "no such channel" and "not a member": nothing to probe.
        ReportOutcome::NotMember => Err((StatusCode::FORBIDDEN, "not a member of a legacy-forward channel".to_string())),
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! A `legacy-forward` channel with its provider side, for the tests of this module and
    //! of the portal page.
    use super::*;
    use ct_common::channel::{member_noise_attest_bytes, ChannelGrant, Direction, Rights};
    use ct_common::ctwrap::channel_id::{
        edge_ca_list_hash, ManifestBody, PolicyFlags, ServiceProto, WrapChannelDescriptor, WrapService,
    };
    use ct_common::ctwrap::e2e::SUITE_ID_E2E1;
    use ct_common::ctwrap::grant::ChannelGrantV2;
    use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
    use ct_common::ctwrap::invite::{create_invitation, issue_grant, IssuedInvitation, MemoryJournal, RedemptionJournal};
    use ct_common::ctwrap::mlkem::MlKemKeypair;
    use ct_common::ctwrap::report::{HopKex, ReportRole, WrapStatusReport};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::SeedableRng;
    use std::sync::Mutex;

    pub(crate) const CP_URL: &str = "https://cp.example";

    /// A user's keys.
    pub(crate) struct User {
        pub(crate) holder: SigningKey,
        pub(crate) noise: [u8; 32],
        pub(crate) mlkem: MlKemKeypair,
    }

    impl User {
        pub(crate) fn new(seed: u8) -> Self {
            Self {
                holder: SigningKey::from_bytes(&[seed; 32]),
                noise: [seed ^ 0x55; 32],
                mlkem: MlKemKeypair::from_seed(&[seed; 64]),
            }
        }

        pub(crate) fn holder_pk(&self) -> [u8; 32] {
            self.holder.verifying_key().to_bytes()
        }
    }

    pub(crate) struct Fixture {
        pub(crate) channels: Arc<SqliteChannelStore>,
        pub(crate) owner: String,
        pub(crate) operator: HybridSigningKey,
        pub(crate) descriptor: WrapChannelDescriptor,
        pub(crate) manifest: WrapManifest,
        pub(crate) provider: User,
        pub(crate) journal: Mutex<MemoryJournal>,
        rng: Mutex<rand::rngs::StdRng>,
    }

    impl Fixture {
        /// A registered channel owned by `owner`, offering `ssh` on tcp/2222.
        pub(crate) fn new(seed: u8, owner: &str) -> Self {
            let fx = Self::unregistered(seed, owner);
            let outcome = fx.channels.wrap_register(&fx.manifest, owner, 100, 1_000).expect("register");
            assert_eq!(outcome, WrapRegisterOutcome::Registered);
            fx
        }

        pub(crate) fn unregistered(seed: u8, owner: &str) -> Self {
            Self::unregistered_in(Arc::new(SqliteChannelStore::open_in_memory().expect("store")), seed, owner)
        }

        pub(crate) fn unregistered_in(channels: Arc<SqliteChannelStore>, seed: u8, owner: &str) -> Self {
            let operator = HybridSigningKey::from_secret_bytes(&[seed; 64]);
            let provider = User::new(seed.wrapping_add(1));
            let edge_cas = vec![b"test-edge-ca-der".to_vec()];
            let descriptor = WrapChannelDescriptor {
                operator: operator.public().clone(),
                suite: SUITE_ID_E2E1,
                policy: PolicyFlags::legacy_forward(false),
                holder: provider.holder_pk(),
                noise: provider.noise,
                mlkem: provider.mlkem.public().clone(),
                edge_ca_hash: edge_ca_list_hash(&edge_cas),
                salt: [seed.wrapping_add(4); 32],
            };
            let mut rng = rand::rngs::StdRng::from_seed([seed; 32]);
            let manifest = WrapManifest::sign(descriptor.clone(), Self::body(1, 2222), &operator, &mut rng).expect("sign");
            Self {
                channels,
                owner: owner.to_string(),
                operator,
                descriptor,
                manifest,
                provider,
                journal: Mutex::new(MemoryJournal::new()),
                rng: Mutex::new(rng),
            }
        }

        pub(crate) fn body(serial: u64, port: u16) -> ManifestBody {
            ManifestBody {
                serial,
                issued_at: 1_000,
                cp_url: CP_URL.to_string(),
                edges: vec!["edge.example:443".to_string()],
                edge_cas: vec![b"test-edge-ca-der".to_vec()],
                services: vec![WrapService { name: "ssh".to_string(), proto: ServiceProto::Tcp, port }],
            }
        }

        /// A manifest of this channel with another body, signed by the operator.
        pub(crate) fn manifest_with(&self, body: ManifestBody) -> WrapManifest {
            WrapManifest::sign(self.descriptor.clone(), body, &self.operator, &mut *self.rng.lock().unwrap())
                .expect("sign")
        }

        pub(crate) fn channel(&self) -> ChannelId {
            self.descriptor.channel_id()
        }

        /// A grant v2 for `user`, signed by `signer`.
        pub(crate) fn grant_signed_by(
            &self,
            signer: &HybridSigningKey,
            user: &User,
            direction: Direction,
            expires_at: u64,
        ) -> SignedChannelGrantV2 {
            let claims = ChannelGrantV2 {
                base: ChannelGrant {
                    channel: self.channel(),
                    holder: user.holder_pk(),
                    direction,
                    rights: Rights::ReadWrite,
                    delegable: false,
                    expires_at,
                },
                noise_pubkey: user.noise,
                holder_mlkem: user.mlkem.public().clone(),
            };
            SignedChannelGrantV2::sign(claims, signer, &mut *self.rng.lock().unwrap()).expect("sign grant")
        }

        pub(crate) fn attestation(&self, user: &User) -> [u8; 64] {
            user.holder.sign(&member_noise_attest_bytes(&self.channel(), &user.holder_pk(), &user.noise)).to_bytes()
        }

        /// Register the provider's own membership (what `expose` does at start).
        pub(crate) fn add_provider(&self, now: u64) -> [u8; 32] {
            let grant = self.grant_signed_by(&self.operator, &self.provider, Direction::Accept, now + 86_400);
            let att = self.attestation(&self.provider);
            assert!(self.channels.wrap_add_member(&self.channel(), &self.owner, &grant, &att, now).expect("add"));
            self.provider.holder_pk()
        }

        /// Create an invitation on the provider's side (journal entry included). Not stored
        /// on the control plane yet.
        pub(crate) fn issue_invitation(&self, now: u64) -> IssuedInvitation {
            let issued = create_invitation(
                &self.operator,
                &self.descriptor,
                Direction::Initiate,
                Rights::ReadWrite,
                now + 3_600,
                now + 86_400,
                CP_URL,
                &mut *self.rng.lock().unwrap(),
            )
            .expect("invitation");
            self.journal
                .lock()
                .unwrap()
                .record_issued(&issued.signed.invitation.seed_commit, &issued.redeem_key)
                .expect("journal");
            issued
        }

        /// Create an invitation and store it on the control plane. Returns its commitment.
        pub(crate) fn invite(&self, label: Option<&str>, now: u64) -> [u8; 32] {
            let issued = self.issue_invitation(now);
            self.store_invitation(&issued, label, now);
            issued.signed.invitation.seed_commit
        }

        pub(crate) fn store_invitation(&self, issued: &IssuedInvitation, label: Option<&str>, now: u64) {
            let outcome =
                self.channels.wrap_put_invitation(&self.channel(), &self.owner, &issued.signed, label, now).expect("put");
            assert_eq!(outcome, InvitationOutcome::Stored);
        }

        /// The redemption request `user` builds from the invite code.
        pub(crate) fn request(&self, issued: &IssuedInvitation, user: &User, now: u64) -> RedeemRequest {
            RedeemRequest::build(
                &issued.code,
                &issued.signed,
                &self.descriptor,
                &user.holder,
                &user.noise,
                user.mlkem.public(),
                now,
            )
            .expect("request")
        }

        /// What `expose` does with a collected request: check the MAC, sign the grant.
        pub(crate) fn expose_issue(&self, request: &RedeemRequest, now: u64) -> SignedChannelGrantV2 {
            issue_grant(
                &self.operator,
                &self.descriptor,
                request,
                &mut *self.journal.lock().unwrap(),
                now,
                &mut *self.rng.lock().unwrap(),
            )
            .expect("issue")
            .grant
        }

        /// The whole flow for one new user, at the store level. Returns the user's holder key
        /// and the invitation's commitment.
        pub(crate) fn invite_and_issue(&self, user_seed: u8, label: Option<&str>, now: u64) -> (SigningKey, [u8; 32]) {
            let user = User::new(user_seed);
            let issued = self.issue_invitation(now);
            self.store_invitation(&issued, label, now);
            let request = self.request(&issued, &user, now);
            assert_eq!(self.channels.wrap_deposit_redemption(&request, now).expect("deposit"), DepositOutcome::Pending);
            let pending = self.channels.wrap_pending_redemptions(&self.channel(), &self.owner).expect("pending").unwrap();
            let row = pending.iter().find(|p| p.request == request.encode()).expect("collected");
            let grant = self.expose_issue(&request, now);
            assert_eq!(
                self.channels.wrap_issue(&self.channel(), &self.owner, row.id, &request, &grant, now).expect("issue"),
                AnswerOutcome::Done
            );
            (user.holder, issued.signed.invitation.seed_commit)
        }

        /// A status report by `holder`, as a `wrap` end with the full profile.
        pub(crate) fn signed_report(&self, holder: &SigningKey, hop: HopKex, at: u64) -> SignedWrapStatusReport {
            WrapStatusReport {
                channel: self.channel(),
                holder: holder.verifying_key().to_bytes(),
                role: ReportRole::Wrap,
                suite: SUITE_ID_E2E1,
                hop,
                edge_ca_pinned: true,
                revocation_required: true,
                sessions: 1,
                last_session_at: at,
                reported_at: at,
                agent_version: "0.9.0".to_string(),
            }
            .sign(holder)
            .expect("report")
        }

        pub(crate) fn report(&self, holder: &SigningKey, hop: HopKex, at: u64) {
            let report = self.signed_report(holder, hop, at);
            assert_eq!(self.channels.wrap_put_report(&report, at).expect("report"), ReportOutcome::Stored);
        }

        /// The revocation list `expose` would sign at `at` for `digests`.
        pub(crate) fn revocations(&self, digests: &[[u8; 32]], at: u64) -> Vec<u8> {
            ct_common::ctwrap::revocation::RevocationList { channel: self.channel(), issued_at: at, digests: digests.to_vec() }
                .sign(&self.operator, &mut *self.rng.lock().unwrap())
                .expect("sign revocations")
        }

        pub(crate) fn grant_digest(&self, holder: &[u8; 32]) -> Option<[u8; 32]> {
            self.channels
                .wrap_members(&self.channel(), &self.owner)
                .expect("members")?
                .into_iter()
                .find(|m| &m.holder == holder)?
                .grant_digest
        }

        /// What someone with write access to the control plane's database can do: a member
        /// row, complete with a Noise key, and no grant.
        pub(crate) fn inject_member_row(&self, holder: &[u8; 32]) {
            self.channels
                .wrap_writer()
                .execute(
                    "INSERT OR REPLACE INTO channel_members (channel, holder, noise_pubkey, noise_attestation) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![&self.channel().0[..], &holder[..], &[0x5au8; 32][..], &[0u8; 64][..]],
                )
                .expect("inject");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{Fixture, User, CP_URL};
    use super::*;
    use crate::portal::sign_session_for_test;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use ct_common::channel::Direction;
    use ct_common::ctwrap::channel_id::{edge_ca_list_hash, PolicyFlags};
    use ct_common::ctwrap::grant::authorize_handshake_peer;
    use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
    use ct_common::ctwrap::invite::InviteCode;
    use ct_common::ctwrap::report::HopKex;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    const KEY: &[u8] = b"wrap-test-session-key";

    fn now() -> u64 {
        unix_now()
    }

    fn app(fx: &Fixture) -> Router {
        let verifier = Arc::new(crate::oidc::OidcVerifier::from_hs_secret(b"realm-secret", "https://kc/realms/ct"));
        wrap_owner_router(
            fx.channels.clone(),
            OidcVerifierHandle::new(Some(verifier)),
            Arc::from(KEY),
            Arc::new(SqliteLedger::open_in_memory().unwrap()),
            None,
        )
        .merge(wrap_public_router(fx.channels.clone()))
    }

    /// One request; `subject` signs in through the portal session cookie.
    async fn call(app: &Router, method: &str, path: &str, subject: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(s) = subject {
            req = req.header("cookie", format!("ct_portal_session={}", sign_session_for_test(KEY, s)));
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty);
        let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    fn h(bytes: &[u8]) -> String {
        hex::encode(bytes)
    }

    // ----- registration and the manifest (gate G19) -----

    #[tokio::test]
    async fn a_channel_registers_with_its_manifest_and_only_for_its_owner() {
        let fx = Fixture::unregistered(0x10, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let body = json!({ "manifest": h(&fx.manifest.encode()) });

        let (status, _) = call(&app, "POST", "/me/wrap/channels", None, Some(body.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no session, no registration");

        let (status, v) = call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(body.clone())).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["outcome"], "registered");
        assert_eq!(v["channel"], ch, "the id is what the descriptor hashes to, not a request field");
        assert_eq!(v["serial"], 1);

        let (status, v) = call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(body.clone())).await;
        assert_eq!((status, v["outcome"].as_str()), (StatusCode::OK, Some("unchanged")), "idempotent");

        let (status, _) = call(&app, "POST", "/me/wrap/channels", Some("mallory"), Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the id belongs to its first owner");

        // The classic registry sees the Ed25519 half of the operator key; nothing else there changes.
        assert_eq!(fx.channels.operator_pubkey(&fx.channel()).unwrap(), Some(*fx.descriptor.operator.ed25519()));
        assert!(fx.channels.is_wrap_channel(&fx.channel()).unwrap());

        let (status, v) = call(&app, "GET", "/me/wrap/channels", Some("alice"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["channels"][0]["channel"], ch);
        let (_, v) = call(&app, "GET", "/me/wrap/channels", Some("mallory"), None).await;
        assert_eq!(v["channels"].as_array().unwrap().len(), 0, "owner-scoped listing");

        // Anyone who knows the id reads the manifest; it is public and self-certifying.
        let (status, v) = call(&app, "GET", &format!("/wrap/v1/channels/{ch}/manifest"), None, None).await;
        assert_eq!(status, StatusCode::OK);
        let served = WrapManifest::decode(&hex::decode(v["manifest"].as_str().unwrap()).unwrap()).unwrap();
        served.verify(&fx.channel(), None).expect("what is served verifies against the id");
    }

    #[tokio::test]
    async fn a_newer_manifest_replaces_the_stored_one_and_the_serial_never_goes_back() {
        let fx = Fixture::new(0x11, "alice");
        let app = app(&fx);
        let post = |m: &WrapManifest| json!({ "manifest": h(&m.encode()) });

        let v2 = fx.manifest_with(Fixture::body(2, 2200));
        let (status, v) = call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(post(&v2))).await;
        assert_eq!((status, v["outcome"].as_str()), (StatusCode::OK, Some("updated")));
        assert_eq!(fx.channels.wrap_channel(&fx.channel()).unwrap().unwrap().serial, 2);

        let (status, _) = call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(post(&fx.manifest))).await;
        assert_eq!(status, StatusCode::CONFLICT, "serial 1 after serial 2: refused");

        let same_serial = fx.manifest_with(Fixture::body(2, 2201));
        let (status, _) = call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(post(&same_serial))).await;
        assert_eq!(status, StatusCode::CONFLICT, "a serial is used once");
        assert_eq!(
            fx.channels.wrap_channel(&fx.channel()).unwrap().unwrap().manifest,
            v2.encode(),
            "neither attempt changed what is stored"
        );

        let (status, _) = call(&app, "POST", "/me/wrap/channels", Some("mallory"), Some(post(&fx.manifest_with(Fixture::body(3, 1))))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "even a validly signed manifest is published by the owner only");
    }

    /// The manipulations of gate G19, each applied to a manifest the operator signed.
    fn manipulated(fx: &Fixture) -> Vec<(&'static str, WrapManifest)> {
        let attacker = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let mut out = Vec::new();

        let mut m = fx.manifest.clone();
        m.descriptor.operator = attacker.public().clone();
        out.push(("operator key swapped", m));

        // The same, re-signed by the attacker over the id the invite code names: the
        // descriptor no longer hashes to that id.
        let mut d = fx.descriptor.clone();
        d.operator = attacker.public().clone();
        let mut rng = rand::rngs::OsRng;
        let resigned = WrapManifest::sign(d, Fixture::body(1, 2222), &attacker, &mut rng).unwrap();
        out.push(("operator key swapped and manifest re-signed", resigned));

        let mut m = fx.manifest.clone();
        m.body.edge_cas = vec![b"attacker-ca".to_vec()];
        out.push(("edge CA list swapped", m));

        let mut m = fx.manifest.clone();
        m.body.edge_cas = vec![b"attacker-ca".to_vec()];
        m.descriptor.edge_ca_hash = edge_ca_list_hash(&m.body.edge_cas);
        out.push(("edge CA list and its hash swapped", m));

        let mut m = fx.manifest.clone();
        m.descriptor.policy =
            PolicyFlags::from_bits(m.descriptor.policy.bits() & !PolicyFlags::PQ_REQUIRED);
        out.push(("post-quantum flag cleared", m));

        let mut m = fx.manifest.clone();
        m.descriptor.policy =
            PolicyFlags::from_bits(m.descriptor.policy.bits() & !PolicyFlags::REVOCATION_REQUIRED);
        out.push(("revocation flag cleared", m));

        let mut m = fx.manifest.clone();
        m.body.edges = vec!["edge.attacker.example:443".to_string()];
        out.push(("edge address changed", m));

        let mut m = fx.manifest.clone();
        m.body.services[0].port = 23;
        out.push(("service changed", m));

        let mut m = fx.manifest.clone();
        m.descriptor.mlkem = User::new(0x67).mlkem.public().clone();
        out.push(("provider ML-KEM key swapped", m));

        let mut m = fx.manifest.clone();
        m.descriptor.noise = [0x68; 32];
        out.push(("provider Noise key swapped", m));
        out
    }

    #[tokio::test]
    async fn g19_a_manipulated_manifest_is_refused_by_the_control_plane_and_by_whoever_holds_the_channel_id() {
        let fx = Fixture::new(0x12, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        // What a `wrap` holds: the channel id from the invite code, nothing else.
        let from_code = fx.channel();

        for (what, m) in manipulated(&fx) {
            // 1. The control plane does not store it under the real id. A variant that is
            //    consistent in itself (the attacker's own key, own signature) is simply
            //    another channel under another id; every other variant is refused.
            let (status, v) =
                call(&app, "POST", "/me/wrap/channels", Some("alice"), Some(json!({ "manifest": h(&m.encode()) }))).await;
            if what == "operator key swapped and manifest re-signed" {
                assert_eq!(status, StatusCode::OK, "{what}: {v}");
                assert_ne!(v["channel"], ch, "{what}: registered, but not as this channel");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {v}");
            }
            assert_eq!(
                fx.channels.wrap_channel(&fx.channel()).unwrap().unwrap().manifest,
                fx.manifest.encode(),
                "{what}: the stored manifest is untouched"
            );

            // 2. Someone writes it into the database behind the API. The control plane now
            //    serves it, and the reader refuses it.
            fx.channels
                .wrap_writer()
                .execute("UPDATE wrap_channels SET manifest = ?2 WHERE channel = ?1", params![&fx.channel().0[..], &m.encode()])
                .unwrap();
            let (status, v) = call(&app, "GET", &format!("/wrap/v1/channels/{ch}/manifest"), None, None).await;
            assert_eq!(status, StatusCode::OK);
            let served = hex::decode(v["manifest"].as_str().unwrap()).unwrap();
            assert_eq!(served, m.encode(), "{what}: the tampered manifest is what is served");
            // Either it does not even decode (a descriptor that is not of the profile), or
            // it does not verify against the id from the invite code.
            let accepted = WrapManifest::decode(&served).ok().and_then(|d| d.verify(&from_code, None).ok());
            assert_eq!(accepted, None, "{what}: refused by the reader");

            // Put the real one back for the next round.
            fx.channels
                .wrap_writer()
                .execute(
                    "UPDATE wrap_channels SET manifest = ?2 WHERE channel = ?1",
                    params![&fx.channel().0[..], &fx.manifest.encode()],
                )
                .unwrap();
        }

        // Replay of an older, validly signed manifest: refused by a reader that pinned a newer one.
        let newer = fx.manifest_with(Fixture::body(5, 2222));
        let pin = newer.verify(&from_code, None).unwrap();
        assert!(fx.manifest.verify(&from_code, Some(&pin)).is_err(), "serial 1 after serial 5");
        fx.manifest.verify(&from_code, None).expect("the untouched manifest verifies");
    }

    // ----- invitations and redemptions -----

    #[tokio::test]
    async fn an_invitation_is_redeemed_once_and_the_grant_comes_back_through_the_control_plane() {
        let fx = Fixture::new(0x20, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let issued = fx.issue_invitation(t);
        let commit = h(&issued.signed.invitation.seed_commit);

        // The provider stores the invitation.
        let inv_body = json!({ "invitation": h(&issued.signed.encode()), "label": "Bob" });
        let path = format!("/me/wrap/channels/{ch}/invitations");
        assert_eq!(call(&app, "POST", &path, Some("mallory"), Some(inv_body.clone())).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", &path, Some("alice"), Some(inv_body.clone())).await.0, StatusCode::OK);
        assert_eq!(call(&app, "POST", &path, Some("alice"), Some(inv_body)).await.0, StatusCode::OK, "idempotent");

        // The user, holding only the invite code, fetches manifest and invitation.
        let code = InviteCode::parse(&issued.code.to_code_string()).unwrap();
        assert_eq!(code.cp_url, CP_URL);
        let (status, v) = call(&app, "GET", &format!("/wrap/v1/channels/{ch}/invitations/{commit}"), None, None).await;
        assert_eq!(status, StatusCode::OK);
        let fetched = SignedWrapInvitation::decode(&hex::decode(v["invitation"].as_str().unwrap()).unwrap()).unwrap();
        fetched.verify(&fx.descriptor, t).expect("the invitation is the operator's");

        // The user deposits the redemption.
        let bob = User::new(0x30);
        let request = fx.request(&issued, &bob, t);
        let deposit = json!({ "request": h(&request.encode()) });
        let (status, v) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit.clone())).await;
        assert_eq!((status, v["status"].as_str()), (StatusCode::OK, Some("pending")), "{v}");
        let (status, v) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit.clone())).await;
        assert_eq!((status, v["status"].as_str()), (StatusCode::OK, Some("pending")), "a repeat is the same deposit");
        let status_path = format!("/wrap/v1/channels/{ch}/redemptions/{commit}/{}", h(&bob.holder_pk()));
        assert_eq!(call(&app, "GET", &status_path, None, None).await.1["status"], "pending");
        assert!(!fx.channels.is_member(&fx.channel(), &bob.holder_pk()).unwrap(), "a deposit makes nobody a member");

        // Only the owner collects.
        let pending_path = format!("/me/wrap/channels/{ch}/redemptions");
        assert_eq!(call(&app, "GET", &pending_path, None, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "GET", &pending_path, Some("mallory"), None).await.0, StatusCode::FORBIDDEN);
        let (status, v) = call(&app, "GET", &pending_path, Some("alice"), None).await;
        assert_eq!(status, StatusCode::OK);
        let rows = v["redemptions"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let id = rows[0]["id"].as_i64().unwrap();
        let collected = RedeemRequest::decode(&hex::decode(rows[0]["request"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(collected, request, "the control plane hands on the bytes it got");

        // `expose` checks the MAC and signs; the control plane stores the result.
        let grant = fx.expose_issue(&collected, t);
        let grant_path = format!("/me/wrap/channels/{ch}/redemptions/{id}/grant");
        let grant_body = json!({ "grant": h(&grant.encode()) });
        assert_eq!(call(&app, "POST", &grant_path, Some("mallory"), Some(grant_body.clone())).await.0, StatusCode::NOT_FOUND);
        assert_eq!(call(&app, "POST", &grant_path, Some("alice"), Some(grant_body.clone())).await.0, StatusCode::OK);
        assert_eq!(
            call(&app, "POST", &grant_path, Some("alice"), Some(grant_body)).await.0,
            StatusCode::CONFLICT,
            "answered once"
        );

        // The user picks the grant up and verifies it the way `wrap` does.
        let (status, v) = call(&app, "GET", &status_path, None, None).await;
        assert_eq!((status, v["status"].as_str()), (StatusCode::OK, Some("issued")));
        let grant_bytes = hex::decode(v["grant"].as_str().unwrap()).unwrap();
        let got = verify_grant_for_wrap_channel(
            &fx.descriptor,
            &grant_bytes,
            &bob.holder_pk(),
            &bob.noise,
            bob.mlkem.public(),
            t,
        )
        .expect("the grant is the operator's and names bob's keys");
        assert_eq!(got, grant);

        // Bob is a member now, with the Noise key from the grant, and nothing is pending.
        assert!(fx.channels.is_member(&fx.channel(), &bob.holder_pk()).unwrap());
        assert_eq!(fx.channels.member_noise_key(&fx.channel(), &bob.holder_pk()).unwrap(), Some(bob.noise));
        let (_, v) = call(&app, "GET", &pending_path, Some("alice"), None).await;
        assert_eq!(v["redemptions"].as_array().unwrap().len(), 0);
        let (_, v) = call(&app, "GET", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), None).await;
        assert_eq!(v["members"][0]["holder"], h(&bob.holder_pk()));
        assert_eq!(v["members"][0]["grant_digest"], h(&grant.digest()));
        assert_eq!(v["members"][0]["label"], "Bob");

        // One invitation, one grant: nobody else redeems it, bob's own repeat gets his answer.
        let eve = User::new(0x31);
        let (status, _) =
            call(&app, "POST", "/wrap/v1/redemptions", None, Some(json!({ "request": h(&fx.request(&issued, &eve, t).encode()) }))).await;
        assert_eq!(status, StatusCode::CONFLICT, "already redeemed");
        let (status, v) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit)).await;
        assert_eq!((status, v["status"].as_str()), (StatusCode::OK, Some("issued")), "a lost reply is not a lost invitation");
    }

    #[tokio::test]
    async fn the_first_grant_closes_the_invitation_for_every_other_pending_request() {
        let fx = Fixture::new(0x21, "alice");
        let t = now();
        let issued = fx.issue_invitation(t);
        fx.store_invitation(&issued, None, t);
        let commit = issued.signed.invitation.seed_commit;
        let (bob, eve) = (User::new(0x32), User::new(0x33));
        let (rb, re) = (fx.request(&issued, &bob, t), fx.request(&issued, &eve, t));
        assert_eq!(fx.channels.wrap_deposit_redemption(&re, t).unwrap(), DepositOutcome::Pending);
        assert_eq!(fx.channels.wrap_deposit_redemption(&rb, t).unwrap(), DepositOutcome::Pending);
        let pending = fx.channels.wrap_pending_redemptions(&fx.channel(), "alice").unwrap().unwrap();
        assert_eq!(pending.len(), 2, "the control plane cannot tell which request is the right one");
        let id_bob = pending.iter().find(|p| p.request == rb.encode()).unwrap().id;
        let id_eve = pending.iter().find(|p| p.request == re.encode()).unwrap().id;

        let grant = fx.expose_issue(&rb, t);
        assert_eq!(fx.channels.wrap_issue(&fx.channel(), "alice", id_bob, &rb, &grant, t).unwrap(), AnswerOutcome::Done);
        assert_eq!(
            fx.channels.wrap_redemption_status(&fx.channel(), &commit, &eve.holder_pk()).unwrap(),
            Some(RedemptionStatus::Rejected(Some("superseded".to_string())))
        );
        // A grant for eve on the same invitation is refused even if the owner's side signs
        // one (it would not: `issue_grant` refuses a redeemed seed; this is the store's own rule).
        let stray = fx.grant_signed_by(&fx.operator, &eve, Direction::Initiate, t + 60);
        assert_eq!(
            fx.channels.wrap_issue(&fx.channel(), "alice", id_eve, &re, &stray, t).unwrap(),
            AnswerOutcome::NotPending
        );
        assert!(!fx.channels.is_member(&fx.channel(), &eve.holder_pk()).unwrap());
        assert!(fx.channels.wrap_open_invitations(&fx.channel(), "alice", t).unwrap().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_grant_is_stored_only_if_it_is_the_operators_and_names_the_requests_keys() {
        let fx = Fixture::new(0x22, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let issued = fx.issue_invitation(t);
        fx.store_invitation(&issued, None, t);
        let bob = User::new(0x34);
        let request = fx.request(&issued, &bob, t);
        fx.channels.wrap_deposit_redemption(&request, t).unwrap();
        let id = fx.channels.wrap_pending_redemptions(&fx.channel(), "alice").unwrap().unwrap()[0].id;
        let path = format!("/me/wrap/channels/{ch}/redemptions/{id}/grant");
        let post = |g: Vec<u8>| json!({ "grant": h(&g) });

        let attacker = HybridSigningKey::from_secret_bytes(&[0x66; 64]);
        let eve = User::new(0x35);
        let mut other_noise = User::new(0x34);
        other_noise.noise = [0x99; 32];
        let mut other_mlkem = User::new(0x34);
        other_mlkem.mlkem = User::new(0x36).mlkem;
        let refused: Vec<(&str, Vec<u8>)> = vec![
            ("signed by another key", fx.grant_signed_by(&attacker, &bob, Direction::Initiate, t + 60).encode()),
            ("for another holder", fx.grant_signed_by(&fx.operator, &eve, Direction::Initiate, t + 60).encode()),
            ("for another Noise key", fx.grant_signed_by(&fx.operator, &other_noise, Direction::Initiate, t + 60).encode()),
            ("for another ML-KEM key", fx.grant_signed_by(&fx.operator, &other_mlkem, Direction::Initiate, t + 60).encode()),
            ("expired", fx.grant_signed_by(&fx.operator, &bob, Direction::Initiate, t).encode()),
            ("a grant v1", vec![0u8; ct_common::channel::SignedChannelGrant::WIRE_LEN]),
            ("garbage", vec![1, 2, 3]),
        ];
        for (what, bytes) in refused {
            let (status, v) = call(&app, "POST", &path, Some("alice"), Some(post(bytes))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {v}");
        }
        assert!(!fx.channels.is_member(&fx.channel(), &bob.holder_pk()).unwrap(), "none of them made a member");
        assert!(!fx.channels.is_member(&fx.channel(), &eve.holder_pk()).unwrap());

        // The direct way in (`expose` registering a member it signed for) checks the same.
        let members = format!("/me/wrap/channels/{ch}/members");
        let forged = fx.grant_signed_by(&attacker, &eve, Direction::Initiate, t + 60);
        let body = json!({ "grant": h(&forged.encode()), "noise_attestation": h(&fx.attestation(&eve)) });
        assert_eq!(call(&app, "POST", &members, Some("alice"), Some(body)).await.0, StatusCode::BAD_REQUEST);
        let good = fx.grant_signed_by(&fx.operator, &eve, Direction::Initiate, t + 60);
        let bad_att = json!({ "grant": h(&good.encode()), "noise_attestation": h(&fx.attestation(&bob)) });
        assert_eq!(call(&app, "POST", &members, Some("alice"), Some(bad_att)).await.0, StatusCode::BAD_REQUEST);
        let ok = json!({ "grant": h(&good.encode()), "noise_attestation": h(&fx.attestation(&eve)) });
        assert_eq!(call(&app, "POST", &members, Some("mallory"), Some(ok.clone())).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", &members, Some("alice"), Some(ok)).await.0, StatusCode::OK);
        assert!(fx.channels.is_member(&fx.channel(), &eve.holder_pk()).unwrap());
    }

    #[tokio::test]
    async fn a_deposit_needs_a_stored_live_invitation_and_the_holders_attestation() {
        let fx = Fixture::new(0x23, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let bob = User::new(0x37);
        let deposit = |r: &RedeemRequest| json!({ "request": h(&r.encode()) });

        // Not stored on the control plane: unknown.
        let unstored = fx.issue_invitation(t);
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&fx.request(&unstored, &bob, t)))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Stored; a request carrying other invitation bytes under the same commitment: unknown.
        let issued = fx.issue_invitation(t);
        fx.store_invitation(&issued, None, t);
        let mut altered = fx.request(&issued, &bob, t);
        altered.invitation.invitation.grant_expires_at += 1;
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&altered))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "not the invitation the owner stored");

        // The attestation must be the holder's.
        let mut bad_att = fx.request(&issued, &bob, t);
        bad_att.noise_attestation = fx.attestation(&User::new(0x38));
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&bad_att))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Malformed input never reaches the store.
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(json!({ "request": "zz" }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(json!({ "request": "00ff" }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // One holder, one request per invitation.
        let good = fx.request(&issued, &bob, t);
        assert_eq!(call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&good))).await.0, StatusCode::OK);
        let mut second = User::new(0x37);
        second.noise = [0x77; 32];
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&fx.request(&issued, &second, t)))).await;
        assert_eq!(status, StatusCode::CONFLICT, "same holder, other keys");

        // Withdrawn: pending requests are rejected, the invitation is no longer served, new deposits are gone.
        let commit = h(&issued.signed.invitation.seed_commit);
        let withdraw = format!("/me/wrap/channels/{ch}/invitations/{commit}/withdraw");
        assert_eq!(call(&app, "POST", &withdraw, Some("mallory"), None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&app, "POST", &withdraw, Some("alice"), None).await.0, StatusCode::OK);
        let (status, v) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&good))).await;
        assert_eq!((status, v["status"].as_str(), v["reason"].as_str()), (StatusCode::OK, Some("rejected"), Some("withdrawn")));
        assert_eq!(
            call(&app, "GET", &format!("/wrap/v1/channels/{ch}/invitations/{commit}"), None, None).await.0,
            StatusCode::NOT_FOUND
        );
        let (status, _) = call(&app, "POST", "/wrap/v1/redemptions", None, Some(deposit(&fx.request(&issued, &User::new(0x39), t)))).await;
        assert_eq!(status, StatusCode::GONE);

        // Past its deadline (store level, with a clock after `redeem_by`).
        let late = fx.issue_invitation(t);
        fx.store_invitation(&late, None, t);
        let r = fx.request(&late, &bob, t);
        assert_eq!(fx.channels.wrap_deposit_redemption(&r, t + 3_600).unwrap(), DepositOutcome::Expired);

        // An invitation the operator did not sign is not stored in the first place.
        let mut forged = fx.issue_invitation(t).signed;
        forged.invitation.seed_commit = [0xEE; 32];
        let (status, _) = call(
            &app,
            "POST",
            &format!("/me/wrap/channels/{ch}/invitations"),
            Some("alice"),
            Some(json!({ "invitation": h(&forged.encode()) })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "an altered invitation does not verify");
    }

    #[test]
    fn pending_requests_are_bounded_per_invitation_and_rejected_ones_are_pruned() {
        let fx = Fixture::new(0x24, "alice");
        let t = 10_000_000;
        let issued = fx.issue_invitation(t);
        fx.store_invitation(&issued, None, t);
        for i in 0..MAX_PENDING_PER_INVITATION as u8 {
            let r = fx.request(&issued, &User::new(0x40 + i), t);
            assert_eq!(fx.channels.wrap_deposit_redemption(&r, t).unwrap(), DepositOutcome::Pending);
        }
        let one_more = fx.request(&issued, &User::new(0x60), t);
        assert_eq!(fx.channels.wrap_deposit_redemption(&one_more, t).unwrap(), DepositOutcome::TooMany);

        // The owner rejects one: its slot is free again, and the rejected holder gets its answer.
        let pending = fx.channels.wrap_pending_redemptions(&fx.channel(), "alice").unwrap().unwrap();
        assert_eq!(fx.channels.wrap_reject(&fx.channel(), "mallory", pending[0].id, "bad-proof", t).unwrap(), AnswerOutcome::NotOwner);
        assert_eq!(fx.channels.wrap_reject(&fx.channel(), "alice", pending[0].id, "bad-proof", t).unwrap(), AnswerOutcome::Done);
        assert_eq!(fx.channels.wrap_reject(&fx.channel(), "alice", pending[0].id, "bad-proof", t).unwrap(), AnswerOutcome::NotPending);
        assert_eq!(fx.channels.wrap_reject(&fx.channel(), "alice", 9_999, "bad-proof", t).unwrap(), AnswerOutcome::NotFound);
        assert_eq!(fx.channels.wrap_deposit_redemption(&one_more, t).unwrap(), DepositOutcome::Pending);
        let rejected = RedeemRequest::decode(&pending[0].request).unwrap();
        assert_eq!(
            fx.channels.wrap_deposit_redemption(&rejected, t).unwrap(),
            DepositOutcome::Rejected(Some("bad-proof".to_string()))
        );

        // Long after, the next write drops what no longer matters; a member's row stays.
        let (kept, kept_commit) = fx.invite_and_issue(0x70, None, t);
        let later = t + RETAIN_SECS + 86_400;
        fx.invite(None, later);
        let left: i64 = fx
            .channels
            .wrap_writer()
            .query_row("SELECT COUNT(*) FROM wrap_redemptions WHERE status != 'issued'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 0, "rejected and abandoned requests are gone");
        assert!(matches!(
            fx.channels.wrap_redemption_status(&fx.channel(), &kept_commit, &kept.verifying_key().to_bytes()).unwrap(),
            Some(RedemptionStatus::Issued(_))
        ));
        assert_eq!(fx.channels.wrap_invitation(&fx.channel(), &issued.signed.invitation.seed_commit).unwrap(), None);
    }

    // ----- gate G20: a holder written into the database -----

    #[tokio::test]
    async fn g20_a_holder_injected_into_the_database_gets_no_grant_and_so_no_forward_session() {
        let fx = Fixture::new(0x25, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        fx.add_provider(t);
        let attacker = User::new(0x66);
        let attacker_key = HybridSigningKey::from_secret_bytes(&[0x66; 64]);

        // The attack: full write access to the control plane's database.
        fx.inject_member_row(&attacker.holder_pk());
        assert!(fx.channels.is_member(&fx.channel(), &attacker.holder_pk()).unwrap(), "the row is there");

        // The edge asks the control plane and is told: member, and the channel is legacy-forward.
        let admin = [0x7a; 32];
        let internal = crate::service::internal_channel_authorize_router(
            fx.channels.clone(),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            admin,
        );
        let resp = internal
            .oneshot(
                Request::post("/internal/channel/authorize")
                    .header("content-type", "application/json")
                    .header("x-ct-admin-token", h(&admin))
                    .body(Body::from(json!({ "channel": ch, "holder": h(&attacker.holder_pk()) }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 16).await.unwrap()).unwrap();
        assert_eq!(v["profile"], "legacy-forward", "which is what makes the edge ask for a grant v2");
        assert_eq!(v["operator_pubkey"], h(fx.descriptor.operator.ed25519()));

        // No grant exists for the row, and there is no way to get one out of the control plane.
        assert_eq!(fx.grant_digest(&attacker.holder_pk()), None);
        let stranger_commit = h(&[0u8; 32]);
        let (status, _) = call(
            &app,
            "GET",
            &format!("/wrap/v1/channels/{ch}/redemptions/{stranger_commit}/{}", h(&attacker.holder_pk())),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // What the attacker can make itself: a grant v2 under its own key. Nobody takes it.
        let forged = fx.grant_signed_by(&attacker_key, &attacker, Direction::Initiate, t + 3_600).encode();
        // - the user's side (`wrap` verifying a grant it was handed)
        assert!(verify_grant_for_wrap_channel(
            &fx.descriptor,
            &forged,
            &attacker.holder_pk(),
            &attacker.noise,
            attacker.mlkem.public(),
            t
        )
        .is_err());
        // - the provider's side (`expose` authorizing the initiator of a handshake): no
        //   authorization, so no session keys and no connection to the service
        assert!(authorize_handshake_peer(&fx.descriptor, &forged, &attacker.noise, t).is_err());
        // - a grant v1 under any key is not a grant of this profile
        assert!(authorize_handshake_peer(
            &fx.descriptor,
            &[0u8; ct_common::channel::SignedChannelGrant::WIRE_LEN],
            &attacker.noise,
            t
        )
        .is_err());
        // - the control plane's own API does not store it either, even for the owner
        let body = json!({ "grant": h(&forged), "noise_attestation": h(&fx.attestation(&attacker)) });
        let (status, _) = call(&app, "POST", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // And a grant row written next to the member row is still only the forged grant:
        // the same two checks refuse it wherever it is read from.
        fx.channels
            .wrap_writer()
            .execute(
                "INSERT INTO wrap_grants (channel, holder, grant_bytes, grant_digest, expires_at, issued_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&fx.channel().0[..], &attacker.holder_pk()[..], &forged, &[0u8; 32][..], db_time(t + 3_600), db_time(t)],
            )
            .unwrap();
        assert!(authorize_handshake_peer(&fx.descriptor, &forged, &attacker.noise, t).is_err());

        // The honest member, with the operator's grant, passes the very same check.
        let (bob, _) = fx.invite_and_issue(0x3a, None, t);
        let bob = User { holder: bob, ..User::new(0x3a) };
        let (_, v) = call(&app, "GET", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), None).await;
        let rows = v["members"].as_array().unwrap();
        assert_eq!(rows.len(), 3, "provider, bob, and the injected row (visible to the owner)");
        let bob_grant = fx
            .channels
            .wrap_writer()
            .query_row(
                "SELECT grant_bytes FROM wrap_grants WHERE channel = ?1 AND holder = ?2",
                params![&fx.channel().0[..], &bob.holder_pk()[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap();
        authorize_handshake_peer(&fx.descriptor, &bob_grant, &bob.noise, t).expect("the operator's grant authorizes");
    }

    #[tokio::test]
    async fn the_authorize_answer_names_the_profile_only_for_a_legacy_forward_channel() {
        let fx = Fixture::new(0x26, "alice");
        let t = now();
        let provider = fx.add_provider(t);
        // A classic channel next to it, same store.
        let classic = ChannelId([0xC1; 32]);
        let member = [0x44; 32];
        assert!(fx.channels.register_channel(&classic, &[0xEE; 32], "alice").unwrap());
        assert!(fx.channels.add_member(&classic, "alice", &member, &[0xd4; 32], &[0u8; 64]).unwrap());

        let admin = [0x7a; 32];
        let internal = crate::service::internal_channel_authorize_router(
            fx.channels.clone(),
            Arc::new(crate::storage::SqliteTopologyStore::open_in_memory().unwrap()),
            admin,
        );
        let ask = |channel: ChannelId, holder: [u8; 32]| {
            let app = internal.clone();
            async move {
                let resp = app
                    .oneshot(
                        Request::post("/internal/channel/authorize")
                            .header("content-type", "application/json")
                            .header("x-ct-admin-token", h(&admin))
                            .body(Body::from(json!({ "channel": h(&channel.0), "holder": h(&holder) }).to_string()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                (status, String::from_utf8(to_bytes(resp.into_body(), 1 << 16).await.unwrap().to_vec()).unwrap())
            }
        };
        let (status, body) = ask(fx.channel(), provider).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(r#""profile":"legacy-forward""#), "{body}");

        // The classic answer is byte for byte what it was before the profile existed.
        let (status, body) = ask(classic, member).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            format!(
                r#"{{"operator_pubkey":"{}","noise_pubkey":"{}","noise_attestation":"{}"}}"#,
                h(&[0xEE; 32]),
                h(&[0xd4; 32]),
                h(&[0u8; 64])
            )
        );
    }

    // ----- revocation, reports, lifecycle -----

    #[tokio::test]
    async fn revoking_a_member_lists_its_grant_removes_it_and_withholds_the_grant() {
        let fx = Fixture::new(0x27, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let provider = fx.add_provider(t);
        let (bob, commit) = fx.invite_and_issue(0x3b, Some("Bob"), t);
        let bob_pk = bob.verifying_key().to_bytes();
        fx.report(&bob, HopKex::Hybrid, t);
        let digest = fx.grant_digest(&bob_pk).unwrap();
        let path = format!("/me/wrap/channels/{ch}/members/{}/revoke", h(&bob_pk));

        assert_eq!(call(&app, "POST", &path, None, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "POST", &path, Some("mallory"), None).await.0, StatusCode::FORBIDDEN);
        assert!(!fx.channels.is_grant_revoked(&fx.channel(), &digest).unwrap());

        let (status, v) = call(&app, "POST", &path, Some("alice"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["revoked_grant"], h(&digest));
        assert!(fx.channels.is_grant_revoked(&fx.channel(), &digest).unwrap(), "the edge and both ends ask for this digest");
        assert!(!fx.channels.is_member(&fx.channel(), &bob_pk).unwrap(), "and new joins are refused as not-member");
        assert!(fx.channels.is_member(&fx.channel(), &provider).unwrap());

        let (status, v) =
            call(&app, "GET", &format!("/wrap/v1/channels/{ch}/redemptions/{}/{}", h(&commit), h(&bob_pk)), None, None).await;
        assert_eq!((status, v["status"].as_str()), (StatusCode::OK, Some("revoked")));
        assert!(v.get("grant").is_none(), "a removed member does not get its grant back from here");

        // Its report is gone and it cannot file a new one.
        let (_, v) = call(&app, "GET", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), None).await;
        assert_eq!(v["members"].as_array().unwrap().len(), 1);
        let again = fx.signed_report(&bob, HopKex::Hybrid, now());
        let (status, _) = call(&app, "POST", "/wrap/v1/status", None, Some(json!({ "report": h(&again.encode()) }))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Revoking twice is harmless.
        assert_eq!(call(&app, "POST", &path, Some("alice"), None).await.0, StatusCode::OK);
    }

    /// Gate G18: the provider's `expose` revokes by signing a list; the control plane is how
    /// that list reaches the members and the edge. Before this route existed a revocation
    /// made in `expose` never left the provider's host when a control plane served the channel.
    #[tokio::test]
    async fn an_operator_signed_revocation_list_is_stored_served_and_applied_for_the_edge() {
        let fx = Fixture::new(0x2a, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let provider = fx.add_provider(t);
        let (bob, commit) = fx.invite_and_issue(0x3c, Some("Bob"), t);
        let bob_pk = bob.verifying_key().to_bytes();
        let digest = fx.grant_digest(&bob_pk).unwrap();
        let unknown = [0x77u8; 32];
        let path = format!("/me/wrap/channels/{ch}/revocations");
        let public = format!("/wrap/v1/channels/{ch}/revocations");

        assert_eq!(call(&app, "GET", &public, None, None).await.0, StatusCode::NOT_FOUND, "nothing published yet");

        // An empty list is what `expose` publishes every few seconds: stored, nothing revoked.
        let empty = fx.revocations(&[], t);
        let body = json!({ "revocations": h(&empty) });
        assert_eq!(call(&app, "POST", &path, None, Some(body.clone())).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&app, "POST", &path, Some("mallory"), Some(body.clone())).await.0, StatusCode::FORBIDDEN);
        let (status, v) = call(&app, "POST", &path, Some("alice"), Some(body)).await;
        assert_eq!((status, v["newly_revoked"].as_u64()), (StatusCode::OK, Some(0)), "{v}");
        let (status, v) = call(&app, "GET", &public, None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["revocations"], h(&empty), "members get the operator's bytes, unchanged");
        assert_eq!(v["issued_at"], t);
        assert!(fx.channels.is_member(&fx.channel(), &bob_pk).unwrap());

        // The owner's session alone cannot revoke through this route: the bytes must carry
        // the operator's signature, for this channel.
        let other = Fixture::new(0x2b, "alice");
        let foreign = other.revocations(&[digest], t + 1);
        let (status, _) = call(&app, "POST", &path, Some("alice"), Some(json!({ "revocations": h(&foreign) }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "another operator's list");
        let mut cut = fx.revocations(&[digest], t + 1);
        let last = cut.len() - 1;
        cut[last] ^= 1;
        let (status, _) = call(&app, "POST", &path, Some("alice"), Some(json!({ "revocations": h(&cut) }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "a broken signature");
        assert!(!fx.channels.is_grant_revoked(&fx.channel(), &digest).unwrap());

        // The real list: bob's grant and one the control plane never stored.
        let list = fx.revocations(&[digest, unknown], t + 2);
        let (status, v) = call(&app, "POST", &path, Some("alice"), Some(json!({ "revocations": h(&list) }))).await;
        assert_eq!((status, v["newly_revoked"].as_u64()), (StatusCode::OK, Some(2)), "{v}");
        assert!(fx.channels.is_grant_revoked(&fx.channel(), &digest).unwrap(), "the edge's sweep asks for this digest");
        assert!(fx.channels.is_grant_revoked(&fx.channel(), &unknown).unwrap());
        assert!(!fx.channels.is_member(&fx.channel(), &bob_pk).unwrap(), "and the edge refuses a new join as not-member");
        assert!(fx.channels.is_member(&fx.channel(), &provider).unwrap(), "nobody else is touched");
        let (_, v) =
            call(&app, "GET", &format!("/wrap/v1/channels/{ch}/redemptions/{}/{}", h(&commit), h(&bob_pk)), None, None).await;
        assert_eq!(v["status"], "revoked");
        assert!(v.get("grant").is_none());
        let (_, v) = call(&app, "GET", &public, None, None).await;
        assert_eq!(v["revocations"], h(&list));

        // Playing the earlier, empty list back does not replace the later one; the same list
        // again is harmless.
        let (status, _) = call(&app, "POST", &path, Some("alice"), Some(json!({ "revocations": h(&empty) }))).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, v) = call(&app, "POST", &path, Some("alice"), Some(json!({ "revocations": h(&list) }))).await;
        assert_eq!((status, v["newly_revoked"].as_u64()), (StatusCode::OK, Some(0)));
        let (_, v) = call(&app, "GET", &public, None, None).await;
        assert_eq!(v["revocations"], h(&list));

        // Deleting the channel leaves no list behind.
        assert!(fx.channels.delete_channel("alice", &fx.channel()).unwrap());
        assert_eq!(fx.channels.wrap_revocations(&fx.channel()).unwrap(), None);
    }

    #[tokio::test]
    async fn a_status_report_is_taken_from_a_member_only_signed_fresh_and_newer() {
        let fx = Fixture::new(0x28, "alice");
        let app = app(&fx);
        let ch = h(&fx.channel().0);
        let t = now();
        let (bob, _) = fx.invite_and_issue(0x3c, None, t);
        let post = |r: &SignedWrapStatusReport| json!({ "report": h(&r.encode()) });

        let report = fx.signed_report(&bob, HopKex::Classical, t);
        assert_eq!(call(&app, "POST", "/wrap/v1/status", None, Some(post(&report))).await.0, StatusCode::OK);
        assert_eq!(
            call(&app, "POST", "/wrap/v1/status", None, Some(post(&report))).await.0,
            StatusCode::CONFLICT,
            "a replay is not newer"
        );
        let (_, v) = call(&app, "GET", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), None).await;
        let reported = &v["members"][0]["reported"];
        assert_eq!(reported["role"], "wrap");
        assert_eq!(reported["suite"], "ct-e2e/1");
        assert_eq!(reported["hop"], "classical");
        assert_eq!(reported["edge_ca_pinned"], true);
        assert_eq!(reported["agent_version"], "0.9.0");

        // Not a member; a signature by another key; a clock far off.
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x3d; 32]);
        let r = fx.signed_report(&stranger, HopKex::Hybrid, t + 1);
        assert_eq!(call(&app, "POST", "/wrap/v1/status", None, Some(post(&r))).await.0, StatusCode::FORBIDDEN);
        let mut forged = fx.signed_report(&stranger, HopKex::Hybrid, t + 1);
        forged.report.holder = bob.verifying_key().to_bytes();
        assert_eq!(call(&app, "POST", "/wrap/v1/status", None, Some(post(&forged))).await.0, StatusCode::FORBIDDEN);
        let old = fx.signed_report(&bob, HopKex::Hybrid, t - STATUS_SKEW_SECS - 60);
        assert_eq!(call(&app, "POST", "/wrap/v1/status", None, Some(post(&old))).await.0, StatusCode::BAD_REQUEST);
        let (status, _) = call(&app, "POST", "/wrap/v1/status", None, Some(json!({ "report": "00" }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // A newer one replaces the stored one.
        let newer = fx.signed_report(&bob, HopKex::Hybrid, t + 2);
        assert_eq!(call(&app, "POST", "/wrap/v1/status", None, Some(post(&newer))).await.0, StatusCode::OK);
        let (_, v) = call(&app, "GET", &format!("/me/wrap/channels/{ch}/members"), Some("alice"), None).await;
        assert_eq!(v["members"][0]["reported"]["hop"], "hybrid");
    }

    #[test]
    fn the_operator_key_of_a_legacy_forward_channel_is_never_rotated_and_its_rows_go_with_it() {
        let fx = Fixture::new(0x29, "alice");
        let t = 5_000;
        fx.add_provider(t);
        let (bob, _) = fx.invite_and_issue(0x3e, None, t);
        fx.report(&bob, HopKex::Hybrid, t);
        fx.invite(None, t);

        // The classic register route with `confirm_rekey` would replace the operator key.
        // For a channel of the profile the id commits to that key: refused.
        let outcome = fx
            .channels
            .register_channel_if_under_owned_limit(&fx.channel(), &[0x99; 32], "alice", 100, true)
            .unwrap();
        assert_eq!(outcome, crate::storage::RegisterChannelOutcome::OperatorMismatch);
        assert_eq!(fx.channels.operator_pubkey(&fx.channel()).unwrap(), Some(*fx.descriptor.operator.ed25519()));

        // Deleting the channel leaves nothing of the profile behind.
        assert!(!fx.channels.delete_channel("mallory", &fx.channel()).unwrap());
        assert!(fx.channels.delete_channel("alice", &fx.channel()).unwrap());
        for table in WRAP_CHANNEL_TABLES {
            let left: i64 = fx
                .channels
                .wrap_writer()
                .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE channel = ?1"), params![&fx.channel().0[..]], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(left, 0, "{table} rows outlived the channel");
        }
        assert!(!fx.channels.is_wrap_channel(&fx.channel()).unwrap());
    }

    #[test]
    fn a_classic_channel_id_is_not_taken_over_by_a_manifest_and_the_channel_limit_holds() {
        // An id registered as a classic channel under another operator key: the manifest
        // cannot be attached to it. (It would take a hash collision to even get here.)
        let fx = Fixture::unregistered(0x2a, "alice");
        assert!(fx.channels.register_channel(&fx.channel(), &[0x01; 32], "alice").unwrap());
        assert_eq!(
            fx.channels.wrap_register(&fx.manifest, "alice", 100, 1_000).unwrap(),
            WrapRegisterOutcome::OperatorMismatch
        );
        assert!(!fx.channels.is_wrap_channel(&fx.channel()).unwrap());

        let other = Fixture::unregistered_in(fx.channels.clone(), 0x2b, "alice");
        assert_eq!(other.channels.wrap_register(&other.manifest, "alice", 1, 1_000).unwrap(), WrapRegisterOutcome::OverLimit);
        assert_eq!(other.channels.wrap_register(&other.manifest, "alice", 2, 1_000).unwrap(), WrapRegisterOutcome::Registered);
    }

    #[test]
    fn a_file_backed_store_reads_its_own_writes_through_the_reader_pool() {
        // In memory every method shares the one connection. On disk the read-only methods
        // use the reader pool: what a write committed must be visible to the next read, and
        // the schema must exist on a database that predates the profile.
        let path = std::env::temp_dir().join(format!(
            "ct-wrap-store-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path_str = path.to_str().unwrap().to_string();
        {
            let store = Arc::new(SqliteChannelStore::open(&path_str).unwrap());
            let fx = Fixture::unregistered_in(store, 0x2c, "alice");
            assert!(!fx.channels.is_wrap_channel(&fx.channel()).unwrap());
            assert_eq!(fx.channels.wrap_register(&fx.manifest, "alice", 100, 1_000).unwrap(), WrapRegisterOutcome::Registered);
            assert!(fx.channels.is_wrap_channel(&fx.channel()).unwrap());
            let t = 2_000;
            let (bob, commit) = fx.invite_and_issue(0x3f, Some("Bob"), t);
            let bob_pk = bob.verifying_key().to_bytes();
            assert!(matches!(
                fx.channels.wrap_redemption_status(&fx.channel(), &commit, &bob_pk).unwrap(),
                Some(RedemptionStatus::Issued(_))
            ));
            assert_eq!(fx.channels.wrap_members(&fx.channel(), "alice").unwrap().unwrap().len(), 1);
            assert!(fx.channels.wrap_revoke_member(&fx.channel(), "alice", &bob_pk, t).unwrap().is_some());
            assert_eq!(
                fx.channels.wrap_redemption_status(&fx.channel(), &commit, &bob_pk).unwrap(),
                Some(RedemptionStatus::Revoked)
            );
        }
        // Reopened: everything is still there (and creating the schema twice is harmless).
        let reopened = SqliteChannelStore::open(&path_str).unwrap();
        assert_eq!(reopened.wrap_channels_owned_by("alice").unwrap().len(), 1);
        drop(reopened);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path_str}{suffix}"));
        }
    }

    #[test]
    fn a_write_of_another_store_in_between_never_fails_a_write_of_this_one() {
        // The control plane's stores share one database file, each through its own
        // connection. While a provider's requests are served, another store commits (here: a
        // second connection writing a table of its own, as the ledger or the audit log do).
        // Found on the host test: `ct-agent expose` got "500 database is locked" for its
        // first invitation while the control plane was writing something else.
        let path = std::env::temp_dir().join(format!(
            "ct-wrap-busy-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path_str = path.to_str().unwrap().to_string();
        let store = Arc::new(SqliteChannelStore::open(&path_str).unwrap());
        let fx = Fixture::unregistered_in(store, 0x2d, "alice");
        assert_eq!(fx.channels.wrap_register(&fx.manifest, "alice", 100, 1_000).unwrap(), WrapRegisterOutcome::Registered);
        let commit = fx.invite(None, 2_000);
        let other = crate::storage::open_tuned(&path_str).unwrap();
        other.execute_batch("CREATE TABLE another_store (n INTEGER)").unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut commits = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    other.execute("INSERT INTO another_store (n) VALUES (?1)", params![commits as i64]).unwrap();
                    commits += 1;
                    // A busy store, not a spinning one: this store's writes get their turn.
                    std::thread::sleep(std::time::Duration::from_micros(100));
                }
                commits
            })
        };
        // The same read-then-write transaction every owner route runs, 2000 times.
        let mut failed = Vec::new();
        for i in 0..2_000u64 {
            let outcome = fx.channels.wrap_withdraw_invitation(&fx.channel(), "alice", &commit, 3_000 + i);
            if !matches!(outcome, Ok(Some(true))) {
                failed.push(format!("write {i}: {outcome:?}"));
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let commits = writer.join().unwrap();
        assert!(commits > 200, "the other store wrote in between ({commits} commits)");
        assert!(failed.is_empty(), "{} of 2000 writes failed, first: {}", failed.len(), failed[0]);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path_str}{suffix}"));
        }
    }

    #[test]
    fn reject_reasons_and_labels_are_constrained() {
        assert!(reason_ok("bad-proof"));
        assert!(!reason_ok(""));
        assert!(!reason_ok("Bad Proof"));
        assert!(!reason_ok(&"a".repeat(MAX_REASON + 1)));
        assert_eq!(clean_label(Some("  Bob  ".into())).unwrap(), Some("Bob".to_string()));
        assert_eq!(clean_label(Some("   ".into())).unwrap(), None);
        assert!(clean_label(Some("a\nb".into())).is_err());
        assert!(clean_label(Some("x".repeat(MAX_LABEL + 1))).is_err());
    }
}
