//! The storage contract and the built-in stores.
//!
//! The guard holds all security logic; a store only persists records and performs two
//! operations atomically: [`SessionStore::apply`] (rotate, mark used, update) and the lookups.
//! Implement [`SessionStore`] for your own backend and run the
//! `store_conformance!` (feature `testing`) suite against it.

mod memory;
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
mod postgres;
#[cfg(feature = "valkey")]
#[cfg_attr(docsrs, doc(cfg(feature = "valkey")))]
mod valkey;

use std::future::Future;

use time::OffsetDateTime;
use uuid::Uuid;

/// The bucket a session id belongs to: its last byte. Sharded stores keep all of a session's
/// records in this bucket, and the guard sets that byte when it creates the id.
pub fn session_bucket(id: Uuid) -> u8 {
    id.as_bytes()[15]
}

/// The bucket a token belongs to: the first byte of its hash. A session's tokens share its
/// [`session_bucket`] when the store is [sharded](SessionStore::sharded).
pub fn token_bucket(hash: &TokenHash) -> u8 {
    hash.as_bytes()[0]
}

pub use memory::MemoryStore;
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use postgres::PgStore;
#[cfg(feature = "valkey")]
#[cfg_attr(docsrs, doc(cfg(feature = "valkey")))]
pub use valkey::ValkeyStore;

use crate::{
    error::StoreError,
    event::{EventKind, SessionEvent, SessionOrigin},
    fingerprint::Baseline,
    token::TokenHash,
};

/// A stored session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    /// Session id. Safe to show and log; key your own per-session data by it.
    pub id: Uuid,
    /// The subject in canonical JSON form (see [`Subject`](crate::Subject)).
    pub subject: String,
    /// When the session was created.
    pub created_at: OffsetDateTime,
    /// When the subject last proved who they are (login or completed step-up).
    pub authenticated_at: OffsetDateTime,
    /// Last request, written at most once per
    /// [`last_seen_write_interval`](crate::GuardConfig::last_seen_write_interval).
    pub last_seen_at: OffsetDateTime,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// Requests are rejected until step-up completes.
    pub step_up_required: bool,
    /// What the session's client looks like.
    pub baseline: Baseline,
    /// Where the session started. `None` for sessions created before 0.2.
    pub origin: Option<SessionOrigin>,
}

/// A stored token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    /// SHA-256 of the token.
    pub hash: TokenHash,
    /// When it was issued.
    pub issued_at: OffsetDateTime,
    /// When a client first presented it. `None` means its response may never have arrived.
    pub first_used_at: Option<OffsetDateTime>,
    /// When a newer token replaced it. `None` for the session's current token.
    pub superseded_at: Option<OffsetDateTime>,
    /// When it was last marked used. A reissue is marked by the update whose rotation inserts
    /// it, so it starts at `issued_at`; every other [`SessionUpdate::mark_used`] is a
    /// presentation and sets it to the update's `now`, but strictly after `issued_at` (one
    /// microsecond after it if `now` is not later). So `last_used_at == issued_at` holds until
    /// a client presents the reissue to [`Guard::authenticate`](crate::Guard::authenticate) of
    /// a version that records it ([`Guard::peek`](crate::Guard::peek) never marks it; see
    /// [`is_unpresented_reissue`](Self::is_unpresented_reissue)).
    ///
    /// `None` means unknown, and counts as presented: a token never used, one used before this
    /// field existed, one written by a binary that does not set it, or one from a store that
    /// does not track it. During a rolling upgrade an older binary also reads and presents
    /// tokens without updating this field, so a reissue it served keeps
    /// `last_used_at == issued_at`; hence the double-loss reissue is off until every instance
    /// tracks it (see [`orphan_reissue_limit`](crate::GuardConfigBuilder::orphan_reissue_limit)).
    pub last_used_at: Option<OffsetDateTime>,
}

impl TokenRecord {
    /// Whether this is a reissue no client has presented yet: marked used when issued
    /// (`first_used_at == issued_at`) and never since (`last_used_at == issued_at`). Rows without
    /// `last_used_at` (older binaries, stores that do not track it) never qualify. Older
    /// binaries also present reissues without marking them, which is why the double-loss
    /// reissue is opt-in.
    pub fn is_unpresented_reissue(&self) -> bool {
        self.first_used_at == Some(self.issued_at) && self.last_used_at == Some(self.issued_at)
    }
}

/// Result of [`SessionStore::find_by_token`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenLookup {
    /// The session the token belongs to.
    pub session: SessionRecord,
    /// The token itself.
    pub token: TokenRecord,
    /// Whether any token issued after this one in the same session has been presented
    /// (`first_used_at` set).
    pub newer_token_used: bool,
}

/// Which token a [`Rotation`] replaces. Each variant is a condition evaluated atomically
/// against the session's current token; if it does not hold, nothing rotates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supersede {
    /// Only if this exact token is still current. Two concurrent requests with the same token
    /// both ask for this; exactly one wins.
    Exact(TokenHash),
    /// Only if the current token was issued strictly before this instant.
    CurrentIssuedBefore(OffsetDateTime),
    /// Whatever token is current.
    Current,
    /// Only if this exact token is current and still an unpresented reissue
    /// ([`TokenRecord::is_unpresented_reissue`]), checked atomically with the rotation. The guard
    /// uses it to reissue a double-loss orphan; a client presenting the reissue in the meantime
    /// makes it fail, and the orphan counts as reuse. Stores that do not track `last_used_at`
    /// must never let it hold.
    UnpresentedReissue(TokenHash),
}

/// What an event claim is deduplicated by. See [`SessionStore::claim_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClaimScope<'a> {
    /// One session; used for unenforced events.
    Session(Uuid),
    /// Every session of a subject (canonical JSON); used for hook alerts.
    Subject(&'a str),
}

/// Replace the current token with a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    /// Hash of the new token; becomes current with `issued_at = now`.
    pub new_token: TokenHash,
    /// Which token is replaced (its `superseded_at` becomes `now`).
    pub supersede: Supersede,
    /// Delete this session's tokens superseded strictly before this instant.
    pub prune_superseded_before: OffsetDateTime,
}

/// Everything one request changes, applied atomically by [`SessionStore::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionUpdate {
    /// The session to update.
    pub session_id: Uuid,
    /// The request time; `last_seen_at` becomes this.
    pub now: OffsetDateTime,
    /// Set this token's `first_used_at` to `now` if it is still unset, and its `last_used_at`
    /// to `now`: exactly `now` for the token this update's rotation inserts, otherwise no
    /// earlier than one microsecond after the token's `issued_at`.
    pub mark_used: Option<TokenHash>,
    /// Replace the baseline.
    pub baseline: Option<Baseline>,
    /// Set the step-up flag.
    pub step_up_required: Option<bool>,
    /// Set `authenticated_at`.
    pub authenticated_at: Option<OffsetDateTime>,
    /// Rotate the token.
    pub rotation: Option<Rotation>,
}

impl SessionUpdate {
    /// An update that only touches `last_seen_at`.
    pub fn touch(session_id: Uuid, now: OffsetDateTime) -> Self {
        Self {
            session_id,
            now,
            mark_used: None,
            baseline: None,
            step_up_required: None,
            authenticated_at: None,
            rotation: None,
        }
    }
}

/// Session persistence.
///
/// Every method must be safe to call concurrently from many processes. Each returned future
/// must be `Send`. Timestamps may be stored at microsecond precision.
pub trait SessionStore: Send + Sync + 'static {
    /// Whether the store partitions data into [buckets](session_bucket) that must be co-located.
    ///
    /// When `true`, the guard gives every session an id whose [`session_bucket`] it picks, and
    /// mines each of the session's tokens until its [`token_bucket`] is the same, so one session's
    /// records always live together. The default, `false`, skips that work.
    fn sharded(&self) -> bool {
        false
    }

    /// Stores a new session with `token` as its current token (`issued_at = created_at`,
    /// unused, not superseded).
    fn insert_session(
        &self,
        session: &SessionRecord,
        token: &TokenHash,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Finds the session holding `token`, current or superseded.
    fn find_by_token(&self, token: &TokenHash) -> impl Future<Output = Result<Option<TokenLookup>, StoreError>> + Send;

    /// The tokens issued after `token` in its session that have been used (`first_used_at`
    /// set), oldest first; empty for an unknown token. `None` means the store does not support
    /// this lookup.
    ///
    /// The guard asks only when [`TokenLookup::newer_token_used`] is set, to tell a parallel
    /// request that raced an orphan reissue from a replayed token. Without it (the default)
    /// every such request counts as reuse and revokes the session.
    fn newer_used_tokens(
        &self,
        token: &TokenHash,
    ) -> impl Future<Output = Result<Option<Vec<TokenRecord>>, StoreError>> + Send {
        let _ = token;
        std::future::ready(Ok(None))
    }

    /// How many of the session's tokens issued at or after `since` were reissues: marked used
    /// by the update that issued them (`first_used_at == issued_at`). `None` means the store
    /// does not support this lookup.
    ///
    /// The guard bounds how often it reissues a token whose earlier reissue was lost with it
    /// (see [`orphan_reissue_limit`](crate::GuardConfigBuilder::orphan_reissue_limit)). Without
    /// it (the default) such a token always counts as reuse and revokes the session.
    fn reissued_tokens_since(
        &self,
        session_id: Uuid,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<u32>, StoreError>> + Send {
        let _ = (session_id, since);
        std::future::ready(Ok(None))
    }

    /// Applies `update` atomically, in this order:
    ///
    /// 1. If `rotation` is set and its [`Supersede`] condition holds for the current token:
    ///    supersede it, insert the new token as current, prune old superseded tokens.
    /// 2. If `mark_used` belongs to the session, set its `first_used_at` (if unset) and its
    ///    `last_used_at` to `now` (at least `issued_at` plus one microsecond). It may name the
    ///    token step 1 just inserted (a reissue), which then has both equal to its `issued_at`.
    /// 3. Set `last_seen_at = now` and every `Some` field.
    ///
    /// A session must never have more than one current token. Returns whether the rotation
    /// happened; a missing session is not an error and returns `false`.
    fn apply(&self, update: &SessionUpdate) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes a session and its tokens. Returns whether it existed.
    fn delete_session(&self, session_id: Uuid) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Deletes every session of `subject` (canonical JSON). Returns the ids it deleted.
    fn delete_subject_sessions(&self, subject: &str) -> impl Future<Output = Result<Vec<Uuid>, StoreError>> + Send;

    /// Every session of `subject` (canonical JSON), including expired ones not yet purged.
    fn list_subject_sessions(
        &self,
        subject: &str,
    ) -> impl Future<Output = Result<Vec<SessionRecord>, StoreError>> + Send;

    /// Deletes sessions with `expires_at <= now` or `last_seen_at <= idle_cutoff`. Returns how
    /// many.
    fn delete_expired(
        &self,
        now: OffsetDateTime,
        idle_cutoff: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Appends a security event. Stores without an event log may discard it.
    fn record_event(&self, event: &SessionEvent) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Deletes events with `at < cutoff`. Returns how many. Also deletes event claims older
    /// than `cutoff`.
    fn delete_events_before(&self, cutoff: OffsetDateTime) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Claims the right to report a `kind` event for `scope`, for deduplication across
    /// processes. Succeeds (`true`) unless a claim for the same scope and kind was made after
    /// `now - window`, and records `now` as the new claim when it does. Session and subject
    /// claims are independent. Must be atomic across processes.
    ///
    /// The guard claims [`ClaimScope::Session`] before recording an unenforced event
    /// (`shadow_dedup_window`) and [`ClaimScope::Subject`] before calling the hook for an
    /// enforced one (`alert_dedup_window`).
    ///
    /// The default always succeeds, which leaves shadow deduplication to each process and
    /// disables alert deduplication.
    fn claim_event(
        &self,
        scope: ClaimScope<'_>,
        kind: EventKind,
        now: OffsetDateTime,
        window: time::Duration,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let _ = (scope, kind, now, window);
        std::future::ready(Ok(true))
    }
}

impl<T: SessionStore> SessionStore for std::sync::Arc<T> {
    fn sharded(&self) -> bool {
        (**self).sharded()
    }

    fn insert_session(
        &self,
        session: &SessionRecord,
        token: &TokenHash,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).insert_session(session, token)
    }

    fn find_by_token(&self, token: &TokenHash) -> impl Future<Output = Result<Option<TokenLookup>, StoreError>> + Send {
        (**self).find_by_token(token)
    }

    fn newer_used_tokens(
        &self,
        token: &TokenHash,
    ) -> impl Future<Output = Result<Option<Vec<TokenRecord>>, StoreError>> + Send {
        (**self).newer_used_tokens(token)
    }

    fn reissued_tokens_since(
        &self,
        session_id: Uuid,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<u32>, StoreError>> + Send {
        (**self).reissued_tokens_since(session_id, since)
    }

    fn apply(&self, update: &SessionUpdate) -> impl Future<Output = Result<bool, StoreError>> + Send {
        (**self).apply(update)
    }

    fn delete_session(&self, session_id: Uuid) -> impl Future<Output = Result<bool, StoreError>> + Send {
        (**self).delete_session(session_id)
    }

    fn delete_subject_sessions(&self, subject: &str) -> impl Future<Output = Result<Vec<Uuid>, StoreError>> + Send {
        (**self).delete_subject_sessions(subject)
    }

    fn list_subject_sessions(
        &self,
        subject: &str,
    ) -> impl Future<Output = Result<Vec<SessionRecord>, StoreError>> + Send {
        (**self).list_subject_sessions(subject)
    }

    fn delete_expired(
        &self,
        now: OffsetDateTime,
        idle_cutoff: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        (**self).delete_expired(now, idle_cutoff)
    }

    fn record_event(&self, event: &SessionEvent) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).record_event(event)
    }

    fn delete_events_before(&self, cutoff: OffsetDateTime) -> impl Future<Output = Result<u64, StoreError>> + Send {
        (**self).delete_events_before(cutoff)
    }

    fn claim_event(
        &self,
        scope: ClaimScope<'_>,
        kind: EventKind,
        now: OffsetDateTime,
        window: time::Duration,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        (**self).claim_event(scope, kind, now, window)
    }
}
