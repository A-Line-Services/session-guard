//! The guard: issues, checks, rotates and revokes sessions.

mod outcome;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    collections::HashMap,
    marker::PhantomData,
    net::IpAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use time::{OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

pub use outcome::{
    AuthSession, Authenticated, IssuedToken, NewSession, Outcome, PurgeReport, Rejection, SessionInfo, StepUpOutcome,
};

use crate::{
    checks::{Check, Checks, Decision},
    client::{ClientContext, HeaderSource, resolve_client_ip},
    clock::{Clock, SystemClock},
    config::{GuardConfig, Mode, StepUpPolicy},
    error::GuardError,
    event::{ClientSummary, EventKind, SessionEvent, SessionOrigin, StaleToken, mask_ip},
    fingerprint::{Baseline, Fingerprint, UaCache},
    intel::{IpIntel, NoIpIntel},
    store::{ClaimScope, Rotation, SessionRecord, SessionStore, SessionUpdate, Supersede},
    subject::Subject,
    token::{SessionToken, TokenHash},
};

use secrecy::SecretString;

type Hook = Arc<dyn Fn(&SessionEvent) + Send + Sync>;

/// Issues, checks, rotates and revokes sessions. Cheap to clone; clones share state.
///
/// `St` is the [`SessionStore`]; `S` is your subject type (default [`Uuid`]), stored opaquely.
pub struct Guard<St, S = Uuid> {
    inner: Arc<Inner<St>>,
    _subject: PhantomData<fn() -> S>,
}

struct Inner<St> {
    store: St,
    config: GuardConfig,
    intel: Box<dyn IpIntel>,
    clock: Box<dyn Clock>,
    hook: Option<Hook>,
    ua_cache: UaCache,
    xff_warned: AtomicBool,
    shadow_seen: Mutex<ShadowSeen>,
}

/// Last time each unenforced event was recorded, for shadow-mode deduplication.
struct ShadowSeen {
    seen: HashMap<(Uuid, EventKind), OffsetDateTime>,
    pruned_at: OffsetDateTime,
}

impl<St, S> Clone for Guard<St, S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _subject: PhantomData,
        }
    }
}

impl<St, S> std::fmt::Debug for Guard<St, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

/// Builds a [`Guard`]. Start with [`Guard::builder`].
#[must_use]
pub struct GuardBuilder<St, S = Uuid> {
    store: St,
    config: GuardConfig,
    intel: Box<dyn IpIntel>,
    clock: Box<dyn Clock>,
    hook: Option<Hook>,
    _subject: PhantomData<fn() -> S>,
}

impl<St: SessionStore> Guard<St> {
    /// A guard with the default configuration and [`Uuid`] subjects.
    pub fn new(store: St) -> Self {
        Self::builder(store, GuardConfig::default()).build()
    }

    /// Starts building a guard. Subjects are [`Uuid`] unless changed with
    /// [`GuardBuilder::subject`].
    pub fn builder(store: St, config: GuardConfig) -> GuardBuilder<St> {
        GuardBuilder {
            store,
            config,
            intel: Box::new(NoIpIntel),
            clock: Box::new(SystemClock),
            hook: None,
            _subject: PhantomData,
        }
    }
}

impl<St: SessionStore, S: Subject> GuardBuilder<St, S> {
    /// Uses `T` as the subject type.
    pub fn subject<T: Subject>(self) -> GuardBuilder<St, T> {
        GuardBuilder {
            store: self.store,
            config: self.config,
            intel: self.intel,
            clock: self.clock,
            hook: self.hook,
            _subject: PhantomData,
        }
    }

    /// Country / ASN source. Without one, IP changes are judged by network prefix only.
    pub fn ip_intel(mut self, intel: impl IpIntel) -> Self {
        self.intel = Box::new(intel);
        self
    }

    /// Called synchronously once per state change, in the process that made the change, after
    /// the event is stored. When concurrent requests race, only the one whose change took
    /// effect reports it; the exception is `step_up_required`, which two requests that both
    /// trip it may each report. Keep it fast; a panic in the hook is caught and logged.
    ///
    /// Delivery is at most once. There is no outbox, so a crash between the change and the
    /// hook loses the event.
    ///
    /// With [`alert_dedup_window`](crate::GuardConfigBuilder::alert_dedup_window) set, enforced
    /// security-relevant events reach the hook at most once per subject and kind per window;
    /// the rest are still logged and stored. If the store cannot claim the alert, the hook is
    /// called anyway.
    pub fn on_event(mut self, hook: impl Fn(&SessionEvent) + Send + Sync + 'static) -> Self {
        self.hook = Some(Arc::new(hook));
        self
    }

    /// Time source (default [`SystemClock`]).
    pub fn clock(mut self, clock: impl Clock) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// Builds the guard.
    pub fn build(self) -> Guard<St, S> {
        Guard {
            inner: Arc::new(Inner {
                store: self.store,
                config: self.config,
                intel: self.intel,
                clock: self.clock,
                hook: self.hook,
                ua_cache: UaCache::new(UA_CACHE_CAPACITY),
                xff_warned: AtomicBool::new(false),
                shadow_seen: Mutex::new(ShadowSeen {
                    seen: HashMap::new(),
                    pruned_at: PrimitiveDateTime::MIN.assume_utc(),
                }),
            }),
            _subject: PhantomData,
        }
    }
}

const UA_CACHE_CAPACITY: usize = 1024;

/// Most (session, kind) pairs the local shadow dedup cache holds, about 6 MB at most.
const SHADOW_SEEN_CAPACITY: usize = 100_000;

/// How a presented token relates to its session's current token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenState {
    /// The current token.
    Current,
    /// Superseded moments ago; a request that raced the rotation.
    Grace,
    /// Superseded, but its successor was never used: the rotation response was lost.
    Orphaned,
    /// Superseded and its successor is in use: two parties hold the session.
    Reuse,
    /// An orphan presented again by the same client moments after it was reissued: a
    /// parallel request that carried the orphan too. Accepted without another reissue.
    RacedReissue,
}

impl TokenState {
    /// Facts about a superseded token, for the reuse and reissue events.
    fn stale_token(lookup: &crate::store::TokenLookup, now: OffsetDateTime) -> Option<StaleToken> {
        lookup.token.superseded_at.map(|at| {
            StaleToken::new(
                Duration::try_from(now - at).unwrap_or_default(),
                lookup.newer_token_used,
            )
        })
    }
}

/// Whether presenting the current token `token` should mark it used: its first use, or the first
/// presentation of a reissue.
fn unmarked_presentation(token: &crate::store::TokenRecord) -> bool {
    token.first_used_at.is_none() || token.is_unpresented_reissue()
}

/// Why a token classified as reuse is not a second party after all. See `spare_reuse`.
enum Spare {
    /// A parallel request that raced its own orphan's reissue.
    Raced,
    /// The orphan's reissue (this token) was lost too; reissue again in its place.
    LostReissue(TokenHash),
}

/// A token resolved to a live session with a decodable subject.
struct Resolved<S> {
    lookup: crate::store::TokenLookup,
    hash: TokenHash,
    subject: S,
    state: TokenState,
}

impl<St: SessionStore, S: Subject> Guard<St, S> {
    /// Creates a session for `subject` and returns its first token.
    ///
    /// Pass the token the client presented, if any: that session is revoked first, so a token
    /// planted before login (session fixation) never becomes authenticated. Call this only
    /// after verifying the subject's credentials, and rate-limit that endpoint yourself.
    ///
    /// # Errors
    ///
    /// Store failures, an unavailable RNG, or a subject that does not serialize.
    pub async fn login(
        &self,
        subject: &S,
        ctx: &ClientContext,
        previous_token: Option<&str>,
    ) -> Result<NewSession, GuardError> {
        let inner = &*self.inner;
        if let Some(hash) = previous_token.and_then(|t| self.presented_hash(t))
            && let Some(old) = inner.store.find_by_token(&hash).await?
            && inner.store.delete_session(old.session.id).await?
        {
            self.emit(old.session.id, &old.session.subject, EventKind::Logout, true, ctx, None)
                .await;
        }

        let encoded = crate::subject::encode(subject)?;
        let session_id = Uuid::new_v4();
        let token = self.new_token(session_id)?;
        let now = self.now();
        let info = inner.intel.lookup(ctx.ip);
        let fingerprint = Fingerprint::capture_cached(ctx, &info, &inner.ua_cache);
        let client = ClientSummary::observed(info, fingerprint.clone());
        let keep = inner.config.keep_origin_client;
        let origin = SessionOrigin {
            at: now,
            ip_prefix: mask_ip(ctx.ip),
            ip: keep.then_some(ctx.ip),
            user_agent: keep.then(|| self.user_agent(ctx)).flatten(),
            client: if keep {
                client.clone()
            } else {
                client.clone().minimized()
            },
        };
        let record = SessionRecord {
            id: session_id,
            subject: encoded,
            created_at: now,
            authenticated_at: now,
            last_seen_at: now,
            expires_at: now + inner.config.session_lifetime,
            step_up_required: false,
            baseline: Baseline::new(fingerprint),
            origin: Some(origin),
        };
        inner.store.insert_session(&record, &token.hash()).await?;
        self.emit_with(
            record.id,
            &record.subject,
            EventKind::Login,
            true,
            ctx,
            None,
            client,
            None,
        )
        .await;
        Ok(NewSession {
            session_id: record.id,
            token: self.issue(&token, record.expires_at),
        })
    }

    /// Checks a request's token with the configured checks.
    ///
    /// On success the request may proceed; send [`Authenticated::rotated`] back as
    /// `Set-Cookie` when present. Every [`Rejection`] maps to 401.
    ///
    /// # Errors
    ///
    /// Store failures only. Bad tokens and risky clients are [`Outcome::Rejected`].
    pub async fn authenticate(&self, token: &str, ctx: &ClientContext) -> Result<Outcome<S>, GuardError> {
        self.authenticate_with(token, ctx, &self.inner.config.checks).await
    }

    /// Like [`authenticate`](Self::authenticate) with other checks, for routes that need
    /// stricter (or looser) treatment. The baseline learns only the signals `checks` scored.
    ///
    /// # Errors
    ///
    /// Store failures only.
    pub async fn authenticate_with(
        &self,
        token: &str,
        ctx: &ClientContext,
        checks: &Checks,
    ) -> Result<Outcome<S>, GuardError> {
        self.authenticate_inner(token, ctx, checks).await
    }

    /// A token for `session_id`; on a [sharded](SessionStore::sharded) store, one that lands in
    /// the session's bucket.
    fn new_token(&self, session_id: Uuid) -> Result<SessionToken, GuardError> {
        if self.inner.store.sharded() {
            SessionToken::generate_in_bucket(crate::store::session_bucket(session_id))
        } else {
            SessionToken::generate()
        }
    }

    /// The rotation due for a token in `state`, with its replacement.
    fn plan_rotation(
        &self,
        session_id: Uuid,
        state: TokenState,
        issued_at: OffsetDateTime,
        hash: TokenHash,
        lost_reissue: Option<TokenHash>,
        now: OffsetDateTime,
    ) -> Result<Option<(Rotation, SessionToken)>, GuardError> {
        let config = &self.inner.config;
        let supersede = match (state, lost_reissue) {
            (TokenState::Current, _) if issued_at <= now - config.rotation_interval => Supersede::Exact(hash),
            // Rechecked by the store, so a client presenting the reissue meanwhile wins.
            (TokenState::Orphaned, Some(reissue)) => Supersede::UnpresentedReissue(reissue),
            (TokenState::Orphaned, None) => Supersede::CurrentIssuedBefore(now - config.rotation_grace),
            _ => return Ok(None),
        };
        let token = self.new_token(session_id)?;
        let rotation = Rotation {
            new_token: token.hash(),
            supersede,
            prune_superseded_before: now - config.reuse_detection,
        };
        Ok(Some((rotation, token)))
    }

    /// Scores the request: the fingerprint against the baseline, plus the token's own state.
    fn assess(
        &self,
        baseline: &Baseline,
        fingerprint: &Fingerprint,
        state: TokenState,
        now: OffsetDateTime,
        checks: &Checks,
    ) -> crate::risk::Assessment {
        let window = self.inner.config.ping_pong_window;
        let mut assessment = crate::risk::assess(baseline, fingerprint, now, window, checks);
        if state == TokenState::Orphaned {
            assessment.add(Check::OrphanedToken, checks);
        }
        assessment
    }

    async fn authenticate_inner(
        &self,
        token: &str,
        ctx: &ClientContext,
        checks: &Checks,
    ) -> Result<Outcome<S>, GuardError> {
        let inner = &*self.inner;
        let config = &inner.config;
        let now = self.now();
        let resolved = match self.resolve(token, now).await? {
            Ok(resolved) => resolved,
            Err(rejection) => return Ok(Outcome::Rejected(rejection)),
        };
        let Resolved {
            lookup,
            hash,
            subject,
            state,
        } = resolved;
        let session = &lookup.session;
        let fingerprint = self.fingerprint(ctx);
        let stale_token = TokenState::stale_token(&lookup, now);
        let (state, lost_reissue) = self.spare_state(state, &lookup, &hash, &fingerprint, now).await?;

        if state == TokenState::Reuse {
            self.revoke_for_reuse(session, ctx, stale_token).await?;
            return Ok(Outcome::Rejected(Rejection::Revoked));
        }

        let assessment = self.assess(&session.baseline, &fingerprint, state, now, checks);
        let decision = config.thresholds.decide(assessment.score);
        crate::telemetry::assessed(decision, &assessment.signals);
        let shadow = config.mode == Mode::Shadow;
        let step_up = decision == Decision::StepUp;

        if decision == Decision::Revoke || (step_up && config.step_up_policy == StepUpPolicy::Revoke) {
            self.revoke_for_risk(session, ctx, &assessment, !shadow).await?;
            if !shadow {
                return Ok(Outcome::Rejected(Rejection::Revoked));
            }
        } else if session.step_up_required && !shadow {
            return Ok(Outcome::Rejected(Rejection::StepUpRequired));
        } else if step_up {
            let enforced = config.step_up_policy == StepUpPolicy::Require && !shadow;
            self.flag_step_up(&lookup, hash, state, enforced, ctx, &assessment, now)
                .await?;
            if enforced {
                return Ok(Outcome::Rejected(Rejection::StepUpRequired));
            }
        }

        let mut update = SessionUpdate::touch(session.id, now);
        if decision == Decision::Allow {
            let mut baseline = session.baseline.clone();
            if baseline.absorb(&fingerprint, now, checks) {
                update.baseline = Some(baseline);
            }
        }

        let planned = self.plan_rotation(
            lookup.session.id,
            state,
            lookup.token.issued_at,
            hash,
            lost_reissue,
            now,
        )?;
        let new_token = planned.map(|(rotation, token)| {
            update.rotation = Some(rotation);
            token
        });
        // A reissued token counts as used from the start, so the orphan it replaces turns into
        // reuse (bar one lost reissue, see `spare_reuse`), or a thief could keep a stolen token
        // alive by dropping every successor. Its first presentation is recorded, which tells a
        // lost reissue from one a client holds.
        update.mark_used = match (state, &update.rotation) {
            (TokenState::Current, _) if unmarked_presentation(&lookup.token) => Some(hash),
            (TokenState::Orphaned, Some(rotation)) => Some(rotation.new_token),
            _ => None,
        };

        let seen_due = now - session.last_seen_at >= config.last_seen_write_interval;
        let mut rotated = None;
        if update.rotation.is_some() || update.mark_used.is_some() || update.baseline.is_some() || seen_due {
            let did_rotate = inner.store.apply(&update).await?;
            if !did_rotate && self.client_holds_reissue(lost_reissue, now).await? {
                // The reissue was presented after `spare_reuse` looked: a client holds it.
                self.revoke_for_reuse(session, ctx, stale_token).await?;
                return Ok(Outcome::Rejected(Rejection::Revoked));
            }
            if did_rotate && let Some(token) = &new_token {
                rotated = Some(self.issue(token, session.expires_at));
                if state == TokenState::Orphaned {
                    let client = self.client_summary(ctx);
                    self.emit_with(
                        session.id,
                        &session.subject,
                        EventKind::TokenReissued,
                        true,
                        ctx,
                        None,
                        client,
                        stale_token,
                    )
                    .await;
                }
            }
        }

        Ok(Outcome::Authenticated(Authenticated {
            session: AuthSession::new(session, subject),
            rotated,
            assessment,
        }))
    }

    /// Sets the step-up flag when `enforced`, and reports it.
    #[allow(clippy::too_many_arguments, reason = "one request's facts")]
    async fn flag_step_up(
        &self,
        lookup: &crate::store::TokenLookup,
        hash: TokenHash,
        state: TokenState,
        enforced: bool,
        ctx: &ClientContext,
        assessment: &crate::risk::Assessment,
        now: OffsetDateTime,
    ) -> Result<(), GuardError> {
        let session = &lookup.session;
        if enforced {
            let mut update = SessionUpdate::touch(session.id, now);
            update.step_up_required = Some(true);
            update.mark_used = (state == TokenState::Current && unmarked_presentation(&lookup.token)).then_some(hash);
            self.inner.store.apply(&update).await?;
        }
        // `apply` does not say whether the flag was already set, so racing requests each
        // report it.
        self.emit(
            session.id,
            &session.subject,
            EventKind::StepUpRequired,
            enforced,
            ctx,
            Some(assessment),
        )
        .await;
        Ok(())
    }

    /// Looks a token up without changing anything: no rotation, no `last_seen` write, no
    /// checks. `None` unless the token is current (or within its grace period) and the session
    /// is live.
    ///
    /// Nor does it mark the token presented: a reissue only ever peeked still counts as lost
    /// for the double-loss reissue (see
    /// [`orphan_reissue_limit`](crate::GuardConfigBuilder::orphan_reissue_limit)).
    ///
    /// # Errors
    ///
    /// Store failures only.
    pub async fn peek(&self, token: &str) -> Result<Option<SessionInfo<S>>, GuardError> {
        Ok(match self.resolve(token, self.now()).await? {
            Ok(resolved) if matches!(resolved.state, TokenState::Current | TokenState::Grace) => {
                SessionInfo::from_record(&resolved.lookup.session)
            }
            _ => None,
        })
    }

    /// Clears a pending step-up after the app has re-verified the subject (password, passkey,
    /// OTP…). The current client becomes the new baseline, `authenticated_at` resets and a new
    /// token is issued.
    ///
    /// `verified_subject` must be the subject the app just verified; a mismatch changes
    /// nothing. Rate-limit the verification yourself.
    ///
    /// # Errors
    ///
    /// Store failures or an unavailable RNG.
    pub async fn complete_step_up(
        &self,
        token: &str,
        ctx: &ClientContext,
        verified_subject: &S,
    ) -> Result<StepUpOutcome, GuardError> {
        let inner = &*self.inner;
        let now = self.now();
        let resolved = match self.resolve(token, now).await? {
            Ok(resolved) => resolved,
            Err(rejection) => return Ok(StepUpOutcome::Rejected(rejection)),
        };
        let session = &resolved.lookup.session;
        if resolved.state == TokenState::Reuse {
            let stale_token = TokenState::stale_token(&resolved.lookup, now);
            self.revoke_for_reuse(session, ctx, stale_token).await?;
            return Ok(StepUpOutcome::Rejected(Rejection::Revoked));
        }
        if resolved.subject != *verified_subject {
            return Ok(StepUpOutcome::SubjectMismatch);
        }

        let token = self.new_token(session.id)?;
        let mut update = SessionUpdate::touch(session.id, now);
        update.baseline = Some(session.baseline.renewed(self.fingerprint(ctx)));
        update.step_up_required = Some(false);
        update.authenticated_at = Some(now);
        // With the current token, only one of several concurrent submits replaces it.
        let supersede = match resolved.state {
            TokenState::Current => Supersede::Exact(resolved.hash),
            _ => Supersede::Current,
        };
        let rotation = Rotation {
            new_token: token.hash(),
            supersede,
            prune_superseded_before: now - inner.config.reuse_detection,
        };
        update.rotation = Some(rotation);
        if inner.store.apply(&update).await? {
            self.emit(
                session.id,
                &session.subject,
                EventKind::StepUpCompleted,
                true,
                ctx,
                None,
            )
            .await;
        } else {
            // A concurrent submit won and reports it; this one still gets a token. Or the
            // session vanished between lookup and update.
            update.rotation = Some(Rotation {
                supersede: Supersede::Current,
                ..rotation
            });
            if !inner.store.apply(&update).await? {
                return Ok(StepUpOutcome::Rejected(Rejection::Revoked));
            }
        }
        Ok(StepUpOutcome::Completed(self.issue(&token, session.expires_at)))
    }

    /// Ends the session the token belongs to. Returns whether there was one.
    ///
    /// # Errors
    ///
    /// Store failures only.
    pub async fn logout(&self, token: &str, ctx: &ClientContext) -> Result<bool, GuardError> {
        let inner = &*self.inner;
        let Some(hash) = self.presented_hash(token) else {
            return Ok(false);
        };
        let Some(lookup) = inner.store.find_by_token(&hash).await? else {
            return Ok(false);
        };
        let deleted = inner.store.delete_session(lookup.session.id).await?;
        if deleted {
            self.emit(
                lookup.session.id,
                &lookup.session.subject,
                EventKind::Logout,
                true,
                ctx,
                None,
            )
            .await;
        }
        Ok(deleted)
    }

    /// Deletes one session of `subject` by id, e.g. from a "your devices" page. Returns whether
    /// it existed; a session of another subject is left alone. `ctx` is whoever asked; it goes
    /// into the [`EventKind::Revoked`] event.
    ///
    /// # Errors
    ///
    /// Store failures or a subject that does not serialize.
    pub async fn revoke_session(&self, subject: &S, session_id: Uuid, ctx: &ClientContext) -> Result<bool, GuardError> {
        let encoded = crate::subject::encode(subject)?;
        let sessions = self.inner.store.list_subject_sessions(&encoded).await?;
        if !sessions.iter().any(|s| s.id == session_id) {
            return Ok(false);
        }
        let deleted = self.inner.store.delete_session(session_id).await?;
        if deleted {
            self.emit(session_id, &encoded, EventKind::Revoked, true, ctx, None)
                .await;
        }
        Ok(deleted)
    }

    /// Deletes every session of `subject`, e.g. after a password change. Returns how many.
    /// `ctx` is whoever asked; each session gets an [`EventKind::Revoked`] event.
    ///
    /// # Errors
    ///
    /// Store failures or a subject that does not serialize.
    pub async fn revoke_all_for_subject(&self, subject: &S, ctx: &ClientContext) -> Result<u64, GuardError> {
        let encoded = crate::subject::encode(subject)?;
        let deleted = self.inner.store.delete_subject_sessions(&encoded).await?;
        for &session_id in &deleted {
            self.emit(session_id, &encoded, EventKind::Revoked, true, ctx, None)
                .await;
        }
        Ok(deleted.len() as u64)
    }

    /// The live sessions of `subject`.
    ///
    /// # Errors
    ///
    /// Store failures or a subject that does not serialize.
    pub async fn list_sessions(&self, subject: &S) -> Result<Vec<SessionInfo<S>>, GuardError> {
        let encoded = crate::subject::encode(subject)?;
        let now = self.now();
        let records = self.inner.store.list_subject_sessions(&encoded).await?;
        Ok(records
            .iter()
            .filter(|r| self.is_live(r, now))
            .filter_map(SessionInfo::from_record)
            .collect())
    }

    /// Deletes expired sessions and events older than the retention period. Run it
    /// periodically (hourly is plenty).
    ///
    /// # Errors
    ///
    /// Store failures only.
    pub async fn purge_expired(&self) -> Result<PurgeReport, GuardError> {
        let config = &self.inner.config;
        let now = self.now();
        let sessions = self.inner.store.delete_expired(now, now - config.idle_timeout).await?;
        let events = self
            .inner
            .store
            .delete_events_before(now - config.event_retention)
            .await?;
        Ok(PurgeReport { sessions, events })
    }

    /// Runs [`purge_expired`](Self::purge_expired) now and then every `every` on the tokio
    /// runtime, logging each report (`info`) or failure (`warn`) with `tracing`. A failed run
    /// does not stop the task; abort the handle to stop it.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime, or if `every` is zero.
    #[cfg(feature = "tokio")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tokio")))]
    pub fn spawn_purge(&self, every: Duration) -> tokio::task::JoinHandle<()> {
        let guard = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match guard.purge_expired().await {
                    Ok(report) => tracing::info!(
                        sessions = report.sessions,
                        events = report.events,
                        "purged expired sessions"
                    ),
                    Err(error) => tracing::warn!(%error, "purging expired sessions failed"),
                }
            }
        })
    }

    /// Builds the [`ClientContext`] for a request from the TCP peer address and the request
    /// headers.
    ///
    /// `X-Forwarded-For` is honoured only when `peer` is a configured trusted proxy, walking
    /// right to left past trusted hops. Header values are capped at the configured length.
    pub fn client_context<H: HeaderSource + ?Sized>(&self, peer: IpAddr, headers: &H) -> ClientContext {
        let config = &self.inner.config;
        // A non-UTF-8 value stays in the chain as an empty, unparseable hop, so the peer is used
        // instead of whatever valid hops surround it.
        let forwarded: Vec<&str> = headers
            .header_values("x-forwarded-for")
            .map(|v| std::str::from_utf8(v).unwrap_or(""))
            .collect();
        if config.trusted_proxies.is_empty()
            && !forwarded.is_empty()
            && !self.inner.xff_warned.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                "X-Forwarded-For received but no trusted proxies are configured; using the peer address. \
                 Configure trusted_proxies if the app runs behind a reverse proxy."
            );
        }
        let ip = resolve_client_ip(peer, forwarded, &config.trusted_proxies);
        ClientContext::from_headers(
            ip,
            headers,
            config.tls_fingerprint_header.as_deref(),
            config.max_header_len,
        )
    }

    /// The session cookie's value from the request's `Cookie` headers, if present.
    pub fn cookie_token<'a, H: HeaderSource + ?Sized>(&self, headers: &'a H) -> Option<&'a str> {
        headers
            .header_values("cookie")
            .filter_map(|v| std::str::from_utf8(v).ok())
            .find_map(|v| self.inner.config.cookie.find_in(v))
    }

    /// A `Set-Cookie` value that deletes the session cookie.
    pub fn clear_cookie(&self) -> String {
        self.inner.config.cookie.clear_cookie()
    }

    #[cfg(feature = "aide")]
    pub(crate) fn cookie_name(&self) -> &str {
        self.inner.config.cookie.cookie_name()
    }

    /// Whether the subject last proved who they are more than `max_age` ago. Use it to demand
    /// a fresh login before sensitive actions.
    ///
    /// With a zero `max_age` it is true as soon as any time has passed since the login or
    /// step-up, so it is true for practically every request.
    pub fn requires_reauth(&self, session: &AuthSession<S>, max_age: Duration) -> bool {
        self.now() - session.authenticated_at > td(max_age)
    }

    /// Whether `value` has the shape of this guard's tokens (configured prefix, then 43
    /// base64url characters). Does not touch the store.
    pub fn is_session_token(&self, value: &str) -> bool {
        self.presented_hash(value).is_some()
    }

    fn now(&self) -> OffsetDateTime {
        self.inner.clock.now()
    }

    fn fingerprint(&self, ctx: &ClientContext) -> Fingerprint {
        Fingerprint::capture_cached(ctx, &self.inner.intel.lookup(ctx.ip), &self.inner.ua_cache)
    }

    /// The request's User-Agent, truncated to the header cap.
    fn user_agent(&self, ctx: &ClientContext) -> Option<String> {
        ctx.user_agent
            .as_deref()
            .map(|ua| crate::client::truncate(ua, self.inner.config.max_header_len).to_owned())
    }

    fn client_summary(&self, ctx: &ClientContext) -> ClientSummary {
        let info = self.inner.intel.lookup(ctx.ip);
        let fingerprint = Fingerprint::capture_cached(ctx, &info, &self.inner.ua_cache);
        ClientSummary::observed(info, fingerprint)
    }

    fn presented_hash(&self, presented: &str) -> Option<TokenHash> {
        let bare = match &self.inner.config.token_prefix {
            Some(prefix) => presented.strip_prefix(prefix.as_str())?,
            None => presented,
        };
        TokenHash::from_presented(bare)
    }

    fn issue(&self, token: &SessionToken, expires_at: OffsetDateTime) -> IssuedToken {
        // Exact capacity, so neither building the value nor boxing it into the secret leaves an
        // unwiped copy behind in a reallocated buffer.
        let prefix = self.inner.config.token_prefix.as_deref().unwrap_or("");
        let mut value = String::with_capacity(prefix.len() + token.expose().len());
        value.push_str(prefix);
        value.push_str(token.expose());
        let max_age = (expires_at - self.now()).whole_seconds();
        let set_cookie = Zeroizing::new(self.inner.config.cookie.set_cookie(&value, max_age));
        IssuedToken {
            value: SecretString::from(value),
            expires_at,
            set_cookie,
        }
    }

    fn is_live(&self, record: &SessionRecord, now: OffsetDateTime) -> bool {
        now < record.expires_at && now - record.last_seen_at < self.inner.config.idle_timeout
    }

    fn classify(&self, lookup: &crate::store::TokenLookup, now: OffsetDateTime) -> TokenState {
        match lookup.token.superseded_at {
            None => TokenState::Current,
            Some(at) if now - at <= self.inner.config.rotation_grace => TokenState::Grace,
            Some(_) if !lookup.newer_token_used => TokenState::Orphaned,
            Some(_) => TokenState::Reuse,
        }
    }

    /// Turns a reused token into the state it is spared as (see `spare_reuse`), with the lost
    /// reissue to replace when it is one; any other state passes through unchanged.
    async fn spare_state(
        &self,
        state: TokenState,
        lookup: &crate::store::TokenLookup,
        hash: &TokenHash,
        fingerprint: &Fingerprint,
        now: OffsetDateTime,
    ) -> Result<(TokenState, Option<TokenHash>), GuardError> {
        if state != TokenState::Reuse {
            return Ok((state, None));
        }
        Ok(match self.spare_reuse(lookup, hash, fingerprint, now).await? {
            Some(Spare::Raced) => (TokenState::RacedReissue, None),
            Some(Spare::LostReissue(reissue)) => (TokenState::Orphaned, Some(reissue)),
            None => (state, None),
        })
    }

    /// Whether a token classified as reuse is not a second party after all. Applies only when
    /// the request comes from the baseline's network prefix with the same browser and OS
    /// family, and the only newer token ever used is the session's current one, reissued (used
    /// from the moment it was issued):
    ///
    /// - [`Spare::Raced`] when the reissue is no more than `rotation_grace` old: a parallel
    ///   request that carried the orphan too.
    /// - [`Spare::LostReissue`], to reissue again, when no client has presented the reissue
    ///   since ([`is_unpresented_reissue`](crate::store::TokenRecord::is_unpresented_reissue):
    ///   its reply was lost as well), the orphan and the reissue are within
    ///   `orphan_reissue_window` (the reissue within `rotation_interval` when no window is set)
    ///   and the session is under `orphan_reissue_limit`. The rotation rechecks the reissue in the
    ///   store, so one presented in between still makes this reuse; one a parallel request
    ///   with the same orphan reissued first is accepted like `Raced` (see
    ///   `client_holds_reissue`).
    ///
    /// A replay from elsewhere, or of a token whose successor a client did use, stays reuse,
    /// as does an unpresented reissue superseded by another double-loss reissue: a legit
    /// double-loss orphan was itself presented, so this one proves a fork.
    async fn spare_reuse(
        &self,
        lookup: &crate::store::TokenLookup,
        hash: &TokenHash,
        fingerprint: &Fingerprint,
        now: OffsetDateTime,
    ) -> Result<Option<Spare>, GuardError> {
        let config = &self.inner.config;
        let baseline = &lookup.session.baseline;
        let known = &baseline.fingerprint;
        let same_client = !fingerprint.ip_prefix.is_empty()
            && baseline.known_prefix(&fingerprint.ip_prefix) == Some(fingerprint.ip_prefix.as_str())
            && fingerprint.browser.is_some()
            && fingerprint.browser == known.browser
            && fingerprint.os.is_some()
            && fingerprint.os == known.os;
        if !same_client {
            return Ok(None);
        }
        let Some(newer) = self.inner.store.newer_used_tokens(hash).await? else {
            return Ok(None);
        };
        let [successor] = newer.as_slice() else {
            return Ok(None);
        };
        if successor.superseded_at.is_some() || successor.first_used_at != Some(successor.issued_at) {
            return Ok(None);
        }
        if now - successor.issued_at <= config.rotation_grace {
            return Ok(Some(Spare::Raced));
        }
        let (max, per) = config.orphan_reissue_limit;
        let max_age = config.orphan_reissue_window.unwrap_or(config.rotation_interval);
        // A legit double-loss orphan was presented (the rotation away from it marked it): an
        // unpresented reissue superseded by another reissue means a second party has the orphan.
        if !successor.is_unpresented_reissue()
            || lookup.token.is_unpresented_reissue()
            || max == 0
            || now - successor.issued_at > max_age
            || self.orphan_too_old(lookup, now)
        {
            return Ok(None);
        }
        let reissues = self
            .inner
            .store
            .reissued_tokens_since(lookup.session.id, now - per)
            .await?;
        Ok(match reissues {
            Some(count) if count < max => Some(Spare::LostReissue(successor.hash)),
            _ => None,
        })
    }

    /// After a double-loss rotation of `lost_reissue` failed: whether a client holds that
    /// reissue, so the orphan is reuse. Not when a parallel request carrying the same orphan
    /// rotated it first: the reissue still shows no presentation and its only newer used token
    /// is the current one, reissued within `rotation_grace`. `None` (no double loss): `false`.
    async fn client_holds_reissue(
        &self,
        lost_reissue: Option<TokenHash>,
        now: OffsetDateTime,
    ) -> Result<bool, GuardError> {
        let Some(reissue) = lost_reissue else {
            return Ok(false);
        };
        let store = &self.inner.store;
        let grace = self.inner.config.rotation_grace;
        let Some(lookup) = store.find_by_token(&reissue).await? else {
            return Ok(true);
        };
        if lookup.token.superseded_at.is_none() || !lookup.token.is_unpresented_reissue() {
            return Ok(true);
        }
        let Some(newer) = store.newer_used_tokens(&reissue).await? else {
            return Ok(true);
        };
        Ok(match newer.as_slice() {
            [successor] => {
                successor.superseded_at.is_some()
                    || successor.first_used_at != Some(successor.issued_at)
                    || now - successor.issued_at > grace
            }
            _ => true,
        })
    }

    /// Whether an orphaned token was superseded longer ago than the reissue window allows.
    fn orphan_too_old(&self, lookup: &crate::store::TokenLookup, now: OffsetDateTime) -> bool {
        match (self.inner.config.orphan_reissue_window, lookup.token.superseded_at) {
            (Some(window), Some(at)) => now - at > window,
            _ => false,
        }
    }

    /// Finds a token's live session. Expired sessions are deleted on sight.
    async fn resolve(&self, token: &str, now: OffsetDateTime) -> Result<Result<Resolved<S>, Rejection>, GuardError> {
        let store = &self.inner.store;
        let Some(hash) = self.presented_hash(token) else {
            return Ok(Err(Rejection::NotAuthenticated));
        };
        let Some(lookup) = store.find_by_token(&hash).await? else {
            return Ok(Err(Rejection::NotAuthenticated));
        };
        if !self.is_live(&lookup.session, now) {
            store.delete_session(lookup.session.id).await?;
            return Ok(Err(Rejection::Expired));
        }
        let Some(subject) = crate::subject::decode::<S>(&lookup.session.subject) else {
            tracing::warn!(session_id = %lookup.session.id, "stored subject does not decode as the guard's subject type");
            return Ok(Err(Rejection::NotAuthenticated));
        };
        let state = self.classify(&lookup, now);
        if state == TokenState::Orphaned && self.orphan_too_old(&lookup, now) {
            // Treated like a pruned token: the session stays with whoever holds the successor.
            return Ok(Err(Rejection::NotAuthenticated));
        }
        Ok(Ok(Resolved {
            lookup,
            hash,
            subject,
            state,
        }))
    }

    /// Deletes the session when `enforced`. Only the request that deleted it reports the
    /// revocation; an unenforced one is reported once per dedup window.
    async fn revoke_for_risk(
        &self,
        session: &SessionRecord,
        ctx: &ClientContext,
        assessment: &crate::risk::Assessment,
        enforced: bool,
    ) -> Result<(), GuardError> {
        if !enforced || self.inner.store.delete_session(session.id).await? {
            self.emit(
                session.id,
                &session.subject,
                EventKind::RiskRevoked,
                enforced,
                ctx,
                Some(assessment),
            )
            .await;
        }
        Ok(())
    }

    /// Deletes the session. Only the request that deleted it reports the reuse.
    async fn revoke_for_reuse(
        &self,
        session: &SessionRecord,
        ctx: &ClientContext,
        stale_token: Option<StaleToken>,
    ) -> Result<(), GuardError> {
        if self.inner.store.delete_session(session.id).await? {
            let client = self.client_summary(ctx);
            self.emit_with(
                session.id,
                &session.subject,
                EventKind::TokenReuse,
                true,
                ctx,
                None,
                client,
                stale_token,
            )
            .await;
        }
        Ok(())
    }

    /// Records an event, calls the hook and updates metrics. Never fails: a store error is
    /// logged, a hook panic is caught. Unenforced events are recorded at most once per session
    /// and kind per dedup window. With an alert dedup window, enforced security-relevant events
    /// reach the hook at most once per subject and kind per window.
    async fn emit(
        &self,
        session_id: Uuid,
        subject: &str,
        kind: EventKind,
        enforced: bool,
        ctx: &ClientContext,
        assessment: Option<&crate::risk::Assessment>,
    ) {
        let client = self.client_summary(ctx);
        self.emit_with(session_id, subject, kind, enforced, ctx, assessment, client, None)
            .await;
    }

    /// [`emit`](Self::emit) with the client summary already built.
    #[allow(clippy::too_many_arguments)]
    async fn emit_with(
        &self,
        session_id: Uuid,
        subject: &str,
        kind: EventKind,
        enforced: bool,
        ctx: &ClientContext,
        assessment: Option<&crate::risk::Assessment>,
        client: ClientSummary,
        stale_token: Option<StaleToken>,
    ) {
        let inner = &*self.inner;
        let config = &inner.config;
        let now = self.now();
        if !enforced {
            if self.seen_recently(session_id, kind, now) {
                return;
            }
            match inner
                .store
                .claim_event(ClaimScope::Session(session_id), kind, now, config.shadow_dedup_window)
                .await
            {
                Ok(true) => {}
                Ok(false) => return,
                // Better a duplicate than a lost event.
                Err(error) => {
                    tracing::error!(%session_id, kind = kind.as_str(), %error, "failed to claim session event");
                }
            }
        }
        let alert = if inner.hook.is_some()
            && enforced
            && kind.is_security_relevant()
            && !config.alert_dedup_window.is_zero()
        {
            match inner
                .store
                .claim_event(ClaimScope::Subject(subject), kind, now, config.alert_dedup_window)
                .await
            {
                Ok(claimed) => claimed,
                // Better a duplicate than a lost alert.
                Err(error) => {
                    tracing::error!(%session_id, kind = kind.as_str(), %error, "failed to claim subject alert");
                    true
                }
            }
        } else {
            true
        };

        let event = SessionEvent {
            session_id,
            subject: subject.to_owned(),
            kind,
            enforced,
            score: assessment.map(|a| a.score),
            signals: assessment.map(|a| a.signals.clone()).unwrap_or_default(),
            ip: ctx.ip,
            user_agent: self.user_agent(ctx),
            client,
            at: now,
            stale_token,
        };
        let stale = event.stale_token.as_ref();
        let superseded_for = stale.map(|s| s.superseded_for);
        let successor_used = stale.map(|s| s.successor_used);
        if kind.is_security_relevant() {
            tracing::warn!(
                %session_id,
                kind = kind.as_str(),
                enforced,
                score = ?event.score,
                superseded_for = ?superseded_for,
                successor_used = ?successor_used,
                "session event"
            );
        } else if kind == EventKind::TokenReissued {
            // Routine, but a burst of these explains later reuse revokes.
            tracing::info!(
                %session_id,
                kind = kind.as_str(),
                superseded_for = ?superseded_for,
                successor_used = ?successor_used,
                "session event"
            );
        } else {
            tracing::debug!(%session_id, kind = kind.as_str(), "session event");
        }
        let stored = if config.minimize_stored_events {
            Cow::Owned(SessionEvent {
                ip: mask_ip(event.ip),
                user_agent: None,
                client: event.client.clone().minimized(),
                ..event.clone()
            })
        } else {
            Cow::Borrowed(&event)
        };
        if let Err(error) = inner.store.record_event(&stored).await {
            tracing::error!(%session_id, kind = kind.as_str(), %error, "failed to record session event");
        }
        if alert
            && let Some(hook) = &inner.hook
            && catch_unwind(AssertUnwindSafe(|| hook(&event))).is_err()
        {
            tracing::error!(%session_id, kind = kind.as_str(), "on_event hook panicked");
        }
        crate::telemetry::event(kind, enforced);
    }

    /// Whether this process already handled an unenforced `kind` event for the session within
    /// the dedup window; notes this one if not. A cheap first filter in front of the store's
    /// cross-process [`SessionStore::claim_event`].
    fn seen_recently(&self, session_id: Uuid, kind: EventKind, now: OffsetDateTime) -> bool {
        let window = self.inner.config.shadow_dedup_window;
        let mut state = self.inner.shadow_seen.lock().unwrap_or_else(PoisonError::into_inner);
        if now - state.pruned_at >= window || state.seen.len() >= SHADOW_SEEN_CAPACITY {
            state.seen.retain(|_, at| now - *at < window);
            state.pruned_at = now;
            if state.seen.len() >= SHADOW_SEEN_CAPACITY {
                // A flood of distinct sessions: forget everything and let the store dedupe.
                state.seen.clear();
            }
        }
        match state.seen.get(&(session_id, kind)) {
            Some(at) if now - *at < window => true,
            _ => {
                state.seen.insert((session_id, kind), now);
                false
            }
        }
    }
}

fn td(duration: Duration) -> time::Duration {
    time::Duration::try_from(duration).unwrap_or(time::Duration::MAX)
}
