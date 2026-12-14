//! Double loss: the rotation reply is lost, then the reply carrying the orphan's reissue is lost
//! too, so the client presents the orphan again after the reissue's grace.

use super::*;

/// Double-loss reissues are opt-in: the default limit is zero.
fn spares() -> Harness {
    spares_with(GuardConfig::builder())
}

fn spares_with(config: crate::config::GuardConfigBuilder) -> Harness {
    harness_with(config.orphan_reissue_limit(3, mins(60)).build().unwrap())
}

#[tokio::test]
async fn default_config_never_spares_a_double_loss() {
    let h = harness();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(4));

    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReissued), 1);
    assert_eq!(h.count(EventKind::TokenReuse), 1);
    assert_eq!(h.store.session_count(), 0);
}

/// Logs in, loses the rotation reply and then the reissue reply. Returns the orphan the client
/// still holds, one minute after the lost reissue.
async fn double_loss(h: &Harness, user: Uuid) -> String {
    let t0 = orphan(h, user).await;
    let _lost_reissue = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("orphan is reissued");
    h.advance(mins(1));
    t0
}

#[tokio::test]
async fn orphan_presented_again_after_a_lost_reissue_is_reissued_again() {
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(4));

    let reissued = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("the double-loss orphan gets another reissue");
    assert_eq!(h.count(EventKind::TokenReissued), 2);
    assert_eq!(h.count(EventKind::TokenReuse), 0);
    assert_eq!(h.store.session_count(), 1);
    authenticated(h.guard.authenticate(reissued.expose(), &home()).await.unwrap());
}

#[tokio::test]
async fn orphan_after_its_reissue_was_presented_is_reuse() {
    let h = spares();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    let reissued = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    h.advance(mins(1));
    authenticated(h.guard.authenticate(reissued.expose(), &home()).await.unwrap());

    h.advance(mins(4));
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn double_loss_orphan_from_another_client_is_reuse() {
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(4));

    // Same browser, other network.
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &mobile()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
    assert_eq!(h.store.session_count(), 0);
}

#[tokio::test]
async fn double_loss_orphan_from_another_browser_is_reuse() {
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &attacker()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn double_loss_beyond_the_reissue_window_is_reuse() {
    let h = spares_with(GuardConfig::builder().orphan_reissue_window(mins(3)));
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(3));
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn double_loss_within_the_reissue_window_is_reissued() {
    let h = spares_with(GuardConfig::builder().orphan_reissue_window(mins(5)));
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("reissued again");
    assert_eq!(h.count(EventKind::TokenReuse), 0);
}

#[tokio::test]
async fn double_loss_within_the_rotation_interval_is_reissued() {
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    // Without a window the reissue may be at most `rotation.interval` (10 minutes) old.
    h.advance(mins(9));
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("reissued again");
    assert_eq!(h.count(EventKind::TokenReuse), 0);
}

#[tokio::test]
async fn double_loss_past_the_rotation_interval_is_reuse() {
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(9) + Duration::from_secs(1));
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
    assert_eq!(h.store.session_count(), 0);
}

#[tokio::test]
async fn reissue_window_replaces_the_rotation_interval_bound() {
    let h = spares_with(GuardConfig::builder().orphan_reissue_window(mins(30)));
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(19));
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("within the window");
    assert_eq!(h.count(EventKind::TokenReuse), 0);
}

#[tokio::test]
async fn double_loss_orphan_from_another_os_is_reuse() {
    const CHROME_LINUX: &str =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
    let h = spares();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(4));
    // Same network and browser, other OS.
    let other_os = ClientContext::new(ip("203.0.113.7"))
        .with_user_agent(CHROME_LINUX)
        .with_accept_language("en-US,en;q=0.9");
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &other_os).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
    assert_eq!(h.store.session_count(), 0);
}

#[tokio::test]
async fn reissue_presented_by_a_clock_behind_instance_counts_as_presented() {
    use crate::clock::Clock as _;
    let h = spares();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    let reissued = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    let issued = h.clock.now();
    // Another instance whose clock runs a minute behind serves the reissue.
    h.clock.set(issued - mins(1));
    authenticated(h.guard.authenticate(reissued.expose(), &home()).await.unwrap());
    let hash = TokenHash::of(reissued.expose());
    let token = h.store.find_by_token(&hash).await.unwrap().unwrap().token;
    assert!(!token.is_unpresented_reissue());

    h.clock.set(issued + mins(4));
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn fourth_reissue_within_the_limit_period_is_reuse() {
    let h = spares();
    // Reissues 1 and 2: t0's lost rotation and lost reissue.
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    let z2 = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    h.advance(Duration::from_secs(1));
    authenticated(h.guard.authenticate(z2.expose(), &home()).await.unwrap());

    // Reissue 3: z2's rotation reply is lost.
    h.advance(mins(11));
    let _lost = authenticated(h.guard.authenticate(z2.expose(), &home()).await.unwrap())
        .rotated
        .unwrap();
    h.advance(mins(1));
    let _lost_reissue = authenticated(h.guard.authenticate(z2.expose(), &home()).await.unwrap())
        .rotated
        .unwrap();
    assert_eq!(h.count(EventKind::TokenReissued), 3);

    // Reissue 4 would be another double loss within the hour.
    h.advance(mins(1));
    assert_eq!(
        rejected(h.guard.authenticate(z2.expose(), &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReissued), 3);
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn reissue_limit_is_configurable() {
    let h = harness_with(
        GuardConfig::builder()
            .orphan_reissue_limit(1, mins(60))
            .build()
            .unwrap(),
    );
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
}

#[tokio::test]
async fn reissues_outside_the_limit_period_do_not_count() {
    let h = harness_with(GuardConfig::builder().orphan_reissue_limit(1, mins(2)).build().unwrap());
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(2));
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("the earlier reissue fell out of the limit period");
}

/// A [`MemoryStore`] that can pose as rows an older binary wrote (no `last_used_at`), and can
/// present a token between the guard's double-loss check and its rotation.
#[derive(Default)]
struct Hooked {
    inner: MemoryStore,
    old_binary_rows: bool,
    present_during_check: Mutex<Option<(TokenHash, OffsetDateTime)>>,
    /// Holds every double-loss check until this many requests made it, so they all rotate
    /// on the same unpresented reissue.
    check_barrier: Option<tokio::sync::Barrier>,
    /// Deletes the session after the double-loss check, as a logout racing the request would.
    delete_during_check: bool,
    /// Once a double-loss check passed, answers `newer_used_tokens` with `None`, as a store
    /// that cannot list them would.
    blind_after_check: bool,
    /// Rotates this token twice during the double-loss check and presents both successors.
    rotate_twice_during_check: Mutex<Option<(TokenHash, OffsetDateTime)>>,
    checked: std::sync::atomic::AtomicBool,
}

impl Hooked {
    fn strip(&self, mut token: crate::store::TokenRecord) -> crate::store::TokenRecord {
        if self.old_binary_rows {
            token.last_used_at = None;
        }
        token
    }
}

impl SessionStore for Hooked {
    async fn insert_session(&self, session: &SessionRecord, token: &TokenHash) -> Result<(), crate::StoreError> {
        self.inner.insert_session(session, token).await
    }

    async fn find_by_token(&self, token: &TokenHash) -> Result<Option<crate::store::TokenLookup>, crate::StoreError> {
        Ok(self.inner.find_by_token(token).await?.map(|mut lookup| {
            lookup.token = self.strip(lookup.token);
            lookup
        }))
    }

    async fn newer_used_tokens(
        &self,
        token: &TokenHash,
    ) -> Result<Option<Vec<crate::store::TokenRecord>>, crate::StoreError> {
        if self.blind_after_check && self.checked.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(None);
        }
        Ok(self
            .inner
            .newer_used_tokens(token)
            .await?
            .map(|tokens| tokens.into_iter().map(|t| self.strip(t)).collect()))
    }

    async fn reissued_tokens_since(
        &self,
        session_id: Uuid,
        since: OffsetDateTime,
    ) -> Result<Option<u32>, crate::StoreError> {
        // Runs after the guard read the reissue as unpresented, before it rotates.
        let present = self.present_during_check.lock().unwrap().take();
        if let Some((hash, at)) = present {
            let update = SessionUpdate {
                mark_used: Some(hash),
                ..SessionUpdate::touch(session_id, at)
            };
            self.inner.apply(&update).await?;
        }
        let chain = self.rotate_twice_during_check.lock().unwrap().take();
        if let Some((mut from, at)) = chain {
            let chain = [TokenHash::of("chain-1"), TokenHash::of("chain-2")];
            for next in chain {
                let update = SessionUpdate {
                    rotation: Some(crate::store::Rotation {
                        new_token: next,
                        supersede: crate::store::Supersede::Exact(from),
                        prune_superseded_before: OffsetDateTime::UNIX_EPOCH,
                    }),
                    ..SessionUpdate::touch(session_id, at)
                };
                assert!(self.inner.apply(&update).await?);
                from = next;
            }
            // Presented, not reissued, so they stay out of the reissue count.
            for next in chain {
                let update = SessionUpdate {
                    mark_used: Some(next),
                    ..SessionUpdate::touch(session_id, at + std::time::Duration::from_secs(1))
                };
                self.inner.apply(&update).await?;
            }
        }
        let count = self.inner.reissued_tokens_since(session_id, since).await;
        if let Some(barrier) = &self.check_barrier {
            barrier.wait().await;
        }
        self.checked.store(true, std::sync::atomic::Ordering::SeqCst);
        if self.delete_during_check {
            self.inner.delete_session(session_id).await?;
        }
        count
    }

    async fn apply(&self, update: &SessionUpdate) -> Result<bool, crate::StoreError> {
        self.inner.apply(update).await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<bool, crate::StoreError> {
        self.inner.delete_session(session_id).await
    }

    async fn delete_subject_sessions(&self, subject: &str) -> Result<Vec<Uuid>, crate::StoreError> {
        self.inner.delete_subject_sessions(subject).await
    }

    async fn list_subject_sessions(&self, subject: &str) -> Result<Vec<SessionRecord>, crate::StoreError> {
        self.inner.list_subject_sessions(subject).await
    }

    async fn delete_expired(&self, now: OffsetDateTime, idle_cutoff: OffsetDateTime) -> Result<u64, crate::StoreError> {
        self.inner.delete_expired(now, idle_cutoff).await
    }

    async fn record_event(&self, event: &SessionEvent) -> Result<(), crate::StoreError> {
        self.inner.record_event(event).await
    }

    async fn delete_events_before(&self, cutoff: OffsetDateTime) -> Result<u64, crate::StoreError> {
        self.inner.delete_events_before(cutoff).await
    }
}

/// A guard over `store`; returns it with its clock and the recorded event kinds.
type Kinds = Arc<Mutex<Vec<EventKind>>>;

fn hooked_guard(store: &Arc<Hooked>) -> (Guard<Arc<Hooked>>, ManualClock, Kinds) {
    let clock = ManualClock::new(start());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let config = GuardConfig::builder()
        .orphan_reissue_limit(3, mins(60))
        .build()
        .unwrap();
    let guard = Guard::builder(Arc::clone(store), config)
        .ip_intel(intel)
        .clock(clock.clone())
        .on_event(move |e: &SessionEvent| sink.lock().unwrap().push(e.kind))
        .build();
    (guard, clock, events)
}

/// Logs in, loses the rotation reply and the reissue reply; returns the orphan and the lost
/// reissue's hash, five minutes after the reissue.
async fn hooked_double_loss(guard: &Guard<Arc<Hooked>>, clock: &ManualClock) -> (String, TokenHash) {
    let t0 = guard.login(&Uuid::new_v4(), &home(), None).await.unwrap().token;
    let t0 = t0.expose().to_owned();
    clock.advance(mins(11));
    authenticated(guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    clock.advance(mins(1));
    let reissue = authenticated(guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    clock.advance(mins(5));
    (t0, TokenHash::from_presented(reissue.expose()).unwrap())
}

#[tokio::test]
async fn reissue_written_by_an_older_binary_counts_as_presented() {
    let store = Arc::new(Hooked {
        old_binary_rows: true,
        ..Hooked::default()
    });
    let (guard, clock, events) = hooked_guard(&store);
    let (t0, _) = hooked_double_loss(&guard, &clock).await;

    // first_used_at set, last_used_at NULL: an older binary may have seen it presented.
    assert_eq!(
        rejected(guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(events.lock().unwrap().last(), Some(&EventKind::TokenReuse));
}

#[tokio::test]
async fn reissue_presented_between_check_and_rotation_is_reuse() {
    let store = Arc::new(Hooked::default());
    let (guard, clock, events) = hooked_guard(&store);
    let (t0, reissue) = hooked_double_loss(&guard, &clock).await;
    *store.present_during_check.lock().unwrap() = Some((reissue, clock.now()));

    assert_eq!(
        rejected(guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    let kinds = events.lock().unwrap().clone();
    assert_eq!(kinds.iter().filter(|k| **k == EventKind::TokenReissued).count(), 1);
    assert_eq!(kinds.last(), Some(&EventKind::TokenReuse));
    assert_eq!(store.inner.session_count(), 0);
}

#[tokio::test]
async fn concurrent_double_loss_requests_rotate_once() {
    let store = Arc::new(Hooked {
        check_barrier: Some(tokio::sync::Barrier::new(3)),
        ..Hooked::default()
    });
    let (guard, clock, events) = hooked_guard(&store);
    let (t0, _) = hooked_double_loss(&guard, &clock).await;

    // All three pass the double-loss check; one rotates, the others find it rotated.
    let ctx = home();
    let (a, b, c) = tokio::join!(
        guard.authenticate(&t0, &ctx),
        guard.authenticate(&t0, &ctx),
        guard.authenticate(&t0, &ctx),
    );
    let rotated = [a, b, c]
        .into_iter()
        .filter_map(|outcome| authenticated(outcome.unwrap()).rotated)
        .collect::<Vec<_>>();
    assert_eq!(rotated.len(), 1);
    let kinds = events.lock().unwrap().clone();
    assert_eq!(kinds.iter().filter(|k| **k == EventKind::TokenReissued).count(), 2);
    assert!(!kinds.contains(&EventKind::TokenReuse));
    assert_eq!(store.inner.session_count(), 1);
    authenticated(guard.authenticate(rotated[0].expose(), &home()).await.unwrap());
}

#[tokio::test]
async fn session_deleted_between_check_and_rotation_rejects_the_orphan() {
    let store = Arc::new(Hooked {
        delete_during_check: true,
        ..Hooked::default()
    });
    let (guard, clock, _) = hooked_guard(&store);
    let (t0, _) = hooked_double_loss(&guard, &clock).await;

    // The rotation finds no session and the lost reissue is gone: no token comes back.
    assert_eq!(
        rejected(guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(store.inner.session_count(), 0);
}

#[tokio::test]
async fn parallel_double_loss_on_a_store_that_cannot_list_newer_tokens_is_reuse() {
    let store = Arc::new(Hooked {
        check_barrier: Some(tokio::sync::Barrier::new(2)),
        blind_after_check: true,
        ..Hooked::default()
    });
    let (guard, clock, events) = hooked_guard(&store);
    let (t0, _) = hooked_double_loss(&guard, &clock).await;

    // One rotates; the other cannot tell a parallel rotation from a client holding the
    // reissue, so it treats the orphan as reuse.
    let ctx = home();
    let (a, b) = tokio::join!(guard.authenticate(&t0, &ctx), guard.authenticate(&t0, &ctx));
    let revoked = [a.unwrap(), b.unwrap()]
        .into_iter()
        .filter(|outcome| matches!(outcome, Outcome::Rejected(Rejection::Revoked)))
        .count();
    assert_eq!(revoked, 1);
    assert_eq!(events.lock().unwrap().last(), Some(&EventKind::TokenReuse));
    assert_eq!(store.inner.session_count(), 0);
}

#[tokio::test]
async fn reissue_rotated_twice_between_check_and_rotation_is_reuse() {
    let store = Arc::new(Hooked::default());
    let (guard, clock, events) = hooked_guard(&store);
    let (t0, reissue) = hooked_double_loss(&guard, &clock).await;
    *store.rotate_twice_during_check.lock().unwrap() = Some((reissue, clock.now()));

    // The reissue still reads as unpresented, but two newer tokens were used since: not a
    // parallel request's single reissue, so a client holds the chain.
    assert_eq!(
        rejected(guard.authenticate(&t0, &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(events.lock().unwrap().last(), Some(&EventKind::TokenReuse));
    assert_eq!(store.inner.session_count(), 0);
}

/// A stolen orphan replayed after the legit client got its reissue: the thief's double-loss
/// reissue supersedes the one the client holds, so the client presenting it proves a fork.
#[tokio::test]
async fn unpresented_reissue_superseded_by_a_double_loss_reissue_is_reuse() {
    let h = spares();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    // The client gets t2 for its orphan and holds it, unpresented.
    let t2 = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    h.advance(mins(1));
    // A thief replays the stolen t0 from the same network and browser.
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("t2 reads as lost");
    h.advance(mins(1));

    assert_eq!(
        rejected(h.guard.authenticate(t2.expose(), &home()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReissued), 2);
    assert_eq!(h.count(EventKind::TokenReuse), 1);
    assert_eq!(h.store.session_count(), 0);
}
