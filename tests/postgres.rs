//! `PgStore` against a real Postgres started with testcontainers (needs Docker).
//!
//! All tests share one reusable container (see `tests/support`); the conformance suite is safe
//! on a shared database.

mod support;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use session_guard::{
    ClaimScope, ClientContext, Clock as _, EventKind, Guard, GuardConfig, IpInfo, ManualClock, Outcome, PgStore,
    Rotation, SessionEvent, SessionRecord, SessionStore, SessionUpdate, StoreError, Supersede, TokenHash, TokenLookup,
    TokenRecord, testing,
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use support::postgres_url;
use time::OffsetDateTime;
use uuid::Uuid;

/// Connects to the shared container, retrying while Postgres finishes starting up. The image
/// prints the ready message once for its init server (unix socket only) and once for the real
/// one, so a successful TCP query means the real server is up.
async fn pool() -> PgPool {
    let url = postgres_url().await;
    let mut last = None;
    for _ in 0..100 {
        // Small pools: nextest runs many test processes against the one server.
        match PgPoolOptions::new().max_connections(4).connect(url).await {
            Ok(pool) => match sqlx::query("SELECT 1").execute(&pool).await {
                Ok(_) => return pool,
                Err(e) => last = Some(e),
            },
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("postgres never became ready: {last:?}");
}

async fn store() -> PgStore {
    PgStore::migrated(pool().await).await.expect("migrations")
}

session_guard::store_conformance!(store);

#[tokio::test(flavor = "multi_thread")]
async fn newer_used_tokens_are_supported() {
    session_guard::testing::newer_used_tokens_are_supported(store().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn token_use_is_supported() {
    session_guard::testing::token_use_is_supported(store().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_apply_from_tasks_has_one_winner() {
    let store = store().await;
    let store = store.clone();
    let now = testing::now_secs();
    let session = testing::sample_session(now);
    let first = testing::random_hash();
    store.insert_session(&session, &first).await.unwrap();

    let tasks: Vec<_> = (0..32)
        .map(|_| {
            let store = store.clone();
            let candidate = testing::random_hash();
            let update = SessionUpdate {
                rotation: Some(Rotation {
                    new_token: candidate,
                    supersede: Supersede::Exact(first),
                    prune_superseded_before: now,
                }),
                mark_used: Some(first),
                ..SessionUpdate::touch(session.id, now + time::Duration::seconds(1))
            };
            tokio::spawn(async move { (candidate, store.apply(&update).await.unwrap()) })
        })
        .collect();
    let mut winners = Vec::new();
    for task in tasks {
        let (candidate, won) = task.await.unwrap();
        if won {
            winners.push(candidate);
        }
    }
    assert_eq!(winners.len(), 1, "exactly one rotation wins");
    let current = store.find_by_token(&winners[0]).await.unwrap().unwrap();
    assert_eq!(current.token.superseded_at, None);
    let old = store.find_by_token(&first).await.unwrap().unwrap();
    assert!(old.token.superseded_at.is_some());
    assert!(old.token.first_used_at.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn migrated_is_idempotent() {
    let pool = pool().await;
    PgStore::migrated(pool.clone()).await.unwrap();
    PgStore::migrated(pool.clone()).await.unwrap();
    PgStore::migrator().run(&pool).await.unwrap();
}

/// The token-use migration copies `first_used_at` into `last_used_at` only for tokens a client
/// presented; reissues (`first_used_at = issued_at`) and unused tokens stay NULL (unknown).
#[tokio::test(flavor = "multi_thread")]
async fn token_use_migration_backfills_only_presented_tokens() {
    let pool = pool().await;
    let mut conn = pool.acquire().await.unwrap();
    sqlx::raw_sql(
        "DROP SCHEMA IF EXISTS session_guard_backfill CASCADE; CREATE SCHEMA session_guard_backfill; \
         SET search_path TO session_guard_backfill",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    for sql in [
        include_str!("../migrations/20261011000000_session_guard.sql"),
        include_str!("../migrations/20261013000000_session_guard_0_2.sql"),
    ] {
        sqlx::raw_sql(sql).execute(&mut *conn).await.unwrap();
    }
    let now = testing::now_secs();
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO session_guard_sessions (id, subject, created_at, authenticated_at, last_seen_at, expires_at, \
         baseline) VALUES ($1, 's', $2, $2, $2, $2, '{}')",
    )
    .bind(session)
    .bind(now)
    .execute(&mut *conn)
    .await
    .unwrap();
    let (presented, reissue, unused) = (testing::random_hash(), testing::random_hash(), testing::random_hash());
    let later = now + Duration::from_secs(30);
    for (hash, first_used_at, superseded_at) in [
        (presented, Some(later), Some(later)),
        (reissue, Some(now), Some(later)),
        (unused, None, None),
    ] {
        sqlx::query(
            "INSERT INTO session_guard_tokens (hash, session_id, issued_at, first_used_at, superseded_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&hash.as_bytes()[..])
        .bind(session)
        .bind(now)
        .bind(first_used_at)
        .bind(superseded_at)
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    sqlx::raw_sql(include_str!("../migrations/20261211000000_session_guard_token_use.sql"))
        .execute(&mut *conn)
        .await
        .unwrap();
    let mut last_used = Vec::new();
    for hash in [presented, reissue, unused] {
        let at: Option<OffsetDateTime> =
            sqlx::query_scalar("SELECT last_used_at FROM session_guard_tokens WHERE hash = $1")
                .bind(&hash.as_bytes()[..])
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        last_used.push(at);
    }
    sqlx::raw_sql("DROP SCHEMA session_guard_backfill CASCADE; RESET search_path")
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(last_used, [Some(later), None, None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn claims_dedupe_across_store_instances() {
    let store = store().await;
    let other = PgStore::new(pool().await);
    let now = testing::now_secs();
    let window = time::Duration::seconds(600);
    let scope = ClaimScope::Session(Uuid::new_v4());
    assert!(
        store
            .claim_event(scope, EventKind::StepUpRequired, now, window)
            .await
            .unwrap()
    );
    assert!(
        !other
            .claim_event(
                scope,
                EventKind::StepUpRequired,
                now + time::Duration::seconds(5),
                window
            )
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_claims_have_one_winner() {
    let store = store().await;
    let now = testing::now_secs();
    let scope = ClaimScope::Session(Uuid::new_v4());
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .claim_event(scope, EventKind::RiskRevoked, now, time::Duration::seconds(600))
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut won = 0;
    for task in tasks {
        won += usize::from(task.await.unwrap());
    }
    assert_eq!(won, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_allows_one_current_token_per_session() {
    let store = store().await;
    let pool = pool().await;
    let now = testing::now_secs();
    let session = testing::sample_session(now);
    store.insert_session(&session, &testing::random_hash()).await.unwrap();
    let second = sqlx::query("INSERT INTO session_guard_tokens (hash, session_id, issued_at) VALUES ($1, $2, $3)")
        .bind(&testing::random_hash().as_bytes()[..])
        .bind(session.id)
        .bind(now)
        .execute(&pool)
        .await;
    assert!(second.is_err(), "a second current token is rejected");
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupt_rows_are_errors_not_panics() {
    let store = store().await;
    let pool = pool().await;
    let now = testing::now_secs();
    let session = testing::sample_session(now);
    let token = testing::random_hash();
    store.insert_session(&session, &token).await.unwrap();
    sqlx::query("UPDATE session_guard_sessions SET baseline = '[1, 2]' WHERE id = $1")
        .bind(session.id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.find_by_token(&token).await.is_err());
    assert!(store.list_subject_sessions(&session.subject).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn debug_does_not_leak_connection_details() {
    let store = store().await;
    let debug = format!("{store:?}");
    assert!(debug.starts_with("PgStore"));
    assert!(!debug.contains("postgres:postgres"), "{debug}");
    assert!(!debug.contains("password"), "{debug}");
}

/// A [`PgStore`] that holds every double-loss check until all parallel requests made it, and
/// can present a token between the guard's double-loss check and its rotation.
#[derive(Clone)]
struct Gated {
    inner: PgStore,
    barrier: Arc<tokio::sync::Barrier>,
    present_during_check: Arc<Mutex<Option<(TokenHash, OffsetDateTime)>>>,
}

impl Gated {
    async fn new(parallel: usize) -> Self {
        Self {
            inner: store().await,
            barrier: Arc::new(tokio::sync::Barrier::new(parallel)),
            present_during_check: Arc::default(),
        }
    }
}

impl SessionStore for Gated {
    async fn insert_session(&self, session: &SessionRecord, token: &TokenHash) -> Result<(), StoreError> {
        self.inner.insert_session(session, token).await
    }

    async fn find_by_token(&self, token: &TokenHash) -> Result<Option<TokenLookup>, StoreError> {
        self.inner.find_by_token(token).await
    }

    async fn newer_used_tokens(&self, token: &TokenHash) -> Result<Option<Vec<TokenRecord>>, StoreError> {
        self.inner.newer_used_tokens(token).await
    }

    async fn reissued_tokens_since(&self, session_id: Uuid, since: OffsetDateTime) -> Result<Option<u32>, StoreError> {
        // Runs after the guard read the reissue as unpresented, before it rotates.
        let present = self.present_during_check.lock().unwrap().take();
        if let Some((hash, at)) = present {
            let update = SessionUpdate {
                mark_used: Some(hash),
                ..SessionUpdate::touch(session_id, at)
            };
            self.inner.apply(&update).await?;
        }
        let count = self.inner.reissued_tokens_since(session_id, since).await;
        self.barrier.wait().await;
        count
    }

    async fn apply(&self, update: &SessionUpdate) -> Result<bool, StoreError> {
        self.inner.apply(update).await
    }

    async fn delete_session(&self, session_id: Uuid) -> Result<bool, StoreError> {
        self.inner.delete_session(session_id).await
    }

    async fn delete_subject_sessions(&self, subject: &str) -> Result<Vec<Uuid>, StoreError> {
        self.inner.delete_subject_sessions(subject).await
    }

    async fn list_subject_sessions(&self, subject: &str) -> Result<Vec<SessionRecord>, StoreError> {
        self.inner.list_subject_sessions(subject).await
    }

    async fn delete_expired(&self, now: OffsetDateTime, idle_cutoff: OffsetDateTime) -> Result<u64, StoreError> {
        self.inner.delete_expired(now, idle_cutoff).await
    }

    async fn record_event(&self, event: &SessionEvent) -> Result<(), StoreError> {
        self.inner.record_event(event).await
    }

    async fn delete_events_before(&self, cutoff: OffsetDateTime) -> Result<u64, StoreError> {
        self.inner.delete_events_before(cutoff).await
    }
}

fn chrome_on_windows() -> ClientContext {
    ClientContext::new("203.0.113.7".parse().unwrap())
        .with_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 \
             Safari/537.36",
        )
        .with_ch_platform("\"Windows\"")
        .with_ch_mobile(false)
        .with_accept_language("en-US,en;q=0.9")
}

fn rotated(outcome: Outcome<Uuid>) -> Option<String> {
    match outcome {
        Outcome::Authenticated(a) => a.rotated.map(|t| t.expose().to_owned()),
        Outcome::Rejected(r) => panic!("expected authenticated, got {r:?}"),
    }
}

type Kinds = Arc<Mutex<Vec<EventKind>>>;

/// A double-loss guard over `store`; returns it with its clock and the recorded event kinds.
fn gated_guard(store: Gated) -> (Guard<Gated>, ManualClock, Kinds) {
    let clock = ManualClock::new(testing::now_secs());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let config = GuardConfig::builder()
        .orphan_reissue_limit(3, Duration::from_hours(1))
        .build()
        .unwrap();
    let guard: Guard<Gated> = Guard::builder(store, config)
        .ip_intel(|_| IpInfo::new(Some("US".into()), Some(64500)))
        .clock(clock.clone())
        .on_event(move |e: &SessionEvent| sink.lock().unwrap().push(e.kind))
        .build();
    (guard, clock, events)
}

/// Logs in and loses the rotation reply; returns the orphan, a minute after the rotation.
async fn orphan(guard: &Guard<Gated>, clock: &ManualClock, ctx: &ClientContext) -> String {
    let t0 = guard.login(&Uuid::new_v4(), ctx, None).await.unwrap().token;
    let t0 = t0.expose().to_owned();
    clock.advance(Duration::from_mins(11));
    rotated(guard.authenticate(&t0, ctx).await.unwrap()).unwrap();
    clock.advance(Duration::from_mins(1));
    t0
}

fn revoked(outcome: &Outcome<Uuid>) -> bool {
    matches!(outcome, Outcome::Rejected(session_guard::Rejection::Revoked))
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_double_loss_requests_rotate_once() {
    const PARALLEL: usize = 4;
    let (guard, clock, events) = gated_guard(Gated::new(PARALLEL).await);
    let ctx = chrome_on_windows();

    // Lose the rotation reply, then the orphan's reissue reply.
    let t0 = orphan(&guard, &clock, &ctx).await;
    rotated(guard.authenticate(&t0, &ctx).await.unwrap()).unwrap();
    clock.advance(Duration::from_mins(5));

    // Every request passes the double-loss check; one rotates, the rest find it rotated.
    let tasks: Vec<_> = (0..PARALLEL)
        .map(|_| {
            let (guard, ctx, t0) = (guard.clone(), ctx.clone(), t0.clone());
            tokio::spawn(async move { rotated(guard.authenticate(&t0, &ctx).await.unwrap()) })
        })
        .collect();
    let mut issued = Vec::new();
    for task in tasks {
        issued.extend(task.await.unwrap());
    }
    assert_eq!(issued.len(), 1, "exactly one rotation");
    let kinds = events.lock().unwrap().clone();
    assert!(!kinds.contains(&EventKind::TokenReuse), "{kinds:?}");
    assert_eq!(kinds.iter().filter(|k| **k == EventKind::TokenReissued).count(), 2);
    rotated(guard.authenticate(&issued[0], &ctx).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn reissue_presented_between_check_and_rotation_is_reuse() {
    let store = Gated::new(1).await;
    let (guard, clock, events) = gated_guard(store.clone());
    let ctx = chrome_on_windows();
    let t0 = orphan(&guard, &clock, &ctx).await;
    let reissue = rotated(guard.authenticate(&t0, &ctx).await.unwrap()).unwrap();
    clock.advance(Duration::from_mins(5));
    let hash = TokenHash::from_presented(&reissue).unwrap();
    *store.present_during_check.lock().unwrap() = Some((hash, clock.now()));

    // The double-loss rotation finds the reissue presented and does not happen.
    assert!(revoked(&guard.authenticate(&t0, &ctx).await.unwrap()));
    let kinds = events.lock().unwrap().clone();
    assert_eq!(kinds.iter().filter(|k| **k == EventKind::TokenReissued).count(), 1);
    assert_eq!(kinds.last(), Some(&EventKind::TokenReuse));
}

#[tokio::test(flavor = "multi_thread")]
async fn unpresented_reissue_superseded_by_a_double_loss_reissue_is_reuse() {
    let (guard, clock, events) = gated_guard(Gated::new(1).await);
    let ctx = chrome_on_windows();
    let t0 = orphan(&guard, &clock, &ctx).await;
    // The client gets t2 for its orphan and holds it; a thief replays the stolen t0.
    let t2 = rotated(guard.authenticate(&t0, &ctx).await.unwrap()).unwrap();
    clock.advance(Duration::from_mins(1));
    rotated(guard.authenticate(&t0, &ctx).await.unwrap()).expect("t2 reads as lost");
    clock.advance(Duration::from_mins(1));

    assert!(revoked(&guard.authenticate(&t2, &ctx).await.unwrap()));
    let kinds = events.lock().unwrap().clone();
    assert_eq!(kinds.iter().filter(|k| **k == EventKind::TokenReissued).count(), 2);
    assert_eq!(kinds.last(), Some(&EventKind::TokenReuse));
}
