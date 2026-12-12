//! In-process store for tests, development and single-instance apps.

use std::{
    collections::HashMap,
    future::{Future, Ready, ready},
    sync::{Mutex, MutexGuard, PoisonError},
};

use time::OffsetDateTime;
use uuid::Uuid;

use super::{ClaimScope, SessionRecord, SessionStore, SessionUpdate, Supersede, TokenLookup, TokenRecord};
use crate::{
    error::StoreError,
    event::{EventKind, SessionEvent},
    token::TokenHash,
};

/// Keeps everything in memory behind one mutex. Nothing survives a restart and nothing is shared
/// between processes, so use it for tests, development and single-instance apps only.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: Mutex<State>,
    /// Test double for a sharded store: records writes whose token and session buckets differ.
    sharded: bool,
}

#[derive(Debug, Default)]
struct State {
    sessions: HashMap<Uuid, Entry>,
    token_index: HashMap<TokenHash, Uuid>,
    events: Vec<SessionEvent>,
    claims: HashMap<(ClaimKey, EventKind), OffsetDateTime>,
    misaligned: Vec<Uuid>,
}

/// An owned [`ClaimScope`].
#[derive(Debug, PartialEq, Eq, Hash)]
enum ClaimKey {
    Session(Uuid),
    Subject(String),
}

#[derive(Debug)]
struct Entry {
    record: SessionRecord,
    /// In issue order; the last one is current.
    tokens: Vec<TokenRecord>,
}

impl State {
    fn remove(&mut self, id: Uuid) -> bool {
        let Some(entry) = self.sessions.remove(&id) else {
            return false;
        };
        for token in entry.tokens {
            self.token_index.remove(&token.hash);
        }
        true
    }

    fn apply(&mut self, update: &SessionUpdate) -> bool {
        let Some(entry) = self.sessions.get_mut(&update.session_id) else {
            return false;
        };
        let now = update.now;
        let mut rotated = false;
        if let Some(rotation) = &update.rotation
            && let Some(current) = entry.tokens.last_mut()
            && current.superseded_at.is_none()
        {
            let holds = match rotation.supersede {
                Supersede::Exact(hash) => current.hash == hash,
                Supersede::CurrentIssuedBefore(cutoff) => current.issued_at < cutoff,
                Supersede::Current => true,
                Supersede::UnpresentedReissue(hash) => current.hash == hash && current.is_unpresented_reissue(),
            };
            if holds && !self.token_index.contains_key(&rotation.new_token) {
                current.superseded_at = Some(now);
                entry.tokens.push(TokenRecord {
                    hash: rotation.new_token,
                    issued_at: now,
                    first_used_at: None,
                    superseded_at: None,
                    last_used_at: None,
                });
                self.token_index.insert(rotation.new_token, update.session_id);
                let cutoff = rotation.prune_superseded_before;
                let index = &mut self.token_index;
                entry.tokens.retain(|t| match t.superseded_at {
                    Some(at) if at < cutoff => {
                        index.remove(&t.hash);
                        false
                    }
                    _ => true,
                });
                rotated = true;
            }
        }
        if let Some(hash) = update.mark_used
            && let Some(token) = entry.tokens.iter_mut().find(|t| t.hash == hash)
        {
            token.first_used_at.get_or_insert(now);
            // A reissue is marked at its own `issued_at`; any later mark is a presentation and
            // must not look like one, even with a clock that has not moved.
            let reissued = rotated && update.rotation.is_some_and(|r| r.new_token == hash);
            token.last_used_at = Some(if reissued {
                now
            } else {
                now.max(token.issued_at + time::Duration::MICROSECOND)
            });
        }
        let record = &mut entry.record;
        record.last_seen_at = now;
        if let Some(baseline) = &update.baseline {
            record.baseline.clone_from(baseline);
        }
        if let Some(flag) = update.step_up_required {
            record.step_up_required = flag;
        }
        if let Some(at) = update.authenticated_at {
            record.authenticated_at = at;
        }
        rotated
    }
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every recorded event, oldest first.
    pub fn events(&self) -> Vec<SessionEvent> {
        self.lock().events.clone()
    }

    /// Number of stored sessions, including expired ones not yet purged.
    pub fn session_count(&self) -> usize {
        self.lock().sessions.len()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock cannot leave State half-updated in a way that breaks
        // invariants worse than the panic itself, so keep serving.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> Ready<Result<T, StoreError>> {
        ready(Ok(f(&mut self.lock())))
    }
}

#[cfg(test)]
impl MemoryStore {
    /// Reports itself as [sharded](SessionStore::sharded) and records every session whose id and
    /// token buckets differ.
    pub(crate) fn sharded() -> Self {
        Self {
            sharded: true,
            ..Self::default()
        }
    }

    /// Sessions that were written with a token outside their bucket.
    pub(crate) fn misaligned(&self) -> Vec<Uuid> {
        self.lock().misaligned.clone()
    }
}

impl SessionStore for MemoryStore {
    fn sharded(&self) -> bool {
        self.sharded
    }

    fn insert_session(
        &self,
        session: &SessionRecord,
        token: &TokenHash,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let result = {
            let mut state = self.lock();
            if self.sharded && super::token_bucket(token) != super::session_bucket(session.id) {
                state.misaligned.push(session.id);
            }
            if state.token_index.contains_key(token) || state.sessions.contains_key(&session.id) {
                Err("duplicate session id or token".into())
            } else {
                state.token_index.insert(*token, session.id);
                state.sessions.insert(
                    session.id,
                    Entry {
                        record: session.clone(),
                        tokens: vec![TokenRecord {
                            hash: *token,
                            issued_at: session.created_at,
                            first_used_at: None,
                            superseded_at: None,
                            last_used_at: None,
                        }],
                    },
                );
                Ok(())
            }
        };
        ready(result)
    }

    fn find_by_token(&self, token: &TokenHash) -> impl Future<Output = Result<Option<TokenLookup>, StoreError>> + Send {
        self.with(|state| {
            let id = state.token_index.get(token)?;
            let entry = state.sessions.get(id)?;
            let position = entry.tokens.iter().position(|t| t.hash == *token)?;
            Some(TokenLookup {
                session: entry.record.clone(),
                token: entry.tokens[position],
                newer_token_used: entry.tokens[position + 1..].iter().any(|t| t.first_used_at.is_some()),
            })
        })
    }

    fn newer_used_tokens(
        &self,
        token: &TokenHash,
    ) -> impl Future<Output = Result<Option<Vec<TokenRecord>>, StoreError>> + Send {
        self.with(|state| {
            let newer = state
                .token_index
                .get(token)
                .and_then(|id| state.sessions.get(id))
                .and_then(|entry| {
                    let position = entry.tokens.iter().position(|t| t.hash == *token)?;
                    Some(
                        entry.tokens[position + 1..]
                            .iter()
                            .filter(|t| t.first_used_at.is_some())
                            .copied()
                            .collect(),
                    )
                });
            Some(newer.unwrap_or_default())
        })
    }

    fn reissued_tokens_since(
        &self,
        session_id: Uuid,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Option<u32>, StoreError>> + Send {
        self.with(|state| {
            let count = state.sessions.get(&session_id).map_or(0, |entry| {
                entry
                    .tokens
                    .iter()
                    .filter(|t| t.issued_at >= since && t.first_used_at == Some(t.issued_at))
                    .count()
            });
            Some(u32::try_from(count).unwrap_or(u32::MAX))
        })
    }

    fn apply(&self, update: &SessionUpdate) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.with(|state| {
            if self.sharded
                && let Some(rotation) = &update.rotation
                && super::token_bucket(&rotation.new_token) != super::session_bucket(update.session_id)
            {
                state.misaligned.push(update.session_id);
            }
            state.apply(update)
        })
    }

    fn delete_session(&self, session_id: Uuid) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.with(|state| state.remove(session_id))
    }

    fn delete_subject_sessions(&self, subject: &str) -> impl Future<Output = Result<Vec<Uuid>, StoreError>> + Send {
        self.with(|state| {
            let ids: Vec<Uuid> = state
                .sessions
                .values()
                .filter(|e| e.record.subject == subject)
                .map(|e| e.record.id)
                .collect();
            ids.into_iter().filter(|id| state.remove(*id)).collect()
        })
    }

    fn list_subject_sessions(
        &self,
        subject: &str,
    ) -> impl Future<Output = Result<Vec<SessionRecord>, StoreError>> + Send {
        self.with(|state| {
            state
                .sessions
                .values()
                .filter(|e| e.record.subject == subject)
                .map(|e| e.record.clone())
                .collect()
        })
    }

    fn delete_expired(
        &self,
        now: OffsetDateTime,
        idle_cutoff: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        self.with(|state| {
            let ids: Vec<Uuid> = state
                .sessions
                .values()
                .filter(|e| e.record.expires_at <= now || e.record.last_seen_at <= idle_cutoff)
                .map(|e| e.record.id)
                .collect();
            ids.into_iter().filter(|id| state.remove(*id)).count() as u64
        })
    }

    fn record_event(&self, event: &SessionEvent) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.with(|state| state.events.push(event.clone()))
    }

    fn delete_events_before(&self, cutoff: OffsetDateTime) -> impl Future<Output = Result<u64, StoreError>> + Send {
        self.with(|state| {
            let before = state.events.len();
            state.events.retain(|e| e.at >= cutoff);
            state.claims.retain(|_, at| *at >= cutoff);
            (before - state.events.len()) as u64
        })
    }

    fn claim_event(
        &self,
        scope: ClaimScope<'_>,
        kind: EventKind,
        now: OffsetDateTime,
        window: time::Duration,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let key = match scope {
            ClaimScope::Session(id) => (ClaimKey::Session(id), kind),
            ClaimScope::Subject(subject) => (ClaimKey::Subject(subject.to_owned()), kind),
        };
        self.with(|state| match state.claims.get(&key) {
            Some(at) if now - *at < window => false,
            _ => {
                state.claims.insert(key, now);
                true
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryStore;

    crate::store_conformance!(|| async { MemoryStore::new() });

    #[tokio::test]
    async fn newer_used_tokens_are_supported() {
        crate::testing::newer_used_tokens_are_supported(MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn token_use_is_supported() {
        crate::testing::token_use_is_supported(MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn duplicate_token_is_rejected() {
        use crate::{store::SessionStore, testing};
        let store = MemoryStore::new();
        let now = testing::now_secs();
        let token = testing::random_hash();
        store
            .insert_session(&testing::sample_session(now), &token)
            .await
            .unwrap();
        assert!(
            store
                .insert_session(&testing::sample_session(now), &token)
                .await
                .is_err()
        );
        assert_eq!(store.session_count(), 1);
    }

    #[tokio::test]
    async fn sharded_double_records_misaligned_writes() {
        use crate::{
            Rotation, SessionUpdate, Supersede, TokenHash,
            store::{SessionStore, token_bucket},
            testing,
        };
        let store = MemoryStore::sharded();
        let now = testing::now_secs();
        let session = testing::sample_session(now);
        let bucket = crate::store::session_bucket(session.id);
        let mut bytes = *testing::random_hash().as_bytes();
        bytes[0] = bucket.wrapping_add(1);
        let off = TokenHash::from_bytes(bytes);
        assert_ne!(token_bucket(&off), bucket);

        store.insert_session(&session, &off).await.unwrap();
        assert_eq!(store.misaligned(), [session.id]);

        let update = SessionUpdate {
            rotation: Some(Rotation {
                new_token: off,
                supersede: Supersede::Current,
                prune_superseded_before: now,
            }),
            ..SessionUpdate::touch(session.id, now)
        };
        store.apply(&update).await.unwrap();
        assert_eq!(store.misaligned(), [session.id, session.id]);
    }
}
