//! Facts about the stale token on `TokenReuse` and `TokenReissued` events.

use super::*;

fn hooked(h: &Harness, kind: EventKind) -> SessionEvent {
    h.events
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.kind == kind)
        .cloned()
        .unwrap_or_else(|| panic!("no {kind} event"))
}

#[tokio::test]
async fn reuse_reports_how_long_ago_the_token_was_superseded() {
    let h = harness();
    let t0 = login(&h, Uuid::new_v4()).await;
    h.advance(mins(11));
    let t1 = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    authenticated(h.guard.authenticate(t1.expose(), &home()).await.unwrap());
    h.advance(mins(2));
    rejected(h.guard.authenticate(&t0, &home()).await.unwrap());

    let stale = hooked(&h, EventKind::TokenReuse)
        .stale_token
        .expect("stale token facts");
    assert_eq!(stale.superseded_for, mins(2));
    assert!(stale.successor_used);
}

#[tokio::test]
async fn orphan_reissue_reports_an_unused_successor() {
    let h = harness();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap());

    let stale = hooked(&h, EventKind::TokenReissued)
        .stale_token
        .expect("stale token facts");
    assert_eq!(stale.superseded_for, mins(1));
    assert!(!stale.successor_used);
}

#[tokio::test]
async fn double_loss_reissue_reports_a_used_successor() {
    let h = harness_with(
        GuardConfig::builder()
            .orphan_reissue_limit(3, mins(60))
            .build()
            .unwrap(),
    );
    let t0 = orphan(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap());
    h.advance(mins(3));
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap());

    let events = h.events.lock().unwrap().clone();
    let reissues: Vec<_> = events.iter().filter(|e| e.kind == EventKind::TokenReissued).collect();
    assert_eq!(reissues.len(), 2);
    let stale = reissues[1].stale_token.clone().unwrap();
    assert_eq!(stale.superseded_for, mins(4));
    assert!(stale.successor_used);
}

#[tokio::test]
async fn other_events_carry_no_stale_token() {
    let h = harness();
    let user = Uuid::new_v4();
    let t0 = login(&h, user).await;
    h.guard.logout(&t0, &home()).await.unwrap();
    let events = h.events.lock().unwrap().clone();
    assert_ne!(events.len(), 0);
    assert!(events.iter().all(|e| e.stale_token.is_none()));
}

#[tokio::test]
async fn stored_copy_keeps_the_stale_token() {
    let h = harness();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap());

    let stored = h
        .store
        .events()
        .into_iter()
        .find(|e| e.kind == EventKind::TokenReissued)
        .unwrap();
    assert_eq!(stored.stale_token, hooked(&h, EventKind::TokenReissued).stale_token);
    assert!(stored.stale_token.is_some());
}
