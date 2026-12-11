//! Double loss: the rotation reply is lost, then the reply carrying the orphan's reissue is lost
//! too, so the client presents the orphan again after the reissue's grace.

use super::*;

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
    let h = harness();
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
    let h = harness();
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
    let h = harness();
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
    let h = harness();
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    assert_eq!(
        rejected(h.guard.authenticate(&t0, &attacker()).await.unwrap()),
        Rejection::Revoked
    );
    assert_eq!(h.count(EventKind::TokenReuse), 1);
}

#[tokio::test]
async fn double_loss_beyond_the_reissue_window_is_reuse() {
    let h = reissue_window(mins(3));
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
    let h = reissue_window(mins(5));
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("reissued again");
    assert_eq!(h.count(EventKind::TokenReuse), 0);
}

#[tokio::test]
async fn fourth_reissue_within_the_limit_period_is_reuse() {
    let h = harness();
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
    let h = harness_with(
        GuardConfig::builder()
            .orphan_reissue_limit(1, mins(2))
            .build()
            .unwrap(),
    );
    let t0 = double_loss(&h, Uuid::new_v4()).await;
    h.advance(mins(2));
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .expect("the earlier reissue fell out of the limit period");
}
