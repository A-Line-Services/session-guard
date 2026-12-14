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

/// One tracing event: its level and its fields, rendered.
type LogLine = (tracing::Level, std::collections::BTreeMap<String, String>);

/// Collects the fields of every tracing event, with its level.
#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<LogLine>>>);

impl LogCapture {
    /// Captures this thread's log lines until the guard drops.
    fn install() -> (Self, tracing::subscriber::DefaultGuard) {
        // With a single live dispatcher, tracing asks the registering thread's default whether
        // it wants a log line, so a test on another thread reaching it first would cache it as
        // unwanted for this capture too. A second one held open makes it ask every live one.
        static HELD_OPEN: std::sync::LazyLock<tracing::Dispatch> =
            std::sync::LazyLock::new(|| tracing::Dispatch::new(LogCapture::default()));
        std::sync::LazyLock::force(&HELD_OPEN);
        let logs = Self::default();
        let guard = tracing::subscriber::set_default(logs.clone());
        (logs, guard)
    }

    /// The first `session event` log line of `kind`.
    fn session_event(&self, kind: EventKind) -> LogLine {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(_, fields)| fields.get("kind").map(String::as_str) == Some(kind.as_str()))
            .cloned()
            .unwrap_or_else(|| panic!("no {kind} log line"))
    }
}

struct Fields(std::collections::BTreeMap<String, String>);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields(std::collections::BTreeMap::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push((*event.metadata().level(), fields.0));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn capture_sees_a_log_line_another_thread_reached_first() {
    fn log() {
        tracing::warn!(kind = "probe");
    }
    let (logs, _default) = LogCapture::install();
    std::thread::spawn(log).join().unwrap();
    log();
    assert_eq!(logs.0.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn reissue_logs_the_stale_token_at_info() {
    let (logs, _default) = LogCapture::install();
    let h = harness();
    let t0 = orphan(&h, Uuid::new_v4()).await;
    authenticated(h.guard.authenticate(&t0, &home()).await.unwrap());

    let (level, fields) = logs.session_event(EventKind::TokenReissued);
    assert_eq!(level, tracing::Level::INFO);
    assert_eq!(fields["superseded_for"], format!("{:?}", Some(mins(1))));
    assert_eq!(fields["successor_used"], "Some(false)");
}

#[tokio::test]
async fn reuse_logs_the_stale_token_at_warn() {
    let (logs, _default) = LogCapture::install();
    let h = harness();
    let t0 = login(&h, Uuid::new_v4()).await;
    h.advance(mins(11));
    let t1 = authenticated(h.guard.authenticate(&t0, &home()).await.unwrap())
        .rotated
        .unwrap();
    authenticated(h.guard.authenticate(t1.expose(), &home()).await.unwrap());
    h.advance(mins(2));
    rejected(h.guard.authenticate(&t0, &home()).await.unwrap());

    let (level, fields) = logs.session_event(EventKind::TokenReuse);
    assert_eq!(level, tracing::Level::WARN);
    assert_eq!(fields["superseded_for"], format!("{:?}", Some(mins(2))));
    assert_eq!(fields["successor_used"], "Some(true)");
}
