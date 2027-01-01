// A subscriber for the tests that read what the node logged: each event's level and its whole text
// (the message, then the fields). `tracing-subscriber` is not needed for it.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};

use tracing::field::{Field, Visit};
use tracing::subscriber::{DefaultGuard, NoSubscriber};

/// What the test subscriber saw.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<(tracing::Level, String)>>>);

impl tracing::Subscriber for Lines {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl Visit for Text {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let _ = if field.name() == "message" {
                    write!(self.0, "{value:?}")
                } else {
                    write!(self.0, " {}={value:?}", field.name())
                };
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        if let Ok(mut v) = self.0.lock() {
            v.push((*event.metadata().level(), text.0));
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// `tracing` keeps one answer per log line, for the whole process, to "does anyone want it?",
/// worked out when a thread first reaches the line. While only one subscriber exists it asks the
/// one of *that* thread: a test on another thread, which has none, records "nobody", and the test
/// that is capturing misses the line. With two more subscribers alive for good there are always
/// several, and `tracing` then asks every one of them, the capturing one among them.
fn ask_every_subscriber() {
    static TWO: OnceLock<[tracing::Dispatch; 2]> = OnceLock::new();
    let none = || tracing::Dispatch::new(NoSubscriber::default());
    TWO.get_or_init(|| [none(), none()]);
}

/// [`tracing::subscriber::with_default`], for a test that reads the log: every such test goes
/// through this or [`set_default`] (see [`ask_every_subscriber`]).
pub(crate) fn with_default<T>(
    subscriber: impl tracing::Subscriber + Send + Sync + 'static,
    body: impl FnOnce() -> T,
) -> T {
    ask_every_subscriber();
    tracing::subscriber::with_default(subscriber, body)
}

/// [`tracing::subscriber::set_default`], for a test that reads the log across `await`s.
pub(crate) fn set_default(
    subscriber: impl tracing::Subscriber + Send + Sync + 'static,
) -> DefaultGuard {
    ask_every_subscriber();
    tracing::subscriber::set_default(subscriber)
}

/// What one thread logs from here until the guard is dropped.
pub(crate) struct Captured {
    lines: Lines,
    _guard: DefaultGuard,
}

impl Captured {
    /// Every line so far, one per line of text.
    pub(crate) fn text(&self) -> String {
        let lines = self.lines.0.lock().map(|v| v.clone()).unwrap_or_default();
        lines
            .into_iter()
            .fold(String::new(), |mut all, (level, text)| {
                let _ = writeln!(all, "{level} {text}");
                all
            })
    }
}

/// [`set_default`] with a subscriber that keeps the lines.
pub(crate) fn capture() -> Captured {
    let lines = Lines::default();
    let guard = set_default(lines.clone());
    Captured {
        lines,
        _guard: guard,
    }
}

/// Runs `body` with the subscriber installed on this thread; returns its result and what was logged.
pub(crate) fn said<T>(body: impl FnOnce() -> T) -> (T, Vec<(tracing::Level, String)>) {
    let lines = Lines::default();
    let out = with_default(lines.clone(), body);
    let seen = lines.0.lock().map(|v| v.clone()).unwrap_or_default();
    (out, seen)
}

#[cfg(test)]
mod tests {
    /// A line that a thread with no subscriber reaches first, during a capture, is still captured
    /// on the capturing thread. (Without the two extra subscribers this fails when the test runs
    /// by itself.)
    #[test]
    fn a_line_first_reached_by_another_thread_is_still_captured() {
        fn line() {
            tracing::info!("one line, two threads");
        }
        let ((), lines) = super::said(|| {
            std::thread::spawn(line).join().unwrap();
            line();
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
    }
}
