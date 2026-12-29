//! The queue between the trace callbacks and the consumer of their events.
//!
//! It holds at most `cap` events, like `std::sync::mpsc::sync_channel`, but allocates as it
//! fills: the bounded channel of std writes every one of its slots when it is made, about 20 MB
//! for 200,000 events that are nearly always empty.

use diskwatch_core::IoEvent;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, SyncSender};
use std::sync::Arc;

/// The producer end. Sending never blocks.
#[derive(Clone)]
pub struct EventSink(Queue);

#[derive(Clone)]
enum Queue {
    /// A caller's own bounded channel.
    Bounded(SyncSender<IoEvent>),
    Counted {
        tx: Sender<IoEvent>,
        /// Events sent and not yet taken.
        depth: Arc<AtomicUsize>,
        cap: usize,
    },
}

impl From<SyncSender<IoEvent>> for EventSink {
    fn from(tx: SyncSender<IoEvent>) -> Self {
        Self(Queue::Bounded(tx))
    }
}

impl EventSink {
    /// False when the event was dropped: the queue is full or nobody reads it any more.
    pub fn try_send(&self, event: IoEvent) -> bool {
        match &self.0 {
            Queue::Bounded(tx) => tx.try_send(event).is_ok(),
            Queue::Counted { tx, depth, cap } => {
                // A place is taken before sending, so that producers on several threads can
                // never put more than `cap` events in the queue.
                #[allow(deprecated)] // `try_update` is newer than some toolchains
                let room = depth.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |d| {
                    d.checked_add(1).filter(|next| next <= cap)
                });
                if room.is_err() {
                    return false;
                }
                let sent = tx.send(event).is_ok();
                if !sent {
                    depth.fetch_sub(1, Ordering::Relaxed);
                }
                sent
            }
        }
    }
}

/// What a consumer tells the queue: without it the queue stays full.
#[derive(Default)]
pub struct Backlog(Option<Arc<AtomicUsize>>);

impl Backlog {
    /// Call once for every event received, as soon as it is received.
    pub fn took(&self) {
        if let Some(depth) = &self.0 {
            depth.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// The consumer end. A plain `Receiver` converts into it, with nothing to count.
pub struct EventReceiver {
    pub rx: Receiver<IoEvent>,
    pub backlog: Backlog,
}

impl From<Receiver<IoEvent>> for EventReceiver {
    fn from(rx: Receiver<IoEvent>) -> Self {
        Self {
            rx,
            backlog: Backlog::default(),
        }
    }
}

/// A queue of at most `cap` events.
pub fn event_channel(cap: usize) -> (EventSink, EventReceiver) {
    let (tx, rx) = channel();
    let depth = Arc::new(AtomicUsize::new(0));
    let sink = EventSink(Queue::Counted {
        tx,
        depth: Arc::clone(&depth),
        cap,
    });
    let backlog = Backlog(Some(depth));
    (sink, EventReceiver { rx, backlog })
}

#[cfg(test)]
mod tests {
    use super::*;
    use diskwatch_core::IoKind;

    fn event(bytes: u64) -> IoEvent {
        IoEvent {
            ts_ms: 0,
            disk: 0,
            pid: 1,
            process: Arc::from("p"),
            file: None,
            kind: IoKind::Read,
            bytes,
            latency_us: None,
            volume: None,
        }
    }

    #[test]
    fn the_queue_holds_exactly_its_cap_and_a_taken_event_frees_one_place() {
        let (sink, events) = event_channel(2);
        let other = sink.clone();
        assert!(sink.try_send(event(1)));
        assert!(other.try_send(event(2)), "the producers share the places");
        assert!(!sink.try_send(event(3)));
        assert!(!other.try_send(event(3)), "a refusal takes no place");
        assert_eq!(events.rx.recv().map(|e| e.bytes), Ok(1));
        events.backlog.took();
        assert!(sink.try_send(event(4)));
        assert!(!sink.try_send(event(5)));
        assert_eq!(events.rx.try_iter().map(|e| e.bytes).sum::<u64>(), 6);
    }

    #[test]
    fn a_queue_nobody_reads_refuses_and_keeps_its_count() {
        let (sink, events) = event_channel(1);
        let EventReceiver { rx, backlog } = events;
        drop(rx);
        assert!(!sink.try_send(event(1)));
        assert!(!sink.try_send(event(2)));
        let depth = backlog.0.expect("counted");
        assert_eq!(depth.load(Ordering::Relaxed), 0);
    }
}
