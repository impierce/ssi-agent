//! How far a consumer of events has come, for those who wait until it has handled what they wrote: the counterpart of
//! the revision of a read model for a consumer that keeps no view, such as a reaction of another context.

use architecturekit::{Revision, Revisioned};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::watch;

/// The ID of the last event a consumer has handled. It only moves forward. It can be cloned, and every clone shows the
/// same progress; a caller waits on it with `architecturekit::wait_for_written` or [`Revisioned::wait_for`].
#[derive(Clone, Debug)]
pub struct Progress {
    handled: Arc<watch::Sender<Option<Revision>>>,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            handled: Arc::new(watch::channel(None).0),
        }
    }
}

impl Progress {
    /// Records that the consumer has handled the event `event_id` and every one before it. An ID below the progress
    /// changes nothing.
    pub fn handled(&self, event_id: Revision) {
        self.handled.send_if_modified(|handled| {
            if handled.is_some_and(|handled| handled >= event_id) {
                return false;
            }
            *handled = Some(event_id);
            true
        });
    }

    /// The ID of the last event handled, `None` before the first.
    #[must_use]
    pub fn current(&self) -> Option<Revision> {
        *self.handled.borrow()
    }
}

impl Revisioned for Progress {
    type Error = Infallible;

    async fn revision(&self) -> Result<Option<Revision>, Infallible> {
        Ok(self.current())
    }

    async fn wait_for(&self, revision: Revision) -> Result<(), Infallible> {
        let mut handled = self.handled.subscribe();
        // The sender lives as long as `self`, so waiting cannot fail.
        let _ = handled
            .wait_for(|handled| handled.is_some_and(|handled| handled >= revision))
            .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn moves_forward_only_and_wakes_who_waits() {
        let progress = Progress::default();
        assert_eq!(progress.current(), None);
        let waiting = {
            let progress = progress.clone();
            tokio::spawn(async move { progress.wait_for(Revision::from(2)).await })
        };
        progress.handled(Revision::from(1));
        assert!(!waiting.is_finished());
        progress.handled(Revision::from(3));
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("the waiter is woken")
            .unwrap()
            .unwrap();
        progress.handled(Revision::from(2));
        assert_eq!(progress.current(), Some(Revision::from(3)));
    }
}
