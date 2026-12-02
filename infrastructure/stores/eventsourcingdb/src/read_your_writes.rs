//! Reading one's own writes: a command answers with the events it wrote, and a caller that reads a view afterwards
//! waits until the view shows them.

use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{decode, wait_for_written, Envelope, Event, NotCaughtUp, Permanent, Revision, Revisioned};
use std::convert::Infallible;
use std::time::Duration;

/// How long [`wait_for`] waits for a view to show a write.
pub const READ_YOUR_WRITES: Duration = Duration::from_secs(5);

/// Waits until `view` shows `written`, which must be events of the subjects the view reads.
///
/// # Errors
///
/// If the view does not show them within [`READ_YOUR_WRITES`]. The events are written all the same.
pub async fn wait_for<V: Revisioned<Error = Infallible>>(
    view: &V,
    written: &[StoredEvent],
) -> Result<(), NotCaughtUp<Infallible>> {
    wait_for_written(view, written, READ_YOUR_WRITES).await
}

/// Waits until `view` shows `written`, until `deadline` at the latest, for a caller whose waits share one deadline.
///
/// # Errors
///
/// If the view does not show them by `deadline`. The events are written all the same.
pub async fn wait_until<V: Revisioned<Error = Infallible> + ?Sized>(
    view: &V,
    written: Option<Revision>,
    deadline: tokio::time::Instant,
) -> Result<(), NotCaughtUp<Infallible>> {
    let Some(written) = written else {
        return Ok(());
    };
    let waited = deadline.saturating_duration_since(tokio::time::Instant::now());
    match tokio::time::timeout_at(deadline, view.wait_for(written)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => match error {},
        Err(_) => Err(NotCaughtUp::TimedOut(waited)),
    }
}

/// The first event of type `E` among `written`, which a command wrote.
///
/// # Errors
///
/// If its data does not decode into `E`.
pub fn written_event<E: Event>(written: &[StoredEvent]) -> Result<Option<Envelope<E>>, Permanent> {
    written
        .iter()
        .find(|event| event.ty() == E::EVENT_TYPE)
        .map(decode::<E>)
        .transpose()
}
