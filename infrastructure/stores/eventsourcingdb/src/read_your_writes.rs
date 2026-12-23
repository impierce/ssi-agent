//! Reading one's own writes: a command answers with the events it wrote, and a caller that reads a view afterwards
//! waits until the view shows them.

use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{decode, wait_for_written, Envelope, Event, NotCaughtUp, Permanent, Revisioned};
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
