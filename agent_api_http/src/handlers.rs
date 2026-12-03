use shared_kernel::authorization::{Actor, Caller};

/// The caller on whose behalf an HTTP request is handled.
pub fn caller(actor: Option<Actor>) -> Caller {
    actor.map_or(Caller::Anonymous, Caller::Actor)
}
