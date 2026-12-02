//! The application facade of the identity context: executes its commands through an `ArchitectureKit` [`Store`],
//! keeps the read models up to date with projections, and offers one method per use case of the HTTP routes, of the
//! start of the application and of the other contexts.
//!
//! - **Order:** a use case asks every authorization question first, the read of its answer included, then calls
//!   what it calls outside, then executes its commands.
//! - **Answers:** a command answers from what it wrote, or from the events of its subject, never from a read model.
//! - **Reads of state:** what a use case decides on before its commands is read from the events of the subject,
//!   which do not lag as a read model may.
//! - **Read your writes:** a command then waits until the read model shows the events it wrote, up to
//!   [`READ_YOUR_WRITES`], so that a query after it sees it. A read model that does not catch up in time is logged,
//!   and the command answers as carried out, which it was.
//! - **Conflicts:** no command is decided again after a conflict; the store has no conflict retries.

use crate::access::queries::ProfileQuery;
use crate::access::Access;
use crate::configuration::{NoProfileObserver, ProfileObserver};
use crate::error::ProfileError;
use crate::profile::{
    create_profile, update_country, update_description, update_display_name, update_logo, update_source, CreateProfile,
    Profile, ProfileDecider, ProfileEvent, Source, UpdateCountry, UpdateDescription, UpdateDisplayName, UpdateLogo,
    UpdateSource,
};
use crate::projections::{self, ProfileItem};
use crate::queries;
use crate::responses::ProfileDto;
use crate::subjects::PROFILE;
use crate::PROFILE_ID;
use agent_shared::config::{Display, Logo};
use architecturekit::eventsourcingdb::Event as StoredEvent;
use architecturekit::{
    step_stored, wait_caught_up, CancellationToken, CaughtUpError, Command, EventSchema, Events, ExecuteError,
    InMemoryView, Permanent, ProjectionOptions, ProjectionRun, ReadError, ReadOptions, Reconnect, RegisterSchemasError,
    Revisioned, State, Store, Subject, Subjects,
};
use eventsourcingdb::{classify, error_chain, EventSize, StoreFailure, Supervision};
use futures::StreamExt as _;
use shared_kernel::authorization::{AuthorizationError, CommandOperation};
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use tracing::warn;

/// The client of the database the identity context runs on.
pub use architecturekit::eventsourcingdb::Client;
/// How long a command waits for its read model to show what it wrote.
pub use eventsourcingdb::read_your_writes::READ_YOUR_WRITES;

/// The schemas of every event type of the identity context, to register with `EventSourcingDB`.
#[must_use]
pub fn schemas() -> Vec<EventSchema> {
    ProfileEvent::schemas()
}

/// Why the identity context did not start. The cause is its [`std::error::Error::source`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("the schemas of the identity event types could not be registered")]
    RegisterSchemas(#[source] RegisterSchemasError),
    #[error("a read model of the identity context could not be built")]
    CaughtUp(#[source] CaughtUpError),
}

/// Why a use case of the identity context failed.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Authorization(AuthorizationError),
    /// The profile refused a command.
    #[error(transparent)]
    Profile(ProfileError),
    #[error(transparent)]
    Store(StoreFailure),
}

impl IdentityError {
    fn store<D>(error: ExecuteError<D>, decider: impl FnOnce(D) -> Self) -> Self
    where
        D: std::error::Error + 'static,
    {
        match classify(error) {
            Ok(refusal) => decider(refusal),
            Err(failure) => Self::Store(failure),
        }
    }
}

/// The failure of the store a failed read is.
fn read_failure(error: ReadError) -> StoreFailure {
    match error {
        ReadError::Transient(error) => StoreFailure::Unavailable(error),
        ReadError::Permanent(error @ Permanent::Unverified(_)) => StoreFailure::Unverified(error),
        ReadError::Permanent(error) => StoreFailure::Unexpected(error),
        ReadError::EmptyRange(range) => StoreFailure::OutcomeUnknown(range.to_string()),
    }
}

/// What the context runs with besides its database.
pub struct Settings {
    /// Told the profile after each use case that may have changed it, such as
    /// [`ConfigurationDisplay`](crate::configuration::ConfigurationDisplay).
    pub profile_observer: Arc<dyn ProfileObserver>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile_observer: Arc::new(NoProfileObserver),
        }
    }
}

/// The changes of `PATCH /v0/profile`: a field that is `None` is not changed; `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct ProfileChanges {
    pub display_name: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub logo: Option<Option<Logo>>,
    pub country: Option<Option<String>>,
}

/// Logs a projection that reads again after reading failed, at `warn`: it may pass, and needs attention if it repeats.
fn log_reconnect(reconnect: &Reconnect) {
    warn!(
        projection = reconnect.projection.as_deref().unwrap_or_default(),
        attempt = reconnect.attempt,
        delay_ms = u64::try_from(reconnect.delay.as_millis()).unwrap_or(u64::MAX),
        error = error_chain(&*reconnect.error),
        "Identity projection reconnects"
    );
}

/// Waits until `view` shows `written`, so that a query after the command sees it. A view that does not show it in
/// time is no failure: the command was carried out, and its answer does not come from the view.
async fn read_your_writes<V: Revisioned<Error = Infallible>>(view: &V, written: &[StoredEvent], read_model: &str) {
    if let Err(error) = eventsourcingdb::read_your_writes::wait_for(view, written).await {
        warn!(read_model, error = %error, "Identity read model behind a command");
    }
}

pub(crate) struct Deciders {
    create_profile: ProfileDecider<CreateProfile>,
    update_display_name: ProfileDecider<UpdateDisplayName>,
    update_description: ProfileDecider<UpdateDescription>,
    update_logo: ProfileDecider<UpdateLogo>,
    update_country: ProfileDecider<UpdateCountry>,
    update_source: ProfileDecider<UpdateSource>,
}

impl Deciders {
    fn new(size: &EventSize) -> Self {
        Self {
            create_profile: create_profile(size.clone()),
            update_display_name: update_display_name(size.clone()),
            update_description: update_description(size.clone()),
            update_logo: update_logo(size.clone()),
            update_country: update_country(size.clone()),
            update_source: update_source(size.clone()),
        }
    }
}

/// What the use cases share.
pub(crate) struct Inner {
    store: Store,
    deciders: Deciders,
    profiles: Arc<projections::Profiles>,
    profile_observer: Arc<dyn ProfileObserver>,
}

impl Inner {
    async fn execute<C, S, D>(
        &self,
        decider: &architecturekit::Decider<C, S, D>,
        command: C,
    ) -> Result<Vec<StoredEvent>, ExecuteError<D>>
    where
        C: Command + CommandOperation + Clone,
        S: State,
        D: std::error::Error + 'static,
    {
        eventsourcingdb::execute(&self.store, decider, command).await
    }

    /// The state of `subject` as its events say.
    async fn load<S: State>(&self, subject: &Subject) -> Result<S, StoreFailure> {
        let subjects = Subjects::exact(subject.clone());
        let options = ReadOptions::default();
        let events = self.store.read(&subjects, &options).await.map_err(read_failure)?;
        let mut events = std::pin::pin!(events);
        let mut state = S::default();
        while let Some(stored) = events.next().await {
            let stored = stored.map_err(read_failure)?;
            state = step_stored(&state, &stored).map_err(|error| read_failure(error.into()))?;
        }
        Ok(state)
    }

    /// Executes a command of the profile and waits for its read model.
    async fn execute_on_profile<C>(&self, decider: &ProfileDecider<C>, command: C) -> Result<(), IdentityError>
    where
        C: Command + CommandOperation + Clone,
    {
        let written = self
            .execute(decider, command)
            .await
            .map_err(|error| IdentityError::store(error, IdentityError::Profile))?;
        read_your_writes(&self.profiles.view, &written, "profiles").await;
        Ok(())
    }

    /// Brings a created `profile` in line with `display` of `source`, if either is provisioned.
    async fn align_with_display(
        &self,
        profile: &Profile,
        display: &Display,
        source: Source,
    ) -> Result<(), IdentityError> {
        let inner = self;
        if source == Source::Provisioned || profile.source == Source::Provisioned {
            // Every update sets the source too.
            let mut current_source = profile.source;
            if profile.display_name.as_ref() != Some(&display.name) {
                let command = UpdateDisplayName {
                    display_name: display.name.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_display_name, command)
                    .await?;
                current_source = source;
            }
            if profile.logo != display.logo {
                let command = UpdateLogo {
                    logo: display.logo.clone(),
                    source,
                };
                inner.execute_on_profile(&inner.deciders.update_logo, command).await?;
                current_source = source;
            }
            if profile.description != display.description {
                let command = UpdateDescription {
                    description: display.description.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_description, command)
                    .await?;
                current_source = source;
            }
            if profile.country != display.country {
                let command = UpdateCountry {
                    country: display.country.clone(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_country, command)
                    .await?;
                current_source = source;
            }
            if current_source != source {
                inner
                    .execute_on_profile(&inner.deciders.update_source, UpdateSource { source })
                    .await?;
            }
        }
        Ok(())
    }

    /// Tells the observer the profile as its events say. A profile that cannot be read is logged and not told: the
    /// commands before were carried out.
    async fn tell_profile(&self) {
        match self.load::<Profile>(&PROFILE).await {
            Ok(profile) => self.profile_observer.profile_changed(&profile),
            Err(error) => warn!(error = error_chain(&error), "Profile not told after a change"),
        }
    }
}

/// The identity context, running.
pub struct Identity {
    pub(crate) inner: Arc<Inner>,
    token: CancellationToken,
    supervision: Supervision,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("runs", &self.supervision.runs())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Starts the identity context on the database of `client`: registers the schemas of the events, starts the
    /// projections, which rebuild the read models from the first event on, and returns once they have caught up.
    /// Every event is written with `source`, the public URL of the `UniCore` instance. The store has no conflict
    /// retries, as the stores of the other contexts on `EventSourcingDB`.
    ///
    /// # Errors
    ///
    /// If the schemas cannot be registered, or a projection fails before it has caught up. Wrap the call in
    /// `tokio::time::timeout` to wait for a limited time only.
    pub async fn start(client: Client, source: impl Into<String>, settings: Settings) -> Result<Self, StartError> {
        let source = source.into();
        let size = EventSize::new(&source);
        let store = Store::builder(client, source).reconnect_observer(log_reconnect).build();
        store
            .register_schemas(schemas())
            .await
            .map_err(StartError::RegisterSchemas)?;

        let token = CancellationToken::new();
        let profiles = Arc::new(projections::Profiles::default());
        let runs: Vec<ProjectionRun> = vec![store.start_projection(
            Subjects::tree(PROFILE.clone()),
            Arc::clone(&profiles),
            token.clone(),
            ProjectionOptions::named("identity-profiles"),
        )];
        let Settings { profile_observer } = settings;
        let identity = Self {
            inner: Arc::new(Inner {
                store,
                deciders: Deciders::new(&size),
                profiles,
                profile_observer,
            }),
            token,
            supervision: Supervision::start("identity", runs),
        };
        wait_caught_up(&identity.supervision.runs().iter().collect::<Vec<_>>())
            .await
            .map_err(StartError::CaughtUp)?;
        Ok(identity)
    }

    /// The view of `profiles`, to read with the functions of [`crate::queries`].
    #[must_use]
    pub fn profiles_view(&self) -> &InMemoryView<String, ProfileItem> {
        &self.inner.profiles.view
    }

    /// The projections of the read models, watched since the start: a run that ends with a failure has been logged at
    /// `error`, and [`Supervision::is_ready`] tells the readiness probe whether the read models can be relied on.
    #[must_use]
    pub fn supervision(&self) -> &Supervision {
        &self.supervision
    }

    /// Stops the projections and waits until they have stopped.
    pub async fn stop(&self) {
        self.token.cancel();
        for run in self.supervision.runs() {
            run.done().await;
        }
    }

    // Profile.

    /// `GET /v0/profile`: the profile, `None` without one.
    ///
    /// # Errors
    ///
    /// If the caller may not.
    pub async fn profile(&self, access: &Access) -> Result<Option<ProfileDto>, IdentityError> {
        access.authorize_query::<ProfileQuery>(Some(PROFILE_ID)).await?;
        let Ok(profile) = queries::profile(&self.inner.profiles.view).await;
        Ok(profile.map(ProfileDto::from))
    }

    /// `PATCH /v0/profile`: one update per field the changes name, with the source `Runtime`, in the order display
    /// name, description, logo, country; a cleared display name becomes the empty string. Every command is
    /// authorized before the first is executed. The first refusal ends the use case; the commands before it stay
    /// written. Then the profile is told to the observer, if every command was carried out.
    ///
    /// # Errors
    ///
    /// If the caller may not, a command is refused, or the store fails.
    pub async fn update_profile(&self, access: &Access, changes: ProfileChanges) -> Result<(), IdentityError> {
        let ProfileChanges {
            display_name,
            description,
            logo,
            country,
        } = changes;
        let operations = [
            display_name.as_ref().map(|_| UpdateDisplayName::OPERATION),
            description.as_ref().map(|_| UpdateDescription::OPERATION),
            logo.as_ref().map(|_| UpdateLogo::OPERATION),
            country.as_ref().map(|_| UpdateCountry::OPERATION),
        ];
        for operation in operations.into_iter().flatten() {
            access.authorize_command(PROFILE_ID, operation).await?;
        }
        let inner = &self.inner;
        let source = Source::Runtime;
        if let Some(display_name) = display_name {
            let command = UpdateDisplayName {
                display_name: display_name.unwrap_or_default(),
                source,
            };
            inner
                .execute_on_profile(&inner.deciders.update_display_name, command)
                .await?;
        }
        if let Some(description) = description {
            let command = UpdateDescription { description, source };
            inner
                .execute_on_profile(&inner.deciders.update_description, command)
                .await?;
        }
        if let Some(logo) = logo {
            inner
                .execute_on_profile(&inner.deciders.update_logo, UpdateLogo { logo, source })
                .await?;
        }
        if let Some(country) = country {
            inner
                .execute_on_profile(&inner.deciders.update_country, UpdateCountry { country, source })
                .await?;
        }
        inner.tell_profile().await;
        Ok(())
    }

    /// The start of the application: brings the profile in line with the first display of the configuration,
    /// `display`, which is `provisioned` or the default. Decided from the events of the profile, so that a start
    /// changes nothing when nothing differs:
    ///
    /// - without a profile, creates it from `display`, or with every field `null` without one;
    /// - with a profile, if `display` is provisioned or the profile is: updates each field that differs, in the order
    ///   display name, logo, description, country, then the source, if it differs;
    /// - without `display`, clears display name (to the empty string), logo and country of a provisioned profile,
    ///   with the source `Default`, those that are not cleared already.
    ///
    /// Then the profile is told to the observer.
    ///
    /// # Errors
    ///
    /// If a command is refused or the store fails.
    pub async fn ensure_profile(&self, display: Option<&Display>, provisioned: bool) -> Result<(), IdentityError> {
        let inner = &self.inner;
        let profile = inner.load::<Profile>(&PROFILE).await.map_err(IdentityError::Store)?;
        let source = if provisioned {
            Source::Provisioned
        } else {
            Source::Default
        };
        if !profile.created {
            let command = match display {
                Some(display) => CreateProfile {
                    profile_id: PROFILE_ID.to_string(),
                    display_name: Some(display.name.clone()),
                    description: display.description.clone(),
                    logo: display.logo.clone(),
                    country: display.country.clone(),
                    source,
                },
                None => CreateProfile {
                    profile_id: PROFILE_ID.to_string(),
                    display_name: None,
                    description: None,
                    logo: None,
                    country: None,
                    source,
                },
            };
            inner
                .execute_on_profile(&inner.deciders.create_profile, command)
                .await?;
        } else if let Some(display) = display {
            inner.align_with_display(&profile, display, source).await?;
        } else if profile.source == Source::Provisioned {
            if profile.display_name.is_some() {
                let command = UpdateDisplayName {
                    display_name: String::new(),
                    source,
                };
                inner
                    .execute_on_profile(&inner.deciders.update_display_name, command)
                    .await?;
            }
            if profile.logo.is_some() {
                let command = UpdateLogo { logo: None, source };
                inner.execute_on_profile(&inner.deciders.update_logo, command).await?;
            }
            if profile.country.is_some() {
                let command = UpdateCountry { country: None, source };
                inner
                    .execute_on_profile(&inner.deciders.update_country, command)
                    .await?;
            }
        }
        inner.tell_profile().await;
        Ok(())
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
