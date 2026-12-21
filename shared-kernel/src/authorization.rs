use crate::event_bus::CloudEvent;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Identifies the provenance on whose behalf an operation is dispatched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// An external caller for whom no authenticated actor was established.
    Anonymous,

    /// An authenticated external actor.
    Actor(Actor),

    /// Trusted application code dispatching on its own behalf.
    ///
    /// This provenance is intended for fixed continuations of an operation that has already been
    /// authorized, or for application work for which no external actor exists. It is not an
    /// unconditional bypass: authorization checkers decide explicitly which operations permit an
    /// internal caller. Initiating-actor audit lineage is separate from this authorization fact.
    Internal,
}

/// Identifies an authenticated external actor's subject and type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type", content = "id")]
pub enum ActorSubject {
    User(String),
    ServiceAccount(String),
}

impl ActorSubject {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::User(id) | Self::ServiceAccount(id) => id.as_str(),
        }
    }

    #[must_use]
    pub fn id(&self) -> &str {
        self.as_str()
    }

    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::ServiceAccount(_) => "service-account",
        }
    }
}

impl std::ops::Deref for ActorSubject {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl std::fmt::Display for ActorSubject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for ActorSubject {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq<str> for ActorSubject {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ActorSubject {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for ActorSubject {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

/// Identifies an authenticated external actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    /// Stable typed authentication subject for the caller (e.g. user email).
    pub subject: ActorSubject,
    /// Optional internal entity identifier (e.g. database UUID) used for event provenance.
    pub caller_id: Option<String>,
}

impl Actor {
    #[must_use]
    pub fn new(subject: ActorSubject) -> Self {
        Self {
            subject,
            caller_id: None,
        }
    }

    #[must_use]
    pub fn user(id: impl Into<String>) -> Self {
        Self {
            subject: ActorSubject::User(id.into()),
            caller_id: None,
        }
    }

    #[must_use]
    pub fn service_account(id: impl Into<String>) -> Self {
        Self {
            subject: ActorSubject::ServiceAccount(id.into()),
            caller_id: None,
        }
    }

    #[must_use]
    pub fn with_caller_id(mut self, caller_id: impl Into<String>) -> Self {
        self.caller_id = Some(caller_id.into());
        self
    }

    #[must_use]
    pub fn id(&self) -> &str {
        self.caller_id.as_deref().unwrap_or_else(|| self.subject.as_str())
    }

    #[must_use]
    pub fn type_name(&self) -> &'static str {
        self.subject.type_name()
    }
}

/// Provides the stable operation name for a command.
///
/// Operation names are compatibility-sensitive authorization identifiers. They describe the
/// attempted operation rather than a permission and must not be renamed casually once published.
pub trait CommandOperation {
    fn operation_name(&self) -> &'static str;

    /// The resource the command derives its aggregate from, such as the template a copy is made from; never the
    /// resource it acts on, which is its aggregate. Authorization checkers receive it as the command's `resource_id`,
    /// a field that holds the resource a command acts on when an application context's `command_resource_id` names
    /// one instead.
    fn source_id(&self) -> Option<&str> {
        None
    }
}

/// Provides a stable operation name for an authorized direct view lookup.
///
/// Operation names are compatibility-sensitive authorization identifiers. They describe the
/// attempted operation rather than a permission and must not be renamed casually once published.
///
/// TODO: Replace this view-based contract with typed query values when the direct repository
/// query API is redesigned, or when multiple authorized operations need to return the same view
/// type. The current handler receives no query value, so the view type is temporarily the only
/// compile-time place to associate a stable operation identity. This assumes one operation per
/// view; resource identity is supplied separately at dispatch and remains untyped.
pub trait QueryOperation {
    const OPERATION_NAME: &'static str;
}

/// Adapter trait for request-like inputs that can expose actor information.
pub trait ToActor: Sync {
    /// Returns an authentication-related value by key when the input can expose one.
    fn auth_value(&self, _key: &str) -> Option<&str> {
        None
    }

    /// Returns a bearer token from the `Authorization` value without treating it as an actor.
    fn bearer_token(&self) -> Option<&str> {
        self.auth_value("authorization")
            .and_then(|authorization_header| authorization_header.strip_prefix("Bearer "))
            .filter(|token| !token.is_empty())
    }
}

/// Extracts an [`Actor`] from an input object.
#[async_trait]
pub trait ActorExtractor: Send + Sync + 'static {
    /// Returns the authenticated actor represented by the input, if one can be established.
    async fn extract_actor(&self, input: &dyn ToActor) -> Option<Actor>;
}

/// Actor extractor used when inputs cannot establish an authenticated actor.
#[derive(Clone)]
pub struct NoActorExtractor;

#[async_trait]
impl ActorExtractor for NoActorExtractor {
    async fn extract_actor(&self, _input: &dyn ToActor) -> Option<Actor> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationOperation {
    /// A write-side command against an aggregate.
    Command {
        /// Aggregate instance targeted by the command.
        ///
        /// This lets authorization checkers make instance-scoped decisions, such as allowing an
        /// actor to execute a command type only for a specific credential, offer, or profile.
        aggregate_id: String,

        /// Product resource targeted by the command, when distinct or derivable.
        ///
        /// The shared kernel treats this as an opaque identifier.
        resource_id: Option<String>,

        /// Stable operation identifier chosen by the application context.
        ///
        /// This is intentionally not a permission, role, scope, or attribute. The shared
        /// kernel only reports what operation is being attempted; product code decides how that
        /// operation maps to authorization policy.
        operation_name: &'static str,
    },
    /// A read-side query.
    Query {
        /// Product resource targeted by the query, when one exists.
        ///
        /// List and aggregate queries commonly have no resource identity.
        resource_id: Option<String>,

        /// Stable operation identifier chosen by the application context.
        ///
        /// This gives authorization checkers a neutral key for read policies without requiring
        /// the shared kernel to know product-specific permissions or access attributes.
        operation_name: &'static str,
    },
}

/// Complete authorization input for an application command or query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// Provenance of the operation's caller.
    pub caller: Caller,
    /// Operation being authorized.
    pub operation: AuthorizationOperation,
}

/// Errors related to authorization checks
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizationError {
    #[error("Unauthorized")]
    Unauthorized, // 401
    #[error("Forbidden")]
    Forbidden, // 403
    /// The state the decision needs could not be read. The operation stops at this decision; a request that makes several
    /// changes keeps those it made before it.
    #[error("Authorization unavailable")]
    Unavailable, // 503
}

/// What the caller may do with one resource, as reported by the authorization layer.
///
/// It is carried to the caller without being interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallerAccess {
    /// The access attributes the caller holds on this resource, sorted.
    pub attributes: Vec<String>,
}

impl CallerAccess {
    /// No access at all, as for a resource hidden from the caller.
    #[must_use]
    pub fn none() -> Self {
        Self { attributes: Vec::new() }
    }
}

/// One operation on one resource, usually a read such as getting one template. Any per-resource operation can be asked
/// about this way, to tell a resource hidden from the caller from an operation refused to them before acting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadRequest<'a> {
    /// Stable identifier of the operation (see [`QueryOperation`] and [`CommandOperation`]).
    pub operation_name: &'static str,
    /// The resource to read.
    pub resource_id: &'a str,
}

/// The [`AuthorizationChecker`]'s answer to one [`ReadRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadDecision {
    /// The caller may read the resource. The access is reported when the checker knows it.
    Allowed(Option<CallerAccess>),
    /// The resource is hidden from the caller: answer exactly as if it did not exist.
    Hidden,
}

/// A read being filtered by [`AuthorizationChecker::filter_reads`], with the decision taken so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredRead<'a> {
    /// The read.
    pub read: ReadRequest<'a>,
    /// Starts out [`ReadDecision::Allowed`] without a [`CallerAccess`]; the checker may change it.
    pub decision: ReadDecision,
}

impl<'a> FilteredRead<'a> {
    /// `read`, not yet filtered: allowed, without a [`CallerAccess`].
    #[must_use]
    pub fn new(read: ReadRequest<'a>) -> Self {
        Self {
            read,
            decision: ReadDecision::Allowed(None),
        }
    }
}

/// Decides whether an [`AuthorizationRequest`] is allowed to execute.
#[async_trait]
pub trait AuthorizationChecker: Send + Sync {
    /// Returns `Ok(())` when the request is authorized.
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError>;

    /// Decides one operation on one resource, such as getting one template by its ID (see [`ReadRequest`]).
    ///
    /// By default the read is authorized through [`Self::is_authorized`], so a denial fails it, and no
    /// [`CallerAccess`] is reported. A checker overrides this to hide resources and to report the caller's access.
    ///
    /// # Errors
    ///
    /// Returns the [`AuthorizationError`] of a read that is denied rather than hidden.
    async fn authorize_read(&self, caller: &Caller, read: ReadRequest<'_>) -> Result<ReadDecision, AuthorizationError> {
        let request = AuthorizationRequest {
            caller: caller.clone(),
            operation: AuthorizationOperation::Query {
                resource_id: Some(read.resource_id.to_owned()),
                operation_name: read.operation_name,
            },
        };
        self.is_authorized(&request).await?;

        Ok(ReadDecision::Allowed(None))
    }

    /// Filters resources the caller reached through a read that is already authorized, such as the items of a list
    /// or the resources a catalog contains, by setting each read's [`FilteredRead::decision`].
    ///
    /// Every read starts out allowed without a [`CallerAccess`], and by default stays that way. A checker overrides
    /// this to hide resources, decide all of them in one pass, and report the caller's access.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorizationError`] when the reads can't be decided; then none of the decisions count.
    async fn filter_reads(&self, _caller: &Caller, _reads: &mut [FilteredRead<'_>]) -> Result<(), AuthorizationError> {
        Ok(())
    }

    /// Whether `caller`, who is already allowed to read an event stream, receives `event` from it now. Asked for every
    /// event as it is delivered, so a change in the caller's rights applies to the next event.
    ///
    /// By default every event is delivered. A checker overrides this to withhold events about resources the caller may
    /// not see.
    ///
    /// # Errors
    ///
    /// Returns an [`AuthorizationError`] when this can't be decided; the stream then ends rather than skip the event.
    async fn may_receive_event(&self, _caller: &Caller, _event: &CloudEvent) -> Result<bool, AuthorizationError> {
        Ok(true)
    }
}

/// Error returned when an authorization checker is not configured for an application context.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Invalid authorization configuration: {message}")]
pub struct AuthorizationConfigurationError {
    message: String,
}

impl AuthorizationConfigurationError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// An authorization checker whose configuration can be validated for `Context`.
pub trait AuthorizationCheckerFor<Context>: AuthorizationChecker {
    /// Validates that the checker is completely configured for `Context`.
    ///
    /// # Errors
    ///
    /// Returns an error when required authorization configuration is missing or inconsistent.
    fn validate_context(&self) -> Result<(), AuthorizationConfigurationError>;
}

/// Authorization checker that permits every request.
pub struct AllowAllAuthorizationChecker;

#[async_trait]
impl AuthorizationChecker for AllowAllAuthorizationChecker {
    async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
        Ok(())
    }
}

impl<Context> AuthorizationCheckerFor<Context> for AllowAllAuthorizationChecker {
    fn validate_context(&self) -> Result<(), AuthorizationConfigurationError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Denies everything.
    struct DenyAll;

    #[async_trait]
    impl AuthorizationChecker for DenyAll {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Err(AuthorizationError::Forbidden)
        }
    }

    fn read(resource_id: &str) -> ReadRequest<'_> {
        ReadRequest {
            operation_name: "test.resources.get",
            resource_id,
        }
    }

    #[tokio::test]
    async fn by_default_a_read_is_authorized_like_any_request() {
        let decision = DenyAll.authorize_read(&Caller::Internal, read("a")).await;

        assert_eq!(decision, Err(AuthorizationError::Forbidden));
    }

    #[tokio::test]
    async fn by_default_filtering_keeps_every_resource() {
        let mut reads = [FilteredRead::new(read("a"))];

        DenyAll.filter_reads(&Caller::Internal, &mut reads).await.unwrap();

        assert_eq!(reads[0].decision, ReadDecision::Allowed(None));
    }

    #[tokio::test]
    async fn by_default_every_event_is_received() {
        let event = CloudEvent::new("test.resource.created", "/services/test");

        let received = DenyAll.may_receive_event(&Caller::Internal, &event).await;

        assert_eq!(received, Ok(true));
    }
}
