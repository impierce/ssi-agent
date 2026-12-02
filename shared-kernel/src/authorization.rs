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

    /// A resource other than the target aggregate that the command acts on or derives from, such as the source a
    /// copy is made from. Authorization checkers receive it as the command's `resource_id`.
    fn resource_id(&self) -> Option<&str> {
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
    /// The state the decision needs could not be read. Nothing was done; the caller may retry later.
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
    /// Whether the caller may manage who has access to this resource.
    pub manages_access: bool,
}

/// A read of one resource through a per-resource read operation, such as getting one template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadRequest<'a> {
    /// Stable identifier of the read operation (see [`QueryOperation`]).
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

/// Decides whether an [`AuthorizationRequest`] is allowed to execute.
#[async_trait]
pub trait AuthorizationChecker: Send + Sync {
    /// Returns `Ok(())` when the request is authorized.
    async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError>;

    /// Decides several resource reads at once, one [`ReadDecision`] per read, in the order given.
    ///
    /// A denial other than hiding fails the whole call. By default each read is authorized on its own through
    /// [`Self::is_authorized`] and reports no [`CallerAccess`]; a checker overrides this to decide the reads in
    /// one pass, to hide resources and to report the caller's access.
    ///
    /// # Errors
    ///
    /// Returns the first [`AuthorizationError`] of a read that is denied.
    async fn authorize_reads(
        &self,
        caller: &Caller,
        reads: &[ReadRequest<'_>],
    ) -> Result<Vec<ReadDecision>, AuthorizationError> {
        let mut decisions = Vec::with_capacity(reads.len());
        for read in reads {
            let request = AuthorizationRequest {
                caller: caller.clone(),
                operation: AuthorizationOperation::Query {
                    resource_id: Some(read.resource_id.to_owned()),
                    operation_name: read.operation_name,
                },
            };
            self.is_authorized(&request).await?;
            decisions.push(ReadDecision::Allowed(None));
        }

        Ok(decisions)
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

    /// Denies reading `denied`, allows everything else.
    struct DenyOne {
        denied: &'static str,
    }

    #[async_trait]
    impl AuthorizationChecker for DenyOne {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            match &request.operation {
                AuthorizationOperation::Query {
                    resource_id: Some(resource_id),
                    ..
                } if resource_id == self.denied => Err(AuthorizationError::Forbidden),
                _ => Ok(()),
            }
        }
    }

    fn read(resource_id: &str) -> ReadRequest<'_> {
        ReadRequest {
            operation_name: "test.resources.get",
            resource_id,
        }
    }

    #[tokio::test]
    async fn by_default_each_read_is_authorized_on_its_own() {
        let checker = DenyOne { denied: "b" };

        let decisions = checker
            .authorize_reads(&Caller::Internal, &[read("a"), read("c")])
            .await;

        assert_eq!(
            decisions,
            Ok(vec![ReadDecision::Allowed(None), ReadDecision::Allowed(None)])
        );
    }

    #[tokio::test]
    async fn by_default_one_denied_read_fails_them_all() {
        let checker = DenyOne { denied: "b" };

        let decisions = checker
            .authorize_reads(&Caller::Internal, &[read("a"), read("b")])
            .await;

        assert_eq!(decisions, Err(AuthorizationError::Forbidden));
    }
}
