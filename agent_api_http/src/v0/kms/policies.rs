use crate::error::IntoApiErrorExt;
use crate::extractors::{JsonBody, PathParams, RequestActor};
use crate::handlers::caller;
use agent_kms::policy::finding::Finding;
use agent_kms::policy::ports::{TemplateLogo, TemplateStatus};
use agent_kms::policy::schedule::{EffectiveFrom, ScheduleEntry, ScheduleEntryDraft, SigningEntry, SigningEntryDraft};
use agent_kms::policy::service::{
    self, KeyReplacement, PolicyError, PolicySummary, SignaturePolicyReport, TemplateSchedules, TemplateSigning,
    Validation,
};
use agent_kms::policy::signature::{aggregate::ResolvedEntry, command::SignaturePolicyDraft};
use agent_kms::policy::verification::aggregate::VerificationPolicy;
use agent_kms::KmsState;
use agent_library::template::aggregate::Logo;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use http::StatusCode;
use http_api_problem::ApiError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Names the keys the credentials of a set of templates are signed with, as a Schedule. The algorithm of a signature
/// follows from its key.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SignaturePolicy)]
pub struct SignaturePolicyDto {
    /// `default` for the Default Signature Policy.
    pub id: String,
    /// Whether this is the Default Signature Policy, which covers every template no other policy names.
    pub is_default: bool,
    /// The given name, or a generated one that describes what is in force. The Default is always called `Default`.
    pub name: String,
    pub has_generated_name: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The templates the policy names that the actor can read. Deleted templates are left out. Empty for the Default.
    pub template_ids: Vec<String>,
    /// How many templates the policy names that the actor can't read.
    pub hidden_template_count: usize,
    /// Every entry, those of the past included, ordered by `effectiveFrom`.
    pub schedule: Vec<SigningEntry>,
    /// What needs attention about the policy as it is stored, such as an entry of the future with a key that can't
    /// sign yet. Told as of the moment of the request, like `validate-signature-policy` tells it for the unchanged
    /// policy.
    pub warnings: Vec<Finding>,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

impl From<SignaturePolicyReport> for SignaturePolicyDto {
    fn from(policy: SignaturePolicyReport) -> Self {
        Self {
            id: policy.id,
            is_default: policy.is_default,
            name: policy.name,
            has_generated_name: policy.has_generated_name,
            description: policy.description,
            template_ids: policy.template_ids,
            hidden_template_count: policy.hidden_template_count,
            schedule: policy.schedule,
            warnings: policy.warnings,
            created_at: policy.created_at,
            modified_at: policy.modified_at,
        }
    }
}

/// An entry of a Schedule, and the Signature Policy it comes from.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = ResolvedScheduleEntry)]
pub struct ResolvedScheduleEntryDto {
    #[serde(flatten)]
    pub entry: SigningEntry,
    /// `default` when the entry comes from the Default Signature Policy.
    pub policy_id: String,
}

impl From<ResolvedEntry> for ResolvedScheduleEntryDto {
    fn from(ResolvedEntry { policy_id, entry }: ResolvedEntry) -> Self {
        Self { entry, policy_id }
    }
}

/// What the credentials of a template are signed with, now and next.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TemplateSigning)]
pub struct TemplateSigningDto {
    pub template_id: String,
    pub template_title: String,
    /// The logo of the template's display. Left out when the template has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_logo: Option<Logo>,
    pub template_status: TemplateStatus,
    /// The entry in force.
    pub current: ResolvedScheduleEntryDto,
    /// The entry that replaces `current` when it starts. Left out when nothing is scheduled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<ResolvedScheduleEntryDto>,
}

impl From<TemplateSigning> for TemplateSigningDto {
    fn from(signing: TemplateSigning) -> Self {
        Self {
            template_id: signing.template_id,
            template_title: signing.template_title,
            template_logo: signing
                .template_logo
                .map(|TemplateLogo { uri, alt_text }| Logo { uri, alt_text }),
            template_status: signing.template_status,
            current: signing.current.into(),
            next: signing.next.map(Into::into),
        }
    }
}

fn template_signings(templates: Vec<TemplateSigning>) -> Vec<TemplateSigningDto> {
    templates.into_iter().map(Into::into).collect()
}

/// What a Signature Policy means for the templates it decides for.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PolicySummary)]
pub struct PolicySummaryDto {
    /// The templates the policy decides for that the actor can read.
    pub templates: Vec<TemplateSigningDto>,
    /// How many templates the policy decides for that the actor can't read.
    pub hidden_template_count: usize,
    /// What doesn't refuse saving the policy, but needs attention.
    pub warnings: Vec<Finding>,
}

impl From<PolicySummary> for PolicySummaryDto {
    fn from(summary: PolicySummary) -> Self {
        Self {
            templates: template_signings(summary.templates),
            hidden_template_count: summary.hidden_template_count,
            warnings: summary.warnings,
        }
    }
}

/// A Signature Policy with its summary.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SignaturePolicyWithSummary)]
pub struct SignaturePolicyWithSummaryDto {
    #[serde(flatten)]
    pub policy: SignaturePolicyDto,
    pub summary: PolicySummaryDto,
}

/// What a Signature Policy is to be.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SignaturePolicyDraft)]
pub struct SignaturePolicyDraftDto {
    /// Without a name, the policy is shown with a generated one. Ignored for the Default.
    pub name: Option<String>,
    pub description: Option<String>,
    /// The templates the policy names, each of which the actor can read. Ignored for the Default.
    pub template_ids: Vec<String>,
    /// The entries from now on. Those of the past are kept as they are.
    pub schedule: Vec<SigningEntryDraft>,
}

impl From<SignaturePolicyDraftDto> for SignaturePolicyDraft {
    fn from(draft: SignaturePolicyDraftDto) -> Self {
        Self {
            name: draft.name,
            description: draft.description,
            template_ids: draft.template_ids,
            schedule: draft.schedule,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSignaturePolicyRequest {
    /// `default` for the Default Signature Policy.
    pub id: String,
    #[serde(flatten)]
    pub draft: SignaturePolicyDraftDto,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeleteSignaturePolicyRequest {
    pub id: String,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ValidateSignaturePolicyRequest {
    /// The policy the draft changes. Without it, the draft is validated as a new policy.
    pub id: Option<String>,
    #[serde(flatten)]
    pub draft: SignaturePolicyDraftDto,
}

/// The outcome of validating a drafted Signature Policy. It is not stored.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SignaturePolicyValidation)]
pub struct SignaturePolicyValidationDto {
    /// Why saving the draft is refused. Empty when it is allowed.
    pub errors: Vec<Finding>,
    /// What doesn't refuse saving the draft, but needs attention.
    pub warnings: Vec<Finding>,
    /// The summary of the policy as the draft makes it.
    pub summary: PolicySummaryDto,
    /// The name the policy is shown with when the draft gives it none, such as "ML-DSA-65 for 4 templates". `Default`
    /// for the Default Signature Policy.
    pub suggested_name: String,
}

impl From<Validation> for SignaturePolicyValidationDto {
    fn from(validation: Validation) -> Self {
        Self {
            errors: validation.errors,
            warnings: validation.warnings,
            summary: validation.summary.into(),
            suggested_name: validation.suggested_name,
        }
    }
}

/// What the credentials of every template the actor can read are signed with.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TemplateSigningSchedules)]
pub struct TemplateSigningSchedulesDto {
    pub templates: Vec<TemplateSigningDto>,
    /// How many templates exist that the actor can't read.
    pub hidden_template_count: usize,
}

impl From<TemplateSchedules> for TemplateSigningSchedulesDto {
    fn from(schedules: TemplateSchedules) -> Self {
        Self {
            templates: template_signings(schedules.templates),
            hidden_template_count: schedules.hidden_template_count,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceSigningKeyRequest {
    /// The key to replace, as `get-all-keys` lists it.
    pub key_id: String,
    /// The key that signs instead: one of the same algorithm.
    pub replacement_key_id: String,
    /// From when the replacement signs instead: `now`, or an RFC 3339 date-time. Without it, from now.
    #[schema(value_type = Option<String>, example = "now")]
    pub effective_from: Option<EffectiveFrom>,
}

/// What replacing a key changed in the Signature Policies.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SigningKeyReplacement)]
pub struct SigningKeyReplacementDto {
    /// From when the replacement signs instead.
    pub effective_from: DateTime<Utc>,
    /// The Signature Policies that got an entry that names the replacement. Empty when no entry in force or yet to
    /// start at `effectiveFrom` named the key.
    pub policy_ids: Vec<String>,
}

impl From<KeyReplacement> for SigningKeyReplacementDto {
    fn from(replacement: KeyReplacement) -> Self {
        Self {
            effective_from: replacement.effective_from,
            policy_ids: replacement.policy_ids,
        }
    }
}

/// The Default Verification Policy: the Schedule of algorithms accepted for the issuer's signature of a credential and
/// the holder's signature of a presentation, in every verification flow.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = VerificationPolicy)]
pub struct VerificationPolicyDto {
    /// Every entry, those of the past included, ordered by `effectiveFrom`.
    pub schedule: Vec<ScheduleEntry>,
    pub modified_at: DateTime<Utc>,
}

impl TryFrom<VerificationPolicy> for VerificationPolicyDto {
    type Error = PolicyError;

    /// A policy that was never modified isn't seeded: there is nothing to show of it.
    fn try_from(policy: VerificationPolicy) -> Result<Self, Self::Error> {
        Ok(Self {
            schedule: policy.schedule,
            modified_at: policy.modified_at.ok_or(PolicyError::NotSeeded)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateVerificationPolicyRequest {
    /// The entries from now on. Those of the past are kept as they are.
    pub schedule: Vec<ScheduleEntryDraft>,
}

/// List all Signature Policies
///
/// Lists every Signature Policy, the Default first, then the others in the order they were created.
#[utoipa::path(
    get,
    path = "/get-all-signature-policies",
    operation_id = "get_all_signature_policies",
    tags = ["Key Management", "Policies"],
    responses(
        (status = 200, description = "All Signature Policies retrieved successfully", body = [SignaturePolicyDto]),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_all_signature_policies(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let policies: Vec<SignaturePolicyDto> = service::get_signature_policies(&state, caller(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?
        .into_iter()
        .map(SignaturePolicyDto::from)
        .collect();

    Ok((StatusCode::OK, Json(policies)).into_response())
}

/// Get a Signature Policy
///
/// Retrieves one Signature Policy with its summary: what each template it decides for is signed with, now and next,
/// and what needs attention. The Default Signature Policy has the ID `default`.
#[utoipa::path(
    get,
    path = "/get-signature-policy/{id}",
    operation_id = "get_signature_policy",
    tags = ["Key Management", "Policies"],
    params(("id" = String, Path, description = "The ID of the Signature Policy; `default` for the Default")),
    responses(
        (status = 200, description = "Signature Policy retrieved successfully", body = SignaturePolicyWithSummaryDto),
        (status = 400, description = "Invalid path parameter"),
        (status = 404, description = "There is no such Signature Policy"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_signature_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    PathParams(id): PathParams<String>,
) -> Result<Response, ApiError> {
    let (policy, summary) = service::get_signature_policy(&state, caller(actor), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((
        StatusCode::OK,
        Json(SignaturePolicyWithSummaryDto {
            policy: policy.into(),
            summary: summary.into(),
        }),
    )
        .into_response())
}

/// Create a Signature Policy
///
/// Creates a Signature Policy for templates no other policy names. Each entry names the keys that sign by their IDs,
/// as `get-all-keys` lists them: one key, or two keys of different algorithms for Dual Signing. An entry with
/// `effectiveFrom` set to `now` starts when the policy is saved, and names only keys that can sign. Until the first
/// entry starts, the templates follow the Default Signature Policy. A refused draft is answered with every reason in
/// the `errors` member of the problem.
#[utoipa::path(
    post,
    path = "/create-signature-policy",
    operation_id = "create_signature_policy",
    tags = ["Key Management", "Policies"],
    request_body = SignaturePolicyDraftDto,
    responses(
        (status = 201, description = "Signature Policy created", body = SignaturePolicyDto),
        (status = 409, description = "Another Signature Policy already names one of the templates"),
        (status = 422, description = "The policy is refused, or the request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn create_signature_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(draft): JsonBody<SignaturePolicyDraftDto>,
) -> Result<Response, ApiError> {
    let policy = service::create_signature_policy(&state, caller(actor), &draft.into())
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::CREATED, Json(SignaturePolicyDto::from(policy))).into_response())
}

/// Update a Signature Policy
///
/// Changes a Signature Policy; the ID `default` names the Default Signature Policy, whose name and templates can't be
/// changed. The Schedule holds the entries from now on: entries of the past are kept as they are, and other keys for
/// the entry in force add an entry from now instead of rewriting it. An entry from `now` with the keys in force adds
/// nothing. A Schedule sent as it was read, every entry with its `effectiveFrom` and the IDs of its keys, is left as
/// it is; an entry from `now` starts at the moment of saving, whatever was in force when the Schedule was read. A new
/// entry names no key that was replaced with `replace-signing-key`. A refused draft is answered with every reason in
/// the `errors` member of the problem.
#[utoipa::path(
    post,
    path = "/update-signature-policy",
    operation_id = "update_signature_policy",
    tags = ["Key Management", "Policies"],
    request_body = UpdateSignaturePolicyRequest,
    responses(
        (status = 200, description = "Signature Policy updated", body = SignaturePolicyDto),
        (status = 404, description = "There is no such Signature Policy"),
        (status = 409, description = "Another Signature Policy already names one of the templates"),
        (status = 422, description = "The policy is refused, or the request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn update_signature_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(UpdateSignaturePolicyRequest { id, draft }): JsonBody<UpdateSignaturePolicyRequest>,
) -> Result<Response, ApiError> {
    let policy = service::update_signature_policy(&state, caller(actor), &id, &draft.into())
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(SignaturePolicyDto::from(policy))).into_response())
}

/// Delete a Signature Policy
///
/// Deletes a Signature Policy. Its templates follow the Default Signature Policy from then on. The Default can't be
/// deleted, and neither can a policy with a template whose credentials the Default can't sign.
#[utoipa::path(
    post,
    path = "/delete-signature-policy",
    operation_id = "delete_signature_policy",
    tags = ["Key Management", "Policies"],
    request_body = DeleteSignaturePolicyRequest,
    responses(
        (status = 204, description = "Signature Policy deleted"),
        (status = 404, description = "There is no such Signature Policy"),
        (status = 409, description = "The policy is the Default Signature Policy"),
        (status = 422, description = "The Default Signature Policy can't sign the credentials of a template of the policy"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn delete_signature_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(DeleteSignaturePolicyRequest { id }): JsonBody<DeleteSignaturePolicyRequest>,
) -> Result<Response, ApiError> {
    service::delete_signature_policy(&state, caller(actor), &id)
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Validate a Signature Policy
///
/// Checks a drafted Signature Policy without storing anything: the draft of a new policy, or with `id` the changes to
/// that policy. Answers with what refuses saving it (`errors`), what needs attention (`warnings`) and the summary of
/// the policy as the draft makes it. A draft that would be refused is a successful response with `errors`.
#[utoipa::path(
    post,
    path = "/validate-signature-policy",
    operation_id = "validate_signature_policy",
    tags = ["Key Management", "Policies"],
    request_body = ValidateSignaturePolicyRequest,
    responses(
        (status = 200, description = "The draft was validated", body = SignaturePolicyValidationDto),
        (status = 404, description = "There is no Signature Policy with this `id`"),
        (status = 422, description = "Request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn validate_signature_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(ValidateSignaturePolicyRequest { id, draft }): JsonBody<ValidateSignaturePolicyRequest>,
) -> Result<Response, ApiError> {
    let validation = service::validate_signature_policy(&state, caller(actor), id.as_deref(), &draft.into())
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(SignaturePolicyValidationDto::from(validation))).into_response())
}

/// List the signing Schedules of all templates
///
/// Lists what the credentials of every template the actor can read are signed with, now and next, and the Signature
/// Policy each entry comes from. The other templates are only counted.
#[utoipa::path(
    get,
    path = "/get-template-signing-schedules",
    operation_id = "get_template_signing_schedules",
    tags = ["Key Management", "Policies"],
    responses(
        (status = 200, description = "The signing Schedules of all templates retrieved successfully", body = TemplateSigningSchedulesDto),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_template_signing_schedules(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let schedules = service::get_template_signing_schedules(&state, caller(actor))
        .await
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(TemplateSigningSchedulesDto::from(schedules))).into_response())
}

/// Replace a signing key
///
/// Replaces a key by another of its algorithm in every Signature Policy at once, such as when a key is rotated. From
/// `effectiveFrom` on, every Schedule entry that names the key names the replacement instead: a policy whose entry in
/// force then names the key gets an entry from that moment, and its later entries are changed. Until then the key
/// keeps signing. Entries of the past are kept as they are.
///
/// The replaced key is retired from the moment of the request: no new Schedule entry can name it, and what it signed
/// keeps verifying until it is deleted. Replacing a key by the one it once replaced takes that one back into use. A
/// replacement that signs from now has to be able to sign. A refused replacement changes nothing and is answered
/// with every reason in the `errors` member of the problem.
#[utoipa::path(
    post,
    path = "/replace-signing-key",
    operation_id = "replace_signing_key",
    tags = ["Key Management", "Policies"],
    request_body = ReplaceSigningKeyRequest,
    responses(
        (status = 200, description = "Key replaced", body = SigningKeyReplacementDto),
        (status = 404, description = "There is no such key"),
        (status = 422, description = "The replacement is refused, or the request body does not match the expected schema"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn replace_signing_key(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(ReplaceSigningKeyRequest {
        key_id,
        replacement_key_id,
        effective_from,
    }): JsonBody<ReplaceSigningKeyRequest>,
) -> Result<Response, ApiError> {
    let replacement = service::replace_signing_key(
        &state,
        caller(actor),
        &key_id,
        &replacement_key_id,
        effective_from.unwrap_or(EffectiveFrom::Now),
    )
    .await
    .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(SigningKeyReplacementDto::from(replacement))).into_response())
}

/// Get the Default Verification Policy
///
/// Retrieves the Default Verification Policy: the Schedule of algorithms accepted for the issuer's signature of a
/// credential and the holder's signature of a presentation, in every verification flow.
#[utoipa::path(
    get,
    path = "/get-verification-policy",
    operation_id = "get_verification_policy",
    tags = ["Key Management", "Policies"],
    responses(
        (status = 200, description = "Default Verification Policy retrieved successfully", body = VerificationPolicyDto),
        (status = 503, description = "The policies of this instance don't exist yet"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn get_verification_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
) -> Result<Response, ApiError> {
    let policy = service::get_verification_policy(&state, caller(actor))
        .await
        .and_then(VerificationPolicyDto::try_from)
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(policy)).into_response())
}

/// Update the Default Verification Policy
///
/// Changes the Schedule of the Default Verification Policy. The Schedule holds the entries from now on: entries of the
/// past are kept as they are, and other algorithms for the entry in force add an entry from now instead of rewriting
/// it. An entry from `now` with the algorithms in force adds nothing. A Schedule sent as it was read, every entry with
/// its `effectiveFrom`, is left as it is; an entry from `now` starts at the moment of saving, whatever was in force
/// when the Schedule was read. An entry accepts any number of algorithms. A refused Schedule is answered with every
/// reason in the `errors` member of the problem.
#[utoipa::path(
    post,
    path = "/update-verification-policy",
    operation_id = "update_verification_policy",
    tags = ["Key Management", "Policies"],
    request_body = UpdateVerificationPolicyRequest,
    responses(
        (status = 200, description = "Default Verification Policy updated", body = VerificationPolicyDto),
        (status = 422, description = "The Schedule is refused, or the request body does not match the expected schema"),
        (status = 503, description = "The policies of this instance don't exist yet"),
    )
)]
#[axum_macros::debug_handler]
pub(crate) async fn update_verification_policy(
    State(state): State<Arc<KmsState>>,
    RequestActor(actor): RequestActor,
    JsonBody(UpdateVerificationPolicyRequest { schedule }): JsonBody<UpdateVerificationPolicyRequest>,
) -> Result<Response, ApiError> {
    let policy = service::update_verification_policy(&state, caller(actor), schedule)
        .await
        .and_then(VerificationPolicyDto::try_from)
        .map_err(IntoApiErrorExt::into_api_error)?;

    Ok((StatusCode::OK, Json(policy)).into_response())
}

#[cfg(test)]
mod tests {
    use crate::error::type_url;
    use crate::v0::kms::tests::send;
    use crate::{app_with_base_path, ApiState};
    use agent_kms::adapter::KeyProviderAdapters;
    use agent_kms::kms_state;
    use agent_kms::policy::ports::test_utils::{Ready, Templates, TestClock};
    use agent_kms::policy::ports::{CredentialFormat, PolicyPorts, TemplateInfo, TemplateLogo, TemplateStatus};
    use agent_kms::policy::service::seed_policies;
    use agent_shared::config::SupportedDidMethod;
    use agent_store::in_memory::InMemory;
    use async_trait::async_trait;
    use axum::Router;
    use http::StatusCode;
    use identity_kit::jose::JwsAlgorithm::{EdDSA, ES256};
    use serde_json::{json, Value};
    use shared_kernel::authorization::{
        AuthorizationChecker, AuthorizationError, AuthorizationOperation, AuthorizationRequest, NoActorExtractor,
    };
    use shared_kernel::event_bus::EventBusHandle;
    use std::sync::Arc;

    const T0: &str = "2026-01-01T00:00:00Z";
    const T1: &str = "2026-03-01T00:00:00Z";
    const T2: &str = "2026-06-01T00:00:00Z";

    struct World {
        app: Router,
        clock: TestClock,
        templates: Arc<Templates>,
    }

    /// The API of a Key Management System at `T0` that issues with `did:web`, has keys of ES256 and `EdDSA`, and knows
    /// the templates `diploma`, `badge` and the archived `old`.
    async fn world_with(seeded: bool, authorization_checker: Option<Arc<dyn AuthorizationChecker>>) -> World {
        let clock = TestClock::at(T0);
        let templates = Arc::new(Templates::of(&[
            ("diploma", "Diploma", TemplateStatus::Published),
            ("badge", "Badge", TemplateStatus::Draft),
            ("old", "Old", TemplateStatus::Archived),
        ]));
        let policy = PolicyPorts {
            clock: clock.clock(),
            templates: templates.clone(),
            readiness: Arc::new(Ready::with(SupportedDidMethod::Web, &[ES256, EdDSA])),
        };
        let mut state = kms_state(
            &InMemory,
            &EventBusHandle::default(),
            true,
            KeyProviderAdapters::default(),
            Arc::new(agent_kms::key::publication::NowherePublished),
            policy,
        )
        .await;
        if seeded {
            seed_policies(&state).await.unwrap();
        }
        if let Some(authorization_checker) = authorization_checker {
            state.authorization_checker = authorization_checker;
        }

        let app = app_with_base_path(
            ApiState {
                kms_state: Some(Arc::new(state)),
                ..Default::default()
            },
            Arc::new(NoActorExtractor),
            "/",
        );
        World { app, clock, templates }
    }

    /// A seeded world in which everything is allowed.
    async fn world() -> World {
        world_with(true, None).await
    }

    /// Refuses every request.
    struct Refuses(AuthorizationError);

    #[async_trait]
    impl AuthorizationChecker for Refuses {
        async fn is_authorized(&self, _request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            Err(self.0)
        }
    }

    /// Hides the template `badge`.
    struct HidesBadge;

    #[async_trait]
    impl AuthorizationChecker for HidesBadge {
        async fn is_authorized(&self, request: &AuthorizationRequest) -> Result<(), AuthorizationError> {
            match &request.operation {
                AuthorizationOperation::Query {
                    resource_id: Some(resource_id),
                    operation_name: "library.templates.get",
                } if resource_id == "badge" => Err(AuthorizationError::Forbidden),
                _ => Ok(()),
            }
        }
    }

    fn entry(effective_from: &str, algorithms: &[&str]) -> Value {
        json!({ "effectiveFrom": effective_from, "algorithms": algorithms })
    }

    /// The ID of the built-in key of `algorithm`, the keys of this world.
    fn key_id(algorithm: &str) -> String {
        format!("built-in-{}", algorithm.to_lowercase())
    }

    /// A drafted entry of a Signature Policy that names the built-in keys of `algorithms`.
    fn naming(effective_from: &str, algorithms: &[&str]) -> Value {
        let key_ids: Vec<String> = algorithms.iter().map(|algorithm| key_id(algorithm)).collect();
        json!({ "effectiveFrom": effective_from, "keyIds": key_ids })
    }

    /// An entry of a Signature Policy with the built-in keys of `algorithms`.
    fn signing(effective_from: &str, algorithms: &[&str]) -> Value {
        let keys: Vec<Value> = algorithms
            .iter()
            .map(|algorithm| json!({ "id": key_id(algorithm), "algorithm": algorithm }))
            .collect();
        json!({ "effectiveFrom": effective_from, "keys": keys })
    }

    fn resolved(effective_from: &str, algorithms: &[&str], policy_id: &Value) -> Value {
        let mut entry = signing(effective_from, algorithms);
        entry["policyId"] = policy_id.clone();
        entry
    }

    fn default_policy() -> Value {
        json!({
            "id": "default",
            "isDefault": true,
            "name": "Default",
            "hasGeneratedName": false,
            "templateIds": [],
            "hiddenTemplateCount": 0,
            "schedule": [signing(T0, &["ES256"])],
            "warnings": [],
            "createdAt": T0,
            "modifiedAt": T0
        })
    }

    async fn create(world: &World, draft: Value) -> Value {
        let (status, policy) = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;
        assert_eq!(status, StatusCode::CREATED, "{policy}");
        policy
    }

    async fn all_policies(world: &World) -> Value {
        let (status, policies) = send(&world.app, "GET", "/v0/get-all-signature-policies", None).await;
        assert_eq!(status, StatusCode::OK, "{policies}");
        policies
    }

    /// `findings` without their messages, after checking that each has one: the wording is the policy engine's.
    #[track_caller]
    fn without_messages(findings: &Value) -> Value {
        findings
            .as_array()
            .unwrap_or_else(|| panic!("expected findings, got {findings}"))
            .iter()
            .map(|finding| {
                let mut finding = finding.as_object().expect("a finding is an object").clone();
                let message = finding.remove("message");
                assert!(
                    message
                        .as_ref()
                        .and_then(Value::as_str)
                        .is_some_and(|message| !message.is_empty()),
                    "a finding without a message: {finding:?}"
                );
                Value::Object(finding)
            })
            .collect()
    }

    #[track_caller]
    fn assert_problem(response: &(StatusCode, Value), status: StatusCode, problem_type: &str, title: &str) {
        let (actual, problem) = response;
        assert_eq!(
            (*actual, &problem["type"], &problem["title"], &problem["status"]),
            (
                status,
                &json!(type_url(problem_type)),
                &json!(title),
                &json!(status.as_u16())
            ),
            "{problem}"
        );
    }

    /// Asserts a refusal: its problem, the findings it lists as `errors`, and their messages as its `detail`.
    #[track_caller]
    fn assert_refusal(
        response: &(StatusCode, Value),
        status: StatusCode,
        problem_type: &str,
        title: &str,
        errors: &Value,
    ) {
        assert_problem(response, status, problem_type, title);
        let problem = &response.1;
        assert_eq!(&without_messages(&problem["errors"]), errors, "{problem}");
        let messages: Vec<&str> = problem["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["message"].as_str().unwrap())
            .collect();
        assert_eq!(
            problem["detail"],
            json!(format!("The policy is refused: {}", messages.join(" "))),
            "{problem}"
        );
    }

    #[tokio::test]
    async fn lists_signature_policies_with_the_default_first() {
        let world = world().await;
        let named = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;

        let response = send(&world.app, "GET", "/v0/get-all-signature-policies", None).await;

        assert_eq!(response, (StatusCode::OK, json!([default_policy(), named])));
    }

    #[tokio::test]
    async fn creating_a_signature_policy_answers_with_it_under_a_generated_name() {
        let world = world().await;

        let draft = json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] });
        let (status, policy) = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;

        let id = policy["id"].as_str().unwrap();
        assert!(uuid::Uuid::parse_str(id).is_ok(), "{id}");
        assert_eq!(
            (status, &policy),
            (
                StatusCode::CREATED,
                &json!({
                    "id": id,
                    "isDefault": false,
                    "name": "EdDSA for Diploma",
                    "hasGeneratedName": true,
                    "templateIds": ["diploma"],
                    "hiddenTemplateCount": 0,
                    "schedule": [signing(T0, &["EdDSA"])],
                    "warnings": [],
                    "createdAt": T0,
                    "modifiedAt": T0
                })
            )
        );
    }

    #[tokio::test]
    async fn creating_a_signature_policy_keeps_its_name_and_description() {
        let world = world().await;

        let draft = json!({
            "name": "Post-quantum",
            "description": "Moves diplomas and badges to ML-DSA-65",
            "templateIds": ["diploma", "badge"],
            "schedule": [naming(T1, &["ML-DSA-65", "ES256"]), naming(T2, &["ML-DSA-65"])]
        });
        let (status, policy) = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;

        assert_eq!(
            (status, &policy),
            (
                StatusCode::CREATED,
                &json!({
                    "id": policy["id"],
                    "isDefault": false,
                    "name": "Post-quantum",
                    "hasGeneratedName": false,
                    "description": "Moves diplomas and badges to ML-DSA-65",
                    "templateIds": ["diploma", "badge"],
                    "hiddenTemplateCount": 0,
                    "schedule": [signing(T1, &["ES256", "ML-DSA-65"]), signing(T2, &["ML-DSA-65"])],
                    "warnings": policy["warnings"],
                    "createdAt": T0,
                    "modifiedAt": T0
                })
            )
        );
        assert_eq!(
            without_messages(&policy["warnings"]),
            json!([
                { "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T1 },
                { "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T2 }
            ])
        );
    }

    #[tokio::test]
    async fn gets_a_signature_policy_with_its_summary() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming(T1, &["ML-DSA-65"])] }),
        )
        .await;
        let id = &created["id"];

        let uri = format!("/v0/get-signature-policy/{}", id.as_str().unwrap());
        let (status, policy) = send(&world.app, "GET", &uri, None).await;

        let mut expected = created.clone();
        expected["summary"] = json!({
            "templates": [{
                "templateId": "diploma",
                "templateTitle": "Diploma",
                "templateStatus": "published",
                "current": resolved(T0, &["ES256"], &json!("default")),
                "next": resolved(T1, &["ML-DSA-65"], id)
            }],
            "hiddenTemplateCount": 0,
            "warnings": policy["summary"]["warnings"]
        });
        assert_eq!((status, &policy), (StatusCode::OK, &expected));
        assert_eq!(policy["name"], "ML-DSA-65 for Diploma");
        assert_eq!(
            without_messages(&policy["warnings"]),
            json!([{ "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T1 }])
        );
        assert_eq!(policy["summary"]["warnings"], policy["warnings"]);
    }

    #[tokio::test]
    async fn gets_the_default_signature_policy_by_its_id() {
        let world = world().await;

        let (status, policy) = send(&world.app, "GET", "/v0/get-signature-policy/default", None).await;

        let default = json!("default");
        let mut expected = default_policy();
        expected["summary"] = json!({
            "templates": [
                {
                    "templateId": "diploma",
                    "templateTitle": "Diploma",
                    "templateStatus": "published",
                    "current": resolved(T0, &["ES256"], &default)
                },
                {
                    "templateId": "badge",
                    "templateTitle": "Badge",
                    "templateStatus": "draft",
                    "current": resolved(T0, &["ES256"], &default)
                },
                {
                    "templateId": "old",
                    "templateTitle": "Old",
                    "templateStatus": "archived",
                    "current": resolved(T0, &["ES256"], &default)
                }
            ],
            "hiddenTemplateCount": 0,
            "warnings": []
        });
        assert_eq!((status, policy), (StatusCode::OK, expected));
    }

    #[tokio::test]
    async fn updates_the_default_signature_policy() {
        let world = world().await;
        world.clock.set(T1);

        let body = json!({ "id": "default", "templateIds": [], "schedule": [naming("now", &["EdDSA"])] });
        let response = send(&world.app, "POST", "/v0/update-signature-policy", Some(body)).await;

        let mut expected = default_policy();
        expected["schedule"] = json!([signing(T0, &["ES256"]), signing(T1, &["EdDSA"])]);
        expected["modifiedAt"] = json!(T1);
        assert_eq!(response, (StatusCode::OK, expected));
    }

    #[tokio::test]
    async fn updates_a_signature_policy() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;
        world.clock.set(T1);

        let body = json!({
            "id": created["id"],
            "name": "Diplomas and badges",
            "templateIds": ["diploma", "badge"],
            "schedule": [naming(T2, &["ES256"])]
        });
        let response = send(&world.app, "POST", "/v0/update-signature-policy", Some(body)).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!({
                    "id": created["id"],
                    "isDefault": false,
                    "name": "Diplomas and badges",
                    "hasGeneratedName": false,
                    "templateIds": ["diploma", "badge"],
                    "hiddenTemplateCount": 0,
                    "schedule": [signing(T0, &["EdDSA"]), signing(T2, &["ES256"])],
                    "warnings": [],
                    "createdAt": T0,
                    "modifiedAt": T1
                })
            )
        );
    }

    #[tokio::test]
    async fn deleting_a_signature_policy_answers_without_content() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;

        let body = json!({ "id": created["id"] });
        let response = send(&world.app, "POST", "/v0/delete-signature-policy", Some(body)).await;

        assert_eq!(response, (StatusCode::NO_CONTENT, Value::Null));
        assert_eq!(all_policies(&world).await, json!([default_policy()]));
    }

    #[tokio::test]
    async fn validating_a_draft_reports_errors_and_warnings_and_stores_nothing() {
        let world = world().await;

        let draft = json!({
            "templateIds": ["diploma", "missing"],
            "schedule": [naming("now", &["ES256"]), naming(T1, &["ML-DSA-65"])]
        });
        let (status, validation) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(draft)).await;

        assert_eq!(status, StatusCode::OK, "{validation}");
        assert_eq!(
            without_messages(&validation["errors"]),
            json!([{ "type": "template-not-found", "templateId": "missing" }])
        );
        assert_eq!(
            without_messages(&validation["warnings"]),
            json!([{ "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T1 }])
        );
        let policy_id = &validation["summary"]["templates"][0]["current"]["policyId"];
        assert_eq!(
            validation,
            json!({
                "errors": validation["errors"],
                "warnings": validation["warnings"],
                "summary": {
                    "templates": [{
                        "templateId": "diploma",
                        "templateTitle": "Diploma",
                        "templateStatus": "published",
                        "current": resolved(T0, &["ES256"], policy_id),
                        "next": resolved(T1, &["ML-DSA-65"], policy_id)
                    }],
                    "hiddenTemplateCount": 0,
                    "warnings": validation["warnings"]
                },
                "suggestedName": "ES256 → ML-DSA-65 for Diploma"
            })
        );
        assert_eq!(all_policies(&world).await, json!([default_policy()]));
    }

    #[tokio::test]
    async fn validating_changes_to_a_signature_policy_stores_nothing() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;

        let draft = json!({
            "id": created["id"],
            "templateIds": ["diploma"],
            "schedule": [naming(T1, &["RS256"])]
        });
        let (status, validation) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(draft)).await;

        assert_eq!(status, StatusCode::OK, "{validation}");
        assert_eq!(
            without_messages(&validation["errors"]),
            json!([{ "type": "key-not-found", "keyId": "built-in-rs256", "effectiveFrom": T1 }])
        );
        assert_eq!(
            validation["summary"]["templates"][0]["current"],
            resolved(T0, &["EdDSA"], &created["id"])
        );
        assert_eq!(all_policies(&world).await, json!([default_policy(), created]));
    }

    #[tokio::test]
    async fn lists_the_signing_schedule_of_every_template() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming(T1, &["EdDSA"])] }),
        )
        .await;

        let response = send(&world.app, "GET", "/v0/get-template-signing-schedules", None).await;

        let default = json!("default");
        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!({
                    "templates": [
                        {
                            "templateId": "diploma",
                            "templateTitle": "Diploma",
                            "templateStatus": "published",
                            "current": resolved(T0, &["ES256"], &default),
                            "next": resolved(T1, &["EdDSA"], &created["id"])
                        },
                        {
                            "templateId": "badge",
                            "templateTitle": "Badge",
                            "templateStatus": "draft",
                            "current": resolved(T0, &["ES256"], &default)
                        },
                        {
                            "templateId": "old",
                            "templateTitle": "Old",
                            "templateStatus": "archived",
                            "current": resolved(T0, &["ES256"], &default)
                        }
                    ],
                    "hiddenTemplateCount": 0
                })
            )
        );
    }

    #[tokio::test]
    async fn a_template_is_listed_with_the_logo_of_its_display() {
        let world = world().await;
        world.templates.add(TemplateInfo {
            id: "card".to_string(),
            title: "Card".to_string(),
            status: TemplateStatus::Published,
            format: CredentialFormat::SdJwt,
            logo: Some(TemplateLogo {
                uri: "https://issuer.example/card.png".to_string(),
                alt_text: Some("A card".to_string()),
            }),
        });
        world.templates.add(TemplateInfo {
            id: "pass".to_string(),
            title: "Pass".to_string(),
            status: TemplateStatus::Published,
            format: CredentialFormat::SdJwt,
            logo: Some(TemplateLogo {
                uri: "https://issuer.example/pass.png".to_string(),
                alt_text: None,
            }),
        });

        let (_, schedules) = send(&world.app, "GET", "/v0/get-template-signing-schedules", None).await;
        let (_, default) = send(&world.app, "GET", "/v0/get-signature-policy/default", None).await;
        let draft = json!({ "templateIds": ["card"], "schedule": [naming("now", &["EdDSA"])] });
        let (_, validation) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(draft)).await;

        let card = json!({ "uri": "https://issuer.example/card.png", "alt_text": "A card" });
        assert_eq!(schedules["templates"][3]["templateLogo"], card);
        assert_eq!(
            schedules["templates"][4]["templateLogo"],
            json!({ "uri": "https://issuer.example/pass.png" })
        );
        assert_eq!(default["summary"]["templates"][3]["templateLogo"], card);
        assert_eq!(validation["summary"]["templates"][0]["templateLogo"], card);
        assert!(schedules["templates"][0].get("templateLogo").is_none(), "{schedules}");
    }

    #[tokio::test]
    async fn templates_the_actor_cannot_read_are_only_counted() {
        let world = world_with(true, Some(Arc::new(HidesBadge))).await;

        let (status, schedules) = send(&world.app, "GET", "/v0/get-template-signing-schedules", None).await;
        let (_, default) = send(&world.app, "GET", "/v0/get-signature-policy/default", None).await;

        assert_eq!(
            (
                status,
                &schedules["hiddenTemplateCount"],
                &default["summary"]["hiddenTemplateCount"]
            ),
            (StatusCode::OK, &json!(1), &json!(1))
        );
        for body in [schedules, default] {
            assert!(!body.to_string().to_lowercase().contains("badge"), "{body}");
        }
    }

    #[tokio::test]
    async fn replacing_a_key_adds_an_entry_to_every_policy_that_names_it_and_retires_it() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["ES256", "EdDSA"])] }),
        )
        .await;
        world.clock.set(T1);

        let body = json!({ "keyId": key_id("ES256"), "replacementKeyId": key_id("EdDSA") });
        let other_algorithm = send(&world.app, "POST", "/v0/replace-signing-key", Some(body)).await;
        let body = json!({ "keyId": "missing", "replacementKeyId": key_id("EdDSA") });
        let missing = send(&world.app, "POST", "/v0/replace-signing-key", Some(body)).await;
        // The only keys of an algorithm in this world are the built-in ones, so a key is retired by a replacement
        // that no entry comes to name: it is scheduled for after the last entry that names the key.
        let update = json!({ "id": "default", "templateIds": [], "schedule": [naming(T2, &["EdDSA"])] });
        send(&world.app, "POST", "/v0/update-signature-policy", Some(update)).await;
        let body =
            json!({ "keyId": key_id("ML-DSA-65"), "replacementKeyId": key_id("ML-DSA-65"), "effectiveFrom": T2 });
        let itself = send(&world.app, "POST", "/v0/replace-signing-key", Some(body)).await;

        assert_eq!(
            other_algorithm.0,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            other_algorithm.1
        );
        assert_problem(
            &other_algorithm,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#key-not-replaced",
            "Key Not Replaced",
        );
        assert_eq!(
            without_messages(&other_algorithm.1["errors"]),
            json!([{ "type": "replacement-not-allowed", "keyId": key_id("EdDSA"), "algorithm": "EdDSA" }])
        );
        assert_problem(&missing, StatusCode::NOT_FOUND, "kms#key-not-found", "Key Not Found");
        assert_problem(
            &itself,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#key-not-replaced",
            "Key Not Replaced",
        );
        assert_eq!(
            all_policies(&world).await[1]["schedule"],
            created["schedule"],
            "a refused replacement changes nothing"
        );
    }

    #[tokio::test]
    async fn every_listed_signature_policy_tells_what_needs_attention() {
        let world = world().await;
        let created = create(
            &world,
            json!({
                "templateIds": ["diploma"],
                "schedule": [naming("now", &["ES256"]), naming(T2, &["ML-DSA-65"])]
            }),
        )
        .await;
        world.clock.set(T1);

        let policies = all_policies(&world).await;
        let unchanged = json!({
            "id": created["id"],
            "templateIds": ["diploma"],
            "schedule": [naming("now", &["ES256"]), naming(T2, &["ML-DSA-65"])]
        });
        let (_, validation) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(unchanged)).await;

        assert_eq!(policies[0]["warnings"], json!([]));
        assert_eq!(
            without_messages(&policies[1]["warnings"]),
            json!([{ "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T2 }])
        );
        assert_eq!(policies[1]["warnings"], validation["warnings"]);
    }

    #[tokio::test]
    async fn validating_suggests_the_generated_name_whatever_the_draft_is_called() {
        let world = world().await;

        let draft = json!({
            "name": "Post-quantum",
            "templateIds": ["diploma", "badge"],
            "schedule": [naming("now", &["EdDSA"])]
        });
        let (_, named) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(draft)).await;
        let default = json!({ "id": "default", "templateIds": [], "schedule": [naming("now", &["EdDSA"])] });
        let (_, default) = send(&world.app, "POST", "/v0/validate-signature-policy", Some(default)).await;

        assert_eq!(named["suggestedName"], "EdDSA for 2 templates");
        assert_eq!(default["suggestedName"], "Default");
        assert_eq!(all_policies(&world).await, json!([default_policy()]));
    }

    #[tokio::test]
    async fn the_entry_in_force_sent_unchanged_adds_no_entry() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;
        world.clock.set(T1);
        let update = |templates: &[&str], algorithms: &[&str]| json!({ "id": created["id"], "templateIds": templates, "schedule": [naming("now", algorithms)] });

        let body = update(&["diploma", "badge"], &["EdDSA"]);
        let (_, unchanged) = send(&world.app, "POST", "/v0/update-signature-policy", Some(body)).await;
        let body = update(&["diploma", "badge"], &["ES256"]);
        let (_, changed) = send(&world.app, "POST", "/v0/update-signature-policy", Some(body)).await;

        assert_eq!(unchanged["templateIds"], json!(["diploma", "badge"]));
        assert_eq!(unchanged["schedule"], json!([signing(T0, &["EdDSA"])]));
        assert_eq!(
            changed["schedule"],
            json!([signing(T0, &["EdDSA"]), signing(T1, &["ES256"])])
        );
    }

    #[tokio::test]
    async fn the_entry_in_force_of_the_default_policies_sent_unchanged_adds_no_entry() {
        let world = world().await;
        world.clock.set(T1);

        let signature = json!({
            "id": "default",
            "description": "Signs everything else",
            "templateIds": [],
            "schedule": [naming("now", &["ES256"])]
        });
        let (_, signature) = send(&world.app, "POST", "/v0/update-signature-policy", Some(signature)).await;
        let verification = json!({ "schedule": [entry("now", &["EdDSA", "ES256"]), entry(T2, &["ML-DSA-65"])] });
        let (_, verification) = send(&world.app, "POST", "/v0/update-verification-policy", Some(verification)).await;

        assert_eq!(signature["description"], "Signs everything else");
        assert_eq!(signature["schedule"], json!([signing(T0, &["ES256"])]));
        assert_eq!(
            verification["schedule"],
            json!([entry(T0, &["ES256", "EdDSA"]), entry(T2, &["ML-DSA-65"])])
        );
    }

    #[tokio::test]
    async fn a_schedule_sent_as_it_was_read_stays_as_it_is_once_a_later_entry_started() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"]), naming(T1, &["ES256"])] }),
        )
        .await;
        world.clock.set(T2);
        let update = |description: &str, schedule: Value| json!({ "id": created["id"], "description": description, "templateIds": ["diploma"], "schedule": schedule });

        let as_read = update("Diplomas", json!([naming(T0, &["EdDSA"]), naming(T1, &["ES256"])]));
        let (_, unchanged) = send(&world.app, "POST", "/v0/update-signature-policy", Some(as_read)).await;
        let changed = update("Diplomas", json!([naming(T0, &["ES256"]), naming(T1, &["ES256"])]));
        let refused = send(&world.app, "POST", "/v0/update-signature-policy", Some(changed)).await;
        let from_now = update("Diplomas", json!([naming("now", &["EdDSA"]), naming(T1, &["ES256"])]));
        let (_, reverted) = send(&world.app, "POST", "/v0/update-signature-policy", Some(from_now)).await;

        assert_eq!(unchanged["description"], "Diplomas");
        assert_eq!(
            unchanged["schedule"],
            json!([signing(T0, &["EdDSA"]), signing(T1, &["ES256"])])
        );
        assert_refusal(
            &refused,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#invalid-policy",
            "Invalid Policy",
            &json!([{ "type": "past-entry-changed", "effectiveFrom": T0 }]),
        );
        assert_eq!(
            reverted["schedule"],
            json!([
                signing(T0, &["EdDSA"]),
                signing(T1, &["ES256"]),
                signing(T2, &["EdDSA"])
            ])
        );
    }

    #[tokio::test]
    async fn a_policy_yet_to_start_sent_as_it_was_read_gets_no_entry_from_now() {
        let world = world().await;
        let created = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming(T2, &["EdDSA"])] }),
        )
        .await;
        world.clock.set(T1);
        let update =
            |schedule: Value| json!({ "id": created["id"], "templateIds": ["diploma", "badge"], "schedule": schedule });

        let as_read = update(json!([naming(T2, &["EdDSA"])]));
        let (_, unchanged) = send(&world.app, "POST", "/v0/update-signature-policy", Some(as_read)).await;
        let from_now = update(json!([naming("now", &["ES256"]), naming(T2, &["EdDSA"])]));
        let (_, started) = send(&world.app, "POST", "/v0/update-signature-policy", Some(from_now)).await;

        assert_eq!(unchanged["templateIds"], json!(["diploma", "badge"]));
        assert_eq!(unchanged["schedule"], json!([signing(T2, &["EdDSA"])]));
        assert_eq!(
            started["schedule"],
            json!([signing(T1, &["ES256"]), signing(T2, &["EdDSA"])])
        );
    }

    #[tokio::test]
    async fn gets_the_default_verification_policy() {
        let world = world().await;

        let response = send(&world.app, "GET", "/v0/get-verification-policy", None).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!({ "schedule": [entry(T0, &["ES256", "EdDSA"])], "modifiedAt": T0 })
            )
        );
    }

    #[tokio::test]
    async fn updates_the_default_verification_policy() {
        let world = world().await;
        world.clock.set(T1);

        let body = json!({
            "schedule": [entry("now", &["ML-DSA-65", "ES256", "EdDSA"]), entry(T2, &["ML-DSA-65"])]
        });
        let response = send(&world.app, "POST", "/v0/update-verification-policy", Some(body)).await;

        assert_eq!(
            response,
            (
                StatusCode::OK,
                json!({
                    "schedule": [
                        entry(T0, &["ES256", "EdDSA"]),
                        entry(T1, &["ES256", "EdDSA", "ML-DSA-65"]),
                        entry(T2, &["ML-DSA-65"])
                    ],
                    "modifiedAt": T1
                })
            )
        );
        assert_eq!(
            send(&world.app, "GET", "/v0/get-verification-policy", None).await,
            response
        );
    }

    #[tokio::test]
    async fn an_unknown_signature_policy_is_not_found() {
        let world = world().await;
        let draft = json!({ "id": "missing", "templateIds": ["diploma"], "schedule": [naming("now", &["ES256"])] });

        for (method, uri, body) in [
            ("GET", "/v0/get-signature-policy/missing", None),
            ("POST", "/v0/update-signature-policy", Some(draft.clone())),
            ("POST", "/v0/delete-signature-policy", Some(json!({ "id": "missing" }))),
            ("POST", "/v0/validate-signature-policy", Some(draft)),
        ] {
            let response = send(&world.app, method, uri, body).await;

            assert_problem(
                &response,
                StatusCode::NOT_FOUND,
                "kms#signature-policy-not-found",
                "Signature Policy Not Found",
            );
        }
    }

    #[tokio::test]
    async fn the_default_signature_policy_is_not_deleted() {
        let world = world().await;

        let body = json!({ "id": "default" });
        let response = send(&world.app, "POST", "/v0/delete-signature-policy", Some(body)).await;

        assert_problem(
            &response,
            StatusCode::CONFLICT,
            "kms#default-signature-policy-not-deletable",
            "Default Signature Policy Not Deletable",
        );
        assert_eq!(all_policies(&world).await, json!([default_policy()]));
    }

    #[tokio::test]
    async fn the_verification_policy_is_unavailable_before_the_policies_are_seeded() {
        let world = world_with(false, None).await;
        let body = json!({ "schedule": [entry("now", &["ES256"])] });

        for (method, uri, body) in [
            ("GET", "/v0/get-verification-policy", None),
            ("POST", "/v0/update-verification-policy", Some(body)),
        ] {
            let response = send(&world.app, method, uri, body).await;

            assert_problem(
                &response,
                StatusCode::SERVICE_UNAVAILABLE,
                "kms#policies-not-seeded",
                "Policies Not Seeded",
            );
        }
    }

    #[tokio::test]
    async fn naming_a_template_of_another_signature_policy_is_a_policy_conflict() {
        let world = world().await;
        let diplomas = create(
            &world,
            json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;
        let badges = create(
            &world,
            json!({ "templateIds": ["badge"], "schedule": [naming("now", &["EdDSA"])] }),
        )
        .await;
        let conflict = json!([{ "type": "policy-conflict", "templateId": "diploma", "policyId": diplomas["id"] }]);

        let draft = json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["ES256"])] });
        let created = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;
        let draft = json!({
            "id": badges["id"],
            "templateIds": ["badge", "diploma"],
            "schedule": [naming(T0, &["EdDSA"])]
        });
        let updated = send(&world.app, "POST", "/v0/update-signature-policy", Some(draft)).await;

        for response in [created, updated] {
            assert_refusal(
                &response,
                StatusCode::CONFLICT,
                "kms#policy-conflict",
                "Policy Conflict",
                &conflict,
            );
        }
        assert_eq!(all_policies(&world).await, json!([default_policy(), diplomas, badges]));
    }

    #[tokio::test]
    async fn algorithms_that_cannot_sign_the_format_of_a_template_are_an_invalid_policy() {
        let world = world().await;
        world.templates.add(TemplateInfo {
            id: "card".to_string(),
            title: "Card".to_string(),
            status: TemplateStatus::Published,
            format: CredentialFormat::JwtVcJson,
            logo: None,
        });
        let not_signable = json!([{ "type": "format-not-signable", "templateId": "card", "effectiveFrom": T1 }]);
        let cards = create(
            &world,
            json!({ "templateIds": ["card"], "schedule": [naming("now", &["ES256"])] }),
        )
        .await;
        world.clock.set(T1);

        let draft =
            json!({ "id": cards["id"], "templateIds": ["card"], "schedule": [naming("now", &["ES256", "EdDSA"])] });
        let updated = send(&world.app, "POST", "/v0/update-signature-policy", Some(draft)).await;
        let draft = json!({ "id": "default", "templateIds": [], "schedule": [naming("now", &["ES256", "EdDSA"])] });
        let default = send(&world.app, "POST", "/v0/update-signature-policy", Some(draft)).await;
        let body = json!({ "id": cards["id"] });
        let deleted = send(&world.app, "POST", "/v0/delete-signature-policy", Some(body)).await;

        assert_refusal(
            &updated,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#invalid-policy",
            "Invalid Policy",
            &not_signable,
        );
        assert_eq!(default.0, StatusCode::OK, "{}", default.1);
        assert_problem(
            &deleted,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#invalid-policy",
            "Invalid Policy",
        );
        assert_eq!(without_messages(&deleted.1["errors"]), not_signable);
        assert_eq!(
            deleted.1["detail"],
            "The policy can't be deleted: The credentials of the template `Card` are issued as `jwt_vc_json`, which \
             can't be signed with two algorithms under the Default Signature Policy."
        );
    }

    #[tokio::test]
    async fn a_refused_signature_policy_is_an_invalid_policy() {
        let world = world().await;

        // A key that doesn't exist is a finding, not a body that doesn't match the schema.
        let draft = json!({ "templateIds": [], "schedule": [naming("now", &["RS256"])] });
        let unnameable = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;
        let draft = json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["ML-DSA-65"])] });
        let not_ready = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;
        let draft = json!({ "id": "default", "templateIds": [], "schedule": [naming("now", &[])] });
        let empty = send(&world.app, "POST", "/v0/update-signature-policy", Some(draft)).await;

        for (response, errors) in [
            (
                unnameable,
                json!([
                    { "type": "no-templates" },
                    { "type": "key-not-found", "keyId": "built-in-rs256", "effectiveFrom": T0 }
                ]),
            ),
            (
                not_ready,
                json!([{ "type": "key-not-ready", "keyId": "built-in-ml-dsa-65", "algorithm": "ML-DSA-65", "effectiveFrom": T0 }]),
            ),
            (empty, json!([{ "type": "entry-without-key", "effectiveFrom": T0 }])),
        ] {
            assert_refusal(
                &response,
                StatusCode::UNPROCESSABLE_ENTITY,
                "kms#invalid-policy",
                "Invalid Policy",
                &errors,
            );
        }
        assert_eq!(all_policies(&world).await, json!([default_policy()]));
    }

    #[tokio::test]
    async fn a_refused_verification_policy_is_an_invalid_policy() {
        let world = world().await;
        world.clock.set(T1);

        let body =
            json!({ "schedule": [entry("now", &["ES256", "ES256"]), entry("2025-01-01T00:00:00Z", &["EdDSA"])] });
        let response = send(&world.app, "POST", "/v0/update-verification-policy", Some(body)).await;

        assert_refusal(
            &response,
            StatusCode::UNPROCESSABLE_ENTITY,
            "kms#invalid-policy",
            "Invalid Policy",
            &json!([
                { "type": "duplicate-algorithm", "algorithm": "ES256", "effectiveFrom": T1 },
                { "type": "entry-in-past", "effectiveFrom": "2025-01-01T00:00:00Z" }
            ]),
        );
    }

    #[tokio::test]
    async fn a_malformed_effective_from_does_not_match_the_schema() {
        let world = world().await;

        let draft = json!({ "templateIds": ["diploma"], "schedule": [naming("tomorrow", &["ES256"])] });
        let signature = send(&world.app, "POST", "/v0/create-signature-policy", Some(draft)).await;
        let body = json!({ "schedule": [entry("2026-03-01", &["ES256"])] });
        let verification = send(&world.app, "POST", "/v0/update-verification-policy", Some(body)).await;

        for response in [signature, verification] {
            assert_problem(
                &response,
                StatusCode::UNPROCESSABLE_ENTITY,
                "request#invalid-body",
                "Invalid Request Body",
            );
        }
    }

    fn every_endpoint() -> [(&'static str, &'static str, Option<Value>); 10] {
        let draft = json!({ "templateIds": ["diploma"], "schedule": [naming("now", &["ES256"])] });
        let update = json!({ "id": "default", "templateIds": [], "schedule": [naming("now", &["EdDSA"])] });

        [
            ("GET", "/v0/get-all-signature-policies", None),
            ("GET", "/v0/get-signature-policy/default", None),
            ("POST", "/v0/create-signature-policy", Some(draft.clone())),
            ("POST", "/v0/update-signature-policy", Some(update)),
            ("POST", "/v0/delete-signature-policy", Some(json!({ "id": "default" }))),
            ("POST", "/v0/validate-signature-policy", Some(draft)),
            ("GET", "/v0/get-template-signing-schedules", None),
            (
                "POST",
                "/v0/replace-signing-key",
                Some(json!({ "keyId": "built-in-es256", "replacementKeyId": "built-in-eddsa" })),
            ),
            ("GET", "/v0/get-verification-policy", None),
            (
                "POST",
                "/v0/update-verification-policy",
                Some(json!({ "schedule": [entry("now", &["ES256"])] })),
            ),
        ]
    }

    #[tokio::test]
    async fn every_endpoint_refuses_a_caller_who_is_not_signed_in() {
        let world = world_with(true, Some(Arc::new(Refuses(AuthorizationError::Unauthorized)))).await;

        for (method, uri, body) in every_endpoint() {
            let response = send(&world.app, method, uri, body).await;

            assert_problem(
                &response,
                StatusCode::UNAUTHORIZED,
                "authorization#unauthorized",
                "Unauthorized",
            );
        }
    }

    #[tokio::test]
    async fn every_endpoint_refuses_a_caller_who_is_not_allowed() {
        let world = world_with(true, Some(Arc::new(Refuses(AuthorizationError::Forbidden)))).await;

        for (method, uri, body) in every_endpoint() {
            let response = send(&world.app, method, uri, body).await;

            assert_problem(&response, StatusCode::FORBIDDEN, "authorization#forbidden", "Forbidden");
        }
    }
}
