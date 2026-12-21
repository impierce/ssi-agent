use crate::v0::kms::key_providers::{
    __path_add_key_provider, __path_get_all_key_providers, __path_get_key_provider_keys, __path_remove_key_provider,
    __path_test_key_provider_connection,
};
use crate::v0::kms::keys::{__path_create_key, __path_delete_key, __path_get_all_keys, __path_import_key};
use crate::v0::kms::policies::{
    __path_create_signature_policy, __path_delete_signature_policy, __path_get_all_signature_policies,
    __path_get_signature_policy, __path_get_signing_algorithms, __path_get_template_signing_schedules,
    __path_get_verification_policy, __path_update_signature_policy, __path_update_verification_policy,
    __path_validate_signature_policy,
};
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        add_key_provider, get_all_key_providers, get_key_provider_keys, remove_key_provider, test_key_provider_connection,
        create_key, import_key, delete_key, get_all_keys,
        get_all_signature_policies, get_signature_policy, create_signature_policy, update_signature_policy,
        delete_signature_policy, validate_signature_policy, get_template_signing_schedules, get_signing_algorithms,
        get_verification_policy, update_verification_policy
    ),
    tags(
        (name = "Key Management", description = "Connect key providers and create keys in them that never leave the provider. Only available when the `kms` feature flag is enabled."),
        (name = "Policies", description = "Decide which algorithms sign the credentials of templates, and which are accepted when verifying, each as a Schedule. Only available when the `kms` feature flag is enabled.")
    )
)]
pub struct KmsApi;
