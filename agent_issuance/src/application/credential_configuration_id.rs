use agent_shared::signed_credential_format::SignedCredentialFormat;

/// What follows the template ID in the ID of its `dc+sd-jwt` credential configuration.
const DC_SD_JWT_SUFFIX: &str = ":dc";

/// The ID of the credential configuration that issues the credentials of a template in `format`: the ID of the template,
/// with a suffix for `dc+sd-jwt`, which a template offers next to its default format.
pub fn credential_configuration_id(template_id: &str, format: SignedCredentialFormat) -> String {
    match format {
        SignedCredentialFormat::JwtVcJson | SignedCredentialFormat::VcSdJwt => template_id.to_owned(),
        SignedCredentialFormat::DcSdJwt => format!("{template_id}{DC_SD_JWT_SUFFIX}"),
    }
}

/// The ID of the template behind a credential configuration.
pub fn template_id_of(credential_configuration_id: &str) -> &str {
    credential_configuration_id
        .strip_suffix(DC_SD_JWT_SUFFIX)
        .unwrap_or(credential_configuration_id)
}
