//! The claims of a presentation, which [`crate::presentation`] signs.

use crate::error::PresentationError;
use crate::signed::SignedCredential;
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
use identity_kit::{
    did::Did,
    vc::{EnvelopedVc, JwtClaims, Presentation as VerifiablePresentation, PresentationV2},
};

/// The claims of a presentation of `credentials` by `holder`, and the `typ` to sign them under: credential JWTs in a
/// VCDM 1.1 presentation (`vp` claim, `JWT`), `vc+sd-jwt` credentials enveloped with every disclosure they carry in
/// a VCDM 2.0 presentation (`vp+jwt`). A presentation of both kinds is refused.
#[allow(deprecated, reason = "VCDM 1.1 JWT profile")]
pub fn presentation_claims(
    holder: Did,
    credentials: Vec<SignedCredential>,
) -> Result<(JwtClaims, &'static str), PresentationError> {
    let (jwts, sd_jwts): (Vec<_>, Vec<_>) = credentials
        .into_iter()
        .partition(|credential| matches!(credential, SignedCredential::Jwt(_)));
    if sd_jwts.is_empty() {
        let presentation = jwts
            .into_iter()
            .filter_map(|credential| match credential {
                SignedCredential::Jwt(jwt) => Some(jwt),
                SignedCredential::SdJwt(_) => None,
            })
            .fold(
                VerifiablePresentation::new().with_holder(holder),
                VerifiablePresentation::with_credential,
            );
        let claims = presentation
            .to_jwt_claims()
            .map_err(|err| PresentationError::PresentationBuilderError(err.to_string()))?;
        return Ok((claims, "JWT"));
    }
    if !jwts.is_empty() {
        return Err(PresentationError::MixedCredentialFormatsError);
    }
    let presentation = sd_jwts
        .into_iter()
        .filter_map(|credential| match credential {
            SignedCredential::SdJwt(sd_jwt) => Some(EnvelopedVc::from_sd_jwt(&sd_jwt)),
            SignedCredential::Jwt(_) => None,
        })
        .fold(
            PresentationV2::new().with_holder(holder.clone()),
            PresentationV2::with_credential,
        );
    Ok((
        presentation.to_jwt_claims().with_iss(holder.as_str()),
        PresentationV2::JWT_TYP,
    ))
}
