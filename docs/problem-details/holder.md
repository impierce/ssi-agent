# Holder

These problems can occur while receiving credentials or creating presentations in the holder API.

## Credential Decoding Failed

The supplied credential could not be decoded as a credential JWT or a VCDM 2.0 credential secured with SD-JWT (`vc+sd-jwt`). SD-JWT VCs (`dc+sd-jwt`) are not stored. Ensure that the credential is well-formed and supplied in the format expected by the holder endpoint.

## Invalid Credential

The credential's issuer signature or validity period does not hold. `422` for a credential supplied to the holder endpoint, `502` for one an issuer sent in a credential response. Check that the credential is unaltered, that its issuer's key resolves, and that it is within its validity period.

## Invalid Credential Status

The credential's status could not be verified, or the credential is no longer valid. Check the credential's status information and retry with a valid, non-revoked credential.

## Credential Offer Not Found

No received credential offer exists for the supplied ID. Retrieve the offer first, then use the ID returned by that operation.

## Credential Offer Not Pending

The credential offer has already been accepted or rejected. An offer can only be accepted or rejected while it is pending.

## Credential Offer Not Acceptable

The credential offer has been rejected, or its credentials have been received, so it cannot be accepted again.

## Credential Offer Already Received

A credential offer has already been received under this ID. UniCore chooses a new ID for every offer it receives, so
the HTTP API does not answer with it.

## Credential Offer Not Accepted

The credential offer must be accepted before its credentials can be requested. Accept the offer, then retry the credential request.

## Missing Token Response

The accepted credential offer has no token response, so its credentials cannot be requested. Obtain an access token for the offer before requesting credentials.

## Missing Pre-Authorized Code

The credential offer does not contain a `pre-authorized_code` grant. UniCore currently supports only that grant type for this holder flow.

## Missing Credential Configurations

The credential offer does not advertise any credential configurations. Check the issuer's offer and metadata.

## Missing Credential Configuration

A credential configuration referenced by the offer is absent from the issuer metadata. Check that the issuer publishes metadata consistent with the offer.

## Credential Offer Retrieval Failed

UniCore could not retrieve a credential offer referenced by `credential_offer_uri`. Check that the URI is reachable and returns a valid credential offer.

## Credential Issuer Metadata Retrieval Failed

UniCore could not retrieve the credential issuer metadata. Check the issuer URL, its `/.well-known/openid-credential-issuer` endpoint, and the issuer's availability.

## Authorization Server Metadata Retrieval Failed

UniCore could not retrieve the authorization server metadata required by the credential offer. Check the issuer metadata and the authorization server's discovery endpoint.

## Missing Token Endpoint

The authorization server metadata does not advertise a `token_endpoint`. The issuer or authorization server must publish one for this flow.

## Token Request Failed

The upstream authorization server rejected the token request or could not be reached. Inspect its response and retry after correcting the offer or authorization-server configuration.

## Credential Request Failed

The upstream credential issuer rejected the credential request or could not be reached. Inspect its response and retry after correcting the request or issuer configuration.

## Unsupported Deferred Credential Response

The issuer returned a deferred credential response. UniCore does not yet support deferred credential retrieval.

## Unsupported Batch Credential Request

The requested flow requires a batch credential request. UniCore does not yet support requesting multiple credentials in one request.

## Credential Too Large

The credential, or the credential the issuer sent, is too large to be kept: an event of EventSourcingDB may take at most
64 KiB, and the holder keeps a credential together with its decoded content. `413` for a credential supplied to the
holder endpoint, `502` for one an issuer sent in a credential response. A credential the issuer sent is lost: it was
issued, but nothing of it is kept.

## Credential Offer Too Large

The credential offer, together with the credential configurations of the issuer's metadata that the holder keeps with
it, is too large to be kept: an event of EventSourcingDB may take at most 64 KiB. Answered with `502`, since the issuer
decides what the offer and its metadata hold. Nothing is kept.

## Token Response Too Large

The token response of the issuer's authorization server is too large to be kept: an event of EventSourcingDB may take
at most 64 KiB. Answered with `502`. The token request has redeemed the pre-authorized code, and the offer stays as it
was.

## Unsupported Credential Format

The issuer sent a credential in a format other than a credential JWT or a VCDM 2.0 credential secured with SD-JWT (`vc+sd-jwt`). UniCore does not store other formats, such as SD-JWT VCs (`dc+sd-jwt`), in this holder flow.

## Missing Holder Identifier

The holder has no identifier available when building a presentation. This is an internal holder configuration problem; configure or create the holder identity before retrying.

## Invalid Holder Identifier URL

The holder identifier cannot be represented as a valid URL while building a presentation. This is an internal holder configuration problem; correct the holder identity before retrying.

## Presentation Build Failed

UniCore could not construct the presentation from the holder's credential and presentation data. This is an internal holder configuration or data problem; inspect the accompanying error detail.

## Presentation Serialization Failed

UniCore could not serialize the presentation. This is an internal holder configuration or data problem; inspect the accompanying error detail.

## Missing Signing Key Identifier

UniCore could not find the signing key identifier required to sign the presentation. Configure the holder's signing key before retrying.

## Presentation Signing Failed

UniCore could not sign the presentation with the holder's key. Verify the holder's key configuration and inspect the accompanying error detail.

## Mixed Credential Formats

The presentation names both credential JWTs and `vc+sd-jwt` credentials. A presentation holds credential JWTs (a VCDM 1.1 presentation) or `vc+sd-jwt` credentials (a VCDM 2.0 presentation), not both; create one presentation per format.

## Presentation Too Large

The signed presentation would be too large to be kept: an event of EventSourcingDB may take at most 64 KiB, and a
presentation carries its credentials. Answered with `422`. Present fewer credentials at once.
