# Issuance

UniCore can be used for creating and issuing Verifiable Credentials based on defined configurations and client
requests. This process involves validating input data, applying the correct credential formats and types, and signing or
encoding the credentials for issuance. The errors documented in this section relate to possible failure scenarios
encountered during credential issuance, such as misconfigured credential configurations, invalid data in the credential
subject, or missing required elements.

## Invalid Credential Type

This error is raised when the credential provided in the request does not match the expected type based on its signed status. Specifically:

- **Signed Credentials:** The credential must be provided as a string representing a verifiable credential signed as a JWT.
- **Unsigned Credentials:** The credential must be provided as a JSON object.

If the credential's type does not meet these requirements, the API returns a `400 Bad Request` error.

### Resolution

- For signed credentials, ensure that the credential value is a valid JWT containing a properly signed verifiable credential.
- For unsigned credentials, verify that the credential value is a well-formed JSON object with all the necessary fields for credential issuance.

Review your request payload to confirm that the credential type aligns with these expectations.

## No Credential Configuration Found

This error is raised when the system cannot find a credential configuration. The credential configurations are derived from the templates. This error indicates that either the template does not exist, is not in a usable state, or its derived credential configuration is unavailable. If you believe this is an unexpected error, please consider opening an [issue on GitHub](https://github.com/impierce/ssi-agent/issues).

### Resolution

- **Review Template State:**
  Verify that the target template exists and is `Published` before issuing credentials or creating offers.

## Unsupported Credential Format

<!-- TODO: We can eliminate this error type by creating a UniCore-specific `CredentialFormats` enum that only contains formats that are currently supported by UniCore. This would basically mean that an error would occur during startup (while constructing the `ApplicationConfig`) when an unsupported format is configured instead of during runtime. -->

<!-- TODO: Once issue https://github.com/impierce/ssi-agent/issues/136 is fixed this error type can probalably be removed because the credential configuration can be done during startup (from configuration) or during creating CredentialConfiguration aggregate instances through the API -->

This error is raised when UniCore encounters a credential configuration that specifies a format it cannot process. This
typically occurs when the credential configuration’s `format` does not match any of the supported formats.
For manual reissuance, this also returns 400 when the configuration is not `dc+sd-jwt`
or `vc+sd-jwt`; normal issuance may support additional formats.

### Resolution

Since credential configurations and formats are not manually managed through the API, please consider opening an issue on GitHub if you believe this is an unexpected error.

## Invalid Credential Payload

This error occurs when the credential data inside the payload provided during credential creation does not adhere to the expected format or schema. In other words, the data representing the credential is either malformed, missing required properties, or contains values that fail to meet the validation criteria for the specified credential type.

### Resolution

<!-- TODO: link to API reference -->

While the `credentialSubject` is generally a JSON object that can contain arbitrary data, specific credential types may impose stricter requirements on its structure and content. For example, **OpenBadgeV3** credentials require a more defined schema (see [OpenBadgeV3 Achievement Credential Specification](https://www.imsglobal.org/spec/ob/v3p0#achievementcredential)).

To resolve this error, ensure that `credentialSubject` conforms exactly to the schema defined by the target Template
(or by the referenced provisioned credential configuration, if you are using provisioned mode).

## Invalid Identifier Error

This error indicates that the identifier provided in the credential data is invalid. It is raised when the `id` field is missing or its value cannot be parsed as a valid URI.

### Resolution

<!-- TODO: link to API reference -->

Ensure that the `id` field is a properly formatted string representing a valid URI. Note that the requirement for an
`id` field varies by credential type: for **W3C Verifiable Credentials** the `id` is optional, while for **OpenBadgeV3**
credentials it is required.

**Examples of valid `id` values:**

```json
{
  "id": "https://example.com/credentials/123",
  "credentialSubject": {
    ...
  }
}
```

```json
{
  "id": "uurn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66",
  "credentialSubject": {
    ...
  }
}
```

## Invalid Expiration Date

<!-- TODO: link to API reference -->

This error occurs when the `expiresAt` value provided for the credential is invalid. It is typically triggered when the expiration date exceeds the maximum allowed value (`9999-12-31T23:59:59Z`) or when it does not conform to the expected date-time format.

### Resolution

Ensure that the `expiresAt` value is a valid date-time string and falls within the acceptable range (up to `9999-12-31T23:59:59Z`). If the credential should not expire, you may also set `expiresAt` to `"never"`, although providing an explicit expiration date is generally recommended.

:::info

The `expiresAt` field accepts either a valid date-time string or the special value `"never"` to indicate that the
credential does not expire.

:::

## Missing Credential Offer

This error occurs when UniCore cannot locate a Credential Offer for the provided `offerId`. It typically indicates that an operation is being attempted on a Credential Offer that has not been created or is otherwise unavailable. Returned with status `404 Not Found`.

### Resolution

Verify that a Credential Offer with the specified `offerId` exists before proceeding. If the Credential Offer is missing, create it using the `POST /v0/offers` endpoint.

<!-- TODO: Add link to Reference API -->

## Send Credential Offer Error

This error is raised when UniCore fails to send the Credential Offer to the specified target URL. It is triggered
when the HTTP request fails or the final response, after following redirects, has anything but a `2xx` status (e.g.
`304`), and is returned with status `502 Bad Gateway`.

### Resolution

Check the target URL and ensure that it is reachable and correctly configured to receive the Credential Offer.

## Update Provisioned Credential Configuration Error

This error occurs when an attempt is made to update a provisioned credential configuration during runtime. Provisioned credential configurations are immutable after initial setup, and any update operation will result in this error. The API returns a `400 Bad Request` error.

### Resolution

Provisioned credential configurations cannot be updated after they are set up. If you need to change a configuration, you must update your server's configuration files and restart the service.

## Remove Provisioned Credential Configuration Error

This error is returned when there is an attempt to remove a provisioned credential configuration during runtime. Provisioned credential configurations cannot be removed after they have been set up. The API returns a `400 Bad Request` error.

### Resolution

Provisioned credential configurations cannot be removed at runtime. To remove a configuration, update your server's configuration files and restart the service.

## Unsupported Credential Format Identifier Error

This error occurs when the `format` specified in a credential configuration is not supported by UniCore. This typically happens when the format does not match any of the recognized credential formats.

### Resolution

Ensure that the `format` field in the credential configuration is set to a supported value. Supported values include: `jwt_vc_json` and `dc+sd-jwt`.

## Missing Template ID

This error occurs when a credential issuance request omits the `templateId` field or provides it as an empty string. Issuance requires exactly one template so the API can resolve the template state, schema, and derived credential configuration.

### Resolution

Set `templateId` to the identifier of an existing template.

## Missing Template IDs

This error occurs when an offer creation request omits the `templateIds` field, provides an empty array, or includes empty template identifiers. Offer creation requires at least one valid template identifier.

### Resolution

Provide a non-empty `templateIds` array and ensure every element is a non-empty template identifier.

## Template Not Found

This error occurs when the request references a template identifier that does not exist or refers to a template that has already been deleted. UniCore cannot issue credentials or create offers without first resolving the backing template.

### Resolution

- Verify that the requested template still exists.
- Ensure the template identifier is spelled correctly.
- If the template was deleted, create a new template or use a different published template.

## Template Not Published

This error occurs when a request references a template that exists but is not in the `Published` state. UniCore only allows published templates to be used for credential issuance and offer generation.

### Resolution

- Publish the template before using it in issuance or offers.
- If the template is intentionally in `Draft` or `Archived`, switch to a published template instead.

## Invalid Signed Credential Format

This error occurs when a signed credential payload is structurally invalid for the expected signed-credential parsing flow. Typical causes include malformed JWTs, invalid base64url segments, invalid JSON in JWT segments, a missing `vc` claim for `jwt_vc_json`, or an SD-JWT with an unsupported `typ` header.

### Resolution

- Ensure the signed credential is a syntactically valid JWT or SD-JWT.
- For `jwt_vc_json`, include a `vc` claim in the JWT payload.
- For SD-JWT formats, set the issuer JWT header `typ` to `vc+sd-jwt` or `dc+sd-jwt`.

## Signed Credential Format Mismatch

This error occurs when the signed credential supplied in the request uses a different format than the format derived from the selected template's credential configuration. For example, supplying a `jwt_vc_json` credential for a template that resolves to `vc+sd-jwt` will trigger this error.

### Resolution

- Use a signed credential whose format matches the selected template's credential configuration.
- If the wrong template was selected, retry with the template that matches the signed credential format.

## Unsupported Credential Configuration Format

This error occurs when UniCore derives a credential configuration from a template, but that derived configuration uses a credential format the signed-credential validation pipeline does not support.

### Resolution

This indicates a server-side inconsistency. Review the template and derived credential configuration, and update them to use a supported format.

## Expiration Exceeds Template Limit

This error occurs when the `expiresAt` value requested for a credential exceeds the expiration defined by the template. For example, requesting `never` or a later timestamp than the template allows will be rejected.

### Resolution

- Omit `expiresAt` to use the template default.
- If you provide `expiresAt`, ensure it is not later than the template's allowed deadline.

## Invalid Template Schema

This error occurs when a template contains a `schema` value that is not itself a valid JSON Schema. In that case UniCore cannot validate incoming credential data against it.

### Resolution

- Fix the template schema so it is valid JSON Schema.
- Re-publish or update the template before retrying issuance.

## Credential Schema Validation Failed

Schema failures also include a `violations` array with each violation's JSON-pointer
`path` and `message`. Credential creation, batch issuance, and reissuance use the same
validation and error shape.

This error occurs when the credential data in the request does not satisfy the template's JSON Schema. UniCore validates unsigned credential payloads against the template schema before creating the credential and returns the list of schema violations in the error detail.

### Resolution

- Inspect the reported validation violations.
- Update the credential payload so it satisfies the template schema.
- When using a schema for credential-subject fields, ensure the request data under `credential.credentialSubject` matches that schema.

## Empty Batch

This error occurs when a batch credential request contains no rows. A batch must contain at least one row.

### Resolution

Provide at least one row in the `credentials` array.

## Batch Too Large

This error occurs when a batch credential request contains more rows than UniCore processes in one request. The limit is included in the error detail.

### Resolution

Split the rows over several batch requests that each stay within the limit.

## Batch Failed

This error occurs when none of the rows of a `create-credentials-batch` request could be created. A batch is best-effort: each row is validated and created on its own, and a failing row does not hold back the others. When at least one row succeeds the response is `201` (or `207 Multi-Status` if others failed) rather than this error. In every case the response lists the outcome of each row by its 0-based `index` in the request: its `status`, the `credentialId` and `offerId` once they exist (also for a row that failed afterwards), the `credentialOffer` string a wallet consumes, whether an email was requested, and on failure an `error` with the `title`, `type`, `detail` and, for schema failures, the `violations` of the problem that row would have produced on its own.

Problems with the template (`issuance#template-not-found`, `issuance#template-not-published`, `issuance#no-credential-configuration-found`) or with the caller (`authorization#unauthorized`, `authorization#forbidden`) are not row errors; they fail the request with their own status before anything is created. The same checks run on `verify-credentials-batch`, which creates nothing and always answers `200` with the per-row outcome.

### Resolution

- Inspect the `error` of each entry in `results` and fix the row at that `index`.
- Resubmit only the rows that failed; the ones that succeeded already exist. A failed row that reports a `credentialId` created a credential that was never offered; revoke it or offer it by hand.

## Template Not Eligible For Public Offer

This error occurs when a template is used for a public offer but its schema contains non-constant leaf values. Public offers are only allowed for templates whose schema fully constrains leaf values with `const`, so the resulting credential content is predetermined.

### Resolution

- Restrict the template schema to constant leaf values only.
- If the credential content must remain dynamic, use a regular offer flow instead of a public offer.


## No Signing Key For Algorithm

This error occurs when a credential is created from a template whose signing algorithm has no signing key in the organisation's DID document for the preferred DID method. It also occurs when a credential is signed and its algorithm, or the preferred signing algorithm when its template named none, has no such key anymore. The message names the algorithm and the DID method. No credential is created or issued. Add a key of that algorithm to the document with `add-key-to-document` and select it with `select-signing-key`, or change the template's signing algorithm. A credential keeps the algorithm its template had when it was created.

## Unsupported Signing Algorithm For Format

This error occurs when a credential is issued from a template whose signing algorithm its credential format can't be signed with, such as a `jwt_vc_json` credential with an ML-DSA algorithm. The message names the algorithm and the format. No credential is issued. Use a template that issues SD-JWT VCs, or change the template's signing algorithm.

## No Status List Entry

This error occurs when a status update (`PATCH /v0/credentials/{credential_id}`) finds no status list entry for the
credential. UniCore assigns the entry when it signs the credential: when a wallet redeems its offer, or at creation
for templates signed at creation. So a credential has none before it is issued, and credentials created already signed
(`isSigned`) have none at all. It also occurs when the credential is signed while the request runs, so the entry the
request read is no longer the credential's. The request leaves the credential unchanged.

### Resolution

Update the status once UniCore has issued the credential, or repeat the request if the credential was just signed.
The status of a credential signed outside UniCore is managed by its signer.

## Unsupported Credential Status

This error occurs when a status update (`PATCH /v0/credentials/{credential_id}`) asks for a status the status list
cannot hold: an entry of the list has two bits, so it holds the statuses 0 to 3 (422). Nothing is changed.

### Resolution

Send a status from 0 to 3.

## Credential Too Large

This error occurs when a credential would be too large to be kept (413): each change of a credential is stored as an
event, and an event takes at most 64 KiB. Large claims, such as an image embedded as a `data:` URI, are the usual cause.
The credential is not written; at `POST /v0/reissue-credential`, the reissuance recorded before it stays, as after any
later failure of a reissuance. A credential whose claims fit but whose signed form does not is created, and the credential
endpoint then fails when a wallet asks for it, so keep the claims of a credential well below the limit.

### Resolution

Refer to large content by its URL instead of embedding it, or split the claims across several credentials.

## Offer Too Large

This error occurs when an offer would be too large to be kept (413): each change of an offer is stored as an event, and
an event takes at most 64 KiB. A very long offer ID, or a very long email address or target URL of a delivery, is the
usual cause. The change of the offer is not written; a credential that `POST /v0/credentials` or
`POST /v0/reissue-credential` created before it stays, and an offer sent to a target URL was sent before its record was
refused.

### Resolution

Use short offer IDs, such as a UUID, and email addresses and URLs of usual length.

## Public Offer Too Large

This error occurs when a public offer would be too large to be kept (413): it is stored as an event with the IDs of its
offer and template, and an event takes at most 64 KiB. Nothing is written.

### Resolution

Create the public offer for an offer with a short ID, such as a UUID.

## Reissuance Too Large

This error occurs when a reissuance would be too large to be kept (413): it is stored as an event with its reason and
trigger, and an event takes at most 64 KiB. Nothing is written.

### Resolution

Shorten the reason and the trigger of the reissuance.

## Original Credential Not Found

The original credential referenced by a reissuance request does not exist (404).
Check `originalCredentialId` against the issuer's stored credentials.

## Original Credential Not Issued

The original credential is still Pending (400). Complete its initial issuance before
requesting a replacement. Preparing an unsigned credential alone does not issue it.

## Credential Configuration Mismatch

The requested configuration has a different credential format or type from the original
credential (400). Select the configuration used for the original credential. Changes to
presentation metadata, such as display labels, do not prevent reissuance.

## Reissuance Not Allowed

The configured reissuance policy denied the request (403). Check the policy's conditions
and the request's trigger metadata before retrying.

## Reissuance Already Exists

A reissuance relation with the supplied identifier already exists (409). Application
callers must use a new identifier for a distinct relation; the HTTP endpoint generates it.

## Invalid Template Expiration

The template's expiration datetime or duration could not be parsed (500). Correct its
expiration configuration before retrying issuance or reissuance.
