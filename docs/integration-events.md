# Integration Events Reference

<!-- This file is auto-generated from inline `///` doc comments on `#[derive(IntegrationEvent)]` enums. -->
<!-- Do not edit manually; run `cargo test generate_integration_events_docs -- --ignored` to regenerate. -->

All integration events are published as [CloudEvents v1.0](https://cloudevents.io/) JSON envelopes (`application/cloudevents+json`).

## Event Catalog

### `IssuanceIntegrationEvent` (`/services/issuance`)

Public integration events emitted by the credential issuance bounded context.

#### `com.impierce.unicore.issuance.credential.offered`

Credential offer created and ready for holder interaction.

- **Variant**: `IssuanceIntegrationEvent::CredentialOffered`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `offer_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `offer_id` | `String` | Yes | Unique identifier of the credential offer. |
| `credential_configuration_ids` | `Vec<String>` | Yes | Configuration IDs of the credentials included in this offer. |
| `pre_authorized_code` | `String` | No | Pre-authorized code for OID4VCI token exchange, if applicable. |
| `tx_code` | `String` | No | Optional transaction PIN code required to redeem the offer. |
| `delivery_options` | `DeliveryOptions` | No | Optional out-of-band delivery options (such as recipient email). |

#### `com.impierce.unicore.issuance.offer.tx_code_generated`

Transaction code generated for a credential offer.

- **Variant**: `IssuanceIntegrationEvent::TxCodeGenerated`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `offer_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `offer_id` | `String` | Yes | Unique identifier of the credential offer. |
| `tx_code` | `String` | Yes | Generated transaction PIN code required to redeem the offer. |
| `delivery_options` | `DeliveryOptions` | No | Optional out-of-band delivery options (such as recipient email). |

#### `com.impierce.unicore.issuance.offer.email_sent`

Credential offer delivery via email requested.

- **Variant**: `IssuanceIntegrationEvent::CredentialOfferEmailSent`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `offer_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `offer_id` | `String` | Yes | Unique identifier of the credential offer. |
| `recipient_email` | `String` | Yes | Email address of the offer recipient. |
| `form_url_encoded_credential_offer` | `String` | Yes | URL-encoded OID4VCI credential offer URI. |
| `offer_link` | `Url` | Yes | Public landing page URL for redeeming the credential offer. |

#### `com.impierce.unicore.issuance.credential.request_verified`

Holder credential request verified against an offer.

- **Variant**: `IssuanceIntegrationEvent::CredentialRequestVerified`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `offer_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `offer_id` | `String` | Yes | Unique identifier of the credential offer being redeemed. |
| `subject_id` | `String` | No | DID or subject identifier of the holder, if authenticated. |

#### `com.impierce.unicore.issuance.credential.issued`

Verifiable credential cryptographically signed and issued.

- **Variant**: `IssuanceIntegrationEvent::CredentialIssued`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `credential_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `credential_id` | `String` | Yes | Unique identifier of the issued credential. |
| `status` | `String` | Yes | Lifecycle status of the credential (`"pending"` or `"issued"`). |

#### `com.impierce.unicore.issuance.credential.revoked`

Credential status updated or revoked on the status list.

- **Variant**: `IssuanceIntegrationEvent::CredentialRevoked`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `credential_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `credential_id` | `String` | Yes | Unique identifier of the revoked credential. |

#### `com.impierce.unicore.issuance.credential.reissued`

Credential reissued from an existing credential and linked to a new offer.

- **Variant**: `IssuanceIntegrationEvent::CredentialReissued`
- **CloudEvent `source`**: `/services/issuance`
- **CloudEvent `subject`**: `reissuance_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `reissuance_id` | `String` | Yes | Unique identifier of the reissuance record. |
| `original_credential_id` | `String` | Yes | Identifier of the original credential being superseded. |
| `new_credential_id` | `String` | Yes | Identifier of the newly created replacement credential. |
| `offer_id` | `String` | Yes | Identifier of the new credential offer created for the reissued credential. |

### `VerificationIntegrationEvent` (`/services/verification`)

Public integration events emitted by the core presentation verification bounded context.

#### `com.impierce.unicore.verification.presentation.requested`

OID4VP presentation exchange requested from holder.

- **Variant**: `VerificationIntegrationEvent::PresentationRequested`
- **CloudEvent `source`**: `/services/verification`
- **CloudEvent `subject`**: `request_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `request_id` | `String` | Yes | Unique identifier of the authorization request. |
| `client_id` | `String` | No | Relying party `client_id` associated with the request. |

#### `com.impierce.unicore.verification.presentation.verified`

Cryptographic presentation verified successfully.

- **Variant**: `VerificationIntegrationEvent::PresentationVerified`
- **CloudEvent `source`**: `/services/verification`
- **CloudEvent `subject`**: `request_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `request_id` | `String` | Yes | Unique identifier of the authorization request. |
| `validated` | `bool` | Yes | Whether the cryptographic presentation validation succeeded (`true`). |
| `state` | `String` | No | Optional OAuth2 `state` value echoed from the authorization response. |
| `presentations` | `DecodedVpToken` | No | Decoded verifiable presentations extracted from an OID4VP `vp_token` response. |

#### `com.impierce.unicore.verification.presentation.failed`

Presentation verification failed or rejected.

- **Variant**: `VerificationIntegrationEvent::PresentationFailed`
- **CloudEvent `source`**: `/services/verification`
- **CloudEvent `subject`**: `request_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `request_id` | `String` | Yes | Unique identifier of the authorization request. |
| `reason` | `String` | No | Human-readable reason for the verification failure. |

### `ConnectionIntegrationEvent` (`/services/connection`)

Integration events emitted by the Connection / Identity bounded context (`/services/connection`).

#### `com.impierce.unicore.connection.invitation.created`

Invitation created for peer connection.

- **Variant**: `ConnectionIntegrationEvent::InvitationCreated`
- **CloudEvent `source`**: `/services/connection`
- **CloudEvent `subject`**: `connection_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `connection_id` | `String` | Yes | Unique identifier of the connection record. |
| `url` | `String` | No | Optional endpoint URL of the peer connection. |

#### `com.impierce.unicore.connection.established`

Peer connection synced or accepted.

- **Variant**: `ConnectionIntegrationEvent::ConnectionEstablished`
- **CloudEvent `source`**: `/services/connection`
- **CloudEvent `subject`**: `connection_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `connection_id` | `String` | Yes | Unique identifier of the established connection record. |

### `TemplateIntegrationEvent` (`/services/template`)

Public integration events emitted by the credential template library bounded context.

#### `com.impierce.unicore.template.created`

Credential template created in library.

- **Variant**: `TemplateIntegrationEvent::TemplateCreated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the created template. |
| `title` | `String` | Yes | Human-readable title of the template. |
| `data_model` | `String` | Yes | Credential data model identifier (e.g. `"open_badges_3-0"`, `"w3c_vc_data_model_v2-0"`). |

#### `com.impierce.unicore.template.title_updated`

Credential template title updated.

- **Variant**: `TemplateIntegrationEvent::TitleUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |
| `title` | `String` | Yes | Updated human-readable title of the template. |

#### `com.impierce.unicore.template.status_updated`

Credential template lifecycle status updated.

- **Variant**: `TemplateIntegrationEvent::StatusUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |
| `status` | `String` | Yes | Updated lifecycle status (`"draft"`, `"published"`, `"archived"`, or `"deleted"`). |

#### `com.impierce.unicore.template.visibility_updated`

Credential template visibility updated.

- **Variant**: `TemplateIntegrationEvent::VisibilityUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |
| `visibility` | `String` | Yes | Updated visibility (`"private"` or `"public"`). |

#### `com.impierce.unicore.template.display_updated`

Credential template display configuration updated.

- **Variant**: `TemplateIntegrationEvent::DisplayUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.tags_updated`

Credential template tags updated.

- **Variant**: `TemplateIntegrationEvent::TagsUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.description_updated`

Credential template description updated.

- **Variant**: `TemplateIntegrationEvent::DescriptionUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.type_updated`

Credential template type values updated.

- **Variant**: `TemplateIntegrationEvent::TypeUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.schema_updated`

Credential template JSON schema updated.

- **Variant**: `TemplateIntegrationEvent::SchemaUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.schema_properties_attributes_updated`

Credential template schema property attributes updated.

- **Variant**: `TemplateIntegrationEvent::SchemaPropertiesAttributesUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.credential_expiration_updated`

Credential template expiration settings updated.

- **Variant**: `TemplateIntegrationEvent::CredentialExpirationUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.holder_authorization_updated`

Credential template holder authorization settings updated.

- **Variant**: `TemplateIntegrationEvent::HolderAuthorizationUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.origin_updated`

Credential template origin metadata updated.

- **Variant**: `TemplateIntegrationEvent::OriginUpdated`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the updated template. |

#### `com.impierce.unicore.template.deleted`

Credential template deleted from library.

- **Variant**: `TemplateIntegrationEvent::TemplateDeleted`
- **CloudEvent `source`**: `/services/template`
- **CloudEvent `subject`**: `template_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `template_id` | `String` | Yes | Unique identifier of the deleted template. |

### `SignaturePolicyIntegrationEvent` (`/services/signature-policy`)

Public integration events emitted when Signature Policies change. A Signature Policy names the keys the
credentials of a set of templates are signed with, as a Schedule.

#### `com.impierce.unicore.signature_policy.seeded`

Default Signature Policy created with its first Schedule entry.

- **Variant**: `SignaturePolicyIntegrationEvent::DefaultSignaturePolicySeeded`
- **CloudEvent `source`**: `/services/signature-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the policy: `default`. |
| `schedule` | `Vec<SigningEntry>` | Yes | Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its `algorithm`. |

#### `com.impierce.unicore.signature_policy.created`

Signature Policy created.

- **Variant**: `SignaturePolicyIntegrationEvent::SignaturePolicyCreated`
- **CloudEvent `source`**: `/services/signature-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the created policy. |
| `name` | `String` | No | Name given to the policy. Absent for a policy shown with a generated name. |
| `template_ids` | `Vec<String>` | Yes | Identifiers of the templates the policy names. |
| `schedule` | `Vec<SigningEntry>` | Yes | Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its `algorithm`. |

#### `com.impierce.unicore.signature_policy.updated`

Signature Policy updated. Carries the policy as it is from now on.

- **Variant**: `SignaturePolicyIntegrationEvent::SignaturePolicyUpdated`
- **CloudEvent `source`**: `/services/signature-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the updated policy; `default` for the Default Signature Policy. |
| `name` | `String` | No | Name given to the policy. Absent for a policy shown with a generated name, and for the Default. |
| `template_ids` | `Vec<String>` | Yes | Identifiers of the templates the policy names. Empty for the Default. |
| `schedule` | `Vec<SigningEntry>` | Yes | Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `keys`, each an `id` and its `algorithm`. |

#### `com.impierce.unicore.signature_policy.deleted`

Signature Policy deleted.

- **Variant**: `SignaturePolicyIntegrationEvent::SignaturePolicyDeleted`
- **CloudEvent `source`**: `/services/signature-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the deleted policy. |

#### `com.impierce.unicore.signature_policy.key_replaced`

Signing key replaced by another in every Signature Policy. Each policy this changed is told by an `updated`
event.

- **Variant**: `SignaturePolicyIntegrationEvent::SigningKeyReplaced`
- **CloudEvent `source`**: `/services/signature-policy`
- **CloudEvent `subject`**: `key_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `key_id` | `String` | Yes | Unique identifier of the replaced key, which no new Schedule entry names from now on. |
| `replacement_key_id` | `String` | Yes | Unique identifier of the key that signs instead. |
| `effective_from` | `DateTime<Utc>` | Yes | Moment from which the replacement signs instead (RFC 3339, UTC). |

### `VerificationPolicyIntegrationEvent` (`/services/verification-policy`)

Public integration events emitted when the Default Verification Policy changes: the Schedule of algorithms
accepted for the issuer's signature of a credential and the holder's signature of a presentation.

#### `com.impierce.unicore.verification_policy.seeded`

Default Verification Policy created with its first Schedule entry.

- **Variant**: `VerificationPolicyIntegrationEvent::VerificationPolicySeeded`
- **CloudEvent `source`**: `/services/verification-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the policy: `default`. |
| `schedule` | `Vec<ScheduleEntry>` | Yes | Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `algorithms`. |

#### `com.impierce.unicore.verification_policy.updated`

Default Verification Policy updated. Carries the Schedule as it is from now on.

- **Variant**: `VerificationPolicyIntegrationEvent::VerificationPolicyUpdated`
- **CloudEvent `source`**: `/services/verification-policy`
- **CloudEvent `subject`**: `policy_id`

| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | `String` | Yes | Unique identifier of the policy: `default`. |
| `schedule` | `Vec<ScheduleEntry>` | Yes | Schedule of the policy: entries of `effectiveFrom` (RFC 3339, UTC) and `algorithms`. |

