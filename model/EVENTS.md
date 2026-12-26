# Events of the model

One row per event of the model, for a review of which events belong in the history. It decides nothing, and nothing
in it is applied to any code. The rows come from the model files and the `FINDINGS.md` of each context; a cell says
"not stated" where neither says. Payloads are named by field names only.

## Candidates to leave out of the history

Listed as candidates by the `FINDINGS.md` of the event's context (nothing is removed):

| Context | Event | Reason in the findings |
| --- | --- | --- |
| authorization | `oauth2-authorization-request` `expired` | every reader decides on `expires_at` by the clock; the status `Expired` changes no decision of the aggregate; the authorize route refuses an expired request before it looks at the status |
| authorization | `access-token` `issued` | the token endpoint signs the token from the values it records, and reads nothing back; the issuance context checks tokens by their signature |
| verification | `authorization-request` `form-url-encoded-created` | follows from the client ID of `created`, the configured request URI and the ID; the route reads it back once, within the request that wrote it |
| verification | `authorization-request` `object-signed` | the route `GET /request/<request_id>` serves it; it could be signed when it is fetched |
| issuance | `offer` `form-url-encoded-credential-offer-created` | follows from the offer and the configuration of the time |
| issuance | `offer` `tx-code-generated` | repeats the transaction code and delivery options of `credential-offer-created` |
| issuance | `offer` `credential-offer-sent` | only sets a status that the next event replaces |

Fields of kept events that the findings list as candidates:

| Context | Fields |
| --- | --- |
| authorization | `consent_status` of the consent events, implied by the event type |
| verification | `state` and `validated` of the verified events |
| event-publishing | `filter` and `config` of `activated`, `enabled` of `updated`, `id` of `created` |
| issuance | status fields implied by the event type (`is_redeemed` of nonces, `status` of offer and credential events); `index` and `status` of `index-added` and `index-updated`, and the whole list in every `status-list` event; the repeated metadata and configurations of `server-config` events; `offer_id` of every `public-offer` event but `created` |

The findings of `event-publishing` list no event as a whole. The `FINDINGS.md` of `holder`, `library`, `key-management` and
`identity` have no such list.

Listed only in the first pass of `model/FINDINGS.md` section 5, which went over the event definitions of that time
(102 events, before the later contexts were modelled) and applied five tests to them:

| Context | Event | Reason in the first pass |
| --- | --- | --- |
| authorization | `oauth2-authorization-request` `created` | a session that matters only until consent or expiry |
| authorization | `authorization-code` `created`, `redeemed` | a single-use code valid for 10 minutes |
| holder | `received-offer` `token-response-received` | protocol step of the accept flow |
| holder | `received-offer` `credential-response-received` | carries the credential that `credential-added` records again |
| identity | `connection` `synced` | result of a repeated sync; to check how often it is written |
| issuance | `nonce` `generated`, `redeemed` | a short-lived nonce |
| issuance | `offer` `credential-request-verified` | protocol step before the credential response |
| issuance | `status-list` `created`, `index-added`, `index-updated` | each carries the whole status list, which follows from the credentials' status |

## How to read the table

- **Read by:** what later reads the event, from the model.
  - `decisions`: what a later decision of the aggregate reads from the state the event sets (the aggregate's `state`
    and invariants); "none" if no decision reads it.
  - `read models`: the read models that project it, all of them, since every event is projected.
  - `reactions`: policies and event handlers other than the delivery of integration events. A policy marked "as is"
    in the model is not a subscriber; the code sends its command after the command that wrote the event.
  - `integration event`: the type, without the prefix `com.impierce.unicore.`, that a `publish-<context>-integration-events`
    handler gives the event. `forward-<context>-integration-events` hands it to event publishers and
    `stream-integration-events-as-server-sent-events` to the streams of `GET /v0/events`. Events with no entry here have
    no integration event.
- **Candidate:** `yes` if the `FINDINGS.md` of the context lists it; `first pass only` if only the first pass of
  `model/FINDINGS.md` section 5 does; `no` if the context has a list and the event is not on it; `no (first pass)` if
  the context has no list and the first pass does not list it.
- **Over 64 KiB:** whether the payload can exceed the limit of an event in EventSourcingDB, from the section "Event
  sizes" of the findings. `not listed`: the context's section does not list the event. `not stated`: the context's
  findings have no such section for this event. The rows of `holder` follow B-27 of `model/BEHAVIOUR-CHANGES.md`,
  which names every event of `bc-holder` whose data has no bound. `bc-holder`, `bc-library`, `bc-key-management` and
  `bc-identity` refuse an event over the limit (B-27, L-B-11 in `model/library/BEHAVIOUR-CHANGES.md`, K-B-6 in
  `model/key-management/BEHAVIOUR-CHANGES.md`, and I-B-7 in `model/identity/BEHAVIOUR-CHANGES.md`).

## Events

| Context | Aggregate | Event | Read by | Candidate | Over 64 KiB |
| --- | --- | --- | --- | --- | --- |
| holder | `holder-credential` | `credential-added` | decisions: none; read models: `holder-credentials` | no (first pass) | yes: the credential (refused over the limit, B-27) |
| holder | `presentation` | `created` | decisions: none; read models: `presentations` | no (first pass) | yes: the credentials of the presentation (refused over the limit, B-27) |
| holder | `received-offer` | `credential-offer-received` | decisions: offer, configurations; read models: `received-offers` | no (first pass) | yes: the offer with the issuer's credential configurations (refused over the limit, B-27) |
| holder | `received-offer` | `credential-offer-accepted` | decisions: status; read models: `received-offers`; reactions: `request-credential-after-acceptance` | no (first pass) | no: an ID and a status, which always fit (B-27) |
| holder | `received-offer` | `token-response-received` | decisions: token response; read models: `received-offers` | first pass only | yes: the token response (refused over the limit, B-27) |
| holder | `received-offer` | `credential-response-received` | decisions: status; read models: `received-offers`; reactions: `keep-received-credentials` | first pass only | yes: the credential the issuer sent (refused over the limit, B-27) |
| holder | `received-offer` | `credential-offer-rejected` | decisions: status; read models: `received-offers` | no (first pass) | no: an ID and a status, which always fit (B-27) |
| library | `catalog` | `created` | decisions: created flag, template IDs; read models: `catalogs` | no (first pass) | yes: `display.icon` (refused over the limit, L-B-11) |
| library | `catalog` | `appearance-changed` | decisions: none; read models: `catalogs` | no (first pass) | yes: `display.icon` (refused over the limit, L-B-11) |
| library | `catalog` | `made-public` | decisions: none; read models: `catalogs` | no (first pass) | not listed |
| library | `catalog` | `made-private` | decisions: none; read models: `catalogs` | no (first pass) | not listed |
| library | `catalog` | `template-ids-added` | decisions: template IDs; read models: `catalogs` | no (first pass) | yes: `template_ids` (about 1,700 IDs; unlikely; refused over the limit, L-B-11) |
| library | `catalog` | `template-ids-removed` | decisions: template IDs; read models: `catalogs` | no (first pass) | yes: `template_ids`, an ID repeated some thousands of times (refused over the limit, L-B-11) |
| library | `catalog` | `deleted` | decisions: deleted flag; read models: `catalogs` | no (first pass) | not listed |
| library | `template` | `created` | decisions: all fields; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.created` | no (first pass) | yes: `display.logo.uri`, `schema`, `schema_properties_attributes`, `description` (unlikely; refused over the limit, L-B-11) |
| library | `template` | `title-updated` | decisions: title; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.title_updated` | no (first pass) | not listed |
| library | `template` | `display-updated` | decisions: display; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.display_updated` | no (first pass) | yes: `display.logo.uri` (refused over the limit, L-B-11) |
| library | `template` | `tags-updated` | decisions: tags; read models: `templates`; integration event: `template.tags_updated` | no (first pass) | not listed |
| library | `template` | `status-updated` | decisions: status; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.status_updated` | no (first pass) | not listed |
| library | `template` | `visibility-updated` | decisions: visibility; read models: `templates`; integration event: `template.visibility_updated` | no (first pass) | not listed |
| library | `template` | `description-updated` | decisions: description; read models: `templates`; integration event: `template.description_updated` | no (first pass) | yes: `description` (unlikely; refused over the limit, L-B-11) |
| library | `template` | `type-updated` | decisions: type; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.type_updated` | no (first pass) | not listed |
| library | `template` | `schema-updated` | decisions: schema; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.schema_updated` | no (first pass) | yes: `schema` (refused over the limit, L-B-11) |
| library | `template` | `schema-properties-attributes-updated` | decisions: schema properties attributes; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.schema_properties_attributes_updated` | no (first pass) | yes: `schema_properties_attributes` (refused over the limit, L-B-11) |
| library | `template` | `credential-expiration-updated` | decisions: credential expiration; read models: `templates`; integration event: `template.credential_expiration_updated` | no (first pass) | not listed |
| library | `template` | `holder-authorization-updated` | decisions: holder authorization; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.holder_authorization_updated` | no (first pass) | not listed |
| library | `template` | `signing-algorithm-updated` | decisions: signing algorithm; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.signing_algorithm_updated` | no (first pass) | not listed |
| library | `template` | `origin-updated` | decisions: origin; read models: `templates`; integration event: `template.origin_updated` | no (first pass) | not listed |
| library | `template` | `deleted` | decisions: resets the state; read models: `templates`; reactions: `derive-credential-configurations-from-templates`; integration event: `template.deleted` | no (first pass) | not listed |
| key-management | `key-providers` | `added` | decisions: provider names; the facade: settings of an added provider; read models: `key-providers` | no (first pass) | yes: `name`, `settings` (unlikely; refused over the limit, K-B-6) |
| key-management | `key-providers` | `removed` | decisions: provider names; read models: `key-providers` | no (first pass) | no: tiny |
| key-management | `key` | `created` | decisions: status; the facade: the reference, to delete and sign; read models: `keys` | no (first pass) | yes: `reference.settings`, `reference.label` (refused over the limit, K-B-6) |
| key-management | `key` | `adopted` | decisions: status; the facade: the reference, to delete and sign; read models: `keys` | no (first pass) | yes: `reference.settings` (refused over the limit, K-B-6) |
| key-management | `key` | `deleted` | decisions: status; read models: `keys` | no (first pass) | no: tiny |
| identity | `connection` | `added` | decisions: URL, DIDs, display; read models: `connections`; integration event: `connection.invitation.created` | no (first pass) | yes: `validations` (refused over the limit, I-B-7) |
| identity | `connection` | `synced` | decisions: pending changes; read models: `connections`; integration event: `connection.established` | first pass only | yes: `validations` (refused over the limit, I-B-7) |
| identity | `connection` | `changes-accepted` | decisions: DIDs, display, pending changes; read models: `connections`; integration event: `connection.established` | no (first pass) | not listed |
| identity | `connection` | `removed` | decisions: clears the connection; read models: `connections` | no (first pass) | not listed |
| identity | `document` | `created` | decisions: DID document, DID method; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `did-web-overwritten` | decisions: DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `public-key-updated` | decisions: DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `status-updated` | decisions: none; read models: `documents` | no (first pass) | not listed |
| identity | `document` | `service-added` | decisions: DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `service-removed` | decisions: DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `public-key-added` | decisions: added keys, DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `public-key-removed` | decisions: added keys, DID document; read models: `documents` | no (first pass) | yes: `document` (refused over the limit, I-B-7) |
| identity | `document` | `signing-key-selected` | decisions: selected signing methods; read models: `documents` | no (first pass) | not listed |
| identity | `document` | `signing-key-deselected` | decisions: selected signing methods; read models: `documents` | no (first pass) | not listed |
| identity | `profile` | `created` | decisions: source of the last event; read models: `profiles` | no (first pass) | yes: `logo.uri` (refused over the limit, I-B-7) |
| identity | `profile` | `display-name-updated` | decisions: source of the last event; read models: `profiles` | no (first pass) | not listed |
| identity | `profile` | `description-updated` | decisions: source of the last event; read models: `profiles` | no (first pass) | not listed |
| identity | `profile` | `logo-updated` | decisions: source of the last event; read models: `profiles` | no (first pass) | yes: `logo.uri` (refused over the limit, I-B-7) |
| identity | `profile` | `country-updated` | decisions: source of the last event; read models: `profiles` | no (first pass) | not listed |
| identity | `profile` | `source-updated` | decisions: source of the last event; read models: `profiles` | no (first pass) | not listed |
| identity | `service` | `linked-domains-added` | decisions: origins, resource, presentations; read models: `services`; reactions: `synchronize-document-services` | no (first pass) | yes: `resource` (refused over the limit, I-B-7) |
| identity | `service` | `linked-domains-credentials-renewed` | decisions: origins, resource, presentations; read models: `services`; reactions: `synchronize-document-services` | no (first pass) | yes: `resource` (refused over the limit, I-B-7) |
| identity | `service` | `linked-domains-removed` | decisions: origins, resource, presentations; read models: `services`; reactions: `synchronize-document-services` | no (first pass) | yes: `resource` (refused over the limit, I-B-7) |
| identity | `service` | `linked-verifiable-presentations-added` | decisions: origins, resource, presentations; read models: `services`; reactions: `synchronize-document-services` | no (first pass) | yes: `presentations` or `presentation_ids` (refused over the limit, I-B-7) |
| identity | `service` | `linked-verifiable-presentations-removed` | decisions: origins, resource, presentations; read models: `services`; reactions: `synchronize-document-services` | no (first pass) | yes: `presentations` or `presentation_ids` (refused over the limit, I-B-7) |
| authorization | `access-token` | `issued` | decisions: issued once; read models: `access-tokens` | yes (both lists) | yes: `issuer_state` |
| authorization | `authorization-code` | `created` | decisions: created once, code fields; read models: `authorization-codes` | first pass only | yes: `redirect_uri`, `code_challenge`, `issuer_state` |
| authorization | `authorization-code` | `redeemed` | decisions: redeemed flag; read models: `authorization-codes`; reactions: `issue-access-token-after-redemption` | first pass only | not listed |
| authorization | `client` | `registered` | decisions: registered once; read models: `clients` | no | no: small |
| authorization | `oauth2-authorization-request` | `created` | decisions: created once, expiry; read models: `oauth2-authorization-requests` | first pass only | yes: `authorization_details`, `scope`, `state`, `issuer_state`, `redirect_uri`, `code_challenge` (client other than `unime`) |
| authorization | `oauth2-authorization-request` | `expired` | decisions: none; read models: `oauth2-authorization-requests` | yes (both lists) | not listed |
| authorization | `oauth2-authorization-request` | `consent-granted` | decisions: consent status; read models: `oauth2-authorization-requests`; reactions: `create-authorization-code-after-consent`, `create-authorization-code-after-openid4vp-response` | no | not listed |
| authorization | `oauth2-authorization-request` | `consent-rejected` | decisions: consent status; read models: `oauth2-authorization-requests` | no | not listed |
| verification | `authorization-request` | `created` | decisions: request, starts it over; read models: `authorization-requests`; reactions: `sign-authorization-request-object-after-creation`; integration event: `verification.presentation.requested` | no | yes: `authorization_request.dcql_query`, `state` (refused over the limit, V-B-5) |
| verification | `authorization-request` | `form-url-encoded-created` | decisions: none; read models: `authorization-requests` | yes (both lists) | yes: `form_url_encoded_authorization_request` (refused over the limit, V-B-5) |
| verification | `authorization-request` | `object-signed` | decisions: none; read models: `authorization-requests` | yes (both lists) | yes: `signed_authorization_request_object` (refused over the limit, V-B-5) |
| verification | `authorization-request` | `siopv2-authorization-response-verified` | decisions: validated flag; read models: `authorization-requests`; integration event: `verification.presentation.verified` | no | yes: `id_token` (refused over the limit, V-B-5) |
| verification | `authorization-request` | `oid4vp-authorization-response-verified` | decisions: validated flag; read models: `authorization-requests`; integration event: `verification.presentation.verified` | no | yes: `vp_token` (refused over the limit, V-B-5: 46 credentials with a claim of 1 KiB, 3 of 16 KiB) |
| event-publishing | `event-publisher` | `created` | decisions: configured publisher; read models: `event-publishers`; reactions: `supervise-event-publisher-workers` | no | yes: `config.headers`, `filter.types`, `name`, `description`, `config.targetUrl` |
| event-publishing | `event-publisher` | `updated` | decisions: configured publisher; read models: `event-publishers`; reactions: `supervise-event-publisher-workers` | no | yes: `config.headers`, `filter.types`, `name`, `description`, `config.targetUrl` |
| event-publishing | `event-publisher` | `activated` | decisions: configured publisher; read models: `event-publishers`; reactions: `supervise-event-publisher-workers` | no | yes: `filter.types` |
| event-publishing | `event-publisher` | `deactivated` | decisions: configured publisher; read models: `event-publishers`; reactions: `supervise-event-publisher-workers` | no | no: a time only |
| event-publishing | `event-publisher` | `deleted` | decisions: configured publisher; read models: `event-publishers`; reactions: `supervise-event-publisher-workers` | no | no: a time only |
| issuance | `credential` | `unsigned-credential-created` | decisions: data, configuration, expiry; read models: `credentials`; reactions: `sign-credential-at-creation`, `offer-credential-after-creation` | no | yes: `data`, `credential_configuration` |
| issuance | `credential` | `signed-credential-created` | decisions: signed credential; read models: `credentials`; reactions: `offer-credential-after-creation`; integration event: `issuance.credential.issued` | no | yes: `signed_credential` |
| issuance | `credential` | `signed` | decisions: signed credential, status list entry; read models: `credentials`; integration event: `issuance.credential.issued` | no | yes: `signed_credential` |
| issuance | `credential` | `notification-received` | decisions: none; read models: `credentials` | no | yes: `notification.event_description` |
| issuance | `credential` | `status-updated` | decisions: status list entry; read models: `credentials`; reactions: `update-status-list-after-credential-status`; integration event: `issuance.credential.revoked` (status `INVALID` only) | no | not listed |
| issuance | `nonce` | `generated` | decisions: none; read models: `nonces` | first pass only | not listed |
| issuance | `nonce` | `redeemed` | decisions: none; read models: `nonces` | first pass only | not listed |
| issuance | `offer` | `credential-offer-created` | decisions: credential offer; read models: `offers`; integration event: `issuance.credential.offered` | no | yes (small in practice): template IDs, offer string |
| issuance | `offer` | `credentials-added` | decisions: none; read models: `offers` | no | not listed |
| issuance | `offer` | `form-url-encoded-credential-offer-created` | decisions: credential offer string; read models: `offers` | yes (both lists) | yes (small in practice): template IDs, offer string |
| issuance | `offer` | `credential-offer-sent` | decisions: none; read models: `offers` | yes | not listed |
| issuance | `offer` | `credential-offer-email-sent` | decisions: none; read models: `offers`; integration event: `issuance.offer.email_sent` | no | yes (small in practice): template IDs, offer string |
| issuance | `offer` | `credential-request-verified` | decisions: holder of the first verified request; read models: `offers`; reactions: `sign-credentials-after-credential-request`; integration event: `issuance.credential.request_verified` | first pass only | not listed |
| issuance | `offer` | `credential-response-created` | decisions: none; read models: `offers` | no | yes: `credential_response` |
| issuance | `offer` | `tx-code-generated` | decisions: none; read models: `offers`; integration event: `issuance.offer.tx_code_generated` | yes (both lists) | not listed |
| issuance | `public-offer` | `created` | decisions: ID, template, online flag; read models: `public-offers` | no | not listed |
| issuance | `public-offer` | `taken-offline` | decisions: online flag; read models: `public-offers` | no | not listed |
| issuance | `public-offer` | `taken-online` | decisions: online flag; read models: `public-offers` | no | not listed |
| issuance | `public-offer` | `deleted` | decisions: deleted flag; read models: `public-offers` | no | not listed |
| issuance | `reissuance` | `created` | decisions: whether it exists; read models: `reissuances`; reactions: `create-credential-and-offer-after-reissuance`; integration event: `issuance.credential.reissued` | no | yes: `reason`, `trigger_type`, `triggered_by` |
| issuance | `server-config` | `server-metadata-initialized` | decisions: metadata, configurations; read models: `server-configs` | no | not listed |
| issuance | `server-config` | `issuer-url-updated` | decisions: metadata, configurations; read models: `server-configs` | no | not listed |
| issuance | `server-config` | `issuer-display-updated` | decisions: metadata, configurations; read models: `server-configs` | no | not listed |
| issuance | `server-config` | `cryptographic-binding-methods-updated` | decisions: metadata, configurations; read models: `server-configs` | no | yes: `credential_issuer_metadata`, `credential_configurations` |
| issuance | `server-config` | `signing-algorithms-updated` | decisions: metadata, configurations; read models: `server-configs` | no | yes: `credential_issuer_metadata`, `credential_configurations` |
| issuance | `server-config` | `credential-configuration-updated` | decisions: metadata, configurations; read models: `server-configs` | no | yes: `credential_issuer_metadata`, `credential_configurations` |
| issuance | `server-config` | `credential-configuration-removed` | decisions: metadata, configurations; read models: `server-configs` | no | yes: `credential_issuer_metadata`, `credential_configurations` |
| issuance | `status-list` | `created` | decisions: list, indices in use; read models: `status-lists` | first pass only | not listed |
| issuance | `status-list` | `index-added` | decisions: list, indices in use; read models: `status-lists` | first pass only | no: about 28 to 37 KB at most |
| issuance | `status-list` | `index-updated` | decisions: list, indices in use; read models: `status-lists` | first pass only | not listed |
