# Templates

## Source Template Not Found

This error arises when the source template data for duplication can not be fetched. This could indicate that the `sourceTemplateId` used for duplication is not associated with an existing template. It can also arise in instances where the template has been deleted.

## Template ID Missing

This error arises when the template `id` field is left empty in the request body. The `id` is required to update or delete a template.

## Template Not Found

This error arises when the given `id` does not match any existing template in the library.

## Invalid Status Transition

This error occurs when a template is moved to a status that is not allowed from its current status (such as moving an `Archived` template back to `Draft`).

## Invalid Schema Properties Attributes

This error occurs when one or more keys in `schemaPropertiesAttributes` are invalid for the current schema.

## Non-removable Property Violation

This error occurs when an update tries to remove schema properties that are marked as non-removable/immutable.

## Disallowed Open-Badges Properties

This error occurs when an OpenBadges 3.0 template schema contains properties that are not part of the specification.

## Missing Required Open-Badges Properties

This error occurs when an OpenBadges 3.0 template schema is missing mandatory properties as defined in the specification.

## Invalid Required Property Type

This error occurs when required OpenBadges 3.0 properties are present but use an invalid type.

## Missing Title

This error occurs when a template create or update request omits the required `title`.

## Archived Template Immutable

This error occurs when attempting to mutate an archived template in a way that is not permitted.

## Deleted Template Terminal

This error occurs when attempting to mutate a template that is already in the deleted terminal state.

## Archive Before Delete Required

This error occurs when trying to delete a published template before archiving it first.

## Invalid Expiration

This error occurs when a template expiration value is malformed or unsupported.

## Invalid Type

This error occurs when the template `type` content is invalid for the selected data model or constraints.

## Invalid Open Badges Property Type

This error occurs when an OpenBadges 3.0 template schema contains a property with an unsupported type.

## Invalid Status On Create

This error occurs when a new template is created with a disallowed initial status.

## Schema Properties Attributes Not Allowed

This error occurs when `schemaPropertiesAttributes` are provided for template variants where they are not supported.

## Duplicate Schema Properties Attribute Key

This error occurs when `schemaPropertiesAttributes` contains duplicate keys after normalization/trimming.

## Draft Template Cannot Be Public

This error occurs when a template in `Draft` stage is made public.

## Invalid Template Origin

This error occurs when a template's `origin` is malformed: `publisherUri` is not an absolute URI, `sourceTemplateId` is empty, or `digest` is not `sha256-` followed by 64 lowercase hexadecimal digits.

## Data Model Immutable

This error occurs when a template's content is replaced with content of another data model. A template's data model can't be changed.

## Holder Type Immutable

This error occurs when a template's content is replaced with content of another holder type. A template's holder type can't be changed.

## Unsupported Signing Algorithm

This error occurs when a template's `signingAlgorithm` is one UniCore doesn't sign credentials with. Use `ES256`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. To sign with the preferred signing algorithm, leave it out when creating a template, and send `"signingAlgorithm": null` when updating one: an update without it keeps the template's algorithm.

## Unsupported Signing Algorithm For Format

This error occurs when a template's `signingAlgorithm` can't sign the format its credentials are issued in. A template of the data model `w3c_vc_data_model_v1-1`, or for holders of the type `organization`, issues `jwt_vc_json` credentials, which are signed with `ES256` or `EdDSA` only. Use one of those, or no `signingAlgorithm` to sign with the preferred signing algorithm.

## Template Already Created

This error occurs when a template is created under an ID that a template was created under before, also if that template was deleted since. A template is created once. The HTTP API generates the ID of every template it creates, so a request to it does not cause this error.

## Template Too Large

This error occurs when a change would make a template too large to be kept: each change of a template is stored as an event, and an event takes at most 64 KiB. A logo embedded as a `data:` URI and a large schema are the usual causes. Nothing is changed. Refer to a logo by its URL instead of embedding it, or reduce the schema.

# Catalogs

## Catalog Template Not Found

A requested template was not found.

## Missing Catalog Name

This error occurs when a catalog does not have a name. Name is a required field in catalogs.

## Catalog Not Found

This error occurs when a catalog could not be found.

## Catalog Already Created

This error occurs when a catalog is created under an ID that a catalog was created under before, also if that catalog was deleted since. A catalog is created once. The HTTP API generates the ID of every catalog it creates, so a request to it does not cause this error.

## Catalog Too Large

This error occurs when a change would make a catalog too large to be kept: each change of a catalog is stored as an event, and an event takes at most 64 KiB. An icon embedded as a `data:` URI, or very many template IDs in one request, are the usual causes. Nothing is changed. Refer to an icon by its URL instead of embedding it, or send fewer IDs per request.
