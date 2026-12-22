## Key Provider Already Added

This error occurs when `add-key-provider` is called for a provider type that is already added. An instance connects to at most one provider of each type.

## Key Provider Not Found

This error occurs when a request names a provider type that hasn't been added, or has been removed.

## Key Provider Development Only

This error occurs when the in-memory provider is added outside the `development` profile. Its keys are lost on restart, so it is only for development and tests.

## Missing Key Provider Name

This error occurs when `add-key-provider` is called with a name that is empty once trimmed.

## Missing Key Provider Settings

This error occurs when `add-key-provider` is called without settings for a provider type that needs them, such as `stackit_kms`.

## Wrong Key Provider Settings

This error occurs when `add-key-provider` is called with settings for a provider type that takes none, such as `aws_kms_ambient`, or with the settings of another provider type.

## Key Provider Name Taken

This error occurs when another added provider already has this name. Names are unique among the providers an instance lists.

## Key Provider Has Keys

This error occurs when `remove-key-provider` is called for a provider that still has keys. Removing it would leave its keys without the provider that holds them. Delete the keys with `delete-key` first, then remove the provider.

## Key Provider Not Supported

This error occurs when this instance has no adapter for the provider type.

## Key Provider Unreachable

This error occurs when the provider can't be reached with the credentials of this instance, such as when its sign-in is refused.

## Key Provider Error

This error occurs when the provider fails a request that should have worked. The message is the provider's.

## Key Already Exists

This error occurs when `create-key` is called with a label that already names a key in the provider. A retried request whose first attempt created the key gets this error instead of a second key. When this instance never recorded that key, such as when its creation was interrupted, record it with `import-key`.

## Key In Use

This error occurs when `delete-key` names a key that a Schedule entry of a Signature Policy names, in force or yet to start, or a key of a `did:web` document that is not enabled. The message names the policy to who may read it. Name another key in the policy first, such as with `replace-signing-key`, or enable the document.

## Key Not Withdrawn

This error occurs when `delete-key` can't remove the verification method of the key from the `did:web` document, such as when the document can't be stored. The key is not deleted. `get-all-keys` shows whether it is still in the document. Try again.

## Key Already Recorded

This error occurs when `import-key` names a key that this instance has already recorded, also under another of its versions, such as a STACKIT key rotated since it was recorded.

## Key Not Found

This error occurs when `delete-key` or `replace-signing-key` names a key that doesn't exist or was deleted, or when `import-key` names a label no key in the provider has. `get-all-keys` lists the keys, the built-in keys of the issuer included, which can't be deleted.

## Key Not Supported By Provider

This error occurs when the provider can't create a key of the requested type or algorithm.

## Key Algorithm Refused By Provider

This error occurs when the provider can sign with the requested algorithm, but not in a way credentials can rely on. AWS KMS signs at most 4096 bytes with an Ed25519 (`EdDSA`) key, as it must be given the whole message, which credentials such as Open Badges with embedded images exceed. Create an `ES256` or ML-DSA key instead.

## Unsupported Key Algorithm

This error occurs when keys can't be created for the requested algorithm at all.

## Unsupported Key

This error occurs when `import-key` names a key that is not an `ES256` (P-256), `EdDSA` (Ed25519), `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` key.

## Invalid Key Label

This error occurs when the provider can't use the label to name a key, such as a label with characters its names don't allow.

## Key Not Replaced

This error occurs when `replace-signing-key` is refused. Nothing is changed. The extension member `errors` lists every reason, each with a `type`, a `message`, and what it is about (`keyId`, `algorithm`, `policyId`, `effectiveFrom`):

- `replacement-not-allowed`: the replacement is the key itself or a key of another algorithm, or no Signature Policy names the key from `effectiveFrom` on.
- `entry-in-past`: the replacement is dated in the past.
- `entries-too-close`: a Signature Policy would get an entry that starts less than a minute from another of its entries. `policyId` names it.
- `key-not-ready`: the replacement signs from now and can't sign. `get-all-keys` tells why (`problem`).

## Signature Policy Not Found

This error occurs when a request names a Signature Policy that doesn't exist or was deleted. The Default Signature Policy has the ID `default`.

## Default Signature Policy Not Deletable

This error occurs when `delete-signature-policy` names the Default Signature Policy. It covers every template no other policy names, so it can be changed with `update-signature-policy`, but not deleted.

## Policies Not Seeded

This error occurs when the Default Verification Policy is read or changed before the policies of this instance exist. The Default Signature Policy and the Default Verification Policy are created when UniCore starts with the `kms` feature flag enabled.

## Policy Conflict

This error occurs when a Signature Policy is saved that names a template another Signature Policy already names. Apart from the Default, at most one Signature Policy names a template, whatever the dates of their Schedules. The extension member `errors` lists every reason the policy is refused. Each conflict among them has the type `policy-conflict` and names the other policy (`policyId`) and the template (`templateId`); the template is left out when the actor can't read it. Take the template out of one of the two policies.

## Invalid Policy

This error occurs when a Signature Policy or the Default Verification Policy is saved and refused for a reason other than a [Policy Conflict](#policy-conflict), or when a Signature Policy is deleted and the Default Signature Policy can't sign the credentials of one of its templates (`format-not-signable`). Nothing is stored. The extension member `errors` lists every reason, each with a `type`, a `message`, and what it is about (`templateId`, `keyId`, `algorithm`, `effectiveFrom`):

- `entry-in-past`: a new entry is dated in the past.
- `entries-too-close`: two entries start less than a minute apart.
- `entry-without-key`: an entry of a Signature Policy names no key.
- `entry-without-algorithm`: an entry of the Default Verification Policy names no algorithm.
- `too-many-keys`: an entry of a Signature Policy names more than two keys.
- `duplicate-algorithm`: an entry names an algorithm twice, or two keys of one algorithm.
- `algorithm-not-allowed`: an entry names an algorithm policies can't name, or a key of one. Policies name `ES256`, `EdDSA` and `ML-DSA-65`.
- `key-not-found`: an entry of a Signature Policy names a key that doesn't exist. `get-all-keys` lists the keys.
- `key-retired`: a new entry names a key that was replaced with `replace-signing-key`, or the Schedule leaves out the entries that name its replacement and would keep the key signing. Read the policy again and send its Schedule with those entries.
- `past-entry-changed`: an entry of the past is changed.
- `schedule-empty`: the Schedule has no entry.
- `no-templates`: a Signature Policy other than the Default is created without templates.
- `template-not-found`: a named template doesn't exist, or the actor can't read it.
- `template-not-nameable`: a template is newly named whose status isn't `draft` or `published`.
- `key-not-ready`: an entry starts now, and one of its keys can't sign for the issuing DID. `get-all-keys` tells why (`problem`).
- `format-not-signable`: an entry with an ML-DSA key or two keys would come to decide for a template whose credentials are issued as `jwt_vc_json`, or decide for it longer than it does. This holds for an entry in force or to come, of the saved policy, or of the Default Signature Policy for a template that leaves its policy or whose policy starts later. An entry that already decides for the template refuses nothing, and archived templates are left out.

`validate-signature-policy` reports the same reasons for a drafted Signature Policy without saving it.
