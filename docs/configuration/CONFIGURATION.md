# Configuration

UniCore can be configured using a configuration file or via environment variables or a combination of both.

## Configuration file

By default, UniCore looks for a `config.yaml` file in the application root folder on startup. A path to a different config file can be specified using the `UNICORE__CONFIG_FILE` environment variable. An example config file can be found in [example.config.yaml](https://github.com/impierce/ssi-agent/blob/beta/agent_application/example.config.yaml). Using a config file generally gives a better overview over the configuration, while environment variables are commonly used to inject sensitive values or set deployment-specific values in a CI.

:::info

Environment variables **override** values specified in the configuration file. This allows you to define a base
configuration in a file and override specific values using environment variables.

:::

:::note

All environment variables need to be prefixed with `UNICORE__` to prevent conflicts with other unrelated variables.

:::

## Default and provisioned values

UniCore uses a sensible default configuration to reduce initial setup friction. If you override any of the default values by supplying your own values via a config file or environment variables, those values are treated as **provisioned** config values. Provisioned values cannot be changed during runtime to ensure consistency across deployments and restarts.

## Runtime configuration

:::warning

Changing the configuration at runtime via the API is currently **not supported**, but will be possible in the near future.

:::

## Inspecting the current configuration

UniCore serves its configuration at the `/v0/configuration` endpoint. Sensitive values are redacted. In case you're interested in all provisioned values, a `?provisioned=true` query parameter can be added to the URL.

## Configuration options

Find the full list of UniCore's configuration options below.

:::info

This overview is still a work in progress. You can refer to the [example.config.yaml](https://github.com/impierce/ssi-agent/blob/beta/agent_application/example.config.yaml) file for a more comprehensive list of options.

:::

### Serve OpenAPI YAML

UniCore can serve its generated OpenAPI document at `/openapi.yaml`. The route is disabled by default.

| Environment variable                    | `config.yaml`                  | Default |
| --------------------------------------- | ------------------------------ | ------- |
| `UNICORE__SERVE_OPENAPI_ENABLED` | `serve_openapi_enabled` | `false` |

#### Example

```yaml
serve_openapi_enabled: true
```

### Application URL

UniCore's application URL. This value represents the self-aware URL of the application. It is used for internal
communication and should not be exposed to clients or identity wallets.

:::note

The `UNICORE__APPLICATION_URL` may include a path segment, which will be treated as the base path for the application. All endpoints will be attached relative to this base path. For example, if you set `UNICORE__APPLICATION_URL` to `http://localhost:3033/my/base/path`, then all API endpoints will be served under `/my/base/path`.

:::

| Environment variable       | `config.yaml`     |
| -------------------------- | ----------------- |
| `UNICORE__APPLICATION_URL` | `application_url` |

#### Example

```yaml
application_url: http://localhost:3033/my/base/path
```

### Public URL

UniCore's public URL. This value is communicated to clients and identity wallets and should be publicly accessible. When
not set, it defaults to the value of `UNICORE__APPLICATION_URL`.

<!-- TODO: In production, should we require that `UNICORE__PUBLIC_URL` is always explicitly set, rather than defaulting to the value of `UNICORE__APPLICATION_URL`? This would help prevent accidental exposure of internal URLs to clients. -->

:::note

The `UNICORE__PUBLIC_URL` may also include a path segment, which will be treated as the base path for all public endpoints. For example, if you set `UNICORE__PUBLIC_URL` to `https://my-domain.example.test/my/base/path`, then all public API endpoints will be served under `/my/base/path`.

:::

| Environment variable  | `config.yaml` |
| --------------------- | ------------- |
| `UNICORE__PUBLIC_URL` | `public_url`  |

#### Example

```yaml
public_url: https://my-domain.example.test
```

#### Changing the deployment `did:web`

After the deployment DID has been created, changing `UNICORE__PUBLIC_URL` to an origin that would
produce a different `did:web` causes startup to fail. The persisted DID is the deployment identity;
changing a URL setting alone cannot replace it.

To authorize a deliberate identity migration, set the new public URL and name the currently
persisted DID exactly:

| Environment variable                       | `config.yaml`                |
| ------------------------------------------ | ---------------------------- |
| `UNICORE__OVERWRITE_PREVIOUS_DID_WEB`      | `overwrite_previous_did_web` |

```yaml
public_url: https://new.example.test
overwrite_previous_did_web: did:web:old.example.test
```

This setting is a one-time guard, not a permanent toggle. Remove it after the successful migration.
Existing credentials continue to reference the old DID, so its DID document must remain resolvable
at the old origin for as long as those credentials need to verify. See
[ADR 0005](../adr/0005-explicit-did-web-overwrite.md) for the decision and operational consequences.

<!-- TODO: We should add a better explanation to describe the difference between the `UNICORE__APPLICATION_URL` and the `UNICORE__PUBLIC_URL`, possibly with some diagrams. Is this the right place for that? -->

### Token Endpoint

The OAuth2/OpenID Connect token endpoint. This endpoint is used by clients to exchange authorization codes for access tokens.

:::note

This variable is **optional**. By default, the `UNICORE__PUBLIC_URL` is used as the base, and the `/auth/token` segment is appended to form the token endpoint URL. You can completely override this default by explicitly setting the `UNICORE__TOKEN_ENDPOINT` variable or the `token_endpoint` config value.

In most setups, the default value is recommended and usually the best choice.

:::

| Environment variable      | `config.yaml`    |
| ------------------------- | ---------------- |
| `UNICORE__TOKEN_ENDPOINT` | `token_endpoint` |

#### Example (default)

If `UNICORE__PUBLIC_URL` is set to `https://my-domain.example.test`, the default token endpoint will be:

```
https://my-domain.example.test/auth/token
```

#### Example (explicit override)

```yaml
token_endpoint: https://my-domain.example.test/custom/token/path
```

### Credential Endpoint

The endpoint where credentials can be issued to clients. This is typically used in credential issuance flows.

:::note

This variable is **optional**. By default, the `UNICORE__PUBLIC_URL` is used as the base, and the `/openid4vci/credential` segment is appended to form the credential endpoint URL. You can completely override this default by explicitly setting the `UNICORE__CREDENTIAL_ENDPOINT` variable or the `credential_endpoint` config value.

In most setups, the default value is recommended and usually the best choice.

:::

| Environment variable           | `config.yaml`         |
| ------------------------------ | --------------------- |
| `UNICORE__CREDENTIAL_ENDPOINT` | `credential_endpoint` |

#### Example (default)

If `UNICORE__PUBLIC_URL` is set to `https://my-domain.example.test`, the default credential endpoint will be:

```
https://my-domain.example.test/openid4vci/credential
```

#### Example (explicit override)

```yaml
credential_endpoint: https://my-domain.example.test/custom/credential/path
```

### Credential Offer URI

The URI used to represent a credential offer. This is communicated to clients to initiate credential issuance.

:::note

This variable is **optional**. By default, the `UNICORE__PUBLIC_URL` is used as the base, and the `/credential-offer` segment is appended to form the credential offer URI. You can completely override this default by explicitly setting the `UNICORE__CREDENTIAL_OFFER_URI` variable or the `credential_offer_uri` config value.

In most setups, the default value is recommended and usually the best choice.

:::

| Environment variable            | `config.yaml`          |
| ------------------------------- | ---------------------- |
| `UNICORE__CREDENTIAL_OFFER_URI` | `credential_offer_uri` |

#### Example

```yaml
credential_offer_uri: https://my-domain.example.test/credential-offer
```

### Request URI

The URI used to represent a request object, such as in OpenID Connect flows. This is used to pass request parameters by reference.

:::note

This variable is **optional**. By default, the `UNICORE__PUBLIC_URL` is used as the base, and the `/request` segment is appended to form the request URI. You can completely override this default by explicitly setting the `UNICORE__REQUEST_URI` variable or the `request_uri` config value.

In most setups, the default value is recommended and usually the best choice.

:::

| Environment variable   | `config.yaml` |
| ---------------------- | ------------- |
| `UNICORE__REQUEST_URI` | `request_uri` |

#### Example

```yaml
request_uri: https://my-domain.example.test/request
```

### Redirect URI

The URI to which the client will be redirected after completing an authorization or credential flow. This must be registered and accessible by the client.

:::note

This variable is **optional**. By default, the `UNICORE__PUBLIC_URL` is used as the base, and the `/redirect` segment is appended to form the redirect URI. You can completely override this default by explicitly setting the `UNICORE__REDIRECT_URI` variable or the `redirect_uri` config value.

In most setups, the default value is recommended and usually the best choice.

:::

| Environment variable    | `config.yaml`  |
| ----------------------- | -------------- |
| `UNICORE__REDIRECT_URI` | `redirect_uri` |

#### Example

```yaml
redirect_uri: https://my-client.example.test/callback
```

### Log format

The format of the log output.

| Environment variable  | `config.yaml` |
| --------------------- | ------------- |
| `UNICORE__LOG_FORMAT` | `log_format`  |

#### Values

- `json` _(default)_
- `text`

When traces are exported via OpenTelemetry, `json` log lines written within a span carry its `trace_id` and `span_id`.

#### Example

```yaml
log_format: text
```

### Event store

The event store is used to persist events and serves as UniCore's persistence layer.

| Environment variable                      | `config.yaml`                   |
| ----------------------------------------- | ------------------------------- |
| `UNICORE__EVENT_STORE__TYPE`              | `event_store.type`              |
| `UNICORE__EVENT_STORE__CONNECTION_STRING` | `event_store.connection_string` |

#### Values

##### `type`

- `mongodb` _(default)_
- `postgres`
- `in_memory`: only with the `development` [profile](./profiles.md), where it is the default; the `production` profile
  refuses to start with it. Events are lost on restart, and concurrent commands on the same aggregate are not detected
  as conflicts, unlike with `mongodb` and `postgres`: both commit, and the later one can drop the events of the
  earlier one.

##### `connection_string`

Only required when `type` is `postgres`.

#### Example

```yaml
event_store:
  type: postgres
  connection_string: postgresql://user:password@database:5432/demo
```

### Maximum request body size

The maximum size, in bytes, of an HTTP request body. A larger request is rejected with `413 Payload Too Large` ([problem details](../problem-details/request.md#payload-too-large)) before its body is read in full. The default of 2 MiB fits every request UniCore expects; raise it only if legitimate requests, such as large batches of credentials, exceed it.

The limit applies to every request before authorization, so it is also the amount of memory any unauthenticated client can make UniCore use per request. Keep it as low as your requests allow. There is no value that turns the limit off.

| Environment variable               | `config.yaml`            | Default   |
| ---------------------------------- | ------------------------ | --------- |
| `UNICORE__MAX_REQUEST_BODY_BYTES` | `max_request_body_bytes` | `2097152` |

#### Example

```yaml
max_request_body_bytes: 8388608 # 8 MiB
```

### Feature flags

Feature flags enable features that are still in development. All of them are disabled by default. A disabled feature is not built at all: its endpoints return `404` and it stores nothing. An empty value counts as disabled. The `feature` section only appears in the [current configuration](#inspecting-the-current-configuration) when at least one flag is enabled.

| Environment variable    | `config.yaml` | Default |
| ----------------------- | ------------- | ------- |
| `UNICORE__FEATURE__KMS` | `feature.kms` | `false` |

#### Key Management System (`kms`)

Connects UniCore to external key providers, so that keys can be generated in, and sign inside, a provider instead of Stronghold. Available providers:

- AWS KMS, using the AWS credentials and region of the environment UniCore runs in. Its keys are ES256, ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys. An ML-DSA key signs the external μ of the signing input (`EXTERNAL_MU`), so credentials of any size can be signed with it. AWS KMS signs at most 4096 bytes with an Ed25519 (`EdDSA`) key, too little for credentials such as Open Badges with embedded images, so such keys are refused (see [problem details](../problem-details/kms.md#key-algorithm-refused-by-provider)).
- STACKIT KMS, in a key ring of a STACKIT project, which can be the customer's own. UniCore signs in with the
  workload identity of the environment it runs in, so no secret is entered. See [STACKIT KMS](../deployment/stackit-kms.md).
- An in-memory provider, only available with the `development` [profile](./profiles.md).

| Environment variable                     | `config.yaml`                   | Default                                               |
| ---------------------------------------- | ------------------------------- | ----------------------------------------------------- |
| `UNICORE__STACKIT_FEDERATED_TOKEN_FILE` | `stackit_federated_token_file` | `/var/run/secrets/stackit.cloud/serviceaccount/token` |

`stackit_federated_token_file` is where UniCore reads the workload identity token it signs in to STACKIT with.


UniCore loads the KMS keys of the `did:web` document once, at startup, and doesn't ask their provider about them again while they sign. A key deleted or disabled in its provider counts as available until the next signature with it fails ([Signing Key Failed](../problem-details/identity.md#signing-key-failed)). From then on, UniCore asks the provider for the key again in the background, after 1 second and then twice as long each time, up to every 5 minutes, until the key signs again or turns out to be deleted. A key that couldn't be loaded at startup is retried the same way. Keys that sign are never asked about. This assumes a single UniCore instance per deployment: keys added or removed through another instance aren't picked up.

With PostgreSQL, the KMS's tables are only created with a new database. Enabling the feature on an existing database
needs them created by hand, until the KMS leaves development and gets an upgrade note. These are `key_providers`,
`all_key_providerss`, `key`, `all_keys`, `signature_policies`, `all_signature_policiess`, `verification_policy` and
`all_verification_policys`, as `agent_application/docker/db/init.sql` defines them.

##### Signature Policies and the Default Verification Policy

With the flag enabled, policies decide which keys sign credentials and which algorithms are accepted when verifying,
and `signing_algorithms_supported` (`enabled`, `preferred`) is ignored:

- A **Signature Policy** names the keys the credentials of its templates are signed with, as a Schedule: entries of a
  start (`effectiveFrom`) and one key, or two keys of different algorithms. The algorithm of a signature follows from
  its key: `ES256`, `EdDSA` or `ML-DSA-65`. The entry in force when a credential is signed decides, so an offer
  created under one entry and redeemed under the next is signed under the next. The **Default Signature Policy**
  covers every template no other policy names. At most one other policy names a template.
- `get-all-keys` lists the keys a policy can name: the **built-in keys** the issuer is configured with (`ES256` and
  `EdDSA`), then the keys created in a key provider or imported from one. A key of a provider is added to the
  `did:web` document when it is created or imported, and signs as that verification method.
- `replace-signing-key` replaces a key by another of its algorithm in every Signature Policy at once, from now or
  from a later moment, such as when a key is rotated. The replaced key is **retired**: no new entry names it, and what
  it signed keeps verifying until the key is deleted. A key stays while an entry in force or yet to start names it.
- An entry with two keys signs one credential with both, from the same issuer DID and each with its own `kid`,
  in JWS General JSON Serialization (RFC 7515, section 7.2.1, as SD-JWT allows it in RFC 9901, section 8). An entry
  with one key signs in compact serialization. Wallets and verifiers that only read compact JWS can't read a
  credential signed with two keys. A `jwt_vc_json` credential can't be signed with two keys, nor with ML-DSA.
- The credentials of a template with the data model `w3c_vc_data_model_v1-1` or the holder type `organization` are
  issued as `jwt_vc_json`. Saving or deleting a policy is refused when an entry with ML-DSA or two keys would
  then come to decide for such a template, or decide for it longer than it does (`format-not-signable`), unless the
  template is archived. What is stored refuses nothing: a template created under such an entry is warned about in the
  summary of the policy the entry belongs to, and its credentials are not issued.
- When a key of the entry in force can't sign for the issuing DID, credentials of the affected templates are not
  issued ([Signing Key Unusable](../problem-details/issuance.md#signing-key-unusable),
  [No Signing Key For Algorithm](../problem-details/issuance.md#no-signing-key-for-algorithm)). No other key signs
  instead. `did:key` and `did:jwk` issuers sign with a built-in key only, and never with two keys. `get-all-keys`
  tells which keys can sign.
- The **Default Verification Policy** names the algorithms accepted when credentials and presentations are verified,
  as a Schedule too. The entry in force when a response is verified decides, also when its request advertised other
  algorithms. It holds for the issuer's signature of a credential, for the holder's signature of a presentation and
  for a Key Binding JWT. The verifier metadata and the wallet's key proofs name the algorithms in force that the
  OpenID libraries know, so ML-DSA is accepted but not advertised.
- A credential signed more than once is verified signature by signature: a signature in an algorithm that is not
  accepted is ignored, every signature in an accepted algorithm must verify, at least one must be in an accepted
  algorithm, and the `kid` of every signature must be a DID URL of the credential's issuer. A verified authorization
  response lists what was decided about each signature (`credential_signatures`: algorithm, `kid`, and `verified`,
  `failed` or `ignored` with the reason).
- A verifier takes a credential in JWS General JSON Serialization as a JSON object or as its string in the VP token,
  for `dc+sd-jwt` queries and for `vc+sd-jwt` queries without cryptographic holder binding. A presentation signed by
  the holder as a W3C Verifiable Presentation carries compact credentials only. The wallet of UniCore verifies a
  received credential in this serialization, but does not store or present it.
- The issuer metadata names the algorithms of the keys in force when it is read.
- Authorization requests, access tokens and status list tokens are signed with the built-in ES256 key, and Domain
  Linkage Credentials with ES256, whatever the policies say. A Domain Linkage Credential is only issued for an ES256
  verification method.
- `did:key` and `did:jwk` documents are created for ES256 and EdDSA.

When UniCore first starts with the flag enabled, it creates the Default Signature Policy with one entry from that
moment, the built-in `ES256` key, and the Default Verification Policy with one entry from that moment, `ES256` and `EdDSA`. Nothing is
read from the configuration for this.

**Upgrade note:** a deployment that prefers EdDSA (`signing_algorithms_supported.eddsa.preferred`) signs credentials
with ES256 once the flag is enabled. To keep EdDSA, name the built-in `EdDSA` key in the Default Signature Policy
with `update-signature-policy` after the first start. Authorization requests, access tokens, status list tokens and Domain
Linkage Credentials are then signed with ES256 either way.

The policies are read and changed with the `*-signature-policy`, `get-template-signing-schedules`,
`replace-signing-key` and `*-verification-policy` endpoints (see the OpenAPI document), and their changes are
published as [integration events](../integration-events.md).

Progress:

- [x] Connect key providers, test the connection, and list the keys a provider may use
- [x] Generate keys in a provider
- [x] Sign credentials and presentations with provider keys, for `did:web`
- [x] Use provider keys in DID documents, for `did:web`
- [x] Decide signing and verification algorithms with policies
- [ ] Replace Stronghold as the secret manager

##### AWS KMS

| Environment variable        | `config.yaml`      | Default |
| --------------------------- | ------------------ | ------- |
| `UNICORE__DEPLOYMENT_ALIAS` | `deployment_alias` | none    |

The deployment alias names the deployment the instance belongs to, such as `eridani`. Keys created with it are tagged `unitrust-alias = <alias>`, and a key created with a label is named `alias/<alias>/<label>` instead of `alias/<label>`. An IAM policy can then limit each deployment to its own keys and aliases. It may only contain letters, digits, `_` and `-`, and can't be `aws`.

The IAM role or user UniCore runs as needs these actions:

| Used for                                           | Actions                                                                            |
| -------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Testing the connection, listing and importing keys | `kms:ListKeys`, `kms:DescribeKey`                                                  |
| Creating keys                                      | `kms:CreateKey`, `kms:TagResource`, `kms:CreateAlias`                              |
| Signing                                            | `kms:GetPublicKey`, `kms:Sign`                                                     |
| Deleting keys                                      | `kms:DescribeKey`, `kms:ScheduleKeyDeletion`, `kms:ListAliases`, `kms:DeleteAlias` |

`kms:CreateAlias` is checked on both the key and the alias, so it needs `alias/<alias>/*` as a resource too. A key that could not be named after it was created is scheduled for deletion again, which also needs `kms:ScheduleKeyDeletion`. Keys the role may not describe are left out of key listings. ML-DSA keys need no other actions: signing with one reads its public key with `kms:GetPublicKey` to compute the μ it signs. Both requests name the key by its ARN, also when a label names it, so a policy condition on `kms:RequestAlias` doesn't match them.

#### Example

```yaml
feature:
  kms: true
```

<!--
## More configuration options

| Name                                                    | Description                                                       | Default value | Accepted values |
| ------------------------------------------------------- | ----------------------------------------------------------------- | ------------- | --------------- |
| `UNICORE__BASE_PATH`                                    | A base path can be set if needed.                                 | -             | string          |
| `UNICORE__CORS_ENABLED`                                 | Enable CORS (permissive). Only required for browser-based access. | `false`       | boolean         |
| `UNICORE__DID_METHODS__DID_WEB__ENABLED`                | Create and host a `did:web` DID document.                         | `false`       | boolean         |
| `UNICORE__SIGNING_ALGORITHMS_SUPPORTED__EDDSA__ENABLED` | Toggles the algorithm allowed for cryptographic operations.       | `true`        | boolean         |
| `UNICORE__EXTERNAL_SERVER_RESPONSE_TIMEOUT_MS`          | The timeout for external server responses (in milliseconds).      | `1000`        | integer         |
-->

<!-- TODO: How to document all other DID methods? -->
<!-- TODO: VP_FORMATS -->

<!--
## Secret Management

| Name                                           | Description                                       | Default value | Accepted values               |
| ---------------------------------------------- | ------------------------------------------------- | ------------- | ----------------------------- |
| `UNICORE__SECRET_MANAGER__STRONGHOLD_PATH`     | The path to the stronghold file.                  | -             | `/var/lib/unicore/stronghold` |
| `UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD` | The password to unlock the stronghold.            | -             | -                             |
| `UNICORE__SECRET_MANAGER__ISSUER_EDDSA_KEY_ID` | The key ID of the EDDSA (Ed25519) key to be used. | -             | -                             |
| `UNICORE__SECRET_MANAGER__ISSUER_ES256_KEY_ID` | The key ID of the ES256 key to be used.           | -             | -                             |
-->

## Look and Feel

:::info

Setting display values is currently not supported through environment variables. Please refer to `config.yaml`.

:::

<!-- TODO: DISPLAY_0_NAME: even configured through env vars? -->
