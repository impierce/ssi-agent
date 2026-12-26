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

UniCore serves its configuration at the `/v0/configuration` endpoint. Sensitive values are redacted: secrets are shown as `<REDACTED>`, and the username, the password and the query values of a URL as `REDACTED`. In case you're interested in all provisioned values, a `?provisioned=true` query parameter can be added to the URL.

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
produce a different `did:web` causes startup to fail. The check reads the `did:web` document of the identity context
in EventSourcingDB; at the first start after the update that moved the identity context there, there is none yet, so
do not change the public URL in that update. The persisted DID is the deployment identity;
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

### Event store _(removed)_

The `event_store` section (`UNICORE__EVENT_STORE__*`) is removed: every context runs on [EventSourcingDB](#eventsourcingdb).
UniCore refuses to start while the configuration file or the environment still sets it; see
[Removing the previous event store](../migration-guides/Removing%20the%20previous%20event%20store.md).

### EventSourcingDB

Every context runs on [EventSourcingDB](https://www.eventsourcingdb.io)
([ADR 0013](../adr/0013-architecturekit-and-eventsourcingdb-as-foundation.md)): one database holds the events of all of
them. This section is required: without it, UniCore does not start, and its error names the settings it needs. Neither
profile sets it.

UniCore is tested against EventSourcingDB 1.3.0 (image `thenativeweb/eventsourcingdb:1.3.0`). UniCore runs on the free
tier of EventSourcingDB for now, without a licence. Unlimited use requires a licence of EventSourcingDB. The free tier
is an evaluation licence, which, according to the vendor's documentation of its limits, allows at most 25,000 events;
EventSourcingDB logs it at start (`evaluation license has limited capacity`). Every context writes events, and all of
them count towards that one limit: what the holder receives, accepts and presents, the offers, credential requests and
status list entries of issuance, the requests, codes and tokens of the authorization server, the requests and responses
of verification, and every change of a template, a catalog, a key, the profile, a DID document, a service, a connection
or an event publisher. The migration guide of each context says how many events its requests write. See
[Running without a licence](#running-without-a-licence) for what happens at the limit.

| Environment variable                         | `config.yaml`                      |
| -------------------------------------------- | ---------------------------------- |
| `UNICORE__EVENTSOURCINGDB__URL`              | `eventsourcingdb.url`              |
| `UNICORE__EVENTSOURCINGDB__API_TOKEN`        | `eventsourcingdb.api_token`        |
| `UNICORE__EVENTSOURCINGDB__SOURCE`           | `eventsourcingdb.source`           |
| `UNICORE__EVENTSOURCINGDB__START_TIMEOUT_MS` | `eventsourcingdb.start_timeout_ms` |

#### Values

##### `url`

The base URL of EventSourcingDB's HTTP API. Required.

##### `api_token`

The API token of EventSourcingDB. Required. It is redacted in the [current
configuration](#inspecting-the-current-configuration) and in the log.

##### `source`

The source every event of every context is written with. Defaults to `public_url`.

##### `start_timeout_ms`

How long the start of one context may take, in milliseconds, until its read models have caught up with the events.
Defaults to `300000` (5 minutes). If a context has not caught up by then, UniCore does not start, and its error names
the context and this setting.

The contexts start one after another: holder, verification, library, issuance, authorization, identity, key
management (with the `kms` feature flag) and event publishing. Each has the whole time to itself, so the setting does
not bound the start of UniCore as a whole: the waits for the read models can add up to eight times the value, seven
times without key management, which is 40 or 35 minutes with the default. On top of that, UniCore waits up to
30 seconds for the credential configurations to follow the templates and then goes on in any case, and what the
identity context does at start to bring the profile and the documents in line with the configuration is not bounded
by the setting.

#### Behaviour

- At startup, each context registers the schemas of its event types, then rebuilds its read models in memory from all
  of its events. UniCore opens its port, and so serves requests and probes, only once every context has caught up (see
  [Monitoring](../deployment/monitoring.md#probes)). Startup takes longer as the events grow. UniCore does not start if
  EventSourcingDB cannot be reached or refuses a schema.
- The read models are kept in memory by each instance. An instance does not see what another one writes until its own
  read models have read it, so run one instance of UniCore against one EventSourcingDB.
- After a command, a request waits up to 5 seconds for the read models to show it, so that a query right after it
  sees it. If they do not, the command still succeeds, a warning is logged, and a query may not see it yet.
- While EventSourcingDB cannot be reached, a command fails with `500`
  ([`persistence#database-connection-error`](../problem-details/persistence.md#database-connection-error), or
  [`persistence#outcome-unknown`](../problem-details/persistence.md#outcome-unknown) if the connection broke during
  the write), the queries served from the read models answer from them as they were, and the read models try to
  reconnect with a delay of up to a minute, logging each attempt. `/readyz` keeps answering `200` meanwhile. Once the
  database is back, a command may wait the full 5 seconds until the read models have reconnected. Measured on
  2026-12-10, commands were written at once after the database was back, and the read models followed 0.9 seconds
  after it for an outage of up to 2 seconds, 1.9 seconds for one of 5 seconds, 4.9 for one of 10 and 10.9 for one of
  20: they try again 1, 3, 7, 15, 31, 63 and 123 seconds after the connection was lost, so after an outage of more
  than about a minute they follow at most 60 seconds after the database is back.
- No context's events of earlier versions, which kept them in the event store, are carried over to EventSourcingDB,
  and UniCore no longer opens the event store they stay in. What was received, issued, requested or set up at runtime
  before the update is no longer listed, and what the configuration describes is created anew at the first start
  after it. The guide of each context says what is lost and what to set up again:
  [holder](../migration-guides/Migrating%20the%20holder%20context%20to%20EventSourcingDB.md),
  [library](../migration-guides/Migrating%20the%20library%20context%20to%20EventSourcingDB.md),
  [key management](../migration-guides/Migrating%20the%20key%20management%20context%20to%20EventSourcingDB.md),
  [identity](../migration-guides/Migrating%20the%20identity%20context%20to%20EventSourcingDB.md),
  [authorization](../migration-guides/Migrating%20the%20authorization%20context%20to%20EventSourcingDB.md),
  [verification](../migration-guides/Migrating%20the%20verification%20context%20to%20EventSourcingDB.md),
  [issuance](../migration-guides/Migrating%20the%20issuance%20context%20to%20EventSourcingDB.md) and
  [event publishing](../migration-guides/Migrating%20event%20publishing%20to%20EventSourcingDB.md).
- At start, the identity context brings the profile in line with the first `display`, the documents with `did_methods`
  and `signing_algorithms_supported`, and maintains the services, deciding from its events: a start that finds nothing
  to change writes nothing. It also starts the hourly maintenance, the retry of signing keys that cannot be had and
  its projections; its integration events reach the publishers through the integration event stream.
- The routes answer as they did on the previous event store, with the exceptions listed in the repository:
  `model/BEHAVIOUR-CHANGES.md` for the holder, `model/<context>/BEHAVIOUR-CHANGES.md` for every other context. For the
  holder routes these are a few new problem types ([holder](../problem-details/holder.md),
  [persistence](../problem-details/persistence.md)); refusals of accepting an offer that has been rejected or
  completed, that offers several credential configurations, or one the issuer does not list; and refusals of a
  credential or presentation too large for an event of EventSourcingDB, 64 KiB, which means a credential of about
  40 KiB.

#### Running without a licence

UniCore runs on the free tier of EventSourcingDB for now. Unlimited use requires a licence of EventSourcingDB.

Measured on 2026-12-10 and 2026-12-11 against EventSourcingDB 1.3.0, without a licence:

- The database accepts 25,000 events in total, over all contexts. It refuses a further write, and a batch that would
  go beyond the limit as a whole; reads keep working. The schemas UniCore registers do not count. The limit does not
  reset, and the database offers no way to remove events.
- The database's health check, `GET /api/v2/system/health` with the API token, reports `store:eventCount`,
  `store:eventCapacity` and `license:remaining`. Without a licence, `license:remaining` counts down from the start
  of the database process: from 365 days on a data directory (`--data-directory`), from 48 hours on a temporary one
  (`--data-directory-temporary`). What the database does when it reaches zero was not tested.

What UniCore does at the limit, observed with UniCore on a database filled to 25,000 events, on 2026-12-11 for the
answers and log lines of a refused write and for the first start, on 2026-12-10 for the rest:

- A route that writes answers `500`. `POST /v0/create-new-template` and `POST /v0/credentials` answer with the problem
  type [`persistence#capacity-exceeded`](../problem-details/persistence.md#capacity-exceeded), the title
  `Capacity Exceeded` and the detail
  `The event capacity of the database is reached. The database accepts no further events.`; by the code, so does every
  other management route that writes. `POST /openid4vci/nonce` answers `500` with the problem type
  `https://httpstatuses.com/500` and the title `Internal Server Error`; by the code, so do the other protocol routes
  of the credential issuer and of the authorization server. A refused write is not tried again within the request.
- A write the database refuses because its licence is not valid (its code `license-invalid`) is answered in the same
  way, on the management routes with the problem type
  [`persistence#license-invalid`](../problem-details/persistence.md#license-invalid), the title `License Invalid` and
  the detail `The licence of the database is not valid. The database accepts no further events.`. This was tested
  against a server that answers with that code, not with a database.
- The routes that read answer `200` with what was written before the limit: `GET /v0/list-all-templates`,
  `GET /v0/get-template-by-id/<id>` and `GET /.well-known/openid-credential-issuer` did.
- `/readyz`, `/livez` and `/healthz` answer `200`. UniCore does not count events, and `/readyz` does not reflect the
  limit. Watch the health check of the database.
- Each refused command is logged once at `error`, as `Database accepts no further events`, with the ID of the
  aggregate, the operation, the cause (`cause="capacity-exceeded"`, or `cause="license-invalid"`) and the answer of
  the database. As for every `500`, the response is logged at `error` as `Request failed`, with the status, the
  problem type and the title. Nothing is logged when the limit is reached, by UniCore or by the database, and nothing
  at a start that has nothing to write.
- A first start writes events of its own: 11 with the defaults of the `development` profile, one of the issuance
  context, one of the authorization context and nine of the identity context.
- A UniCore that has started on the database before starts again on the full database, since its start finds nothing
  to change and writes nothing. It serves the routes that read, and every write is refused as above. If the credential
  configurations have to be brought in line with the templates, for example after an update of UniCore, they stay as
  they were, `Credential configurations do not follow the templates` is logged at `warn`, and the next start on a
  database that accepts events makes up for it (by the code; not observed).
- A UniCore that starts for the first time on a full database does not start. The process ends with exit code 1 at
  the first event its start has to write, with the message
  `Failed to prepare the server config of the issuance context: the database accepts no further events: the event capacity of the database is reached: transient failure: writing "/issuance/server-config/SERVER-CONFIG-001": The DB returned the error https://docs.eventsourcingdb.io/errors/capacity-exceeded with status 200 OK: capacity is exceeded: the events would take the store beyond the number of events its license permits`.
  On a database with room for exactly the 11 events of its first start, it starts, and every write after them is
  refused.

#### Operating the database

- The data directory of EventSourcingDB (`--data-directory`) holds everything UniCore stores in it: the events of
  every context, from which UniCore rebuilds its read models at every start.
- Keep the data directory in a volume, as the Compose files of the [quick start](../introduction/quick-start.md) and of
  [Migrating the holder context to EventSourcingDB](../migration-guides/Migrating%20the%20holder%20context%20to%20EventSourcingDB.md)
  do, and back it up. A data directory that is kept requires an API token of at least 32 characters.
- Restart UniCore after the data directory was emptied or replaced, so that it builds its read models from what the
  database holds.
- UniCore sends the API token with every request to EventSourcingDB. Reach EventSourcingDB over `https` wherever the
  connection leaves a network you trust; the `http` of the examples is for a container next to UniCore.

#### Example

```yaml
eventsourcingdb:
  url: http://eventsourcingdb:3000
  # api_token <== injected through `UNICORE__EVENTSOURCINGDB__API_TOKEN`
  source: https://unicore.example.org
```

For local development, EventSourcingDB runs in a container next to UniCore, for example:

```bash
docker run -d -p 3000:3000 -v eventsourcingdb:/var/lib/eventsourcingdb thenativeweb/eventsourcingdb:1.3.0 run \
  --api-token=change-me-local-dev-api-token-0123 --data-directory=/var/lib/eventsourcingdb \
  --http-enabled --https-enabled=false
```

with `UNICORE__EVENTSOURCINGDB__URL=http://localhost:3000` and
`UNICORE__EVENTSOURCINGDB__API_TOKEN=change-me-local-dev-api-token-0123`. A data directory that is kept requires an API
token of at least 32 characters. With `--data-directory-temporary` instead, the events are lost whenever
EventSourcingDB stops, while the read models of a running UniCore still hold them. `agent_application/docker/compose.yaml`
starts it with a volume, as above.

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


UniCore loads the KMS keys of the `did:web` document once, at startup, and doesn't ask their provider about them again while they sign. A key deleted or disabled in its provider still shows as available in `get-signing-keys` until the next signature with it fails. From then on, the configured key of its algorithm signs instead. An algorithm without a configured key, such as ML-DSA, has nothing to sign instead, so issuing fails with [Signing Key Failed](../problem-details/identity.md#signing-key-failed). Meanwhile UniCore asks the provider for the key again in the background, after 1 second and then twice as long each time, up to every 5 minutes, until the key signs again or turns out to be deleted. A key that couldn't be loaded at startup is retried the same way. Keys that sign are never asked about. This assumes a single UniCore instance per deployment: keys added, selected or removed through another instance aren't picked up.

The KMS records its key providers and keys in [EventSourcingDB](#eventsourcingdb), so the feature needs the
`eventsourcingdb` section. Updating from a release that kept them in the previous event
store: see [Migrating the key management context to EventSourcingDB](../migration-guides/Migrating%20the%20key%20management%20context%20to%20EventSourcingDB.md).

Progress:

- [x] Connect key providers, test the connection, and list the keys a provider may use
- [x] Generate keys in a provider
- [x] Sign credentials and presentations with provider keys, for `did:web`
- [x] Use provider keys in DID documents, for `did:web`
- [ ] Replace Stronghold as the secret manager

##### AWS KMS

| Environment variable        | `config.yaml`      | Default |
| --------------------------- | ------------------ | ------- |
| `UNICORE__DEPLOYMENT_ALIAS` | `deployment_alias` | none    |

The deployment alias names the deployment the instance belongs to, such as `eridani`. Keys created with it are tagged `unitrust-alias = <alias>`, and a key created with a label is named `alias/<alias>/<label>` instead of `alias/<label>`. An IAM policy can then limit each deployment to its own keys and aliases. It may only contain letters, digits, `_` and `-`, and can't be `aws`.

The IAM role or user UniCore runs as needs these actions:

| Used for                                          | Actions                                                                            |
| ------------------------------------------------- | ---------------------------------------------------------------------------------- |
| Testing the connection, listing and adopting keys | `kms:ListKeys`, `kms:DescribeKey`                                                  |
| Creating keys                                     | `kms:CreateKey`, `kms:TagResource`, `kms:CreateAlias`                              |
| Signing                                           | `kms:GetPublicKey`, `kms:Sign`                                                     |
| Deleting keys                                     | `kms:DescribeKey`, `kms:ScheduleKeyDeletion`, `kms:ListAliases`, `kms:DeleteAlias` |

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
