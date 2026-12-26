## Connection Not Found

This error occurs when a request references a connection_id which does not match existing connections in the system. The specified `connection_id` may have been deleted, never created, or is incorrect.

## Credential Issuer Metadata Fetch Failed

This error occurs when the system is unable to retrieve credential issuer metadata from the connection's `/.well-known/openid-credential-issuer` endpoint. This may be caused by the remote server being unreachable, the URL being incorrect, the endpoint not returning a valid metadata response, or the request being refused by the outbound policy that applies to every fetch of a connection: the host must resolve only to addresses that may be reached (public addresses over `https`; local network addresses only where the deployment allows them), redirects are not followed, the request is limited to 30 seconds and the response to 1 MiB. The message names the step that failed. It is returned with status `502 Bad Gateway`.

## Missing Domain

This error should not occur as the domain is required to create a connection.
This error indicates that a connection is missing a required `domain` value. The domain is necessary for establishing and verifying the connection, and without it the operation cannot proceed.

## Opaque Origin

This error occurs when an origin supplied to `add-linked-domains` or `remove-linked-domains` has no host at all, such as a `data:` URL. A linked domain must identify a public host. It is returned with status `400 Bad Request` and the title `Opaque Origin Not Supported`.

## Invalid Host

This error occurs when an origin supplied to `add-linked-domains` or `remove-linked-domains` is an IP address. Domain linkage requires a domain name, not an IP address. It is returned with status `400 Bad Request` and the title `Host Must Be A Domain Name`.

## Invalid Origin

This error occurs when an origin supplied to `add-linked-domains` or `remove-linked-domains` could not be parsed as a bare host (e.g. `example.org`) or a full origin (e.g. `https://example.org`). A single invalid entry rejects the whole request. It is returned with status `400 Bad Request` and the title `Invalid Domain Or Origin`.

## No Origins

This error occurs when `add-linked-domains` or `remove-linked-domains` is called with an empty `origins` array. At least one origin is required; there is no request that links or unlinks nothing. It is returned with status `400 Bad Request` and the title `No Origins Given`.

## No Linked DIDs

This error occurs when `add-linked-domains` or `remove-linked-domains` would leave the linked domains without a Domain Linkage Credential, such as when no DID document has a verification method to sign one with. It is returned with status `400 Bad Request` and the title `No eligible signing DID`. Nothing is changed.

## Empty Presentation IDs

This error occurs when `add-linked-verifiable-presentations` or `remove-linked-verifiable-presentations` is called with an empty `presentationIds` array. At least one presentation ID is required. It is returned with status `422 Unprocessable Entity`.

## Presentation Not Found

This error occurs when `add-linked-verifiable-presentations` names a presentation that this instance does not hold or has not signed. The message names the presentation. It is returned with status `422 Unprocessable Entity`, and no presentation of the request is published.

## Presentation Invalid

This error occurs when `add-linked-verifiable-presentations` names a presentation that cannot be published: its holder is not the DID of an enabled DID document of this instance that can publish services, its signature cannot be verified with the keys of that document, it contains no credentials, or its holder is not the subject of every credential in it. The message names the presentation and the reason. It is returned with status `422 Unprocessable Entity`, and no presentation of the request is published.

## Service Not Found

This error occurs when a change of the linked domains needs their service and it does not exist: when the Domain Linkage Credentials are renewed while no domain is linked, or when `remove-linked-domains` finds linked domains without their credentials. It is returned with status `404 Not Found`. `GET /v0/services/{service_id}` answers `404` without a problem type for a service that does not exist.

## Service Already Exists

This error occurs when a service is created under the ID of a service that exists. It is returned with status `409 Conflict`. The services of UniCore have fixed IDs, and `add-linked-domains` and `add-linked-verifiable-presentations` change them, so it does not happen through the HTTP API.

## Service Operation Failed

This error occurs when a change of the linked domains or of the published presentations fails for a reason without a problem type of its own, such as a verification method that names no algorithm UniCore signs with, a Domain Linkage Credential that cannot be built or serialized, or a service entry that cannot be built. The message names the reason. It is returned with status `500 Internal Server Error`, and nothing is changed.

## Signing Key Failed

This error occurs when a key of your organisation's DID document can't sign, such as when its key provider can't be reached or the key was disabled in or deleted from it. The message names the verification method and the key. UniCore doesn't check keys in their provider before they sign, so until a signature fails like this one, `get-signing-keys` shows a deleted or disabled key as available, without a `problem`. After the failure, `get-signing-keys` shows the key's `problem`, the configured key of its algorithm signs instead of it, and UniCore retries the key in the background until it signs again. To stop using the key, select another key with `select-signing-key`, or the configured one with `deselect-signing-key`. An algorithm without a configured key, such as ML-DSA, has no key to sign instead: issuing credentials of that algorithm fails with this error until its key signs again. Domain linkage signs with every key of the document, so a key that can't sign stops it until the key is removed with `remove-key-from-document`.

## Not An Added Key

This error occurs when `remove-key-from-document` names a verification method that wasn't added with `add-key-to-document`, such as one of the configured keys.

## Selected Signing Key

This error occurs when `remove-key-from-document` names the key selected to sign for its algorithm. Removing it would leave the algorithm without the key it signs with. Select another key with `select-signing-key`, or the configured one with `deselect-signing-key`, then remove it.

## Key Unusable

This error occurs when `add-key-to-document` names a key that exists, but that this instance can't sign with, such as one whose key provider it has no adapter for, or whose provider can't sign with the algorithm the key was created for. The message names the key and the reason. Trying again gives the same answer: add a key this instance can sign with instead.

## Key Unavailable

This error occurs when `add-key-to-document` names a key that can't be had right now, such as when its key provider doesn't answer or the key's record can't be read. The message names the key and the reason. Nothing was added; try again later.

## Documents Not Synchronized

This error occurs when `add-linked-domains`, `remove-linked-domains`, `add-linked-verifiable-presentations` or `remove-linked-verifiable-presentations` was carried out, but the DID documents could not be brought in line with it afterwards, such as when the database failed meanwhile. It is returned with status `500 Internal Server Error`, and the change is kept: repeating the request changes nothing. The DID documents are brought in line by the next change of the services or by the hourly maintenance. A change after which a DID document would be too large is refused before it is carried out instead (see Document Too Large).

## Profile Not Found

This error occurs when `PATCH /v0/profile` is called before the profile exists. UniCore creates the profile when it starts, so this does not happen in a running instance.

## Profile Already Created

This error occurs when the profile is created a second time. UniCore creates the profile once, when it starts for the first time; it does not happen through the HTTP API.

## Profile Too Large

This error occurs when a change would make the profile too large to be kept: each change of the profile is stored as an event, and an event takes at most 64 KiB. A logo embedded as a `data:` URI is the usual cause. The field that is too large is not changed. `PATCH /v0/profile` changes its fields one after another, in the order display name, description, logo, country, and stops at the first that is refused: the fields before it are changed, those after it are not. Refer to a logo by its URL instead of embedding it.

## Connection Already Exists

This error occurs when a connection is added under the ID of a connection that was added before, removed or not. The HTTP API generates the ID of every connection it adds, so it does not happen through it.

## Pending Changes Without DIDs

This error occurs when `accept-pending-changes` names a connection whose pending changes name no DIDs. No sync records such changes, so it does not happen with connections UniCore recorded.

## Connection Too Large

This error occurs when adding or syncing a connection would record more than an event can hold: the connection is stored with what the issuer's DIDs link, every linked presentation with its credentials, and an event takes at most 64 KiB. Credentials that embed images, such as Open Badges, are the usual cause. Nothing is changed.

## Document Already Created

This error occurs when a DID document is created a second time. UniCore creates each document once, when it starts; it does not happen through the HTTP API.

## Document Too Large

This error occurs when a change would make a DID document too large to be kept: every change of a document is stored as an event with the whole DID document, and an event takes at most 64 KiB. Very many added keys, linked domains or published presentations are the usual cause. `add-key-to-document` answers it for the document itself; `add-linked-domains` and `add-linked-verifiable-presentations` answer it when a DID document could not take the service entry that the change leads to. Nothing is changed. Remove linked domains, published presentations or added keys to make room.

## Service Too Large

This error occurs when linking domains, or renewing their Domain Linkage Credentials, would make the service of the linked domains too large to be kept: it holds a credential per linked domain and verification method, and an event takes at most 64 KiB. About 35 linked domains with the two configured keys of a `did:web` document reach it. Nothing is changed. It also occurs when the presentation IDs to publish or withdraw would not fit an event.
