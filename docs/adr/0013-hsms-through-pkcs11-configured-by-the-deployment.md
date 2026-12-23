# ADR 0013: HSMs through PKCS#11, Configured by the Deployment

**Status**: Accepted  
**Date**: 2026-12-22  
**Context**: The `pkcs11` key provider of the Key Management System.

---

## Context

Customers want to keep signing keys in their own HSM, next to the cloud key providers AWS KMS and STACKIT KMS. HSM
vendors offer proprietary REST or SDK interfaces and, with few exceptions, a PKCS#11 module: a shared library with a
standard C interface. PKCS#11 3.2 also standardizes ML-DSA.

A module is native code that runs inside UniCore's process, and a token is unlocked with a PIN that locks it after a few
wrong tries.

## Decision

- **One generic provider**, `pkcs11`, for every HSM, on top of identity-kit's `Pkcs11KeyStore`.
- **Deployment configuration only**: module path, token label and PIN file are set through environment variables or
  `config.yaml`. The provider is added through the API without settings, as `aws_kms_ambient` is. A module path taken
  from the API would let whoever may add a provider run code in UniCore.
- **PIN from a file**, read when connecting, never logged, stored or put in an event. A refused PIN isn't tried again
  until the file has another one.
- **Standard mechanisms only**: ML-DSA is used where the module has `CKM_ML_DSA`, not through vendor mechanisms.
- **Key ids pin the key**: PKCS#11 names keys by a label that can move to another key, so a key is recorded as
  `<label>#<RFC 7638 thumbprint>` and checked against it on every use.
- **Bounded calls**: a call into a module can't be cancelled. Each operation has a deadline, and at most as many calls
  run as there are sessions, so an HSM that hangs can't use up UniCore's threads.

## Considered Options

1. **A vendor's REST or SDK interface** (Utimaco, Thales, Securosys and others): no native code in the process, but one
   adapter per vendor. Rejected as a first step; an adapter for one vendor can still be added as its own provider type.
2. **KMIP**: a network protocol without native code, but few HSMs offer it for signing, and ML-DSA support is rare.
   Rejected.
3. **The module in a separate process** (such as `p11-kit` remoting): isolates vendor code and crashes, at the cost of
   another component to run. Not needed for a first version, and possible later without changing the provider, since
   `p11-kit`'s client is a PKCS#11 module itself.

## Consequences

- An instance uses one token. Several tokens need another way to configure them.
- A module that crashes takes UniCore down with it.
- The operator of the deployment has to provide the vendor's module for UniCore's image.
- HSMs that offer ML-DSA only through vendor mechanisms can only be used with ES256 and EdDSA until their firmware
  supports PKCS#11 3.2.
