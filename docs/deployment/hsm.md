# HSM (PKCS#11)

With the [`kms` feature](../configuration/CONFIGURATION.md#key-management-system-kms), UniCore can keep its keys in a
hardware security module (HSM). Keys are generated in the HSM and sign there; the private keys never leave it.

UniCore talks to the HSM through PKCS#11, the interface every common HSM offers as a shared library of its vendor (the
_module_). UniCore isn't tied to a vendor and doesn't ship any vendor's module. See
[ADR 0013](../adr/0013-hsms-through-pkcs11-configured-by-the-deployment.md) for why.

> [!NOTE]
> Tested against the software tokens SoftHSM2 and Kryoptic. No hardware HSM has been tested yet.

## 1. The HSM

1. Create a token (some vendors say _partition_ or _slot_) for this deployment, with a label. UniCore can use every key
   on its token, so give each deployment its own.
2. Set the PIN of the token's user. UniCore needs no other role, and never the security officer's PIN.

## 2. The host: module and PIN

Make the vendor's module, and the client configuration it needs, available to UniCore, by mounting them or by building
an image on top of UniCore's. UniCore's image is based on Debian 13 (glibc), so the module must be built for a
compatible Linux and the right CPU architecture, and the libraries it depends on must be there too.

Put the PIN in a file, such as a mounted Kubernetes secret, and set:

| Environment variable           | `config.yaml`        | Value                                              |
| ------------------------------ | -------------------- | -------------------------------------------------- |
| `UNICORE__PKCS11__MODULE`      | `pkcs11.module`      | The path of the vendor's module                    |
| `UNICORE__PKCS11__TOKEN_LABEL` | `pkcs11.token_label` | The label of the token                             |
| `UNICORE__PKCS11__PIN_FILE`    | `pkcs11.pin_file`    | The file with the PIN of the token's user          |

Set all three or none. They can't be set through the API: a module is code that runs inside UniCore.

> [!WARNING]
> Only use a module you got from your HSM's vendor, and make it and the PIN file readable, not writable, for UniCore.

UniCore connects to the HSM on first use, so it starts without one. When the HSM refuses the PIN, UniCore doesn't try
it again until the file has another PIN or UniCore restarts, because a token locks after a few wrong PINs.

## 3. The operator: adding the provider

```http
POST /v0/add-key-provider
Content-Type: application/json

{ "providerType": "pkcs11", "name": "ACME HSM" }
```

Then check that UniCore can log in:

```http
POST /v0/test-key-provider-connection
Content-Type: application/json

{ "providerType": "pkcs11" }
```

When it can't, the response's `message` says why, such as a module that can't be loaded, a missing token or a refused
PIN.

## Keys

- Which algorithms a key can have depends on the module: `ES256` with `CKM_ECDSA`, `EdDSA` with `CKM_EDDSA`, and
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` with `CKM_ML_DSA`, the mechanism of PKCS#11 3.2. HSMs whose firmware offers
  ML-DSA only under a mechanism of their vendor can't be used for ML-DSA. `pkcs11-tool --module <module>
  --list-mechanisms` shows what a module has.
- EdDSA and ML-DSA keys sign the whole message in the HSM. Some HSMs limit its size, which large credentials, such as
  Open Badges with embedded images, can exceed. ES256 has no such limit, since only a hash is sent.
- A label becomes the key's label (`CKA_LABEL`) on the token. A key created without one gets its thumbprint as label.
- A key is recorded as `<label>#<thumbprint of its public key>`. When another key takes over the label, UniCore
  doesn't sign with it.
- A key that exists on the token, such as one made with the vendor's tools, is recorded with `adopt-key` and its label.
  Its private and public key objects both need the label, and no other key may have it.
- Listing a provider's keys shows the labels of the keys UniCore can sign with.
- Deleting a key with `delete-key` destroys it on the token at once. It can't be restored, other than from a backup of
  the HSM.
- UniCore keeps up to 4 sessions open and gives up on an operation after 30 seconds, or 120 seconds when creating a
  key.

## Trying it without an HSM

[SoftHSM2](https://github.com/softhsm/SoftHSMv2) keeps a token in files. It signs with ES256 and EdDSA:

```sh
sudo apt-get install softhsm2
mkdir -p /tmp/softhsm/tokens
echo 'directories.tokendir = /tmp/softhsm/tokens' > /tmp/softhsm/softhsm2.conf
export SOFTHSM2_CONF=/tmp/softhsm/softhsm2.conf
softhsm2-util --init-token --free --label unicore --so-pin 0102 --pin 1234
echo 1234 > /tmp/softhsm/pin

export UNICORE__FEATURE__KMS=true
export UNICORE__PKCS11__MODULE=/usr/lib/softhsm/libsofthsm2.so
export UNICORE__PKCS11__TOKEN_LABEL=unicore
export UNICORE__PKCS11__PIN_FILE=/tmp/softhsm/pin
```

For ML-DSA, use [Kryoptic](https://github.com/latchset/kryoptic), built with its `pqc` feature and OpenSSL 3.5 or later.

The provider's tests run against any such token:

```sh
PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=unicore PKCS11_PIN=1234 cargo test -p kms-pkcs11
```

With `PKCS11_EXPECT_ML_DSA=1` as well, `cargo test -p agent_application --test ml_dsa_credentials` issues a credential
signed with ML-DSA by a key on the token.
