//! The provider against a real PKCS#11 module, see [`common::setup`].

mod common;

use agent_kms::adapter::KeyProviderAdapter;
use common::setup;
use identity_kit::jose::{DefaultVerifier, JwsAlgorithm, JwsVerifier as _, KeyType};
use identity_kit::keys::{testsuite, KeyId, KeySpec, KeyStore, KeyStoreError};
use kms_pkcs11::Pkcs11KeyProvider;

fn es256(label: &str) -> KeySpec {
    KeySpec::new(KeyType::P256, JwsAlgorithm::ES256).with_label(label)
}

async fn remove(provider: &Pkcs11KeyProvider, label: &str) {
    match provider.delete(&KeyId::new(label)).await {
        Ok(()) | Err(KeyStoreError::NotFound(_)) => {}
        Err(error) => panic!("{error}"),
    }
}

#[tokio::test]
async fn passes_the_key_store_suite() {
    let Some((provider, _pin_file)) = setup() else { return };
    provider.test_connection().await.unwrap();
    remove(&provider, "identity-kit-testsuite-eddsa").await;

    testsuite::run(&provider).await;
}

#[tokio::test]
async fn signs_with_every_algorithm_of_the_token() {
    let Some((provider, _pin_file)) = setup() else { return };
    provider.test_connection().await.unwrap();
    // More than the 4096 bytes AWS KMS takes, as credentials with embedded images are.
    let message = vec![7; 100_000];

    for algorithm in provider.capabilities().algorithms {
        let spec = KeySpec::new(KeyType::for_algorithm(algorithm).unwrap(), algorithm);
        let key = provider.create_key(spec).await.unwrap();
        let signature = provider.sign(&key, algorithm, &message).await.unwrap();
        let public_key = provider.public_jwk(&key).await.unwrap();
        provider.delete(&key).await.unwrap();

        let verified = DefaultVerifier.verify(algorithm, &message, &signature, &public_key);
        assert!(verified.is_ok(), "{algorithm}: {verified:?}");
    }
}

#[tokio::test]
async fn does_not_sign_with_another_key_that_took_over_the_label() {
    let Some((provider, _pin_file)) = setup() else { return };
    remove(&provider, "taken-over").await;
    let recorded = provider.create_key(es256("taken-over")).await.unwrap();
    remove(&provider, "taken-over").await;
    let other = provider.create_key(es256("taken-over")).await.unwrap();

    let signature = provider.sign(&recorded, JwsAlgorithm::ES256, b"x").await;
    let exists = provider.exists(&recorded).await;
    let deletion = provider.delete(&recorded).await;

    let found = provider.find_key("taken-over").await;
    remove(&provider, "taken-over").await;
    assert!(
        matches!(&signature, Err(KeyStoreError::NotFound(key)) if *key == recorded),
        "{signature:?}"
    );
    assert!(!exists.unwrap());
    assert!(matches!(deletion, Err(KeyStoreError::NotFound(_))), "{deletion:?}");
    assert_eq!(found.unwrap(), Some(other));
}

#[tokio::test]
async fn finds_and_lists_a_key_by_its_label() {
    let Some((provider, _pin_file)) = setup() else { return };
    remove(&provider, "Issuer key #1").await;
    let key = provider.create_key(es256("Issuer key #1")).await.unwrap();

    let found = provider.find_key("Issuer key #1").await;
    let missing = provider.find_key("Issuer key #2").await;
    let listed = provider.list_keys().await;

    remove(&provider, "Issuer key #1").await;
    assert_eq!(found.unwrap(), Some(key));
    assert_eq!(missing.unwrap(), None);
    assert!(listed.unwrap().keys.iter().any(|key| key.id == "Issuer key #1"));
}

#[tokio::test]
async fn does_not_give_a_label_twice() {
    let Some((provider, _pin_file)) = setup() else { return };
    remove(&provider, "twice").await;
    provider.create_key(es256("twice")).await.unwrap();

    let second = provider.create_key(es256("twice")).await;

    remove(&provider, "twice").await;
    assert!(matches!(second, Err(KeyStoreError::AlreadyExists(_))), "{second:?}");
}
