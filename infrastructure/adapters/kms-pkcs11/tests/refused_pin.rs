//! In its own process, since a PKCS#11 login is the whole process's: a token that is logged in to doesn't check a PIN.

mod common;

use agent_kms::adapter::KeyProviderAdapter as _;
use common::setup;

/// Uses up only one of the token's tries: the second connection test must not reach the token.
#[tokio::test]
async fn tries_a_refused_pin_again_only_once_the_file_has_another() {
    let Some((provider, pin_file)) = setup() else { return };
    let pin = std::fs::read(pin_file.path()).unwrap();
    std::fs::write(pin_file.path(), "not-the-pin").unwrap();

    let first = provider.test_connection().await.unwrap_err().to_string();
    let second = provider.test_connection().await.unwrap_err().to_string();
    std::fs::write(pin_file.path(), &pin).unwrap();
    let third = provider.test_connection().await;

    assert!(first.starts_with("The HSM refused the PIN in "), "{first}");
    assert_eq!(second, first);
    assert!(third.is_ok(), "{third:?}");
}
