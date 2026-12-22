use kms_pkcs11::Pkcs11KeyProvider;
use std::{io::Write as _, path::PathBuf};
use tempfile::NamedTempFile;

/// A provider for the token `PKCS11_TOKEN_LABEL` of the PKCS#11 module `PKCS11_MODULE`, such as `SoftHSM2` or Kryoptic,
/// with the file its PIN `PKCS11_PIN` is in. `None` without `PKCS11_MODULE`, so that the tests pass without doing
/// anything. See `docs/deployment/hsm.md` for how to set up a token.
pub fn setup() -> Option<(Pkcs11KeyProvider, NamedTempFile)> {
    let Ok(module) = std::env::var("PKCS11_MODULE") else {
        eprintln!("PKCS11_MODULE is not set; skipping the PKCS#11 tests");
        return None;
    };
    let label = std::env::var("PKCS11_TOKEN_LABEL").expect("PKCS11_TOKEN_LABEL is set");
    let mut pin_file = NamedTempFile::new().unwrap();
    writeln!(pin_file, "{}", std::env::var("PKCS11_PIN").expect("PKCS11_PIN is set")).unwrap();
    let provider = Pkcs11KeyProvider::new(PathBuf::from(module), label, pin_file.path().to_path_buf());
    Some((provider, pin_file))
}
