//! The Signature Policies of the Key Management System, wired to the templates of the library and to the keys of the
//! issuer through their ports.

use agent_kms::policy::ports::{
    built_in_key_id, BuiltInKey, CredentialFormat, PolicyPorts, SigningReadiness, TemplateCatalog, TemplateInfo,
    TemplateLogo, TemplateStatus,
};
use agent_library::state::LibraryState;
use agent_library::template::aggregate::{issues_jwt_vc_json, Status};
use agent_library::template::views::TemplateView;
use agent_secret_manager::subject::{MethodKey, StorageKey, Subject};
use agent_shared::algorithm_policies::{Clock, POLICY_ALGORITHMS};
use agent_shared::config::{get_preferred_did_method, SupportedDidMethod};
use async_trait::async_trait;
use identity_kit::did::DidUrl;
use shared_kernel::authorization::QueryOperation;
use shared_kernel::cqrs_es::persist::PersistenceError;
use std::sync::Arc;

/// The ports of the policies of a running application: `clock`, the templates of `library` and the keys `issuer`
/// signs with.
pub(crate) fn policy_ports(clock: Clock, library: Arc<LibraryState>, issuer: Arc<Subject>) -> PolicyPorts {
    PolicyPorts {
        clock,
        templates: Arc::new(LibraryTemplates(library)),
        readiness: Arc::new(IssuerKeys(issuer)),
    }
}

/// The templates of the library, as the templates Signature Policies name.
struct LibraryTemplates(Arc<LibraryState>);

#[async_trait]
impl TemplateCatalog for LibraryTemplates {
    fn read_operation(&self) -> &'static str {
        TemplateView::OPERATION_NAME
    }

    async fn templates(&self) -> Result<Vec<TemplateInfo>, PersistenceError> {
        let templates = self.0.query.all_templates.load("all_templates").await?;

        Ok(templates
            .map(|view| view.templates.into_values())
            .into_iter()
            .flatten()
            .filter_map(|template| {
                let status = match template.status {
                    Status::Draft => TemplateStatus::Draft,
                    Status::Published => TemplateStatus::Published,
                    Status::Archived => TemplateStatus::Archived,
                    Status::Deleted => return None,
                };
                let format = if issues_jwt_vc_json(&template.data_model, &template.holder_type) {
                    CredentialFormat::JwtVcJson
                } else {
                    CredentialFormat::SdJwt
                };
                let logo = template
                    .display
                    .and_then(|display| display.logo)
                    .map(|logo| TemplateLogo {
                        uri: logo.uri,
                        alt_text: logo.alt_text,
                    });
                Some(TemplateInfo {
                    id: template.template_id,
                    title: template.title,
                    status,
                    format,
                    logo,
                })
            })
            .collect())
    }
}

/// The keys the issuer signs with: the configured issuer keys as the built-in keys, and the keys of its `did:web`
/// document as what makes a key of the Key Management System ready to sign credentials.
struct IssuerKeys(Arc<Subject>);

#[async_trait]
impl SigningReadiness for IssuerKeys {
    fn issuing_did_method(&self) -> SupportedDidMethod {
        get_preferred_did_method()
    }

    async fn built_in_keys(&self) -> Vec<BuiltInKey> {
        let did_method = self.issuing_did_method();
        let mut keys = Vec::new();
        for algorithm in POLICY_ALGORITHMS {
            // The issuer is configured with a key for some algorithms only.
            let Ok(signer) = self.0.issuer_signer(algorithm).await else {
                continue;
            };
            let verification_method = self
                .0
                .get_verification_method_id(StorageKey::new(did_method, algorithm))
                .await;
            keys.push(BuiltInKey {
                id: built_in_key_id(algorithm),
                algorithm,
                public_key: Some(signer.public_jwk().clone()),
                obstacle: verification_method
                    .is_none()
                    .then(|| format!("The `{did_method}` issuer has no verification method for {algorithm}")),
                verification_method: verification_method.map(|method| method.to_string()),
            });
        }
        keys
    }

    async fn obstacle(&self, verification_method: &str) -> Option<String> {
        let did_method = self.issuing_did_method();
        if did_method != SupportedDidMethod::Web {
            return Some(format!(
                "It signs for the `did:web` issuer, and credentials are issued with `{did_method}`"
            ));
        }
        let Ok(method) = verification_method.parse::<DidUrl>() else {
            return Some(format!("`{verification_method}` isn't a verification method"));
        };

        match self.0.method_key(&method).await {
            Some(MethodKey::Available(_)) => None,
            Some(MethodKey::Unavailable(reason) | MethodKey::Gone(reason)) => {
                Some(format!("Its key can't sign for `{method}`: {reason}"))
            }
            None => Some(format!("Its key isn't loaded for `{method}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_library::library_state;
    use agent_library::template::aggregate::{DataModel, Display, HolderType, Logo};
    use agent_library::template::views::all_templates::AllTemplatesView;
    use agent_store::in_memory::InMemory;
    use identity_kit::jose::JwsAlgorithm;
    use identity_kit::keys::{InMemoryKeyStore, KeySigner, KeySpec, KeyStore, KeyType};
    use shared_kernel::cqrs_es::persist::ViewContext;
    use shared_kernel::event_bus::EventBusHandle;

    fn template(id: &str, title: &str, status: Status) -> TemplateView {
        TemplateView {
            template_id: id.to_string(),
            title: title.to_string(),
            status,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn every_template_but_a_deleted_one_is_known_with_its_format_and_logo() {
        let library = Arc::new(library_state(&InMemory, &EventBusHandle::default(), vec![]).await);
        let view = AllTemplatesView {
            templates: [
                template("draft", "Draft", Status::Draft),
                TemplateView {
                    display: Some(Display {
                        name: "Published".to_string(),
                        logo: Some(Logo {
                            uri: "https://issuer.example/logo.png".to_string(),
                            alt_text: Some("Logo".to_string()),
                        }),
                    }),
                    ..template("published", "Published", Status::Published)
                },
                template("archived", "Archived", Status::Archived),
                template("deleted", "Deleted", Status::Deleted),
                TemplateView {
                    data_model: DataModel::W3CVcDataModelV1_1,
                    ..template("vc1", "VC 1.1", Status::Published)
                },
                TemplateView {
                    holder_type: HolderType::Organization,
                    ..template("organization", "Organization", Status::Published)
                },
            ]
            .into_iter()
            .map(|template| (template.template_id.clone(), template))
            .collect(),
        };
        library
            .query
            .all_templates
            .update_view(view, ViewContext::new("all_templates".to_string(), 0))
            .await
            .unwrap();

        let templates = LibraryTemplates(library).templates().await.unwrap();

        assert_eq!(
            templates,
            [
                TemplateInfo {
                    id: "draft".to_string(),
                    title: "Draft".to_string(),
                    status: TemplateStatus::Draft,
                    format: CredentialFormat::SdJwt,
                    logo: None,
                },
                TemplateInfo {
                    id: "published".to_string(),
                    title: "Published".to_string(),
                    status: TemplateStatus::Published,
                    format: CredentialFormat::SdJwt,
                    logo: Some(TemplateLogo {
                        uri: "https://issuer.example/logo.png".to_string(),
                        alt_text: Some("Logo".to_string()),
                    }),
                },
                TemplateInfo {
                    id: "archived".to_string(),
                    title: "Archived".to_string(),
                    status: TemplateStatus::Archived,
                    format: CredentialFormat::SdJwt,
                    logo: None,
                },
                TemplateInfo {
                    id: "vc1".to_string(),
                    title: "VC 1.1".to_string(),
                    status: TemplateStatus::Published,
                    format: CredentialFormat::JwtVcJson,
                    logo: None,
                },
                TemplateInfo {
                    id: "organization".to_string(),
                    title: "Organization".to_string(),
                    status: TemplateStatus::Published,
                    format: CredentialFormat::JwtVcJson,
                    logo: None,
                },
            ]
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_configured_issuer_keys_are_the_built_in_keys() {
        let issuer = IssuerKeys(Arc::new(Subject::test_subject().await));
        let preferred = |did_method| {
            agent_shared::config::set_config().set_preferred_did_method(did_method);
        };
        let configured = get_preferred_did_method();

        // The test issuer has no `did:web` document.
        preferred(SupportedDidMethod::Web);
        let without_document = issuer.built_in_keys().await;
        preferred(SupportedDidMethod::Key);
        let keys = issuer.built_in_keys().await;
        preferred(configured);

        assert_eq!(
            without_document
                .iter()
                .map(|key| key.obstacle.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("The `did:web` issuer has no verification method for ES256"),
                Some("The `did:web` issuer has no verification method for EdDSA")
            ]
        );

        let listed: Vec<_> = keys
            .iter()
            .map(|key| (key.id.as_str(), key.algorithm, key.obstacle.clone()))
            .collect();
        assert_eq!(
            listed,
            [
                ("built-in-es256", JwsAlgorithm::ES256, None),
                ("built-in-eddsa", JwsAlgorithm::EdDSA, None)
            ]
        );
        assert!(keys
            .iter()
            .all(|key| key.public_key.is_some() && key.verification_method.is_some()));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_key_of_the_did_web_document_is_ready_when_it_is_loaded_and_credentials_are_issued_with_did_web() {
        let issuer = Arc::new(Subject::test_subject().await);
        let keys = IssuerKeys(issuer.clone());
        let method: DidUrl = "did:web:issuer.example#ml-dsa".parse().unwrap();
        let obstacle = || keys.obstacle(method.as_str());
        let preferred = |did_method| {
            agent_shared::config::set_config().set_preferred_did_method(did_method);
        };
        let configured = get_preferred_did_method();
        preferred(SupportedDidMethod::Web);

        assert_eq!(
            obstacle().await.unwrap(),
            "Its key isn't loaded for `did:web:issuer.example#ml-dsa`"
        );

        issuer
            .set_method_key(method.clone(), MethodKey::Gone("it was deleted".to_string()))
            .await;
        assert_eq!(
            obstacle().await.unwrap(),
            "Its key can't sign for `did:web:issuer.example#ml-dsa`: it was deleted"
        );

        let store: Arc<dyn KeyStore> = Arc::new(InMemoryKeyStore::new());
        let key = store
            .generate(KeySpec::new(
                KeyType::for_algorithm(JwsAlgorithm::MlDsa65).unwrap(),
                JwsAlgorithm::MlDsa65,
            ))
            .await
            .unwrap();
        let signer = KeySigner::new(store, key, JwsAlgorithm::MlDsa65).await.unwrap();
        issuer
            .set_method_key(method.clone(), MethodKey::Available(Box::new(signer)))
            .await;
        assert_eq!(obstacle().await, None);

        preferred(SupportedDidMethod::Key);
        assert_eq!(
            obstacle().await.unwrap(),
            "It signs for the `did:web` issuer, and credentials are issued with `did:key`"
        );
        preferred(configured);
    }
}
