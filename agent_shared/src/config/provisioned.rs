use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{info, warn};

static LEGACY_DOMAIN_LINKAGE_SETTING: AtomicBool = AtomicBool::new(false);
static LEGACY_EVENT_PUBLISHERS_SETTING: AtomicBool = AtomicBool::new(false);

pub fn warn_deprecated_settings() {
    if LEGACY_DOMAIN_LINKAGE_SETTING.load(Ordering::Relaxed) {
        warn!("domain_linkage_enabled is deprecated and ignored; manage domain linkage through the API");
    }
    if LEGACY_EVENT_PUBLISHERS_SETTING.load(Ordering::Relaxed) {
        warn!("event_publishers is deprecated and ignored; manage event publishers through the API");
    }
}

fn has_legacy_event_publishers_setting(config: &config::Config) -> bool {
    config.get::<config::Value>("event_publishers").is_ok()
        || std::env::vars_os().any(|(key, _)| {
            key.to_str().is_some_and(|key| {
                let upper = key.to_ascii_uppercase();
                upper == "UNICORE__EVENT_PUBLISHERS" || upper.starts_with("UNICORE__EVENT_PUBLISHERS__")
            })
        })
}

/// The migration guide an operator follows to remove the `event_store` section, by its title and where it is, since a
/// deployment has no checkout of the repository.
const EVENT_STORE_MIGRATION_GUIDE: &str =
    "the migration guide 'Removing the previous event store' (`docs/migration-guides` of the UniCore repository)";

/// Whether the configuration file or the environment sets the removed `event_store` section, or any of its settings.
fn has_removed_event_store_setting(config: &config::Config) -> bool {
    config.get::<config::Value>("event_store").is_ok()
        || std::env::vars_os().any(|(key, _)| {
            key.to_str().is_some_and(|key| {
                let upper = key.to_ascii_uppercase();
                upper == "UNICORE__EVENT_STORE" || upper.starts_with("UNICORE__EVENT_STORE__")
            })
        })
}

/// Refuses a configuration that still sets the `event_store` section: every context runs on EventSourcingDB, the
/// previous event store is no longer opened, and a deployment that names it has not been through the migration guide.
fn refuse_removed_settings(config: &config::Config) -> Result<(), config::ConfigError> {
    if has_removed_event_store_setting(config) {
        return Err(config::ConfigError::Message(format!(
            "The `event_store` section (`UNICORE__EVENT_STORE__*`) is no longer supported: every context runs on \
             EventSourcingDB (`eventsourcingdb`), and the previous event store is not opened any more. Remove the \
             section from the configuration file and the environment; see {EVENT_STORE_MIGRATION_GUIDE}"
        )));
    }
    Ok(())
}

fn record_deprecated_settings(config: &config::Config) {
    if config.get::<config::Value>("domain_linkage_enabled").is_ok() {
        LEGACY_DOMAIN_LINKAGE_SETTING.store(true, Ordering::Relaxed);
    }
    if has_legacy_event_publishers_setting(config) {
        LEGACY_EVENT_PUBLISHERS_SETTING.store(true, Ordering::Relaxed);
    }
}

/// Loads provisioned configuration from a yaml file and environment variables.
pub fn load_provisioned_config() -> Result<config::Config, config::ConfigError> {
    let mut builder = config::Config::builder();

    let config_file_path_str = std::env::var("UNICORE__CONFIG_FILE").unwrap_or_else(|_| {
        if cfg!(feature = "test_utils") {
            // Uses compile-time CARGO_MANIFEST_DIR to ensure tests locate test.config.yaml
            // regardless of the working directory across workspaces.
            // See `docs/adr/0003-hermetic-test-architecture-and-config-decoupling.md` for context.
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/test.config.yaml").to_string()
        } else {
            "./config.yaml".to_string()
        }
    });

    let config_file_path = std::path::Path::new(&config_file_path_str);

    if config_file_path.exists() {
        builder = builder.add_source(config::File::with_name(&config_file_path_str));
        println!("Loaded config file: `{}`", config_file_path.display());
        info!("Loaded config file: `{}`", config_file_path.display());
    } else {
        println!("Config file not found: `{}`", config_file_path.display());
        warn!("Config file not found: `{}`", config_file_path.display());
    }

    #[cfg(feature = "test_utils")]
    {
        let config = temp_env::with_vars(
            [(
                "UNICORE__SECRET_MANAGER__STRONGHOLD_PASSWORD",
                Some("VNvRtH4tKyWwvJDpL6Vuc2aoLiKAecGQ"),
            )],
            || {
                builder
                    .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
                    .build()
            },
        )?;

        refuse_removed_settings(&config)?;
        record_deprecated_settings(&config);
        Ok(config)
    }
    #[cfg(not(feature = "test_utils"))]
    {
        // Load the appropriate .env file
        dotenvy::dotenv().ok();

        let config = builder
            .add_source(config::Environment::with_prefix("UNICORE").separator("__"))
            .build()?;

        refuse_removed_settings(&config)?;
        record_deprecated_settings(&config);
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    #[serial]
    fn refuses_the_removed_event_store_section_from_yaml_and_env() {
        let empty = config::Config::builder().build().unwrap();
        assert!(refuse_removed_settings(&empty).is_ok());

        let yaml_with_event_store = config::Config::builder()
            .add_source(config::File::from_str(
                "event_store:\n  type: postgres\n  connection_string: postgresql://user:secret@db/unicore\n",
                config::FileFormat::Yaml,
            ))
            .build()
            .unwrap();
        let error = refuse_removed_settings(&yaml_with_event_store).unwrap_err().to_string();
        assert!(
            error.ends_with(
                "see the migration guide 'Removing the previous event store' (`docs/migration-guides` of the UniCore \
                 repository)"
            ),
            "{error}"
        );
        assert!(!error.contains("secret"), "{error}");

        // An empty or null section counts, and so does the key in any letter case, since `config` lowercases keys.
        for yaml in [
            "event_store: ~\n",
            "event_store:\n",
            "event_store: {}\n",
            "Event_Store:\n  type: mongodb\n",
            "EVENT_STORE:\n  type: mongodb\n",
        ] {
            let config = config::Config::builder()
                .add_source(config::File::from_str(yaml, config::FileFormat::Yaml))
                .build()
                .unwrap();
            assert!(refuse_removed_settings(&config).is_err(), "{yaml}");
        }

        for (key, value) in [
            ("UNICORE__EVENT_STORE__TYPE", "mongodb"),
            (
                "UNICORE__EVENT_STORE__CONNECTION_STRING",
                "mongodb://user:secret@db/unicore",
            ),
            ("unicore__event_store__type", "in_memory"),
        ] {
            temp_env::with_var(key, Some(value), || {
                assert!(refuse_removed_settings(&empty).is_err(), "{key}");
            });
        }

        // Unrelated keys sharing the prefix without the `__` hierarchy separator are not the section.
        temp_env::with_var("UNICORE__EVENT_STORE_TYPE", Some("mongodb"), || {
            assert!(refuse_removed_settings(&empty).is_ok());
        });

        // Loading the provisioned configuration refuses it.
        temp_env::with_var("UNICORE__EVENT_STORE__TYPE", Some("postgres"), || {
            let error = load_provisioned_config().unwrap_err().to_string();
            assert!(error.contains(EVENT_STORE_MIGRATION_GUIDE), "{error}");
        });
    }

    #[test]
    #[serial]
    fn detects_legacy_event_publishers_from_yaml_and_env() {
        let empty = config::Config::builder().build().unwrap();
        assert!(!has_legacy_event_publishers_setting(&empty));

        let yaml_with_legacy = config::Config::builder()
            .add_source(config::File::from_str(
                "event_publishers:\n  http:\n    target_url: https://secret-token@example.test\n",
                config::FileFormat::Yaml,
            ))
            .build()
            .unwrap();
        assert!(has_legacy_event_publishers_setting(&yaml_with_legacy));

        temp_env::with_var(
            "UNICORE__EVENT_PUBLISHERS__HTTP__TARGET_URL",
            Some("https://secret-token@example.test"),
            || {
                assert!(has_legacy_event_publishers_setting(&empty));
            },
        );

        temp_env::with_var("UNICORE__EVENT_PUBLISHERS", Some("secret-token"), || {
            assert!(has_legacy_event_publishers_setting(&empty));
        });

        temp_env::with_var("unicore__event_publishers__nats__enabled", Some("true"), || {
            assert!(has_legacy_event_publishers_setting(&empty));
        });

        // Unrelated keys sharing the prefix without the `__` hierarchy separator must not match.
        temp_env::with_var("UNICORE__EVENT_PUBLISHERS_MAX_COUNT", Some("10"), || {
            assert!(!has_legacy_event_publishers_setting(&empty));
        });

        // End-to-end provisioned config load succeeds with legacy env var and records the warning flag.
        LEGACY_EVENT_PUBLISHERS_SETTING.store(false, Ordering::Relaxed);
        temp_env::with_var(
            "UNICORE__EVENT_PUBLISHERS__HTTP__0__TARGET_URL",
            Some("https://secret-token@example.test"),
            || {
                let loaded = load_provisioned_config().unwrap();
                assert!(LEGACY_EVENT_PUBLISHERS_SETTING.load(Ordering::Relaxed));
                let _ = crate::config::ApplicationConfiguration::load(
                    loaded,
                    crate::config::ApplicationProfile::Development,
                )
                .unwrap();
            },
        );
        LEGACY_EVENT_PUBLISHERS_SETTING.store(false, Ordering::Relaxed);
    }
}
