//! The start of the application brings the profile in line with the configured display (`Identity::ensure_profile`),
//! depending on whether the display is provisioned through configuration, left at its default, or not configured at
//! all, and copies the profile into the display of the global configuration (`ConfigurationDisplay`), as the settings
//! of the application do. Ported from `tests/profile_initialization.rs` and `tests/profile_reconciliation.rs` of the
//! context before.
//!
//! These tests change the display of the global configuration, which other tests of this crate read; they are
//! serialized and put it back.

use crate::facade::{Identity, Settings};
use crate::profile::{Profile, Source};
use crate::services::IdentityServices;
use crate::subjects::PROFILE;
use crate::test_database::Database;
use agent_shared::config::{config, config_mut, Display, Logo};
use architecturekit::eventsourcingdb::EventCandidate;
use serde_json::{json, Value};
use serial_test::serial;

const SOURCE: &str = "https://unicore.test";

/// Puts the display of the global configuration back when dropped.
struct DisplaySnapshot(Vec<Display>);

impl DisplaySnapshot {
    fn capture() -> Self {
        Self(config().display.clone())
    }
}

impl Drop for DisplaySnapshot {
    fn drop(&mut self) {
        config_mut().display.clone_from(&self.0);
    }
}

fn display() -> Display {
    Display {
        name: "Configured Organisation".to_string(),
        description: Some("Configured description".to_string()),
        locale: None,
        logo: Some(Logo {
            uri: Some("https://example.com/configured-logo.png".parse().unwrap()),
            alt_text: Some("Configured logo".to_string()),
        }),
        country: Some("CH".to_string()),
    }
}

/// Writes the profile events `history` before the context starts, as an earlier start would have.
async fn write(database: &Database, history: Vec<(&str, Value)>) {
    let candidates = history
        .into_iter()
        .map(|(name, data)| {
            EventCandidate::builder()
                .source(SOURCE)
                .subject(PROFILE.to_string())
                .ty(crate::event_types::of("profile", name))
                .data(data)
                .build()
        })
        .collect();
    database.client().write_events(candidates, vec![]).await.unwrap();
}

/// A profile as it would have been created from a provisioned display and not changed since.
fn provisioned_profile() -> (&'static str, Value) {
    (
        "created",
        json!({
            "profile_id": crate::PROFILE_ID,
            "display_name": "Provisioned Organisation",
            "description": "Provisioned description",
            "logo": { "uri": "https://example.com/provisioned-logo.png" },
            "country": "NL",
            "source": "Provisioned",
        }),
    )
}

/// The context on `database` with the settings of the application, which copy the profile into the global
/// configuration, brought in line with `display` as the start does.
async fn start(database: &Database, display: Option<&Display>, provisioned: bool) -> Identity {
    let identity = Identity::start(database.client(), SOURCE, Settings::new(IdentityServices::default()))
        .await
        .unwrap();
    identity.ensure_profile(display, provisioned).await.unwrap();
    identity
}

async fn profile(identity: &Identity) -> Profile {
    identity.inner.load::<Profile>(&PROFILE).await.unwrap()
}

fn assert_matches(profile: &Profile, display: &Display, source: Source) {
    assert_eq!(profile.display_name.as_ref(), Some(&display.name));
    assert_eq!(profile.description, display.description);
    assert_eq!(profile.logo, display.logo);
    assert_eq!(profile.country, display.country);
    assert_eq!(profile.source, source);
}

#[tokio::test]
#[serial]
async fn initialization_creates_the_profile_from_the_configured_display() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;

    let identity = start(&database, Some(&display()), true).await;

    assert_matches(&profile(&identity).await, &display(), Source::Provisioned);
    assert_eq!(config().display[0].name, display().name);
}

#[tokio::test]
#[serial]
async fn initialization_restores_a_profile_that_drifted_from_the_configured_display() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;
    let history = vec![
        provisioned_profile(),
        ("source-updated", json!({ "source": "Runtime" })),
        (
            "display-name-updated",
            json!({ "display_name": "Renamed Organisation", "source": "Runtime" }),
        ),
        (
            "description-updated",
            json!({ "description": "Changed at runtime", "source": "Runtime" }),
        ),
        (
            "logo-updated",
            json!({ "logo": { "uri": "https://example.com/other-logo.png" }, "source": "Runtime" }),
        ),
        ("country-updated", json!({ "country": "NL", "source": "Runtime" })),
    ];
    write(&database, history).await;

    let identity = start(&database, Some(&display()), true).await;

    assert_matches(&profile(&identity).await, &display(), Source::Provisioned);
}

#[tokio::test]
#[serial]
async fn a_default_display_creates_a_default_profile() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;

    let identity = start(&database, Some(&display()), false).await;

    assert_matches(&profile(&identity).await, &display(), Source::Default);
}

#[tokio::test]
#[serial]
async fn a_default_display_replaces_a_previously_provisioned_profile() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;
    write(&database, vec![provisioned_profile()]).await;

    let identity = start(&database, Some(&display()), false).await;

    assert_matches(&profile(&identity).await, &display(), Source::Default);
}

#[tokio::test]
#[serial]
async fn a_default_display_keeps_a_profile_changed_at_runtime() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;
    write(
        &database,
        vec![
            provisioned_profile(),
            ("source-updated", json!({ "source": "Runtime" })),
        ],
    )
    .await;

    let identity = start(&database, Some(&display()), false).await;

    let after = profile(&identity).await;
    assert_eq!(after.display_name.as_deref(), Some("Provisioned Organisation"));
    assert_eq!(
        after
            .logo
            .and_then(|logo| logo.uri)
            .map(|uri| uri.to_string())
            .as_deref(),
        Some("https://example.com/provisioned-logo.png")
    );
    assert_eq!(after.source, Source::Runtime);
    // The configured display now reflects the persisted profile.
    assert_eq!(config().display[0].name, "Provisioned Organisation");
}

#[tokio::test]
#[serial]
async fn without_a_configured_display_an_empty_profile_is_created() {
    let _display = DisplaySnapshot::capture();
    config_mut().display.clear();
    let database = Database::start().await;

    let identity = start(&database, None, false).await;

    let profile = profile(&identity).await;
    assert_eq!(profile.display_name, None);
    assert_eq!(profile.logo, None);
    assert_eq!(profile.country, None);
    assert_eq!(profile.source, Source::Default);
    // Without a name, the display falls back to the application's hostname.
    let hostname = config().application_url.host_str().unwrap().to_string();
    assert_eq!(config().display[0].name, hostname);
}

#[tokio::test]
#[serial]
async fn removing_a_provisioned_display_clears_the_profile() {
    let _display = DisplaySnapshot::capture();
    let database = Database::start().await;
    write(&database, vec![provisioned_profile()]).await;

    let identity = start(&database, None, false).await;

    let profile = profile(&identity).await;
    assert_eq!(profile.display_name.as_deref(), Some(""));
    assert_eq!(profile.logo, None);
    assert_eq!(profile.country, None);
}

/// A profile never created is not copied: the configured display stays as it is.
#[tokio::test]
#[serial]
async fn a_missing_profile_leaves_the_configured_display_unchanged() {
    use crate::configuration::{ConfigurationDisplay, ProfileObserver as _};

    let _display = DisplaySnapshot::capture();
    config_mut().display = vec![display()];

    ConfigurationDisplay.profile_changed(&Profile::default());

    assert_eq!(config().display[0].name, display().name);
}
