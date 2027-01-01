//! Checks that the ESDM model under `model/` and the code name the same things: every aggregate, command and event, and
//! every HTTP operation. It compares names only. Whether the model describes the behaviour correctly is not checked.
//!
//! Aggregates are found in the source code, by their `impl Aggregate for ...`, so a new one needs no change here.

use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};
use syn::{visit::Visit, ImplItem, Item, ItemEnum, ItemImpl, Type};

const ANNOTATION_PREFIX: &str = "unicore";

/// Events the model leaves out: no command publishes them, which `esdm lint` warns about.
const EVENTS_WITHOUT_COMMAND: [&str; 1] = ["agent_identity::document::event::DocumentEvent::DocumentDeleted"];

/// HTTP operations that belong to no element of the model.
const UNMODELLED_OPERATIONS: [&str; 9] = [
    // Metadata and probes of the application.
    "get_application_configuration",
    "healthz",
    "info",
    "livez",
    "openapi_yaml",
    "readyz",
    "version",
    // Streams integration events, sends no command and reads no read model.
    "events_sse_handler",
    // Checks the input of `create_credentials_batch`, sends no command and reads no read model.
    "verify_credentials_batch",
];

/// Directories without code of this workspace.
const SKIPPED_DIRECTORIES: [&str; 3] = ["_core", "node_modules", "target"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Every file below `directory` with the extension.
fn files(directory: &Path, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if !name.starts_with('.') && !SKIPPED_DIRECTORIES.contains(&name.as_str()) {
                found.extend(files(&path, extension));
            }
        } else if name.ends_with(extension) {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// A document of the model.
#[derive(Deserialize)]
struct Element {
    kind: String,
    name: String,
    #[serde(default)]
    metadata: Metadata,
}

#[derive(Default, Deserialize)]
struct Metadata {
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

impl Element {
    fn annotation(&self, key: &str) -> Option<&str> {
        self.metadata
            .annotations
            .get(&format!("{ANNOTATION_PREFIX}.{key}"))
            .map(String::as_str)
    }
}

fn model() -> Vec<Element> {
    files(&root().join("model"), ".esdm.yaml")
        .iter()
        .flat_map(|path| {
            let yaml = fs::read_to_string(path).unwrap();
            serde_norway::Deserializer::from_str(&yaml)
                .map(|document| {
                    Element::deserialize(document).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What the names in the code are compared by: the Rust path of each item, with the name it is persisted under, if any.
type Names = BTreeMap<String, Option<String>>;

#[derive(Default)]
struct Code {
    aggregates: Names,
    commands: Names,
    events: Names,
}

/// The items of a crate the names are read from, each with the path of its module.
#[derive(Default)]
struct CrateItems {
    aggregates: Vec<(String, ItemImpl)>,
    domain_events: Vec<ItemImpl>,
    enums: Vec<(String, ItemEnum)>,
}

impl CrateItems {
    fn add(&mut self, module: &str, items: Vec<Item>) {
        for item in items {
            match item {
                Item::Mod(inline) if !is_test_only(&inline.attrs) => {
                    if let Some((_, items)) = inline.content {
                        self.add(&format!("{module}::{}", inline.ident), items);
                    }
                }
                Item::Enum(item) => self.enums.push((module.to_string(), item)),
                Item::Impl(item) => match trait_name(&item).as_deref() {
                    Some("Aggregate") => self.aggregates.push((module.to_string(), item)),
                    Some("DomainEvent") => self.domain_events.push(item),
                    _ => {}
                },
                _ => {}
            }
        }
    }

    /// The path of each variant of the crate's enum with the name; of several, the one closest to the module `near`.
    fn variants(&self, name: &str, near: &str) -> Vec<(String, String)> {
        let shared_segments = |module: &str| {
            module
                .split("::")
                .zip(near.split("::"))
                .take_while(|(a, b)| a == b)
                .count()
        };
        let (module, item) = self
            .enums
            .iter()
            .filter(|(_, item)| item.ident == name)
            .max_by_key(|(module, _)| shared_segments(module))
            .unwrap_or_else(|| panic!("no enum `{name}` in the crate of `{near}`"));
        item.variants
            .iter()
            .map(|variant| {
                (
                    format!("{module}::{name}::{}", variant.ident),
                    variant.ident.to_string(),
                )
            })
            .collect()
    }

    /// Whether `DomainEvent::event_type` of the enum turns the variant's name into kebab-case.
    fn persists_in_kebab_case(&self, event_enum: &str) -> bool {
        #[derive(Default)]
        struct Kebab(bool);
        impl Visit<'_> for Kebab {
            fn visit_ident(&mut self, ident: &syn::Ident) {
                self.0 |= ident == "Kebab";
            }
        }
        let mut kebab = Kebab::default();
        self.domain_events
            .iter()
            .filter(|item| type_name(&item.self_ty) == event_enum)
            .for_each(|item| kebab.visit_item_impl(item));
        kebab.0
    }
}

fn is_test_only(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Path>()
                .is_ok_and(|condition| condition.is_ident("test"))
    })
}

fn trait_name(item: &ItemImpl) -> Option<String> {
    let (_, path, _) = item.trait_.as_ref()?;
    Some(path.segments.last()?.ident.to_string())
}

fn type_name(ty: &Type) -> String {
    let Type::Path(path) = ty else {
        panic!("expected the path of a type");
    };
    path.path.segments.last().unwrap().ident.to_string()
}

fn kebab_case(name: &str) -> String {
    let mut kebab = String::new();
    for character in name.chars() {
        if character.is_uppercase() && !kebab.is_empty() {
            kebab.push('-');
        }
        kebab.extend(character.to_lowercase());
    }
    kebab
}

/// The module path of a source file, e.g. `agent_kms::key::command` for `agent_kms/src/key/command.rs`.
fn module_path(crate_name: &str, source_directory: &Path, file: &Path) -> String {
    let relative = file.strip_prefix(source_directory).unwrap().with_extension("");
    std::iter::once(crate_name.to_string())
        .chain(
            relative
                .iter()
                .map(|part| part.to_string_lossy().into_owned())
                .filter(|part| !["lib", "main", "mod"].contains(&part.as_str())),
        )
        .collect::<Vec<_>>()
        .join("::")
}

fn code() -> Code {
    let mut code = Code::default();
    for manifest in files(&root(), "Cargo.toml") {
        let source_directory = manifest.with_file_name("src");
        let manifest = fs::read_to_string(&manifest).unwrap();
        let Some(package) = manifest
            .split_once("[package]")
            .and_then(|(_, package)| package.lines().find_map(|line| line.strip_prefix("name = ")))
        else {
            continue;
        };
        if !source_directory.is_dir() {
            continue;
        }
        let crate_name = package.trim_matches('"').replace('-', "_");

        let mut items = CrateItems::default();
        for file in files(&source_directory, ".rs") {
            let syntax = syn::parse_file(&fs::read_to_string(&file).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            items.add(&module_path(&crate_name, &source_directory, &file), syntax.items);
        }
        for (module, aggregate) in &items.aggregates {
            add_aggregate(&mut code, &items, module, aggregate);
        }
    }
    code
}

fn add_aggregate(code: &mut Code, items: &CrateItems, module: &str, aggregate: &ItemImpl) {
    let associated_type = |name: &str| {
        aggregate
            .items
            .iter()
            .find_map(|item| match item {
                ImplItem::Type(item) if item.ident == name => Some(type_name(&item.ty)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("an aggregate in `{module}` has no `{name}`"))
    };
    let aggregate_type = aggregate.items.iter().find_map(|item| match item {
        ImplItem::Const(syn::ImplItemConst {
            ident,
            expr:
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(value),
                    ..
                }),
            ..
        }) if ident == "TYPE" => Some(value.value()),
        _ => None,
    });

    code.aggregates.insert(
        format!("{module}::{}", type_name(&aggregate.self_ty)),
        Some(aggregate_type.unwrap_or_else(|| panic!("an aggregate in `{module}` has no literal `TYPE`"))),
    );
    for (path, _) in items.variants(&associated_type("Command"), module) {
        code.commands.insert(path, None);
    }
    let event_enum = associated_type("Event");
    let kebab = items.persists_in_kebab_case(&event_enum);
    for (path, variant) in items.variants(&event_enum, module) {
        code.events
            .insert(path, Some(if kebab { kebab_case(&variant) } else { variant }));
    }
}

/// The names of a kind in the model. `persisted` is the annotation that holds the name an item is persisted under.
fn names_in_model(model: &[Element], kind: &str, persisted: Option<&str>, problems: &mut String) -> Names {
    let mut names = Names::new();
    for element in model.iter().filter(|element| element.kind == kind) {
        let Some(path) = element.annotation("rust-type") else {
            writeln!(
                problems,
                "- {kind} `{}` has no `{ANNOTATION_PREFIX}.rust-type`",
                element.name
            )
            .unwrap();
            continue;
        };
        let persisted = persisted.and_then(|key| element.annotation(key)).map(str::to_string);
        if names.insert(path.to_string(), persisted).is_some() {
            writeln!(problems, "- `{path}` is in the model more than once").unwrap();
        }
    }
    names
}

fn compare(kind: &str, code: &Names, model: &Names, problems: &mut String) {
    for (path, persisted) in code {
        match model.get(path) {
            None => writeln!(problems, "- {kind} `{path}` is in the code but not in the model").unwrap(),
            Some(modelled) if modelled != persisted => writeln!(
                problems,
                "- {kind} `{path}` is persisted as {persisted:?}, but the model says {modelled:?}"
            )
            .unwrap(),
            Some(_) => {}
        }
    }
    for path in model.keys().filter(|path| !code.contains_key(*path)) {
        writeln!(problems, "- {kind} `{path}` is in the model but not in the code").unwrap();
    }
}

#[test]
fn model_has_every_aggregate_command_and_event() {
    let model = model();
    let mut code = code();
    let mut problems = String::new();

    for path in EVENTS_WITHOUT_COMMAND {
        if code.events.remove(path).is_none() {
            writeln!(
                problems,
                "- `{path}` is in `EVENTS_WITHOUT_COMMAND` but not in the code"
            )
            .unwrap();
        }
    }

    let aggregates = names_in_model(&model, "aggregate", Some("aggregate-type"), &mut problems);
    compare("aggregate", &code.aggregates, &aggregates, &mut problems);
    let commands = names_in_model(&model, "command", None, &mut problems);
    compare("command", &code.commands, &commands, &mut problems);
    let events = names_in_model(&model, "event", Some("event-type"), &mut problems);
    compare("event", &code.events, &events, &mut problems);

    assert!(
        problems.is_empty(),
        "model and code disagree, see `model/README.md`:\n{problems}"
    );
}

/// The `operationId`s of an OpenAPI document.
fn operation_ids(path: &str) -> BTreeSet<String> {
    let document: serde_json::Value = serde_norway::from_str(&fs::read_to_string(root().join(path)).unwrap()).unwrap();
    document["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|path| path.as_object().unwrap().values())
        .filter_map(|operation| operation["operationId"].as_str())
        .map(str::to_string)
        .collect()
}

#[test]
fn model_has_every_http_operation() {
    let served = operation_ids("agent_api_http/openapi-full.yaml");
    let model = model();
    let modelled: BTreeSet<String> = model
        .iter()
        .filter_map(|element| element.annotation("openapi-operation-id"))
        .flat_map(|ids| ids.split(',').map(|id| id.trim().to_string()))
        .collect();
    let unmodelled: BTreeSet<String> = UNMODELLED_OPERATIONS.map(str::to_string).into();
    let mut problems = String::new();

    for id in &served {
        if !modelled.contains(id) && !unmodelled.contains(id) {
            writeln!(
                problems,
                "- operation `{id}` is in neither the model nor `UNMODELLED_OPERATIONS`"
            )
            .unwrap();
        }
    }
    for id in modelled.difference(&served) {
        writeln!(
            problems,
            "- operation `{id}` is in the model but not in the OpenAPI document"
        )
        .unwrap();
    }
    for id in &unmodelled {
        if !served.contains(id) || modelled.contains(id) {
            writeln!(
                problems,
                "- operation `{id}` no longer belongs in `UNMODELLED_OPERATIONS`"
            )
            .unwrap();
        }
    }

    assert!(
        problems.is_empty(),
        "model and API disagree, see `model/README.md`:\n{problems}"
    );
}
