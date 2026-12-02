//! The aggregate `status-list` and the read model `status-lists`.

use super::{answer, assert_one_invariant_per_error, command_of, issuance_state, model, parameter, Views, ISSUANCE};
use agent_shared::conformance::CqrsAdapter;
use agent_shared::handlers::public_query_handler;
use cqrs_es::Aggregate as _;
use identity_kit::status_list::{StatusList, StatusListToken, StatusType};
use model_conformance::{
    assert_inventory, run_features, run_read_model_features, Fixtures, Inventory, Message, ReadModelAdapter,
    ScopedMessage,
};
use serde_json::Value;
use std::any::type_name;
use std::sync::Arc;
use strum::VariantNames as _;

use ::agent_issuance::status_list::{
    aggregate::StatusListAggregate,
    command::StatusListCommand,
    error::StatusListError,
    event::StatusListEvent,
    views::{all_status_lists::AllStatusListsView, StatusListView},
};

pub(super) const STATUS_LIST: &str = "status-list";
pub(super) const STATUS_LISTS: &str = "status-lists";

/// The error variants no command returns: they are errors of the status list token service and of encodings that
/// cannot fail for the fixed size of the lists.
const UNRETURNED_ERRORS: [&str; 5] = [
    "JwtEncodeError",
    "StatusListEncodingError",
    "StatusListNotFound",
    "StatusListQueryError",
    "StatusListUrlParsingError",
];

/// The number of entries of a status list.
const ENTRIES: u64 = 8192;

#[test]
fn status_list_names_match() {
    assert_inventory(
        &model(),
        &Inventory {
            bounded_context: ISSUANCE,
            aggregate: STATUS_LIST,
            aggregate_type: StatusListAggregate::TYPE,
            aggregate_rust_type: type_name::<StatusListAggregate>(),
            command_enum: type_name::<StatusListCommand>(),
            command_variants: StatusListCommand::VARIANTS,
            event_enum: type_name::<StatusListEvent>(),
            event_variants: StatusListEvent::VARIANTS,
            commands_not_in_code: &[],
        },
    );
    assert_one_invariant_per_error(
        STATUS_LIST,
        type_name::<StatusListError>(),
        StatusListError::VARIANTS,
        &UNRETURNED_ERRORS,
    );
}

/// The command `variant` of a status list, from the data of a scenario.
fn status_list_command(variant: &str, data: Value) -> Result<StatusListCommand, String> {
    command_of!(variant, data, StatusListCommand {
        CreateStatusList { id: String },
        AddIndex { index: usize, status: StatusType },
        UpdateIndex { index: usize, status: StatusType },
    })
}

/// A list of 8192 entries with the statuses `entries` and every other entry `VALID`.
fn list_with(entries: &[(u64, u8)]) -> Value {
    let mut list = StatusList::from_bytes(2, vec![0; 2048]).unwrap();
    for (index, status) in entries {
        list.set(*index, StatusType(*status)).unwrap();
    }
    serde_json::to_value(list).unwrap()
}

/// Checks that a value is a list of 8192 two-bit entries with the statuses `entries`, and every other entry `VALID`
/// or `INVALID`, as the random values of entries not in use are.
fn random_elsewhere(entries: &'static [(u64, u8)]) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let list: StatusList = serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
        if list.bits() != 2 || list.len() != ENTRIES as usize {
            return Err(format!("a list of {} entries of {} bits", list.len(), list.bits()));
        }
        let mut random = [0usize; 2];
        for index in 0..ENTRIES {
            let status = list.get(index).unwrap().value();
            match entries.iter().find(|(entry, _)| *entry == index) {
                Some((_, expected)) if status != *expected => {
                    return Err(format!("entry {index} is {status}, not {expected}"))
                }
                Some(_) => {}
                None if status > 1 => return Err(format!("entry {index} is {status}, neither 0 nor 1")),
                None => random[usize::from(status)] += 1,
            }
        }
        // 8192 random draws are all equal with a probability of 2^-8191.
        if random.contains(&0) {
            return Err(format!("the entries not named are not random: {random:?}"));
        }
        Ok(())
    }
}

/// The indices from 1000 on, `count` of them, and `then` after them: the values of the placeholders of indices in use.
fn in_use(count: usize, then: Option<usize>) -> Value {
    Value::from((1000..1000 + count).chain(then).collect::<Vec<_>>())
}

/// The fixtures of the lists of the scenarios.
fn list_fixtures() -> Fixtures {
    Fixtures::new()
        .value("<empty status list>", list_with(&[]))
        .value("<list with 123 INVALID>", list_with(&[(123, 1)]))
}

#[tokio::test]
async fn status_list_behaves_as_modelled() {
    use agent_secret_manager::service::Service as _;

    let model = model();
    let services = ::agent_issuance::services::IssuanceServices::default().await;
    let adapter = CqrsAdapter::<StatusListAggregate>::new(&model, ISSUANCE, STATUS_LIST, services, status_list_command);
    let fixtures = Fixtures::new()
        .value("<empty status list>", list_with(&[]))
        .matcher("<list: 123 VALID; random elsewhere>", random_elsewhere(&[(123, 0)]))
        .matcher(
            "<list: 123 VALID, 8191 SUSPENDED; random elsewhere>",
            random_elsewhere(&[(123, 0), (8191, 2)]),
        )
        .matcher("<list: 123 INVALID; random elsewhere>", random_elsewhere(&[(123, 1)]))
        .matcher("<list: 123 status 3; random elsewhere>", random_elsewhere(&[(123, 3)]))
        .matcher("<list: random everywhere>", random_elsewhere(&[]))
        .value("<5733 indices in use>", in_use(5733, None))
        .value("<5734 indices in use>", in_use(5734, None))
        .value("<5733 indices in use, then 123>", in_use(5733, Some(123)))
        .value("<5734 indices in use, then 123>", in_use(5734, Some(123)));

    run_features(
        &model,
        ISSUANCE,
        STATUS_LIST,
        &fixtures,
        &super::known_differences::of(STATUS_LIST),
        &adapter,
    )
    .await
    .assert_conforms();
}

/// Checks that a value is a status list token of the list `status_list_id` with the list `list`, signed by the
/// instance's key that its `kid` names, of type `statuslist+jwt`, and without `iss`, `exp` and `ttl`.
fn status_list_token(
    subject: Arc<agent_secret_manager::subject::Subject>,
    status_list_id: &'static str,
    list: Value,
) -> impl Fn(&Value) -> Result<(), String> {
    move |value| {
        let jwt = value.as_str().ok_or_else(|| format!("{value} is no string"))?;
        let header = jsonwebtoken::decode_header(jwt).map_err(|error| error.to_string())?;
        if header.typ.as_deref() != Some(StatusListToken::TYP) {
            return Err(format!("the type is {:?}", header.typ));
        }
        let kid = header.kid.ok_or("no `kid`")?;
        let key = futures_lite(subject.resolve_public_key(&kid)).map_err(|error| error.to_string())?;
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let claims: Value = jsonwebtoken::decode(
            jwt,
            &key.to_decoding_key().map_err(|error| error.to_string())?,
            &validation,
        )
        .map_err(|error| format!("the signature does not verify: {error}"))?
        .claims;
        let sub = format!("https://my-domain.example.org/ietf-oauth-token-status-list/{status_list_id}");
        if claims["sub"] != sub.as_str() || claims["status_list"] != list || !claims["iat"].is_i64() {
            return Err(format!("unexpected claims {claims}"));
        }
        for absent in ["iss", "exp", "ttl"] {
            if claims.get(absent).is_some() {
                return Err(format!("the claim `{absent}` is present"));
            }
        }
        Ok(())
    }
}

/// Runs a future to completion on the current runtime, for a matcher, which is not async.
fn futures_lite<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

/// Answers the queries of the status lists: the internal ones as the index allocation reads the views, the token
/// through the route of `agent_api_http`. The events of a list are fed under the ID their `id` names.
struct StatusListsAdapter;

impl ReadModelAdapter for StatusListsAdapter {
    async fn query(&self, given: Vec<ScopedMessage>, query: Message) -> Result<Value, String> {
        let mut views =
            Views::<StatusListAggregate, StatusListView, AllStatusListsView>::new(STATUS_LIST, "all_status_lists")?;
        for ScopedMessage { aggregate, event, .. } in given {
            if aggregate.as_deref() != Some(STATUS_LIST) {
                return Err(format!(
                    "event `{}` of `{aggregate:?}` is no event of a status list",
                    event.name
                ));
            }
            let id = parameter(&event, "id")?;
            views.feed(&id, event).await?;
        }
        let mut state = issuance_state().await;
        state.query.status_list = views.one;
        state.query.all_status_lists = views.all;
        match query.name.as_str() {
            "get-status-list" => {
                answer(public_query_handler(&parameter(&query, "status_list_id")?, &state.query.status_list).await)
            }
            "list-status-lists" => {
                answer(public_query_handler("all_status_lists", &state.query.all_status_lists).await)
            }
            "get-status-list-token" => {
                let path = format!("/ietf-oauth-token-status-list/{}", parameter(&query, "status_list_id")?);
                super::get(Arc::new(state), &path).await
            }
            other => Err(format!("no query `{other}`")),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn status_lists_answer_as_modelled() {
    let subject = issuance_state().await.subject;
    let fixtures = list_fixtures().matcher(
        "<status list token of status-list-1 with 123 INVALID signed by the instance>",
        status_list_token(subject, "status-list-1", list_with(&[(123, 1)])),
    );
    run_read_model_features(&model(), ISSUANCE, STATUS_LISTS, &fixtures, &[], &StatusListsAdapter)
        .await
        .assert_conforms();
}
