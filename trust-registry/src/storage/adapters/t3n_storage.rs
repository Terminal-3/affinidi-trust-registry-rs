//! Trust records in a T3N node (feature `storage-t3n`).
//!
//! Every read and write is one `POST /api/invoke` of the node's
//! `tee:trust-registry` contract, authenticated with the API key of an agent
//! the organisation listed as a registrar. The contract keeps one record per
//! identifier tuple, refuses a create of a held tuple and an update or delete
//! of an absent one, and the node serialises concurrent calls, so registry
//! replicas sharing an organisation need no locking of their own.
//!
//! The node keeps the records only. The record of accepted documents stays in
//! process memory and the capability state in its local file, so a registry
//! taking writes on this backend runs as one replica.

use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{debug, info};

use crate::configs::T3nStorageConfig;
use crate::configs::storage::redact_url_credentials;
use crate::domain::key::{TrustRecordKey, dedupe_listing};
use crate::domain::*;
use crate::storage::repository::*;

const CONTRACT: &str = "tee:trust-registry/contracts";
const API_KEY_HEADER: &str = "x-t3n-api-key";

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one call may take, its answer included. A write waits for the
/// node's consensus. Below the 30 s a DIDComm handler has.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// How much of a node's error body an error repeats.
const ERROR_BODY_CHARS: usize = 300;

/// What the contract answers; each function fills its own fields.
#[derive(Debug, Deserialize)]
struct Answer {
    outcome: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    record: Option<Value>,
    #[serde(default)]
    records: Vec<Value>,
    #[serde(default)]
    next_cursor: Option<String>,
}

/// A trust record store over a T3N node's `tee:trust-registry` contract.
#[derive(Clone)]
pub struct T3nStorage {
    client: reqwest::Client,
    invoke_url: String,
    organisation_did: String,
    contract_version: String,
}

impl T3nStorage {
    /// Build the client. Makes no call: a wrong key, organisation or version
    /// shows on the first query and in `/health`.
    pub fn new(
        config: &T3nStorageConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut key = HeaderValue::from_str(&config.api_key)
            .map_err(|_| "the T3N API key is not a valid header value")?;
        key.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(API_KEY_HEADER, key);
        let client = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(CALL_TIMEOUT)
            .default_headers(headers)
            // A redirect would carry the API key to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        info!(
            "Keeping trust records of {} in the T3N node at {}",
            config.organisation_did,
            redact_url_credentials(&config.node_url)
        );
        Ok(Self {
            client,
            invoke_url: format!("{}/api/invoke", config.node_url.trim_end_matches('/')),
            organisation_did: config.organisation_did.clone(),
            contract_version: config.contract_version.clone(),
        })
    }

    /// One call of the contract. Not retried: after a timeout there is no
    /// telling whether a write landed, and the node itself re-runs a call that
    /// lost to a concurrent one.
    async fn call(&self, function: &str, mut input: Value) -> Result<Answer, RepositoryError> {
        input["organisation_did"] = json!(self.organisation_did);
        let response = self
            .client
            .post(&self.invoke_url)
            .json(&json!({
                "contract_id": CONTRACT,
                "contract_version": self.contract_version,
                "function_name": function,
                "input": input,
            }))
            .send()
            .await
            .map_err(|e| {
                RepositoryError::ConnectionFailed(format!("T3N {function}: {}", e.without_url()))
            })?;
        let status = response.status();
        let body = response.bytes().await.map_err(|e| {
            RepositoryError::ConnectionFailed(format!("T3N {function}: {}", e.without_url()))
        })?;
        if !status.is_success() {
            return Err(Self::http_error(function, status, &body));
        }
        serde_json::from_slice(&body).map_err(|e| {
            RepositoryError::QueryFailed(format!("T3N {function}: unexpected answer: {e}"))
        })
    }

    fn http_error(function: &str, status: StatusCode, body: &[u8]) -> RepositoryError {
        let text: String = String::from_utf8_lossy(body)
            .chars()
            .take(ERROR_BODY_CHARS)
            .collect();
        let detail = format!("T3N {function}: HTTP {status}: {text}");
        match status {
            StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT => RepositoryError::ConnectionFailed(detail),
            _ => RepositoryError::QueryFailed(detail),
        }
    }

    /// The answer, unless the contract refused the call. `key` names the
    /// record the call is about.
    fn accepted(
        function: &str,
        answer: Answer,
        key: Option<&TrustRecordKey>,
    ) -> Result<Answer, RepositoryError> {
        if answer.outcome == "OK" {
            return Ok(answer);
        }
        let reason = answer.reason.as_deref().unwrap_or("no reason given");
        Err(match (reason, key) {
            ("already_exists", Some(key)) => RepositoryError::already_exists(key),
            ("not_found", Some(key)) => RepositoryError::not_found(key),
            ("record_invalid" | "record_too_large" | "too_many_records", _) => {
                RepositoryError::ValidationError(format!("T3N {function} refused: {reason}"))
            }
            _ => RepositoryError::QueryFailed(format!("T3N {function} refused: {reason}")),
        })
    }

    async fn write(
        &self,
        function: &str,
        key: &TrustRecordKey,
        input: Value,
    ) -> Result<(), RepositoryError> {
        let answer = self.call(function, input).await?;
        Self::accepted(function, answer, Some(key))?;
        info!("T3N {function} done: {key}");
        Ok(())
    }

    fn record_input(record: &TrustRecord) -> Result<Value, RepositoryError> {
        let record = serde_json::to_value(record).map_err(|e| {
            RepositoryError::SerializationFailed(format!("Failed to serialize record: {e}"))
        })?;
        Ok(json!({ "record": record }))
    }

    fn id_input(query: &TrustRecordQuery) -> Value {
        json!({
            "authority_id": query.authority_id.as_str(),
            "action": query.action.as_str(),
            "resource": query.resource.as_str(),
            "entity_id": query.entity_id.as_str(),
        })
    }

    fn deserialize_record(value: &Value) -> Result<TrustRecord, RepositoryError> {
        TrustRecord::deserialize(value).map_err(|e| {
            RepositoryError::SerializationFailed(format!("Failed to deserialize record: {e}"))
        })
    }

    /// The storage key of a record that may not decode. The contract stores no
    /// record without its four identifiers.
    fn storage_key_of(value: &Value) -> Result<String, RepositoryError> {
        TrustRecordQuery::deserialize(value)
            .map(|query| TrustRecordKey::from_query(&query).sk())
            .map_err(|e| {
                RepositoryError::SerializationFailed(format!(
                    "T3N listed a record without its identifiers: {e}"
                ))
            })
    }

    /// The authority a listing may be narrowed to. The contract matches it
    /// exactly, while a did:scid matches with and without its `?src=` locator,
    /// so one is not narrowed.
    fn exact_authority(filter: &TrustRecordFilter) -> Option<&str> {
        filter
            .authority_id
            .as_ref()
            .map(AuthorityId::as_str)
            .filter(|authority| !authority.starts_with("did:scid:"))
    }

    async fn pages(&self, authority: Option<&str>) -> Result<TrustRecordList, RepositoryError> {
        const FUNCTION: &str = "record-list";
        let mut entries = Vec::new();
        let mut unreadable = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let input = json!({ "authority_id": authority, "cursor": cursor });
            let page = Self::accepted(FUNCTION, self.call(FUNCTION, input).await?, None)?;
            for value in &page.records {
                let storage_key = Self::storage_key_of(value)?;
                match Self::deserialize_record(value) {
                    Ok(record) => entries.push((storage_key, record)),
                    Err(e) => skip_unreadable(storage_key, &e, &mut unreadable),
                }
            }
            match page.next_cursor {
                // Each cursor must move on, or a faulty node would hold the
                // listing for ever.
                Some(next) if cursor.as_ref().is_none_or(|last| next > *last) => {
                    cursor = Some(next);
                }
                Some(_) => {
                    return Err(RepositoryError::QueryFailed(format!(
                        "T3N {FUNCTION}: the cursor did not advance"
                    )));
                }
                None => break,
            }
        }
        Ok(TrustRecordList::with_unreadable(
            dedupe_listing(entries),
            unreadable,
        ))
    }
}

#[async_trait::async_trait]
impl TrustRecordRepository for T3nStorage {
    async fn find_by_query(
        &self,
        query: TrustRecordQuery,
    ) -> Result<Option<TrustRecord>, RepositoryError> {
        const FUNCTION: &str = "record-get";
        debug!(
            "Finding record by key: {}",
            TrustRecordKey::from_query(&query)
        );
        let answer = self.call(FUNCTION, Self::id_input(&query)).await?;
        Self::accepted(FUNCTION, answer, None)?
            .record
            .as_ref()
            .map(Self::deserialize_record)
            .transpose()
    }
}

#[async_trait::async_trait]
impl TrustRecordAdminRepository for T3nStorage {
    async fn create(&self, record: TrustRecord) -> Result<(), RepositoryError> {
        let key = TrustRecordKey::from_record(&record);
        self.write("record-create", &key, Self::record_input(&record)?)
            .await
    }

    async fn update(&self, record: TrustRecord) -> Result<(), RepositoryError> {
        let key = TrustRecordKey::from_record(&record);
        self.write("record-update", &key, Self::record_input(&record)?)
            .await
    }

    async fn delete(&self, query: TrustRecordQuery) -> Result<(), RepositoryError> {
        let key = TrustRecordKey::from_query(&query);
        self.write("record-delete", &key, Self::id_input(&query))
            .await
    }

    async fn list(&self) -> Result<TrustRecordList, RepositoryError> {
        let list = self.pages(None).await?;
        info!("Listed {} records", list.records().len());
        Ok(list)
    }

    /// Reads only the filter's authority when it names one
    /// ([`Self::exact_authority`]).
    async fn list_matching(
        &self,
        filter: &TrustRecordFilter,
    ) -> Result<TrustRecordList, RepositoryError> {
        Ok(self
            .pages(Self::exact_authority(filter))
            .await?
            .filtered(filter))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::HeaderMap as RequestHeaders;
    use axum::response::IntoResponse;
    use axum::routing::post;

    use super::*;
    use crate::storage::conformance::{Fixture, t3n_test_config};

    /// Runs against the node `TR_TEST_T3N_NODE_URL` names; skipped when unset.
    fn conformance_fixture() -> Option<Fixture> {
        let config = t3n_test_config()?;
        let storage = || T3nStorage::new(&config).expect("client");
        let (writer, remover) = (storage(), storage());
        let query_of = |storage_key: &str| {
            let [key] = <[TrustRecordKey; 1]>::try_from(
                TrustRecordKey::candidates_for_storage_key(storage_key),
            )
            .expect("one reading of the key");
            TrustRecordQuery::new(
                key.entity_id().clone(),
                key.authority_id().clone(),
                key.action().clone(),
                key.resource().clone(),
            )
        };
        Some(Fixture::new(storage()).with_peer(storage()).with_corrupter(
            // A record the contract accepts and the registry cannot read:
            // it has no `record_type`.
            move |storage_key: String| {
                let storage = writer.clone();
                Box::pin(async move {
                    let record = T3nStorage::id_input(&query_of(&storage_key));
                    let answer = storage
                        .call("record-create", json!({ "record": record }))
                        .await
                        .expect("write the undecodable record");
                    assert_eq!(answer.outcome, "OK", "{answer:?}");
                })
            },
            move |storage_key: String| {
                let storage = remover.clone();
                Box::pin(async move {
                    storage
                        .delete(query_of(&storage_key))
                        .await
                        .expect("remove the undecodable record");
                })
            },
        ))
    }

    crate::storage::conformance::repository_conformance_tests!(t3n_storage, conformance_fixture());

    type Seen = Arc<Mutex<Vec<(RequestHeaders, Value)>>>;

    /// A node that answers each call with the next of `answers`, and the calls
    /// it saw.
    async fn node(answers: Vec<(u16, Value)>) -> (T3nStorage, Seen) {
        let seen = Seen::default();
        let answers = Arc::new(Mutex::new(VecDeque::from(answers)));
        let calls = seen.clone();
        let app = axum::Router::new().route(
            "/api/invoke",
            post(
                move |headers: RequestHeaders, Json(body): Json<Value>| async move {
                    calls.lock().unwrap().push((headers, body));
                    let (status, answer) = answers.lock().unwrap().pop_front().unwrap();
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        Json(answer),
                    )
                        .into_response()
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let storage = T3nStorage::new(&T3nStorageConfig {
            node_url,
            organisation_did: "did:t3n:org".to_string(),
            contract_version: "1.0.0".to_string(),
            api_key: "test-key".to_string(),
        })
        .unwrap();
        (storage, seen)
    }

    fn query() -> TrustRecordQuery {
        TrustRecordQuery::new(
            EntityId::new("did:example:e"),
            AuthorityId::new("did:example:a"),
            Action::new("issue"),
            Resource::new("vc"),
        )
    }

    fn record() -> Value {
        json!({
            "entity_id": "did:example:e", "authority_id": "did:example:a",
            "action": "issue", "resource": "vc",
            "authorized": true, "record_type": "authorization",
        })
    }

    fn refused(reason: &str) -> (u16, Value) {
        (200, json!({ "outcome": "REFUSE", "reason": reason }))
    }

    #[tokio::test]
    async fn a_lookup_invokes_the_contract_with_the_key() {
        let (storage, seen) = node(vec![
            (200, json!({ "outcome": "OK", "record": record() })),
            (200, json!({ "outcome": "OK", "record": null })),
        ])
        .await;
        let found = storage.find_by_query(query()).await.unwrap();
        assert_eq!(found.unwrap().entity_id().as_str(), "did:example:e");
        assert_eq!(storage.find_by_query(query()).await.unwrap(), None);
        let seen = seen.lock().unwrap();
        let (headers, body) = &seen[0];
        assert_eq!(headers[API_KEY_HEADER], "test-key");
        assert_eq!(
            *body,
            json!({
                "contract_id": "tee:trust-registry/contracts",
                "contract_version": "1.0.0",
                "function_name": "record-get",
                "input": {
                    "organisation_did": "did:t3n:org",
                    "authority_id": "did:example:a", "action": "issue",
                    "resource": "vc", "entity_id": "did:example:e",
                },
            })
        );
    }

    #[tokio::test]
    async fn a_refusal_or_a_failed_call_is_never_an_absent_record() {
        let unavailable = (503, json!({ "error": "node starting" }));
        let limited = (429, json!({ "error": "slow down" }));
        let (storage, _) = node(vec![
            refused("not_a_registrar"),
            unavailable,
            limited,
            (200, json!({ "unexpected": true })),
        ])
        .await;
        for expected in [
            "QueryFailed",
            "ConnectionFailed",
            "QueryFailed",
            "QueryFailed",
        ] {
            let error = storage.find_by_query(query()).await.unwrap_err();
            assert!(format!("{error:?}").starts_with(expected), "{error:?}");
        }
    }

    #[tokio::test]
    async fn a_write_over_a_limit_is_the_senders_error() {
        let (storage, _) = node(vec![refused("record_too_large")]).await;
        let record = TrustRecord::deserialize(record()).unwrap();
        assert!(matches!(
            storage.create(record).await,
            Err(RepositoryError::ValidationError(_))
        ));
    }

    #[tokio::test]
    async fn a_listing_follows_the_cursor_and_stops_when_it_does_not_move() {
        let page = |next: Option<&str>| {
            (
                200,
                json!({ "outcome": "OK", "records": [record()], "next_cursor": next }),
            )
        };
        let (storage, seen) = node(vec![page(Some("01")), page(None)]).await;
        assert_eq!(storage.list().await.unwrap().records().len(), 1);
        assert_eq!(seen.lock().unwrap()[1].1["input"]["cursor"], "01");

        let (storage, _) = node(vec![page(Some("01")), page(Some("01"))]).await;
        assert!(matches!(
            storage.list().await,
            Err(RepositoryError::QueryFailed(_))
        ));
    }

    #[tokio::test]
    async fn an_error_never_holds_the_api_key() {
        let storage = T3nStorage::new(&T3nStorageConfig {
            node_url: "http://127.0.0.1:1".to_string(),
            organisation_did: "did:t3n:org".to_string(),
            contract_version: "1.0.0".to_string(),
            api_key: "s3cr3t".to_string(),
        })
        .unwrap();
        let error = storage.find_by_query(query()).await.unwrap_err();
        assert!(matches!(error, RepositoryError::ConnectionFailed(_)));
        assert!(!format!("{error:?}").contains("s3cr3t"), "{error:?}");
        assert!(!format!("{:?}", storage.client).contains("s3cr3t"));
    }
}
