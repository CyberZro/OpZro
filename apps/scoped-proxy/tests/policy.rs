#[path = "support/audit.rs"]
mod mock_audit;
#[path = "../src/policy_client.rs"]
pub mod policy_client;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use policy_client::{
    BoundManifest, EvaluationError, PlanBinding, PolicyClient, PolicyRequest, Reservation,
    StateError,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use tokio::{net::TcpListener, sync::mpsc};
use uuid::Uuid;

const ID: &str = "93939393-3232-4242-8181-121212121212";
const RECEIPT: &str = "301a8a70-da65-4c3a-a8e9-b1483cd3bd81";
const M4_TOKEN: &str = "loopback-test-only";
const PLAN_ID: &str = "bf5af540-147a-4976-844b-3f2b3ce5e4fd";
const PLAN_HASH: &str = "abababababababababababababababababababababababababababababababab";
const MISMATCH: &str = concat!(
    "00000000000000000000000000000000",
    "00000000000000000000000000000000",
);

#[tokio::test]
async fn records_policy_denial_for_the_bound_engagement() {
    let audit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (service, mut calls) = service(
        StatusCode::OK,
        json!({"allow":false,"reason":"SCOPE_DENIED"}).to_string(),
        &[],
    )
    .await;
    let client = PolicyClient::new(&format!("http://{}", audit.local_addr().unwrap()), &service)
        .unwrap()
        .with_audit_token(M4_TOKEN)
        .unwrap();
    let (digest, raw) = fixture_manifest();
    let id = Uuid::parse_str(ID).unwrap();
    let manifest = BoundManifest::from_provisioned(id, &digest, &raw).unwrap();
    let input = request();
    let plan = plan();
    let (decision, audit) = tokio::time::timeout(std::time::Duration::from_secs(4), async {
        tokio::join!(
            client.evaluate(&manifest, &plan, &input),
            mock_audit::acknowledge_audit(&audit, id, M4_TOKEN)
        )
    })
    .await
    .unwrap();
    assert_eq!(
        decision,
        Err(EvaluationError::Denied("SCOPE_DENIED".into()))
    );
    assert_eq!(audit["event_type"], "POLICY_DENIED");
    assert_eq!(
        calls.recv().await.unwrap().authorization.as_deref(),
        Some("Bearer loopback-test-only")
    );
    assert_eq!(
        audit["payload"],
        json!({
            "manifest_hash":digest, "reason":"SCOPE_DENIED", "method":input.method, "host":input.host
        })
    );
}

struct Received {
    method: hyper::Method,
    path: String,
    authorization: Option<String>,
    body: Bytes,
}

async fn service(
    status: StatusCode,
    body: String,
    receipts: &[&str],
) -> (String, mpsc::Receiver<Received>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel(1);
    let receipts: Vec<_> = receipts.iter().map(|s| s.to_string()).collect();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let serve = service_fn(move |req: Request<Incoming>| {
            let tx = tx.clone();
            let mut response = Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .header("X-Killswitch-Epoch", "0")
                .header("X-Policy-Killswitch-Epoch", "0");
            for receipt in &receipts {
                response = response.header("X-Policy-Reservation", receipt);
            }
            if !receipts.is_empty() {
                response = response
                    .header("X-Policy-Plan-ID", PLAN_ID)
                    .header("X-Policy-Plan-Hash", PLAN_HASH);
            }
            let response = response.body(Full::new(Bytes::from(body.clone()))).unwrap();
            async move {
                let (parts, body) = req.into_parts();
                let call = Received {
                    method: parts.method,
                    path: parts.uri.to_string(),
                    authorization: parts
                        .headers
                        .get(hyper::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned),
                    body: body.collect().await.unwrap().to_bytes(),
                };
                let _ = tx.send(call).await;
                Ok::<_, Infallible>(response)
            }
        });
        let _ = http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(socket), serve)
            .await;
    });
    (origin, rx)
}

/// Serve every connection, answering by the request path's final segment.
async fn routed_service(
    routes: Vec<(&'static str, StatusCode, String)>,
) -> (String, mpsc::UnboundedReceiver<Received>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let routes = std::sync::Arc::new(routes);
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            let routes = routes.clone();
            tokio::spawn(async move {
                let serve = service_fn(move |req: Request<Incoming>| {
                    let tx = tx.clone();
                    let routes = routes.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let path = parts.uri.path().to_owned();
                        let (status, body_text) = routes
                            .iter()
                            .find(|(suffix, _, _)| path.ends_with(suffix))
                            .map(|(_, status, body)| (*status, body.clone()))
                            .unwrap_or((StatusCode::NOT_FOUND, String::new()));
                        let _ = tx.send(Received {
                            method: parts.method,
                            path,
                            authorization: parts
                                .headers
                                .get(hyper::header::AUTHORIZATION)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_owned),
                            body: body.collect().await.unwrap().to_bytes(),
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .header("X-Killswitch-Epoch", "0")
                                .body(Full::new(Bytes::from(body_text)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), serve)
                    .await;
            });
        }
    });
    (origin, rx)
}

fn fixture_manifest() -> (String, Vec<u8>) {
    let raw = include_str!("../../../tests/fixtures/roe_sample.json")
        .replace("eng_9f82a1c4", ID)
        .into_bytes();
    (format!("{:x}", Sha256::digest(&raw)), raw)
}

fn request() -> PolicyRequest<'static> {
    PolicyRequest {
        method: "GET",
        host: "api.staging.example.com",
        ip: "198.51.100.21".parse().unwrap(),
        path: "/public",
        ts: "2026-12-02T12:00:00Z",
        scheme: "https",
        authority: "api.staging.example.com:443",
        path_and_query: "/public?sample=1",
        headers: Vec::new(),
        body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        request_digest: "1111111111111111111111111111111111111111111111111111111111111111",
    }
}

fn plan() -> PlanBinding {
    PlanBinding {
        id: Uuid::parse_str(PLAN_ID).unwrap(),
        hash: PLAN_HASH.into(),
    }
}

#[tokio::test]
async fn sends_exact_evaluation_and_returns_reservation() {
    let (origin, mut calls) = service(
        StatusCode::OK,
        json!({"allow":true,"reason":"ALLOWED"}).to_string(),
        &[RECEIPT],
    )
    .await;
    let client = PolicyClient::new(&origin, &origin)
        .unwrap()
        .with_audit_token(M4_TOKEN)
        .unwrap();
    let (digest, raw) = fixture_manifest();
    let id = Uuid::parse_str(ID).unwrap();
    let bound = BoundManifest::from_provisioned(id, &digest, &raw).unwrap();
    assert_eq!(bound.engagement_id(), id);
    assert_eq!(bound.breaker_threshold().get(), 5);
    assert_eq!(
        client.evaluate(&bound, &plan(), &request()).await,
        Ok(Reservation {
            id: Uuid::parse_str(RECEIPT).unwrap(),
            killswitch_epoch: 0,
            plan: plan(),
        })
    );
    let call = calls.recv().await.unwrap();
    assert_eq!(call.method, hyper::Method::POST);
    assert_eq!(call.path, "/evaluate");
    assert_eq!(
        call.authorization.as_deref(),
        Some("Bearer loopback-test-only")
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&call.body).unwrap(),
        json!({
            "manifest_hash": digest, "approved_plan_id": PLAN_ID, "approved_plan_hash": PLAN_HASH,
            "request": {"method":"GET","host":"api.staging.example.com","ip":"198.51.100.21","path":"/public","ts":"2026-12-02T12:00:00Z","scheme":"https","authority":"api.staging.example.com:443","path_and_query":"/public?sample=1","headers":[],"body_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","request_digest":"1111111111111111111111111111111111111111111111111111111111111111"}
        })
    );
}

#[test]
fn rejects_wrong_manifest_owner_and_mutated_content() {
    let (digest, mut raw) = fixture_manifest();
    assert!(BoundManifest::from_provisioned(Uuid::nil(), &digest, &raw).is_err());
    raw.push(b' ');
    assert!(BoundManifest::from_provisioned(Uuid::parse_str(ID).unwrap(), &digest, &raw).is_err());
}

#[tokio::test]
async fn denies_on_policy_reason_or_invalid_allow_response() {
    let (digest, raw) = fixture_manifest();
    let bound =
        BoundManifest::from_provisioned(Uuid::parse_str(ID).unwrap(), &digest, &raw).unwrap();
    let allowed = r#"{"allow":true,"reason":"ALLOWED"}"#;
    let denied = r#"{"allow":false,"reason":"SCOPE_DENIED"}"#;
    let cases: Vec<(_, _, &[&str], _)> = vec![
        (
            StatusCode::OK,
            denied,
            &[],
            EvaluationError::Denied("SCOPE_DENIED".into()),
        ),
        (
            StatusCode::FORBIDDEN,
            denied,
            &[],
            EvaluationError::Denied("SCOPE_DENIED".into()),
        ),
        (StatusCode::OK, allowed, &[], EvaluationError::Unavailable),
        (
            StatusCode::OK,
            allowed,
            &["bogus"],
            EvaluationError::Unavailable,
        ),
        (
            StatusCode::OK,
            allowed,
            &[RECEIPT, RECEIPT],
            EvaluationError::Unavailable,
        ),
        (
            StatusCode::FORBIDDEN,
            allowed,
            &[RECEIPT],
            EvaluationError::Unavailable,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            allowed,
            &[RECEIPT],
            EvaluationError::Unavailable,
        ),
        (
            StatusCode::OK,
            r#"{"allow":false,"allow":true,"reason":"ALLOWED"}"#,
            &[RECEIPT],
            EvaluationError::Unavailable,
        ),
    ];
    for (status, body, receipts, expected) in cases {
        let (origin, _) = service(status, body.into(), receipts).await;
        let client = PolicyClient::new(&origin, &origin)
            .unwrap()
            .with_audit_token(M4_TOKEN)
            .unwrap();
        assert_eq!(
            client.evaluate(&bound, &plan(), &request()).await,
            Err(expected),
            "{status} {body}"
        );
    }
}

#[tokio::test]
async fn rejects_evaluation_without_m4_credential_before_network() {
    let (origin, mut calls) = service(
        StatusCode::OK,
        json!({"allow":true,"reason":"ALLOWED"}).to_string(),
        &[RECEIPT],
    )
    .await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    let (digest, raw) = fixture_manifest();
    let bound =
        BoundManifest::from_provisioned(Uuid::parse_str(ID).unwrap(), &digest, &raw).unwrap();
    assert_eq!(
        client.evaluate(&bound, &plan(), &request()).await,
        Err(EvaluationError::Unavailable)
    );
    assert!(calls.try_recv().is_err());
}

#[tokio::test]
async fn gates_before_lock_and_after_halt_or_closure() {
    let (digest, _) = fixture_manifest();
    let other = || Some(("HALTED_KILLSWITCH", json!(digest)));
    let matching = |state: &'static str| Some((state, json!(digest)));
    // (validation-admission state, authority answer, provisioned digest, expected)
    #[allow(clippy::type_complexity)]
    let cases: Vec<(
        &str,
        Option<(&str, Value)>,
        Option<&str>,
        Result<(), StateError>,
    )> = vec![
        (
            "INIT_SCOPING",
            None,
            Some(digest.as_str()),
            Err(StateError::PreconditionFailed),
        ),
        (
            "HALTED_KILLSWITCH",
            None,
            Some(digest.as_str()),
            Err(StateError::PreconditionFailed),
        ),
        (
            "COMPLETED_ARCHIVED",
            None,
            Some(digest.as_str()),
            Err(StateError::PreconditionFailed),
        ),
        (
            "UNKNOWN",
            None,
            Some(digest.as_str()),
            Err(StateError::Unavailable),
        ),
        ("ROE_LOCKED", None, None, Err(StateError::Unavailable)),
        (
            "ROE_LOCKED",
            matching("ROE_LOCKED"),
            Some(digest.as_str()),
            Ok(()),
        ),
        (
            "EVIDENCE_VERIFICATION",
            matching("EVIDENCE_VERIFICATION"),
            Some(digest.as_str()),
            Ok(()),
        ),
        // ADR-0021: the validation-admission authority is the pause; a matching
        // digest is a necessary, not a sufficient, condition for admission.
        (
            "CONTROLLED_VALIDATION",
            matching("CONTROLLED_VALIDATION"),
            Some(digest.as_str()),
            Ok(()),
        ),
        (
            "CONTROLLED_VALIDATION",
            Some(("CONTROLLED_VALIDATION", json!(MISMATCH))),
            Some(digest.as_str()),
            Err(StateError::Unavailable),
        ),
        (
            "CONTROLLED_VALIDATION",
            Some(("CONTROLLED_VALIDATION", Value::Null)),
            Some(digest.as_str()),
            Err(StateError::Unavailable),
        ),
        (
            "CONTROLLED_VALIDATION",
            Some(("CONTROLLED_VALIDATION", json!("ABC"))),
            Some(digest.as_str()),
            Err(StateError::Unavailable),
        ),
        (
            "CONTROLLED_VALIDATION",
            other(),
            Some(digest.as_str()),
            Err(StateError::Unavailable),
        ),
        (
            "CONTROLLED_VALIDATION",
            matching("CONTROLLED_VALIDATION"),
            Some(MISMATCH),
            Err(StateError::Unavailable),
        ),
    ];
    for (state, authority, local_hash, expected) in cases {
        let authority_body = authority
            .as_ref()
            .map_or_else(String::new, |(state, hash)| {
                json!({"state":state,"roe_manifest_hash":hash}).to_string()
            });
        let (origin, mut calls) = routed_service(vec![
            (
                "/validation-admission",
                StatusCode::OK,
                json!({"state":state}).to_string(),
            ),
            ("/authority", StatusCode::OK, authority_body),
        ])
        .await;
        let client = PolicyClient::new(&origin, &origin)
            .unwrap()
            .with_audit_token(M4_TOKEN)
            .unwrap();
        assert_eq!(
            client
                .check_state(Uuid::parse_str(ID).unwrap(), local_hash)
                .await,
            expected,
            "{state} {authority:?} {local_hash:?}"
        );
        let admission = calls.recv().await.unwrap();
        assert_eq!(admission.method, hyper::Method::GET);
        assert_eq!(
            admission.path,
            format!("/engagements/{ID}/validation-admission")
        );
        assert_eq!(admission.authorization, None);
        if authority.is_some() && local_hash.is_some() {
            let call = calls.recv().await.unwrap();
            assert_eq!(call.method, hyper::Method::GET);
            assert_eq!(call.path, format!("/engagements/{ID}/authority"));
            assert_eq!(
                call.authorization.as_deref(),
                Some("Bearer loopback-test-only")
            );
        }
        assert!(
            calls.try_recv().is_err(),
            "unexpected extra authority request"
        );
    }
}

#[tokio::test]
async fn paused_admission_wins_before_any_manifest_authority_request() {
    let (digest, _) = fixture_manifest();
    let (origin, mut calls) = routed_service(vec![
        ("/validation-admission", StatusCode::LOCKED, String::new()),
        (
            "/authority",
            StatusCode::OK,
            json!({"state":"CONTROLLED_VALIDATION","roe_manifest_hash":digest}).to_string(),
        ),
    ])
    .await;
    let client = PolicyClient::new(&origin, &origin)
        .unwrap()
        .with_audit_token(M4_TOKEN)
        .unwrap();
    assert_eq!(
        client
            .check_state(Uuid::parse_str(ID).unwrap(), Some(&digest))
            .await,
        Err(StateError::PreconditionFailed)
    );
    assert_eq!(
        calls.recv().await.unwrap().path,
        format!("/engagements/{ID}/validation-admission")
    );
    assert!(calls.try_recv().is_err(), "authority was read while paused");
}

#[tokio::test]
async fn manifest_authority_failures_fail_closed() {
    let (digest, _) = fixture_manifest();
    for (status, body, expected) in [
        (
            StatusCode::UNAUTHORIZED,
            String::new(),
            StateError::Unavailable,
        ),
        (
            StatusCode::LOCKED,
            String::new(),
            StateError::PreconditionFailed,
        ),
        (
            StatusCode::OK,
            json!({"state":"ROE_LOCKED","roe_manifest_hash":digest,"extra":1}).to_string(),
            StateError::Unavailable,
        ),
        (StatusCode::OK, "{".into(), StateError::Unavailable),
    ] {
        let (origin, _) = routed_service(vec![
            (
                "/validation-admission",
                StatusCode::OK,
                json!({"state":"ROE_LOCKED"}).to_string(),
            ),
            ("/authority", status, body),
        ])
        .await;
        let client = PolicyClient::new(&origin, &origin)
            .unwrap()
            .with_audit_token(M4_TOKEN)
            .unwrap();
        assert_eq!(
            client
                .check_state(Uuid::parse_str(ID).unwrap(), Some(&digest))
                .await,
            Err(expected)
        );
    }
    // Without an audit credential the authority is never requested unauthenticated.
    let (origin, mut calls) = routed_service(vec![(
        "/validation-admission",
        StatusCode::OK,
        json!({"state":"ROE_LOCKED"}).to_string(),
    )])
    .await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client
            .check_state(Uuid::parse_str(ID).unwrap(), Some(&digest))
            .await,
        Err(StateError::Unavailable)
    );
    calls.recv().await.unwrap();
    assert!(calls.try_recv().is_err());
}

#[tokio::test]
async fn unknown_engagement_and_missing_orchestrator_route_are_distinct() {
    let (digest, _) = fixture_manifest();
    for (status, body, expected) in [
        (
            StatusCode::NOT_FOUND,
            json!({"reason":"ENGAGEMENT_NOT_FOUND"}),
            StateError::PreconditionFailed,
        ),
        (
            StatusCode::NOT_FOUND,
            json!({"detail":"Not Found"}),
            StateError::Unavailable,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"reason":"ENGAGEMENT_NOT_FOUND"}),
            StateError::Unavailable,
        ),
    ] {
        let (origin, _) = service(status, body.to_string(), &[]).await;
        let client = PolicyClient::new(&origin, &origin)
            .unwrap()
            .with_audit_token("loopback-test-only")
            .unwrap();
        assert_eq!(
            client
                .check_state(Uuid::parse_str(ID).unwrap(), Some(&digest))
                .await,
            Err(expected)
        );
    }
}

#[tokio::test]
async fn pause_invalidates_an_in_flight_reservation_before_origin_work() {
    let (origin, mut calls) = service(StatusCode::LOCKED, String::new(), &[]).await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client
            .check_authority(
                Uuid::parse_str(ID).unwrap(),
                &Reservation {
                    id: Uuid::parse_str(RECEIPT).unwrap(),
                    killswitch_epoch: 0,
                    plan: plan(),
                }
            )
            .await,
        Err(StateError::PreconditionFailed)
    );
    assert_eq!(
        calls.recv().await.unwrap().path,
        format!("/engagements/{ID}/validation-admission")
    );
}

#[tokio::test]
async fn resolves_only_the_active_hash_bound_plan() {
    let (origin, _) = service(
        StatusCode::OK,
        json!({"state":"CONTROLLED_VALIDATION","approval":{
            "plan_id":PLAN_ID,"plan_hash":PLAN_HASH,"action":{}
        }})
        .to_string(),
        &[],
    )
    .await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client.active_plan(Uuid::parse_str(ID).unwrap()).await,
        Ok(plan())
    );
}

#[tokio::test]
async fn final_authority_check_rejects_changed_control() {
    let (origin, mut calls) = service(
        StatusCode::OK,
        json!({"state":"CONTROLLED_VALIDATION","approval":{
            "plan_id":PLAN_ID,"plan_hash":PLAN_HASH,"action":{}
        }})
        .to_string(),
        &[],
    )
    .await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client
            .check_authority(
                Uuid::parse_str(ID).unwrap(),
                &Reservation {
                    id: Uuid::parse_str(RECEIPT).unwrap(),
                    killswitch_epoch: 1,
                    plan: plan(),
                }
            )
            .await,
        Err(StateError::PreconditionFailed)
    );
    assert_eq!(
        calls.recv().await.unwrap().path,
        format!("/engagements/{ID}/validation-admission")
    );
}

#[tokio::test]
async fn final_authority_check_rejects_plan_substitution() {
    let (origin, _) = service(
        StatusCode::OK,
        json!({"state":"CONTROLLED_VALIDATION","approval":{
            "plan_id":PLAN_ID,"plan_hash":"cd".repeat(32),"action":{}
        }})
        .to_string(),
        &[],
    )
    .await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client
            .check_authority(
                Uuid::parse_str(ID).unwrap(),
                &Reservation {
                    id: Uuid::parse_str(RECEIPT).unwrap(),
                    killswitch_epoch: 0,
                    plan: plan(),
                }
            )
            .await,
        Err(StateError::PreconditionFailed)
    );
}

#[tokio::test]
async fn stop_requires_publication_acknowledgement() {
    let token = "stop-only-test-token";
    for published in [false, true] {
        let (origin, mut calls) = service(StatusCode::OK, json!({
            "next_state":"HALTED_KILLSWITCH","status":"halted","ledger_hash":null,"notification_published":published
        }).to_string(), &[]).await;
        let client = PolicyClient::new(&origin, &origin)
            .unwrap()
            .with_killswitch_token(token)
            .unwrap();
        assert_eq!(
            client.halt(Uuid::parse_str(ID).unwrap()).await.is_ok(),
            published
        );
        let call = calls.recv().await.unwrap();
        assert_eq!(call.method, hyper::Method::POST);
        assert_eq!(call.path, format!("/engagements/{ID}/killswitch"));
        assert_eq!(
            call.authorization.as_deref(),
            Some("Bearer stop-only-test-token")
        );
        assert!(call.body.is_empty());
    }
}

#[tokio::test]
async fn stop_fails_closed_without_a_credential() {
    let (origin, _) = service(StatusCode::OK, "{}".into(), &[]).await;
    let client = PolicyClient::new(&origin, &origin).unwrap();
    assert_eq!(
        client.halt(Uuid::parse_str(ID).unwrap()).await,
        Err(StateError::Unavailable)
    );
}
