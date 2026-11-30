pub mod auth;
pub mod breaker;
pub mod delivery;
pub mod evidence_client;
pub mod inspection;
pub mod policy_client;
pub mod tls;
pub mod transport;

use std::{convert::Infallible, env, error::Error, io, net::SocketAddr, sync::Arc, time::Duration};

use breaker::Breaker;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, header, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use policy_client::{PolicyClient, StateError};
use serde::Serialize;
use tokio::{net::TcpListener, sync::Semaphore};
use uuid::Uuid;

type Reply = Response<Full<Bytes>>;

fn deny(status: StatusCode, reason: impl Serialize) -> Reply {
    #[derive(Serialize)]
    struct Rejection<T> {
        reason: T,
    }
    let body = serde_json::to_vec(&Rejection { reason }).expect("fixed reason serializes to JSON");
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .expect("static response headers")
}

fn stop_response(breaker: &Breaker) -> Reply {
    if breaker.ready() {
        deny(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED")
    } else {
        deny(StatusCode::SERVICE_UNAVAILABLE, "KILLSWITCH_UNAVAILABLE")
    }
}

fn proxy_auth_required() -> Reply {
    let mut response = deny(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        "PROXY_AUTHENTICATION_REQUIRED",
    );
    response.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        header::HeaderValue::from_static(auth::CHALLENGE),
    );
    response
}

async fn handle(
    mut req: Request<Incoming>,
    authorizer: &auth::ClientAuthorizer,
    policy: &PolicyClient,
    breaker: &Breaker,
    transport: &transport::Transport,
) -> Reply {
    if !breaker.ready() {
        return stop_response(breaker);
    }
    let mut ids = req.headers().get_all("X-Security-Assessment-ID").iter();
    let id = ids
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::parse_str(v).ok());
    let Some(id) = id.filter(|_| ids.next().is_none()) else {
        return deny(StatusCode::BAD_REQUEST, "INVALID_ASSESSMENT_ID");
    };
    if !authorizer.authorized(req.headers(), id) {
        return proxy_auth_required();
    }
    let timing = transport::Timing::start();
    let phase_started = tokio::time::Instant::now();
    let state = tokio::select! {
        biased;
        () = breaker.wait_blocked(id) => return stop_response(breaker),
        result = transport::Timing::measure_work(
            &timing,
            policy.check_state(id, transport.manifest_digest(id)),
        ) => result,
    };
    transport::Timing::record(&timing, "state", phase_started);
    if breaker.blocked(id) {
        return stop_response(breaker);
    }
    match state {
        Err(StateError::PreconditionFailed) => {
            deny(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED")
        }
        Err(StateError::Unavailable) => deny(StatusCode::SERVICE_UNAVAILABLE, "STATE_UNAVAILABLE"),
        Ok(()) if req.method() == Method::CONNECT => {
            let setup_started = tokio::time::Instant::now();
            let inspection = transport
                .workspace_root()
                .filter(|_| transport.provisioned(id))
                .and_then(|root| {
                    let target = transport::target(req.uri().authority()?.as_str(), 443).ok()?;
                    // CONNECT requires explicit authority form, including a port.
                    if req.uri().scheme().is_some()
                        || req.uri().path_and_query().is_some()
                        || req.uri().authority()?.port_u16().is_none()
                    {
                        return None;
                    }
                    let mut hosts = req.headers().get_all(header::HOST).iter();
                    let host = transport::target(hosts.next()?.to_str().ok()?, 443).ok()?;
                    if hosts.next().is_some()
                        || host.host != target.host
                        || host.port != target.port
                    {
                        return None;
                    }
                    let ca = inspection::WorkspaceCa::load(root, id).ok()?;
                    Some((target.clone(), ca.server_config(&target.host).ok()?))
                });
            let setup_ns = if timing.is_some() {
                transport::Timing::processing_ns(&timing)
            } else {
                setup_started.elapsed().as_nanos().min(u64::MAX as u128) as u64
            };
            let Some(outbox) = transport.rejection_outbox().cloned() else {
                return deny(StatusCode::SERVICE_UNAVAILABLE, "OUTBOX_UNAVAILABLE");
            };
            let Some(rejection_slot) = outbox.try_reserve(id) else {
                return deny(StatusCode::SERVICE_UNAVAILABLE, "OUTBOX_UNAVAILABLE");
            };
            if let Some((target, config)) = inspection {
                let Some(session_permit) = transport.try_tls_permit() else {
                    return deny(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "INSPECTION_CAPACITY_UNAVAILABLE",
                    );
                };
                let upgrade = hyper::upgrade::on(&mut req);
                let transport = transport.with_tls_setup(setup_ns);
                let breaker = breaker.clone();
                tokio::spawn(async move {
                    let _session_permit = session_permit;
                    let upgraded = tokio::select! {
                        biased;
                        () = breaker.wait_blocked(id) => return,
                        result = tokio::time::timeout(Duration::from_secs(5), upgrade) => match result { Ok(Ok(upgraded)) => upgraded, _ => return },
                    };
                    let ingress = tokio::select! {
                        biased;
                        () = breaker.wait_blocked(id) => return,
                        result = transport.measure_tls_setup(tls::classify_ingress(
                            TokioIo::new(upgraded),
                            id,
                            Uuid::new_v4(),
                            Duration::from_millis(250),
                            move |record| async move {
                                outbox
                                    .enqueue_tunnel_rejection(
                                        record.engagement_id,
                                        record.diagnostic_id,
                                        delivery::RejectionPhase::After200,
                                        record.reason.as_str(),
                                        record.prefix_hex,
                                        rejection_slot,
                                    )
                                    .await
                                    .is_ok()
                            },
                        )) => result,
                    };
                    match ingress {
                        tls::Ingress::Candidate { prefix, client } => {
                            tokio::select! {
                                biased;
                                () = breaker.wait_blocked(id) => (),
                                _ = inspection::serve(client, prefix, config, id, target, transport) => (),
                            }
                        }
                        tls::Ingress::Rejected(rejection) => {
                            if !rejection.durable {
                                eprintln!(
                                    "Tunnel rejection {} could not be retained in the outbox",
                                    rejection.record.diagnostic_id
                                );
                            }
                            if let Some(error) = rejection.read_error {
                                eprintln!(
                                    "Tunnel rejection {} followed an ingress read error: {error}",
                                    rejection.record.diagnostic_id
                                );
                            }
                            if let Err(error) = rejection.close_result {
                                eprintln!(
                                    "Tunnel rejection {} close failed: {error}",
                                    rejection.record.diagnostic_id
                                );
                            }
                        }
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .expect("CONNECT response");
            }
            let reason = tls::RejectionReason::OpaqueTunnelNotAllowed;
            let event_id = Uuid::new_v4();
            tokio::select! {
                biased;
                () = breaker.wait_blocked(id) => stop_response(breaker),
                result = outbox.enqueue_tunnel_rejection(
                    id,
                    event_id,
                    delivery::RejectionPhase::Before200,
                    reason.as_str(),
                    String::new(),
                    rejection_slot,
                ) => match result {
                    Ok(()) => deny(StatusCode::FORBIDDEN, reason),
                    Err(_) => deny(StatusCode::SERVICE_UNAVAILABLE, "OUTBOX_UNAVAILABLE"),
                },
            }
        }
        Ok(()) => transport.forward_traced(req, id, None, timing).await,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let authorizer = auth::ClientAuthorizer::from_environment()?;
    let policy = PolicyClient::new(&env::var("ORCHESTRATOR_URL")?, &env::var("POLICY_URL")?)?
        .with_audit_token(&env::var("M4_AUDIT_TOKEN")?)?
        .with_killswitch_token(&env::var("M4_KILLSWITCH_TOKEN")?)?;
    let redis = redis::Client::open(env::var("REDIS_URL")?)?;
    let listen: SocketAddr = env::var("SCOPED_PROXY_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;
    let listener = TcpListener::bind(listen).await?;
    let breaker = Breaker::default();
    let transport =
        transport::Transport::from_environment(policy.clone(), breaker.clone(), redis.clone())?;
    let engagements = transport.engagements();
    let subscriber = breaker.clone();
    let subscriber_policy = policy.clone();
    tokio::spawn(async move {
        if subscriber
            .listen_reconciled(redis, &subscriber_policy, &engagements)
            .await
            .is_err()
        {
            eprintln!("Killswitch subscription unavailable. Ingress will receive a denial.");
        }
    });
    println!("Listening on {}", listener.local_addr()?);
    let connections = Arc::new(Semaphore::new(256));
    loop {
        let permit = connections.clone().acquire_owned().await?;
        let (stream, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        stream.set_nodelay(true)?;
        let policy = policy.clone();
        let breaker = breaker.clone();
        let transport = transport.clone();
        let authorizer = authorizer.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(|req| async {
                Ok::<_, Infallible>(handle(req, &authorizer, &policy, &breaker, &transport).await)
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}
