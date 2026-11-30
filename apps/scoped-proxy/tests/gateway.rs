#[path = "support/audit.rs"]
mod mock_audit;
#[path = "support/redis.rs"]
mod mock_redis;
#[path = "support/auth.rs"]
mod proxy_auth;

use std::{fs, net::SocketAddr, path::PathBuf, process::Stdio, time::Duration};

use mock_redis::{MockRedis, Subscription};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::timeout,
};
use uuid::Uuid;

const ID: &str = "fb66cc64-81d2-4a0e-94db-324575c967c1";
const OTHER_ID: &str = "9af27b4f-d1c0-4ff5-83a4-0a45d4303701";
const OTHER_CLIENT_SEED: [u8; 32] = [0x22; 32];
const TEST_TOKEN: &str = "test-only-gateway-audit-token";
const SETUP: Duration = Duration::from_secs(4);

struct Gateway {
    _process: Child,
    proxy: SocketAddr,
    orchestrator: TcpListener,
    policy: TcpListener,
    evidence: TcpListener,
    target: TcpListener,
    redis: Subscription,
    root: PathBuf,
    manifest_hash: String,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self._process.start_kill();
        let _ = fs::remove_dir_all(&self.root);
    }
    outbox: PathBuf,
}

impl Gateway {
    async fn start() -> Self {
        let redis = MockRedis::start().await;
        let orchestrator = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let policy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evidence = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = std::env::temp_dir().join(format!("redops-gateway-{}", Uuid::new_v4()));
        let workspace = root.join(ID);
        fs::create_dir_all(&workspace).unwrap();
        let manifest = json!({
            "engagement_id":ID,
            "traffic_constraints":{"circuit_breaker_5xx_threshold":5},
        })
        .to_string();
        let manifest_hash = format!("{:x}", Sha256::digest(manifest.as_bytes()));
        fs::write(workspace.join("manifest.json"), manifest).unwrap();
        fs::write(workspace.join("manifest.sha256"), &manifest_hash).unwrap();
        let root = std::env::temp_dir().join(format!("m4-gateway-{}", Uuid::new_v4()));
        let outbox = root.join("outbox");
        fs::create_dir(&root).unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_scoped-proxy"))
            .env("SCOPED_PROXY_LISTEN", "127.0.0.1:0")
            .env("SCOPED_PROXY_WORKSPACE_DIR", &root)
            .env(
                "ORCHESTRATOR_URL",
                format!("http://{}", orchestrator.local_addr().unwrap()),
            )
            .env(
                "POLICY_URL",
                format!("http://{}", policy.local_addr().unwrap()),
            )
            .env(
                "EVIDENCE_URL",
                format!("http://{}", evidence.local_addr().unwrap()),
            )
            .env("SCOPED_PROXY_REJECTION_OUTBOX_DIR", &outbox)
            .env("REDIS_URL", format!("redis://{}", redis.address()))
            .env("M4_AUDIT_TOKEN", TEST_TOKEN)
            .env(
                "SCOPED_PROXY_CLIENT_PUBLIC_KEYS",
                proxy_auth::bindings(&[
                    (ID, proxy_auth::CLIENT_SEED),
                    (OTHER_ID, OTHER_CLIENT_SEED),
                ]),
            )
            .env("M4_KILLSWITCH_TOKEN", "test-only-gateway-stop-token")
            .env("TOKIO_WORKER_THREADS", "2")
            .env_remove("SCOPED_PROXY_OUTBOX_DIR")
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
        let line = timeout(SETUP, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let proxy = line.strip_prefix("Listening on ").unwrap().parse().unwrap();
        let subscription = redis.accept_subscription().await;
        let gateway = Self {
            _process: process,
            proxy,
            orchestrator,
            policy,
            evidence,
            target,
            redis: subscription,
            root,
            manifest_hash,
            outbox,
        };
        // A missing ID distinguishes an acknowledged subscription from setup.
        timeout(SETUP, async {
            loop {
                let reply = read_reply(gateway.request(false, &[]).await).await;
                match reply.0 {
                    400 => break,
                    503 => tokio::task::yield_now().await,
                    status => panic!("unexpected readiness response {status}"),
                }
            }
        })
        .await
        .unwrap();
        gateway
    }

    async fn request(&self, connect: bool, ids: &[&str]) -> TcpStream {
        self.request_with_capability(
            connect,
            ids,
            &proxy_auth::capability(ID, proxy_auth::CLIENT_SEED),
        )
        .await
    }

    async fn request_with_capability(
        &self,
        connect: bool,
        ids: &[&str],
        capability: &str,
    ) -> TcpStream {
        let target = self.target.local_addr().unwrap();
        let line = if connect {
            format!("CONNECT {target}")
        } else {
            format!("GET http://{target}/audit")
        };
        let mut wire = format!("{line} HTTP/1.1\r\nHost: {target}\r\n");
        for id in ids {
            wire.push_str(&format!("X-Security-Assessment-ID: {id}\r\n"));
        }
        wire.push_str(&format!(
            "Proxy-Authorization: RedOps-Ed25519 {capability}\r\n"
        ));
        wire.push_str("Connection: close\r\n\r\n");
        let mut stream = TcpStream::connect(self.proxy).await.unwrap();
        stream.write_all(wire.as_bytes()).await.unwrap();
        stream
    }

    async fn state_call(&self) -> TcpStream {
        let (stream, _) = self.orchestrator.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(
            line,
            format!("GET /engagements/{ID}/authority HTTP/1.1\r\n")
        );
        let mut authenticated = false;
        assert_eq!(line, format!("GET /engagements/{ID}/validation-admission HTTP/1.1\r\n"));
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if line.eq_ignore_ascii_case(&format!("Authorization: Bearer {TEST_TOKEN}\r\n")) {
                authenticated = true;
            }
        }
        assert!(authenticated);
        reader.into_inner()
    }

    async fn assert_no_egress(&self) {
        for listener in [&self.target, &self.policy] {
            assert!(
                timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    async fn assert_no_downstream_call(&self) {
        for listener in [&self.orchestrator, &self.policy, &self.target] {
            assert!(
                timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err()
            );
        }
    }
}

async fn acknowledge_evidence(listener: &TcpListener) -> Vec<u8> {
    let (socket, _) = listener.accept().await.unwrap();
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line, "PUT /artifacts HTTP/1.1\r\n");
    let mut length = None;
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let mut body = vec![0; length.unwrap()];
    reader.read_exact(&mut body).await.unwrap();
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    body
}

async fn read_reply(mut stream: TcpStream) -> (u16, Value) {
    let mut wire = String::new();
    stream.read_to_string(&mut wire).await.unwrap();
    let (headers, body) = wire.split_once("\r\n\r\n").unwrap();
    let code = headers
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, serde_json::from_str(body).unwrap())
}

#[tokio::test]
async fn paused_admission_refuses_http_and_connect_before_any_downstream_call() {
    timeout(SETUP, async {
        let gateway = Gateway::start().await;
        for connect in [false, true] {
            let caller = gateway.request(connect, &[ID]).await;
            let mut authority = gateway.state_call().await;
            authority.write_all(b"HTTP/1.1 423 Locked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            assert_eq!(read_reply(caller).await.0, 412);
        }
        gateway.assert_no_downstream_call().await;
    }).await.unwrap();
}

#[tokio::test]
async fn enforces_state_at_the_listener_before_any_reservation_or_target_connection() {
    timeout(SETUP, async {
        let gateway = Gateway::start().await;
        for invalid_ids in [vec![], vec!["invalid"], vec![ID, ID]] {
            let reply = read_reply(gateway.request(false, &invalid_ids).await).await;
            assert_eq!(reply, (400, json!({"reason": "INVALID_ASSESSMENT_ID"})));
        }
        for (state, connect, code, reason) in [
            ("INIT_SCOPING", false, 412, "PRECONDITION_FAILED"),
            ("HALTED_KILLSWITCH", false, 412, "PRECONDITION_FAILED"),
            ("COMPLETED_ARCHIVED", true, 412, "PRECONDITION_FAILED"),
            ("CONTROLLED_VALIDATION", false, 412, "PRECONDITION_FAILED"),
            (
                "CONTROLLED_VALIDATION",
                true,
                412,
                "PRECONDITION_FAILED",
            ),
        ] {
            let caller = gateway.request(connect, &[ID]).await;
            let mut upstream = gateway.state_call().await;
            let body = json!({
                "state":state, "roe_manifest_hash":&gateway.manifest_hash,
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            upstream.write_all(response.as_bytes()).await.unwrap();
            if code == 403 {
                let (artifact, (event_id, body, _)) = tokio::join!(
                    acknowledge_evidence(&gateway.evidence),
                    mock_audit::respond_to_audit(
                        &gateway.orchestrator,
                        Uuid::parse_str(ID).unwrap(),
                        TEST_TOKEN,
                        201,
                    )
                );
                assert_eq!(body["event_type"], "TUNNEL_REJECTED");
                assert_eq!(
                    body["payload"],
                    json!({
                        "reason":reason,
                        "phase":"before_200",
                        "prefix_hex":"",
                        "evidence_sha256":format!("{:x}", Sha256::digest(&artifact)),
                    })
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&artifact).unwrap(),
                    json!({
                        "diagnostic_id":event_id,
                        "engagement_id":ID,
                        "reason":reason,
                        "prefix_hex":"",
                    })
                );
            }
            assert_eq!(read_reply(caller).await, (code, json!({"reason":reason})));
        }
        gateway.assert_no_egress().await;
    })
    .await
    .expect("gateway denial test timed out");
}

#[tokio::test]
async fn rejects_cross_engagement_capabilities_before_any_downstream_call() {
    timeout(SETUP, async {
        let gateway = Gateway::start().await;
        let forged = proxy_auth::capability(OTHER_ID, proxy_auth::CLIENT_SEED);
        for connect in [false, true] {
            let caller = gateway
                .request_with_capability(connect, &[OTHER_ID], &forged)
                .await;
            assert_eq!(
                read_reply(caller).await,
                (407, json!({"reason": "PROXY_AUTHENTICATION_REQUIRED"}))
            );
            gateway.assert_no_downstream_call().await;
        }
    })
    .await
    .expect("cross-engagement authentication test timed out");
}

#[tokio::test]
async fn redis_stop_preempts_an_in_flight_state_check() {
    timeout(SETUP, async {
        let mut gateway = Gateway::start().await;
        let caller = gateway.request(false, &[ID]).await;
        let _stalled_state_call = gateway.state_call().await;
        let stop_result = timeout(Duration::from_millis(100), async {
            gateway.redis.send_halt(Uuid::parse_str(ID).unwrap()).await;
            read_reply(caller).await
        })
        .await
        .expect("pending request did not close within 100 ms of the Redis stop");
        let denied = (412, json!({"reason":"PRECONDITION_FAILED"}));
        assert_eq!(stop_result, denied);
        let caller = gateway.request(false, &[ID]).await;
        assert_eq!(read_reply(caller).await, denied);
        assert!(
            timeout(Duration::from_millis(20), gateway.orchestrator.accept())
                .await
                .is_err()
        );
        gateway.assert_no_egress().await;
    })
    .await
    .expect("gateway stop test timed out");
}

#[tokio::test]
async fn audit_outage_leaves_pre_200_rejection_in_the_durable_outbox() {
    timeout(SETUP, async {
        let gateway = Gateway::start().await;
        let caller = gateway.request(true, &[ID]).await;
        let mut state = gateway.state_call().await;
        let body = json!({
            "state":"CONTROLLED_VALIDATION",
            "state":"EVIDENCE_VERIFICATION",
            "roe_manifest_hash":&gateway.manifest_hash,
        })
        .to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        state.write_all(head.as_bytes()).await.unwrap();
        state.write_all(body.as_bytes()).await.unwrap();
        state.write_all(body).await.unwrap();
        let _artifact = acknowledge_evidence(&gateway.evidence).await;
        let (mut pending, _) = gateway.orchestrator.accept().await.unwrap();
        let mut first = String::new();
        BufReader::new(&mut pending)
            .read_line(&mut first)
            .await
            .unwrap();
        assert_eq!(
            first,
            format!("POST /engagements/{ID}/audit-events HTTP/1.1\r\n")
        );
        assert_eq!(
            read_reply(caller).await,
            (403, json!({"reason":"OPAQUE_TUNNEL_NOT_ALLOWED"}))
        );
        let records: Vec<_> = fs::read_dir(&gateway.outbox)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(
            records.len(),
            1,
            "unacknowledged audit lost its outbox record"
        );
        gateway.assert_no_egress().await;
    })
    .await
    .expect("durable rejection test timed out");
}
