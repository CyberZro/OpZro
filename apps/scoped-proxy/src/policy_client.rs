//! Clients for the M2 state and M3 admission APIs.
//! Each successful evaluation reserves a worker in M3 and must be settled.

use reqwest::{Client, Response, StatusCode, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, num::NonZeroU64, time::Duration};
use uuid::Uuid;

#[derive(Clone)]
pub struct PolicyClient {
    http: Client,
    orchestrator: Url,
    policy: Url,
    audit_authorization: Option<reqwest::header::HeaderValue>,
    killswitch_authorization: Option<reqwest::header::HeaderValue>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuditError {
    MissingCredential,
    Rejected(StatusCode),
    Unconfirmed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StateError {
    PreconditionFailed,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EvaluationError {
    Denied(String),
    Unavailable,
}

pub struct ApprovedPlanBinding {
    pub id: Uuid,
    pub digest: String,
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub id: Uuid,
    pub killswitch_epoch: u64,
    pub plan: PlanBinding,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ControlState {
    state: String,
    pub killswitch_epoch: u64,
    approval: Option<PlanBinding>,
}

impl ControlState {
    pub fn halted(&self) -> bool {
        self.state == "HALTED_KILLSWITCH"
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct PlanBinding {
    #[serde(rename = "plan_id")]
    pub id: Uuid,
    #[serde(rename = "plan_hash")]
    pub hash: String,
}

/// These fields refer to the exact raw manifest whose digest selects M3's
/// provisioned file. The caller supplies only its assessment ID.
pub struct BoundManifest {
    digest: String,
    engagement_id: Uuid,
    breaker_threshold: NonZeroU64,
}

impl BoundManifest {
    /// `expected_digest` and `document` must come from operator provisioning.
    /// M3 validates the complete frozen schema before granting a reservation.
    pub fn from_provisioned(
        engagement_id: Uuid,
        expected_digest: &str,
        document: &[u8],
    ) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        struct ManifestFields {
            engagement_id: Uuid,
            traffic_constraints: Constraints,
        }
        #[derive(Deserialize)]
        struct Constraints {
            circuit_breaker_5xx_threshold: NonZeroU64,
        }
        let digest = format!("{:x}", Sha256::digest(document));
        if digest != expected_digest {
            return Err("manifest digest mismatch");
        }
        let fields: ManifestFields =
            serde_json::from_slice(document).map_err(|_| "invalid manifest binding")?;
        if fields.engagement_id != engagement_id {
            return Err("manifest belongs to a different engagement");
        }
        Ok(Self {
            digest,
            engagement_id,
            breaker_threshold: fields.traffic_constraints.circuit_breaker_5xx_threshold,
        })
    }

    pub fn engagement_id(&self) -> Uuid {
        self.engagement_id
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn breaker_threshold(&self) -> NonZeroU64 {
        self.breaker_threshold
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct PolicyHeader {
    pub name: String,
    pub value_hex: String,
}

#[derive(Serialize)]
pub struct PolicyRequest<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub host: &'a str,
    pub ip: IpAddr,
    pub path: &'a str,
    pub path_and_query: &'a str,
    pub headers: &'a [PolicyHeader],
    pub body_sha256: &'a str,
    pub ts: &'a str,
    pub approved_plan_id: Uuid,
    pub approved_plan_hash: &'a str,
    pub scheme: &'a str,
    pub authority: &'a str,
    pub path_and_query: &'a str,
    pub headers: Vec<PolicyHeader>,
    pub body_sha256: &'a str,
    pub request_digest: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyHeader {
    pub name: String,
    pub value_hex: String,
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn service_origin(value: &str) -> Result<Url, &'static str> {
    let url = Url::parse(value).map_err(|_| "invalid service origin")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("expected an HTTP(S) service origin");
    }
    Ok(url)
}

async fn read_json<T: DeserializeOwned>(mut response: Response) -> Option<T> {
    // Active plan responses can contain the proxy's complete 64 KiB header
    // envelope encoded as hexadecimal plus review metadata.
    const MAX_BODY: usize = 256 * 1024;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_BODY - body.len() {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}

impl PolicyClient {
    pub fn new(orchestrator_origin: &str, policy_origin: &str) -> Result<Self, &'static str> {
        let orchestrator = service_origin(orchestrator_origin)?;
        let policy = service_origin(policy_origin)?;
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| "could not create service client")?;
        Ok(Self {
            http,
            orchestrator,
            policy,
            audit_authorization: None,
            killswitch_authorization: None,
        })
    }

    pub fn with_audit_token(mut self, token: &str) -> Result<Self, &'static str> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid M4 audit credential");
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| "invalid M4 audit credential")?;
        authorization.set_sensitive(true);
        self.audit_authorization = Some(authorization);
        Ok(self)
    }

    pub fn with_killswitch_token(mut self, token: &str) -> Result<Self, &'static str> {
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid M4 killswitch credential");
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| "invalid M4 killswitch credential")?;
        authorization.set_sensitive(true);
        self.killswitch_authorization = Some(authorization);
        Ok(self)
    }

    /// Verify that the orchestrator acknowledged this specific event. A retry
    /// after a lost response uses the same key and the same immutable payload.
    pub async fn audit_event(
        &self,
        engagement_id: Uuid,
        event_id: Uuid,
        event_type: &str,
        payload: serde_json::Value,
    ) -> Result<String, AuditError> {
        self.audit_event_inner(engagement_id, event_id, event_type, payload, false)
            .await
    }

    /// A matching 202 proves M2's durable outbox accepted this exact immutable
    /// event for idempotent background delivery to the ledger.
    pub async fn audit_event_durable(
        &self,
        engagement_id: Uuid,
        event_id: Uuid,
        event_type: &str,
        payload: serde_json::Value,
    ) -> Result<String, AuditError> {
        self.audit_event_inner(engagement_id, event_id, event_type, payload, true)
            .await
    }

    async fn audit_event_inner(
        &self,
        engagement_id: Uuid,
        event_id: Uuid,
        event_type: &str,
        payload: serde_json::Value,
        asynchronous: bool,
    ) -> Result<String, AuditError> {
        #[derive(Deserialize)]
        struct Receipt {
            seq_id: u64,
            record_hash: String,
            event: RecordedEvent,
        }
        #[derive(Deserialize)]
        struct RecordedEvent {
            event_id: Uuid,
            engagement_id: Uuid,
            actor_kind: String,
            actor_id: String,
            event_type: String,
            payload: serde_json::Value,
        }
        let authorization = self
            .audit_authorization
            .as_ref()
            .ok_or(AuditError::MissingCredential)?;
        let mut url = self.orchestrator.clone();
        url.set_path(&format!("/engagements/{engagement_id}/audit-events"));
        let body = serde_json::json!({
            "actor_kind":"SYSTEM", "actor_id":"scoped-proxy", "event_type":event_type,
            "payload":payload,
        });
        for _ in 0..2 {
            let request = self
                .http
                .post(url.clone())
                .header(reqwest::header::AUTHORIZATION, authorization.clone())
                .header("Idempotency-Key", event_id.to_string())
                .json(&body);
            let request = if asynchronous {
                request.header("Prefer", "respond-async")
            } else {
                request
            };
            let response = request.send().await;
            let Ok(response) = response else { continue };
            if response.status().is_server_error() {
                continue;
            }
            if asynchronous && response.status() == StatusCode::ACCEPTED {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Queued {
                    status: String,
                    event_id: Uuid,
                    engagement_id: Uuid,
                }
                if let Some(queued) = read_json::<Queued>(response).await
                    && queued.status == "queued"
                    && queued.event_id == event_id
                    && queued.engagement_id == engagement_id
                {
                    return Ok(event_id.to_string());
                }
                return Err(AuditError::Unconfirmed);
            }
            if !matches!(response.status(), StatusCode::OK | StatusCode::CREATED) {
                return Err(AuditError::Rejected(response.status()));
            }
            let Some(receipt) = read_json::<Receipt>(response).await else {
                continue;
            };
            let event = receipt.event;
            if receipt.seq_id > 0
                && receipt.record_hash.len() == 64
                && receipt
                    .record_hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && event.event_id == event_id
                && event.engagement_id == engagement_id
                && event.actor_kind == "SYSTEM"
                && event.actor_id == "scoped-proxy"
                && event.event_type == event_type
                && event.payload == payload
            {
                return Ok(receipt.record_hash);
            }
            return Err(AuditError::Unconfirmed);
        }
        Err(AuditError::Unconfirmed)
    }

    /// M3 retains receipt/status fingerprints atomically with consumption;
    /// matching retries are committed proof, missing receipts never are.
    pub async fn settle_batch(
        &self,
        engagement_id: Uuid,
        completions: &[(Uuid, u16)],
    ) -> Result<std::collections::HashSet<Uuid>, AuditError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Batch {
            engagement_id: Uuid,
            completions: Vec<Completion>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Completion {
            reservation_id: Uuid,
            status: String,
        }
        let authorization = self
            .audit_authorization
            .as_ref()
            .ok_or(AuditError::MissingCredential)?;
        let mut url = self.policy.clone();
        url.set_path("/settlements");
        let body = serde_json::json!({"engagement_id":engagement_id,"completions":completions.iter().map(|(reservation_id,status_code)| serde_json::json!({"reservation_id":reservation_id,"status_code":status_code})).collect::<Vec<_>>()});
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .json(&body)
            .send()
            .await
            .map_err(|_| AuditError::Unconfirmed)?;
        if response.status() != StatusCode::OK {
            return Err(AuditError::Rejected(response.status()));
        }
        let receipt: Batch = read_json(response).await.ok_or(AuditError::Unconfirmed)?;
        if receipt.engagement_id != engagement_id || receipt.completions.len() != completions.len()
        {
            return Err(AuditError::Unconfirmed);
        }
        let expected: std::collections::HashSet<_> =
            completions.iter().map(|(id, _)| *id).collect();
        let mut seen = std::collections::HashSet::new();
        let mut committed = std::collections::HashSet::new();
        for item in receipt.completions {
            if !expected.contains(&item.reservation_id) || !seen.insert(item.reservation_id) {
                return Err(AuditError::Unconfirmed);
            }
            match item.status.as_str() {
                "committed" => {
                    committed.insert(item.reservation_id);
                }
                "missing" => (),
                _ => return Err(AuditError::Unconfirmed),
            }
        }
        Ok(committed)
    }

    /// Check invariant 3 and bind every post-lock admission to M2's active RoE.
    /// CONTROLLED_VALIDATION stays closed until the active-validation pause is
    /// removed by a separately reviewed architecture change.
    pub async fn check_state(
        &self,
        id: Uuid,
        expected_manifest_hash: Option<&str>,
    ) -> Result<(), StateError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StateResponse {
            state: String,
            roe_manifest_hash: Option<String>,
            #[serde(rename = "approval")]
            _approval: Option<serde_json::Value>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Missing {
            reason: String,
        }
        let mut url = self.orchestrator.clone();
        url.set_path(&format!("/engagements/{id}/authority"));
        let authorization = self
            .audit_authorization
            .as_ref()
            .ok_or(StateError::Unavailable)?;
        url.set_path(&format!("/engagements/{id}/validation-admission"));
        let response = self
            .http
            .get(url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .send()
            .await
            .map_err(|_| StateError::Unavailable)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::LOCKED => return Err(StateError::PreconditionFailed),
            StatusCode::NOT_FOUND => {
                return match read_json::<Missing>(response).await {
                    Some(error) if error.reason == "ENGAGEMENT_NOT_FOUND" => {
                        Err(StateError::PreconditionFailed)
                    }
                    _ => Err(StateError::Unavailable),
                };
            }
            _ => return Err(StateError::Unavailable),
        }
        let state: StateResponse = read_json(response).await.ok_or(StateError::Unavailable)?;
        match state.state.as_str() {
            "INIT_SCOPING" | "HALTED_KILLSWITCH" | "COMPLETED_ARCHIVED" => {
                Err(StateError::PreconditionFailed)
            }
            "ROE_LOCKED"
            | "DISCOVERY_PASSIVE"
            | "ANALYTICAL_TRIAGE"
            | "AWAITING_HITL_GATE"
            | "EVIDENCE_VERIFICATION"
            | "REMEDIATION_SYNTHESIS"
            | "RETEST_VERIFICATION"
                if expected_manifest_hash.is_some()
                    && expected_manifest_hash == state.roe_manifest_hash.as_deref() =>
            {
                Ok(())
            }
            "CONTROLLED_VALIDATION"
                if expected_manifest_hash.is_some()
                    && expected_manifest_hash == state.roe_manifest_hash.as_deref() =>
            {
                Err(StateError::PreconditionFailed)
            }
            "ROE_LOCKED"
            | "DISCOVERY_PASSIVE"
            | "ANALYTICAL_TRIAGE"
            | "AWAITING_HITL_GATE"
            | "CONTROLLED_VALIDATION"
            | "EVIDENCE_VERIFICATION"
            | "REMEDIATION_SYNTHESIS"
            | "RETEST_VERIFICATION"
                if expected_manifest_hash.is_some()
                    && expected_manifest_hash == state.roe_manifest_hash.as_deref() =>
            {
                Ok(())
            }
            "ROE_LOCKED"
            | "DISCOVERY_PASSIVE"
            | "ANALYTICAL_TRIAGE"
            | "AWAITING_HITL_GATE"
            | "CONTROLLED_VALIDATION"
            | "EVIDENCE_VERIFICATION"
            | "REMEDIATION_SYNTHESIS"
            | "RETEST_VERIFICATION" => Err(StateError::Unavailable),
            _ => Err(StateError::Unavailable),
        }
    }

    /// Resolve the plan selected by the current signed validation transition.
    /// M3 independently resolves and compares the same binding before reserving.
    pub async fn active_plan(&self, id: Uuid) -> Result<ApprovedPlanBinding, StateError> {
        #[derive(Deserialize)]
        struct ActivePlan {
            plan: Plan,
            approved_plan_hash: String,
        }
        #[derive(Deserialize)]
        struct Plan {
            id: Uuid,
        }
        let mut url = self.orchestrator.clone();
        url.set_path(&format!("/engagements/{id}/active-plan"));
    /// Read the durable M2 state together with its halt/reset ledger epoch.
    /// Missing, duplicated, or malformed epoch metadata cannot authorize egress.
    pub async fn control_state(&self, id: Uuid) -> Result<ControlState, StateError> {
        self.read_control(id, "state").await
    }

    async fn read_control(&self, id: Uuid, resource: &str) -> Result<ControlState, StateError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StateResponse {
            state: String,
            approval: Option<PlanBinding>,
        }
        let mut url = self.orchestrator.clone();
        url.set_path(&format!("/engagements/{id}/{resource}"));
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| StateError::Unavailable)?;
        match response.status() {
            StatusCode::OK => (),
            StatusCode::NOT_FOUND | StatusCode::CONFLICT => {
                return Err(StateError::PreconditionFailed);
            }
            _ => return Err(StateError::Unavailable),
        }
        let active: ActivePlan = read_json(response).await.ok_or(StateError::Unavailable)?;
        if active.approved_plan_hash.len() != 64
            || !active
                .approved_plan_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(StateError::Unavailable);
        }
        Ok(ApprovedPlanBinding {
            id: active.plan.id,
            digest: active.approved_plan_hash,
        })
        if response.status() == StatusCode::LOCKED {
            return Err(StateError::PreconditionFailed);
        }
        if response.status() != StatusCode::OK {
            return Err(StateError::Unavailable);
        }
        let mut epochs = response.headers().get_all("X-Killswitch-Epoch").iter();
        let epoch = epochs
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value <= i64::MAX as u64);
        if epochs.next().is_some() {
            return Err(StateError::Unavailable);
        }
        let state: StateResponse = read_json(response).await.ok_or(StateError::Unavailable)?;
        match state.state.as_str() {
            "INIT_SCOPING"
            | "ROE_LOCKED"
            | "DISCOVERY_PASSIVE"
            | "ANALYTICAL_TRIAGE"
            | "AWAITING_HITL_GATE"
            | "CONTROLLED_VALIDATION"
            | "EVIDENCE_VERIFICATION"
            | "REMEDIATION_SYNTHESIS"
            | "RETEST_VERIFICATION"
            | "COMPLETED_ARCHIVED"
            | "HALTED_KILLSWITCH" => Ok(ControlState {
                state: state.state,
                killswitch_epoch: epoch.ok_or(StateError::Unavailable)?,
                approval: state.approval.filter(|plan| valid_sha256(&plan.hash)),
            }),
            _ => Err(StateError::Unavailable),
        }
    }

    /// Resolve the exact immutable plan that M2 currently associates with the
    /// controlled-validation state. M3 independently checks the same binding.
    pub async fn active_plan(&self, id: Uuid) -> Result<PlanBinding, EvaluationError> {
        let control = self
            .control_state(id)
            .await
            .map_err(|_| EvaluationError::Unavailable)?;
        if control.state != "CONTROLLED_VALIDATION" {
            return Err(EvaluationError::Denied("STATE_DENIED".into()));
        }
        control
            .approval
            .ok_or_else(|| EvaluationError::Denied("PLAN_BINDING_REQUIRED".into()))
    }

    /// Confirm that M3's exact reservation epoch is still active immediately
    /// before M4 starts origin work.
    pub async fn check_authority(
        &self,
        id: Uuid,
        expected: &Reservation,
    ) -> Result<(), StateError> {
        let control = self.control_state(id).await?;
        if control.state == "CONTROLLED_VALIDATION"
            && control.killswitch_epoch == expected.killswitch_epoch
            && control.approval.as_ref() == Some(&expected.plan)
        {
    pub async fn check_epoch(&self, id: Uuid, expected: u64) -> Result<(), StateError> {
        let control = self.read_control(id, "validation-admission").await?;
        if control.state == "CONTROLLED_VALIDATION" && control.killswitch_epoch == expected {
            Ok(())
        } else {
            Err(StateError::PreconditionFailed)
        }
    }

    /// M2 records the durable stop and publishes to Redis after commit.
    /// The operation is idempotent, including a retry after publication fails.
    pub async fn halt(&self, id: Uuid) -> Result<(), StateError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StopResponse {
            status: String,
            next_state: String,
            #[serde(rename = "ledger_hash")]
            _ledger_hash: Option<String>,
            notification_published: bool,
        }
        let authorization = self
            .killswitch_authorization
            .as_ref()
            .ok_or(StateError::Unavailable)?;
        let mut url = self.orchestrator.clone();
        url.set_path(&format!("/engagements/{id}/killswitch"));
        let response = self
            .http
            .post(url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .send()
            .await
            .map_err(|_| StateError::Unavailable)?;
        if response.status() != StatusCode::OK {
            return Err(StateError::Unavailable);
        }
        let stop: StopResponse = read_json(response).await.ok_or(StateError::Unavailable)?;
        if stop.status == "halted"
            && stop.next_state == "HALTED_KILLSWITCH"
            && stop.notification_published
        {
            Ok(())
        } else {
            Err(StateError::Unavailable)
        }
    }

    /// The returned receipt and epoch belong to exactly one admission. Do not
    /// retry this operation on timeout or use it to probe policy availability.
    pub async fn evaluate(
        &self,
        manifest: &BoundManifest,
        plan: &PlanBinding,
        request: &PolicyRequest<'_>,
    ) -> Result<Reservation, EvaluationError> {
        #[derive(Serialize)]
        struct Evaluation<'a> {
            manifest_hash: &'a str,
            approved_plan_id: Uuid,
            approved_plan_hash: &'a str,
            request: &'a PolicyRequest<'a>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Decision {
            allow: bool,
            reason: String,
        }
        let authorization = self
            .audit_authorization
            .as_ref()
            .ok_or(EvaluationError::Unavailable)?;
        let mut evaluate_url = self.policy.clone();
        evaluate_url.set_path("/evaluate");
        let response = self
            .http
            .post(evaluate_url)
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .json(&Evaluation {
                manifest_hash: &manifest.digest,
                approved_plan_id: plan.id,
                approved_plan_hash: &plan.hash,
                request,
            })
            .send()
            .await
            .map_err(|_| EvaluationError::Unavailable)?;
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::FORBIDDEN {
            return Err(EvaluationError::Unavailable);
        }
        let mut receipts = response.headers().get_all("X-Policy-Reservation").iter();
        let receipt = receipts
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| Uuid::parse_str(v).ok());
        let duplicate = receipts.next().is_some();
        let mut epochs = response
            .headers()
            .get_all("X-Policy-Killswitch-Epoch")
            .iter();
        let epoch = epochs
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value <= i64::MAX as u64);
        let duplicate_epoch = epochs.next().is_some();
        let mut plan_ids = response.headers().get_all("X-Policy-Plan-ID").iter();
        let response_plan_id = plan_ids
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| Uuid::parse_str(value).ok());
        let duplicate_plan_id = plan_ids.next().is_some();
        let mut plan_hashes = response.headers().get_all("X-Policy-Plan-Hash").iter();
        let response_plan_hash = plan_hashes
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|value| valid_sha256(value));
        let duplicate_plan_hash = plan_hashes.next().is_some();
        let decision: Decision = read_json(response)
            .await
            .ok_or(EvaluationError::Unavailable)?;
        if decision.reason.trim().is_empty() {
            return Err(EvaluationError::Unavailable);
        }
        if !decision.allow {
            let event_id = Uuid::new_v4();
            let payload = serde_json::json!({
                "reason": decision.reason, "method": request.method, "host": request.host,
                "manifest_hash": manifest.digest, "approved_plan_id": request.approved_plan_id,
                "approved_plan_hash": request.approved_plan_hash,
            });
            if let Err(error) = self
                .audit_event(manifest.engagement_id, event_id, "POLICY_DENIED", payload)
                .await
            {
                eprintln!("Policy denial {event_id} audit append unconfirmed: {error:?}");
            }
            return Err(EvaluationError::Denied(decision.reason));
        }
        if status != StatusCode::OK
            || duplicate
            || duplicate_epoch
            || duplicate_plan_id
            || duplicate_plan_hash
            || response_plan_id != Some(plan.id)
            || response_plan_hash != Some(plan.hash.as_str())
        {
            return Err(EvaluationError::Unavailable);
        }
        Ok(Reservation {
            id: receipt.ok_or(EvaluationError::Unavailable)?,
            killswitch_epoch: epoch.ok_or(EvaluationError::Unavailable)?,
            plan: plan.clone(),
        })
    }
}
