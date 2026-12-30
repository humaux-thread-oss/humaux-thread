//! `gateway::acceptance` — Launch-prep admission for `coordinate.record_acceptance` (ADR-0106 D-D).
//! Depends-on: crates=[async-trait, humaux-application, humaux-domain, serde, serde_json, tokio, uuid]; services=[]; env=[]; modules=[application::coordination, domain::acceptance, domain::error, domain::identity, domain::ids]
//! Called-by: [gateway::mcp_application, tests]
//! Invariants: [JSON is parsed fail-closed before any port call; client verifier fields are unknown and rejected;
//!   WAIVED is not an AcceptanceResult; a missing user, empty workspace grant, omitted workspace with several grants,
//!   or an out-of-scope workspace is Forbidden with zero port calls; v2 MCP dispatch stays unwired]
//! Spec: ADR-0106 D-C; ADR-0106 D-D; ADR-0106 D-E; ADR-0080 D-C; ADR-0143 §1; ADR-0143 §3

use humaux_application::coordination::{
    RecordAcceptancePort, record_acceptance as record_acceptance_port,
};
use humaux_domain::{
    acceptance::{
        AcceptanceReceipt, AcceptanceResult, GateKind, RecordAcceptanceCommand,
        evidence_origin_as_db, is_head_sha,
    },
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::{TaskId, WorkspaceId},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

/// ADR-0143: after membership and credential binding, `coordinate.record_acceptance` needs one workspace.
/// A missing user, an empty set, several remaining workspaces with no choice, or a choice
/// outside the allowed set is `Forbidden` here — before any candidate or evidence row is read.
/// `AuthorizationScope` carries no separate permission bit: `coordination:manage` is established
/// when the trusted authn layer constructs the scope (ADR-0143 §1).
pub fn narrow_acceptance_scope(
    scope: &AuthorizationScope,
    requested_workspace: Option<WorkspaceId>,
) -> Result<AuthorizationScope, ErrorCode> {
    if scope.user_id().is_none() {
        return Err(ErrorCode::Forbidden);
    }
    let narrowed = match requested_workspace {
        Some(workspace) => scope.narrow(workspace)?,
        None => scope.clone(),
    };
    match narrowed.allowed_workspace_ids().len() {
        1 => Ok(narrowed),
        _ => Err(ErrorCode::Forbidden),
    }
}

/// Parses one `coordinate.record_acceptance` body, narrows the workspace, then records the gate
/// through [`RecordAcceptancePort`]. Illegal JSON never reaches the port. Client `verifier` /
/// `verifier_kind` fields are unknown and rejected; the adapter derives the verifier from Evidence origin.
pub async fn record_acceptance(
    port: &dyn RecordAcceptancePort,
    scope: &AuthorizationScope,
    value: &Value,
) -> Result<Value, ErrorCode> {
    let command = parse_record_acceptance(value)?;
    let requested = requested_workspace(value)?;
    let narrowed = narrow_acceptance_scope(scope, requested)?;
    let receipt = record_acceptance_port(port, &narrowed, &command).await?;
    Ok(receipt_json(&receipt))
}

fn requested_workspace(value: &Value) -> Result<Option<WorkspaceId>, ErrorCode> {
    match value.get("workspace_id") {
        None | Some(Value::Null) => Ok(None),
        Some(workspace) => workspace
            .as_str()
            .ok_or(ErrorCode::InvalidInput)
            .and_then(WorkspaceId::parse)
            .map(Some),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordAcceptanceWire {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    workspace_id: Option<String>,
    task_id: String,
    candidate_id: String,
    task_run_id: String,
    gate_kind: String,
    evidence_id: String,
    receipt_head_sha: String,
    receipt_environment: String,
    receipt_attempt: i32,
    criterion_id: String,
    criterion_version: String,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    reviewer_instance_id: Option<String>,
}

fn parse_record_acceptance(value: &Value) -> Result<RecordAcceptanceCommand, ErrorCode> {
    let wire: RecordAcceptanceWire =
        serde_json::from_value(value.clone()).map_err(|_| ErrorCode::InvalidInput)?;
    if wire
        .action
        .as_deref()
        .is_some_and(|action| action != "record_acceptance")
    {
        return Err(ErrorCode::InvalidInput);
    }
    if let Some(workspace) = wire.workspace_id.as_deref() {
        WorkspaceId::parse(workspace)?;
    }
    let gate_kind = GateKind::from_db_str(&wire.gate_kind).ok_or(ErrorCode::InvalidInput)?;
    let client_result = match wire.result.as_deref() {
        None => None,
        Some(label) => Some(AcceptanceResult::from_db_str(label).ok_or(ErrorCode::InvalidInput)?),
    };
    if wire.criterion_id.is_empty()
        || wire.criterion_id.len() > 256
        || wire.criterion_version.is_empty()
        || wire.criterion_version.len() > 64
        || wire.receipt_attempt <= 0
        || wire.receipt_environment.is_empty()
        || wire.receipt_environment.len() > 128
        || !is_head_sha(&wire.receipt_head_sha)
    {
        return Err(ErrorCode::InvalidInput);
    }
    let reviewer_instance_id = match wire.reviewer_instance_id.as_deref() {
        None => None,
        Some(raw) => Some(parse_uuid(raw)?),
    };
    if gate_kind == GateKind::IndependentReview && reviewer_instance_id.is_none() {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(RecordAcceptanceCommand {
        task_id: TaskId::parse(&wire.task_id)?,
        candidate_id: parse_uuid(&wire.candidate_id)?,
        task_run_id: parse_uuid(&wire.task_run_id)?,
        gate_kind,
        evidence_id: parse_uuid(&wire.evidence_id)?,
        receipt_head_sha: wire.receipt_head_sha,
        receipt_environment: wire.receipt_environment,
        receipt_attempt: wire.receipt_attempt,
        criterion_id: wire.criterion_id,
        criterion_version: wire.criterion_version,
        client_result,
        client_verifier: None,
        reviewer_instance_id,
    })
}

fn parse_uuid(value: &str) -> Result<Uuid, ErrorCode> {
    Uuid::parse_str(value).map_err(|_| ErrorCode::InvalidInput)
}

fn receipt_json(receipt: &AcceptanceReceipt) -> Value {
    json!({
        "acceptance_id": receipt.acceptance_id,
        "task_id": receipt.task_id.0,
        "candidate_id": receipt.candidate_id,
        "gate_kind": receipt.gate_kind.as_db_str(),
        "verifier_kind": receipt.verifier_kind.as_db_str(),
        "evidence_origin": evidence_origin_as_db(receipt.evidence_origin),
        "result": receipt.result.as_db_str(),
        "receipt_head_sha": receipt.receipt_head_sha,
        "receipt_environment": receipt.receipt_environment,
        "receipt_attempt": receipt.receipt_attempt,
        "job_idempotency_key": receipt.job_idempotency_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use humaux_domain::acceptance::VerifierKind;
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, UserId};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingPort {
        calls: AtomicUsize,
    }

    impl CountingPort {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl RecordAcceptancePort for CountingPort {
        async fn record_acceptance(
            &self,
            scope: &AuthorizationScope,
            command: &RecordAcceptanceCommand,
        ) -> Result<AcceptanceReceipt, ErrorCode> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(scope.allowed_workspace_ids().len(), 1);
            assert!(scope.user_id().is_some());
            assert!(command.client_verifier.is_none());
            Ok(AcceptanceReceipt {
                acceptance_id: Uuid::from_u128(9),
                task_id: command.task_id,
                candidate_id: command.candidate_id,
                gate_kind: command.gate_kind,
                verifier_kind: VerifierKind::User,
                evidence_origin: humaux_domain::evidence::EvidenceOriginClass::DirectUserInput,
                result: command.client_result.unwrap_or(AcceptanceResult::Pending),
                receipt_head_sha: command.receipt_head_sha.clone(),
                receipt_environment: command.receipt_environment.clone(),
                receipt_attempt: command.receipt_attempt,
                job_idempotency_key: "m18-accept:mock".into(),
            })
        }
    }

    fn scope(user: Option<UserId>, workspaces: &[WorkspaceId]) -> AuthorizationScope {
        AuthorizationScope::new(
            TenantId(Uuid::from_u128(1)),
            PrincipalId(Uuid::from_u128(2)),
            user,
            BoundedSet::new(workspaces.iter().copied()).expect("bounded workspaces"),
        )
    }

    fn valid_body(workspace: Option<WorkspaceId>) -> Value {
        let mut body = json!({
            "action": "record_acceptance",
            "task_id": Uuid::from_u128(3).to_string(),
            "candidate_id": Uuid::from_u128(4).to_string(),
            "task_run_id": Uuid::from_u128(5).to_string(),
            "gate_kind": "STRUCTURE",
            "evidence_id": Uuid::from_u128(6).to_string(),
            "receipt_head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "receipt_environment": "ci",
            "receipt_attempt": 1,
            "criterion_id": "structure",
            "criterion_version": "1",
            "result": "PASS",
            "reviewer_instance_id": Uuid::from_u128(7).to_string()
        });
        if let Some(workspace) = workspace {
            body["workspace_id"] = json!(workspace.0.to_string());
        }
        body
    }

    #[tokio::test]
    async fn unknown_verifier_fields_refuse_before_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(8));
        let auth = scope(Some(UserId::new()), &[workspace]);
        let mut with_verifier = valid_body(Some(workspace));
        with_verifier["verifier"] = json!("USER");
        let mut with_kind = valid_body(Some(workspace));
        with_kind["verifier_kind"] = json!("CI");
        for body in [with_verifier, with_kind] {
            assert_eq!(
                record_acceptance(&port, &auth, &body).await,
                Err(ErrorCode::InvalidInput)
            );
        }
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn waived_result_refuses_before_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(8));
        let mut body = valid_body(Some(workspace));
        body["result"] = json!("WAIVED");
        assert_eq!(
            record_acceptance(&port, &scope(Some(UserId::new()), &[workspace]), &body).await,
            Err(ErrorCode::InvalidInput)
        );
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn illegal_arguments_refuse_before_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(8));
        let auth = scope(Some(UserId::new()), &[workspace]);
        let mut missing = valid_body(Some(workspace));
        missing.as_object_mut().unwrap().remove("task_id");
        let mut bad_uuid = valid_body(Some(workspace));
        bad_uuid["candidate_id"] = json!("not-a-uuid");
        let mut bad_gate = valid_body(Some(workspace));
        bad_gate["gate_kind"] = json!("NOT_A_GATE");
        let mut empty_criterion = valid_body(Some(workspace));
        empty_criterion["criterion_id"] = json!("");
        let mut extra = valid_body(Some(workspace));
        extra["unexpected"] = json!(true);
        for body in [missing, bad_uuid, bad_gate, empty_criterion, extra] {
            assert_eq!(
                record_acceptance(&port, &auth, &body).await,
                Err(ErrorCode::InvalidInput)
            );
        }
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn missing_user_or_empty_or_out_of_scope_grant_refuses_without_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(8));
        let body = valid_body(Some(workspace));
        assert_eq!(
            record_acceptance(&port, &scope(None, &[workspace]), &body).await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            record_acceptance(&port, &scope(Some(UserId::new()), &[]), &valid_body(None)).await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            record_acceptance(
                &port,
                &scope(Some(UserId::new()), &[workspace]),
                &valid_body(Some(WorkspaceId(Uuid::from_u128(99)))),
            )
            .await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(
            record_acceptance(
                &port,
                &scope(
                    Some(UserId::new()),
                    &[
                        WorkspaceId(Uuid::from_u128(8)),
                        WorkspaceId(Uuid::from_u128(10)),
                    ],
                ),
                &valid_body(None),
            )
            .await,
            Err(ErrorCode::Forbidden)
        );
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn legal_input_reaches_the_port_and_returns_the_receipt() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(8));
        let reply = record_acceptance(
            &port,
            &scope(Some(UserId::new()), &[workspace]),
            &valid_body(None),
        )
        .await
        .unwrap();
        assert_eq!(port.calls(), 1);
        assert_eq!(reply["acceptance_id"], json!(Uuid::from_u128(9)));
        assert_eq!(reply["gate_kind"], json!("STRUCTURE"));
        assert_eq!(reply["verifier_kind"], json!("USER"));
        assert_eq!(reply["result"], json!("PASS"));
        assert_eq!(reply["receipt_attempt"], json!(1));
        assert_eq!(reply["job_idempotency_key"], json!("m18-accept:mock"));
    }

    #[test]
    fn v2_coordinate_record_acceptance_stays_outside_locked_v2() {
        assert!(
            !crate::mcp_application::SUPPORTED_OPERATION_KEYS
                .contains(&"coordinate.record_acceptance")
        );
        let schema = include_str!("../../../contracts/mcp/coordinate.schema.json");
        assert!(!schema.contains("record_acceptance"));
        let output = include_str!("../../../contracts/mcp/coordinate.output.schema.json");
        assert!(!output.contains("record_acceptance"));
    }
}
