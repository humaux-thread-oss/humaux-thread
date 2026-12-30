//! `gateway::coordinate` — Launch-prep admission for `coordinate.handoff` (ADR-0109 `run_yield(HANDOFF)`).
//! Depends-on: crates=[async-trait, hex, humaux-application, humaux-domain, serde, serde_json, time, tokio, uuid]; services=[]; env=[]; modules=[application::coordination, domain::coordination, domain::error, domain::identity, domain::ids]
//! Called-by: [gateway::mcp_application, tests]
//! Invariants: [JSON is parsed fail-closed before any port call; a missing user, empty workspace grant, omitted workspace with several grants, or an out-of-scope workspace is Forbidden with zero port calls; v2 MCP dispatch stays unwired]
//! Spec: ADR-0109; ADR-0143 §1; ADR-0143 §3

use humaux_application::coordination::{
    HandoffCommand, HandoffEvidenceSource, HandoffFacetPublish, HandoffMemorySource,
    HandoffReceipt, TaskCoordinationPort,
};
use humaux_domain::{
    coordination::{FencingToken, TaskRunId},
    error::ErrorCode,
    identity::AuthorizationScope,
    ids::{TaskId, WorkspaceId},
};
use serde::Deserialize;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// ADR-0143: after membership and credential binding, `coordinate.handoff` needs one workspace.
/// A missing user, an empty set, several remaining workspaces with no choice, or a choice
/// outside the allowed set is `Forbidden` here — before any task row is read.
/// `AuthorizationScope` carries no separate permission bit: `coordination:manage` is established
/// when the trusted authn layer constructs the scope (ADR-0143 §1).
pub fn narrow_handoff_scope(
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

/// Parses one `coordinate.handoff` body, narrows the workspace, then seals the run through
/// [`TaskCoordinationPort::handoff`]. Illegal JSON never reaches the port.
pub async fn handoff(
    port: &dyn TaskCoordinationPort,
    scope: &AuthorizationScope,
    value: &Value,
) -> Result<Value, ErrorCode> {
    let mut command = parse_handoff(value)?;
    let narrowed = narrow_handoff_scope(scope, Some(command.facet.workspace_id))?;
    command.facet.workspace_id = *narrowed
        .allowed_workspace_ids()
        .iter()
        .next()
        .ok_or(ErrorCode::Forbidden)?;
    command.validate()?;
    let receipt = port.handoff(&narrowed, &command).await?;
    receipt_json(&receipt)
}

/// Same admission as [`handoff`], except an omitted `facet.workspace_id` is filled from a
/// singleton grant. Used by the launch-prep tests and by a later catalog wire.
pub async fn handoff_run(
    port: &dyn TaskCoordinationPort,
    scope: &AuthorizationScope,
    value: &Value,
) -> Result<Value, ErrorCode> {
    let requested = requested_workspace(value)?;
    let narrowed = narrow_handoff_scope(scope, requested)?;
    let filled = fill_omitted_workspace(value, &narrowed)?;
    handoff(port, &narrowed, &filled).await
}

fn requested_workspace(value: &Value) -> Result<Option<WorkspaceId>, ErrorCode> {
    let facet = value.get("facet").ok_or(ErrorCode::InvalidInput)?;
    match facet.get("workspace_id") {
        None | Some(Value::Null) => Ok(None),
        Some(workspace) => workspace
            .as_str()
            .ok_or(ErrorCode::InvalidInput)
            .and_then(WorkspaceId::parse)
            .map(Some),
    }
}

fn fill_omitted_workspace(
    value: &Value,
    narrowed: &AuthorizationScope,
) -> Result<Value, ErrorCode> {
    let mut filled = value.clone();
    let facet = filled
        .get_mut("facet")
        .and_then(Value::as_object_mut)
        .ok_or(ErrorCode::InvalidInput)?;
    if facet.get("workspace_id").is_none() || facet.get("workspace_id") == Some(&Value::Null) {
        let workspace = narrowed
            .allowed_workspace_ids()
            .iter()
            .next()
            .ok_or(ErrorCode::Forbidden)?;
        facet.insert(
            "workspace_id".to_owned(),
            Value::String(workspace.0.to_string()),
        );
    }
    Ok(filled)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoffWire {
    #[serde(default)]
    action: Option<String>,
    task_id: String,
    project_id: String,
    task_run_id: String,
    fencing_token: i64,
    idempotency_key: String,
    summary: String,
    remaining_items: Vec<Value>,
    original_receipts: Vec<Value>,
    artifact_pointers: Vec<Value>,
    facet: FacetWire,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FacetWire {
    workspace_id: String,
    #[serde(default)]
    project_id: Option<String>,
    facet_kind: String,
    body: Value,
    memories: Vec<MemoryWire>,
    evidence: Vec<EvidenceWire>,
    removals: Vec<String>,
    list_merge_attempts: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryWire {
    memory_id: String,
    content_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceWire {
    evidence_id: String,
    payload_sha256: String,
}

fn parse_handoff(value: &Value) -> Result<HandoffCommand, ErrorCode> {
    let wire: HandoffWire =
        serde_json::from_value(value.clone()).map_err(|_| ErrorCode::InvalidInput)?;
    if wire
        .action
        .as_deref()
        .is_some_and(|action| action != "handoff")
    {
        return Err(ErrorCode::InvalidInput);
    }
    if wire.fencing_token <= 0 {
        return Err(ErrorCode::InvalidInput);
    }
    let project_id = parse_uuid(&wire.project_id)?;
    let facet_project = match wire.facet.project_id.as_deref() {
        Some(raw) => parse_uuid(raw)?,
        None => project_id,
    };
    Ok(HandoffCommand {
        task_id: TaskId::parse(&wire.task_id)?,
        project_id,
        task_run_id: TaskRunId(parse_uuid(&wire.task_run_id)?),
        fencing_token: FencingToken(wire.fencing_token),
        idempotency_key: wire.idempotency_key,
        summary: wire.summary,
        remaining_items: wire.remaining_items,
        original_receipts: wire.original_receipts,
        artifact_pointers: wire.artifact_pointers,
        facet: HandoffFacetPublish {
            list_merge_attempts: wire.facet.list_merge_attempts,
            workspace_id: WorkspaceId::parse(&wire.facet.workspace_id)?,
            project_id: facet_project,
            facet_kind: wire.facet.facet_kind,
            body: wire.facet.body,
            memories: wire
                .facet
                .memories
                .into_iter()
                .map(|source| {
                    Ok(HandoffMemorySource {
                        memory_id: parse_uuid(&source.memory_id)?,
                        content_sha256: parse_sha256(&source.content_sha256)?,
                    })
                })
                .collect::<Result<Vec<_>, ErrorCode>>()?,
            evidence: wire
                .facet
                .evidence
                .into_iter()
                .map(|source| {
                    Ok(HandoffEvidenceSource {
                        evidence_id: parse_uuid(&source.evidence_id)?,
                        payload_sha256: parse_sha256(&source.payload_sha256)?,
                    })
                })
                .collect::<Result<Vec<_>, ErrorCode>>()?,
            removals: wire.facet.removals,
        },
    })
}

fn parse_uuid(value: &str) -> Result<Uuid, ErrorCode> {
    Uuid::parse_str(value).map_err(|_| ErrorCode::InvalidInput)
}

fn parse_sha256(value: &str) -> Result<[u8; 32], ErrorCode> {
    let bytes = hex::decode(value).map_err(|_| ErrorCode::InvalidInput)?;
    bytes.try_into().map_err(|_| ErrorCode::InvalidInput)
}

fn receipt_json(receipt: &HandoffReceipt) -> Result<Value, ErrorCode> {
    Ok(json!({
        "handoff_id": receipt.handoff_id,
        "task_id": receipt.task_id.0,
        "project_id": receipt.project_id,
        "task_run_id": receipt.task_run_id.0,
        "fencing_token": receipt.fencing_token.0,
        "idempotency_key": receipt.idempotency_key,
        "intent_sha256": receipt.intent_sha256,
        "created_at": receipt.created_at.format(&Rfc3339).map_err(|_| ErrorCode::Internal)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use humaux_application::coordination::ClaimedTaskRun;
    use humaux_domain::identity::{BoundedSet, PrincipalId};
    use humaux_domain::ids::{TenantId, UserId};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use time::OffsetDateTime;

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
    impl TaskCoordinationPort for CountingPort {
        async fn submit_task(
            &self,
            _scope: &AuthorizationScope,
            _title: &str,
            _description: &str,
        ) -> Result<TaskId, ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn claim_task(
            &self,
            _scope: &AuthorizationScope,
            _task_id: TaskId,
            _lease_ttl: Duration,
        ) -> Result<ClaimedTaskRun, ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn heartbeat(
            &self,
            _scope: &AuthorizationScope,
            _run: TaskRunId,
            _token: FencingToken,
            _lease_ttl: Duration,
        ) -> Result<OffsetDateTime, ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn complete(
            &self,
            _scope: &AuthorizationScope,
            _run: TaskRunId,
            _token: FencingToken,
            _summary: &str,
        ) -> Result<(), ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn fail(
            &self,
            _scope: &AuthorizationScope,
            _run: TaskRunId,
            _token: FencingToken,
            _summary: &str,
        ) -> Result<(), ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn task_of_run(
            &self,
            _scope: &AuthorizationScope,
            _run: TaskRunId,
        ) -> Result<TaskId, ErrorCode> {
            Err(ErrorCode::Internal)
        }

        async fn handoff(
            &self,
            scope: &AuthorizationScope,
            command: &HandoffCommand,
        ) -> Result<HandoffReceipt, ErrorCode> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(scope.allowed_workspace_ids().len(), 1);
            assert!(scope.user_id().is_some());
            command.validate()?;
            Ok(HandoffReceipt {
                handoff_id: Uuid::from_u128(9),
                task_id: command.task_id,
                project_id: command.project_id,
                task_run_id: command.task_run_id,
                fencing_token: command.fencing_token,
                idempotency_key: command.idempotency_key.clone(),
                intent_sha256: command.intent_sha256()?,
                created_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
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

    fn digest() -> String {
        "ab".repeat(32)
    }

    fn valid_body(workspace: Option<WorkspaceId>) -> Value {
        let mut facet = json!({
            "facet_kind": "GOAL",
            "body": {"goal": "handoff"},
            "memories": [{"memory_id": Uuid::from_u128(11).to_string(), "content_sha256": digest()}],
            "evidence": [],
            "removals": [],
            "list_merge_attempts": 3
        });
        if let Some(workspace) = workspace {
            facet["workspace_id"] = json!(workspace.0.to_string());
        }
        json!({
            "action": "handoff",
            "task_id": Uuid::from_u128(3).to_string(),
            "project_id": Uuid::from_u128(4).to_string(),
            "task_run_id": Uuid::from_u128(5).to_string(),
            "fencing_token": 1,
            "idempotency_key": "handoff-1",
            "summary": "yield for successor",
            "remaining_items": [{"item": "remain"}],
            "original_receipts": [{"receipt": "r1"}],
            "artifact_pointers": [{"artifact": "a1"}],
            "facet": facet
        })
    }

    #[tokio::test]
    async fn illegal_arguments_refuse_before_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(7));
        let auth = scope(Some(UserId::new()), &[workspace]);
        let mut empty_summary = valid_body(Some(workspace));
        empty_summary["summary"] = json!("");
        let mut bad_uuid = valid_body(Some(workspace));
        bad_uuid["task_id"] = json!("not-a-uuid");
        let mut bad_hex = valid_body(Some(workspace));
        bad_hex["facet"]["memories"][0]["content_sha256"] = json!("zz");
        let mut extra = valid_body(Some(workspace));
        extra["unexpected"] = json!(true);
        let mut bad_fence = valid_body(Some(workspace));
        bad_fence["fencing_token"] = json!(0);
        let mut bad_key = valid_body(Some(workspace));
        bad_key["idempotency_key"] = json!("bad key");
        for body in [empty_summary, bad_uuid, bad_hex, extra, bad_fence, bad_key] {
            assert_eq!(
                handoff_run(&port, &auth, &body).await,
                Err(ErrorCode::InvalidInput)
            );
        }
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn single_workspace_omitted_id_calls_the_port_once() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(7));
        let reply = handoff_run(
            &port,
            &scope(Some(UserId::new()), &[workspace]),
            &valid_body(None),
        )
        .await
        .unwrap();
        assert_eq!(port.calls(), 1);
        assert_eq!(reply["handoff_id"], json!(Uuid::from_u128(9)));
        assert_eq!(reply["fencing_token"], json!(1));
        assert!(reply["created_at"].as_str().is_some());
        assert!(reply["intent_sha256"].as_str().is_some());
    }

    #[tokio::test]
    async fn multiple_workspaces_omitted_id_refuses_without_the_port() {
        let port = CountingPort::new();
        let result = handoff_run(
            &port,
            &scope(
                Some(UserId::new()),
                &[
                    WorkspaceId(Uuid::from_u128(7)),
                    WorkspaceId(Uuid::from_u128(8)),
                ],
            ),
            &valid_body(None),
        )
        .await;
        assert_eq!(result, Err(ErrorCode::Forbidden));
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn workspace_outside_allowed_set_refuses_without_the_port() {
        let port = CountingPort::new();
        let result = handoff_run(
            &port,
            &scope(Some(UserId::new()), &[WorkspaceId(Uuid::from_u128(7))]),
            &valid_body(Some(WorkspaceId(Uuid::from_u128(99)))),
        )
        .await;
        assert_eq!(result, Err(ErrorCode::Forbidden));
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn empty_workspace_set_refuses_without_the_port() {
        let port = CountingPort::new();
        let result = handoff_run(&port, &scope(Some(UserId::new()), &[]), &valid_body(None)).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));
        assert_eq!(port.calls(), 0);
    }

    #[tokio::test]
    async fn missing_user_refuses_without_the_port() {
        let port = CountingPort::new();
        let workspace = WorkspaceId(Uuid::from_u128(7));
        let result = handoff_run(&port, &scope(None, &[workspace]), &valid_body(None)).await;
        assert_eq!(result, Err(ErrorCode::Forbidden));
        assert_eq!(port.calls(), 0);
    }

    #[test]
    fn v2_coordinate_handoff_schema_and_dispatch_stay_unwired() {
        let v2: Value = serde_json::from_str(include_str!(
            "../../../contracts/mcp/coordinate.schema.json"
        ))
        .unwrap();
        let handoff = v2["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["properties"]["action"]["const"] == "handoff")
            .expect("v2 coordinate.handoff");
        assert_eq!(handoff["required"], json!(["action", "task_id", "summary"]));
        assert!(handoff["properties"].get("task_id").is_some());
        assert!(handoff["properties"].get("summary").is_some());
        assert!(handoff["properties"].get("facet").is_none());

        assert!(!crate::mcp_application::SUPPORTED_OPERATION_KEYS.contains(&"coordinate.handoff"));
        let dispatch = include_str!("mcp_application.rs");
        assert!(!dispatch.contains("\"coordinate.handoff\" =>"));
    }
}
