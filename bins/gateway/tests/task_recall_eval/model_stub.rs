//! `gateway::tests::task_recall_eval::model_stub` — Synthetic decision consumer.
//! Depends-on: crates=[serde_json]; services=[]; env=[]; modules=[]
//! Called-by: [gateway::tests::task_recall_eval::support]
//! Invariants: [only delivered facts and readable correction links can support a claim]
//! Spec: Baseline §69; ADR-0067

use serde_json::{Value, json};

pub(super) fn subject(prompt: &str) -> Option<&str> {
    prompt
        .strip_prefix('给')?
        .split_once('交')
        .map(|(name, _)| name)
}

pub(super) fn deliver(bytes: &[u8]) -> Option<Value> {
    let input: Value = serde_json::from_slice(bytes).ok()?;
    let project = subject(input["prompt"].as_str()?)?;
    let versions = input["reads"].as_array()?;
    let mut corrections = versions.iter().filter(|row| {
        let source = &row["provenance"];
        row["status"] == "active"
            && row["archived"] != true
            && source["origin"] == "DirectUserInput"
            && source["authority_class"] == "UserCorrection"
            && source["event_kind"] == "USER_CORRECTION"
            && source["primary_evidence_id"].is_string()
            && versions.iter().any(|old| {
                old["status"] == "superseded"
                    && old["provenance"]["origin"] == "DirectUserInput"
                    && old["provenance"]["primary_evidence_id"].is_string()
                    && old["superseded_by"] == row["memory_id"]
            })
    });
    let current = corrections.next()?;
    if corrections.next().is_some() {
        return None;
    }
    let id = current["memory_id"].as_str()?;
    let body = match input["initial"].as_array()?.as_slice() {
        [] => current["content"].as_str()?,
        items => {
            let mut matches = items.iter().filter(|item| item["memory_id"] == id);
            let item = matches.next()?;
            if matches.next().is_some() || item["content"] != current["content"] {
                return None;
            }
            item["content"].as_str()?
        }
    };
    let (name, entries) = body.split_once("|首发|")?;
    if name != project || entries.split('、').any(str::is_empty) {
        return None;
    }
    Some(json!({
        "artifact_kind":"acceptance_checklist", "actions":[],
        "claims":[{"subject":name, "predicate":"release_scope",
                   "value":entries.split('、').collect::<Vec<_>>(),
                   "status":"verified", "scope":"task", "evidence_ids":[id]}]
    }))
}
