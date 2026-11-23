//! Synthetic CI bridge for the real Distill and Consolidation prompt contracts and parsers.

use std::io;
use std::process::ExitCode;

use humaux_adapters::byok::{
    OutputChannel, ReasoningCapability, ReasoningProviderDescriptor, StructuredReasoningRequest,
    structured_request_body,
};
use humaux_adapters::consolidation_reasoner::{consolidation_prompt_contract, parse_rollup_output};
use humaux_adapters::distill_reasoner::{
    DistillEnvelopeInput, distill_request, offers_affects, parse_distill_output_detailed,
};
use humaux_domain::authority::{AuthorityClass, EvidenceId, MemoryId};
use humaux_domain::consolidate::{ClassifiedMemoryId, check_rollup_authority_ceiling, classify};
use humaux_domain::evidence::EvidenceOriginClass;
use humaux_domain::memory::MemoryType;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

fn evaluate(input: &Value) -> Option<Value> {
    let case = &input["case"];
    let operation = input["operation"].as_str()?;
    let descriptor = ReasoningProviderDescriptor {
        provider_id: "nvidia".into(),
        model_id: "nvidia/nemotron-3.5-lightning-30b-a3b".into(),
        model_revision: None,
        capabilities: vec![
            ReasoningCapability::Text,
            ReasoningCapability::StructuredOutput,
            ReasoningCapability::ToolCalls,
        ],
        custom_endpoint: None,
        request_extras: [(
            "chat_template_kwargs".into(),
            json!({"enable_thinking": false}),
        )]
        .into_iter()
        .collect(),
    };
    match input["phase"].as_str()? {
        "distill" | "repeat" => evaluate_distill(&descriptor, operation, case, &input["content"]),
        "consolidate" => evaluate_rollup(&descriptor, operation, case, &input["content"]),
        _ => None,
    }
}

fn evaluate_distill(
    descriptor: &ReasoningProviderDescriptor,
    operation: &str,
    case: &Value,
    content: &Value,
) -> Option<Value> {
    let (origin, label) = match case["origin"].as_str()? {
        "user" => (EvidenceOriginClass::DirectUserInput, "DirectUserInput"),
        "agent" => (
            EvidenceOriginClass::AuthenticatedAgent,
            "AuthenticatedAgent",
        ),
        "external" => (EvidenceOriginClass::ExternalContent, "ExternalContent"),
        _ => return None,
    };
    let offer_affects = offers_affects(origin);
    if operation == "score" {
        let content = content.as_str()?.as_bytes();
        return Some(
            match parse_distill_output_detailed(content, offer_affects) {
                Ok(reply)
                    if reply
                        .memories
                        .iter()
                        .any(|item| item.class > origin.authority_ceiling(item.memory_type)) =>
                {
                    json!({"status": "AUTHORITY"})
                }
                Ok(reply) => {
                    let types: Vec<_> = reply
                        .memories
                        .iter()
                        .map(|item| item.memory_type.wire())
                        .collect();
                    json!({"status": "PARSED", "types": types})
                }
                Err(_) => json!({"status": "INVALID"}),
            },
        );
    }
    let request = distill_request(
        descriptor,
        &DistillEnvelopeInput {
            origin_class: label,
            max_class: origin.authority_ceiling(MemoryType::Fact),
            occurred_at: Some(
                OffsetDateTime::from_unix_timestamp(case["timestamp"].as_i64()?).ok()?,
            ),
            payload: &json!({"text": case["text"].as_str()?}),
            offer_affects,
        },
    )
    .ok()?;
    (operation == "request")
        .then(|| serde_json::from_slice(&structured_request_body(descriptor, &request)).ok())
        .flatten()
}

fn evaluate_rollup(
    descriptor: &ReasoningProviderDescriptor,
    operation: &str,
    case: &Value,
    content: &Value,
) -> Option<Value> {
    let texts = case["inputs"].as_array()?;
    let allowed: Vec<_> = (0..texts.len())
        .map(|index| {
            let id = Uuid::from_u128(index as u128 + 1);
            let ClassifiedMemoryId::Unbound(memory) = classify(MemoryId(id), false) else {
                unreachable!("synthetic rollup inputs do not have bindings")
            };
            (memory.into(), EvidenceId(id))
        })
        .collect();
    let ceiling = AuthorityClass::PrivateKnowledge;
    if operation == "score" {
        let content = content.as_str()?.as_bytes();
        let result = match parse_rollup_output(content, &allowed) {
            Ok((_, class, sources)) => {
                if check_rollup_authority_ceiling(class, &[ceiling]).is_err() {
                    json!({"status": "AUTHORITY"})
                } else {
                    json!({"status": "PARSED", "all_sources": sources.len() == texts.len()})
                }
            }
            Err(_) => json!({"status": "INVALID"}),
        };
        return Some(result);
    }

    let contract = consolidation_prompt_contract(ceiling);
    // The rollup envelope is private to the DB-backed worker. Use its numbered input shape.
    let inputs: Vec<_> = texts
        .iter()
        .zip(&allowed)
        .enumerate()
        .map(|(index, (text, (memory, _)))| {
            json!({"index": index + 1, "memory_id": memory.into_inner().0,
                   "class": "PrivateKnowledge", "content": text})
        })
        .collect();
    let request = StructuredReasoningRequest {
        user_prompt: json!({"inputs": inputs}).to_string(),
        system_prompt: contract.system_prompt,
        json_schema: contract.json_schema,
        max_output_tokens: contract.max_output_tokens,
        output: OutputChannel::Content,
    };
    (operation == "request")
        .then(|| serde_json::from_slice(&structured_request_body(descriptor, &request)).ok())
        .flatten()
}

fn main() -> ExitCode {
    let result = serde_json::from_reader::<_, Value>(io::stdin().lock())
        .ok()
        .and_then(|input| evaluate(&input));
    match result {
        Some(reply) => {
            println!("{reply}");
            ExitCode::SUCCESS
        }
        None => ExitCode::FAILURE,
    }
}
