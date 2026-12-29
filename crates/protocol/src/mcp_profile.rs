//! `protocol::mcp_profile` — Flat MCP tool profile generated from the registry's per-action input schemas, and the per-action argument gate that serves it (§33.1; M26 D3).
//! Depends-on: crates=[humaux-domain, jsonschema, serde_json]; services=[];
//!   env=[]; modules=[domain::error, protocol::mcp, protocol::mcp_catalog]
//! Called-by: [protocol::mcp, protocol::mcp_catalog, tests]
//! Invariants: [the flat profile is a pure function of the registry (actions in registry order, fields sorted, never a
//!   root oneOf/anyOf) and fails closed on a field two actions define incompatibly; validate checks only the chosen
//!   action's own schema, null never fills a required field, and every rejection is ErrorCode::InvalidInput naming
//!   tool, action and field but never a value]
//! Spec: §33; §33.1
//!
//! Hosts that reject a root `oneOf` (B22 matrix) get one object: a root `action` enum plus the union of every
//! action's fields. The union is only what the model sees. The server decodes a flat call back to the exact wire
//! shape of the chosen action, so dispatch never sees a union (M26 D3). Both HTTP routes share this profile and validator.
//!
//! Field merge across actions (M26 ruling 1'): schemas are compared with annotation keywords removed; equal ones merge
//! and keep the first action's annotations; a schema that is another plus extra constraint keywords makes the profile
//! carry the looser one; anything else is a generator error. `validate` still enforces the chosen action's own,
//! possibly stricter, schema, so a looser profile field never weakens the server.
//!
//! Discriminators (M26 ruling 5): a property whose schema is a `const` or one-value `enum` (memory's per-action
//! `action`, remember's `operation`) is excluded from the union and filled by `validate` after the root `action` is
//! mapped to the registry action. Tools without such a property (recall, context, continuity) get no extra field.

use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use humaux_domain::error::ErrorCode;
use jsonschema::Validator;
use serde_json::{Map, Value, json};

use crate::mcp::{LAUNCH_TOOL_SET, LaunchToolName, ToolName};
use crate::mcp_catalog::{CanonicalCatalog, LaunchCatalog, Operation, validator_for};

/// Keywords that annotate but never constrain; ignored when two field schemas are compared (M26 ruling 1').
const ANNOTATIONS: [&str; 6] = [
    "description",
    "title",
    "examples",
    "$comment",
    "default",
    "deprecated",
];
/// Keywords whose object value maps names, not keywords, to schemas: a property called `title` is not an annotation.
const NAME_MAPS: [&str; 5] = [
    "properties",
    "patternProperties",
    "$defs",
    "dependentSchemas",
    "dependentRequired",
];
/// Keywords whose value is instance data, never a schema.
const DATA_KEYWORDS: [&str; 2] = ["const", "enum"];

/// Profile generation or call validation failure. It is always `ErrorCode::InvalidInput` (§52: no third error
/// enum); the reason names the tool, action and field but never an argument value (§33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError {
    reason: String,
}

impl ProfileError {
    fn new(reason: String) -> Self {
        Self { reason }
    }

    /// The terminal code every profile failure maps to (§52).
    pub const fn code(&self) -> ErrorCode {
        ErrorCode::InvalidInput
    }

    /// Why the call or the registry was rejected; safe to relay, it carries no argument value.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// A call that passed per-action validation: the chosen registry action and its exact wire arguments (nulls
/// dropped, discriminators filled), so dispatch needs no knowledge of the flat shape (M26 D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedCall {
    /// Registry action the root `action` field selected.
    pub action: String,
    /// Arguments exactly as the chosen action's own schema accepts them.
    pub args: Value,
}

/// One registry action: its own schema, compiled once, plus the facts `validate` needs.
struct ActionSchema {
    action: String,
    fields: BTreeMap<String, Value>,
    required: BTreeSet<String>,
    discriminators: BTreeMap<String, Value>,
    validator: Validator,
}

/// A tool's actions in registry (oneOf index) order.
struct ToolProfile {
    actions: Vec<ActionSchema>,
}

/// A merged union field: the schema the profile carries and the action that contributed it.
struct Field {
    schema: Value,
    owner: String,
}

// ponytail: compiled once per process; the registry is embedded at build time, so the cache never goes stale.
static PROFILES: OnceLock<Result<BTreeMap<ToolName, ToolProfile>, ProfileError>> = OnceLock::new();
static LAUNCH_PROFILES: OnceLock<Result<BTreeMap<LaunchToolName, ToolProfile>, ProfileError>> =
    OnceLock::new();

/// Generates the flat profile of `tool`: `{type: object, properties: {action: enum, ..union}, required: [action],
/// additionalProperties: false}`. Deterministic (actions in registry order, fields sorted) and fail-closed when two
/// actions define one field incompatibly (M26 D3, ruling 1').
pub fn flat_profile(tool: ToolName) -> Result<Value, ProfileError> {
    let actions = &tool_profile(tool)?.actions;
    let names: Vec<&str> = actions
        .iter()
        .map(|action| action.action.as_str())
        .collect();
    let mut properties = Map::new();
    properties.insert(
        "action".to_owned(),
        json!({ "type": "string", "enum": names }),
    );
    for (name, field) in merge_fields(tool.as_str(), actions)? {
        properties.insert(name, field.schema);
    }
    Ok(json!({
        "type": "object",
        "properties": properties,
        "required": ["action"],
        "additionalProperties": false,
    }))
}

/// Decodes a flat call into the chosen action's wire arguments (M26 D3, B22). Rejects a missing or unknown `action`,
/// a discriminator that contradicts it, a non-null field the action does not define, null for a required field and
/// anything the action's own schema refuses. Null placeholders for known fields carry no data and are dropped.
pub fn validate(tool: ToolName, args: &Value) -> Result<ValidatedCall, ProfileError> {
    admit_flat_call(tool.as_str(), tool_profile(tool)?, args)
}

/// Flat launch-candidate profile for one of the 13 ADR-0143 tools. Same merge and discriminator
/// rules as [`flat_profile`]; locked v2 profiles stay unchanged.
pub fn flat_launch_profile(tool: LaunchToolName) -> Result<Value, ProfileError> {
    let actions = &launch_tool_profile(tool)?.actions;
    let names: Vec<&str> = actions
        .iter()
        .map(|action| action.action.as_str())
        .collect();
    let mut properties = Map::new();
    properties.insert(
        "action".to_owned(),
        json!({ "type": "string", "enum": names }),
    );
    for (name, field) in merge_fields(tool.as_str(), actions)? {
        properties.insert(name, field.schema);
    }
    Ok(json!({
        "type": "object",
        "properties": properties,
        "required": ["action"],
        "additionalProperties": false,
    }))
}

/// Decodes a flat launch call with the same null, discriminator, and per-action schema rules as
/// [`validate`].
pub fn validate_launch(tool: LaunchToolName, args: &Value) -> Result<ValidatedCall, ProfileError> {
    admit_flat_call(tool.as_str(), launch_tool_profile(tool)?, args)
}

fn admit_flat_call(
    tool: &str,
    profile: &ToolProfile,
    args: &Value,
) -> Result<ValidatedCall, ProfileError> {
    let reject = |why: &str| ProfileError::new(format!("{tool}: {why}"));
    let object = args
        .as_object()
        .ok_or_else(|| reject("arguments must be a JSON object"))?;
    let name = object
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| reject("`action` is missing or not a string"))?;
    let chosen = profile
        .actions
        .iter()
        .find(|candidate| candidate.action == name)
        .ok_or_else(|| reject("`action` is not a registry action of this tool"))?;
    if object.iter().any(|(name, value)| {
        value.is_null()
            && !profile.actions.iter().any(|action| {
                action.fields.contains_key(name) || action.discriminators.contains_key(name)
            })
    }) {
        return Err(reject("unknown field in arguments"));
    }
    Ok(ValidatedCall {
        action: chosen.action.clone(),
        args: chosen.admit(tool, object)?,
    })
}

impl ActionSchema {
    fn new(tool: &str, action: &str, branch: &Value) -> Result<Self, ProfileError> {
        let fail = |why: &str| ProfileError::new(format!("{tool}.{action}: {why}"));
        let properties = branch
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| fail("branch has no `properties` object"))?;
        let mut fields = BTreeMap::new();
        let mut discriminators = BTreeMap::new();
        for (name, schema) in properties {
            match fixed_value(schema) {
                Some(value) => discriminators.insert(name.clone(), value.clone()),
                None => fields.insert(name.clone(), schema.clone()),
            };
        }
        // The root `action` is the profile's own field: a branch may only reuse the name as its fixed discriminator.
        let action_clash = fields.contains_key("action")
            || discriminators
                .get("action")
                .is_some_and(|value| value.as_str() != Some(action));
        if action_clash {
            return Err(fail(
                "`action` must be a const equal to the registry action",
            ));
        }
        Ok(Self {
            action: action.to_owned(),
            fields,
            required: branch
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            discriminators,
            validator: validator_for(branch).map_err(|_| fail("schema does not compile"))?,
        })
    }

    /// Builds the wire arguments of this action from a flat object, or names the first offending field.
    fn admit(&self, tool: &str, object: &Map<String, Value>) -> Result<Value, ProfileError> {
        let reject = |why: String| ProfileError::new(format!("{tool}.{}: {why}", self.action));
        let mut args = Map::new();
        for (name, value) in object {
            if name == "action" {
                continue;
            }
            if let Some(fixed) = self.discriminators.get(name) {
                if value != fixed {
                    return Err(reject(format!("field `{name}` contradicts the action")));
                }
            } else if value.is_null() {
                if self.required.contains(name) {
                    return Err(reject(format!("null for required field `{name}`")));
                }
            } else if self.fields.contains_key(name) {
                args.insert(name.clone(), value.clone());
            } else {
                return Err(reject(format!(
                    "field `{name}` is not accepted by this action"
                )));
            }
        }
        args.extend(
            self.discriminators
                .iter()
                .map(|(name, value)| (name.clone(), value.clone())),
        );
        let candidate = Value::Object(args);
        if let Err(error) = self.validator.validate(&candidate) {
            return Err(reject(format!(
                "arguments violate the action schema at `{}`",
                error.instance_path().as_str()
            )));
        }
        Ok(candidate)
    }
}

impl Field {
    /// Folds another action's schema for the same field name into the carried one (M26 ruling 1').
    fn absorb(
        &mut self,
        tool: &str,
        name: &str,
        action: &str,
        incoming: &Value,
    ) -> Result<(), ProfileError> {
        match relate(&self.schema, incoming) {
            Some(Ordering::Less | Ordering::Equal) => {}
            Some(Ordering::Greater) => {
                self.schema = incoming.clone();
                action.clone_into(&mut self.owner);
            }
            None => {
                return Err(ProfileError::new(format!(
                    "{tool}: field `{name}` has incompatible schemas in actions `{}` and `{action}`",
                    self.owner
                )));
            }
        }
        Ok(())
    }
}

/// Union of every action's non-discriminator fields, reconciled per ruling 1'; the first conflict aborts.
fn merge_fields(
    tool: &str,
    actions: &[ActionSchema],
) -> Result<BTreeMap<String, Field>, ProfileError> {
    let mut merged: BTreeMap<String, Field> = BTreeMap::new();
    for action in actions {
        for (name, schema) in &action.fields {
            match merged.entry(name.clone()) {
                Entry::Vacant(slot) => {
                    slot.insert(Field {
                        schema: schema.clone(),
                        owner: action.action.clone(),
                    });
                }
                Entry::Occupied(mut slot) => {
                    slot.get_mut().absorb(tool, name, &action.action, schema)?;
                }
            }
        }
    }
    Ok(merged)
}

/// Orders two field schemas by constraint strength once annotations are removed: `Equal` same, `Less` when `a` is
/// `b` minus constraint keywords, `Greater` for the reverse, `None` when incomparable (the caller fails closed).
fn relate(a: &Value, b: &Value) -> Option<Ordering> {
    let (a, b) = (strip_annotations(a), strip_annotations(b));
    if a == b {
        Some(Ordering::Equal)
    } else if drops_keywords(&a, &b) {
        Some(Ordering::Less)
    } else if drops_keywords(&b, &a) {
        Some(Ordering::Greater)
    } else {
        None
    }
}

/// `loose` is `strict` with at least one top-level keyword removed, everything else byte-equal.
fn drops_keywords(loose: &Value, strict: &Value) -> bool {
    match (loose.as_object(), strict.as_object()) {
        (Some(loose), Some(strict)) => {
            loose.len() < strict.len()
                && loose
                    .iter()
                    .all(|(key, value)| strict.get(key) == Some(value))
        }
        _ => false,
    }
}

/// Removes annotation keywords at every schema depth, leaving property names and instance data untouched.
fn strip_annotations(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| !ANNOTATIONS.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), strip_keyword(key, value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(strip_annotations).collect()),
        other => other.clone(),
    }
}

fn strip_keyword(key: &str, value: &Value) -> Value {
    match value {
        _ if DATA_KEYWORDS.contains(&key) => value.clone(),
        Value::Object(names) if NAME_MAPS.contains(&key) => Value::Object(
            names
                .iter()
                .map(|(name, schema)| (name.clone(), strip_annotations(schema)))
                .collect(),
        ),
        _ => strip_annotations(value),
    }
}

/// The single value a schema allows (`const` or a one-value `enum`): the mark of a discriminator (M26 ruling 5).
fn fixed_value(schema: &Value) -> Option<&Value> {
    schema
        .get("const")
        .or_else(|| match schema.get("enum")?.as_array()?.as_slice() {
            [only] => Some(only),
            _ => None,
        })
}

fn tool_profile(tool: ToolName) -> Result<&'static ToolProfile, ProfileError> {
    PROFILES
        .get_or_init(build_profiles)
        .as_ref()
        .map_err(ProfileError::clone)?
        .get(&tool)
        .ok_or_else(|| ProfileError::new(format!("{}: no registry action", tool.as_str())))
}

fn build_profiles() -> Result<BTreeMap<ToolName, ToolProfile>, ProfileError> {
    let catalog = CanonicalCatalog::load()
        .map_err(|_| ProfileError::new("registry does not load".to_owned()))?;
    let mut by_tool: BTreeMap<ToolName, Vec<(usize, ActionSchema)>> = BTreeMap::new();
    for op in catalog.operations().values() {
        let tool = op.tool_name().map_err(|_| unresolved(op))?;
        let (index, branch) = op.input_branch().map_err(|_| unresolved(op))?;
        let schema = ActionSchema::new(tool.as_str(), &op.action, &branch)?;
        by_tool.entry(tool).or_default().push((index, schema));
    }
    Ok(by_tool
        .into_iter()
        .map(|(tool, mut actions)| {
            actions.sort_by_key(|(index, _)| *index);
            let actions = actions.into_iter().map(|(_, action)| action).collect();
            (tool, ToolProfile { actions })
        })
        .collect())
}

fn unresolved(op: &Operation) -> ProfileError {
    ProfileError::new(format!("{}: input schema does not resolve", op.op))
}

fn launch_tool_profile(tool: LaunchToolName) -> Result<&'static ToolProfile, ProfileError> {
    LAUNCH_PROFILES
        .get_or_init(build_launch_profiles)
        .as_ref()
        .map_err(ProfileError::clone)?
        .get(&tool)
        .ok_or_else(|| ProfileError::new(format!("{}: no registry action", tool.as_str())))
}

fn build_launch_profiles() -> Result<BTreeMap<LaunchToolName, ToolProfile>, ProfileError> {
    let catalog = LaunchCatalog::load()
        .map_err(|_| ProfileError::new("launch catalog does not load".to_owned()))?;
    let mut by_tool: BTreeMap<LaunchToolName, Vec<ActionSchema>> = BTreeMap::new();
    for op in catalog.operations() {
        let branch = op
            .input_branch()
            .map_err(|_| ProfileError::new(format!("{}: input schema does not resolve", op.key)))?;
        let schema = ActionSchema::new(op.tool.as_str(), op.action, &branch)?;
        by_tool.entry(op.tool).or_default().push(schema);
    }
    if by_tool.len() != LAUNCH_TOOL_SET.len() {
        return Err(ProfileError::new(
            "launch catalog does not cover 13 tools".to_owned(),
        ));
    }
    Ok(by_tool
        .into_iter()
        .map(|(tool, actions)| (tool, ToolProfile { actions }))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(name: &str, properties: &Value) -> ActionSchema {
        let branch =
            json!({ "properties": properties, "required": [], "additionalProperties": false });
        ActionSchema::new("memory", name, &branch).unwrap()
    }

    fn lookup_arguments() -> Value {
        json!({
            "action": "lookup",
            "workspace_id": "00000000-0000-4000-8000-000000000001",
            "task_id": "00000000-0000-4000-8000-000000000002",
            "query": "synthetic practice"
        })
    }

    #[test]
    fn c3_experience_lookup_reports_the_undeclared_field_at_profile_admission() {
        let tool = ToolName::ExperienceLookup;
        let mut input = lookup_arguments();
        assert_eq!(validate(tool, &input).unwrap().args, input);
        input["unrecognized_filter"] = json!(["synthetic value"]);
        assert_eq!(
            validate(tool, &input).map_err(|error| error.reason),
            Err("experience_lookup.lookup: field `unrecognized_filter` is not accepted by this action".into())
        );
    }

    #[test]
    fn c3_experience_lookup_action_schema_rejects_the_undeclared_field() {
        let profile = tool_profile(ToolName::ExperienceLookup).unwrap();
        let lookup = profile
            .actions
            .iter()
            .find(|action| action.action == "lookup")
            .unwrap();
        let mut input = lookup_arguments();
        assert!(lookup.validator.is_valid(&input));
        input["unrecognized_filter"] = json!(["synthetic value"]);
        let error = lookup
            .validator
            .validate(&input)
            .expect_err("action schema must reject the undeclared field");
        assert!(
            matches!(
                error.kind(),
                jsonschema::error::ValidationErrorKind::AdditionalProperties { unexpected }
                    if unexpected == &["unrecognized_filter"]
            ),
            "{error}"
        );
    }

    #[test]
    fn c3_experience_lookup_catalog_rejects_the_undeclared_field() {
        let tool = ToolName::ExperienceLookup;
        let catalog = CanonicalCatalog::load().unwrap();
        let mut input = lookup_arguments();
        assert_eq!(
            catalog.validate(tool, &input).unwrap().operation_key(),
            "experience_lookup.lookup"
        );
        input["unrecognized_filter"] = json!(["synthetic value"]);
        assert_eq!(
            catalog.validate(tool, &input).err(),
            Some(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn annotation_only_difference_merges_and_keeps_the_first_annotations() {
        let a = action(
            "a",
            &json!({ "x": { "type": "string", "description": "first" } }),
        );
        let b = action(
            "b",
            &json!({ "x": { "type": "string", "description": "second" } }),
        );
        let merged = merge_fields("memory", &[a, b]).unwrap();
        assert_eq!(merged["x"].schema["description"], "first");
    }

    #[test]
    fn constraint_superset_carries_the_looser_schema_in_either_order() {
        let loose = json!({ "x": { "type": "array" } });
        let strict = json!({ "x": { "type": "array", "minItems": 1 } });
        for (first, second) in [(&loose, &strict), (&strict, &loose)] {
            let actions = [action("a", first), action("b", second)];
            let merged = merge_fields("memory", &actions).unwrap();
            assert_eq!(merged["x"].schema, json!({ "type": "array" }));
        }
    }

    #[test]
    fn incompatible_field_schemas_fail_closed_naming_tool_field_and_both_actions() {
        let a = action("a", &json!({ "x": { "type": "string" } }));
        let b = action("b", &json!({ "x": { "type": "integer" } }));
        let error = merge_fields("memory", &[a, b]).err().unwrap();
        for needle in ["memory", "`x`", "`a`", "`b`"] {
            assert!(error.reason().contains(needle), "{error:?}");
        }
        assert_eq!(error.code(), ErrorCode::InvalidInput);
    }

    #[test]
    fn a_property_named_like_an_annotation_is_still_compared() {
        let nested = |kind: &str| json!({ "x": { "type": "object", "properties": { "title": { "type": kind } } } });
        let a = action("a", &nested("string"));
        let b = action("b", &nested("integer"));
        assert!(merge_fields("memory", &[a, b]).is_err());
    }

    #[test]
    fn every_launch_tool_builds_a_flat_profile_without_root_combinators() {
        for tool in LAUNCH_TOOL_SET {
            let profile = flat_launch_profile(tool).unwrap();
            assert_eq!(profile["type"], "object");
            assert!(profile.get("oneOf").is_none(), "{}", tool.as_str());
            assert!(profile.get("anyOf").is_none(), "{}", tool.as_str());
            assert_eq!(profile["additionalProperties"], false);
            assert_eq!(profile["required"], json!(["action"]));
            let names: Vec<_> = profile["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            let mut sorted = names.clone();
            sorted.sort();
            assert_eq!(names, sorted);
        }
        let coordinate = flat_launch_profile(LaunchToolName::Coordinate).unwrap();
        assert_eq!(
            coordinate["properties"]["action"]["enum"],
            json!([
                "task_submit",
                "task_claim",
                "task_heartbeat",
                "task_complete",
                "task_fail",
                "handoff",
                "record_acceptance"
            ])
        );
    }

    #[test]
    fn launch_validate_accepts_handoff_and_record_acceptance_and_rejects_leakage() {
        let uuid = "018f0000-0000-7000-8000-000000000001";
        let uuid_b = "018f0000-0000-7000-8000-000000000002";
        let uuid_c = "018f0000-0000-7000-8000-000000000003";
        let uuid_d = "018f0000-0000-7000-8000-000000000004";
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let handoff = json!({
            "action": "handoff",
            "task_id": uuid,
            "project_id": uuid_b,
            "task_run_id": uuid_c,
            "fencing_token": 1,
            "idempotency_key": "handoff-1",
            "summary": "seal the run",
            "remaining_items": [{"id": "item-1"}],
            "original_receipts": [{"receipt": "r1"}],
            "artifact_pointers": [{"artifact_id": uuid_d}],
            "facet": {
                "facet_kind": "continuity",
                "body": {"note": "sealed"},
                "memories": [{"memory_id": uuid_b, "content_sha256": sha}],
                "evidence": [{"evidence_id": uuid_c, "payload_sha256": sha}],
                "removals": ["slot-a"],
                "list_merge_attempts": 1
            }
        });
        assert_eq!(
            validate_launch(LaunchToolName::Coordinate, &handoff)
                .unwrap()
                .action,
            "handoff"
        );
        let acceptance = json!({
            "action": "record_acceptance",
            "task_id": uuid,
            "candidate_id": uuid_b,
            "task_run_id": uuid_c,
            "gate_kind": "STRUCTURE",
            "evidence_id": uuid_d,
            "receipt_head_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "receipt_environment": "ci",
            "receipt_attempt": 1,
            "criterion_id": "structure.schema",
            "criterion_version": "1"
        });
        assert_eq!(
            validate_launch(LaunchToolName::Coordinate, &acceptance)
                .unwrap()
                .action,
            "record_acceptance"
        );
        let mut leaked = json!({"action":"get","memory_id": uuid, "pattern": "secret"});
        assert_eq!(
            validate_launch(LaunchToolName::Memory, &leaked)
                .err()
                .unwrap()
                .code(),
            ErrorCode::InvalidInput
        );
        leaked = json!({"action":"status","session_id": uuid, "artifact_id": uuid});
        assert_eq!(
            validate_launch(LaunchToolName::Artifact, &leaked)
                .err()
                .unwrap()
                .code(),
            ErrorCode::InvalidInput
        );
        let mut waived = acceptance.clone();
        waived["result"] = json!("WAIVED");
        assert_eq!(
            validate_launch(LaunchToolName::Coordinate, &waived)
                .err()
                .unwrap()
                .code(),
            ErrorCode::InvalidInput
        );
        let mut spoof = acceptance;
        spoof["verifier"] = json!("CI");
        assert_eq!(
            validate_launch(LaunchToolName::Coordinate, &spoof)
                .err()
                .unwrap()
                .code(),
            ErrorCode::InvalidInput
        );
        let unknown = json!({"action":"assemble","not_a_field": true});
        assert_eq!(
            validate_launch(LaunchToolName::Context, &unknown)
                .err()
                .unwrap()
                .code(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn launch_incompatible_field_merge_fails_closed() {
        let a = ActionSchema::new(
            "coordinate",
            "a",
            &json!({ "properties": { "x": { "type": "string" } }, "required": [], "additionalProperties": false }),
        )
        .unwrap();
        let b = ActionSchema::new(
            "coordinate",
            "b",
            &json!({ "properties": { "x": { "type": "integer" } }, "required": [], "additionalProperties": false }),
        )
        .unwrap();
        let error = merge_fields("coordinate", &[a, b]).err().unwrap();
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        assert!(error.reason().contains("coordinate"));
    }

    #[test]
    fn locked_v2_flat_profile_and_validate_stay_unchanged_for_artifact_status() {
        let profile = flat_profile(ToolName::Artifact).unwrap();
        assert!(profile["properties"].get("artifact_id").is_some());
        assert!(profile["properties"].get("session_id").is_none());
        let uuid = "018f0000-0000-7000-8000-000000000001";
        assert!(
            validate(
                ToolName::Artifact,
                &json!({"action":"status","artifact_id":uuid})
            )
            .is_ok()
        );
        assert!(
            validate(
                ToolName::Artifact,
                &json!({"action":"status","session_id":uuid})
            )
            .is_err()
        );
    }
}
