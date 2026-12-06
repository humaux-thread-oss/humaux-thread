//! `projection::fingerprint` — processing input fingerprint (§16.1 / §16.1.1).
//! Depends-on: crates=[humaux-domain, sha2]; services=[]; env=[]; modules=[domain::evidence::fingerprint]
//! Called-by: [adapters::distill_repo, tests]
//! Invariants: []
//! Spec: Baseline §1.2.1; §11; §36; §16.1.1

use humaux_domain::evidence::fingerprint::EvidenceFingerprintDigest;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy)]
pub struct ProcessingInputFingerprintInputs<'a, E> {
    pub evidence_payload_sha256: &'a [E],
    pub processor_kind: &'a str,
    pub processor_version: &'a str,
    pub model_provider: &'a str,
    pub model_id: &'a str,
    pub model_revision: &'a str,
    pub prompt_version: &'a str,
    pub prompt_hash: &'a str,
    pub embedding_version: Option<&'a str>,
    pub parser_version: &'a str,
    pub card_builder_version: Option<&'a str>,
    /// §1.2.1/§16.1: include the memory visibility bound because distillation also reads live context.
    pub context_snapshot_seq: u64,
}

/// §16.1.1 fingerprints input separately from output because remote inference is not byte-deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceHash([u8; 32]);

impl SourceHash {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// §48.0, §1.3 and G80-11 require one construction point so all consumers encode the same fingerprint axes.
/// §16.1 requires a canonical evidence set, so order and repeated roles cannot change the digest.
/// §16.1 input identity uses length prefixes and presence tags to distinguish field boundaries and absent versus empty values.
pub fn source_hash(
    inputs: &ProcessingInputFingerprintInputs<'_, impl EvidenceFingerprintDigest>,
) -> SourceHash {
    let mut hasher = Sha256::new();

    let mut hexes: Vec<String> = inputs
        .evidence_payload_sha256
        .iter()
        .map(EvidenceFingerprintDigest::fingerprint_hex)
        .collect();
    hexes.sort_unstable();
    hexes.dedup(); // set, not multiset — see rustdoc above (private.memory_evidence role dup).
    hasher.update((hexes.len() as u64).to_le_bytes());
    for hex in &hexes {
        hasher.update(hex.as_bytes()); // fixed 64 ASCII bytes each — self-delimiting.
    }

    write_field(&mut hasher, inputs.processor_kind.as_bytes());
    write_field(&mut hasher, inputs.processor_version.as_bytes());
    write_field(&mut hasher, inputs.model_provider.as_bytes());
    write_field(&mut hasher, inputs.model_id.as_bytes());
    write_field(&mut hasher, inputs.model_revision.as_bytes());
    write_field(&mut hasher, inputs.prompt_version.as_bytes());
    write_field(&mut hasher, inputs.prompt_hash.as_bytes());
    write_optional_field(&mut hasher, inputs.embedding_version);
    write_field(&mut hasher, inputs.parser_version.as_bytes());
    write_optional_field(&mut hasher, inputs.card_builder_version);
    write_field(&mut hasher, &inputs.context_snapshot_seq.to_le_bytes());

    SourceHash(hasher.finalize().into())
}

fn write_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn write_optional_field(hasher: &mut Sha256, field: Option<&str>) {
    match field {
        None => hasher.update([0u8]),
        Some(s) => {
            hasher.update([1u8]);
            write_field(hasher, s.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_domain::evidence::EvidencePayloadSha256;

    fn evidence(bytes: &[u8]) -> EvidencePayloadSha256 {
        humaux_domain::evidence::payload_sha256(bytes)
    }

    fn baseline(
        ev: &[EvidencePayloadSha256],
    ) -> ProcessingInputFingerprintInputs<'_, EvidencePayloadSha256> {
        ProcessingInputFingerprintInputs {
            evidence_payload_sha256: ev,
            processor_kind: "distill",
            processor_version: "1",
            model_provider: "alibaba",
            model_id: "qwen3-max",
            model_revision: "2026-08-01",
            prompt_version: "3",
            prompt_hash: "prompt-hash-abc",
            embedding_version: Some("v4"),
            parser_version: "2",
            card_builder_version: Some("1"),
            context_snapshot_seq: 100,
        }
    }

    #[test]
    fn source_hash_matches_existing_fingerprint_bytes() {
        let ev = [evidence(b"two"), evidence(b"one"), evidence(b"two")];
        assert_eq!(
            source_hash(&baseline(&ev)).as_bytes(),
            &[
                0x65, 0x84, 0xf5, 0x88, 0x2a, 0xd9, 0x55, 0x4c, 0x9a, 0x10, 0x65, 0x38, 0xab, 0xef,
                0x0a, 0x1a, 0x9c, 0xec, 0x2e, 0xbe, 0xe8, 0xfa, 0x41, 0xf3, 0xfe, 0xdd, 0x5a, 0xfe,
                0xfd, 0x9b, 0xd6, 0x88,
            ],
        );
    }

    #[test]
    fn identical_inputs_produce_identical_hash() {
        let ev = [evidence(b"one"), evidence(b"two")];
        assert_eq!(source_hash(&baseline(&ev)), source_hash(&baseline(&ev)));
    }

    #[test]
    fn g16_4_axis_model_revision_changes_hash() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.model_revision = "2026-09-01";
        assert_ne!(source_hash(&a), source_hash(&b));
    }

    #[test]
    fn g16_4_axis_prompt_hash_changes_hash() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.prompt_hash = "prompt-hash-xyz";
        assert_ne!(source_hash(&a), source_hash(&b));
    }

    #[test]
    fn g16_4_axis_parser_version_changes_hash() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.parser_version = "3";
        assert_ne!(source_hash(&a), source_hash(&b));
    }

    #[test]
    fn g16_4_axis_card_builder_version_changes_hash_when_applicable() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.card_builder_version = Some("2");
        assert_ne!(source_hash(&a), source_hash(&b));

        let mut c = baseline(&ev);
        c.card_builder_version = None;
        assert_ne!(source_hash(&a), source_hash(&c));
    }

    #[test]
    fn g16_4_axis_context_snapshot_seq_changes_hash() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.context_snapshot_seq = 101;
        assert_ne!(source_hash(&a), source_hash(&b));
    }

    #[test]
    fn g16_4_axis_evidence_payload_hash_changes_hash() {
        let ev_a = [evidence(b"one"), evidence(b"two")];
        let ev_b = [evidence(b"one"), evidence(b"THREE")];
        assert_ne!(source_hash(&baseline(&ev_a)), source_hash(&baseline(&ev_b)));
    }

    #[test]
    fn remaining_versioning_axes_each_change_hash() {
        let ev = [evidence(b"one")];
        let a = baseline(&ev);

        let mut processor_kind = baseline(&ev);
        processor_kind.processor_kind = "extract";
        assert_ne!(source_hash(&a), source_hash(&processor_kind));

        let mut processor_version = baseline(&ev);
        processor_version.processor_version = "2";
        assert_ne!(source_hash(&a), source_hash(&processor_version));

        let mut model_provider = baseline(&ev);
        model_provider.model_provider = "openai";
        assert_ne!(source_hash(&a), source_hash(&model_provider));

        let mut model_id = baseline(&ev);
        model_id.model_id = "qwen3.5-max";
        assert_ne!(source_hash(&a), source_hash(&model_id));

        let mut prompt_version = baseline(&ev);
        prompt_version.prompt_version = "4";
        assert_ne!(source_hash(&a), source_hash(&prompt_version));

        let mut embedding_version = baseline(&ev);
        embedding_version.embedding_version = Some("v5");
        assert_ne!(source_hash(&a), source_hash(&embedding_version));
    }

    #[test]
    fn output_digest_never_moves_source_hash() {
        let ev = [evidence(b"one")];
        let inputs = baseline(&ev);

        let run_1_hash = source_hash(&inputs);
        let _run_1_output_digest = payload_digest_stub(b"llm output attempt 1");

        let run_2_hash = source_hash(&inputs); // same inputs, second "run"
        let _run_2_output_digest = payload_digest_stub(b"a completely different llm output");

        assert_eq!(
            run_1_hash, run_2_hash,
            "same fingerprint, independent of output bytes"
        );
        assert_ne!(
            _run_1_output_digest, _run_2_output_digest,
            "sanity: the two stand-in outputs actually differ"
        );
    }

    fn payload_digest_stub(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    #[test]
    fn evidence_order_does_not_affect_hash() {
        let forward = [evidence(b"alpha"), evidence(b"beta"), evidence(b"gamma")];
        let reversed = [evidence(b"gamma"), evidence(b"beta"), evidence(b"alpha")];
        assert_eq!(
            source_hash(&baseline(&forward)),
            source_hash(&baseline(&reversed))
        );
    }

    #[test]
    fn duplicate_evidence_payload_sha256_does_not_change_hash() {
        let once = [evidence(b"one")];
        let twice = [evidence(b"one"), evidence(b"one")];
        assert_eq!(
            source_hash(&baseline(&once)),
            source_hash(&baseline(&twice)),
            "same evidence dependency set, represented once vs. twice, must hash identically"
        );
    }

    // G16-4/G80-34 pins §80.1’s sensitivity check by proving that deleting the snapshot axis causes a collision.
    #[test]
    fn g16_4_injection_record_context_snapshot_seq_removed_from_encoding_is_insensitive() {
        fn source_hash_without_context_snapshot_seq(
            inputs: &ProcessingInputFingerprintInputs<'_, EvidencePayloadSha256>,
        ) -> [u8; 32] {
            let mut hasher = Sha256::new();
            let mut hexes: Vec<String> = inputs
                .evidence_payload_sha256
                .iter()
                .map(EvidencePayloadSha256::to_hex)
                .collect();
            hexes.sort_unstable();
            hexes.dedup();
            hasher.update((hexes.len() as u64).to_le_bytes());
            for hex in &hexes {
                hasher.update(hex.as_bytes());
            }
            write_field(&mut hasher, inputs.processor_kind.as_bytes());
            write_field(&mut hasher, inputs.processor_version.as_bytes());
            write_field(&mut hasher, inputs.model_provider.as_bytes());
            write_field(&mut hasher, inputs.model_id.as_bytes());
            write_field(&mut hasher, inputs.model_revision.as_bytes());
            write_field(&mut hasher, inputs.prompt_version.as_bytes());
            write_field(&mut hasher, inputs.prompt_hash.as_bytes());
            write_optional_field(&mut hasher, inputs.embedding_version);
            write_field(&mut hasher, inputs.parser_version.as_bytes());
            write_optional_field(&mut hasher, inputs.card_builder_version);
            hasher.finalize().into()
        }

        let ev = [evidence(b"one")];
        let a = baseline(&ev);
        let mut b = baseline(&ev);
        b.context_snapshot_seq = 101;

        assert_eq!(
            source_hash_without_context_snapshot_seq(&a),
            source_hash_without_context_snapshot_seq(&b),
            "注错 sanity: stripped encoding must collide when only context_snapshot_seq differs"
        );

        assert_ne!(source_hash(&a), source_hash(&b));
    }

    #[test]
    fn none_and_some_empty_string_do_not_collide() {
        let ev = [evidence(b"one")];
        let mut none = baseline(&ev);
        none.card_builder_version = None;
        let mut some_empty = baseline(&ev);
        some_empty.card_builder_version = Some("");
        assert_ne!(source_hash(&none), source_hash(&some_empty));
    }
}
