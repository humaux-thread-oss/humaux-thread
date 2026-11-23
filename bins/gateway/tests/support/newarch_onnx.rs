use super::{CardEmbedder, ErrorCode, ModelId, Uuid};
use humaux_domain::ids::TenantId;
use humaux_local_secret_scan::{SealedRetrievalCard, SealedRetrievalQuery};
use humaux_retrieval_provider::contract::{
    EmbeddingBatch, EmbeddingModelDescriptor, EmbeddingProvider, RetrievalQueryCallContext,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

struct EncoderPipe {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Drop for EncoderPipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) struct LocalModel {
    descriptor: EmbeddingModelDescriptor,
    pipe: Mutex<EncoderPipe>,
    doc_tokens: Mutex<Vec<u64>>,
    card_fingerprints: Mutex<std::collections::BTreeMap<Uuid, Vec<String>>>,
}

impl LocalModel {
    pub(super) fn start() -> Self {
        let name = std::env::var("HUMAUX_NEWARCH_MODEL").expect("fixture model name");
        let revision = match name.as_str() {
            "bekko" => "c721113d59a1d91b447450324f51c4b3332c924a",
            "hindsight" => "3164caa4db95a03faac8a327f914f7c8f42d2f98",
            _ => panic!("unsupported fixture model"),
        };
        let python = std::env::var_os("HUMAUX_NEWARCH_PYTHON").expect("absolute fixture Python");
        let assets = std::env::var_os("HUMAUX_NEWARCH_MODEL_DIR").expect("model directory");
        let script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../experiments/newarch/encoder.py");
        let mut child = Command::new(python)
            .arg(script)
            .arg("serve")
            .arg(&name)
            .arg(assets)
            .env_clear()
            .env("OPENBLAS_NUM_THREADS", "1")
            .env("TOKENIZERS_PARALLELISM", "false")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("launch fixture encoder");
        let input = child.stdin.take().expect("fixture encoder stdin");
        let output = BufReader::new(child.stdout.take().expect("fixture encoder stdout"));
        Self {
            descriptor: EmbeddingModelDescriptor {
                model_id: ModelId(name),
                model_revision: revision.to_owned(),
                dimension_options: vec![384],
                max_input_tokens: 4096,
                max_batch_items: std::num::NonZeroU32::new(8).expect("eight"),
                batch_supported: true,
                dense_supported: true,
                sparse_supported: false,
            },
            doc_tokens: Mutex::new(Vec::new()),
            card_fingerprints: Mutex::new(std::collections::BTreeMap::new()),
            pipe: Mutex::new(EncoderPipe {
                child,
                input,
                output,
            }),
        }
    }

    pub(super) fn card_fingerprints(&self) -> std::collections::BTreeMap<Uuid, Vec<String>> {
        self.card_fingerprints
            .lock()
            .expect("card fingerprints")
            .clone()
    }

    pub(super) fn card_stats(&self) -> (usize, u64, u64, u64) {
        let mut lengths = self.doc_tokens.lock().expect("length samples");
        lengths.sort_unstable();
        let percentile = |p: usize| lengths[(lengths.len() - 1) * p / 100];
        (
            lengths.len(),
            percentile(50),
            percentile(95),
            percentile(99),
        )
    }

    fn embed(
        &self,
        texts: &[&str],
        query: bool,
        dimension: u32,
    ) -> Result<EmbeddingBatch, ErrorCode> {
        if dimension != 384 || texts.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        tokio::task::block_in_place(|| {
            let failure = |_| ErrorCode::DependencyUnavailable;
            let mut pipe = self.pipe.lock().map_err(|_| ErrorCode::Internal)?;
            serde_json::to_writer(&mut pipe.input, &json!({"text": texts, "query": query}))
                .map_err(|_| ErrorCode::DependencyUnavailable)?;
            pipe.input.write_all(b"\n").map_err(failure)?;
            pipe.input.flush().map_err(failure)?;
            let mut line = String::new();
            pipe.output.read_line(&mut line).map_err(failure)?;
            let response: Value =
                serde_json::from_str(&line).map_err(|_| ErrorCode::DependencyUnavailable)?;
            let vectors: Vec<Vec<f32>> = serde_json::from_value(response["vectors"].clone())
                .map_err(|_| ErrorCode::DependencyUnavailable)?;
            if vectors.len() != texts.len()
                || vectors
                    .iter()
                    .any(|v| v.len() != dimension as usize || v.iter().any(|x| !x.is_finite()))
            {
                return Err(ErrorCode::DependencyUnavailable);
            }
            let input_tokens = response["tokens"]
                .as_u64()
                .ok_or(ErrorCode::DependencyUnavailable)?;
            if !query && texts.len() == 1 {
                self.doc_tokens
                    .lock()
                    .map_err(|_| ErrorCode::Internal)?
                    .push(input_tokens);
            }
            Ok(EmbeddingBatch {
                dimension,
                vectors,
                input_tokens,
            })
        })
    }
}

#[async_trait::async_trait]
impl EmbeddingProvider for LocalModel {
    fn model(&self) -> &EmbeddingModelDescriptor {
        &self.descriptor
    }

    async fn embed_queries(
        &self,
        _: &RetrievalQueryCallContext<'_>,
        dim: u32,
        queries: &[SealedRetrievalQuery],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        self.embed(
            &queries
                .iter()
                .map(SealedRetrievalQuery::as_str)
                .collect::<Vec<_>>(),
            true,
            dim,
        )
    }

    async fn embed_cards(
        &self,
        _: TenantId,
        dim: u32,
        cards: &[SealedRetrievalCard],
    ) -> Result<EmbeddingBatch, ErrorCode> {
        self.embed(
            &cards
                .iter()
                .map(SealedRetrievalCard::as_str)
                .collect::<Vec<_>>(),
            false,
            dim,
        )
    }
}

#[async_trait::async_trait]
impl CardEmbedder for LocalModel {
    async fn embed_cards(
        &self,
        tenant: TenantId,
        dim: u32,
        cards: &[SealedRetrievalCard],
        memory_ids: &[Uuid],
    ) -> Result<Vec<Vec<f32>>, ErrorCode> {
        use sha2::{Digest, Sha256};

        let output = EmbeddingProvider::embed_cards(self, tenant, dim, cards).await?;
        if memory_ids.len() != cards.len() {
            return Err(ErrorCode::Internal);
        }
        let mut docs = self
            .card_fingerprints
            .lock()
            .map_err(|_| ErrorCode::Internal)?;
        for (id, card) in memory_ids.iter().zip(cards) {
            docs.entry(*id)
                .or_default()
                .push(hex::encode(Sha256::digest(card.as_str().as_bytes())));
        }
        Ok(output.vectors)
    }
}
