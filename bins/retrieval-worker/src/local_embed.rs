//! `retrieval-worker::local_embed` — local ONNX embedding engine for `hotchpotch/bekko-embedding-v1-a8m`.
//! Depends-on: crates=[humaux-domain, humaux-retrieval-provider, ort, tokenizers]; services=[];
//!   env=[HUMAUX_RETRIEVAL_WORKER_EMBEDDING_MODEL_PATH, HUMAUX_RETRIEVAL_WORKER_EMBEDDING_MODEL_SHA256,
//!   HUMAUX_RETRIEVAL_WORKER_EMBEDDING_RECIPE, HUMAUX_RETRIEVAL_WORKER_EMBEDDING_REPO,
//!   HUMAUX_RETRIEVAL_WORKER_EMBEDDING_REVISION, HUMAUX_RETRIEVAL_WORKER_EMBEDDING_THREADS,
//!   HUMAUX_RETRIEVAL_WORKER_EMBEDDING_TOKENIZER_PATH, HUMAUX_RETRIEVAL_WORKER_EMBEDDING_TOKENIZER_SHA256,
//!   HUMAUX_RETRIEVAL_WORKER_ONNXRUNTIME_PATH];
//!   modules=[domain::error, retrieval-provider::contract, retrieval-worker::ort_runtime, retrieval-worker::rerank]
//! Called-by: [retrieval-worker::main, tests]
//! Invariants: [model and tokenizer files are sha256-checked against the pin before ONNX Runtime is loaded; encoding
//!   is symmetric with no query/passage prefix; a returned vector is finite, L2-normalized, and exactly `dimension`
//!   wide; no request text reaches an error; [`boot`] reads the local pin keys only when the caller has already
//!   selected `local_onnx`]
//! Spec: ADR-0140; ADR-0084 D-A
//!
//! [`boot`] mirrors `rerank::boot`: parse the pinned deployment keys, then [`LocalEmbedder::load`]. The shared
//! [`crate::ort_runtime::init_once`] owner is the same one rerank uses, so both lanes coexist in one process.

use std::path::PathBuf;
use std::sync::Mutex;

use humaux_domain::error::ErrorCode;
use humaux_retrieval_provider::contract::LocalEmbeddingEngine;
use ort::session::Session;
use ort::value::{Tensor, TensorElementType};
use tokenizers::Tokenizer;
use tokenizers::utils::truncation::{TruncationDirection, TruncationParams, TruncationStrategy};

/// Default Hugging Face repo for the local embedding lane.
pub const DEFAULT_LOCAL_EMBED_REPO: &str = "hotchpotch/bekko-embedding-v1-a8m";
/// Default dense width of [`DEFAULT_LOCAL_EMBED_REPO`].
pub const DEFAULT_LOCAL_EMBED_DIMENSION: u32 = 384;
/// Default tokenizer truncation of [`DEFAULT_LOCAL_EMBED_REPO`].
pub const DEFAULT_LOCAL_EMBED_MAX_TOKENS: usize = 8192;

const INPUT_IDS: &str = "input_ids";
const ATTENTION_MASK: &str = "attention_mask";

/// Deployment keys read only after the worker has selected `local_onnx`.
pub const KEY_REPO: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_REPO";
/// See [`KEY_REPO`].
pub const KEY_REVISION: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_REVISION";
/// See [`KEY_REPO`].
pub const KEY_RECIPE: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_RECIPE";
/// See [`KEY_REPO`].
pub const KEY_MODEL_PATH: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_MODEL_PATH";
/// See [`KEY_REPO`].
pub const KEY_MODEL_SHA256: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_MODEL_SHA256";
/// See [`KEY_REPO`].
pub const KEY_TOKENIZER_PATH: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_TOKENIZER_PATH";
/// See [`KEY_REPO`].
pub const KEY_TOKENIZER_SHA256: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_TOKENIZER_SHA256";
/// See [`KEY_REPO`].
pub const KEY_THREADS: &str = "HUMAUX_RETRIEVAL_WORKER_EMBEDDING_THREADS";
/// Shared with the rerank lane; both call [`crate::ort_runtime::init_once`].
pub const KEY_ONNXRUNTIME_PATH: &str = "HUMAUX_RETRIEVAL_WORKER_ONNXRUNTIME_PATH";

/// Pinned artifact identity reported with a loaded engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEmbedIdentity {
    pub repo: String,
    pub revision: String,
    pub recipe: String,
    pub onnx_sha256: String,
    pub tokenizer_sha256: String,
    pub dimension: u32,
}

/// Deployment configuration for one local ONNX embedding engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEmbedConfig {
    pub repo: String,
    pub revision: String,
    pub recipe: String,
    pub model_path: PathBuf,
    pub model_sha256: String,
    pub tokenizer_path: PathBuf,
    pub tokenizer_sha256: String,
    pub onnxruntime_path: PathBuf,
    pub dimension: u32,
    pub max_tokens: usize,
    pub threads: usize,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Fail-closed check of [`LocalEmbedConfig`] before any file is read.
pub fn validate_config(config: &LocalEmbedConfig) -> Result<(), String> {
    if config.repo.is_empty() {
        return Err("local embed config: repo is empty".to_owned());
    }
    if !is_lower_hex(&config.revision, 40) {
        return Err(
            "local embed config: revision must be a 40-character lowercase hex commit SHA"
                .to_owned(),
        );
    }
    if config.recipe.is_empty() {
        return Err("local embed config: recipe is empty".to_owned());
    }
    for (label, path) in [
        ("model_path", config.model_path.as_path()),
        ("tokenizer_path", config.tokenizer_path.as_path()),
        ("onnxruntime_path", config.onnxruntime_path.as_path()),
    ] {
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(format!(
                "local embed config: {label} must be an absolute path"
            ));
        }
    }
    if !is_lower_hex(&config.model_sha256, 64) {
        return Err(
            "local embed config: model_sha256 must be 64 lowercase hex characters".to_owned(),
        );
    }
    if !is_lower_hex(&config.tokenizer_sha256, 64) {
        return Err(
            "local embed config: tokenizer_sha256 must be 64 lowercase hex characters".to_owned(),
        );
    }
    if config.dimension == 0 {
        return Err("local embed config: dimension must be > 0".to_owned());
    }
    if !(1..=DEFAULT_LOCAL_EMBED_MAX_TOKENS).contains(&config.max_tokens) {
        return Err("local embed config: max_tokens must be in 1..=8192".to_owned());
    }
    if !(1..=64).contains(&config.threads) {
        return Err("local embed config: threads must be in 1..=64".to_owned());
    }
    Ok(())
}

fn required_nonempty(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<String, String> {
    lookup(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("missing required configuration: {name}"))
}

fn required_lower_hex(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &str,
    len: usize,
) -> Result<String, String> {
    let value = required_nonempty(lookup, name)?;
    if is_lower_hex(&value, len) {
        Ok(value)
    } else {
        Err(format!(
            "invalid configuration: {name} ({len} lowercase hex characters)"
        ))
    }
}

fn required_absolute_path(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &str,
) -> Result<PathBuf, String> {
    let path = PathBuf::from(required_nonempty(lookup, name)?);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(format!("invalid configuration: {name} (an absolute path)"))
    }
}

/// Reads the local-embed pin keys. Call only when the provider id is `local_onnx`.
pub fn parse_config(
    lookup: impl Fn(&str) -> Option<String>,
    dimension: u32,
    max_tokens: usize,
    model_revision: &str,
) -> Result<LocalEmbedConfig, String> {
    let revision = required_lower_hex(&lookup, KEY_REVISION, 40)?;
    if revision != model_revision {
        return Err(format!(
            "invalid configuration: {KEY_REVISION} must equal HUMAUX_RETRIEVAL_WORKER_MODEL_REVISION"
        ));
    }
    let threads = required_nonempty(&lookup, KEY_THREADS)?
        .parse::<usize>()
        .map_err(|_| format!("invalid configuration: {KEY_THREADS}"))?;
    let config = LocalEmbedConfig {
        repo: required_nonempty(&lookup, KEY_REPO)?,
        revision,
        recipe: required_nonempty(&lookup, KEY_RECIPE)?,
        model_path: required_absolute_path(&lookup, KEY_MODEL_PATH)?,
        model_sha256: required_lower_hex(&lookup, KEY_MODEL_SHA256, 64)?,
        tokenizer_path: required_absolute_path(&lookup, KEY_TOKENIZER_PATH)?,
        tokenizer_sha256: required_lower_hex(&lookup, KEY_TOKENIZER_SHA256, 64)?,
        onnxruntime_path: required_absolute_path(&lookup, KEY_ONNXRUNTIME_PATH)?,
        dimension,
        max_tokens,
        threads,
    };
    validate_config(&config)?;
    Ok(config)
}

/// Parses the local pin and loads the engine through the shared ONNX Runtime owner.
pub fn boot(
    lookup: impl Fn(&str) -> Option<String>,
    dimension: u32,
    max_tokens: usize,
    model_revision: &str,
) -> Result<LocalEmbedder, String> {
    let config = parse_config(lookup, dimension, max_tokens, model_revision)?;
    LocalEmbedder::load(&config)
}

/// Attention-masked mean pooling followed by L2 normalization. `token_embeddings` is row-major `[seq, dim]`.
pub fn mean_pool_and_l2_normalize(
    token_embeddings: &[f32],
    attention_mask: &[i64],
    seq_len: usize,
    dim: usize,
) -> Result<Vec<f32>, ErrorCode> {
    if dim == 0 || seq_len == 0 || attention_mask.len() != seq_len {
        return Err(ErrorCode::InvalidInput);
    }
    if token_embeddings.len() != seq_len.saturating_mul(dim) {
        return Err(ErrorCode::InvalidInput);
    }
    let mut pooled = vec![0f32; dim];
    let mut kept = 0usize;
    for (token, mask) in attention_mask.iter().enumerate() {
        if *mask <= 0 {
            continue;
        }
        kept += 1;
        let row = &token_embeddings[token * dim..(token + 1) * dim];
        for (slot, value) in pooled.iter_mut().zip(row) {
            if !value.is_finite() {
                return Err(ErrorCode::ProviderPermanent);
            }
            *slot += *value;
        }
    }
    if kept == 0 {
        return Err(ErrorCode::InvalidInput);
    }
    let denom = kept as f32;
    for slot in &mut pooled {
        *slot /= denom;
    }
    l2_normalize(&pooled, dim)
}

/// L2-normalizes `vec` to a unit vector of length `expected_dim`.
pub fn l2_normalize(vec: &[f32], expected_dim: usize) -> Result<Vec<f32>, ErrorCode> {
    if expected_dim == 0 || vec.len() != expected_dim {
        return Err(ErrorCode::InvalidInput);
    }
    if vec.iter().any(|value| !value.is_finite()) {
        return Err(ErrorCode::ProviderPermanent);
    }
    let norm = vec.iter().map(|value| value * value).sum::<f32>().sqrt();
    if !norm.is_finite() || norm == 0.0 {
        return Err(ErrorCode::ProviderPermanent);
    }
    Ok(vec.iter().map(|value| value / norm).collect())
}

fn require_nonempty_texts(texts: &[&str]) -> Result<(), ErrorCode> {
    if texts.is_empty() || texts.iter().any(|text| text.is_empty()) {
        return Err(ErrorCode::InvalidInput);
    }
    Ok(())
}

fn dim_matches(shape: &[i64], dimension: u32) -> bool {
    match shape.last().copied() {
        Some(width) if width < 0 => true,
        Some(width) => width == i64::from(dimension),
        None => false,
    }
}

fn check_graph(session: &Session, dimension: u32) -> Result<OutputKind, String> {
    let inputs = session.inputs();
    let mut names: Vec<&str> = inputs.iter().map(|outlet| outlet.name()).collect();
    names.sort_unstable();
    if names != [ATTENTION_MASK, INPUT_IDS] {
        return Err(format!(
            "local embed model: the graph inputs must be {ATTENTION_MASK} and {INPUT_IDS}"
        ));
    }
    if inputs
        .iter()
        .any(|outlet| outlet.dtype().tensor_type() != Some(TensorElementType::Int64))
    {
        return Err("local embed model: the graph inputs must be int64 tensors".to_owned());
    }
    let outputs = session.outputs();
    let [output] = outputs else {
        return Err("local embed model: the graph must have exactly one output".to_owned());
    };
    if output.dtype().tensor_type() != Some(TensorElementType::Float32) {
        return Err("local embed model: the graph output must be a float32 tensor".to_owned());
    }
    let shape = output
        .dtype()
        .tensor_shape()
        .ok_or_else(|| "local embed model: the graph output must be a tensor".to_owned())?;
    match shape.len() {
        3 if dim_matches(shape, dimension) => Ok(OutputKind::Token),
        2 if dim_matches(shape, dimension) => Ok(OutputKind::Sentence),
        _ => Err("local embed model: the graph output rank or dimension does not match".to_owned()),
    }
}

#[derive(Clone, Copy)]
enum OutputKind {
    Token,
    Sentence,
}

struct Engine {
    tokenizer: Tokenizer,
    session: Session,
    pad_id: i64,
    max_tokens: usize,
    dimension: usize,
    output: OutputKind,
}

/// Loaded local embedding engine. One tokenizer and session sit behind one mutex.
pub struct LocalEmbedder {
    identity: LocalEmbedIdentity,
    engine: Mutex<Engine>,
}

impl LocalEmbedder {
    /// Verifies pins, loads the tokenizer, initializes the shared runtime, and checks the graph.
    pub fn load(config: &LocalEmbedConfig) -> Result<Self, String> {
        validate_config(config)?;
        crate::rerank::verify_pinned(
            "local embed model",
            &config.model_path,
            &config.model_sha256,
        )?;
        crate::rerank::verify_pinned(
            "local embed tokenizer",
            &config.tokenizer_path,
            &config.tokenizer_sha256,
        )?;
        let mut tokenizer = Tokenizer::from_file(&config.tokenizer_path)
            .map_err(|_| "local embed tokenizer: cannot load the pinned file".to_owned())?;
        tokenizer
            .with_truncation(Some(TruncationParams {
                direction: TruncationDirection::Right,
                max_length: config.max_tokens,
                strategy: TruncationStrategy::LongestFirst,
                stride: 0,
            }))
            .map_err(|_| "local embed tokenizer: cannot set truncation".to_owned())?;
        let pad_id = pad_token_id(&tokenizer)?;
        crate::ort_runtime::init_once(&config.onnxruntime_path)?;
        let environment = crate::ort_runtime::environment()?;
        let mut builder = Session::builder(&environment)
            .map_err(|_| "local embed model: cannot create a session builder".to_owned())?
            .with_intra_threads(config.threads)
            .map_err(|_| "local embed model: cannot set intra threads".to_owned())?
            .with_inter_threads(1)
            .map_err(|_| "local embed model: cannot set inter threads".to_owned())?;
        let session = builder
            .commit_from_file(&config.model_path)
            .map_err(|_| "local embed model: cannot load the pinned graph".to_owned())?;
        let output = check_graph(&session, config.dimension)?;
        Ok(Self {
            identity: LocalEmbedIdentity {
                repo: config.repo.clone(),
                revision: config.revision.clone(),
                recipe: config.recipe.clone(),
                onnx_sha256: config.model_sha256.clone(),
                tokenizer_sha256: config.tokenizer_sha256.clone(),
                dimension: config.dimension,
            },
            engine: Mutex::new(Engine {
                tokenizer,
                session,
                pad_id,
                max_tokens: config.max_tokens,
                dimension: config.dimension as usize,
                output,
            }),
        })
    }

    /// The pinned identity this engine reports.
    #[must_use]
    pub fn identity(&self) -> &LocalEmbedIdentity {
        &self.identity
    }
}

fn pad_token_id(tokenizer: &Tokenizer) -> Result<i64, String> {
    if let Some(padding) = tokenizer.get_padding() {
        return Ok(i64::from(padding.pad_id));
    }
    for token in ["<pad>", "[PAD]", "<PAD>"] {
        if let Some(id) = tokenizer.token_to_id(token) {
            return Ok(i64::from(id));
        }
    }
    Err("local embed tokenizer: the vocabulary has no pad token".to_owned())
}

impl Engine {
    fn encode(&self, text: &str) -> Result<(Vec<i64>, Vec<i64>), ErrorCode> {
        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|_| ErrorCode::ProviderPermanent)?;
        let mut ids: Vec<i64> = encoding.get_ids().iter().map(|&id| i64::from(id)).collect();
        let mut mask: Vec<i64> = encoding
            .get_attention_mask()
            .iter()
            .map(|&bit| i64::from(bit))
            .collect();
        if ids.len() > self.max_tokens {
            ids.truncate(self.max_tokens);
            mask.truncate(self.max_tokens);
        }
        if ids.is_empty() {
            return Err(ErrorCode::InvalidInput);
        }
        Ok((ids, mask))
    }

    fn embed_batch(&mut self, texts: &[&str]) -> Result<Vec<Vec<f32>>, ErrorCode> {
        let encoded = texts
            .iter()
            .map(|text| self.encode(text))
            .collect::<Result<Vec<_>, _>>()?;
        let longest = encoded.iter().map(|(ids, _)| ids.len()).max().unwrap_or(0);
        if longest == 0 {
            return Err(ErrorCode::InvalidInput);
        }
        let rows = encoded.len();
        let mut flat_ids = Vec::with_capacity(rows * longest);
        let mut flat_mask = Vec::with_capacity(rows * longest);
        for (ids, mask) in &encoded {
            let padding = longest - ids.len();
            flat_ids.extend(ids.iter().copied());
            flat_ids.extend(std::iter::repeat_n(self.pad_id, padding));
            flat_mask.extend(mask.iter().copied());
            flat_mask.extend(std::iter::repeat_n(0_i64, padding));
        }
        let ids = Tensor::from_array(([rows, longest], flat_ids))
            .map_err(|_| ErrorCode::ProviderPermanent)?;
        let mask = Tensor::from_array(([rows, longest], flat_mask.clone()))
            .map_err(|_| ErrorCode::ProviderPermanent)?;
        let (shape, values) = {
            let outputs = self
                .session
                .run(ort::inputs![INPUT_IDS => ids, ATTENTION_MASK => mask])
                .map_err(|_| ErrorCode::ProviderPermanent)?;
            let (shape, values) = outputs[0]
                .try_extract_tensor::<f32>()
                .map_err(|_| ErrorCode::ProviderPermanent)?;
            (shape.to_vec(), values.to_vec())
        };
        self.pool_output(&shape, &values, &flat_mask, rows, longest)
    }

    fn pool_output(
        &self,
        shape: &[i64],
        values: &[f32],
        flat_mask: &[i64],
        rows: usize,
        longest: usize,
    ) -> Result<Vec<Vec<f32>>, ErrorCode> {
        let dim = self.dimension;
        match self.output {
            OutputKind::Sentence => {
                if shape.len() != 2 || values.len() != rows * dim {
                    return Err(ErrorCode::ProviderPermanent);
                }
                values
                    .chunks(dim)
                    .map(|row| l2_normalize(row, dim))
                    .collect()
            }
            OutputKind::Token => {
                if shape.len() != 3 || values.len() != rows * longest * dim {
                    return Err(ErrorCode::ProviderPermanent);
                }
                let mut vectors = Vec::with_capacity(rows);
                for row in 0..rows {
                    let start = row * longest * dim;
                    let tokens = &values[start..start + longest * dim];
                    let mask = &flat_mask[row * longest..(row + 1) * longest];
                    vectors.push(mean_pool_and_l2_normalize(tokens, mask, longest, dim)?);
                }
                Ok(vectors)
            }
        }
    }
}

impl LocalEmbeddingEngine for LocalEmbedder {
    fn embed_texts(&self, texts: &[&str], dimension: u32) -> Result<Vec<Vec<f32>>, ErrorCode> {
        if dimension != self.identity.dimension {
            return Err(ErrorCode::InvalidInput);
        }
        require_nonempty_texts(texts)?;
        let mut engine = self.engine.lock().map_err(|_| ErrorCode::Internal)?;
        let vectors = engine.embed_batch(texts)?;
        if vectors.len() != texts.len() {
            return Err(ErrorCode::ProviderPermanent);
        }
        Ok(vectors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn valid_config() -> LocalEmbedConfig {
        LocalEmbedConfig {
            repo: DEFAULT_LOCAL_EMBED_REPO.to_owned(),
            revision: REVISION.to_owned(),
            recipe: "mean-l2".to_owned(),
            model_path: PathBuf::from("/opt/humaux/model.onnx"),
            model_sha256: SHA.to_owned(),
            tokenizer_path: PathBuf::from("/opt/humaux/tokenizer.json"),
            tokenizer_sha256: SHA.to_owned(),
            onnxruntime_path: PathBuf::from("/opt/humaux/libonnxruntime.so"),
            dimension: DEFAULT_LOCAL_EMBED_DIMENSION,
            max_tokens: DEFAULT_LOCAL_EMBED_MAX_TOKENS,
            threads: 4,
        }
    }

    fn abc_file(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "humaux_local_embed_{tag}_{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, b"abc").expect("write the fixture file");
        path
    }

    #[test]
    fn valid_config_is_accepted() {
        validate_config(&valid_config()).expect("a fully pinned absolute config");
    }

    #[test]
    fn floating_revision_and_relative_paths_are_refused() {
        let mut floating = valid_config();
        floating.revision = "main".to_owned();
        let error = validate_config(&floating).expect_err("a branch name is not a pin");
        assert!(error.contains("revision"), "{error}");

        let mut relative = valid_config();
        relative.model_path = PathBuf::from("model.onnx");
        let error = validate_config(&relative).expect_err("a relative model path is refused");
        assert!(error.contains("model_path"), "{error}");

        let mut runtime = valid_config();
        runtime.onnxruntime_path = PathBuf::from("libonnxruntime.so");
        let error = validate_config(&runtime).expect_err("a relative runtime path is refused");
        assert!(error.contains("onnxruntime_path"), "{error}");
    }

    #[test]
    fn malformed_sha_and_zero_bounds_are_refused() {
        let mut sha = valid_config();
        sha.model_sha256 = "abc".to_owned();
        assert!(validate_config(&sha).is_err());
        let mut dim = valid_config();
        dim.dimension = 0;
        assert!(validate_config(&dim).is_err());
        let mut tokens = valid_config();
        tokens.max_tokens = 0;
        assert!(validate_config(&tokens).is_err());
        let mut threads = valid_config();
        threads.threads = 0;
        assert!(validate_config(&threads).is_err());
    }

    #[test]
    fn wrong_sha256_pin_is_refused_before_runtime_load() {
        let path = abc_file("pin");
        let error = crate::rerank::verify_pinned(
            "local embed model",
            &path,
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .expect_err("abc does not match the zero pin");
        let matching = crate::rerank::verify_pinned("local embed tokenizer", &path, SHA);
        std::fs::remove_file(&path).expect("remove the fixture file");
        assert!(
            error.starts_with("local embed model: sha256 mismatch"),
            "{error}"
        );
        matching.expect("abc matches the FIPS digest");
    }

    #[test]
    fn load_refuses_a_wrong_pin_before_onnxruntime() {
        let path = abc_file("load");
        let mut config = valid_config();
        config.model_path = path.clone();
        config.tokenizer_path = path.clone();
        config.model_sha256 =
            "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
        let error = match LocalEmbedder::load(&config) {
            Ok(_) => panic!("a wrong model pin is refused"),
            Err(error) => error,
        };
        std::fs::remove_file(&path).expect("remove the fixture file");
        assert!(
            error.starts_with("local embed model: sha256 mismatch"),
            "{error}"
        );
        assert!(!error.contains("onnxruntime library"), "{error}");
    }

    #[test]
    fn mean_pool_masks_pad_tokens_and_l2_normalizes() {
        let tokens = [1.0, 0.0, 0.0, 1.0, 9.0, 9.0];
        let mask = [1, 1, 0];
        let vector = mean_pool_and_l2_normalize(&tokens, &mask, 3, 2).expect("two live tokens");
        let expected = 1.0 / 2.0_f32.sqrt();
        assert_eq!(vector.len(), 2);
        assert!((vector[0] - expected).abs() < 1e-6, "{vector:?}");
        assert!((vector[1] - expected).abs() < 1e-6, "{vector:?}");
    }

    #[test]
    fn mean_pool_refuses_an_all_pad_mask_and_non_finite_values() {
        let tokens = [1.0, 0.0, 0.0, 1.0];
        assert_eq!(
            mean_pool_and_l2_normalize(&tokens, &[0, 0], 2, 2).unwrap_err(),
            ErrorCode::InvalidInput
        );
        let nan = [f32::NAN, 0.0];
        assert_eq!(
            mean_pool_and_l2_normalize(&nan, &[1], 1, 2).unwrap_err(),
            ErrorCode::ProviderPermanent
        );
        assert_eq!(
            l2_normalize(&[0.0, 0.0], 2).unwrap_err(),
            ErrorCode::ProviderPermanent
        );
        assert_eq!(
            l2_normalize(&[1.0, 0.0], 3).unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn empty_batch_and_empty_text_are_refused() {
        assert_eq!(
            require_nonempty_texts(&[]).unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            require_nonempty_texts(&[""]).unwrap_err(),
            ErrorCode::InvalidInput
        );
        require_nonempty_texts(&["ok"]).expect("a non-empty text is accepted");
    }

    #[test]
    fn dimension_mismatch_is_refused() {
        assert_eq!(
            l2_normalize(&[1.0; 384], 1024).unwrap_err(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            mean_pool_and_l2_normalize(&[1.0; 384], &[1], 1, 1024).unwrap_err(),
            ErrorCode::InvalidInput
        );
    }

    fn pinned_env() -> std::collections::HashMap<String, String> {
        [
            (KEY_REPO, DEFAULT_LOCAL_EMBED_REPO),
            (KEY_REVISION, REVISION),
            (KEY_RECIPE, "mean-l2-int8-v1"),
            (KEY_MODEL_PATH, "/opt/humaux/model.onnx"),
            (KEY_MODEL_SHA256, SHA),
            (KEY_TOKENIZER_PATH, "/opt/humaux/tokenizer.json"),
            (KEY_TOKENIZER_SHA256, SHA),
            (KEY_THREADS, "4"),
            (KEY_ONNXRUNTIME_PATH, "/opt/humaux/libonnxruntime.so"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
    }

    fn parse_pinned(
        env: &std::collections::HashMap<String, String>,
    ) -> Result<LocalEmbedConfig, String> {
        parse_config(
            |name| env.get(name).cloned(),
            DEFAULT_LOCAL_EMBED_DIMENSION,
            DEFAULT_LOCAL_EMBED_MAX_TOKENS,
            REVISION,
        )
    }

    #[test]
    fn parse_config_accepts_a_complete_pinned_env() {
        let config = parse_pinned(&pinned_env()).expect("complete pin");
        assert_eq!(config.repo, DEFAULT_LOCAL_EMBED_REPO);
        assert_eq!(config.revision, REVISION);
        assert_eq!(config.threads, 4);
        assert_eq!(
            config.onnxruntime_path,
            PathBuf::from("/opt/humaux/libonnxruntime.so")
        );
    }

    #[test]
    fn parse_config_rejects_missing_keys_and_bad_pins() {
        for key in [
            KEY_REPO,
            KEY_REVISION,
            KEY_RECIPE,
            KEY_MODEL_PATH,
            KEY_MODEL_SHA256,
            KEY_TOKENIZER_PATH,
            KEY_TOKENIZER_SHA256,
            KEY_THREADS,
            KEY_ONNXRUNTIME_PATH,
        ] {
            let mut env = pinned_env();
            env.remove(key);
            let error = parse_pinned(&env).expect_err("a missing pin key is refused");
            assert!(error.contains(key), "{key}: {error}");
        }

        let mut floating = pinned_env();
        floating.insert(KEY_REVISION.to_owned(), "main".to_owned());
        let error = parse_pinned(&floating).expect_err("a branch name is not a pin");
        assert!(error.contains(KEY_REVISION), "{error}");

        let mismatch = parse_config(
            |name| pinned_env().get(name).cloned(),
            DEFAULT_LOCAL_EMBED_DIMENSION,
            DEFAULT_LOCAL_EMBED_MAX_TOKENS,
            "ffffffffffffffffffffffffffffffffffffffff",
        )
        .expect_err("revision must match MODEL_REVISION");
        assert!(mismatch.contains(KEY_REVISION), "{mismatch}");

        let mut relative = pinned_env();
        relative.insert(KEY_MODEL_PATH.to_owned(), "model.onnx".to_owned());
        let error = parse_pinned(&relative).expect_err("a relative model path is refused");
        assert!(error.contains(KEY_MODEL_PATH), "{error}");

        let mut sha = pinned_env();
        sha.insert(KEY_MODEL_SHA256.to_owned(), "abc".to_owned());
        assert!(parse_pinned(&sha).is_err());

        for threads in ["0", "65", "x"] {
            let mut env = pinned_env();
            env.insert(KEY_THREADS.to_owned(), threads.to_owned());
            let error = parse_pinned(&env).expect_err("threads outside 1..=64 are refused");
            assert!(
                error.contains(KEY_THREADS) || error.contains("threads"),
                "{error}"
            );
        }
    }

    #[test]
    fn local_embed_and_rerank_share_one_onnxruntime_path_key() {
        assert_eq!(
            KEY_ONNXRUNTIME_PATH,
            "HUMAUX_RETRIEVAL_WORKER_ONNXRUNTIME_PATH"
        );
        let rerank = include_str!("rerank.rs");
        assert!(
            rerank.contains(KEY_ONNXRUNTIME_PATH),
            "rerank reads the same runtime path key"
        );
        let config = parse_pinned(&pinned_env()).expect("shared absolute runtime path");
        assert_eq!(
            config.onnxruntime_path,
            PathBuf::from("/opt/humaux/libonnxruntime.so")
        );
        let mut relative = pinned_env();
        relative.insert(
            KEY_ONNXRUNTIME_PATH.to_owned(),
            "libonnxruntime.so".to_owned(),
        );
        let error = parse_pinned(&relative).expect_err("a relative runtime path fails closed");
        assert!(error.contains(KEY_ONNXRUNTIME_PATH), "{error}");
        let mut mismatch = pinned_env();
        mismatch.insert(
            KEY_ONNXRUNTIME_PATH.to_owned(),
            "/opt/humaux/other/libonnxruntime.so".to_owned(),
        );
        let other = parse_pinned(&mismatch).expect("a second absolute path still parses");
        assert_ne!(config.onnxruntime_path, other.onnxruntime_path);
        let source = include_str!("ort_runtime.rs");
        assert!(source.contains("onnxruntime path conflict"));
        assert!(source.contains("already initialized from"));
    }
}
