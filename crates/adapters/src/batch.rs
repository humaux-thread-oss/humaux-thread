//! `adapters::batch` — Compatibility entry point for standalone batch issuance (§34.2 / §60 transaction A).
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [gateway::bootstrap, tests]
//! Invariants: [the issuer uses a separate pool and commits independently of Remember;
//!   PostgresPutBatch shares the runtime pool and never mints tickets (§34.2)]
//! Spec: Baseline §34.2; §60.1

pub use crate::ingest_ticket_repo::{
    BatchError, BatchIssued, BeginBatchCommand, PostgresBatchIssuer, PostgresBatchStatus,
    batch_status, begin_batch,
};
pub use crate::remember::PostgresPutBatch;
