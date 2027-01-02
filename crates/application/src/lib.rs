//! `humaux-application` — Humaux Thread workspace crate（布局见 §58）。
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [crate(humaux-adapters), crate(humaux-admin), crate(humaux-billing-worker), crate(humaux-consolidation-worker), crate(humaux-gateway), crate(humaux-maintenance), crate(humaux-private-worker), crate(humaux-protocol), crate(humaux-public-pool), crate(humaux-public-worker), crate(humaux-retrieval-worker), crate(humaux-retrieval-provider), crate(humaux-worker)]
//! Invariants: []
//! Spec: §58; §3; §78.3

pub mod affect;
pub mod archive;
pub mod auth;
pub mod bearer;
pub mod billing;
pub mod billing_process;
pub mod brief;
pub mod cimd;
pub mod confirm;
pub mod consolidate;
pub mod consolidation_execution;
pub mod continuity;
pub mod contribute;
pub mod contribution_execution;
pub mod correct;
pub mod curation;
pub mod distill;
pub mod document_read;
pub mod document_upload;
pub mod entitlement;
pub mod forget;
pub mod graph_expansion_port;
pub mod graph_snapshot_job;
pub mod independent_audit;
pub mod ingest;
pub mod knowledge_backup;
pub mod login;
pub mod notify;
pub mod oauth;
pub mod oauth_exchange;
pub mod pin;
pub mod processing_status;
pub mod provider_budget;
pub mod read_quota;
pub mod referral;
pub mod remember;
pub mod retrieval_embedding_port;
pub mod retrieve;
pub mod scheduler;
pub mod session;
pub mod signed_token;
pub mod supersede;

pub mod recall_read;

pub mod coordination;

pub mod public_dispatch;

pub mod query_embedding_execution;

pub mod private_inference;
pub mod private_reasoning;

pub mod health;

pub mod api_key;
pub mod mechanism_observation;
pub mod membership_admin;
pub mod partition_retention;
pub mod projection_execution;
pub mod projection_maintenance;
pub mod role_rotation;

pub mod distill_execution;

pub mod lifecycle_execution;

pub mod operator_provisioning;
pub mod reasoning_route_admin;
