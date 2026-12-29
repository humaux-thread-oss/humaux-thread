//! `humaux-gateway` — Trusted gateway entry points shared by HTTP and MCP transports.
//! Depends-on: crates=[]; services=[]; env=[]; modules=[]
//! Called-by: [crate(humaux-private-worker), gateway::bootstrap]
//! Invariants: []
//! Spec: none

pub mod acceptance;
pub mod admission;
mod artifact;
pub mod auth;
pub mod auth_pages;
/// §71.3: raw-body verification and inbox ingress.
pub mod billing_webhook;
pub mod bootstrap;
pub mod cached_embedding;
pub mod context;
pub mod continuity;
pub mod coordinate;
pub mod guard;
pub mod limiter;
pub mod mcp_application;
mod memory;
/// M02 token exchange and authorization-server discovery.
pub mod oauth_http;
pub mod recall;
pub mod remember;
pub mod rerank_client;
pub mod retrieval_embedding_client;
pub mod route_cache;
pub mod status;
