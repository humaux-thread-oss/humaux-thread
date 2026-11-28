//! `public-worker::bootstrap` — Inject the public projection dispatch factory.
//! Depends-on: crates=[humaux-public-pool]; services=[]; env=[]; modules=[public-pool::public_projection]
//! Called-by: [public-worker::main]
//! Invariants: [the caller supplies the authorized transport and resource permit]
//! Spec: ADR-0130 D2

use humaux_public_pool::public_projection::QdrantPublicDispatchFactory;

pub(crate) static DISPATCH_FACTORY: QdrantPublicDispatchFactory = QdrantPublicDispatchFactory {};
