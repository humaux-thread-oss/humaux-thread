# M17-6 upload wiring via RequestStoreFactories::POSTGRES

## Change

Per ADR-0139 hybrid named assembly (parallel `RequestStoreFactories` / `ContextRecallReadWiring`):

- `DOCUMENT_UPLOAD_PORT_FACTORY` in `crates/adapters/src/document_repo.rs`
- `RequestStoreFactories::POSTGRES.document_upload` field
- `ContextRecallReadWiring::document_upload_port` invokes the factory table
- `configure_artifact_upload` uses `application.context_recall_reads().document_upload_port(root)`
- Removed standalone `DocumentUploadFactory` on `McpWiring` (pool witness remains on `ContextRecallReadWiring.pool`)

## H2 expectation

Call owner shifts from `DocumentUploadFactory::create` to `ContextRecallReadWiring::document_upload_port` with spelling still resolving to `humaux_adapters::document_upload_port` through the const factory pointer. Greenfield vs H2 main `8de12987` may still record `deny_added=1` until coordinator rules ADR-0139 **M** registration for this assembly site.