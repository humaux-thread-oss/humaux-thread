//! `maintenance::bootstrap` — Wires maintenance operator adapters from process configuration (ADR-0130 D2).
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-testkit, postgres, serde_json, tokio, uuid]; services=[HTTP(loopback), PostgreSQL(owner), PostgreSQL(role_maintenance)]; env=[HUMAUX_MAINTENANCE_EMBEDDING_DIMENSION, HUMAUX_MAINTENANCE_PG_DSN, HUMAUX_MAINTENANCE_PRIVATE_MEMORY_COLLECTION, HUMAUX_MAINTENANCE_QDRANT_CIDR,
//!   HUMAUX_MAINTENANCE_QDRANT_HOST, HUMAUX_MAINTENANCE_QDRANT_PORT, HUMAUX_TEST_PG_DSN]; modules=[adapters::affect_repo, adapters::confirm_token_repo, adapters::maintenance_repo, adapters::postgres, adapters::projection_worker, adapters::provider_budget, adapters::provisioning, adapters::quota_repo, adapters::reasoning_route_onboarding, adapters::rebuild, adapters::retrieve, adapters::retrieval_provisioning, adapters::stream_repo,
//!   application::confirm, application::health, application::knowledge_backup, application::knowledge_backup::drill_projection, application::membership_admin, application::operator_provisioning, application::partition_retention, application::projection_maintenance, application::provider_budget, application::read_quota, application::reasoning_route_admin, application::scheduler,
//!   domain::egress, maintenance::main, maintenance::resident, projection::stream]
//! Called-by: [maintenance::drill, maintenance::health_serve, maintenance::main, maintenance::retention, maintenance::serve]
//! Invariants: [binds the owner guard to the caller transaction; the application ports drive all operations]
//! Spec: ADR-0053; ADR-0130 D2 / SLICE-15c

use humaux_adapters::confirm_token_repo::PgConfirmationSweep;
use humaux_adapters::maintenance_repo::{self, MaintenanceError, MaintenanceGuardPort, Txn};
use humaux_adapters::postgres::{
    ConnectMaintenancePool, MaintenanceDbPool, RetentionExecutor, RetrievalWorkerDbPool,
    RuntimeDbPool,
};
use humaux_adapters::projection_worker::{PassConfig, SharedProjectionDeps};
use humaux_adapters::provider_budget::PgProviderBudgetSweep;
use humaux_adapters::provisioning::{self, ProvisioningError};
use humaux_adapters::quota_repo::PgQuotaSweep;
use humaux_adapters::reasoning_route_onboarding;
use humaux_adapters::rebuild::{
    self, NoProviderEmbedder, RebuildDeps, ScannerPin, Stream, Verdict, WorkerLabel,
};
use humaux_adapters::retrieval_provisioning::{self, QdrantFace};
use humaux_adapters::stream_repo::PgTicketSweep;
use humaux_application::confirm::ConfirmationSweepPort;
use humaux_application::health::HealthSnapshotPort;
use humaux_application::knowledge_backup::drill_projection::{
    DrillCollectionProbe, DrillProjectionPort, DrillWorkerFingerprint,
};
use humaux_application::knowledge_backup::{
    DrillEvidencePort, DrillGatewayProbe, DrillPoolConnector, DrillTenantCatalog, DrillVectorProbe,
};
use humaux_application::membership_admin::AdminAction;
use humaux_application::operator_provisioning::{
    CollectionProvisioningPort, ProvisioningError as OperatorError, WorkspaceActivationPort,
};
use humaux_application::partition_retention::{PartitionRetentionPort, RetentionAdmin};
use humaux_application::projection_maintenance::TicketSweepPort;
use humaux_application::provider_budget::ProviderBudgetSweepPort;
use humaux_application::read_quota::QuotaSweepPort;
use humaux_application::scheduler::{MaintenanceServePort, RedriveAudit};
use humaux_domain::egress::ProcessorId;
use humaux_projection::stream::{Backoff, ClaimFamily, RetrievalFamily};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use humaux_application::reasoning_route_admin::ReasoningRoutePort;
use serde_json::Value;

use crate::{Result, env, env_parsed};

pub(super) async fn connect_health_snapshot(
    interval: Duration,
    connector: &impl ConnectMaintenancePool,
) -> Result<impl HealthSnapshotPort> {
    const PG_DSN: &str = "HUMAUX_MAINTENANCE_PG_DSN";
    let dsn = crate::resident::with_statement_timeout(&env(PG_DSN)?, interval);
    // dep: PostgreSQL(role_maintenance) — ADR-0061 D-D requires a session statement_timeout.
    connector
        .health_snapshot(&dsn)
        .await
        .map_err(|e| {
            let source = match e {
                humaux_adapters::postgres::PoolInitError::Connect(_) => "health connector",
                _ => PG_DSN,
            };
            crate::Failure::Infra(format!("connect {source}: {e}"))
        })
}

pub(super) fn maintenance_serve(pool: &MaintenanceDbPool) -> impl MaintenanceServePort + '_ {
    maintenance_repo::resident_port(pool, MaintenanceGuard)
}

pub(super) fn ticket_sweep(pool: &MaintenanceDbPool) -> impl TicketSweepPort + '_ {
    PgTicketSweep(pool)
}

pub(super) fn quota_sweep(pool: &MaintenanceDbPool) -> impl QuotaSweepPort + '_ {
    PgQuotaSweep(pool)
}

pub(super) fn confirmation_sweep(pool: &MaintenanceDbPool) -> impl ConfirmationSweepPort + '_ {
    PgConfirmationSweep(pool)
}

pub(super) fn provider_budget_sweep(pool: &MaintenanceDbPool) -> impl ProviderBudgetSweepPort + '_ {
    PgProviderBudgetSweep(pool)
}

pub(super) fn partition_retention(
    executor: RetentionExecutor,
) -> impl PartitionRetentionPort<Error = MaintenanceError> {
    maintenance_repo::retention_port(executor, MaintenanceGuard)
}

pub(super) fn retention_failure(error: MaintenanceError) -> crate::Failure {
    match error {
        MaintenanceError::Refused(reason) => OperatorError::Refused(reason).into(),
        MaintenanceError::InvalidInput(reason) => OperatorError::InvalidInput(reason).into(),
        MaintenanceError::Db(error) => OperatorError::Infrastructure(format!("db: {error}")).into(),
        MaintenanceError::Dependency(error) => crate::Failure::Infra(error),
    }
}

fn guard_error(error: ProvisioningError) -> MaintenanceError {
    match error {
        ProvisioningError::Refused(reason) => MaintenanceError::Refused(reason),
        ProvisioningError::InvalidInput(reason) => MaintenanceError::InvalidInput(reason),
        ProvisioningError::Db(error) => MaintenanceError::Db(error),
        ProvisioningError::Qdrant(_) => MaintenanceError::Dependency(error.to_string()),
    }
}

fn retention_admin<'a>(admin: &RetentionAdmin<'a>) -> AdminAction<'a> {
    AdminAction {
        actor: admin.actor,
        reason: admin.reason,
        ticket: admin.ticket,
        trace_id: admin.trace_id,
        step_up_auth_context: admin.step_up_auth_context,
    }
}

struct MaintenanceGuard;

impl MaintenanceGuardPort for MaintenanceGuard {
    async fn install_tenant(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
    ) -> std::result::Result<(), MaintenanceError> {
        provisioning::install_maintenance_tenant(txn, tenant)
            .await
            .map_err(guard_error)
    }

    fn require_retention_admin(
        &self,
        admin: &RetentionAdmin<'_>,
    ) -> std::result::Result<(), MaintenanceError> {
        provisioning::require_retention_admin(&retention_admin(admin)).map_err(guard_error)
    }

    async fn audit_redrive(
        &self,
        txn: &mut Txn<'_>,
        tenant: Uuid,
        resource_id: &str,
        audit: &RedriveAudit<'_>,
        metadata: Value,
    ) -> std::result::Result<(), MaintenanceError> {
        let admin = AdminAction {
            actor: audit.actor,
            reason: audit.reason,
            ticket: audit.ticket,
            trace_id: audit.trace_id,
            step_up_auth_context: audit.step_up_auth_context,
        };
        provisioning::audit_maintenance_redrive(txn, tenant, resource_id, &admin, metadata)
            .await
            .map(|_| ())
            .map_err(guard_error)
    }

    async fn audit_retention(
        &self,
        txn: &mut Txn<'_>,
        action: &str,
        resource: (&str, &str),
        admin: &RetentionAdmin<'_>,
        metadata: Value,
    ) -> std::result::Result<Uuid, MaintenanceError> {
        provisioning::audit_retention_effect(
            txn,
            action,
            resource,
            &retention_admin(admin),
            metadata,
        )
        .await
        .map_err(guard_error)
    }
}

/// The Qdrant face and the collection/dimension every onboarding step uses.
pub(super) struct Qdrant {
    face: QdrantFace,
    pub(super) collection: String,
    pub(super) dimension: u32,
}

pub(super) fn qdrant() -> Result<Qdrant> {
    let face = retrieval_provisioning::provisioning_qdrant_face(
        &env("HUMAUX_MAINTENANCE_QDRANT_HOST")?,
        env_parsed("HUMAUX_MAINTENANCE_QDRANT_PORT")?,
        &env("HUMAUX_MAINTENANCE_QDRANT_CIDR")?,
    )?;
    Ok(Qdrant {
        face,
        collection: env("HUMAUX_MAINTENANCE_PRIVATE_MEMORY_COLLECTION")?,
        dimension: env_parsed("HUMAUX_MAINTENANCE_EMBEDDING_DIMENSION")?,
    })
}
impl Qdrant {
    pub(super) fn collection_port(&self) -> &impl CollectionProvisioningPort {
        &self.face
    }

    pub(super) fn activation_port<'a>(
        &'a self,
        pool: &'a MaintenanceDbPool,
    ) -> impl WorkspaceActivationPort + 'a {
        retrieval_provisioning::workspace_activation_port(pool, &self.face)
    }
}

pub(super) fn reasoning_routes(
    pool: &MaintenanceDbPool,
) -> impl ReasoningRoutePort<Extras = Value> + '_ {
    reasoning_route_onboarding::operator_route_port(pool)
}

/// D-M: the drill's egress identity. The closed no-provider deps never disclose anything, so no ledger row carries it.
const DRILL_PROCESSOR: Uuid = Uuid::from_u128(0x0c37_d211_0000_0000_0000_0000_0000_0001);

use humaux_application::projection_maintenance::{
    ProjectionRecoveryFactory, ProjectionRecoveryPort,
};

/// The drill's in-process pass: one claimer, its own run's tickets only (D-N(g)).
// ponytail: fixed knobs (issue/claim batch 50, lease 60 s, 3 attempts, 1–2 s backoff, 50 ms between passes) — the
// run-scoped pass has no competitor, so they only bound a stuck pass; read the worker's keys if a drill ever
// shares its tickets with a resident worker.
const PASS_BATCH: i32 = 50;
const PASS_LEASE_SECS: f64 = 60.0;
const PASS_MAX_ATTEMPTS: i32 = 3;
const PASS_BACKOFF_SECS: (f64, f64) = (1.0, 2.0);
const PASS_PAUSE: Duration = Duration::from_millis(50);

/// The drill's in-process pass (D-N(g)): the private-memory claim (`TicketFamily::ALL` has one member) under a
/// lease owner naming the drill.
pub(super) fn pass_config(id: Uuid) -> Option<PassConfig> {
    Some(PassConfig {
        claim: ClaimFamily::of(RetrievalFamily::PrivateMemoryV1)?,
        lease_owner: format!("humaux-maintenance-drill/{id}"),
        lease_secs: PASS_LEASE_SECS,
        batch: i64::from(PASS_BATCH),
        per_tenant_cap: i64::from(PASS_BATCH),
        max_attempts: PASS_MAX_ATTEMPTS,
        backoff: Backoff {
            base_secs: PASS_BACKOFF_SECS.0,
            max_secs: PASS_BACKOFF_SECS.1,
        },
    })
}

pub(super) struct DrillTarget {
    worker: WorkerLabel,
    face: QdrantFace,
    projection_factory: <MaintenanceDbPool as ProjectionRecoveryFactory>::Constructor,
}

pub(super) fn drill_target(
    worker: WorkerLabel,
    port: u16,
) -> std::result::Result<DrillTarget, OperatorError> {
    Ok(DrillTarget {
        worker,
        face: rebuild::drill_qdrant_face(port)?,
        projection_factory: rebuild::DRILL_PROJECTION_FACTORY,
    })
}

impl DrillCollectionProbe for DrillTarget {
    type Error = OperatorError;

    async fn collection_names(&self) -> std::result::Result<Vec<String>, Self::Error> {
        self.face.drill_collection_names().await.map_err(Into::into)
    }
}

impl DrillTarget {
    pub(super) fn closed_pass(
        &self,
        restored: &mut RestoredDrill,
        port: u16,
        scanner: impl FnOnce() -> std::result::Result<ScannerPin, String>,
        label: &str,
    ) -> std::result::Result<(SharedProjectionDeps, Arc<NoProviderEmbedder>), String> {
        let pool = restored
            .pass
            .take()
            .ok_or_else(|| "infra:the pass pool is used once".to_owned())?;
        rebuild::drill_recovery_inputs(
            pool,
            humaux_adapters::affect_repo::read_projection_affects,
            port,
            &scanner()?,
            label,
            self.worker.dimension,
            ProcessorId(DRILL_PROCESSOR),
            Arc::new(|period| Box::pin(tokio::time::sleep(period))),
        )
        .map(rebuild::drill_projection_deps)
        .map_err(|e| format!("infra:drill deps: {e}"))
    }

    pub(super) fn projection<'a>(
        &'a self,
        restored: &'a RestoredDrill,
        pass: (SharedProjectionDeps, Arc<NoProviderEmbedder>),
        cfg: PassConfig,
    ) -> impl DrillProjectionPort + 'a {
        let recovery = (self.projection_factory)(
            RebuildDeps {
                read_affects: pass.0.read_affects,
                maintenance: &restored.maintenance,
                reader: &restored.reader,
                qdrant: &self.face,
                worker: &self.worker,
            },
            pass.0,
            cfg,
            PASS_BATCH,
            PASS_PAUSE,
        );
        Projection {
            recovery: Box::new(recovery),
            provider: pass.1,
        }
    }
}

pub(super) fn scanner_pin(executable: String, version: String, sha256: String) -> ScannerPin {
    ScannerPin {
        executable: executable.into(),
        version,
        sha256,
    }
}

pub(super) struct DrillSource(MaintenanceDbPool);

pub(super) async fn drill_source(connector: &impl ConnectMaintenancePool) -> Result<DrillSource> {
    crate::pool(connector).await.map(DrillSource)
}

impl DrillSource {
    pub(super) fn evidence(&self) -> &impl DrillEvidencePort<Error: std::fmt::Display> {
        &self.0
    }

    pub(super) fn catalog(&self) -> impl DrillTenantCatalog<Error: Into<OperatorError>> + '_ {
        drill_tenant_catalog(&self.0)
    }
}

pub(super) struct RestoredDrill {
    maintenance: MaintenanceDbPool,
    gateway: RuntimeDbPool,
    reader: RetrievalWorkerDbPool,
    pass: Option<RetrievalWorkerDbPool>,
}

pub(super) fn drill_pool_connector() -> impl DrillPoolConnector<Pools = RestoredDrill> {
    humaux_adapters::postgres::PgDrillPoolConnector {
        assemble: RestoredDrill::new,
        sleep: tokio::time::sleep,
    }
}

impl RestoredDrill {
    fn new(
        maintenance: MaintenanceDbPool,
        gateway: RuntimeDbPool,
        reader: RetrievalWorkerDbPool,
        pass: RetrievalWorkerDbPool,
    ) -> Self {
        Self {
            maintenance,
            gateway,
            reader,
            pass: Some(pass),
        }
    }

    pub(super) fn evidence(&self) -> &impl DrillEvidencePort<Error: std::fmt::Display> {
        &self.maintenance
    }

    pub(super) fn catalog(&self) -> impl DrillTenantCatalog + '_ {
        drill_tenant_catalog(&self.maintenance)
    }

    pub(super) fn fingerprints(&self) -> impl DrillWorkerFingerprint<Binding = WorkerLabel> + '_ {
        self.maintenance.drill_fingerprints(rebuild::worker_label)
    }

    pub(super) fn isolation(&self) -> (&impl DrillGatewayProbe, &impl DrillVectorProbe) {
        (&self.gateway, &self.reader)
    }
}

fn drill_tenant_catalog(
    pool: &MaintenanceDbPool,
) -> impl DrillTenantCatalog<Error = ProvisioningError> + '_ {
    humaux_adapters::maintenance_repo::drill_tenant_catalog(pool)
}

struct Projection<'a> {
    recovery: Box<
        dyn ProjectionRecoveryPort<
                Error = ProvisioningError,
                Stream = Stream,
                Run = rebuild::Run,
                Report = rebuild::Report,
            > + 'a,
    >,
    provider: Arc<NoProviderEmbedder>,
}

impl DrillProjectionPort for Projection<'_> {
    type Error = OperatorError;
    type Stream = Stream;
    type Run = rebuild::Run;
    type Report = rebuild::Report;
    async fn streams(&self, tenant: Uuid) -> std::result::Result<Vec<Stream>, Self::Error> {
        self.recovery.streams(tenant).await.map_err(Into::into)
    }
    async fn precheck(
        &self,
        stream: &Stream,
    ) -> std::result::Result<std::result::Result<i64, Value>, Self::Error> {
        self.recovery.precheck(stream).await.map_err(Into::into)
    }
    async fn open(&self, stream: &Stream) -> std::result::Result<Self::Run, Self::Error> {
        self.recovery.open(stream).await.map_err(Into::into)
    }
    async fn ensure_collection(&self, stream: &Stream) -> std::result::Result<(), Self::Error> {
        self.recovery
            .ensure_collection(stream)
            .await
            .map_err(Into::into)
    }
    async fn issue(
        &self,
        stream: &Stream,
        run: &Self::Run,
    ) -> std::result::Result<i64, Self::Error> {
        self.recovery.issue(stream, run).await.map_err(Into::into)
    }
    async fn wait(
        &self,
        stream: &Stream,
        run: &Self::Run,
        timeout: Duration,
    ) -> std::result::Result<bool, Self::Error> {
        self.recovery
            .wait(stream, run, timeout)
            .await
            .map_err(Into::into)
    }
    async fn verify_run(
        &self,
        stream: &Stream,
        run: &Self::Run,
    ) -> std::result::Result<(Self::Report, u64), Self::Error> {
        self.recovery
            .verify_run(stream, run)
            .await
            .map_err(Into::into)
    }
    async fn verify_stream(
        &self,
        stream: &Stream,
        run: &Self::Run,
    ) -> std::result::Result<Self::Report, Self::Error> {
        self.recovery
            .verify_stream(stream, run)
            .await
            .map_err(Into::into)
    }
    async fn close(
        &self,
        stream: &Stream,
        run: &Self::Run,
        report: &Self::Report,
    ) -> std::result::Result<std::result::Result<(), String>, Self::Error> {
        match self
            .recovery
            .close(stream, run, report)
            .await
            .map_err(OperatorError::from)
        {
            Ok(()) => Ok(Ok(())),
            Err(OperatorError::Refused(reason)) => Ok(Err(reason)),
            Err(error) => Err(error),
        }
    }
    fn identity(run: &Self::Run) -> (Uuid, i32) {
        (run.run_id, run.generation)
    }
    fn equivalent(report: &Self::Report) -> bool {
        report.verdict == Verdict::Equivalent
    }
    fn evidence(report: &mut Self::Report) -> &mut Value {
        &mut report.json
    }
    fn provider_calls(&self) -> u64 {
        self.provider.attempts()
    }
}

pub(super) fn visible_stream_count_factory()
-> impl humaux_application::projection_maintenance::VisibleStreamCountFactory {
    humaux_adapters::retrieve::LoopbackVisibleStreamCountFactory
}

#[cfg(test)]
mod tests {
    use super::*;
    use humaux_application::partition_retention::{DropRequest, execute};
    use humaux_testkit::{ExternalDep, skip_or_fail};
    use postgres::{Client, NoTls};

    async fn assert_drill_collection_probe(
        status: &'static str,
        body: &'static str,
        expected: std::result::Result<(), &str>,
    ) {
        use humaux_application::knowledge_backup::drill_projection::check_fresh_qdrant;
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::net::TcpListener;

        // dep: HTTP(loopback) — ADR-0064 D-N(g) response controls
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe fixture");
        let port = listener.local_addr().expect("fixture address").port();
        let serve = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("probe connects");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("fixture read timeout");
            let mut lines = BufReader::new(&mut stream).lines();
            let request = lines.next().expect("request line").expect("read request");
            assert_eq!(request, "GET /collections HTTP/1.1");
            assert!(lines.any(|line| line.expect("read request header").is_empty()));
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .expect("write probe response");
        });
        let worker = WorkerLabel {
            label: "fixture".to_owned(),
            fingerprint: [0; 32],
            dimension: 3,
        };
        let target = drill_target(worker, port).expect("loopback drill target");
        let actual = check_fresh_qdrant(&target).await;
        assert_eq!(
            actual.as_ref().map(|_| ()).map_err(String::as_str),
            expected,
            "{status} {body}"
        );
        serve.join().expect("serve probe fixture");
    }

    #[tokio::test]
    async fn drill_collection_probe_refuses_nonempty_collection_list() {
        assert_drill_collection_probe(
            "200 OK",
            r#"{"result":{"collections":[{"name":"already_present"}]}}"#,
            Err("drill_qdrant_not_fresh"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_accepts_empty_collection_list() {
        assert_drill_collection_probe("200 OK", r#"{"result":{"collections":[]}}"#, Ok(())).await;
    }

    #[tokio::test]
    async fn drill_collection_probe_rejects_missing_collection_list() {
        assert_drill_collection_probe(
            "200 OK",
            r#"{"result":{}}"#,
            Err("infra:drill qdrant: qdrant: GET /collections: expected result.collections array"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_rejects_null_collection_list() {
        assert_drill_collection_probe(
            "200 OK",
            r#"{"result":{"collections":null}}"#,
            Err("infra:drill qdrant: qdrant: GET /collections: expected result.collections array"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_rejects_non_array_collection_list() {
        assert_drill_collection_probe(
            "200 OK",
            r#"{"result":{"collections":{}}}"#,
            Err("infra:drill qdrant: qdrant: GET /collections: expected result.collections array"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_rejects_collection_without_name() {
        assert_drill_collection_probe(
            "200 OK",
            r#"{"result":{"collections":[{}]}}"#,
            Err("infra:drill qdrant: qdrant: GET /collections: expected string name at result.collections[0]"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_rejects_non_json() {
        assert_drill_collection_probe(
            "200 OK",
            "!",
            Err("infra:drill qdrant: qdrant: ResponseBodyInvalid(\"expected value at line 1 column 1\")"),
        )
        .await;
    }

    #[tokio::test]
    async fn drill_collection_probe_preserves_503_error() {
        assert_drill_collection_probe(
            "503 Service Unavailable",
            "{}",
            Err("infra:drill qdrant: qdrant: GET /collections: status 503"),
        )
        .await;
    }

    #[test]
    fn drill_pass_config_keeps_claim_wire_values_and_backoff() {
        let pass = pass_config(Uuid::nil()).expect("private memory has a ticket stream");
        assert_eq!(pass.claim.domain, "private_memory");
        assert_eq!(pass.claim.projection_kind, "PRIVATE_MEMORY");
        assert_eq!(pass.claim.projection_version, "v1");
        assert_eq!(pass.claim.placement.as_db_str(), "private_memory_v1");
        assert!((pass.backoff.base_secs - 1.0).abs() < f64::EPSILON);
        assert!((pass.backoff.max_secs - 2.0).abs() < f64::EPSILON);
    }

    #[test]
    fn h3c_088_retention_checks_admin_before_begin() {
        let Some((mut db, dsn)) = H3cDatabase::create() else {
            return;
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let executor = runtime
            .block_on(RetentionExecutor::connect(&dsn))
            .expect("checked PostgreSQL executor");
        db.refuse_connections();
        runtime.block_on(async {
            let port = partition_retention(executor);
            let request = DropRequest {
                policy_id: Uuid::nil(),
                registry_id: Some(Uuid::nil()),
                export_dir: std::path::Path::new("."),
                lock_timeout: Duration::from_secs(1),
                dry_run: true,
            };
            let admin = |step_up_auth_context| RetentionAdmin {
                actor: "ops@example.test",
                reason: "H3C order probe",
                ticket: "H3C-088",
                trace_id: "h3c-088",
                step_up_auth_context,
            };
            let Err(error) = execute(&port, &request, admin(" ")).await else {
                panic!("088 invalid admin admitted");
            };
            assert!(
                matches!(&error, MaintenanceError::InvalidInput(reason)
                        if reason.contains("§77 Sensitive Admin Action")),
                "088 invalid admin must fail before BEGIN: {error:?}"
            );
            println!("088 invalid admin: {error:?}");

            let Err(error) = execute(&port, &request, admin("test-step-up")).await else {
                panic!("088 disabled fixture database admitted BEGIN");
            };
            assert!(
                matches!(&error, MaintenanceError::Refused(reason)
                    if reason == &format!("database \"{}\" is not currently accepting connections", db.name)),
                "088 valid admin must reach BEGIN on the disabled fixture database: {error:?}"
            );
            println!("088 valid admin: {error:?}");
        });
    }

    struct H3cDatabase {
        admin: Client,
        name: String,
    }

    impl H3cDatabase {
        fn create() -> Option<(Self, String)> {
            let Ok(base) = std::env::var("HUMAUX_TEST_PG_DSN") else {
                skip_or_fail(
                    "h3c_088_retention_checks_admin_before_begin",
                    "missing object: HUMAUX_TEST_PG_DSN",
                    ExternalDep::Postgres,
                );
                return None;
            };
            let (path, query) = base
                .split_once('?')
                .map_or((base.as_str(), String::new()), |(path, q)| {
                    (path, format!("?{q}"))
                });
            let (server, _) = path.rsplit_once('/').expect("test DSN database path");
            let name = format!("humaux_thread_h3c_088_{}", Uuid::new_v4().simple());
            let dsn = format!("{server}/{name}{query}");
            // dep: PostgreSQL(owner) — create this test's disposable database from the separate fixture admin connection.
            let mut admin =
                Client::connect(&base, NoTls).expect("connect PostgreSQL fixture admin");
            admin
                .batch_execute(&format!("CREATE DATABASE {name}"))
                .expect("create disposable H3C database");
            Some((Self { admin, name }, dsn))
        }

        fn refuse_connections(&mut self) {
            let name = &self.name;
            self.admin
                .batch_execute(&format!("ALTER DATABASE {name} ALLOW_CONNECTIONS false"))
                .expect("disable new connections to disposable database");
            let terminated = self.admin
                .query(
                    "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE datname = $1",
                    &[&name],
                )
                .expect("terminate existing connections to disposable database");
            assert!(!terminated.is_empty(), "the checked executor connected");
            assert!(terminated.iter().all(|row| row.get::<_, bool>(0)));
        }
    }

    impl Drop for H3cDatabase {
        fn drop(&mut self) {
            if let Err(error) = self
                .admin
                .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            {
                eprintln!("dispose H3C database {}: {error}", self.name);
            }
        }
    }
}
