//! `adapters::tests::switch_user_private` — ADR-0057 D-C: the §16.2 serve switch's ops count sees every visibility
//!   class of a stream, so a tenant with live USER_PRIVATE points can switch and a shadow missing one is refused.
//! Depends-on: crates=[humaux-adapters, humaux-application, humaux-domain, humaux-projection, humaux-telemetry,
//!   humaux-testkit, serde_json, sqlx]; services=[PostgreSQL(owner)
//!   w=[control.users, private.memory_evidence, private.memory_records, projection.stream_log], Qdrant(*)]; env=[];
//!   modules=[adapters::maintenance_repo, adapters::private_projection_registry, adapters::projection_worker,
//!   adapters::qdrant, adapters::retrieve, adapters::serving_repo, adapters::stream_repo,
//!   adapters::tests::support::a2_fixture, adapters::tests::support::governance_ops,
//!   adapters::tests::support::scratch_qdrant, adapters::tests::support::throwaway_db,
//!   application::recall_read, domain::ids, humaux-testkit, projection::serving, telemetry::degrade]
//! Called-by: [cargo-test]
//! Invariants: [the counts are the production ops producer (retrieve::stream_count_of_version, the one xtask's switch
//!   and soak use) over points the real worker projected; the verdict is projection::serving::evaluate_switch]
//! Spec: Baseline §15.4; §16.2; §16.3; §17.1; §22.2; §23.4; ADR-0040; ADR-0057

use std::time::Duration;

use humaux_adapters::private_projection_registry::{
    ProjectionPointId, resolve_private_memory_points,
};
use humaux_adapters::projection_worker::run_once;
use humaux_adapters::qdrant::{
    DenseQuery, DenseQueryVersions, PointId, QdrantOperation, ha_profile_for, query_dense,
};
use humaux_adapters::retrieve::{
    IndexFace, materialize_private_read_serving, private_read_projection_selector,
    stream_count_of_version,
};
use humaux_adapters::serving_repo::{SwitchOutcome, switch_projection_version};
use humaux_adapters::{maintenance_repo, stream_repo};
use humaux_application::recall_read::MaterializedItem;
use humaux_domain::ids::WorkspaceId;
use humaux_projection::serving::{
    ActivationEvidence, ContinuationVerdict, StreamFamily, SwitchCriteria, SwitchRejection,
    evaluate_switch,
};
use humaux_telemetry::degrade::DegradeCode;
use humaux_testkit::{DbFixtureSkipReason, DbIntegrationFixture, run_db_fixture};
use sqlx::types::Uuid;

#[path = "support/a2_fixture.rs"]
mod a2_fixture;
#[path = "support/governance_ops.rs"]
#[allow(dead_code)]
mod governance_ops;
#[path = "support/scratch_qdrant.rs"]
mod scratch_qdrant;
#[path = "support/throwaway_db.rs"]
mod throwaway_db;
use a2_fixture::{Fixture, Handle, TENANT_SHARED};

/// `shared` TENANT_SHARED plus `private` USER_PRIVATE memories (of two different users) on the
/// `version` stream of `workspace`, projected by the real worker.
fn project(h: &mut Handle, workspace: Uuid, version: &str, shared: usize, private: usize) {
    let other: Uuid = h
        .admin
        .query_one(
            "INSERT INTO control.users (state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("second user")
        .get(0);
    let me = h.gov.user_id;
    let evidence = h.evidence_at(workspace, &format!("switch {version}"), version);
    for i in 0..shared {
        h.memory(evidence, &format!("shared {version} {i}"), TENANT_SHARED);
    }
    for i in 0..private {
        let owner = if i % 2 == 0 { me } else { other };
        h.memory(
            evidence,
            &format!("private {version} {i}"),
            ("USER_PRIVATE", Some(owner), None),
        );
    }
    h.drain_at(workspace, version);
}

/// The ops count of one version of `workspace`'s stream.
fn ops_count(h: &Handle, workspace: Uuid, version: &str) -> Option<(String, u64)> {
    let permit = h.permit();
    // dep: Qdrant(*) — the ops count of one stream version
    h.rt.block_on(stream_count_of_version(
        &IndexFace {
            transport: h.transport.as_ref(),
            permit: &permit,
            collection: &h.collection,
        },
        h.tenant(),
        WorkspaceId(workspace),
        version,
        &[],
    ))
    .map(|n| (version.to_owned(), n))
}

/// test 26 — first activation of a stream holding USER_PRIVATE points of two users: the count is
/// taken (every point of the stream) and the switch is not refused `VisibleUnavailable`. Fault:
/// the shared ops producer returns `None` whenever such a point exists. The xtask wiring around
/// it (`projection-serve`'s own entry) is pinned by
/// `xtask::switch_visible::tests::projection_serve_promotes_a_stream_holding_user_private_memories`.
#[test]
fn a_tenant_with_user_private_memories_can_switch() {
    run_db_fixture::<Fixture, _>("a_tenant_with_user_private_memories_can_switch", |mut h| {
        let ws = h.workspace();
        project(&mut h, ws, "v1", 2, 2);
        let shadow = ops_count(&h, ws, "v1");
        assert_eq!(
            shadow,
            Some(("v1".to_owned(), 4)),
            "every visibility class counts"
        );
        let verdict = evaluate_switch(&SwitchCriteria {
            shadow: ActivationEvidence::VisibleThrough(shadow),
            visible_serving: None,
            first_activation: true,
            shadow_open_gaps: 0,
            continuation: ContinuationVerdict::Pass,
        });
        assert_eq!(
            verdict,
            Ok(()),
            "a first activation with user-private points switches"
        );
    });
}

/// test 27 — a shadow version that lost one USER_PRIVATE point is refused `VisibleMismatch`. Fault:
/// count under a `user_id = None` scope (the deleted `ops_scope`): both sides omit every private
/// point, agree at 2 = 2, and the broken shadow promotes.
#[test]
fn a_shadow_missing_a_user_private_point_is_refused() {
    run_db_fixture::<Fixture, _>(
        "a_shadow_missing_a_user_private_point_is_refused",
        |mut h| {
            let ws = h.workspace();
            project(&mut h, ws, "v1", 2, 2);
            project(&mut h, ws, "v2", 2, 1);
            let verdict = evaluate_switch(&SwitchCriteria {
                shadow: ActivationEvidence::VisibleThrough(ops_count(&h, ws, "v2")),
                visible_serving: ops_count(&h, ws, "v1"),
                first_activation: false,
                shadow_open_gaps: 0,
                continuation: ContinuationVerdict::Pass,
            });
            let rejections = verdict.expect_err("the shadow is one private point short");
            assert!(
                rejections.contains(&SwitchRejection::VisibleMismatch),
                "{rejections:?}"
            );
            assert!(
                !rejections.contains(&SwitchRejection::VisibleUnavailable),
                "{rejections:?}"
            );
        },
    );
}

// CORE-Q04, q01:dtc:fragrance:seed. The expected tuples are transcribed from the frozen
// readback; the ingested text comes from the Q01 snapshot.
const Q05_EXPECTED: [(&str, &str, &str); 4] = [
    (
        "019f0000-0000-7000-8000-000000000001",
        "synthetic-r1:q01-target-01",
        "fixture://synthetic-r1:q01-target-01",
    ),
    (
        "019f0000-0000-7000-8000-000000000002",
        "synthetic-r1:q01-target-02",
        "fixture://synthetic-r1:q01-target-02",
    ),
    (
        "019f0000-0000-7000-8000-000000000003",
        "synthetic-r1:q01-target-03",
        "fixture://synthetic-r1:q01-target-03",
    ),
    (
        "019f0000-0000-7000-8000-000000000004",
        "synthetic-r1:q01-target-04",
        "fixture://synthetic-r1:q01-target-04",
    ),
];
const Q05_PROCEDURES: [&str; 4] = [
    "登记退件编号并由第二人核对封签",
    "由复核人先确认公开页面的退换货说明",
    "联系当前订单持有人并用工单记录改址确认",
    "以当前项目公告的截止日为准",
];
const FALLBACK: &str = "v2";
const CANDIDATE: &str = "v1";

struct Q05Fixture;

impl DbIntegrationFixture for Q05Fixture {
    type Handle = Handle;

    fn isolate() -> Result<Self::Handle, DbFixtureSkipReason> {
        let db = throwaway_db::create("core_q05")?;
        let qdrant = scratch_qdrant::ScratchQdrant::start("core-q05")
            .map_err(DbFixtureSkipReason::IsolationSetupFailed)?;
        println!(
            "Q05 isolated Qdrant {} on loopback port {}",
            qdrant.name, qdrant.port
        );
        let port = qdrant.port;
        Handle::in_throwaway_at(db.dsn(), Box::new((qdrant, db)), port)
    }
}

fn q05_seed(h: &mut Handle, workspace: Uuid) -> Vec<Uuid> {
    let mut sources = Vec::new();
    for (index, text) in Q05_PROCEDURES.into_iter().enumerate() {
        let number = index + 1;
        let evidence = h.evidence_at(workspace, text, FALLBACK);
        let id = Uuid::from_u128(0x019f_0000_0000_7000_8000_0000_0000_0000 + number as u128);
        let revision = format!("synthetic-r1:q01-target-{number:02}");
        let body = serde_json::json!({
            "title": text,
            "key_claim": text,
            "evidence_excerpt": text,
            "source_revision": revision,
            "source_locator": format!("fixture://{revision}"),
        });
        // dep: PostgreSQL(owner) — commit the synthetic procedure with its required PRIMARY link
        let mut txn = h.admin.transaction().expect("seed transaction");
        txn.execute(
            "INSERT INTO private.memory_records
             (memory_id, tenant_id, memory_type, content, visibility_class, authority_class,
              confidence, status, asserted_at)
             VALUES ($1,$2,'PROCEDURE',$3,'TENANT_SHARED','PrivateKnowledge',0.9,'active',now())",
            &[&id, &h.tenant_id, &body],
        )
        .expect("seed Q01 procedure");
        txn.execute(
            "INSERT INTO private.memory_evidence (memory_id, evidence_id, role, ordinal)
             VALUES ($1,$2,'PRIMARY',0)",
            &[&id, &evidence],
        )
        .expect("link procedure to source");
        txn.commit().expect("commit source link");
        sources.push(evidence);
    }
    let other: Uuid = h
        .admin
        .query_one(
            "INSERT INTO control.users (state) VALUES ('ACTIVE') RETURNING user_id",
            &[],
        )
        .expect("other user")
        .get(0);
    let decoy = h.evidence_at(workspace, "Q05 private control", FALLBACK);
    let excluded = h.memory(
        decoy,
        "Q05 private control",
        ("USER_PRIVATE", Some(other), None),
    );
    h.drain_at(workspace, FALLBACK);
    assert_eq!(h.points_of(excluded), 1, "private control is indexed");
    sources.push(decoy);
    sources
}

fn q05_replay(h: &Handle, family: &StreamFamily, sources: &[Uuid]) {
    let key = family.with_version(CANDIDATE);
    h.rt.block_on(async {
        // dep: PostgreSQL(owner) — use the existing ticket door with the frozen PRIMARY sources
        let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(&h.dsn)
            .await
            .expect("isolated owner connection");
        let mut txn = sqlx::Connection::begin(&mut conn)
            .await
            .expect("replay transaction");
        for evidence in sources {
            stream_repo::issue_ticket_in_txn_for_test(
                &mut txn,
                &key,
                *evidence,
                "MEMORY_LIFECYCLE",
                None,
            )
            .await
            .expect("issue replay ticket");
        }
        txn.commit().await.expect("commit replay tickets");
    });
}

fn q05_switch(
    h: &Handle,
    family: &StreamFamily,
    target: &str,
    current: Option<&str>,
    quality: ContinuationVerdict,
) -> SwitchOutcome {
    let outcome =
        h.rt.block_on(switch_projection_version(
            &h.maintenance,
            family,
            target,
            ops_count(h, family.scope_id, target),
            current.and_then(|version| ops_count(h, family.scope_id, version)),
            quality,
        ))
        .expect("real serving transaction");
    println!("Q05 switch {current:?} -> {target}, quality={quality:?}: {outcome:?}");
    outcome
}

fn q05_census(h: &Handle, family: &StreamFamily, version: &str) {
    let workspace = family.scope_id;
    let auth = h.scope(workspace);
    let serving =
        h.rt.block_on(private_read_projection_selector(&h.gateway, &auth, family))
            .expect("serving selector")
            .expect("serving exists");
    assert_eq!(serving, version, "Q05 selected generation");
    let deps = h.deps_at(workspace, h.transport.clone(), &serving);
    let query = DenseQuery::new(
        &auth,
        &deps.placement,
        DenseQueryVersions {
            projection: &serving,
            embedding: &deps.embedding_version,
        },
        vec![1.0, 0.0, 0.0, 0.0],
        32,
        Vec::new(),
        ha_profile_for(QdrantOperation::ReadYourWriteStrict),
    )
    .expect("valid dense query")
    .in_workspace_stream(WorkspaceId(workspace), Vec::new());
    // dep: Qdrant(*) — independent dense hit list from the selected generation
    let hits =
        h.rt.block_on(query_dense(h.transport.as_ref(), &h.permit(), &query))
            .expect("live dense candidates");
    let ids: Vec<_> = hits
        .iter()
        .map(|hit| {
            let PointId::Uuid(id) = hit.point_id else {
                panic!("private point is UUID");
            };
            ProjectionPointId::new(id)
        })
        .collect();
    let points =
        h.rt.block_on(resolve_private_memory_points(
            &h.gateway,
            &auth,
            family,
            &serving,
            &deps.embedding_version,
            &ids,
        ))
        .expect("same-generation registry");
    assert_eq!(
        points
            .iter()
            .map(|point| point.point_id)
            .collect::<Vec<_>>(),
        ids,
        "all dense hits are authorized and registered in the selected generation",
    );
    let read =
        h.rt.block_on(materialize_private_read_serving(
            &h.gateway,
            None,
            &auth,
            family,
            &serving,
            &deps.embedding_version,
            &hits,
        ))
        .expect("normal serving read");
    q05_assert_tuples(read.bodies.items, workspace, &serving);
    let frontier =
        h.rt.block_on(stream_repo::ledger_frontier(
            &h.retrieval,
            &family.with_version(&serving),
        ))
        .expect("read serving watermark")
        .expect("serving checkpoint");
    assert!(frontier.serving);
    assert_eq!(
        frontier.projection_hw, frontier.issued_hw,
        "serving watermark aligned"
    );
    println!("Q05 serving frontier {serving}: {frontier:?}");
}

fn q05_assert_tuples(items: Vec<MaterializedItem>, workspace: Uuid, serving: &str) {
    let mut actual: Vec<_> = items
        .into_iter()
        .map(|item| {
            let MaterializedItem::Memory { memory_id, content } = item else {
                panic!("procedure census emitted a non-memory");
            };
            (
                memory_id.to_string(),
                content["source_revision"]
                    .as_str()
                    .expect("revision")
                    .to_owned(),
                content["source_locator"]
                    .as_str()
                    .expect("locator")
                    .to_owned(),
            )
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(
        actual
            .iter()
            .map(|(id, rev, loc)| (id.as_str(), rev.as_str(), loc.as_str()))
            .collect::<Vec<_>>(),
        Q05_EXPECTED,
        "Q05 exact authorized procedure census",
    );
    println!("Q05 census {workspace} {serving}: {actual:?}");
}

fn q05_run(name: &str, scenario: impl FnOnce(&mut Handle, &StreamFamily, &[Uuid])) {
    run_db_fixture::<Q05Fixture, _>(name, |mut h| {
        let workspace = h.workspace();
        let sources = q05_seed(&mut h, workspace);
        let family = StreamFamily::new(
            h.tenant(),
            "workspace",
            workspace,
            "private_memory",
            "PRIVATE_MEMORY",
        );
        assert_eq!(
            q05_switch(
                &h,
                &family,
                FALLBACK,
                None,
                ContinuationVerdict::CannotEstablish
            ),
            SwitchOutcome::Switched,
            "ADR-0017 first activation",
        );
        scenario(&mut h, &family, &sources);
    });
}

#[test]
fn q05_middle_gap_pins_watermark_until_replayed() {
    q05_run(
        "q05_middle_gap_pins_watermark_until_replayed",
        |h, family, sources| {
            let workspace = family.scope_id;
            let key = family.with_version(CANDIDATE);
            q05_census(h, family, FALLBACK);
            q05_replay(h, family, sources);
            // dep: PostgreSQL(owner) — age and park the second issued ticket in the isolated fixture
            assert_eq!(
                h.admin
                    .execute(
                        "UPDATE projection.stream_log SET issued_at = now() - interval '1 hour',
                next_attempt_at = now() + interval '1 hour'
             WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3
               AND stream_seq=2 AND state='ISSUED'",
                        &[&h.tenant_id, &workspace, &CANDIDATE],
                    )
                    .expect("park middle ticket"),
                1
            );
            let deps = h.deps(workspace, h.transport.clone());
            let outcome =
                h.rt.block_on(run_once(&deps, 50))
                    .expect("worker with a parked ticket");
            assert_eq!((outcome.done, outcome.failed), (4, 0));
            let read_frontier = |h: &Handle| {
                h.rt.block_on(stream_repo::ledger_frontier(&h.retrieval, &key))
                    .expect("read candidate watermark")
                    .expect("candidate checkpoint")
            };
            let paused = read_frontier(h);
            assert_eq!(
                paused.projection_hw, 1,
                "Q05 watermark cannot cross the middle gap"
            );
            assert_eq!((paused.issued_hw, paused.serving), (5, false));
            let auth = h.scope(workspace);
            let lag = h.reading("Q05 parked v1", workspace, &auth);
            assert!(lag.degradations.contains(&DegradeCode::ProjectionLag));
            assert_eq!(
                (
                    lag.value.points_expected,
                    lag.value.visible,
                    lag.value.pending
                ),
                (4, Some(3), 1)
            );
            println!("Q05 parked frontier: {paused:?}");
            q05_census(h, family, FALLBACK);

            // dep: PostgreSQL(owner) — release only the isolated middle ticket
            assert_eq!(h.admin.execute(
            "UPDATE projection.stream_log SET next_attempt_at = now() - interval '1 second'
             WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3 AND stream_seq=2",
            &[&h.tenant_id, &workspace, &CANDIDATE],
        ).expect("release middle ticket"), 1);
            assert_eq!(h.run_refused(workspace, 0, false), 1);
            let failed = h.reading("Q05 failed v1", workspace, &auth);
            assert_eq!(
                (
                    failed.value.open_gaps,
                    failed.value.points_expected,
                    failed.value.visible
                ),
                (1, 4, Some(3))
            );
            assert!(!failed.value.current);
            let blocked = read_frontier(h);
            assert_eq!(
                (blocked.projection_hw, blocked.issued_hw, blocked.serving),
                (1, 5, false)
            );
            println!("Q05 failed frontier: {blocked:?}");
            q05_census(h, family, FALLBACK);

            h.retire(workspace, "qdrant_upsert_rejected");
            assert_eq!(
                h.rt.block_on(maintenance_repo::reissue_unsettled_tickets(
                    &h.maintenance,
                    h.tenant_id,
                    Duration::from_micros(1),
                    10,
                ))
                .expect("audited replay ticket"),
                1
            );
            h.drain(workspace);
            let caught_up = h.assert_closed("Q05 replayed v1", workspace, &auth);
            assert_eq!(
                (
                    caught_up.points_expected,
                    caught_up.visible,
                    caught_up.open_gaps
                ),
                (4, Some(4), 0)
            );
            let replayed = read_frontier(h);
            assert_eq!(
                (replayed.projection_hw, replayed.issued_hw, replayed.serving),
                (6, 6, false)
            );
            q05_promote_and_rollback(h, family);
        },
    );
}

fn q05_promote_and_rollback(h: &Handle, family: &StreamFamily) {
    for quality in [
        ContinuationVerdict::Fail,
        ContinuationVerdict::Inconclusive,
        ContinuationVerdict::CannotEstablish,
    ] {
        assert_eq!(
            q05_switch(h, family, CANDIDATE, Some(FALLBACK), quality),
            SwitchOutcome::Rejected(vec![SwitchRejection::BenchmarkNotPass]),
        );
    }
    assert_eq!(
        q05_switch(
            h,
            family,
            CANDIDATE,
            Some(FALLBACK),
            ContinuationVerdict::Pass
        ),
        SwitchOutcome::Switched,
    );
    q05_census(h, family, CANDIDATE);
    assert_eq!(
        q05_switch(
            h,
            family,
            FALLBACK,
            Some(CANDIDATE),
            ContinuationVerdict::Pass
        ),
        SwitchOutcome::Switched,
    );
    q05_census(h, family, FALLBACK);
}

#[test]
fn q05_open_gap_refuses_promotion_even_at_equal_visible_counts() {
    q05_run(
        "q05_open_gap_refuses_promotion_even_at_equal_visible_counts",
        |h, family, sources| {
            let workspace = family.scope_id;
            q05_replay(h, family, sources);
            h.drain(workspace);
            q05_replay(h, family, &sources[1..2]);
            // dep: PostgreSQL(owner) — age the redundant replay so its missing delivery leaves an open gap
            assert_eq!(
                h.admin.execute(
                    "UPDATE projection.stream_log SET issued_at = now() - interval '1 hour'
                     WHERE tenant_id=$1 AND scope_id=$2 AND projection_version=$3 AND state='ISSUED'",
                    &[&h.tenant_id, &workspace, &CANDIDATE],
                ).expect("age isolated replay ticket"),
                1,
            );
            assert_eq!(
                h.rt.block_on(stream_repo::sweep_lost(
                    &h.maintenance,
                    h.tenant_id,
                    Duration::from_secs(900),
                    10,
                ))
                .expect("sweep the undelivered replay"),
                1,
            );
            assert_eq!(
                ops_count(h, workspace, CANDIDATE),
                Some((CANDIDATE.to_owned(), 5))
            );
            assert_eq!(
                ops_count(h, workspace, FALLBACK),
                Some((FALLBACK.to_owned(), 5))
            );
            assert_eq!(
                q05_switch(
                    h,
                    family,
                    CANDIDATE,
                    Some(FALLBACK),
                    ContinuationVerdict::Pass
                ),
                SwitchOutcome::Rejected(vec![SwitchRejection::OpenGaps]),
                "Q05 open gap alone refuses promotion",
            );
            q05_census(h, family, FALLBACK);
        },
    );
}

#[test]
fn q05_same_version_cannot_compare_against_itself() {
    q05_run(
        "q05_same_version_cannot_compare_against_itself",
        |h, family, _| {
            assert_eq!(
                q05_switch(
                    h,
                    family,
                    FALLBACK,
                    Some(FALLBACK),
                    ContinuationVerdict::Pass
                ),
                SwitchOutcome::Rejected(vec![SwitchRejection::VisibleSameVersionDeclared]),
                "Q05 same-version self-comparison refuses promotion",
            );
            q05_census(h, family, FALLBACK);
        },
    );
}
