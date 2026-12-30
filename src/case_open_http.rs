//! HTTP case-open list endpoints must match `load_investigation` slices.

use serde_json::{Value, json};
use uuid::Uuid;

use crate::api;
use crate::demo::demo_case_data;
use crate::model::{
    AgentAction, AgentRun, Confidence, JobStatus, Marking, NewPropertyAssertion, Provenance, now,
};
use crate::storage::Store;
use crate::synth::{SynthSpec, generate_case, insert_case};

const TOKEN: &str = "case-open-token";

async fn spawn_api(store: Store) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router = api::router(store, TOKEN);
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn get_json(base: &str, path: &str) -> Value {
    let response = reqwest::Client::new()
        .get(format!("{base}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .expect("http");
    assert_eq!(response.status(), reqwest::StatusCode::OK, "{path}");
    serde_json::from_slice(&response.bytes().await.expect("body")).expect("json")
}

fn enrich_investigation(store: &mut Store, investigation_id: Uuid) {
    let loaded = store
        .load_investigation(investigation_id)
        .expect("load before enrich");
    if loaded
        .resolutions
        .iter()
        .all(|resolution| !resolution.is_active())
    {
        let canonical = loaded.entities[0].id;
        let absorbed = loaded
            .entities
            .iter()
            .find(|entity| entity.id != canonical)
            .expect("second entity")
            .id;
        store
            .resolve_entities(
                investigation_id,
                &[canonical, absorbed],
                canonical,
                "case-open fixture merge",
                "test",
            )
            .expect("merge");
    }
    let entity_id = loaded.entities[0].id;
    store
        .assert_property(
            investigation_id,
            NewPropertyAssertion::new(entity_id, "role", "operator", Provenance::Analyst),
        )
        .expect("first assertion");
    store
        .assert_property(
            investigation_id,
            NewPropertyAssertion {
                entity_id,
                key: "role".into(),
                value: "contact".into(),
                provenance: Provenance::Analyst,
                confidence: Confidence::High,
                source_id: None,
                asserted_by: "test".into(),
                asserted_at: None,
                valid_from: None,
                valid_to: None,
                admiralty: None,
            },
        )
        .expect("supersede assertion");
    store
        .set_entity_marking(entity_id, Marking::TlpAmber)
        .expect("mark entity");
    store
        .add_hypothesis(
            investigation_id,
            "Fixture hypothesis",
            "Marked objects stay listed without a ceiling.",
            Marking::TlpGreen,
            Provenance::Analyst,
        )
        .expect("hypothesis");
    let mut run = AgentRun {
        id: Uuid::new_v4(),
        investigation_id,
        seq: 0,
        thread_id: Uuid::new_v4(),
        page_id: None,
        agent_name: "fixture".into(),
        program: "fixture".into(),
        args: Vec::new(),
        question: "propose a note".into(),
        response: String::new(),
        status: JobStatus::Succeeded,
        error: None,
        focus: None,
        context_artifact_id: None,
        job_id: None,
        model: None,
        cost_usd: None,
        created_at: now(),
        finished_at: Some(now()),
    };
    store.insert_agent_run(&mut run).expect("agent run");
    store
        .insert_proposals(
            investigation_id,
            run.id,
            vec![(
                AgentAction::AddNote {
                    body: "Fixture proposal".into(),
                },
                crate::model::ProposalStatus::Pending,
                None,
            )],
        )
        .expect("proposal");
}

fn assert_fixture_shapes(store: &Store, investigation_id: Uuid) {
    let loaded = store
        .load_investigation(investigation_id)
        .expect("load shapes");
    assert!(
        loaded
            .resolutions
            .iter()
            .any(|resolution| resolution.is_active()),
        "fixture needs an active merge"
    );
    assert!(
        loaded
            .property_assertions
            .iter()
            .any(|assertion| assertion.superseded_at.is_some()),
        "fixture needs a superseded assertion"
    );
    assert!(
        loaded
            .entities
            .iter()
            .any(|entity| entity.marking() != Marking::Unmarked),
        "fixture needs a marked object"
    );
}

async fn assert_case_open_json_matches_load(store: Store, investigation_id: Uuid) {
    assert_fixture_shapes(&store, investigation_id);
    let loaded = store
        .load_investigation(investigation_id)
        .expect("load snapshot");
    let expected_entities = json!({ "entities": loaded.entities });
    let expected_relationships = json!({ "relationships": loaded.relationships });
    let expected_sources = json!({ "sources": loaded.sources });
    let expected_findings = json!({ "findings": loaded.findings });
    let expected_events = json!({ "events": loaded.events });
    let expected_hypotheses = json!({ "hypotheses": loaded.hypotheses });
    let expected_proposals = serde_json::to_value(&loaded.proposals).expect("proposals json");
    let base = spawn_api(store).await;
    let prefix = format!("/v1/investigations/{investigation_id}");
    assert_eq!(
        get_json(&base, &format!("{prefix}/entities")).await,
        expected_entities
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/relationships")).await,
        expected_relationships
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/sources")).await,
        expected_sources
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/findings")).await,
        expected_findings
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/events")).await,
        expected_events
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/hypotheses")).await,
        expected_hypotheses
    );
    assert_eq!(
        get_json(&base, &format!("{prefix}/proposals")).await,
        expected_proposals
    );
}

#[tokio::test]
async fn demo_case_open_lists_match_load_investigation_json() {
    let mut store = Store::open_in_memory().expect("store");
    let data = demo_case_data();
    let investigation_id = data.investigation.id;
    store.insert_investigation_data(&data).expect("insert demo");
    enrich_investigation(&mut store, investigation_id);
    assert_case_open_json_matches_load(store, investigation_id).await;
}

#[tokio::test]
async fn synth_case_open_lists_match_load_investigation_json() {
    let mut store = Store::open_in_memory().expect("store");
    let case = generate_case(SynthSpec::new(200));
    insert_case(&mut store, &case).expect("insert synth");
    enrich_investigation(&mut store, case.investigation_id());
    assert_case_open_json_matches_load(store, case.investigation_id()).await;
}
