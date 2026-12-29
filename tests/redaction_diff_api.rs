//! Integration tests for the TLP Redaction Diff API.

use std::net::SocketAddr;

use axum::Router;
use bastion::api::router;
use bastion::model::{
    Confidence, EntityKind, EvidenceBatch, Marking, NewSource, Provenance, SourceKind,
};
use bastion::storage::{ApplyContext, NewFinding, Store};
use tokio::net::TcpListener;
use uuid::Uuid;

const CANARY_RED: &str = "canary-red-diff.example";
const CANARY_AMBER: &str = "canary-amber-diff.example";

async fn spawn_router(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

async fn get_json(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    path: &str,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = client
        .get(format!("{base}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("request");
    let status = response.status();
    let body = response.bytes().await.expect("bytes");
    let json = if body.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

struct SeededCase {
    store: Store,
    case_id: String,
    green_id: Uuid,
    amber_id: Uuid,
    red_id: Uuid,
    dangling_id: Uuid,
}

fn seed_diff_store() -> SeededCase {
    let mut store = Store::open_in_memory().expect("store");
    let investigation = store
        .create_investigation("Diff Case", "")
        .expect("investigation");
    store
        .set_marking(investigation.id, Marking::TlpClear)
        .expect("case marking");

    let mut batch = EvidenceBatch::new();
    let source_key = batch.add_source(NewSource::collected(
        SourceKind::Dns,
        "dns",
        "DNS diff.example",
    ));
    batch.entity(EntityKind::Domain, "green-diff.example", Some(source_key));
    batch.entity(EntityKind::Domain, CANARY_AMBER, Some(source_key));
    batch.entity(EntityKind::Domain, CANARY_RED, Some(source_key));
    store
        .apply_batch(
            ApplyContext {
                investigation_id: investigation.id,
                page_id: None,
                job_id: None,
            },
            &batch,
        )
        .expect("apply");

    let data = store.load_investigation(investigation.id).expect("load");
    let green = data
        .entities
        .iter()
        .find(|entity| entity.value == "green-diff.example")
        .expect("green")
        .id;
    let amber = data
        .entities
        .iter()
        .find(|entity| entity.value == CANARY_AMBER)
        .expect("amber")
        .id;
    let red = data
        .entities
        .iter()
        .find(|entity| entity.value == CANARY_RED)
        .expect("red")
        .id;
    store
        .set_entity_marking(green, Marking::TlpGreen)
        .expect("green marking");
    store
        .set_entity_marking(amber, Marking::TlpAmber)
        .expect("amber marking");
    store
        .set_entity_marking(red, Marking::TlpRed)
        .expect("red marking");
    let dangling_id = store
        .link_entities(
            investigation.id,
            green,
            "mentions",
            amber,
            Provenance::Analyst,
            Confidence::Medium,
            &[],
        )
        .expect("dangling link");
    store
        .create_finding(NewFinding {
            investigation_id: investigation.id,
            page_id: None,
            title: "green finding".into(),
            details: "visible".into(),
            confidence: Confidence::High,
            provenance: Provenance::Analyst,
            source_ids: Vec::new(),
        })
        .expect("finding");
    store
        .create_note(investigation.id, None, "green note", Provenance::Analyst)
        .expect("note");

    SeededCase {
        store,
        case_id: investigation.id.to_string(),
        green_id: green,
        amber_id: amber,
        red_id: red,
        dangling_id,
    }
}

fn item_status<'a>(body: &'a serde_json::Value, record_id: &str) -> &'a str {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["record_id"] == record_id)
        .and_then(|item| item["status"].as_str())
        .expect("status")
}

fn item_reason<'a>(body: &'a serde_json::Value, record_id: &str) -> &'a str {
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["record_id"] == record_id)
        .and_then(|item| item["reason_code"].as_str())
        .expect("reason")
}

#[tokio::test]
async fn redaction_diff_classifies_across_tlp_ladder() {
    let seeded = seed_diff_store();
    let green_id = seeded.green_id.to_string();
    let amber_id = seeded.amber_id.to_string();
    let red_id = seeded.red_id.to_string();
    let base = spawn_router(router(seeded.store, "diff-token")).await;
    let client = reqwest::Client::new();

    let (amber_status, amber_body) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:amber",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(amber_status, reqwest::StatusCode::OK);
    assert_eq!(item_status(&amber_body, &green_id), "kept");
    assert_eq!(item_status(&amber_body, &amber_id), "kept");
    assert_eq!(item_status(&amber_body, &red_id), "withheld");
    assert_eq!(item_reason(&amber_body, &red_id), "tlp_above_target");

    let (green_status, green_body) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:green",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(green_status, reqwest::StatusCode::OK);
    assert_eq!(item_status(&green_body, &green_id), "kept");
    assert_eq!(item_status(&green_body, &amber_id), "withheld");
    assert_eq!(item_status(&green_body, &red_id), "withheld");

    let (clear_status, clear_body) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/api/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:clear",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(clear_status, reqwest::StatusCode::OK);
    assert_eq!(item_status(&clear_body, &green_id), "withheld");
    assert_eq!(item_status(&clear_body, &amber_id), "withheld");
    assert_eq!(item_status(&clear_body, &red_id), "withheld");
}

#[tokio::test]
async fn redaction_diff_prunes_dangling_relationships() {
    let seeded = seed_diff_store();
    let dangling_id = seeded.dangling_id.to_string();
    let base = spawn_router(router(seeded.store, "diff-token")).await;
    let client = reqwest::Client::new();
    let (status, body) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:green",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(item_status(&body, &dangling_id), "pruned");
    assert_eq!(item_reason(&body, &dangling_id), "dangling_endpoint_pruned");
}

#[tokio::test]
async fn redaction_diff_hides_records_above_viewer_ceiling() {
    let seeded = seed_diff_store();
    let base = spawn_router(router(seeded.store, "diff-token")).await;
    let client = reqwest::Client::new();
    let (status, body) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:green&max_tlp=tlp:green",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let serialized = body.to_string();
    assert!(!serialized.contains(CANARY_RED));
    assert!(!serialized.contains(CANARY_AMBER));
    assert!(!serialized.contains(&seeded.red_id.to_string()));
    assert!(!serialized.contains(&seeded.amber_id.to_string()));
    assert_eq!(body["summary"]["effective_baseline_tlp"], "tlp:green");
}

#[tokio::test]
async fn redaction_diff_orders_items_deterministically() {
    let seeded = seed_diff_store();
    let base = spawn_router(router(seeded.store, "diff-token")).await;
    let client = reqwest::Client::new();
    let path = format!(
        "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:red&target_tlp=tlp:amber",
        seeded.case_id
    );
    let (first_status, first) = get_json(&client, &base, "diff-token", &path).await;
    let (second_status, second) = get_json(&client, &base, "diff-token", &path).await;
    assert_eq!(first_status, reqwest::StatusCode::OK);
    assert_eq!(second_status, reqwest::StatusCode::OK);
    assert_eq!(first["items"], second["items"]);
    let items = first["items"].as_array().expect("items");
    let kinds: Vec<&str> = items
        .iter()
        .filter_map(|item| item["kind"].as_str())
        .collect();
    let rank = |kind: &str| match kind {
        "entity" => 0,
        "relationship" => 1,
        "assertion" => 2,
        "finding" => 3,
        "source" => 4,
        "note" => 5,
        _ => 9,
    };
    let mut expected = kinds.clone();
    expected.sort_by_key(|kind| rank(kind));
    assert_eq!(kinds, expected);
}

#[tokio::test]
async fn redaction_diff_rejects_invalid_tlp() {
    let seeded = seed_diff_store();
    let base = spawn_router(router(seeded.store, "diff-token")).await;
    let client = reqwest::Client::new();
    let (status, _) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:purple&target_tlp=tlp:green",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    let (inverted, _) = get_json(
        &client,
        &base,
        "diff-token",
        &format!(
            "/v1/cases/{}/redaction-diff?baseline_tlp=tlp:green&target_tlp=tlp:red",
            seeded.case_id
        ),
    )
    .await;
    assert_eq!(inverted, reqwest::StatusCode::BAD_REQUEST);
}
