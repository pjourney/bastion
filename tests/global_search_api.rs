//! Integration tests for the Unified Cross-Case Search Studio API.

use std::net::SocketAddr;

use axum::Router;
use bastion::api::router;
use bastion::model::{
    Confidence, EntityKind, EvidenceBatch, Marking, NewSource, Provenance, SourceKind,
};
use bastion::storage::{ApplyContext, NewFinding, Store};
use tokio::net::TcpListener;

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

fn seed_cross_case_store() -> Store {
    let mut store = Store::open_in_memory().expect("store");
    let alpha = store
        .create_investigation("Alpha Green", "")
        .expect("alpha");
    let bravo = store
        .create_investigation("Bravo Green", "")
        .expect("bravo");
    let charlie = store
        .create_investigation("Charlie Red", "")
        .expect("charlie");
    store
        .set_marking(alpha.id, Marking::TlpGreen)
        .expect("alpha marking");
    store
        .set_marking(bravo.id, Marking::TlpGreen)
        .expect("bravo marking");
    store
        .set_marking(charlie.id, Marking::TlpRed)
        .expect("charlie marking");

    for (case_id, host, provenance) in [
        (alpha.id, "shared-studio.example", Provenance::Collected),
        (bravo.id, "shared-studio.example", Provenance::Analyst),
        (charlie.id, "shared-studio.example", Provenance::Collected),
    ] {
        let mut batch = EvidenceBatch::new();
        let mut source = NewSource::collected(SourceKind::Dns, "dns", "DNS shared-studio.example");
        source.provenance = provenance;
        let key = batch.add_source(source);
        batch.entity(EntityKind::Domain, host, Some(key));
        store
            .apply_batch(
                ApplyContext {
                    investigation_id: case_id,
                    page_id: None,
                    job_id: None,
                },
                &batch,
            )
            .expect("apply");
    }

    store
        .create_finding(NewFinding {
            investigation_id: alpha.id,
            page_id: None,
            title: "Studio finding shared-studio.example".into(),
            details: "analyst note about shared-studio.example".into(),
            confidence: Confidence::High,
            provenance: Provenance::Analyst,
            source_ids: Vec::new(),
        })
        .expect("finding");
    store
        .create_note(
            alpha.id,
            None,
            "Studio note mentions shared-studio.example",
            Provenance::Analyst,
        )
        .expect("note");

    let mut red_batch = EvidenceBatch::new();
    let red_source = red_batch.add_source(NewSource::collected(SourceKind::Dns, "dns", "DNS"));
    red_batch.entity(
        EntityKind::Domain,
        "classified-studio.example",
        Some(red_source),
    );
    store
        .apply_batch(
            ApplyContext {
                investigation_id: alpha.id,
                page_id: None,
                job_id: None,
            },
            &red_batch,
        )
        .expect("classified apply");
    let classified = store
        .load_investigation(alpha.id)
        .expect("load alpha")
        .entities
        .into_iter()
        .find(|entity| entity.value == "classified-studio.example")
        .expect("classified entity");
    store
        .set_entity_marking(classified.id, Marking::TlpRed)
        .expect("mark classified");
    store
        .update_entity(
            classified.id,
            "classified-studio.example",
            "classified-token-never-leak",
        )
        .expect("annotate classified");
    store
}

#[tokio::test]
async fn global_search_studio_ranks_across_cases_and_is_deterministic() {
    let store = seed_cross_case_store();
    let base = spawn_router(router(store, "studio-token")).await;
    let client = reqwest::Client::new();

    let unauthorized = client
        .get(format!("{base}/v1/search/global?q=shared-studio.example"))
        .send()
        .await
        .expect("unauthorized");
    assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

    let (status, body) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&limit=50",
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let hits = body["hits"].as_array().expect("hits");
    assert!(hits.len() >= 2, "expected cross-case hits: {body}");
    let titles: Vec<&str> = hits
        .iter()
        .filter_map(|hit| hit["case_title"].as_str())
        .collect();
    assert!(titles.contains(&"Alpha Green"));
    assert!(titles.contains(&"Bravo Green"));
    assert!(titles.contains(&"Charlie Red"));

    let (again_status, again) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&limit=50",
    )
    .await;
    assert_eq!(again_status, reqwest::StatusCode::OK);
    assert_eq!(body["hits"], again["hits"]);

    let (alias_status, alias_body) = get_json(
        &client,
        &base,
        "studio-token",
        "/api/v1/search/global?q=shared-studio.example&limit=10",
    )
    .await;
    assert_eq!(alias_status, reqwest::StatusCode::OK);
    assert!(alias_body["hits"].as_array().expect("alias hits").len() >= 2);
}

#[tokio::test]
async fn global_search_studio_tlp_ceiling_never_leaks_redacted_text() {
    let store = seed_cross_case_store();
    let base = spawn_router(router(store, "studio-token")).await;
    let client = reqwest::Client::new();

    let (status, body) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=classified-token-never-leak&max_tlp=TLP:GREEN",
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let encoded = serde_json::json!({
        "hits": body["hits"],
        "by_kind_counts": body["by_kind_counts"],
        "by_case_counts": body["by_case_counts"],
        "redacted_count": body["redacted_count"],
    })
    .to_string();
    assert!(
        !encoded.contains("classified-studio.example"),
        "redacted host leaked: {encoded}"
    );
    assert!(
        !encoded.contains("classified-token-never-leak"),
        "redacted notes leaked: {encoded}"
    );
    assert_eq!(body["hits"].as_array().expect("hits").len(), 0);
    assert!(body["redacted_count"].as_u64().unwrap_or(0) >= 1);

    let (case_status, case_body) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&max_tlp=TLP:GREEN",
    )
    .await;
    assert_eq!(case_status, reqwest::StatusCode::OK);
    let encoded_cases = case_body.to_string();
    assert!(
        !encoded_cases.contains("Charlie Red"),
        "above-ceiling case title leaked: {encoded_cases}"
    );
    for hit in case_body["hits"].as_array().expect("hits") {
        assert_ne!(hit["case_title"].as_str(), Some("Charlie Red"));
    }
}

#[tokio::test]
async fn global_search_studio_filters_kind_and_provenance() {
    let store = seed_cross_case_store();
    let base = spawn_router(router(store, "studio-token")).await;
    let client = reqwest::Client::new();

    let (kind_status, kind_body) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&kinds=finding",
    )
    .await;
    assert_eq!(kind_status, reqwest::StatusCode::OK);
    let kind_hits = kind_body["hits"].as_array().expect("hits");
    assert!(!kind_hits.is_empty());
    assert!(kind_hits.iter().all(|hit| hit["kind"] == "finding"));

    let (prov_status, prov_body) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&provenance=ANL&kinds=entity",
    )
    .await;
    assert_eq!(prov_status, reqwest::StatusCode::OK);
    let prov_hits = prov_body["hits"].as_array().expect("hits");
    assert!(!prov_hits.is_empty());
    assert!(prov_hits.iter().all(|hit| hit["provenance"] == "ANL"));
    assert!(
        prov_hits
            .iter()
            .all(|hit| hit["case_title"] == "Bravo Green")
    );
}

#[tokio::test]
async fn global_search_studio_empty_and_special_character_queries_are_safe() {
    let store = seed_cross_case_store();
    let base = spawn_router(router(store, "studio-token")).await;
    let client = reqwest::Client::new();

    let (empty_status, empty_body) =
        get_json(&client, &base, "studio-token", "/v1/search/global?q=%20%20").await;
    assert_eq!(empty_status, reqwest::StatusCode::OK);
    assert_eq!(empty_body["total_hits"], 0);

    for query in [
        "%22unclosed",
        "NOT",
        "OR%20NEAR(",
        "%27%20OR%201%3D1%20--",
        "shared-studio.example%3BDROP%20TABLE%20entities",
    ] {
        let (status, body) = get_json(
            &client,
            &base,
            "studio-token",
            &format!("/v1/search/global?q={query}"),
        )
        .await;
        assert_eq!(
            status,
            reqwest::StatusCode::OK,
            "query {query} failed: {body}"
        );
        assert!(
            body["hits"].is_array(),
            "query {query} missing hits: {body}"
        );
    }

    let (bad_kind, _) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&kinds=page",
    )
    .await;
    assert_eq!(bad_kind, reqwest::StatusCode::BAD_REQUEST);

    let (bad_limit, _) = get_json(
        &client,
        &base,
        "studio-token",
        "/v1/search/global?q=shared-studio.example&limit=0",
    )
    .await;
    assert_eq!(bad_limit, reqwest::StatusCode::BAD_REQUEST);
}
