//! Integration tests for investigation board HTTP CRUD, seed, and persistence.

use std::net::SocketAddr;
use std::path::Path;

use axum::Router;
use bastion::api::router;
use bastion::model::{Confidence, EntityKind, Provenance};
use bastion::storage::Store;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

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

async fn send_json(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut request = client
        .request(method, url)
        .header("Authorization", format!("Bearer {token}"));
    if let Some(payload) = body {
        request = request
            .header("Content-Type", "application/json")
            .body(payload.to_string());
    }
    let response = request.send().await.expect("request");
    let status = response.status();
    let bytes = response.bytes().await.expect("bytes");
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, json)
}

fn seed_store(path: &Path) -> (Store, String, Uuid, Uuid) {
    let mut store = Store::open(path).expect("store");
    let investigation = store
        .create_investigation("Board API", "")
        .expect("investigation");
    let hub = store
        .add_entity(
            investigation.id,
            EntityKind::Domain,
            "board-hub.example",
            Provenance::Collected,
            None,
        )
        .expect("hub");
    let leaf = store
        .add_entity(
            investigation.id,
            EntityKind::Ip,
            "192.0.2.44",
            Provenance::Collected,
            None,
        )
        .expect("leaf");
    store
        .link_entities(
            investigation.id,
            hub,
            "resolves_to",
            leaf,
            Provenance::Collected,
            Confidence::High,
            &[],
        )
        .expect("link");
    (store, investigation.id.to_string(), hub, leaf)
}

#[tokio::test]
async fn board_crud_seed_and_persist_across_reopen() {
    let directory = tempfile::tempdir().expect("tempdir");
    let db_path = directory.path().join("board-api.sqlite3");
    let token = "board-token";
    let client = reqwest::Client::new();

    let case_id;
    let board_id;
    let hub;
    {
        let (store, seeded_case, seeded_hub, _) = seed_store(&db_path);
        case_id = seeded_case;
        hub = seeded_hub;
        let base = spawn_router(router(store, token)).await;

        let (status, created) = send_json(
            &client,
            reqwest::Method::POST,
            &format!("{base}/v1/cases/{case_id}/boards"),
            token,
            Some(json!({ "title": "Link chart", "description": "analyst canvas" })),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::CREATED);
        board_id = created["id"].as_str().expect("board id").to_string();

        let (status, listed) = send_json(
            &client,
            reqwest::Method::GET,
            &format!("{base}/v1/cases/{case_id}/boards"),
            token,
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(listed.as_array().expect("list").len(), 1);

        let (status, empty) = send_json(
            &client,
            reqwest::Method::GET,
            &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
            token,
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(empty["nodes"].as_array().expect("nodes").len(), 0);

        let (status, seeded) = send_json(
            &client,
            reqwest::Method::POST,
            &format!("{base}/v1/cases/{case_id}/boards/{board_id}/seed"),
            token,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        let nodes = seeded["nodes"].as_array().expect("seed nodes");
        assert!(nodes.len() >= 2);
        assert!(
            nodes
                .iter()
                .any(|row| row["node"]["kind"]["entity_id"] == hub.to_string())
        );
        assert!(
            !seeded["connectors"]
                .as_array()
                .expect("connectors")
                .is_empty()
        );

        let (status, seeded_again) = send_json(
            &client,
            reqwest::Method::POST,
            &format!("{base}/v1/cases/{case_id}/boards/{board_id}/seed"),
            token,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(
            seeded_again["nodes"].as_array().expect("nodes").len(),
            nodes.len()
        );

        let note_id = Uuid::from_u128(501);
        let entity_node_id = nodes[0]["node"]["id"].as_str().expect("node id");
        let put_body = json!({
            "title": "Link chart",
            "description": "saved layout",
            "viewport": { "x": 10.0, "y": 20.0, "zoom": 1.5 },
            "nodes": [
                {
                    "id": entity_node_id,
                    "kind": nodes[0]["node"]["kind"],
                    "x": 80.0,
                    "y": 64.0,
                    "pinned": true
                },
                {
                    "id": note_id,
                    "kind": { "type": "sticky_note", "title": "Lead", "body": "check registrar" },
                    "x": 320.0,
                    "y": 64.0,
                    "pinned": false
                }
            ],
            "connectors": [
                {
                    "id": Uuid::from_u128(502),
                    "from_node_id": entity_node_id,
                    "to_node_id": note_id,
                    "label": "follow up",
                    "style": "dashed"
                }
            ]
        });
        let (status, saved) = send_json(
            &client,
            reqwest::Method::PUT,
            &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
            token,
            Some(put_body.clone()),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(saved["nodes"].as_array().expect("saved nodes").len(), 2);
        assert_eq!(saved["board"]["viewport"]["zoom"], 1.5);

        let (status, saved_again) = send_json(
            &client,
            reqwest::Method::PUT,
            &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
            token,
            Some(put_body),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(saved_again["nodes"].as_array().expect("nodes").len(), 2);
        assert_eq!(
            saved_again["connectors"].as_array().expect("edges").len(),
            1
        );
    }

    let store = Store::open(&db_path).expect("reopen");
    let base = spawn_router(router(store, token)).await;
    let (status, reopened) = send_json(
        &client,
        reqwest::Method::GET,
        &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(reopened["board"]["description"], "saved layout");
    assert_eq!(reopened["nodes"].as_array().expect("nodes").len(), 2);
    assert_eq!(reopened["connectors"].as_array().expect("edges").len(), 1);
    assert!(
        reopened["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .any(|row| row["node"]["kind"]["type"] == "sticky_note")
    );

    let (status, _) = send_json(
        &client,
        reqwest::Method::DELETE,
        &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);

    let (status, listed) = send_json(
        &client,
        reqwest::Method::GET,
        &format!("{base}/v1/cases/{case_id}/boards"),
        token,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(listed.as_array().expect("list").len(), 0);
}

#[tokio::test]
async fn board_api_rejects_invalid_payloads_and_foreign_boards() {
    let directory = tempfile::tempdir().expect("tempdir");
    let db_path = directory.path().join("board-api-invalid.sqlite3");
    let token = "board-token";
    let client = reqwest::Client::new();
    let (store, case_id, _, _) = seed_store(&db_path);
    let other_id = store
        .create_investigation("Other Board Case", "")
        .expect("other")
        .id
        .to_string();
    let base = spawn_router(router(store, token)).await;

    let (status, created) = send_json(
        &client,
        reqwest::Method::POST,
        &format!("{base}/v1/cases/{case_id}/boards"),
        token,
        Some(json!({ "title": "Chart" })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let board_id = created["id"].as_str().expect("id");

    let (status, _) = send_json(
        &client,
        reqwest::Method::POST,
        &format!("{base}/v1/cases/{case_id}/boards"),
        token,
        Some(json!({ "title": "   " })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    let (status, _) = send_json(
        &client,
        reqwest::Method::PUT,
        &format!("{base}/v1/cases/{case_id}/boards/{board_id}"),
        token,
        Some(json!({
            "viewport": { "x": 0.0, "y": 0.0, "zoom": 0.0 },
            "nodes": [],
            "connectors": []
        })),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    let (status, _) = send_json(
        &client,
        reqwest::Method::GET,
        &format!("{base}/v1/cases/{other_id}/boards/{board_id}"),
        token,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let (status, _) = send_json(
        &client,
        reqwest::Method::GET,
        &format!("{base}/v1/cases/{case_id}/boards/not-a-uuid"),
        token,
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
}
