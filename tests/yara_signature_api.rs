//! Integration tests for offline YARA-style signature hunting.

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

use axum::Router;
use bastion::api::router;
use bastion::model::{
    Marking, SAMPLE_YARA_FILENAME, encode_yara_base64, sample_yara_bytes, scan_yara_bytes,
};
use bastion::storage::Store;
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

async fn post_json(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    path: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = client
        .post(format!("{base}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(serde_json::to_vec(&body).expect("json"))
        .send()
        .await
        .expect("request");
    let status = response.status();
    let bytes = response.bytes().await.expect("bytes");
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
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
    let bytes = response.bytes().await.expect("bytes");
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

fn seed_store() -> (Store, String) {
    let mut store = Store::open_in_memory().expect("store");
    let case = store.create_investigation("YARA Case", "").expect("case");
    store
        .set_marking(case.id, Marking::TlpAmber)
        .expect("marking");
    (store, case.id.to_string())
}

#[tokio::test]
async fn yara_builtin_rules_and_sample_scan() {
    let (store, case_id) = seed_store();
    let token = "yara-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();

    let (status, pack) = get_json(&client, &base, token, "/v1/yara/builtin-rules").await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(pack["passive_only"], true);
    assert_eq!(pack["external_yara_binary"], false);
    assert!(pack["rule_count"].as_u64().unwrap_or(0) >= 8);
    assert_eq!(pack["sample_filename"], SAMPLE_YARA_FILENAME);

    let (status, report) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/yara/scan"),
        serde_json::json!({ "use_sample": true }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(report["passive_only"], true);
    assert_eq!(report["live_scan"], false);
    assert!(report["matched_rule_count"].as_u64().unwrap_or(0) >= 8);
    let names: Vec<&str> = report["matches"]
        .as_array()
        .expect("matches")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert!(names.contains(&"pe_mz_header"));
    assert!(names.contains(&"pem_private_key"));
    assert!(
        report["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .any(|item| item["strings"]
                .as_array()
                .is_some_and(|hits| hits.iter().any(|hit| hit["offset"].as_u64() == Some(0))))
    );

    let uploaded = sample_yara_bytes();
    let (status, custom) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/yara/scan"),
        serde_json::json!({
            "filename": "upload.bin",
            "payload_base64": encode_yara_base64(&uploaded),
            "rules": "rule custom_marker { strings: $a = \"UPX!\" condition: $a }",
            "include_builtin": true
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let custom_names: Vec<&str> = custom["matches"]
        .as_array()
        .expect("matches")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert!(custom_names.contains(&"custom_marker"));
}

#[tokio::test]
async fn yara_promote_requires_confirm_and_writes_ext_audit() {
    let (store, case_id) = seed_store();
    let token = "yara-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();

    let (status, refused) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/yara/promote"),
        serde_json::json!({
            "use_sample": true,
            "signatures": ["pe_mz_header"]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(
        refused["error"].as_str().unwrap_or("").contains("confirm")
            || refused.to_string().contains("confirm")
    );

    let (status, promoted) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/yara/promote"),
        serde_json::json!({
            "confirm": true,
            "use_sample": true,
            "signatures": ["pe_mz_header"],
            "iocs": [{
                "kind": "url",
                "value": "http://c2.example.test/beacon",
                "source_rule": ""
            }]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(promoted["provenance"], "external");
    assert!(
        promoted["audit_hash"]
            .as_str()
            .is_some_and(|hash| hash.len() == 64)
    );
    assert!(promoted["created_entities"].as_u64().unwrap_or(0) >= 1);
}

#[test]
fn cli_yara_rules_and_scan_json() {
    let directory = tempfile::tempdir().expect("tempdir");
    let artifact = directory.path().join("sample.bin");
    std::fs::write(&artifact, sample_yara_bytes()).expect("write sample");
    let rules = Command::new(env!("CARGO_BIN_EXE_bastion"))
        .args(["yara", "rules", "--json"])
        .output()
        .expect("rules");
    assert!(
        rules.status.success(),
        "{}",
        String::from_utf8_lossy(&rules.stderr)
    );
    let pack: serde_json::Value = serde_json::from_slice(&rules.stdout).expect("pack json");
    assert!(pack["rule_count"].as_u64().unwrap_or(0) >= 8);

    let scan = Command::new(env!("CARGO_BIN_EXE_bastion"))
        .args(["yara", "scan", artifact.to_str().expect("utf-8"), "--json"])
        .output()
        .expect("scan");
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).expect("scan json");
    assert!(report["matched_rule_count"].as_u64().unwrap_or(0) >= 8);
    let local = scan_yara_bytes(&sample_yara_bytes(), "sample.bin", None).expect("local");
    assert_eq!(report["sha256"], local.sha256);
    let _ = Path::new(&artifact);
}
