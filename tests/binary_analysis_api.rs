//! Integration tests for passive offline binary analysis.

use std::net::SocketAddr;

use axum::Router;
use bastion::api::router;
use bastion::model::{
    analyze_binary, sample_elf64_bytes, sample_high_entropy_elf64, sample_pe64_bytes,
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
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("request");
    let status = response.status();
    let bytes = response.bytes().await.expect("bytes");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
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
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

fn seed_case() -> (Store, String) {
    let store = Store::open_in_memory().expect("store");
    let investigation = store
        .create_investigation("Binary Case", "static triage")
        .expect("investigation");
    (store, investigation.id.to_string())
}

fn encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let chunk = ((bytes[index] as u32) << 16)
            | ((bytes[index + 1] as u32) << 8)
            | (bytes[index + 2] as u32);
        out.push(ALPHABET[((chunk >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((chunk >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((chunk >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(chunk & 63) as usize] as char);
        index += 3;
    }
    let rest = bytes.len() - index;
    if rest == 1 {
        let chunk = (bytes[index] as u32) << 16;
        out.push(ALPHABET[((chunk >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((chunk >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let chunk = ((bytes[index] as u32) << 16) | ((bytes[index + 1] as u32) << 8);
        out.push(ALPHABET[((chunk >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((chunk >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((chunk >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

#[tokio::test]
async fn analyzes_elf_pe_and_rejects_malformed_bytes() {
    let (store, case_id) = seed_case();
    let token = "binary-analysis-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();

    let elf = analyze_binary(&sample_elf64_bytes(), "sample.elf").expect("elf");
    let (status, body) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/analyze"),
        serde_json::json!({
            "filename": "sample.elf",
            "content_base64": encode(&sample_elf64_bytes()),
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["format"], "ELF");
    assert_eq!(body["architecture"], "x86_64");
    assert_eq!(body["sha256"], elf.sha256);
    assert_eq!(body["mitigations"]["nx_dep"], true);
    assert_eq!(body["mitigations"]["pie_aslr"], true);
    assert_eq!(body["mitigations"]["relro"], true);
    assert_eq!(body["mitigations"]["stack_canary"], true);
    let functions = body["functions"].as_array().expect("functions");
    let start = functions
        .iter()
        .find(|function| function["name"] == "_start")
        .expect("start");
    assert!(
        start["basic_blocks"].as_array().expect("blocks").len() >= 3,
        "{start}"
    );
    assert!(
        start["instructions"]
            .as_array()
            .expect("insns")
            .iter()
            .any(|insn| insn["mnemonic"].as_str().unwrap_or("").starts_with("call"))
    );
    assert!(
        body["xrefs"]
            .as_array()
            .expect("xrefs")
            .iter()
            .any(|xref| xref["kind"] == "call")
    );
    let strings = body["strings"].as_array().expect("strings");
    assert!(strings.iter().any(|item| item["ioc_kind"] == "url"));
    assert!(strings.iter().any(|item| item["value"] == "198.51.100.42"));

    let (pe_status, pe) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/analyze"),
        serde_json::json!({
            "filename": "sample.exe",
            "content_base64": encode(&sample_pe64_bytes()),
        }),
    )
    .await;
    assert_eq!(pe_status, reqwest::StatusCode::OK, "{pe}");
    assert_eq!(pe["format"], "PE");
    assert!(
        pe["imports"]
            .as_array()
            .expect("imports")
            .iter()
            .any(|item| item["symbol"].as_str().unwrap_or("").contains("CreateFile"))
    );

    let (packed_status, packed) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/analyze"),
        serde_json::json!({
            "filename": "packed.elf",
            "content_base64": encode(&sample_high_entropy_elf64()),
        }),
    )
    .await;
    assert_eq!(packed_status, reqwest::StatusCode::OK, "{packed}");
    assert!(
        packed["sections"]
            .as_array()
            .expect("sections")
            .iter()
            .any(|section| section["packed_suspect"] == true)
    );

    let (bad_status, bad) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/analyze"),
        serde_json::json!({
            "filename": "bad.exe",
            "content_base64": encode(b"MZ truncated"),
        }),
    )
    .await;
    assert_eq!(bad_status, reqwest::StatusCode::BAD_REQUEST, "{bad}");

    let (sample_status, sample) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/analyze"),
        serde_json::json!({ "use_sample": true }),
    )
    .await;
    assert_eq!(sample_status, reqwest::StatusCode::OK, "{sample}");
    assert_eq!(sample["sha256"], elf.sha256);
}

#[tokio::test]
async fn promotes_selected_iocs_with_external_provenance_and_audit() {
    let (store, case_id) = seed_case();
    let token = "binary-promote-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();
    let elf = analyze_binary(&sample_elf64_bytes(), "sample.elf").expect("elf");
    let (status, report) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/binary/promote"),
        serde_json::json!({
            "binary_sha256": elf.sha256,
            "marking": "tlp:green",
            "iocs": [
                { "kind": "url", "value": "https://telemetry.example.invalid/beacon" },
                { "kind": "ip", "value": "198.51.100.42" },
                { "kind": "domain", "value": "telemetry.example.invalid" },
                { "kind": "sha256", "value": elf.sha256 }
            ]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{report}");
    assert_eq!(report["provenance"], "EXT");
    assert_eq!(report["marking"], "tlp:green");
    let promoted = report["promoted"].as_array().expect("promoted");
    assert!(promoted.iter().all(|item| item["provenance"] == "external"));
    assert!(
        promoted
            .iter()
            .any(|item| item["kind"] == "file" && item["value"] == elf.sha256)
    );
    assert!(promoted.iter().any(|item| item["kind"] == "url"));
    let audit_hash = report["audit_hash"].as_str().expect("hash");
    assert_eq!(audit_hash.len(), 64);

    let (entity_status, entities) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/entities"),
    )
    .await;
    assert_eq!(entity_status, reqwest::StatusCode::OK, "{entities}");
    let rows = entities["entities"].as_array().expect("entities");
    let file = rows
        .iter()
        .find(|row| row["kind"] == "file")
        .expect("file entity");
    assert_eq!(file["provenance"], "external");
    assert_eq!(file["value"], elf.sha256);

    let (audit_status, audit) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/audit"),
    )
    .await;
    assert_eq!(audit_status, reqwest::StatusCode::OK, "{audit}");
    let entries = audit["audit"].as_array().expect("audit");
    let row = entries
        .iter()
        .find(|entry| entry["kind"] == "binary_ioc_promoted")
        .expect("audit row");
    assert_eq!(row["hash"], audit_hash);

    let (verify_status, verify) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/audit/verify"),
    )
    .await;
    assert_eq!(verify_status, reqwest::StatusCode::OK, "{verify}");
    assert_eq!(verify["valid"], true);
}
