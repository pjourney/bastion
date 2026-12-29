//! Integration tests for offline Packet Forensics (PCAP / PCAPNG).

use std::net::SocketAddr;

use axum::Router;
use bastion::api::router;
use bastion::model::{
    Marking, analyze_pcap, encode_pcap_base64, sample_pcap_bytes, sample_pcapng_bytes,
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
    let case = store.create_investigation("Packet Case", "").expect("case");
    store
        .set_marking(case.id, Marking::TlpAmber)
        .expect("marking");
    (store, case.id.to_string())
}

#[tokio::test]
async fn pcap_analyze_sample_dns_tls_http_and_filter() {
    let (store, case_id) = seed_store();
    let token = "pcap-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();

    let (status, sample) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/pcap/sample"),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(sample["passive_only"], true);
    assert_eq!(sample["live_capture"], false);
    let packets = sample["packets"].as_array().expect("packets");
    assert!(packets.iter().any(|packet| packet["protocol"] == "DNS"));
    assert!(packets.iter().any(|packet| packet["protocol"] == "TLS"));
    assert!(packets.iter().any(|packet| packet["protocol"] == "HTTP"));
    assert!(
        sample["iocs"]["tls_snis"]
            .as_array()
            .expect("snis")
            .iter()
            .any(|value| value == "example.com")
    );
    assert!(
        sample["iocs"]["ja3_hashes"]
            .as_array()
            .expect("ja3")
            .iter()
            .any(|value| value.as_str().is_some_and(|hash| hash.len() == 32))
    );
    assert!(
        packets
            .iter()
            .any(|packet| packet["warning"].as_str().is_some())
    );

    let pcapng = sample_pcapng_bytes();
    let (status, ng) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/pcap/analyze"),
        serde_json::json!({
            "filename": "sample.pcapng",
            "payload_base64": encode_pcap_base64(&pcapng),
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(ng["format"], "pcapng");

    let (status, filtered) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/pcap/analyze"),
        serde_json::json!({
            "filename": "sample.pcap",
            "payload_base64": encode_pcap_base64(&sample_pcap_bytes()),
            "filter": "dns || tls.sni contains \"example\"",
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    for packet in filtered["packets"].as_array().expect("filtered") {
        let proto = packet["protocol"].as_str().unwrap_or("");
        let sni = packet["tls_sni"].as_str().unwrap_or("");
        assert!(proto == "DNS" || sni == "example.com");
    }
}

#[tokio::test]
async fn pcap_promote_writes_ext_provenance_and_audit() {
    let (store, case_id) = seed_store();
    let token = "pcap-token";
    let base = spawn_router(router(store, token)).await;
    let client = reqwest::Client::new();

    let (status, denied) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/pcap/promote"),
        serde_json::json!({
            "use_sample": true,
            "filename": "bastion-sample.pcap",
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(
        denied["error"].as_str().unwrap_or("").contains("confirm"),
        "expected confirm error, got {denied}"
    );

    let (status, report) = post_json(
        &client,
        &base,
        token,
        &format!("/v1/cases/{case_id}/pcap/promote"),
        serde_json::json!({
            "confirm": true,
            "use_sample": true,
            "filename": "bastion-sample.pcap",
            "tlp": "tlp:amber",
            "domains": ["beacon.example.com"],
            "tls_snis": ["example.com"],
            "http_hosts": ["example.com"],
            "ips": ["192.0.2.10"],
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(report["provenance"], "external");
    assert!(
        report["sha256"]
            .as_str()
            .is_some_and(|hash| hash.len() == 64)
    );
    assert!(
        report["audit_hash"]
            .as_str()
            .is_some_and(|hash| hash.len() == 64)
    );

    let (status, objects) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/entities"),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let list = objects["entities"].as_array().cloned().unwrap_or_default();
    assert!(
        list.iter().any(|entity| {
            entity["value"] == "beacon.example.com" && entity["provenance"] == "external"
        }),
        "expected EXT domain entity, got {objects}"
    );
    assert!(
        list.iter().any(|entity| {
            entity["value"] == "192.0.2.10" && entity["provenance"] == "external"
        }),
        "expected EXT IP entity, got {objects}"
    );

    let (status, audit) = get_json(
        &client,
        &base,
        token,
        &format!("/v1/investigations/{case_id}/audit"),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let entries = audit["audit"].as_array().cloned().unwrap_or_default();
    assert!(
        entries.iter().any(|entry| {
            entry["kind"] == "pcap_promote"
                && entry["hash"].as_str().is_some_and(|hash| hash.len() == 64)
        }),
        "expected pcap_promote audit, got {audit}"
    );

    let local = analyze_pcap(&sample_pcap_bytes(), "sample.pcap", None).expect("local");
    assert_eq!(local.sha256, report["sha256"].as_str().unwrap_or(""));
}
