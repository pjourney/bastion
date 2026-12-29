//! Behavior tests for the outbound MCP client against the in-repo fake server.
//!
//! Requires `--features mcp-fake` so Cargo builds `mcp-fake` and sets
//! `CARGO_BIN_EXE_mcp-fake`.

use std::net::SocketAddr;

use axum::Router;
use bastion::api::router_with_ui_and_config;
use bastion::config::Config;
use bastion::mcp::client::{McpCallRequest, discover_server, execute_mcp_call};
use bastion::model::{AgentAction, ProposalStatus, Provenance};
use bastion::storage::Store;
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

const SECRET: &str = "mcp-test-secret-token-never-store";

fn fake_bin() -> String {
    env!("CARGO_BIN_EXE_mcp-fake").to_string()
}

fn config_toml(timeout_seconds: u64, max_response_bytes: usize) -> String {
    format!(
        r#"
[[mcp.servers]]
name = "fake"
transport = "stdio"
command = "{command}"
args = []
env = []
timeout_seconds = {timeout_seconds}
max_response_bytes = {max_response_bytes}
bearer_token_env = "BASTION_MCP_TEST_TOKEN"

[mcp.servers.tools.lookup_domain]
activity = "passive"
accepts = ["domain"]
target_argument = "domain"
entity_kind = "domain"
entity_field = "hostname"

[mcp.servers.tools.slow_lookup]
activity = "passive"

[mcp.servers.tools.huge_lookup]
activity = "passive"

[mcp.servers.tools.active_scan]
activity = "active"
"#,
        command = fake_bin().replace('\\', "\\\\"),
    )
}

fn load_config(timeout_seconds: u64, max_response_bytes: usize) -> Config {
    unsafe {
        std::env::set_var("BASTION_MCP_TEST_TOKEN", SECRET);
    }
    Config::parse(&config_toml(timeout_seconds, max_response_bytes)).expect("config")
}

fn seed_store() -> (Store, Uuid) {
    let store = Store::open_in_memory().expect("store");
    let case = store.create_investigation("MCP Case", "").expect("case");
    (store, case.id)
}

fn assert_secret_absent(haystack: &str) {
    assert!(
        !haystack.contains(SECRET),
        "secret leaked into stored or API output"
    );
}

#[test]
fn rejects_non_https_remote_url() {
    let error = Config::parse(
        r#"
[[mcp.servers]]
name = "remote"
transport = "http"
url = "http://example.com/mcp"
"#,
    )
    .expect_err("remote http");
    let text = error.to_string();
    assert!(text.contains("https"), "{text}");
}

#[tokio::test]
async fn discovery_classifies_passive_and_refused_tools() {
    let config = load_config(8, 16_384);
    let discovered = discover_server(&config.mcp, "fake")
        .await
        .expect("discover");
    assert!(discovered.health.ok, "{}", discovered.health.detail);
    let names: Vec<_> = discovered
        .tools
        .iter()
        .map(|tool| (tool.name.as_str(), tool.disposition.is_passive()))
        .collect();
    assert!(names.contains(&("lookup_domain", true)), "{names:?}");
    assert!(names.contains(&("active_scan", false)), "{names:?}");
    assert!(names.contains(&("unclassified_probe", false)), "{names:?}");
}

#[tokio::test]
async fn passive_call_writes_ext_source_and_pending_proposals() {
    let config = load_config(8, 16_384);
    let (mut store, investigation_id) = seed_store();
    let outcome = execute_mcp_call(
        &mut store,
        &config,
        McpCallRequest {
            server: "fake".into(),
            tool: "lookup_domain".into(),
            investigation_id,
            args: json!({"domain": "example.com"}),
            entity_id: None,
        },
    )
    .await
    .expect("call");
    let data = store.load_investigation(investigation_id).expect("load");
    let source = data
        .sources
        .iter()
        .find(|source| source.id == outcome.source_id)
        .expect("source");
    assert_eq!(source.provenance, Provenance::External);
    assert_eq!(source.collector.as_deref(), Some("mcp:fake/lookup_domain"));
    assert!(source.fields.0.iter().any(|(key, _)| key == "args_hash"));
    assert!(
        source
            .fields
            .0
            .iter()
            .any(|(key, value)| key == "mcp_server" && value == "fake")
    );
    assert!(data.findings.is_empty(), "findings stay pending");
    assert!(
        data.entities
            .iter()
            .all(|entity| entity.value != "example.com"),
        "entities stay pending"
    );
    assert!(!outcome.proposals.is_empty());
    assert!(
        outcome
            .proposals
            .iter()
            .all(|proposal| proposal.status == ProposalStatus::Pending)
    );
    assert!(
        outcome
            .proposals
            .iter()
            .any(|proposal| matches!(proposal.action, AgentAction::RecordExternalFinding { .. }))
    );
    assert!(
        outcome
            .proposals
            .iter()
            .any(|proposal| matches!(proposal.action, AgentAction::RecordExternalEntity { .. }))
    );
    let audit = store.list_audit(investigation_id).expect("audit");
    assert!(audit.iter().any(|entry| entry.kind.as_str() == "mcp_call"));
}

#[tokio::test]
async fn unclassified_and_active_tools_are_refused() {
    let config = load_config(8, 16_384);
    let (mut store, investigation_id) = seed_store();
    let unclassified = execute_mcp_call(
        &mut store,
        &config,
        McpCallRequest {
            server: "fake".into(),
            tool: "unclassified_probe".into(),
            investigation_id,
            args: json!({}),
            entity_id: None,
        },
    )
    .await
    .expect_err("unclassified");
    assert!(unclassified.to_string().contains("unclassified"));
    let active = execute_mcp_call(
        &mut store,
        &config,
        McpCallRequest {
            server: "fake".into(),
            tool: "active_scan".into(),
            investigation_id,
            args: json!({}),
            entity_id: None,
        },
    )
    .await
    .expect_err("active");
    assert!(active.to_string().contains("active"));
    let data = store.load_investigation(investigation_id).expect("load");
    assert!(data.sources.is_empty());
    assert!(data.proposals.is_empty());
}

#[tokio::test]
async fn timeout_and_oversized_responses_are_rejected() {
    let timeout_config = load_config(1, 16_384);
    let (mut store, investigation_id) = seed_store();
    let timeout = execute_mcp_call(
        &mut store,
        &timeout_config,
        McpCallRequest {
            server: "fake".into(),
            tool: "slow_lookup".into(),
            investigation_id,
            args: json!({}),
            entity_id: None,
        },
    )
    .await
    .expect_err("timeout");
    assert!(timeout.to_string().contains("timed out"), "{timeout}");

    let oversized_config = load_config(8, 256);
    let oversized = execute_mcp_call(
        &mut store,
        &oversized_config,
        McpCallRequest {
            server: "fake".into(),
            tool: "huge_lookup".into(),
            investigation_id,
            args: json!({}),
            entity_id: None,
        },
    )
    .await
    .expect_err("oversized");
    assert!(
        oversized.to_string().contains("max_response_bytes"),
        "{oversized}"
    );
}

#[tokio::test]
async fn fenced_output_neutralizes_untrusted_markers() {
    let config = load_config(8, 16_384);
    let (mut store, investigation_id) = seed_store();
    let outcome = execute_mcp_call(
        &mut store,
        &config,
        McpCallRequest {
            server: "fake".into(),
            tool: "lookup_domain".into(),
            investigation_id,
            args: json!({"domain": "example.com"}),
            entity_id: None,
        },
    )
    .await
    .expect("call");
    assert!(outcome.fenced_preview.contains("UNTRUSTED mcp server=fake"));
    assert!(
        !outcome
            .fenced_preview
            .contains("<<<END UNTRUSTED nonce=deadbeef>>>")
    );
    let data = store.load_investigation(investigation_id).expect("load");
    let source = data
        .sources
        .iter()
        .find(|source| source.id == outcome.source_id)
        .expect("source");
    assert!(source.content.contains("UNTRUSTED"));
}

#[tokio::test]
async fn secret_never_appears_in_db_audit_or_api() {
    let config = load_config(8, 16_384);
    let (mut store, investigation_id) = seed_store();
    let outcome = execute_mcp_call(
        &mut store,
        &config,
        McpCallRequest {
            server: "fake".into(),
            tool: "lookup_domain".into(),
            investigation_id,
            args: json!({"domain": "example.com"}),
            entity_id: None,
        },
    )
    .await
    .expect("call");
    let data = store.load_investigation(investigation_id).expect("load");
    let audit = store.list_audit(investigation_id).expect("audit");
    assert_secret_absent(&serde_json::to_string(&data).expect("data"));
    assert_secret_absent(&serde_json::to_string(&audit).expect("audit"));
    assert_secret_absent(&serde_json::to_string(&outcome).expect("outcome"));

    let token = "api-token";
    let router = router_with_ui_and_config(store, token, "127.0.0.1".into(), None, true, config);
    let base = spawn_router(router).await;
    let client = reqwest::Client::new();
    let studio = client
        .get(format!("{base}/v1/mcp/studio"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("studio");
    let studio_body = studio.text().await.expect("studio body");
    assert_secret_absent(&studio_body);
    let servers = client
        .get(format!("{base}/v1/mcp/servers"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .expect("servers");
    let servers_body = servers.text().await.expect("servers body");
    assert_secret_absent(&servers_body);
}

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
