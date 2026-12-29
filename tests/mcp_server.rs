//! MCP server behavior over an in-process transport and Streamable HTTP.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bastion::exchange;
use bastion::mcp::server::{BastionMcp, bind_http};
use bastion::model::{AuditKind, EntityKind, Marking, ProposalStatus, Provenance};
use bastion::paths::AppPaths;
use bastion::storage::Store;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, ContentBlock, ReadResourceRequestParams};
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

const SECRET_ENTITY: &str = "secret-red.example";
const PROPOSED_ENTITY: &str = "mcp-proposed.example";

struct Harness {
    _directory: tempfile::TempDir,
    store: Arc<Mutex<Store>>,
    investigation_id: Uuid,
}

fn demo_archive() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo-case/investigation.osint.json")
}

fn import_demo() -> Harness {
    let directory = tempfile::tempdir().expect("tempdir");
    let paths = AppPaths::new(
        directory.path().join("config.toml"),
        directory.path().join("data"),
    );
    paths.ensure_dirs().expect("dirs");
    let mut store = Store::open(&paths.database()).expect("store");
    let imported = exchange::import_investigation(&mut store, &demo_archive(), &paths, false)
        .expect("import demo");
    Harness {
        _directory: directory,
        store: Arc::new(Mutex::new(store)),
        investigation_id: imported.investigation.id,
    }
}

async fn start_client(
    store: Arc<Mutex<Store>>,
) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    let handler = BastionMcp::new(store, Marking::TlpGreen);
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = handler.serve(server_io).await.expect("serve mcp");
        let _ = running.waiting().await;
    });
    ().serve(client_io).await.expect("client")
}

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("object args")
}

fn tool_text(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text(text) => Some(text.text.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn call(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> rmcp::model::CallToolResult {
    client
        .call_tool(CallToolRequestParams::new(name).with_arguments(args(arguments)))
        .await
        .expect("call tool")
}

#[tokio::test]
async fn tools_list_includes_query_and_proposal_tools() {
    let harness = import_demo();
    let client = start_client(harness.store.clone()).await;
    let listed = client.list_all_tools().await.expect("tools/list");
    let names: Vec<&str> = listed.iter().map(|tool| tool.name.as_ref()).collect();
    for expected in [
        "list_investigations",
        "get_investigation_summary",
        "search_entities",
        "get_entity",
        "search_around",
        "find_path",
        "list_findings",
        "list_hypotheses",
        "ontology_schema",
        "propose_entity",
        "propose_link",
        "propose_finding",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
}

#[tokio::test]
async fn search_entities_finds_demo_domain_and_fences_untrusted_text() {
    let harness = import_demo();
    let client = start_client(harness.store.clone()).await;
    let result = call(
        &client,
        "search_entities",
        json!({
            "investigation": "Example Corp",
            "query": "example.com",
        }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", tool_text(&result));
    let text = tool_text(&result);
    assert!(text.contains("<<<BEGIN UNTRUSTED"), "{text}");
    assert!(text.contains("example.com"), "{text}");
}

#[tokio::test]
async fn above_ceiling_entity_is_redacted_with_zero_leakage() {
    let harness = import_demo();
    {
        let mut store = harness.store.lock().await;
        let entity_id = store
            .add_entity(
                harness.investigation_id,
                EntityKind::Domain,
                SECRET_ENTITY,
                Provenance::Analyst,
                None,
            )
            .expect("add secret");
        store
            .set_entity_marking(entity_id, Marking::TlpRed)
            .expect("mark red");
    }
    let client = start_client(harness.store.clone()).await;
    let search = call(
        &client,
        "search_entities",
        json!({
            "investigation": harness.investigation_id.to_string(),
            "query": SECRET_ENTITY,
        }),
    )
    .await;
    let search_text = tool_text(&search);
    assert!(
        search_text.contains("\"hits\": []"),
        "above-ceiling entity must not appear in hits: {search_text}"
    );
    assert!(
        !search_text.contains(&format!("\"value\": \"{SECRET_ENTITY}\"")),
        "redacted search leaked {SECRET_ENTITY}: {search_text}"
    );
    let fetched = call(
        &client,
        "get_entity",
        json!({
            "investigation": harness.investigation_id.to_string(),
            "entity": SECRET_ENTITY,
        }),
    )
    .await;
    let fetched_text = tool_text(&fetched);
    assert_eq!(fetched.is_error, Some(true), "{fetched_text}");
    assert!(fetched_text.contains("entity not found"), "{fetched_text}");
    assert!(
        !fetched_text.contains(SECRET_ENTITY),
        "redacted get leaked {SECRET_ENTITY}: {fetched_text}"
    );
}

#[tokio::test]
async fn propose_entity_lands_pending_and_is_not_applied() {
    let harness = import_demo();
    let client = start_client(harness.store.clone()).await;
    let result = call(
        &client,
        "propose_entity",
        json!({
            "investigation": "Example Corp",
            "kind": "domain",
            "canonical_value": PROPOSED_ENTITY,
            "label": "MCP proposal",
        }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", tool_text(&result));
    let text = tool_text(&result);
    assert!(text.contains("\"status\": \"pending\""), "{text}");
    assert!(text.contains("\"applied\": false"), "{text}");
    let store = harness.store.lock().await;
    let data = store
        .load_investigation(harness.investigation_id)
        .expect("load");
    assert!(
        data.entities
            .iter()
            .all(|entity| entity.value != PROPOSED_ENTITY),
        "proposal must not write the entity"
    );
    let pending = data
        .proposals
        .iter()
        .find(|proposal| proposal.status == ProposalStatus::Pending)
        .expect("pending proposal");
    assert_eq!(pending.action.name(), "CREATE_ENTITY");
    let audit = store.list_audit(harness.investigation_id).expect("audit");
    assert!(
        audit
            .iter()
            .any(|entry| entry.kind == AuditKind::ActionProposed),
        "proposal write must append an audit row"
    );
}

#[tokio::test]
async fn bad_input_is_rejected() {
    let harness = import_demo();
    let client = start_client(harness.store.clone()).await;
    let empty = call(
        &client,
        "search_entities",
        json!({
            "investigation": "Example Corp",
            "query": "   ",
        }),
    )
    .await;
    assert_eq!(empty.is_error, Some(true), "{}", tool_text(&empty));
    let hops = call(
        &client,
        "search_around",
        json!({
            "investigation": "Example Corp",
            "seed": "example.com",
            "hops": 99,
        }),
    )
    .await;
    assert_eq!(hops.is_error, Some(true), "{}", tool_text(&hops));
    let known_at = call(
        &client,
        "list_findings",
        json!({
            "investigation": "Example Corp",
            "known_at": "2024-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(known_at.is_error, Some(true), "{}", tool_text(&known_at));
}

#[tokio::test]
async fn investigation_resource_reads_demo_case() {
    let harness = import_demo();
    let client = start_client(harness.store.clone()).await;
    let listed = client.list_resources(None).await.expect("resources");
    assert!(
        listed
            .resources
            .iter()
            .any(|resource| resource.uri == "bastion://ontology/schema")
    );
    let uri = format!("bastion://investigation/{}", harness.investigation_id);
    let read = client
        .read_resource(ReadResourceRequestParams::new(uri))
        .await
        .expect("read");
    let text = match &read.contents[0] {
        rmcp::model::ResourceContents::TextResourceContents { text, .. } => text.clone(),
        other => panic!("expected text resource {other:?}"),
    };
    assert!(text.contains("Example Corp"), "{text}");
    assert!(text.contains("<<<BEGIN UNTRUSTED"), "{text}");
}

#[tokio::test]
async fn http_without_token_is_unauthorized() {
    let harness = import_demo();
    let handler = BastionMcp::new(harness.store.clone(), Marking::TlpGreen);
    let (addr, _server) = bind_http(handler, "test-token".into(), false)
        .await
        .expect("bind");
    let client = reqwest::Client::new();
    let response = client
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .expect("http");
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    let authorized = client
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .header("authorization", "Bearer test-token")
        .body("{}")
        .send()
        .await
        .expect("authorized");
    assert_ne!(authorized.status(), reqwest::StatusCode::UNAUTHORIZED);
    let header = client
        .post(format!("http://{addr}/mcp"))
        .header("content-type", "application/json")
        .header("X-Bastion-Token", "test-token")
        .body("{}")
        .send()
        .await
        .expect("header");
    assert_ne!(header.status(), reqwest::StatusCode::UNAUTHORIZED);
}
