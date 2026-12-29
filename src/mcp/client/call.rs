//! Execute a passive MCP tool and land EXT source + pending proposals.

use color_eyre::eyre::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::MCP_AGENT_NAME;
use super::classify::refuse_unclassified_or_active;
use super::fence::fence_untrusted;
use super::session::{call_passive_tool, hash_json, hash_text, parse_arguments};
use super::types::{McpCallRecord, PassiveTool};
use super::validate::find_configured_server;
use crate::config::Config;
use crate::model::{
    AgentAction, EntityKind, EvidenceBatch, Fields, NewSource, Proposal, Provenance, SourceKind,
    now,
};
use crate::storage::{ApplyContext, Store};

/// Request to call one configured tool against an investigation.
#[derive(Clone, Debug, Deserialize)]
pub struct McpCallRequest {
    pub server: String,
    pub tool: String,
    pub investigation_id: Uuid,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub entity_id: Option<Uuid>,
}

/// Outcome returned to CLI, API, and the Connectors studio.
#[derive(Clone, Debug, Serialize)]
pub struct McpCallOutcome {
    pub record: McpCallRecord,
    pub source_id: Uuid,
    pub source_ref: String,
    pub proposals: Vec<Proposal>,
    pub fenced_preview: String,
}

/// Runs a passive tool, writes an EXT source, and stores pending proposals.
pub async fn execute_mcp_call(
    store: &mut Store,
    config: &Config,
    request: McpCallRequest,
) -> Result<McpCallOutcome> {
    store.assert_can_mutate(request.investigation_id)?;
    let server = find_configured_server(&config.mcp, &request.server)?;
    let tool = refuse_unclassified_or_active(&server, &request.tool)
        .map_err(|error| color_eyre::eyre::eyre!(error))?;
    let mut arguments = arguments_from_value(&request.args)?;
    maybe_fill_target(store, &request, &tool, &mut arguments)?;
    let args_hash = hash_json(&Value::Object(arguments.clone()));
    let result = call_passive_tool(&server, tool.name().as_str(), arguments).await?;
    let response_hash = hash_text(&result.raw_json);
    let called_at = now();
    let record = McpCallRecord {
        server: tool.server().as_str().to_string(),
        tool: tool.name().as_str().to_string(),
        args_hash,
        response_hash: response_hash.clone(),
        called_at,
    };
    let fenced = fence_untrusted(
        record.server.as_str(),
        record.tool.as_str(),
        &render_body(&result.text, result.structured.as_ref(), result.is_error),
    );
    let source_id = write_source(store, request.investigation_id, &record, &fenced)?;
    let source_ref = store
        .load_investigation(request.investigation_id)?
        .sources
        .into_iter()
        .find(|source| source.id == source_id)
        .map(|source| source.short_ref().to_string())
        .unwrap_or_else(|| source_id.to_string());
    let actions = proposals_for_result(
        &tool,
        &record,
        &source_ref,
        &fenced,
        result.structured.as_ref(),
    );
    let proposals =
        store.insert_pending_actions(request.investigation_id, MCP_AGENT_NAME, actions)?;
    let mut details = Fields::new();
    details.push("server", record.server.clone());
    details.push("tool", record.tool.clone());
    details.push("args_hash", record.args_hash.clone());
    details.push("response_hash", record.response_hash.clone());
    store.append_audit(
        request.investigation_id,
        crate::model::AuditKind::McpCall,
        &format!("mcp call {}/{}", record.server, record.tool),
        details,
        vec![source_id],
    )?;
    Ok(McpCallOutcome {
        record,
        source_id,
        source_ref,
        proposals,
        fenced_preview: fenced,
    })
}

fn arguments_from_value(value: &Value) -> Result<Map<String, Value>> {
    match value {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(map.clone()),
        Value::String(text) => parse_arguments(text),
        _ => bail!("mcp args must be a JSON object"),
    }
}

fn maybe_fill_target(
    store: &Store,
    request: &McpCallRequest,
    tool: &PassiveTool,
    arguments: &mut Map<String, Value>,
) -> Result<()> {
    let Some(entity_id) = request.entity_id else {
        return Ok(());
    };
    let Some(argument) = tool.target_argument() else {
        return Ok(());
    };
    if arguments.contains_key(argument) {
        return Ok(());
    }
    let data = store.load_investigation(request.investigation_id)?;
    let entity = data
        .entities
        .iter()
        .find(|entity| entity.id == entity_id)
        .ok_or_else(|| color_eyre::eyre::eyre!("unknown entity {entity_id}"))?;
    if !tool.accepts().is_empty() {
        let kind = TargetKindGuess::from_entity_kind(entity.kind.as_str());
        if let Some(kind) = kind
            && !tool.accepts().contains(&kind)
        {
            bail!(
                "mcp tool {}/{} does not accept {}",
                tool.server().as_str(),
                tool.name().as_str(),
                entity.kind.as_str()
            );
        }
    }
    arguments.insert(argument.to_string(), Value::String(entity.value.clone()));
    Ok(())
}

struct TargetKindGuess;

impl TargetKindGuess {
    fn from_entity_kind(kind: &str) -> Option<crate::model::TargetKind> {
        crate::model::TargetKind::parse(kind)
    }
}

fn render_body(text: &str, structured: Option<&Value>, is_error: bool) -> String {
    let prefix = if is_error {
        "mcp tool reported an error\n"
    } else {
        ""
    };
    match structured {
        Some(value) => format!(
            "{prefix}{text}\n{}",
            serde_json::to_string_pretty(value).unwrap_or_default()
        ),
        None => format!("{prefix}{text}"),
    }
}

fn write_source(
    store: &mut Store,
    investigation_id: Uuid,
    record: &McpCallRecord,
    fenced: &str,
) -> Result<Uuid> {
    let mut source = NewSource::external(
        SourceKind::Command,
        &format!("mcp:{}/{}", record.server, record.tool),
        format!("MCP {}/{}", record.server, record.tool),
    );
    source.content = fenced.to_string();
    source.content_hash = Some(record.response_hash.clone());
    source.retrieved_at = record.called_at;
    source.fields.push("mcp_server", record.server.clone());
    source.fields.push("mcp_tool", record.tool.clone());
    source.fields.push("args_hash", record.args_hash.clone());
    source
        .fields
        .push("response_hash", record.response_hash.clone());
    source
        .fields
        .push("called_at", record.called_at.to_rfc3339());
    source.provenance = Provenance::External;
    let mut batch = EvidenceBatch::new();
    batch.add_source(source);
    let summary = store.apply_batch(
        ApplyContext {
            investigation_id,
            page_id: None,
            job_id: None,
        },
        &batch,
    )?;
    summary
        .source_ids
        .first()
        .copied()
        .ok_or_else(|| color_eyre::eyre::eyre!("mcp source was not stored"))
}

fn proposals_for_result(
    tool: &PassiveTool,
    record: &McpCallRecord,
    source_ref: &str,
    fenced: &str,
    structured: Option<&Value>,
) -> Vec<AgentAction> {
    let mut actions = vec![AgentAction::RecordExternalFinding {
        title: format!("MCP {}/{}", record.server, record.tool),
        details: fenced.to_string(),
        sources: vec![source_ref.to_string()],
    }];
    if let (Some(mapping), Some(structured)) = (tool.mapping(), structured)
        && let Some(value) = structured_field(structured, &mapping.entity_field)
    {
        actions.push(AgentAction::RecordExternalEntity {
            kind: mapping.entity_kind.clone(),
            value,
            sources: vec![source_ref.to_string()],
        });
    }
    actions
}

fn structured_field(structured: &Value, field: &str) -> Option<String> {
    structured
        .get(field)
        .and_then(|value| {
            value.as_str().map(ToOwned::to_owned).or_else(|| {
                if value.is_number() || value.is_boolean() {
                    Some(value.to_string())
                } else {
                    None
                }
            })
        })
        .filter(|value| !value.trim().is_empty())
}

/// Applies an accepted external entity proposal. Canonical upsert only; never merges identities.
pub fn apply_external_entity(
    store: &mut Store,
    investigation_id: Uuid,
    kind: &str,
    value: &str,
) -> Result<Uuid> {
    store.add_entity(
        investigation_id,
        EntityKind::parse(kind),
        value,
        Provenance::External,
        None,
    )
}
